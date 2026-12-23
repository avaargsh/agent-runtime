package dataprotection

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	baoMaxResponse   = 128 << 10
	baoMaxCiphertext = 64 << 10
	baoKeyPrefix     = "kv2-v"
)

var (
	ErrOpenBaoConfig      = errors.New("invalid OpenBao KV v2 configuration")
	ErrOpenBaoUnavailable = errors.New("OpenBao KV v2 request unavailable or refused")
	ErrOpenBaoResponse    = errors.New("invalid OpenBao KV v2 response")
	baoMountName          = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)
)

// OpenBaoKV2Config is trusted operator configuration, not values from a
// Decision plugin. Token supplies a current, short-lived workload credential
// for the configured mount and supplied tenant/Run scope (key reads carry
// tenant only). It must be concurrency-safe. Use separate, narrow
// policies for the record writer and key reader; never a root token.
type OpenBaoKV2Config struct {
	Origin  string
	Mount   string
	RootCAs *x509.CertPool
	Token   func(context.Context, Scope) (string, error)
}

type baoKV2 struct {
	origin string
	mount  string
	token  func(context.Context, Scope) (string, error)
	http   *http.Client
}

func newBaoKV2(cfg OpenBaoKV2Config) (*baoKV2, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.Opaque != "" || !baoMountName.MatchString(cfg.Mount) || cfg.RootCAs == nil || cfg.Token == nil {
		return nil, ErrOpenBaoConfig
	}
	if port := u.Port(); port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return nil, ErrOpenBaoConfig
		}
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs.Clone()},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConnsPerHost:   4,
		DisableCompression:    true,
	}
	return &baoKV2{
		origin: "https://" + u.Host, mount: cfg.Mount, token: cfg.Token,
		http: &http.Client{Transport: tr, Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func validBaoToken(s string) bool {
	if len(s) == 0 || len(s) > 4096 {
		return false
	}
	for _, c := range []byte(s) {
		if c <= 32 || c >= 127 {
			return false
		}
	}
	return true
}

// request only sends requests to the explicitly configured TLS origin.
// Provider errors and response bodies can contain secret material; return
// only closed error classes, never credentials, raw responses or URL details.
// No automatic application retry is made after a write with an uncertain ACK.
func (c *baoKV2) request(ctx context.Context, method, path string, scope Scope, version uint64, payload []byte) ([]byte, bool, error) {
	if c == nil || c.http == nil || c.token == nil {
		return nil, false, ErrOpenBaoConfig
	}
	t, err := c.token(ctx, scope)
	if err != nil || !validBaoToken(t) {
		return nil, false, ErrOpenBaoUnavailable
	}
	endpoint := c.origin + "/v1/" + c.mount + "/data/" + path
	if version > 0 {
		endpoint += "?version=" + strconv.FormatUint(version, 10)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, false, ErrOpenBaoConfig
	}
	req.Header.Set("X-Vault-Token", t)
	req.Header.Set("X-Vault-Request", "true")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, false, ErrOpenBaoUnavailable
	}
	defer resp.Body.Close()
	if method == http.MethodGet && resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("%w: HTTP %d", ErrOpenBaoUnavailable, resp.StatusCode)
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || resp.Uncompressed || len(resp.Header.Values("Content-Encoding")) > 1 ||
		(resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity") {
		return nil, false, ErrOpenBaoResponse
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, baoMaxResponse+1))
	if err != nil {
		return nil, false, ErrOpenBaoUnavailable
	}
	if len(data) == 0 || len(data) > baoMaxResponse {
		return nil, false, ErrOpenBaoResponse
	}
	return data, true, nil
}

// uniqueBaoObject allows additional OpenBao envelope fields, but never
// duplicate fields, null objects, or trailing JSON. The credential and record
// fields themselves use a closed schema validated below.
func uniqueBaoObject(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return nil, ErrOpenBaoResponse
	}
	object := map[string]json.RawMessage{}
	for dec.More() {
		t, e := dec.Token()
		key, ok := t.(string)
		if e != nil || !ok {
			return nil, ErrOpenBaoResponse
		}
		if _, exists := object[key]; exists {
			return nil, ErrOpenBaoResponse
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil, ErrOpenBaoResponse
		}
		object[key] = value
	}
	token, err = dec.Token()
	if err != nil || token != json.Delim('}') {
		return nil, ErrOpenBaoResponse
	}
	if _, err = dec.Token(); err != io.EOF {
		return nil, ErrOpenBaoResponse
	}
	return object, nil
}

func baoString(raw json.RawMessage) (string, error) {
	var result string
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &result) != nil {
		return "", ErrOpenBaoResponse
	}
	return result, nil
}
func baoVersion(raw json.RawMessage) (uint64, error) {
	value, err := strconv.ParseUint(string(bytes.TrimSpace(raw)), 10, 64)
	if err != nil || value == 0 {
		return 0, ErrOpenBaoResponse
	}
	return value, nil
}

func baoMetadata(object map[string]json.RawMessage) (uint64, error) {
	v, err := baoVersion(object["version"])
	if err != nil {
		return 0, err
	}
	deletion, err := baoString(object["deletion_time"])
	if err != nil || deletion != "" || string(bytes.TrimSpace(object["destroyed"])) != "false" {
		return 0, ErrOpenBaoResponse
	}
	return v, nil
}

func (c *baoKV2) read(ctx context.Context, path string, scope Scope, version uint64) (map[string]json.RawMessage, uint64, bool, error) {
	raw, found, err := c.request(ctx, http.MethodGet, path, scope, version, nil)
	if err != nil || !found {
		return nil, 0, false, err
	}
	defer clear(raw)
	envelope, err := uniqueBaoObject(raw)
	if err != nil {
		return nil, 0, false, err
	}
	defer clear(envelope["data"])
	data, err := uniqueBaoObject(envelope["data"])
	if err != nil {
		return nil, 0, false, err
	}
	meta, err := uniqueBaoObject(data["metadata"])
	if err != nil {
		return nil, 0, false, err
	}
	observed, err := baoMetadata(meta)
	if err != nil || (version > 0 && observed != version) {
		return nil, 0, false, ErrOpenBaoResponse
	}
	defer clear(data["data"])
	result, err := uniqueBaoObject(data["data"])
	if err != nil {
		return nil, 0, false, err
	}
	return result, observed, true, nil
}

func baoSegment(v string) (string, error) {
	if err := validateOpaqueField("scope", v, 255); err != nil {
		return "", ErrInvalidScope
	}
	// Hex encoding is injective and removes path separators, traversal,
	// wildcard and percent-encoding ambiguity. IDs must be opaque, not PII.
	return hex.EncodeToString([]byte(v)), nil
}

func baoRecordPath(scope Scope, tokenID string) (string, error) {
	tenant, err := baoSegment(scope.TenantID)
	if err != nil {
		return "", err
	}
	runID, err := baoSegment(scope.RunID)
	if err != nil {
		return "", err
	}
	if len(tokenID) != tokenIDSize*2 {
		return "", ErrInvalidVaultEntry
	}
	decoded, err := hex.DecodeString(tokenID)
	if err != nil || len(decoded) != tokenIDSize || strings.ToLower(tokenID) != tokenID {
		return "", ErrInvalidVaultEntry
	}
	return "records/" + tenant + "/" + runID + "/" + tokenID, nil
}

func parseBaoKeyID(id string) (uint64, error) {
	if len(id) > len(baoKeyPrefix)+20 || !strings.HasPrefix(id, baoKeyPrefix) {
		return 0, ErrVaultKeyInvalid
	}
	value := strings.TrimPrefix(id, baoKeyPrefix)
	version, err := strconv.ParseUint(value, 10, 64)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != value {
		return 0, ErrVaultKeyInvalid
	}
	return version, nil
}

func baoBytes(raw json.RawMessage) ([]byte, error) {
	s, err := baoString(raw)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, ErrOpenBaoResponse
	}
	return b, nil
}

func validBaoRecord(r VaultRecord) bool {
	_, err := parseBaoKeyID(r.KeyID)
	return err == nil && reversibleType(r.DataType) && len(r.Nonce) == 12 && len(r.Ciphertext) > 16 && len(r.Ciphertext) <= baoMaxCiphertext &&
		!r.ExpiresAt.IsZero() && r.ExpiresAt.Equal(r.ExpiresAt.Truncate(time.Microsecond))
}

// OpenBaoRecordStore is the existing VaultRecordStore contract on a dedicated
// KV v2 mount. CAS=0 provides atomic create-only semantics. Only an encrypted
// VaultRecord is serialized; application plaintext and keys never go here.
type OpenBaoRecordStore struct{ kv *baoKV2 }

func NewOpenBaoRecordStore(cfg OpenBaoKV2Config) (*OpenBaoRecordStore, error) {
	c, err := newBaoKV2(cfg)
	if err != nil {
		return nil, err
	}
	return &OpenBaoRecordStore{kv: c}, nil
}

var _ VaultRecordStore = (*OpenBaoRecordStore)(nil)

type baoRecord struct {
	DataType   DataType  `json:"data_type"`
	KeyID      string    `json:"key_id"`
	Nonce      []byte    `json:"nonce"`
	Ciphertext []byte    `json:"ciphertext"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func (s *OpenBaoRecordStore) Create(ctx context.Context, scope Scope, tokenID string, record VaultRecord) error {
	if s == nil || s.kv == nil {
		return ErrOpenBaoConfig
	}
	path, err := baoRecordPath(scope, tokenID)
	if err != nil {
		return err
	}
	if !validBaoRecord(record) {
		return ErrInvalidVaultEntry
	}
	body, err := json.Marshal(struct {
		Options map[string]int `json:"options"`
		Data    baoRecord      `json:"data"`
	}{map[string]int{"cas": 0}, baoRecord{record.DataType, record.KeyID, record.Nonce, record.Ciphertext, record.ExpiresAt.UTC()}})
	if err != nil {
		return ErrInvalidVaultEntry
	}
	raw, _, err := s.kv.request(ctx, http.MethodPost, path, scope, 0, body)
	if err != nil {
		return err
	}
	envelope, err := uniqueBaoObject(raw)
	if err != nil {
		return err
	}
	metadata, err := uniqueBaoObject(envelope["data"])
	if err != nil {
		return err
	}
	v, err := baoMetadata(metadata)
	if err != nil || v != 1 {
		return ErrOpenBaoResponse
	}
	return nil
}

func (s *OpenBaoRecordStore) Load(ctx context.Context, scope Scope, tokenID string) (VaultRecord, bool, error) {
	if s == nil || s.kv == nil {
		return VaultRecord{}, false, ErrOpenBaoConfig
	}
	path, err := baoRecordPath(scope, tokenID)
	if err != nil {
		return VaultRecord{}, false, err
	}
	data, v, found, err := s.kv.read(ctx, path, scope, 0)
	if err != nil || !found {
		return VaultRecord{}, false, err
	}
	// Read current version, not hard-coded v1. An unexpected overwrite by
	// an external operator must not silently restore historical data.
	if v != 1 || len(data) != 5 {
		return VaultRecord{}, false, ErrOpenBaoResponse
	}
	dt, e1 := baoString(data["data_type"])
	keyID, e2 := baoString(data["key_id"])
	nonce, e3 := baoBytes(data["nonce"])
	ciphertext, e4 := baoBytes(data["ciphertext"])
	expires, e5 := baoString(data["expires_at"])
	expiresAt, e6 := time.Parse(time.RFC3339Nano, expires)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil {
		return VaultRecord{}, false, ErrOpenBaoResponse
	}
	record := VaultRecord{DataType: DataType(dt), KeyID: keyID, Nonce: nonce, Ciphertext: ciphertext, ExpiresAt: expiresAt.UTC()}
	if !validBaoRecord(record) {
		return VaultRecord{}, false, ErrOpenBaoResponse
	}
	return record, true, nil
}

// OpenBaoKeyProvider reads an independently provisioned tenant data-encryption
// key from a separate versioned KV v2 mount. Key ID comes from the actual KV
// revision, not a mutable property in secret data. OpenBao protects key storage;
// this adapter necessarily returns the AES data key to trusted Runtime memory
// under the existing KeyProvider contract. It is not an HSM/transit adapter.
type OpenBaoKeyProvider struct{ kv *baoKV2 }

func NewOpenBaoKeyProvider(cfg OpenBaoKV2Config) (*OpenBaoKeyProvider, error) {
	c, err := newBaoKV2(cfg)
	if err != nil {
		return nil, err
	}
	return &OpenBaoKeyProvider{kv: c}, nil
}

var _ KeyProvider = (*OpenBaoKeyProvider)(nil)

func (p *OpenBaoKeyProvider) CurrentKey(ctx context.Context, tenantID string) (KeyMaterial, error) {
	return p.read(ctx, tenantID, 0)
}
func (p *OpenBaoKeyProvider) KeyByID(ctx context.Context, tenantID, keyID string) (KeyMaterial, error) {
	version, err := parseBaoKeyID(keyID)
	if err != nil {
		return KeyMaterial{}, err
	}
	return p.read(ctx, tenantID, version)
}
func (p *OpenBaoKeyProvider) read(ctx context.Context, tenantID string, version uint64) (KeyMaterial, error) {
	if p == nil || p.kv == nil {
		return KeyMaterial{}, ErrOpenBaoConfig
	}
	tenant, err := baoSegment(tenantID)
	if err != nil {
		return KeyMaterial{}, err
	}
	data, v, found, err := p.kv.read(ctx, "keys/"+tenant, Scope{TenantID: tenantID}, version)
	if err != nil {
		return KeyMaterial{}, err
	}
	if !found || len(data) != 1 {
		return KeyMaterial{}, ErrVaultKeyInvalid
	}
	raw := data["key"]
	defer clear(raw)
	key, err := baoBytes(raw)
	if err != nil || len(key) != 32 {
		clear(key)
		return KeyMaterial{}, ErrVaultKeyInvalid
	}
	return KeyMaterial{ID: fmt.Sprintf("%s%d", baoKeyPrefix, v), Key: key}, nil
}
