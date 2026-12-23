package dataprotection

import (
	"context"
	"crypto/x509"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// The repository script provisions a new, isolated TLS OpenBao instance with
// on-disk storage and short-lived restricted credentials. The two normal
// stages use different Go processes on either side of a real server restart.
func TestOpenBaoKV2Real(t *testing.T) {
	stage := os.Getenv("RUNTIME_OPENBAO_TEST_STAGE")
	if stage == "" {
		t.Skip("requires the disposable OpenBao fixture")
	}
	require := func(name string) string {
		t.Helper()
		v := os.Getenv(name)
		if v == "" {
			t.Fatalf("missing %s", name)
		}
		return v
	}
	origin := require("RUNTIME_OPENBAO_TEST_ORIGIN")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Path != "" {
		t.Fatal("requires isolated loopback OpenBao")
	}
	ca, err := os.ReadFile(require("RUNTIME_OPENBAO_TEST_CA"))
	if err != nil {
		t.Fatal("fixture CA unavailable")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid fixture CA")
	}
	config := func(mount, tokenFile string) OpenBaoKV2Config {
		token, err := os.ReadFile(require(tokenFile))
		if err != nil {
			t.Fatal("fixture workload token unavailable")
		}
		return OpenBaoKV2Config{Origin: origin, Mount: mount, RootCAs: roots, Token: func(context.Context, Scope) (string, error) { return string(token), nil }}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	keyConfig := config("runtime-keys", "RUNTIME_OPENBAO_TEST_KEY_TOKEN")
	recordConfig := config("runtime-records", "RUNTIME_OPENBAO_TEST_RECORD_TOKEN")
	keys, err := NewOpenBaoKeyProvider(keyConfig)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewOpenBaoRecordStore(recordConfig)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := NewEncryptedVault(store, keys, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	scope := Scope{TenantID: "fixture-tenant-a", RunID: "fixture-run-a"}
	otherRun := Scope{TenantID: "fixture-tenant-a", RunID: "fixture-run-b"}
	otherTenant := Scope{TenantID: "fixture-tenant-b", RunID: "fixture-run-a"}
	tok1, tok2, tok3, tok4, tok5 := strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("3", 32), strings.Repeat("4", 32), strings.Repeat("5", 32)
	const value1 = "opaque-fixture-alice@example.test"
	const value3 = "opaque-fixture-bob@example.test"
	const control = "healthy-control@example.test"
	read := func(v *EncryptedVault, s Scope, id, want string) {
		t.Helper()
		dt, b, found, e := v.Get(ctx, s, id)
		if e != nil || !found || dt != DataTypeEmail || string(b) != want {
			t.Fatalf("registered value failed verification: %v", e)
		}
	}
	denied := func(v *EncryptedVault, s Scope, id string) {
		t.Helper()
		_, b, found, e := v.Get(ctx, s, id)
		if e == nil || found || b != nil {
			t.Fatal("unexpected plaintext or successful protected read")
		}
	}
	switch stage {
	case "initial":
		material, err := keys.CurrentKey(ctx, scope.TenantID)
		if err != nil || material.ID != "kv2-v1" || len(material.Key) != 32 {
			t.Fatalf("initial key unavailable: %v", err)
		}
		clear(material.Key)
		if err := vault.Put(ctx, scope, tok1, DataTypeEmail, []byte(value1)); err != nil {
			t.Fatal(err)
		}
		read(vault, scope, tok1, value1)
		if err := vault.Put(ctx, scope, tok1, DataTypeEmail, []byte("replacement")); err == nil {
			t.Fatal("existing record overwritten")
		}
		read(vault, scope, tok1, value1)
		// Actual concurrent CAS, not a fake lock. One writer wins exactly.
		var wg sync.WaitGroup
		results := make(chan string, 2)
		for _, value := range []string{"race-one@example.test", "race-two@example.test"} {
			value := value
			wg.Add(1)
			go func() {
				defer wg.Done()
				if vault.Put(ctx, scope, tok2, DataTypeEmail, []byte(value)) == nil {
					results <- value
				}
			}()
		}
		wg.Wait()
		close(results)
		winner, ok := <-results
		if !ok {
			t.Fatal("no create won")
		}
		if _, extra := <-results; extra {
			t.Fatal("two concurrent creates won")
		}
		read(vault, scope, tok2, winner)
		_, b, found, err := vault.Get(ctx, otherRun, tok1)
		if err != nil || found || b != nil {
			t.Fatal("token incorrectly resolved in another Run")
		}
		denied(vault, otherTenant, tok1)
		if _, err := keys.CurrentKey(ctx, otherTenant.TenantID); err == nil {
			t.Fatal("cross-tenant key read accepted")
		}
		wrongStore, err := NewOpenBaoRecordStore(OpenBaoKV2Config{Origin: origin, Mount: "runtime-records", RootCAs: roots, Token: keyConfig.Token})
		if err != nil {
			t.Fatal(err)
		}
		otherVault, err := NewEncryptedVault(wrongStore, keys, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if otherVault.Put(ctx, scope, tok4, DataTypeEmail, []byte(value1)) == nil {
			t.Fatal("read-only key credential wrote a record")
		}
		wrongKeys, err := NewOpenBaoKeyProvider(OpenBaoKV2Config{Origin: origin, Mount: "runtime-keys", RootCAs: roots, Token: recordConfig.Token})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := wrongKeys.CurrentKey(ctx, scope.TenantID); err == nil {
			t.Fatal("record credential read encryption key")
		}
		if vault.Put(ctx, scope, tok4, DataTypeBearerToken, []byte("synthetic-secret")) == nil {
			t.Fatal("credential was reversibly stored")
		}
		t.Log("OPENBAO_INITIAL_PASS: scoped create-only CAS, two writers one record, wrong tenant/Run/credential refused")
	case "after-restart":
		material, err := keys.CurrentKey(ctx, scope.TenantID)
		if err != nil || material.ID != "kv2-v2" || len(material.Key) != 32 {
			t.Fatalf("rotated key unavailable: %v", err)
		}
		clear(material.Key)
		read(vault, scope, tok1, value1)
		dt, b, found, err := vault.Get(ctx, scope, tok2)
		if err != nil || !found || dt != DataTypeEmail || (string(b) != "race-one@example.test" && string(b) != "race-two@example.test") {
			t.Fatal("winning ciphertext did not survive service/process restart")
		}
		// An independently copied ciphertext at another Run path must not
		// decrypt, even though this tenant's record reader can fetch it.
		_, b, found, err = vault.Get(ctx, otherRun, tok1)
		if !errors.Is(err, ErrVaultAuthentication) || found || b != nil {
			t.Fatalf("AAD scope substitution not detected: %v", err)
		}
		if err := vault.Put(ctx, scope, tok3, DataTypeEmail, []byte(value3)); err != nil {
			t.Fatal(err)
		}
		read(vault, scope, tok3, value3)
		if err := vault.Put(ctx, scope, tok5, DataTypeEmail, []byte(control)); err != nil {
			t.Fatal(err)
		}
		read(vault, scope, tok5, control)
		short, err := NewEncryptedVault(store, keys, 100*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		if err := short.Put(ctx, scope, tok4, DataTypeEmail, []byte("expires@example.test")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond)
		_, b, found, err = short.Get(ctx, scope, tok4)
		if err != nil || found || b != nil {
			t.Fatal("expired token restored")
		}
		t.Log("OPENBAO_RESTART_PASS: real persisted record, write-new/read-old key rotation, scope AAD rejection, expiry")
	case "tampered":
		read(vault, scope, tok5, control)             // the Vault is healthy, not merely denying everything
		_, b, found, e := vault.Get(ctx, scope, tok1) // admin destroyed old key version
		if !errors.Is(e, ErrVaultKeyInvalid) || found || b != nil {
			t.Fatalf("destroyed key not refused: %v", e)
		}
		_, b, found, e = vault.Get(ctx, scope, tok3) // administrator overwrote record
		if !errors.Is(e, ErrOpenBaoResponse) || found || b != nil {
			t.Fatalf("unexpected revision not refused: %v", e)
		}
		revoked := config("runtime-records", "RUNTIME_OPENBAO_TEST_REVOKED_TOKEN")
		revokedStore, err := NewOpenBaoRecordStore(revoked)
		if err != nil {
			t.Fatal(err)
		}
		revokedVault, err := NewEncryptedVault(revokedStore, keys, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		_, b, found, e = revokedVault.Get(ctx, scope, tok5)
		if !errors.Is(e, ErrOpenBaoUnavailable) || found || b != nil {
			t.Fatalf("revoked record credential not refused: %v", e)
		}
		read(vault, scope, tok5, control)
		t.Log("OPENBAO_TAMPER_PASS: destroyed key, unexpected record revision, revoked workload credential denied")
	case "outage":
		_, b, found, e := vault.Get(ctx, scope, tok5)
		if !errors.Is(e, ErrOpenBaoUnavailable) || found || b != nil {
			t.Fatalf("Vault outage not refused: %v", e)
		}
		if vault.Put(ctx, scope, tok3, DataTypeEmail, []byte(value3)) == nil {
			t.Fatal("Vault outage allowed write")
		}
		t.Log("OPENBAO_OUTAGE_PASS: no plaintext returned and no fallback write")
	default:
		t.Fatal("unexpected fixture stage")
	}
}
