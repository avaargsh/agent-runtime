package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
)

// ReadKnownResult uses the existing pinned, dedicated mTLS Guard client.
// Only the exact operation selector is transmitted; no caller-supplied
// decision, receipt, or value can grant completion.
func (c *Client) ReadKnownResult(ctx context.Context, cp run.DecisionCheckpoint, link run.GuardAdmissionCheckpoint) (run.KnownReadReceipt, error) {
	var empty run.KnownReadReceipt
	if c == nil || c.http == nil || ctx == nil || !link.Matches(cp) {
		return empty, ErrDenied
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin+"/internal/v1/known-read-result/"+link.OperationID, nil)
	if err != nil {
		return empty, ErrDenied
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return empty, ErrUnknown
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("Cache-Control") != "no-store" || len(resp.Header.Values("Content-Encoding")) != 0 {
		return empty, ErrDenied
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil || len(raw) > 8192 {
		return empty, ErrDenied
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r run.KnownReadReceipt
	if dec.Decode(&r) != nil || dec.Decode(new(any)) != io.EOF || !r.Current(cp, link, time.Now()) {
		return empty, ErrDenied
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(append(canonical, '\n'), raw) {
		return empty, ErrDenied
	}
	return r, nil
}
