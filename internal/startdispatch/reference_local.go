package startdispatch

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/workflows"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/client"
)

var localDevPassword = regexp.MustCompile(`^[a-f0-9]{64}$`)

// LocalReferenceConfig limits the explicit, reference-only developer mode to
// the isolated native development DB and a numeric loopback Temporal server.
// Never configure this mode against shared or deployed infrastructure.
func LocalReferenceConfig(dsn, temporalAddress, tenant string) (*pgxpool.Config, error) {
	if !LocalReferenceAddress(temporalAddress) || tenant == "" || len(tenant) > 255 || !utf8.ValidString(tenant) ||
		strings.TrimSpace(tenant) != tenant || strings.ContainsAny(tenant, "\x00\r\n\t") {
		return nil, ErrInvalidConfig
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme != "postgres" || u.Hostname() != "127.0.0.1" || !LocalReferenceAddress(u.Host) ||
		u.Path != "/runtime_dev" || u.User == nil || u.User.Username() != "runtime_dev" || u.Fragment != "" || u.RawPath != "" || u.Opaque != "" {
		return nil, ErrInvalidConfig
	}
	password, ok := u.User.Password()
	if !ok || !localDevPassword.MatchString(password) {
		return nil, ErrInvalidConfig
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil || len(q) != 1 || len(q["sslmode"]) != 1 || q.Get("sslmode") != "disable" {
		return nil, ErrInvalidConfig
	}
	u.RawQuery = "sslmode=disable&search_path=public&options="
	cfg, err := pgxpool.ParseConfig(u.String())
	if err != nil || cfg.ConnConfig.Host != "127.0.0.1" || cfg.ConnConfig.Database != "runtime_dev" || cfg.ConnConfig.User != "runtime_dev" ||
		len(cfg.ConnConfig.Fallbacks) != 0 || cfg.ConnConfig.RuntimeParams["search_path"] != "public" || cfg.ConnConfig.RuntimeParams["options"] != "" {
		return nil, ErrInvalidConfig
	}
	cfg.MaxConns = 8
	return cfg, nil
}
func LocalReferenceAddress(address string) bool {
	host, port, e := net.SplitHostPort(address)
	v, e2 := strconv.Atoi(port)
	return e == nil && e2 == nil && host == "127.0.0.1" && v > 0 && v <= 65535 && strconv.Itoa(v) == port
}

type ReferenceStartStore interface {
	AcceptedDecisionStartStore
	AcceptedDecisionStartDelivered(context.Context, run.AcceptedDecisionRef) (bool, error)
}

// StartOrInspectAcceptedDecision performs one explicit local start or
// reconciliation. A lost HTTP ACK after a durable Outbox delivery is recovered
// by inspecting exact Temporal history, not by submitting another workflow.
func StartOrInspectAcceptedDecision(ctx context.Context, store ReferenceStartStore, c client.Client, ref run.AcceptedDecisionRef) (string, error) {
	if store == nil || c == nil || ref.Validate() != nil {
		return "", ErrInvalidConfig
	}
	r, err := DispatchAcceptedDecisionOnce(ctx, store, c, ref, "local-reference-"+uuid.NewString(), 20*time.Second, 250*time.Millisecond)
	if err != nil {
		return "", err
	}
	if r.Found {
		if !r.Delivered || r.RunID != ref.RunID || r.ExecutionID == "" {
			return "", ErrUnverifiedStart
		}
		return r.ExecutionID, nil
	}
	delivered, err := store.AcceptedDecisionStartDelivered(ctx, ref)
	if err != nil {
		return "", err
	}
	if !delivered {
		return "", ErrUnverifiedStart
	}
	// Delivered alone can describe the old generic probe or unverified
	// history. Check exact type, queue, workflow identity and reference.
	return verifyStart(ctx, c, ProbeInput{TenantID: ref.TenantID, RunID: ref.RunID, RunIntentID: ref.RunIntentID,
		RequestDigest: ref.RequestDigest, WorkflowID: ref.WorkflowID}, "", startProfile{
		name: workflows.AcceptedDecisionWorkflow, queue: workflows.AcceptedDecisionQueue,
		argument: func(p ProbeInput) any {
			return run.AcceptedDecisionRef{TenantID: p.TenantID, RunID: p.RunID, RunIntentID: p.RunIntentID, RequestDigest: p.RequestDigest, WorkflowID: p.WorkflowID}
		},
	})
}
