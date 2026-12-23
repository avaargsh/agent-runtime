package startdispatch

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

type mismatchedAcceptedStartStore struct{ AcceptedDecisionStartStore }

func (m mismatchedAcceptedStartStore) ClaimAcceptedDecisionStart(context.Context, run.AcceptedDecisionRef, string, time.Duration) (postgres.RuntimeStartLease, bool, error) {
	return postgres.RuntimeStartLease{TenantID: "wrong-tenant"}, true, nil
}

func TestExactDecisionStartRefusesMismatchedLeaseBeforeTemporal(t *testing.T) {
	ref := run.AcceptedDecisionRef{TenantID: "tenant-1", RunID: "11111111-1111-4111-8111-111111111111",
		WorkflowID: "agent-run/v1/11111111-1111-4111-8111-111111111111", RunIntentID: "22222222-2222-4222-8222-222222222222",
		RequestDigest: "sha256:" + strings.Repeat("a", 64)}
	wrapper := exactDecisionStart{mismatchedAcceptedStartStore{}, ref}
	lease, found, err := wrapper.ClaimRuntimeStart(context.Background(), "owner", time.Minute)
	if !errors.Is(err, ErrExecutionConflict) || found || lease != (postgres.RuntimeStartLease{}) {
		t.Fatal("mismatched lease was exposed")
	}
}
