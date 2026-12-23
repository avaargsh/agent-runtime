package main

import (
	"context"
	"log"
	"os"
	"time"

	"github.com/avaargsh/agent-runtime/internal/activities"
	"github.com/avaargsh/agent-runtime/internal/decision"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/avaargsh/agent-runtime/internal/tracecontext"
	"github.com/avaargsh/agent-runtime/internal/workflows"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/interceptor"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

func main() {
	endpoint := os.Getenv("DECISION_PLUGIN_URL")
	databaseURL := os.Getenv("DATABASE_URL")
	mode := os.Getenv("RUNTIME_DEV_REFERENCE_ENABLE")
	reference := mode == "true"
	if mode != "" && !reference {
		log.Fatal("invalid reference mode")
	}
	address := os.Getenv("TEMPORAL_ADDRESS")
	tenant := os.Getenv("RUNTIME_DEV_REFERENCE_TENANT")
	var referenceConfig *pgxpool.Config
	if reference {
		var err error
		referenceConfig, err = startdispatch.LocalReferenceConfig(databaseURL, address, tenant)
		if err != nil {
			log.Fatal("invalid local reference Worker configuration")
		}
	} else if err := validateStartupConfig(endpoint, databaseURL); err != nil {
		log.Fatal(err)
	}

	authority, err := loadReferenceAuthority(reference, os.Getenv("RUNTIME_DEV_REFERENCE_AUTHORITY_CONFIG"))
	if err != nil {
		log.Fatal("invalid isolated reference authority configuration")
	}
	startupCtx, cancelStartup := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelStartup()
	var pool *pgxpool.Pool
	if reference {
		pool, err = pgxpool.NewWithConfig(startupCtx, referenceConfig)
	} else {
		pool, err = pgxpool.New(startupCtx, databaseURL)
	}
	if err != nil {
		log.Fatalf("connect Runtime PostgreSQL: %v", err)
	}
	defer pool.Close()
	if err := pool.Ping(startupCtx); err != nil {
		log.Fatalf("ping Runtime PostgreSQL: %v", err)
	}

	store := postgres.New(pool)
	log.Print("Decision data protection adapters are not configured; model egress will fail closed until a detector, encrypted Vault and rehydration authorizer are injected")
	if err := store.Migrate(startupCtx); err != nil {
		log.Fatalf("migrate Runtime PostgreSQL: %v", err)
	}

	addr := os.Getenv("TEMPORAL_ADDRESS")
	if addr == "" {
		addr = "127.0.0.1:7233"
	}
	c, err := client.Dial(tracecontext.ClientOptions(addr))
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()

	tracer, shutdownTracing, err := tracecontext.NewOTLPWorkerTracing(startupCtx,
		os.Getenv("RUNTIME_OTLP_GRPC_ENDPOINT"), os.Getenv("RUNTIME_OTLP_BEARER_TOKEN"), nil)
	if err != nil {
		// A misconfigured optional telemetry sink must not stop business work.
		log.Print("Runtime OTLP recording disabled: invalid or unavailable configuration")
	}

	queue := workflows.Queue
	if reference {
		queue = workflows.AcceptedDecisionQueue
	}
	w := worker.New(c, queue, worker.Options{
		Interceptors: []interceptor.WorkerInterceptor{
			tracecontext.NewActivityTracingInterceptor(tracer),
		},
	})
	if reference {
		w.RegisterWorkflowWithOptions(workflows.AcceptedDecision, workflow.RegisterOptions{Name: workflows.AcceptedDecisionWorkflow})
		w.RegisterActivity(&activities.DecisionPreparation{Store: store, TenantID: tenant})
		// No configured authority means these wake hints fail closed.
		w.RegisterActivity(&activities.DecisionContinuation{Store: store, Client: authority.Decision, TenantID: tenant})
		w.RegisterActivity(&activities.GuardAdmission{Store: store, Decision: authority.Decision, Client: authority.Guard, Binding: authority.Binding, TenantID: tenant})
	} else {
		w.RegisterWorkflow(workflows.Run)
		w.RegisterActivity(&activities.Activities{
			Client:             decision.Client{Endpoint: endpoint, Audit: store},
			Breakers:           store,
			Runs:               store,
			Principals:         store,
			Execution:          activities.ServerTemporalExecutionResolver{},
			TemporalTurns:      store,
			PollInterval:       250 * time.Millisecond,
			BreakerReadTimeout: 250 * time.Millisecond,
		})
	}
	runErr := w.Run(worker.InterruptCh())
	// Run returns after stopping the Worker. Flush independently of the
	// canceled startup/worker context, even when Run returned an error.
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	if err := shutdownTracing(shutdownCtx); err != nil {
		log.Print("Runtime OTLP shutdown incomplete; buffered telemetry may be lost")
	}
	cancelShutdown()
	if runErr != nil {
		log.Fatal(runErr)
	}
}
