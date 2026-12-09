package main

import (
	"context"
	"log"
	"os"
	"time"

	"github.com/avaargsh/agent-runtime/internal/activities"
	"github.com/avaargsh/agent-runtime/internal/decision"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/avaargsh/agent-runtime/internal/tracecontext"
	"github.com/avaargsh/agent-runtime/internal/workflows"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/interceptor"
	"go.temporal.io/sdk/worker"
)

func main() {
	endpoint := os.Getenv("DECISION_PLUGIN_URL")
	databaseURL := os.Getenv("DATABASE_URL")
	if err := validateStartupConfig(endpoint, databaseURL); err != nil {
		log.Fatal(err)
	}

	startupCtx, cancelStartup := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelStartup()
	pool, err := pgxpool.New(startupCtx, databaseURL)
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

	w := worker.New(c, workflows.Queue, worker.Options{
		Interceptors: []interceptor.WorkerInterceptor{
			tracecontext.NewActivityTracingInterceptor(tracer),
		},
	})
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
