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
	"go.opentelemetry.io/otel"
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

	w := worker.New(c, workflows.Queue, worker.Options{
		Interceptors: []interceptor.WorkerInterceptor{
			tracecontext.NewActivityTracingInterceptor(otel.Tracer("github.com/avaargsh/agent-runtime")),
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
	if err := w.Run(worker.InterruptCh()); err != nil {
		log.Fatal(err)
	}
}
