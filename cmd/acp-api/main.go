// Command acp-api serves an internal, mutually-authenticated Control Plane
// to Runtime RunIntent API. It has no public user-facing endpoints.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/avaargsh/agent-runtime/internal/acphttp"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/avaargsh/agent-runtime/internal/tracecontext"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/client"
)

type config struct {
	dsn               string
	cert              string
	key               string
	ca                string
	identity          string
	addr              string
	safetyPeer        string
	safetyTenant      string
	referenceTenant   string
	referenceTemporal string
	reference         bool
}

func readConfig(getenv func(string) string) (config, error) {
	c := config{
		dsn:          getenv("RUNTIME_DATABASE_URL"),
		cert:         getenv("RUNTIME_TLS_CERT"),
		key:          getenv("RUNTIME_TLS_KEY"),
		ca:           getenv("RUNTIME_CLIENT_CA"),
		identity:     getenv("RUNTIME_ACP_SPIFFE_ID"),
		addr:         getenv("RUNTIME_ACP_LISTEN_ADDR"),
		safetyPeer:   getenv("RUNTIME_SAFETY_SPIFFE_ID"),
		safetyTenant: getenv("RUNTIME_SAFETY_TENANT"),
	}
	if c.dsn == "" || c.cert == "" || c.key == "" || c.ca == "" || c.identity == "" {
		return config{}, errors.New("required mTLS and Runtime database configuration missing")
	}
	if (c.safetyPeer == "") != (c.safetyTenant == "") || (c.safetyPeer != "" && c.safetyPeer == c.identity) {
		return config{}, errors.New("safety authority requires separate workload identity and tenant")
	}
	if c.addr == "" {
		c.addr = "127.0.0.1:8443"
	}
	if mode := getenv("RUNTIME_DEV_REFERENCE_ENABLE"); mode != "" {
		if mode != "true" || !startdispatch.LocalReferenceAddress(c.addr) {
			return config{}, errors.New("invalid local reference mode")
		}
		c.reference = true
		c.referenceTenant = getenv("RUNTIME_DEV_REFERENCE_TENANT")
		c.referenceTemporal = getenv("TEMPORAL_ADDRESS")
		if _, err := startdispatch.LocalReferenceConfig(c.dsn, c.referenceTemporal, c.referenceTenant); err != nil {
			return config{}, errors.New("invalid local reference configuration")
		}
	}
	return c, nil
}

func loadTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server TLS key pair: %w", err)
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read trusted ACP client CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("trusted ACP CA PEM is invalid")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    roots,
		Certificates: []tls.Certificate{cert},
	}, nil
}

func runServer(ctx context.Context, c config) error {
	tlsConf, err := loadTLS(c.cert, c.key, c.ca)
	if err != nil {
		return err
	}
	var pool *pgxpool.Pool
	if c.reference {
		cfg, e := startdispatch.LocalReferenceConfig(c.dsn, c.referenceTemporal, c.referenceTenant)
		if e != nil {
			return e
		}
		pool, err = pgxpool.NewWithConfig(ctx, cfg)
	} else {
		pool, err = pgxpool.New(ctx, c.dsn)
	}
	if err != nil {
		return fmt.Errorf("create Runtime PostgreSQL pool: %w", err)
	}
	defer pool.Close()
	if err = pool.Ping(ctx); err != nil {
		return errors.New("Runtime PostgreSQL unavailable")
	}
	store := postgres.New(pool)
	if err = store.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate Runtime schema: %w", err)
	}
	handler, err := acphttp.NewHandler(store, c.identity)
	if err != nil {
		return err
	}

	if c.reference {
		temporalClient, e := client.Dial(tracecontext.ClientOptions(c.referenceTemporal))
		if e != nil {
			return errors.New("local Temporal unavailable")
		}
		defer temporalClient.Close()
		start, e := acphttp.NewReferenceStartHandler(store, c.identity, c.referenceTenant, func(ctx context.Context, ref run.AcceptedDecisionRef) (string, error) {
			return startdispatch.StartOrInspectAcceptedDecision(ctx, store, temporalClient, ref)
		})
		if e != nil {
			return e
		}
		lifecycle, e := acphttp.NewRunLifecycleInspectionHandler(store, c.identity, c.referenceTenant)
		if e != nil {
			return e
		}
		previous := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case acphttp.ReferenceStartPath:
				start.ServeHTTP(w, r)
			case acphttp.LifecycleInspectPath:
				lifecycle.ServeHTTP(w, r)
			default:
				previous.ServeHTTP(w, r)
			}
		})
	}

	if c.safetyPeer != "" {
		safety, err := acphttp.NewRunSafetyHandler(store, c.safetyPeer, c.safetyTenant)
		if err != nil {
			return err
		}
		acpHandler := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, acphttp.RunSafetyPathPrefix) {
				safety.ServeHTTP(w, r)
				return
			}
			acpHandler.ServeHTTP(w, r)
		})
	}

	srv := &http.Server{
		Addr:              c.addr,
		Handler:           handler,
		TLSConfig:         tlsConf,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
	errs := make(chan error, 1)
	go func() { errs <- srv.ListenAndServeTLS("", "") }()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		<-errs
		return nil
	}
}

func main() {
	c, err := readConfig(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := runServer(ctx, c); err != nil {
		log.Fatal(err)
	}
}
