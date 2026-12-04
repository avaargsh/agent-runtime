package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This startup test provisions an isolated, migrated schema and independently
// authenticated database LOGIN. The server must refuse to bind on invalid ACLs.
func TestDecisionAuthorityDatabaseStartup(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set; PostgreSQL integration test skipped")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	suffix := fmt.Sprint(time.Now().UnixNano())
	schema, role := "decision_startup_"+suffix, "decision_reader_"+suffix
	qSchema, qRole := pgx.Identifier{schema}.Sanitize(), pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+qSchema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+qSchema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	password := "isolated-decision-reader-" + suffix
	if _, err := admin.Exec(ctx, "CREATE ROLE "+qRole+" LOGIN PASSWORD '"+password+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec(context.Background(), "DROP OWNED BY "+qRole); err != nil {
			t.Error(err)
		}
		if _, err := admin.Exec(context.Background(), "DROP ROLE "+qRole); err != nil {
			t.Error(err)
		}
	}()
	// TEST_DATABASE_URL is a disposable PostgreSQL URL, not a deployed DB.
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" {
		t.Fatal("disposable PostgreSQL URL required")
	}
	query := u.Query()
	query.Set("search_path", schema)
	u.RawQuery = query.Encode()
	writerDSN := u.String()
	writer, err := pgxpool.New(ctx, writerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := postgres.New(writer).Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "GRANT USAGE ON SCHEMA "+qSchema+" TO "+qRole); err != nil {
		t.Fatal(err)
	}
	var qualified []string
	for _, table := range []string{"runs", "runtime_run_principal_snapshots", "runtime_run_attempts", "runtime_current_attempts", "runtime_decision_turns", "runtime_decision_checkpoints", "runtime_circuit_breakers"} {
		qualified = append(qualified, pgx.Identifier{schema, table}.Sanitize())
	}
	if _, err := admin.Exec(ctx, "GRANT SELECT ON TABLE "+strings.Join(qualified, ",")+" TO "+qRole); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, password)
	readerDSN := u.String()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RUNTIME_DECISION_TLS_CERT", certFile)
	t.Setenv("RUNTIME_DECISION_TLS_KEY", keyFile)
	t.Setenv("RUNTIME_DECISION_CLIENT_CA", certFile)
	t.Setenv("RUNTIME_DECISION_PEER_SPIFFE_ID", "spiffe://example.org/decision")
	t.Setenv("RUNTIME_DECISION_TENANT", "tenant-1")

	check := func(t *testing.T, dbURL string, shouldListen bool) {
		t.Helper()
		t.Setenv("RUNTIME_DECISION_DATABASE_URL", dbURL)
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := probe.Addr().String()
		_ = probe.Close()
		t.Setenv("RUNTIME_DECISION_LISTEN_ADDR", addr)
		serveCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		done := make(chan error, 1)
		go func() { done <- serve(serveCtx) }()
		for {
			select {
			case err := <-done:
				if shouldListen || err == nil || !strings.Contains(err.Error(), "verify Decision authority database role") {
					t.Fatalf("unexpected startup result: %v (should listen=%t)", err, shouldListen)
				}
				return
			case <-serveCtx.Done():
				<-done
				t.Fatal("timed out waiting for startup decision")
			case <-time.After(20 * time.Millisecond):
				conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
				if err != nil {
					continue
				}
				_ = conn.Close()
				stop()
				err = <-done
				if !shouldListen {
					t.Fatal("unsafe database role opened Decision authority listener")
				}
				if err != nil {
					t.Fatalf("valid listener shutdown: %v", err)
				}
				return
			}
		}
	}
	pointer := pgx.Identifier{schema, "runtime_current_attempts"}.Sanitize()
	mutate := func(t *testing.T, sql string) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("privileged_writer", func(t *testing.T) { check(t, writerDSN, false) })
	t.Run("missing_current_attempt_select", func(t *testing.T) {
		mutate(t, "REVOKE SELECT ON "+pointer+" FROM "+qRole)
		defer mutate(t, "GRANT SELECT ON "+pointer+" TO "+qRole)
		check(t, readerDSN, false)
	})
	t.Run("column_update", func(t *testing.T) {
		mutate(t, "GRANT UPDATE (generation) ON "+pointer+" TO "+qRole)
		defer mutate(t, "REVOKE UPDATE (generation) ON "+pointer+" FROM "+qRole)
		check(t, readerDSN, false)
	})
	t.Run("ambiguous_search_path", func(t *testing.T) {
		bad := *u
		q := bad.Query()
		q.Set("search_path", schema+",public")
		bad.RawQuery = q.Encode()
		check(t, bad.String(), false)
	})
	t.Run("select_only_reader", func(t *testing.T) { check(t, readerDSN, true) })
}
