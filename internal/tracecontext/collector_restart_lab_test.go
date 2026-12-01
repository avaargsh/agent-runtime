package tracecontext

import (
	"bytes"
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

	"go.opentelemetry.io/otel/propagation"
)

// This test controls only the dedicated disposable CI container. It is
// intentionally opt-in and must never be pointed at a deployed Collector.
func TestRuntimeCollectorRestartLab(t *testing.T) {
	if os.Getenv("RUNTIME_COLLECTOR_RESTART_LAB") != "isolated-ci" {
		t.Skip("isolated Collector restart lab not configured")
	}
	endpoint := os.Getenv("RUNTIME_COLLECTOR_LAB_ENDPOINT")
	if endpoint != "127.0.0.1:4317" {
		t.Fatal("restart lab requires its fixed loopback endpoint")
	}
	path := os.Getenv("RUNTIME_COLLECTOR_LAB_OUTPUT")
	if path == "" {
		t.Fatal("missing disposable Collector output path")
	}
	ca, err := os.ReadFile(os.Getenv("RUNTIME_COLLECTOR_LAB_CA"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid lab CA")
	}
	tracer, shutdown, err := NewOTLPWorkerTracing(t.Context(), endpoint, fixtureToken, roots)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = shutdown(ctx)
	}()
	parent := propagation.TraceContext{}.Extract(t.Context(), propagation.MapCarrier{"traceparent": sampleParent})
	emit := func(name string) string {
		_, span := tracer.Start(parent, name)
		sc := span.SpanContext()
		span.End()
		if !sc.IsValid() {
			t.Fatal("missing trace identity")
		}
		t.Logf("restart lab span %s trace=%s span=%s", name, sc.TraceID(), sc.SpanID())
		return sc.SpanID().String()
	}
	control := func(action string) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "docker", action, "runtime-collector-lab").CombinedOutput(); err != nil {
			t.Fatalf("isolated Collector %s failed: %v (%s)", action, err, out)
		}
	}
	contains := func(id string) bool {
		raw, err := os.ReadFile(path)
		return err == nil && bytes.Contains(raw, []byte(id))
	}
	waitFor := func(limit time.Duration, check func() bool) bool {
		deadline := time.Now().Add(limit)
		for time.Now().Before(deadline) {
			if check() {
				return true
			}
			time.Sleep(100 * time.Millisecond)
		}
		return false
	}
	first := emit("runtime.collector.restart.before")
	if !waitFor(10*time.Second, func() bool { return contains(first) }) {
		t.Fatal("pre-outage span not observed")
	}
	control("stop")
	if !waitFor(5*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", endpoint, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return false
		}
		return true
	}) {
		t.Fatal("Collector still accepting connections after stop")
	}
	// The SDK batch and network timeouts are 500ms and 3s. Keep the
	// receiver offline longer than both; the export is best effort.
	outage := emit("runtime.collector.restart.offline")
	time.Sleep(5 * time.Second)
	control("start")
	health := &http.Client{Timeout: time.Second}
	if !waitFor(20*time.Second, func() bool {
		res, err := health.Get("http://127.0.0.1:13133/")
		if err != nil {
			return false
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusOK
	}) {
		t.Fatal("restarted Collector failed readiness")
	}
	// gRPC reconnect is asynchronous. Probe with new synthetic spans,
	// never retry or replay the offline span or a business operation.
	recovered := ""
	for i := 0; i < 10; i++ {
		id := emit("runtime.collector.restart.after")
		if waitFor(4*time.Second, func() bool { return contains(id) }) {
			recovered = id
			break
		}
	}
	if recovered == "" || recovered == first || recovered == outage {
		t.Fatal("same provider failed to export a new span after restart")
	}
	if contains(outage) {
		t.Fatal("offline span unexpectedly replayed")
	}
	t.Logf("restart lab recovered using same provider span=%s", recovered)
}
