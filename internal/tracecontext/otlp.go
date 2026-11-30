package tracecontext

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"regexp"
	"strconv"
	"time"

	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

var collectorHost = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

// NewOTLPWorkerTracing enables general trace export only for an explicit
// host:port and dedicated bearer credential. Never send Runtime spans to the
// restricted GenAI usage receiver. An empty configuration is propagation-only.
// The caller stops its Worker before invoking the returned bounded shutdown.
func NewOTLPWorkerTracing(ctx context.Context, endpoint, token string, roots *x509.CertPool) (trace.Tracer, func(context.Context) error, error) {
	disabled := noop.NewTracerProvider().Tracer("agent-runtime")
	noShutdown := func(context.Context) error { return nil }
	if endpoint == "" && token == "" {
		return disabled, noShutdown, nil
	}
	host, port, err := net.SplitHostPort(endpoint)
	n, portErr := strconv.Atoi(port)
	if err != nil || portErr != nil || n < 1 || n > 65535 || (net.ParseIP(host) == nil && !collectorHost.MatchString(host)) || !validCollectorToken(token) {
		return disabled, noShutdown, errors.New("invalid Runtime OTLP TLS configuration")
	}
	// Own the connection so ambient exporter environment variables cannot
	// select the destination or weaken transport authentication.
	conn, err := grpc.NewClient("dns:///"+endpoint,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
		})),
		grpc.WithDisableServiceConfig(),
	)
	if err != nil {
		return disabled, noShutdown, errors.New("cannot initialize Runtime OTLP connection")
	}
	exporter, err := otlptracegrpc.New(ctx,
		otlptracegrpc.WithGRPCConn(conn),
		otlptracegrpc.WithHeaders(map[string]string{"authorization": "Bearer " + token}),
		otlptracegrpc.WithTimeout(3*time.Second),
		otlptracegrpc.WithRetry(otlptracegrpc.RetryConfig{Enabled: false}),
	)
	if err != nil {
		_ = conn.Close()
		return disabled, noShutdown, errors.New("cannot initialize Runtime OTLP exporter")
	}
	provider, err := NewWorkerTracerProvider(safeSpanExporter{next: exporter})
	if err != nil {
		_ = exporter.Shutdown(ctx)
		_ = conn.Close()
		return disabled, noShutdown, err
	}
	shutdown := func(ctx context.Context) error {
		return errors.Join(provider.Shutdown(ctx), conn.Close())
	}
	return provider.Tracer("github.com/avaargsh/agent-runtime"), shutdown, nil
}

func validCollectorToken(token string) bool {
	if len(token) < 32 || len(token) > 512 {
		return false
	}
	for _, c := range token {
		if c < 33 || c > 126 || c == ',' {
			return false
		}
	}
	return true
}
