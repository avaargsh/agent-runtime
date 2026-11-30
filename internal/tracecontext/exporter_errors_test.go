package tracecontext

import (
	"context"
	"errors"
	"strings"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type unsafeErrorExporter struct {
	exportErr, shutdownErr error
	exports, shutdowns     int
}

func (e *unsafeErrorExporter) ExportSpans(context.Context, []sdktrace.ReadOnlySpan) error {
	e.exports++
	return e.exportErr
}

func (e *unsafeErrorExporter) Shutdown(context.Context) error {
	e.shutdowns++
	return e.shutdownErr
}

func TestSafeSpanExporterSuppressesRemoteErrorText(t *testing.T) {
	const canary = "synthetic-credential-never-log"
	raw := &unsafeErrorExporter{
		exportErr:   status.Error(codes.Unauthenticated, "Bearer "+canary),
		shutdownErr: errors.New("private endpoint " + canary),
	}
	e := safeSpanExporter{next: raw}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{e.ExportSpans(t.Context(), nil), "Runtime OTLP span export failed"},
		{e.Shutdown(t.Context()), "Runtime OTLP exporter shutdown failed"},
	} {
		if tc.err == nil || tc.err.Error() != tc.want || strings.Contains(tc.err.Error(), canary) || errors.Unwrap(tc.err) != nil {
			t.Fatal("exporter failure exposed untrusted error details or lost stable failure signal")
		}
	}
	if raw.exports != 1 || raw.shutdowns != 1 {
		t.Fatal("wrapper changed exporter invocation count")
	}
	raw.exportErr, raw.shutdownErr = nil, nil
	if e.ExportSpans(t.Context(), nil) != nil || e.Shutdown(t.Context()) != nil {
		t.Fatal("wrapper changed successful result")
	}
}
