package restore

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/metrics"
)

// Spec: OPS-027
func TestWriteOperationAttemptMetricsSuccessFailureAndWarning(t *testing.T) {
	t.Parallel()
	rt := &Runtime{Config: &config.Config{Metrics: config.MetricsConfig{Textfile: "/tmp/fudge-restore.prom"}}}
	var got metrics.OperationSample
	writeOperationAttemptMetrics(rt, "recover", time.Now().UTC().Add(-2*time.Second), true,
		func(path string, sample metrics.OperationSample) error {
			if path != "/tmp/fudge-restore.prom" {
				t.Fatalf("path = %q", path)
			}
			got = sample
			return nil
		},
		func(string, ...any) { t.Fatal("unexpected warning") })
	if got.Operation != "recover" || !got.Success || got.Duration < time.Second {
		t.Fatalf("sample = %+v", got)
	}

	var logged []string
	writeOperationAttemptMetrics(rt, "restore", time.Now().UTC().Add(-time.Second), false,
		func(string, metrics.OperationSample) error { return errors.New("disk full") },
		func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
	if len(logged) != 1 || logged[0] != "warning: write metrics textfile /tmp/fudge-restore.prom: disk full" {
		t.Fatalf("warning log = %v", logged)
	}

	called := false
	rt.Config.Metrics.Textfile = ""
	writeOperationAttemptMetrics(rt, "restore", time.Now().UTC(), true,
		func(string, metrics.OperationSample) error { called = true; return nil },
		func(format string, args ...any) { t.Fatalf("unexpected log: "+format, args...) })
	if called {
		t.Fatal("writer called with empty textfile path")
	}
}
