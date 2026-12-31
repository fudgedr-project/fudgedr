package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/metrics"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
)

// Spec: OPS-027
func TestWritePruneAttemptMetricsSuccessFailureAndWarning(t *testing.T) {
	t.Parallel()
	rt := &Runtime{Config: &config.Config{Metrics: config.MetricsConfig{Textfile: "/tmp/fudge-prune.prom"}}}
	var got metrics.OperationSample
	writePruneAttemptMetrics(rt, time.Now().UTC().Add(-time.Second), true,
		func(path string, sample metrics.OperationSample) error {
			if path != "/tmp/fudge-prune.prom" {
				t.Fatalf("path = %q", path)
			}
			got = sample
			return nil
		},
		func(string, ...any) { t.Fatal("unexpected warning") })
	if got.Operation != "prune" || !got.Success || got.Duration < time.Second {
		t.Fatalf("sample = %+v", got)
	}
	var logged []string
	writePruneAttemptMetrics(rt, time.Now().UTC().Add(-time.Second), false,
		func(string, metrics.OperationSample) error { return errors.New("disk full") },
		func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
	if len(logged) != 1 || logged[0] != "warning: write metrics textfile /tmp/fudge-prune.prom: disk full" {
		t.Fatalf("warning log = %v", logged)
	}
	called := false
	rt.Config.Metrics.Textfile = ""
	writePruneAttemptMetrics(rt, time.Now().UTC(), true,
		func(string, metrics.OperationSample) error { called = true; return nil },
		func(format string, args ...any) { t.Fatalf("unexpected log: "+format, args...) })
	if called {
		t.Fatal("writer called with empty textfile path")
	}
}

// Spec: OPS-027
func TestRunPruneWritesFailureMetricsWithoutChangingOutcome(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "fudge.prom")
	rt := &Runtime{
		Config: &config.Config{Metrics: config.MetricsConfig{Textfile: path}},
		Restic: &resticx.Client{},
	}
	_, err := RunPrune(context.Background(), rt, PruneOptions{})
	if err == nil || !strings.Contains(err.Error(), "local uncloud machine identity is unavailable") {
		t.Fatalf("RunPrune error = %v", err)
	}
	originalErr := err.Error()
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read metrics textfile: %v", readErr)
	}
	content := string(data)
	for _, want := range []string{
		`fudge_operation_last_attempt_success{operation="prune"} 0` + "\n",
		`fudge_operation_last_attempt_duration_seconds{operation="prune"} `,
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("metrics content missing %q: %s", want, content)
		}
	}
	blocked := filepath.Join(dir, "blocked.prom")
	if mkdirErr := os.Mkdir(blocked, 0o755); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	rt.Config.Metrics.Textfile = blocked
	_, blockedErr := RunPrune(context.Background(), rt, PruneOptions{})
	if blockedErr == nil || blockedErr.Error() != originalErr {
		t.Fatalf("blocked metrics error = %v, want %q", blockedErr, originalErr)
	}
	entries, readDirErr := os.ReadDir(dir)
	if readDirErr != nil {
		t.Fatal(readDirErr)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".fudge-metrics-") {
			t.Fatalf("temp file left behind after metrics failure: %s", entry.Name())
		}
	}
}
