package restore_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
)

// Spec: OPS-027
func TestRunRestoreWritesFailureMetricsWithoutChangingOutcome(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "fudge.prom")
	rt := &restore.Runtime{
		Config: &config.Config{Metrics: config.MetricsConfig{Textfile: path}},
		Restic: &resticx.Client{},
	}
	_, err := restore.RunRestore(context.Background(), rt, restore.RestoreOptions{Profile: config.ProfileRecover})
	if err == nil || !strings.Contains(err.Error(), "local uncloud machine identity is unavailable") {
		t.Fatalf("RunRestore error = %v", err)
	}
	originalErr := err.Error()
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read metrics textfile: %v", readErr)
	}
	content := string(data)
	for _, want := range []string{
		`fudge_operation_last_attempt_success{operation="recover"} 0` + "\n",
		`fudge_operation_last_attempt_duration_seconds{operation="recover"} `,
		`fudge_operation_last_attempt_timestamp_seconds{operation="recover"} `,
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
	_, blockedErr := restore.RunRestore(context.Background(), rt, restore.RestoreOptions{Profile: config.ProfileRecover})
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

	dryPath := filepath.Join(dir, "dry.prom")
	rt.Config.Metrics.Textfile = dryPath
	if _, dryErr := restore.RunRestore(context.Background(), rt, restore.RestoreOptions{Profile: config.ProfileRestore, DryRun: true}); dryErr == nil {
		t.Fatal("dry-run succeeded without coordinator identity")
	}
	if _, statErr := os.Stat(dryPath); !os.IsNotExist(statErr) {
		t.Fatalf("dry-run wrote metrics textfile: %v", statErr)
	}
}
