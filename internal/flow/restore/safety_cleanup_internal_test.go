package restore

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: RST-009
func TestCleanupRetainedSafetyKeepsFailedTargetRecord(t *testing.T) {
	t.Parallel()
	rt, _, lease := revalidateTestRuntime(t)
	dir := t.TempDir()
	safetyA := filepath.Join(dir, "a.fudge-safety-op-1")
	if err := os.WriteFile(safetyA, []byte("safety-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	parentFile := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(parentFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	safetyB := filepath.Join(parentFile, "b.fudge-safety-op-1")
	targets := []MappedTarget{
		{TargetName: "A", Driver: config.DriverConfig{Type: "path", Host: "coord"}},
		{TargetName: "B", Driver: config.DriverConfig{Type: "path", Host: "coord"}},
	}
	outcomes := map[string]drivers.RestoreOutcome{
		"A": {Component: "A", SafetyRetained: true, SafetyCopy: safetyA},
		"B": {Component: "B", SafetyRetained: true, SafetyCopy: safetyB},
	}
	state := &s3store.QuiesceState{RetainedSafety: []string{safetyA, safetyB}}
	result := &RestoreResult{SafetyCopies: []string{safetyA, safetyB}}
	if err := cleanupRetainedSafety(context.Background(), rt, lease, state, result, targets, outcomes, RestoreOptions{}, "op-1"); err != nil {
		t.Fatalf("cleanupRetainedSafety returned error: %v", err)
	}
	if _, err := os.Lstat(safetyA); !os.IsNotExist(err) {
		t.Fatalf("safety A not deleted: %v", err)
	}
	if slices.Contains(state.RetainedSafety, safetyA) || !slices.Contains(state.RetainedSafety, safetyB) {
		t.Fatalf("state retained safety = %v, want only B", state.RetainedSafety)
	}
	if slices.Contains(result.SafetyCopies, safetyA) || !slices.Contains(result.SafetyCopies, safetyB) {
		t.Fatalf("result safety copies = %v, want only B", result.SafetyCopies)
	}
	if len(result.Warnings) == 0 || !strings.Contains(strings.Join(result.Warnings, "; "), `"B"`) {
		t.Fatalf("safety cleanup warning missing for B: %v", result.Warnings)
	}
}
