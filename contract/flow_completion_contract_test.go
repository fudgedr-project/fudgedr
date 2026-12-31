package contract

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

func TestReviewP0DryRunStaleCleanupDoesNotMutate(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	h.prodUC.setRunning("web", false)
	h.prodUC.setRunning("files", false)
	stale := s3store.QuiesceState{
		Schema: 1, Project: "ct", Env: "production", RunID: "stale-restore", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "prod-ctx", Services: []string{"web", "files"},
		Phase: s3store.PhaseStopped, Mutated: false, Owner: "stale-owner", Coordinator: "host-a",
		Timestamp: "2026-04-01T12:00:00Z",
	}
	if err := overwriteQuiesceState(t, h, &stale); err != nil {
		t.Fatal(err)
	}
	startBefore := h.prodUC.startCalls()
	result := h.runFudge("restore", []string{"--dry-run", "--map", "db=nope"}, nil)
	if result.exitCode == 0 {
		t.Fatalf("dry-run with failing map succeeded: %s", result.stdout)
	}
	var payload struct {
		DryRun bool `json:"dry_run"`
		Plan   *struct {
			Blockers []string `json:"blockers"`
			Warnings []string `json:"warnings"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil {
		t.Fatalf("parse dry-run payload: %v\n%s", err, result.stdout)
	}
	if payload.Plan == nil {
		t.Fatalf("dry-run payload missing plan: %s", result.stdout)
	}
	joined := strings.Join(payload.Plan.Blockers, "; ")
	if !strings.Contains(joined, "stale quiesce state requires cleanup") {
		t.Fatalf("dry-run blockers = %v", payload.Plan.Blockers)
	}
	if h.prodUC.startCalls() != startBefore {
		t.Fatalf("dry-run started services: before=%d after=%d", startBefore, h.prodUC.startCalls())
	}
	if h.prodUC.containerRunning("web") || h.prodUC.containerRunning("files") {
		t.Fatal("dry-run restarted stopped services")
	}
	state, err := loadContractQuiesceState(h, h.store)
	if err != nil || state == nil || state.Phase != s3store.PhaseStopped {
		t.Fatalf("dry-run mutated stale state: %+v err=%v", state, err)
	}
	if lease, _, err := s3store.LoadLease(context.Background(), h.store); err != nil || lease != nil {
		t.Fatalf("dry-run acquired lease: %+v err=%v", lease, err)
	}
}

// Spec: BKP-002, BKP-009
func TestReviewP0BackupAndRestoreCompletionTimestamps(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	backup := h.runFudge("backup", nil, nil)
	if backup.exitCode != 0 {
		t.Fatalf("backup failed: exit=%d stdout=%s stderr=%s", backup.exitCode, backup.stdout, backup.stderr)
	}
	var backupPayload struct {
		Status          string `json:"status"`
		DataCompletedAt string `json:"data_completed_at"`
	}
	if err := json.Unmarshal([]byte(backup.stdout), &backupPayload); err != nil {
		t.Fatalf("parse backup payload: %v\n%s", err, backup.stdout)
	}
	if backupPayload.Status != s3store.RunStatusCommitted || backupPayload.DataCompletedAt == "" {
		t.Fatalf("backup completion payload = %+v", backupPayload)
	}
	if _, err := time.Parse(time.RFC3339Nano, backupPayload.DataCompletedAt); err != nil {
		t.Fatalf("backup data_completed_at %q: %v", backupPayload.DataCompletedAt, err)
	}
}
