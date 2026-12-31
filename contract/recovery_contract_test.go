package contract

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: RST-011, SAF-016
func TestRecoverPreMutationFailureLeavesServicesStopped(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	h.prodUC.setRunning("web", true)
	h.prodUC.setRunning("files", true)
	startBefore := h.prodUC.startCalls()
	failed := h.runFudge("recover", nil, nil, "FAKE_FAIL_RESTORE=1")
	if failed.exitCode == 0 {
		t.Fatalf("recover with staging failure succeeded: %s", failed.stdout)
	}
	var payload struct {
		Success   bool   `json:"success"`
		Lifecycle string `json:"lifecycle"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal([]byte(failed.stdout), &payload); err != nil {
		t.Fatalf("parse recover failure: %v\n%s", err, failed.stdout)
	}
	if payload.Success || payload.Lifecycle != "services_left_stopped" || payload.Error == "" {
		t.Fatalf("recover pre-mutation failure payload = %+v", payload)
	}
	if h.prodUC.startCalls() != startBefore {
		t.Fatalf("recover pre-mutation cleanup started services: before=%d after=%d", startBefore, h.prodUC.startCalls())
	}
	if h.prodUC.containerRunning("web") || h.prodUC.containerRunning("files") {
		t.Fatal("recover pre-mutation failure left services running")
	}
	state, err := loadContractQuiesceState(h, h.store)
	if err != nil || state == nil {
		t.Fatalf("load state: %+v err=%v", state, err)
	}
	if state.Operation != s3store.OperationRecover || state.Phase != s3store.PhaseComplete || state.Lifecycle != "services_left_stopped" {
		t.Fatalf("recover pre-mutation state = %+v", state)
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present after recover failure: %+v", lease)
	}
}

// Spec: RST-003
func TestRestoreAllowUnbackedLeavesTargetUntouched(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	partial := record
	partial.RunID = s3store.NewRunID(time.Now().UTC())
	partial.ExpectedComponents = nil
	partial.Components = nil
	for _, component := range record.Components {
		if component.Name == "cfg" {
			continue
		}
		partial.Components = append(partial.Components, component)
	}
	for _, name := range record.ExpectedComponents {
		if name == "cfg" {
			continue
		}
		partial.ExpectedComponents = append(partial.ExpectedComponents, name)
	}
	if _, err := s3store.SaveRunRecord(context.Background(), h.store, h.privateKey, partial); err != nil {
		t.Fatal(err)
	}
	denied := h.runFudge("restore", []string{"--run", partial.RunID, "--dry-run"}, nil)
	if denied.exitCode == 0 || !strings.Contains(denied.stdout+denied.stderr, "no source snapshot") {
		t.Fatalf("restore without --allow-unbacked accepted missing component: exit=%d stdout=%s stderr=%s", denied.exitCode, denied.stdout, denied.stderr)
	}
	allowed := h.runFudge("restore", []string{"--run", partial.RunID, "--allow-unbacked", "--dry-run"}, nil)
	if allowed.exitCode != 0 {
		t.Fatalf("restore --allow-unbacked dry-run failed: exit=%d stdout=%s stderr=%s", allowed.exitCode, allowed.stdout, allowed.stderr)
	}
	var payload struct {
		Plan *struct {
			UnmatchedTarget []string `json:"unmatched_target"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(allowed.stdout), &payload); err != nil {
		t.Fatalf("parse allow-unbacked plan: %v\n%s", err, allowed.stdout)
	}
	if payload.Plan == nil || len(payload.Plan.UnmatchedTarget) != 1 || payload.Plan.UnmatchedTarget[0] != "cfg" {
		t.Fatalf("allow-unbacked plan = %+v", payload.Plan)
	}
}

// Spec: OPS-018, OPS-023
func TestStatusSurfacesFailedPruneStateAndExitCode(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	if err := h.savePruneState(s3store.PruneState{
		Status: "failed", ExitCode: 7, Error: "forget failed",
	}); err != nil {
		t.Fatal(err)
	}
	result := h.runFudgectl([]string{"status"})
	if result.exitCode != 0 {
		t.Fatalf("status failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Prune    *s3store.PruneState `json:"prune"`
			Warnings []string            `json:"warnings"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &envelope); err != nil {
		t.Fatalf("parse status: %v\n%s", err, result.stdout)
	}
	if !envelope.OK || envelope.Data.Prune == nil || envelope.Data.Prune.Status != "failed" || envelope.Data.Prune.ExitCode != 7 {
		t.Fatalf("status prune payload = %+v", envelope)
	}
	joined := strings.Join(envelope.Data.Warnings, "; ")
	if !strings.Contains(joined, "prune failed") || !strings.Contains(joined, "exit 7") {
		t.Fatalf("status warnings missing prune failure: %q", joined)
	}
}

// Spec: BKP-003
func TestAdhocBackupRelaysRemoteExitCodeTwo(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	result := h.runFudgectl([]string{"backup", "run"}, "FAKE_SYSTEMD_RUN_EXIT_CODE=2")
	if result.exitCode != 2 {
		t.Fatalf("adhoc backup exit code = %d, want 2; stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
}

func TestBackupSurfacesPriorFailedPruneState(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	if err := h.savePruneState(s3store.PruneState{
		Status: "failed", ExitCode: 9, Error: "previous forget failed",
	}); err != nil {
		t.Fatal(err)
	}
	backup := h.runFudge("backup", nil, nil)
	if backup.exitCode != 0 {
		t.Fatalf("backup failed: exit=%d stdout=%s stderr=%s", backup.exitCode, backup.stdout, backup.stderr)
	}
	var payload struct {
		Status  string `json:"status"`
		Warning string `json:"warning"`
	}
	if err := json.Unmarshal([]byte(backup.stdout), &payload); err != nil {
		t.Fatalf("parse backup: %v\n%s", err, backup.stdout)
	}
	if payload.Status != s3store.RunStatusCommitted {
		t.Fatalf("backup status = %q", payload.Status)
	}
	if !strings.Contains(payload.Warning, "previous prune failed") || !strings.Contains(payload.Warning, "exit 9") {
		t.Fatalf("backup warning missing prior prune failure: %q", payload.Warning)
	}
}
