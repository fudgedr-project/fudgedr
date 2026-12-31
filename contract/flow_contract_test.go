package contract

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

func reviewContractTarBytes(t *testing.T, entries [][2]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, entry := range entries {
		if err := writer.WriteHeader(&tar.Header{Name: entry[0], Mode: 0o600, Size: int64(len(entry[1]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(entry[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func rewriteReviewProductionGlobalsTar(t *testing.T, h *testHarness) {
	t.Helper()
	overlayPath := filepath.Join(h.repoDir, "fudge.production.toml")
	overlay, err := os.ReadFile(overlayPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(overlay), `globals = "iac"`, `globals = "tar"`, 1)
	if updated == string(overlay) {
		t.Fatal("globals setting not found in production overlay")
	}
	if err := os.WriteFile(overlayPath, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
	_, canonical, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "production")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.hostDir, "fudge.toml"), []byte(canonical), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeReviewResticWrapper(t *testing.T, h *testHarness, tarPath string) string {
	t.Helper()
	realRestic := filepath.Join(h.stubsDir, "restic")
	script := fmt.Sprintf(`#!/bin/sh
case " $* " in
  *" dump "*" /component.tar "*)
    cat %s
    exit 0 ;;
esac
exec %s "$@"
`, sshx.ShellQuote(tarPath), sshx.ShellQuote(realRestic))
	wrapper := filepath.Join(t.TempDir(), "restic")
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return wrapper
}

func replaceReviewEnv(h *testHarness, name, value string) {
	prefix := name + "="
	for index, entry := range h.baseEnv {
		if strings.HasPrefix(entry, prefix) {
			h.baseEnv[index] = prefix + value
			return
		}
	}
	h.baseEnv = append(h.baseEnv, prefix+value)
}

// Spec: STO-008
func TestReviewBackupFailedRecordScope(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "other", "other-run", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	contended := h.runFudge("backup", nil, nil)
	if contended.exitCode == 0 {
		t.Fatalf("backup succeeded despite lease contention: %s", contended.stdout)
	}
	if len(h.records()) != 0 {
		t.Fatal("lease contention wrote a run record")
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	h2 := newTestHarness(t)
	failed := h2.runFudge("backup", nil, nil, "FAKE_FAIL_DUMP=1")
	if failed.exitCode == 0 {
		t.Fatalf("backup with dump failure succeeded: %s", failed.stdout)
	}
	found := false
	for _, entry := range h2.records() {
		if entry.Record.Status == s3store.RunStatusFailed && entry.Record.Error != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("post-lease backup failure did not write a failed run record: %+v", h2.records())
	}
}

// Spec: SAF-015
func TestReviewRestoreStaleQuiesceFailureRunsDetachedCleanup(t *testing.T) {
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
	h.prodUC.setStartFailCount("web", 1)
	result := h.runFudge("restore", nil, nil)
	if result.exitCode == 0 {
		t.Fatalf("restore succeeded despite stale quiesce start failure: %s", result.stdout)
	}
	var payload struct {
		Success   bool   `json:"success"`
		Lifecycle string `json:"lifecycle"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil {
		t.Fatalf("parse restore payload: %v\n%s", err, result.stdout)
	}
	if payload.Success || payload.Lifecycle != "pre_mutation_cleanup" || payload.Error == "" {
		t.Fatalf("restore stale cleanup payload = %+v", payload)
	}
	if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
		t.Fatal("detached cleanup did not restart services after stale quiesce start failure")
	}
	state, err := loadContractQuiesceState(h, h.store)
	if err != nil || state == nil || state.Phase != s3store.PhaseComplete {
		t.Fatalf("stale cleanup did not persist terminal state: %+v err=%v", state, err)
	}
	if lease, _, err := s3store.LoadLease(context.Background(), h.store); err != nil || lease != nil {
		t.Fatalf("lease still present after stale cleanup: %+v err=%v", lease, err)
	}
}

func TestReviewRestorePeerFailureReportsSafetyCopy(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	writeLiveCanaries(t, h)
	failed := h.runFudge("restore", nil, nil, "FAKE_FAIL_SSH_PEER_RESTORE=1")
	if failed.exitCode == 0 {
		t.Fatalf("restore with failing peer succeeded: %s", failed.stdout)
	}
	var payload struct {
		Success      bool     `json:"success"`
		Lifecycle    string   `json:"lifecycle"`
		Mutated      []string `json:"mutated_components"`
		SafetyCopies []string `json:"safety_copies"`
	}
	if err := json.Unmarshal([]byte(failed.stdout), &payload); err != nil {
		t.Fatalf("parse failed restore: %v\n%s", err, failed.stdout)
	}
	if payload.Success || payload.Lifecycle != "post_mutation_failure" {
		t.Fatalf("peer failure payload = %+v", payload)
	}
	if !containsString(payload.Mutated, "data") {
		t.Fatalf("peer mutation not reported: %+v", payload)
	}
	if len(payload.SafetyCopies) == 0 {
		t.Fatalf("peer failure omitted safety copy: %+v", payload)
	}
	state, err := loadContractQuiesceState(h, h.store)
	if err != nil || state == nil || len(state.SafetyResources) == 0 {
		t.Fatalf("peer failure safety state = %+v err=%v", state, err)
	}
	if len(state.RetainedSafety) == 0 {
		t.Fatalf("peer failure did not record retained safety: %+v", state)
	}
	for _, copy := range payload.SafetyCopies {
		if !containsString(state.RetainedSafety, copy) {
			t.Fatalf("peer failure reported unretained safety copy %q: %+v", copy, state.RetainedSafety)
		}
	}
}

// Spec: DRL-011
func TestReviewDrillNoRunLeaseContentionWritesMarkers(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "other", "other-run", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Release(ctx) }()
	offline := h.runFudgectl([]string{"drill", "offline"})
	if offline.exitCode == 0 {
		t.Fatalf("offline drill succeeded despite lease contention: %s", offline.stdout)
	}
	offlineMarker, _, err := s3store.LoadDrillMarker(ctx, h.store, h.publicKey, "offline")
	if err != nil {
		t.Fatalf("load offline failure marker: %v", err)
	}
	if offlineMarker.Result != s3store.DrillResultFailure || offlineMarker.RunID != record.RunID || offlineMarker.Error == "" {
		t.Fatalf("offline marker = %+v", offlineMarker)
	}
	live := h.runFudgectl([]string{"drill", "live", "--yes"})
	if live.exitCode == 0 {
		t.Fatalf("live drill succeeded despite lease contention: %s", live.stdout)
	}
	liveMarker, _, err := s3store.LoadDrillMarker(ctx, h.store, h.publicKey, "live")
	if err != nil {
		t.Fatalf("load live failure marker: %v", err)
	}
	if liveMarker.Result != s3store.DrillResultFailure || liveMarker.RunID != record.RunID || liveMarker.Error == "" {
		t.Fatalf("live marker = %+v", liveMarker)
	}
}

// Spec: BKP-002, BKP-003
func TestReviewAdhocBackupStreamsAndRelaysExitCode(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	result := h.runFudgectl([]string{"backup", "run"})
	if result.exitCode != 0 {
		t.Fatalf("adhoc backup failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil || !payload.OK || payload.Data.Status != s3store.RunStatusCommitted {
		t.Fatalf("adhoc backup payload = %s err=%v", result.stdout, err)
	}
	failed := h.runFudgectl([]string{"backup", "run"}, "FAKE_FAIL_RESTIC_CHECK=1")
	if failed.exitCode == 0 {
		t.Fatalf("adhoc backup with validation failure succeeded: %s", failed.stdout)
	}
}

// Spec: BKP-008
func TestReviewBackupTarValidationRejectsDuplicateGlobalsWithoutDumpParse(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	rewriteReviewProductionGlobalsTar(t, h)
	tarPath := filepath.Join(h.dir, "duplicate-globals.tar")
	tarData := reviewContractTarBytes(t, [][2]string{
		{"globals.sql", "one"}, {"globals.sql", "two"}, {"db.dump", "PAYLOAD"},
	})
	if err := os.WriteFile(tarPath, tarData, 0o600); err != nil {
		t.Fatal(err)
	}
	replaceReviewEnv(h, "FUDGE_RESTIC_BIN", writeReviewResticWrapper(t, h, tarPath))
	result := h.runFudge("backup", nil, nil)
	if result.exitCode == 0 {
		t.Fatalf("backup accepted duplicate globals.sql with dump_parse=false: %s", result.stdout)
	}
	combined := result.stdout + result.stderr
	if !strings.Contains(combined, "duplicate") {
		t.Fatalf("duplicate globals error not surfaced: %s", combined)
	}
	foundFailed := false
	for _, entry := range h.records() {
		if entry.Record.Status == s3store.RunStatusFailed && strings.Contains(entry.Record.Error, "duplicate") {
			foundFailed = true
		}
	}
	if !foundFailed {
		t.Fatalf("failed run record missing tar validation error: %+v", h.records())
	}
}
