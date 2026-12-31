package contract

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: DRV-016, DRV-017, DRV-018, DRV-019, RST-008, RST-009, RST-010, SAF-017, TST-002, TST-008, TST-015
func TestPostSwapCheckFailureRetainsSafetyAndDoesNotStart(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	writeLiveCanaries(t, h)
	failed := h.runFudge("restore", nil, nil, "FAKE_FAIL_POST_SWAP_VERIFY=1")
	if failed.exitCode == 0 {
		t.Fatalf("restore with failing post-swap check succeeded: %s", failed.stdout)
	}
	var payload struct {
		Success      bool     `json:"success"`
		Lifecycle    string   `json:"lifecycle"`
		Error        string   `json:"error"`
		Mutated      []string `json:"mutated_components"`
		SafetyCopies []string `json:"safety_copies"`
	}
	if err := json.Unmarshal([]byte(failed.stdout), &payload); err != nil {
		t.Fatalf("parse failed restore: %v\nstdout=%s\nstderr=%s", err, failed.stdout, failed.stderr)
	}
	if payload.Success || payload.Lifecycle != "post_mutation_failure" {
		t.Fatalf("payload = %+v", payload)
	}
	if len(payload.SafetyCopies) == 0 || !strings.Contains(payload.Error, "retained") {
		t.Fatalf("safety copy not retained/reported: %+v", payload)
	}
	if len(payload.Mutated) == 0 || payload.Mutated[0] != "db" {
		t.Fatalf("mutated components = %v", payload.Mutated)
	}
	if h.prodUC.containerRunning("web") || h.prodUC.containerRunning("files") {
		t.Fatal("services started after post-mutation failure")
	}
	if data, err := os.ReadFile(filepath.Join(h.prodVol, "live.txt")); err != nil || string(data) != "live-mutated" {
		t.Fatalf("live volume target destroyed on failed restore: %v", err)
	}
	assertRetainedPostMutationSafety(t, h, payload.SafetyCopies)
}

func assertRetainedPostMutationSafety(t *testing.T, h *testHarness, reported []string) {
	t.Helper()
	state, err := loadContractQuiesceState(h, h.store)
	if err != nil || state == nil {
		t.Fatalf("load state: %v %+v", err, state)
	}
	if state.Phase != s3store.PhaseFailed || !state.Mutated || state.Lifecycle != "post_mutation_failure" {
		t.Fatalf("state = %+v", state)
	}
	if len(state.SafetyResources) == 0 || len(state.RetainedSafety) == 0 {
		t.Fatalf("state missing safety resources/retained safety: %+v", state)
	}
	for _, copy := range reported {
		if !containsString(state.RetainedSafety, copy) {
			t.Fatalf("reported safety copy %q is not retained: %+v", copy, state.RetainedSafety)
		}
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present after failed restore: %+v", lease)
	}
}

// Spec: CLI-006, OPS-023
func TestCLIStatusTextAndMetaArgs(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	status := h.exec([]string{fudgectlBinary, "--config", filepath.Join(h.repoDir, "fudge.toml"), "--env", "production", "status"}, nil)
	if status.exitCode != 0 {
		t.Fatalf("status text failed: exit=%d stdout=%s stderr=%s", status.exitCode, status.stdout, status.stderr)
	}
	for _, want := range []string{"latest committed run:", "offline drill:", "live drill:", "pending drill:", "lease:", "quiesce state:"} {
		if !strings.Contains(status.stdout, want) {
			t.Fatalf("status text missing %q:\n%s", want, status.stdout)
		}
	}
	valueArg := h.exec([]string{fudgectlBinary, "--config", filepath.Join(h.repoDir, "fudge.toml"), "--env", "production", "--json", "restore", "--run", "version", "--dry-run"}, nil)
	if valueArg.exitCode == 0 {
		t.Fatalf("restore --run version unexpectedly succeeded: %s", valueArg.stdout)
	}
	if strings.Contains(valueArg.stdout, "fudgectl "+buildinfo.Version) || strings.Contains(valueArg.stdout, "version") && !strings.Contains(valueArg.stdout, "fudge/v1") {
		t.Fatalf("value argument triggered version output: %s", valueArg.stdout)
	}
}

// Spec: CLI-004
func TestPruneDryRunWithoutSigningKey(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	envBytes, err := os.ReadFile(filepath.Join(h.hostDir, "fudge.env"))
	if err != nil {
		t.Fatal(err)
	}
	filtered := []string{}
	for _, line := range strings.Split(string(envBytes), "\n") {
		if strings.HasPrefix(line, "FUDGE_SIGNING_PRIVATE_KEY=") {
			continue
		}
		filtered = append(filtered, line)
	}
	envPath := filepath.Join(h.dir, "fudge-no-key.env")
	if err := os.WriteFile(envPath, []byte(strings.Join(filtered, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	result := h.exec([]string{
		fudgeBinary, "--config", filepath.Join(h.hostDir, "fudge.toml"),
		"--env", "production", "--env-file", envPath, "--json", "prune", "--dry-run",
	}, nil)
	if result.exitCode != 0 {
		t.Fatalf("prune dry-run without signing key failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	var payload struct {
		DryRun bool `json:"dry_run"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil || !payload.DryRun {
		t.Fatalf("prune dry-run payload = %s err=%v", result.stdout, err)
	}
}

// Spec: BKP-010
func TestDumpMidStreamFailureRemovesPartialSnapshot(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	result := h.runFudge("backup", nil, nil, "FAKE_FAIL_DUMP_MID=1")
	if result.exitCode == 0 {
		t.Fatalf("backup with mid-stream dump failure succeeded: %s", result.stdout)
	}
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil || payload.Status != s3store.RunStatusFailed {
		t.Fatalf("failed backup payload = %s err=%v", result.stdout, err)
	}
	data, err := os.ReadFile(filepath.Join(h.stateDir, "restic_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		Snapshots []struct {
			ID   string   `json:"id"`
			Tags []string `json:"tags"`
		} `json:"snapshots"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	for _, snapshot := range state.Snapshots {
		if s3store.ComponentFromTags(snapshot.Tags) == "db" {
			t.Fatalf("partial db snapshot %s not removed after mid-stream failure", snapshot.ID)
		}
	}
}

func TestCorruptedSnapshotFailsBeforeSwap(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	writeLiveCanaries(t, h)
	statePath := filepath.Join(h.stateDir, "restic_state.json")
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		RepoExists bool `json:"repo_exists"`
		Snapshots  []struct {
			ID      string   `json:"id"`
			Tags    []string `json:"tags"`
			Content string   `json:"content"`
			Size    int      `json:"size"`
			Kind    string   `json:"kind"`
			Paths   []string `json:"paths"`
		} `json:"snapshots"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	tampered := false
	for index := range state.Snapshots {
		if s3store.ComponentFromTags(state.Snapshots[index].Tags) == "db" {
			state.Snapshots[index].Content = "VEFNUEVSRUQ="
			tampered = true
		}
	}
	if !tampered {
		t.Fatal("no db snapshot to corrupt")
	}
	encoded, _ := json.Marshal(state)
	if err := os.WriteFile(statePath, encoded, 0o644); err != nil {
		t.Fatal(err)
	}
	failed := h.runFudge("restore", nil, nil)
	if failed.exitCode == 0 {
		t.Fatalf("restore with corrupted snapshot succeeded: %s", failed.stdout)
	}
	var payload struct {
		Success   bool   `json:"success"`
		Lifecycle string `json:"lifecycle"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal([]byte(failed.stdout), &payload); err != nil {
		t.Fatalf("parse failed restore: %v\n%s", err, failed.stdout)
	}
	if payload.Success || payload.Lifecycle != "pre_mutation_cleanup" || !strings.Contains(payload.Error, "hash mismatch") {
		t.Fatalf("corrupt snapshot payload = %+v", payload)
	}
	if data, err := os.ReadFile(filepath.Join(h.prodVol, "live.txt")); err != nil || string(data) != "live-mutated" {
		t.Fatalf("live volume target changed on corrupt snapshot: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(h.prodPath, "live.txt")); err != nil || string(data) != "live-mutated" {
		t.Fatalf("live path target changed on corrupt snapshot: %v", err)
	}
	if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
		t.Fatal("services not restarted after corrupt snapshot failure")
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present: %+v", lease)
	}
	assertNoDatabaseSwapSQL(t, h)
}

func assertNoDatabaseSwapSQL(t *testing.T, h *testHarness) {
	t.Helper()
	logged, err := os.ReadFile(filepath.Join(h.stateDir, "docker.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"ALTER DATABASE", "RENAME TABLE"} {
		if strings.Contains(string(logged), forbidden) {
			t.Fatalf("pre-mutation failure executed swap SQL %q: %s", forbidden, logged)
		}
	}
}

// Spec: OPS-007, SAF-007, SAF-008, SAF-014, STO-019
func TestBackupPingsFailOnLeaseContention(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	var mu sync.Mutex
	paths := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	lease, err := s3store.AcquireLease(context.Background(), h.store, "ct", "production", "other", "other-run", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(context.Background())
	result := h.runFudge("backup", nil, nil, "HEALTHCHECKS_PING_URL_BACKUP="+server.URL)
	if result.exitCode == 0 {
		t.Fatalf("backup succeeded despite lease contention: %s", result.stdout)
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(paths, ",")
	if !strings.Contains(joined, "/start") || !strings.Contains(joined, "/fail") {
		t.Fatalf("expected /start and /fail pings on lease contention, got %v", paths)
	}
	if strings.Contains(joined, "/success") {
		t.Fatalf("unexpected success ping on lease contention: %v", paths)
	}
}

// Spec: CLI-011, DRL-007, DRL-008
func TestLiveDrillHostRejectsForgedContextOnProduction(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	result := h.runFudge("live-drill", []string{
		"--source-project", "ct", "--source-env", "production",
		"--production-context", "staging-ctx", "--live-context", "prod-ctx",
	}, nil)
	if result.exitCode == 0 {
		t.Fatalf("forged live-drill on production succeeded: %s", result.stdout)
	}
	if !strings.Contains(result.stderr, "live_target") {
		t.Fatalf("expected live_target guard error, got stderr=%s stdout=%s", result.stderr, result.stdout)
	}
	if !h.prodUC.containerRunning("web") {
		t.Fatal("live drill guard stopped services before rejecting")
	}
}

// Spec: OPS-006, OPS-007
func TestOfflineDrillOperatorPingsFailAndWritesFailureMarkerOnLeaseContention(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	var mu sync.Mutex
	paths := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	lease, err := s3store.AcquireLease(context.Background(), h.store, "ct", "production", "other", "other-run", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(context.Background())
	result := h.runFudgectl([]string{"drill", "offline", "--run", record.RunID}, "HEALTHCHECKS_PING_URL_OFFLINE_DRILL="+server.URL)
	if result.exitCode == 0 {
		t.Fatalf("offline drill succeeded despite lease contention: %s", result.stdout)
	}
	mu.Lock()
	joined := strings.Join(paths, ",")
	mu.Unlock()
	if !strings.Contains(joined, "/start") || !strings.Contains(joined, "/fail") {
		t.Fatalf("expected /start and /fail pings on lease contention, got %v", paths)
	}
	if strings.Contains(joined, "/success") {
		t.Fatalf("unexpected success ping on lease contention: %v", paths)
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), h.store, h.publicKey, "offline")
	if err != nil {
		t.Fatalf("load failure marker: %v", err)
	}
	if marker.Result != s3store.DrillResultFailure || marker.Error == "" {
		t.Fatalf("marker = %+v", marker)
	}
}
