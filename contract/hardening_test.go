package contract

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: COORD-003, COORD-004, COORD-005, COORD-006, COORD-012, SAF-003, SAF-013
func TestDirectPeerOperationsRequireLeaseFencing(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	missing := h.runFudge("backup-peer", []string{"--run-id", record.RunID, "--machine", "host-a", "--protocol-version", "1"}, nil)
	if missing.exitCode == 0 || !strings.Contains(missing.stdout+missing.stderr, "lease") {
		t.Fatalf("backup-peer without lease flags: exit=%d stdout=%s stderr=%s", missing.exitCode, missing.stdout, missing.stderr)
	}
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "coord", "coord-run", "restore", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	info, etag, err := s3store.LoadLease(ctx, h.store)
	if err != nil || info == nil {
		t.Fatalf("load lease: %+v %v", info, err)
	}
	base := restore.PeerComponentRequest{
		ProtocolVersion: buildinfo.ProtocolVersion,
		RunID:           "op-run", OperationID: "op-run", Profile: "restore", Component: "data", ReadOnly: true,
		Driver: config.DriverConfig{Type: "volume", Host: "host-b", Service: "files", Volume: "data"},
		Source: s3store.ComponentRecord{Name: "data", Host: "host-b", Type: "volume", SnapshotID: "00000001"},
		Outcome: &drivers.PreflightOutcome{
			Component: "data", Host: "host-b", Type: "volume", SnapshotID: "00000001",
			ContainerID: "files-b", Mountpoint: h.prodVol, VolumeName: "data",
		},
		LeaseOwner: info.Owner, LeaseRunID: info.RunID, LeaseExpiresAt: info.ExpiresAt,
		Deadline: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	peerEnv := []string{"FAKE_MACHINE_NAME=host-b", "FUDGE_UNCLOUD_SOCKET=" + h.prodPeerUC.socketPath}
	stale := base
	stale.LeaseETag = "stale-etag"
	payload, _ := json.Marshal(stale)
	staleResult := h.runFudge("restore-peer", nil, payload, peerEnv...)
	if staleResult.exitCode == 0 || !strings.Contains(staleResult.stdout+staleResult.stderr, "lease") {
		t.Fatalf("restore-peer stale ETag: exit=%d stdout=%s stderr=%s", staleResult.exitCode, staleResult.stdout, staleResult.stderr)
	}
	expired := base
	expired.LeaseETag = etag
	expired.Deadline = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	payload, _ = json.Marshal(expired)
	expiredResult := h.runFudge("restore-peer", nil, payload, peerEnv...)
	if expiredResult.exitCode == 0 || !strings.Contains(expiredResult.stdout+expiredResult.stderr, "deadline") {
		t.Fatalf("restore-peer expired deadline: exit=%d stdout=%s stderr=%s", expiredResult.exitCode, expiredResult.stdout, expiredResult.stderr)
	}
	nonReadOnly := base
	nonReadOnly.LeaseETag = etag
	nonReadOnly.ReadOnly = false
	payload, _ = json.Marshal(nonReadOnly)
	readOnlyResult := h.runFudge("restore-peer", nil, payload, peerEnv...)
	if readOnlyResult.exitCode == 0 || !strings.Contains(readOnlyResult.stdout+readOnlyResult.stderr, "read-only") {
		t.Fatalf("restore-peer without read-only mode: exit=%d stdout=%s stderr=%s", readOnlyResult.exitCode, readOnlyResult.stdout, readOnlyResult.stderr)
	}
}

func TestPeerRestoreFailurePersistsWriteAheadSafetyState(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	writeLiveCanaries(t, h)
	failed := h.runFudge("restore", nil, nil, "FAKE_FAIL_SSH_PEER_RESTORE=1")
	if failed.exitCode == 0 {
		t.Fatalf("restore with failing peer succeeded: %s", failed.stdout)
	}
	state, err := loadContractQuiesceState(h, h.store)
	if err != nil || state == nil {
		t.Fatalf("load state: %v %+v", err, state)
	}
	if !state.Mutated || !containsString(state.MutatedComponents, "data") {
		t.Fatalf("peer mutation not recorded fail-closed: %+v", state)
	}
	if len(state.SafetyResources) == 0 {
		t.Fatalf("safety resource not persisted before peer dispatch: %+v", state)
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present: %+v", lease)
	}
}

// Spec: DRL-008, DRL-013
func TestLiveDrillHostRequiresStrictSource(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	missing := h.runStagingFudge("live-drill", []string{
		"--production-context", "prod-ctx", "--live-context", "staging-ctx",
	}, nil)
	if missing.exitCode == 0 || !strings.Contains(missing.stdout+missing.stderr, "source") {
		t.Fatalf("live-drill without source flags: exit=%d stdout=%s stderr=%s", missing.exitCode, missing.stdout, missing.stderr)
	}
	same := h.runStagingFudge("live-drill", []string{
		"--source-project", "ct", "--source-env", "staging",
		"--production-context", "prod-ctx", "--live-context", "staging-ctx",
	}, nil)
	if same.exitCode == 0 || !strings.Contains(same.stdout+same.stderr, "source env") {
		t.Fatalf("live-drill with target env as source: exit=%d stdout=%s stderr=%s", same.exitCode, same.stdout, same.stderr)
	}
}

// Spec: DRL-011
func TestLiveDrillStalePendingRejectedAndRetained(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	now := time.Now().UTC()
	pending := s3store.PendingDrillResult{
		Schema: 1, AttemptID: "old-attempt", RequestedRunID: record.RunID, LiveContext: "staging-ctx",
		Timestamp: now.Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
		Result: s3store.RestorePayload{Success: true, SourceRunID: record.RunID, Profile: "restore", Verification: s3store.Verification{OK: true}},
	}
	liveStore, err := s3store.NewLiveControlStore(context.Background(), h.s3.URL(), "test-bucket", "ct", "production", "staging",
		s3store.Credentials{AccessKey: "fake", SecretKey: "fake-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(context.Background(), h.store, "ct", "production", "old-owner", "old-run", "live_drill", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := s3store.SavePendingDrillResult(context.Background(), liveStore, pending, lease); err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	result := h.runFudgectl([]string{"drill", "live", "--run", record.RunID, "--yes"}, "FAKE_FAIL_SSH_LIVE_DRILL=1")
	if result.exitCode == 0 {
		t.Fatalf("live drill with failing ssh succeeded: %s", result.stdout)
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), h.store, h.publicKey, "live")
	if err != nil {
		t.Fatalf("load live marker: %v", err)
	}
	if marker.Result != s3store.DrillResultFailure || !strings.Contains(marker.Error, "stale pending") {
		t.Fatalf("live marker = %+v", marker)
	}
	stored, err := s3store.LoadPendingDrillResult(context.Background(), liveStore)
	if err != nil || stored == nil || stored.AttemptID != "old-attempt" {
		t.Fatalf("stale pending result was not retained: %+v err=%v", stored, err)
	}
}

// Spec: STO-014, STO-021, TST-013
func TestSecretRedactionCanaryInFailures(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	canary := "canary-secret-9f3a7b+/="
	encoded := url.QueryEscape(canary)
	if encoded == canary {
		t.Fatalf("canary %q must contain URL-encodable characters", canary)
	}
	backup := h.runFudge("backup", nil, nil, "FAKE_FAIL_DUMP=1", "FAKE_LEAK_SECRET="+canary)
	if backup.exitCode == 0 {
		t.Fatalf("backup with dump failure succeeded: %s", backup.stdout)
	}
	assertNoCanary(t, h, canary, backup)
	h.mustBackup()
	restore := h.runFudge("restore", nil, nil, "FAKE_FAIL_SSH_PEER_RESTORE=1", "FAKE_LEAK_SECRET="+canary)
	if restore.exitCode == 0 {
		t.Fatalf("restore with peer failure succeeded: %s", restore.stdout)
	}
	assertNoCanary(t, h, canary, restore)
	if _, err := os.Stat(filepath.Join(h.stateDir, "ssh.log")); err != nil {
		t.Fatalf("ssh log not exercised: %v", err)
	}
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, h.store, "ct", "production", canary, encoded, "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	doctor := h.runFudgectl([]string{"doctor"}, "FAKE_LEAK_SECRET="+canary, "FUDGE_SSH_BIN=/usr/bin/true")
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(doctor.stdout+doctor.stderr, "[REDACTED]") && !strings.Contains(doctor.stdout, "REDACTED") {
		t.Fatalf("doctor output did not exercise redaction: exit=%d stdout=%s stderr=%s", doctor.exitCode, doctor.stdout, doctor.stderr)
	}
	assertNoCanary(t, h, canary, doctor)
}

func canaryVariants(canary string) []string {
	variants := []string{canary}
	for _, variant := range []string{url.QueryEscape(canary), url.PathEscape(canary)} {
		if variant != canary && !containsString(variants, variant) {
			variants = append(variants, variant)
		}
	}
	return variants
}

func assertNoCanary(t *testing.T, h *testHarness, canary string, result runResult) {
	t.Helper()
	variants := canaryVariants(canary)
	for _, variant := range variants {
		if strings.Contains(result.stdout, variant) || strings.Contains(result.stderr, variant) {
			t.Fatalf("canary %q leaked into CLI output: stdout=%s stderr=%s", variant, result.stdout, result.stderr)
		}
	}
	for _, name := range []string{"ssh.log", "docker.log", "restic.log"} {
		data, err := os.ReadFile(filepath.Join(h.stateDir, name))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, variant := range variants {
			if strings.Contains(string(data), variant) {
				t.Fatalf("canary %q leaked into %s: %s", variant, name, data)
			}
		}
	}
	h.s3.mu.Lock()
	defer h.s3.mu.Unlock()
	for key, object := range h.s3.objects {
		for _, variant := range variants {
			if strings.Contains(string(object.data), variant) {
				t.Fatalf("canary %q leaked into S3 object %s: %s", variant, key, object.data)
			}
		}
	}
}

// Spec: PROV-002
func TestSudoOnlyHostBackup(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup("FAKE_SSH_SUDO_ONLY=host-a")
	if record.Status != s3store.RunStatusCommitted {
		t.Fatalf("backup status = %s", record.Status)
	}
}

func TestRestoreStaleStateFailClosedLifecycle(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	state, _, err := loadContractQuiesceStateWithETag(h, h.store)
	if err != nil || state == nil {
		t.Fatalf("load existing state: %v %+v", err, state)
	}
	state.RunID = "stale-run"
	state.Operation = "restore"
	state.OperationID = "stale-op"
	state.Phase = s3store.PhaseFailed
	state.Mutated = true
	state.MutatedComponents = []string{"db"}
	state.Lifecycle = "post_mutation_failure"
	state.SafetyResources = []string{"/data.fudge-safety-stale"}
	state.Error = "prior failure"
	if err := saveContractQuiesceState(t, h, h.store, state); err != nil {
		t.Fatalf("save quiesce state: %v", err)
	}
	failed := h.runFudge("restore", nil, nil)
	if failed.exitCode == 0 {
		t.Fatalf("restore with stale mutated state succeeded: %s", failed.stdout)
	}
	var payload struct {
		Success   bool   `json:"success"`
		Lifecycle string `json:"lifecycle"`
	}
	if err := json.Unmarshal([]byte(failed.stdout), &payload); err != nil {
		t.Fatalf("parse restore: %v\n%s", err, failed.stdout)
	}
	if payload.Success || payload.Lifecycle != "stale_state_fail_closed" {
		t.Fatalf("restore payload = %+v", payload)
	}
	loaded, err := loadContractQuiesceState(h, h.store)
	if err != nil || loaded == nil {
		t.Fatalf("load state: %v %+v", err, loaded)
	}
	if loaded.Lifecycle != "post_mutation_failure" || !loaded.Mutated || !containsString(loaded.MutatedComponents, "db") {
		t.Fatalf("stale state overwritten: %+v", loaded)
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present: %+v", lease)
	}
}

// Spec: BKP-014, STO-023
func TestPruneWithoutCommittedRunsPersistsFailureState(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	result := h.runFudge("prune", nil, nil)
	if result.exitCode == 0 {
		t.Fatalf("prune without committed runs succeeded: %s", result.stdout)
	}
	state, err := s3store.LoadPruneStateSigned(context.Background(), h.store, h.publicKey)
	if err != nil || state == nil || state.Status != "failed" || state.Error == "" {
		t.Fatalf("prune state = %+v err=%v", state, err)
	}
}

func TestCorruptedSnapshotCleansTempDatabase(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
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
	for index := range state.Snapshots {
		if s3store.ComponentFromTags(state.Snapshots[index].Tags) == "db" {
			state.Snapshots[index].Content = "VEFNUEVSRUQ="
		}
	}
	encoded, _ := json.Marshal(state)
	if err := os.WriteFile(statePath, encoded, 0o644); err != nil {
		t.Fatal(err)
	}
	failed := h.runFudge("restore", nil, nil)
	if failed.exitCode == 0 {
		t.Fatalf("corrupt restore succeeded: %s", failed.stdout)
	}
	logged, err := os.ReadFile(filepath.Join(h.stateDir, "docker.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "DROP DATABASE IF EXISTS") {
		t.Fatalf("temp database was not dropped on pre-mutation failure: %s", logged)
	}
	assertNoDatabaseSwapSQL(t, h)
}

func TestS3ListPagination(t *testing.T) {
	t.Parallel()
	fake := newFakeS3()
	defer fake.close()
	ctx := context.Background()
	store, err := s3store.NewStore(ctx, fake.URL(), "test-bucket", "ct/production",
		s3store.Credentials{AccessKey: "fake", SecretKey: "fake-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"runs/a.json", "runs/b.json", "runs/c.json", "runs/d.json", "runs/e.json"}
	for _, key := range want {
		if _, err := store.Put(ctx, key, []byte("{}"), "application/json"); err != nil {
			t.Fatalf("put %s: %v", key, err)
		}
	}
	if _, err := store.Put(ctx, "drills/offline/latest.json", []byte("{}"), "application/json"); err != nil {
		t.Fatalf("put unrelated key: %v", err)
	}
	fake.setMaxKeys(2)
	listed, err := store.List(ctx, "runs/")
	if err != nil {
		t.Fatalf("list across pages: %v", err)
	}
	if len(listed) != len(want) {
		t.Fatalf("listed %d keys across pages = %v, want %d", len(listed), listed, len(want))
	}
	for _, key := range want {
		if !containsString(listed, key) {
			t.Fatalf("paginated list missing %s: %v", key, listed)
		}
	}
}

// Spec: BKP-016
func TestBackupPruneNeverAppliesS3Lifecycle(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	prune := h.runFudge("prune", nil, nil)
	if prune.exitCode != 0 {
		t.Fatalf("prune failed: exit=%d stdout=%s stderr=%s", prune.exitCode, prune.stdout, prune.stderr)
	}
	h.s3.mu.Lock()
	calls := h.s3.lifecycleCalls
	h.s3.mu.Unlock()
	if calls != 0 {
		t.Fatalf("S3 lifecycle requests observed: %d", calls)
	}
}

// Spec: CFG-003
func TestConfigValidationContract(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	base, err := os.ReadFile(filepath.Join(h.repoDir, "fudge.toml"))
	if err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(h.dir, "bad-fudge.toml")
	if err := os.WriteFile(badPath, append(append([]byte{}, base...), []byte("\n[bogus]\nkey = 1\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	result := h.exec([]string{fudgectlBinary, "--config", badPath, "--env", "production", "--json", "backup", "list"}, nil)
	if result.exitCode == 0 || !strings.Contains(strings.ToLower(result.stdout+result.stderr), "config") {
		t.Fatalf("invalid config accepted: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
}

// Spec: COORD-009
func TestNoFirewallPolicyMutation(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	joined := ""
	for _, name := range []string{"ssh.log", "docker.log", "restic.log"} {
		data, err := os.ReadFile(filepath.Join(h.stateDir, name))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		joined += strings.ToLower(string(data)) + "\n"
	}
	for _, forbidden := range []string{"iptables", "ip6tables", "ufw ", "nft ", "firewall-cmd", "nftables"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("firewall policy command observed (%q) in operation logs", forbidden)
		}
	}
}

// Spec: DRL-011
func TestOfflineDrillSigningKeyFailurePingsWithoutMarker(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	envPath := filepath.Join(h.repoDir, "env.production.sh")
	envBytes, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{}
	for _, line := range strings.Split(string(envBytes), "\n") {
		if strings.HasPrefix(line, "FUDGE_SIGNING_PRIVATE_KEY=") {
			continue
		}
		lines = append(lines, line)
	}
	if err := os.WriteFile(envPath, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	paths := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	result := h.runFudgectl([]string{"drill", "offline"}, "HEALTHCHECKS_PING_URL_OFFLINE_DRILL="+server.URL)
	if result.exitCode == 0 {
		t.Fatalf("offline drill without signing key succeeded: %s", result.stdout)
	}
	mu.Lock()
	joined := strings.Join(paths, ",")
	mu.Unlock()
	if !strings.Contains(joined, "/start") || !strings.Contains(joined, "/fail") || strings.Contains(joined, "/success") {
		t.Fatalf("unexpected pings for missing signing key: %v", paths)
	}
	if _, _, err := s3store.LoadDrillMarker(context.Background(), h.store, h.publicKey, "offline"); !errors.Is(err, s3store.ErrNotFound) {
		t.Fatalf("marker written without signing key or unexpected error: %v", err)
	}
}

// Spec: DRV-009, DRV-010, DRV-014
func TestPostgresGlobalsTarBackupAndRestore(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	overlayPath := filepath.Join(h.repoDir, "fudge.production.toml")
	overlay, err := os.ReadFile(overlayPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(overlay), `globals = "iac"`, `globals = "tar"`, 1)
	if updated == string(overlay) {
		t.Fatal("globals setting not found in overlay")
	}
	if err := os.WriteFile(overlayPath, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
	_, canonical, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("load tar config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.hostDir, "fudge.toml"), []byte(canonical), 0o600); err != nil {
		t.Fatal(err)
	}
	record := h.mustBackup()
	foundTar := false
	for _, component := range record.Components {
		if component.Name == "db" && component.GlobalsPolicy == "tar" {
			foundTar = true
		}
	}
	if !foundTar {
		t.Fatalf("db component did not record tar globals policy: %+v", record.Components)
	}
	assertRestoreSucceeds(t, h, record.RunID)
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
