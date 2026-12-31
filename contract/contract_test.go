package contract

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3gw"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: STO-001, STO-003, STO-016, STO-020, STO-022
func TestGatewayCredentialScoping(t *testing.T) {
	t.Parallel()
	h := newFakeS3Harness(t)
	listDisabled := false
	listEnabled := true
	gateway, err := s3gw.New(context.Background(), s3gw.Config{
		ListenAddr:       "127.0.0.1:0",
		AdminListenAddr:  "127.0.0.1:0",
		AdminToken:       "admin-token",
		UpstreamEndpoint: h.s3.URL(), UpstreamBucket: "test-bucket",
		UpstreamAccessKey: "fake", UpstreamSecretKey: "fake-secret", UpstreamRegion: "us-east-1",
		Prefix: "ct/production", LogicalBucket: "logical",
		Credentials: map[string]s3gw.Credential{
			"write":  {Secret: "write-secret", Rules: []s3gw.Rule{{Prefix: "", Read: true, Write: true}}},
			"read":   {Secret: "read-secret", Rules: []s3gw.Rule{{Prefix: "", Read: true}}},
			"scoped": {Secret: "scoped-secret", Rules: []s3gw.Rule{{Prefix: "runs/", Read: true, Write: true}}},
			"nolist": {Secret: "nolist-secret", Rules: []s3gw.Rule{{Prefix: "", Read: true, List: &listDisabled}}},
			"list":   {Secret: "list-secret", Rules: []s3gw.Rule{{Prefix: "", Read: true, List: &listEnabled}}},
			"lease": {Secret: "lease-secret", Rules: []s3gw.Rule{
				{Prefix: "restic/", Read: true},
				{Prefix: "locks/lease.json", Exact: true, Read: true},
				{Prefix: "locks/lease.json", Exact: true, List: &listEnabled},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s3Server := httptest.NewServer(gateway.S3Handler())
	defer s3Server.Close()
	adminServer := httptest.NewServer(gateway.AdminHandler())
	defer adminServer.Close()
	newStore := func(access, secret string) *s3store.Store {
		store, err := s3store.NewStore(context.Background(), s3Server.URL, "logical", "",
			s3store.Credentials{AccessKey: access, SecretKey: secret, Region: "us-east-1"})
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	ctx := context.Background()
	writeStore := newStore("write", "write-secret")
	readStore := newStore("read", "read-secret")
	scopedStore := newStore("scoped", "scoped-secret")
	if _, err := writeStore.Put(ctx, "runs/a.json", []byte("{}"), "application/json"); err != nil {
		t.Fatalf("write put: %v", err)
	}
	if data, _, err := readStore.Get(ctx, "runs/a.json"); err != nil || string(data) != "{}" {
		t.Fatalf("read get = %q err=%v", data, err)
	}
	if _, err := readStore.Put(ctx, "runs/b.json", []byte("{}"), "application/json"); err == nil {
		t.Fatal("read-only credential wrote object")
	}
	if _, err := scopedStore.Put(ctx, "runs/ok.json", []byte("{}"), "application/json"); err != nil {
		t.Fatalf("scoped put allowed prefix: %v", err)
	}
	if _, err := scopedStore.Put(ctx, "locks/lease.json", []byte("{}"), "application/json"); err == nil {
		t.Fatal("scoped credential wrote outside prefix")
	}
	if _, _, err := scopedStore.Get(ctx, "runs/ok.json"); err != nil {
		t.Fatalf("scoped read allowed prefix: %v", err)
	}
	if _, _, err := scopedStore.Get(ctx, "runs/a.json"); err != nil {
		t.Fatalf("scoped read other key in prefix: %v", err)
	}
	nolistStore := newStore("nolist", "nolist-secret")
	if _, _, err := nolistStore.Get(ctx, "runs/missing.json"); !errors.Is(err, s3store.ErrForbidden) {
		t.Fatalf("missing key without list permission = %v, want forbidden", err)
	}
	listStore := newStore("list", "list-secret")
	if _, _, err := listStore.Get(ctx, "runs/missing.json"); !errors.Is(err, s3store.ErrNotFound) {
		t.Fatalf("missing key with list permission = %v, want not found", err)
	}
	leaseStore := newStore("lease", "lease-secret")
	if _, _, err := leaseStore.Get(ctx, "locks/lease.json"); !errors.Is(err, s3store.ErrNotFound) {
		t.Fatalf("missing exact lease with list permission = %v, want not found", err)
	}
	// Unknown access key is rejected.
	badStore := newStore("forged", "write-secret")
	if _, err := badStore.Put(ctx, "runs/bad.json", []byte("{}"), "application/json"); err == nil {
		t.Fatal("forged access key accepted")
	}
	// Upstream object outside test prefix must survive admin cleanup.
	h.s3.objectPut("other-project/production/runs/keep.json", []byte("keep"))
	req, _ := http.NewRequest(http.MethodPost, adminServer.URL+"/cleanup", nil)
	req.Header.Set("X-Admin-Token", "admin-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cleanup status = %d", resp.StatusCode)
	}
	if _, ok := h.s3.objectGet("other-project/production/runs/keep.json"); !ok {
		t.Fatal("cleanup deleted outside prefix")
	}
	if _, _, err := writeStore.Get(ctx, "runs/a.json"); !errors.Is(err, s3store.ErrNotFound) {
		t.Fatalf("cleanup did not delete test prefix object: %v", err)
	}
}

// Spec: BKP-004, SAF-001, SAF-002, SAF-003, SAF-004, STO-011, TST-007
func TestLeaseFencingAndTakeover(t *testing.T) {
	t.Parallel()
	h := newFakeS3Harness(t)
	ctx := context.Background()
	ttl := 2 * time.Minute
	lease, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "owner-a", "run-a", "backup", ttl)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if _, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "owner-b", "run-b", "backup", ttl); !errors.Is(err, s3store.ErrLeaseHeld) {
		t.Fatalf("second acquire err = %v, want ErrLeaseHeld", err)
	}
	if err := lease.Heartbeat(ctx); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	// Expire the lease by replacing the object with a past expires_at.
	info, etag, err := s3store.LoadLease(ctx, h.store)
	if err != nil || info == nil || etag == "" {
		t.Fatalf("load lease: %v %+v %q", err, info, etag)
	}
	info.ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	data, _ := json.Marshal(info)
	if _, err := h.store.PutConditional(ctx, s3store.LeaseKey, data, "application/json", "", etag); err != nil {
		t.Fatalf("expire lease: %v", err)
	}
	takeover, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "owner-b", "run-b", "backup", ttl)
	if err != nil {
		t.Fatalf("takeover: %v", err)
	}
	if err := lease.Heartbeat(ctx); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("stale heartbeat err = %v, want ErrLeaseLost", err)
	}
	if err := lease.Release(ctx); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("stale release err = %v, want ErrLeaseLost", err)
	}
	if err := takeover.Release(ctx); err != nil {
		t.Fatalf("takeover release: %v", err)
	}
	if current, _, err := s3store.LoadLease(ctx, h.store); err != nil || current != nil {
		t.Fatalf("lease after release = %+v err=%v", current, err)
	}
}

func loadContractQuiesceStateWithETag(h *testHarness, store *s3store.Store) (*s3store.QuiesceState, string, error) {
	if store.IsLiveControl() {
		return s3store.LoadQuiesceStateWithETag(context.Background(), store)
	}
	return s3store.LoadQuiesceStateSignedWithETag(context.Background(), store, h.publicKey)
}

func loadContractQuiesceState(h *testHarness, store *s3store.Store) (*s3store.QuiesceState, error) {
	state, _, err := loadContractQuiesceStateWithETag(h, store)
	return state, err
}

func saveContractQuiesceState(t *testing.T, h *testHarness, store *s3store.Store, state *s3store.QuiesceState) error {
	t.Helper()
	if store.IsLiveControl() {
		return s3store.SaveQuiesceState(context.Background(), store, state)
	}
	return s3store.SaveQuiesceStateSigned(context.Background(), store, h.privateKey, state)
}

func overwriteQuiesceState(t *testing.T, h *testHarness, state *s3store.QuiesceState) error {
	t.Helper()
	_, etag, err := loadContractQuiesceStateWithETag(h, h.store)
	if err != nil {
		return err
	}
	state.ETag = etag
	return saveContractQuiesceState(t, h, h.store, state)
}

// Spec: BKP-001, BKP-006, BKP-007, BKP-018, BKP-019, STO-002, STO-004, STO-005, STO-006, STO-009, STO-010, TST-002
func TestBackupSuccessAndValidationFailure(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	if record.Status != s3store.RunStatusCommitted || len(record.Components) != 3 {
		t.Fatalf("record = %+v", record)
	}
	for _, component := range record.Components {
		if component.SnapshotID == "" || component.Type == "" {
			t.Fatalf("component incomplete: %+v", component)
		}
	}
	if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
		t.Fatal("services not restarted after backup")
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present after backup: %+v", lease)
	}
	if state, err := loadContractQuiesceState(h, h.store); err != nil || state == nil || state.Phase != s3store.PhaseComplete {
		t.Fatalf("quiesce state = %+v err=%v", state, err)
	}

	// Validation failure: record stays failed, services restarted, lease released.
	h.prodUC.setRunning("web", true)
	h.prodUC.setRunning("files", true)
	result := h.runFudge("backup", nil, nil, "FAKE_FAIL_RESTIC_CHECK=1")
	if result.exitCode == 0 {
		t.Fatalf("backup with failing restic check succeeded: %s", result.stdout)
	}
	var payload struct {
		Status string            `json:"status"`
		Record s3store.RunRecord `json:"record"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil {
		t.Fatalf("parse failed backup output: %v\n%s", err, result.stdout)
	}
	if payload.Status != s3store.RunStatusFailed {
		t.Fatalf("status = %s, want failed", payload.Status)
	}
	if payload.Record.ResticCheck.OK {
		t.Fatal("failed backup recorded restic check OK")
	}
	if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
		t.Fatal("services not restarted after validation failure")
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present after failed backup: %+v", lease)
	}
	entries := h.records()
	selected, err := s3store.SelectRun(entries, "")
	if err != nil || selected.Record.RunID != record.RunID {
		t.Fatalf("selected run = %+v err=%v, want committed %s", selected, err, record.RunID)
	}
}

// Spec: BKP-011, OPS-025, STO-023
func TestBackupPruneFailureRecordsPruneError(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	result := h.runFudge("backup", []string{"--run-id", "20991231T235959Z-ffffff"}, nil, "FAKE_FAIL_RESTIC_FORGET=1")
	if result.exitCode != 0 {
		t.Fatalf("backup with prune failure exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	var payload struct {
		Status  string              `json:"status"`
		Record  s3store.RunRecord   `json:"record"`
		Prune   *s3store.PruneState `json:"prune"`
		Warning string              `json:"warning"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil {
		t.Fatalf("parse output: %v\n%s", err, result.stdout)
	}
	if payload.Status != s3store.RunStatusCommitted {
		t.Fatalf("status = %s", payload.Status)
	}
	if payload.Prune == nil || payload.Prune.Status != "failed" {
		t.Fatalf("prune state = %+v", payload.Prune)
	}
	if !strings.Contains(payload.Warning, "prune") {
		t.Fatalf("backup warning missing prune failure: %q", payload.Warning)
	}
	stored, err := s3store.LoadPruneStateSigned(context.Background(), h.store, h.publicKey)
	if err != nil || stored == nil || stored.Status != "failed" {
		t.Fatalf("stored prune state = %+v err=%v", stored, err)
	}
	if payload.Record.Status != s3store.RunStatusCommitted || payload.Record.RunID == "" || payload.Record.RunID == record.RunID {
		t.Fatalf("committed record = %+v (first run %s)", payload.Record, record.RunID)
	}
	if len(payload.Record.Components) != 3 {
		t.Fatalf("committed record components = %+v", payload.Record.Components)
	}
	for _, component := range payload.Record.Components {
		if component.SnapshotID == "" || component.Type == "" {
			t.Fatalf("committed component incomplete: %+v", component)
		}
	}
	selected, err := s3store.SelectRun(h.records(), "")
	if err != nil || selected.Record.RunID != payload.Record.RunID {
		t.Fatalf("selected run = %+v err=%v, want %s", selected, err, payload.Record.RunID)
	}
}

// Spec: BKP-010, SAF-010, SAF-011, SAF-012, TST-002, TST-005, TST-014
func TestBackupFailureInjections(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		setup     func(h *testHarness)
		extraEnv  []string
		checkRest func(t *testing.T, h *testHarness)
	}{
		{
			name:     "dump failure",
			extraEnv: []string{"FAKE_FAIL_DUMP=1"},
			checkRest: func(t *testing.T, h *testHarness) {
				if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
					t.Fatal("services not restarted after dump failure")
				}
			},
		},
		{
			name: "quiesce stop failure",
			setup: func(h *testHarness) {
				h.prodUC.setStopFailService("files")
			},
			checkRest: func(t *testing.T, h *testHarness) {
				if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
					t.Fatal("services not restarted after quiesce stop failure")
				}
				if h.prodUC.startCalls() == 0 {
					t.Fatal("cleanup did not attempt quiesce start")
				}
			},
		},
		{
			name: "quiesce start failure",
			setup: func(h *testHarness) {
				h.prodUC.setStartFailCount("files", 10)
			},
			checkRest: func(t *testing.T, h *testHarness) {
				if h.prodUC.containerRunning("files") {
					t.Fatal("files running despite failed quiesce start")
				}
				if calls := h.prodUC.startCallsFor("files"); calls != 6 {
					t.Fatalf("quiesce start attempts = %d, want bounded 6 (3 backup + 3 cleanup)", calls)
				}
				if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
					t.Fatalf("lease not released after failed cleanup: %+v", lease)
				}
			},
		},
		{
			name:     "peer failure",
			extraEnv: []string{"FAKE_FAIL_SSH_PEER=1"},
			checkRest: func(t *testing.T, h *testHarness) {
				if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
					t.Fatal("services not restarted after peer failure")
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runBackupFailureCase(t, tc.setup, tc.extraEnv, tc.checkRest)
		})
	}
}

func TestQuiesceStartTransientRecovery(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.prodUC.setStartFailCount("files", 2)
	record := h.mustBackup()
	if record.Status != s3store.RunStatusCommitted {
		t.Fatalf("record status = %s", record.Status)
	}
	if !h.prodUC.containerRunning("files") || !h.prodUC.containerRunning("web") {
		t.Fatal("services not running after transient quiesce start recovery")
	}
	if calls := h.prodUC.startCallsFor("files"); calls != 3 {
		t.Fatalf("files start calls = %d, want 3 (two failures then success)", calls)
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present after transient recovery: %+v", lease)
	}
}

func runBackupFailureCase(t *testing.T, setup func(*testHarness), extraEnv []string, checkRest func(*testing.T, *testHarness)) {
	t.Helper()
	h := newTestHarness(t)
	if setup != nil {
		setup(h)
	}
	result := h.runFudge("backup", nil, nil, extraEnv...)
	if result.exitCode == 0 {
		t.Fatalf("backup unexpectedly succeeded: %s", result.stdout)
	}
	var payload struct {
		Status string            `json:"status"`
		Record s3store.RunRecord `json:"record"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil {
		t.Fatalf("parse output: %v\nstdout=%s\nstderr=%s", err, result.stdout, result.stderr)
	}
	if payload.Status != s3store.RunStatusFailed {
		t.Fatalf("status = %s, want failed", payload.Status)
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present: %+v", lease)
	}
	if _, err := s3store.SelectRun(h.records(), ""); err == nil {
		t.Fatal("failed run was selectable")
	}
	checkRest(t, h)
}

// Spec: SAF-015, TST-002, TST-014
func TestStaleQuiesceRecoveryAndFailClosed(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	// Stale pre-mutation backup state: next run restarts services and proceeds.
	h.prodUC.setRunning("web", false)
	h.prodUC.setRunning("files", false)
	stale := s3store.QuiesceState{
		Schema: 1, Project: "ct", Env: "production", RunID: "stale-backup", Operation: s3store.OperationBackup,
		OperationID: "stale-backup-op", TargetContext: "prod-ctx", Services: []string{"web", "files"}, Phase: s3store.PhaseStopped,
		Mutated: false, Owner: "stale-owner", Coordinator: "host-a", Timestamp: "2026-04-01T12:00:00Z",
	}
	if err := overwriteQuiesceState(t, h, &stale); err != nil {
		t.Fatal(err)
	}
	record := h.mustBackup()
	if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
		t.Fatal("stale quiesce recovery did not restart services")
	}
	if record.Status != s3store.RunStatusCommitted {
		t.Fatalf("record status = %s", record.Status)
	}
	// Stale post-mutation restore state: fail closed, never start services.
	h.prodUC.setRunning("web", false)
	h.prodUC.setRunning("files", false)
	stale = s3store.QuiesceState{
		Schema: 1, Project: "ct", Env: "production", RunID: "stale-restore", Operation: s3store.OperationRestore,
		OperationID: "stale-restore-op", TargetContext: "prod-ctx", Services: []string{"web", "files"}, Phase: s3store.PhaseFailed,
		Mutated: true, MutatedComponents: []string{"db"}, Owner: "stale-owner", Coordinator: "host-a", Timestamp: "2026-04-01T12:00:00Z",
		Lifecycle: "post_mutation_failure",
	}
	if err := overwriteQuiesceState(t, h, &stale); err != nil {
		t.Fatal(err)
	}
	startBefore := h.prodUC.startCalls()
	failed := h.runFudge("backup", nil, nil)
	if failed.exitCode == 0 {
		t.Fatalf("backup succeeded despite stale post-mutation restore state: %s", failed.stdout)
	}
	if h.prodUC.startCalls() != startBefore {
		t.Fatal("fail-closed stale state cleanup started services")
	}
	if h.prodUC.containerRunning("web") || h.prodUC.containerRunning("files") {
		t.Fatal("services running after fail-closed stale state")
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present after fail-closed stale state: %+v", lease)
	}
	// Stale state preserved for operator action.
	preserved, err := loadContractQuiesceState(h, h.store)
	if err != nil || preserved == nil || preserved.RunID != "stale-restore" || !preserved.Mutated {
		t.Fatalf("stale state overwritten: %+v err=%v", preserved, err)
	}
}

// Spec: COORD-015, RST-004, RST-005, RST-006, RST-007, RST-012, RST-013, RST-014, RST-015, RST-016, SAF-009, TST-002
func TestRestoreAndRecover(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	writeLiveCanaries(t, h)
	assertRestoreSucceeds(t, h, record.RunID)
	assertRecoverLeavesAppStopped(t, h)
}

func writeLiveCanaries(t *testing.T, h *testHarness) {
	t.Helper()
	for _, dir := range []string{h.prodVol, h.prodPath} {
		if err := os.WriteFile(filepath.Join(dir, "canary.txt"), []byte("live-mutated"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "live.txt"), []byte("live-mutated"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func assertRestoreSucceeds(t *testing.T, h *testHarness, runID string) {
	t.Helper()
	restore := h.runFudge("restore", nil, nil)
	if restore.exitCode != 0 {
		t.Fatalf("restore failed: exit=%d stdout=%s stderr=%s", restore.exitCode, restore.stdout, restore.stderr)
	}
	var result struct {
		Success     bool     `json:"success"`
		Lifecycle   string   `json:"lifecycle"`
		SourceRunID string   `json:"source_run_id"`
		Mutated     []string `json:"mutated_components"`
	}
	if err := json.Unmarshal([]byte(restore.stdout), &result); err != nil {
		t.Fatalf("parse restore: %v\n%s", err, restore.stdout)
	}
	if !result.Success || result.SourceRunID != runID || result.Lifecycle != "services_restarted" {
		t.Fatalf("restore result = %+v", result)
	}
	if len(result.Mutated) != 3 {
		t.Fatalf("mutated components = %v", result.Mutated)
	}
	if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
		t.Fatal("services not restarted after restore")
	}
	if data, err := os.ReadFile(filepath.Join(h.prodVol, "canary.txt")); err != nil || string(data) != "old-prod-volume" {
		t.Fatalf("volume not restored: data=%q err=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(h.prodVol, "live.txt")); err == nil {
		t.Fatal("live volume file survived restore (swap failed)")
	}
	if data, err := os.ReadFile(filepath.Join(h.prodPath, "canary.txt")); err != nil || string(data) != "old-prod-path" {
		t.Fatalf("path not restored: data=%q err=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(h.prodPath, "live.txt")); err == nil {
		t.Fatal("live path file survived restore (swap failed)")
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present after restore: %+v", lease)
	}
	dockerLog, err := os.ReadFile(filepath.Join(h.stateDir, "docker.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dockerLog), "pg_restore") || !strings.Contains(string(dockerLog), "ALTER DATABASE") {
		t.Fatalf("expected staged pg_restore + swap in docker log")
	}
}

func assertRecoverLeavesAppStopped(t *testing.T, h *testHarness) {
	t.Helper()
	// Recover leaves the app stopped and does not start services.
	h.prodUC.setRunning("web", true)
	h.prodUC.setRunning("files", true)
	beforeStart := h.prodUC.startCalls()
	recoverResult := h.runFudge("recover", nil, nil)
	if recoverResult.exitCode != 0 {
		t.Fatalf("recover failed: exit=%d stdout=%s stderr=%s", recoverResult.exitCode, recoverResult.stdout, recoverResult.stderr)
	}
	var recoverPayload struct {
		Success   bool   `json:"success"`
		Lifecycle string `json:"lifecycle"`
	}
	if err := json.Unmarshal([]byte(recoverResult.stdout), &recoverPayload); err != nil {
		t.Fatalf("parse recover: %v\n%s", err, recoverResult.stdout)
	}
	if !recoverPayload.Success || recoverPayload.Lifecycle != "app_left_stopped" {
		t.Fatalf("recover payload = %+v", recoverPayload)
	}
	if h.prodUC.startCalls() != beforeStart {
		t.Fatal("recover started services (app started before/after data mutation)")
	}
	if h.prodUC.containerRunning("web") || h.prodUC.containerRunning("files") {
		t.Fatal("recover left services running")
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present after recover: %+v", lease)
	}
}

// Spec: DRV-015, RST-001, RST-002, RST-008, RST-009, SAF-010, SAF-016, SAF-017, TST-006, TST-015
func TestRestoreFailuresPreserveLiveTargetAndDoNotStart(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	writeLiveCanaries(t, h)
	assertFailedRestorePreservesTargets(t, h)
	resetRestoreScenario(t, h)
	assertFailedSwapPreservesVolume(t, h)
	resetRestoreScenario(t, h)
	assertRestorePreflightFailure(t, h)
}

func resetRestoreScenario(t *testing.T, h *testHarness) {
	t.Helper()
	if err := h.store.DeleteUnconditional(context.Background(), "state/quiesce.json"); err != nil {
		t.Fatal(err)
	}
	h.prodUC.setRunning("web", true)
	h.prodUC.setRunning("files", true)
}

func assertFailedRestorePreservesTargets(t *testing.T, h *testHarness) {
	t.Helper()
	// Staging failure before the live swap is pre-mutation: services restart, targets untouched.
	beforeStart := h.prodUC.startCalls()
	failed := h.runFudge("restore", nil, nil, "FAKE_FAIL_RESTORE=1")
	if failed.exitCode == 0 {
		t.Fatalf("restore with failing pg_restore succeeded: %s", failed.stdout)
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
	if payload.Success || payload.Lifecycle != "pre_mutation_cleanup" {
		t.Fatalf("failed restore payload = %+v", payload)
	}
	if len(payload.SafetyCopies) != 0 {
		t.Fatalf("pre-mutation failure reported safety copies: %+v", payload.SafetyCopies)
	}
	if h.prodUC.startCalls() <= beforeStart {
		t.Fatal("pre-mutation cleanup did not attempt quiesce start")
	}
	if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
		t.Fatal("services not restarted after pre-mutation restore failure")
	}
	if data, err := os.ReadFile(filepath.Join(h.prodVol, "live.txt")); err != nil || string(data) != "live-mutated" {
		t.Fatalf("live volume target destroyed on failed restore: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(h.prodPath, "live.txt")); err != nil || string(data) != "live-mutated" {
		t.Fatalf("live path target destroyed on failed restore: %v", err)
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present after failed restore: %+v", lease)
	}
}

func assertFailedSwapPreservesVolume(t *testing.T, h *testHarness) {
	t.Helper()
	// Stage/swap failure: ALTER DATABASE rename fails before live DB is replaced.
	swapFailed := h.runFudge("restore", nil, nil, "FAKE_FAIL_SWAP=1")
	if swapFailed.exitCode == 0 {
		t.Fatalf("restore with failing swap succeeded: %s", swapFailed.stdout)
	}
	var payload struct {
		Success   bool   `json:"success"`
		Lifecycle string `json:"lifecycle"`
	}
	if err := json.Unmarshal([]byte(swapFailed.stdout), &payload); err != nil {
		t.Fatalf("parse swap failure: %v\n%s", err, swapFailed.stdout)
	}
	if payload.Success || payload.Lifecycle != "post_mutation_failure" {
		t.Fatalf("swap failure payload = %+v", payload)
	}
	if _, err := os.Stat(filepath.Join(h.prodVol, "live.txt")); err != nil {
		t.Fatalf("live volume destroyed on swap failure: %v", err)
	}
}

func assertRestorePreflightFailure(t *testing.T, h *testHarness) {
	t.Helper()
	// Preflight failure: missing target path fails before quiesce or mutations.
	if err := os.RemoveAll(h.prodPath); err != nil {
		t.Fatal(err)
	}
	stopCallsBefore := h.prodUC.stopCalls()
	preflightFailed := h.runFudge("restore", nil, nil)
	if preflightFailed.exitCode == 0 {
		t.Fatalf("restore with missing target path succeeded: %s", preflightFailed.stdout)
	}
	if h.prodUC.stopCalls() != stopCallsBefore {
		t.Fatal("preflight failure quiesced services before failing")
	}
	if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
		t.Fatal("preflight failure stopped services")
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("preflight failure acquired lease: %+v", lease)
	}
}

// Spec: DRL-007, DRL-010, TST-010, TST-017
func TestLiveDrillHandshakeMarkerAndIsolation(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	prodVolumeCanary := filepath.Join(h.prodVol, "canary.txt")
	prodPathCanary := filepath.Join(h.prodPath, "canary.txt")
	prodStopBefore := h.prodUC.stopCalls()
	assertLiveDrillDryRun(t, h, record.RunID)
	liveScratch := filepath.Join(h.dir, "live-scratch")
	if err := os.MkdirAll(liveScratch, 0o755); err != nil {
		t.Fatal(err)
	}
	restrictLiveTargetCredentials(t, h)
	productionStateBefore := productionStateSnapshot(h)
	beforeRequests := len(h.s3.requestsSnapshot())
	assertLiveDrillRealRun(t, h, record.RunID, prodStopBefore, prodVolumeCanary, prodPathCanary, liveScratch)
	assertLiveDrillRequestScope(t, h.s3.requestsSnapshot()[beforeRequests:])
	assertProductionStateUnchanged(t, h, productionStateBefore)
	assertNoDrillLeftovers(t, h, liveScratch, " after live drill")
}

func productionStateSnapshot(h *testHarness) map[string]string {
	snapshot := map[string]string{}
	for _, key := range []string{"ct/production/state/quiesce.json", "ct/production/state/pending-drill.json"} {
		if data, ok := h.s3.objectGet(key); ok {
			snapshot[key] = string(data)
		}
	}
	return snapshot
}

func assertProductionStateUnchanged(t *testing.T, h *testHarness, before map[string]string) {
	t.Helper()
	after := productionStateSnapshot(h)
	if len(after) != len(before) {
		t.Fatalf("production state key set changed: before=%v after=%v", before, after)
	}
	for key, value := range before {
		if after[key] != value {
			t.Fatalf("production state %s mutated by live drill", key)
		}
	}
}

func restrictLiveTargetCredentials(t *testing.T, h *testHarness) {
	t.Helper()
	path := filepath.Join(h.stagingHostDir, "fudge.env")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	updated := string(data)
	if !strings.Contains(updated, `AWS_ACCESS_KEY_ID="livekey123"`) {
		updated = strings.Replace(updated, `AWS_ACCESS_KEY_ID="fake"`, `AWS_ACCESS_KEY_ID="livekey123"`, 1)
		updated = strings.Replace(updated, `AWS_SECRET_ACCESS_KEY="fake-secret"`, `AWS_SECRET_ACCESS_KEY="live-secret"`, 1)
		if updated == string(data) {
			t.Fatal("staging env file does not contain AWS credentials to restrict")
		}
		if err := os.WriteFile(path, []byte(updated), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func relativeS3Key(key string) string {
	key = strings.TrimPrefix(key, "/")
	key = strings.TrimPrefix(key, "test-bucket/")
	key = strings.TrimPrefix(key, "ct/production/")
	return key
}

func isMutatingS3Method(method string) bool {
	switch method {
	case http.MethodPut, http.MethodDelete, http.MethodPost:
		return true
	default:
		return false
	}
}

type liveDrillRequestIndex struct {
	leasePut      int
	leaseRelease  int
	liveStatePut  int
	pendingPut    int
	pendingDelete int
	markerPut     int
}

func newLiveDrillRequestIndex() liveDrillRequestIndex {
	return liveDrillRequestIndex{leasePut: -1, leaseRelease: -1, liveStatePut: -1, pendingPut: -1, pendingDelete: -1, markerPut: -1}
}

func (idx *liveDrillRequestIndex) observe(request s3Request, index int) {
	relative := relativeS3Key(request.Key)
	switch {
	case relative == "live/staging/locks/lease.json" && request.Method == http.MethodPut:
		if request.IfMatch != "" {
			idx.leaseRelease = index
		} else {
			setFirstIndex(&idx.leasePut, index)
		}
	case relative == "live/staging/state/quiesce.json" && request.Method == http.MethodPut:
		setFirstIndex(&idx.liveStatePut, index)
	case relative == "live/staging/state/pending-drill.json" && request.Method == http.MethodPut:
		setFirstIndex(&idx.pendingPut, index)
	case relative == "live/staging/state/pending-drill.json" && request.Method == http.MethodDelete:
		setFirstIndex(&idx.pendingDelete, index)
	case relative == "drills/live/latest.json" && request.Method == http.MethodPut:
		setFirstIndex(&idx.markerPut, index)
	}
}

func setFirstIndex(target *int, index int) {
	if *target == -1 {
		*target = index
	}
}

func assertRestrictedLiveRequests(t *testing.T, requests []s3Request) {
	t.Helper()
	for _, request := range requests {
		relative := relativeS3Key(request.Key)
		if request.AccessKey == "livekey123" && isMutatingS3Method(request.Method) {
			if !strings.HasPrefix(relative, "live/staging/") {
				t.Fatalf("restricted live key mutated outside live namespace: %s %s", request.Method, request.Key)
			}
		}
		if isMutatingS3Method(request.Method) && (relative == "locks/lease.json" || relative == "state/quiesce.json" || relative == "state/pending-drill.json") {
			t.Fatalf("live drill mutated production control state or lease: %s %s by %q", request.Method, request.Key, request.AccessKey)
		}
	}
}

func assertLiveDrillRequestScope(t *testing.T, requests []s3Request) {
	t.Helper()
	assertRestrictedLiveRequests(t, requests)
	idx := newLiveDrillRequestIndex()
	for index, request := range requests {
		idx.observe(request, index)
	}
	assertLiveDrillLeaseRequests(t, requests, idx)
}

func assertLiveDrillLeaseRequests(t *testing.T, requests []s3Request, idx liveDrillRequestIndex) {
	t.Helper()
	if idx.leasePut < 0 || idx.leaseRelease < 0 {
		t.Fatalf("live drill lease requests not observed: put=%d release=%d", idx.leasePut, idx.leaseRelease)
	}
	assertLiveDrillRequestKeys(t, requests, idx)
	assertLiveDrillRequestOrdering(t, idx)
}

func assertLiveDrillRequestKeys(t *testing.T, requests []s3Request, idx liveDrillRequestIndex) {
	t.Helper()
	for _, check := range []struct {
		label string
		index int
	}{
		{"lease PUT", idx.leasePut},
		{"lease release PUT", idx.leaseRelease},
		{"live state PUT", idx.liveStatePut},
		{"pending PUT", idx.pendingPut},
	} {
		if accessKey := requests[check.index].AccessKey; accessKey != "livekey123" {
			t.Fatalf("%s access key = %q, want livekey123", check.label, accessKey)
		}
	}
	if idx.pendingPut < 0 || idx.pendingDelete < 0 || idx.markerPut < 0 || idx.liveStatePut < 0 {
		t.Fatalf("live drill handshake requests missing: live_state_put=%d pending_put=%d pending_delete=%d marker_put=%d",
			idx.liveStatePut, idx.pendingPut, idx.pendingDelete, idx.markerPut)
	}
	if accessKey := requests[idx.pendingDelete].AccessKey; accessKey != "fake" && accessKey != "livekey123" {
		t.Fatalf("pending DELETE access key = %q, want production or live credentials", accessKey)
	}
	if accessKey := requests[idx.markerPut].AccessKey; accessKey == "livekey123" || accessKey != "fake" {
		t.Fatalf("marker PUT access key = %q, want production credentials", accessKey)
	}
	if requests[idx.leaseRelease].IfMatch == "" || requests[idx.pendingDelete].IfMatch == "" {
		t.Fatal("lease release PUT/pending DELETE missing conditional If-Match")
	}
}

func assertLiveDrillRequestOrdering(t *testing.T, idx liveDrillRequestIndex) {
	t.Helper()
	if idx.leasePut >= idx.leaseRelease {
		t.Fatalf("lease not held across drill: put=%d release=%d", idx.leasePut, idx.leaseRelease)
	}
	if idx.liveStatePut <= idx.leasePut {
		t.Fatalf("live control state written before live lease: lease_put=%d live_state_put=%d", idx.leasePut, idx.liveStatePut)
	}
	if idx.pendingPut <= idx.leasePut || idx.pendingPut >= idx.markerPut {
		t.Fatalf("pending state ordering invalid: lease_put=%d pending_put=%d marker_put=%d", idx.leasePut, idx.pendingPut, idx.markerPut)
	}
	if idx.markerPut <= idx.leasePut || idx.markerPut >= idx.leaseRelease {
		t.Fatalf("marker written outside live lease: lease_put=%d marker_put=%d lease_release=%d", idx.leasePut, idx.markerPut, idx.leaseRelease)
	}
	if idx.pendingDelete <= idx.markerPut || idx.pendingDelete >= idx.leaseRelease {
		t.Fatalf("pending state delete ordering invalid: marker_put=%d pending_delete=%d lease_release=%d", idx.markerPut, idx.pendingDelete, idx.leaseRelease)
	}
}

func assertLiveDrillDryRun(t *testing.T, h *testHarness, runID string) {
	t.Helper()
	// Dry-run validates live target config and preflight without mutation.
	dry := h.runFudgectl([]string{"drill", "live", "--dry-run"})
	if dry.exitCode != 0 {
		t.Fatalf("live drill dry-run failed: exit=%d stdout=%s stderr=%s", dry.exitCode, dry.stdout, dry.stderr)
	}
	var dryEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			DryRun      bool   `json:"dry_run"`
			SourceRunID string `json:"source_run_id"`
			Plan        *struct {
				Mapping []any `json:"mapping"`
			} `json:"plan"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(dry.stdout), &dryEnvelope); err != nil {
		t.Fatalf("parse live dry-run: %v\n%s", err, dry.stdout)
	}
	if !dryEnvelope.OK || !dryEnvelope.Data.DryRun || dryEnvelope.Data.SourceRunID != runID ||
		dryEnvelope.Data.Plan == nil || len(dryEnvelope.Data.Plan.Mapping) != 3 {
		t.Fatalf("live dry-run envelope = %+v", dryEnvelope)
	}
	if h.stagingUC.stopCalls() != 0 {
		t.Fatal("live drill dry-run stopped staging services")
	}
}

func assertLiveDrillRealRun(t *testing.T, h *testHarness, runID string, prodStopBefore int, prodVolumeCanary, prodPathCanary, scratchRoot string) {
	t.Helper()
	// Real live drill performs finalize handshake, writes signed marker, restores staging only.
	real := h.runFudgectl([]string{"drill", "live", "--yes"}, "FUDGE_SCRATCH_ROOT="+scratchRoot)
	if real.exitCode != 0 {
		t.Fatalf("live drill failed: exit=%d stdout=%s stderr=%s", real.exitCode, real.stdout, real.stderr)
	}
	var realEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Success     bool   `json:"success"`
			SourceRunID string `json:"source_run_id"`
			Lifecycle   string `json:"lifecycle"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(real.stdout), &realEnvelope); err != nil {
		t.Fatalf("parse live drill: %v\n%s", err, real.stdout)
	}
	if !realEnvelope.OK || !realEnvelope.Data.Success || realEnvelope.Data.SourceRunID != runID || realEnvelope.Data.Lifecycle != "services_restarted" {
		t.Fatalf("live drill envelope = %+v", realEnvelope)
	}
	assertLiveDrillStaging(t, h)
	assertLiveDrillProductionUntouched(t, h, prodStopBefore, prodVolumeCanary, prodPathCanary)
	assertLiveDrillMarkerAndLease(t, h, runID)
}

func assertLiveDrillStaging(t *testing.T, h *testHarness) {
	t.Helper()
	if data, err := os.ReadFile(filepath.Join(h.stageVol, "canary.txt")); err != nil || string(data) != "old-prod-volume" {
		t.Fatalf("staging volume not restored: data=%q err=%v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(h.stagePath, "canary.txt")); err != nil || string(data) != "old-prod-path" {
		t.Fatalf("staging path not restored: data=%q err=%v", data, err)
	}
	if !h.stagingUC.containerRunning("web") || !h.stagingUC.containerRunning("files") {
		t.Fatal("staging services not running after live drill")
	}
}

func assertLiveDrillProductionUntouched(t *testing.T, h *testHarness, prodStopBefore int, prodVolumeCanary, prodPathCanary string) {
	t.Helper()
	if h.prodUC.stopCalls() != prodStopBefore {
		t.Fatal("live drill stopped production services")
	}
	if data, err := os.ReadFile(prodVolumeCanary); err != nil || string(data) != "old-prod-volume" {
		t.Fatalf("live drill mutated production volume: data=%q err=%v", data, err)
	}
	if data, err := os.ReadFile(prodPathCanary); err != nil || string(data) != "old-prod-path" {
		t.Fatalf("live drill mutated production path: data=%q err=%v", data, err)
	}
}

func assertLiveDrillMarkerAndLease(t *testing.T, h *testHarness, runID string) {
	t.Helper()
	marker, _, err := s3store.LoadDrillMarker(context.Background(), h.store, h.publicKey, "live")
	if err != nil {
		t.Fatalf("load live marker: %v", err)
	}
	if marker.Result != s3store.DrillResultSuccess || marker.RunID != runID || marker.LastSuccess == nil {
		t.Fatalf("live marker = %+v", marker)
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatalf("lease still present after live drill: %+v", lease)
	}
	if pending, err := s3store.LoadPendingDrillResult(context.Background(), h.store); err != nil || pending != nil {
		t.Fatalf("production pending drill result left behind: %+v err=%v", pending, err)
	}
	liveStore, err := s3store.NewLiveControlStore(context.Background(), h.s3.URL(), "test-bucket", "ct", "production", "staging",
		s3store.Credentials{AccessKey: "fake", SecretKey: "fake-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if pending, err := s3store.LoadPendingDrillResult(context.Background(), liveStore); err != nil || pending != nil {
		t.Fatalf("live pending drill result left behind: %+v err=%v", pending, err)
	}
	liveState, err := loadContractQuiesceState(h, liveStore)
	if err != nil || liveState == nil || liveState.Phase != s3store.PhaseComplete {
		t.Fatalf("live control quiesce state = %+v err=%v", liveState, err)
	}
}

// Spec: CLI-003, CLI-004, CLI-006
func TestFudgectlCLISurfaceAndDryRuns(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	assertCLIUsageAndHelp(t, h)
	assertBackupDryRun(t, h)
	record := h.mustBackup()
	assertBackupList(t, h, record.RunID)
	assertRestoreDryRun(t, h, record.RunID)
	assertStatusVerifyAndPruneDryRun(t, h, record.RunID)
}

func assertCLIUsageAndHelp(t *testing.T, h *testHarness) {
	t.Helper()
	// Usage errors exit 2 with a JSON envelope.
	bad := h.runFudgectl([]string{"backup", "bogus"})
	if bad.exitCode != 2 {
		t.Fatalf("usage error exit = %d, want 2; stdout=%s", bad.exitCode, bad.stdout)
	}
	var envelope struct {
		Schema string `json:"schema"`
		OK     bool   `json:"ok"`
		Error  *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(bad.stdout), &envelope); err != nil {
		t.Fatalf("parse error envelope: %v\n%s", err, bad.stdout)
	}
	if envelope.Schema != "fudge/v1" || envelope.OK || envelope.Error == nil || envelope.Error.Code != "usage_error" {
		t.Fatalf("error envelope = %+v", envelope)
	}
	// Help lists the full command surface.
	help := h.exec([]string{fudgectlBinary, "--help"}, nil)
	if help.exitCode != 0 {
		t.Fatalf("help exit = %d", help.exitCode)
	}
	for _, command := range []string{"init", "sync", "doctor", "backup run|list", "restore", "recover", "drill offline|live", "verify", "status", "prune"} {
		if !strings.Contains(help.stdout, command) {
			t.Fatalf("help missing command %q:\n%s", command, help.stdout)
		}
	}
}

func assertBackupDryRun(t *testing.T, h *testHarness) {
	t.Helper()
	// Dry-run backup goes through coordinator and mutates nothing.
	dry := h.runFudgectl([]string{"backup", "run", "--dry-run"})
	if dry.exitCode != 0 {
		t.Fatalf("backup dry-run failed: exit=%d stdout=%s stderr=%s", dry.exitCode, dry.stdout, dry.stderr)
	}
	var dryEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Status string `json:"status"`
			Plan   *struct {
				Components []struct {
					Name string `json:"name"`
				} `json:"components"`
			} `json:"plan"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(dry.stdout), &dryEnvelope); err != nil {
		t.Fatalf("parse dry-run: %v\n%s", err, dry.stdout)
	}
	if !dryEnvelope.OK || dryEnvelope.Data.Status != "dry_run" || dryEnvelope.Data.Plan == nil || len(dryEnvelope.Data.Plan.Components) != 3 {
		t.Fatalf("dry-run envelope = %+v", dryEnvelope)
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatal("dry-run acquired lease")
	}
	if len(h.records()) != 0 {
		t.Fatal("dry-run wrote run records")
	}
}

func assertBackupList(t *testing.T, h *testHarness, runID string) {
	t.Helper()
	// backup list includes the committed run.
	list := h.runFudgectl([]string{"backup", "list"})
	if list.exitCode != 0 {
		t.Fatalf("backup list failed: %s %s", list.stdout, list.stderr)
	}
	var listEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Runs []struct {
				RunID  string `json:"run_id"`
				Status string `json:"status"`
				Valid  bool   `json:"valid"`
			} `json:"runs"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(list.stdout), &listEnvelope); err != nil {
		t.Fatalf("parse list: %v\n%s", err, list.stdout)
	}
	found := false
	for _, run := range listEnvelope.Data.Runs {
		if run.RunID == runID && run.Status == "committed" && run.Valid {
			found = true
		}
	}
	if !listEnvelope.OK || !found {
		t.Fatalf("list missing committed run: %+v", listEnvelope)
	}
}

func assertRestoreDryRun(t *testing.T, h *testHarness, runID string) {
	t.Helper()
	// restore --dry-run shows mapping and preflight without mutations.
	restoreDry := h.runFudgectl([]string{"restore", "--dry-run"})
	if restoreDry.exitCode != 0 {
		t.Fatalf("restore dry-run failed: exit=%d stdout=%s stderr=%s", restoreDry.exitCode, restoreDry.stdout, restoreDry.stderr)
	}
	var restoreEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			DryRun      bool   `json:"dry_run"`
			SourceRunID string `json:"source_run_id"`
			Plan        *struct {
				Mapping   []any `json:"mapping"`
				Preflight []any `json:"preflight"`
			} `json:"plan"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(restoreDry.stdout), &restoreEnvelope); err != nil {
		t.Fatalf("parse restore dry-run: %v\n%s", err, restoreDry.stdout)
	}
	if !restoreEnvelope.OK || !restoreEnvelope.Data.DryRun || restoreEnvelope.Data.SourceRunID != runID ||
		restoreEnvelope.Data.Plan == nil || len(restoreEnvelope.Data.Plan.Mapping) != 3 || len(restoreEnvelope.Data.Plan.Preflight) != 3 {
		t.Fatalf("restore dry-run envelope = %+v", restoreEnvelope)
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), h.store); lease != nil {
		t.Fatal("restore dry-run acquired lease")
	}
	if !h.prodUC.containerRunning("web") || !h.prodUC.containerRunning("files") {
		t.Fatal("restore dry-run stopped services")
	}
	if _, err := os.Stat(filepath.Join(h.prodVol, "canary.txt")); err != nil {
		t.Fatal("restore dry-run mutated volume")
	}
}

func assertStatusVerifyAndPruneDryRun(t *testing.T, h *testHarness, runID string) {
	t.Helper()
	// invalid --map target fails as usage error without mutation.
	badMap := h.runFudgectl([]string{"restore", "--dry-run", "--map", "db=nope"})
	if badMap.exitCode == 0 {
		t.Fatalf("invalid --map succeeded: %s", badMap.stdout)
	}
	// status and verify.
	status := h.runFudgectl([]string{"status"})
	if status.exitCode != 0 {
		t.Fatalf("status failed: %s %s", status.stdout, status.stderr)
	}
	var statusEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			LatestCommitted *s3store.RunRecord `json:"latest_committed"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(status.stdout), &statusEnvelope); err != nil {
		t.Fatalf("parse status: %v\n%s", err, status.stdout)
	}
	if !statusEnvelope.OK || statusEnvelope.Data.LatestCommitted == nil || statusEnvelope.Data.LatestCommitted.RunID != runID {
		t.Fatalf("status envelope = %+v", statusEnvelope)
	}
	verify := h.runFudgectl([]string{"verify"})
	if verify.exitCode != 0 {
		t.Fatalf("verify failed: %s %s", verify.stdout, verify.stderr)
	}
	var verifyEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			RecordsOK    bool `json:"records_ok"`
			RepositoryOK bool `json:"repository_ok"`
			SnapshotsOK  bool `json:"snapshots_ok"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(verify.stdout), &verifyEnvelope); err != nil {
		t.Fatalf("parse verify: %v\n%s", err, verify.stdout)
	}
	if !verifyEnvelope.OK || !verifyEnvelope.Data.RecordsOK || !verifyEnvelope.Data.RepositoryOK || !verifyEnvelope.Data.SnapshotsOK {
		t.Fatalf("verify envelope = %+v", verifyEnvelope)
	}
	pruneDry := h.runFudgectl([]string{"prune", "--dry-run"})
	if pruneDry.exitCode != 0 {
		t.Fatalf("prune dry-run failed: %s %s", pruneDry.stdout, pruneDry.stderr)
	}
}

// Spec: DRL-002, DRL-003, DRL-005, DRV-020, STO-017, TST-002, TST-010
func TestOfflineDrillSuccessAndFailureCleanup(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	scratchRoot := filepath.Join(h.dir, "scratch")
	assertOfflineDrillSuccess(t, h, scratchRoot)
	assertNoDrillLeftovers(t, h, scratchRoot, "")
	assertOfflineDrillFailure(t, h, scratchRoot)
	assertNoDrillLeftovers(t, h, scratchRoot, " after failure")
}

// Spec: DRV-020
func TestOfflineDrillUsesRecordedImageAfterConfigImageChange(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	h.rewriteProduction(t, func(text string) string {
		return strings.Replace(text, "database = \"nextcloud\"\n", "database = \"nextcloud\"\nimage = \"postgres:17\"\n", 1)
	})
	scratchRoot := filepath.Join(h.dir, "scratch")
	assertOfflineDrillSuccess(t, h, scratchRoot)
	assertNoDrillLeftovers(t, h, scratchRoot, "")
}

func assertOfflineDrillSuccess(t *testing.T, h *testHarness, scratchRoot string) {
	t.Helper()
	// Successful offline drill restores all three component types and cleans up.
	okResult := h.runFudge("offline-drill", nil, nil, "FUDGE_SCRATCH_ROOT="+scratchRoot, "FAKE_MACHINE_NAME=drill")
	if okResult.exitCode != 0 {
		t.Fatalf("offline drill failed: exit=%d stdout=%s stderr=%s", okResult.exitCode, okResult.stdout, okResult.stderr)
	}
	var okPayload struct {
		Success bool `json:"success"`
		Checks  []struct {
			Component string `json:"component"`
			OK        bool   `json:"ok"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(okResult.stdout), &okPayload); err != nil {
		t.Fatalf("parse offline drill: %v\n%s", err, okResult.stdout)
	}
	if !okPayload.Success || len(okPayload.Checks) != 3 {
		t.Fatalf("offline drill payload = %+v", okPayload)
	}
	for _, check := range okPayload.Checks {
		if !check.OK {
			t.Fatalf("offline check failed: %+v", check)
		}
	}
}

func assertOfflineDrillFailure(t *testing.T, h *testHarness, scratchRoot string) {
	t.Helper()
	// Failed offline restore must still clean up throwaway resources.
	failResult := h.runFudge("offline-drill", nil, nil, "FUDGE_SCRATCH_ROOT="+scratchRoot, "FAKE_MACHINE_NAME=drill", "FAKE_FAIL_OFFLINE_RESTORE=1")
	if failResult.exitCode == 0 {
		t.Fatalf("offline drill with failing restore succeeded: %s", failResult.stdout)
	}
}

func assertNoDrillLeftovers(t *testing.T, h *testHarness, scratchRoot, suffix string) {
	t.Helper()
	// No drill-labeled containers, volumes, or scratch files remain.
	var dockerState struct {
		Containers map[string]struct {
			Labels map[string]string `json:"labels"`
		} `json:"containers"`
		Volumes map[string]struct {
			Labels map[string]string `json:"labels"`
		} `json:"volumes"`
	}
	data, err := os.ReadFile(filepath.Join(h.stateDir, "docker_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &dockerState); err != nil {
		t.Fatal(err)
	}
	for id, container := range dockerState.Containers {
		if _, ok := container.Labels["fudge.drill"]; ok {
			t.Fatalf("drill container %s not cleaned up%s", id, suffix)
		}
	}
	for name, volume := range dockerState.Volumes {
		if _, ok := volume.Labels["fudge.drill"]; ok {
			t.Fatalf("drill volume %s not cleaned up%s", name, suffix)
		}
	}
	if entries, err := os.ReadDir(scratchRoot); err == nil && len(entries) > 0 {
		t.Fatalf("scratch files remain after%s offline drill: %v", suffix, entries)
	}
}

// Spec: BKP-012, BKP-013, BKP-015, BKP-017, BKP-020, TST-009, TST-016
func TestRetentionPruneAndTombstoneOrdering(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	first := h.mustBackup()
	second := runSecondBackupWithPruneFailure(t, h)
	if first.RunID == second.RunID {
		t.Fatal("run IDs collided")
	}
	assertNoTombstonedRecords(t, h)
	assertPruneDryRunPlansOlder(t, h, first.RunID, second.RunID)
	assertPruneFailureKeepsRecords(t, h)
	assertPruneSuccessTombstonesOlder(t, h, first.RunID, second.RunID)
}

func runSecondBackupWithPruneFailure(t *testing.T, h *testHarness) s3store.RunRecord {
	t.Helper()
	// The second backup commits, but its inline retention fails to prune snapshots.
	secondResult := h.runFudge("backup", []string{"--run-id", "20991231T235959Z-ffffff"}, nil, "FAKE_FAIL_RESTIC_FORGET=1")
	if secondResult.exitCode != 0 {
		t.Fatalf("second backup failed: %s %s", secondResult.stdout, secondResult.stderr)
	}
	var secondPayload struct {
		Record s3store.RunRecord `json:"record"`
	}
	if err := json.Unmarshal([]byte(secondResult.stdout), &secondPayload); err != nil {
		t.Fatalf("parse second backup: %v\n%s", err, secondResult.stdout)
	}
	return secondPayload.Record
}

func assertNoTombstonedRecords(t *testing.T, h *testHarness) {
	t.Helper()
	for _, entry := range h.records() {
		if entry.Record.TombstonedAt != "" {
			t.Fatalf("record %s tombstoned despite prune failure", entry.RunID)
		}
	}
}

func assertPruneDryRunPlansOlder(t *testing.T, h *testHarness, firstRunID, secondRunID string) {
	t.Helper()
	// With keep_last=1, prune should plan to prune the older committed run.
	dry := h.runFudge("prune", []string{"--dry-run"}, nil)
	if dry.exitCode != 0 {
		t.Fatalf("prune dry-run failed: %s %s", dry.stdout, dry.stderr)
	}
	var dryPayload struct {
		DryRun bool `json:"dry_run"`
		Plan   *struct {
			PruneCommitted []string `json:"prune_committed"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(dry.stdout), &dryPayload); err != nil {
		t.Fatalf("parse dry-run: %v\n%s", err, dry.stdout)
	}
	if dryPayload.Plan == nil || len(dryPayload.Plan.PruneCommitted) != 1 || dryPayload.Plan.PruneCommitted[0] != firstRunID {
		t.Fatalf("dry-run prune plan = %+v, want exactly [%s] (latest %s kept)", dryPayload.Plan, firstRunID, secondRunID)
	}
}

func assertPruneFailureKeepsRecords(t *testing.T, h *testHarness) {
	t.Helper()
	// Failure to prune restic snapshots must not tombstone records.
	failed := h.runFudge("prune", nil, nil, "FAKE_FAIL_RESTIC_FORGET=1")
	if failed.exitCode == 0 {
		t.Fatalf("prune with restic failure succeeded: %s", failed.stdout)
	}
	assertNoTombstonedRecords(t, h)
}

func snapshotIDsForRun(entries []s3store.RecordEntry, runID string) []string {
	ids := []string{}
	for _, entry := range entries {
		if entry.RunID != runID {
			continue
		}
		for _, component := range entry.Record.Components {
			if component.SnapshotID != "" {
				ids = append(ids, component.SnapshotID)
			}
		}
	}
	return ids
}

func parseForgetIDs(line string) []string {
	var args []string
	if err := json.Unmarshal([]byte(line), &args); err != nil {
		return nil
	}
	ids := []string{}
	seenForget := false
	for _, arg := range args {
		if !seenForget {
			if arg == "forget" {
				seenForget = true
			}
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			ids = append(ids, arg)
		}
	}
	return ids
}

func forgetIDsInLog(t *testing.T, resticLogPath string, before []byte) []string {
	t.Helper()
	after, err := os.ReadFile(resticLogPath)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(after[len(before):])), "\n") {
		if parsed := parseForgetIDs(line); len(parsed) > 0 {
			ids = append(ids, parsed...)
		}
	}
	return ids
}

func assertForgetIDs(t *testing.T, forgetIDs, firstSnapshots, secondSnapshots []string) {
	t.Helper()
	if len(forgetIDs) == 0 {
		t.Fatal("successful prune did not invoke restic forget")
	}
	for _, snapshotID := range firstSnapshots {
		if !containsString(forgetIDs, snapshotID) {
			t.Fatalf("forget args %v missing first-run snapshot %s", forgetIDs, snapshotID)
		}
	}
	for _, snapshotID := range secondSnapshots {
		if containsString(forgetIDs, snapshotID) {
			t.Fatalf("forget args %v included latest-run snapshot %s", forgetIDs, snapshotID)
		}
	}
}

func assertPruneSuccessTombstonesOlder(t *testing.T, h *testHarness, firstRunID, secondRunID string) {
	t.Helper()
	// Successful prune tombstones the older record and removes its snapshots.
	entriesBefore := h.records()
	firstSnapshots := snapshotIDsForRun(entriesBefore, firstRunID)
	secondSnapshots := snapshotIDsForRun(entriesBefore, secondRunID)
	if len(firstSnapshots) == 0 || len(secondSnapshots) == 0 {
		t.Fatalf("snapshot IDs missing: first=%v second=%v", firstSnapshots, secondSnapshots)
	}
	resticLogPath := filepath.Join(h.stateDir, "restic.log")
	logBefore, err := os.ReadFile(resticLogPath)
	if err != nil {
		t.Fatal(err)
	}
	success := h.runFudge("prune", nil, nil)
	if success.exitCode != 0 {
		t.Fatalf("prune failed: %s %s", success.stdout, success.stderr)
	}
	assertForgetIDs(t, forgetIDsInLog(t, resticLogPath, logBefore), firstSnapshots, secondSnapshots)
	entries := h.records()
	kept := 0
	for _, entry := range entries {
		if entry.RunID == secondRunID {
			if entry.Record.TombstonedAt != "" {
				t.Fatal("latest committed run was tombstoned")
			}
			kept++
		}
		if entry.RunID == firstRunID && entry.Record.TombstonedAt == "" {
			t.Fatal("older run not tombstoned")
		}
	}
	if kept != 1 {
		t.Fatalf("latest record missing after prune: %+v", entries)
	}
	// Snapshot state should only contain second run's snapshots.
	var state struct {
		Snapshots []struct {
			Tags []string `json:"tags"`
		} `json:"snapshots"`
	}
	data, err := os.ReadFile(filepath.Join(h.stateDir, "restic_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	for _, snapshot := range state.Snapshots {
		if strings.Contains(strings.Join(snapshot.Tags, ","), firstRunID) {
			t.Fatalf("pruned run snapshot still present: %+v", snapshot)
		}
	}
}
