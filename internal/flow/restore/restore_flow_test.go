package restore_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func reviewRestoreScript(t *testing.T) *resticx.Client {
	t.Helper()
	return HookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, _, _ io.Writer) (int, error) {
		target := ""
		for index := 0; index+1 < len(args); index++ {
			if args[index] == "--target" {
				target = args[index+1]
			}
		}
		dir := filepath.Join(target, "data", "target")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return 1, err
		}
		if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("new"), 0o600); err != nil {
			return 1, err
		}
		return 0, nil
	})
}

func reviewPathManifest(t *testing.T) *s3store.VerificationManifest {
	t.Helper()
	source := filepath.Join(t.TempDir(), "manifest")
	if err := os.MkdirAll(source, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "file.txt"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := drivers.TreeManifest(source)
	if err != nil {
		t.Fatal(err)
	}
	return manifest
}

func TestDatabaseRunRecordUncompressedBytesWriteAndLegacyRules(t *testing.T) {
	t.Parallel()
	_, store := NewReviewFlowStore(t, nil)
	ctx := context.Background()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	record := s3store.RunRecord{
		Schema: 1, RunID: "20260101T000000Z-aaaaaa", Project: "p", Env: "e", Status: s3store.RunStatusCommitted,
		StartedAt: "2026-01-01T00:00:00Z", FinishedAt: "2026-01-01T00:01:00Z",
		ExpectedComponents: []string{"db"},
		Components: []s3store.ComponentRecord{{
			Name: "db", Host: "h", Type: "postgres", SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
			DBEngine: "postgres", DBVersion: "16.4", Image: "postgres:16", Database: "app", GlobalsPolicy: "iac",
			Manifest: &s3store.VerificationManifest{Version: 2, Empty: true, StreamSHA256: strings.Repeat("a", 64)},
		}},
		ResticCheck:  s3store.ResticCheck{Performed: true, OK: true},
		Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, record); err == nil || !strings.Contains(err.Error(), "requires uncompressed_bytes") {
		t.Fatalf("missing uncompressed_bytes write error = %v", err)
	}
	negative := int64(-1)
	record.Components[0].UncompressedBytes = &negative
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, record); err == nil || !strings.Contains(err.Error(), "non-negative") {
		t.Fatalf("negative uncompressed_bytes write error = %v", err)
	}
	record.Components[0].UncompressedBytes = nil
	legacyData, err := sign.SignEnvelope(privateKey, "run_record", record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.RunKey(record.RunID), legacyData, "application/json"); err != nil {
		t.Fatal(err)
	}
	legacy, err := s3store.LoadRunRecord(ctx, store, publicKey, record.RunID)
	if err != nil || !legacy.Valid || !legacy.Eligible() {
		t.Fatalf("legacy record without uncompressed_bytes = %+v err=%v", legacy, err)
	}
	zero := int64(0)
	record.RunID = "20260102T000000Z-bbbbbb"
	record.Components[0].UncompressedBytes = &zero
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, record); err != nil {
		t.Fatalf("zero uncompressed_bytes write: %v", err)
	}
	stored, err := s3store.LoadRunRecord(ctx, store, publicKey, record.RunID)
	if err != nil || !stored.Valid || !stored.Eligible() || stored.Record.Components[0].UncompressedBytes == nil || *stored.Record.Components[0].UncompressedBytes != 0 {
		t.Fatalf("zero uncompressed_bytes record = %+v err=%v", stored, err)
	}
}

// Spec: RST-001, SAF-016
func TestReviewRestoreWriteAheadFailureKeepsPreMutationClassification(t *testing.T) {
	t.Parallel()
	failure := &ReviewStoreFailure{FailPut: func(key string, body []byte) bool {
		return strings.Contains(key, "state/quiesce.json") && strings.Contains(string(body), `"phase": "mutating"`)
	}}
	_, store := NewReviewFlowStore(t, failure)
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease := ReviewLease(t, store)
	targetDir := filepath.Join(t.TempDir(), "data", "target")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	driver := config.DriverConfig{Type: "path", Host: "h", Service: "web", Path: targetDir}
	manifest := reviewPathManifest(t)
	resticClient := reviewRestoreScript(t)
	resticClient.Repo.Endpoint = "http://x"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	rt := &Runtime{
		Config:        &config.Config{Drivers: map[string]config.DriverConfig{"cfg": driver}},
		SourceProject: "p", SourceEnv: "e", Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Restic: resticClient,
	}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore, OperationID: "op-1",
		TargetContext: "ctx", Services: []string{"web"}, Owner: "owner", Coordinator: "h", Phase: s3store.PhaseStopped,
	}
	target := restore.MappedTarget{
		TargetName: "cfg", Driver: driver,
		Source: s3store.ComponentRecord{
			Name: "cfg", Host: "h", Type: "path", MediaKind: "path",
			SnapshotID: "00000001", Path: "/data/target", Manifest: manifest,
		},
		Outcome: &drivers.PreflightOutcome{
			Component: "cfg", Host: "h", Type: "path", SnapshotID: "00000001",
			Path: targetDir, StagingRoot: filepath.Dir(targetDir), Manifest: manifest,
		},
	}
	result := &RestoreResult{}
	outcome, err := restore.RestoreLocalOne(context.Background(), rt, lease, state, result, target, RestoreOptions{Profile: "restore"}, "op-1", false)
	if err == nil {
		t.Fatal("expected write-ahead persist failure")
	}
	if outcome.Mutated || state.Mutated || len(state.MutatedComponents) != 0 || len(result.MutatedComponents) != 0 {
		t.Fatalf("mutation classification not restored: outcome=%+v state=%+v result=%+v", outcome, state, result)
	}
	scratch := drivers.ScratchResource("cfg", "path", target.Outcome, "op-1")
	safety := drivers.SafetyResource("cfg", "path", target.Outcome, "op-1")
	if scratch == "" || safety == "" {
		t.Fatal("expected deterministic scratch and safety resources")
	}
	if !slices.Contains(state.ScratchResources, scratch) || !slices.Contains(state.SafetyResources, safety) {
		t.Fatalf("staging resources dropped: state=%+v", state)
	}
	loaded, err := LoadTestQuiesceState(context.Background(), store, publicKey)
	if err != nil || loaded == nil {
		t.Fatalf("load persisted state: %v %+v", err, loaded)
	}
	if loaded.Phase != s3store.PhaseStaging || loaded.Mutated {
		t.Fatalf("persisted staging state = %+v", loaded)
	}
	if !slices.Contains(loaded.ScratchResources, scratch) || !slices.Contains(loaded.SafetyResources, safety) {
		t.Fatalf("persisted staging resources missing: %+v", loaded)
	}
}

func TestReviewPeerWriteAheadFailureKeepsPreMutationClassification(t *testing.T) {
	t.Parallel()
	failure := &ReviewStoreFailure{FailPut: func(key string, body []byte) bool {
		return strings.Contains(key, "state/quiesce.json") && strings.Contains(string(body), `"phase": "mutating"`)
	}}
	_, store := NewReviewFlowStore(t, failure)
	lease := ReviewLease(t, store)
	rt := &Runtime{Store: store, SourceProject: "p", SourceEnv: "e"}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore, OperationID: "op-1",
		TargetContext: "ctx", Services: []string{"web"}, Owner: "owner", Coordinator: "h", Phase: s3store.PhaseStopped,
	}
	target := restore.MappedTarget{
		TargetName: "data", Driver: config.DriverConfig{Type: "volume", Host: "peer-host", Service: "files", Volume: "data"},
		Source: s3store.ComponentRecord{Name: "data", Host: "peer-host", Type: "volume", MediaKind: "volume", SnapshotID: "00000001"},
		Outcome: &drivers.PreflightOutcome{
			Component: "data", Host: "peer-host", Type: "volume", SnapshotID: "00000001",
			ContainerID: "files-b", Mountpoint: "/mnt/data", VolumeName: "data",
		},
	}
	result := &RestoreResult{}
	_, err := restore.RestorePeerOne(context.Background(), rt, lease, state, result, target, RestoreOptions{Profile: "restore"}, "op-1", false)
	if err == nil {
		t.Fatal("expected peer write-ahead persist failure")
	}
	if state.Mutated || len(state.MutatedComponents) != 0 {
		t.Fatalf("peer mutation classification not restored: %+v", state)
	}
	if len(state.ScratchResources) == 0 || len(state.SafetyResources) == 0 {
		t.Fatalf("peer staging resources dropped: %+v", state)
	}
}

// Spec: SAF-015
func TestReviewStaleQuiesceFailureClassification(t *testing.T) {
	t.Parallel()
	_, store := NewReviewFlowStore(t, nil)
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease := ReviewLease(t, store)
	stale := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "h",
		Timestamp:        "2026-04-01T12:00:00Z",
		ScratchResources: []string{"path:h:/tmp/.fudge-staging-op-1-db"}, SafetyResources: []string{"db:postgres:h:cid:fudge_safety_db"},
	}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &stale); err != nil {
		t.Fatal(err)
	}
	startCalls := 0
	rt := &Runtime{
		Config: &config.Config{UncloudContext: "ctx"}, Store: store,
		PublicKey: publicKey, PrivateKey: privateKey,
		LocalMachine: &uncloudx.MachineInfo{Name: "h"},
		QuiesceStart: func(context.Context, []string, time.Duration) error {
			startCalls++
			return errors.New("start failed")
		},
		RetrySleep: func(context.Context, time.Duration) error { return nil },
	}
	state := &s3store.QuiesceState{Project: "p", Env: "e", RunID: "op-1", Services: []string{"web"}}
	err := backup.HandleStaleQuiesce(context.Background(), rt, lease, state)
	var failure *core.StaleQuiesceFailure
	if !errors.As(err, &failure) || !failure.CleanupRequired || len(failure.Services) != 1 {
		t.Fatalf("stale cleanup failure = %#v", err)
	}
	if !slices.Contains(state.ScratchResources, "path:h:/tmp/.fudge-staging-op-1-db") || !slices.Contains(state.SafetyResources, "db:postgres:h:cid:fudge_safety_db") {
		t.Fatalf("stale resources not merged for cleanup: %+v", state)
	}
	loaded, etag, err := LoadTestQuiesceStateWithETag(context.Background(), store, publicKey)
	if err != nil || loaded == nil {
		t.Fatalf("load stale state: %v %+v", err, loaded)
	}
	loaded.Mutated = true
	loaded.MutatedComponents = []string{"web"}
	loaded.Phase = s3store.PhaseFailed
	loaded.ETag = etag
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, loaded); err != nil {
		t.Fatal(err)
	}
	before := startCalls
	err = backup.HandleStaleQuiesce(context.Background(), rt, lease, state)
	if !errors.As(err, &failure) || failure.CleanupRequired {
		t.Fatalf("fail-closed stale error = %#v", err)
	}
	if startCalls != before {
		t.Fatal("fail-closed stale state attempted quiesce start")
	}
}

func TestMultiComponentRestoreKeepsMutatingPhaseDuringLaterStaging(t *testing.T) {
	t.Parallel()
	_, store := NewReviewFlowStore(t, nil)
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease := ReviewLease(t, store)
	rt := &Runtime{Store: store, PublicKey: publicKey, PrivateKey: privateKey, SourceProject: "p", SourceEnv: "e"}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "owner", Coordinator: "h",
	}
	if err := restore.PersistRestoreState(context.Background(), rt, lease, state, s3store.PhaseStopped); err != nil {
		t.Fatal(err)
	}
	state.Mutated = true
	state.MutatedComponents = []string{"db"}
	if err := restore.PersistRestoreState(context.Background(), rt, lease, state, s3store.PhaseMutating); err != nil {
		t.Fatal(err)
	}
	targetDir := filepath.Join(t.TempDir(), "data", "target")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := restore.MappedTarget{
		TargetName: "cfg", Driver: config.DriverConfig{Type: "path", Host: "h", Service: "web", Path: targetDir},
		Outcome: &drivers.PreflightOutcome{
			Component: "cfg", Host: "h", Type: "path", Path: targetDir, StagingRoot: filepath.Dir(targetDir),
		},
	}
	if err := restore.RecordStagingResources(context.Background(), rt, lease, state, target, "op-1"); err != nil {
		t.Fatalf("record later component staging: %v", err)
	}
	loaded, err := LoadTestQuiesceState(context.Background(), store, publicKey)
	if err != nil || loaded == nil {
		t.Fatalf("load state after staging: %+v err=%v", loaded, err)
	}
	if loaded.Phase != s3store.PhaseMutating || !loaded.Mutated || len(loaded.MutatedComponents) != 1 || loaded.MutatedComponents[0] != "db" {
		t.Fatalf("state after later component staging = %+v", loaded)
	}
	state.MutatedComponents = []string{"db", "peer"}
	state.Mutated = true
	if err := restore.ClearPeerUnmutatedState(context.Background(), rt, lease, state, "peer", "", "", errors.New("peer failed before mutation")); err != nil {
		t.Fatalf("clear peer unmutated state: %v", err)
	}
	loaded, err = LoadTestQuiesceState(context.Background(), store, publicKey)
	if err != nil || loaded == nil {
		t.Fatalf("load state after peer clear: %+v err=%v", loaded, err)
	}
	if loaded.Phase != s3store.PhaseMutating || !loaded.Mutated || len(loaded.MutatedComponents) != 1 || loaded.MutatedComponents[0] != "db" {
		t.Fatalf("state after clearing unmutated peer = %+v", loaded)
	}
	leaseInfo, _, err := s3store.LoadLease(context.Background(), store)
	if err != nil || leaseInfo == nil {
		t.Fatalf("load active lease: %+v err=%v", leaseInfo, err)
	}
	now := time.Now().UTC()
	if action, reason := s3store.ClassifyStaleStateFor(loaded, "ctx", leaseInfo, now); action != s3store.StaleNone {
		t.Fatalf("active multi-component state classified %s: %s", action, reason)
	}
	if action, reason := s3store.ClassifyStaleStateFor(loaded, "ctx", nil, now); action != s3store.StaleFailClosed || strings.Contains(reason, "malformed") || !strings.Contains(reason, "after mutation") {
		t.Fatalf("crashed multi-component state classified %s: %s", action, reason)
	}
}

func TestReviewPreMutationNoQuiesceFailurePersistsCompleteNoop(t *testing.T) {
	t.Parallel()
	_, store := NewReviewFlowStore(t, nil)
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease := ReviewLease(t, store)
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRecover, OperationID: "op-1",
		TargetContext: "ctx", Services: []string{"web"}, Owner: "owner", Coordinator: "h", Phase: s3store.PhasePrepared,
	}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, state); err != nil {
		t.Fatal(err)
	}
	result := &RestoreResult{Profile: "recover"}
	rt := &Runtime{Store: store, PublicKey: publicKey, PrivateKey: privateKey}
	plan := restore.PrepareRestoreFailure(rt, state, result, nil, errors.New("revalidate failed"))
	if plan.Kind != restore.RestoreFailurePreMutation || plan.CleanupRequired {
		t.Fatalf("plan = %+v", plan)
	}
	state.Lifecycle = "pre_mutation_noop"
	result.Lifecycle = "pre_mutation_noop"
	restore.PersistRestoreTerminalNoopState(context.Background(), rt, lease, state)
	loaded, err := LoadTestQuiesceState(context.Background(), store, publicKey)
	if err != nil || loaded == nil {
		t.Fatalf("load state: %v %+v", err, loaded)
	}
	if loaded.Phase != s3store.PhaseComplete || loaded.Lifecycle != "pre_mutation_noop" || loaded.Mutated {
		t.Fatalf("persisted no-op state = %+v", loaded)
	}
}

func TestReviewLeaseReleaseBoundedRetryAndFailureSurface(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32
	failure := &ReviewStoreFailure{FailPut: func(key string, body []byte) bool {
		if !strings.Contains(key, "locks/lease.json") || !bytes.Contains(body, []byte(`"released": true`)) {
			return false
		}
		return attempts.Add(1) <= 2
	}}
	_, store := NewReviewFlowStore(t, failure)
	lease := ReviewLease(t, store)
	rt := &Runtime{Store: store, RetrySleep: func(context.Context, time.Duration) error { return nil }}
	if err := core.ReleaseLeaseBounded(context.Background(), rt, lease); err != nil {
		t.Fatalf("bounded release retry failed: %v", err)
	}
	if info, _, err := s3store.LoadLease(context.Background(), store); err != nil || info != nil {
		t.Fatalf("lease still present after retry: %+v err=%v", info, err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("release attempts = %d, want 3", attempts.Load())
	}

	alwaysFail := &ReviewStoreFailure{FailPut: func(key string, body []byte) bool {
		return strings.Contains(key, "locks/lease.json") && bytes.Contains(body, []byte(`"released": true`))
	}}
	_, failingStore := NewReviewFlowStore(t, alwaysFail)
	failingLease, err := s3store.AcquireLease(context.Background(), failingStore, "p", "e", "owner", "op-2", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	failingPublicKey, failingPrivateKey := QuiesceSigningKeys(t)
	failingRuntime := &Runtime{Store: failingStore, PublicKey: failingPublicKey, PrivateKey: failingPrivateKey, RetrySleep: func(context.Context, time.Duration) error { return nil }}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-2", Operation: s3store.OperationRestore,
		OperationID: "op-2", TargetContext: "ctx", Services: []string{"web"},
		Owner: "owner", Coordinator: "h",
	}
	result := &RestoreResult{Success: true}
	var finalized *RestoreResult
	opts := RestoreOptions{Finalize: func(_ context.Context, value *RestoreResult) error {
		finalized = value
		return nil
	}}
	_, finishErr := restore.FinishRestore(context.Background(), failingRuntime, failingLease, state, result, opts, nil, nil, false, nil)
	if finishErr != nil {
		t.Fatalf("post-completion release failure surfaced: %v", finishErr)
	}
	if !result.Success || result.Error != "" {
		t.Fatalf("result did not keep post-completion success: %+v", result)
	}
	if len(result.Warnings) == 0 || !strings.Contains(strings.Join(result.Warnings, "; "), "lease release failed") {
		t.Fatalf("result missing post-completion release warning: %+v", result.Warnings)
	}
	if finalized == nil || !finalized.Success || finalized.Error != "" || len(finalized.Warnings) == 0 {
		t.Fatalf("finalize result did not keep post-completion success: %+v", finalized)
	}
	if state.Phase != s3store.PhaseComplete {
		t.Fatalf("state phase = %q, want complete", state.Phase)
	}
}

// Spec: SAF-002
func TestReleaseLeaseBoundedRetryScheduleAndFastFail(t *testing.T) {
	t.Parallel()
	failure := &ReviewStoreFailure{FailPut: func(key string, body []byte) bool {
		return strings.Contains(key, "locks/lease.json") && bytes.Contains(body, []byte(`"released": true`))
	}}
	_, store := NewReviewFlowStore(t, failure)
	lease := ReviewLease(t, store)
	var delays []time.Duration
	rt := &Runtime{Store: store, RetrySleep: func(ctx context.Context, delay time.Duration) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		delays = append(delays, delay)
		return nil
	}}
	err := core.ReleaseLeaseBounded(context.Background(), rt, lease)
	if err == nil {
		t.Fatal("always-failing lease release succeeded")
	}
	if errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("transient release failure misreported lease lost: %v", err)
	}
	if len(delays) != 5 {
		t.Fatalf("retry delays = %v, want 5 delays", delays)
	}
	wantDelays := []time.Duration{200 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second}
	for index, want := range wantDelays {
		if delays[index] != want {
			t.Fatalf("retry delays = %v, want %v", delays, wantDelays)
		}
	}

	_, fastStore := NewReviewFlowStore(t, nil)
	fastLease := ReviewLease(t, fastStore)
	if err := fastLease.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	otherLease, err := s3store.AcquireLease(context.Background(), fastStore, "p", "e", "other-owner", "op-2", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_ = otherLease
	fastSleeps := 0
	fastRuntime := &Runtime{Store: fastStore, RetrySleep: func(context.Context, time.Duration) error {
		fastSleeps++
		return nil
	}}
	fastErr := core.ReleaseLeaseBounded(context.Background(), fastRuntime, fastLease)
	if !errors.Is(fastErr, s3store.ErrLeaseLost) {
		t.Fatalf("foreign owner release error = %v, want ErrLeaseLost", fastErr)
	}
	if fastSleeps != 0 {
		t.Fatalf("lease lost fast-fail slept %d times", fastSleeps)
	}
}

// Spec: SAF-002
func TestReleaseLeaseBoundedRetriesAfterHeartbeatCancelsContext(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32
	failure := &ReviewStoreFailure{FailPut: func(key string, body []byte) bool {
		if !strings.Contains(key, "locks/lease.json") || !bytes.Contains(body, []byte(`"released": true`)) {
			return false
		}
		return attempts.Add(1) <= 1
	}}
	_, store := NewReviewFlowStore(t, failure)
	lease := ReviewLease(t, store)
	operationCtx := lease.StartHeartbeat(context.Background())
	sleeps := 0
	rt := &Runtime{Store: store, RetrySleep: func(ctx context.Context, _ time.Duration) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		sleeps++
		return nil
	}}
	if err := core.ReleaseLeaseBounded(operationCtx, rt, lease); err != nil {
		t.Fatalf("bounded release after heartbeat cancellation failed: %v", err)
	}
	if !errors.Is(operationCtx.Err(), context.Canceled) {
		t.Fatalf("heartbeat did not cancel operation context: %v", operationCtx.Err())
	}
	if attempts.Load() != 2 || sleeps != 1 {
		t.Fatalf("attempts=%d sleeps=%d, want 2 attempts and 1 sleep", attempts.Load(), sleeps)
	}
	if info, _, err := s3store.LoadLease(context.Background(), store); err != nil || info != nil {
		t.Fatalf("lease still present after retry: %+v err=%v", info, err)
	}
}

func TestReviewLiveDrillFinalizeRedactsPayload(t *testing.T) {
	t.Parallel()
	rt := &Runtime{Secrets: &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "super-secret-password"}}}
	result := &RestoreResult{
		Profile: "restore", Success: true, SourceRunID: "run-1",
		Error:  "failed super-secret-password",
		Checks: []s3store.CheckResult{{Component: "db", Detail: "detail super-secret-password"}},
		Verification: s3store.Verification{
			OK: true, Errors: []string{"verify super-secret-password"},
		},
	}
	var output bytes.Buffer
	err := drill.EmitFinalizeResult(context.Background(), rt, LiveDrillHostOptions{AttemptID: "attempt-1", LiveContext: "ctx"}, result, &output)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(output.String())
	if !strings.HasPrefix(line, drill.FinalizePrefix) {
		t.Fatalf("finalize output = %q", line)
	}
	if strings.Contains(line, "super-secret-password") || !strings.Contains(line, "[REDACTED]") {
		t.Fatalf("finalize output not redacted: %s", line)
	}
	var decoded RestoreResult
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, drill.FinalizePrefix)), &decoded); err != nil {
		t.Fatalf("decode finalize payload: %v", err)
	}
	if strings.Contains(decoded.Error, "super-secret-password") || strings.Contains(decoded.Verification.Errors[0], "super-secret-password") {
		t.Fatalf("decoded finalize payload leaked secret: %+v", decoded)
	}
}

// Spec: BKP-008
func TestReviewPostgresTarValidationHonorsDumpParse(t *testing.T) {
	t.Parallel()
	sum := sha256.Sum256([]byte("PAYLOAD"))
	encoded := hex.EncodeToString(sum[:])
	cases := []struct {
		name    string
		entries [][2]string
		wantErr string
	}{
		{name: "duplicate globals", entries: [][2]string{{"globals.sql", "a"}, {"globals.sql", "b"}, {"db.dump", "PAYLOAD"}}, wantErr: "duplicate"},
		{name: "duplicate db.dump", entries: [][2]string{{"db.dump", "PAYLOAD"}, {"db.dump", "PAYLOAD"}}, wantErr: "duplicate"},
		{name: "missing db.dump", entries: [][2]string{{"globals.sql", "a"}}, wantErr: "missing db.dump"},
		{name: "valid", entries: [][2]string{{"globals.sql", "a"}, {"db.dump", "PAYLOAD"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt := ReviewTarRuntime(t, ReviewTarBytes(t, tc.entries))
			rt.Config.Validation.DumpParse = true
			component := ReviewTarComponentWithGlobals(encoded, "a")
			err := backup.ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("valid tar rejected with dump_parse=true: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
	t.Run("disabled validates structure without docker validator", func(t *testing.T) {
		t.Parallel()
		rt := ReviewTarRuntime(t, ReviewTarBytes(t, [][2]string{{"globals.sql", "a"}, {"db.dump", "PAYLOAD"}}))
		component := ReviewTarComponentWithGlobals(encoded, "a")
		if err := backup.ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err != nil {
			t.Fatalf("dump_parse=false should validate tar structure/hash: %v", err)
		}
		duplicate := ReviewTarRuntime(t, ReviewTarBytes(t, [][2]string{{"globals.sql", "a"}, {"globals.sql", "b"}, {"db.dump", "PAYLOAD"}}))
		if err := backup.ValidateDumps(context.Background(), duplicate, []s3store.ComponentRecord{component}); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("dump_parse=false accepted duplicate globals: %v", err)
		}
	})
}

// Spec: DRL-011
func TestReviewDrillMarkerRunIDFallbackAndMarkerWriteError(t *testing.T) {
	t.Parallel()
	if attempt := drill.DrillAttemptFromOffline(nil, "host", "", "attempt-1", errors.New("boom")); attempt.RunID != drill.DrillUnknownRunID {
		t.Fatalf("offline fallback run ID = %q", attempt.RunID)
	}
	if attempt := drill.DrillAttemptFromRestore(&RestoreResult{}, "host", "ctx", "", "attempt-1"); attempt.RunID != drill.DrillUnknownRunID {
		t.Fatalf("live fallback run ID = %q", attempt.RunID)
	}
	_, store := NewReviewFlowStore(t, nil)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runID := s3store.NewRunID(time.Now().UTC())
	record := FlowRecord(runID, "00000001", time.Now().UTC())
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, record); err != nil {
		t.Fatal(err)
	}
	prod := &Runtime{Store: store, PublicKey: publicKey, PrivateKey: privateKey, SourceProject: "p", SourceEnv: "e"}
	if resolved := drill.ResolveDrillRunID(context.Background(), prod, ""); resolved != runID {
		t.Fatalf("resolved drill run ID = %q, want %q", resolved, runID)
	}
	failing := &ReviewStoreFailure{FailPut: func(key string, _ []byte) bool {
		return strings.Contains(key, "drills/live/latest.json")
	}}
	_, failingStore := NewReviewFlowStore(t, failing)
	failingProd := &Runtime{Store: failingStore, PublicKey: publicKey, PrivateKey: privateKey, SourceProject: "p", SourceEnv: "e"}
	if err := drill.RecordFailureLiveAttempt(context.Background(), failingProd, "attempt-1", "host", runID, errors.New("boom")); err == nil {
		t.Fatal("marker write failure was discarded")
	}
}

func TestRecoverStaleCleanupStatePreservesPriorRunningServices(t *testing.T) {
	t.Parallel()
	_, store := NewReviewFlowStore(t, nil)
	lease := ReviewLease(t, store)
	state := &s3store.QuiesceState{Project: "p", Env: "e", RunID: "new"}
	stale := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web", "files"},
		PriorRunningRecorded: true, PriorRunningServices: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "h",
		Timestamp: "2026-04-01T12:00:00Z",
	}
	var started []string
	rt := &Runtime{
		Config: &config.Config{UncloudContext: "ctx"}, Store: store,
		QuiesceStartRequired: func(_ context.Context, services []string, _ time.Duration) error {
			started = append([]string{}, services...)
			return errors.New("start failed")
		},
	}
	err := restore.RecoverStaleCleanupState(context.Background(), rt, lease, state, stale, "stale")
	var failure *core.StaleQuiesceFailure
	if !errors.As(err, &failure) || !failure.CleanupRequired {
		t.Fatalf("error = %v, want cleanupRequired stale failure", err)
	}
	if !slices.Equal(started, []string{"web"}) || !slices.Equal(failure.Services, []string{"web"}) {
		t.Fatalf("stale cleanup services started=%v failure=%v, want prior-running [web]", started, failure.Services)
	}
}

func TestHandleRevalidationFailureRunsDetachedCleanupWithPriorRunningServices(t *testing.T) {
	_, store := NewReviewFlowStore(t, nil)
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease := ReviewLease(t, store)
	stale := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web", "files"},
		PriorRunningRecorded: true, PriorRunningServices: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "h",
		Timestamp: "2026-04-01T12:00:00Z",
	}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &stale); err != nil {
		t.Fatal(err)
	}
	previousRunner := core.CleanupDetachedRunner
	var captured CleanupRequest
	calls := 0
	core.CleanupDetachedRunner = func(_ context.Context, req CleanupRequest, wait bool) error {
		calls++
		captured = req
		return nil
	}
	defer func() { core.CleanupDetachedRunner = previousRunner }()
	rt := &Runtime{
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{UncloudContext: "ctx"},
		QuiesceStartRequired: func(context.Context, []string, time.Duration) error {
			return errors.New("start failed")
		},
	}
	state := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web", "files"},
		Phase: s3store.PhasePrepared, Owner: "owner", Coordinator: "h",
	}
	cleanupPending, err := restore.HandleRevalidationFailure(context.Background(), rt, lease, state, true)
	if err == nil {
		t.Fatal("stale revalidation failure was not surfaced")
	}
	if cleanupPending {
		t.Fatal("completed detached cleanup reported pending")
	}
	if calls != 1 || !slices.Equal(captured.Services, []string{"web"}) || !captured.ServicesStopped {
		t.Fatalf("detached cleanup request = %+v calls=%d, want prior-running [web]", captured, calls)
	}
}

func TestStaleRestoreFailurePersistsPriorRunningServices(t *testing.T) {
	_, store := NewReviewFlowStore(t, nil)
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease := ReviewLease(t, store)
	stale := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web", "files"},
		PriorRunningRecorded: true, PriorRunningServices: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "h",
		Timestamp: "2026-04-01T12:00:00Z",
	}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &stale); err != nil {
		t.Fatal(err)
	}
	previousRunner := core.CleanupDetachedRunner
	core.CleanupDetachedRunner = func(_ context.Context, _ CleanupRequest, _ bool) error { return nil }
	defer func() { core.CleanupDetachedRunner = previousRunner }()
	rt := &Runtime{
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{UncloudContext: "ctx"},
		QuiesceStartRequired: func(context.Context, []string, time.Duration) error {
			return errors.New("start failed")
		},
	}
	state := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web", "files"},
		Phase: s3store.PhasePrepared, Owner: "owner", Coordinator: "h",
	}
	err := restore.RecoverStaleCleanupState(context.Background(), rt, lease, state, &stale, "stale")
	var failure *core.StaleQuiesceFailure
	if !errors.As(err, &failure) || !failure.CleanupRequired {
		t.Fatalf("recover stale cleanup error = %v, want cleanupRequired", err)
	}
	result := &RestoreResult{Profile: config.ProfileRestore}
	if !restore.HandlePreMutationCleanup(context.Background(), rt, lease, state, result, failure.Services, failure, false) {
		t.Fatalf("pre-mutation cleanup did not complete: %+v", result)
	}
	loaded, err := LoadTestQuiesceState(context.Background(), store, publicKey)
	if err != nil || loaded == nil {
		t.Fatalf("load persisted stale cleanup state: %+v err=%v", loaded, err)
	}
	if !loaded.PriorRunningRecorded || !slices.Equal(loaded.ServicesToRestart(), []string{"web"}) {
		t.Fatalf("persisted stale cleanup state lost prior-running services: %+v", loaded)
	}
}

func TestQuiesceStartRestartsOnlyPriorRunningServices(t *testing.T) {
	t.Parallel()
	var started []string
	rt := &Runtime{
		Config: &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"web", "files"}}},
		QuiesceStartRequired: func(_ context.Context, services []string, _ time.Duration) error {
			started = append([]string{}, services...)
			return nil
		},
	}
	state := &s3store.QuiesceState{
		Services:             []string{"web", "files"},
		PriorRunningRecorded: true,
		PriorRunningServices: []string{"web"},
	}
	if err := backup.QuiesceStartBackup(context.Background(), rt, state); err != nil {
		t.Fatal(err)
	}
	if len(started) != 1 || started[0] != "web" {
		t.Fatalf("started services = %v, want [web]", started)
	}
	if got := restore.RestoreStateServices(rt, state); len(got) != 1 || got[0] != "web" {
		t.Fatalf("restoreStateServices = %v, want [web]", got)
	}
	legacy := &s3store.QuiesceState{Services: []string{"web", "files"}}
	if got := restore.RestoreStateServices(rt, legacy); len(got) != 2 {
		t.Fatalf("legacy restoreStateServices = %v, want all services", got)
	}
	empty := &s3store.QuiesceState{Services: []string{"web", "files"}, PriorRunningRecorded: true}
	started = nil
	if err := backup.QuiesceStartBackup(context.Background(), rt, empty); err != nil {
		t.Fatal(err)
	}
	if len(started) != 0 {
		t.Fatalf("recorded empty prior-running started %v", started)
	}
}
