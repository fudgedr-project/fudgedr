package backup_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPruneStateCallersAcceptHistoricalKey(t *testing.T) {
	t.Parallel()
	fake, _ := NewFlowFakeS3(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC).Format(http.TimeFormat))
		fake.Handle(w, r)
	}))
	t.Cleanup(server.Close)
	ctx := context.Background()
	store, err := s3store.NewStore(ctx, server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	oldPub, oldPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-a", "prune", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state := s3store.PruneState{Status: "success", Timestamp: "2026-01-15T00:00:00Z", PrunedRuns: []string{"run-a"}}
	if err := s3store.SavePruneStateSigned(ctx, store, oldPriv, state, lease); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Store: store, PublicKey: newPub, PrivateKey: newPriv,
		HistoricalKeys: []s3store.HistoricalKey{{PublicKey: oldPub, RevokedAt: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)}},
	}
	loaded, err := backup.LoadPriorPruneState(ctx, rt)
	if err != nil || loaded == nil || loaded.Status != "success" || len(loaded.PrunedRuns) != 1 {
		t.Fatalf("loadPriorPruneState historical = %+v err=%v", loaded, err)
	}
	status := &StatusResult{}
	if err := operator.LoadStatusPrune(ctx, rt, status); err != nil || status.Prune == nil || status.Prune.Status != "success" {
		t.Fatalf("loadStatusPrune historical = %+v err=%v", status.Prune, err)
	}
	rt.HistoricalKeys = nil
	if _, err := backup.LoadPriorPruneState(ctx, rt); err == nil {
		t.Fatal("historical prune state accepted without historical key")
	}
}

func TestPruneDryRunDoesNotRequirePrivateKeyAndUsesNoLock(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/xml")
		_, _ = writer.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>bucket</Name><Prefix>project/prod/runs/</Prefix><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>
</ListBucketResult>`))
	}))
	defer server.Close()
	dir := t.TempDir()
	argsLog := filepath.Join(dir, "args.log")
	resticClient := HookRestic(t, FakeResticHook(argsLog, func([]string) (string, string, int) {
		return "", "", 1
	}))
	resticClient.Repo.Endpoint = server.URL
	resticClient.Repo.Bucket = "bucket"
	resticClient.Repo.Project = "project"
	resticClient.Repo.Env = "prod"
	resticClient.Repo.AccessKey = "access"
	resticClient.Repo.SecretKey = "secret"
	resticClient.Repo.Password = "password"
	ctx := context.Background()
	store, err := s3store.NewStore(ctx, server.URL, "bucket", "project/prod", s3store.Credentials{
		AccessKey: "access", SecretKey: "secret", Region: "us-east-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime := &Runtime{
		Config: &config.Config{
			Project:   config.ProjectConfig{Coordinator: "coord"},
			Retention: config.RetentionConfig{KeepLast: 1, KeepFailedDays: 7},
		},
		SourceProject: "project",
		SourceEnv:     "prod",
		LocalMachine:  &uncloudx.MachineInfo{Name: "coord"},
		Store:         store,
		Restic:        resticClient,
		PrivateKey:    nil,
	}
	_, err = RunPrune(ctx, runtime, PruneOptions{DryRun: true})
	if err == nil {
		t.Fatal("expected snapshot failure from fake restic")
	}
	if strings.Contains(err.Error(), "private key") {
		t.Fatalf("dry-run required signing key: %v", err)
	}
	logged, readErr := os.ReadFile(argsLog)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(logged), "--no-lock snapshots") {
		t.Fatalf("dry-run snapshots not read-only: %q", string(logged))
	}
}

func newPruneFlowStore(t *testing.T) (*s3store.Store, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return store, publicKey, privateKey
}

func newPruneFlowRuntime(t *testing.T, store *s3store.Store, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey, resticClient *resticx.Client) *Runtime {
	t.Helper()
	resticClient.Repo.Endpoint = "http://x"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	resticClient.Repo.AccessKey = "k"
	resticClient.Repo.SecretKey = "s"
	resticClient.Repo.Password = "pw"
	return &Runtime{
		Config: &config.Config{
			Project:   config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Retention: config.RetentionConfig{KeepLast: 1, KeepFailedDays: 0},
			Lease:     config.LeaseConfig{TTL: "15m"},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Store:        store, PublicKey: publicKey, PrivateKey: privateKey,
		Restic: resticClient,
	}
}

func pruneLogScript(t *testing.T, snapshotsJSON string) (*resticx.Client, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "restic.log")
	client := HookRestic(t, FakeResticHook(logPath, func(args []string) (string, string, int) {
		if HasResticArg(args, "snapshots") {
			return snapshotsJSON, "", 0
		}
		return "", "", 0
	}))
	return client, logPath
}

func TestPruneUnlocksAfterLeaseBeforeEnsureRepoAndForget(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	oldID := s3store.NewRunID(now.Add(-2 * time.Hour))
	newID := s3store.NewRunID(now)
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(oldID, "aaaaaa01", now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(newID, "aaaaaa02", now)); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "restic.log")
	forgot := false
	resticClient := HookRestic(t, FakeResticHook(logPath, func(args []string) (string, string, int) {
		switch {
		case HasResticArg(args, "forget"):
			forgot = true
			return "", "", 0
		case HasResticArg(args, "snapshots"):
			if forgot {
				return `[{"id":"aaaaaa02"}]`, "", 0
			}
			return `[{"id":"aaaaaa01"},{"id":"aaaaaa02"}]`, "", 0
		default:
			return "", "", 0
		}
	}))
	rt := newPruneFlowRuntime(t, store, publicKey, privateKey, resticClient)
	if _, err := RunPrune(context.Background(), rt, PruneOptions{}); err != nil {
		t.Fatalf("prune failed: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(logged)), "\n")
	indexOf := func(needle string) int {
		for index, line := range lines {
			if strings.Contains(line, needle) {
				return index
			}
		}
		return -1
	}
	unlock := indexOf("unlock")
	ensure := indexOf("cat config")
	forget := indexOf("forget")
	if unlock < 0 || ensure < 0 || forget < 0 {
		t.Fatalf("missing unlock/ensure/forget in calls: %q", string(logged))
	}
	if !(ensure < unlock && unlock < forget) {
		t.Fatalf("unlock order wrong: ensure=%d unlock=%d forget=%d calls=%q", ensure, unlock, forget, string(logged))
	}
}

func TestPruneDoesNotUnlockBeforeLease(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	script, logPath := pruneLogScript(t, `[]`)
	rt := newPruneFlowRuntime(t, store, publicKey, privateKey, script)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "other-owner", "other-run", "prune", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	if _, err := RunPrune(context.Background(), rt, PruneOptions{}); err == nil {
		t.Fatal("expected lease contention failure")
	}
	logged, readErr := os.ReadFile(logPath)
	if readErr == nil && strings.Contains(string(logged), "unlock") {
		t.Fatalf("restic unlock ran without holding lease: %q", string(logged))
	}
}

// Spec: SAF-015
func TestPruneRecoversPreMutationStaleStateBeforeRepositoryMutation(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	runID := s3store.NewRunID(now)
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(runID, "aaaaaa01", now)); err != nil {
		t.Fatal(err)
	}
	stale := StaleQuiesceState()
	stale.Phase = s3store.PhaseStopped
	stale.PriorRunningRecorded = true
	stale.PriorRunningServices = []string{}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &stale); err != nil {
		t.Fatal(err)
	}
	resticClient, _ := pruneLogScript(t, `[{"id":"aaaaaa01"}]`)
	rt := newPruneFlowRuntime(t, store, publicKey, privateKey, resticClient)
	rt.Config.UncloudContext = "ctx"
	if _, err := RunPrune(context.Background(), rt, PruneOptions{}); err != nil {
		t.Fatalf("prune with pre-mutation stale state failed: %v", err)
	}
	recovered, err := LoadTestQuiesceState(context.Background(), store, publicKey)
	if err != nil || recovered == nil || recovered.Phase != s3store.PhaseComplete || recovered.Lifecycle != "stale_quiesce_recovered" {
		t.Fatalf("stale state after prune = %+v err=%v", recovered, err)
	}
}

// Spec: SAF-015
func TestPruneFailsClosedOnStaleMutatedState(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	stale := StaleQuiesceState()
	stale.Operation = s3store.OperationRestore
	stale.Phase = s3store.PhaseMutating
	stale.Mutated = true
	stale.MutatedComponents = []string{"db"}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &stale); err != nil {
		t.Fatal(err)
	}
	resticClient, logPath := pruneLogScript(t, `[]`)
	rt := newPruneFlowRuntime(t, store, publicKey, privateKey, resticClient)
	rt.Config.UncloudContext = "ctx"
	_, err := RunPrune(context.Background(), rt, PruneOptions{})
	if err == nil || !strings.Contains(err.Error(), "operator action") {
		t.Fatalf("prune with stale mutated state error = %v, want fail closed", err)
	}
	if logged, readErr := os.ReadFile(logPath); readErr == nil && strings.Contains(string(logged), "unlock") {
		t.Fatalf("prune unlocked repository despite stale mutated state: %q", string(logged))
	}
	if lease, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || lease != nil {
		t.Fatalf("prune lease not released after stale state failure: %+v err=%v", lease, loadErr)
	}
}

func TestPruneFailsWhenKeptCommittedSnapshotsMissing(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	keptID := s3store.NewRunID(now)
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(keptID, "aaaaaa03", now)); err != nil {
		t.Fatal(err)
	}
	script, logPath := pruneLogScript(t, `[]`)
	rt := newPruneFlowRuntime(t, store, publicKey, privateKey, script)
	result, err := RunPrune(context.Background(), rt, PruneOptions{})
	if err == nil || !strings.Contains(err.Error(), "kept committed run") {
		t.Fatalf("prune with missing kept snapshots = result=%+v err=%v", result, err)
	}
	if result == nil || result.State == nil || result.State.Status != "failed" {
		t.Fatalf("prune failure state = %+v", result)
	}
	entry, loadErr := s3store.LoadRunRecord(context.Background(), store, publicKey, keptID)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if entry.Record.TombstonedAt != "" {
		t.Fatalf("kept committed run was tombstoned: %+v", entry.Record)
	}
	if logged, readErr := os.ReadFile(logPath); readErr == nil && strings.Contains(string(logged), "forget") {
		t.Fatalf("forget ran for missing kept snapshots: %q", string(logged))
	}
	if lease, _, leaseErr := s3store.LoadLease(context.Background(), store); leaseErr != nil || lease != nil {
		t.Fatalf("lease not released: %+v err=%v", lease, leaseErr)
	}
}

func TestAddAllAbsentTombstoneRepairExcludesKeepCommitted(t *testing.T) {
	t.Parallel()
	entries := []s3store.RecordEntry{{
		Valid: true, RunID: "kept",
		Record: s3store.RunRecord{RunID: "kept", Status: s3store.RunStatusCommitted, Components: []s3store.ComponentRecord{{Name: "a", SnapshotID: "aaaaaa0c"}}},
	}}
	plan := s3store.RetentionPlan{KeepCommitted: []string{"kept"}}
	backup.AddAllAbsentTombstoneRepair(&plan, entries, map[string]bool{})
	if len(plan.TombstoneOnly) != 0 {
		t.Fatalf("kept run auto-tombstoned: %v", plan.TombstoneOnly)
	}
}

func pruneMultiComponentRecord(runID string, started time.Time, snapshots map[string]string) s3store.RunRecord {
	record := FlowRecord(runID, "", started)
	template := record.Components[0]
	record.Components = nil
	record.ExpectedComponents = nil
	for _, name := range []string{"cfg", "data", "db"} {
		component := template
		component.Name = name
		component.SnapshotID = snapshots[name]
		record.Components = append(record.Components, component)
		record.ExpectedComponents = append(record.ExpectedComponents, name)
	}
	return record
}

func pruneFailedNoSnapshotRecord(runID string, started time.Time) s3store.RunRecord {
	return s3store.RunRecord{
		Schema: 1, RunID: runID, Project: "p", Env: "e", Status: s3store.RunStatusFailed,
		StartedAt: started.UTC().Format(time.RFC3339), FinishedAt: started.Add(time.Minute).UTC().Format(time.RFC3339),
	}
}

func snapshotJSON(ids ...string) string {
	entries := make([]string, 0, len(ids))
	for _, id := range ids {
		entries = append(entries, `{"id":"`+id+`"}`)
	}
	return "[" + strings.Join(entries, ",") + "]"
}

func savePruneFlowIntent(t *testing.T, store *s3store.Store, privateKey ed25519.PrivateKey, targetRuns, targetSnapshots []string) {
	t.Helper()
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "intent-owner", "intent-run", "prune", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	intent := s3store.PruneIntent{
		Project: "p", Env: "e", TargetRuns: targetRuns, TargetSnapshots: targetSnapshots,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := s3store.SavePruneIntent(ctx, store, privateKey, intent, lease); err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
}

func assertNoForget(t *testing.T, logPath string) {
	t.Helper()
	logged, err := os.ReadFile(logPath)
	if err == nil && strings.Contains(string(logged), "forget") {
		t.Fatalf("restic forget ran unexpectedly: %q", string(logged))
	}
}

func assertPruneIntentRetained(t *testing.T, store *s3store.Store, publicKey ed25519.PublicKey) {
	t.Helper()
	intent, err := s3store.LoadPruneIntent(context.Background(), store, publicKey)
	if err != nil || intent == nil {
		t.Fatalf("prune intent not retained: intent=%+v err=%v", intent, err)
	}
}

func assertRunNotTombstoned(t *testing.T, store *s3store.Store, publicKey ed25519.PublicKey, runID string) {
	t.Helper()
	entry, err := s3store.LoadRunRecord(context.Background(), store, publicKey, runID)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Record.TombstonedAt != "" {
		t.Fatalf("run %s was tombstoned: %+v", runID, entry.Record)
	}
}

func assertRunTombstoned(t *testing.T, store *s3store.Store, publicKey ed25519.PublicKey, runID string) {
	t.Helper()
	entry, err := s3store.LoadRunRecord(context.Background(), store, publicKey, runID)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Record.TombstonedAt == "" {
		t.Fatalf("run %s was not tombstoned: %+v", runID, entry.Record)
	}
}

func assertLeaseReleased(t *testing.T, store *s3store.Store) {
	t.Helper()
	lease, _, err := s3store.LoadLease(context.Background(), store)
	if err != nil || lease != nil {
		t.Fatalf("lease not released: %+v err=%v", lease, err)
	}
}

// Spec: BKP-014
func TestPruneRefusesKeptCommittedRunMissingComponentSnapshot(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	oldID := s3store.NewRunID(now.Add(-2 * time.Hour))
	keptID := s3store.NewRunID(now)
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(oldID, "aaaaaa01", now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	keptRecord := pruneMultiComponentRecord(keptID, now, map[string]string{
		"cfg": "aaaaaa04", "data": "aaaaaa05", "db": "aaaaaa06",
	})
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, keptRecord); err != nil {
		t.Fatal(err)
	}
	script, logPath := pruneLogScript(t, snapshotJSON("aaaaaa01", "aaaaaa04", "aaaaaa05"))
	rt := newPruneFlowRuntime(t, store, publicKey, privateKey, script)
	result, err := RunPrune(context.Background(), rt, PruneOptions{})
	if err == nil || !strings.Contains(err.Error(), "kept committed run") {
		t.Fatalf("prune with missing component snapshot = result=%+v err=%v", result, err)
	}
	if result == nil || result.State == nil || result.State.Status != "failed" {
		t.Fatalf("prune failure state = %+v", result)
	}
	assertNoForget(t, logPath)
	assertRunNotTombstoned(t, store, publicKey, keptID)
	assertRunNotTombstoned(t, store, publicKey, oldID)
	assertLeaseReleased(t, store)
}

// Spec: BKP-012, BKP-014
func TestPruneProceedsWithPartialAndIntactKeptCommittedRuns(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	oldID := s3store.NewRunID(now.Add(-3 * time.Hour))
	middleID := s3store.NewRunID(now.Add(-2 * time.Hour))
	partialID := s3store.NewRunID(now)
	for _, record := range []s3store.RunRecord{
		FlowRecord(oldID, "aaaaaa01", now.Add(-3*time.Hour)),
		FlowRecord(middleID, "aaaaaa07", now.Add(-2*time.Hour)),
		pruneMultiComponentRecord(partialID, now, map[string]string{
			"cfg": "aaaaaa08", "data": "aaaaaa09", "db": "aaaaaa0a",
		}),
	} {
		if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, record); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(t.TempDir(), "restic.log")
	forgot := false
	resticClient := HookRestic(t, FakeResticHook(logPath, func(args []string) (string, string, int) {
		switch {
		case HasResticArg(args, "forget"):
			forgot = true
			return "", "", 0
		case HasResticArg(args, "snapshots"):
			if forgot {
				return snapshotJSON("aaaaaa07", "aaaaaa08", "aaaaaa09"), "", 0
			}
			return snapshotJSON("aaaaaa01", "aaaaaa07", "aaaaaa08", "aaaaaa09"), "", 0
		default:
			return "", "", 0
		}
	}))
	rt := newPruneFlowRuntime(t, store, publicKey, privateKey, resticClient)
	rt.Config.Retention.KeepLast = 2
	result, err := RunPrune(context.Background(), rt, PruneOptions{})
	if err != nil || result == nil || result.State == nil || result.State.Status != "success" {
		t.Fatalf("prune with one partial kept run = result=%+v err=%v", result, err)
	}
	logged, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(logged), "forget") || !strings.Contains(string(logged), "aaaaaa01") {
		t.Fatalf("older run snapshot not forgotten: %q", string(logged))
	}
	assertRunTombstoned(t, store, publicKey, oldID)
	assertRunNotTombstoned(t, store, publicKey, middleID)
	assertRunNotTombstoned(t, store, publicKey, partialID)
	assertLeaseReleased(t, store)
}

// Spec: BKP-014
func TestPruneResumeFailsClosedWhenRemainingCommittedRunUnhealthy(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	targetID := s3store.NewRunID(now.Add(-2 * time.Hour))
	remainingID := s3store.NewRunID(now)
	for _, record := range []s3store.RunRecord{
		FlowRecord(targetID, "aaaaaa01", now.Add(-2*time.Hour)),
		FlowRecord(remainingID, "aaaaaa03", now),
	} {
		if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, record); err != nil {
			t.Fatal(err)
		}
	}
	savePruneFlowIntent(t, store, privateKey, []string{targetID}, []string{"aaaaaa01"})
	script, logPath := pruneLogScript(t, `[]`)
	rt := newPruneFlowRuntime(t, store, publicKey, privateKey, script)
	result, err := RunPrune(context.Background(), rt, PruneOptions{})
	if err == nil || !strings.Contains(err.Error(), "kept committed run") {
		t.Fatalf("resume with unhealthy remaining run = result=%+v err=%v", result, err)
	}
	if result == nil || result.State == nil || result.State.Status != "failed" {
		t.Fatalf("resume failure state = %+v", result)
	}
	assertNoForget(t, logPath)
	assertRunNotTombstoned(t, store, publicKey, targetID)
	assertPruneIntentRetained(t, store, publicKey)
	assertLeaseReleased(t, store)
}

// Spec: BKP-014
func TestPruneResumeRejectsRemainingRunFromUntrustedKey(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	_, otherPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	targetID := s3store.NewRunID(now.Add(-2 * time.Hour))
	remainingID := s3store.NewRunID(now)
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(targetID, "aaaaaa01", now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, otherPrivateKey, FlowRecord(remainingID, "aaaaaa03", now)); err != nil {
		t.Fatal(err)
	}
	savePruneFlowIntent(t, store, privateKey, []string{targetID}, []string{"aaaaaa01"})
	script, logPath := pruneLogScript(t, snapshotJSON("aaaaaa01", "aaaaaa03"))
	rt := newPruneFlowRuntime(t, store, publicKey, privateKey, script)
	result, err := RunPrune(context.Background(), rt, PruneOptions{})
	if err == nil || !strings.Contains(err.Error(), "kept committed run") {
		t.Fatalf("resume with untrusted remaining run = result=%+v err=%v", result, err)
	}
	if result == nil || result.State == nil || result.State.Status != "failed" {
		t.Fatalf("resume failure state = %+v", result)
	}
	assertNoForget(t, logPath)
	assertRunNotTombstoned(t, store, publicKey, targetID)
	assertPruneIntentRetained(t, store, publicKey)
	assertLeaseReleased(t, store)
}

// Spec: BKP-014
func TestPruneResumeTombstonesEmptySnapshotTarget(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	targetID := s3store.NewRunID(now.Add(-2 * time.Hour))
	keptID := s3store.NewRunID(now)
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, pruneFailedNoSnapshotRecord(targetID, now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(keptID, "aaaaaa03", now)); err != nil {
		t.Fatal(err)
	}
	savePruneFlowIntent(t, store, privateKey, []string{targetID}, nil)
	script, logPath := pruneLogScript(t, snapshotJSON("aaaaaa03"))
	rt := newPruneFlowRuntime(t, store, publicKey, privateKey, script)
	result, err := RunPrune(context.Background(), rt, PruneOptions{})
	if err != nil || result == nil || result.State == nil || result.State.Status != "success" {
		t.Fatalf("resume TombstoneOnly target = result=%+v err=%v", result, err)
	}
	assertNoForget(t, logPath)
	assertRunTombstoned(t, store, publicKey, targetID)
	assertRunNotTombstoned(t, store, publicKey, keptID)
	intent, loadErr := s3store.LoadPruneIntent(context.Background(), store, publicKey)
	if loadErr != nil || intent != nil {
		t.Fatalf("prune intent not deleted: intent=%+v err=%v", intent, loadErr)
	}
	assertLeaseReleased(t, store)
}

// Spec: BKP-014
func TestPruneDryRunPendingIntentMatchesResumePlan(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	targetID := s3store.NewRunID(now.Add(-2 * time.Hour))
	keptID := s3store.NewRunID(now)
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(targetID, "aaaaaa01", now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(keptID, "aaaaaa03", now)); err != nil {
		t.Fatal(err)
	}
	savePruneFlowIntent(t, store, privateKey, []string{targetID}, []string{"aaaaaa01"})
	script, logPath := pruneLogScript(t, snapshotJSON("aaaaaa01", "aaaaaa03"))
	rt := newPruneFlowRuntime(t, store, publicKey, nil, script)
	result, err := RunPrune(context.Background(), rt, PruneOptions{DryRun: true})
	if err != nil || result == nil || !result.DryRun || result.Plan == nil {
		t.Fatalf("dry-run with pending intent = result=%+v err=%v", result, err)
	}
	if len(result.Plan.KeepCommitted) != 1 || result.Plan.KeepCommitted[0] != keptID {
		t.Fatalf("dry-run keep_committed = %v, want [%s]", result.Plan.KeepCommitted, keptID)
	}
	if len(result.Plan.PruneCommitted) != 1 || result.Plan.PruneCommitted[0] != targetID {
		t.Fatalf("dry-run prune_committed = %v, want [%s]", result.Plan.PruneCommitted, targetID)
	}
	if len(result.Plan.SnapshotIDs) != 1 || result.Plan.SnapshotIDs[0] != "aaaaaa01" {
		t.Fatalf("dry-run snapshot_ids = %v, want [aaaaaa01]", result.Plan.SnapshotIDs)
	}
	if len(result.Plan.PruneFailed) != 0 || len(result.Plan.TombstoneOnly) != 0 {
		t.Fatalf("dry-run unexpected failed/tombstone targets: %+v", result.Plan)
	}
	assertNoForget(t, logPath)
	assertRunNotTombstoned(t, store, publicKey, targetID)
	assertPruneIntentRetained(t, store, publicKey)
	assertLeaseReleased(t, store)
}

// Spec: BKP-014
func TestPruneDryRunPendingIntentFailsClosed(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	targetID := s3store.NewRunID(now.Add(-2 * time.Hour))
	keptID := s3store.NewRunID(now)
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(targetID, "aaaaaa01", now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(keptID, "aaaaaa03", now)); err != nil {
		t.Fatal(err)
	}
	savePruneFlowIntent(t, store, privateKey, []string{targetID}, []string{"aaaaaa01"})
	script, logPath := pruneLogScript(t, snapshotJSON("aaaaaa01"))
	rt := newPruneFlowRuntime(t, store, publicKey, nil, script)
	result, err := RunPrune(context.Background(), rt, PruneOptions{DryRun: true})
	if err == nil || !strings.Contains(err.Error(), "kept committed run") {
		t.Fatalf("dry-run with unhealthy pending intent = result=%+v err=%v", result, err)
	}
	if strings.Contains(err.Error(), "private key") {
		t.Fatalf("dry-run required signing key: %v", err)
	}
	assertNoForget(t, logPath)
	assertRunNotTombstoned(t, store, publicKey, targetID)
	assertPruneIntentRetained(t, store, publicKey)
	assertLeaseReleased(t, store)
}

// Spec: BKP-014
func TestPruneDryRunWithoutIntentMatchesRetentionGuards(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	keptID := s3store.NewRunID(now)
	oldID := s3store.NewRunID(now.Add(-2 * time.Hour))
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(keptID, "aaaaaa03", now)); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(oldID, "aaaaaa01", now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	script, logPath := pruneLogScript(t, snapshotJSON("aaaaaa01"))
	rt := newPruneFlowRuntime(t, store, publicKey, nil, script)
	result, err := RunPrune(context.Background(), rt, PruneOptions{DryRun: true})
	if err == nil || !strings.Contains(err.Error(), "kept committed run") {
		t.Fatalf("dry-run with corrupt kept run = result=%+v err=%v", result, err)
	}
	assertNoForget(t, logPath)
	assertRunNotTombstoned(t, store, publicKey, oldID)
	assertLeaseReleased(t, store)
}

// Spec: BKP-014
func TestPruneDryRunWithoutIntentPlansTombstoneRepair(t *testing.T) {
	t.Parallel()
	store, publicKey, privateKey := newPruneFlowStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	keptID := s3store.NewRunID(now)
	failedID := s3store.NewRunID(now.Add(-time.Hour))
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(keptID, "aaaaaa03", now)); err != nil {
		t.Fatal(err)
	}
	failedRecord := FlowRecord(failedID, "aaaaaa0b", now.Add(-time.Hour))
	failedRecord.Status = s3store.RunStatusFailed
	failedRecord.Verification.OK = false
	failedRecord.ResticCheck.OK = false
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, failedRecord); err != nil {
		t.Fatal(err)
	}
	script, logPath := pruneLogScript(t, snapshotJSON("aaaaaa03"))
	rt := newPruneFlowRuntime(t, store, publicKey, nil, script)
	rt.Config.Retention.KeepFailedDays = 7
	result, err := RunPrune(context.Background(), rt, PruneOptions{DryRun: true})
	if err != nil || result == nil || result.Plan == nil {
		t.Fatalf("dry-run tombstone repair = result=%+v err=%v", result, err)
	}
	if len(result.Plan.TombstoneOnly) != 1 || result.Plan.TombstoneOnly[0] != failedID {
		t.Fatalf("dry-run tombstone_only = %v, want [%s]", result.Plan.TombstoneOnly, failedID)
	}
	if len(result.Plan.KeepCommitted) != 1 || result.Plan.KeepCommitted[0] != keptID {
		t.Fatalf("dry-run keep_committed = %v, want [%s]", result.Plan.KeepCommitted, keptID)
	}
	assertNoForget(t, logPath)
	assertLeaseReleased(t, store)
}
