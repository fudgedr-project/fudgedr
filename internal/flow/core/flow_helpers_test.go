package core_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/doctor"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCleanupParentCancelReturnsPendingError(t *testing.T) {
	previous := core.CleanupWaitTimeoutDuration()
	core.SetCleanupWaitTimeout(2 * time.Second)
	defer core.SetCleanupWaitTimeout(previous)
	script := filepath.Join(t.TempDir(), "cleanup.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec /bin/sleep 0.2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	err := core.RunSetsidCleanup(ctx, script, nil, true)
	var pending *CleanupPendingError
	if !errors.As(err, &pending) {
		t.Fatalf("expected CleanupPendingError, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("parent cancellation wait took too long: %s", elapsed)
	}
}

func TestAwaitFinalizeAckSelectsContextDone(t *testing.T) {
	t.Parallel()
	reader, writer := io.Pipe()
	defer writer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := drill.AwaitFinalizeAck(ctx, reader)
	if err == nil || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("expected canceled handshake, got %v", err)
	}
}

// Spec: TST-016
func TestPruneCrashRetrySkipsForgetAndTombstonesAbsentRecord(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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
	resticClient := HookRestic(t, FakeResticHook(logPath, func(args []string) (string, string, int) {
		switch {
		case HasResticArg(args, "snapshots"):
			return `[{"id":"aaaaaa02"}]`, "", 0
		case HasResticArg(args, "forget"):
			return "", "", 9
		default:
			return "", "", 0
		}
	}))
	resticClient.Repo.Endpoint = server.URL
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	resticClient.Repo.AccessKey = "k"
	resticClient.Repo.SecretKey = "s"
	resticClient.Repo.Password = "pw"
	rt := &Runtime{
		Config:        &config.Config{Retention: config.RetentionConfig{KeepLast: 1, KeepFailedDays: 0}},
		SourceProject: "p", SourceEnv: "e", LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Restic: resticClient,
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "prune-run", "prune", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err := backup.RunRetentionUnderLease(context.Background(), rt, lease)
	if err != nil {
		t.Fatalf("retention failed: %v", err)
	}
	if state == nil || state.Status != "success" {
		t.Fatalf("unexpected state: %+v", state)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logged), "forget") {
		t.Fatalf("absent snapshot ID triggered forget: %s", string(logged))
	}
	oldEntry, err := s3store.LoadRunRecord(context.Background(), store, publicKey, oldID)
	if err != nil {
		t.Fatal(err)
	}
	if oldEntry.Record.TombstonedAt == "" {
		t.Fatalf("old record with absent snapshot was not tombstoned: %+v", oldEntry.Record)
	}
	newEntry, err := s3store.LoadRunRecord(context.Background(), store, publicKey, newID)
	if err != nil {
		t.Fatal(err)
	}
	if newEntry.Record.TombstonedAt != "" {
		t.Fatalf("kept record was tombstoned: %+v", newEntry.Record)
	}
}

func TestTombstonePrunedRecordsIgnoresInvalidCollision(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	runID := s3store.NewRunID(now.Add(-time.Hour))
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(runID, "aaaaaa03", now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	entries, err := s3store.ListRunRecords(context.Background(), store, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	invalid := s3store.RecordEntry{RunID: runID, Record: s3store.RunRecord{RunID: runID}, Valid: false}
	entries = append([]s3store.RecordEntry{invalid}, entries...)
	rt := &Runtime{Store: store, PrivateKey: privateKey, LocalMachine: &uncloudx.MachineInfo{Name: "coord"}}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "prune-run", "prune", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	plan := s3store.RetentionPlan{PruneCommitted: []string{runID}}
	if err := backup.TombstonePrunedRecords(context.Background(), rt, lease, entries, plan, nil); err != nil {
		t.Fatalf("tombstone: %v", err)
	}
	entry, err := s3store.LoadRunRecord(context.Background(), store, publicKey, runID)
	if err != nil || entry.Record.TombstonedAt == "" {
		t.Fatalf("valid record not tombstoned: %+v err=%v", entry, err)
	}
}

func TestRestoreFailurePreservesServiceLifecycle(t *testing.T) {
	t.Parallel()
	for _, lifecycle := range []string{"services_left_stopped", "services_restarted"} {
		t.Run(lifecycle, func(t *testing.T) {
			t.Parallel()
			assertRestoreFailureLifecycle(t, lifecycle)
		})
	}
}

func assertRestoreFailureLifecycle(t *testing.T, lifecycle string) {
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "restore-run", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Store: store, SourceProject: "p", SourceEnv: "e", PublicKey: publicKey, PrivateKey: privateKey}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "restore-run", Operation: s3store.OperationRestore,
		OperationID: "restore-run", TargetContext: "ctx", Services: []string{"web"},
		Owner: "owner", Coordinator: "coord", Timestamp: "2026-04-01T12:00:00Z",
		Mutated: true, MutatedComponents: []string{"db"}, Lifecycle: lifecycle,
	}
	result := &RestoreResult{MutatedComponents: []string{"db"}}
	plan := restore.PrepareRestoreFailure(rt, state, result, nil, errors.New("state write failed"))
	if plan.Kind != restore.RestoreFailurePostMutation {
		t.Fatalf("failure plan = %+v", plan)
	}
	restore.PersistPostMutationFailure(context.Background(), rt, lease, state, result, errors.New("state write failed"), false)
	wantLifecycle := lifecycle
	if lifecycle == "services_restarted" {
		wantLifecycle = "post_mutation_failure"
	}
	if result.Lifecycle != wantLifecycle || state.Lifecycle != wantLifecycle {
		t.Fatalf("lifecycle overwritten: result=%q state=%q want %q", result.Lifecycle, state.Lifecycle, wantLifecycle)
	}
	loaded, err := LoadTestQuiesceState(context.Background(), store, publicKey)
	if err != nil || loaded == nil {
		t.Fatalf("load state: %+v err=%v", loaded, err)
	}
	if loaded.Lifecycle != wantLifecycle || loaded.Phase != s3store.PhaseFailed {
		t.Fatalf("persisted state = %+v", loaded)
	}
	if len(result.MutatedComponents) != 1 || result.MutatedComponents[0] != "db" {
		t.Fatalf("mutated components = %v", result.MutatedComponents)
	}
}

// Spec: SAF-009
func TestPersistCompletedRestoreStateRetainsTrackedResources(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "restore-run", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "restore-run", Operation: s3store.OperationRestore,
		OperationID: "restore-run", TargetContext: "ctx", Services: []string{"web"},
		Owner: "owner", Coordinator: "coord", Timestamp: "2026-04-01T12:00:00Z",
		Phase: s3store.PhaseComplete, Lifecycle: "services_restarted",
		ScratchResources: []string{"path:h:/tmp/.fudge-staging-op-cfg"},
		SafetyResources:  []string{"/data.fudge-safety-op"},
	}
	if err := s3store.SaveQuiesceState(context.Background(), store, state); err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("complete state with pending resources save error = %v", err)
	}
	loaded, err := s3store.LoadQuiesceState(context.Background(), store)
	if err != nil || loaded != nil {
		t.Fatalf("invalid complete state was persisted: %+v err=%v", loaded, err)
	}
	_ = lease
}

func TestClearRestoredResourcesHonorsSafetyRetention(t *testing.T) {
	t.Parallel()
	target := restore.MappedTarget{
		TargetName: "cfg", Driver: config.DriverConfig{Type: "path"},
		Outcome: &drivers.PreflightOutcome{Host: "h", Path: "/data"},
	}
	scratch := drivers.ScratchResource("cfg", "path", target.Outcome, "op-1")
	safety := drivers.SafetyResource("cfg", "path", target.Outcome, "op-1")
	if scratch == "" || safety == "" {
		t.Fatal("expected scratch and safety resource names")
	}
	state := &s3store.QuiesceState{ScratchResources: []string{scratch}, SafetyResources: []string{safety}}
	restore.ClearRestoredResources(state, target, drivers.RestoreOutcome{SafetyRetained: true, SafetyCopy: safety}, "op-1")
	if len(state.ScratchResources) != 0 || len(state.SafetyResources) != 1 || len(state.RetainedSafety) != 1 {
		t.Fatalf("retained safety not preserved separately: %+v", state)
	}
	restore.ClearRestoredResources(state, target, drivers.RestoreOutcome{SafetyRetained: false, SafetyCopy: safety}, "op-1")
	if len(state.SafetyResources) != 0 || len(state.RetainedSafety) != 0 {
		t.Fatalf("removed safety not cleared: %+v", state)
	}
}

func TestPeerPreflightAndRestoreRequireReadOnly(t *testing.T) {
	t.Parallel()
	rt := &Runtime{}
	payload := []byte(`{"protocol_version":1,"read_only":false,"driver":{"host":"h"}}`)
	preflight, err := RunPreflightPeer(context.Background(), rt, payload)
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("preflight-peer accepted read_only=false: %v", err)
	}
	if preflight == nil || preflight.ProtocolVersion != buildinfo.ProtocolVersion {
		t.Fatalf("preflight-peer response did not echo protocol_version: %+v", preflight)
	}
	restoreResponse, err := RunRestorePeer(context.Background(), rt, payload)
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("restore-peer accepted read_only=false: %v", err)
	}
	if restoreResponse == nil || restoreResponse.ProtocolVersion != buildinfo.ProtocolVersion {
		t.Fatalf("restore-peer response did not echo protocol_version: %+v", restoreResponse)
	}
}

func TestPeerHandlersRejectProtocolVersionErrorsBeforeMutation(t *testing.T) {
	t.Parallel()
	rt := &Runtime{}
	handlers := []struct {
		name string
		run  func([]byte) (int, error)
	}{
		{name: "preflight-peer", run: func(payload []byte) (int, error) {
			response, err := RunPreflightPeer(context.Background(), rt, payload)
			if response == nil {
				return 0, err
			}
			return response.ProtocolVersion, err
		}},
		{name: "restore-peer", run: func(payload []byte) (int, error) {
			response, err := RunRestorePeer(context.Background(), rt, payload)
			if response == nil {
				return 0, err
			}
			return response.ProtocolVersion, err
		}},
		{name: "cleanup-safety-peer", run: func(payload []byte) (int, error) {
			response, err := RunSafetyCleanupPeer(context.Background(), rt, payload)
			if response == nil {
				return 0, err
			}
			return response.ProtocolVersion, err
		}},
	}
	cases := []struct {
		name    string
		payload string
		want    string
	}{
		{name: "missing", payload: `{"read_only":true}`, want: "coordinator protocol version missing"},
		{name: "malformed", payload: `{"protocol_version":"1","read_only":true}`, want: "malformed"},
		{name: "null", payload: `{"protocol_version":null,"read_only":true}`, want: "malformed"},
		{name: "mismatch", payload: `{"protocol_version":2,"read_only":true}`, want: "coordinator protocol version 2"},
		{name: "duplicate", payload: `{"protocol_version":1,"protocol_version":1,"read_only":true}`, want: "duplicate"},
	}
	for _, handler := range handlers {
		for _, tc := range cases {
			t.Run(handler.name+"/"+tc.name, func(t *testing.T) {
				version, err := handler.run([]byte(tc.payload))
				if !errors.Is(err, buildinfo.ErrProtocolVersion) {
					t.Fatalf("error = %v, want protocol version error", err)
				}
				if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "peer protocol version 1") || !strings.Contains(err.Error(), "fudgectl sync") {
					t.Fatalf("error = %v, want %q with both versions and remediation", err, tc.want)
				}
				if version != buildinfo.ProtocolVersion {
					t.Fatalf("response protocol_version = %d, want %d", version, buildinfo.ProtocolVersion)
				}
			})
		}
	}
}

func TestOfflineStaleCleanupInspectErrorBlocksDirs(t *testing.T) {
	t.Parallel()
	old := time.Now().UTC().Add(-48 * time.Hour)
	rt := &Runtime{Docker: HookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		switch args[0] {
		case "ps":
			return dockerx.Result{RawStdout: "cid1\n"}, nil
		case "inspect":
			return dockerx.Result{RawStderr: "inspect failed\n", ExitCode: 1}, nil
		case "volume":
			return dockerx.Result{}, nil
		}
		return dockerx.Result{}, nil
	})}
	scratchRoot := filepath.Join(t.TempDir(), "drills")
	invocationDir := filepath.Join(scratchRoot, "inv-1")
	if err := os.MkdirAll(invocationDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := drill.WriteDrillOwnerMarker(invocationDir, "inv-1", old); err != nil {
		t.Fatal(err)
	}
	if err := drill.CleanupStaleDrillResources(context.Background(), rt, scratchRoot, time.Now().UTC().Add(-24*time.Hour)); err == nil {
		t.Fatal("expected stale cleanup inspect error")
	}
	if _, err := os.Stat(invocationDir); err != nil {
		t.Fatalf("stale dir removed despite inspect error: %v", err)
	}
}

func TestMergeStaleResourcesPreservesRemainingAndSafety(t *testing.T) {
	t.Parallel()
	state := &s3store.QuiesceState{ScratchResources: []string{"path:h:existing"}}
	stale := &s3store.QuiesceState{
		ScratchResources: []string{"path:h:cleaned", "path:h:remaining"},
		SafetyResources:  []string{"safety-1"},
	}
	core.MergeStaleResources(state, stale, []string{"path:h:remaining"})
	if len(state.ScratchResources) != 2 || state.ScratchResources[0] != "path:h:existing" || state.ScratchResources[1] != "path:h:remaining" {
		t.Fatalf("scratch resources = %v", state.ScratchResources)
	}
	if len(state.SafetyResources) != 1 || state.SafetyResources[0] != "safety-1" {
		t.Fatalf("safety resources = %v", state.SafetyResources)
	}
}

func TestHealthchecksPingConfigurationWarning(t *testing.T) {
	t.Parallel()
	if doctor.HealthchecksPingConfigured(&Runtime{Secrets: &config.Secrets{Values: map[string]string{}}}) {
		t.Fatal("empty configuration reported ping-capable")
	}
	if !doctor.HealthchecksPingConfigured(&Runtime{Secrets: &config.Secrets{Values: map[string]string{"HEALTHCHECKS_PING_KEY": "key"}}}) {
		t.Fatal("ping key not detected")
	}
	if !doctor.HealthchecksPingConfigured(&Runtime{PingURLs: map[string]string{"backup": "https://ping"}}) {
		t.Fatal("explicit ping URL not detected")
	}
}

func TestCheckVolumeQuiesceScopesToTargets(t *testing.T) {
	t.Parallel()
	rt := &Runtime{Config: &config.Config{
		Quiesce: config.QuiesceConfig{Services: []string{"app"}},
		Drivers: map[string]config.DriverConfig{
			"data": {Type: "volume", Host: "h", Service: "files", Volume: "data"},
		},
	}}
	if err := restore.CheckVolumeQuiesce(context.Background(), rt, nil); err != nil {
		t.Fatalf("empty targets checked configured volumes: %v", err)
	}
	targets := []restore.MappedTarget{{TargetName: "cfg", Driver: config.DriverConfig{Type: "path", Host: "h", Service: "app"}}}
	if err := restore.CheckVolumeQuiesce(context.Background(), rt, targets); err != nil {
		t.Fatalf("path-only targets checked unrelated volume drivers: %v", err)
	}
}

func TestQuiesceStartRestoreUsesStateServices(t *testing.T) {
	t.Parallel()
	var got []string
	rt := &Runtime{
		Config: &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"web", "api"}}},
		QuiesceStartRequired: func(_ context.Context, services []string, _ time.Duration) error {
			got = append([]string{}, services...)
			return nil
		},
	}
	state := &s3store.QuiesceState{Services: []string{"api"}}
	if err := restore.QuiesceStartRestore(context.Background(), rt, state); err != nil {
		t.Fatalf("quiesceStartRestore: %v", err)
	}
	if strings.Join(got, ",") != "api" {
		t.Fatalf("start services = %v, want state services [api]", got)
	}
}

func TestCompleteRestoreStartFailureStopsStateServices(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var stopped []string
	rt := &Runtime{
		Store:     store,
		PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"web", "api"}}},
		QuiesceStart: func(context.Context, []string, time.Duration) error {
			return errors.New("start failed")
		},
		QuiesceStop: func(_ context.Context, services []string, _ bool, _ time.Duration) error {
			stopped = append([]string{}, services...)
			return nil
		},
		ListServices: func(context.Context) ([]uncloudx.ServiceInfo, error) { return nil, nil },
		RetrySleep:   func(context.Context, time.Duration) error { return nil },
	}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"api"}, Mutated: true,
		MutatedComponents: []string{"db"}, Owner: "owner", Coordinator: "h",
	}
	result := &RestoreResult{Profile: "restore"}
	if err := restore.CompleteRestoreAfterComponents(context.Background(), rt, lease, state, result, RestoreOptions{Profile: "restore"}, nil); err == nil {
		t.Fatal("expected start failure")
	}
	if strings.Join(stopped, ",") != "api" {
		t.Fatalf("stop services = %v, want state services [api]", stopped)
	}
}

func TestRunRestoreOperatorForwardsComponents(t *testing.T) {
	t.Parallel()
	var loggedCommand string
	sshPath := filepath.Join(t.TempDir(), "ssh")
	sshRunner := &sshx.Runner{SSHBinary: sshPath, RunFunc: func(_ context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		loggedCommand = command
		return sshx.Result{RawStdout: `{"success":true}` + "\n"}, nil
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {SSH: "root@coord"}},
		},
		EnvName: "production", SourceProject: "p", SourceEnv: "production",
		SSH: sshRunner,
	}
	_, err := RunRestoreOperator(context.Background(), rt, "restore", RestoreOptions{
		RunID: "run-1", Components: []string{"db", "data"}, Map: map[string]string{"old": "new"},
	})
	if err != nil {
		t.Fatal(err)
	}
	command := strings.NewReplacer("'", "", `"`, "").Replace(loggedCommand)
	for _, want := range []string{"--run run-1", "--component db", "--component data", "--map old=new"} {
		if !strings.Contains(command, want) {
			t.Fatalf("restore command missing %q: %s", want, command)
		}
	}
}

func setupPeerVerifyRuntime(t *testing.T) (*Runtime, string, string) {
	t.Helper()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runID := "20260101T000000Z-abcdef"
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(runID, "aaaaaa04", time.Now())); err != nil {
		t.Fatal(err)
	}
	failedID := "20260101T000001Z-abcdef"
	failed := FlowRecord(failedID, "aaaaaa05", time.Now())
	failed.Status = s3store.RunStatusFailed
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, failed); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config: &config.Config{Drivers: map[string]config.DriverConfig{
			"cfg":       {Type: "path", Host: "h", Service: "web", Path: "/data"},
			"otherhost": {Type: "path", Host: "other", Service: "web", Path: "/data"},
		}},
		LocalMachine: &uncloudx.MachineInfo{Name: "h"},
		Store:        store, PublicKey: publicKey,
	}
	return rt, runID, failedID
}

func TestPeerPreflightRejectsUntrustedInputs(t *testing.T) {
	t.Parallel()
	rt, runID, failedID := setupPeerVerifyRuntime(t)
	deadline := time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)
	base := PeerComponentRequest{
		ProtocolVersion: buildinfo.ProtocolVersion,
		ReadOnly:        true, Component: "cfg", RunID: runID, Profile: config.ProfileRestore,
		Source: s3store.ComponentRecord{Name: "cfg"},
		Driver: config.DriverConfig{Type: "path", Host: "evil"}, Deadline: deadline,
	}
	cases := []struct {
		name   string
		mutate func(*PeerComponentRequest)
		want   string
	}{
		{name: "missing component", mutate: func(r *PeerComponentRequest) { r.Component = "missing" }, want: "not configured"},
		{name: "wrong host", mutate: func(r *PeerComponentRequest) { r.Component = "otherhost" }, want: "local machine does not match"},
		{name: "request driver ignored", mutate: func(r *PeerComponentRequest) { r.RunID = "" }, want: "run_id"},
		{name: "missing source name", mutate: func(r *PeerComponentRequest) { r.Source.Name = "" }, want: "source component name"},
		{name: "source not in record", mutate: func(r *PeerComponentRequest) { r.Source.Name = "nope" }, want: "not found in run"},
		{name: "uncommitted record", mutate: func(r *PeerComponentRequest) { r.RunID = failedID }, want: "not a valid committed run"},
		{name: "missing record", mutate: func(r *PeerComponentRequest) { r.RunID = "20260101T000009Z-abcdef" }, want: "load run record"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := base
			tc.mutate(&request)
			payload, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := RunPreflightPeer(context.Background(), rt, payload); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestPeerVerifiedSourceUsesSignedRecord(t *testing.T) {
	t.Parallel()
	rt, runID, _ := setupPeerVerifyRuntime(t)
	driver := rt.Config.Drivers["cfg"]
	request := PeerComponentRequest{
		RunID:  runID,
		Source: s3store.ComponentRecord{Name: "cfg", Host: "evil", Type: "volume", MediaKind: "volume", SnapshotID: "aaaaaa06"},
	}
	source, err := restore.PeerVerifiedSource(context.Background(), rt, request, driver)
	if err != nil {
		t.Fatalf("peerVerifiedSource: %v", err)
	}
	if source.SnapshotID != "aaaaaa04" || source.Type != "path" || source.MediaKind != "path" || source.Host != "h" {
		t.Fatalf("source not taken from signed record: %+v", source)
	}
}

func TestPeerRestoreRejectsUnverifiedSourceBeforeMutation(t *testing.T) {
	t.Parallel()
	rt, runID, _ := setupPeerVerifyRuntime(t)
	lease, err := s3store.AcquireLease(context.Background(), rt.Store, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	info, etag, err := s3store.LoadLease(context.Background(), rt.Store)
	if err != nil || info == nil {
		t.Fatalf("load lease: %+v %v", info, err)
	}
	base := PeerComponentRequest{
		ProtocolVersion: buildinfo.ProtocolVersion,
		ReadOnly:        true, Component: "cfg", RunID: "", Profile: config.ProfileRestore,
		Source: s3store.ComponentRecord{Name: "cfg"},
		Driver: config.DriverConfig{Type: "path", Host: "evil", Path: "/root/.ssh/authorized_keys"},
		Outcome: &drivers.PreflightOutcome{
			Component: "cfg", Host: "evil", Type: "path", Path: "/root/.ssh/authorized_keys",
		},
		LeaseOwner: info.Owner, LeaseRunID: info.RunID, LeaseETag: etag,
		LeaseExpiresAt: info.ExpiresAt, Deadline: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	for _, tc := range []struct {
		name   string
		mutate func(*PeerComponentRequest)
		want   string
	}{
		{name: "missing run id", mutate: func(r *PeerComponentRequest) {}, want: "run_id"},
		{name: "missing source in record", mutate: func(r *PeerComponentRequest) {
			r.RunID = runID
			r.Source.Name = "missing"
		}, want: "not found in run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := base
			tc.mutate(&request)
			payload, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			response, err := RunRestorePeer(context.Background(), rt, payload)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want containing %q", err, tc.want)
			}
			if response != nil && (response.OK || response.Mutated) {
				t.Fatalf("response reported success/mutation: %+v", response)
			}
		})
	}
}
