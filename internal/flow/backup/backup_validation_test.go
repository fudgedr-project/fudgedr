package backup_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/healthchecks"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newBackupFlowS3Error(t *testing.T, status int, code string, fail func(method, path string) bool) (*FlowFakeS3, *httptest.Server) {
	t.Helper()
	fake := &FlowFakeS3{Objects: map[string]FlowFakeObject{}}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if fail != nil && fail(request.Method, request.URL.Path) {
			S3Error(writer, status, code)
			return
		}
		fake.Handle(writer, request)
	}))
	t.Cleanup(server.Close)
	return fake, server
}

// Spec: SAF-015
func TestHandleStaleQuiesceUsesControlStoreForStateAndRetriesStart(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	productionStore := NewReviewStore(t, server, "p/e")
	controlStore := NewReviewStore(t, server, "p/e/live/stage")
	stale := StaleQuiesceState()
	if err := s3store.SaveQuiesceState(context.Background(), controlStore, &stale); err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(context.Background(), productionStore, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	attempts := 0
	timeouts := []time.Duration{}
	rt := &Runtime{
		Config:        &config.Config{UncloudContext: "ctx", Drivers: map[string]config.DriverConfig{}},
		SourceProject: "p", SourceEnv: "e", Store: productionStore, ControlStore: controlStore,
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		QuiesceStart: func(_ context.Context, _ []string, timeout time.Duration) error {
			attempts++
			timeouts = append(timeouts, timeout)
			if attempts == 1 {
				return errors.New("transient start failure")
			}
			return nil
		},
		RetrySleep: func(context.Context, time.Duration) error { return nil },
	}
	state := &s3store.QuiesceState{Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationBackup, Services: []string{"web"}}
	if err := backup.HandleStaleQuiesce(context.Background(), rt, lease, state); err != nil {
		t.Fatalf("stale recovery failed: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("quiesce start attempts = %d, want 2", attempts)
	}
	for _, timeout := range timeouts {
		if timeout != 90*time.Second {
			t.Fatalf("stale quiesce start timeout = %s, want 90s", timeout)
		}
	}
	recovered, err := s3store.LoadQuiesceState(context.Background(), controlStore)
	if err != nil || recovered == nil || recovered.Phase != s3store.PhaseComplete || recovered.Lifecycle != "stale_quiesce_recovered" {
		t.Fatalf("recovered control state = %+v err=%v", recovered, err)
	}
	if productionState, loadErr := s3store.LoadQuiesceState(context.Background(), productionStore); loadErr != nil || productionState != nil {
		t.Fatalf("stale recovery wrote production state: %+v err=%v", productionState, loadErr)
	}
}

// Spec: SAF-015
func TestHandleStaleQuiesceSkipsStartForPreparedAndEmptyRestartSet(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	productionStore := NewReviewStore(t, server, "p/e")
	lease, err := s3store.AcquireLease(context.Background(), productionStore, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey := QuiesceSigningKeys(t)
	prepared := StaleQuiesceState()
	prepared.Phase = s3store.PhasePrepared
	if err := SaveTestQuiesceState(context.Background(), productionStore, privateKey, &prepared); err != nil {
		t.Fatal(err)
	}
	startCalls := 0
	rt := &Runtime{
		Config:        &config.Config{UncloudContext: "ctx", Drivers: map[string]config.DriverConfig{}},
		SourceProject: "p", SourceEnv: "e", Store: productionStore,
		PublicKey: publicKey, PrivateKey: privateKey,
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		QuiesceStart: func(context.Context, []string, time.Duration) error {
			startCalls++
			return errors.New("unexpected quiesce start")
		},
		RetrySleep: func(context.Context, time.Duration) error { return nil },
	}
	if err := backup.HandleStaleQuiesce(context.Background(), rt, lease, nil); err != nil {
		t.Fatalf("prepared stale state recovery = %v, want none", err)
	}
	if startCalls != 0 {
		t.Fatalf("prepared stale state started services %d times", startCalls)
	}
	loaded, etag, loadErr := LoadTestQuiesceStateWithETag(context.Background(), productionStore, publicKey)
	if loadErr != nil || loaded == nil || loaded.Phase != s3store.PhasePrepared {
		t.Fatalf("prepared stale state changed: %+v err=%v", loaded, loadErr)
	}

	emptyRestart := StaleQuiesceState()
	emptyRestart.Phase = s3store.PhaseStopped
	emptyRestart.PriorRunningRecorded = true
	emptyRestart.PriorRunningServices = []string{}
	emptyRestart.ETag = etag
	if err := SaveTestQuiesceState(context.Background(), productionStore, privateKey, &emptyRestart); err != nil {
		t.Fatal(err)
	}
	if err := backup.HandleStaleQuiesce(context.Background(), rt, lease, nil); err != nil {
		t.Fatalf("empty restart stale recovery = %v", err)
	}
	if startCalls != 0 {
		t.Fatalf("empty restart set called quiesce start %d times", startCalls)
	}
	recovered, loadErr := LoadTestQuiesceState(context.Background(), productionStore, publicKey)
	if loadErr != nil || recovered == nil || recovered.Phase != s3store.PhaseComplete || recovered.Lifecycle != "stale_quiesce_recovered" {
		t.Fatalf("empty restart stale state = %+v err=%v", recovered, loadErr)
	}
}

func TestHandleStaleQuiesceCleanupFailurePersistsFailedState(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	productionStore := NewReviewStore(t, server, "p/e")
	controlStore := NewReviewStore(t, server, "p/e/live/stage")
	stale := StaleQuiesceState()
	stale.ScratchResources = []string{"path:coord:/tmp/.fudge-staging-op-1-db"}
	stale.SafetyResources = []string{"db:postgres:coord:cid:fudge_safety_db"}
	if err := s3store.SaveQuiesceState(context.Background(), controlStore, &stale); err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(context.Background(), productionStore, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config:        &config.Config{UncloudContext: "ctx", Drivers: map[string]config.DriverConfig{}},
		SourceProject: "p", SourceEnv: "e", Store: productionStore, ControlStore: controlStore,
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		QuiesceStart: func(context.Context, []string, time.Duration) error { return nil },
		RetrySleep:   func(context.Context, time.Duration) error { return nil },
	}
	state := &s3store.QuiesceState{Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationBackup, Services: []string{"web"}}
	err = backup.HandleStaleQuiesce(context.Background(), rt, lease, state)
	var failure *core.StaleQuiesceFailure
	if !errors.As(err, &failure) || !failure.CleanupRequired {
		t.Fatalf("stale cleanup failure = %#v", err)
	}
	failed, loadErr := s3store.LoadQuiesceState(context.Background(), controlStore)
	if loadErr != nil || failed == nil || failed.Phase != s3store.PhaseFailed || failed.Lifecycle != "stale_quiesce_cleanup_failed" {
		t.Fatalf("failed stale state = %+v err=%v", failed, loadErr)
	}
	if len(failed.ScratchResources) != 1 || failed.ScratchResources[0] != "path:coord:/tmp/.fudge-staging-op-1-db" ||
		len(failed.SafetyResources) != 1 || failed.SafetyResources[0] != "db:postgres:coord:cid:fudge_safety_db" || failed.Error == "" {
		t.Fatalf("failed stale state resources = %+v", failed)
	}
	if len(state.ScratchResources) != 1 || len(state.SafetyResources) != 1 {
		t.Fatalf("caller state missing remaining resources: %+v", state)
	}
}

func TestRetryStaleCleanupPropagatesStateReadError(t *testing.T) {
	t.Parallel()
	_, server := newBackupFlowS3Error(t, http.StatusInternalServerError, "InternalError", func(method, path string) bool {
		return method == http.MethodGet && strings.HasSuffix(path, "/state/quiesce.json")
	})
	store := NewReviewStore(t, server, "p/e")
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Config: &config.Config{UncloudContext: "ctx"}, Store: store, SourceProject: "p", SourceEnv: "e"}
	attempted, err := backup.RetryStaleCleanup(context.Background(), rt, lease, "run-1", errors.New("cause"))
	if attempted || err == nil {
		t.Fatalf("retry stale cleanup state read error = attempted=%v err=%v", attempted, err)
	}
}

func TestRetryStaleCleanupPropagatesLeaseReadError(t *testing.T) {
	t.Parallel()
	_, server := newBackupFlowS3Error(t, http.StatusInternalServerError, "InternalError", func(method, path string) bool {
		return method == http.MethodGet && strings.HasSuffix(path, "/locks/lease.json")
	})
	store := NewReviewStore(t, server, "p/e")
	stale := StaleQuiesceState()
	if err := s3store.SaveQuiesceState(context.Background(), store, &stale); err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Config: &config.Config{UncloudContext: "ctx"}, Store: store, SourceProject: "p", SourceEnv: "e"}
	attempted, err := backup.RetryStaleCleanup(context.Background(), rt, lease, "run-1", errors.New("cause"))
	if attempted || err == nil {
		t.Fatalf("retry stale cleanup lease read error = attempted=%v err=%v", attempted, err)
	}
}

func TestRetryStaleCleanupTriggersDetachedCleanupFromFailedState(t *testing.T) {
	_, server := NewFlowFakeS3(t)
	store := NewReviewStore(t, server, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	stale := StaleQuiesceState()
	stale.Phase = s3store.PhaseFailed
	stale.Lifecycle = "stale_quiesce_cleanup_failed"
	stale.ScratchResources = []string{"path:coord:/tmp/.fudge-staging-op-1-db"}
	stale.SafetyResources = []string{"fudge_safety_db_op"}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &stale); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config: &config.Config{UncloudContext: "ctx"}, Store: store,
		PublicKey: publicKey, PrivateKey: privateKey,
		SourceProject: "p", SourceEnv: "e", LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
	}
	previousRunner := core.CleanupDetachedRunner
	var captured CleanupRequest
	core.CleanupDetachedRunner = func(_ context.Context, req CleanupRequest, wait bool) error {
		if !wait {
			return errors.New("detached cleanup did not wait")
		}
		captured = req
		return nil
	}
	defer func() { core.CleanupDetachedRunner = previousRunner }()
	attempted, cleanupErr := backup.RetryStaleCleanup(context.Background(), rt, lease, "run-1", errors.New("cause"))
	if !attempted || cleanupErr != nil {
		t.Fatalf("retry stale cleanup = attempted=%v err=%v", attempted, cleanupErr)
	}
	if len(captured.ScratchResources) != 1 || captured.ScratchResources[0] != "path:coord:/tmp/.fudge-staging-op-1-db" ||
		len(captured.SafetyResources) != 1 || captured.SafetyResources[0] != "fudge_safety_db_op" ||
		captured.LeaseOwner != "owner" || captured.LeaseRunID != "run-1" {
		t.Fatalf("detached cleanup request = %+v", captured)
	}
}

func TestFailStaleBackupSurfacesCleanupUnavailableError(t *testing.T) {
	t.Parallel()
	_, server := newBackupFlowS3Error(t, http.StatusInternalServerError, "InternalError", func(method, path string) bool {
		return method == http.MethodGet && strings.HasSuffix(path, "/state/quiesce.json")
	})
	store := NewReviewStore(t, server, "p/e")
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config:        &config.Config{UncloudContext: "ctx"},
		ConfigHash:    "hash",
		Store:         store,
		SourceProject: "p", SourceEnv: "e",
		PublicKey: publicKey, PrivateKey: privateKey,
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Secrets:      &config.Secrets{Values: map[string]string{}},
		RetrySleep:   func(context.Context, time.Duration) error { return nil },
	}
	runID := s3store.NewRunID(time.Now().UTC())
	result := &BackupResult{RunID: runID, Status: "running"}
	_, failErr := backup.FailStaleBackup(context.Background(), rt, lease, runID, time.Now().UTC(), result, errors.New("stale cause"))
	if failErr == nil || !strings.Contains(failErr.Error(), "stale cause") || !strings.Contains(failErr.Error(), "InternalError") {
		t.Fatalf("fail stale backup error = %v", failErr)
	}
	if result.Status != s3store.RunStatusFailed {
		t.Fatalf("result status = %q", result.Status)
	}
	entry, loadErr := s3store.LoadRunRecord(context.Background(), store, publicKey, runID)
	if loadErr != nil || entry.Record.Status != s3store.RunStatusFailed {
		t.Fatalf("failed stale record = %+v err=%v", entry, loadErr)
	}
	if leaseInfo, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || leaseInfo != nil {
		t.Fatalf("lease not released after cleanup unavailable: %+v err=%v", leaseInfo, loadErr)
	}
}

func newBackupPingServer(t *testing.T) (*httptest.Server, *[]string, *[]string, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	paths := []string{}
	bodies := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		data, _ := io.ReadAll(request.Body)
		mu.Lock()
		paths = append(paths, request.URL.Path)
		bodies = append(bodies, string(data))
		mu.Unlock()
		writer.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return server, &paths, &bodies, &mu
}

func TestCompleteBackupRunPruneTimeoutWarnsAndSendsSuccess(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := NewReviewStore(t, server, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationBackup,
		OperationID: "run-1", TargetContext: "ctx", Services: []string{},
		Phase: s3store.PhaseStarting, Owner: lease.Owner, Coordinator: "coord",
	}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &state); err != nil {
		t.Fatal(err)
	}
	pingServer, paths, bodies, mu := newBackupPingServer(t)
	resticClient := EmptySnapshotsRestic(t)
	resticClient.Repo.Endpoint = server.URL
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	rt := &Runtime{
		Config: &config.Config{
			Retention: config.RetentionConfig{KeepLast: 1, KeepFailedDays: 0},
			Lease:     config.LeaseConfig{TTL: "15m"},
		},
		Store: store, PublicKey: publicKey, PrivateKey: privateKey, SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Secrets:      &config.Secrets{Values: map[string]string{}},
		Health:       &healthchecks.Client{PingBaseURL: pingServer.URL, HTTPClient: pingServer.Client()},
		PingURLs:     map[string]string{"backup": pingServer.URL},
		Restic:       resticClient,
	}
	parentCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := &BackupResult{RunID: "run-1", Status: s3store.RunStatusCommitted}
	if err := backup.CompleteBackupRun(parentCtx, parentCtx, rt, lease, &state, result, "run-1", nil); err != nil {
		t.Fatalf("complete backup run with prune timeout: %v", err)
	}
	if result.Warning == "" || !strings.Contains(result.Warning, "prune") {
		t.Fatalf("prune timeout warning missing: %q", result.Warning)
	}
	if result.Prune == nil || result.Prune.Status != "failed" {
		t.Fatalf("prune state = %+v", result.Prune)
	}
	loaded, err := LoadTestQuiesceState(context.Background(), store, publicKey)
	if err != nil || loaded == nil || loaded.Phase != s3store.PhaseComplete {
		t.Fatalf("final quiesce state = %+v err=%v", loaded, err)
	}
	if leaseInfo, _, err := s3store.LoadLease(context.Background(), store); err != nil || leaseInfo != nil {
		t.Fatalf("lease not released: %+v err=%v", leaseInfo, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*paths) != 1 || (*paths)[0] != "/" || !strings.Contains((*bodies)[0], "warning") {
		t.Fatalf("pings = %v bodies=%v", *paths, *bodies)
	}
}

func TestCompleteBackupRunLeaseLossAfterCommitFailsWithoutSuccessPing(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := NewReviewStore(t, server, "p/e")
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationBackup,
		OperationID: "run-1", TargetContext: "ctx", Services: []string{},
		Phase: s3store.PhaseStarting, Owner: lease.Owner, Coordinator: "coord",
	}
	if err := s3store.SaveQuiesceState(context.Background(), store, &state); err != nil {
		t.Fatal(err)
	}
	info, etag, err := s3store.LoadLease(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	info.Owner = "other-owner"
	info.RunID = "other-run"
	payload, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(context.Background(), s3store.LeaseKey, append(payload, '\n'), "application/json", "", etag); err != nil {
		t.Fatal(err)
	}
	pingServer, paths, _, mu := newBackupPingServer(t)
	resticClient := EmptySnapshotsRestic(t)
	resticClient.Repo.Endpoint = server.URL
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	rt := &Runtime{
		Config: &config.Config{
			Retention: config.RetentionConfig{KeepLast: 1, KeepFailedDays: 0},
			Lease:     config.LeaseConfig{TTL: "15m"},
		},
		Store: store, SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Secrets:      &config.Secrets{Values: map[string]string{}},
		Health:       &healthchecks.Client{PingBaseURL: pingServer.URL, HTTPClient: pingServer.Client()},
		PingURLs:     map[string]string{"backup": pingServer.URL},
		Restic:       resticClient,
	}
	parentCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := &BackupResult{RunID: "run-1", Status: s3store.RunStatusCommitted}
	err = backup.CompleteBackupRun(parentCtx, parentCtx, rt, lease, &state, result, "run-1", nil)
	if !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("complete backup run lease loss = %v, want ErrLeaseLost", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*paths) != 0 {
		t.Fatalf("success ping sent after lease loss: %v", *paths)
	}
	loaded, loadErr := s3store.LoadQuiesceState(context.Background(), store)
	if loadErr != nil || loaded == nil || loaded.Phase != s3store.PhaseStarting {
		t.Fatalf("state modified after lease loss: %+v err=%v", loaded, loadErr)
	}
	if current, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || current == nil || current.Owner != "other-owner" {
		t.Fatalf("takeover lease modified: %+v err=%v", current, loadErr)
	}
}

func TestCompleteBackupRunFinalizationDeadlineBelowMinimumFailsPromptly(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := NewReviewStore(t, server, "p/e")
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationBackup,
		OperationID: "run-1", TargetContext: "ctx", Services: []string{},
		Phase: s3store.PhaseStarting, Owner: lease.Owner, Coordinator: "coord",
	}
	if err := s3store.SaveQuiesceState(context.Background(), store, &state); err != nil {
		t.Fatal(err)
	}
	pingServer, paths, _, mu := newBackupPingServer(t)
	resticClient := EmptySnapshotsRestic(t)
	resticClient.Repo.Endpoint = server.URL
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	rt := &Runtime{
		Config: &config.Config{
			Retention: config.RetentionConfig{KeepLast: 1, KeepFailedDays: 0},
			Lease:     config.LeaseConfig{TTL: "15m"},
		},
		Store: store, SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Secrets:      &config.Secrets{Values: map[string]string{}},
		Health:       &healthchecks.Client{PingBaseURL: pingServer.URL, HTTPClient: pingServer.Client()},
		PingURLs:     map[string]string{"backup": pingServer.URL},
		Restic:       resticClient,
	}
	parentCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result := &BackupResult{RunID: "run-1", Status: s3store.RunStatusCommitted}
	err = backup.CompleteBackupRun(parentCtx, parentCtx, rt, lease, &state, result, "run-1", nil)
	if err == nil || !strings.Contains(err.Error(), "finalization deadline exhausted") {
		t.Fatalf("finalization deadline error = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*paths) != 0 {
		t.Fatalf("success ping sent after finalization deadline failure: %v", *paths)
	}
	if leaseInfo, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || leaseInfo == nil {
		t.Fatalf("lease released despite failed finalization: %+v err=%v", leaseInfo, loadErr)
	}
}

func TestPersistStateCASConflictMapsToLeaseLostAndFailBackupAbortsWrites(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := NewReviewStore(t, server, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationBackup,
		OperationID: "run-1", TargetContext: "ctx", Services: []string{},
		Phase: s3store.PhasePrepared, Owner: lease.Owner, Coordinator: "coord",
	}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &state); err != nil {
		t.Fatal(err)
	}
	concurrent := state
	concurrent.Lifecycle = "concurrent"
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &concurrent); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Store: store, PublicKey: publicKey, PrivateKey: privateKey, SourceProject: "p", SourceEnv: "e", Secrets: &config.Secrets{Values: map[string]string{}}}
	err = backup.PersistState(context.Background(), rt, lease, &state, s3store.PhaseStarting)
	if !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("persistState CAS conflict = %v, want ErrLeaseLost", err)
	}
	result := &BackupResult{RunID: "run-1", Status: "running"}
	_, failErr := backup.FailBackup(context.Background(), rt, lease, state, &result, nil, time.Now().UTC(), fmt.Errorf("state write: %w", s3store.ErrLeaseLost))
	if !errors.Is(failErr, s3store.ErrLeaseLost) {
		t.Fatalf("failBackup lease loss = %v", failErr)
	}
	if result.Status != s3store.RunStatusFailed {
		t.Fatalf("result status = %q", result.Status)
	}
	if _, loadErr := LoadTestQuiesceState(context.Background(), store, publicKey); loadErr != nil {
		t.Fatal(loadErr)
	}
	loaded, _ := LoadTestQuiesceState(context.Background(), store, publicKey)
	if loaded == nil || loaded.Lifecycle != "concurrent" || loaded.Phase != s3store.PhasePrepared {
		t.Fatalf("state overwritten after lease loss: %+v", loaded)
	}
	if leaseInfo, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || leaseInfo == nil {
		t.Fatalf("lease modified after abort: %+v err=%v", leaseInfo, loadErr)
	}
}

func consumeDockerStream(_ context.Context, _ []string, stdin io.Reader) (dockerx.Result, error) {
	_, _ = io.Copy(io.Discard, stdin)
	return dockerx.Result{RawStdout: "TOC"}, nil
}

func earlyExitDockerStream(_ context.Context, _ []string, stdin io.Reader) (dockerx.Result, error) {
	var buffer [1]byte
	_, _ = io.ReadFull(stdin, buffer[:])
	return dockerx.Result{}, nil
}

func streamingTarRuntime(t *testing.T, tarData []byte, dumpParse bool, dockerRun dockerx.TestRunFunc) *Runtime {
	t.Helper()
	resticClient := HookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		if !HasResticArg(args, "dump") {
			return 0, nil
		}
		_, err := stdout.Write(tarData)
		return 0, err
	})
	return &Runtime{
		Config: &config.Config{
			Validation: config.ValidationConfig{DumpParse: dumpParse},
			Drivers:    map[string]config.DriverConfig{"db": {Type: "postgres", Image: "postgres:16"}},
		},
		Restic: resticClient,
		Docker: HookDocker(t, dockerRun),
	}
}

// Spec: BKP-008
func TestParseStreamedPostgresDumpDrainsWhenValidatorExitsEarly(t *testing.T) {
	t.Parallel()
	payload := strings.Repeat("dump-payload-", 30000)
	sum := sha256.Sum256([]byte(payload))
	resticClient := HookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := io.WriteString(stdout, payload)
		return 0, err
	})
	rt := &Runtime{
		Config: &config.Config{
			Validation: config.ValidationConfig{DumpParse: true},
			Drivers:    map[string]config.DriverConfig{"db": {Type: "postgres", Image: "postgres:16", Globals: "iac"}},
		},
		Restic: resticClient,
		Docker: HookDocker(t, func(_ context.Context, _ []string, stdin io.Reader) (dockerx.Result, error) {
			var header [8]byte
			_, _ = io.ReadFull(stdin, header[:])
			return dockerx.Result{RawStdout: "TOC"}, nil
		}),
	}
	component := s3store.ComponentRecord{
		Name: "db", Type: "postgres", Image: "postgres:16", GlobalsPolicy: "iac", SnapshotID: "00000001",
		Manifest: &s3store.VerificationManifest{Version: 2, StreamSHA256: hex.EncodeToString(sum[:])},
	}
	if err := backup.ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err != nil {
		t.Fatalf("streamed postgres dump with early-exit validator failed: %v", err)
	}
}

// Spec: SAF-009
func TestRunBackupPreQuiesceFailureWithExistingStateDoesNotLoseLease(t *testing.T) {
	_, server := NewFlowFakeS3(t)
	store := NewReviewStore(t, server, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	previous := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "prev-run", Operation: s3store.OperationBackup,
		OperationID: "prev-run", TargetContext: "ctx", Services: []string{"app"},
		Phase: s3store.PhaseComplete, Owner: "prev-owner", Coordinator: "coord",
	}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &previous); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FUDGE_UNCLOUD_SOCKET", startFakeBackupPeerUncloud(t, "coord", "app"))
	uc, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { uc.Close() })
	rt := &Runtime{
		Config: &config.Config{
			UncloudContext: "ctx",
			Project:        config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:          map[string]config.HostConfig{"coord": {}},
			Lease:          config.LeaseConfig{TTL: "15m"},
			Drivers: map[string]config.DriverConfig{
				"files": {Type: "path", Host: "coord", Service: "app", Path: "/tmp/fudge-s1-1-path"},
			},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Store:        store,
		PublicKey:    publicKey,
		PrivateKey:   privateKey,
		UC:           uc,
		Restic: HookRestic(t, func(context.Context, []string, io.Reader, []*os.File, io.Writer, io.Writer) (int, error) {
			return 0, nil
		}),
		Secrets:    &config.Secrets{Values: map[string]string{}},
		RetrySleep: func(context.Context, time.Duration) error { return nil },
	}
	result, err := backup.RunBackup(context.Background(), rt, backup.BackupOptions{RunID: "run-new"})
	if err == nil || !strings.Contains(err.Error(), "path driver") {
		t.Fatalf("RunBackup error = %v", err)
	}
	if errors.Is(err, s3store.ErrLeaseLost) || strings.Contains(err.Error(), "lease lost") ||
		(result != nil && strings.Contains(result.Warning, "lease lost")) {
		t.Fatalf("pre-quiesce failure misreported lease loss: err=%v result=%+v", err, result)
	}
	loaded, loadErr := LoadTestQuiesceState(context.Background(), store, publicKey)
	if loadErr != nil || loaded == nil || loaded.RunID != "run-new" || loaded.Phase != s3store.PhaseComplete || loaded.Lifecycle != "pre_mutation_noop" {
		t.Fatalf("failed backup state not persisted: %+v err=%v", loaded, loadErr)
	}
}

func TestValidateTarDumpEntryHashesFullEntryWhenValidatorExitsEarly(t *testing.T) {
	t.Parallel()
	payload := strings.Repeat("dump-payload-", 20000)
	sum := sha256.Sum256([]byte(payload))
	component := ReviewTarComponent(hex.EncodeToString(sum[:]))
	tarData := ReviewTarBytes(t, [][2]string{{"db.dump", payload}})
	rt := streamingTarRuntime(t, tarData, true, earlyExitDockerStream)
	if err := backup.ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err != nil {
		t.Fatalf("early-exit validator failed full tar hash check: %v", err)
	}
}

func TestValidatePostgresTarDumpStreamingCases(t *testing.T) {
	t.Parallel()
	payload := "PAYLOAD"
	sum := sha256.Sum256([]byte(payload))
	validSum := hex.EncodeToString(sum[:])
	for _, tc := range []struct {
		name    string
		entries []tar.Header
		sum     string
		wantErr string
	}{
		{
			name:    "valid",
			entries: []tar.Header{{Name: "globals.sql", Size: 1, Typeflag: tar.TypeReg}, {Name: "db.dump", Size: int64(len(payload)), Typeflag: tar.TypeReg}},
			sum:     validSum,
		},
		{
			name:    "hash mismatch",
			entries: []tar.Header{{Name: "db.dump", Size: int64(len(payload)), Typeflag: tar.TypeReg}},
			sum:     strings.Repeat("0", 64), wantErr: "hash mismatch",
		},
		{
			name:    "empty dump",
			entries: []tar.Header{{Name: "db.dump", Size: 0, Typeflag: tar.TypeReg}},
			sum:     validSum, wantErr: "empty dump",
		},
		{
			name:    "duplicate entry",
			entries: []tar.Header{{Name: "db.dump", Size: int64(len(payload)), Typeflag: tar.TypeReg}, {Name: "db.dump", Size: int64(len(payload)), Typeflag: tar.TypeReg}},
			sum:     validSum, wantErr: "duplicate",
		},
		{
			name:    "missing db.dump",
			entries: []tar.Header{{Name: "globals.sql", Size: 1, Typeflag: tar.TypeReg}},
			sum:     validSum, wantErr: "missing db.dump",
		},
		{
			name:    "non-regular db.dump",
			entries: []tar.Header{{Name: "db.dump", Typeflag: tar.TypeSymlink, Linkname: "other"}},
			sum:     validSum, wantErr: "must be a regular file",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt := streamingTarRuntime(t, buildTarWithPayloads(t, tc.entries, map[string]string{"globals.sql": "a", "db.dump": payload}), true, consumeDockerStream)
			component := ReviewTarComponentWithGlobals(tc.sum, "a")
			err := backup.ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("valid tar rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func buildTarWithPayloads(t *testing.T, headers []tar.Header, payloads map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, header := range headers {
		header.Mode = 0o600
		if err := writer.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
		if (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) && header.Size > 0 {
			if _, err := writer.Write([]byte(payloads[header.Name])[:header.Size]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestParseMySQLDumpRequiresCompletionTrailer(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		dump    string
		wantErr bool
	}{
		{name: "complete", dump: "-- MySQL dump\nCREATE TABLE t (id INT);\n-- Dump completed on 2026-01-01 00:00:00\n"},
		{name: "truncated", dump: "-- MySQL dump\nCREATE TABLE t (id INT);\n", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resticClient := HookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
				_, err := io.WriteString(stdout, tc.dump)
				return 0, err
			})
			sum := sha256.Sum256([]byte(tc.dump))
			component := s3store.ComponentRecord{
				Name: "db", Type: "mysql", SnapshotID: "00000001",
				Manifest: &s3store.VerificationManifest{Version: 2, StreamSHA256: hex.EncodeToString(sum[:])},
			}
			rt := &Runtime{Restic: resticClient}
			err := backup.ParseMySQLDump(context.Background(), rt, component)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "Dump completed") {
					t.Fatalf("truncated dump error = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("complete dump rejected: %v", err)
			}
		})
	}
}

func TestValidateDumpsPostgresTarWithoutDumpParseSkipsValidator(t *testing.T) {
	t.Parallel()
	validatorInvoked := false
	sum := sha256.Sum256([]byte("PAYLOAD"))
	rt := streamingTarRuntime(t, ReviewTarBytes(t, [][2]string{{"db.dump", "PAYLOAD"}}), false, func(context.Context, []string, io.Reader) (dockerx.Result, error) {
		validatorInvoked = true
		return dockerx.Result{ExitCode: 1}, nil
	})
	component := ReviewTarComponent(hex.EncodeToString(sum[:]))
	if err := backup.ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err != nil {
		t.Fatalf("dump_parse=false should validate tar structure/hash without validator: %v", err)
	}
	if validatorInvoked {
		t.Fatal("validator invoked with dump_parse=false")
	}
}

func TestValidatePostgresTarDumpUsesNoTempFiles(t *testing.T) {
	payload := "PAYLOAD"
	sum := sha256.Sum256([]byte(payload))
	missingTemp := filepath.Join(t.TempDir(), "missing-tmp")
	t.Setenv("TMPDIR", missingTemp)
	rt := streamingTarRuntime(t, ReviewTarBytes(t, [][2]string{{"db.dump", payload}}), true, consumeDockerStream)
	component := ReviewTarComponent(hex.EncodeToString(sum[:]))
	if err := backup.ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err != nil {
		t.Fatalf("streaming tar validation relied on temp files: %v", err)
	}
}

func TestDumpAllComponentsReturnsPartialPeerRecords(t *testing.T) {
	socket := StartFakeCleanupUncloud(t, "coord", "coord", "peer")
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socket)
	uc, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	store := ReviewCleanupStore(t)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	response := PeerBackupResponse{
		ProtocolVersion: buildinfo.ProtocolVersion,
		Components:      []s3store.ComponentRecord{{Name: "db", Host: "peer", Type: "postgres", SnapshotID: "00000001"}},
		Error:           "peer failed",
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	sshPath := filepath.Join(t.TempDir(), "ssh")
	sshRunner := &sshx.Runner{SSHBinary: sshPath, RunFunc: func(context.Context, sshx.Target, string, []byte, io.Writer, io.Writer) (sshx.Result, error) {
		return sshx.Result{RawStdout: string(encoded)}, nil
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {}, "peer": {}},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Store:        store,
		UC:           uc,
		SSH:          sshRunner,
	}
	records, err := backup.DumpAllComponents(context.Background(), rt, lease, "run-1")
	if err == nil || !strings.Contains(err.Error(), "peer failed") {
		t.Fatalf("dumpAllComponents peer error = %v", err)
	}
	if len(records) != 1 || records[0].Name != "db" {
		t.Fatalf("partial peer records = %+v", records)
	}
}

func prepareBackupUnlockScript(t *testing.T, logPath string) *resticx.Client {
	t.Helper()
	return prepareBackupScriptWithRepo(t, logPath, false)
}

func prepareBackupScriptWithRepo(t *testing.T, logPath string, exists bool) *resticx.Client {
	t.Helper()
	return HookRestic(t, FakeResticHook(logPath, func(args []string) (string, string, int) {
		if HasResticArg(args, "cat") && HasResticArg(args, "config") {
			if exists {
				return "", "", 0
			}
			return "", "repository does not exist\n", 1
		}
		return "", "", 0
	}))
}

func TestPrepareBackupUnlocksExistingRepoAfterProbe(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", s3store.OperationBackup, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Release(context.Background()) }()
	logPath := filepath.Join(t.TempDir(), "restic.log")
	resticClient := prepareBackupScriptWithRepo(t, logPath, true)
	resticClient.Repo.Endpoint = "http://x"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	resticClient.Repo.AccessKey = "k"
	resticClient.Repo.SecretKey = "s"
	resticClient.Repo.Password = "pw"
	rt := &Runtime{
		Config: &config.Config{},
		Restic: resticClient,
	}
	if err := backup.PrepareBackup(context.Background(), rt, lease, &s3store.QuiesceState{}, &BackupPlan{}); err != nil {
		t.Fatalf("prepareBackup: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(logged)), "\n")
	probe, unlock := -1, -1
	for index, line := range lines {
		if strings.Contains(line, "cat config") {
			probe = index
		}
		if strings.Contains(line, "unlock") {
			unlock = index
		}
	}
	if probe < 0 || unlock < 0 || probe > unlock {
		t.Fatalf("unlock order wrong: probe=%d unlock=%d calls=%q", probe, unlock, string(logged))
	}
	if strings.Contains(string(logged), "init") {
		t.Fatalf("existing repository was initialized: %q", string(logged))
	}
}

func TestPrepareBackupInitializesMissingRepoWithoutUnlock(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", s3store.OperationBackup, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Release(context.Background()) }()
	logPath := filepath.Join(t.TempDir(), "restic.log")
	resticClient := prepareBackupUnlockScript(t, logPath)
	resticClient.Repo.Endpoint = "http://x"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	resticClient.Repo.AccessKey = "k"
	resticClient.Repo.SecretKey = "s"
	resticClient.Repo.Password = "pw"
	rt := &Runtime{
		Config: &config.Config{},
		Restic: resticClient,
	}
	if err := backup.PrepareBackup(context.Background(), rt, lease, &s3store.QuiesceState{}, &BackupPlan{}); err != nil {
		t.Fatalf("prepareBackup: %v", err)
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
	initRepo := indexOf("init")
	if ensure < 0 || initRepo < 0 {
		t.Fatalf("missing ensure/init in calls: %q", string(logged))
	}
	if unlock >= 0 {
		t.Fatalf("restic unlock ran against missing repository: %q", string(logged))
	}
	if !(ensure < initRepo) {
		t.Fatalf("ensure/init order wrong: ensure=%d init=%d calls=%q", ensure, initRepo, string(logged))
	}
}

func TestPrepareBackupDoesNotUnlockWithoutHeldLease(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", s3store.OperationBackup, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "restic.log")
	resticClient := prepareBackupUnlockScript(t, logPath)
	resticClient.Repo.Endpoint = "http://x"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	resticClient.Repo.AccessKey = "k"
	resticClient.Repo.SecretKey = "s"
	resticClient.Repo.Password = "pw"
	rt := &Runtime{
		Config: &config.Config{},
		Restic: resticClient,
	}
	if err := backup.PrepareBackup(context.Background(), rt, lease, &s3store.QuiesceState{}, &BackupPlan{}); err == nil {
		t.Fatal("expected lease fencing failure")
	}
	if _, statErr := os.Stat(logPath); statErr == nil {
		t.Fatal("restic unlock ran without held lease")
	}
}

func TestPrepareBackupRejectsReadOnlyResticUnlock(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", s3store.OperationBackup, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Release(context.Background()) }()
	logPath := filepath.Join(t.TempDir(), "restic.log")
	resticClient := prepareBackupScriptWithRepo(t, logPath, true)
	resticClient.Repo.Endpoint = "http://x"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	resticClient.Repo.AccessKey = "k"
	resticClient.Repo.SecretKey = "s"
	resticClient.Repo.Password = "pw"
	resticClient.Repo.ReadOnly = true
	rt := &Runtime{Config: &config.Config{}, Restic: resticClient}
	if err := backup.PrepareBackup(context.Background(), rt, lease, &s3store.QuiesceState{}, &BackupPlan{}); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("prepareBackup with read-only restic = %v, want read-only rejection", err)
	}
	if logged, readErr := os.ReadFile(logPath); readErr == nil && strings.Contains(string(logged), "unlock") {
		t.Fatalf("restic unlock executed with read-only client: %q", string(logged))
	}
}

func TestValidateDumpsRejectsMissingOrMismatchedDatabaseImage(t *testing.T) {
	t.Parallel()
	sum := sha256.Sum256([]byte("PAYLOAD"))
	component := ReviewTarComponent(hex.EncodeToString(sum[:]))
	component.Image = "attacker/evil:latest"
	rt := ReviewTarRuntime(t, ReviewTarBytes(t, [][2]string{{"db.dump", "PAYLOAD"}}))
	if err := backup.ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched database image error = %v", err)
	}
	rt.Config.Drivers["db"] = config.DriverConfig{Type: "postgres"}
	if err := backup.ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err == nil || !strings.Contains(err.Error(), "configured image is empty") {
		t.Fatalf("missing configured image error = %v", err)
	}
}

func TestValidatePostgresTarDumpRejectsGlobalsHashMismatch(t *testing.T) {
	t.Parallel()
	sum := sha256.Sum256([]byte("PAYLOAD"))
	rt := ReviewTarRuntime(t, ReviewTarBytes(t, [][2]string{{"globals.sql", "b"}, {"db.dump", "PAYLOAD"}}))
	component := ReviewTarComponentWithGlobals(hex.EncodeToString(sum[:]), "a")
	err := backup.ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component})
	if err == nil || !strings.Contains(err.Error(), "globals hash mismatch") {
		t.Fatalf("globals hash mismatch error = %v", err)
	}
}
