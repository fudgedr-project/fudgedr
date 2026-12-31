package restore_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"io"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Spec: SAF-010
func TestFailBackupLeaseLossRunsOwnershipLostCleanup(t *testing.T) {
	_, server := NewFlowFakeS3(t)
	store := NewReviewStore(t, server, "p/e")
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state := StaleQuiesceState()
	state.RunID = "run-1"
	state.Operation = s3store.OperationBackup
	state.OperationID = "run-1"
	state.Owner = lease.Owner
	state.Phase = s3store.PhaseStopped
	state.Services = []string{"web"}
	rt := &Runtime{
		Store: store, Config: &config.Config{UncloudContext: "ctx"},
		SourceProject: "p", SourceEnv: "e", LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
	}
	previousRunner := core.CleanupDetachedRunner
	var captured CleanupRequest
	core.CleanupDetachedRunner = func(_ context.Context, req CleanupRequest, wait bool) error {
		if !wait {
			return errors.New("ownership-lost cleanup did not wait")
		}
		captured = req
		return nil
	}
	defer func() { core.CleanupDetachedRunner = previousRunner }()
	result := &BackupResult{RunID: "run-1", Status: "running"}
	_, failErr := backup.FailBackup(ctx, rt, lease, state, &result, nil, time.Now().UTC(), fmt.Errorf("lease lost: %w", s3store.ErrLeaseLost))
	if !errors.Is(failErr, s3store.ErrLeaseLost) {
		t.Fatalf("failBackup lease loss = %v", failErr)
	}
	if !captured.OwnershipLost || !captured.ServicesStopped || len(captured.Services) != 1 || captured.Services[0] != "web" {
		t.Fatalf("ownership-lost cleanup request = %+v", captured)
	}
	if result.Status != s3store.RunStatusFailed || result.Warning == "" {
		t.Fatalf("backup result = %+v", result)
	}
	if loaded, err := s3store.LoadQuiesceState(ctx, store); err != nil || loaded != nil {
		t.Fatalf("lease-lost cleanup wrote state: %+v err=%v", loaded, err)
	}
	if info, _, err := s3store.LoadLease(ctx, store); err != nil || info == nil {
		t.Fatalf("lease-lost cleanup modified lease: %+v err=%v", info, err)
	}
}

type restoreFinishFixture struct {
	rt        *Runtime
	store     *s3store.Store
	lease     *s3store.Lease
	state     *s3store.QuiesceState
	stopCalls int
}

func newRestoreFinishFixture(t *testing.T, failure *ReviewStoreFailure) *restoreFinishFixture {
	t.Helper()
	_, store := NewReviewFlowStore(t, failure)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &restoreFinishFixture{store: store, lease: lease}
	fixture.rt = &Runtime{
		Store:     store,
		PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{
			UncloudContext: "ctx",
			Quiesce:        config.QuiesceConfig{Services: []string{"web"}},
		},
		SourceProject: "p", SourceEnv: "e",
		RetrySleep: func(context.Context, time.Duration) error { return nil },
		QuiesceStop: func(context.Context, []string, bool, time.Duration) error {
			fixture.stopCalls++
			return nil
		},
		ListServices: func(context.Context) ([]uncloudx.ServiceInfo, error) { return nil, nil },
	}
	fixture.state = &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStarting, Mutated: true, MutatedComponents: []string{"db"},
		Owner: lease.Owner, Coordinator: "coord", Timestamp: "2026-04-01T12:00:00Z",
		Lifecycle: "services_restarted",
	}
	return fixture
}

// Spec: SAF-017, TST-015
func TestFinishRestoreFinalizeFailureStopsServicesAndPersistsFailure(t *testing.T) {
	t.Parallel()
	f := newRestoreFinishFixture(t, nil)
	result := &RestoreResult{Profile: config.ProfileRestore, Success: true}
	opts := RestoreOptions{
		Profile: config.ProfileRestore,
		Finalize: func(context.Context, *RestoreResult) error {
			return errors.New("marker handshake failed")
		},
	}
	_, err := restore.FinishRestore(context.Background(), f.rt, f.lease, f.state, result, opts, nil, nil, false, nil)
	if err == nil || !strings.Contains(err.Error(), "marker handshake failed") {
		t.Fatalf("finalize failure not surfaced: %v", err)
	}
	if f.stopCalls != 1 {
		t.Fatalf("stop calls = %d, want 1", f.stopCalls)
	}
	if result.Success || result.Lifecycle != "services_left_stopped" {
		t.Fatalf("finalize failure result = %+v", result)
	}
	loaded, err := LoadTestQuiesceState(context.Background(), f.store, f.rt.PublicKey)
	if err != nil || loaded == nil || loaded.Phase != s3store.PhaseFailed || loaded.Lifecycle != "services_left_stopped" {
		t.Fatalf("finalize failure state = %+v err=%v", loaded, err)
	}
	if lease, _, _ := s3store.LoadLease(context.Background(), f.store); lease != nil {
		t.Fatalf("lease still present after finalize failure: %+v", lease)
	}
}

// Spec: SAF-017
func TestFinishRestoreCompleteStateFailureStopsServices(t *testing.T) {
	t.Parallel()
	failure := &ReviewStoreFailure{FailPut: func(key string, body []byte) bool {
		return strings.Contains(key, "state/quiesce.json") && bytes.Contains(body, []byte(`"phase":"complete"`))
	}}
	f := newRestoreFinishFixture(t, failure)
	result := &RestoreResult{Profile: config.ProfileRestore, Success: true}
	_, err := restore.FinishRestore(context.Background(), f.rt, f.lease, f.state, result, RestoreOptions{Profile: config.ProfileRestore}, nil, nil, false, nil)
	if err == nil {
		t.Fatal("complete state persist failure was not surfaced")
	}
	if f.stopCalls != 1 {
		t.Fatalf("stop calls = %d, want 1", f.stopCalls)
	}
	if result.Success || result.Lifecycle != "services_left_stopped" {
		t.Fatalf("state persist failure result = %+v", result)
	}
	loaded, err := LoadTestQuiesceState(context.Background(), f.store, f.rt.PublicKey)
	if err != nil || loaded == nil || loaded.Phase != s3store.PhaseFailed || loaded.Lifecycle != "services_left_stopped" {
		t.Fatalf("state persist failure state = %+v err=%v", loaded, err)
	}
}

// Spec: SAF-017, SAF-002
func TestFinishRestorePostCompletionLeaseReleaseFailureKeepsServices(t *testing.T) {
	t.Parallel()
	failure := &ReviewStoreFailure{FailPut: func(key string, body []byte) bool {
		return strings.Contains(key, "locks/lease.json") && bytes.Contains(body, []byte(`"released": true`))
	}}
	f := newRestoreFinishFixture(t, failure)
	result := &RestoreResult{Profile: config.ProfileRestore, Success: true}
	_, err := restore.FinishRestore(context.Background(), f.rt, f.lease, f.state, result, RestoreOptions{Profile: config.ProfileRestore}, nil, nil, false, nil)
	if err != nil {
		t.Fatalf("post-completion lease release failure surfaced: %v", err)
	}
	if f.stopCalls != 0 {
		t.Fatalf("stop calls = %d, want 0 after completion", f.stopCalls)
	}
	if !result.Success || result.Error != "" {
		t.Fatalf("post-completion lease release failure result = %+v", result)
	}
	if len(result.Warnings) == 0 || !strings.Contains(strings.Join(result.Warnings, "; "), "lease release failed") {
		t.Fatalf("post-completion lease release warning missing: %+v", result.Warnings)
	}
	loaded, err := LoadTestQuiesceState(context.Background(), f.store, f.rt.PublicKey)
	if err != nil || loaded == nil || loaded.Phase != s3store.PhaseComplete || loaded.Lifecycle != "services_restarted" {
		t.Fatalf("post-completion lease release state = %+v err=%v", loaded, err)
	}
}

// Spec: SAF-002, SAF-017
func TestFinishRestorePostCompletionPutFailureKeepsSuccess(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32
	failure := &ReviewStoreFailure{FailPut: func(key string, body []byte) bool {
		if !strings.Contains(key, "locks/lease.json") || !bytes.Contains(body, []byte(`"released": true`)) {
			return false
		}
		attempts.Add(1)
		return true
	}}
	f := newRestoreFinishFixture(t, failure)
	result := &RestoreResult{Profile: config.ProfileRestore, Success: true}
	_, err := restore.FinishRestore(context.Background(), f.rt, f.lease, f.state, result, RestoreOptions{Profile: config.ProfileRestore}, nil, nil, false, nil)
	if err != nil {
		t.Fatalf("post-completion put failure surfaced: %v", err)
	}
	if f.stopCalls != 0 {
		t.Fatalf("stop calls = %d, want 0", f.stopCalls)
	}
	if !result.Success || result.Error != "" || len(result.Warnings) == 0 {
		t.Fatalf("post-completion put failure result = %+v", result)
	}
	if attempts.Load() != 6 {
		t.Fatalf("lease release attempts = %d, want 6", attempts.Load())
	}
	loaded, err := LoadTestQuiesceState(context.Background(), f.store, f.rt.PublicKey)
	if err != nil || loaded == nil || loaded.Phase != s3store.PhaseComplete || loaded.Lifecycle != "services_restarted" {
		t.Fatalf("post-completion put failure state = %+v err=%v", loaded, err)
	}
}

// Spec: SAF-002, SAF-017
func TestFinishRestoreRecoverPostCompletionLeaseReleaseFailure(t *testing.T) {
	t.Parallel()
	failure := &ReviewStoreFailure{FailPut: func(key string, body []byte) bool {
		return strings.Contains(key, "locks/lease.json") && bytes.Contains(body, []byte(`"released": true`))
	}}
	f := newRestoreFinishFixture(t, failure)
	f.state.Operation = s3store.OperationRecover
	f.state.Lifecycle = "app_left_stopped"
	result := &RestoreResult{Profile: config.ProfileRecover, Success: true}
	_, err := restore.FinishRestore(context.Background(), f.rt, f.lease, f.state, result, RestoreOptions{Profile: config.ProfileRecover}, nil, nil, false, nil)
	if err != nil {
		t.Fatalf("recover post-completion lease release failure surfaced: %v", err)
	}
	if f.stopCalls != 0 {
		t.Fatalf("recover stop calls = %d, want 0 after completion", f.stopCalls)
	}
	if !result.Success || result.Error != "" || len(result.Warnings) == 0 {
		t.Fatalf("recover post-completion lease release result = %+v", result)
	}
	loaded, err := LoadTestQuiesceState(context.Background(), f.store, f.rt.PublicKey)
	if err != nil || loaded == nil || loaded.Phase != s3store.PhaseComplete || loaded.Lifecycle != "app_left_stopped" {
		t.Fatalf("recover post-completion lease release state = %+v err=%v", loaded, err)
	}
}

// Spec: SAF-017
func TestFinishRestoreLeaseErrorAfterCompletionStopsServices(t *testing.T) {
	t.Parallel()
	f := newRestoreFinishFixture(t, nil)
	if err := f.lease.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	result := &RestoreResult{Profile: config.ProfileRestore, Success: true}
	_, err := restore.FinishRestore(context.Background(), f.rt, f.lease, f.state, result, RestoreOptions{Profile: config.ProfileRestore}, nil, nil, false, nil)
	if !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("lease error not surfaced: %v", err)
	}
	if f.stopCalls != 0 {
		t.Fatalf("stop calls = %d, want 0 (unleased stop forbidden)", f.stopCalls)
	}
	if result.Success {
		t.Fatalf("lease error result = %+v", result)
	}
}

// Spec: SAF-010
func TestCleanupSubprocessEnvironmentPreservesPeerOverrides(t *testing.T) {
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	t.Setenv("FUDGE_PEER_KEY", "/tmp/peer-key")
	t.Setenv("FUDGE_PEER_KNOWN_HOSTS", "/tmp/peer-known-hosts")
	t.Setenv("FUDGE_REMOTE_CONFIG_DIR", "/tmp/remote-config")
	t.Setenv("FUDGE_REMOTE_FUDGE_BIN", "/tmp/remote-fudge")
	t.Setenv("FUDGE_SSH_BIN", "/tmp/ssh")
	t.Setenv("FUDGE_SSH_IDENTITY", "/tmp/identity")
	t.Setenv("FUDGE_SSH_KNOWN_HOSTS", "/tmp/known-hosts")
	t.Setenv("FUDGE_SSH_STRICT", "1")
	t.Setenv("FUDGE_TEST_REMOTE", "yes")
	t.Setenv("UNRELATED_SECRET", "must-not-leak")
	env := core.CleanupSubprocessEnvironment()
	joined := "\n" + strings.Join(env, "\n") + "\n"
	for _, want := range []string{
		"FUDGE_SSH_IDENTITY=/tmp/identity",
		"FUDGE_SSH_KNOWN_HOSTS=/tmp/known-hosts",
		"FUDGE_SSH_STRICT=1",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("cleanup environment missing %q:\n%s", want, joined)
		}
	}
	if testmode.Enabled() {
		for _, want := range []string{
			"FUDGE_PEER_KEY=/tmp/peer-key",
			"FUDGE_PEER_KNOWN_HOSTS=/tmp/peer-known-hosts",
			"FUDGE_REMOTE_CONFIG_DIR=/tmp/remote-config",
			"FUDGE_REMOTE_FUDGE_BIN=/tmp/remote-fudge",
			"FUDGE_SSH_BIN=/tmp/ssh",
			"FUDGE_TEST_REMOTE=yes",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("cleanup environment missing %q:\n%s", want, joined)
			}
		}
	} else {
		for _, forbidden := range []string{"FUDGE_PEER_KEY", "FUDGE_PEER_KNOWN_HOSTS", "FUDGE_REMOTE_CONFIG_DIR", "FUDGE_REMOTE_FUDGE_BIN", "FUDGE_SSH_BIN", "FUDGE_TEST_REMOTE"} {
			if strings.Contains(joined, forbidden+"=") {
				t.Fatalf("production build forwarded test override %q:\n%s", forbidden, joined)
			}
		}
	}
	if strings.Contains(joined, "UNRELATED_SECRET") {
		t.Fatalf("cleanup environment leaked unrelated secret:\n%s", joined)
	}
}

func TestFailBackupValidationSurfacesEvidenceWriteErrors(t *testing.T) {
	t.Parallel()
	failure := &ReviewStoreFailure{FailPut: func(key string, _ []byte) bool {
		return strings.Contains(key, "runs/") || strings.Contains(key, "state/quiesce.json")
	}}
	_, store := NewReviewFlowStore(t, failure)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "op-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config: &config.Config{Project: config.ProjectConfig{Name: "p"}},
		Store:  store, SourceProject: "p", SourceEnv: "e",
		PublicKey: publicKey, PrivateKey: privateKey,
		RetrySleep: func(context.Context, time.Duration) error { return nil },
	}
	state := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationBackup,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: lease.Owner, Coordinator: "coord", Timestamp: "2026-04-01T12:00:00Z",
	}
	result := &BackupResult{RunID: "op-1", Status: "running"}
	_, failErr := backup.FailBackupValidation(ctx, rt, lease, state, result, "op-1", time.Now().UTC(), nil, s3store.ResticCheck{}, s3store.Verification{OK: false}, errors.New("validation boom"))
	if failErr == nil || !strings.Contains(failErr.Error(), "write failed run record") || !strings.Contains(failErr.Error(), "persist complete quiesce state") {
		t.Fatalf("validation evidence errors not surfaced: %v", failErr)
	}
	if result.Warning == "" || !strings.Contains(result.Warning, "write failed run record") {
		t.Fatalf("validation evidence warning missing: %+v", result)
	}
}

// Spec: BKP-003
func TestRunBackupRunOperatorRelaysRemoteExitTwo(t *testing.T) {
	t.Parallel()
	sshPath := filepath.Join(t.TempDir(), "ssh")
	sshRunner := &sshx.Runner{SSHBinary: sshPath, RunFunc: func(_ context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		switch {
		case strings.Contains(command, "id -u"):
			return sshx.Result{RawStdout: "0\n"}, nil
		case strings.Contains(command, "--dry-run"):
			return sshx.Result{RawStderr: "usage: bad flag\n", ExitCode: 2}, nil
		default:
			return sshx.Result{RawStderr: "unexpected command: " + command + "\n", ExitCode: 99}, nil
		}
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {SSH: "root@coord"}},
		},
		SourceProject: "p", SourceEnv: "production",
		SSH: sshRunner,
	}
	_, _, err := RunBackupRunOperator(context.Background(), rt, BackupOptions{DryRun: true})
	var exitErr *ExitCodeError
	if !errors.As(err, &exitErr) || exitErr.Code != 2 {
		t.Fatalf("remote exit 2 relay = %v, want ExitCodeError code 2", err)
	}
}

// Spec: BKP-003
func TestBoundedOutputTruncatesAtLimit(t *testing.T) {
	t.Parallel()
	out := &operator.BoundedOutput{Limit: 16}
	data := bytes.Repeat([]byte("a"), 32)
	n, err := out.Write(data)
	if err != nil || n != len(data) {
		t.Fatalf("bounded output write = %d, %v", n, err)
	}
	if !out.Truncated || out.String() != strings.Repeat("a", 16) {
		t.Fatalf("bounded output = truncated=%v value=%q", out.Truncated, out.String())
	}
}
