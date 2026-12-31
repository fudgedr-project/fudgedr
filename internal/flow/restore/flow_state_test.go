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
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestReviewDryRunStaleCleanupDoesNotMutate(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	stale := SliceAStaleRestoreState("stale")
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &stale); err != nil {
		t.Fatal(err)
	}
	startCalls := 0
	rt := &Runtime{
		Store:     store,
		PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{
			UncloudContext: "ctx",
			Project:        config.ProjectConfig{Name: "p", Coordinator: "h"},
			Quiesce:        config.QuiesceConfig{Services: []string{"web"}},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "h"},
		Restic:       resticx.New(resticx.Repo{Endpoint: server.URL, Bucket: "b", Project: "p", Env: "e", Password: "pw"}),
		QuiesceStart: func(context.Context, []string, time.Duration) error {
			startCalls++
			return nil
		},
	}
	result, err := RunRestore(context.Background(), rt, RestoreOptions{Profile: "restore", DryRun: true})
	if err == nil {
		t.Fatal("dry-run with stale state succeeded")
	}
	if result == nil || result.Plan == nil {
		t.Fatalf("dry-run result plan missing: result=%+v err=%v", result, err)
	}
	joined := strings.Join(result.Plan.Blockers, "; ")
	if !strings.Contains(joined, "stale quiesce state requires cleanup") {
		t.Fatalf("dry-run plan blockers missing stale cleanup: %v", result.Plan.Blockers)
	}
	if startCalls != 0 {
		t.Fatalf("dry-run called quiesce start %d times", startCalls)
	}
	if info, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || info != nil {
		t.Fatalf("dry-run acquired lease: %+v err=%v", info, loadErr)
	}
	after, loadErr := LoadTestQuiesceState(context.Background(), store, publicKey)
	if loadErr != nil || after == nil || after.Phase != s3store.PhaseStopped {
		t.Fatalf("dry-run mutated stale state: %+v err=%v", after, loadErr)
	}
}

func writeSliceAFakeSSH(t *testing.T, unitStatus string) (sshx.Runner, string) {
	t.Helper()
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	runDir := filepath.Join(dir, "run")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	systemdRun := `#!/bin/bash
res=""
prev=""
no_block=0
for arg in "$@"; do
  if [ "$arg" = "--no-block" ]; then no_block=1; fi
  if [ "$prev" = "--result-file" ]; then res="$arg"; fi
  prev="$arg"
done
if [ "$no_block" -ne 1 ]; then echo "missing --no-block" >&2; exit 2; fi
if [ -n "$res" ]; then printf '{"status":"committed"}\n' > "$res"; fi
exit 0
`
	systemctl := fmt.Sprintf(`#!/bin/bash
case "$1" in
  is-active) exit 3 ;;
  show) echo %s; exit 0 ;;
  *) exit 0 ;;
esac
`, unitStatus)
	if err := os.WriteFile(filepath.Join(binDir, "systemd-run"), []byte(systemdRun), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(systemctl), 0o700); err != nil {
		t.Fatal(err)
	}
	sshScript := `#!/bin/bash
export PATH="` + binDir + `:$PATH"
export TEST_RUN_DIR="` + runDir + `"
last="${@: -1}"
case "$last" in
  *"id -u"*) echo 0; exit 0 ;;
esac
cmd=$(printf '%s' "$last" | sed -E 's/^timeout([[:space:]]+[^[:space:]]+){3}[[:space:]]+//')
cmd=${cmd//\/run\//$TEST_RUN_DIR/}
exec bash -c "$cmd"
`
	sshPath := filepath.Join(dir, "ssh")
	if err := os.WriteFile(sshPath, []byte(sshScript), 0o700); err != nil {
		t.Fatal(err)
	}
	hook := func(ctx context.Context, target sshx.Target, command string, stdin []byte, stdoutWriter, stderrWriter io.Writer) (sshx.Result, error) {
		if strings.Contains(command, "id -u") {
			result := sshx.Result{RawStdout: "0\n"}
			if stdoutWriter != nil {
				_, _ = io.WriteString(stdoutWriter, result.RawStdout)
			}
			return result, nil
		}
		rewritten := strings.ReplaceAll(command, "/run/", runDir+"/")
		rewritten = strings.ReplaceAll(rewritten, "sleep 1", "sleep 0")
		cmd := exec.CommandContext(ctx, "bash", "-c", rewritten)
		cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"), "TEST_RUN_DIR="+runDir)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		result := sshx.Result{RawStdout: stdout.String(), RawStderr: stderr.String()}
		if stdoutWriter != nil {
			_, _ = io.WriteString(stdoutWriter, result.RawStdout)
		}
		if stderrWriter != nil {
			_, _ = io.WriteString(stderrWriter, result.RawStderr)
		}
		if runErr == nil {
			return result, nil
		}
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
			return result, nil
		}
		return result, runErr
	}
	return sshx.Runner{SSHBinary: sshPath, RunFunc: hook}, dir
}

func TestReviewAdhocBackupCommittedResultWithNonzeroUnitFails(t *testing.T) {
	t.Parallel()
	runner, _ := writeSliceAFakeSSH(t, "1")
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {SSH: "root@coord"}},
		},
		SourceProject: "p", SourceEnv: "production", EnvName: "production",
		SSH: &runner,
	}
	result, _, err := RunBackupRunOperator(context.Background(), rt, BackupOptions{})
	var exitErr *ExitCodeError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("adhoc committed result with nonzero unit = err=%v, want ExitCodeError 1", err)
	}
	if result == nil || result.Status != s3store.RunStatusCommitted {
		t.Fatalf("adhoc result = %+v", result)
	}
}

func TestReviewRecoverCleanupStopVerifyNeverStarts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		stopErr   error
		services  []uncloudx.ServiceInfo
		wantPhase string
		wantLife  string
		wantErr   string
	}{
		{name: "stop error", stopErr: errors.New("stop boom"), wantPhase: s3store.PhaseFailed, wantLife: "services_stop_failed", wantErr: "stop boom"},
		{
			name: "still running", wantPhase: s3store.PhaseFailed, wantLife: "services_stop_failed", wantErr: "still running",
			services: []uncloudx.ServiceInfo{{Name: "web", Containers: []uncloudx.ContainerInfo{{ID: "c1", Running: true}}}},
		},
		{name: "verified stopped", wantPhase: s3store.PhaseComplete, wantLife: "services_left_stopped"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := ReviewCleanupStore(t)
			ReviewCleanupLease(t, store, "owner", "run-1")
			startCalls := 0
			rt := ReviewCleanupRuntime(store, func(context.Context, []string, time.Duration) error {
				startCalls++
				return nil
			})
			rt.QuiesceStop = func(context.Context, []string, bool, time.Duration) error { return tc.stopErr }
			rt.ListServices = func(context.Context) ([]uncloudx.ServiceInfo, error) { return tc.services, nil }
			req := ReviewCleanupRequest("owner", "run-1")
			req.Operation = s3store.OperationRecover
			req.ServicesStopped = false
			err := CleanupQuiesceInProcess(context.Background(), rt, req)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("recover cleanup failed: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("recover cleanup error = %v, want containing %q", err, tc.wantErr)
			}
			if startCalls != 0 {
				t.Fatalf("recover cleanup started services %d times", startCalls)
			}
			state, loadErr := LoadTestQuiesceState(context.Background(), store, rt.PublicKey)
			if loadErr != nil || state == nil || state.Phase != tc.wantPhase || state.Lifecycle != tc.wantLife {
				t.Fatalf("recover cleanup state = %+v err=%v, want phase=%q lifecycle=%q", state, loadErr, tc.wantPhase, tc.wantLife)
			}
		})
	}
}

func TestReviewOwnershipLostCleanupRestartsAndSkipsWrites(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	if _, err := s3store.AcquireLease(context.Background(), store, "p", "e", "new-owner", "new-run", "backup", 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	startCalls := 0
	rt := ReviewCleanupRuntime(store, func(context.Context, []string, time.Duration) error {
		startCalls++
		if startCalls == 1 {
			return errors.New("transient")
		}
		return nil
	})
	req := ReviewCleanupRequest("owner", "run-1")
	req.OwnershipLost = true
	req.ServicesStopped = true
	err := CleanupQuiesceInProcess(context.Background(), rt, req)
	if err == nil || !errors.Is(err, s3store.ErrLeaseLost) || !strings.Contains(err.Error(), "services left stopped") {
		t.Fatalf("ownership-lost cleanup error = %v", err)
	}
	if startCalls != 0 {
		t.Fatalf("ownership-lost start attempts = %d, want 0 while another lease owner is active", startCalls)
	}
	if state, loadErr := s3store.LoadQuiesceState(context.Background(), store); loadErr != nil || state != nil {
		t.Fatalf("ownership-lost cleanup wrote state: %+v err=%v", state, loadErr)
	}
	if info, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || info == nil || info.Owner != "new-owner" {
		t.Fatalf("ownership-lost cleanup modified lease: %+v err=%v", info, loadErr)
	}
}

func TestReviewOwnershipLostRecoverCleanupSkipsStop(t *testing.T) {
	t.Parallel()
	stopCalls := 0
	rt := &Runtime{
		Config: &config.Config{
			UncloudContext: "ctx",
			Quiesce:        config.QuiesceConfig{Services: []string{"web"}},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		QuiesceStop: func(context.Context, []string, bool, time.Duration) error {
			stopCalls++
			return nil
		},
		QuiesceStart: func(context.Context, []string, time.Duration) error { return nil },
		RetrySleep:   func(context.Context, time.Duration) error { return nil },
	}
	req := ReviewCleanupRequest("owner", "run-1")
	req.Operation = s3store.OperationRecover
	req.ServicesStopped = false
	req.OwnershipLost = true
	err := CleanupQuiesceInProcess(context.Background(), rt, req)
	if err == nil || !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("ownership-lost recover cleanup error = %v", err)
	}
	if stopCalls != 0 {
		t.Fatalf("ownership-lost recover cleanup stop calls = %d, want 0", stopCalls)
	}
}

func TestReviewPostMutationStopIgnoresNewLeaseOwnerAndSkipsWrites(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	oldLease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "old-run", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := oldLease.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.AcquireLease(context.Background(), store, "p", "e", "new-owner", "new-run", "restore", 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	stopCalls := 0
	rt := &Runtime{
		Store: store,
		Config: &config.Config{
			UncloudContext: "ctx",
			Quiesce:        config.QuiesceConfig{Services: []string{"web"}},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "h"},
		QuiesceStop: func(context.Context, []string, bool, time.Duration) error {
			stopCalls++
			return nil
		},
		ListServices: func(context.Context) ([]uncloudx.ServiceInfo, error) { return nil, nil },
	}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "old-run", Operation: s3store.OperationRestore,
		OperationID: "old-run", TargetContext: "ctx", Services: []string{"web"},
		Mutated: true, MutatedComponents: []string{"db"}, Lifecycle: "services_restarted",
	}
	result := &RestoreResult{Profile: config.ProfileRestore}
	_ = restore.HandlePostMutationOutcome(context.Background(), rt, oldLease, state, result, RestoreOptions{Profile: config.ProfileRestore}, errors.New("boom"), false, true)
	if stopCalls != 0 {
		t.Fatalf("post-mutation stop calls = %d, want 0 (unleased stop forbidden)", stopCalls)
	}
	if loaded, loadErr := s3store.LoadQuiesceState(context.Background(), store); loadErr != nil || loaded != nil {
		t.Fatalf("post-mutation lease-loss wrote state: %+v err=%v", loaded, loadErr)
	}
}

func TestReviewOfflineRejectsSymlinksAndNonDirectories(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	outside := t.TempDir()
	linkDir := filepath.Join(root, "inv-link")
	if err := os.Symlink(outside, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := drill.ValidateInvocationDir(root, linkDir, "inv-link"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink invocation dir accepted: %v", err)
	}
	filePath := filepath.Join(root, "inv-file")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := drill.ValidateInvocationDir(root, filePath, "inv-file"); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("non-directory invocation dir accepted: %v", err)
	}
	rootLink := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(outside, rootLink); err != nil {
		t.Fatal(err)
	}
	if err := drill.ValidateInvocationDir(rootLink, filepath.Join(rootLink, "inv"), "inv"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink scratch root accepted: %v", err)
	}
	markerDir := filepath.Join(root, "inv-marker")
	if err := os.MkdirAll(markerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideMarker := filepath.Join(outside, "marker")
	if err := os.WriteFile(outsideMarker, []byte(`{"owner":"fudgedr","invocation":"inv-marker"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideMarker, filepath.Join(markerDir, ".fudge-drill-owner")); err != nil {
		t.Fatal(err)
	}
	if err := drill.ValidateInvocationDir(root, markerDir, "inv-marker"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink marker accepted: %v", err)
	}
	if err := drill.WriteDrillOwnerMarker(markerDir, "inv-marker", time.Now().UTC()); err == nil {
		t.Fatal("marker write followed existing symlink")
	}
	old := time.Now().UTC().Add(-48 * time.Hour)
	targetDir := filepath.Join(outside, "owned-old")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := drill.WriteDrillOwnerMarker(targetDir, "owned-old", old); err != nil {
		t.Fatal(err)
	}
	staleLink := filepath.Join(root, "stale-link")
	if err := os.Symlink(targetDir, staleLink); err != nil {
		t.Fatal(err)
	}
	if errs := drill.CleanupStaleDrillDirs(root, time.Now().UTC().Add(-24*time.Hour), map[string]bool{}, true); len(errs) != 0 {
		t.Fatalf("stale cleanup errors: %v", errs)
	}
	if _, err := os.Stat(targetDir); err != nil {
		t.Fatalf("stale cleanup followed symlink and removed target: %v", err)
	}
}

func TestReviewOwnershipLostStaleCleanupValidatesAndPreservesOperation(t *testing.T) {
	store := ReviewCleanupStore(t)
	lease := ReviewCleanupLease(t, store, "owner", "run-1")
	ctx := context.Background()
	publicKey, privateKey := QuiesceSigningKeys(t)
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
		Store:     store,
		PublicKey: publicKey, PrivateKey: privateKey,
		Config:        &config.Config{UncloudContext: "ctx"},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Secrets:      &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "canary-secret-9x"}},
	}
	invalidState := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationRestore,
		TargetContext: "ctx", Services: []string{"web"}, Phase: s3store.PhaseStopped,
		Owner: "owner", Coordinator: "coord", Timestamp: "2026-04-01T12:00:00Z",
	}
	if err := SaveTestQuiesceState(ctx, store, privateKey, &invalidState); err == nil || !strings.Contains(err.Error(), "operation_id") {
		t.Fatalf("invalid state save error = %v, want operation_id validation", err)
	}
	cases := []struct {
		name   string
		mutate func(*s3store.QuiesceState)
	}{
		{name: "owner mismatch", mutate: func(s *s3store.QuiesceState) { s.Owner = "other-owner" }},
		{name: "context mismatch", mutate: func(s *s3store.QuiesceState) { s.TargetContext = "other-ctx" }},
		{name: "mutated fail closed", mutate: func(s *s3store.QuiesceState) {
			s.Mutated = true
			s.MutatedComponents = []string{"db"}
			s.Phase = s3store.PhaseFailed
		}},
		{name: "recover fail closed", mutate: func(s *s3store.QuiesceState) { s.Operation = s3store.OperationRecover }},
	}
	for _, tc := range cases {
		stale := s3store.QuiesceState{
			Schema: 1, Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationRestore,
			OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
			Phase: s3store.PhaseStopped, Owner: "owner", Coordinator: "coord", Timestamp: "2026-04-01T12:00:00Z",
		}
		tc.mutate(&stale)
		stateCopy := stale
		if _, etag, loadErr := LoadTestQuiesceStateWithETag(ctx, store, publicKey); loadErr == nil {
			stateCopy.ETag = etag
		}
		if err := SaveTestQuiesceState(ctx, store, privateKey, &stateCopy); err != nil {
			t.Fatal(err)
		}
		before := calls
		if err := backup.RunOwnershipLostStaleCleanup(ctx, rt, lease, "run-1", errors.New("boom")); err == nil {
			t.Fatalf("%s stale state accepted", tc.name)
		}
		if calls != before {
			t.Fatalf("%s stale state ran cleanup", tc.name)
		}
	}
	// Replace with valid restore state and ensure cleanup runs preserving operation and redacting cause.
	valid := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "owner", Coordinator: "coord", Timestamp: "2026-04-01T12:00:00Z",
	}
	if _, etag, loadErr := LoadTestQuiesceStateWithETag(ctx, store, publicKey); loadErr == nil {
		valid.ETag = etag
	}
	if err := SaveTestQuiesceState(ctx, store, privateKey, &valid); err != nil {
		t.Fatal(err)
	}
	if err := backup.RunOwnershipLostStaleCleanup(ctx, rt, lease, "run-1", errors.New("boom canary-secret-9x")); err != nil {
		t.Fatalf("valid ownership-lost stale cleanup: %v", err)
	}
	if calls == 0 {
		t.Fatal("valid ownership-lost stale state did not run cleanup")
	}
	if !captured.OwnershipLost || captured.Operation != s3store.OperationRestore || captured.RunID != "run-1" {
		t.Fatalf("ownership-lost cleanup request = %+v", captured)
	}
	if strings.Contains(captured.Error, "canary-secret-9x") || strings.Contains(captured.Reason, "canary-secret-9x") {
		t.Fatalf("ownership-lost cleanup request leaked secret: %+v", captured)
	}
}

func TestReviewMalformedLiveHandshakeWritesFailureMarker(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Store: store, SourceProject: "p", SourceEnv: "e", PublicKey: publicKey, PrivateKey: privateKey}
	state := &drill.LiveHandshakeState{MarkerErr: fmt.Errorf("decode finalize result: invalid character")}
	_, markerErr := drill.LiveDrillMarkerFailure(context.Background(), rt, nil, "host-a", "stage", "attempt-1", "run-1", state)
	if markerErr == nil {
		t.Fatal("expected marker error")
	}
	marker, _, loadErr := s3store.LoadDrillMarker(context.Background(), store, publicKey, "live")
	if loadErr != nil || marker == nil {
		t.Fatalf("failure marker not written: %+v err=%v", marker, loadErr)
	}
	if marker.Result != s3store.DrillResultFailure || marker.Error == "" || marker.RunID != "run-1" {
		t.Fatalf("failure marker = %+v", marker)
	}
}

func TestReviewStatusWarnsWithoutCommittedRun(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	failedID := s3store.NewRunID(now)
	failed := FlowRecord(failedID, "aaaaaa01", now)
	failed.Status = s3store.RunStatusFailed
	failed.Error = "dump failed"
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, failed); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Store: store, PublicKey: publicKey, PrivateKey: privateKey, Config: &config.Config{}}
	status, err := StatusOperator(context.Background(), rt)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(status.Warnings, "; ")
	if status.LatestCommitted != nil || !strings.Contains(joined, "is failed") || !strings.Contains(joined, "dump failed") {
		t.Fatalf("status warnings = %v latest=%+v", status.Warnings, status.LatestCommitted)
	}
}

func TestReviewLiveTargetOperatorRejectsMutatingCommandsAndSkipsPrune(t *testing.T) {
	t.Parallel()
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {SSH: "root@coord"}},
		},
		EnvName: "staging", SourceProject: "p", SourceEnv: "production", LiveTarget: true,
	}
	for _, command := range []string{"backup", "restore", "recover", "prune"} {
		if _, _, _, err := RunCoordinatorFudge(context.Background(), rt, command, nil); !errors.Is(err, config.ErrUsage) {
			t.Fatalf("live-target %s error = %v, want ErrUsage", command, err)
		}
	}
	if _, _, err := RunBackupRunOperator(context.Background(), rt, BackupOptions{}); !errors.Is(err, config.ErrUsage) {
		t.Fatalf("live-target backup run error = %v, want ErrUsage", err)
	}
	if _, err := RunOfflineDrillOperator(context.Background(), rt, OfflineDrillOperatorOptions{}); !errors.Is(err, config.ErrUsage) {
		t.Fatalf("live-target offline drill error = %v, want ErrUsage", err)
	}
	result := &StatusResult{}
	if err := operator.LoadStatusPrune(context.Background(), rt, result); err != nil {
		t.Fatalf("live-target status prune skip failed: %v", err)
	}
	if len(result.Warnings) == 0 || !strings.Contains(strings.Join(result.Warnings, "; "), "pruned state skipped") && !strings.Contains(strings.Join(result.Warnings, "; "), "prune state skipped") {
		t.Fatalf("live-target status prune warning missing: %v", result.Warnings)
	}
}

func TestReviewLiveTargetVerifyUsesSourceFlagsAndRawStdout(t *testing.T) {
	t.Parallel()
	argsFile := filepath.Join(t.TempDir(), "args.txt")
	sshPath := filepath.Join(t.TempDir(), "ssh")
	sshRunner := &sshx.Runner{SSHBinary: sshPath, RunFunc: func(_ context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		if strings.Contains(command, "id -u") {
			return sshx.Result{RawStdout: "0\n"}, nil
		}
		if err := os.WriteFile(argsFile, []byte(command+"\n"), 0o600); err != nil {
			return sshx.Result{}, err
		}
		return sshx.Result{RawStdout: `{"records_ok":true,"repository_ok":true,"snapshots_ok":true}` + "\n"}, nil
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {SSH: "root@coord"}},
		},
		EnvName: "staging", SourceProject: "p", SourceEnv: "production", LiveTarget: true,
		SSH: sshRunner,
	}
	if _, _, _, err := RunCoordinatorFudge(context.Background(), rt, "verify-repo", nil); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	command := string(logged)
	for _, want := range []string{"--env", "staging", "--source-project", "--source-env", "production"} {
		if !strings.Contains(command, want) {
			t.Fatalf("verify-repo command missing %q: %s", want, command)
		}
	}
}

func TestReviewRestoreSetsVerificationCompletedAtBeforeStart(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	result := &RestoreResult{Profile: config.ProfileRestore}
	startedBeforeTimestamp := false
	stopped := false
	rt := &Runtime{
		Store:     store,
		PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{
			UncloudContext: "ctx",
			Quiesce:        config.QuiesceConfig{Services: []string{"web"}},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "h"},
		QuiesceStop:  func(context.Context, []string, bool, time.Duration) error { stopped = true; return nil },
		ListServices: func(context.Context) ([]uncloudx.ServiceInfo, error) {
			state := "exited"
			running := false
			if !stopped {
				state = "running"
				running = true
			}
			return []uncloudx.ServiceInfo{{Name: "web", Containers: []uncloudx.ContainerInfo{{ID: "c1", Running: running, State: state}}}}, nil
		},
		QuiesceStartRequired: func(context.Context, []string, time.Duration) error {
			startedBeforeTimestamp = result.VerificationCompletedAt != ""
			return nil
		},
	}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Owner: "owner", Coordinator: "h",
	}
	if _, err := restore.RunRestoreUnderLease(context.Background(), rt, lease, RestoreOptions{Profile: config.ProfileRestore}, result, nil, state, "op-1"); err != nil {
		t.Fatalf("restore under lease failed: %v", err)
	}
	if result.VerificationCompletedAt == "" {
		t.Fatal("verification_completed_at not set")
	}
	if _, err := time.Parse(time.RFC3339Nano, result.VerificationCompletedAt); err != nil {
		t.Fatalf("verification_completed_at = %q: %v", result.VerificationCompletedAt, err)
	}
	if !startedBeforeTimestamp {
		t.Fatal("quiesce start occurred before verification_completed_at was recorded")
	}
}

func TestReviewRestorePayloadAndPeerAdditionalSafetyCopies(t *testing.T) {
	t.Parallel()
	rt := &Runtime{Secrets: &config.Secrets{Values: map[string]string{}}}
	result := &RestoreResult{
		Profile: config.ProfileRestore, Success: true, SourceRunID: "run-1",
		Verification:            s3store.Verification{OK: true},
		VerificationCompletedAt: "2026-04-01T12:00:00.123456789Z",
	}
	payload := drill.RestorePayloadFromResult(rt, result)
	if payload.VerificationCompletedAt != result.VerificationCompletedAt {
		t.Fatalf("payload verification timestamp = %q", payload.VerificationCompletedAt)
	}
	if roundTrip := drill.RestoreResultFromPayload(payload); roundTrip.VerificationCompletedAt != result.VerificationCompletedAt {
		t.Fatalf("round-trip verification timestamp = %q", roundTrip.VerificationCompletedAt)
	}
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state := &s3store.QuiesceState{Project: "p", Env: "e", RunID: "op-1"}
	peerResult := &RestoreResult{}
	_, err = restore.HandlePeerRestoreResponse(context.Background(), &Runtime{Store: store}, lease, state, peerResult, "db", "db:postgres:h:c:fudge_tmp", "fudge_safety",
		&PeerRestoreResponse{OK: false, Mutated: true, SafetyCopy: "fudge_safety", SafetyRetained: true, AdditionalSafetyCopies: []string{"db:postgres:h:c:fudge_roles_db_op-1"}},
		errors.New("boom"))
	if err == nil {
		t.Fatal("expected peer restore error")
	}
	extra := "db:postgres:h:c:fudge_roles_db_op-1"
	if !slices.Contains(peerResult.SafetyCopies, extra) || !slices.Contains(state.RetainedSafety, extra) || !slices.Contains(state.SafetyResources, extra) {
		t.Fatalf("additional safety copy missing: result=%v state=%+v", peerResult.SafetyCopies, state)
	}
}

func TestReviewPruneAllAbsentRepairRule(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	entries := []s3store.RecordEntry{
		{Valid: true, RunID: "all-absent", Record: s3store.RunRecord{RunID: "all-absent", Status: s3store.RunStatusCommitted, Components: []s3store.ComponentRecord{{Name: "a", SnapshotID: "aaaaaa02"}}}},
		{Valid: true, RunID: "partial", Record: s3store.RunRecord{RunID: "partial", Status: s3store.RunStatusCommitted, Components: []s3store.ComponentRecord{{Name: "a", SnapshotID: "aaaaaa03"}, {Name: "b", SnapshotID: "aaaaaa04"}}}},
		{Valid: true, RunID: "empty", Record: s3store.RunRecord{RunID: "empty", Status: s3store.RunStatusCommitted}},
		{Valid: true, RunID: "tombstoned", Record: s3store.RunRecord{RunID: "tombstoned", Status: s3store.RunStatusCommitted, TombstonedAt: now.Format(time.RFC3339), Components: []s3store.ComponentRecord{{Name: "a", SnapshotID: "aaaaaa05"}}}},
	}
	plan := s3store.RetentionPlan{}
	backup.AddAllAbsentTombstoneRepair(&plan, entries, map[string]bool{"aaaaaa04": true})
	if len(plan.TombstoneOnly) != 1 || plan.TombstoneOnly[0] != "all-absent" {
		t.Fatalf("tombstone repair targets = %v", plan.TombstoneOnly)
	}
}

type sliceAPruneResumeFixture struct {
	fake       *FlowFakeS3
	store      *s3store.Store
	publicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey
	oldID      string
	newID      string
	alreadyID  string
}

func setupSliceAPruneResumeFixture(t *testing.T, serverURL string, fake *FlowFakeS3) sliceAPruneResumeFixture {
	t.Helper()
	store := SliceStore(t, serverURL, "p/e")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	fixture := sliceAPruneResumeFixture{
		fake: fake, store: store, publicKey: publicKey, privateKey: privateKey,
		oldID: s3store.NewRunID(now.Add(-2 * time.Hour)), newID: s3store.NewRunID(now),
		alreadyID: s3store.NewRunID(now.Add(-3 * time.Hour)),
	}
	for runID, snapshotID := range map[string]string{fixture.oldID: "aaaaaa06", fixture.newID: "aaaaaa07", fixture.alreadyID: "aaaaaa08"} {
		started := now
		if runID != fixture.newID {
			started = now.Add(-2 * time.Hour)
		}
		if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(runID, snapshotID, started)); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := s3store.ListRunRecords(context.Background(), store, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.RunID == fixture.alreadyID {
			if err := s3store.TombstoneRunRecord(context.Background(), store, privateKey, entry, "test", now); err != nil {
				t.Fatal(err)
			}
		}
	}
	fake.Mu.Lock()
	delete(fake.Objects, "b/p/e/runs/tombstones/"+fixture.alreadyID+".json")
	fake.Mu.Unlock()
	return fixture
}

func TestReviewPruneIntentResumeAndTombstoneRepair(t *testing.T) {
	t.Parallel()
	fake, server := NewFlowFakeS3(t)
	fixture := setupSliceAPruneResumeFixture(t, server.URL, fake)
	now := time.Now().UTC().Truncate(time.Second)
	resticClient := HookRestic(t, FakeResticHook("", func(args []string) (string, string, int) {
		if HasResticArg(args, "snapshots") {
			return `[{"id":"aaaaaa07"}]`, "", 0
		}
		return "", "", 0
	}))
	resticClient.Repo.Endpoint = server.URL
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	resticClient.Repo.AccessKey = "k"
	resticClient.Repo.SecretKey = "s"
	resticClient.Repo.Password = "pw"
	rt := &Runtime{
		Config:        &config.Config{Retention: config.RetentionConfig{KeepLast: 5, KeepFailedDays: 0}},
		SourceProject: "p", SourceEnv: "e", LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Store: fixture.store, PublicKey: fixture.publicKey, PrivateKey: fixture.privateKey,
		Restic: resticClient,
	}
	lease, err := s3store.AcquireLease(context.Background(), fixture.store, "p", "e", "owner", "prune-run", "prune", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	intent := s3store.PruneIntent{
		Project: "p", Env: "e", TargetRuns: []string{fixture.oldID, fixture.alreadyID},
		TargetSnapshots: []string{"aaaaaa06", "aaaaaa08"}, CreatedAt: now.Format(time.RFC3339),
	}
	if err := s3store.SavePruneIntent(context.Background(), fixture.store, fixture.privateKey, intent, lease); err != nil {
		t.Fatal(err)
	}
	state, _, runErr := backup.RunRetentionUnderLease(context.Background(), rt, lease)
	if runErr != nil {
		t.Fatalf("prune resume failed: %v", runErr)
	}
	if state == nil || state.Status != "success" || len(state.PrunedRuns) != 2 {
		t.Fatalf("resume state = %+v", state)
	}
	oldEntry, err := s3store.LoadRunRecord(context.Background(), fixture.store, fixture.publicKey, fixture.oldID)
	if err != nil || oldEntry.Record.TombstonedAt == "" {
		t.Fatalf("intent target not tombstoned: %+v err=%v", oldEntry, err)
	}
	newEntry, err := s3store.LoadRunRecord(context.Background(), fixture.store, fixture.publicKey, fixture.newID)
	if err != nil || newEntry.Record.TombstonedAt != "" {
		t.Fatalf("kept record tombstoned: %+v err=%v", newEntry, err)
	}
	if _, ok := fake.Get("b/p/e/runs/tombstones/" + fixture.alreadyID + ".json"); !ok {
		t.Fatal("already tombstoned target tombstone object not repaired")
	}
	if remaining, err := s3store.LoadPruneIntent(context.Background(), fixture.store, fixture.publicKey); err != nil || remaining != nil {
		t.Fatalf("prune intent not deleted: %+v err=%v", remaining, err)
	}
}

func TestReviewPruneIntentDeleteFailureRetriesIdempotently(t *testing.T) {
	t.Parallel()
	fake := &FlowFakeS3{Objects: map[string]FlowFakeObject{}}
	var failDelete atomic.Bool
	failDelete.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "prune-intent") && failDelete.Swap(false) {
			S3Error(w, http.StatusInternalServerError, "InternalError")
			return
		}
		fake.Handle(w, r)
	}))
	defer server.Close()
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	oldID := s3store.NewRunID(now.Add(-2 * time.Hour))
	newID := s3store.NewRunID(now)
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(oldID, "aaaaaa06", now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(newID, "aaaaaa07", now)); err != nil {
		t.Fatal(err)
	}
	resticClient := HookRestic(t, FakeResticHook("", func(args []string) (string, string, int) {
		if HasResticArg(args, "snapshots") {
			return `[{"id":"aaaaaa07"}]`, "", 0
		}
		return "", "", 0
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
	state, _, firstErr := backup.RunRetentionUnderLease(context.Background(), rt, lease)
	if firstErr == nil || state == nil || state.Status != "success" {
		t.Fatalf("first prune = state=%+v err=%v", state, firstErr)
	}
	if remaining, loadErr := s3store.LoadPruneIntent(context.Background(), store, publicKey); loadErr != nil || remaining == nil {
		t.Fatalf("intent not preserved after delete failure: %+v err=%v", remaining, loadErr)
	}
	rt.Config.Retention.KeepLast = 5
	state, _, secondErr := backup.RunRetentionUnderLease(context.Background(), rt, lease)
	if secondErr != nil || state == nil || state.Status != "success" {
		t.Fatalf("retry prune = state=%+v err=%v", state, secondErr)
	}
	if remaining, loadErr := s3store.LoadPruneIntent(context.Background(), store, publicKey); loadErr != nil || remaining != nil {
		t.Fatalf("intent not deleted on retry: %+v err=%v", remaining, loadErr)
	}
}

func TestReviewPruneRecordsActualResticExitCodeAndRepairsTombstones(t *testing.T) {
	t.Parallel()
	fake, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	oldID := s3store.NewRunID(now.Add(-2 * time.Hour))
	newID := s3store.NewRunID(now)
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(oldID, "aaaaaa06", now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(newID, "aaaaaa07", now)); err != nil {
		t.Fatal(err)
	}
	failClient := HookRestic(t, FakeResticHook("", func(args []string) (string, string, int) {
		switch {
		case HasResticArg(args, "snapshots"):
			return `[{"id":"aaaaaa06"},{"id":"aaaaaa07"}]`, "", 0
		case HasResticArg(args, "forget"):
			return "", "", 9
		default:
			return "", "", 0
		}
	}))
	failClient.Repo.Endpoint = server.URL
	failClient.Repo.Bucket = "b"
	failClient.Repo.Project = "p"
	failClient.Repo.Env = "e"
	failClient.Repo.AccessKey = "k"
	failClient.Repo.SecretKey = "s"
	failClient.Repo.Password = "pw"
	rt := &Runtime{
		Config:        &config.Config{Retention: config.RetentionConfig{KeepLast: 1, KeepFailedDays: 0}},
		SourceProject: "p", SourceEnv: "e", LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Restic: failClient,
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "prune-run", "prune", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state, _, runErr := backup.RunRetentionUnderLease(context.Background(), rt, lease)
	if runErr == nil || state == nil || state.Status != "failed" || state.ExitCode != 9 {
		t.Fatalf("prune failure state = %+v err=%v", state, runErr)
	}
	if remaining, loadErr := s3store.LoadPruneIntent(context.Background(), store, publicKey); loadErr != nil || remaining == nil {
		t.Fatalf("intent not preserved on failure: %+v err=%v", remaining, loadErr)
	}
	// Repair a tombstoned record missing its tombstone object on a no-op prune.
	noopClient := HookRestic(t, FakeResticHook("", func(args []string) (string, string, int) {
		if HasResticArg(args, "snapshots") {
			return `[{"id":"aaaaaa07"}]`, "", 0
		}
		return "", "", 0
	}))
	noopClient.Repo.Endpoint = server.URL
	noopClient.Repo.Bucket = "b"
	noopClient.Repo.Project = "p"
	noopClient.Repo.Env = "e"
	noopClient.Repo.AccessKey = "k"
	noopClient.Repo.SecretKey = "s"
	noopClient.Repo.Password = "pw"
	rt.Restic = noopClient
	if err := s3store.DeletePruneIntent(context.Background(), store, lease); err != nil {
		t.Fatal(err)
	}
	entries, err := s3store.ListRunRecords(context.Background(), store, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	var oldEntry s3store.RecordEntry
	for _, entry := range entries {
		if entry.RunID == oldID {
			oldEntry = entry
		}
	}
	if err := s3store.TombstoneRunRecord(context.Background(), store, privateKey, oldEntry, "test", now); err != nil {
		t.Fatal(err)
	}
	fake.Mu.Lock()
	delete(fake.Objects, "b/p/e/runs/tombstones/"+oldID+".json")
	fake.Mu.Unlock()
	rt.Config.Retention.KeepLast = 2
	if _, _, runErr := backup.RunRetentionUnderLease(context.Background(), rt, lease); runErr != nil {
		t.Fatalf("no-op prune repair failed: %v", runErr)
	}
	if _, ok := fake.Get("b/p/e/runs/tombstones/" + oldID + ".json"); !ok {
		t.Fatal("tombstone object not repaired on no-op prune")
	}
}
