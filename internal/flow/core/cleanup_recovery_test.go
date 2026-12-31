package core_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func reviewExpireOwnLease(t *testing.T, store *s3store.Store, owner, runID string) {
	t.Helper()
	info, etag, err := s3store.LoadOwnedLease(context.Background(), store, owner, runID)
	if err != nil {
		t.Fatal(err)
	}
	info.ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if _, err := store.PutConditional(context.Background(), s3store.LeaseKey, data, "application/json", "", etag); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupExpiredOwnLeaseReleasesAndPersistsState(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run-1")
	reviewExpireOwnLease(t, store, "owner", "run-1")
	startCalls := 0
	rt := ReviewCleanupRuntime(store, func(context.Context, []string, time.Duration) error {
		startCalls++
		return nil
	})
	err := CleanupQuiesceInProcess(context.Background(), rt, ReviewCleanupRequest("owner", "run-1"))
	if err == nil || !strings.Contains(err.Error(), "lease ownership lost") {
		t.Fatalf("cleanup expired lease error = %v", err)
	}
	if startCalls != 0 {
		t.Fatalf("quiesce start calls = %d, want 0 (unleased start forbidden)", startCalls)
	}
	if lease, _, err := s3store.LoadLease(context.Background(), store); err != nil || lease != nil {
		t.Fatalf("lease not released: %+v err=%v", lease, err)
	}
}

func TestCleanupMissingLeaseHandleFailsClosed(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	startCalls := 0
	rt := ReviewCleanupRuntime(store, func(context.Context, []string, time.Duration) error {
		startCalls++
		return nil
	})
	req := ReviewCleanupRequest("", "run-1")
	err := CleanupQuiesceInProcess(context.Background(), rt, req)
	if !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("missing handle error = %v, want ErrLeaseLost", err)
	}
	if startCalls != 0 {
		t.Fatal("missing handle attempted quiesce start")
	}
	if owned, _, stateErr := core.CleanupLeaseState(context.Background(), &Runtime{}, req); owned || stateErr == nil {
		t.Fatalf("cleanupLeaseState without store = %v %v", owned, stateErr)
	}
	if err := core.CleanupScratchOnlyInProcess(context.Background(), rt, CleanupRequest{ScratchOnly: true}); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("scratch cleanup missing handle = %v", err)
	}
}

// Spec: SAF-003
func TestCleanupLeaseLossDuringCleanupSkipsStateAndRelease(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run-1")
	reviewExpireOwnLease(t, store, "owner", "run-1")
	startCalls := 0
	rt := ReviewCleanupRuntime(store, func(ctx context.Context, _ []string, _ time.Duration) error {
		startCalls++
		info, etag, err := s3store.LoadLease(ctx, store)
		if err != nil {
			return err
		}
		info.Owner = "other-owner"
		info.RunID = "other-run"
		data, err := json.MarshalIndent(info, "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		_, err = store.PutConditional(ctx, s3store.LeaseKey, data, "application/json", "", etag)
		return err
	})
	err := CleanupQuiesceInProcess(context.Background(), rt, ReviewCleanupRequest("owner", "run-1"))
	if err == nil || !strings.Contains(err.Error(), "lease ownership lost") {
		t.Fatalf("cleanup lease loss error = %v", err)
	}
	if startCalls != 0 {
		t.Fatalf("quiesce start calls = %d, want 0 (unleased start forbidden)", startCalls)
	}
	if lease, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || lease != nil {
		t.Fatalf("expired own lease not released: %+v err=%v", lease, loadErr)
	}
	if state, loadErr := LoadTestQuiesceState(context.Background(), store, rt.PublicKey); loadErr != nil || state == nil || state.Phase != s3store.PhaseFailed || !strings.Contains(state.Error, "lease ownership lost") {
		t.Fatalf("failed cleanup state = %+v err=%v", state, loadErr)
	}
}

func TestCleanupReleaseAfterTakeoverFailsClosed(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run-1")
	info, etag, err := s3store.LoadLease(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	info.Owner = "other-owner"
	info.RunID = "other-run"
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(context.Background(), s3store.LeaseKey, append(data, '\n'), "application/json", "", etag); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Store: store}
	err = core.ReleaseCleanupLease(context.Background(), rt, ReviewCleanupRequest("owner", "run-1"))
	if !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("release after takeover = %v, want ErrLeaseLost", err)
	}
	if lease, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || lease == nil || lease.Owner != "other-owner" {
		t.Fatalf("takeover lease deleted: %+v err=%v", lease, loadErr)
	}
}

func TestCleanupPreMutationClearsSafetyAndPostMutationRetains(t *testing.T) {
	t.Parallel()
	preReq := CleanupRequest{
		RunID: "run-1", Operation: s3store.OperationRestore, Mutated: false,
		ScratchResources: []string{"path:coord:staging"},
		SafetyResources:  []string{"fudge_safety_db_op_1"},
		ScratchCleaned:   true, RemainingScratch: nil,
		SafetyCleaned: true, RemainingSafety: nil,
	}
	existing := &s3store.QuiesceState{
		RunID: "run-1", Operation: s3store.OperationRestore,
		ScratchResources: []string{"path:coord:staging"},
		SafetyResources:  []string{"fudge_safety_db_op_1"},
	}
	prePolicy, err := core.CleanupPolicyFor(preReq)
	if err != nil {
		t.Fatal(err)
	}
	preState := core.BuildCleanupState(preReq, existing, prePolicy, nil, nil)
	if len(preState.SafetyResources) != 0 || len(preState.ScratchResources) != 0 {
		t.Fatalf("pre-mutation cleanup did not clear safety/scratch: %+v", preState)
	}
	postReq := CleanupRequest{
		RunID: "run-1", Operation: s3store.OperationRestore, Mutated: true,
		SafetyResources: []string{"fudge_safety_db_op_1"},
	}
	postExisting := &s3store.QuiesceState{
		RunID: "run-1", Operation: s3store.OperationRestore, Mutated: true,
		SafetyResources: []string{"fudge_safety_db_op_1"},
	}
	postPolicy, err := core.CleanupPolicyFor(postReq)
	if err != nil {
		t.Fatal(err)
	}
	postState := core.BuildCleanupState(postReq, postExisting, postPolicy, nil, nil)
	if len(postState.SafetyResources) != 1 || postState.SafetyResources[0] != "fudge_safety_db_op_1" {
		t.Fatalf("post-mutation cleanup dropped safety: %+v", postState)
	}
}

func TestCleanupRequestResourcesIncludesSafetyPreMutationOnly(t *testing.T) {
	t.Parallel()
	rt := &Runtime{Config: &config.Config{Drivers: map[string]config.DriverConfig{}}}
	req := CleanupRequest{OperationID: "op-1", Mutated: false, SafetyResources: []string{"bogus-safety"}}
	remainingScratch, remainingSafety, err := core.CleanupRequestResources(context.Background(), rt, "coord", req, true)
	if err == nil || len(remainingScratch) != 0 || len(remainingSafety) != 1 || remainingSafety[0] != "bogus-safety" {
		t.Fatalf("pre-mutation safety resources = scratch=%v safety=%v err=%v", remainingScratch, remainingSafety, err)
	}
	req.Mutated = true
	remainingScratch, remainingSafety, err = core.CleanupRequestResources(context.Background(), rt, "coord", req, false)
	if err != nil || len(remainingScratch) != 0 || len(remainingSafety) != 0 {
		t.Fatalf("post-mutation safety resources = scratch=%v safety=%v err=%v", remainingScratch, remainingSafety, err)
	}
	req.Mutated = false
	req.SafetyResources = []string{"/data.fudge-safety-op_1"}
	_, remainingSafety, err = core.CleanupRequestResources(context.Background(), rt, "coord", req, true)
	if err != nil || len(remainingSafety) != 0 {
		t.Fatalf("path safety pre-mutation cleanup = safety=%v err=%v", remainingSafety, err)
	}
}

func TestPruneRetainsKeptAndRecentFailedRecordsWithMissingSnapshots(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	keptID := s3store.NewRunID(now)
	prunedID := s3store.NewRunID(now.Add(-2 * time.Hour))
	failedID := s3store.NewRunID(now.Add(-time.Hour))
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(keptID, "aa110001", now)); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(prunedID, "aa110002", now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	failedRecord := FlowRecord(failedID, "aa110003", now.Add(-time.Hour))
	failedRecord.Status = s3store.RunStatusFailed
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, failedRecord); err != nil {
		t.Fatal(err)
	}
	entries, err := s3store.ListRunRecords(context.Background(), store, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	lease := ReviewCleanupLease(t, store, "prune-owner", "prune-run")
	rt := &Runtime{Store: store, PrivateKey: privateKey, LocalMachine: &uncloudx.MachineInfo{Name: "coord"}}
	plan := s3store.RetentionPlan{KeepCommitted: []string{keptID}, PruneCommitted: []string{prunedID}}
	if err := backup.TombstonePrunedRecords(context.Background(), rt, lease, entries, plan, nil); err != nil {
		t.Fatalf("tombstone: %v", err)
	}
	for runID, wantTombstoned := range map[string]bool{keptID: false, prunedID: true, failedID: false} {
		entry, loadErr := s3store.LoadRunRecord(context.Background(), store, publicKey, runID)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		if got := entry.Record.TombstonedAt != ""; got != wantTombstoned {
			t.Fatalf("run %s tombstoned = %v, want %v", runID, got, wantTombstoned)
		}
	}
	resticClient := EmptySnapshotsRestic(t)
	resticClient.Repo.Endpoint = "http://x"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	verifyRuntime := &Runtime{
		Restic:        resticClient,
		SourceProject: "p", SourceEnv: "e",
	}
	result := &VerifyResult{RecordsOK: true, RepositoryOK: true, SnapshotsOK: true}
	backup.VerifySnapshots(context.Background(), verifyRuntime, result, entries)
	if result.SnapshotsOK {
		t.Fatalf("missing snapshots hidden by tombstone: %+v", result)
	}
	if !strings.Contains(strings.Join(result.Errors, "; "), "aa110001") {
		t.Fatalf("missing snapshot error absent: %+v", result.Errors)
	}
}

// Spec: OPS-018
func TestPruneEnsureRepoFailurePersistsFailureState(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resticClient := HookRestic(t, FakeResticHook("", func(args []string) (string, string, int) {
		switch {
		case HasResticArg(args, "cat") && HasResticArg(args, "config"):
			return "", "repository does not exist\n", 1
		case HasResticArg(args, "init"):
			return "", "init failed\n", 1
		default:
			return "", "", 0
		}
	}))
	resticClient.Repo.Endpoint = "http://x"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Lease:   config.LeaseConfig{TTL: "15m"},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Store:        store, PublicKey: publicKey, PrivateKey: privateKey,
		Restic: resticClient,
	}
	result, runErr := RunPrune(context.Background(), rt, PruneOptions{})
	if runErr == nil || result == nil || result.State == nil || result.State.Status != "failed" {
		t.Fatalf("prune EnsureRepo failure = result=%+v err=%v", result, runErr)
	}
	state, err := s3store.LoadPruneStateSigned(context.Background(), store, publicKey)
	if err != nil || state == nil || state.Status != "failed" || !strings.Contains(state.Error, "init failed") {
		t.Fatalf("persisted prune failure state = %+v err=%v", state, err)
	}
	if lease, _, err := s3store.LoadLease(context.Background(), store); err != nil || lease != nil {
		t.Fatalf("lease not released after EnsureRepo failure: %+v err=%v", lease, err)
	}
}

func TestNewCleanupRuntimeIgnoresSigningAndResticPassword(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "fudge.toml")
	invalidConfig := `schema = 1
uncloud_context = "ctx"

[project]
name = "ct"
schedule = "hourly"
compose = ["compose.yaml"]

[s3]
endpoint = "http://127.0.0.1:9"
bucket = "bucket"

[signing]
public_key = "not-a-valid-public-key"

[lease]
ttl = "15m"

[drivers.cfg]
type = "path"
host = "host-a"
service = "web"
path = "/tmp/config"
`
	if err := os.WriteFile(configPath, []byte(invalidConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("RESTIC_PASSWORD", "")
	t.Setenv("FUDGE_SIGNING_PRIVATE_KEY", "")
	t.Setenv("FUDGE_UNCLOUD_SOCKET", StartFakeCleanupUncloud(t, "host-a"))
	rt, err := core.NewCleanupRuntime(context.Background(), CleanupRequest{
		ConfigPath: configPath, EnvName: "production", Project: "ct", Env: "production", ScratchOnly: true,
	})
	if err == nil || rt != nil || !strings.Contains(err.Error(), "cleanup signing configuration") {
		t.Fatalf("invalid signing cleanup runtime = rt=%v err=%v, want fail closed", rt, err)
	}
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	validConfig := strings.Replace(invalidConfig, `public_key = "not-a-valid-public-key"`, fmt.Sprintf("public_key = %q", publicKey), 1)
	if err := os.WriteFile(configPath, []byte(validConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	rt, err = core.NewCleanupRuntime(context.Background(), CleanupRequest{
		ConfigPath: configPath, EnvName: "production", Project: "ct", Env: "production", ScratchOnly: true,
	})
	if err != nil {
		t.Fatalf("minimal cleanup runtime failed: %v", err)
	}
	defer rt.Close()
	if rt.Restic != nil || len(rt.PublicKey) == 0 || rt.Store == nil {
		t.Fatalf("cleanup runtime dependencies = restic=%v public=%v store=%v", rt.Restic, rt.PublicKey, rt.Store)
	}
	if rt.UC == nil || rt.LocalMachine == nil || rt.LocalMachine.Name != "host-a" {
		t.Fatalf("scratch-only cleanup runtime uncloud = uc=%v machine=%+v", rt.UC, rt.LocalMachine)
	}
}

func TestCheckSlugAndRemoteHostPathsUseEnvKey(t *testing.T) {
	key := config.EnvKey("ct", "production")
	if got := CheckSlug("ct", "production", "backup"); got != key+"-backup" {
		t.Fatalf("CheckSlug = %q, want %q", got, key+"-backup")
	}
	t.Setenv("FUDGE_REMOTE_CONFIG_DIR", "")
	configPath, envPath, _ := RemoteHostPaths("ct", "production")
	if configPath != "/etc/fudge/"+key+"/fudge.toml" || envPath != "/etc/fudge/"+key+"/fudge.env" {
		t.Fatalf("RemoteHostPaths = %q %q, want env key %q", configPath, envPath, key)
	}
}

func TestStatusOperatorIsNotFoundUsesErrorsIs(t *testing.T) {
	t.Parallel()
	if !core.IsNotFound(fmt.Errorf("wrapped: %w", s3store.ErrNotFound)) {
		t.Fatal("wrapped ErrNotFound not detected")
	}
	if core.IsNotFound(errors.New("object not found")) {
		t.Fatal("plain text object not found treated as ErrNotFound")
	}
}

// Spec: OPS-024
func TestRunVerifyOperatorReturnsPartialResultOnTransportFailure(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	sshPath := filepath.Join(t.TempDir(), "ssh")
	sshRunner := &sshx.Runner{SSHBinary: sshPath, RunFunc: func(_ context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		if strings.Contains(command, "id -u") {
			return sshx.Result{RawStdout: "0\n"}, nil
		}
		return sshx.Result{RawStderr: "ssh transport failed\n", ExitCode: 255}, nil
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {SSH: "root@coord"}},
		},
		SourceProject: "p", SourceEnv: "e", Store: store,
		SSH: sshRunner,
	}
	result, err := RunVerifyOperator(context.Background(), rt)
	if err == nil {
		t.Fatal("verify-repo transport failure succeeded")
	}
	if result == nil || !result.RecordsOK || result.RepositoryOK || result.SnapshotsOK || len(result.Errors) == 0 {
		t.Fatalf("partial verify result = %+v err=%v", result, err)
	}
}

func TestCleanupLeaseGenerationFencing(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run-1")
	rt := &Runtime{Store: store}
	req := ReviewCleanupRequest("owner", "run-1")
	req.LeaseGeneration = 2
	if owned, _, err := core.CleanupLeaseState(context.Background(), rt, req); owned || !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("mismatched generation CleanupLeaseState = owned=%v err=%v, want ErrLeaseLost", owned, err)
	}
	req.LeaseGeneration = 1
	if owned, _, err := core.CleanupLeaseState(context.Background(), rt, req); !owned || err != nil {
		t.Fatalf("matching generation CleanupLeaseState = owned=%v err=%v", owned, err)
	}
	req.LeaseGeneration = 0
	if owned, _, err := core.CleanupLeaseState(context.Background(), rt, req); !owned || err != nil {
		t.Fatalf("legacy zero generation CleanupLeaseState = owned=%v err=%v", owned, err)
	}
	req.LeaseGeneration = 2
	if err := core.ReleaseCleanupLease(context.Background(), rt, req); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("mismatched generation release = %v, want ErrLeaseLost", err)
	}
	if info, _, err := s3store.LoadLease(context.Background(), store); err != nil || info == nil {
		t.Fatalf("mismatched generation release changed lease: %+v err=%v", info, err)
	}
}

func TestCleanupReleaseLeaseFreshRejectsStaleGeneration(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	stale := ReviewCleanupLease(t, store, "owner", "run-1")
	reviewExpireOwnLease(t, store, "owner", "run-1")
	if _, err := s3store.AcquireLease(context.Background(), store, "p", "e", "new-owner", "new-run", "restore", 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Store: store}
	if err := core.ReleaseLeaseFresh(context.Background(), rt, stale); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("stale generation release fresh = %v, want ErrLeaseLost", err)
	}
	if info, _, err := s3store.LoadLease(context.Background(), store); err != nil || info == nil || info.Owner != "new-owner" {
		t.Fatalf("stale generation release fresh changed lease: %+v err=%v", info, err)
	}
}

func TestRecoverDetachedCleanupExpiredOwnLeaseFailsClosed(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run-1")
	reviewExpireOwnLease(t, store, "owner", "run-1")
	stopCalls := 0
	startCalls := 0
	rt := ReviewCleanupRuntime(store, func(context.Context, []string, time.Duration) error {
		startCalls++
		return nil
	})
	rt.QuiesceStop = func(context.Context, []string, bool, time.Duration) error {
		stopCalls++
		return nil
	}
	rt.ListServices = func(context.Context) ([]uncloudx.ServiceInfo, error) { return nil, nil }
	req := ReviewCleanupRequest("owner", "run-1")
	req.Operation = s3store.OperationRecover
	req.ServicesStopped = false
	req.ScratchResources = []string{"path:coord:/tmp/.fudge-staging-op-1-cfg"}
	req.SafetyResources = []string{"fudge_safety_db_op_1"}
	err := CleanupQuiesceInProcess(context.Background(), rt, req)
	if err == nil || !errors.Is(err, s3store.ErrLeaseLost) || !strings.Contains(err.Error(), "cannot stop services without active lease") {
		t.Fatalf("recover expired own lease error = %v", err)
	}
	if stopCalls != 0 || startCalls != 0 {
		t.Fatalf("recover expired own lease stop=%d start=%d, want 0/0", stopCalls, startCalls)
	}
	state, loadErr := LoadTestQuiesceState(context.Background(), store, rt.PublicKey)
	if loadErr != nil || state == nil {
		t.Fatalf("recover expired own lease state = %+v err=%v", state, loadErr)
	}
	if state.Phase == s3store.PhaseComplete || state.Lifecycle == "services_left_stopped" {
		t.Fatalf("recover expired own lease persisted success state: %+v", state)
	}
	if state.Phase != s3store.PhaseFailed || state.Lifecycle != "services_stop_failed" {
		t.Fatalf("recover expired own lease state = %+v, want failed/services_stop_failed", state)
	}
	if len(state.ScratchResources) != 1 || state.ScratchResources[0] != req.ScratchResources[0] ||
		len(state.SafetyResources) != 1 || state.SafetyResources[0] != req.SafetyResources[0] {
		t.Fatalf("recover expired own lease dropped resources: %+v", state)
	}
	if lease, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || lease != nil {
		t.Fatalf("recover expired own lease not released: %+v err=%v", lease, loadErr)
	}
}

func TestCleanupOwnershipLostPreservesResources(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "new-owner", "new-run")
	parent := t.TempDir()
	target := filepath.Join(parent, "data")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	resource := drivers.ScratchResource("cfg", "path", &drivers.PreflightOutcome{Host: "coord", Path: target}, "op-1")
	staging := strings.TrimPrefix(resource, "path:coord:")
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	rt := ReviewCleanupRuntime(store, func(context.Context, []string, time.Duration) error {
		t.Fatal("ownership-lost cleanup attempted service start")
		return nil
	})
	rt.Config = &config.Config{
		Lease: config.LeaseConfig{TTL: "15m"},
		Drivers: map[string]config.DriverConfig{
			"cfg": {Type: "path", Host: "coord", Service: "web", Path: target},
		},
	}
	req := ReviewCleanupRequest("owner", "run-1")
	req.OwnershipLost = true
	req.ServicesStopped = false
	req.OperationID = "op-1"
	req.ScratchResources = []string{resource}
	req.SafetyResources = []string{"fudge_safety_db_op_1"}
	err := CleanupQuiesceInProcess(context.Background(), rt, req)
	if !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("ownership-lost cleanup error = %v, want ErrLeaseLost", err)
	}
	if _, statErr := os.Stat(staging); statErr != nil {
		t.Fatalf("ownership-lost cleanup deleted scratch: %v", statErr)
	}
	if state, loadErr := LoadTestQuiesceState(context.Background(), store, rt.PublicKey); loadErr != nil || state != nil {
		t.Fatalf("ownership-lost cleanup wrote state: %+v err=%v", state, loadErr)
	}
}

func TestCleanupScratchOnlyRejectsExpiredOrOwnershipLostLease(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		prepare func(t *testing.T, store *s3store.Store, req *CleanupRequest)
	}{
		{
			name: "expired own lease",
			prepare: func(t *testing.T, store *s3store.Store, req *CleanupRequest) {
				ReviewCleanupLease(t, store, "owner", "run-1")
				reviewExpireOwnLease(t, store, "owner", "run-1")
			},
		},
		{
			name: "ownership lost",
			prepare: func(t *testing.T, store *s3store.Store, req *CleanupRequest) {
				ReviewCleanupLease(t, store, "new-owner", "new-run")
				req.OwnershipLost = true
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := ReviewCleanupStore(t)
			parent := t.TempDir()
			target := filepath.Join(parent, "data")
			if err := os.MkdirAll(target, 0o700); err != nil {
				t.Fatal(err)
			}
			resource := drivers.ScratchResource("cfg", "path", &drivers.PreflightOutcome{Host: "coord", Path: target}, "op-1")
			staging := strings.TrimPrefix(resource, "path:coord:")
			if err := os.MkdirAll(staging, 0o700); err != nil {
				t.Fatal(err)
			}
			rt := &Runtime{
				Config: &config.Config{Drivers: map[string]config.DriverConfig{
					"cfg": {Type: "path", Host: "coord", Service: "web", Path: target},
				}},
				SourceProject: "p", SourceEnv: "e", Store: store, UC: &uncloudx.Client{},
			}
			req := ReviewCleanupRequest("owner", "run-1")
			req.ScratchOnly = true
			req.OperationID = "op-1"
			req.ScratchResources = []string{resource}
			tc.prepare(t, store, &req)
			err := core.CleanupScratchOnlyInProcess(context.Background(), rt, req)
			if !errors.Is(err, s3store.ErrLeaseLost) {
				t.Fatalf("scratch-only %s error = %v, want ErrLeaseLost", tc.name, err)
			}
			if _, statErr := os.Stat(staging); statErr != nil {
				t.Fatalf("scratch-only %s deleted scratch: %v", tc.name, statErr)
			}
		})
	}
}

func TestRecoverCleanupUnreachableMachineFailsVerification(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run-1")
	rt := ReviewCleanupRuntime(store, func(context.Context, []string, time.Duration) error {
		t.Fatal("recover cleanup attempted service start")
		return nil
	})
	rt.QuiesceStopPartial = func(context.Context, []string, bool, time.Duration) error { return nil }
	rt.ListServices = func(context.Context) ([]uncloudx.ServiceInfo, error) {
		return nil, errors.New("machine peer-1 unreachable")
	}
	req := ReviewCleanupRequest("owner", "run-1")
	req.Operation = s3store.OperationRecover
	req.ServicesStopped = false
	err := CleanupQuiesceInProcess(context.Background(), rt, req)
	if err == nil || !strings.Contains(err.Error(), "verify services stopped") || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("unreachable machine cleanup error = %v", err)
	}
	state, loadErr := LoadTestQuiesceState(context.Background(), store, rt.PublicKey)
	if loadErr != nil || state == nil || state.Phase != s3store.PhaseFailed || state.Lifecycle != "services_stop_failed" {
		t.Fatalf("unreachable machine cleanup state = %+v err=%v", state, loadErr)
	}
}

func TestRetryStaleCleanupUsesCanceledLeaseParentContext(t *testing.T) {
	store := ReviewCleanupStore(t)
	publicKey, privateKey := QuiesceSigningKeys(t)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	stale := StaleQuiesceState()
	stale.Phase = s3store.PhaseFailed
	stale.Lifecycle = "stale_quiesce_cleanup_failed"
	stale.ScratchResources = []string{"path:coord:/tmp/.fudge-staging-op-1-db"}
	stale.SafetyResources = []string{"fudge_safety_db_op"}
	if err := SaveTestQuiesceState(ctx, store, privateKey, &stale); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config: &config.Config{UncloudContext: "ctx"}, Store: store,
		PublicKey: publicKey, PrivateKey: privateKey,
		SourceProject: "p", SourceEnv: "e", LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
	}
	parentCtx, cancelParent := context.WithCancel(context.Background())
	lease.StartHeartbeat(parentCtx)
	cancelParent()
	previousRunner := core.CleanupDetachedRunner
	var sawCanceled bool
	core.CleanupDetachedRunner = func(runCtx context.Context, _ CleanupRequest, wait bool) error {
		if !wait {
			return errors.New("detached cleanup did not wait")
		}
		sawCanceled = runCtx.Err() != nil
		return &core.CleanupPendingError{Cause: runCtx.Err()}
	}
	defer func() { core.CleanupDetachedRunner = previousRunner }()
	attempted, cleanupErr := backup.RetryStaleCleanup(context.Background(), rt, lease, "run-1", errors.New("cause"))
	if !attempted {
		t.Fatalf("retry stale cleanup did not run: %v", cleanupErr)
	}
	var pending *core.CleanupPendingError
	if !errors.As(cleanupErr, &pending) {
		t.Fatalf("retry stale cleanup error = %v, want CleanupPendingError", cleanupErr)
	}
	if !sawCanceled {
		t.Fatal("detached cleanup runner did not receive canceled lease parent context")
	}
}

func TestHandlePreMutationCleanupUsesCanceledLeaseParentContext(t *testing.T) {
	store := ReviewCleanupStore(t)
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease := ReviewCleanupLease(t, store, "owner", "run-1")
	rt := &Runtime{
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{
			UncloudContext: "ctx",
			Quiesce:        config.QuiesceConfig{Services: []string{"web"}},
		},
		SourceProject: "p", SourceEnv: "e", LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
	}
	state := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhasePrepared, Owner: "owner", Coordinator: "coord",
	}
	parentCtx, cancelParent := context.WithCancel(context.Background())
	lease.StartHeartbeat(parentCtx)
	cancelParent()
	previousRunner := core.CleanupDetachedRunner
	var sawCanceled bool
	core.CleanupDetachedRunner = func(runCtx context.Context, _ CleanupRequest, wait bool) error {
		if !wait {
			return errors.New("detached cleanup did not wait")
		}
		sawCanceled = runCtx.Err() != nil
		return &core.CleanupPendingError{Cause: runCtx.Err()}
	}
	defer func() { core.CleanupDetachedRunner = previousRunner }()
	result := &restore.RestoreResult{Profile: config.ProfileRestore}
	completed := restore.HandlePreMutationCleanup(context.Background(), rt, lease, state, result, nil, errors.New("cause"), false)
	if completed {
		t.Fatal("pending detached cleanup reported completed")
	}
	if !sawCanceled {
		t.Fatal("detached cleanup runner did not receive canceled lease parent context")
	}
	if result.Lifecycle != "services_starting_detached" || !strings.Contains(result.Error, "cleanup still running detached") {
		t.Fatalf("restore result = %+v", result)
	}
}

func TestCleanupWaitContextPrefersLeaseParent(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	lease := ReviewCleanupLease(t, store, "owner", "run-1")
	fallback := context.Background()
	if got := core.CleanupWaitContext(lease, fallback); got != fallback {
		t.Fatal("CleanupWaitContext did not fall back to ctx when lease parent is unset")
	}
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	lease.StartHeartbeat(parent)
	lease.StopHeartbeat()
	if lease.ParentContext() != parent {
		t.Fatal("lease parent context not retained across StopHeartbeat")
	}
	if got := core.CleanupWaitContext(lease, fallback); got != parent {
		t.Fatal("CleanupWaitContext did not prefer lease parent context")
	}
	if got := core.CleanupWaitContext(nil, nil); got == nil {
		t.Fatal("CleanupWaitContext returned nil context")
	}
}

func TestStaleStartTakeoverCancelsRecovery(t *testing.T) {
	_, server := NewFlowFakeS3(t)
	prodStore := SliceStore(t, server.URL, "p/e")
	controlStore := SliceLiveStore(t, server.URL, "p", "e", "stage")
	ctx := context.Background()
	stale := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "h",
	}
	if err := s3store.SaveQuiesceState(ctx, controlStore, &stale); err != nil {
		t.Fatal(err)
	}
	parentCtx, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()
	var recoveryCanceled bool
	rt := &Runtime{
		Store: prodStore, ControlStore: controlStore,
		Config: &config.Config{
			UncloudContext: "ctx",
			Project:        config.ProjectConfig{Name: "p", Coordinator: "h"},
			Quiesce:        config.QuiesceConfig{Services: []string{"web"}},
			Lease:          config.LeaseConfig{TTL: "1s"},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "h"},
		Restic:       resticx.New(resticx.Repo{Endpoint: server.URL, Bucket: "b", Project: "p", Env: "e", Password: "pw"}),
		QuiesceStart: func(startCtx context.Context, _ []string, _ time.Duration) error {
			leaseStore := controlStore
			info, etag, err := s3store.LoadLease(startCtx, leaseStore)
			if err != nil || info == nil {
				return fmt.Errorf("load lease during stale start: %v %+v", err, info)
			}
			info.Owner = "other-owner"
			info.RunID = "other-run"
			data, err := json.MarshalIndent(info, "", "  ")
			if err != nil {
				return err
			}
			if _, err := leaseStore.PutConditional(startCtx, s3store.LeaseKey, append(data, '\n'), "application/json", "", etag); err != nil {
				return err
			}
			cancelParent()
			select {
			case <-startCtx.Done():
				recoveryCanceled = true
				return startCtx.Err()
			case <-time.After(3 * time.Second):
				return errors.New("lease takeover did not cancel stale recovery")
			}
		},
	}
	previousRunner := core.CleanupDetachedRunner
	var waitCtxCanceled bool
	core.CleanupDetachedRunner = func(runCtx context.Context, _ CleanupRequest, wait bool) error {
		if !wait {
			return errors.New("detached cleanup did not wait")
		}
		waitCtxCanceled = runCtx.Err() != nil
		return &core.CleanupPendingError{Cause: errors.New("detached cleanup pending")}
	}
	defer func() { core.CleanupDetachedRunner = previousRunner }()
	_, err := RunRestore(parentCtx, rt, RestoreOptions{Profile: "restore"})
	if err == nil {
		t.Fatal("takeover during stale start did not fail restore")
	}
	if !recoveryCanceled {
		t.Fatal("lease takeover did not cancel stale recovery context")
	}
	if !waitCtxCanceled {
		t.Fatal("detached cleanup did not receive the canceled signal-bound wait context")
	}
	recovered, loadErr := s3store.LoadQuiesceState(ctx, controlStore)
	if loadErr != nil || recovered == nil || recovered.Phase != s3store.PhaseStopped {
		t.Fatalf("stale state after takeover = %+v err=%v, want unchanged PhaseStopped", recovered, loadErr)
	}
	info, _, loadErr := s3store.LoadLease(ctx, controlStore)
	if loadErr != nil || info == nil || info.Owner != "other-owner" || info.RunID != "other-run" {
		t.Fatalf("takeover lease after stale recovery = %+v err=%v", info, loadErr)
	}
}

// Spec: SAF-008, SAF-009
func TestRecoverStaleCleanupStateUsesPriorRunningContainers(t *testing.T) {
	t.Parallel()
	_, store := NewReviewFlowStore(t, nil)
	lease := ReviewLease(t, store)
	state := &s3store.QuiesceState{Project: "p", Env: "e", RunID: "new"}
	stale := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web", "files"},
		PriorRunningRecorded:   true,
		PriorRunningServices:   []string{"web"},
		PriorRunningContainers: map[string][]string{"web": {"web-a"}},
		Phase:                  s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "h",
		Timestamp: "2026-04-01T12:00:00Z",
	}
	var gotPrior map[string][]string
	rt := &Runtime{
		Config: &config.Config{UncloudContext: "ctx"}, Store: store,
		QuiesceStartRequiredWithPrior: func(_ context.Context, services []string, prior map[string][]string, _ time.Duration) error {
			if len(services) != 1 || services[0] != "web" {
				t.Fatalf("stale start services = %v, want [web]", services)
			}
			gotPrior = s3store.ClonePriorRunningContainers(prior)
			return errors.New("start failed")
		},
	}
	err := restore.RecoverStaleCleanupState(context.Background(), rt, lease, state, stale, "stale")
	var failure *core.StaleQuiesceFailure
	if !errors.As(err, &failure) || !failure.CleanupRequired {
		t.Fatalf("error = %v, want cleanupRequired stale failure", err)
	}
	if len(gotPrior["web"]) != 1 || gotPrior["web"][0] != "web-a" {
		t.Fatalf("stale start prior containers = %v, want web-a", gotPrior)
	}
	if len(state.PriorRunningContainers["web"]) != 1 || state.PriorRunningContainers["web"][0] != "web-a" {
		t.Fatalf("stale failure state prior containers = %v, want web-a", state.PriorRunningContainers)
	}
}
