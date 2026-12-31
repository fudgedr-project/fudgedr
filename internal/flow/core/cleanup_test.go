package core_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newFailingFlowS3(t *testing.T, fail func(method, path string) bool) (*FlowFakeS3, *httptest.Server) {
	t.Helper()
	fake := &FlowFakeS3{Objects: map[string]FlowFakeObject{}}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if fail != nil && fail(request.Method, request.URL.Path) {
			S3Error(writer, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		fake.Handle(writer, request)
	}))
	t.Cleanup(server.Close)
	return fake, server
}

func TestCleanupUnitNameIncludesSanitizedProjectAndEnv(t *testing.T) {
	t.Parallel()
	unit := core.CleanupUnitName(CleanupRequest{Project: "My Project/x", Env: "Prod_1"})
	if !strings.HasPrefix(unit, "fudge-cleanup-my-project-x-prod-1-") {
		t.Fatalf("cleanup unit = %q", unit)
	}
	for _, ch := range unit {
		if !(ch == '-' || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) {
			t.Fatalf("cleanup unit contains invalid character %q: %q", ch, unit)
		}
	}
}

func TestCleanupHostRequiresNonEmptyAndPrefersCoordinator(t *testing.T) {
	t.Parallel()
	if _, err := core.CleanupHost(&Runtime{}, CleanupRequest{}); err == nil {
		t.Fatal("empty cleanup host accepted")
	}
	rt := &Runtime{LocalMachine: &uncloudx.MachineInfo{Name: "local-host"}}
	if host, err := core.CleanupHost(rt, CleanupRequest{Coordinator: "peer-host"}); err != nil || host != "peer-host" {
		t.Fatalf("coordinator host = %q err=%v", host, err)
	}
	if host, err := core.CleanupHost(rt, CleanupRequest{}); err != nil || host != "local-host" {
		t.Fatalf("local host fallback = %q err=%v", host, err)
	}
}

func TestCleanupResourceHostRoutesDatabaseSafetyAndLegacySafety(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"db:postgres:peer:cid:fudge_safety_db_op": "peer",
		"db:mysql:peer2:cid2:fudge_tmp_db_op":     "peer2",
		"fudge_safety_db_op":                      "coord",
		"path:peer3:/tmp/.fudge-staging-op-cfg":   "peer3",
	}
	for resource, want := range cases {
		if got := core.CleanupResourceHost(resource, "coord"); got != want {
			t.Fatalf("cleanupResourceHost(%q) = %q, want %q", resource, got, want)
		}
	}
	if got := core.CleanupResourceHost("bogus-resource", "coord"); got != "" {
		t.Fatalf("bogus resource host = %q", got)
	}
}

func TestBuildCleanupRequestSetsControlPrefixAndCleanupRuntimeUsesIt(t *testing.T) {
	fake, server := NewFlowFakeS3(t)
	prodStore, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	controlStore, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e/live/stage",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		ConfigPath: "fudge.toml", ConfigDir: t.TempDir(), EnvName: "production",
		SourceProject: "p", SourceEnv: "e", Store: prodStore, ControlStore: controlStore,
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
	}
	req := BuildCleanupRequest(rt, s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseFailed, Owner: "owner", Coordinator: "coord",
	}, nil, "test")
	if req.ControlPrefix != "p/e/live/stage" {
		t.Fatalf("control prefix = %q, want p/e/live/stage", req.ControlPrefix)
	}
	policy, err := core.CleanupPolicyFor(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := core.SaveCleanupState(context.Background(), rt, req, policy, nil, nil); err != nil {
		t.Fatalf("save cleanup state to control store: %v", err)
	}
	if _, ok := fake.Get("b/p/e/state/quiesce.json"); ok {
		t.Fatal("cleanup state written to production prefix")
	}
	if _, ok := fake.Get("b/p/e/live/stage/state/quiesce.json"); !ok {
		t.Fatal("cleanup state not written to control prefix")
	}

	dir := t.TempDir()
	configPath := filepath.Join(dir, "fudge.toml")
	publicKey, privateKey, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	configBody := fmt.Sprintf(`schema = 1
uncloud_context = "ctx"

[project]
name = "p"
schedule = "hourly"
compose = ["compose.yaml"]

[s3]
endpoint = %q
bucket = "bucket"

[signing]
public_key = %q

[lease]
ttl = "15m"
`, server.URL, publicKey)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("FUDGE_SIGNING_PRIVATE_KEY", privateKey)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", StartFakeCleanupUncloud(t, "coord"))
	runtime, err := core.NewCleanupRuntime(context.Background(), CleanupRequest{
		ConfigPath: configPath, EnvName: "production", Project: "p", Env: "e",
		ControlPrefix: req.ControlPrefix, ScratchOnly: true,
	})
	if err != nil {
		t.Fatalf("cleanup runtime with control prefix: %v", err)
	}
	defer runtime.Close()
	if runtime.Store == nil || runtime.Store.Prefix() != "p/e" {
		t.Fatalf("production store prefix = %+v", runtime.Store)
	}
	if runtime.ControlStore == nil || runtime.ControlStore.Prefix() != "p/e/live/stage" {
		t.Fatalf("control store prefix = %+v", runtime.ControlStore)
	}
	if runtime.StateStore() != runtime.ControlStore {
		t.Fatal("stateStore did not select control store")
	}
	if runtime.UC == nil || runtime.LocalMachine == nil || runtime.LocalMachine.Name != "coord" {
		t.Fatalf("scratch-only runtime uncloud not initialized: uc=%v machine=%+v", runtime.UC, runtime.LocalMachine)
	}
}

func TestCleanupScratchOnlyPeerRemovesScratch(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run-1")
	parent := t.TempDir()
	target := filepath.Join(parent, "data")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	resource := drivers.ScratchResource("cfg", "path", &drivers.PreflightOutcome{Host: "peer", Path: target}, "op-1")
	staging := strings.TrimPrefix(resource, "path:peer:")
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config: &config.Config{Drivers: map[string]config.DriverConfig{
			"cfg": {Type: "path", Host: "peer", Service: "web", Path: target},
		}},
		SourceProject: "p", SourceEnv: "e", Store: store,
		UC: &uncloudx.Client{},
	}
	req := ReviewCleanupRequest("owner", "run-1")
	req.Coordinator = "peer"
	req.ScratchOnly = true
	req.OperationID = "op-1"
	req.ScratchResources = []string{resource}
	if err := core.CleanupScratchOnlyInProcess(context.Background(), rt, req); err != nil {
		t.Fatalf("peer scratch cleanup: %v", err)
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Fatalf("staging path not removed: %v", err)
	}
}

func TestCleanupPeerScratchDispatchesCoordinatorAndScratchOnly(t *testing.T) {
	socket := StartFakeCleanupUncloud(t, "coord", "coord", "peer")
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socket)
	uc, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args.txt")
	payloadFile := filepath.Join(dir, "payload.json")
	sshPath := filepath.Join(t.TempDir(), "ssh")
	sshRunner := &sshx.Runner{SSHBinary: sshPath, RunFunc: func(_ context.Context, _ sshx.Target, command string, stdin []byte, _, _ io.Writer) (sshx.Result, error) {
		if err := os.WriteFile(argsFile, []byte(command+"\n"), 0o600); err != nil {
			return sshx.Result{}, err
		}
		if err := os.WriteFile(payloadFile, stdin, 0o600); err != nil {
			return sshx.Result{}, err
		}
		return sshx.Result{}, nil
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {}, "peer": {}},
		},
		EnvName: "e", SourceProject: "p", SourceEnv: "e",
		UC: uc, SSH: sshRunner,
	}
	req := ReviewCleanupRequest("owner", "run-1")
	if err := core.CleanupPeerScratch(context.Background(), rt, "peer", req, []string{"path:peer:/tmp/staging"}); err != nil {
		t.Fatalf("peer scratch cleanup dispatch: %v", err)
	}
	payload, err := os.ReadFile(payloadFile)
	if err != nil {
		t.Fatal(err)
	}
	var dispatched CleanupRequest
	if err := json.Unmarshal(payload, &dispatched); err != nil {
		t.Fatal(err)
	}
	if dispatched.ProtocolVersion != buildinfo.ProtocolVersion || !dispatched.ScratchOnly || dispatched.Coordinator != "peer" || len(dispatched.ScratchResources) != 1 ||
		dispatched.ScratchResources[0] != "path:peer:/tmp/staging" || dispatched.LeaseOwner != "owner" || dispatched.LeaseRunID != "run-1" {
		t.Fatalf("dispatched peer cleanup request = %+v", dispatched)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(args), "cleanup-scratch-peer --protocol-version 1") || strings.Contains(string(args), "cleanup-quiesce") {
		t.Fatalf("peer command = %q", string(args))
	}
}

func newLeaseWatchTestStore(t *testing.T, failLeaseGet func(count int32) bool) *s3store.Store {
	t.Helper()
	fake := &FlowFakeS3{Objects: map[string]FlowFakeObject{}}
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/"+s3store.LeaseKey) {
			if failLeaseGet != nil && failLeaseGet(count.Add(1)) {
				S3Error(writer, http.StatusForbidden, "AccessDenied")
				return
			}
		}
		fake.Handle(writer, request)
	}))
	t.Cleanup(server.Close)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func leaseWatchRuntime(store *s3store.Store) *Runtime {
	return &Runtime{
		Config: &config.Config{Lease: config.LeaseConfig{TTL: "1s"}},
		Store:  store,
	}
}

func TestWatchPeerLeaseCancelsOnLeaseLoss(t *testing.T) {
	t.Parallel()
	store := newLeaseWatchTestStore(t, nil)
	rt := leaseWatchRuntime(store)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := core.PeerLeaseSnapshot(context.Background(), rt, lease)
	if err != nil {
		t.Fatal(err)
	}
	opCtx, stopWatch := core.WatchPeerLease(context.Background(), rt, snapshot)
	defer stopWatch()
	select {
	case <-opCtx.Done():
		t.Fatal("lease watcher canceled while lease was still owned")
	case <-time.After(150 * time.Millisecond):
	}
	info, etag, err := s3store.LoadLease(context.Background(), store)
	if err != nil || info == nil {
		t.Fatalf("load lease: %+v err=%v", info, err)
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
	select {
	case <-opCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("lease ownership loss did not cancel watcher context")
	}
}

func TestWatchPeerLeaseRetriesTransientErrorsThenRecovers(t *testing.T) {
	t.Parallel()
	var failing atomic.Bool
	var attempts atomic.Int32
	store := newLeaseWatchTestStore(t, func(int32) bool {
		return failing.Load() && attempts.Add(1) <= 2
	})
	rt := leaseWatchRuntime(store)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := core.PeerLeaseSnapshot(context.Background(), rt, lease)
	if err != nil {
		t.Fatal(err)
	}
	failing.Store(true)
	opCtx, stopWatch := core.WatchPeerLease(context.Background(), rt, snapshot)
	defer stopWatch()
	select {
	case <-opCtx.Done():
		t.Fatal("transient lease errors canceled watcher context")
	case <-time.After(700 * time.Millisecond):
	}
	if err := opCtx.Err(); err != nil {
		t.Fatalf("watcher context error after recovery = %v", err)
	}
	if attempts.Load() < 2 {
		t.Fatalf("transient lease failures = %d, want at least 2", attempts.Load())
	}
}

func TestWatchPeerLeaseTransientErrorsCancelNearExpiry(t *testing.T) {
	t.Parallel()
	var leaseGets atomic.Int32
	var failing atomic.Bool
	store := newLeaseWatchTestStore(t, func(int32) bool {
		if !failing.Load() {
			return false
		}
		leaseGets.Add(1)
		return true
	})
	rt := leaseWatchRuntime(store)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "restore", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := core.PeerLeaseSnapshot(context.Background(), rt, lease)
	if err != nil {
		t.Fatal(err)
	}
	failing.Store(true)
	started := time.Now()
	opCtx, stopWatch := core.WatchPeerLease(context.Background(), rt, snapshot)
	defer stopWatch()
	select {
	case <-opCtx.Done():
		t.Fatal("watcher canceled before lease neared expiry")
	case <-time.After(150 * time.Millisecond):
	}
	select {
	case <-opCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("transient errors did not cancel watcher near lease expiry")
	}
	if elapsed := time.Since(started); elapsed < 400*time.Millisecond {
		t.Fatalf("watcher canceled too early after %s", elapsed)
	}
	if leaseGets.Load() < 2 {
		t.Fatalf("lease GET attempts = %d, want retries", leaseGets.Load())
	}
}

func TestCleanupPeerScratchPopulatesLeaseSnapshotFields(t *testing.T) {
	socket := StartFakeCleanupUncloud(t, "coord", "coord", "peer")
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socket)
	uc, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	store := ReviewCleanupStore(t)
	lease := ReviewCleanupLease(t, store, "owner", "run-1")
	payloadFile := filepath.Join(t.TempDir(), "payload.json")
	sshRunner := &sshx.Runner{SSHBinary: filepath.Join(t.TempDir(), "ssh"), RunFunc: func(_ context.Context, _ sshx.Target, _ string, stdin []byte, _, _ io.Writer) (sshx.Result, error) {
		return sshx.Result{}, os.WriteFile(payloadFile, stdin, 0o600)
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {}, "peer": {}},
		},
		EnvName: "e", SourceProject: "p", SourceEnv: "e",
		UC: uc, SSH: sshRunner, Store: store,
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req := ReviewCleanupRequest("owner", "run-1")
	check := func(t *testing.T) {
		t.Helper()
		if err := core.CleanupPeerScratch(ctx, rt, "peer", req, []string{"path:peer:/tmp/staging"}); err != nil {
			t.Fatalf("peer scratch dispatch: %v", err)
		}
		payload, err := os.ReadFile(payloadFile)
		if err != nil {
			t.Fatal(err)
		}
		var dispatched CleanupRequest
		if err := json.Unmarshal(payload, &dispatched); err != nil {
			t.Fatal(err)
		}
		if dispatched.ProtocolVersion != buildinfo.ProtocolVersion || dispatched.LeaseOwner != "owner" || dispatched.LeaseRunID != "run-1" || dispatched.LeaseGeneration != 1 ||
			dispatched.LeaseETag == "" || dispatched.LeaseExpiresAt == "" || dispatched.Deadline == "" {
			t.Fatalf("dispatched lease snapshot = %+v", dispatched)
		}
	}
	rt.SetActiveLease(lease)
	check(t)
	rt.SetActiveLease(nil)
	check(t)
}

func TestPreparePeerScratchRequestPinsScopeAndForcesScratchOnly(t *testing.T) {
	t.Parallel()
	allowedDir := "/etc/fudge/p-e-1234"
	configPath := allowedDir + "/fudge.toml"
	envFile := allowedDir + "/fudge.env"
	req := CleanupRequest{
		ConfigPath: configPath, EnvFile: envFile, EnvName: "e", Project: "p", Env: "e",
		Services: []string{"web"}, ServicesStopped: true, Mutated: true,
		MutatedComponents: []string{"db"}, OwnershipLost: true,
		SafetyResources:  []string{"fudge_safety_db_op"},
		ScratchResources: []string{"path:peer:/tmp/staging"},
	}
	if err := core.PreparePeerScratchRequest(&req, "p", allowedDir, "e", configPath, "e", envFile); err != nil {
		t.Fatal(err)
	}
	if !req.ScratchOnly || len(req.Services) != 0 || req.ServicesStopped || req.Mutated ||
		len(req.MutatedComponents) != 0 || !req.OwnershipLost || len(req.SafetyResources) != 0 {
		t.Fatalf("peer scratch request not forced scratch-only: %+v", req)
	}
	if req.ConfigPath != configPath || req.EnvFile != envFile || req.EnvName != "e" || req.Env != "e" || req.Project != "p" {
		t.Fatalf("peer scratch request scope not pinned: %+v", req)
	}
	for name, mutate := range map[string]func(*CleanupRequest){
		"config path": func(r *CleanupRequest) { r.ConfigPath = "/etc/fudge/other/fudge.toml" },
		"env file":    func(r *CleanupRequest) { r.EnvFile = "/etc/fudge/other/fudge.env" },
		"env name":    func(r *CleanupRequest) { r.EnvName = "other" },
		"env":         func(r *CleanupRequest) { r.Env = "other" },
		"project":     func(r *CleanupRequest) { r.Project = "other" },
	} {
		bad := CleanupRequest{ScratchResources: []string{"path:peer:/tmp/staging"}}
		mutate(&bad)
		if err := core.PreparePeerScratchRequest(&bad, "p", allowedDir, "e", configPath, "e", envFile); err == nil || !strings.Contains(err.Error(), "outside allowed scope") {
			t.Fatalf("out-of-scope %s accepted: %v", name, err)
		}
	}
	if err := core.ValidatePeerScratchScope("relative", "e", "relative/fudge.toml", "e", "relative/fudge.env"); err == nil {
		t.Fatal("relative allowed dir accepted")
	}
}

func TestRunPeerScratchCleanupRejectsOutOfScope(t *testing.T) {
	t.Parallel()
	payload := []byte(`{"protocol_version":1}`)
	if err := RunPeerScratchCleanup(context.Background(), payload, "/etc/fudge/p-e", "e", "/etc/fudge/other/fudge.toml", "e", "/etc/fudge/p-e/fudge.env"); err == nil || !strings.Contains(err.Error(), "outside allowed scope") {
		t.Fatalf("out-of-scope config path accepted: %v", err)
	}
	if err := RunPeerScratchCleanup(context.Background(), payload, "/etc/fudge/p-e", "e", "/etc/fudge/p-e/fudge.toml", "other", "/etc/fudge/p-e/fudge.env"); err == nil || !strings.Contains(err.Error(), "outside allowed scope") {
		t.Fatalf("out-of-scope env accepted: %v", err)
	}
}

func TestRunPeerScratchCleanupRejectsProtocolVersionErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		payload string
		want    string
	}{
		{name: "missing", payload: `{}`, want: "coordinator protocol version missing"},
		{name: "malformed", payload: `{"protocol_version":"1"}`, want: "malformed"},
		{name: "mismatch", payload: `{"protocol_version":2}`, want: "coordinator protocol version 2"},
		{name: "duplicate", payload: `{"protocol_version":1,"protocol_version":1}`, want: "duplicate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := RunPeerScratchCleanup(context.Background(), []byte(tc.payload), "/etc/fudge/p-e", "e", "/etc/fudge/p-e/fudge.toml", "e", "/etc/fudge/p-e/fudge.env")
			if !errors.Is(err, buildinfo.ErrProtocolVersion) {
				t.Fatalf("error = %v, want protocol version error", err)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "peer protocol version 1") || !strings.Contains(err.Error(), "fudgectl sync") {
				t.Fatalf("error = %v, want %q with both versions and remediation", err, tc.want)
			}
		})
	}
}

func TestCleanupRequestResourcesRoutesPreMutationSafetyToPeer(t *testing.T) {
	socket := StartFakeCleanupUncloud(t, "coord", "coord", "peer")
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socket)
	uc, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	payloadFile := filepath.Join(t.TempDir(), "payloads.jsonl")
	sshPath := filepath.Join(t.TempDir(), "ssh")
	sshRunner := &sshx.Runner{SSHBinary: sshPath, RunFunc: func(_ context.Context, _ sshx.Target, _ string, stdin []byte, _, _ io.Writer) (sshx.Result, error) {
		handle, err := os.OpenFile(payloadFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return sshx.Result{}, err
		}
		if _, err := handle.Write(append(append([]byte{}, stdin...), '\n')); err != nil {
			_ = handle.Close()
			return sshx.Result{}, err
		}
		return sshx.Result{}, handle.Close()
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {}, "peer": {}},
		},
		EnvName: "e", SourceProject: "p", SourceEnv: "e",
		UC: uc, SSH: sshRunner,
	}
	req := CleanupRequest{
		Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", Coordinator: "coord", Mutated: false,
		ScratchResources: []string{"path:peer:/tmp/.fudge-staging-op-1-cfg"},
		SafetyResources:  []string{"db:postgres:peer:cid:fudge_safety_db_op"},
	}
	remainingScratch, remainingSafety, err := core.CleanupRequestResources(context.Background(), rt, "coord", req, true)
	if err != nil || len(remainingScratch) != 0 || len(remainingSafety) != 0 {
		t.Fatalf("peer pre-mutation cleanup = scratch=%v safety=%v err=%v", remainingScratch, remainingSafety, err)
	}
	data, err := os.ReadFile(payloadFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) != 2 {
		t.Fatalf("peer cleanup dispatches = %d, want 2: %s", len(lines), string(data))
	}
	routed := map[string]bool{}
	for _, line := range lines {
		var dispatched CleanupRequest
		if err := json.Unmarshal([]byte(line), &dispatched); err != nil {
			t.Fatal(err)
		}
		if !dispatched.ScratchOnly || dispatched.Coordinator != "peer" || len(dispatched.ScratchResources) != 1 {
			t.Fatalf("dispatched peer cleanup = %+v", dispatched)
		}
		routed[dispatched.ScratchResources[0]] = true
	}
	if !routed["path:peer:/tmp/.fudge-staging-op-1-cfg"] || !routed["db:postgres:peer:cid:fudge_safety_db_op"] {
		t.Fatalf("routed resources = %v", routed)
	}
}

func TestCleanupLeaseTakeoverDuringQuiesceStartAbortsRemainingCleanup(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run-1")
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
		if _, err := store.PutConditional(ctx, s3store.LeaseKey, append(data, '\n'), "application/json", "", etag); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second):
			return errors.New("lease heartbeat did not cancel operation")
		}
	})
	rt.Config = &config.Config{
		Lease: config.LeaseConfig{TTL: "1s"},
		Drivers: map[string]config.DriverConfig{
			"cfg": {Type: "path", Host: "coord", Service: "web", Path: target},
		},
	}
	req := ReviewCleanupRequest("owner", "run-1")
	req.OperationID = "op-1"
	req.ScratchResources = []string{resource}
	err := CleanupQuiesceInProcess(context.Background(), rt, req)
	if err == nil || !strings.Contains(err.Error(), "lease ownership lost") || !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("cleanup takeover error = %v", err)
	}
	if startCalls != 1 {
		t.Fatalf("quiesce start calls = %d, want 1", startCalls)
	}
	if _, statErr := os.Stat(staging); statErr != nil {
		t.Fatalf("scratch cleanup mutated after lease loss: %v", statErr)
	}
	if state, loadErr := LoadTestQuiesceState(context.Background(), store, rt.PublicKey); loadErr != nil || state != nil {
		t.Fatalf("state written after lease loss: %+v err=%v", state, loadErr)
	}
	if lease, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || lease == nil || lease.Owner != "other-owner" {
		t.Fatalf("takeover lease modified: %+v err=%v", lease, loadErr)
	}
}

func TestCleanupLeaseLossAbortsServiceStartAndResourceCleanup(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run-1")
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
		if _, err := store.PutConditional(ctx, s3store.LeaseKey, append(data, '\n'), "application/json", "", etag); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
			return errors.New("lease loss did not cancel operation context")
		}
	})
	rt.Config = &config.Config{
		Lease: config.LeaseConfig{TTL: "1s"},
		Drivers: map[string]config.DriverConfig{
			"cfg": {Type: "path", Host: "coord", Service: "web", Path: target},
		},
	}
	rt.RetrySleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	req := ReviewCleanupRequest("owner", "run-1")
	req.OperationID = "op-1"
	req.ScratchResources = []string{resource}
	err := CleanupQuiesceInProcess(context.Background(), rt, req)
	if err == nil || !errors.Is(err, context.Canceled) || !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("cleanup lease loss error = %v", err)
	}
	if startCalls != 1 {
		t.Fatalf("quiesce start calls = %d, want 1", startCalls)
	}
	if _, statErr := os.Stat(staging); statErr != nil {
		t.Fatalf("scratch cleanup mutated after lease loss: %v", statErr)
	}
	if state, loadErr := LoadTestQuiesceState(context.Background(), store, rt.PublicKey); loadErr != nil || state != nil {
		t.Fatalf("state written after lease loss: %+v err=%v", state, loadErr)
	}
	if lease, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || lease == nil || lease.Owner != "other-owner" {
		t.Fatalf("takeover lease modified: %+v err=%v", lease, loadErr)
	}
}

func TestCleanupStateCASConflictMapsToLeaseLostAndSkipsRelease(t *testing.T) {
	t.Parallel()
	fake, server := newFailingFlowS3(t, func(method, path string) bool {
		return method == http.MethodPut && strings.HasSuffix(path, "/state/quiesce.json")
	})
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	ReviewCleanupLease(t, store, "owner", "run-1")
	rt := ReviewCleanupRuntime(store, func(context.Context, []string, time.Duration) error { return nil })
	err = CleanupQuiesceInProcess(context.Background(), rt, ReviewCleanupRequest("owner", "run-1"))
	if !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("cleanup CAS conflict error = %v, want ErrLeaseLost", err)
	}
	if lease, _, loadErr := s3store.LoadLease(context.Background(), store); loadErr != nil || lease == nil {
		t.Fatalf("lease released after CAS conflict: %+v err=%v", lease, loadErr)
	}
	if _, ok := fake.Get("b/p/e/state/quiesce.json"); ok {
		t.Fatal("state written despite CAS conflict")
	}
}

// Spec: SAF-002, SAF-010
func TestCleanupAdoptsNearExpiryLeaseAndRestartsServices(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run-1")
	ctx := context.Background()
	info, etag, err := s3store.LoadLease(ctx, store)
	if err != nil || info == nil {
		t.Fatalf("load lease: %+v err=%v", info, err)
	}
	info.ExpiresAt = time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, append(data, '\n'), "application/json", "", etag); err != nil {
		t.Fatalf("rewrite near-expiry lease: %v", err)
	}
	started := false
	rt := ReviewCleanupRuntime(store, nil)
	rt.QuiesceStartRequiredWithPrior = func(_ context.Context, services []string, _ map[string][]string, _ time.Duration) error {
		started = true
		if len(services) != 1 || services[0] != "web" {
			return fmt.Errorf("unexpected restart services %v", services)
		}
		return nil
	}
	if err := CleanupQuiesceInProcess(ctx, rt, ReviewCleanupRequest("owner", "run-1")); err != nil {
		t.Fatalf("cleanup near-expiry lease: %v", err)
	}
	if !started {
		t.Fatal("cleanup did not restart quiesced services")
	}
}

// Spec: SAF-008, SAF-009
func TestCleanupPreservesAndStartsPriorRunningContainers(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run-1")
	var gotServices []string
	var gotPrior map[string][]string
	rt := ReviewCleanupRuntime(store, nil)
	rt.QuiesceStartRequiredWithPrior = func(_ context.Context, services []string, prior map[string][]string, _ time.Duration) error {
		gotServices = append([]string{}, services...)
		gotPrior = s3store.ClonePriorRunningContainers(prior)
		return nil
	}
	req := ReviewCleanupRequest("owner", "run-1")
	req.Services = []string{"web", "api"}
	req.PriorRunningRecorded = true
	req.PriorRunningServices = []string{"web"}
	req.PriorRunningContainers = map[string][]string{"web": {"web-a"}}
	if err := CleanupQuiesceInProcess(context.Background(), rt, req); err != nil {
		t.Fatalf("CleanupQuiesceInProcess: %v", err)
	}
	if len(gotServices) != 1 || gotServices[0] != "web" {
		t.Fatalf("started services = %v, want prior-running [web]", gotServices)
	}
	if len(gotPrior["web"]) != 1 || gotPrior["web"][0] != "web-a" {
		t.Fatalf("prior containers passed to start = %v, want web-a", gotPrior)
	}
	state, err := LoadTestQuiesceState(context.Background(), store, rt.PublicKey)
	if err != nil || state == nil {
		t.Fatalf("load cleanup state = %+v err=%v", state, err)
	}
	if len(state.PriorRunningContainers["web"]) != 1 || state.PriorRunningContainers["web"][0] != "web-a" {
		t.Fatalf("persisted prior containers = %v, want web-a", state.PriorRunningContainers)
	}
	built := BuildCleanupRequest(rt, *state, nil, "reason")
	if len(built.PriorRunningContainers["web"]) != 1 || built.PriorRunningContainers["web"][0] != "web-a" {
		t.Fatalf("built cleanup request prior containers = %v, want web-a", built.PriorRunningContainers)
	}
	existing := *state
	mergeReq := req
	mergeReq.PriorRunningContainers = map[string][]string{"web": {"web-b"}}
	merged := core.BuildCleanupState(mergeReq, &existing, core.CleanupPolicy{TerminalPhase: s3store.PhaseComplete, Lifecycle: "pre_mutation_cleanup"}, nil, nil)
	if !slices.Contains(merged.PriorRunningContainers["web"], "web-a") || !slices.Contains(merged.PriorRunningContainers["web"], "web-b") {
		t.Fatalf("merged prior containers = %v, want web-a and web-b", merged.PriorRunningContainers)
	}
}

// Spec: SAF-009
func TestCleanupRequestRejectsMalformedPriorRunningContainers(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*CleanupRequest)
	}{
		{name: "not recorded", mutate: func(r *CleanupRequest) {
			r.PriorRunningRecorded = false
			r.PriorRunningServices = nil
			r.PriorRunningContainers = map[string][]string{"web": {"web-a"}}
		}},
		{name: "empty container id", mutate: func(r *CleanupRequest) {
			r.PriorRunningContainers = map[string][]string{"web": {""}}
		}},
		{name: "duplicate container id", mutate: func(r *CleanupRequest) {
			r.PriorRunningContainers = map[string][]string{"web": {"web-a", "web-a"}}
		}},
		{name: "unknown service", mutate: func(r *CleanupRequest) {
			r.PriorRunningContainers = map[string][]string{"other": {"web-a"}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := ReviewCleanupRequest("owner", "run-1")
			req.PriorRunningRecorded = true
			req.PriorRunningServices = []string{"web"}
			req.PriorRunningContainers = map[string][]string{"web": {"web-a"}}
			tc.mutate(&req)
			err := CleanupQuiesceInProcess(context.Background(), &Runtime{}, req)
			if err == nil || !strings.Contains(err.Error(), "prior_running_containers") {
				t.Fatalf("malformed prior containers error = %v, want validation failure", err)
			}
		})
	}
}

// Spec: SAF-010
func TestRunSetsidCleanupCapturesChildErrorRedacted(t *testing.T) {
	t.Parallel()
	sign.RegisterSecrets([]string{"child-secret-value"})
	script := filepath.Join(t.TempDir(), "cleanup.sh")
	body := "#!/bin/sh\necho 'left_stopped=[web] child-secret-value' >&2\nexit 1\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	err := core.RunSetsidCleanup(context.Background(), script, nil, true)
	if err == nil || !strings.Contains(err.Error(), "left_stopped=[web]") {
		t.Fatalf("detached cleanup error = %v, want captured child summary", err)
	}
	if strings.Contains(err.Error(), "child-secret-value") || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("detached cleanup error was not redacted: %v", err)
	}
}

// Spec: DRV-017, SAF-010
func TestCleanupPeerSpoolDirsDispatchesToConfiguredPeersWithLease(t *testing.T) {
	socket := StartFakeCleanupUncloud(t, "coord", "coord", "peer-a", "peer-b")
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socket)
	uc, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	store := ReviewCleanupStore(t)
	_ = ReviewCleanupLease(t, store, "owner", "run-1")
	var payloads []CleanupRequest
	sshRunner := &sshx.Runner{SSHBinary: filepath.Join(t.TempDir(), "ssh"), RunFunc: func(_ context.Context, _ sshx.Target, command string, stdin []byte, _, _ io.Writer) (sshx.Result, error) {
		if !strings.Contains(command, "cleanup-scratch-peer") {
			t.Fatalf("unexpected peer command %q", command)
		}
		var req CleanupRequest
		if err := json.Unmarshal(stdin, &req); err != nil {
			t.Fatal(err)
		}
		payloads = append(payloads, req)
		return sshx.Result{}, nil
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {}, "peer-a": {}, "peer-b": {}},
		},
		EnvName: "e", SourceProject: "p", SourceEnv: "e",
		UC: uc, SSH: sshRunner, Store: store,
	}
	req := ReviewCleanupRequest("owner", "run-1")
	if err := core.CleanupPeerSpoolDirs(context.Background(), rt, req, "run-1"); err != nil {
		t.Fatalf("CleanupPeerSpoolDirs: %v", err)
	}
	if len(payloads) != 2 {
		t.Fatalf("peer dispatch count = %d, want 2: %+v", len(payloads), payloads)
	}
	byPeer := map[string]CleanupRequest{}
	for _, payload := range payloads {
		byPeer[payload.Coordinator] = payload
	}
	for _, peer := range []string{"peer-a", "peer-b"} {
		payload, ok := byPeer[peer]
		if !ok {
			t.Fatalf("missing dispatch to %s: %+v", peer, payloads)
		}
		if !payload.ScratchOnly || len(payload.ScratchResources) != 1 || payload.ScratchResources[0] != "spool:"+peer+":run-1" {
			t.Fatalf("peer %s spool payload = %+v", peer, payload)
		}
		if payload.LeaseOwner != "owner" || payload.LeaseRunID != "run-1" || payload.LeaseETag == "" || payload.LeaseExpiresAt == "" {
			t.Fatalf("peer %s missing lease snapshot: %+v", peer, payload)
		}
	}
}

// Spec: DRV-017, SAF-010
func TestCleanupScratchOnlyInProcessRemovesValidatedSpoolDirWithLease(t *testing.T) {
	t.Parallel()
	store := ReviewCleanupStore(t)
	ReviewCleanupLease(t, store, "owner", "run1")
	root := t.TempDir()
	spool := filepath.Join(root, "run1")
	if err := os.MkdirAll(filepath.Join(spool, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config: &config.Config{}, ScratchDir: root,
		SourceProject: "p", SourceEnv: "e", Store: store,
		LocalMachine: &uncloudx.MachineInfo{Name: "peer"},
	}
	req := ReviewCleanupRequest("owner", "run1")
	req.Coordinator = "peer"
	req.OperationID = "run1"
	req.ScratchOnly = true
	req.ScratchResources = []string{"spool:peer:run1"}
	if err := core.CleanupScratchOnlyInProcess(context.Background(), rt, req); err != nil {
		t.Fatalf("peer spool scratch cleanup: %v", err)
	}
	if _, err := os.Lstat(spool); !os.IsNotExist(err) {
		t.Fatalf("peer spool dir not removed: %v", err)
	}
}

// Spec: SAF-010
func TestSystemdCleanupPreservesChildLogBeforeRemovingArtifacts(t *testing.T) {
	sign.RegisterSecrets([]string{"systemd-child-secret"})
	stubDir := t.TempDir()
	recordPath := filepath.Join(t.TempDir(), "paths.txt")
	script := fmt.Sprintf(`#!/bin/sh
log=""
req=""
prev=""
for arg in "$@"; do
  case "$arg" in
    --property=StandardOutput=append:*) log="${arg#*append:}" ;;
  esac
  if [ "$prev" = "--request-file" ]; then req="$arg"; fi
  prev="$arg"
done
printf '%%s\n%%s\n' "$log" "$req" > %s
if [ -n "$log" ]; then echo "left_stopped=[web] systemd-child-secret" > "$log"; fi
echo "systemd-run failure detail" >&2
exit 1
`, ShellQuoteForTest(recordPath))
	if err := os.WriteFile(filepath.Join(stubDir, "systemd-run"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INVOCATION_ID", "test-systemd")
	t.Setenv("PATH", stubDir+":"+os.Getenv("PATH"))
	err := core.RunCleanupDetached(context.Background(), CleanupRequest{Project: "p", Env: "e", RunID: "run-1"}, true)
	if err == nil || !strings.Contains(err.Error(), "left_stopped=[web]") {
		t.Fatalf("systemd cleanup error = %v, want captured child summary", err)
	}
	if strings.Contains(err.Error(), "systemd-child-secret") || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("systemd cleanup error was not redacted: %v", err)
	}
	assertSystemdArtifactsRemoved(t, recordPath)
}

// Spec: SAF-010
func TestSystemdCleanupPendingRemovesArtifactsAfterUnitExit(t *testing.T) {
	stubDir := t.TempDir()
	recordPath := filepath.Join(t.TempDir(), "paths.txt")
	script := fmt.Sprintf(`#!/bin/sh
log=""
req=""
prev=""
for arg in "$@"; do
  case "$arg" in
    --property=StandardOutput=append:*) log="${arg#*append:}" ;;
  esac
  if [ "$prev" = "--request-file" ]; then req="$arg"; fi
  prev="$arg"
done
printf '%%s\n%%s\n' "$log" "$req" > %s
sleep 0.3
if [ -n "$log" ]; then echo "late cleanup failure" >> "$log"; fi
exit 1
`, ShellQuoteForTest(recordPath))
	if err := os.WriteFile(filepath.Join(stubDir, "systemd-run"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INVOCATION_ID", "test-systemd")
	t.Setenv("PATH", stubDir+":"+os.Getenv("PATH"))
	previous := core.CleanupWaitTimeoutDuration()
	core.SetCleanupWaitTimeout(100 * time.Millisecond)
	defer core.SetCleanupWaitTimeout(previous)
	err := core.RunCleanupDetached(context.Background(), CleanupRequest{Project: "p", Env: "e", RunID: "run-1"}, true)
	var pending *core.CleanupPendingError
	if !errors.As(err, &pending) {
		t.Fatalf("systemd cleanup error = %v, want CleanupPendingError", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !systemdArtifactsExist(recordPath) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	data, readErr := os.ReadFile(recordPath)
	t.Fatalf("systemd cleanup artifacts were not removed after unit exit: record=%s data=%q err=%v", recordPath, string(data), readErr)
}

// Spec: SAF-010
func TestCleanupResourceGroupPreservesAllRemainingPeersOnCancellation(t *testing.T) {
	socket := StartFakeCleanupUncloud(t, "coord", "coord", "peer-a", "peer-b", "peer-c")
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socket)
	uc, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dispatched := []string{}
	sshRunner := &sshx.Runner{SSHBinary: filepath.Join(t.TempDir(), "ssh"), RunFunc: func(_ context.Context, _ sshx.Target, command string, stdin []byte, _, _ io.Writer) (sshx.Result, error) {
		var req CleanupRequest
		if err := json.Unmarshal(stdin, &req); err != nil {
			t.Fatal(err)
		}
		dispatched = append(dispatched, req.Coordinator)
		cancel()
		return sshx.Result{}, nil
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {}, "peer-a": {}, "peer-b": {}, "peer-c": {}},
		},
		EnvName: "e", SourceProject: "p", SourceEnv: "e",
		UC: uc, SSH: sshRunner,
	}
	req := CleanupRequest{
		Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", Coordinator: "coord", Owner: "coord",
		ScratchResources: []string{
			"path:peer-a:/tmp/.fudge-staging-op-1-a",
			"path:peer-b:/tmp/.fudge-staging-op-1-b",
			"path:peer-c:/tmp/.fudge-staging-op-1-c",
		},
	}
	remaining, _, err := core.CleanupRequestResources(ctx, rt, "coord", req, true)
	if err == nil || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("cleanup error = %v, want context canceled", err)
	}
	if len(dispatched) != 1 || dispatched[0] != "peer-a" {
		t.Fatalf("dispatched peers = %v, want [peer-a]", dispatched)
	}
	want := []string{"path:peer-b:/tmp/.fudge-staging-op-1-b", "path:peer-c:/tmp/.fudge-staging-op-1-c"}
	if !slices.Equal(remaining, want) {
		t.Fatalf("remaining scratch = %v, want %v", remaining, want)
	}
}

func assertSystemdArtifactsRemoved(t *testing.T, recordPath string) {
	t.Helper()
	if systemdArtifactsExist(recordPath) {
		t.Fatal("systemd cleanup artifacts were not removed")
	}
}

func systemdArtifactsExist(recordPath string) bool {
	data, err := os.ReadFile(recordPath)
	if err != nil {
		return true
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		if _, err := os.Stat(line); err == nil {
			return true
		}
	}
	return false
}
