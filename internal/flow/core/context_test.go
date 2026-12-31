package core_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Spec: STO-018
func TestInitCryptoRejectsMismatchedKeyPair(t *testing.T) {
	t.Parallel()
	publicA, privateA, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicB, privateB, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	mismatched := &Runtime{
		Config:  &config.Config{Signing: config.SigningConfig{PublicKey: publicA}},
		Secrets: &config.Secrets{Values: map[string]string{"FUDGE_SIGNING_PRIVATE_KEY": privateB}},
	}
	if err := mismatched.InitCrypto(); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected key mismatch error, got %v", err)
	}
	if mismatched.PrivateKey != nil {
		t.Fatal("private key should not be set on mismatch")
	}
	matched := &Runtime{
		Config:  &config.Config{Signing: config.SigningConfig{PublicKey: publicA}},
		Secrets: &config.Secrets{Values: map[string]string{"FUDGE_SIGNING_PRIVATE_KEY": privateA}},
	}
	if err := matched.InitCrypto(); err != nil {
		t.Fatalf("matching key pair rejected: %v", err)
	}
	if matched.PrivateKey == nil || sign.PublicKeyBase64(matched.PrivateKey) != publicA {
		t.Fatal("matching private key not installed")
	}
	_ = publicB
}

func TestQuiesceStateProductionSigningFailClosed(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey := QuiesceSigningKeys(t)
	state := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "owner", Coordinator: "h",
	}
	if err := s3store.SaveQuiesceStateSigned(context.Background(), store, privateKey, state); err != nil {
		t.Fatal(err)
	}
	readOnly := &Runtime{PublicKey: publicKey}
	loaded, _, err := readOnly.LoadQuiesceStateWithETag(context.Background(), store)
	if err != nil || loaded == nil || loaded.RunID != "op-1" {
		t.Fatalf("read-only signed load = %+v err=%v", loaded, err)
	}
	if _, _, err := (&Runtime{}).LoadQuiesceStateWithETag(context.Background(), store); err == nil || !strings.Contains(err.Error(), "public key is required") {
		t.Fatalf("production load without public key err = %v", err)
	}
	if err := (&Runtime{}).SaveQuiesceState(context.Background(), store, state); err == nil || !strings.Contains(err.Error(), "signing key is required") {
		t.Fatalf("production save without private key err = %v", err)
	}
	unsignedStore, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	unsigned := *state
	unsigned.RunID = "unsigned"
	if err := s3store.SaveQuiesceState(context.Background(), unsignedStore, &unsigned); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readOnly.LoadQuiesceStateWithETag(context.Background(), unsignedStore); err == nil || !strings.Contains(err.Error(), "verify quiesce state") {
		t.Fatalf("unsigned production state err = %v", err)
	}
	liveStore, err := s3store.NewLiveControlStore(context.Background(), server.URL, "b", "p", "e", "stage",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	liveState := *state
	liveState.ETag = ""
	if err := (&Runtime{}).SaveQuiesceState(context.Background(), liveStore, &liveState); err != nil {
		t.Fatalf("live control unsigned save: %v", err)
	}
	liveLoaded, _, err := (&Runtime{}).LoadQuiesceStateWithETag(context.Background(), liveStore)
	if err != nil || liveLoaded == nil || liveLoaded.RunID != "op-1" {
		t.Fatalf("live control unsigned load = %+v err=%v", liveLoaded, err)
	}
}

func TestLiveDrillExclusionRejectsEarlierAcquiredAtProductionLease(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	ctx := context.Background()
	creds := s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"}
	prodStore, err := s3store.NewStore(ctx, server.URL, "b", "p/e", creds)
	if err != nil {
		t.Fatal(err)
	}
	liveStore, err := s3store.NewLiveControlStore(ctx, server.URL, "b", "p", "e", "staging", creds)
	if err != nil {
		t.Fatal(err)
	}
	liveRT := &Runtime{
		Config: &config.Config{
			S3:    config.S3Config{Endpoint: server.URL, Bucket: "b"},
			Drill: config.DrillConfig{LiveContext: "staging-ctx", LiveTargetEnv: "staging", LiveTarget: true},
		},
		SourceProject: "p", SourceEnv: "e", Store: prodStore, ControlStore: liveStore,
		Secrets: &config.Secrets{Values: map[string]string{
			"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "k",
			"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "s",
		}},
	}
	liveLease, err := s3store.AcquireLease(ctx, liveStore, "p", "e", "live-owner", "live-run", "live_drill", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = liveLease.Release(ctx) }()
	if _, err := s3store.AcquireLease(ctx, prodStore, "p", "e", "prod-owner", "prod-run", "backup", time.Minute); err != nil {
		t.Fatal(err)
	}
	liveInfo, _, err := s3store.LoadLease(ctx, liveStore)
	if err != nil || liveInfo == nil {
		t.Fatalf("load live lease: %+v err=%v", liveInfo, err)
	}
	prodInfo, prodETag, err := s3store.LoadLease(ctx, prodStore)
	if err != nil || prodInfo == nil {
		t.Fatalf("load production lease: %+v err=%v", prodInfo, err)
	}
	acquired, err := time.Parse(time.RFC3339Nano, liveInfo.AcquiredAt)
	if err != nil {
		t.Fatal(err)
	}
	prodInfo.AcquiredAt = acquired.Add(2 * time.Second).UTC().Format(time.RFC3339Nano)
	payload, err := json.MarshalIndent(prodInfo, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prodStore.PutConditional(ctx, s3store.LeaseKey, append(payload, '\n'), "application/json", "", prodETag); err != nil {
		t.Fatal(err)
	}
	if err := core.VerifyLeaseExclusionAfterAcquire(ctx, liveRT, liveStore, liveLease); !errors.Is(err, s3store.ErrLeaseHeld) {
		t.Fatalf("live drill exclusion with earlier AcquiredAt error = %v, want ErrLeaseHeld", err)
	}
}

func TestProductionLeaseExclusionPollsUntilLiveLeaseReleased(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	ctx := context.Background()
	creds := s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"}
	prodStore, err := s3store.NewStore(ctx, server.URL, "b", "p/e", creds)
	if err != nil {
		t.Fatal(err)
	}
	liveStore, err := s3store.NewLiveControlStore(ctx, server.URL, "b", "p", "e", "staging", creds)
	if err != nil {
		t.Fatal(err)
	}
	prodRT := &Runtime{
		Config: &config.Config{
			S3:    config.S3Config{Endpoint: server.URL, Bucket: "b"},
			Drill: config.DrillConfig{LiveContext: "staging-ctx", LiveTargetEnv: "staging"},
		},
		SourceProject: "p", SourceEnv: "e", Store: prodStore,
		Secrets: &config.Secrets{Values: map[string]string{
			"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "k",
			"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "s",
		}},
	}
	liveLease, err := s3store.AcquireLease(ctx, liveStore, "p", "e", "live-owner", "live-run", "live_drill", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	prodLease, err := s3store.AcquireLease(ctx, prodStore, "p", "e", "prod-owner", "prod-run", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prodLease.Release(ctx) }()
	released := make(chan error, 1)
	go func() {
		time.Sleep(50 * time.Millisecond)
		released <- liveLease.Release(ctx)
	}()
	if err := core.VerifyLeaseExclusionAfterAcquire(ctx, prodRT, prodStore, prodLease); err != nil {
		t.Fatalf("production exclusion after live lease release: %v", err)
	}
	if err := <-released; err != nil {
		t.Fatalf("release live lease: %v", err)
	}
}

func TestInitS3AndResticRequiresResticPassword(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "host-access-canary-11aa")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "host-secret-canary-22bb")
	t.Setenv("RESTIC_PASSWORD", "")
	t.Setenv("FUDGE_RESTIC_CACHE_DIR", t.TempDir())
	runtime := &Runtime{
		Config:        &config.Config{S3: config.S3Config{Endpoint: "http://127.0.0.1:1", Bucket: "bucket"}},
		SourceProject: "project",
		SourceEnv:     "prod",
		Secrets:       &config.Secrets{Values: map[string]string{}},
	}
	err := runtime.InitS3AndRestic(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "RESTIC_PASSWORD") {
		t.Fatalf("expected RESTIC_PASSWORD error, got %v", err)
	}
	if runtime.Restic != nil {
		t.Fatal("restic client must not be constructed without password")
	}
	t.Setenv("RESTIC_PASSWORD", "host-restic-password-canary-33cc")
	runtime = &Runtime{
		Config:        &config.Config{S3: config.S3Config{Endpoint: "http://127.0.0.1:1", Bucket: "bucket"}},
		SourceProject: "project",
		SourceEnv:     "prod",
		Secrets:       &config.Secrets{Values: map[string]string{}},
	}
	if err := runtime.InitS3AndRestic(context.Background(), false); err != nil {
		t.Fatalf("host runtime with password failed: %v", err)
	}
	if runtime.Restic == nil {
		t.Fatal("restic client was not constructed")
	}
	for _, canary := range []string{"host-access-canary-11aa", "host-secret-canary-22bb", "host-restic-password-canary-33cc"} {
		if redacted := sign.RedactDefault("value=" + canary); strings.Contains(redacted, canary) {
			t.Fatalf("secret not registered for redaction: %s", canary)
		}
	}
}

func TestResolveOperatorTargetPinsConfiguredHostKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "ssh.log")
	scriptPath := filepath.Join(dir, "ssh")
	script := fmt.Sprintf("#!/bin/sh\nfor arg in \"$@\"; do printf '%%s\\n' \"$arg\"; done >> %s\nprintf '0\\n'\n", logPath)
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Coordinator: "host-a"},
			Hosts:   map[string]config.HostConfig{"host-a": {SSH: "root@host-a", HostKey: "10.210.1.1 ssh-ed25519 AAAA"}},
		},
		SSH: &sshx.Runner{SSHBinary: scriptPath},
	}
	target, err := CoordinatorTarget(context.Background(), rt)
	if err != nil {
		t.Fatalf("coordinator target: %v", err)
	}
	if !target.StrictHostKeys || target.KnownHostsFile == "" {
		t.Fatalf("target not pinned strict: %+v", target)
	}
	info, err := os.Stat(target.KnownHostsFile)
	if err != nil {
		t.Fatalf("stat pinned known hosts: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("pinned known hosts mode = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(target.KnownHostsFile)
	if err != nil || !strings.Contains(string(data), "10.210.1.1 ssh-ed25519 AAAA") {
		t.Fatalf("pinned known hosts content = %q err=%v", data, err)
	}
	if _, err := rt.SSH.Run(context.Background(), target, "true", nil); err != nil {
		t.Fatalf("run pinned target: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"StrictHostKeyChecking=yes", "UserKnownHostsFile=" + target.KnownHostsFile} {
		if !strings.Contains(string(logged), want) {
			t.Fatalf("ssh args missing %q:\n%s", want, logged)
		}
	}
	rt.Close()
	if _, err := os.Stat(target.KnownHostsFile); !os.IsNotExist(err) {
		t.Fatalf("Runtime.Close left pinned known hosts file: %v", err)
	}
}

func TestResolveOperatorTargetPinsFullSSHTargetHostPort(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "ssh")
	script := "#!/bin/sh\nprintf '0\\n'\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name        string
		sshTarget   string
		hostKey     string
		wantEntries []string
	}{
		{
			name:      "non-22 port",
			sshTarget: "root@10.0.0.5:2222",
			hostKey:   "ssh-ed25519 AAAA",
			wantEntries: []string{
				"[10.0.0.5]:2222 ssh-ed25519 AAAA",
			},
		},
		{
			name:      "wireguard pin with public operator target",
			sshTarget: "root@public.example:2222",
			hostKey:   "10.210.5.2 ssh-ed25519 AAAA",
			wantEntries: []string{
				"10.210.5.2 ssh-ed25519 AAAA",
				"[public.example]:2222 ssh-ed25519 AAAA",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &Runtime{SSH: &sshx.Runner{SSHBinary: scriptPath}}
			target, err := rt.ResolveOperatorTarget(context.Background(), tc.sshTarget, tc.hostKey)
			if err != nil {
				t.Fatalf("resolve operator target: %v", err)
			}
			if !target.StrictHostKeys || target.KnownHostsFile == "" {
				t.Fatalf("target not pinned strict: %+v", target)
			}
			data, err := os.ReadFile(target.KnownHostsFile)
			if err != nil {
				t.Fatalf("read pinned known hosts: %v", err)
			}
			for _, want := range tc.wantEntries {
				if !strings.Contains(string(data), want) {
					t.Fatalf("pinned known hosts missing %q:\n%s", want, data)
				}
			}
			rt.Close()
		})
	}
}

func TestResolveOperatorTargetDefaultsStrictAndRejectsMalformedHostKey(t *testing.T) {
	t.Parallel()
	rt := &Runtime{SSH: &sshx.Runner{SSHBinary: "/bin/false"}}
	target, err := rt.ResolveOperatorTarget(context.Background(), "root@host", "")
	if err == nil {
		t.Fatalf("unexpected ssh probe success: %+v", target)
	}
	if !target.StrictHostKeys || target.KnownHostsFile != "" {
		t.Fatalf("default target not strict without pinned file: %+v", target)
	}
	_, err = rt.ResolveOperatorTarget(context.Background(), "root@host", "not-a-key")
	if err == nil || !strings.Contains(err.Error(), "host_key") {
		t.Fatalf("malformed host_key error = %v", err)
	}
}

// Spec: COORD-001, COORD-012
func TestPeerCommandPassesReadOnlyFlag(t *testing.T) {
	t.Parallel()
	runtime := &Runtime{
		Config:    &config.Config{Project: config.ProjectConfig{Name: "project", Coordinator: "coord"}},
		EnvName:   "prod",
		SourceEnv: "prod",
	}
	for _, subcommand := range []string{"preflight-peer", "restore-peer"} {
		command := runtime.PeerCommand(subcommand, []string{"--run", "run-1"})
		if !strings.Contains(command, "--read-only") || !strings.Contains(command, subcommand) {
			t.Fatalf("%s command missing forced --read-only: %s", subcommand, command)
		}
	}
	for _, subcommand := range []string{"backup-peer", "preflight-peer", "restore-peer", "cleanup-safety-peer", "cleanup-scratch-peer"} {
		command := runtime.PeerCommand(subcommand, nil)
		if !strings.Contains(command, subcommand+" --protocol-version 1") {
			t.Fatalf("%s command missing --protocol-version 1: %s", subcommand, command)
		}
	}
	backup := runtime.PeerCommand("backup-peer", []string{"--run", "run-1"})
	if strings.Contains(backup, "--read-only") {
		t.Fatalf("backup-peer command unexpectedly has --read-only: %s", backup)
	}
	runtime.ResticReadOnly = true
	backup = runtime.PeerCommand("backup-peer", []string{"--run", "run-1"})
	if strings.Contains(backup, "--read-only") {
		t.Fatalf("backup-peer command must not be forced read-only: %s", backup)
	}
}

// Spec: SAF-001
func TestAcquireLeaseWithExclusionRejectsActivePeerAndReleasesOwn(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	ctx := context.Background()
	creds := s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"}
	prodStore, err := s3store.NewStore(ctx, server.URL, "b", "p/e", creds)
	if err != nil {
		t.Fatal(err)
	}
	liveStore, err := s3store.NewLiveControlStore(ctx, server.URL, "b", "p", "e", "staging", creds)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config: &config.Config{
			S3:    config.S3Config{Endpoint: server.URL, Bucket: "b"},
			Drill: config.DrillConfig{LiveContext: "staging-ctx", LiveTargetEnv: "staging"},
		},
		SourceProject: "p", SourceEnv: "e", Store: prodStore,
		Secrets: &config.Secrets{Values: map[string]string{
			"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "k",
			"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "s",
		}},
	}
	liveLease, err := s3store.AcquireLease(ctx, liveStore, "p", "e", "live-owner", "live-run", "live_drill", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.AcquireLeaseWithExclusion(ctx, rt, prodStore, "prod-owner", "prod-run", "backup", time.Minute); !errors.Is(err, s3store.ErrLeaseHeld) {
		t.Fatalf("production acquire with active live lease error = %v, want ErrLeaseHeld", err)
	}
	if info, _, loadErr := s3store.LoadLease(ctx, prodStore); loadErr != nil || info != nil {
		t.Fatalf("losing production lease was not released: %+v err=%v", info, loadErr)
	}
	if err := liveLease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	prodLease, err := core.AcquireLeaseWithExclusion(ctx, rt, prodStore, "prod-owner", "prod-run", "backup", time.Minute)
	if err != nil {
		t.Fatalf("production acquire without peer lease: %v", err)
	}
	liveRT := &Runtime{
		Config: &config.Config{
			S3:    config.S3Config{Endpoint: server.URL, Bucket: "b"},
			Drill: config.DrillConfig{LiveContext: "staging-ctx", LiveTargetEnv: "staging", LiveTarget: true},
		},
		SourceProject: "p", SourceEnv: "e", Store: prodStore, ControlStore: liveStore,
		Secrets: rt.Secrets,
	}
	if _, err := core.AcquireLeaseWithExclusion(ctx, liveRT, liveStore, "live-owner-2", "live-run-2", "live_drill", time.Minute); !errors.Is(err, s3store.ErrLeaseHeld) {
		t.Fatalf("live acquire with active production lease error = %v, want ErrLeaseHeld", err)
	}
	if info, _, loadErr := s3store.LoadLease(ctx, liveStore); loadErr != nil || info != nil {
		t.Fatalf("losing live lease was not released: %+v err=%v", info, loadErr)
	}
	if err := prodLease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	liveLease, err = core.AcquireLeaseWithExclusion(ctx, liveRT, liveStore, "live-owner-3", "live-run-3", "live_drill", time.Minute)
	if err != nil {
		t.Fatalf("live acquire without production lease: %v", err)
	}
	_ = liveLease.Release(ctx)
}

func newHeadCountingFlowFakeS3(t *testing.T) (*FlowFakeS3, *httptest.Server, *atomic.Int64, *atomic.Bool) {
	t.Helper()
	fake := &FlowFakeS3{Objects: map[string]FlowFakeObject{}}
	var headRoot atomic.Int64
	var invalidDate atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodHead && request.URL.Path == "/" {
			headRoot.Add(1)
			if invalidDate.Load() {
				writer.Header()["Date"] = []string{"not-a-date"}
			}
		}
		fake.Handle(writer, request)
	}))
	t.Cleanup(server.Close)
	return fake, server, &headRoot, &invalidDate
}

func seedExpiredPeerLease(t *testing.T, store *s3store.Store) {
	t.Helper()
	expired := time.Now().UTC().Add(-time.Minute)
	payload := fmt.Sprintf(`{"schema":1,"project":"p","env":"e","owner":"live-owner","run_id":"live-run","operation":"live_drill","acquired_at":%q,"heartbeat_at":%q,"expires_at":%q,"ttl_seconds":60}`,
		expired.Add(-time.Minute).Format(time.RFC3339Nano), expired.Add(-time.Minute).Format(time.RFC3339Nano), expired.Format(time.RFC3339Nano))
	if _, err := store.Put(context.Background(), s3store.LeaseKey, []byte(payload), "application/json"); err != nil {
		t.Fatal(err)
	}
}

func productionExclusionRuntime(serverURL string, prodStore *s3store.Store) *Runtime {
	return &Runtime{
		Config: &config.Config{
			S3:    config.S3Config{Endpoint: serverURL, Bucket: "b"},
			Drill: config.DrillConfig{LiveContext: "staging-ctx", LiveTargetEnv: "staging"},
		},
		SourceProject: "p", SourceEnv: "e", Store: prodStore,
		Secrets: &config.Secrets{Values: map[string]string{
			"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "k",
			"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "s",
		}},
	}
}

// Spec: SAF-001
func TestAcquireLeaseWithExclusionReusesPeerStoreHead(t *testing.T) {
	t.Parallel()
	_, server, headCount, _ := newHeadCountingFlowFakeS3(t)
	ctx := context.Background()
	creds := s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"}
	prodStore, err := s3store.NewStore(ctx, server.URL, "b", "p/e", creds)
	if err != nil {
		t.Fatal(err)
	}
	liveStore, err := s3store.NewLiveControlStore(ctx, server.URL, "b", "p", "e", "staging", creds)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prodStore.Now(ctx); err != nil {
		t.Fatalf("prime production store clock: %v", err)
	}
	seedExpiredPeerLease(t, liveStore)
	headCount.Store(0)
	rt := productionExclusionRuntime(server.URL, prodStore)
	lease, err := core.AcquireLeaseWithExclusion(ctx, rt, prodStore, "prod-owner", "prod-run", "backup", time.Minute)
	if err != nil {
		t.Fatalf("acquire with expired peer lease: %v", err)
	}
	defer func() { _ = lease.Release(ctx) }()
	if got := headCount.Load(); got != 1 {
		t.Fatalf("HEAD / count across exclusion pair = %d, want 1", got)
	}
}

// Spec: SAF-001
func TestLeaseExclusionFailClosedOnPeerErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	creds := s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"}
	t.Run("malformed peer lease before acquire", func(t *testing.T) {
		t.Parallel()
		_, server, _, _ := newHeadCountingFlowFakeS3(t)
		prodStore, err := s3store.NewStore(ctx, server.URL, "b", "p/e", creds)
		if err != nil {
			t.Fatal(err)
		}
		liveStore, err := s3store.NewLiveControlStore(ctx, server.URL, "b", "p", "e", "staging", creds)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := liveStore.Put(ctx, s3store.LeaseKey, []byte("{corrupt"), "application/json"); err != nil {
			t.Fatal(err)
		}
		rt := productionExclusionRuntime(server.URL, prodStore)
		if _, err := core.AcquireLeaseWithExclusion(ctx, rt, prodStore, "prod-owner", "prod-run", "backup", time.Minute); err == nil || !strings.Contains(err.Error(), "check peer lease before acquiring lease") {
			t.Fatalf("malformed peer lease error = %v", err)
		}
		if _, err := prodStore.Head(ctx, s3store.LeaseKey); !errors.Is(err, s3store.ErrNotFound) {
			t.Fatalf("own lease left behind after peer error: %v", err)
		}
	})
	t.Run("peer server time error before acquire", func(t *testing.T) {
		t.Parallel()
		_, server, _, invalidDate := newHeadCountingFlowFakeS3(t)
		prodStore, err := s3store.NewStore(ctx, server.URL, "b", "p/e", creds)
		if err != nil {
			t.Fatal(err)
		}
		liveStore, err := s3store.NewLiveControlStore(ctx, server.URL, "b", "p", "e", "staging", creds)
		if err != nil {
			t.Fatal(err)
		}
		seedExpiredPeerLease(t, liveStore)
		invalidDate.Store(true)
		rt := productionExclusionRuntime(server.URL, prodStore)
		if _, err := core.AcquireLeaseWithExclusion(ctx, rt, prodStore, "prod-owner", "prod-run", "backup", time.Minute); err == nil || !strings.Contains(err.Error(), "check peer lease before acquiring lease") {
			t.Fatalf("peer server time error = %v", err)
		}
		if _, err := prodStore.Head(ctx, s3store.LeaseKey); !errors.Is(err, s3store.ErrNotFound) {
			t.Fatalf("own lease left behind after peer server time error: %v", err)
		}
	})
	t.Run("malformed peer lease after acquire", func(t *testing.T) {
		t.Parallel()
		_, server, _, _ := newHeadCountingFlowFakeS3(t)
		prodStore, err := s3store.NewStore(ctx, server.URL, "b", "p/e", creds)
		if err != nil {
			t.Fatal(err)
		}
		liveStore, err := s3store.NewLiveControlStore(ctx, server.URL, "b", "p", "e", "staging", creds)
		if err != nil {
			t.Fatal(err)
		}
		prodLease, err := s3store.AcquireLease(ctx, prodStore, "p", "e", "prod-owner", "prod-run", "backup", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = prodLease.Release(ctx) }()
		if _, err := liveStore.Put(ctx, s3store.LeaseKey, []byte("{corrupt"), "application/json"); err != nil {
			t.Fatal(err)
		}
		rt := productionExclusionRuntime(server.URL, prodStore)
		if err := core.VerifyLeaseExclusionAfterAcquire(ctx, rt, prodStore, prodLease); err == nil || !strings.Contains(err.Error(), "check peer lease after acquiring own lease") {
			t.Fatalf("malformed peer lease verify error = %v", err)
		}
	})
}

// Spec: CFG-026
func TestInitS3AndResticCarriesTransferLimits(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "host-access-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "host-secret-key")
	t.Setenv("RESTIC_PASSWORD", "host-restic-password")
	t.Setenv("FUDGE_RESTIC_CACHE_DIR", t.TempDir())
	runtime := &Runtime{
		Config: &config.Config{
			S3:     config.S3Config{Endpoint: "http://127.0.0.1:1", Bucket: "bucket"},
			Restic: config.ResticConfig{LimitUpload: 256, LimitDownload: 1024},
		},
		SourceProject: "project",
		SourceEnv:     "prod",
		Secrets:       &config.Secrets{Values: map[string]string{}},
	}
	if err := runtime.InitS3AndRestic(context.Background(), false); err != nil {
		t.Fatalf("init: %v", err)
	}
	if runtime.Restic == nil {
		t.Fatal("restic client was not constructed")
	}
	if runtime.Restic.Repo.LimitUpload != 256 || runtime.Restic.Repo.LimitDownload != 1024 {
		t.Fatalf("limits = (%d, %d), want (256, 1024)", runtime.Restic.Repo.LimitUpload, runtime.Restic.Repo.LimitDownload)
	}
}
