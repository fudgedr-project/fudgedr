// Package flowtest provides shared fixtures and public API aliases for the
// internal/flow subpackage tests.
package flowtest

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/doctor"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"github.com/psviderski/uncloud/api/pb"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func NewReviewStore(t *testing.T, server *httptest.Server, prefix string) *s3store.Store {
	t.Helper()
	store, err := s3store.NewStore(context.Background(), server.URL, "b", prefix,
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func StaleQuiesceState() s3store.QuiesceState {
	return s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale-run", Operation: s3store.OperationBackup,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "coord",
		Timestamp: "2026-04-01T12:00:00Z",
	}
}

func ReviewCleanupStore(t *testing.T) *s3store.Store {
	t.Helper()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func ReviewCleanupLease(t *testing.T, store *s3store.Store, owner, runID string) *s3store.Lease {
	t.Helper()
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", owner, runID, "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return lease
}

func ReviewCleanupRequest(owner, runID string) CleanupRequest {
	return CleanupRequest{
		Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Owner: "coord", Coordinator: "coord", LeaseOwner: owner, LeaseRunID: runID,
		ServicesStopped: true, Mutated: false,
	}
}

func ReviewCleanupRuntime(store *s3store.Store, hook func(context.Context, []string, time.Duration) error) *Runtime {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return &Runtime{
		Config:        &config.Config{Lease: config.LeaseConfig{TTL: "15m"}},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Store:        store, PublicKey: publicKey, PrivateKey: privateKey,
		UC:           &uncloudx.Client{},
		QuiesceStart: hook,
		RetrySleep:   func(context.Context, time.Duration) error { return nil },
	}
}

type CleanupFakeMachineServer struct {
	pb.UnimplementedMachineServer
	Name string
}

func (f *CleanupFakeMachineServer) Inspect(context.Context, *emptypb.Empty) (*pb.MachineInfo, error) {
	return &pb.MachineInfo{Id: "m-" + f.Name, Name: f.Name}, nil
}

type CleanupFakeClusterServer struct {
	pb.UnimplementedClusterServer
	Machines []string
}

func (f *CleanupFakeClusterServer) ListMachines(context.Context, *emptypb.Empty) (*pb.ListMachinesResponse, error) {
	response := &pb.ListMachinesResponse{}
	for index, name := range f.Machines {
		subnet := netip.MustParsePrefix(fmt.Sprintf("10.210.%d.0/24", index))
		response.Machines = append(response.Machines, &pb.MachineMember{
			State: pb.MachineMember_UP,
			Machine: &pb.MachineInfo{
				Id: "m-" + name, Name: name,
				Network: &pb.NetworkConfig{
					Subnet: &pb.IPPrefix{Ip: &pb.IP{Ip: subnet.Masked().Addr().AsSlice()}, Bits: uint32(subnet.Bits())},
				},
			},
		})
	}
	return response, nil
}

func StartFakeCleanupUncloud(t *testing.T, localName string, machines ...string) string {
	t.Helper()
	hasLocal := false
	for _, name := range machines {
		if name == localName {
			hasLocal = true
		}
	}
	if !hasLocal {
		machines = append(machines, localName)
	}
	dir, err := os.MkdirTemp("/tmp", "flow-uc-")
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(dir, "uncloud.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	grpcServer := grpc.NewServer()
	pb.RegisterMachineServer(grpcServer, &CleanupFakeMachineServer{Name: localName})
	pb.RegisterClusterServer(grpcServer, &CleanupFakeClusterServer{Machines: machines})
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(func() {
		grpcServer.Stop()
		_ = os.RemoveAll(dir)
	})
	return socketPath
}

type (
	Runtime                     = core.Runtime
	HostRuntimeOptions          = core.HostRuntimeOptions
	RuntimeOptions              = core.RuntimeOptions
	CleanupPendingError         = core.CleanupPendingError
	CleanupRequest              = core.CleanupRequest
	CleanupPolicy               = core.CleanupPolicy
	PeerLease                   = core.PeerLease
	RepoProbeResult             = core.RepoProbeResult
	BackupOptions               = backup.BackupOptions
	BackupPlan                  = backup.BackupPlan
	BackupPlanComponent         = backup.BackupPlanComponent
	BackupResult                = backup.BackupResult
	PeerBackupResponse          = backup.PeerBackupResponse
	PruneOptions                = backup.PruneOptions
	RetentionPlanSummary        = backup.RetentionPlanSummary
	PruneResult                 = backup.PruneResult
	VerifyResult                = backup.VerifyResult
	RestoreOptions              = restore.RestoreOptions
	ComponentMapping            = restore.ComponentMapping
	PreflightSummary            = restore.PreflightSummary
	RestorePlan                 = restore.RestorePlan
	RestoreResult               = restore.RestoreResult
	PeerComponentRequest        = restore.PeerComponentRequest
	PeerSafetyCleanupRequest    = restore.PeerSafetyCleanupRequest
	PeerSafetyCleanupResponse   = restore.PeerSafetyCleanupResponse
	PeerPreflightResponse       = restore.PeerPreflightResponse
	PeerRestoreResponse         = restore.PeerRestoreResponse
	ExtractOptions              = restore.ExtractOptions
	ExtractResult               = restore.ExtractResult
	LiveDrillHostOptions        = drill.LiveDrillHostOptions
	OfflineDrillOperatorOptions = drill.OfflineDrillOperatorOptions
	LiveDrillOperatorOptions    = drill.LiveDrillOperatorOptions
	OfflineDrillOptions         = drill.OfflineDrillOptions
	OfflineDrillPlan            = drill.OfflineDrillPlan
	OfflineDrillPlanItem        = drill.OfflineDrillPlanItem
	OfflineDrillResult          = drill.OfflineDrillResult
	DoctorCheck                 = doctor.DoctorCheck
	DoctorResult                = doctor.DoctorResult
	ExitCodeError               = operator.ExitCodeError
	BackupListEntry             = operator.BackupListEntry
	StatusResult                = operator.StatusResult
)

const Version = core.Version

var (
	CheckSlug                     = core.CheckSlug
	RemoteHostPaths               = core.RemoteHostPaths
	NewHostRuntime                = core.NewHostRuntime
	NewOperatorRuntime            = core.NewOperatorRuntime
	NewOperatorRuntimeWithOptions = core.NewOperatorRuntimeWithOptions
	RunCleanupDetached            = core.RunCleanupDetached
	CleanupQuiesceInProcess       = core.CleanupQuiesceInProcess
	RunCleanupCommand             = core.RunCleanupCommand
	RunPeerScratchCleanup         = core.RunPeerScratchCleanup
	BuildCleanupRequest           = core.BuildCleanupRequest
	RunRepoProbe                  = core.RunRepoProbe
	RunBackup                     = backup.RunBackup
	RunBackupPeer                 = backup.RunBackupPeer
	RunPrune                      = backup.RunPrune
	RunVerifyRepo                 = backup.RunVerifyRepo
	RunRestore                    = restore.RunRestore
	RunExtractOperator            = restore.RunExtractOperator
	RunPreflightPeer              = restore.RunPreflightPeer
	RunRestorePeer                = restore.RunRestorePeer
	RunSafetyCleanupPeer          = restore.RunSafetyCleanupPeer
	RunOfflineDrill               = drill.RunOfflineDrill
	RunLiveDrillHost              = drill.RunLiveDrillHost
	RunOfflineDrillOperator       = drill.RunOfflineDrillOperator
	RunLiveDrillOperator          = drill.RunLiveDrillOperator
	RunDoctor                     = doctor.RunDoctor
	CoordinatorTarget             = operator.CoordinatorTarget
	RunCoordinatorFudge           = operator.RunCoordinatorFudge
	RunBackupRunOperator          = operator.RunBackupRunOperator
	RunRestoreOperator            = operator.RunRestoreOperator
	RunPruneOperator              = operator.RunPruneOperator
	RunVerifyOperator             = operator.RunVerifyOperator
	ListBackupRunsOperator        = operator.ListBackupRunsOperator
	StatusOperator                = operator.StatusOperator
	FindConfigEnvName             = operator.FindConfigEnvName
)

func DoctorCheckStatus(result *DoctorResult, name string) (string, string) {
	for _, check := range result.Checks {
		if check.Name == name {
			return check.Status, check.Message
		}
	}
	return "", ""
}

func ShellQuoteForTest(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

type FlowFakeS3 struct {
	Mu      sync.Mutex
	Objects map[string]FlowFakeObject
}

type FlowFakeObject struct {
	Body []byte
	Etag string
}

func NewFlowFakeS3(t *testing.T) (*FlowFakeS3, *httptest.Server) {
	t.Helper()
	fake := &FlowFakeS3{Objects: map[string]FlowFakeObject{}}
	server := httptest.NewServer(http.HandlerFunc(fake.Handle))
	t.Cleanup(server.Close)
	return fake, server
}

func (f *FlowFakeS3) Handle(w http.ResponseWriter, r *http.Request) {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	key := strings.TrimPrefix(r.URL.Path, "/")
	switch r.Method {
	case http.MethodGet:
		if r.URL.Query().Get("list-type") == "2" {
			f.HandleList(w, r)
			return
		}
		f.HandleGet(w, key)
	case http.MethodHead:
		f.HandleHead(w, key)
	case http.MethodPut:
		f.HandlePut(w, r, key)
	case http.MethodDelete:
		f.HandleDelete(w, r, key)
	default:
		S3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

func (f *FlowFakeS3) HandleList(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	bucket := strings.Trim(r.URL.Path, "/")
	var body strings.Builder
	body.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>b</Name><IsTruncated>false</IsTruncated>`)
	for name, object := range f.Objects {
		key := strings.TrimPrefix(name, bucket+"/")
		if strings.HasPrefix(key, prefix) {
			body.WriteString("<Contents><Key>" + key + "</Key><ETag>\"" + object.Etag + "\"</ETag><Size>" + Itoa(len(object.Body)) + "</Size></Contents>")
		}
	}
	body.WriteString("</ListBucketResult>")
	w.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(w, body.String())
}

func (f *FlowFakeS3) HandleGet(w http.ResponseWriter, key string) {
	object, ok := f.Objects[key]
	if !ok {
		S3Error(w, http.StatusNotFound, "NoSuchKey")
		return
	}
	w.Header().Set("ETag", `"`+object.Etag+`"`)
	_, _ = w.Write(object.Body)
}

func (f *FlowFakeS3) HandleHead(w http.ResponseWriter, key string) {
	object, ok := f.Objects[key]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("ETag", `"`+object.Etag+`"`)
	w.Header().Set("Content-Length", Itoa(len(object.Body)))
}

func (f *FlowFakeS3) HandlePut(w http.ResponseWriter, r *http.Request, key string) {
	if r.Header.Get("If-None-Match") == "*" {
		if _, exists := f.Objects[key]; exists {
			S3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
	}
	if match := strings.Trim(r.Header.Get("If-Match"), `"`); match != "" {
		object, exists := f.Objects[key]
		if !exists || object.Etag != match {
			S3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
	}
	body, _ := io.ReadAll(r.Body)
	sum := md5.Sum(body)
	etag := hex.EncodeToString(sum[:])
	f.Objects[key] = FlowFakeObject{Body: body, Etag: etag}
	w.Header().Set("ETag", `"`+etag+`"`)
}

func (f *FlowFakeS3) HandleDelete(w http.ResponseWriter, r *http.Request, key string) {
	if match := strings.Trim(r.Header.Get("If-Match"), `"`); match != "" {
		object, exists := f.Objects[key]
		if !exists || object.Etag != match {
			S3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
	}
	delete(f.Objects, key)
	w.WriteHeader(http.StatusNoContent)
}

func S3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `<Error><Code>`+code+`</Code><Message>`+code+`</Message></Error>`)
}

func Itoa(value int) string {
	if value == 0 {
		return "0"
	}
	digits := []byte{}
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}

func (f *FlowFakeS3) Get(key string) ([]byte, bool) {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	object, ok := f.Objects[key]
	return append([]byte(nil), object.Body...), ok
}

func QuiesceSigningKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return publicKey, privateKey
}

func SaveTestQuiesceState(ctx context.Context, store *s3store.Store, privateKey ed25519.PrivateKey, state *s3store.QuiesceState) error {
	if store.IsLiveControl() {
		return s3store.SaveQuiesceState(ctx, store, state)
	}
	return s3store.SaveQuiesceStateSigned(ctx, store, privateKey, state)
}

func LoadTestQuiesceState(ctx context.Context, store *s3store.Store, publicKey ed25519.PublicKey) (*s3store.QuiesceState, error) {
	state, _, err := LoadTestQuiesceStateWithETag(ctx, store, publicKey)
	return state, err
}

func LoadTestQuiesceStateWithETag(ctx context.Context, store *s3store.Store, publicKey ed25519.PublicKey) (*s3store.QuiesceState, string, error) {
	if store.IsLiveControl() {
		return s3store.LoadQuiesceStateWithETag(ctx, store)
	}
	return s3store.LoadQuiesceStateSignedWithETag(ctx, store, publicKey)
}

func HookRestic(t *testing.T, run resticx.TestRunFunc) *resticx.Client {
	t.Helper()
	client := resticx.New(resticx.Repo{Binary: filepath.Join(t.TempDir(), "restic")})
	client.RunFunc = run
	return client
}

func FakeResticHook(logPath string, respond func(args []string) (stdout, stderr string, exitCode int)) resticx.TestRunFunc {
	return func(_ context.Context, args []string, stdin io.Reader, _ []*os.File, stdout, stderr io.Writer) (int, error) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		if logPath != "" {
			handle, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				return 1, err
			}
			if _, err := handle.WriteString(strings.Join(args, " ") + "\n"); err != nil {
				_ = handle.Close()
				return 1, err
			}
			if err := handle.Close(); err != nil {
				return 1, err
			}
		}
		out, errText, code := respond(args)
		if out != "" {
			_, _ = io.WriteString(stdout, out)
		}
		if errText != "" {
			_, _ = io.WriteString(stderr, errText)
		}
		return code, nil
	}
}

func EmptySnapshotsRestic(t *testing.T) *resticx.Client {
	t.Helper()
	return HookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, _ = io.WriteString(stdout, "[]")
		return 0, nil
	})
}

func HookDocker(t *testing.T, run dockerx.TestRunFunc) *dockerx.Client {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "docker")
	return &dockerx.Client{Binary: binary, RunFunc: run}
}

func HasResticArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func FlowRecord(runID string, snapshotID string, started time.Time) s3store.RunRecord {
	manifest := &s3store.VerificationManifest{
		Version: 1, TreeHash: strings.Repeat("a", 64), FileCount: 1, TotalBytes: 1,
	}
	return s3store.RunRecord{
		Schema: 1, RunID: runID, Project: "p", Env: "e", Status: s3store.RunStatusCommitted,
		StartedAt: started.UTC().Format(time.RFC3339), FinishedAt: started.Add(time.Minute).UTC().Format(time.RFC3339),
		ExpectedComponents: []string{"cfg"},
		Components: []s3store.ComponentRecord{{
			Name: "cfg", Host: "h", Type: "path", SnapshotID: snapshotID, MediaKind: "path",
			Path: "/data", Manifest: manifest,
		}},
		ResticCheck:  s3store.ResticCheck{Performed: true, OK: true},
		Verification: s3store.Verification{OK: true},
	}
}

func SliceAStaleRestoreState(runID string) s3store.QuiesceState {
	return s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: runID, Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "h",
		Timestamp: "2026-04-01T12:00:00Z",
	}
}

func NewLiveConsistencyFixture(t *testing.T, failure *ReviewStoreFailure) (*Runtime, *s3store.Store, *s3store.Lease) {
	t.Helper()
	fake := &FlowFakeS3{Objects: map[string]FlowFakeObject{}}
	if failure == nil {
		failure = &ReviewStoreFailure{}
	}
	if failure.Deletes == nil {
		failure.Deletes = map[string]int{}
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPut && failure.FailPut != nil {
			body, _ := io.ReadAll(request.Body)
			request.Body = io.NopCloser(bytes.NewReader(body))
			if failure.FailPut(request.URL.Path, body) {
				S3Error(writer, http.StatusInternalServerError, "InternalError")
				return
			}
		}
		if request.Method == http.MethodDelete && failure.FailDel != nil {
			key := strings.TrimPrefix(request.URL.Path, "/")
			failure.Mu.Lock()
			failure.Deletes[key]++
			count := failure.Deletes[key]
			failure.Mu.Unlock()
			if failure.FailDel(key, count) {
				S3Error(writer, http.StatusInternalServerError, "InternalError")
				return
			}
		}
		fake.Handle(writer, request)
	}))
	t.Cleanup(server.Close)
	prodStore := NewReviewStore(t, server, "p/e")
	controlStore := SliceLiveStore(t, server.URL, "p", "e", "stage")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Store: prodStore, ControlStore: controlStore,
		PublicKey: publicKey, PrivateKey: privateKey,
		SourceProject: "p", SourceEnv: "e",
		Config: &config.Config{Drill: config.DrillConfig{LiveTarget: true}},
	}
	lease, err := s3store.AcquireLease(context.Background(), prodStore, "p", "e", "owner", "run-1", "live_drill", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt.SetActiveLease(lease)
	return rt, controlStore, lease
}

func SeedMatchingLivePending(t *testing.T, controlStore *s3store.Store, lease *s3store.Lease) {
	t.Helper()
	now := time.Now().UTC()
	pending := s3store.PendingDrillResult{
		Schema: 1, AttemptID: "attempt-1", RequestedRunID: "run-1", LiveContext: "ctx",
		Timestamp: now.Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
		Result: s3store.RestorePayload{
			Profile: "restore", Success: true, SourceRunID: "run-1",
			Verification: s3store.Verification{OK: true},
		},
	}
	if err := s3store.SavePendingDrillResult(context.Background(), controlStore, pending, lease); err != nil {
		t.Fatal(err)
	}
}

func Config() *config.Config {
	return &config.Config{
		Schema: 1, UncloudContext: "ctx",
		Project: config.ProjectConfig{Name: "p", Coordinator: "a", Schedule: "hourly", Compose: []string{"compose.yaml"}},
		Drivers: map[string]config.DriverConfig{
			"db":   {Type: "postgres", Host: "a", Service: "db", Aliases: []string{"old_db"}},
			"data": {Type: "volume", Host: "b", Service: "app", Volume: "vol", Aliases: []string{"old_data"}},
			"cfg":  {Type: "path", Host: "b", Service: "app", Path: "/srv/cfg"},
		},
		Hosts: map[string]config.HostConfig{"a": {SSH: "root@a"}, "b": {SSH: "root@b"}},
	}
}

// FixtureSnapshotID derives a deterministic lowercase hex restic snapshot ID
// from a fixture name so test records satisfy snapshot ID validation.
func FixtureSnapshotID(name string) string {
	sum := sha256.Sum256([]byte("snapshot-" + name))
	return hex.EncodeToString(sum[:8])
}

func SourceRecord(names ...string) s3store.RunRecord {
	rec := s3store.RunRecord{RunID: "run-1", Status: s3store.RunStatusCommitted, Verification: s3store.Verification{OK: true}}
	for _, name := range names {
		typ := "path"
		media := s3store.MediaKindPath
		switch {
		case strings.Contains(name, "db"):
			typ, media = "postgres", s3store.MediaKindStream
		case strings.Contains(name, "data"):
			typ, media = "volume", s3store.MediaKindVolume
		}
		rec.Components = append(rec.Components, s3store.ComponentRecord{
			Name: name, Host: "old", Type: typ, SnapshotID: FixtureSnapshotID(name), MediaKind: media,
		})
	}
	return rec
}

type ReviewStoreFailure struct {
	FailPut func(key string, body []byte) bool
	Mu      sync.Mutex
	Deletes map[string]int
	FailDel func(key string, count int) bool
}

func NewReviewFlowStore(t *testing.T, failure *ReviewStoreFailure) (*FlowFakeS3, *s3store.Store) {
	t.Helper()
	fake := &FlowFakeS3{Objects: map[string]FlowFakeObject{}}
	if failure == nil {
		failure = &ReviewStoreFailure{}
	}
	if failure.Deletes == nil {
		failure.Deletes = map[string]int{}
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPut && failure.FailPut != nil {
			body, _ := io.ReadAll(request.Body)
			request.Body = io.NopCloser(bytes.NewReader(body))
			if failure.FailPut(request.URL.Path, body) {
				S3Error(writer, http.StatusInternalServerError, "InternalError")
				return
			}
		}
		if request.Method == http.MethodDelete && failure.FailDel != nil {
			key := strings.TrimPrefix(request.URL.Path, "/")
			failure.Mu.Lock()
			failure.Deletes[key]++
			count := failure.Deletes[key]
			failure.Mu.Unlock()
			if failure.FailDel(key, count) {
				S3Error(writer, http.StatusInternalServerError, "InternalError")
				return
			}
		}
		fake.Handle(writer, request)
	}))
	t.Cleanup(server.Close)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return fake, store
}

func ReviewLease(t *testing.T, store *s3store.Store) *s3store.Lease {
	t.Helper()
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = core.ReleaseLeaseFresh(context.Background(), &Runtime{Store: store}, lease) })
	return lease
}

func ReviewTarBytes(t *testing.T, entries [][2]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, entry := range entries {
		if err := writer.WriteHeader(&tar.Header{Name: entry[0], Mode: 0o600, Size: int64(len(entry[1]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(entry[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func ReviewTarRuntime(t *testing.T, tarData []byte) *Runtime {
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
			Validation: config.ValidationConfig{DumpParse: false},
			Drivers:    map[string]config.DriverConfig{"db": {Type: "postgres", Image: "postgres:16"}},
		},
		Restic: resticClient,
		Docker: HookDocker(t, func(_ context.Context, _ []string, stdin io.Reader) (dockerx.Result, error) {
			_, _ = io.Copy(io.Discard, stdin)
			return dockerx.Result{}, nil
		}),
	}
}

func ReviewTarComponent(sum string) s3store.ComponentRecord {
	return ReviewTarComponentWithGlobals(sum, "")
}

func ReviewTarComponentWithGlobals(sum, globals string) s3store.ComponentRecord {
	globalsSum := sha256.Sum256([]byte(globals))
	return s3store.ComponentRecord{
		Name: "db", Type: "postgres", Image: "postgres:16", GlobalsPolicy: "tar", SnapshotID: "00000001",
		Manifest: &s3store.VerificationManifest{Version: 2, StreamSHA256: sum, GlobalsSHA256: hex.EncodeToString(globalsSum[:])},
	}
}

func SliceStore(t *testing.T, serverURL, prefix string) *s3store.Store {
	t.Helper()
	store, err := s3store.NewStore(context.Background(), serverURL, "b", prefix, s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func SliceLiveStore(t *testing.T, serverURL, project, env, targetEnv string) *s3store.Store {
	t.Helper()
	store, err := s3store.NewLiveControlStore(context.Background(), serverURL, "b", project, env, targetEnv, s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

type SliceProbeObject struct {
	Body []byte
	Etag string
}

type SliceProbeS3 struct {
	Mu                       sync.Mutex
	Objects                  map[string]SliceProbeObject
	Requests                 []string
	IgnoreLeasePreconditions bool
	AllowLeaseWrite          bool
	AllowLeaseDelete         bool
	AllowWritePrefix         string
	AllowDeletePrefix        string
}

func (f *SliceProbeS3) Seed(key string, body []byte) {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	f.Objects[key] = SliceProbeObject{Body: append([]byte(nil), body...), Etag: "seed"}
}

func NewSliceProbeS3(t *testing.T, fake *SliceProbeS3) *httptest.Server {
	t.Helper()
	fake.Objects = map[string]SliceProbeObject{}
	server := httptest.NewServer(http.HandlerFunc(fake.Handle))
	t.Cleanup(server.Close)
	return server
}

func (f *SliceProbeS3) Record(r *http.Request) {
	f.Requests = append(f.Requests, r.Method+" "+r.URL.Path)
}

func (f *SliceProbeS3) Handle(w http.ResponseWriter, r *http.Request) {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	f.Record(r)
	key := strings.TrimPrefix(r.URL.Path, "/b/")
	switch r.Method {
	case http.MethodGet:
		if r.URL.Query().Get("list-type") == "2" {
			f.HandleList(w, r)
			return
		}
		if !f.ReadAllowed(key) {
			S3Error(w, http.StatusForbidden, "AccessDenied")
			return
		}
		object, ok := f.Objects[key]
		if !ok {
			S3Error(w, http.StatusNotFound, "NoSuchKey")
			return
		}
		w.Header().Set("ETag", `"`+object.Etag+`"`)
		_, _ = w.Write(object.Body)
	case http.MethodHead:
		if !f.ReadAllowed(key) {
			S3Error(w, http.StatusForbidden, "AccessDenied")
			return
		}
		object, ok := f.Objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("ETag", `"`+object.Etag+`"`)
	case http.MethodPut:
		f.HandlePut(w, r, key)
	case http.MethodDelete:
		f.HandleDelete(w, r, key)
	default:
		S3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

func (f *SliceProbeS3) ReadAllowed(key string) bool {
	for _, prefix := range []string{"p/e/runs/", "p/e/drills/", "p/e/restic/", "p/e/live/stage/"} {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return key == "p/e/locks/lease.json"
}

func (f *SliceProbeS3) WriteAllowed(key string) bool {
	if key == "p/e/locks/lease.json" && f.AllowLeaseWrite {
		return true
	}
	if strings.HasPrefix(key, "p/e/live/stage/") {
		return true
	}
	return f.AllowWritePrefix != "" && strings.HasPrefix(key, f.AllowWritePrefix)
}

func (f *SliceProbeS3) DeleteAllowed(key string) bool {
	if key == "p/e/locks/lease.json" && f.AllowLeaseDelete {
		return true
	}
	return f.WriteAllowed(key) || (f.AllowDeletePrefix != "" && strings.HasPrefix(key, f.AllowDeletePrefix))
}

func (f *SliceProbeS3) HandleList(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	allowed := false
	for _, candidate := range []string{"p/e/runs/", "p/e/drills/", "p/e/restic/", "p/e/live/stage/"} {
		if strings.HasPrefix(prefix, candidate) {
			allowed = true
		}
	}
	if !allowed {
		S3Error(w, http.StatusForbidden, "AccessDenied")
		return
	}
	var body strings.Builder
	body.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>b</Name><IsTruncated>false</IsTruncated>`)
	for name, object := range f.Objects {
		if strings.HasPrefix(name, prefix) {
			body.WriteString("<Contents><Key>" + name + "</Key><ETag>\"" + object.Etag + "\"</ETag><Size>" + Itoa(len(object.Body)) + "</Size></Contents>")
		}
	}
	body.WriteString("</ListBucketResult>")
	_, _ = io.WriteString(w, body.String())
}

func (f *SliceProbeS3) HandlePut(w http.ResponseWriter, r *http.Request, key string) {
	if !f.WriteAllowed(key) {
		S3Error(w, http.StatusForbidden, "AccessDenied")
		return
	}
	if !f.IgnoreLeasePreconditions {
		if r.Header.Get("If-None-Match") == "*" {
			if _, ok := f.Objects[key]; ok {
				S3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
				return
			}
		}
		if ifMatch := r.Header.Get("If-Match"); ifMatch != "" {
			if err := CheckIfMatch(r, f.Objects, key); err != nil {
				S3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
				return
			}
		}
	}
	body, _ := io.ReadAll(r.Body)
	sum := md5.Sum(body)
	etag := hex.EncodeToString(sum[:])
	f.Objects[key] = SliceProbeObject{Body: body, Etag: etag}
	w.Header().Set("ETag", `"`+etag+`"`)
}

func (f *SliceProbeS3) HandleDelete(w http.ResponseWriter, r *http.Request, key string) {
	if !f.DeleteAllowed(key) {
		S3Error(w, http.StatusForbidden, "AccessDenied")
		return
	}
	if !f.IgnoreLeasePreconditions && !f.AllowLeaseDelete {
		if ifMatch := r.Header.Get("If-Match"); ifMatch != "" {
			if err := CheckIfMatch(r, f.Objects, key); err != nil {
				S3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
				return
			}
		}
	}
	delete(f.Objects, key)
	w.WriteHeader(http.StatusNoContent)
}

func CheckIfMatch(r *http.Request, objects map[string]SliceProbeObject, key string) error {
	match := strings.Trim(r.Header.Get("If-Match"), `"`)
	if match == "" {
		return nil
	}
	object, ok := objects[key]
	if !ok || object.Etag != match {
		return errors.New("etag mismatch")
	}
	return nil
}

func NewSliceProbeStores(t *testing.T, fake *SliceProbeS3) (*s3store.Store, *s3store.Store) {
	t.Helper()
	server := NewSliceProbeS3(t, fake)
	return SliceStore(t, server.URL, "p/e"), SliceLiveStore(t, server.URL, "p", "e", "stage")
}

func (f *SliceProbeS3) Get(key string) ([]byte, bool) {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	object, ok := f.Objects[key]
	return append([]byte(nil), object.Body...), ok
}
