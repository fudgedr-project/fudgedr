package restore_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"github.com/psviderski/uncloud/api/pb"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

type safetyCleanupUncloudServer struct {
	pb.UnimplementedMachineServer
	pb.UnimplementedDockerServer
	containers []safetyCleanupContainer
}

type safetyCleanupContainer struct {
	id          string
	serviceID   string
	serviceName string
	running     bool
}

func (s *safetyCleanupUncloudServer) Inspect(context.Context, *emptypb.Empty) (*pb.MachineInfo, error) {
	return &pb.MachineInfo{Id: "m-a", Name: "host-a"}, nil
}

func (s *safetyCleanupUncloudServer) ListServiceContainers(context.Context, *pb.ListServiceContainersRequest) (*pb.ListServiceContainersResponse, error) {
	encoded := []*pb.ServiceContainer{}
	for _, container := range s.containers {
		status := "exited"
		if container.running {
			status = "running"
		}
		labels := map[string]string{
			"uncloud.managed":      "",
			"uncloud.service.id":   container.serviceID,
			"uncloud.service.name": container.serviceName,
			"uncloud.service.mode": "replicated",
		}
		inspect := map[string]any{
			"Id":   container.id,
			"Name": "/" + container.id,
			"Config": map[string]any{
				"Image":  "busybox",
				"Labels": labels,
			},
			"State":  map[string]any{"Running": container.running, "Status": status},
			"Mounts": []any{},
		}
		raw, err := json.Marshal(inspect)
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, &pb.ServiceContainer{Container: raw, ServiceSpec: []byte(`{"Mode":"replicated"}`)})
	}
	return &pb.ListServiceContainersResponse{Messages: []*pb.MachineServiceContainers{{
		Metadata:   &pb.Metadata{MachineId: "m-a", MachineName: "host-a"},
		Containers: encoded,
	}}}, nil
}

func startSafetyCleanupUncloud(t *testing.T, server *safetyCleanupUncloudServer) *uncloudx.Client {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "safety-uc-")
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
	pb.RegisterMachineServer(grpcServer, server)
	pb.RegisterDockerServer(grpcServer, server)
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(func() {
		grpcServer.Stop()
		_ = os.RemoveAll(dir)
	})
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	client, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

type safetyCleanupPeerFixture struct {
	rt       *Runtime
	store    *s3store.Store
	lease    *s3store.Lease
	runID    string
	target   string
	resticNo atomic.Int32
}

func newSafetyCleanupPeerFixture(t *testing.T) *safetyCleanupPeerFixture {
	t.Helper()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	runID := "20260101T000000Z-abcdef"
	root := t.TempDir()
	target := filepath.Join(root, "data")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	uncompressed := int64(1024)
	record := s3store.RunRecord{
		Schema: 1, RunID: runID, Project: "p", Env: "e", Status: s3store.RunStatusCommitted,
		StartedAt: "2026-01-01T00:00:00Z", FinishedAt: "2026-01-01T00:01:00Z",
		ExpectedComponents: []string{"cfg", "db"},
		Components: []s3store.ComponentRecord{
			{
				Name: "cfg", Host: "host-a", Type: "path", MediaKind: s3store.MediaKindPath,
				SnapshotID: "00000002", Path: target,
				Manifest: &s3store.VerificationManifest{Version: 1, TreeHash: strings.Repeat("a", 64), FileCount: 1, TotalBytes: 1},
			},
			{
				Name: "db", Host: "host-a", Type: "postgres", MediaKind: s3store.MediaKindStream,
				SnapshotID: "00000001", DBEngine: "postgres", DBVersion: "16.4", Image: "postgres:16",
				Database: "app", GlobalsPolicy: "iac", UncompressedBytes: &uncompressed,
				Manifest: &s3store.VerificationManifest{Version: 2, Empty: true, StreamSHA256: strings.Repeat("b", 64)},
			},
		},
		ResticCheck:  s3store.ResticCheck{Performed: true, OK: true},
		Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, record); err != nil {
		t.Fatal(err)
	}
	uc := startSafetyCleanupUncloud(t, &safetyCleanupUncloudServer{containers: []safetyCleanupContainer{
		{id: "cid-web", serviceID: "svc-web", serviceName: "web", running: true},
		{id: "cid-db", serviceID: "svc-db", serviceName: "db", running: true},
	}})
	fixture := &safetyCleanupPeerFixture{store: store, runID: runID, target: target}
	restic := HookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		fixture.resticNo.Add(1)
		_, _ = io.WriteString(stdout, `{"total_size":1152921504606846976}`+"\n")
		return 0, nil
	})
	fixture.rt = &Runtime{
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{
			UncloudContext: "ctx",
			Drivers: map[string]config.DriverConfig{
				"cfg": {Type: "path", Host: "host-a", Service: "web", Path: target},
				"db":  {Type: "postgres", Host: "host-a", Service: "db", Database: "app"},
			},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "host-a"},
		UC:           uc,
		Restic:       restic,
		Secrets:      &config.Secrets{Values: map[string]string{}},
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	fixture.lease = lease
	return fixture
}

func (f *safetyCleanupPeerFixture) request(t *testing.T, component string, resources []string, source s3store.ComponentRecord) []byte {
	t.Helper()
	info, etag, err := s3store.LoadLease(context.Background(), f.store)
	if err != nil || info == nil {
		t.Fatalf("load lease: %+v err=%v", info, err)
	}
	request := restore.PeerSafetyCleanupRequest{
		ProtocolVersion: buildinfo.ProtocolVersion,
		RunID:           f.runID, OperationID: "op-1", Profile: config.ProfileRestore,
		Component: component, Source: source, Resources: resources,
		LeaseOwner: info.Owner, LeaseRunID: info.RunID, LeaseETag: etag,
		LeaseGeneration: info.EffectiveGeneration(), LeaseExpiresAt: info.ExpiresAt,
		Deadline: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// Spec: SAF-015, SAF-009
func TestRunSafetyCleanupPeerSkipsDiskAndResticPreflight(t *testing.T) {
	fixture := newSafetyCleanupPeerFixture(t)
	safetyPath := drivers.SafetyResource("cfg", "path", &drivers.PreflightOutcome{Path: fixture.target}, "op-1")
	if err := os.MkdirAll(safetyPath, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := fixture.request(t, "cfg", []string{safetyPath}, s3store.ComponentRecord{Name: "cfg"})
	response, err := restore.RunSafetyCleanupPeer(context.Background(), fixture.rt, payload)
	if err != nil {
		t.Fatalf("safety cleanup peer failed: %v", err)
	}
	if response == nil || !response.OK {
		t.Fatalf("safety cleanup response = %+v", response)
	}
	if fixture.resticNo.Load() != 0 {
		t.Fatalf("safety cleanup called restic %d times", fixture.resticNo.Load())
	}
	if _, err := os.Lstat(safetyPath); !os.IsNotExist(err) {
		t.Fatalf("safety path still present: %v", err)
	}
	if _, err := os.Stat(fixture.target); err != nil {
		t.Fatalf("target removed during safety cleanup: %v", err)
	}
}

// Spec: SAF-009, SAF-003
func TestRunSafetyCleanupPeerRejectsForeignContainerAndPath(t *testing.T) {
	fixture := newSafetyCleanupPeerFixture(t)
	foreignPath := filepath.Join(t.TempDir(), "other") + ".fudge-safety-op_1"
	if err := os.WriteFile(foreignPath, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := fixture.request(t, "cfg", []string{foreignPath}, s3store.ComponentRecord{Name: "cfg"})
	if _, err := restore.RunSafetyCleanupPeer(context.Background(), fixture.rt, payload); err == nil || !strings.Contains(err.Error(), "does not match expected safety path") {
		t.Fatalf("foreign safety path error = %v", err)
	}
	if _, err := os.Stat(foreignPath); err != nil {
		t.Fatalf("foreign safety path removed: %v", err)
	}
	foreignContainer := "db:postgres:host-a:other-container:fudge_safety_db_op-1"
	payload = fixture.request(t, "db", []string{foreignContainer}, s3store.ComponentRecord{Name: "db"})
	if _, err := restore.RunSafetyCleanupPeer(context.Background(), fixture.rt, payload); err == nil || !strings.Contains(err.Error(), "does not belong to local target container") {
		t.Fatalf("foreign container safety resource error = %v", err)
	}
}

// Spec: SAF-009, SAF-003
func TestRunSafetyCleanupPeerPreservesVerifiedSourceBinding(t *testing.T) {
	fixture := newSafetyCleanupPeerFixture(t)
	safetyPath := drivers.SafetyResource("cfg", "path", &drivers.PreflightOutcome{Path: fixture.target}, "op-1")
	if err := os.WriteFile(safetyPath, []byte("safety"), 0o600); err != nil {
		t.Fatal(err)
	}
	tampered := s3store.ComponentRecord{
		Name: "cfg", Host: "evil", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000003",
	}
	payload := fixture.request(t, "cfg", []string{safetyPath}, tampered)
	response, err := restore.RunSafetyCleanupPeer(context.Background(), fixture.rt, payload)
	if err != nil {
		t.Fatalf("verified source binding failed: %v", err)
	}
	if response == nil || !response.OK {
		t.Fatalf("verified source response = %+v", response)
	}
	if _, err := os.Lstat(safetyPath); !os.IsNotExist(err) {
		t.Fatalf("safety path still present: %v", err)
	}
	missing := s3store.ComponentRecord{Name: "missing"}
	payload = fixture.request(t, "cfg", []string{safetyPath}, missing)
	if _, err := restore.RunSafetyCleanupPeer(context.Background(), fixture.rt, payload); err == nil || !strings.Contains(err.Error(), "not found in run") {
		t.Fatalf("missing source binding error = %v", err)
	}
}
