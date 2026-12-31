package restore

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"github.com/psviderski/uncloud/api/pb"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

type majorVersionUncloudServer struct {
	pb.UnimplementedMachineServer
	pb.UnimplementedDockerServer
	pb.UnimplementedClusterServer
}

func (s *majorVersionUncloudServer) Inspect(context.Context, *emptypb.Empty) (*pb.MachineInfo, error) {
	return &pb.MachineInfo{Id: "m-a", Name: "host-a"}, nil
}

func (s *majorVersionUncloudServer) ListServiceContainers(context.Context, *pb.ListServiceContainersRequest) (*pb.ListServiceContainersResponse, error) {
	labels := map[string]string{
		"uncloud.managed":      "",
		"uncloud.service.id":   "svc-db",
		"uncloud.service.name": "db",
		"uncloud.service.mode": "replicated",
	}
	inspect := map[string]any{
		"Id":   "cid-db",
		"Name": "/cid-db",
		"Config": map[string]any{
			"Image":  "postgres:16",
			"Labels": labels,
		},
		"State":  map[string]any{"Running": true, "Status": "running"},
		"Mounts": []any{},
	}
	raw, err := json.Marshal(inspect)
	if err != nil {
		return nil, err
	}
	return &pb.ListServiceContainersResponse{Messages: []*pb.MachineServiceContainers{{
		Metadata:   &pb.Metadata{MachineId: "m-a", MachineName: "host-a"},
		Containers: []*pb.ServiceContainer{{Container: raw, ServiceSpec: []byte(`{"Mode":"replicated"}`)}},
	}}}, nil
}

func (s *majorVersionUncloudServer) ListMachines(context.Context, *emptypb.Empty) (*pb.ListMachinesResponse, error) {
	prefix := netip.MustParsePrefix("10.210.5.0/24")
	return &pb.ListMachinesResponse{Machines: []*pb.MachineMember{{
		State: pb.MachineMember_UP,
		Machine: &pb.MachineInfo{
			Id:      "m-b",
			Name:    "peer-host",
			Network: &pb.NetworkConfig{Subnet: pb.NewIPPrefix(prefix)},
		},
	}}}, nil
}

func startMajorVersionUncloud(t *testing.T) *uncloudx.Client {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "restore-uc-")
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
	server := &majorVersionUncloudServer{}
	pb.RegisterMachineServer(grpcServer, server)
	pb.RegisterDockerServer(grpcServer, server)
	pb.RegisterClusterServer(grpcServer, server)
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

func majorVersionPreflightRuntime(t *testing.T, targetVersion string) *Runtime {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inspectJSON := `[{"Id":"cid-db","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres","POSTGRES_DB=app","POSTGRES_PASSWORD=secret"]},"Mounts":[]}]`
	dockerPath := filepath.Join(root, "docker")
	dockerScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "inspect" ]; then
  printf '%%s\n' %q
  exit 0
fi
if [ "$1" = "exec" ]; then
  shift
  if [ "$1" = "-i" ]; then shift; fi
  shift
  PATH=%q:"$PATH" exec "$@"
fi
exit 1
`, inspectJSON, binDir)
	if err := os.WriteFile(dockerPath, []byte(dockerScript), 0o755); err != nil {
		t.Fatal(err)
	}
	pgRestorePath := filepath.Join(binDir, "pg_restore")
	pgRestoreScript := `#!/bin/sh
cat >/dev/null
exit 0
`
	if err := os.WriteFile(pgRestorePath, []byte(pgRestoreScript), 0o755); err != nil {
		t.Fatal(err)
	}
	psqlPath := filepath.Join(binDir, "psql")
	psqlScript := fmt.Sprintf(`#!/bin/sh
q=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-c" ]; then q="$arg"; fi
  prev="$arg"
done
case "$q" in
  *"SHOW server_version"*) printf '%%s\n' %q ;;
  *"pg_database WHERE datname"*) printf '1\n' ;;
  *"pg_database_size"*) printf '0\n' ;;
  *) cat ;;
esac
`, targetVersion)
	if err := os.WriteFile(psqlPath, []byte(psqlScript), 0o755); err != nil {
		t.Fatal(err)
	}
	resticClient := resticx.New(resticx.Repo{Binary: filepath.Join(root, "restic")})
	resticClient.RunFunc = func(_ context.Context, args []string, stdin io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		if strings.Contains(strings.Join(args, " "), "stats --json") {
			_, _ = io.WriteString(stdout, `{"total_size":123}`+"\n")
		}
		return 0, nil
	}
	return &Runtime{
		Config:        &config.Config{Project: config.ProjectConfig{Name: "p"}},
		EnvName:       "e",
		SourceProject: "p",
		SourceEnv:     "e",
		UC:            startMajorVersionUncloud(t),
		Docker:        &dockerx.Client{Binary: dockerPath},
		Restic:        resticClient,
	}
}

func majorVersionPostgresFixture() (config.DriverConfig, s3store.ComponentRecord) {
	driver := config.DriverConfig{Type: "postgres", Host: "host-a", Service: "db", Database: "app", Image: "postgres:16"}
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream, SnapshotID: "00000001",
		Database: "app", DBVersion: "16.4", GlobalsPolicy: "iac",
		Manifest: &s3store.VerificationManifest{
			Version: 2, Empty: true, StreamSHA256: strings.Repeat("a", 64),
		},
	}
	return driver, source
}

// Spec: DRV-015, DRV-016, RST-001
func TestPeerPreflightOutcomeForwardsAllowMajorVersionUpgrade(t *testing.T) {
	ctx := context.Background()
	driver, source := majorVersionPostgresFixture()
	rt := majorVersionPreflightRuntime(t, "15.2")
	request := PeerComponentRequest{Component: "db", Profile: config.ProfileRestore}
	if _, err := peerPreflightOutcome(ctx, rt, request, driver, source); err == nil || !strings.Contains(err.Error(), "version incompatibility") {
		t.Fatalf("strict peer preflight accepted major version mismatch: %v", err)
	}
	request.AllowMajorVersionUpgrade = true
	outcome, err := peerPreflightOutcome(ctx, rt, request, driver, source)
	if err != nil {
		t.Fatalf("peer preflight with allow-major-version-upgrade failed: %v", err)
	}
	if outcome.DBVersion != "15.2" {
		t.Fatalf("peer preflight DBVersion = %q", outcome.DBVersion)
	}
	unparseableRuntime := majorVersionPreflightRuntime(t, "not-a-version")
	if _, err := peerPreflightOutcome(ctx, unparseableRuntime, request, driver, source); err == nil || !strings.Contains(err.Error(), "cannot determine major version") {
		t.Fatalf("peer preflight accepted unparseable version with override: %v", err)
	}
}

func majorVersionLeaseStore(t *testing.T) *s3store.Store {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
		writer.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// Spec: CLI-007, CLI-008, DRV-015, DRV-016
func TestPeerRequestJSONAndPreflightForwardingCarryAllowMajorVersionUpgrade(t *testing.T) {
	request := PeerComponentRequest{
		RunID: "run-1", Component: "db", ReadOnly: true, AllowMajorVersionUpgrade: true,
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"allow_major_version_upgrade":true`) {
		t.Fatalf("peer component request JSON missing allow flag: %s", encoded)
	}
	var decoded PeerComponentRequest
	if err := json.Unmarshal(encoded, &decoded); err != nil || !decoded.AllowMajorVersionUpgrade {
		t.Fatalf("peer component request JSON round-trip = %+v, %v", decoded, err)
	}
	cleanup := PeerSafetyCleanupRequest{Component: "db", AllowMajorVersionUpgrade: true}
	encodedCleanup, err := json.Marshal(cleanup)
	if err != nil || !strings.Contains(string(encodedCleanup), `"allow_major_version_upgrade":true`) {
		t.Fatalf("peer cleanup request JSON = %s, %v", encodedCleanup, err)
	}

	sshPath := filepath.Join(t.TempDir(), "ssh")
	var captured []byte
	sshRunner := &sshx.Runner{SSHBinary: sshPath, RunFunc: func(_ context.Context, _ sshx.Target, _ string, stdin []byte, _, _ io.Writer) (sshx.Result, error) {
		captured = append([]byte(nil), stdin...)
		return sshx.Result{RawStdout: `{"protocol_version":1,"ok":true,"outcome":{"component":"db"}}`}, nil
	}}
	driver, source := majorVersionPostgresFixture()
	driver.Host = "peer-host"
	rt := &Runtime{
		Config:       &config.Config{Project: config.ProjectConfig{Name: "p"}},
		EnvName:      "e",
		Store:        majorVersionLeaseStore(t),
		LocalMachine: &uncloudx.MachineInfo{Name: "host-a"},
		UC:           startMajorVersionUncloud(t),
		SSH:          sshRunner,
	}
	if _, err := preflightOne(context.Background(), rt, "db", driver, source, config.ProfileRestore, false, true, "run-1"); err != nil {
		t.Fatalf("peer preflightOne failed: %v", err)
	}
	if !strings.Contains(string(captured), `"allow_major_version_upgrade":true`) || !strings.Contains(string(captured), `"protocol_version":1`) {
		t.Fatalf("preflightOne peer payload missing allow flag or protocol_version: %s", captured)
	}
	if _, err := preflightOne(context.Background(), rt, "db", driver, source, config.ProfileRestore, false, false, "run-1"); err != nil {
		t.Fatalf("strict peer preflightOne failed: %v", err)
	}
	if strings.Contains(string(captured), "allow_major_version_upgrade") {
		t.Fatalf("strict preflightOne peer payload unexpectedly carries allow flag: %s", captured)
	}
}

// Spec: CLI-007, CLI-008
func TestRestorePlanExposesAllowMajorVersionUpgrade(t *testing.T) {
	t.Parallel()
	plan := BuildRestorePlan("run-1", RestoreOptions{Profile: "restore", AllowMajorVersionUpgrade: true}, nil, nil, nil, nil)
	encoded, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"allow_major_version_upgrade":true`) {
		t.Fatalf("restore plan JSON missing allow flag: %s", encoded)
	}
	strict, err := json.Marshal(BuildRestorePlan("run-1", RestoreOptions{Profile: "restore"}, nil, nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(strict), "allow_major_version_upgrade") {
		t.Fatalf("strict restore plan JSON unexpectedly carries allow flag: %s", strict)
	}
}
