package backup_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"github.com/psviderski/uncloud/api/pb"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

func twoPeerBackupRuntime(t *testing.T, store *s3store.Store, hook sshx.TestRunFunc) *Runtime {
	t.Helper()
	socket := StartFakeCleanupUncloud(t, "coord", "coord", "peer-a", "peer-b")
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socket)
	uc, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { uc.Close() })
	sshPath := filepath.Join(t.TempDir(), "ssh")
	return &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {}, "peer-a": {}, "peer-b": {}},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Store:        store,
		UC:           uc,
		SSH:          &sshx.Runner{SSHBinary: sshPath, RunFunc: hook},
	}
}

func peerBackupStdout(t *testing.T, response backup.PeerBackupResponse) string {
	t.Helper()
	response.ProtocolVersion = buildinfo.ProtocolVersion
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestPeerBackupRejectsResponseProtocolVersionMismatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stdout string
		want   string
	}{
		{name: "mismatch", stdout: `{"protocol_version":2,"components":[]}`, want: "coordinator protocol version 1"},
		{name: "missing", stdout: `{"components":[]}`, want: "peer protocol version missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := twoPeerBackupRuntime(t, ReviewCleanupStore(t), func(context.Context, sshx.Target, string, []byte, io.Writer, io.Writer) (sshx.Result, error) {
				return sshx.Result{RawStdout: tc.stdout}, nil
			})
			lease, err := s3store.AcquireLease(context.Background(), rt.Store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			_, err = backup.DumpAllComponents(context.Background(), rt, lease, "run-1")
			if !errors.Is(err, buildinfo.ErrProtocolVersion) {
				t.Fatalf("DumpAllComponents error = %v, want protocol version error", err)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "peer protocol version") || !strings.Contains(err.Error(), "fudgectl sync") {
				t.Fatalf("DumpAllComponents error = %v, want %q with versions and remediation", err, tc.want)
			}
		})
	}
}

func waitForPeersOrContext(both <-chan struct{}, ctx context.Context) error {
	select {
	case <-both:
		return nil
	default:
	}
	select {
	case <-both:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Spec: BKP-006, STO-011
func TestDumpAllComponentsRunsPeersConcurrently(t *testing.T) {
	var mu sync.Mutex
	arrived := 0
	both := make(chan struct{})
	responses := map[string]string{
		"peer-a": peerBackupStdout(t, backup.PeerBackupResponse{Components: []s3store.ComponentRecord{{Name: "z-db", Host: "peer-a", Type: "postgres", SnapshotID: "aaaaaa01"}}}),
		"peer-b": peerBackupStdout(t, backup.PeerBackupResponse{Components: []s3store.ComponentRecord{{Name: "a-db", Host: "peer-b", Type: "postgres", SnapshotID: "aaaaaa02"}}}),
	}
	rt := twoPeerBackupRuntime(t, ReviewCleanupStore(t), func(ctx context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		peer := "peer-a"
		if strings.Contains(command, "peer-b") {
			peer = "peer-b"
		}
		mu.Lock()
		arrived++
		if arrived == 2 {
			close(both)
		}
		mu.Unlock()
		if err := waitForPeersOrContext(both, ctx); err != nil {
			return sshx.Result{}, err
		}
		return sshx.Result{RawStdout: responses[peer]}, nil
	})
	lease, err := s3store.AcquireLease(context.Background(), rt.Store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	type outcome struct {
		records []s3store.ComponentRecord
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		records, dumpErr := backup.DumpAllComponents(ctx, rt, lease, "run-1")
		done <- outcome{records: records, err: dumpErr}
	}()
	var result outcome
	select {
	case <-both:
		result = <-done
	case <-time.After(2 * time.Second):
		cancel()
		result = <-done
		t.Fatal("peer dumps did not run concurrently")
	}
	if result.err != nil {
		t.Fatalf("DumpAllComponents error = %v", result.err)
	}
	if len(result.records) != 2 || result.records[0].Name != "a-db" || result.records[1].Name != "z-db" {
		t.Fatalf("records = %+v", result.records)
	}
}

// Spec: BKP-006, STO-011
func TestDumpAllComponentsCancelsSiblingOnPeerError(t *testing.T) {
	peerBStarted := make(chan struct{})
	peerBCanceled := make(chan error, 1)
	rt := twoPeerBackupRuntime(t, ReviewCleanupStore(t), func(ctx context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		if strings.Contains(command, "peer-b") {
			close(peerBStarted)
			<-ctx.Done()
			peerBCanceled <- ctx.Err()
			return sshx.Result{}, ctx.Err()
		}
		<-peerBStarted
		return sshx.Result{RawStdout: peerBackupStdout(t, backup.PeerBackupResponse{Error: "peer-a failed"})}, nil
	})
	lease, err := s3store.AcquireLease(context.Background(), rt.Store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := time.Now()
	_, err = backup.DumpAllComponents(ctx, rt, lease, "run-1")
	if err == nil || !strings.Contains(err.Error(), "peer-a failed") {
		t.Fatalf("DumpAllComponents error = %v", err)
	}
	if strings.Contains(err.Error(), "context canceled") || strings.Contains(err.Error(), "peer-b") {
		t.Fatalf("sibling cancellation leaked into dump error: %v", err)
	}
	select {
	case cancelErr := <-peerBCanceled:
		if !errors.Is(cancelErr, context.Canceled) {
			t.Fatalf("sibling context error = %v, want context.Canceled", cancelErr)
		}
	case <-time.After(time.Second):
		t.Fatal("sibling peer dump context was not canceled")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("sibling cancellation took %s", elapsed)
	}
}

// Spec: BKP-006, STO-011
func TestDumpAllComponentsPreservesPartialRecordsWhenPeerFails(t *testing.T) {
	var mu sync.Mutex
	arrived := 0
	both := make(chan struct{})
	responses := map[string]string{
		"peer-a": peerBackupStdout(t, backup.PeerBackupResponse{
			Components: []s3store.ComponentRecord{{Name: "failed-db", Host: "peer-a", Type: "postgres", SnapshotID: "aaaaaa01"}},
			Error:      "peer failed",
		}),
		"peer-b": peerBackupStdout(t, backup.PeerBackupResponse{
			Components: []s3store.ComponentRecord{{Name: "ok-db", Host: "peer-b", Type: "postgres", SnapshotID: "aaaaaa02"}},
		}),
	}
	rt := twoPeerBackupRuntime(t, ReviewCleanupStore(t), func(ctx context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		peer := "peer-a"
		if strings.Contains(command, "peer-b") {
			peer = "peer-b"
		}
		mu.Lock()
		arrived++
		if arrived == 2 {
			close(both)
		}
		mu.Unlock()
		if err := waitForPeersOrContext(both, ctx); err != nil {
			return sshx.Result{}, err
		}
		return sshx.Result{RawStdout: responses[peer]}, nil
	})
	lease, err := s3store.AcquireLease(context.Background(), rt.Store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	records, err := backup.DumpAllComponents(ctx, rt, lease, "run-1")
	if err == nil || !strings.Contains(err.Error(), "peer failed") {
		t.Fatalf("DumpAllComponents error = %v", err)
	}
	if len(records) != 2 || records[0].Name != "failed-db" || records[1].Name != "ok-db" {
		t.Fatalf("partial records = %+v", records)
	}
}

func appendOrderLine(path, line string) error {
	handle, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := handle.WriteString(line + "\n"); err != nil {
		_ = handle.Close()
		return err
	}
	return handle.Close()
}

// Spec: BKP-006, STO-011
func TestDumpAllComponentsForgetsFailedSnapshotsAfterHostsStop(t *testing.T) {
	orderPath := filepath.Join(t.TempDir(), "order.log")
	var mu sync.Mutex
	arrived := 0
	both := make(chan struct{})
	failedResponse := peerBackupStdout(t, backup.PeerBackupResponse{
		FailedSnapshots: []string{"aaaaaa01", "aaaaaa01"},
		Error:           "peer failed",
	})
	resticClient := HookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, _, _ io.Writer) (int, error) {
		if !HasResticArg(args, "forget") {
			return 0, nil
		}
		if err := appendOrderLine(orderPath, "forget:"+strings.Join(args, " ")); err != nil {
			return 1, err
		}
		return 0, nil
	})
	rt := twoPeerBackupRuntime(t, ReviewCleanupStore(t), func(ctx context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		peer := "peer-a"
		if strings.Contains(command, "peer-b") {
			peer = "peer-b"
		}
		mu.Lock()
		arrived++
		if arrived == 2 {
			close(both)
		}
		mu.Unlock()
		if err := waitForPeersOrContext(both, ctx); err != nil {
			return sshx.Result{}, err
		}
		if peer == "peer-a" {
			return sshx.Result{RawStdout: failedResponse}, nil
		}
		time.Sleep(50 * time.Millisecond)
		if err := appendOrderLine(orderPath, "peer-b-stopped"); err != nil {
			return sshx.Result{}, err
		}
		return sshx.Result{RawStdout: peerBackupStdout(t, backup.PeerBackupResponse{})}, nil
	})
	rt.Restic = resticClient
	lease, err := s3store.AcquireLease(context.Background(), rt.Store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, err = backup.DumpAllComponents(context.Background(), rt, lease, "run-1")
	if err == nil || !strings.Contains(err.Error(), "peer failed") {
		t.Fatalf("DumpAllComponents error = %v", err)
	}
	data, readErr := os.ReadFile(orderPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 || lines[0] != "peer-b-stopped" || !strings.HasPrefix(lines[1], "forget:") || !strings.Contains(lines[1], "aaaaaa01") {
		t.Fatalf("cleanup order = %q", lines)
	}
}

// Spec: BKP-006, STO-011
func TestDumpAllComponentsJoinsFailedSnapshotCleanupError(t *testing.T) {
	failedResponse := peerBackupStdout(t, backup.PeerBackupResponse{
		FailedSnapshots: []string{"bbbbb001"},
		Error:           "peer failed",
	})
	okResponse := peerBackupStdout(t, backup.PeerBackupResponse{})
	resticClient := HookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, _, stderr io.Writer) (int, error) {
		if HasResticArg(args, "forget") {
			_, _ = io.WriteString(stderr, "forget boom\n")
			return 1, nil
		}
		return 0, nil
	})
	rt := twoPeerBackupRuntime(t, ReviewCleanupStore(t), func(_ context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		if strings.Contains(command, "peer-a") {
			return sshx.Result{RawStdout: failedResponse}, nil
		}
		return sshx.Result{RawStdout: okResponse}, nil
	})
	rt.Restic = resticClient
	lease, err := s3store.AcquireLease(context.Background(), rt.Store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, err = backup.DumpAllComponents(context.Background(), rt, lease, "run-1")
	if err == nil || !strings.Contains(err.Error(), "peer failed") || !strings.Contains(err.Error(), "forget boom") {
		t.Fatalf("DumpAllComponents error = %v", err)
	}
}

// Spec: BKP-006, STO-011
func TestDumpAllComponentsRetriesLockedFailedSnapshotForget(t *testing.T) {
	failedResponse := peerBackupStdout(t, backup.PeerBackupResponse{
		FailedSnapshots: []string{"bbbbb002"},
		Error:           "peer failed",
	})
	okResponse := peerBackupStdout(t, backup.PeerBackupResponse{})
	var mu sync.Mutex
	forgetCalls := 0
	resticClient := HookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, _, stderr io.Writer) (int, error) {
		if !HasResticArg(args, "forget") {
			return 0, nil
		}
		mu.Lock()
		forgetCalls++
		call := forgetCalls
		mu.Unlock()
		if call == 1 {
			_, _ = io.WriteString(stderr, "repository is already locked\n")
			return 1, nil
		}
		return 0, nil
	})
	rt := twoPeerBackupRuntime(t, ReviewCleanupStore(t), func(_ context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		if strings.Contains(command, "peer-a") {
			return sshx.Result{RawStdout: failedResponse}, nil
		}
		return sshx.Result{RawStdout: okResponse}, nil
	})
	rt.Restic = resticClient
	lease, err := s3store.AcquireLease(context.Background(), rt.Store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, err = backup.DumpAllComponents(context.Background(), rt, lease, "run-1")
	if err == nil || !strings.Contains(err.Error(), "peer failed") || strings.Contains(err.Error(), "already locked") {
		t.Fatalf("DumpAllComponents error = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if forgetCalls != 2 {
		t.Fatalf("forget calls = %d, want 2", forgetCalls)
	}
}

type fakeBackupPeerMachine struct {
	pb.UnimplementedMachineServer
	name string
}

func (s *fakeBackupPeerMachine) Inspect(context.Context, *emptypb.Empty) (*pb.MachineInfo, error) {
	return &pb.MachineInfo{Id: "m-" + s.name, Name: s.name}, nil
}

type fakeBackupPeerDocker struct {
	pb.UnimplementedDockerServer
	machineID   string
	machineName string
	containers  []*pb.ServiceContainer
}

func (s *fakeBackupPeerDocker) ListServiceContainers(context.Context, *pb.ListServiceContainersRequest) (*pb.ListServiceContainersResponse, error) {
	return &pb.ListServiceContainersResponse{Messages: []*pb.MachineServiceContainers{{
		Metadata:   &pb.Metadata{MachineId: s.machineID, MachineName: s.machineName},
		Containers: s.containers,
	}}}, nil
}

func startFakeBackupPeerUncloud(t *testing.T, machine, service string) string {
	t.Helper()
	containerJSON, err := json.Marshal(map[string]any{
		"Id": "ctr-" + service, "Name": "/" + service + "-1",
		"Config": map[string]any{
			"Image": "app:1",
			"Labels": map[string]string{
				"uncloud.service.id":   "svc-" + service,
				"uncloud.service.name": service,
			},
		},
		"State": map[string]any{"Running": true, "Status": "running"},
	})
	if err != nil {
		t.Fatal(err)
	}
	serviceSpec, err := json.Marshal(map[string]any{"Name": service, "Mode": "replicated"})
	if err != nil {
		t.Fatal(err)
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
	server := grpc.NewServer()
	pb.RegisterMachineServer(server, &fakeBackupPeerMachine{name: machine})
	pb.RegisterDockerServer(server, &fakeBackupPeerDocker{
		machineID: "m-" + machine, machineName: machine,
		containers: []*pb.ServiceContainer{{Container: containerJSON, ServiceSpec: serviceSpec}},
	})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = os.RemoveAll(dir)
	})
	return socketPath
}

// Spec: BKP-006, STO-011
func TestRunBackupPeerReportsFailedSnapshotsOnDumpFailure(t *testing.T) {
	target := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(target, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FUDGE_UNCLOUD_SOCKET", startFakeBackupPeerUncloud(t, "coord", "app"))
	uc, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { uc.Close() })
	resticLog := filepath.Join(t.TempDir(), "restic.log")
	resticClient := HookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		if err := appendOrderLine(resticLog, strings.Join(args, " ")); err != nil {
			return 1, err
		}
		if HasResticArg(args, "backup") {
			if err := os.WriteFile(target, []byte("changed"), 0o600); err != nil {
				return 1, err
			}
			_, err := io.WriteString(stdout, `{"message_type":"summary","snapshot_id":"cccccc01"}`+"\n")
			return 0, err
		}
		return 0, nil
	})
	store := ReviewCleanupStore(t)
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {}},
			Drivers: map[string]config.DriverConfig{
				"cfg": {Type: "path", Host: "coord", Service: "app", Path: target},
			},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Store:        store,
		UC:           uc,
		Restic:       resticClient,
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	peerLease, err := core.PeerLeaseSnapshot(context.Background(), rt, lease)
	if err != nil {
		t.Fatal(err)
	}
	response, err := backup.RunBackupPeer(context.Background(), rt, "run-1", "coord", peerLease)
	if err == nil || !strings.Contains(err.Error(), "source tree changed") {
		t.Fatalf("RunBackupPeer error = %v", err)
	}
	if response == nil || len(response.FailedSnapshots) != 1 || response.FailedSnapshots[0] != "cccccc01" {
		t.Fatalf("RunBackupPeer response = %+v", response)
	}
	logData, readErr := os.ReadFile(resticLog)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if strings.Contains(string(logData), "forget") {
		t.Fatalf("RunBackupPeer forgot snapshot immediately: %s", logData)
	}
}

// Spec: SAF-008
func TestQuiesceStartBackupUsesPriorRunningContainers(t *testing.T) {
	t.Parallel()
	var gotServices []string
	var gotPrior map[string][]string
	rt := &Runtime{
		Config: &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"web", "files"}}},
		QuiesceStartRequiredWithPrior: func(_ context.Context, services []string, prior map[string][]string, _ time.Duration) error {
			gotServices = append([]string{}, services...)
			gotPrior = s3store.ClonePriorRunningContainers(prior)
			return nil
		},
	}
	state := &s3store.QuiesceState{
		Services:               []string{"web", "files"},
		PriorRunningRecorded:   true,
		PriorRunningServices:   []string{"web"},
		PriorRunningContainers: map[string][]string{"web": {"web-a"}},
	}
	if err := backup.QuiesceStartBackup(context.Background(), rt, state); err != nil {
		t.Fatalf("QuiesceStartBackup: %v", err)
	}
	if len(gotServices) != 1 || gotServices[0] != "web" {
		t.Fatalf("started services = %v, want [web]", gotServices)
	}
	if len(gotPrior["web"]) != 1 || gotPrior["web"][0] != "web-a" {
		t.Fatalf("prior containers = %v, want web-a", gotPrior)
	}
	legacy := &s3store.QuiesceState{
		Services:             []string{"web", "files"},
		PriorRunningRecorded: true,
		PriorRunningServices: []string{"web"},
	}
	gotPrior = nil
	if err := backup.QuiesceStartBackup(context.Background(), rt, legacy); err != nil {
		t.Fatalf("QuiesceStartBackup legacy: %v", err)
	}
	if gotPrior != nil {
		t.Fatalf("legacy prior containers = %v, want nil fallback", gotPrior)
	}
}
