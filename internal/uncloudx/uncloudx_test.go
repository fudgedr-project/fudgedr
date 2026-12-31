package uncloudx

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psviderski/uncloud/api/pb"
	"github.com/psviderski/uncloud/pkg/api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

func testServiceContainer(t *testing.T, serviceID, serviceName, containerID, containerName string, running, hook bool) api.ServiceContainer {
	t.Helper()
	labels := map[string]string{
		api.LabelManaged:     "",
		api.LabelServiceID:   serviceID,
		api.LabelServiceName: serviceName,
		api.LabelServiceMode: "replicated",
	}
	if hook {
		labels[api.LabelHook] = api.LabelHookPreDeploy
	}
	status := "exited"
	if running {
		status = "running"
	}
	inspect := map[string]any{
		"Id":   containerID,
		"Name": "/" + containerName,
		"Config": map[string]any{
			"Image":  "busybox",
			"Labels": labels,
		},
		"State": map[string]any{
			"Running": running,
			"Status":  status,
		},
		"Mounts": []any{},
	}
	raw, err := json.Marshal(inspect)
	if err != nil {
		t.Fatal(err)
	}
	var parsed api.ServiceContainer
	if err := json.Unmarshal(raw, &parsed.Container); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"Mode":"replicated"}`), &parsed.ServiceSpec); err != nil {
		t.Fatal(err)
	}
	return parsed
}

// Spec: DRV-006
func TestHookContainersExcludedFromRoutingAndResolution(t *testing.T) {
	t.Parallel()
	mainContainer := testServiceContainer(t, "svc-web", "web", "web-main", "web-main", true, false)
	hookContainer := testServiceContainer(t, "svc-web", "web", "web-hook", "web-hook", false, true)
	// Route by ctr.IsHook(), not by which input slice the server populated.
	byID := map[string]*ServiceInfo{}
	metadata := &pb.Metadata{MachineId: "m-a", MachineName: "host-a"}
	if err := appendMachineServices(byID, metadata, []api.ServiceContainer{mainContainer, hookContainer}, nil); err != nil {
		t.Fatalf("appendMachineServices: %v", err)
	}
	service := byID["svc-web"]
	if service == nil {
		t.Fatal("service not built")
	}
	if len(service.Containers) != 1 || service.Containers[0].ID != "web-main" || service.Containers[0].IsHook {
		t.Fatalf("Containers = %+v, want only main", service.Containers)
	}
	if len(service.HookContainers) != 1 || service.HookContainers[0].ID != "web-hook" || !service.HookContainers[0].IsHook {
		t.Fatalf("HookContainers = %+v, want only hook", service.HookContainers)
	}
	services := []ServiceInfo{*service}
	for _, resolve := range []func([]ServiceInfo, string, string, string) (ContainerInfo, error){
		ResolveContainer, ResolveContainerAnyState,
	} {
		container, err := resolve(services, "web", "host-a", "")
		if err != nil || container.ID != "web-main" {
			t.Fatalf("resolve = %+v err=%v, want main", container, err)
		}
	}
	if running, found := ServiceIsRunning(services, "web"); !found || !running {
		t.Fatalf("ServiceIsRunning = %v, %v, want true", running, found)
	}

	// A running hook must not make a stopped service look running or become a resolution candidate.
	stoppedMain := testServiceContainer(t, "svc-web", "web", "web-main", "web-main", false, false)
	runningHook := testServiceContainer(t, "svc-web", "web", "web-hook", "web-hook", true, true)
	byID = map[string]*ServiceInfo{}
	if err := appendMachineServices(byID, metadata, nil, []api.ServiceContainer{stoppedMain, runningHook}); err != nil {
		t.Fatalf("appendMachineServices: %v", err)
	}
	services = []ServiceInfo{*byID["svc-web"]}
	if running, found := ServiceIsRunning(services, "web"); !found || running {
		t.Fatalf("ServiceIsRunning with hook only = %v, %v, want false", running, found)
	}
	container, err := ResolveContainerAnyState(services, "web", "host-a", "")
	if err != nil || container.ID != "web-main" {
		t.Fatalf("ResolveContainerAnyState = %+v err=%v, want main", container, err)
	}
}

type fakeDockerContainer struct {
	serviceID       string
	serviceName     string
	id              string
	name            string
	machineID       string
	machineName     string
	running         bool
	paused          bool
	restarting      bool
	status          string
	hook            bool
	stopAfterPolls  int
	stopPolls       int
	stopping        bool
	startAfterPolls int
	startPolls      int
	starting        bool
}

type fakeDockerServer struct {
	pb.UnimplementedDockerServer
	mu            sync.Mutex
	containers    []*fakeDockerContainer
	extraMessages []*pb.MachineServiceContainers
	startErrors   map[string]error
	stopCalls     []string
	startCalls    []string
	stopDelay     time.Duration
}

func (c *fakeDockerContainer) advancePendingTransitions() {
	if c.stopping {
		c.stopPolls++
		if c.stopPolls >= c.stopAfterPolls {
			c.running = false
			c.paused = false
			c.restarting = false
			c.status = "exited"
			c.stopping = false
		}
	}
	if c.starting {
		c.startPolls++
		if c.startPolls >= c.startAfterPolls {
			c.running = true
			c.paused = false
			c.restarting = false
			c.status = "running"
			c.starting = false
		}
	}
}

func (c *fakeDockerContainer) effectiveStatus() string {
	if c.status != "" {
		return c.status
	}
	if c.paused {
		return "paused"
	}
	if c.restarting {
		return "restarting"
	}
	if c.running {
		return "running"
	}
	return "exited"
}

func (c *fakeDockerContainer) encode() (*pb.ServiceContainer, error) {
	labels := map[string]string{
		api.LabelManaged:     "",
		api.LabelServiceID:   c.serviceID,
		api.LabelServiceName: c.serviceName,
		api.LabelServiceMode: "replicated",
	}
	if c.hook {
		labels[api.LabelHook] = api.LabelHookPreDeploy
	}
	inspect := map[string]any{
		"Id":   c.id,
		"Name": "/" + c.name,
		"Config": map[string]any{
			"Image":  "busybox",
			"Labels": labels,
		},
		"State": map[string]any{
			"Running":    c.running,
			"Paused":     c.paused,
			"Restarting": c.restarting,
			"Status":     c.effectiveStatus(),
		},
		"Mounts": []any{},
	}
	raw, err := json.Marshal(inspect)
	if err != nil {
		return nil, err
	}
	return &pb.ServiceContainer{Container: raw, ServiceSpec: []byte(`{"Mode":"replicated"}`)}, nil
}

func (f *fakeDockerServer) ListServiceContainers(context.Context, *pb.ListServiceContainersRequest) (*pb.ListServiceContainersResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	mainContainers := []*pb.ServiceContainer{}
	hookContainers := []*pb.ServiceContainer{}
	for _, container := range f.containers {
		container.advancePendingTransitions()
		encoded, err := container.encode()
		if err != nil {
			return nil, err
		}
		if container.hook {
			hookContainers = append(hookContainers, encoded)
		} else {
			mainContainers = append(mainContainers, encoded)
		}
	}
	messages := []*pb.MachineServiceContainers{{
		Metadata:       &pb.Metadata{MachineId: "m-a", MachineName: "host-a"},
		Containers:     mainContainers,
		HookContainers: hookContainers,
	}}
	messages = append(messages, f.extraMessages...)
	return &pb.ListServiceContainersResponse{Messages: messages}, nil
}

func (f *fakeDockerServer) StopContainer(_ context.Context, request *pb.StopContainerRequest) (*emptypb.Empty, error) {
	f.mu.Lock()
	delay := f.stopDelay
	f.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls = append(f.stopCalls, request.Id)
	for _, container := range f.containers {
		if container.id == request.Id {
			if container.stopAfterPolls > 0 && container.stopPolls < container.stopAfterPolls {
				container.stopping = true
				continue
			}
			container.running = false
			container.paused = false
			container.restarting = false
			container.status = "exited"
		}
	}
	return &emptypb.Empty{}, nil
}

func (f *fakeDockerServer) StartContainer(_ context.Context, request *pb.StartContainerRequest) (*emptypb.Empty, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startCalls = append(f.startCalls, request.Id)
	if err := f.startErrors[request.Id]; err != nil {
		return nil, err
	}
	for _, container := range f.containers {
		if container.id == request.Id {
			if container.startAfterPolls > 0 && container.startPolls < container.startAfterPolls {
				container.starting = true
				continue
			}
			container.running = true
			container.paused = false
			container.restarting = false
			container.status = "running"
		}
	}
	return &emptypb.Empty{}, nil
}

type fakeClusterServer struct {
	pb.UnimplementedClusterServer
	machines []*pb.MachineMember
}

func (f *fakeClusterServer) ListMachines(context.Context, *emptypb.Empty) (*pb.ListMachinesResponse, error) {
	return &pb.ListMachinesResponse{Machines: f.machines}, nil
}

func startFakeDockerServer(t *testing.T, server *fakeDockerServer) string {
	return startFakeUncloudServer(t, server, nil)
}

func startFakeUncloudServer(t *testing.T, dockerServer *fakeDockerServer, clusterServer *fakeClusterServer) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "uc-")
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
	if dockerServer != nil {
		pb.RegisterDockerServer(grpcServer, dockerServer)
	}
	if clusterServer != nil {
		pb.RegisterClusterServer(grpcServer, clusterServer)
	}
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(func() {
		grpcServer.Stop()
		_ = os.RemoveAll(dir)
	})
	return socketPath
}

func TestQuiesceIgnoresHookContainers(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: true},
			{serviceID: "svc-web", serviceName: "web", id: "web-hook", name: "web-hook", machineID: "m-a", machineName: "host-a", running: false, hook: true},
		},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	ctx := context.Background()
	uncloudClient, err := New(ctx)
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })

	if err := uncloudClient.QuiesceStop(ctx, []string{"web"}, true, 5*time.Second); err != nil {
		t.Fatalf("QuiesceStop: %v", err)
	}
	server.mu.Lock()
	if len(server.stopCalls) != 1 || server.stopCalls[0] != "web-main" {
		server.mu.Unlock()
		t.Fatalf("stop calls = %v, want only web-main", server.stopCalls)
	}
	if server.containers[1].running {
		server.mu.Unlock()
		t.Fatal("hook container was stopped or started during quiesce stop")
	}
	server.mu.Unlock()

	if err := uncloudClient.QuiesceStart(ctx, []string{"web"}, 5*time.Second); err != nil {
		t.Fatalf("QuiesceStart: %v", err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 1 || server.startCalls[0] != "web-main" {
		t.Fatalf("start calls = %v, want only web-main", server.startCalls)
	}
	if server.containers[1].running {
		t.Fatal("hook container was started by quiesce start")
	}
	if !server.containers[0].running {
		t.Fatal("main container was not restarted")
	}
}

func TestQuiesceStartPartialStartsHealthyMachineWithUnreachablePeer(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: false},
		},
		extraMessages: []*pb.MachineServiceContainers{{
			Metadata: &pb.Metadata{
				MachineId:   "m-b",
				MachineName: "host-b",
				Status:      status.New(codes.Unavailable, "peer unreachable").Proto(),
			},
		}},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	uncloudClient, err := New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })
	err = uncloudClient.QuiesceStartRequired(context.Background(), []string{"web"}, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "host-b") {
		t.Fatalf("QuiesceStartRequired with unreachable peer error = %v", err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 1 || server.startCalls[0] != "web-main" {
		t.Fatalf("start calls = %v, want healthy web-main started", server.startCalls)
	}
	if !server.containers[0].running {
		t.Fatal("healthy machine container was not started despite unreachable peer")
	}
}

func TestQuiesceStartContinuesAcrossContainerStartFailure(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-a", name: "web-a", machineID: "m-a", machineName: "host-a", running: false},
			{serviceID: "svc-web", serviceName: "web", id: "web-b", name: "web-b", machineID: "m-a", machineName: "host-a", running: false},
		},
		startErrors: map[string]error{"web-a": status.Error(codes.InvalidArgument, "start failed")},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	uncloudClient, err := New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })
	services, err := uncloudClient.ListServices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	service, ok := FindService(services, "web")
	if !ok {
		t.Fatal("web service not found")
	}
	err = uncloudClient.startServiceContainers(context.Background(), "web", service)
	if err == nil || !strings.Contains(err.Error(), "web-a") {
		t.Fatalf("startServiceContainers error = %v", err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 2 {
		t.Fatalf("start calls = %v, want both containers attempted", server.startCalls)
	}
	if !server.containers[1].running {
		t.Fatal("second container was not started after first failed")
	}
}

func TestQuiesceStartContinuesAfterRestartingService(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-api", serviceName: "api", id: "api-main", name: "api-main", machineID: "m-a", machineName: "host-a", running: false, restarting: true, status: "restarting"},
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: false},
		},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	uncloudClient, err := New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })
	err = uncloudClient.QuiesceStartRequired(context.Background(), []string{"api", "web"}, 5*time.Second)
	if !errors.Is(err, ErrContainerRestarting) {
		t.Fatalf("QuiesceStartRequired error = %v, want ErrContainerRestarting", err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 1 || server.startCalls[0] != "web-main" {
		t.Fatalf("start calls = %v, want web-main started after api restarting", server.startCalls)
	}
	if !server.containers[1].running {
		t.Fatal("service after restarting service was not started")
	}
}

func TestQuiesceStopAndStartZeroTimeoutUseDefault(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: true},
		},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	uncloudClient, err := New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })
	if err := uncloudClient.QuiesceStop(context.Background(), []string{"web"}, true, 0); err != nil {
		t.Fatalf("QuiesceStop timeout=0: %v", err)
	}
	if err := uncloudClient.QuiesceStartRequired(context.Background(), []string{"web"}, 0); err != nil {
		t.Fatalf("QuiesceStartRequired timeout=0: %v", err)
	}
}

// Spec: SAF-007
func TestQuiesceStopStopsPausedAndRestartingContainers(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-paused", name: "web-paused", machineID: "m-a", machineName: "host-a", running: true, paused: true, status: "paused"},
			{serviceID: "svc-web", serviceName: "web", id: "web-restarting", name: "web-restarting", machineID: "m-a", machineName: "host-a", running: false, restarting: true, status: "restarting"},
		},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	ctx := context.Background()
	uncloudClient, err := New(ctx)
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })
	if err := uncloudClient.QuiesceStop(ctx, []string{"web"}, true, 5*time.Second); err != nil {
		t.Fatalf("QuiesceStop: %v", err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.stopCalls) != 2 {
		t.Fatalf("stop calls = %v, want both paused and restarting containers stopped", server.stopCalls)
	}
	for _, container := range server.containers {
		if container.running || container.paused || container.restarting || container.status != "exited" {
			t.Fatalf("container %s did not converge to cleanly stopped: %+v", container.id, container)
		}
	}
}

// Spec: SAF-007
func TestQuiesceStopConvergesBeyondTwoMinutes(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: true, stopAfterPolls: 300},
		},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	uncloudClient, err := New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })
	start := time.Now()
	fakeNow := start
	uncloudClient.now = func() time.Time { return fakeNow }
	uncloudClient.sleep = func(_ context.Context, delay time.Duration) error {
		fakeNow = fakeNow.Add(delay)
		return nil
	}

	if err := uncloudClient.QuiesceStop(context.Background(), []string{"web"}, true, 10*time.Minute); err != nil {
		t.Fatalf("QuiesceStop: %v", err)
	}
	elapsed := fakeNow.Sub(start)
	if elapsed < 2*time.Minute || elapsed >= 10*time.Minute {
		t.Fatalf("fake elapsed = %s, want between 2m and 10m", elapsed)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.containers[0].running || server.containers[0].status != "exited" {
		t.Fatalf("container did not converge to stopped: %+v", server.containers[0])
	}
}

// Spec: SAF-008
func TestQuiesceStartConvergesBeyondTwoMinutes(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: false, startAfterPolls: 300},
		},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	uncloudClient, err := New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })
	start := time.Now()
	fakeNow := start
	uncloudClient.now = func() time.Time { return fakeNow }
	uncloudClient.sleep = func(_ context.Context, delay time.Duration) error {
		fakeNow = fakeNow.Add(delay)
		return nil
	}

	if err := uncloudClient.QuiesceStart(context.Background(), []string{"web"}, 10*time.Minute); err != nil {
		t.Fatalf("QuiesceStart: %v", err)
	}
	elapsed := fakeNow.Sub(start)
	if elapsed < 2*time.Minute || elapsed >= 10*time.Minute {
		t.Fatalf("fake elapsed = %s, want between 2m and 10m", elapsed)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if !server.containers[0].running {
		t.Fatalf("container did not converge to running: %+v", server.containers[0])
	}
}

// Spec: SAF-007
func TestQuiesceStopHonorsTimeout(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: true, stopAfterPolls: 1000},
		},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	uncloudClient, err := New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })
	fakeNow := time.Now()
	uncloudClient.now = func() time.Time { return fakeNow }
	uncloudClient.sleep = func(_ context.Context, delay time.Duration) error {
		fakeNow = fakeNow.Add(delay)
		return nil
	}

	err = uncloudClient.QuiesceStop(context.Background(), []string{"web"}, true, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "did not converge") {
		t.Fatalf("QuiesceStop err = %v, want convergence timeout", err)
	}
}

// Spec: SAF-008
func TestQuiesceStartIsIdempotentWhenRunning(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: true},
		},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	uncloudClient, err := New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })

	if err := uncloudClient.QuiesceStart(context.Background(), []string{"web"}, 5*time.Second); err != nil {
		t.Fatalf("QuiesceStart: %v", err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 0 {
		t.Fatalf("start calls = %v, want none for already-running service", server.startCalls)
	}
}

// Spec: COORD-006, COORD-008
func TestResolvePeerIPRequiresUPAndValidSubnet(t *testing.T) {
	member := func(state pb.MachineMember_MembershipState, subnet string) *pb.MachineMember {
		prefix := netip.MustParsePrefix(subnet)
		return &pb.MachineMember{
			State: state,
			Machine: &pb.MachineInfo{
				Name:    "host-a",
				Network: &pb.NetworkConfig{Subnet: pb.NewIPPrefix(prefix)},
			},
		}
	}
	cases := []struct {
		name    string
		member  *pb.MachineMember
		want    string
		wantErr bool
	}{
		{name: "ready", member: member(pb.MachineMember_UP, "10.210.5.0/24"), want: "10.210.5.1"},
		{name: "suspect", member: member(pb.MachineMember_SUSPECT, "10.210.5.0/24"), wantErr: true},
		{name: "down", member: member(pb.MachineMember_DOWN, "10.210.5.0/24"), wantErr: true},
		{name: "unknown", member: member(pb.MachineMember_UNKNOWN, "10.210.5.0/24"), wantErr: true},
		{name: "other /24", member: member(pb.MachineMember_UP, "10.211.5.0/24"), want: "10.211.5.1"},
		{name: "private /24", member: member(pb.MachineMember_UP, "192.168.50.0/24"), want: "192.168.50.1"},
		{name: "wrong prefix length", member: member(pb.MachineMember_UP, "10.210.5.0/16"), wantErr: true},
		{name: "ipv6", member: member(pb.MachineMember_UP, "fd00::/64"), wantErr: true},
		{name: "malformed", member: &pb.MachineMember{
			State: pb.MachineMember_UP,
			Machine: &pb.MachineInfo{
				Name:    "host-a",
				Network: &pb.NetworkConfig{Subnet: pb.NewIPPrefix(netip.Prefix{})},
			},
		}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cluster := &fakeClusterServer{machines: []*pb.MachineMember{tc.member}}
			socketPath := startFakeUncloudServer(t, &fakeDockerServer{}, cluster)
			t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
			client, err := New(context.Background())
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer client.Close()
			got, err := client.ResolvePeerIP(context.Background(), "host-a")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %s", got)
				}
				return
			}
			if err != nil || got.String() != tc.want {
				t.Fatalf("ResolvePeerIP = %s, %v; want %s", got, err, tc.want)
			}
		})
	}
}

// Spec: CFG-008
func TestResolveContainerPrimarySelection(t *testing.T) {
	t.Parallel()
	services := []ServiceInfo{{
		ID: "svc-web", Name: "web",
		Containers: []ContainerInfo{
			{ID: "c1", Name: "web-1", MachineName: "host-a", Running: true},
			{ID: "c2", Name: "web-2", MachineName: "host-b", Running: true},
			{ID: "c3", Name: "web-3", MachineName: "host-b", Running: false},
		},
	}}
	if _, err := ResolveContainer(services, "web", "host-b", ""); err == nil {
		t.Fatal("replicated service without primary should fail")
	}
	got, err := ResolveContainer(services, "web", "host-b", "web-2")
	if err != nil || got.ID != "c2" {
		t.Fatalf("primary running resolve = %+v err=%v", got, err)
	}
	if _, err := ResolveContainer(services, "web", "host-a", "web-2"); err == nil {
		t.Fatal("primary on wrong host should fail")
	}
	if _, err := ResolveContainer(services, "web", "host-b", "web-3"); err == nil {
		t.Fatal("stopped primary should fail running resolve")
	}
	got, err = ResolveContainerAnyState(services, "web", "host-b", "web-3")
	if err != nil || got.ID != "c3" {
		t.Fatalf("primary any-state resolve = %+v err=%v", got, err)
	}
}

// Spec: DRV-007, SAF-007
func TestPausedAndRestartingContainersAreActiveNotStopped(t *testing.T) {
	t.Parallel()
	for _, container := range []ContainerInfo{
		{Paused: true, State: "paused"},
		{Restarting: true, State: "restarting"},
	} {
		if container.CleanlyStopped() || !container.Active() {
			t.Fatalf("container %+v treated as stopped", container)
		}
		running, found := ServiceIsRunning([]ServiceInfo{{Name: "web", Containers: []ContainerInfo{container}}}, "web")
		if !found || !running {
			t.Fatalf("ServiceIsRunning(%+v) = %v, %v, want active", container, running, found)
		}
	}
	exited := ContainerInfo{State: "exited"}
	if !exited.CleanlyStopped() || exited.Active() {
		t.Fatalf("exited container not cleanly stopped: %+v", exited)
	}
	if running, found := ServiceIsRunning([]ServiceInfo{{Name: "web", Containers: []ContainerInfo{exited}}}, "web"); !found || running {
		t.Fatalf("ServiceIsRunning(exited) = %v, %v, want stopped", running, found)
	}
}

func TestQuiesceStartPrevalidatesAllContainersBeforeStartingAny(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-stopped", name: "web-stopped", machineID: "m-a", machineName: "host-a", running: false, status: "exited"},
			{serviceID: "svc-web", serviceName: "web", id: "web-restarting", name: "web-restarting", machineID: "m-a", machineName: "host-a", running: false, restarting: true, status: "restarting"},
		},
	}
	client := newQuiesceTestClient(t, server)
	err := client.QuiesceStartRequired(context.Background(), []string{"web"}, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "restarting") {
		t.Fatalf("QuiesceStartRequired error = %v, want restarting diagnostic", err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 0 {
		t.Fatalf("start calls = %v, want none before failing fast", server.startCalls)
	}
}

// Spec: SAF-008
func TestQuiesceStartDispatchesAllServicesBeforeWaiting(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-stuck", serviceName: "stuck", id: "stuck-main", name: "stuck-main", machineID: "m-a", machineName: "host-a", running: false, startAfterPolls: 1000},
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: false},
			{serviceID: "svc-api", serviceName: "api", id: "api-main", name: "api-main", machineID: "m-a", machineName: "host-a", running: false},
		},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	client, err := New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err = client.QuiesceStartRequired(ctx, []string{"stuck", "web", "api"}, time.Minute)
	if err == nil {
		t.Fatal("QuiesceStartRequired succeeded with non-converging service")
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	for _, id := range []string{"stuck-main", "web-main", "api-main"} {
		if !slices.Contains(server.startCalls, id) {
			t.Fatalf("start calls = %v, missing %s", server.startCalls, id)
		}
	}
	for _, container := range server.containers[1:] {
		if !container.running {
			t.Fatalf("service container did not converge to running: %+v", container)
		}
	}
}

// Spec: SAF-007
func TestQuiesceStopPartialDispatchesAllServicesBeforeWaiting(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-stuck", serviceName: "stuck", id: "stuck-main", name: "stuck-main", machineID: "m-a", machineName: "host-a", running: true, stopAfterPolls: 1000},
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: true},
			{serviceID: "svc-api", serviceName: "api", id: "api-main", name: "api-main", machineID: "m-a", machineName: "host-a", running: true},
		},
	}
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	client, err := New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err = client.QuiesceStopPartial(ctx, []string{"stuck", "web", "api"}, true, time.Minute)
	if err == nil {
		t.Fatal("QuiesceStopPartial succeeded with non-converging service")
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	for _, id := range []string{"stuck-main", "web-main", "api-main"} {
		if !slices.Contains(server.stopCalls, id) {
			t.Fatalf("stop calls = %v, missing %s", server.stopCalls, id)
		}
	}
	for _, container := range server.containers[1:] {
		if container.running || container.paused || container.restarting {
			t.Fatalf("service container did not converge to stopped: %+v", container)
		}
	}
}

func TestQuiesceStartFailsFastOnRestartingContainer(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-restarting", name: "web-restarting", machineID: "m-a", machineName: "host-a", running: false, restarting: true, status: "restarting"},
		},
	}
	client := newQuiesceTestClient(t, server)
	err := client.QuiesceStartRequired(context.Background(), []string{"web"}, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "restarting") {
		t.Fatalf("QuiesceStartRequired error = %v, want restarting diagnostic", err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 0 {
		t.Fatalf("restarting container start calls = %v, want none", server.startCalls)
	}
}

// Spec: SAF-007
func TestQuiesceStopDeadAndRemovingContainersFailFast(t *testing.T) {
	for _, status := range []string{"dead", "removing"} {
		t.Run(status, func(t *testing.T) {
			server := &fakeDockerServer{
				containers: []*fakeDockerContainer{
					{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: false, status: status},
				},
			}
			client := newQuiesceTestClient(t, server)
			start := time.Now()
			err := client.QuiesceStop(context.Background(), []string{"web"}, true, 10*time.Minute)
			if err == nil || !strings.Contains(err.Error(), status) {
				t.Fatalf("QuiesceStop error = %v, want terminal %s error", err, status)
			}
			if elapsed := time.Since(start); elapsed >= time.Second {
				t.Fatalf("QuiesceStop terminal error took %s, want <1s", elapsed)
			}
			server.mu.Lock()
			defer server.mu.Unlock()
			if len(server.stopCalls) != 0 {
				t.Fatalf("stop calls = %v, want none for terminal container", server.stopCalls)
			}
		})
	}
}

// Spec: SAF-008
func TestQuiesceStartDeadAndRemovingContainersFailFast(t *testing.T) {
	for _, status := range []string{"dead", "removing"} {
		t.Run(status, func(t *testing.T) {
			server := &fakeDockerServer{
				containers: []*fakeDockerContainer{
					{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: false, status: status},
				},
			}
			client := newQuiesceTestClient(t, server)
			start := time.Now()
			err := client.QuiesceStartRequired(context.Background(), []string{"web"}, 10*time.Minute)
			if err == nil || !strings.Contains(err.Error(), status) {
				t.Fatalf("QuiesceStartRequired error = %v, want terminal %s error", err, status)
			}
			if elapsed := time.Since(start); elapsed >= time.Second {
				t.Fatalf("QuiesceStartRequired terminal error took %s, want <1s", elapsed)
			}
			var startErr *QuiesceStartError
			if !errors.As(err, &startErr) || !slices.Contains(startErr.LeftStopped, "web") {
				t.Fatalf("QuiesceStartRequired error = %v, want LeftStopped web", err)
			}
			server.mu.Lock()
			defer server.mu.Unlock()
			if len(server.startCalls) != 0 {
				t.Fatalf("start calls = %v, want none for terminal container", server.startCalls)
			}
		})
	}
}

// Spec: SAF-008
func TestQuiesceStartPausedContainerStartsHealthySibling(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-paused", name: "web-paused", machineID: "m-a", machineName: "host-a", running: false, paused: true, status: "paused"},
			{serviceID: "svc-web", serviceName: "web", id: "web-ok", name: "web-ok", machineID: "m-a", machineName: "host-a", running: false},
		},
	}
	client := newQuiesceTestClient(t, server)
	err := client.QuiesceStartRequired(context.Background(), []string{"web"}, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "paused") {
		t.Fatalf("QuiesceStartRequired error = %v, want paused diagnostic", err)
	}
	var startErr *QuiesceStartError
	if !errors.As(err, &startErr) || !slices.Contains(startErr.LeftStopped, "web") || slices.Contains(startErr.RestartedVerified, "web") {
		t.Fatalf("QuiesceStartRequired error = %#v, want LeftStopped web", startErr)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 1 || server.startCalls[0] != "web-ok" {
		t.Fatalf("start calls = %v, want only web-ok", server.startCalls)
	}
	if !server.containers[1].running {
		t.Fatal("healthy sibling was not started and verified")
	}
}

// Spec: SAF-008
func TestQuiesceStartRestartingServiceStartsZeroSiblings(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-restarting", name: "web-restarting", machineID: "m-a", machineName: "host-a", running: false, restarting: true, status: "restarting"},
			{serviceID: "svc-web", serviceName: "web", id: "web-sibling", name: "web-sibling", machineID: "m-a", machineName: "host-a", running: false},
			{serviceID: "svc-api", serviceName: "api", id: "api-main", name: "api-main", machineID: "m-a", machineName: "host-a", running: false},
		},
	}
	client := newQuiesceTestClient(t, server)
	err := client.QuiesceStartRequired(context.Background(), []string{"web", "api"}, 5*time.Second)
	if !errors.Is(err, ErrContainerRestarting) {
		t.Fatalf("QuiesceStartRequired error = %v, want ErrContainerRestarting", err)
	}
	var startErr *QuiesceStartError
	if !errors.As(err, &startErr) || !slices.Contains(startErr.LeftStopped, "web") || !slices.Contains(startErr.RestartedVerified, "api") {
		t.Fatalf("QuiesceStartRequired error = %#v, want web left stopped and api restarted", startErr)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 1 || server.startCalls[0] != "api-main" {
		t.Fatalf("start calls = %v, want only api-main (zero web siblings)", server.startCalls)
	}
}

// Spec: SAF-008
func TestQuiesceStartPriorRunningContainersSkipsStoppedReplicas(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-a", name: "web-a", machineID: "m-a", machineName: "host-a", running: false},
			{serviceID: "svc-web", serviceName: "web", id: "web-b", name: "web-b", machineID: "m-a", machineName: "host-a", running: false},
		},
	}
	client := newQuiesceTestClient(t, server)
	err := client.QuiesceStartRequiredWithPrior(context.Background(), []string{"web"}, map[string][]string{"web": {"web-a"}}, 5*time.Second)
	if err != nil {
		t.Fatalf("QuiesceStartRequiredWithPrior: %v", err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 1 || server.startCalls[0] != "web-a" {
		t.Fatalf("start calls = %v, want only prior-running web-a", server.startCalls)
	}
	if !server.containers[0].running || server.containers[1].running {
		t.Fatalf("containers running = %v/%v, want web-a only", server.containers[0].running, server.containers[1].running)
	}
}

// Spec: SAF-008
func TestQuiesceStartMissingPriorContainerIDErrors(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-a", name: "web-a", machineID: "m-a", machineName: "host-a", running: false},
		},
	}
	client := newQuiesceTestClient(t, server)
	err := client.QuiesceStartRequiredWithPrior(context.Background(), []string{"web"}, map[string][]string{"web": {"web-a", "gone"}}, 5*time.Second)
	if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("QuiesceStartRequiredWithPrior error = %v, want ErrNotFound for gone", err)
	}
	var startErr *QuiesceStartError
	if !errors.As(err, &startErr) || !slices.Contains(startErr.LeftStopped, "web") || slices.Contains(startErr.RestartedVerified, "web") {
		t.Fatalf("QuiesceStartRequiredWithPrior error = %#v, want LeftStopped web", startErr)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 1 || server.startCalls[0] != "web-a" {
		t.Fatalf("start calls = %v, want healthy prior container web-a still started", server.startCalls)
	}
}

// Spec: SAF-008
func TestQuiesceStartMissingPriorIDWithMachineErrorsIsUnknownUnreachable(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-a", name: "web-a", machineID: "m-a", machineName: "host-a", running: false},
		},
		extraMessages: []*pb.MachineServiceContainers{{
			Metadata: &pb.Metadata{
				MachineId:   "m-b",
				MachineName: "host-b",
				Status:      status.New(codes.Unavailable, "peer unreachable").Proto(),
			},
		}},
	}
	client := newQuiesceTestClient(t, server)
	err := client.QuiesceStartRequiredWithPrior(context.Background(), []string{"web"}, map[string][]string{"web": {"web-a", "gone"}}, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "host-b") {
		t.Fatalf("QuiesceStartRequiredWithPrior error = %v, want unreachable host-b", err)
	}
	if errors.Is(err, ErrNotFound) {
		t.Fatalf("QuiesceStartRequiredWithPrior error = %v, missing prior ID with machine errors must not be ErrNotFound", err)
	}
	var startErr *QuiesceStartError
	if !errors.As(err, &startErr) {
		t.Fatalf("QuiesceStartRequiredWithPrior error = %v, want *QuiesceStartError", err)
	}
	if !slices.Contains(startErr.UnknownUnreachable, "web") || slices.Contains(startErr.LeftStopped, "web") {
		t.Fatalf("classification = %#v, want web unknown_unreachable only", startErr)
	}
}

// Spec: SAF-008
func TestQuiesceStartInconsistentPriorMapsFailClosed(t *testing.T) {
	cases := []struct {
		name  string
		prior map[string][]string
	}{
		{name: "missing service key", prior: map[string][]string{"other": {"web-a"}}},
		{name: "empty map", prior: map[string][]string{}},
		{name: "empty service IDs", prior: map[string][]string{"web": {}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &fakeDockerServer{
				containers: []*fakeDockerContainer{
					{serviceID: "svc-web", serviceName: "web", id: "web-a", name: "web-a", machineID: "m-a", machineName: "host-a", running: false},
				},
			}
			client := newQuiesceTestClient(t, server)
			err := client.QuiesceStartRequiredWithPrior(context.Background(), []string{"web"}, tc.prior, 5*time.Second)
			if err == nil {
				t.Fatal("QuiesceStartRequiredWithPrior accepted inconsistent prior map")
			}
			var startErr *QuiesceStartError
			if !errors.As(err, &startErr) || !slices.Contains(startErr.LeftStopped, "web") || slices.Contains(startErr.RestartedVerified, "web") {
				t.Fatalf("QuiesceStartRequiredWithPrior error = %#v, want LeftStopped web", startErr)
			}
			server.mu.Lock()
			defer server.mu.Unlock()
			if len(server.startCalls) != 0 {
				t.Fatalf("start calls = %v, want none for inconsistent prior map", server.startCalls)
			}
		})
	}
}

// Spec: SAF-008
func TestVerifyStartPlanMissingPriorContainerWithMachineErrorsIsUnknown(t *testing.T) {
	t.Parallel()
	plan := &startServicePlan{
		name: "web", status: startStatusPending, priorRestricted: true,
		healthyIDs: map[string]bool{"gone": true},
	}
	service := &ServiceInfo{ID: "svc-web", Name: "web", Containers: []ContainerInfo{{ID: "web-a", Running: true}}}
	client := &Client{}
	client.verifyStartPlanService(plan, service, true)
	if len(plan.healthyIDs) != 0 || !plan.unknown || plan.hasError || len(plan.errs) != 0 {
		t.Fatalf("plan = %#v, want unknown without ErrNotFound/LeftStopped", plan)
	}
	if status := finalStartPlanStatus(plan); status != startStatusUnknown {
		t.Fatalf("final status = %v, want unknown_unreachable", status)
	}
}

// Spec: SAF-008
func TestVerifyStartPlanMissingTargetWithMachineErrorsIsUnknownWithoutPrior(t *testing.T) {
	t.Parallel()
	plan := &startServicePlan{
		name: "web", status: startStatusPending, priorRestricted: false,
		healthyIDs: map[string]bool{"web-a": true, "web-b": true},
	}
	service := &ServiceInfo{ID: "svc-web", Name: "web", Containers: []ContainerInfo{{ID: "web-a", Running: true}}}
	client := &Client{}
	client.verifyStartPlanService(plan, service, true)
	if len(plan.healthyIDs) != 0 || !plan.unknown || plan.hasError || len(plan.errs) != 0 {
		t.Fatalf("plan = %#v, want unknown without ErrNotFound/LeftStopped", plan)
	}
	if status := finalStartPlanStatus(plan); status != startStatusUnknown {
		t.Fatalf("final status = %v, want unknown_unreachable", status)
	}
}

// Spec: SAF-008
func TestVerifyStartPlanMissingTargetWithoutMachineErrorsReportsNotFound(t *testing.T) {
	t.Parallel()
	plan := &startServicePlan{
		name: "web", status: startStatusPending, priorRestricted: false,
		healthyIDs: map[string]bool{"web-a": true, "web-b": true},
	}
	service := &ServiceInfo{ID: "svc-web", Name: "web", Containers: []ContainerInfo{{ID: "web-a", Running: true}}}
	client := &Client{}
	client.verifyStartPlanService(plan, service, false)
	if len(plan.healthyIDs) != 0 || plan.unknown || !plan.hasError || len(plan.errs) != 1 || !errors.Is(plan.errs[0], ErrNotFound) {
		t.Fatalf("plan = %#v, want explicit ErrNotFound", plan)
	}
	if status := finalStartPlanStatus(plan); status != startStatusLeftStopped {
		t.Fatalf("final status = %v, want left stopped", status)
	}
}

// Spec: SAF-008
func TestQuiesceStartErrorClassificationAndErrorChain(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: false},
			{serviceID: "svc-api", serviceName: "api", id: "api-main", name: "api-main", machineID: "m-a", machineName: "host-a", running: false, restarting: true, status: "restarting"},
			{serviceID: "svc-files", serviceName: "files", id: "files-main", name: "files-main", machineID: "m-a", machineName: "host-a", running: false},
		},
		startErrors: map[string]error{"files-main": status.Error(codes.InvalidArgument, "injected start failure")},
	}
	client := newQuiesceTestClient(t, server)
	err := client.QuiesceStartRequired(context.Background(), []string{"web", "api", "files", "missing"}, 5*time.Second)
	if err == nil {
		t.Fatal("QuiesceStartRequired succeeded with failing services")
	}
	if !errors.Is(err, ErrContainerRestarting) || !errors.Is(err, ErrNotFound) {
		t.Fatalf("QuiesceStartRequired error chain = %v, want ErrContainerRestarting and ErrNotFound", err)
	}
	var startErr *QuiesceStartError
	if !errors.As(err, &startErr) {
		t.Fatalf("QuiesceStartRequired error = %v, want *QuiesceStartError", err)
	}
	if !slices.Contains(startErr.RestartedVerified, "web") {
		t.Fatalf("RestartedVerified = %v, want web", startErr.RestartedVerified)
	}
	for _, service := range []string{"api", "files", "missing"} {
		if !slices.Contains(startErr.LeftStopped, service) {
			t.Fatalf("LeftStopped = %v, want %s", startErr.LeftStopped, service)
		}
	}
	if len(startErr.UnknownUnreachable) != 0 {
		t.Fatalf("UnknownUnreachable = %v, want none", startErr.UnknownUnreachable)
	}
	for _, name := range []string{"web", "api", "files", "missing"} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("error text %q missing service %s", err.Error(), name)
		}
	}
}

// Spec: SAF-008
func TestQuiesceStartAbsentServiceWithMachineErrorsIsUnknownUnreachable(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: false},
		},
		extraMessages: []*pb.MachineServiceContainers{{
			Metadata: &pb.Metadata{
				MachineId:   "m-b",
				MachineName: "host-b",
				Status:      status.New(codes.Unavailable, "peer unreachable").Proto(),
			},
		}},
	}
	client := newQuiesceTestClient(t, server)
	err := client.QuiesceStartRequired(context.Background(), []string{"web", "missing"}, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "host-b") {
		t.Fatalf("QuiesceStartRequired error = %v, want unreachable host-b", err)
	}
	var startErr *QuiesceStartError
	if !errors.As(err, &startErr) {
		t.Fatalf("QuiesceStartRequired error = %v, want *QuiesceStartError", err)
	}
	if !slices.Contains(startErr.RestartedVerified, "web") || !slices.Contains(startErr.UnknownUnreachable, "missing") {
		t.Fatalf("classification = %#v, want web restarted and missing unknown_unreachable", startErr)
	}
	if slices.Contains(startErr.LeftStopped, "missing") {
		t.Fatalf("LeftStopped = %v, absent service with machine errors should be unknown_unreachable", startErr.LeftStopped)
	}
}

// Spec: SAF-008
func TestQuiesceStartErrorTextIsComplete(t *testing.T) {
	leftStopped := make([]string, 0, 200)
	for index := range 200 {
		leftStopped = append(leftStopped, "service-"+strings.Repeat("x", 20)+"-"+string(rune('a'+index%26))+"-"+time.Unix(int64(index), 0).UTC().Format("150405"))
	}
	startErr := &QuiesceStartError{LeftStopped: leftStopped, Errors: []error{errors.New("root cause")}}
	text := startErr.Error()
	if len(text) <= 4096 {
		t.Fatalf("error text length = %d, want complete text beyond 4KiB", len(text))
	}
	for _, service := range leftStopped {
		if !strings.Contains(text, service) {
			t.Fatalf("error text truncated service %q", service)
		}
	}
	if !strings.Contains(text, "root cause") {
		t.Fatal("error text missing root cause")
	}
}

// Spec: SAF-007
func TestQuiesceStopUnreachableMachineFailsClosedBeforeStop(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: true},
		},
		extraMessages: []*pb.MachineServiceContainers{{
			Metadata: &pb.Metadata{
				MachineId:   "m-b",
				MachineName: "host-b",
				Status:      status.New(codes.Unavailable, "peer unreachable").Proto(),
			},
		}},
	}
	client := newQuiesceTestClient(t, server)
	err := client.QuiesceStop(context.Background(), []string{"web"}, true, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "host-b") {
		t.Fatalf("QuiesceStop error = %v, want unreachable host-b", err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.stopCalls) != 0 {
		t.Fatalf("stop calls = %v, want none before strict resolution", server.stopCalls)
	}
}

// Spec: SAF-007
func TestQuiesceStopDispatchesConcurrently(t *testing.T) {
	server := &fakeDockerServer{
		stopDelay: 500 * time.Millisecond,
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-a", name: "web-a", machineID: "m-a", machineName: "host-a", running: true},
			{serviceID: "svc-web", serviceName: "web", id: "web-b", name: "web-b", machineID: "m-a", machineName: "host-a", running: true},
			{serviceID: "svc-api", serviceName: "api", id: "api-a", name: "api-a", machineID: "m-a", machineName: "host-a", running: true},
		},
	}
	client := newQuiesceTestClient(t, server)
	start := time.Now()
	if err := client.QuiesceStop(context.Background(), []string{"web", "api"}, true, 5*time.Second); err != nil {
		t.Fatalf("QuiesceStop: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 1100*time.Millisecond {
		t.Fatalf("QuiesceStop elapsed = %s, want concurrent dispatch under 1.1s", elapsed)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.stopCalls) != 3 {
		t.Fatalf("stop calls = %v, want all three containers stopped", server.stopCalls)
	}
}
