package contract

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"

	"github.com/psviderski/uncloud/api/pb"
	"github.com/psviderski/uncloud/pkg/api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

type fakeContainer struct {
	MachineID   string
	MachineName string
	ServiceID   string
	ServiceName string
	ID          string
	Name        string
	Image       string
	Running     bool
	Mounts      []map[string]any
	Labels      map[string]string
	IsHook      bool
}

type fakeMachine struct {
	ID           string
	Name         string
	Subnet       string
	ManagementIP string
}

type fakeClusterState struct {
	mu                  sync.Mutex
	machines            []fakeMachine
	containers          map[string]*fakeContainer
	eventLog            string
	StopFail            map[string]bool
	StartFail           map[string]bool
	StartFailCounts     map[string]int
	StartCallsByService map[string]int
	StopCalls           int
	StartCalls          int
}

type fakeUncloud struct {
	pb.UnimplementedMachineServer
	pb.UnimplementedClusterServer
	pb.UnimplementedDockerServer
	state      *fakeClusterState
	localName  string
	socketPath string
	server     *grpc.Server
}

func newFakeUncloud(localName string, machines []fakeMachine, containers []*fakeContainer) (*fakeUncloud, error) {
	state := &fakeClusterState{
		machines: machines, containers: map[string]*fakeContainer{},
		StopFail: map[string]bool{}, StartFail: map[string]bool{},
		StartFailCounts: map[string]int{}, StartCallsByService: map[string]int{},
	}
	for _, container := range containers {
		state.containers[container.ID] = container
	}
	return newFakeUncloudWithState(localName, state)
}

func newFakeUncloudWithState(localName string, state *fakeClusterState) (*fakeUncloud, error) {
	socketFile, err := os.CreateTemp("/tmp", "fc-uc-*.sock")
	if err != nil {
		return nil, err
	}
	socketPath := socketFile.Name()
	_ = socketFile.Close()
	_ = os.Remove(socketPath)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	fake := &fakeUncloud{localName: localName, state: state, socketPath: socketPath}
	server := grpc.NewServer()
	pb.RegisterMachineServer(server, fake)
	pb.RegisterClusterServer(server, fake)
	pb.RegisterDockerServer(server, fake)
	fake.server = server
	go func() { _ = server.Serve(listener) }()
	return fake, nil
}

func (f *fakeUncloud) close() {
	f.server.Stop()
	_ = os.Remove(f.socketPath)
}

func (f *fakeUncloud) setStopFailService(service string) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	f.state.StopFail[service] = true
}

func (f *fakeUncloud) setStartFailService(service string) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	f.state.StartFail[service] = true
}

func (f *fakeUncloud) setStartFailCount(service string, count int) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.StartFailCounts == nil {
		f.state.StartFailCounts = map[string]int{}
	}
	f.state.StartFailCounts[service] = count
}

func (f *fakeUncloud) startCallsFor(service string) int {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	return f.state.StartCallsByService[service]
}

func (f *fakeUncloud) startCalls() int {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	return f.state.StartCalls
}

func (f *fakeUncloud) stopCalls() int {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	return f.state.StopCalls
}

func (f *fakeUncloud) setRunning(service string, running bool) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	for _, container := range f.state.containers {
		if container.ServiceName == service {
			container.Running = running
		}
	}
}

func (f *fakeUncloud) containerRunning(service string) bool {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	for _, container := range f.state.containers {
		if container.ServiceName == service && container.Running {
			return true
		}
	}
	return false
}

func (f *fakeUncloud) machineInfo(machine fakeMachine) *pb.MachineInfo {
	subnet := netip.MustParsePrefix(machine.Subnet)
	info := &pb.MachineInfo{
		Id: machine.ID, Name: machine.Name, DaemonVersion: "0.22.0", DockerVersion: "29.10.1",
		Network: &pb.NetworkConfig{
			Subnet: &pb.IPPrefix{Ip: &pb.IP{Ip: subnet.Masked().Addr().AsSlice()}, Bits: uint32(subnet.Bits())},
		},
	}
	if machine.ManagementIP != "" {
		addr := netip.MustParseAddr(machine.ManagementIP)
		info.Network.ManagementIp = &pb.IP{Ip: addr.AsSlice()}
	}
	return info
}

func (f *fakeUncloud) Inspect(ctx context.Context, _ *emptypb.Empty) (*pb.MachineInfo, error) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	for _, machine := range f.state.machines {
		if machine.Name == f.localName {
			return f.machineInfo(machine), nil
		}
	}
	return nil, status.Error(codes.NotFound, "local machine not found")
}

func (f *fakeUncloud) ListMachines(ctx context.Context, _ *emptypb.Empty) (*pb.ListMachinesResponse, error) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	response := &pb.ListMachinesResponse{}
	for _, machine := range f.state.machines {
		response.Machines = append(response.Machines, &pb.MachineMember{
			Machine: f.machineInfo(machine), State: pb.MachineMember_UP,
		})
	}
	return response, nil
}

func (f *fakeUncloud) ListServiceContainers(ctx context.Context, _ *pb.ListServiceContainersRequest) (*pb.ListServiceContainersResponse, error) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	byMachine := map[string][]*pb.ServiceContainer{}
	hookByMachine := map[string][]*pb.ServiceContainer{}
	for _, container := range f.state.containers {
		labels := map[string]string{
			"uncloud.managed":      "",
			"uncloud.service.id":   container.ServiceID,
			"uncloud.service.name": container.ServiceName,
			"uncloud.service.mode": "replicated",
		}
		if container.IsHook {
			labels[api.LabelHook] = api.LabelHookPreDeploy
		}
		for key, value := range container.Labels {
			labels[key] = value
		}
		inspect := map[string]any{
			"Id":      container.ID,
			"Name":    "/" + container.Name,
			"Created": "2026-01-01T00:00:00Z",
			"Config": map[string]any{
				"Image":  container.Image,
				"Labels": labels,
				"Env":    []string{},
			},
			"State": map[string]any{
				"Running": container.Running,
				"Status":  map[bool]string{true: "running", false: "exited"}[container.Running],
			},
			"Mounts": container.Mounts,
		}
		containerJSON, _ := json.Marshal(inspect)
		encoded := &pb.ServiceContainer{Container: containerJSON, ServiceSpec: []byte("{}")}
		if container.IsHook {
			hookByMachine[container.MachineID] = append(hookByMachine[container.MachineID], encoded)
		} else {
			byMachine[container.MachineID] = append(byMachine[container.MachineID], encoded)
		}
	}
	response := &pb.ListServiceContainersResponse{}
	for _, machine := range f.state.machines {
		response.Messages = append(response.Messages, &pb.MachineServiceContainers{
			Metadata:       &pb.Metadata{MachineId: machine.ID, MachineName: machine.Name},
			Containers:     byMachine[machine.ID],
			HookContainers: hookByMachine[machine.ID],
		})
	}
	return response, nil
}

func (s *fakeClusterState) recordEvent(event string) {
	if s.eventLog == "" {
		return
	}
	file, err := os.OpenFile(s.eventLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	_, _ = file.WriteString(event + "\n")
	_ = file.Close()
}

func (f *fakeUncloud) StopContainer(ctx context.Context, request *pb.StopContainerRequest) (*emptypb.Empty, error) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	f.state.StopCalls++
	container, ok := f.state.containers[request.Id]
	if !ok {
		return nil, status.Error(codes.NotFound, "container not found")
	}
	f.state.recordEvent("quiesce_stop:" + container.ServiceName)
	if f.state.StopFail[container.ServiceName] {
		return nil, fmt.Errorf("injected stop failure for %s", container.ServiceName)
	}
	container.Running = false
	return &emptypb.Empty{}, nil
}

func (f *fakeUncloud) StartContainer(ctx context.Context, request *pb.StartContainerRequest) (*emptypb.Empty, error) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	f.state.StartCalls++
	container, ok := f.state.containers[request.Id]
	if !ok {
		return nil, status.Error(codes.NotFound, "container not found")
	}
	f.state.recordEvent("quiesce_start:" + container.ServiceName)
	if f.state.StartCallsByService == nil {
		f.state.StartCallsByService = map[string]int{}
	}
	f.state.StartCallsByService[container.ServiceName]++
	if count := f.state.StartFailCounts[container.ServiceName]; count > 0 {
		f.state.StartFailCounts[container.ServiceName] = count - 1
		return nil, fmt.Errorf("injected start failure for %s", container.ServiceName)
	}
	if f.state.StartFail[container.ServiceName] {
		return nil, fmt.Errorf("injected start failure for %s", container.ServiceName)
	}
	container.Running = true
	return &emptypb.Empty{}, nil
}

func (f *fakeUncloud) ListContainers(ctx context.Context, request *pb.ListContainersRequest) (*pb.ListContainersResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}

func (f *fakeUncloud) InspectContainer(ctx context.Context, request *pb.InspectContainerRequest) (*pb.InspectContainerResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}

func (f *fakeUncloud) InspectServiceContainer(ctx context.Context, request *pb.InspectContainerRequest) (*pb.ServiceContainer, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}
