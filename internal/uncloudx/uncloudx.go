package uncloudx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/psviderski/uncloud/api/pb"
	"github.com/psviderski/uncloud/pkg/api"
	"github.com/psviderski/uncloud/pkg/client"
	"github.com/psviderski/uncloud/pkg/client/connector"
	"google.golang.org/protobuf/types/known/emptypb"
)

var ErrNotFound = errors.New("service not found")

// ErrContainerRestarting identifies the SAF-008 fail-fast condition that must
// not be retried by quiesce start.
var ErrContainerRestarting = errors.New("service container restarting")

// DefaultSocketPath is the Uncloud cluster API socket on hosts.
const DefaultSocketPath = "/run/uncloud/api/uncloud.sock"

const (
	defaultConvergenceTimeout = 10 * time.Minute
	convergencePollInterval   = 500 * time.Millisecond
)

// Client wraps the Uncloud API client.
type Client struct {
	client    *client.Client
	now       func() time.Time
	sleep     func(context.Context, time.Duration) error
	StopGrace time.Duration
}

// SocketPath returns FUDGE_UNCLOUD_SOCKET or the default host socket.
func SocketPath() string {
	if value := os.Getenv("FUDGE_UNCLOUD_SOCKET"); value != "" {
		return value
	}
	return DefaultSocketPath
}

// New connects to the local Uncloud API socket.
func New(ctx context.Context) (*Client, error) {
	cli, err := client.New(ctx, connector.NewUnixConnector(SocketPath()))
	if err != nil {
		return nil, fmt.Errorf("connect to uncloud API: %w", err)
	}
	return &Client{
		client:    cli,
		now:       time.Now,
		sleep:     sleepWithContext,
		StopGrace: 30 * time.Second,
	}, nil
}

func sleepWithContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Close closes the underlying gRPC connection.
func (c *Client) Close() error {
	if c == nil || c.client == nil {
		return nil
	}
	return c.client.Close()
}

// MachineInfo is the local machine identity.
type MachineInfo struct {
	ID            string
	Name          string
	Subnet        netip.Prefix
	ManagementIP  netip.Addr
	DaemonVersion string
	DockerVersion string
}

// LocalMachine inspects the local machine identity.
func (c *Client) LocalMachine(ctx context.Context) (*MachineInfo, error) {
	info, err := c.client.MachineClient.Inspect(ctx, &emptypb.Empty{})
	if err != nil {
		return nil, fmt.Errorf("inspect local machine: %w", err)
	}
	machine := &MachineInfo{
		ID: info.Id, Name: info.Name, DaemonVersion: info.DaemonVersion, DockerVersion: info.DockerVersion,
	}
	if info.Network != nil {
		if info.Network.Subnet != nil {
			if prefix, err := info.Network.Subnet.ToPrefix(); err == nil {
				machine.Subnet = prefix
			}
		}
		if info.Network.ManagementIp != nil {
			if addr, err := info.Network.ManagementIp.ToAddr(); err == nil {
				machine.ManagementIP = addr
			}
		}
	}
	return machine, nil
}

// ListMachines returns cluster machine members.
func (c *Client) ListMachines(ctx context.Context) (api.MachineMembersList, error) {
	members, err := c.client.ListMachines(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("list machines: %w", err)
	}
	return members, nil
}

// ResolvePeerIP resolves a peer machine name to its Uncloud WireGuard IPv4
// management address (the first host address of its IPv4 /24 machine subnet).
func (c *Client) ResolvePeerIP(ctx context.Context, name string) (netip.Addr, error) {
	members, err := c.ListMachines(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	member := members.FindByNameOrID(name)
	if member == nil {
		return netip.Addr{}, fmt.Errorf("machine %q not found in cluster", name)
	}
	if member.State != pb.MachineMember_UP {
		return netip.Addr{}, fmt.Errorf("machine %q is not ready (state %s)", name, member.State.String())
	}
	if member.Machine == nil || member.Machine.Network == nil || member.Machine.Network.Subnet == nil {
		return netip.Addr{}, fmt.Errorf("machine %q has no network subnet", name)
	}
	subnet, err := member.Machine.Network.Subnet.ToPrefix()
	if err != nil || !subnet.IsValid() || !subnet.Addr().Is4() || subnet.Bits() != 24 {
		return netip.Addr{}, fmt.Errorf("machine %q has invalid subnet (want IPv4 /24)", name)
	}
	masked := subnet.Masked().Addr()
	return masked.Next(), nil
}

// Mount describes a container mount.
type Mount struct {
	Type        string
	Name        string
	Source      string
	Destination string
}

// ContainerInfo describes one service container.
type ContainerInfo struct {
	MachineID   string
	MachineName string
	ID          string
	Name        string
	Image       string
	Running     bool
	Paused      bool
	Restarting  bool
	ExitCode    int
	State       string
	Mounts      []Mount
	Labels      map[string]string
	IsHook      bool
}

// cleanlyStopped reports whether the container is fully stopped and not paused, restarting, or dead.
func (c ContainerInfo) cleanlyStopped() bool {
	if c.Running || c.Paused || c.Restarting {
		return false
	}
	switch c.State {
	case "paused", "restarting", "running", "removing", "dead":
		return false
	default:
		return true
	}
}

// Active reports whether the container is running, paused, or restarting.
func (c ContainerInfo) Active() bool {
	return !c.cleanlyStopped()
}

// CleanlyStopped reports whether the container is fully stopped and not paused, restarting, or dead.
func (c ContainerInfo) CleanlyStopped() bool {
	return c.cleanlyStopped()
}

// ServiceInfo describes a Uncloud service and its containers.
type ServiceInfo struct {
	ID             string
	Name           string
	Mode           string
	Containers     []ContainerInfo
	HookContainers []ContainerInfo
}

// ListServices returns all services and containers, failing closed on machine errors.
func (c *Client) ListServices(ctx context.Context) ([]ServiceInfo, error) {
	listCtx := client.ProxyMachinesContext(ctx, nil)
	machineContainers, err := c.client.Docker.ListServiceContainers(listCtx, "", container.ListOptions{All: true})
	if err != nil {
		return nil, fmt.Errorf("list service containers: %w", err)
	}
	byID := map[string]*ServiceInfo{}
	for _, machineContainersEntry := range machineContainers {
		if err := appendMachineServices(byID, machineContainersEntry.Metadata, machineContainersEntry.Containers, machineContainersEntry.HookContainers); err != nil {
			return nil, err
		}
	}
	services := make([]ServiceInfo, 0, len(byID))
	for _, service := range byID {
		services = append(services, *service)
	}
	return services, nil
}

// ListServicesPartial returns services from every reachable machine and one
// error for each unreachable machine. Quiesce start and cleanup use it so a
// single unreachable peer does not prevent starting services on healthy hosts.
func (c *Client) ListServicesPartial(ctx context.Context) ([]ServiceInfo, []error) {
	listCtx := client.ProxyMachinesContext(ctx, nil)
	machineContainers, err := c.client.Docker.ListServiceContainers(listCtx, "", container.ListOptions{All: true})
	if err != nil {
		return nil, []error{fmt.Errorf("list service containers: %w", err)}
	}
	byID := map[string]*ServiceInfo{}
	machineErrs := []error{}
	for _, machineContainersEntry := range machineContainers {
		if err := appendMachineServices(byID, machineContainersEntry.Metadata, machineContainersEntry.Containers, machineContainersEntry.HookContainers); err != nil {
			machineErrs = append(machineErrs, err)
			continue
		}
	}
	services := make([]ServiceInfo, 0, len(byID))
	for _, service := range byID {
		services = append(services, *service)
	}
	return services, machineErrs
}

func appendMachineServices(byID map[string]*ServiceInfo, metadata *pb.Metadata, containers, hookContainers []api.ServiceContainer) error {
	if metadata == nil || metadata.Err() != nil {
		machine := "unknown"
		if metadata != nil {
			machine = metadata.MachineName
		}
		return fmt.Errorf("failed to list service containers on machine %q", machine)
	}
	all := make([]api.ServiceContainer, 0, len(containers)+len(hookContainers))
	all = append(all, containers...)
	all = append(all, hookContainers...)
	for index := range all {
		appendServiceContainer(byID, metadata, all[index])
	}
	return nil
}

func appendServiceContainer(byID map[string]*ServiceInfo, metadata *pb.Metadata, ctr api.ServiceContainer) {
	serviceID := ctr.ServiceID()
	if serviceID == "" {
		return
	}
	service, ok := byID[serviceID]
	if !ok {
		service = &ServiceInfo{ID: serviceID, Name: ctr.ServiceName(), Mode: ctr.ServiceMode()}
		byID[serviceID] = service
	}
	isHook := ctr.IsHook()
	info := ContainerInfo{
		MachineID:   metadata.MachineId,
		MachineName: metadata.MachineName,
		ID:          ctr.ID,
		Name:        strings.TrimPrefix(ctr.Name, "/"),
		Image:       ctr.Config.Image,
		Running:     ctr.State.Running && !ctr.State.Paused && !ctr.State.Restarting,
		Paused:      ctr.State.Paused,
		Restarting:  ctr.State.Restarting,
		ExitCode:    ctr.State.ExitCode,
		State:       ctr.State.Status,
		Labels:      ctr.Config.Labels,
		IsHook:      isHook,
	}
	for _, mount := range ctr.Mounts {
		info.Mounts = append(info.Mounts, Mount{
			Type: string(mount.Type), Name: mount.Name, Source: mount.Source, Destination: mount.Destination,
		})
	}
	if isHook {
		service.HookContainers = append(service.HookContainers, info)
		return
	}
	service.Containers = append(service.Containers, info)
}

// FindService returns a service by name or ID.
func FindService(services []ServiceInfo, nameOrID string) (*ServiceInfo, bool) {
	for index := range services {
		if services[index].Name == nameOrID || services[index].ID == nameOrID {
			return &services[index], true
		}
	}
	return nil, false
}

// ResolveContainer resolves the single running container for a service on the assigned host.
func ResolveContainer(services []ServiceInfo, serviceName, assignedHost, primary string) (ContainerInfo, error) {
	return resolveContainer(services, serviceName, assignedHost, primary, true)
}

// ResolveContainerAnyState resolves the single container for a service on the assigned host,
// including containers stopped by quiesce.
func ResolveContainerAnyState(services []ServiceInfo, serviceName, assignedHost, primary string) (ContainerInfo, error) {
	return resolveContainer(services, serviceName, assignedHost, primary, false)
}

func resolveContainer(services []ServiceInfo, serviceName, assignedHost, primary string, requireRunning bool) (ContainerInfo, error) {
	service, ok := FindService(services, serviceName)
	if !ok {
		return ContainerInfo{}, fmt.Errorf("service %q not found: %w", serviceName, ErrNotFound)
	}
	state := "running"
	candidates := []ContainerInfo{}
	for _, ctr := range service.Containers {
		if requireRunning && !ctr.Running {
			continue
		}
		candidates = append(candidates, ctr)
	}
	if !requireRunning {
		state = "matching"
	}
	if primary != "" {
		matched := []ContainerInfo{}
		for _, ctr := range candidates {
			if ctr.MachineName == assignedHost && ctr.Name == primary {
				matched = append(matched, ctr)
			}
		}
		if len(matched) != 1 {
			return ContainerInfo{}, fmt.Errorf("service %q primary %q on host %q: want exactly one %s container, found %d", serviceName, primary, assignedHost, state, len(matched))
		}
		return matched[0], nil
	}
	if len(candidates) != 1 {
		return ContainerInfo{}, fmt.Errorf("service %q: want exactly one %s container, found %d (placement drift or replicas)", serviceName, state, len(candidates))
	}
	if candidates[0].MachineName != assignedHost {
		return ContainerInfo{}, fmt.Errorf("service %q placement drift: container on %q, assigned host %q", serviceName, candidates[0].MachineName, assignedHost)
	}
	return candidates[0], nil
}

// CapturePriorRunningContainers maps each named service to the IDs of its
// containers that are active before quiesce stop.
func CapturePriorRunningContainers(services []ServiceInfo, names []string) map[string][]string {
	captured := map[string][]string{}
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		service, ok := FindService(services, name)
		if !ok {
			continue
		}
		for _, ctr := range service.Containers {
			if ctr.Active() {
				captured[name] = append(captured[name], ctr.ID)
			}
		}
	}
	if len(captured) == 0 {
		return nil
	}
	return captured
}

// QuiesceStartError reports per-service quiesce start outcomes for SAF-011.
type QuiesceStartError struct {
	RestartedVerified  []string
	LeftStopped        []string
	UnknownUnreachable []string
	Errors             []error
}

func (e *QuiesceStartError) Error() string {
	if e == nil {
		return "quiesce start failed"
	}
	sections := []string{}
	if len(e.LeftStopped) > 0 {
		sections = append(sections, "left_stopped=["+strings.Join(e.LeftStopped, ", ")+"]")
	}
	if len(e.RestartedVerified) > 0 {
		sections = append(sections, "restarted_verified=["+strings.Join(e.RestartedVerified, ", ")+"]")
	}
	if len(e.UnknownUnreachable) > 0 {
		sections = append(sections, "unknown_unreachable=["+strings.Join(e.UnknownUnreachable, ", ")+"]")
	}
	messages := make([]string, 0, len(e.Errors))
	for _, err := range e.Errors {
		if err != nil {
			messages = append(messages, err.Error())
		}
	}
	if len(messages) > 0 {
		sections = append(sections, "errors=["+strings.Join(messages, "; ")+"]")
	}
	if len(sections) == 0 {
		return "quiesce start failed"
	}
	return "quiesce start failed: " + strings.Join(sections, " ")
}

func (e *QuiesceStartError) Unwrap() []error {
	if e == nil {
		return nil
	}
	return e.Errors
}

func isTerminalContainerState(ctr ContainerInfo) bool {
	return ctr.State == "dead" || ctr.State == "removing"
}

func terminalContainerStateError(serviceName string, ctr ContainerInfo) error {
	return fmt.Errorf("container %s of service %q is in terminal state %q", ctr.ID, serviceName, ctr.State)
}

func pausedContainerError(serviceName string, ctr ContainerInfo) error {
	return fmt.Errorf("container %s of service %q is paused and cannot be started without unpause", ctr.ID, serviceName)
}

func restartingContainerError(serviceName string, ctr ContainerInfo) error {
	return fmt.Errorf("%w: container %s of service %q is restarting (state=%s exit_code=%d); refusing start", ErrContainerRestarting, ctr.ID, serviceName, ctr.State, ctr.ExitCode)
}

type containerStopTarget struct {
	serviceName string
	container   ContainerInfo
}

type stopDispatchResult struct {
	serviceName string
	err         error
}

func collectStopTargets(serviceName string, service *ServiceInfo) []containerStopTarget {
	targets := []containerStopTarget{}
	for _, ctr := range service.Containers {
		if ctr.cleanlyStopped() {
			continue
		}
		targets = append(targets, containerStopTarget{serviceName: serviceName, container: ctr})
	}
	return targets
}

func (c *Client) dispatchStopTargets(ctx context.Context, targets []containerStopTarget) []stopDispatchResult {
	results := make([]stopDispatchResult, len(targets))
	var waitGroup sync.WaitGroup
	for index, target := range targets {
		results[index].serviceName = target.serviceName
		if isTerminalContainerState(target.container) {
			results[index].err = terminalContainerStateError(target.serviceName, target.container)
			continue
		}
		waitGroup.Add(1)
		go func(index int, target containerStopTarget) {
			defer waitGroup.Done()
			results[index].err = c.stopContainer(ctx, target.container, target.serviceName)
		}(index, target)
	}
	waitGroup.Wait()
	return results
}

func aggregateStopResults(results []stopDispatchResult) ([]error, map[string]bool) {
	errs := []error{}
	failedServices := map[string]bool{}
	for _, result := range results {
		if result.err == nil {
			continue
		}
		appendUniqueErrors(&errs, []error{result.err})
		failedServices[result.serviceName] = true
	}
	return errs, failedServices
}

// QuiesceStop stops the named services and waits for convergence.
func (c *Client) QuiesceStop(ctx context.Context, services []string, requirePresent bool, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultConvergenceTimeout
	}
	stopCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	listed, err := c.ListServices(stopCtx)
	if err != nil {
		return err
	}
	targets := []containerStopTarget{}
	waitServices := []string{}
	seen := map[string]bool{}
	for _, name := range services {
		if seen[name] {
			continue
		}
		seen[name] = true
		service, ok := FindService(listed, name)
		if !ok {
			if requirePresent {
				return fmt.Errorf("service %q not found: %w", name, ErrNotFound)
			}
			continue
		}
		waitServices = append(waitServices, name)
		targets = append(targets, collectStopTargets(name, service)...)
	}
	stopErrs, failedServices := aggregateStopResults(c.dispatchStopTargets(stopCtx, targets))
	waitErrs := []error{}
	for _, name := range waitServices {
		if failedServices[name] {
			continue
		}
		if err := c.waitServiceState(stopCtx, name, false, timeout, requirePresent); err != nil {
			waitErrs = append(waitErrs, err)
		}
	}
	appendUniqueErrors(&stopErrs, waitErrs)
	return errors.Join(stopErrs...)
}

// QuiesceStopPartial stops the named services on every reachable machine and
// aggregates unreachable-machine and per-service errors for post-mutation cleanup.
func (c *Client) QuiesceStopPartial(ctx context.Context, services []string, requirePresent bool, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultConvergenceTimeout
	}
	stopCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	listed, machineErrs := c.ListServicesPartial(stopCtx)
	errs := append([]error{}, machineErrs...)
	targets := []containerStopTarget{}
	candidates := []string{}
	seen := map[string]bool{}
	for _, name := range services {
		if seen[name] {
			continue
		}
		seen[name] = true
		service, ok := FindService(listed, name)
		if !ok {
			if requirePresent {
				appendUniqueErrors(&errs, []error{fmt.Errorf("service %q not found: %w", name, ErrNotFound)})
			}
			continue
		}
		candidates = append(candidates, name)
		targets = append(targets, collectStopTargets(name, service)...)
	}
	stopErrs, failedServices := aggregateStopResults(c.dispatchStopTargets(stopCtx, targets))
	appendUniqueErrors(&errs, stopErrs)
	pending := []string{}
	for _, name := range candidates {
		if !failedServices[name] {
			pending = append(pending, name)
		}
	}
	c.waitServicesConvergedPartial(stopCtx, pending, false, timeout, requirePresent, &errs)
	return errors.Join(errs...)
}

// QuiesceStart starts the named services idempotently and verifies final state.
// Missing services are tolerated for cleanup paths.
func (c *Client) QuiesceStart(ctx context.Context, services []string, timeout time.Duration) error {
	return c.quiesceStart(ctx, services, nil, timeout, false)
}

// QuiesceStartRequired starts the named services and fails when any named service is missing.
func (c *Client) QuiesceStartRequired(ctx context.Context, services []string, timeout time.Duration) error {
	return c.quiesceStart(ctx, services, nil, timeout, true)
}

// QuiesceStartWithPrior starts only the recorded prior-running containers per
// service and tolerates absent services.
func (c *Client) QuiesceStartWithPrior(ctx context.Context, services []string, priorRunningContainers map[string][]string, timeout time.Duration) error {
	return c.quiesceStart(ctx, services, priorRunningContainers, timeout, false)
}

// QuiesceStartRequiredWithPrior starts only the recorded prior-running
// containers per service and reports absent services as ErrNotFound.
func (c *Client) QuiesceStartRequiredWithPrior(ctx context.Context, services []string, priorRunningContainers map[string][]string, timeout time.Duration) error {
	return c.quiesceStart(ctx, services, priorRunningContainers, timeout, true)
}

type startServiceStatus int

const (
	startStatusPending startServiceStatus = iota
	startStatusRestarted
	startStatusLeftStopped
	startStatusUnknown
	startStatusToleratedAbsent
)

type startServicePlan struct {
	name            string
	status          startServiceStatus
	healthyIDs      map[string]bool
	errs            []error
	hasError        bool
	priorRestricted bool
	unknown         bool
}

func (c *Client) quiesceStart(ctx context.Context, services []string, priorRunningContainers map[string][]string, timeout time.Duration, requirePresent bool) error {
	if timeout <= 0 {
		timeout = defaultConvergenceTimeout
	}
	startCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	listed, machineErrs := c.ListServicesPartial(startCtx)
	allErrs := []error{}
	appendUniqueErrors(&allErrs, machineErrs)
	plans := []*startServicePlan{}
	seen := map[string]bool{}
	for _, name := range services {
		if seen[name] {
			continue
		}
		seen[name] = true
		service, ok := FindService(listed, name)
		if !ok {
			plans = append(plans, absentStartPlan(name, len(machineErrs) > 0, requirePresent))
			continue
		}
		plans = append(plans, c.planStartService(startCtx, name, service, priorRunningContainers, len(machineErrs) > 0))
	}
	pending := []*startServicePlan{}
	for _, plan := range plans {
		if plan.status == startStatusPending {
			pending = append(pending, plan)
		}
	}
	c.waitStartPlansConverged(startCtx, pending, timeout, &allErrs)
	for _, plan := range plans {
		appendUniqueErrors(&allErrs, plan.errs)
	}
	return buildQuiesceStartError(plans, allErrs)
}

func absentStartPlan(name string, machineErrors, requirePresent bool) *startServicePlan {
	plan := &startServicePlan{name: name}
	switch {
	case machineErrors:
		plan.status = startStatusUnknown
	case requirePresent:
		plan.status = startStatusLeftStopped
		plan.errs = append(plan.errs, fmt.Errorf("service %q not found: %w", name, ErrNotFound))
	default:
		plan.status = startStatusToleratedAbsent
	}
	return plan
}

func resolveStartTargets(name string, service *ServiceInfo, prior map[string][]string, machineErrors bool) ([]ContainerInfo, []error, bool) {
	if prior == nil {
		return append([]ContainerInfo{}, service.Containers...), nil, false
	}
	ids, ok := prior[name]
	if !ok || len(ids) == 0 {
		return nil, []error{fmt.Errorf("service %q has no recorded prior-running container IDs: %w", name, ErrNotFound)}, false
	}
	targets := []ContainerInfo{}
	errs := []error{}
	unknown := false
	for _, id := range ids {
		found := false
		for _, ctr := range service.Containers {
			if ctr.ID == id {
				targets = append(targets, ctr)
				found = true
				break
			}
		}
		if found {
			continue
		}
		if machineErrors {
			unknown = true
			continue
		}
		errs = append(errs, fmt.Errorf("prior-running container %s of service %q not found: %w", id, name, ErrNotFound))
	}
	return targets, errs, unknown
}

func findRestartingContainer(name string, targets []ContainerInfo) error {
	for _, ctr := range targets {
		if ctr.Restarting {
			return restartingContainerError(name, ctr)
		}
	}
	return nil
}

func startPlanContainer(ctx context.Context, c *Client, serviceName string, ctr ContainerInfo) (bool, error) {
	if ctr.Restarting {
		return false, restartingContainerError(serviceName, ctr)
	}
	if ctr.Paused {
		return false, pausedContainerError(serviceName, ctr)
	}
	if isTerminalContainerState(ctr) {
		return false, terminalContainerStateError(serviceName, ctr)
	}
	if ctr.Running {
		return true, nil
	}
	machineCtx := client.ProxySingleMachineContext(ctx, ctr.MachineID)
	if err := c.client.Docker.StartContainer(machineCtx, ctr.ID, container.StartOptions{}); err != nil {
		return false, fmt.Errorf("start container %s of service %q: %w", ctr.ID, serviceName, err)
	}
	return true, nil
}

func (c *Client) planStartService(ctx context.Context, name string, service *ServiceInfo, prior map[string][]string, machineErrors bool) *startServicePlan {
	plan := &startServicePlan{
		name: name, status: startStatusPending, healthyIDs: map[string]bool{},
		priorRestricted: prior != nil,
	}
	targets, targetErrs, unknown := resolveStartTargets(name, service, prior, machineErrors)
	plan.errs = append(plan.errs, targetErrs...)
	plan.unknown = unknown
	if len(targetErrs) > 0 {
		plan.hasError = true
	}
	if restartingErr := findRestartingContainer(name, service.Containers); restartingErr != nil {
		plan.errs = append(plan.errs, restartingErr)
		plan.hasError = true
		plan.status = startStatusLeftStopped
		return plan
	}
	for _, ctr := range targets {
		verify, err := startPlanContainer(ctx, c, name, ctr)
		if err != nil {
			plan.errs = append(plan.errs, err)
			plan.hasError = true
			continue
		}
		if verify {
			plan.healthyIDs[ctr.ID] = true
		}
	}
	if len(plan.healthyIDs) == 0 {
		plan.status = finalStartPlanStatus(plan)
	}
	return plan
}

func finalStartPlanStatus(plan *startServicePlan) startServiceStatus {
	if plan.hasError || len(plan.errs) > 0 {
		return startStatusLeftStopped
	}
	if plan.unknown {
		return startStatusUnknown
	}
	return startStatusRestarted
}

func (c *Client) waitStartPlansConverged(ctx context.Context, pending []*startServicePlan, timeout time.Duration, allErrs *[]error) {
	if len(pending) == 0 {
		return
	}
	deadline := c.convergenceDeadline(ctx, timeout)
	for len(pending) > 0 {
		listed, machineErrs := c.ListServicesPartial(ctx)
		appendUniqueErrors(allErrs, machineErrs)
		pending = c.pollStartPlans(pending, listed, len(machineErrs) > 0)
		if len(pending) == 0 {
			return
		}
		if !c.now().Before(deadline) {
			markStartPlansFailed(pending, fmt.Errorf("service did not converge to running=true within %s", timeout))
			return
		}
		if err := c.sleep(ctx, convergencePollInterval); err != nil {
			markStartPlansFailed(pending, fmt.Errorf("wait for service: %w", err))
			return
		}
	}
}

func (c *Client) pollStartPlans(pending []*startServicePlan, listed []ServiceInfo, machineErrors bool) []*startServicePlan {
	remaining := make([]*startServicePlan, 0, len(pending))
	for _, plan := range pending {
		if c.pollStartPlan(plan, listed, machineErrors) {
			remaining = append(remaining, plan)
		}
	}
	return remaining
}

func (c *Client) pollStartPlan(plan *startServicePlan, listed []ServiceInfo, machineErrors bool) bool {
	service, ok := FindService(listed, plan.name)
	if !ok {
		if machineErrors {
			plan.status = startStatusUnknown
			return false
		}
		plan.errs = append(plan.errs, fmt.Errorf("service %q not found: %w", plan.name, ErrNotFound))
		plan.hasError = true
		plan.healthyIDs = map[string]bool{}
		plan.status = startStatusLeftStopped
		return false
	}
	c.verifyStartPlanService(plan, service, machineErrors)
	if len(plan.healthyIDs) > 0 {
		return true
	}
	plan.status = finalStartPlanStatus(plan)
	return false
}

func markStartPlansFailed(plans []*startServicePlan, cause error) {
	for _, plan := range plans {
		plan.errs = append(plan.errs, fmt.Errorf("service %q: %w", plan.name, cause))
		plan.hasError = true
		plan.status = startStatusLeftStopped
	}
}

func (c *Client) verifyStartPlanService(plan *startServicePlan, service *ServiceInfo, machineErrors bool) {
	for id := range plan.healthyIDs {
		ctr, found := findContainerByID(service.Containers, id)
		if !found {
			if machineErrors {
				plan.unknown = true
				delete(plan.healthyIDs, id)
				continue
			}
			plan.errs = append(plan.errs, fmt.Errorf("container %s of service %q not found: %w", id, plan.name, ErrNotFound))
			plan.hasError = true
			delete(plan.healthyIDs, id)
			continue
		}
		switch {
		case ctr.Restarting:
			plan.errs = append(plan.errs, restartingContainerError(plan.name, ctr))
			plan.hasError = true
			delete(plan.healthyIDs, id)
		case ctr.Paused:
			plan.errs = append(plan.errs, pausedContainerError(plan.name, ctr))
			plan.hasError = true
			delete(plan.healthyIDs, id)
		case isTerminalContainerState(ctr):
			plan.errs = append(plan.errs, terminalContainerStateError(plan.name, ctr))
			plan.hasError = true
			delete(plan.healthyIDs, id)
		case ctr.Running:
			delete(plan.healthyIDs, id)
		}
	}
}

func findContainerByID(containers []ContainerInfo, id string) (ContainerInfo, bool) {
	for _, ctr := range containers {
		if ctr.ID == id {
			return ctr, true
		}
	}
	return ContainerInfo{}, false
}

func buildQuiesceStartError(plans []*startServicePlan, errs []error) error {
	result := &QuiesceStartError{Errors: append([]error{}, errs...)}
	for _, plan := range plans {
		switch plan.status {
		case startStatusRestarted:
			result.RestartedVerified = append(result.RestartedVerified, plan.name)
		case startStatusLeftStopped:
			result.LeftStopped = append(result.LeftStopped, plan.name)
		case startStatusUnknown:
			result.UnknownUnreachable = append(result.UnknownUnreachable, plan.name)
		}
	}
	if len(result.Errors) == 0 && len(result.LeftStopped) == 0 && len(result.UnknownUnreachable) == 0 {
		return nil
	}
	return result
}

func (c *Client) startServiceContainers(ctx context.Context, name string, service *ServiceInfo) error {
	targets := append([]ContainerInfo{}, service.Containers...)
	if restartingErr := findRestartingContainer(name, targets); restartingErr != nil {
		return restartingErr
	}
	errs := []error{}
	for _, ctr := range targets {
		if _, err := startPlanContainer(ctx, c, name, ctr); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *Client) stopContainer(ctx context.Context, ctr ContainerInfo, serviceName string) error {
	grace := c.StopGrace
	if grace <= 0 {
		grace = 30 * time.Second
	}
	stopTimeout := int((grace + time.Second - 1) / time.Second)
	if stopTimeout < 1 {
		stopTimeout = 1
	}
	machineCtx := client.ProxySingleMachineContext(ctx, ctr.MachineID)
	if err := c.client.Docker.StopContainer(machineCtx, ctr.ID, container.StopOptions{Timeout: &stopTimeout, Signal: "SIGTERM"}); err != nil {
		return fmt.Errorf("stop container %s of service %q: %w", ctr.ID, serviceName, err)
	}
	return nil
}

func (c *Client) inspectService(ctx context.Context, name string) (*ServiceInfo, error) {
	services, err := c.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	service, ok := FindService(services, name)
	if !ok {
		return nil, fmt.Errorf("service %q not found: %w", name, ErrNotFound)
	}
	return service, nil
}

func (c *Client) waitServicesConvergedPartial(ctx context.Context, services []string, wantRunning bool, timeout time.Duration, requirePresent bool, errs *[]error) {
	if len(services) == 0 {
		return
	}
	if timeout <= 0 {
		timeout = defaultConvergenceTimeout
	}
	deadline := c.convergenceDeadline(ctx, timeout)
	pending := append([]string{}, services...)
	for len(pending) > 0 {
		listed, machineErrs := c.ListServicesPartial(ctx)
		appendUniqueErrors(errs, machineErrs)
		pending = c.checkPendingServices(ctx, listed, pending, wantRunning, requirePresent, errs)
		if len(pending) == 0 {
			return
		}
		if !c.now().Before(deadline) {
			appendPendingTimeoutErrors(errs, pending, wantRunning, timeout)
			return
		}
		if err := c.sleep(ctx, convergencePollInterval); err != nil {
			appendPendingWaitErrors(errs, pending, err)
			return
		}
	}
}

func (c *Client) checkPendingServices(ctx context.Context, listed []ServiceInfo, pending []string, wantRunning, requirePresent bool, errs *[]error) []string {
	remaining := make([]string, 0, len(pending))
	for _, name := range pending {
		service, ok := FindService(listed, name)
		if !ok {
			if requirePresent {
				appendUniqueErrors(errs, []error{fmt.Errorf("service %q not found: %w", name, ErrNotFound)})
			}
			continue
		}
		converged, convergeErrs := c.convergeServiceContainers(ctx, name, service.Containers, wantRunning)
		appendUniqueErrors(errs, convergeErrs)
		if !converged {
			remaining = append(remaining, name)
		}
	}
	return remaining
}

func appendPendingTimeoutErrors(errs *[]error, pending []string, wantRunning bool, timeout time.Duration) {
	for _, name := range pending {
		appendUniqueErrors(errs, []error{fmt.Errorf("service %q did not converge to running=%v within %s", name, wantRunning, timeout)})
	}
}

func appendPendingWaitErrors(errs *[]error, pending []string, err error) {
	for _, name := range pending {
		appendUniqueErrors(errs, []error{fmt.Errorf("wait for service %q: %w", name, err)})
	}
}

func appendUniqueErrors(dst *[]error, errs []error) {
	for _, err := range errs {
		if err == nil {
			continue
		}
		duplicate := false
		for _, existing := range *dst {
			if existing != nil && existing.Error() == err.Error() {
				duplicate = true
				break
			}
		}
		if !duplicate {
			*dst = append(*dst, err)
		}
	}
}

func (c *Client) waitServiceState(ctx context.Context, name string, wantRunning bool, timeout time.Duration, requirePresent bool) error {
	if timeout <= 0 {
		timeout = defaultConvergenceTimeout
	}
	deadline := c.convergenceDeadline(ctx, timeout)
	for {
		service, err := c.inspectService(ctx, name)
		if err != nil {
			if errors.Is(err, ErrNotFound) && !requirePresent {
				return nil
			}
			return err
		}
		converged, convergeErrs := c.convergeServiceContainers(ctx, name, service.Containers, wantRunning)
		if len(convergeErrs) > 0 {
			return errors.Join(convergeErrs...)
		}
		if converged {
			return nil
		}
		if !c.now().Before(deadline) {
			return fmt.Errorf("service %q did not converge to running=%v within %s", name, wantRunning, timeout)
		}
		if err := c.sleep(ctx, convergencePollInterval); err != nil {
			return fmt.Errorf("wait for service %q: %w", name, err)
		}
	}
}

func (c *Client) convergenceDeadline(ctx context.Context, timeout time.Duration) time.Time {
	deadline := c.now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		return contextDeadline
	}
	return deadline
}

func (c *Client) convergeServiceContainers(ctx context.Context, name string, containers []ContainerInfo, wantRunning bool) (bool, []error) {
	converged := true
	errs := []error{}
	for _, ctr := range containers {
		if wantRunning {
			switch {
			case ctr.Restarting:
				errs = append(errs, restartingContainerError(name, ctr))
			case ctr.Paused:
				errs = append(errs, pausedContainerError(name, ctr))
			case isTerminalContainerState(ctr):
				errs = append(errs, terminalContainerStateError(name, ctr))
			case !ctr.Running:
				converged = false
			}
			continue
		}
		if isTerminalContainerState(ctr) {
			errs = append(errs, terminalContainerStateError(name, ctr))
			continue
		}
		if ctr.cleanlyStopped() {
			continue
		}
		converged = false
		if ctr.Running || ctr.Paused || ctr.Restarting {
			if err := c.stopContainer(ctx, ctr, name); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return converged, errs
}

// ServiceIsRunning reports whether any container of the service is running or active.
func ServiceIsRunning(services []ServiceInfo, name string) (bool, bool) {
	service, ok := FindService(services, name)
	if !ok {
		return false, false
	}
	for _, ctr := range service.Containers {
		if ctr.Active() {
			return true, true
		}
	}
	return false, true
}
