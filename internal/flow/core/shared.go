package core

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

// MaxExtractGlobalsBytes bounds the postgres globals stream accepted during
// dump validation and extraction.
const MaxExtractGlobalsBytes = 16 << 20

// CountingWriter counts bytes written to it.
type CountingWriter struct {
	Count int64
}

func (w *CountingWriter) Write(data []byte) (int, error) {
	w.Count += int64(len(data))
	return len(data), nil
}

// StoreProbe verifies S3 conditional writes are supported before mutation.
func (r *Runtime) StoreProbe(ctx context.Context) error {
	store := r.StateStore()
	if store == nil {
		return fmt.Errorf("S3 state store unavailable")
	}
	probeID := s3store.NewRunID(time.Now().UTC()) + "-" + fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	return store.ProbeConditionalWrite(ctx, s3store.ProbeKey(probeID))
}

// CleanupDetachedRunner is the detached cleanup entry point; tests may replace it.
var CleanupDetachedRunner = RunCleanupDetached

// AppendUnique appends value when it is not already present.
func AppendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

// UncloudServiceRunning reports whether a service exists and is running.
func UncloudServiceRunning(services []uncloudx.ServiceInfo, name string) (bool, bool) {
	return uncloudx.ServiceIsRunning(services, name)
}

// DriverRuntime builds the driver runtime for a flow runtime.
func DriverRuntime(rt *Runtime) drivers.Runtime {
	return DriverRuntimeWithReadOnly(rt, rt.ResticReadOnly)
}

// DriverRuntimeForLease builds the driver runtime fenced by lease.
func DriverRuntimeForLease(rt *Runtime, lease *s3store.Lease) drivers.Runtime {
	runtime := DriverRuntime(rt)
	if lease != nil {
		runtime.VerifyLease = lease.Verify
	}
	return runtime
}

// DriverRuntimeWithReadOnly builds the driver runtime with an optional read-only restic view.
func DriverRuntimeWithReadOnly(rt *Runtime, readOnly bool) drivers.Runtime {
	restic := rt.Restic
	if restic != nil && readOnly && !restic.Repo.ReadOnly {
		copied := *restic
		copied.Repo.ReadOnly = true
		restic = &copied
	}
	return drivers.Runtime{
		Cfg: rt.Config, Project: rt.SourceProject, EnvName: rt.SourceEnv,
		UC: rt.UC, Docker: rt.Docker, Restic: restic,
		ReadOnly: readOnly, ScratchDir: rt.ScratchDir, Warn: rt.Logf,
	}
}

// LeaseTTL resolves the configured operation lease TTL.
func LeaseTTL(cfg *config.Config) time.Duration {
	ttl, err := config.ParseDuration(cfg.Lease.TTL)
	if err != nil {
		return 15 * time.Minute
	}
	return ttl
}

// LeaseError wraps err with lease-loss evidence when the lease was lost.
func LeaseError(lease *s3store.Lease, err error) error {
	if err == nil {
		return nil
	}
	if lease != nil {
		if lost := lease.Err(); lost != nil {
			return fmt.Errorf("%w: %v", lost, err)
		}
	}
	return err
}

// VerifyCoordinator refuses cluster-mutating operations off the coordinator host.
func VerifyCoordinator(rt *Runtime) error {
	if rt.LocalMachine == nil {
		return fmt.Errorf("local uncloud machine identity is unavailable")
	}
	if rt.LocalMachine.Name == "" {
		return fmt.Errorf("local uncloud machine is not initialized")
	}
	if rt.LocalMachine.Name != rt.Config.Project.Coordinator {
		return fmt.Errorf("local machine %q is not configured coordinator %q; refusing cluster-mutating operation", rt.LocalMachine.Name, rt.Config.Project.Coordinator)
	}
	return nil
}

// StaleQuiesceFailure reports that stale quiesce state blocked or required cleanup.
type StaleQuiesceFailure struct {
	Cause           error
	CleanupRequired bool
	Services        []string
}

func (e *StaleQuiesceFailure) Error() string { return e.Cause.Error() }

func (e *StaleQuiesceFailure) Unwrap() error { return e.Cause }

// MergeStaleResources carries remaining stale scratch and safety resources into state.
func MergeStaleResources(state, stale *s3store.QuiesceState, remainingScratch []string) {
	if state == nil || stale == nil {
		return
	}
	for _, resource := range remainingScratch {
		state.ScratchResources = AppendUnique(state.ScratchResources, resource)
	}
	for _, resource := range stale.SafetyResources {
		state.SafetyResources = AppendUnique(state.SafetyResources, resource)
	}
}

// MergeStaleCleanupResources carries remaining stale cleanup resources into state.
func MergeStaleCleanupResources(state, stale *s3store.QuiesceState, remainingScratch, remainingSafety []string) {
	if state == nil || stale == nil {
		return
	}
	for _, resource := range remainingScratch {
		state.ScratchResources = AppendUnique(state.ScratchResources, resource)
	}
	for _, resource := range remainingSafety {
		state.SafetyResources = AppendUnique(state.SafetyResources, resource)
	}
}

// QuiesceStartRequiredWithRetry starts quiesced services with bounded retries.
func (rt *Runtime) QuiesceStartRequiredWithRetry(ctx context.Context, services []string, timeout time.Duration) error {
	return rt.QuiesceStartRequiredWithRetryAndPrior(ctx, services, nil, timeout)
}

// QuiesceStartRequiredWithRetryAndPrior starts recorded prior-running containers
// with bounded retries and stops retrying on Restarting fail-fast.
func (rt *Runtime) QuiesceStartRequiredWithRetryAndPrior(ctx context.Context, services []string, priorRunningContainers map[string][]string, timeout time.Duration) error {
	var lastErr error
	for attempt := range 3 {
		startCtx, cancel := context.WithTimeout(ctx, timeout)
		lastErr = rt.QuiesceStartRequiredServicesWithPrior(startCtx, services, priorRunningContainers, timeout)
		cancel()
		if lastErr == nil {
			return nil
		}
		if errors.Is(lastErr, uncloudx.ErrContainerRestarting) {
			return lastErr
		}
		if attempt < 2 {
			if err := rt.RetrySleepDelay(ctx, time.Duration(attempt+1)*500*time.Millisecond); err != nil {
				return err
			}
		}
	}
	return lastErr
}

var leaseReleaseRetryDelays = []time.Duration{
	200 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
	2 * time.Second,
	4 * time.Second,
}

// ReleaseLeaseBounded releases the lease with bounded retries.
func ReleaseLeaseBounded(ctx context.Context, rt *Runtime, lease *s3store.Lease) error {
	if lease == nil {
		return nil
	}
	lease.StopHeartbeat()
	var lastErr error
	for attempt := 0; attempt <= len(leaseReleaseRetryDelays); attempt++ {
		if attempt > 0 {
			delay := leaseReleaseRetryDelays[attempt-1]
			if sleepErr := rt.RetrySleepDelay(context.WithoutCancel(ctx), delay); sleepErr != nil {
				return lastErr
			}
		}
		lastErr = ReleaseLeaseFresh(ctx, rt, lease)
		if lastErr == nil {
			return nil
		}
		if errors.Is(lastErr, s3store.ErrLeaseLost) {
			return lastErr
		}
	}
	return lastErr
}

// IsNotFound reports whether err is a store not-found error.
func IsNotFound(err error) bool {
	return errors.Is(err, s3store.ErrNotFound)
}

// LatestValidCommittedRun returns the newest valid committed run record.
func LatestValidCommittedRun(entries []s3store.RecordEntry) *s3store.RecordEntry {
	for index := range entries {
		if entries[index].Valid && entries[index].Record.Status == s3store.RunStatusCommitted {
			return &entries[index]
		}
	}
	return nil
}
