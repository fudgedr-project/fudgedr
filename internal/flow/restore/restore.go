package restore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/metrics"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// RestoreOptions controls restore/recover/live-drill execution.
type RestoreOptions struct {
	RunID                    string
	Map                      map[string]string
	AllowUnbacked            bool
	AllowMajorVersionUpgrade bool
	Components               []string
	DryRun                   bool
	Plan                     bool
	SkipPreflight            bool
	Profile                  string
	Operation                string
	Finalize                 func(context.Context, *RestoreResult) error
}

// ComponentMapping is one source-to-target mapping.
type ComponentMapping struct {
	Source     string `json:"source"`
	Target     string `json:"target"`
	Host       string `json:"host"`
	Type       string `json:"type"`
	SnapshotID string `json:"snapshot_id"`
	MediaKind  string `json:"media_kind"`
}

// PreflightSummary is the plan-visible preflight outcome.
type PreflightSummary struct {
	Component    string `json:"component"`
	Host         string `json:"host"`
	Type         string `json:"type"`
	OK           bool   `json:"ok"`
	SnapshotSize int64  `json:"snapshot_size,omitempty"`
	Detail       string `json:"detail,omitempty"`
	Error        string `json:"error,omitempty"`
}

// RestorePlan is the read-only mapping/unmatched/preflight plan.
type RestorePlan struct {
	SourceRunID              string             `json:"source_run_id"`
	Profile                  string             `json:"profile"`
	AllowUnbacked            bool               `json:"allow_unbacked,omitempty"`
	AllowMajorVersionUpgrade bool               `json:"allow_major_version_upgrade,omitempty"`
	UnmatchedTargetsBehavior string             `json:"unmatched_targets_behavior,omitempty"`
	Mapping                  []ComponentMapping `json:"mapping"`
	UnmatchedSource          []string           `json:"unmatched_source,omitempty"`
	UnmatchedTarget          []string           `json:"unmatched_target,omitempty"`
	Preflight                []PreflightSummary `json:"preflight"`
	Blockers                 []string           `json:"blockers,omitempty"`
	Warnings                 []string           `json:"warnings,omitempty"`
}

// RestoreResult is the restore/recover/live-drill result.
type RestoreResult struct {
	DryRun                  bool                  `json:"dry_run,omitempty"`
	Profile                 string                `json:"profile"`
	Success                 bool                  `json:"success"`
	SourceRunID             string                `json:"source_run_id"`
	Plan                    *RestorePlan          `json:"plan,omitempty"`
	MutatedComponents       []string              `json:"mutated_components,omitempty"`
	SafetyCopies            []string              `json:"safety_copies,omitempty"`
	Lifecycle               string                `json:"lifecycle,omitempty"`
	Checks                  []s3store.CheckResult `json:"checks,omitempty"`
	Verification            s3store.Verification  `json:"verification"`
	VerificationCompletedAt string                `json:"verification_completed_at,omitempty"`
	Warnings                []string              `json:"warnings,omitempty"`
	Error                   string                `json:"error,omitempty"`
}

type MappedTarget struct {
	TargetName   string
	Driver       config.DriverConfig
	Source       s3store.ComponentRecord
	Outcome      *drivers.PreflightOutcome
	AllowStopped bool
}

// RunRestore executes restore or recover.
func RunRestore(ctx context.Context, rt *Runtime, opts RestoreOptions) (result *RestoreResult, retErr error) {
	if !opts.DryRun {
		defer beginRestoreAttemptMetrics(rt, opts, time.Now().UTC(), &result, &retErr)()
	}
	if err := core.RequireRestic(rt); err != nil {
		return nil, err
	}

	if err := core.VerifyCoordinator(rt); err != nil {
		return nil, err
	}
	if opts.Profile == "" {
		opts.Profile = config.ProfileRestore
	}
	ctx, cancel := context.WithTimeout(ctx, rt.RestoreDeadline())
	defer cancel()
	result = &RestoreResult{Profile: opts.Profile, DryRun: opts.DryRun, Verification: s3store.Verification{OK: false}}
	initialAllowStopped, staleBlocker, staleReadErr := InspectStaleRestoreState(ctx, rt)
	if staleReadErr != nil {
		return result, staleReadErr
	}
	targets, dryRun, err := prepareRestorePlan(ctx, rt, opts, result, initialAllowStopped, staleBlocker)
	if err != nil {
		if initialAllowStopped && !opts.DryRun {
			if cleanupErr := cleanupStaleStateBeforePreflightFailure(ctx, rt, opts, result); cleanupErr != nil {
				return result, fmt.Errorf("%w; stale state cleanup after preflight failure: %v", err, cleanupErr)
			}
		}
		return result, err
	}
	if result.SourceRunID != "" {
		opts.RunID = result.SourceRunID
	}
	if dryRun {
		result.Success = true
		result.DryRun = true
		return result, nil
	}
	opRunID := s3store.NewRunID(time.Now().UTC())
	operation := opts.Operation
	if operation == "" {
		operation = opts.Profile
	}
	owner := s3store.NewOwner("fudge-" + rt.LocalMachine.Name)
	LeaseStore := rt.LeaseStore()
	if LeaseStore == nil {
		return result, fmt.Errorf("S3 store unavailable for lease")
	}
	lease, err := core.AcquireLeaseWithExclusion(ctx, rt, LeaseStore, owner, opRunID, operation, core.LeaseTTL(rt.Config))
	if err != nil {
		return result, err
	}
	ctx = lease.StartHeartbeat(ctx)
	rt.SetActiveLease(lease)
	defer func() {
		rt.SetActiveLease(nil)
		lease.StopHeartbeat()
	}()
	state := s3store.QuiesceState{
		Project: rt.SourceProject, Env: rt.SourceEnv, RunID: opRunID,
		Operation: operation, TargetContext: rt.Config.UncloudContext,
		Services: RestoreQuiesceServices(rt.Config, targets), Phase: s3store.PhasePrepared,
		Mutated: false, Owner: owner, Coordinator: rt.LocalMachine.Name,
		OperationID: opRunID,
	}
	return RunRestoreUnderLease(ctx, rt, lease, opts, result, targets, &state, opRunID)
}

func RunRestoreUnderLease(ctx context.Context, rt *Runtime, lease *s3store.Lease, opts RestoreOptions, result *RestoreResult, targets []MappedTarget, state *s3store.QuiesceState, opRunID string) (*RestoreResult, error) {
	cleanupServices := []string{}
	if err := SyncRestoreStateETag(ctx, rt, state); err != nil {
		return FinishRestore(ctx, rt, lease, state, result, opts, cleanupServices, core.LeaseError(lease, err), false, nil)
	}
	staleCleanupPending, staleReadErr := StalePreMutationCleanupPending(ctx, rt)
	if staleReadErr != nil {
		return FinishRestore(ctx, rt, lease, state, result, opts, cleanupServices, core.LeaseError(lease, staleReadErr), false, nil)
	}
	if err := revalidateTargetsUnderLease(ctx, rt, targets, opts.Profile, staleCleanupPending, opts.AllowMajorVersionUpgrade, opts.RunID); err != nil {
		cleanupPending, cleanupErr := HandleRevalidationFailure(ctx, rt, lease, state, staleCleanupPending)
		if cleanupErr != nil {
			err = fmt.Errorf("%w; stale state cleanup: %v", err, cleanupErr)
		}
		if cleanupPending {
			result.Success = false
			result.Error = core.RedactText(rt, err.Error())
			result.Lifecycle = "services_starting_detached"
			if state.Operation == s3store.OperationRecover {
				result.Lifecycle = "services_stop_failed"
			}
			return result, err
		}
		return FinishRestore(ctx, rt, lease, state, result, opts, cleanupServices, core.LeaseError(lease, err), false, nil)
	}
	staleCleanupPerformed, err := handleRestoreStaleState(ctx, rt, lease, opts, result, state, cleanupServices)
	if err != nil {
		return result, err
	}
	if err := SyncRestoreStateETag(ctx, rt, state); err != nil {
		return FinishRestore(ctx, rt, lease, state, result, opts, cleanupServices, core.LeaseError(lease, err), false, nil)
	}
	if err := revalidateAfterStaleCleanup(ctx, rt, targets, opts, staleCleanupPending, staleCleanupPerformed); err != nil {
		return FinishRestore(ctx, rt, lease, state, result, opts, cleanupServices, core.LeaseError(lease, err), false, nil)
	}
	if err := PersistRestoreState(ctx, rt, lease, state, s3store.PhasePrepared); err != nil {
		return FinishRestore(ctx, rt, lease, state, result, opts, cleanupServices, core.LeaseError(lease, err), false, nil)
	}
	stoppedServices, err := restoreQuiesceStop(ctx, rt, lease, state, targets, opts.Profile)
	if err != nil {
		return FinishRestore(ctx, rt, lease, state, result, opts, stoppedServices, core.LeaseError(lease, err), false, nil)
	}
	cleanupServices = stoppedServices
	if err := PersistRestoreState(ctx, rt, lease, state, s3store.PhaseStaging); err != nil {
		return FinishRestore(ctx, rt, lease, state, result, opts, cleanupServices, core.LeaseError(lease, err), false, nil)
	}
	outcomes, err := restoreComponents(ctx, rt, lease, state, result, targets, opts, opRunID)
	if err != nil {
		return FinishRestore(ctx, rt, lease, state, result, opts, cleanupServices, core.LeaseError(lease, err), false, nil)
	}
	result.VerificationCompletedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := CompleteRestoreAfterComponents(ctx, rt, lease, state, result, opts, cleanupServices); err != nil {
		return FinishRestore(ctx, rt, lease, state, result, opts, cleanupServices, core.LeaseError(lease, err), false, nil)
	}
	safetyCleanup := func(cleanupCtx context.Context) error {
		return cleanupRetainedSafety(cleanupCtx, rt, lease, state, result, targets, outcomes, opts, opRunID)
	}
	result.Success = true
	result.Verification.OK = true
	return FinishRestore(ctx, rt, lease, state, result, opts, cleanupServices, nil, false, safetyCleanup)
}

func revalidateAfterStaleCleanup(ctx context.Context, rt *Runtime, targets []MappedTarget, opts RestoreOptions, staleCleanupPending, staleCleanupPerformed bool) error {
	if !staleCleanupPending && !staleCleanupPerformed {
		return nil
	}
	return revalidateTargetsUnderLease(ctx, rt, targets, opts.Profile, false, opts.AllowMajorVersionUpgrade, opts.RunID)
}

func handleRestoreStaleState(ctx context.Context, rt *Runtime, lease *s3store.Lease, opts RestoreOptions, result *RestoreResult, state *s3store.QuiesceState, cleanupServices []string) (bool, error) {
	cleanupPerformed, err := recoverRestoreStaleQuiesce(ctx, rt, lease, state)
	if err != nil {
		var staleFailure *core.StaleQuiesceFailure
		if errors.As(err, &staleFailure) && staleFailure.CleanupRequired {
			_, finishErr := FinishRestore(ctx, rt, lease, state, result, opts, staleFailure.Services, core.LeaseError(lease, err), false, nil)
			return cleanupPerformed, finishErr
		}
		result.Lifecycle = "stale_state_fail_closed"
		_, finishErr := FinishRestore(ctx, rt, lease, state, result, opts, cleanupServices, core.LeaseError(lease, err), true, nil)
		return cleanupPerformed, finishErr
	}
	return cleanupPerformed, nil
}

// recoverStaleQuiesce mirrors the stale-state protocol against the live control
// state store while the production lease remains on rt.Store.
func RecoverRestoreStaleQuiesce(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState) error {
	_, err := recoverRestoreStaleQuiesce(ctx, rt, lease, state)
	return err
}

func recoverRestoreStaleQuiesce(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState) (bool, error) {
	StateStore := rt.StateStore()
	stale, _, err := rt.LoadQuiesceStateWithETag(ctx, StateStore)
	if err != nil {
		return false, &core.StaleQuiesceFailure{Cause: err}
	}
	leaseInfo, _, err := s3store.LoadLease(ctx, rt.LeaseStore())
	if err != nil {
		return false, &core.StaleQuiesceFailure{Cause: err}
	}
	now, err := rt.LeaseStore().Now(ctx)
	if err != nil {
		return false, &core.StaleQuiesceFailure{Cause: fmt.Errorf("stale state server time: %w", err)}
	}
	action, reason := s3store.ClassifyStaleStateFor(stale, rt.Config.UncloudContext, leaseInfo, now)
	switch action {
	case s3store.StaleNone:
		return false, nil
	case s3store.StaleFailClosed:
		return false, &core.StaleQuiesceFailure{Cause: fmt.Errorf("stale quiesce state requires operator action: %s", reason)}
	case s3store.StaleCleanupStart:
		return true, RecoverStaleCleanupState(ctx, rt, lease, state, stale, reason)
	default:
		return false, nil
	}
}

func RecoverStaleCleanupState(ctx context.Context, rt *Runtime, lease *s3store.Lease, state, stale *s3store.QuiesceState, reason string) error {
	services := []string{}
	if s3store.StateMayHaveStoppedServices(*stale) {
		if restartServices := stale.ServicesToRestart(); len(restartServices) > 0 {
			services = append([]string{}, restartServices...)
		}
	}
	if err := lease.Verify(ctx); err != nil {
		return &core.StaleQuiesceFailure{Cause: err}
	}
	if len(services) > 0 {
		if err := rt.QuiesceStartRequiredServicesWithPrior(ctx, services, stale.RestartPriorRunningContainers(), 2*time.Minute); err != nil {
			core.MergeStaleResources(state, stale, stale.ScratchResources)
			return staleCleanupFailure(state, stale, fmt.Errorf("recover stale quiesce state: %w", err), services)
		}
	}
	if err := lease.Verify(ctx); err != nil {
		core.MergeStaleResources(state, stale, stale.ScratchResources)
		return staleCleanupFailure(state, stale, fmt.Errorf("lease fencing before stale state update: %w", err), services)
	}
	cleanupReq := core.BuildCleanupRequest(rt, *stale, lease, reason)
	host, hostErr := core.CleanupHost(rt, cleanupReq)
	if hostErr != nil {
		return staleCleanupFailure(state, stale, fmt.Errorf("recover stale quiesce state: %w", hostErr), services)
	}
	remainingScratch, remainingSafety, cleanupErr := core.CleanupRequestResources(ctx, rt, host, cleanupReq, !cleanupReq.Mutated)
	core.MergeStaleCleanupResources(state, stale, remainingScratch, remainingSafety)
	stale.ScratchResources = append([]string{}, remainingScratch...)
	stale.SafetyResources = append([]string{}, remainingSafety...)
	if cleanupErr != nil {
		recordStalePriorRunning(state, stale)
		return persistStaleCleanupFailure(ctx, rt, lease, stale, cleanupErr, services)
	}
	if cleanupErr := drivers.CleanupSpoolDirFor(core.DriverRuntime(rt), stale.RunID); cleanupErr != nil {
		rt.Logf("warning: cleanup stale spool directory: %v", cleanupErr)
	}
	if cleanupErr := core.CleanupPeerSpoolDirs(ctx, rt, cleanupReq, stale.RunID); cleanupErr != nil {
		rt.Logf("warning: cleanup stale peer spool directories: %v", cleanupErr)
	}
	stale.Phase = s3store.PhaseComplete
	stale.Lifecycle = "stale_quiesce_recovered"
	stale.Error = ""
	if err := saveRestoreStaleState(ctx, rt, lease, stale); err != nil {
		return staleCleanupFailure(state, stale, fmt.Errorf("save recovered stale state: %w", err), services)
	}
	return nil
}

func recordStalePriorRunning(state, stale *s3store.QuiesceState) {
	if state == nil || stale == nil {
		return
	}
	state.Services = append([]string{}, stale.Services...)
	state.PriorRunningRecorded = stale.PriorRunningRecorded
	state.PriorRunningServices = append([]string{}, stale.PriorRunningServices...)
	state.PriorRunningContainers = s3store.ClonePriorRunningContainers(stale.PriorRunningContainers)
}

func staleCleanupFailure(state, stale *s3store.QuiesceState, cause error, services []string) error {
	recordStalePriorRunning(state, stale)
	return &core.StaleQuiesceFailure{Cause: cause, CleanupRequired: true, Services: services}
}

func persistStaleCleanupFailure(ctx context.Context, rt *Runtime, lease *s3store.Lease, stale *s3store.QuiesceState, cleanupErr error, services []string) error {
	stale.Phase = s3store.PhaseFailed
	stale.Lifecycle = "stale_quiesce_cleanup_failed"
	stale.Error = cleanupErr.Error()
	if saveErr := saveRestoreStaleState(ctx, rt, lease, stale); saveErr != nil {
		return &core.StaleQuiesceFailure{Cause: fmt.Errorf("persist stale cleanup failure state: %w; cleanup: %v", saveErr, cleanupErr), CleanupRequired: true, Services: services}
	}
	return &core.StaleQuiesceFailure{Cause: fmt.Errorf("stale quiesce cleanup failed: %w", cleanupErr), CleanupRequired: true, Services: services}
}

func recoverStaleStateBounded(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.CleanupTimeout)
	defer cancel()
	return RecoverRestoreStaleQuiesce(cleanupCtx, rt, lease, state)
}

func HandleRevalidationFailure(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, staleCleanupPending bool) (bool, error) {
	if !staleCleanupPending {
		return false, nil
	}
	cleanupErr := recoverStaleStateBounded(ctx, rt, lease, state)
	if cleanupErr == nil {
		return false, nil
	}
	var staleFailure *core.StaleQuiesceFailure
	if !errors.As(cleanupErr, &staleFailure) || !staleFailure.CleanupRequired {
		return false, cleanupErr
	}
	releaseLease, detachedErr := runDetachedPreflightStaleCleanup(ctx, core.CleanupWaitContext(lease, ctx), rt, lease, state, staleFailure.Services, cleanupErr)
	return !releaseLease, detachedErr
}

func saveRestoreStaleState(ctx context.Context, rt *Runtime, lease *s3store.Lease, stale *s3store.QuiesceState) error {
	if err := lease.Verify(ctx); err != nil {
		return err
	}
	stale.LeaseGeneration = lease.Generation()
	core.RedactQuiesceState(rt, stale)
	if err := rt.SaveQuiesceState(ctx, rt.StateStore(), stale); err != nil {
		if errors.Is(err, s3store.ErrPrecondition) {
			return fmt.Errorf("%w: stale quiesce state CAS conflict: %v", s3store.ErrLeaseLost, err)
		}
		return err
	}
	return nil
}

func cleanupStaleStateBeforePreflightFailure(ctx context.Context, rt *Runtime, opts RestoreOptions, result *RestoreResult) error {
	waitCtx := ctx
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.CleanupTimeout)
	defer cancel()
	opRunID := s3store.NewRunID(time.Now().UTC())
	operation := opts.Operation
	if operation == "" {
		operation = opts.Profile
	}
	owner := s3store.NewOwner("fudge-" + rt.LocalMachine.Name)
	lease, err := core.AcquireLeaseWithExclusion(cleanupCtx, rt, rt.LeaseStore(), owner, opRunID, operation, core.LeaseTTL(rt.Config))
	if err != nil {
		return fmt.Errorf("acquire lease for stale cleanup: %w", err)
	}
	cleanupCtx = lease.StartHeartbeat(cleanupCtx)
	rt.SetActiveLease(lease)
	defer func() {
		rt.SetActiveLease(nil)
		lease.StopHeartbeat()
	}()
	state := &s3store.QuiesceState{
		Project: rt.SourceProject, Env: rt.SourceEnv, RunID: opRunID,
		Operation: operation, TargetContext: rt.Config.UncloudContext,
		Services: append([]string{}, rt.Config.Quiesce.Services...), Phase: s3store.PhasePrepared,
		Owner: owner, Coordinator: rt.LocalMachine.Name, OperationID: opRunID,
	}
	cleanupErr := RecoverRestoreStaleQuiesce(cleanupCtx, rt, lease, state)
	releaseLease := true
	var staleFailure *core.StaleQuiesceFailure
	if errors.As(cleanupErr, &staleFailure) && staleFailure.CleanupRequired {
		releaseLease, cleanupErr = runDetachedPreflightStaleCleanup(cleanupCtx, waitCtx, rt, lease, state, staleFailure.Services, cleanupErr)
	}
	if releaseLease {
		if releaseErr := core.ReleaseLeaseBounded(cleanupCtx, rt, lease); releaseErr != nil {
			if cleanupErr == nil {
				return fmt.Errorf("release stale cleanup lease: %w", releaseErr)
			}
			return fmt.Errorf("%w; release stale cleanup lease: %v", cleanupErr, releaseErr)
		}
	}
	_ = result
	return cleanupErr
}

func runDetachedPreflightStaleCleanup(ctx, waitCtx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, services []string, cause error) (bool, error) {
	lifecycle := "pre_mutation_cleanup"
	state.Lifecycle = lifecycle
	state.Error = cause.Error()
	persistRestoreFailureState(ctx, rt, lease, state, false)
	req := core.BuildCleanupRequest(rt, *state, lease, cause.Error())
	req.Services = append([]string{}, services...)
	req.ServicesStopped = len(services) > 0
	req.Lifecycle = lifecycle
	req.OwnershipLost = RestoreLeaseLost(ctx, rt, lease)
	if lease != nil {
		lease.StopHeartbeat()
	}
	cleanupErr := core.CleanupDetachedRunner(waitCtx, req, true)
	if cleanupErr == nil {
		return true, cause
	}
	var pending *CleanupPendingError
	if errors.As(cleanupErr, &pending) {
		return false, fmt.Errorf("%w; %v", cause, cleanupErr)
	}
	return true, fmt.Errorf("%w; stale cleanup: %v", cause, cleanupErr)
}

func SyncRestoreStateETag(ctx context.Context, rt *Runtime, state *s3store.QuiesceState) error {
	_, etag, err := rt.LoadQuiesceStateWithETag(ctx, rt.StateStore())
	if err != nil {
		return err
	}
	state.ETag = etag
	return nil
}

func PersistRestoreState(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, phase string) error {
	if err := lease.Verify(ctx); err != nil {
		return fmt.Errorf("lease fencing before quiesce state write: %w", err)
	}
	state.Phase = phase
	state.LeaseGeneration = lease.Generation()
	core.RedactQuiesceState(rt, state)
	if err := rt.SaveQuiesceState(ctx, rt.StateStore(), state); err != nil {
		if errors.Is(err, s3store.ErrPrecondition) {
			return fmt.Errorf("save quiesce state (%s): %w: %v", phase, s3store.ErrLeaseLost, err)
		}
		return fmt.Errorf("save quiesce state (%s): %w", phase, err)
	}
	return nil
}

func CompleteRestoreAfterComponents(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, opts RestoreOptions, cleanupServices []string) error {
	if opts.Profile == config.ProfileRecover {
		result.Lifecycle = "app_left_stopped"
		state.Lifecycle = "app_left_stopped"
		return PersistRestoreState(ctx, rt, lease, state, s3store.PhaseStarting)
	}
	if err := PersistRestoreState(ctx, rt, lease, state, s3store.PhaseStarting); err != nil {
		return err
	}
	if err := QuiesceStartRestore(ctx, rt, state); err != nil {
		if !RestoreLeaseOwnedForWrites(ctx, rt, lease) {
			result.Lifecycle = "lease_lost"
			return core.LeaseError(lease, err)
		}
		stopErr := StopRestoreServicesAfterFailure(ctx, rt, RestoreStateServices(rt, state))
		lifecycle := "services_left_stopped"
		state.Error = err.Error()
		if stopErr != nil {
			lifecycle = "services_stop_failed"
			state.Error = fmt.Sprintf("%v; stop services after failed start: %v", err, stopErr)
		}
		result.Lifecycle = lifecycle
		state.Lifecycle = lifecycle
		freshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
		_ = PersistRestoreState(freshCtx, rt, lease, state, s3store.PhaseFailed)
		cancel()
		if stopErr != nil {
			return fmt.Errorf("%w; stop services: %v", err, stopErr)
		}
		return err
	}
	result.Lifecycle = "services_restarted"
	state.Lifecycle = "services_restarted"
	return PersistRestoreState(ctx, rt, lease, state, s3store.PhaseStarting)
}

// stopRestoreServicesAfterFailure stops every configured service under a fresh
// bounded context and verifies none remain running.
func StopRestoreServicesAfterFailure(ctx context.Context, rt *Runtime, services []string) error {
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.CleanupTimeout)
	defer cancel()
	var errs []error
	if err := rt.QuiesceStopServicesPartial(stopCtx, services, true, config.QuiesceStopBudget); err != nil {
		errs = append(errs, fmt.Errorf("quiesce stop: %w", err))
	}
	all, err := rt.ListQuiesceServices(stopCtx)
	if err != nil {
		errs = append(errs, fmt.Errorf("verify services stopped: %w", err))
		return errors.Join(errs...)
	}
	running := []string{}
	for _, serviceName := range services {
		if isRunning, exists := core.UncloudServiceRunning(all, serviceName); exists && isRunning {
			running = append(running, serviceName)
		}
	}
	if len(running) > 0 {
		errs = append(errs, fmt.Errorf("services still running after stop: %s", strings.Join(running, ", ")))
	}
	return errors.Join(errs...)
}

func StalePreMutationCleanupPending(ctx context.Context, rt *Runtime) (bool, error) {
	pending, _, err := InspectStaleRestoreState(ctx, rt)
	return pending, err
}

func InspectStaleRestoreState(ctx context.Context, rt *Runtime) (bool, string, error) {
	if rt == nil || rt.StateStore() == nil || rt.Config == nil {
		return false, "", nil
	}
	stale, _, err := rt.LoadQuiesceStateWithETag(ctx, rt.StateStore())
	if err != nil {
		return false, "", fmt.Errorf("load stale quiesce state: %w", err)
	}
	if stale == nil {
		return false, "", nil
	}
	if rt.LeaseStore() == nil {
		return false, "", fmt.Errorf("load stale restore lease: store unavailable")
	}
	leaseInfo, _, leaseErr := s3store.LoadLease(ctx, rt.LeaseStore())
	if leaseErr != nil {
		return false, "", fmt.Errorf("load stale restore lease: %w", leaseErr)
	}
	now, nowErr := rt.LeaseStore().Now(ctx)
	if nowErr != nil {
		return false, "", fmt.Errorf("load stale restore server time: %w", nowErr)
	}
	action, reason := s3store.ClassifyStaleStateFor(stale, rt.Config.UncloudContext, leaseInfo, now)
	switch action {
	case s3store.StaleCleanupStart:
		return true, "stale quiesce state requires cleanup before mutation", nil
	case s3store.StaleFailClosed:
		return false, "stale quiesce state requires operator action: " + reason, nil
	default:
		return false, "", nil
	}
}

func prepareRestorePlan(ctx context.Context, rt *Runtime, opts RestoreOptions, result *RestoreResult, allowStopped bool, staleBlocker string) ([]MappedTarget, bool, error) {
	entries, err := restorePlanRunEntries(ctx, rt, opts.RunID)
	if err != nil {
		result.Plan = dryRunBlockerPlan(opts, staleBlocker, err)
		result.Error = err.Error()
		return nil, false, err
	}
	selected, err := s3store.SelectRun(entries, opts.RunID)
	if err != nil {
		result.Plan = dryRunBlockerPlan(opts, staleBlocker, err)
		result.Error = err.Error()
		return nil, false, err
	}
	result.SourceRunID = selected.Record.RunID
	mappings, unmatchedSource, unmatchedTarget, err := MapComponentsSelected(rt.Config, selected.Record, opts.Map, opts.AllowUnbacked, opts.Components)
	if err != nil {
		plan := BuildRestorePlan(selected.Record.RunID, opts, nil, nil, nil, nil)
		plan.Blockers = append(plan.Blockers, err.Error())
		appendDryRunStaleBlocker(opts, plan, staleBlocker)
		result.Plan = plan
		result.Error = err.Error()
		return nil, false, err
	}
	targets := BuildMappedTargets(rt.Config, selected.Record, mappings)
	if opts.SkipPreflight {
		if !opts.DryRun {
			return nil, false, fmt.Errorf("skip-preflight requires dry-run")
		}
		plan := BuildRestorePlan(selected.Record.RunID, opts, mappings, unmatchedSource, unmatchedTarget, nil)
		if len(unmatchedSource) > 0 {
			warning := "unmatched source snapshots ignored: " + strings.Join(unmatchedSource, ", ")
			result.Warnings = append(result.Warnings, warning)
			plan.Warnings = append(plan.Warnings, warning)
		}
		appendDryRunStaleBlocker(opts, plan, staleBlocker)
		result.Plan = plan
		if staleBlocker != "" {
			err := fmt.Errorf("%s", staleBlocker)
			result.Error = err.Error()
			return nil, false, err
		}
		return targets, true, nil
	}
	outcomes, preflightSummaries, err := preflightTargets(ctx, rt, targets, opts.Profile, allowStopped, opts.AllowMajorVersionUpgrade, selected.Record.RunID)
	plan := BuildRestorePlan(selected.Record.RunID, opts, mappings, unmatchedSource, unmatchedTarget, preflightSummaries)
	if len(unmatchedSource) > 0 {
		warning := "unmatched source snapshots ignored: " + strings.Join(unmatchedSource, ", ")
		result.Warnings = append(result.Warnings, warning)
		plan.Warnings = append(plan.Warnings, warning)
	}
	if err != nil {
		for _, summary := range preflightSummaries {
			if summary.Error != "" {
				plan.Blockers = append(plan.Blockers, fmt.Sprintf("preflight %s: %s", summary.Component, summary.Error))
			}
		}
		appendDryRunStaleBlocker(opts, plan, staleBlocker)
		result.Plan = plan
		result.Error = err.Error()
		return nil, false, err
	}
	appendDryRunStaleBlocker(opts, plan, staleBlocker)
	result.Plan = plan
	if opts.DryRun && staleBlocker != "" {
		err := fmt.Errorf("%s", staleBlocker)
		result.Error = err.Error()
		return nil, false, err
	}
	for index := range targets {
		targets[index].Outcome = outcomes[targets[index].TargetName]
		targets[index].AllowStopped = allowStopped
	}
	return targets, opts.DryRun, nil
}

func restorePlanRunEntries(ctx context.Context, rt *Runtime, runID string) ([]s3store.RecordEntry, error) {
	if runID != "" {
		entry, err := s3store.LoadRunRecordWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys, runID)
		if err != nil {
			return nil, fmt.Errorf("load run record %q: %w", runID, err)
		}
		return []s3store.RecordEntry{*entry}, nil
	}
	return s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
}

func dryRunBlockerPlan(opts RestoreOptions, staleBlocker string, cause error) *RestorePlan {
	plan := &RestorePlan{Profile: opts.Profile, AllowUnbacked: opts.AllowUnbacked, AllowMajorVersionUpgrade: opts.AllowMajorVersionUpgrade}
	plan.Blockers = append(plan.Blockers, cause.Error())
	appendDryRunStaleBlocker(opts, plan, staleBlocker)
	return plan
}

func appendDryRunStaleBlocker(opts RestoreOptions, plan *RestorePlan, staleBlocker string) {
	if opts.DryRun && staleBlocker != "" {
		plan.Blockers = append(plan.Blockers, staleBlocker)
		plan.Warnings = append(plan.Warnings, staleBlocker)
	}
}

func BuildRestorePlan(sourceRunID string, opts RestoreOptions, mappings []ComponentMapping, unmatchedSource, unmatchedTarget []string, preflight []PreflightSummary) *RestorePlan {
	plan := &RestorePlan{
		SourceRunID: sourceRunID, Profile: opts.Profile, AllowUnbacked: opts.AllowUnbacked,
		AllowMajorVersionUpgrade: opts.AllowMajorVersionUpgrade,
		Mapping:                  mappings, UnmatchedSource: unmatchedSource, UnmatchedTarget: unmatchedTarget,
		Preflight: preflight,
	}
	if opts.AllowUnbacked && len(unmatchedTarget) > 0 {
		plan.UnmatchedTargetsBehavior = "left_untouched"
	}
	return plan
}

// revalidateTargetsHook is invoked for each lease-time target revalidation; tests use it to count calls.
var revalidateTargetsHook func()

func revalidateTargetsUnderLease(ctx context.Context, rt *Runtime, targets []MappedTarget, profile string, allowStopped, allowMajorVersionUpgrade bool, runID string) error {
	if revalidateTargetsHook != nil {
		revalidateTargetsHook()
	}
	outcomes, _, err := preflightTargets(ctx, rt, targets, profile, allowStopped, allowMajorVersionUpgrade, runID)
	if err != nil {
		return fmt.Errorf("revalidate snapshots under lease: %w", err)
	}
	for index := range targets {
		targets[index].Outcome = outcomes[targets[index].TargetName]
		targets[index].AllowStopped = allowStopped
	}
	return nil
}

func MapComponents(cfg *config.Config, record s3store.RunRecord, mapFlags map[string]string, allowUnbacked bool) ([]ComponentMapping, []string, []string, error) {
	return MapComponentsSelected(cfg, record, mapFlags, allowUnbacked, nil)
}

func MapComponentsSelected(cfg *config.Config, record s3store.RunRecord, mapFlags map[string]string, allowUnbacked bool, selected []string) ([]ComponentMapping, []string, []string, error) {
	sourceByName := map[string]s3store.ComponentRecord{}
	for _, component := range record.Components {
		sourceByName[component.Name] = component
	}
	if err := validateMapFlags(cfg, mapFlags); err != nil {
		return nil, nil, nil, err
	}
	targetNames, err := selectedTargetNames(cfg, selected)
	if err != nil {
		return nil, nil, nil, err
	}
	mappings, unmatchedTarget, usedSource, err := mapSelectedTargets(cfg, sourceByName, targetNames, mapFlags, allowUnbacked)
	if err != nil {
		return nil, nil, nil, err
	}
	unmatchedSource := []string{}
	if len(selected) == 0 {
		for _, component := range record.Components {
			if _, ok := usedSource[component.Name]; !ok {
				unmatchedSource = append(unmatchedSource, component.Name)
			}
		}
	}
	sort.Strings(unmatchedSource)
	sort.Strings(unmatchedTarget)
	return mappings, unmatchedSource, unmatchedTarget, nil
}

func mapSelectedTargets(cfg *config.Config, sourceByName map[string]s3store.ComponentRecord, targetNames []string, mapFlags map[string]string, allowUnbacked bool) ([]ComponentMapping, []string, map[string]string, error) {
	mappings := []ComponentMapping{}
	unmatchedTarget := []string{}
	usedSource := map[string]string{}
	for _, targetName := range targetNames {
		mapping, sourceName, found, err := mapOneTarget(cfg, sourceByName, targetName, mapFlags)
		if err != nil {
			return nil, nil, nil, err
		}
		if !found {
			unmatchedTarget = append(unmatchedTarget, targetName)
			if !allowUnbacked {
				return nil, nil, nil, fmt.Errorf("component %q has no source snapshot (use --allow-unbacked to leave the existing target untouched)", targetName)
			}
			continue
		}
		if other, exists := usedSource[sourceName]; exists && other != targetName {
			return nil, nil, nil, fmt.Errorf("many-to-one mapping: source %q maps to both %q and %q", sourceName, other, targetName)
		}
		usedSource[sourceName] = targetName
		mappings = append(mappings, mapping)
	}
	return mappings, unmatchedTarget, usedSource, nil
}

func mapOneTarget(cfg *config.Config, sourceByName map[string]s3store.ComponentRecord, targetName string, mapFlags map[string]string) (ComponentMapping, string, bool, error) {
	driver := cfg.Drivers[targetName]
	source, found, err := resolveSourceComponent(targetName, driver, sourceByName, mapFlags)
	if err != nil || !found {
		return ComponentMapping{}, "", false, err
	}
	if source.Type != driver.Type {
		return ComponentMapping{}, "", false, fmt.Errorf("component %q: source type %q does not match target type %q", targetName, source.Type, driver.Type)
	}
	if source.MediaKind != drivers.MediaKind(driver.Type) {
		return ComponentMapping{}, "", false, fmt.Errorf("component %q: source media kind %q does not match target type %q", targetName, source.MediaKind, driver.Type)
	}
	return ComponentMapping{
		Source: source.Name, Target: targetName, Host: driver.Host, Type: driver.Type,
		SnapshotID: source.SnapshotID, MediaKind: source.MediaKind,
	}, source.Name, true, nil
}

func selectedTargetNames(cfg *config.Config, selected []string) ([]string, error) {
	all := cfg.DriverNames()
	if len(selected) == 0 {
		return all, nil
	}
	wanted := map[string]bool{}
	for _, name := range selected {
		if _, ok := cfg.Drivers[name]; !ok {
			return nil, fmt.Errorf("component %q is not a current component", name)
		}
		wanted[name] = true
	}
	filtered := make([]string, 0, len(wanted))
	for _, name := range all {
		if wanted[name] {
			filtered = append(filtered, name)
		}
	}
	return filtered, nil
}

func RestoreQuiesceServices(cfg *config.Config, _ []MappedTarget) []string {
	if cfg == nil {
		return []string{}
	}
	services := make([]string, len(cfg.Quiesce.Services))
	copy(services, cfg.Quiesce.Services)
	return services
}

func validateMapFlags(cfg *config.Config, mapFlags map[string]string) error {
	targetSeen := map[string]string{}
	for old, newName := range mapFlags {
		if strings.TrimSpace(old) == "" || strings.TrimSpace(newName) == "" {
			return fmt.Errorf("invalid --map entry %q=%q", old, newName)
		}
		if _, ok := cfg.Drivers[newName]; !ok {
			return fmt.Errorf("--map target %q is not a current component", newName)
		}
		if existing, ok := targetSeen[newName]; ok && existing != old {
			return fmt.Errorf("many-to-one --map: both %q and %q map to %q", existing, old, newName)
		}
		targetSeen[newName] = old
	}
	return nil
}

func resolveSourceComponent(targetName string, driver config.DriverConfig, sourceByName map[string]s3store.ComponentRecord, mapFlags map[string]string) (s3store.ComponentRecord, bool, error) {
	if source, ok := sourceByName[targetName]; ok {
		return source, true, nil
	}
	aliasMatches := []s3store.ComponentRecord{}
	for _, alias := range driver.Aliases {
		if source, ok := sourceByName[alias]; ok {
			aliasMatches = append(aliasMatches, source)
		}
	}
	if len(aliasMatches) > 1 {
		return s3store.ComponentRecord{}, false, fmt.Errorf("component %q has ambiguous alias matches", targetName)
	}
	if len(aliasMatches) == 1 {
		return aliasMatches[0], true, nil
	}
	mapMatches := []s3store.ComponentRecord{}
	for old, newName := range mapFlags {
		if newName != targetName {
			continue
		}
		if source, ok := sourceByName[old]; ok {
			mapMatches = append(mapMatches, source)
		}
	}
	if len(mapMatches) > 1 {
		return s3store.ComponentRecord{}, false, fmt.Errorf("component %q has ambiguous --map matches", targetName)
	}
	if len(mapMatches) == 1 {
		return mapMatches[0], true, nil
	}
	return s3store.ComponentRecord{}, false, nil
}

func BuildMappedTargets(cfg *config.Config, record s3store.RunRecord, mappings []ComponentMapping) []MappedTarget {
	sourceByName := map[string]s3store.ComponentRecord{}
	for _, component := range record.Components {
		sourceByName[component.Name] = component
	}
	targets := make([]MappedTarget, 0, len(mappings))
	for _, mapping := range mappings {
		driver := cfg.Drivers[mapping.Target]
		source, ok := sourceByName[mapping.Source]
		if !ok {
			source = s3store.ComponentRecord{Name: mapping.Source, SnapshotID: mapping.SnapshotID, MediaKind: mapping.MediaKind, Type: mapping.Type}
		}
		targets = append(targets, MappedTarget{TargetName: mapping.Target, Driver: driver, Source: source})
	}
	return targets
}

func preflightTargets(ctx context.Context, rt *Runtime, targets []MappedTarget, profile string, allowStopped, allowMajorVersionUpgrade bool, runID string) (map[string]*drivers.PreflightOutcome, []PreflightSummary, error) {
	outcomes := map[string]*drivers.PreflightOutcome{}
	summaries := []PreflightSummary{}
	var firstErr error
	for _, target := range targets {
		summary := PreflightSummary{Component: target.TargetName, Host: target.Driver.Host, Type: target.Driver.Type}
		outcome, err := preflightOne(ctx, rt, target.TargetName, target.Driver, target.Source, profile, allowStopped, allowMajorVersionUpgrade, runID)
		if err != nil {
			summary.Error = err.Error()
			summaries = append(summaries, summary)
			if firstErr == nil {
				firstErr = fmt.Errorf("preflight %q: %w", target.TargetName, err)
			}
			continue
		}
		summary.OK = true
		summary.SnapshotSize = outcome.SnapshotSize
		summary.Detail = fmt.Sprintf("container=%s staging=%s", outcome.ContainerID, outcome.StagingRoot)
		summaries = append(summaries, summary)
		outcomes[target.TargetName] = outcome
	}
	if firstErr != nil {
		return outcomes, summaries, firstErr
	}
	return outcomes, summaries, nil
}

func preflightOne(ctx context.Context, rt *Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, profile string, allowStopped, allowMajorVersionUpgrade bool, runID string) (*drivers.PreflightOutcome, error) {
	if driver.Host == rt.LocalMachine.Name {
		return drivers.PreflightComponentWithOptions(ctx, core.DriverRuntime(rt), componentName, driver, source, profile, drivers.PreflightOptions{
			AllowStopped: allowStopped, AllowMajorVersionUpgrade: allowMajorVersionUpgrade,
		})
	}
	deadline, err := core.PeerDeadline(ctx, rt)
	if err != nil {
		return nil, err
	}
	request := PeerComponentRequest{
		ProtocolVersion: buildinfo.ProtocolVersion,
		RunID:           runID, Profile: profile, Component: componentName, Driver: driver, Source: source,
		ReadOnly: true, AllowStopped: allowStopped, AllowMajorVersionUpgrade: allowMajorVersionUpgrade, Deadline: deadline,
	}
	return peerPreflight(ctx, rt, driver.Host, request)
}

func restoreQuiesceStop(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, targets []MappedTarget, profile string) ([]string, error) {
	priorRunning, priorContainers, err := core.CapturePriorRunningServicesAndContainers(ctx, rt, state.Services)
	if err != nil {
		return nil, err
	}
	state.PriorRunningRecorded = true
	state.PriorRunningServices = priorRunning
	state.PriorRunningContainers = priorContainers
	if err := PersistRestoreState(ctx, rt, lease, state, s3store.PhaseStopping); err != nil {
		return nil, err
	}
	stopped, err := quiesceStopForProfile(ctx, rt, profile, state.Services)
	if err != nil {
		return stopped, err
	}
	if err := core.VerifyQuiescedServicesStopped(ctx, rt, stopped); err != nil {
		return stopped, err
	}
	if err := CheckVolumeQuiesce(ctx, rt, targets); err != nil {
		return stopped, err
	}
	if err := PersistRestoreState(ctx, rt, lease, state, s3store.PhaseStopped); err != nil {
		return stopped, err
	}
	return stopped, nil
}

func quiesceStopForProfile(ctx context.Context, rt *Runtime, profile string, services []string) ([]string, error) {
	if len(services) == 0 {
		return nil, nil
	}
	stopped := []string{}
	if profile != config.ProfileRecover {
		if err := rt.QuiesceStopServices(ctx, services, true, config.QuiesceStopBudget); err != nil {
			return append(stopped, services...), fmt.Errorf("quiesce stop: %w", err)
		}
		return append(stopped, services...), nil
	}
	all, err := rt.ListQuiesceServices(ctx)
	if err != nil {
		return nil, err
	}
	for _, serviceName := range services {
		isRunning, exists := core.UncloudServiceRunning(all, serviceName)
		if exists && isRunning {
			stopped = append(stopped, serviceName)
		}
	}
	if len(stopped) > 0 {
		if err := rt.QuiesceStopServices(ctx, stopped, false, config.QuiesceStopBudget); err != nil {
			return stopped, fmt.Errorf("quiesce stop (recover): %w", err)
		}
	}
	return stopped, nil
}

func CheckVolumeQuiesce(ctx context.Context, rt *Runtime, targets []MappedTarget) error {
	for _, target := range targets {
		switch target.Driver.Type {
		case "volume":
			if err := drivers.CheckVolumeQuiesce(ctx, rt.Config, target.Driver, rt.UC, true); err != nil {
				return err
			}
		case "path":
			if err := drivers.CheckPathQuiesce(ctx, rt.Config, target.Driver, rt.UC, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func restoreComponents(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, targets []MappedTarget, opts RestoreOptions, operationID string) (map[string]drivers.RestoreOutcome, error) {
	ordered := orderMappedTargets(targets)
	outcomes := make(map[string]drivers.RestoreOutcome, len(ordered))
	for _, target := range ordered {
		outcome, err := restoreOne(ctx, rt, lease, state, result, target, opts, operationID, true)
		result.Checks = append(result.Checks, outcome.Checks...)
		if err != nil {
			syncRestoreVerificationChecks(result)
			return outcomes, err
		}
		ClearRestoredResources(state, target, outcome, operationID)
		outcomes[target.TargetName] = outcome
	}
	syncRestoreVerificationChecks(result)
	return outcomes, nil
}

func syncRestoreVerificationChecks(result *RestoreResult) {
	if result == nil || len(result.Checks) == 0 {
		return
	}
	result.Verification.Checks = append([]s3store.CheckResult(nil), result.Checks...)
}

func cleanupRetainedSafety(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, targets []MappedTarget, outcomes map[string]drivers.RestoreOutcome, opts RestoreOptions, operationID string) error {
	ordered := orderMappedTargets(targets)
	for _, target := range ordered {
		outcome := outcomes[target.TargetName]
		resources := retainedSafetyResources(outcome)
		if len(resources) == 0 {
			continue
		}
		if err := lease.Verify(ctx); err != nil {
			recordSafetyCleanupWarning(rt, result, target.TargetName, fmt.Errorf("lease fencing before safety cleanup: %w", err))
			break
		}
		var cleanupErr error
		if target.Driver.Host == rt.LocalMachine.Name {
			cleanupErr = drivers.CleanupSafetyResources(ctx, core.DriverRuntime(rt), resources)
		} else {
			cleanupErr = cleanupPeerRetainedSafety(ctx, rt, lease, target, resources, opts, operationID)
		}
		if cleanupErr != nil {
			recordSafetyCleanupWarning(rt, result, target.TargetName, cleanupErr)
			continue
		}
		clearRetainedSafetyRecords(state, result, resources)
	}
	return nil
}

func recordSafetyCleanupWarning(rt *Runtime, result *RestoreResult, targetName string, err error) {
	warning := core.RedactText(rt, fmt.Sprintf("cleanup safety for %q: %v", targetName, err))
	if result != nil {
		result.Warnings = append(result.Warnings, warning)
	}
}

func orderMappedTargets(targets []MappedTarget) []MappedTarget {
	ordered := append([]MappedTarget{}, targets...)
	sort.SliceStable(ordered, func(i, j int) bool {
		leftRank, rightRank := restoreComponentRank(ordered[i].Driver.Type), restoreComponentRank(ordered[j].Driver.Type)
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return ordered[i].TargetName < ordered[j].TargetName
	})
	return ordered
}

func restoreComponentRank(driverType string) int {
	switch driverType {
	case "postgres", "mysql", "sqlite":
		return 0
	case "volume":
		return 1
	case "path":
		return 2
	default:
		return 3
	}
}

func retainedSafetyResources(outcome drivers.RestoreOutcome) []string {
	resources := []string{}
	if outcome.SafetyRetained && outcome.SafetyCopy != "" {
		resources = core.AppendUnique(resources, outcome.SafetyCopy)
	}
	for _, copy := range outcome.AdditionalSafetyCopies {
		if copy != "" {
			resources = core.AppendUnique(resources, copy)
		}
	}
	return resources
}

func clearRetainedSafetyRecords(state *s3store.QuiesceState, result *RestoreResult, resources []string) {
	for _, resource := range resources {
		if state != nil {
			state.RetainedSafety = removeString(state.RetainedSafety, resource)
			state.SafetyResources = removeString(state.SafetyResources, resource)
		}
		if result != nil {
			result.SafetyCopies = removeString(result.SafetyCopies, resource)
		}
	}
}

func cleanupPeerRetainedSafety(ctx context.Context, rt *Runtime, lease *s3store.Lease, target MappedTarget, resources []string, opts RestoreOptions, operationID string) error {
	leaseInfo, err := core.PeerLeaseSnapshot(ctx, rt, lease)
	if err != nil {
		return fmt.Errorf("lease fencing before peer safety cleanup: %w", err)
	}
	request := PeerSafetyCleanupRequest{
		ProtocolVersion: buildinfo.ProtocolVersion,
		RunID:           opts.RunID, OperationID: operationID, Profile: opts.Profile,
		Component: target.TargetName, Driver: target.Driver, Source: target.Source,
		Outcome: target.Outcome, AllowStopped: true, AllowMajorVersionUpgrade: opts.AllowMajorVersionUpgrade, Resources: resources,
		LeaseOwner: leaseInfo.Owner, LeaseRunID: leaseInfo.RunID, LeaseETag: leaseInfo.ETag,
		LeaseGeneration: leaseInfo.Generation,
		LeaseExpiresAt:  leaseInfo.ExpiresAt, Deadline: leaseInfo.Deadline,
	}
	return peerCleanupSafety(ctx, rt, target.Driver.Host, request)
}

func ClearRestoredResources(state *s3store.QuiesceState, target MappedTarget, outcome drivers.RestoreOutcome, operationID string) {
	if state == nil {
		return
	}
	scratch := drivers.ScratchResource(target.TargetName, target.Driver.Type, target.Outcome, operationID)
	if scratch != "" {
		state.ScratchResources = removeString(state.ScratchResources, scratch)
	}
	safety := drivers.SafetyResource(target.TargetName, target.Driver.Type, target.Outcome, operationID)
	if outcome.SafetyRetained {
		if outcome.SafetyCopy != "" {
			state.RetainedSafety = core.AppendUnique(state.RetainedSafety, outcome.SafetyCopy)
		} else if safety != "" {
			state.RetainedSafety = core.AppendUnique(state.RetainedSafety, safety)
		}
		return
	}
	if safety != "" {
		state.SafetyResources = removeString(state.SafetyResources, safety)
		state.RetainedSafety = removeString(state.RetainedSafety, safety)
	}
	if outcome.SafetyCopy != "" {
		state.SafetyResources = removeString(state.SafetyResources, outcome.SafetyCopy)
		state.RetainedSafety = removeString(state.RetainedSafety, outcome.SafetyCopy)
	}
}

func restoreOne(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, target MappedTarget, opts RestoreOptions, operationID string, retainSafety bool) (drivers.RestoreOutcome, error) {
	if target.Driver.Host == rt.LocalMachine.Name {
		return RestoreLocalOne(ctx, rt, lease, state, result, target, opts, operationID, retainSafety)
	}
	return RestorePeerOne(ctx, rt, lease, state, result, target, opts, operationID, retainSafety)
}

func RestoreLocalOne(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, target MappedTarget, opts RestoreOptions, operationID string, retainSafety bool) (drivers.RestoreOutcome, error) {
	if err := RecordStagingResources(ctx, rt, lease, state, target, operationID); err != nil {
		return drivers.RestoreOutcome{}, err
	}
	before := func() error {
		if err := lease.Verify(ctx); err != nil {
			return err
		}
		priorMutated := state.Mutated
		priorComponents := append([]string(nil), state.MutatedComponents...)
		state.Mutated = true
		state.MutatedComponents = core.AppendUnique(state.MutatedComponents, target.TargetName)
		if err := PersistRestoreState(ctx, rt, lease, state, s3store.PhaseMutating); err != nil {
			state.Mutated = priorMutated
			state.MutatedComponents = priorComponents
			return err
		}
		return nil
	}
	recordSafety := func(location string) error {
		if location != "" {
			state.SafetyResources = core.AppendUnique(state.SafetyResources, location)
		}
		return nil
	}
	outcome, err := drivers.RestoreComponent(ctx, core.DriverRuntime(rt), target.TargetName, target.Driver, target.Source, target.Outcome, drivers.RestoreOptions{
		RunID: opts.RunID, OperationID: operationID, Profile: opts.Profile,
		BeforeMutation: before, RecordSafety: recordSafety, RetainSafety: retainSafety,
		AllowMajorVersionUpgrade: opts.AllowMajorVersionUpgrade,
	})
	if errors.Is(err, drivers.ErrScratchCollision) {
		ClearRestoredResources(state, target, drivers.RestoreOutcome{}, operationID)
	}
	if outcome.SafetyRetained && outcome.SafetyCopy != "" {
		state.RetainedSafety = core.AppendUnique(state.RetainedSafety, outcome.SafetyCopy)
		result.SafetyCopies = core.AppendUnique(result.SafetyCopies, outcome.SafetyCopy)
	}
	recordAdditionalSafety(state, result, outcome.AdditionalSafetyCopies)
	if outcome.Mutated {
		result.MutatedComponents = core.AppendUnique(result.MutatedComponents, target.TargetName)
	}
	return outcome, err
}

func recordAdditionalSafety(state *s3store.QuiesceState, result *RestoreResult, copies []string) {
	for _, copy := range copies {
		if copy == "" {
			continue
		}
		if state != nil {
			state.SafetyResources = core.AppendUnique(state.SafetyResources, copy)
			state.RetainedSafety = core.AppendUnique(state.RetainedSafety, copy)
		}
		if result != nil {
			result.SafetyCopies = core.AppendUnique(result.SafetyCopies, copy)
		}
	}
}

func RecordStagingResources(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, target MappedTarget, operationID string) error {
	scratch := drivers.ScratchResource(target.TargetName, target.Driver.Type, target.Outcome, operationID)
	safety := drivers.SafetyResource(target.TargetName, target.Driver.Type, target.Outcome, operationID)
	if scratch == "" && safety == "" {
		return nil
	}
	if err := lease.Verify(ctx); err != nil {
		return err
	}
	if scratch != "" {
		state.ScratchResources = core.AppendUnique(state.ScratchResources, scratch)
	}
	if safety != "" {
		state.SafetyResources = core.AppendUnique(state.SafetyResources, safety)
	}
	phase := s3store.PhaseStaging
	if state.Mutated {
		phase = s3store.PhaseMutating
	}
	return PersistRestoreState(ctx, rt, lease, state, phase)
}

func RestorePeerOne(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, target MappedTarget, opts RestoreOptions, operationID string, retainSafety bool) (drivers.RestoreOutcome, error) {
	if err := lease.Verify(ctx); err != nil {
		return drivers.RestoreOutcome{}, err
	}
	leaseInfo, err := core.PeerLeaseSnapshot(ctx, rt, lease)
	if err != nil {
		return drivers.RestoreOutcome{}, fmt.Errorf("lease fencing before peer restore %q: %w", target.TargetName, err)
	}
	scratch := drivers.ScratchResource(target.TargetName, target.Driver.Type, target.Outcome, operationID)
	safety := drivers.SafetyResource(target.TargetName, target.Driver.Type, target.Outcome, operationID)
	if err := recordPeerMutationWriteAhead(ctx, rt, lease, state, target, operationID); err != nil {
		return drivers.RestoreOutcome{}, err
	}
	request := PeerComponentRequest{
		ProtocolVersion: buildinfo.ProtocolVersion,
		RunID:           opts.RunID, OperationID: operationID, Profile: opts.Profile, Component: target.TargetName,
		Driver: target.Driver, Source: target.Source, Outcome: target.Outcome, ReadOnly: true,
		AllowStopped: true, AllowMajorVersionUpgrade: opts.AllowMajorVersionUpgrade, RetainSafety: retainSafety,
		LeaseOwner: leaseInfo.Owner, LeaseRunID: leaseInfo.RunID, LeaseETag: leaseInfo.ETag,
		LeaseGeneration: leaseInfo.Generation,
		LeaseExpiresAt:  leaseInfo.ExpiresAt, Deadline: leaseInfo.Deadline,
	}
	response, err := peerRestore(ctx, rt, target.Driver.Host, request)
	return HandlePeerRestoreResponse(ctx, rt, lease, state, result, target.TargetName, scratch, safety, response, err)
}

func recordPeerMutationWriteAhead(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, target MappedTarget, operationID string) error {
	if err := RecordStagingResources(ctx, rt, lease, state, target, operationID); err != nil {
		return err
	}
	priorMutated := state.Mutated
	priorComponents := append([]string(nil), state.MutatedComponents...)
	state.Mutated = true
	state.MutatedComponents = core.AppendUnique(state.MutatedComponents, target.TargetName)
	if err := PersistRestoreState(ctx, rt, lease, state, s3store.PhaseMutating); err != nil {
		state.Mutated = priorMutated
		state.MutatedComponents = priorComponents
		return err
	}
	return nil
}

func HandlePeerRestoreResponse(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, component, scratch, safety string, response *PeerRestoreResponse, restoreErr error) (drivers.RestoreOutcome, error) {
	if response == nil {
		return peerTransportFailureResponse(state, result, component, safety, restoreErr), restoreErr
	}
	recordAdditionalSafety(state, result, response.AdditionalSafetyCopies)
	if response.SafetyCopy != "" && safety != "" && response.SafetyCopy != safety {
		return handlePeerSafetyMismatch(state, result, component, safety, response)
	}
	if response.Collision {
		if clearErr := ClearPeerUnmutatedState(ctx, rt, lease, state, component, scratch, safety, nil); clearErr != nil {
			return peerRestoreErrorOutcome(state, result, component, safety, response, restoreErr), fmt.Errorf("%w; %v", restoreErr, clearErr)
		}
		return peerRestoreErrorOutcome(state, result, component, safety, response, restoreErr), restoreErr
	}
	recordPeerRetainedSafety(state, result, response)
	if response.SafetyCopy != "" {
		state.SafetyResources = core.AppendUnique(state.SafetyResources, response.SafetyCopy)
	}
	if response.Mutated {
		result.MutatedComponents = core.AppendUnique(result.MutatedComponents, component)
	} else {
		if clearErr := ClearPeerUnmutatedState(ctx, rt, lease, state, component, scratch, safety, restoreErr); clearErr != nil {
			if restoreErr == nil {
				restoreErr = clearErr
			} else {
				restoreErr = fmt.Errorf("%w; %v", restoreErr, clearErr)
			}
		}
	}
	if restoreErr != nil {
		return peerRestoreErrorOutcome(state, result, component, safety, response, restoreErr), restoreErr
	}
	return drivers.RestoreOutcome{
		Component: component, Mutated: response.Mutated, SafetyCopy: response.SafetyCopy,
		SafetyRetained:         response.SafetyRetained,
		AdditionalSafetyCopies: append([]string{}, response.AdditionalSafetyCopies...),
		Checks:                 response.Checks, Detail: response.Detail,
	}, nil
}

func peerTransportFailureResponse(state *s3store.QuiesceState, result *RestoreResult, component, safety string, restoreErr error) drivers.RestoreOutcome {
	retained := safety != ""
	if retained {
		state.RetainedSafety = core.AppendUnique(state.RetainedSafety, safety)
		result.SafetyCopies = core.AppendUnique(result.SafetyCopies, safety)
	}
	return drivers.RestoreOutcome{Component: component, Mutated: true, SafetyCopy: safety, SafetyRetained: retained}
}

func handlePeerSafetyMismatch(state *s3store.QuiesceState, result *RestoreResult, component, safety string, response *PeerRestoreResponse) (drivers.RestoreOutcome, error) {
	if response.SafetyRetained {
		state.RetainedSafety = core.AppendUnique(state.RetainedSafety, response.SafetyCopy)
		result.SafetyCopies = core.AppendUnique(result.SafetyCopies, response.SafetyCopy)
	}
	if response.Mutated {
		state.RetainedSafety = core.AppendUnique(state.RetainedSafety, safety)
		result.SafetyCopies = core.AppendUnique(result.SafetyCopies, safety)
	}
	return drivers.RestoreOutcome{
			Component: component, Mutated: response.Mutated, SafetyCopy: response.SafetyCopy,
			SafetyRetained:         response.SafetyRetained,
			AdditionalSafetyCopies: append([]string{}, response.AdditionalSafetyCopies...),
			Checks:                 response.Checks,
		},
		fmt.Errorf("peer safety copy mismatch: got %q want %q", response.SafetyCopy, safety)
}

func recordPeerRetainedSafety(state *s3store.QuiesceState, result *RestoreResult, response *PeerRestoreResponse) {
	if response.SafetyRetained && response.SafetyCopy != "" {
		state.RetainedSafety = core.AppendUnique(state.RetainedSafety, response.SafetyCopy)
		result.SafetyCopies = core.AppendUnique(result.SafetyCopies, response.SafetyCopy)
	}
}

func ClearPeerUnmutatedState(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, component, scratch, safety string, restoreErr error) error {
	state.MutatedComponents = removeString(state.MutatedComponents, component)
	state.Mutated = len(state.MutatedComponents) > 0
	if restoreErr == nil {
		state.ScratchResources = removeString(state.ScratchResources, scratch)
		state.SafetyResources = removeString(state.SafetyResources, safety)
		return nil
	}
	phase := s3store.PhaseStaging
	if state.Mutated {
		phase = s3store.PhaseMutating
	}
	if err := PersistRestoreState(ctx, rt, lease, state, phase); err != nil {
		return fmt.Errorf("persist peer unmutated state: %w", err)
	}
	return nil
}

func peerRestoreErrorOutcome(state *s3store.QuiesceState, result *RestoreResult, component, safety string, response *PeerRestoreResponse, restoreErr error) drivers.RestoreOutcome {
	reportedSafety := response.SafetyCopy
	if reportedSafety == "" && response.SafetyRetained {
		reportedSafety = safety
	}
	if response.SafetyRetained && reportedSafety != "" {
		state.RetainedSafety = core.AppendUnique(state.RetainedSafety, reportedSafety)
		result.SafetyCopies = core.AppendUnique(result.SafetyCopies, reportedSafety)
	}
	return drivers.RestoreOutcome{
		Component: component, Mutated: response.Mutated, SafetyCopy: reportedSafety,
		SafetyRetained:         response.SafetyRetained,
		AdditionalSafetyCopies: append([]string{}, response.AdditionalSafetyCopies...),
		Checks:                 response.Checks,
	}
}

func removeString(values []string, target string) []string {
	if target == "" {
		return values
	}
	filtered := values[:0]
	for _, value := range values {
		if value != target {
			filtered = append(filtered, value)
		}
	}
	return filtered
}

func QuiesceStartRestore(ctx context.Context, rt *Runtime, state *s3store.QuiesceState) error {
	services := RestoreStateServices(rt, state)
	if len(services) == 0 {
		return nil
	}
	priorContainers := map[string][]string(nil)
	if state != nil {
		priorContainers = state.RestartPriorRunningContainers()
	}
	if err := rt.QuiesceStartRequiredWithRetryAndPrior(ctx, services, priorContainers, 2*time.Minute); err != nil {
		return fmt.Errorf("quiesce start failed after retries: %w", err)
	}
	return nil
}

func RestoreStateServices(rt *Runtime, state *s3store.QuiesceState) []string {
	if state != nil {
		return state.ServicesToRestart()
	}
	if rt != nil && rt.Config != nil {
		return append([]string{}, rt.Config.Quiesce.Services...)
	}
	return nil
}

func beginRestoreAttemptMetrics(rt *Runtime, opts RestoreOptions, startedAt time.Time, result **RestoreResult, retErr *error) func() {
	operation := opts.Operation
	if operation == "" {
		operation = opts.Profile
	}
	if operation == "" {
		operation = config.ProfileRestore
	}
	return func() {
		success := *retErr == nil && *result != nil && (*result).Success
		writeOperationAttemptMetrics(rt, operation, startedAt, success, metrics.WriteOperationTextfile, rt.Logf)
	}
}

func writeOperationAttemptMetrics(rt *Runtime, operation string, startedAt time.Time, success bool, write func(string, metrics.OperationSample) error, logf func(string, ...any)) {
	if rt == nil || rt.Config == nil || rt.Config.Metrics.Textfile == "" {
		return
	}
	sample := metrics.OperationSample{
		Operation: operation,
		Timestamp: time.Now().UTC(),
		Success:   success,
		Duration:  time.Since(startedAt),
	}
	if err := write(rt.Config.Metrics.Textfile, sample); err != nil {
		logf("warning: write metrics textfile %s: %v", rt.Config.Metrics.Textfile, err)
	}
}

func FinishRestore(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, opts RestoreOptions, cleanupServices []string, cause error, skipStateWrite bool, safetyCleanup func(context.Context) error) (*RestoreResult, error) {
	if cause == nil && lease != nil && s3store.IsLeaseLost(lease.Err()) {
		cause = lease.Err()
	}
	servicesStarted := state != nil && (state.Lifecycle == "services_restarted" || result.Lifecycle == "services_restarted")
	plan := initialRestoreFailurePlan(rt, state, result, cleanupServices, cause, skipStateWrite)
	cause, plan, servicesStarted = finalizeRestoreOutcome(ctx, rt, lease, state, result, opts, cleanupServices, cause, plan, skipStateWrite, servicesStarted, safetyCleanup)
	releaseLease := true
	if cause != nil {
		cause, releaseLease = handleRestoreFailureOutcome(ctx, rt, lease, state, result, opts, plan, cause, skipStateWrite, servicesStarted)
	}
	if releaseLease {
		cause = releaseRestoreLeaseOutcome(ctx, rt, lease, state, result, cause, skipStateWrite, servicesStarted)
	} else {
		rt.Logf("warning: cleanup still running detached; lease release deferred to detached cleanup")
	}
	if cause != nil {
		return result, cause
	}
	return result, nil
}

func initialRestoreFailurePlan(rt *Runtime, state *s3store.QuiesceState, result *RestoreResult, cleanupServices []string, cause error, skipStateWrite bool) restoreFailurePlan {
	if cause == nil {
		return restoreFailurePlan{}
	}
	if skipStateWrite {
		result.Success = false
		result.Error = core.RedactText(rt, cause.Error())
		result.Lifecycle = "stale_state_fail_closed"
		return restoreFailurePlan{Kind: RestoreFailureStaleFailClosed}
	}
	return PrepareRestoreFailure(rt, state, result, cleanupServices, cause)
}

func finalizeRestoreOutcome(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, opts RestoreOptions, cleanupServices []string, cause error, plan restoreFailurePlan, skipStateWrite, servicesStarted bool, safetyCleanup func(context.Context) error) (error, restoreFailurePlan, bool) {
	cause = applyRestoreFinalize(ctx, rt, opts, result, cause)
	if cause != nil {
		result.Success = false
		result.Error = restoreFailureErrorText(rt, result.Error, cause, "finalize")
		if state != nil {
			state.Error = cause.Error()
		}
		if plan.Kind == RestoreFailureNone {
			servicesStarted = servicesStarted || (state != nil && state.Lifecycle == "services_restarted")
			plan = PrepareRestoreFailure(rt, state, result, cleanupServices, cause)
		}
	}
	if cause != nil || state == nil || skipStateWrite {
		return cause, plan, servicesStarted
	}
	if safetyCleanup != nil {
		for _, resource := range state.SafetyResources {
			state.RetainedSafety = core.AppendUnique(state.RetainedSafety, resource)
		}
		state.SafetyResources = nil
	}
	if err := PersistRestoreState(ctx, rt, lease, state, s3store.PhaseComplete); err != nil {
		result.Success = false
		result.Error = core.RedactText(rt, err.Error())
		servicesStarted = servicesStarted || state.Lifecycle == "services_restarted"
		return err, PrepareRestoreFailure(rt, state, result, cleanupServices, err), servicesStarted
	}
	if safetyCleanup != nil {
		if err := safetyCleanup(ctx); err != nil {
			recordSafetyCleanupWarning(rt, result, "post-completion", err)
		}
		if err := PersistRestoreState(ctx, rt, lease, state, s3store.PhaseComplete); err != nil {
			recordSafetyCleanupWarning(rt, result, "post-completion state", err)
		}
	}
	return nil, plan, servicesStarted
}

func restoreFailureErrorText(rt *Runtime, current string, cause error, stage string) string {
	if current == "" {
		return core.RedactText(rt, cause.Error())
	}
	if strings.Contains(current, cause.Error()) {
		return current
	}
	return core.RedactText(rt, current+"; "+stage+": "+cause.Error())
}

func handleRestoreFailureOutcome(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, opts RestoreOptions, plan restoreFailurePlan, cause error, skipStateWrite, servicesStarted bool) (error, bool) {
	switch plan.Kind {
	case RestoreFailureStaleFailClosed:
		return cause, true
	case RestoreFailurePostMutation:
		return HandlePostMutationOutcome(ctx, rt, lease, state, result, opts, cause, skipStateWrite, servicesStarted), true
	case RestoreFailurePreMutation:
		return handlePreMutationOutcome(ctx, rt, lease, state, result, plan, cause, skipStateWrite)
	default:
		return cause, true
	}
}

func HandlePostMutationOutcome(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, opts RestoreOptions, cause error, skipStateWrite, servicesStarted bool) error {
	leaseOwned := RestoreLeaseOwnedForWrites(ctx, rt, lease)
	if servicesStarted && leaseOwned {
		if stopErr := stopRestoreServicesOnFailure(ctx, rt, lease, state, result); stopErr != nil {
			cause = fmt.Errorf("%w; %v", cause, stopErr)
			result.Error = core.RedactText(rt, cause.Error())
			state.Error = cause.Error()
		}
	}
	if opts.Profile == config.ProfileRecover && state.Lifecycle != "services_stop_failed" {
		state.Lifecycle = "services_left_stopped"
		result.Lifecycle = "services_left_stopped"
	}
	if !leaseOwned {
		skipStateWrite = true
	}
	PersistPostMutationFailure(ctx, rt, lease, state, result, cause, skipStateWrite)
	return cause
}

func RestoreLeaseOwnedForWrites(ctx context.Context, rt *Runtime, lease *s3store.Lease) bool {
	if lease == nil {
		return false
	}
	if err := lease.Err(); err != nil && s3store.IsLeaseLost(err) {
		return false
	}
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	return lease.Verify(checkCtx) == nil
}

// RestoreLeaseLost reports verified lease loss (sentinel/precondition/expiry)
// without treating transient S3 verification errors as ownership loss.
func RestoreLeaseLost(ctx context.Context, rt *Runtime, lease *s3store.Lease) bool {
	if lease == nil {
		return true
	}
	if err := lease.Err(); err != nil && s3store.IsLeaseLost(err) {
		return true
	}
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	err := lease.Verify(checkCtx)
	if err == nil {
		return false
	}
	return s3store.IsLeaseLost(err)
}

func handlePreMutationOutcome(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, plan restoreFailurePlan, cause error, skipStateWrite bool) (error, bool) {
	if plan.CleanupRequired {
		return cause, HandlePreMutationCleanup(ctx, rt, lease, state, result, plan.cleanupServices, cause, skipStateWrite)
	}
	state.Lifecycle = "pre_mutation_noop"
	PersistRestoreTerminalNoopState(ctx, rt, lease, state)
	result.Lifecycle = "pre_mutation_noop"
	return cause, true
}

func releaseRestoreLeaseOutcome(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, cause error, skipStateWrite, servicesStarted bool) error {
	completed := cause == nil && (state == nil || state.Phase == s3store.PhaseComplete)
	if completed {
		releaseCompletedRestoreLease(ctx, rt, lease, result)
		return nil
	}
	releasedCause := applyRestoreLeaseRelease(ctx, rt, lease, result, cause)
	if releasedCause == nil || cause != nil {
		return releasedCause
	}
	if servicesStarted && state != nil && !skipStateWrite && RestoreLeaseOwnedForWrites(ctx, rt, lease) {
		if stopErr := stopRestoreServicesOnFailure(ctx, rt, lease, state, result); stopErr != nil {
			releasedCause = fmt.Errorf("%w; %v", releasedCause, stopErr)
		}
		state.Phase = s3store.PhaseFailed
		state.Error = releasedCause.Error()
		result.Success = false
		result.Error = core.RedactText(rt, releasedCause.Error())
		PersistPostMutationFailure(ctx, rt, lease, state, result, releasedCause, skipStateWrite)
	}
	return releasedCause
}

type restoreFailureKind int

const (
	RestoreFailureNone restoreFailureKind = iota
	RestoreFailurePreMutation
	RestoreFailurePostMutation
	RestoreFailureStaleFailClosed
)

type restoreFailurePlan struct {
	Kind            restoreFailureKind
	cleanupServices []string
	CleanupRequired bool
}

func PrepareRestoreFailure(rt *Runtime, state *s3store.QuiesceState, result *RestoreResult, cleanupServices []string, cause error) restoreFailurePlan {
	result.Success = false
	result.Error = core.RedactText(rt, cause.Error())
	if state == nil {
		return restoreFailurePlan{Kind: RestoreFailurePreMutation, cleanupServices: cleanupServices, CleanupRequired: len(cleanupServices) > 0}
	}
	for _, safety := range state.RetainedSafety {
		result.SafetyCopies = core.AppendUnique(result.SafetyCopies, safety)
	}
	merged := append([]string{}, state.MutatedComponents...)
	for _, component := range result.MutatedComponents {
		merged = core.AppendUnique(merged, component)
	}
	result.MutatedComponents = merged
	state.MutatedComponents = merged
	state.Error = cause.Error()
	postMutation := state.Mutated || len(merged) > 0 || state.Lifecycle == "services_left_stopped" || state.Lifecycle == "services_stop_failed"
	if postMutation {
		state.Mutated = true
		return restoreFailurePlan{Kind: RestoreFailurePostMutation, CleanupRequired: true}
	}
	if len(cleanupServices) > 0 || len(state.ScratchResources) > 0 || len(state.SafetyResources) > 0 {
		state.Phase = s3store.PhaseFailed
		return restoreFailurePlan{Kind: RestoreFailurePreMutation, cleanupServices: cleanupServices, CleanupRequired: true}
	}
	state.Lifecycle = "pre_mutation_noop"
	return restoreFailurePlan{Kind: RestoreFailurePreMutation, CleanupRequired: false}
}

func applyRestoreFinalize(ctx context.Context, rt *Runtime, opts RestoreOptions, result *RestoreResult, cause error) error {
	if opts.Finalize == nil {
		return cause
	}
	finalizeErr := opts.Finalize(ctx, result)
	if finalizeErr == nil {
		return cause
	}
	if cause == nil {
		result.Success = false
		result.Error = core.RedactText(rt, finalizeErr.Error())
		return finalizeErr
	}
	result.Error = core.RedactText(rt, result.Error+"; finalize: "+finalizeErr.Error())
	return fmt.Errorf("%w; finalize: %v", cause, finalizeErr)
}

func releaseCompletedRestoreLease(ctx context.Context, rt *Runtime, lease *s3store.Lease, result *RestoreResult) {
	if releaseErr := core.ReleaseLeaseBounded(ctx, rt, lease); releaseErr != nil {
		rt.Logf("warning: lease release failed: %v", releaseErr)
		if result != nil {
			warning := core.RedactText(rt, "lease release failed after completion: "+releaseErr.Error())
			result.Warnings = append(result.Warnings, warning)
		}
	}
}

func applyRestoreLeaseRelease(ctx context.Context, rt *Runtime, lease *s3store.Lease, result *RestoreResult, cause error) error {
	releaseErr := core.ReleaseLeaseBounded(ctx, rt, lease)
	if releaseErr == nil {
		return cause
	}
	rt.Logf("warning: lease release failed: %v", releaseErr)
	if cause == nil {
		wrapped := fmt.Errorf("release lease: %w", releaseErr)
		result.Success = false
		result.Error = core.RedactText(rt, wrapped.Error())
		return wrapped
	}
	result.Error = core.RedactText(rt, result.Error+"; lease release: "+releaseErr.Error())
	return fmt.Errorf("%w; lease release: %v", cause, releaseErr)
}

func stopRestoreServicesOnFailure(ctx context.Context, rt *Runtime, _ *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult) error {
	if err := StopRestoreServicesAfterFailure(ctx, rt, RestoreStateServices(rt, state)); err != nil {
		if state != nil {
			state.Lifecycle = "services_stop_failed"
		}
		result.Lifecycle = "services_stop_failed"
		return fmt.Errorf("stop services after failure: %w", err)
	}
	if state != nil {
		state.Lifecycle = "services_left_stopped"
	}
	result.Lifecycle = "services_left_stopped"
	return nil
}

func PersistRestoreTerminalNoopState(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState) {
	freshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	if err := PersistRestoreState(freshCtx, rt, lease, state, s3store.PhaseComplete); err != nil {
		rt.Logf("warning: persist restore no-op completion state: %v", err)
	}
}

func PersistPostMutationFailure(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, cause error, skipStateWrite bool) {
	state.Mutated = true
	state.Phase = s3store.PhaseFailed
	lifecycle := "post_mutation_failure"
	switch {
	case state.Lifecycle == "services_left_stopped" || state.Lifecycle == "services_stop_failed":
		lifecycle = state.Lifecycle
	case result.Lifecycle == "services_left_stopped" || result.Lifecycle == "services_stop_failed":
		lifecycle = result.Lifecycle
	}
	state.Lifecycle = lifecycle
	state.Error = cause.Error()
	if result.Lifecycle != "lease_lost" {
		result.Lifecycle = lifecycle
	}
	persistRestoreFailureState(ctx, rt, lease, state, skipStateWrite)
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.CleanupTimeout)
	defer cancel()
	req := core.BuildCleanupRequest(rt, *state, lease, cause.Error())
	req.Mutated = true
	req.ServicesStopped = false
	if host, hostErr := core.CleanupHost(rt, req); hostErr == nil {
		remainingScratch, _, cleanupErr := core.CleanupRequestResources(cleanupCtx, rt, host, req, false)
		state.ScratchResources = append([]string{}, remainingScratch...)
		if cleanupErr != nil {
			rt.Logf("warning: post-mutation cleanup failed: %v", cleanupErr)
			state.Error += "; post-mutation cleanup: " + cleanupErr.Error()
			result.Error = core.RedactText(rt, result.Error+"; post-mutation cleanup: "+cleanupErr.Error())
		}
	} else {
		rt.Logf("warning: post-mutation cleanup host unavailable: %v", hostErr)
	}
	persistRestoreFailureState(ctx, rt, lease, state, skipStateWrite)
}

func HandlePreMutationCleanup(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *RestoreResult, cleanupServices []string, cause error, skipStateWrite bool) bool {
	lifecycle := "pre_mutation_cleanup"
	initialLifecycle := lifecycle
	if state.Operation == s3store.OperationRecover {
		lifecycle = "services_left_stopped"
		initialLifecycle = "services_stop_failed"
	}
	state.Lifecycle = initialLifecycle
	persistRestoreFailureState(ctx, rt, lease, state, skipStateWrite)
	req := core.BuildCleanupRequest(rt, *state, lease, cause.Error())
	req.Services = cleanupServices
	req.ServicesStopped = len(cleanupServices) > 0 && state.Operation != s3store.OperationRecover
	req.Lifecycle = lifecycle
	req.OwnershipLost = RestoreLeaseLost(ctx, rt, lease)
	if lease != nil {
		lease.StopHeartbeat()
	}
	cleanupErr := core.CleanupDetachedRunner(core.CleanupWaitContext(lease, ctx), req, true)
	if cleanupErr != nil {
		var pending *CleanupPendingError
		if errors.As(cleanupErr, &pending) {
			result.Lifecycle = "services_starting_detached"
			if state.Operation == s3store.OperationRecover {
				result.Lifecycle = "services_stop_failed"
			}
			result.Error = core.RedactText(rt, cause.Error()+"; "+cleanupErr.Error())
			return false
		}
		result.Lifecycle = "services_left_stopped"
		if state.Operation == s3store.OperationRecover {
			result.Lifecycle = "services_stop_failed"
		}
		result.Error = core.RedactText(rt, cause.Error()+"; cleanup: "+cleanupErr.Error())
		return true
	}
	result.Lifecycle = lifecycle
	return true
}

func persistRestoreFailureState(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, skipStateWrite bool) {
	if skipStateWrite {
		return
	}
	freshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	if err := PersistRestoreState(freshCtx, rt, lease, state, s3store.PhaseFailed); err != nil {
		rt.Logf("warning: persist restore failure state: %v", err)
	}
}

// PeerComponentRequest is passed to preflight-peer and restore-peer.
type PeerComponentRequest struct {
	ProtocolVersion          int                       `json:"protocol_version"`
	RunID                    string                    `json:"run_id"`
	OperationID              string                    `json:"operation_id"`
	Profile                  string                    `json:"profile"`
	Component                string                    `json:"component"`
	Driver                   config.DriverConfig       `json:"driver"`
	Source                   s3store.ComponentRecord   `json:"source"`
	Outcome                  *drivers.PreflightOutcome `json:"outcome,omitempty"`
	ReadOnly                 bool                      `json:"read_only"`
	AllowStopped             bool                      `json:"allow_stopped,omitempty"`
	AllowMajorVersionUpgrade bool                      `json:"allow_major_version_upgrade,omitempty"`
	RetainSafety             bool                      `json:"retain_safety,omitempty"`
	LeaseOwner               string                    `json:"lease_owner,omitempty"`
	LeaseRunID               string                    `json:"lease_run_id,omitempty"`
	LeaseETag                string                    `json:"lease_etag,omitempty"`
	LeaseGeneration          int64                     `json:"lease_generation,omitempty"`
	LeaseExpiresAt           string                    `json:"lease_expires_at,omitempty"`
	Deadline                 string                    `json:"deadline,omitempty"`
}

// PeerSafetyCleanupRequest is passed to cleanup-safety-peer after every
// component in a restore has verified.
type PeerSafetyCleanupRequest struct {
	ProtocolVersion          int                       `json:"protocol_version"`
	RunID                    string                    `json:"run_id"`
	OperationID              string                    `json:"operation_id"`
	Profile                  string                    `json:"profile"`
	Component                string                    `json:"component"`
	Driver                   config.DriverConfig       `json:"driver"`
	Source                   s3store.ComponentRecord   `json:"source"`
	Outcome                  *drivers.PreflightOutcome `json:"outcome,omitempty"`
	AllowStopped             bool                      `json:"allow_stopped,omitempty"`
	AllowMajorVersionUpgrade bool                      `json:"allow_major_version_upgrade,omitempty"`
	Resources                []string                  `json:"resources"`
	LeaseOwner               string                    `json:"lease_owner,omitempty"`
	LeaseRunID               string                    `json:"lease_run_id,omitempty"`
	LeaseETag                string                    `json:"lease_etag,omitempty"`
	LeaseGeneration          int64                     `json:"lease_generation,omitempty"`
	LeaseExpiresAt           string                    `json:"lease_expires_at,omitempty"`
	Deadline                 string                    `json:"deadline,omitempty"`
}

// PeerSafetyCleanupResponse is returned by cleanup-safety-peer.
type PeerSafetyCleanupResponse struct {
	ProtocolVersion int    `json:"protocol_version"`
	OK              bool   `json:"ok"`
	Error           string `json:"error,omitempty"`
}

// PeerPreflightResponse is returned by preflight-peer.
type PeerPreflightResponse struct {
	ProtocolVersion int                       `json:"protocol_version"`
	OK              bool                      `json:"ok"`
	Outcome         *drivers.PreflightOutcome `json:"outcome,omitempty"`
	Error           string                    `json:"error,omitempty"`
}

// PeerRestoreResponse is returned by restore-peer.
type PeerRestoreResponse struct {
	ProtocolVersion        int                   `json:"protocol_version"`
	OK                     bool                  `json:"ok"`
	Mutated                bool                  `json:"mutated"`
	Collision              bool                  `json:"collision,omitempty"`
	SafetyCopy             string                `json:"safety_copy,omitempty"`
	SafetyRetained         bool                  `json:"safety_retained,omitempty"`
	AdditionalSafetyCopies []string              `json:"additional_safety_copies,omitempty"`
	Checks                 []s3store.CheckResult `json:"checks,omitempty"`
	Detail                 string                `json:"detail,omitempty"`
	Error                  string                `json:"error,omitempty"`
}

func peerPreflight(ctx context.Context, rt *Runtime, peer string, request PeerComponentRequest) (*drivers.PreflightOutcome, error) {
	preflightCtx, cancel := context.WithTimeout(ctx, core.PeerPreflightTimeout)
	defer cancel()
	request.ReadOnly = true
	deadline, err := core.PeerDeadline(preflightCtx, rt)
	if err != nil {
		return nil, err
	}
	request.Deadline = deadline
	target, err := rt.PeerSSHTarget(preflightCtx, peer)
	if err != nil {
		return nil, err
	}
	target.CommandTimeout = core.PeerCommandTimeout(preflightCtx, core.PeerPreflightTimeout)
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	command := rt.PeerCommand("preflight-peer", nil)
	result, err := rt.SSH.RunWithKeepalive(preflightCtx, target, command, payload)
	if err != nil {
		return nil, err
	}
	return DecodePeerPreflightResult(rt, peer, result.RawStdout, result.ExitCode, result.Stderr)
}

func DecodePeerPreflightResult(rt *Runtime, peer, stdout string, exitCode int, stderr string) (*drivers.PreflightOutcome, error) {
	var response PeerPreflightResponse
	if unmarshalErr := json.Unmarshal([]byte(stdout), &response); unmarshalErr != nil {
		return nil, fmt.Errorf("peer %s preflight failed (exit %d): %s", peer, exitCode, core.RedactText(rt, strings.TrimSpace(stderr)))
	}
	if err := buildinfo.ValidateCoordinatorResponseProtocol(response.ProtocolVersion); err != nil {
		return nil, err
	}
	if exitCode != 0 || !response.OK {
		return nil, fmt.Errorf("peer %s preflight failed: %s", peer, core.RedactText(rt, response.Error))
	}
	if response.Outcome == nil {
		return nil, fmt.Errorf("peer %s preflight failed: response missing outcome", peer)
	}
	return response.Outcome, nil
}

func peerCleanupSafety(ctx context.Context, rt *Runtime, peer string, request PeerSafetyCleanupRequest) error {
	target, err := rt.PeerSSHTarget(ctx, peer)
	if err != nil {
		return err
	}
	target.CommandTimeout = core.PeerCommandTimeout(ctx, rt.RestoreDeadline())
	payload, err := json.Marshal(request)
	if err != nil {
		return err
	}
	command := rt.PeerCommand("cleanup-safety-peer", nil)
	result, err := rt.SSH.RunWithKeepalive(ctx, target, command, payload)
	if err != nil {
		return err
	}
	var response PeerSafetyCleanupResponse
	if unmarshalErr := json.Unmarshal([]byte(result.RawStdout), &response); unmarshalErr != nil {
		return fmt.Errorf("peer %s safety cleanup failed (exit %d): %s", peer, result.ExitCode, core.RedactText(rt, strings.TrimSpace(result.Stderr)))
	}
	if err := buildinfo.ValidateCoordinatorResponseProtocol(response.ProtocolVersion); err != nil {
		return err
	}
	if result.ExitCode != 0 || !response.OK {
		return fmt.Errorf("peer %s safety cleanup failed: %s", peer, core.RedactText(rt, response.Error))
	}
	return nil
}

func peerRestore(ctx context.Context, rt *Runtime, peer string, request PeerComponentRequest) (*PeerRestoreResponse, error) {
	target, err := rt.PeerSSHTarget(ctx, peer)
	if err != nil {
		return nil, err
	}
	target.CommandTimeout = core.PeerCommandTimeout(ctx, rt.RestoreDeadline())
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	command := rt.PeerCommand("restore-peer", nil)
	result, err := rt.SSH.RunWithKeepalive(ctx, target, command, payload)
	if err != nil {
		return nil, err
	}
	var response PeerRestoreResponse
	if unmarshalErr := json.Unmarshal([]byte(result.RawStdout), &response); unmarshalErr != nil {
		return nil, fmt.Errorf("peer %s restore failed (exit %d): %s", peer, result.ExitCode, core.RedactText(rt, strings.TrimSpace(result.Stderr)))
	}
	if err := buildinfo.ValidateCoordinatorResponseProtocol(response.ProtocolVersion); err != nil {
		return nil, err
	}
	if result.ExitCode != 0 || !response.OK {
		response.Error = core.RedactText(rt, response.Error)
		return &response, fmt.Errorf("peer %s restore failed: %s", peer, response.Error)
	}
	return &response, nil
}

// peerLocalDriver resolves the component strictly from local configuration and
// verifies it belongs to this machine. Request-supplied drivers are ignored.
func peerLocalDriver(rt *Runtime, component string) (config.DriverConfig, error) {
	if rt == nil || rt.Config == nil {
		return config.DriverConfig{}, fmt.Errorf("peer config is unavailable")
	}
	driver, ok := rt.Config.Drivers[component]
	if !ok || component == "" {
		return config.DriverConfig{}, fmt.Errorf("component %q is not configured on peer", component)
	}
	if rt.LocalMachine == nil || driver.Host != rt.LocalMachine.Name {
		return config.DriverConfig{}, fmt.Errorf("local machine does not match driver host %q", driver.Host)
	}
	return driver, nil
}

// peerVerifiedSource loads the signed run record for request.RunID and returns
// the verified source component matching request.Source.Name. Request-supplied
// source and outcome data are never trusted.
func PeerVerifiedSource(ctx context.Context, rt *Runtime, request PeerComponentRequest, driver config.DriverConfig) (s3store.ComponentRecord, error) {
	if strings.TrimSpace(request.RunID) == "" {
		return s3store.ComponentRecord{}, fmt.Errorf("peer request is missing run_id")
	}
	if rt == nil || rt.Store == nil {
		return s3store.ComponentRecord{}, fmt.Errorf("peer store is unavailable")
	}
	entry, err := s3store.LoadRunRecordWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys, request.RunID)
	if err != nil {
		return s3store.ComponentRecord{}, fmt.Errorf("load run record %q: %w", request.RunID, err)
	}
	if entry == nil || !entry.Valid || entry.Record.Status != s3store.RunStatusCommitted || entry.Record.TombstonedAt != "" {
		reason := "invalid run record"
		if entry != nil && entry.Error != "" {
			reason = entry.Error
		}
		return s3store.ComponentRecord{}, fmt.Errorf("run %q is not a valid committed run: %s", request.RunID, reason)
	}
	sourceName := strings.TrimSpace(request.Source.Name)
	if sourceName == "" {
		return s3store.ComponentRecord{}, fmt.Errorf("peer request is missing source component name")
	}
	var source *s3store.ComponentRecord
	for index := range entry.Record.Components {
		if entry.Record.Components[index].Name == sourceName {
			source = &entry.Record.Components[index]
			break
		}
	}
	if source == nil {
		return s3store.ComponentRecord{}, fmt.Errorf("component %q not found in run %q", sourceName, request.RunID)
	}
	if source.Type != driver.Type {
		return s3store.ComponentRecord{}, fmt.Errorf("component %q: source type %q does not match local driver type %q", sourceName, source.Type, driver.Type)
	}
	if source.MediaKind != drivers.MediaKind(driver.Type) {
		return s3store.ComponentRecord{}, fmt.Errorf("component %q: source media kind %q does not match local driver type %q", sourceName, source.MediaKind, driver.Type)
	}
	return *source, nil
}

func peerPreflightOutcome(ctx context.Context, rt *Runtime, request PeerComponentRequest, driver config.DriverConfig, source s3store.ComponentRecord) (*drivers.PreflightOutcome, error) {
	return drivers.PreflightComponentWithOptions(ctx, core.DriverRuntimeWithReadOnly(rt, true), request.Component, driver, source, request.Profile, drivers.PreflightOptions{
		AllowStopped: request.AllowStopped, AllowMajorVersionUpgrade: request.AllowMajorVersionUpgrade,
	})
}

// RunPreflightPeer implements the preflight-peer subcommand.
func RunPreflightPeer(ctx context.Context, rt *Runtime, stdin []byte) (*PeerPreflightResponse, error) {
	response := &PeerPreflightResponse{ProtocolVersion: buildinfo.ProtocolVersion}
	if err := buildinfo.ValidatePeerPayloadProtocolVersion(stdin); err != nil {
		if errors.Is(err, buildinfo.ErrProtocolVersion) {
			response.Error = err.Error()
			return response, err
		}
		return nil, err
	}
	var request PeerComponentRequest
	if err := json.Unmarshal(stdin, &request); err != nil {
		return nil, err
	}
	if !request.ReadOnly {
		message := "preflight-peer requires read-only mode"
		response.Error = message
		return response, errors.New(message)
	}
	ctx, cancel, err := core.ContextWithPeerDeadline(ctx, request.Deadline, core.PeerPreflightTimeout, rt.LeaseStore())
	if err != nil {
		response.Error = err.Error()
		return response, err
	}
	defer cancel()
	cappedCtx, capCancel := context.WithTimeout(ctx, core.PeerPreflightTimeout)
	defer capCancel()
	ctx = cappedCtx
	driver, err := peerLocalDriver(rt, request.Component)
	if err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	source, err := PeerVerifiedSource(ctx, rt, request, driver)
	if err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	outcome, preflightErr := peerPreflightOutcome(ctx, rt, request, driver, source)
	if preflightErr != nil {
		message := core.RedactText(rt, preflightErr.Error())
		response.Error = message
		return response, errors.New(message)
	}
	response.OK = true
	response.Outcome = outcome
	return response, nil
}

// RunRestorePeer implements the restore-peer subcommand.
func RunRestorePeer(ctx context.Context, rt *Runtime, stdin []byte) (*PeerRestoreResponse, error) {
	response := &PeerRestoreResponse{ProtocolVersion: buildinfo.ProtocolVersion}
	if err := buildinfo.ValidatePeerPayloadProtocolVersion(stdin); err != nil {
		if errors.Is(err, buildinfo.ErrProtocolVersion) {
			response.Error = err.Error()
			return response, err
		}
		return nil, err
	}
	var request PeerComponentRequest
	if err := json.Unmarshal(stdin, &request); err != nil {
		return nil, err
	}
	if !request.ReadOnly {
		message := "restore-peer requires read-only mode"
		response.Error = message
		return response, errors.New(message)
	}
	ctx, cancel, err := core.ContextWithPeerDeadline(ctx, request.Deadline, rt.RestoreDeadline(), rt.LeaseStore())
	if err != nil {
		response.Error = err.Error()
		return response, err
	}
	defer cancel()
	driver, err := peerLocalDriver(rt, request.Component)
	if err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	lease := PeerLease{
		Owner: request.LeaseOwner, RunID: request.LeaseRunID, ETag: request.LeaseETag,
		Generation: request.LeaseGeneration, ExpiresAt: request.LeaseExpiresAt, Deadline: request.Deadline,
	}
	if lease.Owner == "" || lease.RunID == "" || lease.ETag == "" {
		message := "restore-peer request is missing lease ownership"
		response.Error = message
		return response, errors.New(message)
	}
	opCtx, stopLeaseWatch := core.WatchPeerLease(ctx, rt, lease)
	defer stopLeaseWatch()
	ctx = opCtx
	verifyLease := func() error {
		return core.VerifyPeerLease(ctx, rt, lease)
	}
	if err := verifyLease(); err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	source, err := PeerVerifiedSource(ctx, rt, request, driver)
	if err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	outcome, err := peerPreflightOutcome(ctx, rt, request, driver, source)
	if err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	restoreOutcome, err := drivers.RestoreComponent(ctx, core.DriverRuntimeWithReadOnly(rt, true), request.Component, driver, source, outcome, drivers.RestoreOptions{
		RunID: request.RunID, OperationID: request.OperationID, Profile: request.Profile,
		AllowMajorVersionUpgrade: request.AllowMajorVersionUpgrade,
		BeforeMutation:           verifyLease,
		RecordSafety: func(string) error {
			return verifyLease()
		},
		RetainSafety: request.RetainSafety,
	})
	response.OK = err == nil
	response.Mutated = restoreOutcome.Mutated
	response.Collision = errors.Is(err, drivers.ErrScratchCollision)
	response.SafetyCopy = restoreOutcome.SafetyCopy
	response.SafetyRetained = restoreOutcome.SafetyRetained
	response.AdditionalSafetyCopies = append([]string{}, restoreOutcome.AdditionalSafetyCopies...)
	response.Checks = restoreOutcome.Checks
	response.Detail = restoreOutcome.Detail
	if err != nil {
		response.Error = core.RedactText(rt, err.Error())
		return response, errors.New(response.Error)
	}
	return response, nil
}

// RunSafetyCleanupPeer implements the cleanup-safety-peer subcommand.
func RunSafetyCleanupPeer(ctx context.Context, rt *Runtime, stdin []byte) (*PeerSafetyCleanupResponse, error) {
	response := &PeerSafetyCleanupResponse{ProtocolVersion: buildinfo.ProtocolVersion}
	if err := buildinfo.ValidatePeerPayloadProtocolVersion(stdin); err != nil {
		if errors.Is(err, buildinfo.ErrProtocolVersion) {
			response.Error = err.Error()
			return response, err
		}
		return nil, err
	}
	var request PeerSafetyCleanupRequest
	if err := json.Unmarshal(stdin, &request); err != nil {
		return nil, err
	}
	ctx, cancel, err := core.ContextWithPeerDeadline(ctx, request.Deadline, rt.RestoreDeadline(), rt.LeaseStore())
	if err != nil {
		response.Error = err.Error()
		return response, err
	}
	defer cancel()
	driver, err := peerLocalDriver(rt, request.Component)
	if err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	lease := PeerLease{
		Owner: request.LeaseOwner, RunID: request.LeaseRunID, ETag: request.LeaseETag,
		Generation: request.LeaseGeneration, ExpiresAt: request.LeaseExpiresAt, Deadline: request.Deadline,
	}
	if lease.Owner == "" || lease.RunID == "" || lease.ETag == "" {
		message := "cleanup-safety-peer request is missing lease ownership"
		response.Error = message
		return response, errors.New(message)
	}
	opCtx, stopLeaseWatch := core.WatchPeerLease(ctx, rt, lease)
	defer stopLeaseWatch()
	ctx = opCtx
	if err := core.VerifyPeerLease(ctx, rt, lease); err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	componentRequest := PeerComponentRequest{
		RunID: request.RunID, Profile: request.Profile, Component: request.Component,
		Source: request.Source, AllowStopped: request.AllowStopped,
		AllowMajorVersionUpgrade: request.AllowMajorVersionUpgrade,
	}
	source, err := PeerVerifiedSource(ctx, rt, componentRequest, driver)
	if err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	outcome, err := drivers.TargetIdentity(ctx, core.DriverRuntimeWithReadOnly(rt, true), request.Component, driver, source, request.Profile)
	if err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	if err := drivers.ValidateSafetyCleanupResources(request.Resources, request.Component, driver.Type, outcome, request.OperationID); err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	if err := core.VerifyPeerLease(ctx, rt, lease); err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	if err := drivers.CleanupSafetyResources(ctx, core.DriverRuntimeWithReadOnly(rt, true), request.Resources); err != nil {
		message := core.RedactText(rt, err.Error())
		response.Error = message
		return response, errors.New(message)
	}
	response.OK = true
	return response, nil
}
