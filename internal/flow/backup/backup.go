package backup

import (
	"archive/tar"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/metrics"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

// BackupOptions controls a backup run.
type BackupOptions struct {
	DryRun bool
	RunID  string
}

// BackupPlan is the read-only plan returned by backup dry-run.
type BackupPlan struct {
	RunID           string                `json:"run_id"`
	Coordinator     string                `json:"coordinator"`
	QuiesceServices []string              `json:"quiesce_services"`
	Components      []BackupPlanComponent `json:"components"`
}

type BackupPlanComponent struct {
	Name    string `json:"name"`
	Host    string `json:"host"`
	Type    string `json:"type"`
	Service string `json:"service"`
	Action  string `json:"action"`
}

// BackupResult is the backup operation result.
type BackupResult struct {
	RunID           string              `json:"run_id"`
	Status          string              `json:"status"`
	DryRun          bool                `json:"dry_run,omitempty"`
	Plan            *BackupPlan         `json:"plan,omitempty"`
	Record          *s3store.RunRecord  `json:"record,omitempty"`
	Prune           *s3store.PruneState `json:"prune,omitempty"`
	DataCompletedAt string              `json:"data_completed_at,omitempty"`
	Warning         string              `json:"warning,omitempty"`
}

// RunBackup executes the scheduled/adhoc coordinator backup flow.
func RunBackup(ctx context.Context, rt *Runtime, opts BackupOptions) (result *BackupResult, retErr error) {
	if err := core.RequireRestic(rt); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	runID := opts.RunID
	if runID == "" {
		runID = s3store.NewRunID(now)
	}
	if opts.DryRun {
		return backupDryRun(ctx, rt, runID)
	}
	attemptStart := time.Now().UTC()
	defer func() {
		writeBackupAttemptMetrics(rt, attemptStart, result, retErr, metrics.WriteBackupTextfile, rt.Logf)
	}()
	parentCtx, cancel := context.WithTimeout(ctx, rt.BackupUnitDeadline())
	defer cancel()
	rt.Ping(parentCtx, "backup", "start", fmt.Sprintf("backup run %s starting", runID))
	success := false
	defer func() {
		if success {
			return
		}
		body := "backup failed"
		if retErr != nil {
			body = fmt.Sprintf("backup failed: %v", retErr)
		}
		rt.Ping(context.Background(), "backup", "fail", body)
	}()
	if err := core.VerifyCoordinator(rt); err != nil {
		return nil, err
	}
	if rt.PrivateKey == nil {
		return nil, fmt.Errorf("coordinator signing private key is not configured")
	}
	// Pre-lease failures (coordinator/signing key, conditional-write probe, and
	// lease contention) are attempts recorded via pings/logs only and never write
	// a run record without the lease (STO-008, STO-011).
	lease, owner, err := acquireBackupLease(parentCtx, rt, runID)
	if err != nil {
		return nil, err
	}
	opCtx := lease.StartHeartbeat(parentCtx)
	defer lease.StopHeartbeat()
	state := s3store.QuiesceState{
		Project: rt.SourceProject, Env: rt.SourceEnv, RunID: runID, Operation: s3store.OperationBackup,
		OperationID: runID, TargetContext: rt.Config.UncloudContext, Services: append([]string{}, rt.Config.Quiesce.Services...),
		Phase: s3store.PhasePrepared, Mutated: false, Owner: owner, Coordinator: rt.LocalMachine.Name,
	}
	result = &BackupResult{RunID: runID, Status: "running"}
	components := []s3store.ComponentRecord{}
	startedAt := now
	phaseCtx, phaseCancel := context.WithTimeout(opCtx, rt.BackupDeadline())
	defer phaseCancel()
	if err := syncStateETag(phaseCtx, rt, &state); err != nil {
		return FailBackup(phaseCtx, rt, lease, state, &result, components, startedAt, core.LeaseError(lease, err))
	}
	if err := HandleStaleQuiesce(phaseCtx, rt, lease, &state); err != nil {
		return handleBackupStaleFailure(phaseCtx, rt, lease, state, &result, components, runID, startedAt, err)
	}
	if err := syncStateETag(phaseCtx, rt, &state); err != nil {
		return FailBackup(phaseCtx, rt, lease, state, &result, components, startedAt, core.LeaseError(lease, err))
	}
	plan, err := buildBackupPlan(phaseCtx, rt, runID)
	if err != nil {
		return FailBackup(phaseCtx, rt, lease, state, &result, components, startedAt, core.LeaseError(lease, err))
	}
	if err := PrepareBackup(phaseCtx, rt, lease, &state, plan); err != nil {
		return FailBackup(phaseCtx, rt, lease, state, &result, components, startedAt, core.LeaseError(lease, err))
	}
	if err := PersistState(phaseCtx, rt, lease, &state, s3store.PhasePrepared); err != nil {
		return FailBackup(phaseCtx, rt, lease, state, &result, components, startedAt, core.LeaseError(lease, err))
	}
	components, err = runQuiescedDump(phaseCtx, rt, lease, &state, runID, result)
	if err != nil {
		return FailBackup(phaseCtx, rt, lease, state, &result, components, startedAt, core.LeaseError(lease, err))
	}
	resticCheck, verification, err := validateBackup(phaseCtx, rt, runID, components)
	if err != nil {
		return FailBackupValidation(phaseCtx, rt, lease, state, result, runID, startedAt, components, resticCheck, verification, core.LeaseError(lease, err))
	}
	record := buildRunRecord(rt, runID, startedAt, s3store.RunStatusCommitted, components, resticCheck, verification, "")
	if err := saveRecord(phaseCtx, rt, lease, record); err != nil {
		return FailBackup(phaseCtx, rt, lease, state, &result, components, startedAt, core.LeaseError(lease, fmt.Errorf("write committed run record: %w", err)))
	}
	phaseCancel()
	result.Record = &record
	result.Status = s3store.RunStatusCommitted
	finalizeErr := CompleteBackupRun(parentCtx, opCtx, rt, lease, &state, result, runID, components)
	if finalizeErr != nil {
		result.Warning = joinWarning(result.Warning, finalizeErr.Error())
		return result, finalizeErr
	}
	success = true
	return result, nil
}

func handleBackupStaleFailure(ctx context.Context, rt *Runtime, lease *s3store.Lease, state s3store.QuiesceState, result **BackupResult, components []s3store.ComponentRecord, runID string, startedAt time.Time, cause error) (*BackupResult, error) {
	var staleFailure *core.StaleQuiesceFailure
	if errors.As(cause, &staleFailure) {
		return FailStaleBackup(ctx, rt, lease, runID, startedAt, *result, core.LeaseError(lease, cause))
	}
	return FailBackup(ctx, rt, lease, state, result, components, startedAt, core.LeaseError(lease, cause))
}

func CompleteBackupRun(parentCtx, opCtx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *BackupResult, runID string, components []s3store.ComponentRecord) error {
	warnPriorPruneFailure(opCtx, rt, result)
	pruneCtx, pruneCancel := backupPruneContext(parentCtx, opCtx, rt.PruneDeadline())
	pruneState, pruneWarning, pruneErr := RunRetentionUnderLease(pruneCtx, rt, lease)
	pruneCancel()
	if pruneState != nil {
		result.Prune = pruneState
	}
	if pruneErr != nil {
		if s3store.IsLeaseLost(lease.Err()) || s3store.IsLeaseLost(pruneErr) {
			return fmt.Errorf("prune lease lost: %w", core.LeaseError(lease, pruneErr))
		}
		rt.Logf("warning: retention prune failed: %v", pruneErr)
		result.Warning = joinWarning(result.Warning, pruneWarning)
	}
	if leaseErr := lease.Err(); leaseErr != nil {
		if s3store.IsLeaseLost(leaseErr) {
			return fmt.Errorf("prune lease lost: %w", leaseErr)
		}
		rt.Logf("warning: lease heartbeat warning after prune: %v", leaseErr)
	}
	finalizeCtx, finalizeCancel, err := backupFinalizationContext(parentCtx)
	if err != nil {
		return err
	}
	defer finalizeCancel()
	if err := finalizeBackupState(finalizeCtx, rt, lease, state, result); err != nil {
		return err
	}
	body := fmt.Sprintf("backup run %s committed (%d components)", runID, len(components))
	if result.Warning != "" {
		body += "\nwarning: " + result.Warning
	}
	rt.Ping(context.Background(), "backup", "success", body)
	return nil
}

func warnPriorPruneFailure(ctx context.Context, rt *Runtime, result *BackupResult) {
	priorPrune, err := LoadPriorPruneState(ctx, rt)
	if err != nil {
		rt.Logf("warning: read prior prune state: %v", err)
		return
	}
	if priorPrune == nil || priorPrune.Status != "failed" {
		return
	}
	warning := "previous prune failed: " + priorPrune.Error
	if priorPrune.ExitCode != 0 {
		warning = fmt.Sprintf("%s (exit %d)", warning, priorPrune.ExitCode)
	}
	result.Warning = joinWarning(result.Warning, warning)
}

func finalizeBackupState(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result *BackupResult) error {
	persistErr := PersistState(ctx, rt, lease, state, s3store.PhaseComplete)
	if persistErr != nil && errors.Is(persistErr, s3store.ErrLeaseLost) {
		lease.StopHeartbeat()
		return fmt.Errorf("persist complete quiesce state: %w", persistErr)
	}
	releaseErr := releaseLeaseCapped(ctx, rt, lease)
	if persistErr == nil && releaseErr == nil {
		return nil
	}
	if persistErr != nil {
		rt.Logf("warning: persist complete quiesce state: %v", persistErr)
		result.Warning = joinWarning(result.Warning, "persist complete quiesce state: "+persistErr.Error())
	}
	if releaseErr != nil {
		rt.Logf("warning: lease release failed: %v", releaseErr)
		result.Warning = joinWarning(result.Warning, "lease release: "+releaseErr.Error())
	}
	return joinFinalizationErrors(persistErr, releaseErr)
}

func LoadPriorPruneState(ctx context.Context, rt *Runtime) (*s3store.PruneState, error) {
	readCtx, cancel := context.WithTimeout(ctx, core.FailureWriteTimeout)
	defer cancel()
	keys := append([]ed25519.PublicKey{rt.PublicKey}, rt.TrustedPublicKeys...)
	return s3store.LoadPruneStateSignedWithHistorical(readCtx, rt.Store, keys, rt.HistoricalKeys)
}

func backupPruneContext(parentCtx, opCtx context.Context, PruneDeadline time.Duration) (context.Context, context.CancelFunc) {
	deadline := time.Now().UTC().Add(PruneDeadline)
	if parentDeadline, ok := parentCtx.Deadline(); ok {
		reserved := parentDeadline.Add(-core.FinalizationReserve)
		if reserved.Before(deadline) {
			deadline = reserved
		}
	}
	return context.WithDeadline(opCtx, deadline)
}

func backupFinalizationContext(parentCtx context.Context) (context.Context, context.CancelFunc, error) {
	deadline, ok := parentCtx.Deadline()
	if !ok {
		return nil, nil, fmt.Errorf("backup finalization requires a bounded parent deadline")
	}
	if remaining := time.Until(deadline); remaining < core.MinFinalizationTimeout {
		return nil, nil, fmt.Errorf("backup finalization deadline exhausted: %v remaining", remaining)
	}
	ctx, cancel := context.WithDeadline(context.WithoutCancel(parentCtx), deadline)
	return ctx, cancel, nil
}

func releaseLeaseCapped(ctx context.Context, rt *Runtime, lease *s3store.Lease) error {
	if lease == nil {
		return nil
	}
	lease.StopHeartbeat()
	if rt.LeaseStore() == nil {
		return fmt.Errorf("S3 store unavailable for lease release")
	}
	const attempts = 3
	var lastErr error
	for attempt := range attempts {
		if attempt > 0 {
			if sleepErr := rt.RetrySleepDelay(ctx, time.Duration(attempt)*100*time.Millisecond); sleepErr != nil {
				return lastErr
			}
		}
		lastErr = s3store.ReleaseLeaseWithETag(ctx, rt.LeaseStore(), lease.Owner, lease.RunID, lease.Generation())
		if lastErr == nil || errors.Is(lastErr, s3store.ErrLeaseLost) || ctx.Err() != nil {
			return lastErr
		}
	}
	return lastErr
}

func joinFinalizationErrors(persistErr, releaseErr error) error {
	if persistErr == nil {
		return fmt.Errorf("finalize backup run: %w", releaseErr)
	}
	if releaseErr == nil {
		return fmt.Errorf("finalize backup run: %w", persistErr)
	}
	return fmt.Errorf("finalize backup run: persist state: %v; lease release: %w", persistErr, releaseErr)
}

func joinWarning(existing, addition string) string {
	switch {
	case existing == "":
		return addition
	case addition == "":
		return existing
	default:
		return existing + "; " + addition
	}
}

func writeBackupAttemptMetrics(rt *Runtime, startedAt time.Time, result *BackupResult, retErr error, write func(string, metrics.BackupSample) error, logf func(string, ...any)) {
	if rt == nil || rt.Config == nil || rt.Config.Metrics.Textfile == "" {
		return
	}
	sample := backupAttemptSample(startedAt, time.Now().UTC(), result, retErr)
	if err := write(rt.Config.Metrics.Textfile, sample); err != nil {
		logf("warning: write metrics textfile %s: %v", rt.Config.Metrics.Textfile, err)
	}
}

func backupAttemptSample(startedAt, finishedAt time.Time, result *BackupResult, retErr error) metrics.BackupSample {
	return metrics.BackupSample{
		Timestamp: finishedAt,
		Success:   retErr == nil && result != nil && result.Status == s3store.RunStatusCommitted,
		Duration:  finishedAt.Sub(startedAt),
		RunBytes:  backupRunBytes(result),
	}
}

func backupRunBytes(result *BackupResult) int64 {
	if result == nil || result.Record == nil || result.Record.Status != s3store.RunStatusCommitted {
		return 0
	}
	var total int64
	for _, component := range result.Record.Components {
		if component.UncompressedBytes != nil && *component.UncompressedBytes > 0 {
			total += *component.UncompressedBytes
		}
		if component.Manifest != nil && component.Manifest.TotalBytes > 0 {
			total += component.Manifest.TotalBytes
		}
	}
	return total
}

func backupDryRun(ctx context.Context, rt *Runtime, runID string) (*BackupResult, error) {
	plan, err := buildBackupPlan(ctx, rt, runID)
	if err != nil {
		return nil, err
	}
	return &BackupResult{RunID: runID, Status: "dry_run", DryRun: true, Plan: plan}, nil
}

func FailStaleBackup(ctx context.Context, rt *Runtime, lease *s3store.Lease, runID string, startedAt time.Time, result *BackupResult, cause error) (*BackupResult, error) {
	if result != nil {
		result.Status = s3store.RunStatusFailed
	}
	if backupLeaseLost(lease, cause) {
		if result != nil {
			result.Warning = joinWarning(result.Warning, "lease ownership lost; failed record, state, and lease release skipped")
		}
		cleanupErr := RunOwnershipLostStaleCleanup(ctx, rt, lease, runID, cause)
		if cleanupErr != nil {
			if result != nil {
				result.Warning = joinWarning(result.Warning, "ownership-lost stale cleanup: "+cleanupErr.Error())
			}
			return result, fmt.Errorf("%w; ownership-lost stale cleanup: %v", cause, cleanupErr)
		}
		return result, cause
	}
	freshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	record := buildRunRecord(rt, runID, startedAt, s3store.RunStatusFailed, []s3store.ComponentRecord{},
		s3store.ResticCheck{Performed: false}, s3store.Verification{OK: false, Errors: []string{cause.Error()}}, cause.Error())
	if saveErr := saveRecord(freshCtx, rt, lease, record); saveErr != nil {
		rt.Logf("warning: write failed stale backup record: %v", saveErr)
		if result != nil {
			result.Warning = joinWarning(result.Warning, "write failed run record: "+saveErr.Error())
		}
	}
	cleanupAttempted, cleanupErr := RetryStaleCleanup(freshCtx, rt, lease, runID, cause)
	cleanupPending := errors.As(cleanupErr, new(*CleanupPendingError))
	if cleanupPending {
		result.Warning = joinWarning(result.Warning, "cleanup still running detached; services may still be starting")
	} else if !cleanupAttempted || cleanupErr != nil {
		if releaseErr := core.ReleaseLeaseBounded(ctx, rt, lease); releaseErr != nil {
			rt.Logf("warning: lease release failed: %v", releaseErr)
			result.Warning = joinWarning(result.Warning, "lease release: "+releaseErr.Error())
		}
	}
	result.Status = s3store.RunStatusFailed
	if cleanupErr != nil {
		return result, fmt.Errorf("%w; %v", cause, cleanupErr)
	}
	return result, cause
}

func RetryStaleCleanup(ctx context.Context, rt *Runtime, lease *s3store.Lease, runID string, cause error) (bool, error) {
	stale, _, err := rt.LoadQuiesceStateWithETag(ctx, rt.StateStore())
	if err != nil {
		return false, err
	}
	if stale == nil {
		return false, nil
	}
	leaseInfo, _, err := s3store.LoadLease(ctx, rt.LeaseStore())
	if err != nil {
		return false, err
	}
	now, err := rt.LeaseStore().Now(ctx)
	if err != nil {
		return false, fmt.Errorf("stale state server time: %w", err)
	}
	action, _ := s3store.ClassifyStaleStateFor(stale, rt.Config.UncloudContext, leaseInfo, now)
	if action != s3store.StaleCleanupStart {
		return false, nil
	}
	req := buildStaleCleanupRequest(rt, stale, lease, runID, cause, false)
	lease.StopHeartbeat()
	return true, core.CleanupDetachedRunner(core.CleanupWaitContext(lease, ctx), req, true)
}

func RunOwnershipLostStaleCleanup(ctx context.Context, rt *Runtime, lease *s3store.Lease, runID string, cause error) error {
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	stale, _, err := rt.LoadQuiesceStateWithETag(readCtx, rt.StateStore())
	if err != nil {
		return fmt.Errorf("load stale quiesce state: %w", err)
	}
	if stale == nil {
		return nil
	}
	if err := validateOwnershipLostStaleState(rt, lease, stale); err != nil {
		return err
	}
	LeaseStore := rt.LeaseStore()
	if LeaseStore == nil {
		return fmt.Errorf("stale state lease store unavailable")
	}
	now, err := LeaseStore.Now(readCtx)
	if err != nil {
		return fmt.Errorf("stale state server time: %w", err)
	}
	action, reason := s3store.ClassifyStaleStateFor(stale, rt.Config.UncloudContext, nil, now)
	if action == s3store.StaleFailClosed {
		return fmt.Errorf("stale quiesce state requires operator action: %s", reason)
	}
	if action != s3store.StaleCleanupStart {
		return nil
	}
	if !core.StateMayHaveStoppedServices(*stale) && len(stale.ScratchResources) == 0 && len(stale.SafetyResources) == 0 {
		return nil
	}
	req := buildStaleCleanupRequest(rt, stale, lease, runID, cause, true)
	return core.CleanupDetachedRunner(core.CleanupWaitContext(lease, ctx), req, true)
}

func validateOwnershipLostStaleState(rt *Runtime, lease *s3store.Lease, stale *s3store.QuiesceState) error {
	if err := s3store.ValidateQuiesceState(stale); err != nil {
		return fmt.Errorf("stale quiesce state invalid: %w", err)
	}
	if stale.Project != rt.SourceProject || stale.Env != rt.SourceEnv {
		return fmt.Errorf("stale quiesce state project/env %q/%q does not match %q/%q", stale.Project, stale.Env, rt.SourceProject, rt.SourceEnv)
	}
	if lease == nil || stale.Owner != lease.Owner || stale.RunID != lease.RunID {
		return fmt.Errorf("stale quiesce state owner/run %q/%q does not match lease %v", stale.Owner, stale.RunID, leaseIdentity(lease))
	}
	if rt.Config == nil || stale.TargetContext != rt.Config.UncloudContext {
		return fmt.Errorf("stale quiesce state target_context %q does not match runner context", stale.TargetContext)
	}
	return nil
}

func leaseIdentity(lease *s3store.Lease) string {
	if lease == nil {
		return "<nil>"
	}
	return lease.Owner + "/" + lease.RunID
}

func buildStaleCleanupRequest(rt *Runtime, stale *s3store.QuiesceState, lease *s3store.Lease, runID string, cause error, ownershipLost bool) CleanupRequest {
	owner := ""
	if lease != nil {
		owner = lease.Owner
	}
	coordinator := stale.Coordinator
	if coordinator == "" && rt.LocalMachine != nil {
		coordinator = rt.LocalMachine.Name
	}
	state := s3store.QuiesceState{
		Project: stale.Project, Env: stale.Env, RunID: stale.RunID, Operation: stale.Operation,
		OperationID: stale.OperationID, TargetContext: stale.TargetContext, Services: append([]string{}, stale.Services...),
		PriorRunningServices:   append([]string{}, stale.PriorRunningServices...),
		PriorRunningRecorded:   stale.PriorRunningRecorded,
		PriorRunningContainers: s3store.ClonePriorRunningContainers(stale.PriorRunningContainers),
		Phase:                  s3store.PhaseFailed, Mutated: stale.Mutated, Owner: stale.Owner, Coordinator: coordinator,
		Lifecycle: "pre_mutation_cleanup", Error: cause.Error(),
		MutatedComponents: append([]string{}, stale.MutatedComponents...),
		ScratchResources:  append([]string{}, stale.ScratchResources...),
		SafetyResources:   append([]string{}, stale.SafetyResources...),
	}
	if state.Project == "" {
		state.Project = rt.SourceProject
	}
	if state.Env == "" {
		state.Env = rt.SourceEnv
	}
	if state.RunID == "" {
		state.RunID = runID
	}
	if state.Owner == "" {
		state.Owner = owner
	}
	if state.Operation == "" {
		state.Operation = s3store.OperationBackup
	}
	req := core.BuildCleanupRequest(rt, state, lease, cause.Error())
	req.ServicesStopped = core.StateMayHaveStoppedServices(*stale)
	req.OwnershipLost = ownershipLost
	return req
}

func FailBackupValidation(ctx context.Context, rt *Runtime, lease *s3store.Lease, state s3store.QuiesceState, result *BackupResult, runID string, startedAt time.Time, components []s3store.ComponentRecord, resticCheck s3store.ResticCheck, verification s3store.Verification, cause error) (*BackupResult, error) {
	if result != nil {
		result.Status = s3store.RunStatusFailed
	}
	if backupLeaseLost(lease, cause) {
		if result != nil {
			result.Warning = joinWarning(result.Warning, "lease ownership lost; failed record and state update skipped")
		}
		if releaseErr := core.ReleaseLeaseBounded(ctx, rt, lease); releaseErr != nil && !errors.Is(releaseErr, s3store.ErrLeaseLost) {
			rt.Logf("warning: lease release failed: %v", releaseErr)
			if result != nil {
				result.Warning = joinWarning(result.Warning, "lease release: "+releaseErr.Error())
			}
		}
		return result, cause
	}
	freshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	evidenceErrors := []string{}
	record := buildRunRecord(rt, runID, startedAt, s3store.RunStatusFailed, components, resticCheck, verification, cause.Error())
	if err := saveRecord(freshCtx, rt, lease, record); err != nil {
		evidenceErrors = append(evidenceErrors, "write failed run record: "+err.Error())
	}
	state.Phase = s3store.PhaseComplete
	if err := PersistState(freshCtx, rt, lease, &state, s3store.PhaseComplete); err != nil {
		evidenceErrors = append(evidenceErrors, "persist complete quiesce state: "+err.Error())
	}
	if releaseErr := core.ReleaseLeaseBounded(ctx, rt, lease); releaseErr != nil {
		rt.Logf("warning: lease release failed: %v", releaseErr)
		evidenceErrors = append(evidenceErrors, "lease release: "+releaseErr.Error())
	}
	result.Status = s3store.RunStatusFailed
	if len(evidenceErrors) > 0 {
		warning := strings.Join(evidenceErrors, "; ")
		result.Warning = joinWarning(result.Warning, warning)
		return result, fmt.Errorf("%w; %s", cause, warning)
	}
	return result, cause
}

func runQuiescedDump(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, runID string, result *BackupResult) ([]s3store.ComponentRecord, error) {
	priorRunning, priorContainers, err := core.CapturePriorRunningServicesAndContainers(ctx, rt, state.Services)
	if err != nil {
		return nil, err
	}
	state.PriorRunningRecorded = true
	state.PriorRunningServices = priorRunning
	state.PriorRunningContainers = priorContainers
	if err := PersistState(ctx, rt, lease, state, s3store.PhaseStopping); err != nil {
		return nil, err
	}
	if err := quiesceStopBackup(ctx, rt, state); err != nil {
		return nil, err
	}
	if err := core.VerifyQuiescedServicesStopped(ctx, rt, state.Services); err != nil {
		return nil, err
	}
	if err := PersistState(ctx, rt, lease, state, s3store.PhaseStopped); err != nil {
		return nil, err
	}
	components, err := DumpAllComponents(ctx, rt, lease, runID)
	if err != nil {
		return components, err
	}
	if result != nil {
		result.DataCompletedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if err := PersistState(ctx, rt, lease, state, s3store.PhaseStarting); err != nil {
		return components, err
	}
	if err := QuiesceStartBackup(ctx, rt, state); err != nil {
		return components, err
	}
	if err := PersistState(ctx, rt, lease, state, s3store.PhaseComplete); err != nil {
		return components, err
	}
	return components, nil
}

func buildBackupPlan(ctx context.Context, rt *Runtime, runID string) (*BackupPlan, error) {
	if err := config.ValidateResolvedDatabaseDriverImages(rt.Config); err != nil {
		return nil, err
	}
	services, err := rt.UC.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	plan := &BackupPlan{
		RunID: runID, Coordinator: rt.Config.Project.Coordinator,
		QuiesceServices: append([]string{}, rt.Config.Quiesce.Services...),
	}
	for _, name := range rt.Config.DriverNames() {
		driver := rt.Config.Drivers[name]
		if driver.Type == "path" && rt.LocalMachine != nil && driver.Host == rt.LocalMachine.Name {
			if err := drivers.CheckPathRootMetadata(driver); err != nil {
				return nil, fmt.Errorf("backup plan component %q: %w", name, err)
			}
		}
		if _, err := resolveComponentContainer(services, name, driver); err != nil {
			return nil, fmt.Errorf("backup plan component %q: %w", name, err)
		}
		action := "restic-backup"
		if driver.Type == "postgres" || driver.Type == "mysql" || driver.Type == "sqlite" {
			action = "dump-stream"
		}
		plan.Components = append(plan.Components, BackupPlanComponent{
			Name: name, Host: driver.Host, Type: driver.Type, Service: driver.Service, Action: action,
		})
	}
	return plan, nil
}

func resolveComponentContainer(services []uncloudx.ServiceInfo, name string, driver config.DriverConfig) (string, error) {
	// Static placement validation must succeed before stale recovery restarts
	// stopped services; database dumps require a running replica while volume/path
	// mount inspection may use cleanly stopped containers (DRV-006).
	var container uncloudx.ContainerInfo
	var err error
	if driver.Type == "postgres" || driver.Type == "mysql" {
		container, err = uncloudx.ResolveContainer(services, driver.Service, driver.Host, driver.Primary)
	} else {
		container, err = uncloudx.ResolveContainerAnyState(services, driver.Service, driver.Host, driver.Primary)
	}
	if err != nil {
		if driver.Type == "sqlite" && (errors.Is(err, uncloudx.ErrNotFound) || strings.Contains(err.Error(), "not found")) {
			return "", nil
		}
		return "", fmt.Errorf("component %q: %w", name, err)
	}
	return container.ID, nil
}

func ensureRepoAndClearStaleLocks(ctx context.Context, rt *Runtime, lease *s3store.Lease) error {
	if lease == nil {
		return fmt.Errorf("lease unavailable for repository preparation")
	}
	if err := lease.Verify(ctx); err != nil {
		return fmt.Errorf("lease fencing before repository probe: %w", err)
	}
	exists, err := rt.Restic.Probe(ctx)
	if err != nil {
		return fmt.Errorf("restic repository probe: %w", err)
	}
	if !exists {
		if err := rt.Restic.EnsureRepo(ctx); err != nil {
			return err
		}
		return nil
	}
	if err := lease.Verify(ctx); err != nil {
		return fmt.Errorf("lease fencing before restic unlock: %w", err)
	}
	if err := rt.Restic.Unlock(ctx); err != nil {
		return fmt.Errorf("restic unlock: %w", err)
	}
	return nil
}

func PrepareBackup(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, plan *BackupPlan) error {
	if err := ensureRepoAndClearStaleLocks(ctx, rt, lease); err != nil {
		return err
	}
	for _, name := range rt.Config.DriverNames() {
		driver := rt.Config.Drivers[name]
		switch driver.Type {
		case "volume":
			if err := drivers.CheckVolumeQuiesce(ctx, rt.Config, driver, rt.UC, false); err != nil {
				return err
			}
		case "path":
			if err := drivers.CheckPathQuiesce(ctx, rt.Config, driver, rt.UC, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func HandleStaleQuiesce(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState) error {
	StateStore := rt.StateStore()
	if StateStore == nil {
		return &core.StaleQuiesceFailure{Cause: fmt.Errorf("stale quiesce state store unavailable")}
	}
	stale, _, err := rt.LoadQuiesceStateWithETag(ctx, StateStore)
	if err != nil {
		return &core.StaleQuiesceFailure{Cause: err}
	}
	leaseInfo, _, err := s3store.LoadLease(ctx, rt.LeaseStore())
	if err != nil {
		return &core.StaleQuiesceFailure{Cause: err}
	}
	now, err := rt.LeaseStore().Now(ctx)
	if err != nil {
		return &core.StaleQuiesceFailure{Cause: fmt.Errorf("stale state server time: %w", err)}
	}
	action, reason := s3store.ClassifyStaleStateFor(stale, rt.Config.UncloudContext, leaseInfo, now)
	switch action {
	case s3store.StaleNone:
		return nil
	case s3store.StaleFailClosed:
		return &core.StaleQuiesceFailure{Cause: fmt.Errorf("stale quiesce state requires operator action: %s", reason)}
	case s3store.StaleCleanupStart:
		return recoverStaleQuiesce(ctx, rt, lease, state, stale, reason)
	default:
		return nil
	}
}

func recoverStaleQuiesce(ctx context.Context, rt *Runtime, lease *s3store.Lease, state, stale *s3store.QuiesceState, reason string) error {
	services := append([]string{}, stale.ServicesToRestart()...)
	if err := lease.Verify(ctx); err != nil {
		return &core.StaleQuiesceFailure{Cause: err}
	}
	if s3store.StateMayHaveStoppedServices(*stale) && len(services) > 0 {
		if err := rt.QuiesceStartRequiredWithRetryAndPrior(ctx, services, stale.RestartPriorRunningContainers(), 90*time.Second); err != nil {
			core.MergeStaleResources(state, stale, stale.ScratchResources)
			return &core.StaleQuiesceFailure{Cause: fmt.Errorf("recover stale quiesce state: %w", err), CleanupRequired: true, Services: services}
		}
		if err := lease.Verify(ctx); err != nil {
			core.MergeStaleResources(state, stale, stale.ScratchResources)
			return &core.StaleQuiesceFailure{Cause: fmt.Errorf("lease fencing before stale state update: %w", err), CleanupRequired: true, Services: services}
		}
	}
	cleanupReq := core.BuildCleanupRequest(rt, *stale, lease, reason)
	host, hostErr := core.CleanupHost(rt, cleanupReq)
	if hostErr != nil {
		return &core.StaleQuiesceFailure{Cause: fmt.Errorf("recover stale quiesce state: %w", hostErr), CleanupRequired: true, Services: services}
	}
	remainingScratch, remainingSafety, cleanupErr := core.CleanupRequestResources(ctx, rt, host, cleanupReq, !cleanupReq.Mutated)
	core.MergeStaleCleanupResources(state, stale, remainingScratch, remainingSafety)
	stale.ScratchResources = append([]string{}, remainingScratch...)
	stale.SafetyResources = append([]string{}, remainingSafety...)
	if cleanupErr != nil {
		stale.Phase = s3store.PhaseFailed
		stale.Lifecycle = "stale_quiesce_cleanup_failed"
		stale.Error = cleanupErr.Error()
		if saveErr := saveStaleState(ctx, rt, lease, stale); saveErr != nil {
			return &core.StaleQuiesceFailure{Cause: fmt.Errorf("persist stale cleanup failure state: %w; cleanup: %v", saveErr, cleanupErr), CleanupRequired: true, Services: services}
		}
		return &core.StaleQuiesceFailure{Cause: fmt.Errorf("stale quiesce cleanup failed: %w", cleanupErr), CleanupRequired: true, Services: services}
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
	if err := saveStaleState(ctx, rt, lease, stale); err != nil {
		return &core.StaleQuiesceFailure{Cause: fmt.Errorf("save recovered stale state: %w", err), CleanupRequired: true, Services: services}
	}
	return nil
}

func saveStaleState(ctx context.Context, rt *Runtime, lease *s3store.Lease, stale *s3store.QuiesceState) error {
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

func syncStateETag(ctx context.Context, rt *Runtime, state *s3store.QuiesceState) error {
	_, etag, err := rt.LoadQuiesceStateWithETag(ctx, rt.StateStore())
	if err != nil {
		return err
	}
	state.ETag = etag
	return nil
}

func PersistState(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, phase string) error {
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

func quiesceStopBackup(ctx context.Context, rt *Runtime, state *s3store.QuiesceState) error {
	services := rt.Config.Quiesce.Services
	if state != nil {
		services = state.Services
	}
	if err := rt.QuiesceStopServices(ctx, services, true, config.QuiesceStopBudget); err != nil {
		return fmt.Errorf("quiesce stop: %w", err)
	}
	for _, name := range rt.Config.DriverNames() {
		driver := rt.Config.Drivers[name]
		switch driver.Type {
		case "volume":
			if err := drivers.CheckVolumeQuiesce(ctx, rt.Config, driver, rt.UC, true); err != nil {
				return err
			}
		case "path":
			if err := drivers.CheckPathQuiesce(ctx, rt.Config, driver, rt.UC, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func QuiesceStartBackup(ctx context.Context, rt *Runtime, state *s3store.QuiesceState) error {
	services := rt.Config.Quiesce.Services
	if state != nil {
		services = state.ServicesToRestart()
	}
	if len(services) == 0 {
		return nil
	}
	priorContainers := map[string][]string(nil)
	if state != nil {
		priorContainers = state.RestartPriorRunningContainers()
	}
	if err := rt.QuiesceStartRequiredWithRetryAndPrior(ctx, services, priorContainers, config.QuiesceStartAttemptBudget); err != nil {
		return fmt.Errorf("quiesce start failed after retries: %w", err)
	}
	return nil
}

type dumpTask func(context.Context) ([]s3store.ComponentRecord, []string, error)

type dumpTaskResult struct {
	records         []s3store.ComponentRecord
	failedSnapshots []string
	err             error
}

type failedSnapshotCollector struct {
	mu      sync.Mutex
	seen    map[string]bool
	ordered []string
}

func (c *failedSnapshotCollector) Record(snapshotID string) {
	if snapshotID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[string]bool{}
	}
	if c.seen[snapshotID] {
		return
	}
	c.seen[snapshotID] = true
	c.ordered = append(c.ordered, snapshotID)
}

func (c *failedSnapshotCollector) Snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.ordered) == 0 {
		return nil
	}
	return append([]string(nil), c.ordered...)
}

func DumpAllComponents(ctx context.Context, rt *Runtime, lease *s3store.Lease, runID string) ([]s3store.ComponentRecord, error) {
	tasks := []dumpTask{func(ctx context.Context) ([]s3store.ComponentRecord, []string, error) {
		return dumpLocalComponents(ctx, rt, lease, runID)
	}}
	for _, peer := range rt.Config.PeerHosts() {
		peer := peer
		tasks = append(tasks, func(ctx context.Context) ([]s3store.ComponentRecord, []string, error) {
			return dumpPeerComponents(ctx, rt, lease, peer, runID)
		})
	}
	records, failedSnapshots, dumpErr := runDumpTasks(ctx, tasks)
	cleanupErr := forgetFailedSnapshots(ctx, rt, lease, failedSnapshots)
	return records, errors.Join(dumpErr, cleanupErr)
}

func runDumpTasks(ctx context.Context, tasks []dumpTask) ([]s3store.ComponentRecord, []string, error) {
	dumpCtx, cancelDumps := context.WithCancel(ctx)
	defer cancelDumps()
	var cancelOnce sync.Once
	results := make([]dumpTaskResult, len(tasks))
	var wg sync.WaitGroup
	for index, task := range tasks {
		wg.Add(1)
		go func(index int, task dumpTask) {
			defer wg.Done()
			records, failedSnapshots, err := task(dumpCtx)
			results[index] = dumpTaskResult{records: records, failedSnapshots: failedSnapshots, err: err}
			if err != nil && !isDumpSiblingCancellation(dumpCtx, err) {
				cancelOnce.Do(cancelDumps)
			}
		}(index, task)
	}
	wg.Wait()
	records := []s3store.ComponentRecord{}
	failedSnapshots := []string{}
	for _, result := range results {
		records = append(records, result.records...)
		failedSnapshots = append(failedSnapshots, result.failedSnapshots...)
	}
	sort.SliceStable(records, func(i, j int) bool { return records[i].Name < records[j].Name })
	return records, failedSnapshots, joinDumpErrors(dumpCtx, results)
}

const (
	failedSnapshotForgetTimeout = 2 * time.Minute
	failedSnapshotForgetBackoff = 100 * time.Millisecond
)

func forgetFailedSnapshots(ctx context.Context, rt *Runtime, lease *s3store.Lease, snapshotIDs []string) error {
	unique := uniqueSnapshotIDs(snapshotIDs)
	if len(unique) == 0 {
		return nil
	}
	baseCtx := context.WithoutCancel(ctx)
	runtime := core.DriverRuntimeForLease(rt, lease)
	var errs []error
	for _, snapshotID := range unique {
		cleanupCtx, cancel := context.WithTimeout(baseCtx, failedSnapshotForgetTimeout)
		err := forgetFailedSnapshot(cleanupCtx, runtime, snapshotID)
		cancel()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func uniqueSnapshotIDs(snapshotIDs []string) []string {
	seen := map[string]bool{}
	unique := []string{}
	for _, snapshotID := range snapshotIDs {
		if snapshotID == "" || seen[snapshotID] {
			continue
		}
		seen[snapshotID] = true
		unique = append(unique, snapshotID)
	}
	return unique
}

func forgetFailedSnapshot(ctx context.Context, runtime drivers.Runtime, snapshotID string) error {
	backoff := failedSnapshotForgetBackoff
	for {
		err := drivers.ForgetSnapshot(ctx, runtime, snapshotID)
		if err == nil {
			return nil
		}
		if !strings.Contains(strings.ToLower(err.Error()), "already locked") {
			return err
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%w: %v", err, ctx.Err())
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: %v", err, ctx.Err())
		case <-timer.C:
		}
		backoff *= 2
		if backoff > 2*time.Second {
			backoff = 2 * time.Second
		}
	}
}

func joinDumpErrors(ctx context.Context, results []dumpTaskResult) error {
	var errs []error
	var firstErr error
	for _, result := range results {
		if result.err == nil {
			continue
		}
		if firstErr == nil {
			firstErr = result.err
		}
		if isDumpSiblingCancellation(ctx, result.err) {
			continue
		}
		errs = append(errs, result.err)
	}
	if len(errs) == 0 {
		return firstErr
	}
	return errors.Join(errs...)
}

func isDumpSiblingCancellation(ctx context.Context, err error) bool {
	if ctx.Err() == nil {
		return false
	}
	return errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "command canceled")
}

func dumpLocalComponents(ctx context.Context, rt *Runtime, lease *s3store.Lease, runID string) ([]s3store.ComponentRecord, []string, error) {
	runtime := core.DriverRuntimeForLease(rt, lease)
	collector := &failedSnapshotCollector{}
	runtime.RecordFailedSnapshot = collector.Record
	records := []s3store.ComponentRecord{}
	for _, name := range rt.Config.DriverNames() {
		driver := rt.Config.Drivers[name]
		if driver.Host != rt.LocalMachine.Name {
			continue
		}
		if err := lease.Verify(ctx); err != nil {
			return records, collector.Snapshot(), wrapDumpContextError(ctx, fmt.Errorf("lease fencing before dump of %q: %w", name, err))
		}
		record, err := drivers.DumpComponent(ctx, runtime, name, driver, runID)
		if err != nil {
			return records, collector.Snapshot(), wrapDumpContextError(ctx, err)
		}
		records = append(records, record)
	}
	return records, nil, nil
}

func wrapDumpContextError(ctx context.Context, err error) error {
	if ctx.Err() == nil || errors.Is(err, ctx.Err()) {
		return err
	}
	return fmt.Errorf("%w: %w", ctx.Err(), err)
}

func dumpPeerComponents(ctx context.Context, rt *Runtime, lease *s3store.Lease, peer, runID string) ([]s3store.ComponentRecord, []string, error) {
	if err := lease.Verify(ctx); err != nil {
		return nil, nil, fmt.Errorf("lease fencing before peer %q dispatch: %w", peer, err)
	}
	leaseInfo, err := core.PeerLeaseSnapshot(ctx, rt, lease)
	if err != nil {
		return nil, nil, fmt.Errorf("lease fencing before peer %q dispatch: %w", peer, err)
	}
	peerRecords, failedSnapshots, err := peerBackup(ctx, rt, peer, runID, leaseInfo)
	if err != nil {
		return peerRecords, failedSnapshots, err
	}
	return peerRecords, failedSnapshots, nil
}

func validateBackup(ctx context.Context, rt *Runtime, runID string, components []s3store.ComponentRecord) (s3store.ResticCheck, s3store.Verification, error) {
	check := s3store.ResticCheck{Performed: true, ReadDataSubset: rt.Config.Validation.ReadDataSubset, OK: false}
	verification := s3store.Verification{OK: false}
	snapshots, err := rt.Restic.Snapshots(ctx, []string{"run=" + runID}, true)
	if err != nil {
		verification.Errors = append(verification.Errors, err.Error())
		return check, verification, fmt.Errorf("list snapshots: %w", err)
	}
	byKey := map[string][]string{}
	for _, snapshot := range snapshots {
		key := s3store.TagValue(snapshot.Tags, "host") + "|" + s3store.ComponentFromTags(snapshot.Tags)
		byKey[key] = append(byKey[key], snapshot.ID)
	}
	recordByKey := map[string]s3store.ComponentRecord{}
	for _, component := range components {
		recordByKey[component.Host+"|"+component.Name] = component
	}
	for _, name := range rt.Config.DriverNames() {
		driver := rt.Config.Drivers[name]
		key := driver.Host + "|" + name
		ids := byKey[key]
		if len(ids) != 1 {
			verification.Errors = append(verification.Errors, fmt.Sprintf("component %s on host %s: want exactly one snapshot, found %d", name, driver.Host, len(ids)))
			continue
		}
		record, ok := recordByKey[key]
		if !ok {
			verification.Errors = append(verification.Errors, fmt.Sprintf("component %s on host %s missing from dump records", name, driver.Host))
			continue
		}
		if record.SnapshotID != ids[0] {
			verification.Errors = append(verification.Errors, fmt.Sprintf("component %s snapshot mismatch: record %s, repo %s", name, record.SnapshotID, ids[0]))
		}
		if err := validateComponentManifest(record); err != nil {
			verification.Errors = append(verification.Errors, fmt.Sprintf("component %s manifest: %v", name, err))
		}
	}
	if err := rt.Restic.Check(ctx, rt.Config.Validation.ReadDataSubset); err != nil {
		check.Error = err.Error()
		verification.Errors = append(verification.Errors, err.Error())
		return check, verification, fmt.Errorf("restic check: %w", err)
	}
	check.OK = true
	if err := ValidateDumps(ctx, rt, components); err != nil {
		verification.Errors = append(verification.Errors, err.Error())
		return check, verification, err
	}
	if len(verification.Errors) > 0 {
		return check, verification, fmt.Errorf("backup validation failed: %s", strings.Join(verification.Errors, "; "))
	}
	verification.OK = true
	return check, verification, nil
}

func ValidateDumps(ctx context.Context, rt *Runtime, components []s3store.ComponentRecord) error {
	for _, component := range components {
		if err := validateDumpComponent(ctx, rt, component); err != nil {
			return err
		}
	}
	return nil
}

func validateDumpComponent(ctx context.Context, rt *Runtime, component s3store.ComponentRecord) error {
	if err := validateDatabaseComponentImage(rt, component, component.Image); err != nil {
		return err
	}
	if component.Type == "sqlite" {
		if !rt.Config.Validation.DumpParse {
			return nil
		}
		return verifySQLiteDumpStream(ctx, rt, component)
	}
	if component.Type == "postgres" && component.GlobalsPolicy == "tar" {
		return parsePostgresTarDump(ctx, rt, component, postgresListArgs(component), rt.Config.Validation.DumpParse)
	}
	if !rt.Config.Validation.DumpParse {
		return nil
	}
	return parseDump(ctx, rt, component)
}

func verifySQLiteDumpStream(ctx context.Context, rt *Runtime, component s3store.ComponentRecord) error {
	if component.Manifest == nil || component.Manifest.StreamSHA256 == "" {
		return fmt.Errorf("dump parse %s: manifest is missing dump stream hash", component.Name)
	}
	hasher := sha256.New()
	count := &core.CountingWriter{}
	if err := rt.Restic.DumpTo(ctx, component.SnapshotID, "/db.sqlite", true, io.MultiWriter(count, hasher)); err != nil {
		return fmt.Errorf("dump parse %s: %w", component.Name, err)
	}
	if count.Count == 0 {
		return fmt.Errorf("dump parse %s: empty dump", component.Name)
	}
	return compareStreamHash(component, hasher.Sum(nil))
}

func validateDatabaseComponentImage(rt *Runtime, component s3store.ComponentRecord, image string) error {
	if component.Type != "postgres" && component.Type != "mysql" && component.Type != "sqlite" {
		return nil
	}
	if rt == nil || rt.Config == nil {
		return fmt.Errorf("component %s: config unavailable for image validation", component.Name)
	}
	driver, ok := rt.Config.Drivers[component.Name]
	if !ok {
		return fmt.Errorf("component %s: no configured driver for image validation", component.Name)
	}
	if strings.TrimSpace(driver.Image) == "" {
		return fmt.Errorf("component %s: configured image is empty; refusing peer-supplied image %q", component.Name, image)
	}
	if strings.TrimSpace(image) == "" {
		return fmt.Errorf("component %s: image is empty; expected %q", component.Name, driver.Image)
	}
	if image != driver.Image {
		return fmt.Errorf("component %s image %q does not match configured image %q", component.Name, image, driver.Image)
	}
	return nil
}

func parseDump(ctx context.Context, rt *Runtime, component s3store.ComponentRecord) error {
	switch component.Type {
	case "postgres":
		return parsePostgresDump(ctx, rt, component)
	case "mysql":
		return ParseMySQLDump(ctx, rt, component)
	default:
		return nil
	}
}

func postgresListArgs(component s3store.ComponentRecord) []string {
	image := component.Image
	if image == "" {
		image = "postgres:16"
	}
	if err := s3store.ValidateImageReference(image); err != nil {
		// Callers validate the component image before signing; this defensive
		// fallback still keeps malformed image references out of docker argv.
		image = "postgres:16"
	}
	return []string{"run", "--rm", "-i", "--", image, "pg_restore", "--list"}
}

func parsePostgresDump(ctx context.Context, rt *Runtime, component s3store.ComponentRecord) error {
	args := postgresListArgs(component)
	if component.GlobalsPolicy != "tar" {
		return parseStreamedDump(ctx, rt, component, "/db.dump", args, true)
	}
	return parsePostgresTarDump(ctx, rt, component, args, true)
}

func parsePostgresTarDump(ctx context.Context, rt *Runtime, component s3store.ComponentRecord, args []string, runValidator bool) error {
	reader, writer := io.Pipe()
	dumpErrCh := make(chan error, 1)
	go func() {
		err := rt.Restic.DumpTo(ctx, component.SnapshotID, "/component.tar", true, writer)
		_ = writer.CloseWithError(err)
		dumpErrCh <- err
	}()
	hasher := sha256.New()
	globalsHasher := sha256.New()
	scanErr := scanPostgresTarDump(ctx, rt, component, args, tar.NewReader(reader), hasher, globalsHasher, runValidator)
	if scanErr != nil {
		_ = reader.CloseWithError(errDumpValidatorFinished)
	} else {
		_, _ = io.Copy(io.Discard, reader)
		_ = reader.Close()
	}
	dumpErr := <-dumpErrCh
	return finishPostgresTarDumpParse(component, scanErr, dumpErr, hasher, globalsHasher)
}

func finishPostgresTarDumpParse(component s3store.ComponentRecord, scanErr, dumpErr error, hasher, globalsHasher hash.Hash) error {
	if scanErr != nil {
		return scanErr
	}
	if dumpErr != nil {
		return fmt.Errorf("dump parse %s: %w", component.Name, dumpErr)
	}
	if err := compareStreamHash(component, hasher.Sum(nil)); err != nil {
		return err
	}
	if component.Manifest == nil || component.Manifest.GlobalsSHA256 == "" {
		return fmt.Errorf("dump parse %s: manifest is missing globals hash", component.Name)
	}
	if actual := hex.EncodeToString(globalsHasher.Sum(nil)); actual != component.Manifest.GlobalsSHA256 {
		return fmt.Errorf("dump parse %s: globals hash mismatch: got %s, want %s", component.Name, actual, component.Manifest.GlobalsSHA256)
	}
	return nil
}

func scanPostgresTarDump(ctx context.Context, rt *Runtime, component s3store.ComponentRecord, args []string, reader *tar.Reader, hasher, globalsHasher io.Writer, runValidator bool) error {
	seen := map[string]bool{}
	foundDump := false
	for {
		header, err := reader.Next()
		if err == io.EOF {
			if !foundDump {
				return fmt.Errorf("dump parse %s: component tar is missing db.dump", component.Name)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("dump parse %s: extract tar: %w", component.Name, err)
		}
		if err := validatePostgresTarEntry(ctx, rt, component, args, reader, header, seen, &foundDump, hasher, globalsHasher, runValidator); err != nil {
			return err
		}
	}
}

func validatePostgresTarEntry(ctx context.Context, rt *Runtime, component s3store.ComponentRecord, args []string, reader io.Reader, header *tar.Header, seen map[string]bool, foundDump *bool, hasher, globalsHasher io.Writer, runValidator bool) error {
	if seen[header.Name] {
		return fmt.Errorf("dump parse %s: duplicate tar entry %q", component.Name, header.Name)
	}
	seen[header.Name] = true
	if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
		return fmt.Errorf("dump parse %s: tar entry %q must be a regular file", component.Name, header.Name)
	}
	switch header.Name {
	case "db.dump":
		*foundDump = true
		if header.Size == 0 {
			return fmt.Errorf("dump parse %s: empty dump", component.Name)
		}
		return validateTarDumpEntry(ctx, rt, component, args, reader, hasher, runValidator)
	case "globals.sql":
		if header.Size < 0 || header.Size > core.MaxExtractGlobalsBytes {
			return fmt.Errorf("dump parse %s: globals.sql exceeds %d bytes", component.Name, core.MaxExtractGlobalsBytes)
		}
		if _, err := io.Copy(globalsHasher, reader); err != nil {
			return fmt.Errorf("dump parse %s: read globals.sql: %w", component.Name, err)
		}
		return nil
	default:
		return fmt.Errorf("dump parse %s: unexpected tar entry %q", component.Name, header.Name)
	}
}

func validateTarDumpEntry(ctx context.Context, rt *Runtime, component s3store.ComponentRecord, args []string, reader io.Reader, hasher io.Writer, runValidator bool) error {
	if !runValidator {
		if _, err := io.Copy(hasher, reader); err != nil {
			return fmt.Errorf("dump parse %s: read db.dump: %w", component.Name, err)
		}
		return nil
	}
	result, err := rt.Docker.RunWithInput(ctx, args, io.TeeReader(reader, hasher))
	if err != nil {
		return err
	}
	if _, err := io.Copy(hasher, reader); err != nil {
		return fmt.Errorf("dump parse %s: read db.dump: %w", component.Name, err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("dump parse %s: pg_restore --list failed: %s", component.Name, strings.TrimSpace(result.Stderr))
	}
	return nil
}

var errDumpValidatorFinished = errors.New("dump validator finished")

func parseStreamedDump(ctx context.Context, rt *Runtime, component s3store.ComponentRecord, path string, args []string, requireNonEmpty bool) error {
	reader, writer := io.Pipe()
	dumpErrCh := make(chan error, 1)
	hasher := sha256.New()
	go func() {
		err := rt.Restic.DumpTo(ctx, component.SnapshotID, path, true, io.MultiWriter(writer, hasher))
		_ = writer.CloseWithError(err)
		dumpErrCh <- err
	}()
	result, dockerErr := rt.Docker.RunWithInput(ctx, args, reader)
	if dockerErr == nil && result.ExitCode == 0 {
		_, _ = io.Copy(io.Discard, reader)
		_ = reader.Close()
	} else {
		_ = reader.CloseWithError(errDumpValidatorFinished)
	}
	dumpErr := <-dumpErrCh
	validatorFailed := dockerErr != nil || result.ExitCode != 0
	if validatorFailed && (dumpErr == nil || strings.Contains(dumpErr.Error(), errDumpValidatorFinished.Error())) {
		if dockerErr != nil {
			return fmt.Errorf("dump parse %s: validator failed: %w", component.Name, dockerErr)
		}
		return fmt.Errorf("dump parse %s: validator failed: %s", component.Name, strings.TrimSpace(result.Stderr))
	}
	if dumpErr != nil {
		return fmt.Errorf("dump parse %s: %w", component.Name, dumpErr)
	}
	if dockerErr != nil {
		return dockerErr
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("dump parse %s: validator failed: %s", component.Name, strings.TrimSpace(result.Stderr))
	}
	if requireNonEmpty && result.Stdout == "" && result.ExitCode == 0 {
		// pg_restore --list prints TOC entries to stdout; empty output means an empty archive.
		if result.Stderr == "" {
			return fmt.Errorf("dump parse %s: empty dump", component.Name)
		}
	}
	return compareStreamHash(component, hasher.Sum(nil))
}

func compareStreamHash(component s3store.ComponentRecord, sum []byte) error {
	if component.Manifest == nil || component.Manifest.StreamSHA256 == "" {
		return fmt.Errorf("dump parse %s: manifest is missing dump stream hash", component.Name)
	}
	actual := hex.EncodeToString(sum)
	if actual != component.Manifest.StreamSHA256 {
		return fmt.Errorf("dump parse %s: dump stream hash mismatch: got %s, want %s", component.Name, actual, component.Manifest.StreamSHA256)
	}
	return nil
}

func ParseMySQLDump(ctx context.Context, rt *Runtime, component s3store.ComponentRecord) error {
	hasher := sha256.New()
	count := &core.CountingWriter{}
	tail := &dumpTailBuffer{limit: 4096}
	if err := rt.Restic.DumpTo(ctx, component.SnapshotID, "/db.sql", true, io.MultiWriter(count, hasher, tail)); err != nil {
		return fmt.Errorf("dump parse %s: %w", component.Name, err)
	}
	if count.Count == 0 {
		return fmt.Errorf("dump parse %s: empty dump", component.Name)
	}
	if !strings.HasPrefix(lastNonEmptyLine(tail.String()), "-- Dump completed") {
		return fmt.Errorf("dump parse %s: mysql dump is missing the '-- Dump completed' trailer", component.Name)
	}
	return compareStreamHash(component, hasher.Sum(nil))
}

type dumpTailBuffer struct {
	limit int
	data  []byte
}

func (w *dumpTailBuffer) Write(data []byte) (int, error) {
	if w.limit <= 0 {
		return len(data), nil
	}
	if len(data) >= w.limit {
		w.data = append(w.data[:0], data[len(data)-w.limit:]...)
		return len(data), nil
	}
	if len(w.data)+len(data) > w.limit {
		excess := len(w.data) + len(data) - w.limit
		w.data = append(w.data[:0], w.data[excess:]...)
	}
	w.data = append(w.data, data...)
	return len(data), nil
}

func (w *dumpTailBuffer) String() string { return string(w.data) }

func lastNonEmptyLine(value string) string {
	lines := strings.Split(strings.TrimSpace(value), "\n")
	for index := len(lines) - 1; index >= 0; index-- {
		if line := strings.TrimSpace(lines[index]); line != "" {
			return line
		}
	}
	return ""
}

func validateComponentManifest(component s3store.ComponentRecord) error {
	return s3store.ValidateComponentManifest(component)
}

func buildRunRecord(rt *Runtime, runID string, startedAt time.Time, status string, components []s3store.ComponentRecord, resticCheck s3store.ResticCheck, verification s3store.Verification, errorMessage string) s3store.RunRecord {
	record := s3store.RunRecord{
		Schema: 1, RunID: runID, Project: rt.SourceProject, Env: rt.SourceEnv, Status: status,
		StartedAt: startedAt.UTC().Format(time.RFC3339), FinishedAt: time.Now().UTC().Format(time.RFC3339),
		ConfigHash: rt.ConfigHash, ExpectedComponents: rt.Config.DriverNames(),
		Components: components, ResticCheck: resticCheck, Verification: verification,
		ToolVersions: s3store.ToolVersions{Fudge: core.Version},
		Error:        errorMessage,
	}
	if rt.Restic != nil {
		versionCtx, cancel := context.WithTimeout(context.WithoutCancel(context.Background()), core.ResticVersionTimeout)
		if version, err := rt.Restic.Version(versionCtx); err == nil {
			record.ToolVersions.Restic = version
		}
		cancel()
	}
	if rt.LocalMachine != nil {
		record.ToolVersions.Uncloudd = rt.LocalMachine.DaemonVersion
	}
	if status == s3store.RunStatusFailed {
		record.Reason = errorMessage
	}
	return core.RedactRunRecord(rt, record)
}

func saveRecord(ctx context.Context, rt *Runtime, lease *s3store.Lease, record s3store.RunRecord) error {
	if err := lease.Verify(ctx); err != nil {
		return fmt.Errorf("lease fencing before run record commit: %w", err)
	}
	record = core.RedactRunRecord(rt, record)
	_, err := s3store.SaveRunRecord(ctx, rt.Store, rt.PrivateKey, record)
	if errors.Is(err, s3store.ErrRunRecordExists) || errors.Is(err, s3store.ErrPrecondition) {
		if verifyErr := lease.Verify(ctx); verifyErr != nil {
			return fmt.Errorf("%w: %v", verifyErr, err)
		}
		return fmt.Errorf("run record conflict: %w", err)
	}
	return err
}

func FailBackup(ctx context.Context, rt *Runtime, lease *s3store.Lease, state s3store.QuiesceState, result **BackupResult, components []s3store.ComponentRecord, startedAt time.Time, cause error) (*BackupResult, error) {
	markBackupFailed(result)
	cleanupRequired := backupCleanupRequired(state)
	servicesStopped := backupServicesMayBeStopped(state)
	if backupLeaseLost(lease, cause) {
		return handleLeaseLostBackup(ctx, rt, lease, state, result, cause, cleanupRequired)
	}
	freshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	evidenceErrors := persistBackupFailureEvidence(freshCtx, rt, lease, &state, result, components, startedAt, cause, cleanupRequired)
	markBackupEvidenceWarning(result, evidenceErrors)
	if !cleanupRequired {
		return finishBackupWithoutCleanup(ctx, rt, lease, result, cause, evidenceErrors)
	}
	return finishBackupDetachedCleanup(ctx, rt, lease, state, cause, result, servicesStopped)
}

func acquireBackupLease(ctx context.Context, rt *Runtime, runID string) (*s3store.Lease, string, error) {
	owner := s3store.NewOwner("fudge-" + rt.LocalMachine.Name)
	lease, err := core.AcquireLeaseWithExclusion(ctx, rt, rt.LeaseStore(), owner, runID, s3store.OperationBackup, core.LeaseTTL(rt.Config))
	if err != nil {
		return nil, "", err
	}
	return lease, owner, nil
}

func markBackupFailed(result **BackupResult) {
	if result != nil && *result != nil {
		(*result).Status = s3store.RunStatusFailed
	}
}

func backupLeaseLost(lease *s3store.Lease, cause error) bool {
	if s3store.IsLeaseLost(cause) {
		return true
	}
	return lease != nil && s3store.IsLeaseLost(lease.Err())
}

func handleLeaseLostBackup(ctx context.Context, rt *Runtime, lease *s3store.Lease, state s3store.QuiesceState, result **BackupResult, cause error, cleanupRequired bool) (*BackupResult, error) {
	if result != nil && *result != nil {
		(*result).Warning = joinWarning((*result).Warning, "lease ownership lost; failed record, state, and lease release skipped")
	}
	if !cleanupRequired || (len(state.ScratchResources) == 0 && len(state.SafetyResources) == 0 && !backupServicesMayBeStopped(state)) {
		return derefBackupResult(result), cause
	}
	req := core.BuildCleanupRequest(rt, state, lease, cause.Error())
	req.ServicesStopped = backupServicesMayBeStopped(state)
	req.OwnershipLost = backupLeaseLost(lease, cause)
	lease.StopHeartbeat()
	if cleanupErr := core.CleanupDetachedRunner(core.CleanupWaitContext(lease, ctx), req, true); cleanupErr != nil {
		if result != nil && *result != nil {
			(*result).Warning = joinWarning((*result).Warning, "ownership-lost cleanup: "+cleanupErr.Error())
		}
		return derefBackupResult(result), fmt.Errorf("%w; ownership-lost cleanup: %v", cause, cleanupErr)
	}
	return derefBackupResult(result), cause
}

func persistBackupFailureEvidence(ctx context.Context, rt *Runtime, lease *s3store.Lease, state *s3store.QuiesceState, result **BackupResult, components []s3store.ComponentRecord, startedAt time.Time, cause error, cleanupRequired bool) []string {
	evidenceErrors := []string{}
	state.Error = cause.Error()
	phase := s3store.PhaseComplete
	if cleanupRequired {
		phase = s3store.PhaseFailed
	} else {
		state.Lifecycle = "pre_mutation_noop"
	}
	if err := PersistState(ctx, rt, lease, state, phase); err != nil {
		rt.Logf("warning: persist backup failure state: %v", err)
		label := "persist backup no-op state"
		if cleanupRequired {
			label = "persist failed backup state"
		}
		evidenceErrors = append(evidenceErrors, label+": "+err.Error())
	}
	if saveErr := saveFailedBackupRecord(ctx, rt, lease, *state, components, startedAt, cause); saveErr != nil {
		evidenceErrors = append(evidenceErrors, "write failed run record: "+saveErr.Error())
	}
	return evidenceErrors
}

func markBackupEvidenceWarning(result **BackupResult, evidenceErrors []string) {
	if result == nil || *result == nil {
		return
	}
	(*result).Status = s3store.RunStatusFailed
	if len(evidenceErrors) > 0 {
		(*result).Warning = joinWarning((*result).Warning, strings.Join(evidenceErrors, "; "))
	}
}

func finishBackupWithoutCleanup(ctx context.Context, rt *Runtime, lease *s3store.Lease, result **BackupResult, cause error, evidenceErrors []string) (*BackupResult, error) {
	if releaseErr := core.ReleaseLeaseBounded(ctx, rt, lease); releaseErr != nil {
		rt.Logf("warning: lease release failed: %v", releaseErr)
		if result != nil && *result != nil {
			(*result).Warning = joinWarning((*result).Warning, "lease release: "+releaseErr.Error())
		}
	}
	if len(evidenceErrors) > 0 {
		return derefBackupResult(result), fmt.Errorf("%w; %s", cause, strings.Join(evidenceErrors, "; "))
	}
	return derefBackupResult(result), cause
}

func derefBackupResult(result **BackupResult) *BackupResult {
	if result == nil {
		return nil
	}
	return *result
}

func backupServicesMayBeStopped(state s3store.QuiesceState) bool {
	if state.Mutated || state.Operation == s3store.OperationRecover {
		return false
	}
	switch state.Phase {
	case s3store.PhaseStopping, s3store.PhaseStopped, s3store.PhaseStarting:
		return len(state.ServicesToRestart()) > 0
	default:
		return false
	}
}

func saveFailedBackupRecord(ctx context.Context, rt *Runtime, lease *s3store.Lease, state s3store.QuiesceState, components []s3store.ComponentRecord, startedAt time.Time, cause error) error {
	record := buildRunRecord(rt, state.RunID, startedAt, s3store.RunStatusFailed, components,
		s3store.ResticCheck{Performed: false}, s3store.Verification{OK: false, Errors: []string{cause.Error()}}, cause.Error())
	if err := saveRecord(ctx, rt, lease, record); err != nil {
		rt.Logf("warning: write failed run record: %v", err)
		return err
	}
	return nil
}

func finishBackupDetachedCleanup(ctx context.Context, rt *Runtime, lease *s3store.Lease, state s3store.QuiesceState, cause error, result **BackupResult, servicesStopped bool) (*BackupResult, error) {
	req := core.BuildCleanupRequest(rt, state, lease, cause.Error())
	req.ServicesStopped = servicesStopped
	lease.StopHeartbeat()
	cleanupErr := core.CleanupDetachedRunner(core.CleanupWaitContext(lease, ctx), req, true)
	if cleanupErr == nil {
		return *result, cause
	}
	var pending *CleanupPendingError
	if errors.As(cleanupErr, &pending) {
		if result != nil && *result != nil {
			(*result).Warning = joinWarning((*result).Warning, "cleanup still running detached; services may still be starting")
		}
		return *result, fmt.Errorf("%w; %v", cause, cleanupErr)
	}
	if releaseErr := core.ReleaseLeaseBounded(ctx, rt, lease); releaseErr != nil {
		rt.Logf("warning: lease release failed: %v", releaseErr)
	}
	return *result, fmt.Errorf("%w; cleanup failed: %v", cause, cleanupErr)
}

func backupCleanupRequired(state s3store.QuiesceState) bool {
	if state.Mutated || len(state.MutatedComponents) > 0 || len(state.ScratchResources) > 0 || len(state.SafetyResources) > 0 {
		return true
	}
	switch state.Phase {
	case s3store.PhaseStopping, s3store.PhaseStopped, s3store.PhaseStarting:
		return true
	default:
		return false
	}
}

// PeerBackupResponse is the JSON output of backup-peer.
type PeerBackupResponse struct {
	ProtocolVersion int                       `json:"protocol_version"`
	Components      []s3store.ComponentRecord `json:"components"`
	FailedSnapshots []string                  `json:"failed_snapshots,omitempty"`
	Error           string                    `json:"error,omitempty"`
}

func peerBackup(ctx context.Context, rt *Runtime, peer, runID string, lease PeerLease) ([]s3store.ComponentRecord, []string, error) {
	target, err := rt.PeerSSHTarget(ctx, peer)
	if err != nil {
		return nil, nil, err
	}
	target.CommandTimeout = core.PeerCommandTimeout(ctx, rt.BackupDeadline())
	args := []string{
		"--run-id", runID, "--machine", peer,
		"--lease-owner", lease.Owner, "--lease-run-id", lease.RunID,
		"--lease-etag", lease.ETag, "--lease-expires-at", lease.ExpiresAt,
	}
	if lease.Generation > 0 {
		args = append(args, "--lease-generation", fmt.Sprintf("%d", lease.Generation))
	}
	if lease.Deadline != "" {
		args = append(args, "--deadline", lease.Deadline)
	}
	command := rt.PeerCommand("backup-peer", args)
	result, err := rt.SSH.RunWithKeepalive(ctx, target, command, nil)
	if err != nil {
		var response PeerBackupResponse
		if json.Unmarshal([]byte(result.RawStdout), &response) == nil {
			if versionErr := buildinfo.ValidateCoordinatorResponseProtocol(response.ProtocolVersion); versionErr != nil {
				return nil, nil, versionErr
			}
			if len(response.Components) > 0 || len(response.FailedSnapshots) > 0 || response.Error != "" {
				return response.Components, response.FailedSnapshots, fmt.Errorf("dispatch backup to peer %s: %w", peer, err)
			}
		}
		return nil, nil, fmt.Errorf("dispatch backup to peer %s: %w", peer, err)
	}
	var response PeerBackupResponse
	if err := json.Unmarshal([]byte(result.RawStdout), &response); err != nil {
		return nil, nil, fmt.Errorf("peer %s backup failed (exit %d): %s", peer, result.ExitCode, core.RedactText(rt, strings.TrimSpace(result.Stderr)))
	}
	if versionErr := buildinfo.ValidateCoordinatorResponseProtocol(response.ProtocolVersion); versionErr != nil {
		return nil, nil, versionErr
	}
	if result.ExitCode != 0 || response.Error != "" {
		return response.Components, response.FailedSnapshots, fmt.Errorf("peer %s backup failed: %s", peer, core.RedactText(rt, response.Error))
	}
	return response.Components, response.FailedSnapshots, nil
}

// RunBackupPeer executes assigned component dumps on a peer host under coordinator lease fencing.
func RunBackupPeer(ctx context.Context, rt *Runtime, runID, expectedMachine string, lease PeerLease) (*PeerBackupResponse, error) {
	if err := core.RequireRestic(rt); err != nil {
		return nil, err
	}
	ctx, cancel, err := core.ContextWithPeerDeadline(ctx, lease.Deadline, rt.BackupDeadline(), rt.LeaseStore())
	if err != nil {
		return nil, err
	}
	defer cancel()
	if rt.LocalMachine == nil || rt.LocalMachine.Name == "" {
		return nil, errors.New("local uncloud machine is not initialized")
	}
	if expectedMachine != "" && rt.LocalMachine.Name != expectedMachine {
		return nil, fmt.Errorf("peer machine mismatch: local %q, expected %q", rt.LocalMachine.Name, expectedMachine)
	}
	if err := core.VerifyPeerLeaseFresh(ctx, rt, lease); err != nil {
		message := core.RedactText(rt, err.Error())
		response := &PeerBackupResponse{ProtocolVersion: buildinfo.ProtocolVersion, Error: message}
		return response, errors.New(message)
	}
	response := &PeerBackupResponse{ProtocolVersion: buildinfo.ProtocolVersion, Components: []s3store.ComponentRecord{}}
	collector := &failedSnapshotCollector{}
	opCtx, stopLeaseWatch := core.WatchPeerLease(ctx, rt, lease)
	defer stopLeaseWatch()
	runtime := core.DriverRuntime(rt)
	runtime.VerifyLease = func(verifyCtx context.Context) error {
		return core.VerifyPeerLeaseFresh(verifyCtx, rt, lease)
	}
	runtime.RecordFailedSnapshot = collector.Record
	for _, name := range rt.Config.DriverNames() {
		driver := rt.Config.Drivers[name]
		if driver.Host != rt.LocalMachine.Name {
			continue
		}
		if err := core.VerifyPeerLeaseFresh(opCtx, rt, lease); err != nil {
			response.Error = err.Error()
			response.FailedSnapshots = collector.Snapshot()
			return response, fmt.Errorf("peer backup lease fencing before dump %q: %w", name, err)
		}
		record, err := drivers.DumpComponent(opCtx, runtime, name, driver, runID)
		if err != nil {
			response.Error = core.RedactText(rt, err.Error())
			response.FailedSnapshots = collector.Snapshot()
			return response, err
		}
		response.Components = append(response.Components, record)
	}
	return response, nil
}
