package backup

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/metrics"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// PruneOptions controls a prune invocation.
type PruneOptions struct {
	DryRun bool
}

// RetentionPlanSummary is the JSON-friendly retention plan.
type RetentionPlanSummary struct {
	KeepCommitted      []string `json:"keep_committed"`
	PruneCommitted     []string `json:"prune_committed"`
	PruneFailed        []string `json:"prune_failed"`
	TombstoneOnly      []string `json:"tombstone_only"`
	RetainedIneligible []string `json:"retained_ineligible,omitempty"`
	SnapshotIDs        []string `json:"snapshot_ids"`
	OrphanSnapshots    []string `json:"orphan_snapshots"`
	CommittedCount     int      `json:"committed_count"`
}

// PruneResult is the prune operation result.
type PruneResult struct {
	DryRun bool                  `json:"dry_run,omitempty"`
	Plan   *RetentionPlanSummary `json:"plan,omitempty"`
	State  *s3store.PruneState   `json:"state,omitempty"`
}

func snapshotInfos(snapshots []resticx.Snapshot) []s3store.SnapshotInfo {
	infos := make([]s3store.SnapshotInfo, len(snapshots))
	for index, snapshot := range snapshots {
		infos[index] = s3store.SnapshotInfo{ID: snapshot.ID, Tags: snapshot.Tags, Time: snapshot.Time}
	}
	return infos
}

func summarizePlan(plan s3store.RetentionPlan) *RetentionPlanSummary {
	return &RetentionPlanSummary{
		KeepCommitted: plan.KeepCommitted, PruneCommitted: plan.PruneCommitted,
		PruneFailed: plan.PruneFailed, TombstoneOnly: plan.TombstoneOnly,
		RetainedIneligible: plan.RetainedIneligible,
		SnapshotIDs:        plan.SnapshotIDs, OrphanSnapshots: plan.OrphanSnapshots,
		CommittedCount: plan.CommittedCount,
	}
}

func leaseFenced(ctx context.Context, lease *s3store.Lease) error {
	if err := lease.Err(); err != nil {
		return err
	}
	return lease.Verify(ctx)
}

func leaseFencedFresh(ctx context.Context, lease *s3store.Lease) error {
	freshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	if err := lease.Err(); err != nil {
		return err
	}
	return lease.Verify(freshCtx)
}

func pruneFailureState(ctx context.Context, rt *Runtime, lease *s3store.Lease, err error) (*s3store.PruneState, string, error) {
	state := s3store.PruneState{Status: "failed", ExitCode: resticExitCode(err), Error: core.RedactText(rt, err.Error())}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	if lease != nil {
		if verifyErr := leaseFencedFresh(ctx, lease); verifyErr != nil {
			return &state, "prune failed: " + state.Error, fmt.Errorf("%w: prune failed: %v", verifyErr, err)
		}
	}
	core.RedactPruneState(rt, &state)
	if saveErr := s3store.SavePruneStateSigned(saveCtx, rt.Store, rt.PrivateKey, state, lease); saveErr != nil {
		return &state, "prune failed: " + state.Error, fmt.Errorf("%w; save prune state: %v", err, saveErr)
	}
	return &state, "prune failed: " + state.Error, err
}

func resticExitCode(err error) int {
	var commandErr *resticx.CommandError
	if errors.As(err, &commandErr) && commandErr.ExitCode > 0 {
		return commandErr.ExitCode
	}
	return 1
}

// runRetentionUnderLease runs retention using an already-held coordinator lease.
func RunRetentionUnderLease(ctx context.Context, rt *Runtime, lease *s3store.Lease) (*s3store.PruneState, string, error) {
	entries, err := s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
	if err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	if err := repairTombstoneObjects(ctx, rt, lease, entries); err != nil {
		return pruneFailureState(ctx, rt, lease, fmt.Errorf("repair tombstone objects: %w", err))
	}
	snapshots, err := rt.Restic.Snapshots(ctx, nil, true)
	if err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	intent, err := loadPruneIntentForPrune(ctx, rt)
	if err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	if intent != nil {
		return resumePruneIntent(ctx, rt, lease, intent, entries, snapshots)
	}
	plan, err := s3store.ComputeRetention(entries, snapshotInfos(snapshots), time.Now().UTC(), rt.Config.Retention.KeepLast, rt.Config.Retention.KeepFailedDays)
	if err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	present := snapshotIDSet(snapshots)
	if err := validateKeptCommittedSnapshots(&plan, entries, present); err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	AddAllAbsentTombstoneRepair(&plan, entries, present)
	targetRuns := uniqueSortedStrings(append(append(append([]string{}, plan.PruneCommitted...), plan.PruneFailed...), plan.TombstoneOnly...))
	targetSnapshots := uniqueSortedStrings(plan.SnapshotIDs)
	if err := savePruneIntent(ctx, rt, lease, targetRuns, targetSnapshots); err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	forgetIDs := filterSnapshotIDs(plan.SnapshotIDs, present)
	if len(forgetIDs) > 0 {
		if err := leaseFencedFresh(ctx, lease); err != nil {
			return pruneFailureState(ctx, rt, lease, err)
		}
		if err := rt.Restic.Forget(ctx, forgetIDs); err != nil {
			return pruneFailureState(ctx, rt, lease, err)
		}
	}
	afterSnapshots, err := rt.Restic.Snapshots(ctx, nil, true)
	if err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	if err := ensureSnapshotsAbsent(plan.SnapshotIDs, snapshotIDSet(afterSnapshots)); err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	if err := leaseFencedFresh(ctx, lease); err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	if err := TombstonePrunedRecords(ctx, rt, lease, entries, plan, afterSnapshots); err != nil {
		return pruneFailureState(ctx, rt, lease, fmt.Errorf("prune tombstone failed: %w", err))
	}
	afterEntries, err := s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
	if err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	state, warning, err := savePruneSuccessState(ctx, rt, lease, plan, afterSnapshots, afterEntries)
	if err != nil {
		return state, warning, err
	}
	if err := s3store.DeletePruneIntent(ctx, rt.Store, lease); err != nil {
		message := core.RedactText(rt, err.Error())
		return state, "delete prune intent: " + message, fmt.Errorf("delete prune intent: %w", err)
	}
	return state, "", nil
}

func repairTombstoneObjects(ctx context.Context, rt *Runtime, lease *s3store.Lease, entries []s3store.RecordEntry) error {
	if rt.PrivateKey == nil {
		return nil
	}
	if err := leaseFencedFresh(ctx, lease); err != nil {
		return err
	}
	return s3store.RepairTombstoneObjectsWithHistorical(ctx, rt.Store, rt.PrivateKey, entries, rt.TrustedPublicKeys, rt.HistoricalKeys)
}

func loadPruneIntentForPrune(ctx context.Context, rt *Runtime) (*s3store.PruneIntent, error) {
	keys := []ed25519.PublicKey{}
	if len(rt.PublicKey) > 0 {
		keys = append(keys, rt.PublicKey)
	}
	keys = append(keys, rt.TrustedPublicKeys...)
	intent, err := s3store.LoadPruneIntentWithHistorical(ctx, rt.Store, keys, rt.HistoricalKeys)
	if err != nil {
		return nil, fmt.Errorf("load prune intent: %w", err)
	}
	return intent, nil
}

func savePruneIntent(ctx context.Context, rt *Runtime, lease *s3store.Lease, targetRuns, targetSnapshots []string) error {
	if rt.PrivateKey == nil {
		return fmt.Errorf("coordinator signing private key is not configured")
	}
	intent := s3store.PruneIntent{
		Project: rt.SourceProject, Env: rt.SourceEnv,
		TargetRuns: targetRuns, TargetSnapshots: targetSnapshots,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := s3store.SavePruneIntent(ctx, rt.Store, rt.PrivateKey, intent, lease); err != nil {
		return fmt.Errorf("save prune intent: %w", err)
	}
	if err := leaseFencedFresh(ctx, lease); err != nil {
		return err
	}
	state := s3store.PruneState{
		Status: s3store.PruneStatusInProgress, TargetRuns: targetRuns, TargetSnapshots: targetSnapshots,
	}
	core.RedactPruneState(rt, &state)
	if err := s3store.SavePruneStateSigned(ctx, rt.Store, rt.PrivateKey, state, lease); err != nil {
		return fmt.Errorf("save prune in-progress state: %w", err)
	}
	return nil
}

func resumePruneIntent(ctx context.Context, rt *Runtime, lease *s3store.Lease, intent *s3store.PruneIntent, entries []s3store.RecordEntry, snapshots []resticx.Snapshot) (*s3store.PruneState, string, error) {
	byID, err := validatePruneIntentTargets(rt, intent, entries)
	if err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	present := snapshotIDSet(snapshots)
	if err := validatePruneIntentRemainingRun(intent, entries, present); err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	forgetIDs := filterSnapshotIDs(intent.TargetSnapshots, present)
	if len(forgetIDs) > 0 {
		if err := leaseFencedFresh(ctx, lease); err != nil {
			return pruneFailureState(ctx, rt, lease, err)
		}
		if err := rt.Restic.Forget(ctx, forgetIDs); err != nil {
			return pruneFailureState(ctx, rt, lease, err)
		}
	}
	afterSnapshots, err := rt.Restic.Snapshots(ctx, nil, true)
	if err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	afterPresent := snapshotIDSet(afterSnapshots)
	if err := ensureSnapshotsAbsent(intent.TargetSnapshots, afterPresent); err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	if err := leaseFencedFresh(ctx, lease); err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	if err := tombstoneIntentRuns(ctx, rt, lease, intent, byID, afterPresent); err != nil {
		return pruneFailureState(ctx, rt, lease, fmt.Errorf("resume prune tombstone: %w", err))
	}
	afterEntries, err := s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
	if err != nil {
		return pruneFailureState(ctx, rt, lease, err)
	}
	state, warning, err := savePruneResumeSuccessState(ctx, rt, lease, intent, afterSnapshots, afterEntries)
	if err != nil {
		return state, warning, err
	}
	if err := s3store.DeletePruneIntent(ctx, rt.Store, lease); err != nil {
		message := core.RedactText(rt, err.Error())
		return state, "delete prune intent: " + message, fmt.Errorf("delete prune intent: %w", err)
	}
	return state, "", nil
}

func validatePruneIntentTargets(rt *Runtime, intent *s3store.PruneIntent, entries []s3store.RecordEntry) (map[string]s3store.RecordEntry, error) {
	byID := validRecordEntriesByID(entries)
	targetSnapshots := map[string]bool{}
	for _, runID := range intent.TargetRuns {
		entry, ok := byID[runID]
		if !ok {
			return nil, fmt.Errorf("prune intent target run %q is not a valid signed record", runID)
		}
		for _, snapshotID := range componentSnapshotIDs(entry.Record) {
			targetSnapshots[snapshotID] = true
		}
	}
	for _, snapshotID := range intent.TargetSnapshots {
		if !targetSnapshots[snapshotID] {
			return nil, fmt.Errorf("prune intent target snapshot %q does not belong to target records", snapshotID)
		}
	}
	_ = rt
	return byID, nil
}

func tombstoneIntentRuns(ctx context.Context, rt *Runtime, lease *s3store.Lease, intent *s3store.PruneIntent, byID map[string]s3store.RecordEntry, present map[string]bool) error {
	actor := "coordinator:" + rt.LocalMachine.Name
	runIDs := uniqueSortedStrings(intent.TargetRuns)
	for _, runID := range runIDs {
		entry := byID[runID]
		if err := leaseFencedFresh(ctx, lease); err != nil {
			return err
		}
		if entry.Record.TombstonedAt != "" {
			if err := s3store.EnsureTombstoneObjectWithHistorical(ctx, rt.Store, rt.PrivateKey, entry, rt.TrustedPublicKeys, rt.HistoricalKeys); err != nil {
				return err
			}
			continue
		}
		snapshotIDs := componentSnapshotIDs(entry.Record)
		if len(snapshotIDs) > 0 && !allSnapshotsAbsent(snapshotIDs, present) {
			return fmt.Errorf("prune intent target run %s still has snapshots", runID)
		}
		if err := s3store.TombstoneRunRecordWithHistorical(ctx, rt.Store, rt.PrivateKey, entry, actor, time.Now().UTC(), rt.TrustedPublicKeys, rt.HistoricalKeys); err != nil {
			return err
		}
	}
	return nil
}

func allSnapshotsAbsent(ids []string, present map[string]bool) bool {
	for _, id := range ids {
		if present[id] {
			return false
		}
	}
	return true
}

func allSnapshotsPresent(ids []string, present map[string]bool) bool {
	for _, id := range ids {
		if !present[id] {
			return false
		}
	}
	return true
}

func validatePruneIntentRemainingRun(intent *s3store.PruneIntent, entries []s3store.RecordEntry, present map[string]bool) error {
	targets := map[string]bool{}
	for _, runID := range intent.TargetRuns {
		targets[runID] = true
	}
	for _, entry := range entries {
		if targets[entry.RunID] || !entry.Eligible() {
			continue
		}
		ids := componentSnapshotIDs(entry.Record)
		if len(ids) > 0 && allSnapshotsPresent(ids, present) {
			return nil
		}
	}
	return fmt.Errorf("refusing prune: no kept committed run remains after prune targets")
}

func componentSnapshotIDs(record s3store.RunRecord) []string {
	ids := []string{}
	for _, component := range record.Components {
		if component.SnapshotID != "" {
			ids = append(ids, component.SnapshotID)
		}
	}
	return ids
}

func validateKeptCommittedSnapshots(plan *s3store.RetentionPlan, entries []s3store.RecordEntry, present map[string]bool) error {
	byID := validRecordEntriesByID(entries)
	for _, runID := range plan.KeepCommitted {
		entry, ok := byID[runID]
		if !ok {
			continue
		}
		ids := componentSnapshotIDs(entry.Record)
		if len(ids) > 0 && allSnapshotsPresent(ids, present) {
			return nil
		}
	}
	return fmt.Errorf("refusing prune: no kept committed run has all snapshots present in repository")
}

func AddAllAbsentTombstoneRepair(plan *s3store.RetentionPlan, entries []s3store.RecordEntry, present map[string]bool) {
	targeted := map[string]bool{}
	for _, runID := range plan.KeepCommitted {
		targeted[runID] = true
	}
	addPlanTargets(targeted, *plan)
	for _, entry := range entries {
		if !entry.Valid || entry.Record.TombstonedAt != "" || entry.Record.RunID != entry.RunID || targeted[entry.RunID] {
			continue
		}
		ids := componentSnapshotIDs(entry.Record)
		if len(ids) == 0 || !allSnapshotsAbsent(ids, present) {
			continue
		}
		plan.TombstoneOnly = append(plan.TombstoneOnly, entry.RunID)
		targeted[entry.RunID] = true
	}
}

func uniqueSortedStrings(values []string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func savePruneResumeSuccessState(ctx context.Context, rt *Runtime, lease *s3store.Lease, intent *s3store.PruneIntent, afterSnapshots []resticx.Snapshot, afterEntries []s3store.RecordEntry) (*s3store.PruneState, string, error) {
	orphans := s3store.FindOrphanSnapshotsAfterPrune(snapshotInfos(afterSnapshots), afterEntries)
	state := s3store.PruneState{
		Status: "success", PrunedRuns: uniqueSortedStrings(intent.TargetRuns), OrphanSnapshots: orphans,
		TargetRuns: append([]string{}, intent.TargetRuns...), TargetSnapshots: append([]string{}, intent.TargetSnapshots...),
	}
	return savePruneStateWithLease(ctx, rt, lease, state)
}

func savePruneStateWithLease(ctx context.Context, rt *Runtime, lease *s3store.Lease, state s3store.PruneState) (*s3store.PruneState, string, error) {
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	if err := leaseFencedFresh(ctx, lease); err != nil {
		message := core.RedactText(rt, err.Error())
		return &state, "save prune state: " + message, err
	}
	core.RedactPruneState(rt, &state)
	if err := s3store.SavePruneStateSigned(saveCtx, rt.Store, rt.PrivateKey, state, lease); err != nil {
		message := core.RedactText(rt, err.Error())
		return &state, "save prune state: " + message, err
	}
	return &state, "", nil
}

func snapshotIDSet(snapshots []resticx.Snapshot) map[string]bool {
	set := make(map[string]bool, len(snapshots))
	for _, snapshot := range snapshots {
		set[snapshot.ID] = true
	}
	return set
}

func filterSnapshotIDs(ids []string, present map[string]bool) []string {
	filtered := []string{}
	for _, id := range ids {
		if present[id] {
			filtered = append(filtered, id)
		}
	}
	return filtered
}

func ensureSnapshotsAbsent(ids []string, present map[string]bool) error {
	for _, id := range ids {
		if present[id] {
			return fmt.Errorf("snapshot %s still present after forget", id)
		}
	}
	return nil
}

func savePruneSuccessState(ctx context.Context, rt *Runtime, lease *s3store.Lease, plan s3store.RetentionPlan, afterSnapshots []resticx.Snapshot, afterEntries []s3store.RecordEntry) (*s3store.PruneState, string, error) {
	orphans := s3store.FindOrphanSnapshotsAfterPrune(snapshotInfos(afterSnapshots), afterEntries)
	prunedRuns := append([]string{}, plan.PruneCommitted...)
	prunedRuns = append(prunedRuns, plan.PruneFailed...)
	prunedRuns = append(prunedRuns, plan.TombstoneOnly...)
	prunedRuns = uniqueSortedStrings(prunedRuns)
	state := s3store.PruneState{
		Status: "success", PrunedRuns: prunedRuns, OrphanSnapshots: orphans,
		TargetRuns: append([]string{}, prunedRuns...), TargetSnapshots: uniqueSortedStrings(plan.SnapshotIDs),
	}
	return savePruneStateWithLease(ctx, rt, lease, state)
}

func TombstonePrunedRecords(ctx context.Context, rt *Runtime, lease *s3store.Lease, entries []s3store.RecordEntry, plan s3store.RetentionPlan, afterSnapshots []resticx.Snapshot) error {
	byID := validRecordEntriesByID(entries)
	targetSet := map[string]bool{}
	addPlanTargets(targetSet, plan)
	ids := sortedMapKeys(targetSet)
	actor := "coordinator:" + rt.LocalMachine.Name
	for _, runID := range ids {
		entry, ok := byID[runID]
		if !ok {
			continue
		}
		if err := leaseFencedFresh(ctx, lease); err != nil {
			return err
		}
		if entry.Record.TombstonedAt != "" {
			if err := s3store.EnsureTombstoneObjectWithHistorical(ctx, rt.Store, rt.PrivateKey, entry, rt.TrustedPublicKeys, rt.HistoricalKeys); err != nil {
				return err
			}
			continue
		}
		if err := s3store.TombstoneRunRecordWithHistorical(ctx, rt.Store, rt.PrivateKey, entry, actor, time.Now().UTC(), rt.TrustedPublicKeys, rt.HistoricalKeys); err != nil {
			return err
		}
	}
	return nil
}

func validRecordEntriesByID(entries []s3store.RecordEntry) map[string]s3store.RecordEntry {
	byID := map[string]s3store.RecordEntry{}
	for _, entry := range entries {
		if !entry.Valid || entry.Record.RunID != entry.RunID {
			continue
		}
		byID[entry.RunID] = entry
	}
	return byID
}

func addPlanTargets(targetSet map[string]bool, plan s3store.RetentionPlan) {
	for _, id := range plan.PruneCommitted {
		targetSet[id] = true
	}
	for _, id := range plan.PruneFailed {
		targetSet[id] = true
	}
	for _, id := range plan.TombstoneOnly {
		targetSet[id] = true
	}
}

func sortedMapKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// RunPrune executes fudgectl prune on the coordinator.
func RunPrune(ctx context.Context, rt *Runtime, opts PruneOptions) (result *PruneResult, retErr error) {
	if !opts.DryRun {
		attemptStart := time.Now().UTC()
		defer func() {
			writePruneAttemptMetrics(rt, attemptStart, retErr == nil && result != nil, metrics.WriteOperationTextfile, rt.Logf)
		}()
	}
	if err := core.RequireRestic(rt); err != nil {
		return nil, err
	}

	if err := core.VerifyCoordinator(rt); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, rt.PruneDeadline())
	defer cancel()
	if opts.DryRun {
		return pruneDryRun(ctx, rt)
	}
	if rt.PrivateKey == nil {
		return nil, fmt.Errorf("coordinator signing private key is not configured")
	}
	lease, err := acquirePruneLease(ctx, rt)
	if err != nil {
		return nil, err
	}
	ctx = lease.StartHeartbeat(ctx)
	defer lease.StopHeartbeat()
	if err := leaseFenced(ctx, lease); err != nil {
		return prunePostLeaseFailure(ctx, rt, lease, core.LeaseError(lease, err))
	}
	if err := HandleStaleQuiesce(ctx, rt, lease, nil); err != nil {
		return prunePostLeaseFailure(ctx, rt, lease, core.LeaseError(lease, err))
	}
	if err := ensureRepoAndClearStaleLocks(ctx, rt, lease); err != nil {
		return prunePostLeaseFailure(ctx, rt, lease, core.LeaseError(lease, err))
	}
	state, _, err := RunRetentionUnderLease(ctx, rt, lease)
	if err == nil {
		if leaseErr := lease.Err(); leaseErr != nil {
			err = leaseErr
		}
	}
	if err != nil {
		if releaseErr := core.ReleaseLeaseFresh(ctx, rt, lease); releaseErr != nil {
			rt.Logf("warning: lease release failed: %v", releaseErr)
		}
		return &PruneResult{State: state}, err
	}
	if err := core.ReleaseLeaseFresh(ctx, rt, lease); err != nil {
		return &PruneResult{State: state}, err
	}
	return &PruneResult{State: state}, nil
}

func writePruneAttemptMetrics(rt *Runtime, startedAt time.Time, success bool, write func(string, metrics.OperationSample) error, logf func(string, ...any)) {
	if rt == nil || rt.Config == nil || rt.Config.Metrics.Textfile == "" {
		return
	}
	sample := metrics.OperationSample{
		Operation: "prune",
		Timestamp: time.Now().UTC(),
		Success:   success,
		Duration:  time.Since(startedAt),
	}
	if err := write(rt.Config.Metrics.Textfile, sample); err != nil {
		logf("warning: write metrics textfile %s: %v", rt.Config.Metrics.Textfile, err)
	}
}

func pruneDryRun(ctx context.Context, rt *Runtime) (*PruneResult, error) {
	entries, err := s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
	if err != nil {
		return nil, err
	}
	snapshots, err := rt.Restic.Snapshots(ctx, nil, true)
	if err != nil {
		return nil, err
	}
	intent, err := loadPruneIntentForPrune(ctx, rt)
	if err != nil {
		return nil, err
	}
	present := snapshotIDSet(snapshots)
	if intent != nil {
		summary, err := summarizePruneIntent(rt, intent, entries, present)
		if err != nil {
			return nil, err
		}
		return &PruneResult{DryRun: true, Plan: summary}, nil
	}
	plan, err := s3store.ComputeRetention(entries, snapshotInfos(snapshots), time.Now().UTC(), rt.Config.Retention.KeepLast, rt.Config.Retention.KeepFailedDays)
	if err != nil {
		return nil, err
	}
	if err := validateKeptCommittedSnapshots(&plan, entries, present); err != nil {
		return nil, err
	}
	AddAllAbsentTombstoneRepair(&plan, entries, present)
	return &PruneResult{DryRun: true, Plan: summarizePlan(plan)}, nil
}

func summarizePruneIntent(rt *Runtime, intent *s3store.PruneIntent, entries []s3store.RecordEntry, present map[string]bool) (*RetentionPlanSummary, error) {
	byID, err := validatePruneIntentTargets(rt, intent, entries)
	if err != nil {
		return nil, err
	}
	if err := validatePruneIntentRemainingRun(intent, entries, present); err != nil {
		return nil, err
	}
	targets := map[string]bool{}
	for _, runID := range intent.TargetRuns {
		targets[runID] = true
	}
	summary := &RetentionPlanSummary{SnapshotIDs: uniqueSortedStrings(intent.TargetSnapshots)}
	for _, runID := range intent.TargetRuns {
		classifyIntentTarget(summary, byID[runID])
	}
	for _, entry := range entries {
		if targets[entry.RunID] || !entry.Eligible() {
			continue
		}
		summary.KeepCommitted = append(summary.KeepCommitted, entry.RunID)
	}
	summary.KeepCommitted = uniqueSortedStrings(summary.KeepCommitted)
	summary.PruneCommitted = uniqueSortedStrings(summary.PruneCommitted)
	summary.PruneFailed = uniqueSortedStrings(summary.PruneFailed)
	summary.TombstoneOnly = uniqueSortedStrings(summary.TombstoneOnly)
	summary.CommittedCount = len(summary.KeepCommitted)
	return summary, nil
}

func classifyIntentTarget(summary *RetentionPlanSummary, entry s3store.RecordEntry) {
	if len(componentSnapshotIDs(entry.Record)) == 0 {
		summary.TombstoneOnly = append(summary.TombstoneOnly, entry.RunID)
		return
	}
	if entry.Record.Status == s3store.RunStatusCommitted && entry.Record.TombstonedAt == "" && entry.Eligible() {
		summary.PruneCommitted = append(summary.PruneCommitted, entry.RunID)
		return
	}
	summary.PruneFailed = append(summary.PruneFailed, entry.RunID)
}

func acquirePruneLease(ctx context.Context, rt *Runtime) (*s3store.Lease, error) {
	runID := s3store.NewRunID(time.Now().UTC())
	owner := s3store.NewOwner("fudge-" + rt.LocalMachine.Name)
	return core.AcquireLeaseWithExclusion(ctx, rt, rt.LeaseStore(), owner, runID, "prune", core.LeaseTTL(rt.Config))
}

func prunePostLeaseFailure(ctx context.Context, rt *Runtime, lease *s3store.Lease, cause error) (*PruneResult, error) {
	state, _, failureErr := pruneFailureState(ctx, rt, lease, cause)
	if releaseErr := core.ReleaseLeaseFresh(ctx, rt, lease); releaseErr != nil {
		rt.Logf("warning: lease release failed: %v", releaseErr)
	}
	if failureErr == nil {
		failureErr = cause
	}
	return &PruneResult{State: state}, failureErr
}

// VerifyResult reports repository, record, and snapshot verification.
type VerifyResult struct {
	RecordsOK        bool     `json:"records_ok"`
	RepositoryOK     bool     `json:"repository_ok"`
	SnapshotsOK      bool     `json:"snapshots_ok"`
	CheckedRuns      int      `json:"checked_runs"`
	CheckedSnapshots int      `json:"checked_snapshots"`
	Errors           []string `json:"errors,omitempty"`
}

// RunVerifyRepo verifies records, restic check, and snapshot existence on the coordinator.
func RunVerifyRepo(ctx context.Context, rt *Runtime) (*VerifyResult, error) {
	if err := core.RequireRestic(rt); err != nil {
		return nil, err
	}
	if err := core.VerifyCoordinator(rt); err != nil {
		return nil, err
	}
	result := &VerifyResult{RecordsOK: true, RepositoryOK: true, SnapshotsOK: true}
	entries, err := s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
	if err != nil {
		return nil, err
	}
	verifyRecordSignatures(result, entries)
	verifyRepositoryCheck(ctx, rt, result)
	VerifySnapshots(ctx, rt, result, entries)
	return result, nil
}

func verifyRecordSignatures(result *VerifyResult, entries []s3store.RecordEntry) {
	for _, entry := range entries {
		if !entry.Valid {
			result.RecordsOK = false
			result.Errors = append(result.Errors, fmt.Sprintf("run %s invalid: %s", entry.RunID, entry.Error))
		}
	}
}

func verifyRepositoryCheck(ctx context.Context, rt *Runtime, result *VerifyResult) {
	if err := rt.Restic.Check(ctx, rt.Config.Validation.ReadDataSubset); err != nil {
		result.RepositoryOK = false
		result.Errors = append(result.Errors, err.Error())
	}
}

func VerifySnapshots(ctx context.Context, rt *Runtime, result *VerifyResult, entries []s3store.RecordEntry) {
	snapshots, err := rt.Restic.Snapshots(ctx, nil, true)
	if err != nil {
		result.SnapshotsOK = false
		result.Errors = append(result.Errors, err.Error())
		return
	}
	byID := map[string]resticx.Snapshot{}
	for _, snapshot := range snapshots {
		byID[snapshot.ID] = snapshot
	}
	for _, entry := range entries {
		if !entry.Valid || entry.Record.Status != s3store.RunStatusCommitted || entry.Record.TombstonedAt != "" {
			continue
		}
		result.CheckedRuns++
		if !entry.Eligible() {
			result.RecordsOK = false
			result.SnapshotsOK = false
			result.Errors = append(result.Errors, fmt.Sprintf("run %s is not eligible: incomplete components, manifest, or restic check evidence", entry.Record.RunID))
		}
		componentNames := map[string]bool{}
		for _, component := range entry.Record.Components {
			componentNames[component.Name] = true
			verifyComponentSnapshot(result, rt, entry.Record, component, byID)
		}
		for _, expected := range entry.Record.ExpectedComponents {
			if !componentNames[expected] {
				result.RecordsOK = false
				result.SnapshotsOK = false
				result.Errors = append(result.Errors, fmt.Sprintf("run %s is missing expected component %s", entry.Record.RunID, expected))
			}
		}
	}
}

func verifyComponentSnapshot(result *VerifyResult, rt *Runtime, record s3store.RunRecord, component s3store.ComponentRecord, byID map[string]resticx.Snapshot) {
	snapshot, ok := byID[component.SnapshotID]
	if !ok {
		result.SnapshotsOK = false
		result.Errors = append(result.Errors, fmt.Sprintf("run %s component %s snapshot %s missing", record.RunID, component.Name, component.SnapshotID))
		return
	}
	tags := snapshot.Tags
	if s3store.ComponentFromTags(tags) != component.Name ||
		s3store.TagValue(tags, "host") != component.Host ||
		s3store.TagValue(tags, "run") != record.RunID ||
		s3store.TagValue(tags, "project") != rt.SourceProject ||
		s3store.TagValue(tags, "env") != rt.SourceEnv {
		result.SnapshotsOK = false
		result.Errors = append(result.Errors, fmt.Sprintf("run %s component %s snapshot %s tags mismatch", record.RunID, component.Name, component.SnapshotID))
		return
	}
	result.CheckedSnapshots++
}
