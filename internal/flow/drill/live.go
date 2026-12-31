package drill

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

const FinalizePrefix = "FUDGE_FINALIZE "

const livePendingTTL = 10 * time.Minute

const DrillUnknownRunID = "unknown"

// LiveDrillHostOptions configures the live drill target coordinator.
type LiveDrillHostOptions struct {
	SourceProject              string
	SourceEnv                  string
	ProductionContext          string
	LiveContext                string
	ProductionS3Endpoint       string
	ProductionS3Bucket         string
	ProductionSigningPublicKey string
	ProductionMachines         []string
	RunID                      string
	AttemptID                  string
	Map                        map[string]string
	AllowUnbacked              bool
	DryRun                     bool
}

// RunLiveDrillHost runs the target coordinator's live drill and performs the marker handshake.
func RunLiveDrillHost(ctx context.Context, rt *Runtime, opts LiveDrillHostOptions, stdin io.Reader, stdout io.Writer) (*RestoreResult, error) {
	if err := core.RequireRestic(rt); err != nil {
		return nil, err
	}

	if err := ValidateLiveDrillHost(rt, opts); err != nil {
		return nil, err
	}
	if !opts.DryRun {
		if err := checkDrillDiskHeadroom(ctx, rt, drillScratchRootFromEnv(), true, true); err != nil {
			return nil, err
		}
	}
	if !opts.DryRun && opts.AttemptID == "" {
		opts.AttemptID = "attempt-" + s3store.NewRunID(time.Now().UTC())
	}
	restoreOpts := RestoreOptions{
		RunID: opts.RunID, Map: opts.Map, AllowUnbacked: opts.AllowUnbacked,
		DryRun: opts.DryRun, Profile: config.ProfileRestore, Operation: s3store.OperationLiveDrill,
	}
	if !opts.DryRun {
		restoreOpts.Finalize = LiveDrillFinalizer(rt, opts, stdin, stdout)
	}
	return restore.RunRestore(ctx, rt, restoreOpts)
}

func ValidateLiveDrillHost(rt *Runtime, opts LiveDrillHostOptions) error {
	if err := validateLiveDrillContext(rt, opts); err != nil {
		return err
	}
	return validateLiveDrillIdentity(rt, opts)
}

func validateLiveDrillContext(rt *Runtime, opts LiveDrillHostOptions) error {
	if !rt.Config.Drill.LiveTarget {
		return fmt.Errorf("refusing live drill: local environment is not a [drill] live_target")
	}
	if strings.TrimSpace(opts.SourceProject) == "" || strings.TrimSpace(opts.SourceEnv) == "" {
		return fmt.Errorf("refusing live drill: source project and source env are required")
	}
	if opts.SourceProject != rt.Config.Project.Name {
		return fmt.Errorf("refusing live drill: source project %q does not match target project %q", opts.SourceProject, rt.Config.Project.Name)
	}
	if opts.SourceEnv == rt.EnvName {
		return fmt.Errorf("refusing live drill: source env %q must be a production env, not the live target env", opts.SourceEnv)
	}
	if rt.Config.Drill.LiveContext != "" && rt.Config.Drill.LiveContext != opts.LiveContext {
		return fmt.Errorf("refusing live drill: local [drill].live_context %q does not match live_context %q", rt.Config.Drill.LiveContext, opts.LiveContext)
	}
	if strings.TrimSpace(opts.ProductionContext) == "" {
		return fmt.Errorf("refusing live drill: production context is required")
	}
	if opts.LiveContext == "" || opts.LiveContext == opts.ProductionContext {
		return fmt.Errorf("refusing live drill: live context %q must be non-production (production is %q)", opts.LiveContext, opts.ProductionContext)
	}
	if rt.Config.UncloudContext != opts.LiveContext {
		return fmt.Errorf("refusing live drill: local uncloud context %q does not match live_context %q", rt.Config.UncloudContext, opts.LiveContext)
	}
	if rt.LocalMachine == nil || rt.LocalMachine.Name != rt.Config.Project.Coordinator {
		return fmt.Errorf("refusing live drill: local machine is not the target coordinator %q", rt.Config.Project.Coordinator)
	}
	return nil
}

func validateLiveDrillIdentity(rt *Runtime, opts LiveDrillHostOptions) error {
	if strings.TrimSpace(opts.ProductionS3Endpoint) == "" || strings.TrimSpace(opts.ProductionS3Bucket) == "" || strings.TrimSpace(opts.ProductionSigningPublicKey) == "" {
		return fmt.Errorf("refusing live drill: production identity fields (S3 endpoint/bucket and signing public key) are required")
	}
	if opts.ProductionS3Endpoint != rt.Config.S3.Endpoint || opts.ProductionS3Bucket != rt.Config.S3.Bucket {
		return fmt.Errorf("refusing live drill: live target S3 endpoint/bucket does not match expected production identity")
	}
	if opts.ProductionSigningPublicKey != rt.Config.Signing.PublicKey {
		return fmt.Errorf("refusing live drill: live target signing public key does not match expected production identity")
	}
	if len(opts.ProductionMachines) == 0 {
		return fmt.Errorf("refusing live drill: production machine identity list is required")
	}
	for _, productionMachine := range opts.ProductionMachines {
		if productionMachine = strings.TrimSpace(productionMachine); productionMachine == "" {
			continue
		}
		if productionMachine == rt.LocalMachine.Name || productionMachine == rt.Config.Project.Coordinator {
			return fmt.Errorf("refusing live drill: target machine %q is a production machine", rt.LocalMachine.Name)
		}
	}
	return nil
}

func LiveDrillFinalizer(rt *Runtime, opts LiveDrillHostOptions, stdin io.Reader, stdout io.Writer) func(context.Context, *RestoreResult) error {
	return func(ctx context.Context, result *RestoreResult) error {
		if err := EmitFinalizeResult(ctx, rt, opts, result, stdout); err != nil {
			return err
		}
		if err := AwaitFinalizeAck(ctx, stdin); err != nil {
			return err
		}
		if store := rt.StateStore(); store != nil {
			deleteCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
			err := s3store.DeletePendingDrillResult(deleteCtx, store, opts.AttemptID, rt.GetActiveLease())
			cancel()
			if err != nil {
				return fmt.Errorf("delete pending drill result: %w", err)
			}
		}
		return nil
	}
}

func EmitFinalizeResult(ctx context.Context, rt *Runtime, opts LiveDrillHostOptions, result *RestoreResult, stdout io.Writer) error {
	store := rt.StateStore()
	resultPayload := RestorePayloadFromResult(rt, result)
	now := time.Now().UTC()
	if store != nil {
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
		defer cancel()
		serverNow, err := store.Now(saveCtx)
		if err != nil {
			return fmt.Errorf("pending drill result server time: %w", err)
		}
		now = serverNow
		pending := s3store.PendingDrillResult{
			AttemptID:      opts.AttemptID,
			RequestedRunID: opts.RunID,
			LiveContext:    opts.LiveContext,
			Timestamp:      now.Format(time.RFC3339),
			ExpiresAt:      now.Add(livePendingTTL).Format(time.RFC3339),
			Result:         resultPayload,
		}
		if err := s3store.SavePendingDrillResult(saveCtx, store, pending, rt.GetActiveLease()); err != nil {
			return fmt.Errorf("persist pending drill result: %w", err)
		}
	}
	payload, err := json.Marshal(resultPayload)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "%s%s\n", FinalizePrefix, string(payload)); err != nil {
		return err
	}
	return nil
}

func AwaitFinalizeAck(ctx context.Context, stdin io.Reader) error {
	closeOnAbort := func() {
		if closer, ok := stdin.(io.Closer); ok {
			_ = closer.Close()
		}
	}
	if err := ctx.Err(); err != nil {
		closeOnAbort()
		return fmt.Errorf("marker handshake canceled: %w", err)
	}
	finalizeAckTimeout := liveVerifyCommandTimeout + 2*time.Minute
	if deadlineSetter, ok := stdin.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = deadlineSetter.SetReadDeadline(time.Now().Add(finalizeAckTimeout))
	}
	ackCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(stdin)
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			errCh <- readErr
			return
		}
		ackCh <- strings.TrimSpace(line)
	}()
	timer := time.NewTimer(finalizeAckTimeout)
	defer timer.Stop()
	select {
	case err := <-errCh:
		return fmt.Errorf("marker handshake failed: %w", err)
	case line := <-ackCh:
		if line != "ok" {
			return fmt.Errorf("marker handshake rejected: %s", line)
		}
	case <-timer.C:
		closeOnAbort()
		return fmt.Errorf("marker handshake timed out")
	case <-ctx.Done():
		closeOnAbort()
		return fmt.Errorf("marker handshake canceled: %w", ctx.Err())
	}
	return nil
}

// OfflineDrillOperatorOptions configures fudgectl drill offline.
type OfflineDrillOperatorOptions struct {
	RunID        string
	DryRun       bool
	RepairMarker bool
}

func offlineDrillOperatorPrecheck(prod *Runtime) error {
	if prod.IsLiveTarget() {
		return fmt.Errorf("%w: drill offline is not permitted on a live-target operator environment", config.ErrUsage)
	}
	if strings.TrimSpace(prod.Config.Drill.Host) == "" {
		return fmt.Errorf("[drill].host is not configured")
	}
	return nil
}

// RunOfflineDrillOperator orchestrates an offline drill from the operator machine.
func RunOfflineDrillOperator(ctx context.Context, prod *Runtime, opts OfflineDrillOperatorOptions) (*OfflineDrillResult, error) {
	if err := offlineDrillOperatorPrecheck(prod); err != nil {
		return nil, err
	}
	prod.RepairDrillMarker = opts.RepairMarker
	command := drillHostCommand(prod, "offline-drill", opts)
	if opts.DryRun {
		target, err := prod.ResolveOperatorTarget(ctx, prod.Config.Drill.Host, offlineDrillHostKey(prod))
		if err != nil {
			return nil, fmt.Errorf("%s", core.RedactText(prod, err.Error()))
		}
		target.CommandTimeout = prod.OfflineDrillDeadline() + core.SSHDeadlineMargin
		return runOfflineDrillDryRun(ctx, prod, target, command)
	}
	ctx, cancel := context.WithTimeout(ctx, prod.OfflineDrillDeadline()+core.SSHDeadlineMargin)
	defer cancel()
	attemptID := "offline-" + s3store.NewRunID(time.Now().UTC())
	prod.Ping(ctx, "offline-drill", "start", fmt.Sprintf("offline drill starting for run %s", opts.RunID))
	resolvedRunID := ResolveDrillRunID(ctx, prod, opts.RunID)
	fail := func(result *OfflineDrillResult, cause error) (*OfflineDrillResult, error) {
		finalErr := cause
		if prod.PrivateKey != nil {
			attempt := DrillAttemptFromOffline(result, prod.Config.Drill.Host, resolvedRunID, attemptID, cause)
			if _, markerErr := recordDrillMarker(context.Background(), prod, "offline", attempt); markerErr != nil {
				finalErr = fmt.Errorf("%w; write offline drill failure marker: %v", cause, markerErr)
			}
		}
		prod.Ping(context.Background(), "offline-drill", "fail", fmt.Sprintf("offline drill failed: %v", finalErr))
		return result, finalErr
	}
	if prod.PrivateKey == nil {
		return fail(nil, fmt.Errorf("operator signing private key is required for drill markers"))
	}
	target, err := prod.ResolveOperatorTarget(ctx, prod.Config.Drill.Host, offlineDrillHostKey(prod))
	if err != nil {
		return fail(nil, fmt.Errorf("%s", core.RedactText(prod, err.Error())))
	}
	target.CommandTimeout = prod.OfflineDrillDeadline() + core.SSHDeadlineMargin
	opRunID := s3store.NewRunID(time.Now().UTC())
	owner := s3store.NewOwner("fudgectl-" + hostname())
	lease, err := core.AcquireLeaseWithExclusion(ctx, prod, prod.Store, owner, opRunID, "offline_drill", core.LeaseTTL(prod.Config))
	if err != nil {
		return fail(nil, err)
	}
	ctx = lease.StartHeartbeat(ctx)
	defer lease.StopHeartbeat()
	result, drillErr := runOfflineDrillRemote(ctx, prod, target, command)
	if drillErr != nil {
		if releaseErr := core.ReleaseLeaseBounded(ctx, prod, lease); releaseErr != nil {
			drillErr = fmt.Errorf("%w; release lease: %v", drillErr, releaseErr)
		}
		return fail(result, drillErr)
	}
	attempt := DrillAttemptFromOffline(result, prod.Config.Drill.Host, resolvedRunID, attemptID, nil)
	if _, err := recordDrillMarker(ctx, prod, "offline", attempt); err != nil {
		cause := fmt.Errorf("write drill marker failed: %w", err)
		if releaseErr := core.ReleaseLeaseBounded(ctx, prod, lease); releaseErr != nil {
			cause = fmt.Errorf("%w; release lease: %v", cause, releaseErr)
		}
		return fail(result, cause)
	}
	if err := core.ReleaseLeaseBounded(ctx, prod, lease); err != nil {
		return fail(result, fmt.Errorf("release lease: %w", err))
	}
	prod.Ping(context.Background(), "offline-drill", "success", fmt.Sprintf("offline drill succeeded for run %s", result.RunID))
	return result, nil
}

func offlineDrillHostKey(prod *Runtime) string {
	if prod == nil || prod.Config == nil || prod.Config.Drill.LiveTarget {
		return ""
	}
	return prod.Config.Drill.HostKey
}

func ResolveDrillRunID(ctx context.Context, prod *Runtime, requestedRunID string) string {
	if trimmed := strings.TrimSpace(requestedRunID); trimmed != "" {
		return trimmed
	}
	if prod == nil || prod.Store == nil || len(prod.PublicKey) == 0 {
		return DrillUnknownRunID
	}
	entries, err := s3store.ListRunRecordsWithHistorical(ctx, prod.Store, prod.PublicKey, prod.TrustedPublicKeys, prod.HistoricalKeys)
	if err != nil {
		return DrillUnknownRunID
	}
	selected, err := s3store.SelectRun(entries, "")
	if err != nil || selected.Record.RunID == "" {
		return DrillUnknownRunID
	}
	return selected.Record.RunID
}

func runOfflineDrillDryRun(ctx context.Context, prod *Runtime, target sshx.Target, command string) (*OfflineDrillResult, error) {
	result, err := prod.SSH.Run(ctx, target, command, nil)
	if err != nil {
		return nil, err
	}
	var drillResult OfflineDrillResult
	if err := json.Unmarshal([]byte(result.RawStdout), &drillResult); err != nil {
		return nil, fmt.Errorf("offline drill dry-run failed (exit %d): %s", result.ExitCode, core.RedactText(prod, strings.TrimSpace(result.Stderr)))
	}
	if result.ExitCode != 0 {
		return &drillResult, fmt.Errorf("offline drill dry-run failed: %s", core.RedactText(prod, drillResult.Error))
	}
	return &drillResult, nil
}

func drillHostCommand(prod *Runtime, subcommand string, opts OfflineDrillOperatorOptions) string {
	configPath, envPath, binaryPath := core.RemoteHostPaths(prod.SourceProject, prod.SourceEnv)
	parts := []string{
		sshx.ShellQuote(binaryPath), "--config", sshx.ShellQuote(configPath),
		"--env", sshx.ShellQuote(prod.SourceEnv), "--env-file", sshx.ShellQuote(envPath),
		"--json", subcommand,
	}
	if opts.RunID != "" {
		parts = append(parts, "--run", sshx.ShellQuote(opts.RunID))
	}
	if opts.DryRun {
		parts = append(parts, "--dry-run")
	}
	return strings.Join(parts, " ")
}

func runOfflineDrillRemote(ctx context.Context, prod *Runtime, target sshx.Target, command string) (*OfflineDrillResult, error) {
	runResult, err := prod.SSH.Run(ctx, target, command, nil)
	if err != nil {
		return nil, err
	}
	var drillResult OfflineDrillResult
	if err := json.Unmarshal([]byte(runResult.RawStdout), &drillResult); err != nil {
		return nil, fmt.Errorf("offline drill failed (exit %d): %s", runResult.ExitCode, core.RedactText(prod, strings.TrimSpace(runResult.Stderr)))
	}
	if runResult.ExitCode != 0 || !drillResult.Success {
		return &drillResult, fmt.Errorf("offline drill failed: %s", core.RedactText(prod, drillResult.Error))
	}
	return &drillResult, nil
}

func DrillAttemptFromOffline(result *OfflineDrillResult, targetHost, requestedRun, attemptID string, cause error) s3store.DrillAttempt {
	attempt := s3store.DrillAttempt{
		AttemptID: attemptID, RunID: requestedRun, Timestamp: time.Now().UTC().Format(time.RFC3339),
		Result: s3store.DrillResultFailure, TargetHost: targetHost,
	}
	if result != nil {
		if result.RunID != "" {
			attempt.RunID = result.RunID
		}
		attempt.Verification = result.Verification
		if result.Success && cause == nil {
			attempt.Result = s3store.DrillResultSuccess
		}
		if result.Error != "" {
			attempt.Error = result.Error
		}
	}
	if cause != nil {
		attempt.Error = cause.Error()
	}
	if attempt.RunID == "" {
		attempt.RunID = requestedRun
	}
	if attempt.RunID == "" {
		attempt.RunID = DrillUnknownRunID
	}
	return attempt
}

func recordDrillMarker(ctx context.Context, prod *Runtime, kind string, attempt s3store.DrillAttempt) (*s3store.DrillMarker, error) {
	return recordDrillMarkerWithSuccess(ctx, prod, kind, attempt, nil, false)
}

func recordDrillMarkerRestoringLastSuccess(ctx context.Context, prod *Runtime, kind string, attempt s3store.DrillAttempt, lastSuccess *s3store.DrillAttempt) (*s3store.DrillMarker, error) {
	return recordDrillMarkerWithSuccess(ctx, prod, kind, attempt, lastSuccess, true)
}

func recordDrillMarkerWithSuccess(ctx context.Context, prod *Runtime, kind string, attempt s3store.DrillAttempt, lastSuccess *s3store.DrillAttempt, restore bool) (*s3store.DrillMarker, error) {
	markerCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	attempt = core.RedactDrillAttempt(prod, attempt)
	var marker *s3store.DrillMarker
	var err error
	if restore {
		if lastSuccess != nil {
			redacted := core.RedactDrillAttempt(prod, *lastSuccess)
			lastSuccess = &redacted
		}
		if prod.RepairDrillMarker {
			marker, err = s3store.SaveDrillMarkerPreservingLastSuccessRepair(markerCtx, prod.Store, prod.PrivateKey, kind, prod.SourceProject, prod.SourceEnv, attempt, lastSuccess, prod.TrustedPublicKeys, prod.HistoricalKeys)
		} else {
			marker, err = s3store.SaveDrillMarkerPreservingLastSuccess(markerCtx, prod.Store, prod.PrivateKey, kind, prod.SourceProject, prod.SourceEnv, attempt, lastSuccess, prod.TrustedPublicKeys, prod.HistoricalKeys)
		}
	} else if prod.RepairDrillMarker {
		marker, err = s3store.SaveDrillMarkerWithHistoricalRepair(markerCtx, prod.Store, prod.PrivateKey, kind, prod.SourceProject, prod.SourceEnv, attempt, prod.TrustedPublicKeys, prod.HistoricalKeys)
	} else {
		marker, err = s3store.SaveDrillMarkerWithHistorical(markerCtx, prod.Store, prod.PrivateKey, kind, prod.SourceProject, prod.SourceEnv, attempt, prod.TrustedPublicKeys, prod.HistoricalKeys)
	}
	if err != nil {
		return nil, err
	}
	core.RedactDrillMarker(prod, marker)
	if marker.Repaired {
		prod.Logf("warning: archived malformed %s drill marker and repaired latest marker", kind)
	}
	return marker, nil
}

// LiveDrillOperatorOptions configures fudgectl drill live.
type LiveDrillOperatorOptions struct {
	RunID         string
	Map           map[string]string
	AllowUnbacked bool
	DryRun        bool
	RepairMarker  bool
}

// RunLiveDrillOperator orchestrates a live drill into the declared non-production context.
func RunLiveDrillOperator(ctx context.Context, prod *Runtime, opts LiveDrillOperatorOptions) (*RestoreResult, error) {
	prod.RepairDrillMarker = opts.RepairMarker
	if opts.DryRun {
		dryRunCtx, cancel := context.WithTimeout(ctx, prod.LiveDrillDeadline()+core.SSHDeadlineMargin)
		defer cancel()
		liveContext, _, _, target, command, err := validateLiveDrillOperator(dryRunCtx, prod, opts, "")
		if err != nil {
			return nil, err
		}
		return runLiveDrillDryRun(dryRunCtx, prod, target, command, liveContext)
	}
	ctx, cancel := context.WithTimeout(ctx, prod.LiveDrillDeadline()+core.SSHDeadlineMargin)
	defer cancel()
	verifyCtx, verifyCancel := context.WithTimeout(ctx, prod.LiveDrillDeadline())
	defer verifyCancel()
	prod.Ping(ctx, "live-drill", "start", fmt.Sprintf("live drill starting into %s", prod.Config.Drill.LiveContext))
	attemptID := "drill-" + s3store.NewRunID(time.Now().UTC())
	resolvedRunID := ResolveDrillRunID(ctx, prod, opts.RunID)
	opts = LiveDrillOperatorRunOptions(opts, resolvedRunID)
	handedOff := false
	var attemptErr error
	defer func() {
		if handedOff {
			return
		}
		body := "live drill failed"
		if attemptErr != nil {
			body = fmt.Sprintf("live drill failed: %v", attemptErr)
		}
		prod.Ping(context.Background(), "live-drill", "fail", body)
	}()
	liveContext, targetEnv, targetHost, target, command, err := validateLiveDrillOperator(ctx, prod, opts, attemptID)
	if err != nil {
		attemptErr = err
		if prod.PrivateKey != nil {
			host := targetHost
			if host == "" {
				host = "unknown"
			}
			if markerErr := RecordFailureLiveAttempt(context.Background(), prod, attemptID, host, resolvedRunID, err); markerErr != nil {
				attemptErr = fmt.Errorf("%w; %v", err, markerErr)
			}
		}
		return nil, attemptErr
	}
	if prod.PrivateKey == nil {
		attemptErr = fmt.Errorf("operator signing private key is required for drill markers")
		return nil, attemptErr
	}
	controlStore, controlErr := prod.OpenLiveControlStore(ctx, targetEnv)
	if controlErr != nil {
		attemptErr = fmt.Errorf("open live control store: %w", controlErr)
		if markerErr := RecordFailureLiveAttempt(context.Background(), prod, attemptID, targetHost, resolvedRunID, attemptErr); markerErr != nil {
			attemptErr = fmt.Errorf("%w; %v", attemptErr, markerErr)
		}
		return nil, attemptErr
	}
	target.CommandTimeout = prod.LiveDrillDeadline() + core.SSHDeadlineMargin
	handedOff = true
	return runLiveDrillInteractive(ctx, verifyCtx, prod, controlStore, target, command, targetHost, liveContext, opts, attemptID, resolvedRunID)
}

// liveDrillOperatorRunOptions pins the run resolved by the operator into the
// target command so the target drills the same run even if a scheduled backup
// commits before the target acquires its lease. Unknown resolutions keep the
// target's own lookup behavior.
func LiveDrillOperatorRunOptions(opts LiveDrillOperatorOptions, resolvedRunID string) LiveDrillOperatorOptions {
	if strings.TrimSpace(opts.RunID) != "" || resolvedRunID == "" || resolvedRunID == DrillUnknownRunID {
		return opts
	}
	opts.RunID = resolvedRunID
	return opts
}

func validateLiveDrillOperator(ctx context.Context, prod *Runtime, opts LiveDrillOperatorOptions, attemptID string) (liveContext, targetEnv, targetHost string, target sshx.Target, command string, err error) {
	if strings.TrimSpace(prod.SourceProject) == "" || strings.TrimSpace(prod.SourceEnv) == "" {
		return "", "", "", sshx.Target{}, "", fmt.Errorf("refusing live drill: source project and source env are required")
	}
	liveContext = prod.Config.Drill.LiveContext
	if strings.TrimSpace(liveContext) == "" {
		return "", "", "", sshx.Target{}, "", fmt.Errorf("refusing live drill: [drill].live_context is unset")
	}
	if liveContext == prod.Config.UncloudContext {
		return "", "", "", sshx.Target{}, "", fmt.Errorf("refusing live drill: live_context %q equals production uncloud_context", liveContext)
	}
	var targetCfg *config.Config
	var findErr error
	targetEnv, targetCfg, findErr = config.FindLiveTargetEnvWithOptions(prod.ConfigPath, liveContext, prod.LiveTargetLoadOptions())
	if findErr != nil {
		return liveContext, "", "", sshx.Target{}, "", fmt.Errorf("refusing live drill: %w", findErr)
	}
	hostEntry, ok := targetCfg.Hosts[targetCfg.Project.Coordinator]
	if ok {
		targetHost = hostEntry.SSH
	}
	if targetEnv == prod.SourceEnv {
		return liveContext, targetEnv, targetHost, sshx.Target{}, "", fmt.Errorf("refusing live drill: target env %q equals source env", targetEnv)
	}
	if targetCfg.Project.Name != prod.Config.Project.Name {
		return liveContext, targetEnv, targetHost, sshx.Target{}, "", fmt.Errorf("refusing live drill: target project %q does not match source project %q", targetCfg.Project.Name, prod.Config.Project.Name)
	}
	if targetCfg.S3.Endpoint != prod.Config.S3.Endpoint || targetCfg.S3.Bucket != prod.Config.S3.Bucket {
		return liveContext, targetEnv, targetHost, sshx.Target{}, "", fmt.Errorf("refusing live drill: live target S3 endpoint/bucket does not match production")
	}
	if targetCfg.Signing.PublicKey != prod.Config.Signing.PublicKey {
		return liveContext, targetEnv, targetHost, sshx.Target{}, "", fmt.Errorf("refusing live drill: live target signing public key does not match production")
	}
	if !ok {
		return liveContext, targetEnv, "", sshx.Target{}, "", fmt.Errorf("refusing live drill: target coordinator %q has no SSH host entry", targetCfg.Project.Coordinator)
	}
	targetIdentity := config.SSHHostIdentity(targetHost)
	for name, host := range prod.Config.Hosts {
		if config.SSHHostIdentity(host.SSH) == targetIdentity {
			return liveContext, targetEnv, targetHost, sshx.Target{}, "", fmt.Errorf("refusing live drill: target host %q matches production host %q ssh target", targetHost, name)
		}
	}
	if prod.Config.Drill.Host != "" && config.SSHHostIdentity(prod.Config.Drill.Host) == targetIdentity {
		return liveContext, targetEnv, targetHost, sshx.Target{}, "", fmt.Errorf("refusing live drill: target host %q matches drill host ssh target", targetHost)
	}
	if credErr := validateLiveDrillTargetCredentials(prod, targetEnv); credErr != nil {
		return liveContext, targetEnv, targetHost, sshx.Target{}, "", credErr
	}
	target, resolveErr := prod.ResolveOperatorTarget(ctx, targetHost, hostEntry.HostKey)
	if resolveErr != nil {
		return liveContext, targetEnv, targetHost, sshx.Target{}, "", fmt.Errorf("refusing live drill: target SSH: %s", core.RedactText(prod, resolveErr.Error()))
	}
	if isolationErr := provision.CheckLiveTargetIsolation(ctx, prod.SSH, prod.Config, targetCfg, target, targetCfg.Project.Coordinator); isolationErr != nil {
		return liveContext, targetEnv, targetHost, sshx.Target{}, "", fmt.Errorf("refusing live drill: %w", isolationErr)
	}
	target.CommandTimeout = prod.LiveDrillDeadline() + core.SSHDeadlineMargin
	command = LiveDrillHostCommand(prod, targetEnv, liveContext, opts, attemptID)
	return liveContext, targetEnv, targetHost, target, command, nil
}

func validateLiveDrillTargetCredentials(prod *Runtime, targetEnv string) error {
	if prod.EnvFromProcess {
		if _, _, err := prod.Secrets.S3Credentials(config.RoleLiveTarget); err != nil {
			return fmt.Errorf("refusing live drill: live target credentials in process environment: %w", err)
		}
		return nil
	}
	envPath := prod.ConfigDir + "/env." + targetEnv + ".sh"
	if _, err := os.Stat(envPath); err != nil {
		return fmt.Errorf("refusing live drill: target env file %s: %w", envPath, err)
	}
	return nil
}

func runLiveDrillDryRun(ctx context.Context, prod *Runtime, target sshx.Target, command, liveContext string) (*RestoreResult, error) {
	runResult, err := prod.SSH.Run(ctx, target, command, nil)
	if err != nil {
		return nil, err
	}
	var result RestoreResult
	if err := json.Unmarshal([]byte(runResult.RawStdout), &result); err != nil {
		return nil, fmt.Errorf("live drill dry-run failed (exit %d): %s", runResult.ExitCode, core.RedactText(prod, strings.TrimSpace(runResult.Stderr)))
	}
	if runResult.ExitCode != 0 {
		return &result, fmt.Errorf("live drill dry-run failed: %s", core.RedactText(prod, result.Error))
	}
	_ = liveContext
	return &result, nil
}

func LiveDrillHostCommand(prod *Runtime, targetEnv, liveContext string, opts LiveDrillOperatorOptions, attemptID string) string {
	configPath, envPath, binaryPath := core.RemoteHostPaths(prod.SourceProject, targetEnv)
	parts := []string{
		sshx.ShellQuote(binaryPath), "--config", sshx.ShellQuote(configPath),
		"--env", sshx.ShellQuote(targetEnv), "--env-file", sshx.ShellQuote(envPath),
		"--json", "live-drill",
		"--source-project", sshx.ShellQuote(prod.SourceProject),
		"--source-env", sshx.ShellQuote(prod.SourceEnv),
		"--production-context", sshx.ShellQuote(prod.Config.UncloudContext),
		"--live-context", sshx.ShellQuote(liveContext),
		"--production-s3-endpoint", sshx.ShellQuote(prod.Config.S3.Endpoint),
		"--production-s3-bucket", sshx.ShellQuote(prod.Config.S3.Bucket),
		"--production-signing-public-key", sshx.ShellQuote(prod.Config.Signing.PublicKey),
		"--production-machines", sshx.ShellQuote(strings.Join(productionMachineList(prod.Config), ",")),
	}
	if attemptID != "" {
		parts = append(parts, "--attempt-id", sshx.ShellQuote(attemptID))
	}
	if opts.RunID != "" {
		parts = append(parts, "--run", sshx.ShellQuote(opts.RunID))
	}
	for old, newName := range opts.Map {
		parts = append(parts, "--map", sshx.ShellQuote(old+"="+newName))
	}
	if opts.AllowUnbacked {
		parts = append(parts, "--allow-unbacked")
	}
	if opts.DryRun {
		parts = append(parts, "--dry-run")
	}
	return strings.Join(parts, " ")
}

func productionMachineList(cfg *config.Config) []string {
	seen := map[string]bool{}
	machines := []string{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		machines = append(machines, name)
	}
	add(cfg.Project.Coordinator)
	for _, host := range cfg.HostList() {
		add(host)
	}
	return machines
}

type LiveHandshakeState struct {
	FinalResult         *RestoreResult
	PriorLastSuccess    *s3store.DrillAttempt
	MarkerWritten       bool
	MarkerWriteFailed   bool
	PendingDeleteFailed bool
	MarkerErr           error
	VerifyErr           error
	VerifyCtx           context.Context
}

type tailBuffer struct {
	mu    sync.Mutex
	limit int
	data  []byte
}

func (b *tailBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = append(b.data, data...)
	if len(b.data) > b.limit {
		excess := len(b.data) - b.limit
		b.data = append(b.data[:0], b.data[excess:]...)
	}
	return len(data), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.data)
}

func runLiveDrillInteractive(ctx, verifyCtx context.Context, prod *Runtime, controlStore *s3store.Store, target sshx.Target, command, targetHost, liveContext string, opts LiveDrillOperatorOptions, attemptID, resolvedRunID string) (*RestoreResult, error) {
	proc, err := prod.SSH.StartInteractive(ctx, target, command)
	if err != nil {
		return nil, liveDrillStartFailure(prod, attemptID, targetHost, resolvedRunID, err)
	}
	stderrTail := &tailBuffer{limit: 64 * 1024}
	stderrCh := make(chan string, 1)
	go func() {
		_, _ = io.Copy(stderrTail, proc.Stderr)
		stderrCh <- stderrTail.String()
	}()
	state := &LiveHandshakeState{VerifyCtx: verifyCtx}
	ConsumeLiveHandshake(ctx, prod, controlStore, proc, targetHost, liveContext, opts, attemptID, resolvedRunID, state)
	_ = proc.Stdin.Close()
	waitErr := <-proc.Done
	stderrText := core.RedactText(prod, <-stderrCh)
	if state.MarkerErr != nil {
		return LiveDrillMarkerFailure(ctx, prod, controlStore, targetHost, liveContext, attemptID, resolvedRunID, state)
	}
	if state.VerifyErr != nil {
		failure := state.VerifyErr
		if waitErr != nil {
			failure = errors.Join(state.VerifyErr, waitErr)
		}
		cleanupLiveFailurePending(ctx, prod, controlStore, attemptID)
		prod.Ping(context.Background(), "live-drill", "fail", fmt.Sprintf("live drill failed: %v", failure))
		return state.FinalResult, failure
	}
	if !state.MarkerWritten {
		return handleMissingLiveHandshake(ctx, prod, controlStore, targetHost, liveContext, opts, attemptID, resolvedRunID, state, waitErr, stderrText)
	}
	if waitErr != nil || (state.FinalResult != nil && !state.FinalResult.Success) {
		return LiveDrillPostHandshakeFailure(ctx, prod, controlStore, targetHost, liveContext, attemptID, resolvedRunID, state, waitErr, stderrText)
	}
	prod.Ping(context.Background(), "live-drill", "success", fmt.Sprintf("live drill succeeded into %s for run %s", liveContext, state.FinalResult.SourceRunID))
	return state.FinalResult, nil
}

func liveDrillStartFailure(prod *Runtime, attemptID, targetHost, resolvedRunID string, err error) error {
	cause := err
	if markerErr := RecordFailureLiveAttempt(context.Background(), prod, attemptID, targetHost, resolvedRunID, err); markerErr != nil {
		cause = fmt.Errorf("%w; %v", err, markerErr)
	}
	prod.Ping(context.Background(), "live-drill", "fail", fmt.Sprintf("live drill start failed: %v", cause))
	return cause
}

func LiveDrillMarkerFailure(ctx context.Context, prod *Runtime, controlStore *s3store.Store, targetHost, liveContext, attemptID, resolvedRunID string, state *LiveHandshakeState) (*RestoreResult, error) {
	markerErr := state.MarkerErr
	if !state.MarkerWriteFailed {
		host := targetHost + " (" + liveContext + ")"
		if err := RecordFailureLiveAttempt(context.Background(), prod, attemptID, host, resolvedRunID, markerErr); err != nil {
			markerErr = fmt.Errorf("%w; write live drill failure marker: %v", state.MarkerErr, err)
		}
		cleanupLiveFailurePending(ctx, prod, controlStore, attemptID)
	}
	if state.FinalResult != nil {
		state.FinalResult.Success = false
		if state.FinalResult.Error == "" {
			state.FinalResult.Error = core.RedactText(prod, markerErr.Error())
		}
	}
	prod.Ping(context.Background(), "live-drill", "fail", fmt.Sprintf("live drill marker failed: %v", markerErr))
	return state.FinalResult, markerErr
}

func LiveDrillPostHandshakeFailure(ctx context.Context, prod *Runtime, controlStore *s3store.Store, targetHost, liveContext, attemptID, resolvedRunID string, state *LiveHandshakeState, waitErr error, stderrText string) (*RestoreResult, error) {
	cause := liveFailureCause(waitErr, stderrText, state.FinalResult)
	if state.FinalResult != nil {
		state.FinalResult.Success = false
		if state.FinalResult.Error == "" {
			state.FinalResult.Error = core.RedactText(prod, cause.Error())
		}
	}
	attempt := DrillAttemptFromRestore(state.FinalResult, targetHost, liveContext, resolvedRunID, attemptID)
	attempt.Result = s3store.DrillResultFailure
	attempt.Error = cause.Error()
	if _, markerErr := recordDrillMarkerRestoringLastSuccess(ctx, prod, "live", attempt, state.PriorLastSuccess); markerErr != nil {
		combined := fmt.Errorf("%w; overwrite failure marker failed: %v", cause, markerErr)
		prod.Ping(context.Background(), "live-drill", "fail", fmt.Sprintf("live drill failed: %v", combined))
		return state.FinalResult, combined
	}
	cleanupLiveFailurePending(ctx, prod, controlStore, attemptID)
	prod.Ping(context.Background(), "live-drill", "fail", fmt.Sprintf("live drill failed: %v", cause))
	return state.FinalResult, cause
}

func liveFailureCause(waitErr error, stderrText string, result *RestoreResult) error {
	if result != nil && result.Error != "" {
		return fmt.Errorf("live drill failed: %s", result.Error)
	}
	if waitErr != nil {
		if trimmed := strings.TrimSpace(stderrText); trimmed != "" {
			return fmt.Errorf("live drill failed: %s (%v)", trimmed, waitErr)
		}
		return fmt.Errorf("live drill failed: %w", waitErr)
	}
	return fmt.Errorf("live drill failed")
}

func ConsumeLiveHandshake(ctx context.Context, prod *Runtime, controlStore *s3store.Store, proc *sshx.InteractiveProcess, targetHost, liveContext string, opts LiveDrillOperatorOptions, attemptID, resolvedRunID string, state *LiveHandshakeState) {
	scanner := bufio.NewScanner(proc.Stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, FinalizePrefix) {
			continue
		}
		result, err := decodeFinalizeResult(line, resolvedRunID)
		if err != nil {
			state.MarkerErr = err
			_, _ = io.WriteString(proc.Stdin, "error\n")
			return
		}
		if err := sanitizeUntrustedRestoreResult(&result); err != nil {
			state.MarkerErr = err
			_, _ = io.WriteString(proc.Stdin, "error\n")
			return
		}
		if !processLiveFinalize(ctx, prod, controlStore, proc, targetHost, liveContext, attemptID, resolvedRunID, state, result) {
			return
		}
	}
}

func decodeFinalizeResult(line, resolvedRunID string) (RestoreResult, error) {
	var result RestoreResult
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, FinalizePrefix)), &result); err != nil {
		return result, fmt.Errorf("decode finalize result: %w", err)
	}
	if result.SourceRunID == "" || (resolvedRunID != "" && resolvedRunID != DrillUnknownRunID && result.SourceRunID != resolvedRunID) {
		return result, fmt.Errorf("live drill result run ID %q does not match resolved run %q", result.SourceRunID, resolvedRunID)
	}
	return result, nil
}

func processLiveFinalize(ctx context.Context, prod *Runtime, controlStore *s3store.Store, proc *sshx.InteractiveProcess, targetHost, liveContext, attemptID, resolvedRunID string, state *LiveHandshakeState, result RestoreResult) bool {
	verifyCtx := ctx
	if state.VerifyCtx != nil {
		verifyCtx = state.VerifyCtx
	}
	verifyErr := RunLiveVerifyCommand(verifyCtx, prod, &result, targetHost, liveContext, resolvedRunID)
	state.FinalResult = &result
	state.VerifyErr = verifyErr
	if !state.MarkerWritten {
		priorSuccess, priorErr := loadPriorLiveLastSuccess(ctx, prod)
		if priorErr != nil {
			state.MarkerWriteFailed = true
			state.MarkerErr = fmt.Errorf("load prior live drill marker: %w", priorErr)
			_, _ = io.WriteString(proc.Stdin, "error\n")
			return false
		}
		state.PriorLastSuccess = priorSuccess
	}
	attempt := DrillAttemptFromRestore(&result, targetHost, liveContext, resolvedRunID, attemptID)
	if verifyErr != nil {
		attempt.Result = s3store.DrillResultFailure
		attempt.Error = verifyErr.Error()
	}
	if _, err := recordDrillMarker(ctx, prod, "live", attempt); err != nil {
		state.MarkerWriteFailed = true
		state.MarkerErr = fmt.Errorf("write live drill marker: %w", err)
		_, _ = io.WriteString(proc.Stdin, "error\n")
		return false
	}
	state.MarkerWritten = true
	if err := deleteLivePendingAttempt(ctx, prod, controlStore, attemptID); err != nil {
		state.PendingDeleteFailed = true
		prod.Logf("warning: delete pending drill result after marker write: %v", err)
	}
	// A live-verify failure is recorded in the marker and fails the operator
	// attempt, but the target restore and quiesce start succeeded: ack ok so
	// the target does not run post-mutation failure cleanup or stop services.
	_, _ = io.WriteString(proc.Stdin, "ok\n")
	return true
}

// loadPriorLiveLastSuccess captures the historical last_success before a
// provisional success marker is written so a post-handshake failure can restore
// it instead of erasing prior drill proof. Missing markers are treated as no
// prior success; invalid markers fail closed unless --repair-marker is set.
// Transport or permission errors fail closed before writing.
func loadPriorLiveLastSuccess(ctx context.Context, prod *Runtime) (*s3store.DrillAttempt, error) {
	if prod == nil || prod.Store == nil || len(prod.PublicKey) == 0 {
		return nil, nil
	}
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	marker, _, err := s3store.LoadDrillMarkerWithHistorical(loadCtx, prod.Store, prod.PublicKey, prod.TrustedPublicKeys, prod.HistoricalKeys, "live")
	if err != nil {
		if errors.Is(err, s3store.ErrNotFound) {
			return nil, nil
		}
		if errors.Is(err, s3store.ErrMarkerInvalid) {
			if prod.RepairDrillMarker {
				return nil, nil
			}
			return nil, fmt.Errorf("%w; rerun with --repair-marker to archive the invalid live drill marker and replace it", err)
		}
		return nil, err
	}
	if marker == nil || marker.LastSuccess == nil {
		return nil, nil
	}
	prior := *marker.LastSuccess
	return &prior, nil
}

func handleMissingLiveHandshake(ctx context.Context, prod *Runtime, controlStore *s3store.Store, targetHost, liveContext string, opts LiveDrillOperatorOptions, attemptID, resolvedRunID string, state *LiveHandshakeState, waitErr error, stderrText string) (*RestoreResult, error) {
	cause := missingHandshakeCause(waitErr, stderrText, state.FinalResult)
	recovered, handled, retainPending, markerErr := RecoverPendingLiveResult(ctx, prod, controlStore, targetHost, liveContext, opts, attemptID, resolvedRunID, cause, state)
	if markerErr != nil {
		cause = fmt.Errorf("%w; %v", cause, markerErr)
	}
	if handled {
		if markerErr != nil {
			if recovered != nil {
				recovered.Success = false
				if recovered.Error == "" {
					recovered.Error = core.RedactText(prod, markerErr.Error())
				}
			}
			if overwriteErr := overwriteLiveMarkerFailure(context.Background(), prod, targetHost, liveContext, resolvedRunID, attemptID, recovered, markerErr); overwriteErr != nil {
				markerErr = fmt.Errorf("%w; %v", markerErr, overwriteErr)
			}
			prod.Ping(context.Background(), "live-drill", "fail", fmt.Sprintf("live drill failed: %v", markerErr))
			return recovered, markerErr
		}
		if recovered.Success {
			prod.Ping(context.Background(), "live-drill", "success", fmt.Sprintf("live drill succeeded into %s for run %s", liveContext, recovered.SourceRunID))
			return recovered, nil
		}
		failure := fmt.Errorf("live drill failed: %s", core.RedactText(prod, recovered.Error))
		prod.Ping(context.Background(), "live-drill", "fail", fmt.Sprintf("live drill failed: %v", failure))
		return recovered, failure
	}
	if !retainPending {
		cleanupLiveFailurePending(ctx, prod, controlStore, attemptID)
	}
	prod.Ping(context.Background(), "live-drill", "fail", fmt.Sprintf("live drill failed: %v", cause))
	return state.FinalResult, cause
}

func missingHandshakeCause(waitErr error, stderrText string, finalResult *RestoreResult) error {
	if finalResult != nil && finalResult.Error != "" {
		return fmt.Errorf("live drill failed: %s", finalResult.Error)
	}
	trimmedStderr := strings.TrimSpace(stderrText)
	if trimmedStderr != "" {
		if waitErr != nil {
			return fmt.Errorf("live drill failed: %s (%v)", trimmedStderr, waitErr)
		}
		return fmt.Errorf("live drill exited without finalize handshake: %s", trimmedStderr)
	}
	if waitErr != nil {
		return waitErr
	}
	return fmt.Errorf("live drill exited without finalize handshake")
}

func RecoverPendingLiveResult(ctx context.Context, prod *Runtime, controlStore *s3store.Store, targetHost, liveContext string, opts LiveDrillOperatorOptions, attemptID, resolvedRunID string, cause error, state *LiveHandshakeState) (*RestoreResult, bool, bool, error) {
	liveStore := controlStore
	if liveStore == nil {
		liveStore = prod.StateStore()
	}
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	pending, loadErr := s3store.LoadPendingDrillResult(loadCtx, liveStore)
	cancel()
	if loadErr != nil {
		return nil, false, true, fmt.Errorf("%w; read pending drill result: %v", cause, loadErr)
	}
	if pending == nil {
		return nil, false, false, RecordFailureLiveAttempt(context.Background(), prod, attemptID, targetHost, resolvedRunID, cause)
	}
	now, nowErr := liveStore.Now(ctx)
	if nowErr != nil {
		return nil, false, true, fmt.Errorf("%w; pending drill result server time: %v", cause, nowErr)
	}
	if !pendingMatchesAttemptAt(pending, attemptID, liveContext, opts.RunID, resolvedRunID, now) {
		staleErr := fmt.Errorf("%w; stale pending drill result attempt=%q run=%q context=%q ignored for doctor reconciliation", cause, pending.AttemptID, pending.RequestedRunID, pending.LiveContext)
		return nil, false, true, RecordFailureLiveAttempt(context.Background(), prod, attemptID, targetHost, resolvedRunID, staleErr)
	}
	payload := pending.Result
	core.RedactRestorePayload(prod, &payload)
	restored := RestoreResultFromPayload(payload)
	if err := sanitizeUntrustedRestoreResult(&restored); err != nil {
		reason := capStringBytes(fmt.Sprintf("live drill result rejected: %v", err), liveResultMaxErrorBytes)
		markerErr := RecordFailureLiveAttempt(context.Background(), prod, attemptID, targetHost, resolvedRunID, errors.New(reason))
		if markerErr != nil {
			return nil, false, true, fmt.Errorf("%w; %v", errors.New(reason), markerErr)
		}
		return nil, false, true, errors.New(reason)
	}
	verifyCtx := ctx
	if state.VerifyCtx != nil {
		verifyCtx = state.VerifyCtx
	}
	verifyErr := RunLiveVerifyCommand(verifyCtx, prod, &restored, targetHost, liveContext, resolvedRunID)
	attempt := DrillAttemptFromRestore(&restored, targetHost, liveContext, resolvedRunID, attemptID)
	if pending.LiveContext != "" {
		attempt.TargetHost = targetHost + " (" + pending.LiveContext + ")"
	}
	if verifyErr != nil {
		attempt.Result = s3store.DrillResultFailure
		attempt.Error = verifyErr.Error()
	}
	if _, err := recordDrillMarker(context.Background(), prod, "live", attempt); err != nil {
		return nil, false, true, fmt.Errorf("write recovered live drill marker: %w", err)
	}
	state.FinalResult = &restored
	if err := deleteLivePendingAttempt(ctx, prod, liveStore, attemptID); err != nil {
		state.PendingDeleteFailed = true
		prod.Logf("warning: delete pending drill result after recovered marker: %v", err)
	}
	return &restored, true, false, nil
}

func overwriteLiveMarkerFailure(ctx context.Context, prod *Runtime, targetHost, liveContext, resolvedRunID, attemptID string, result *RestoreResult, cause error) error {
	if prod == nil || prod.PrivateKey == nil {
		return nil
	}
	attempt := DrillAttemptFromRestore(result, targetHost, liveContext, resolvedRunID, attemptID)
	attempt.Result = s3store.DrillResultFailure
	attempt.Error = cause.Error()
	if _, err := recordDrillMarker(ctx, prod, "live", attempt); err != nil {
		return fmt.Errorf("overwrite failure marker: %w", err)
	}
	return nil
}

func deleteLivePendingAttempt(ctx context.Context, prod *Runtime, store *s3store.Store, attemptID string) error {
	if store == nil {
		return nil
	}
	deleteCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), core.FailureWriteTimeout)
	defer cancel()
	var lease *s3store.Lease
	if prod != nil {
		lease = prod.GetActiveLease()
	}
	var err error
	if lease != nil {
		err = s3store.DeletePendingDrillResult(deleteCtx, store, attemptID, lease)
	} else if prod != nil && prod.Store != nil {
		info, _, loadErr := s3store.LoadLease(deleteCtx, store)
		if loadErr != nil {
			return fmt.Errorf("load production lease for pending drill result delete: %w", loadErr)
		}
		owner, runID := "", ""
		if info != nil {
			expiresAt, parseErr := time.Parse(time.RFC3339Nano, info.ExpiresAt)
			now, nowErr := store.Now(deleteCtx)
			if parseErr == nil && nowErr == nil && expiresAt.After(now) {
				owner, runID = info.Owner, info.RunID
			}
		}
		err = s3store.DeletePendingDrillResultByLeaseInfo(deleteCtx, store, attemptID, owner, runID)
	} else {
		err = s3store.DeletePendingDrillResult(deleteCtx, store, attemptID, nil)
	}
	if errors.Is(err, s3store.ErrPrecondition) {
		return fmt.Errorf("pending drill result changed concurrently: %w", err)
	}
	return err
}

func cleanupLiveFailurePending(ctx context.Context, prod *Runtime, store *s3store.Store, attemptID string) {
	if err := deleteLivePendingAttempt(ctx, prod, store, attemptID); err != nil {
		prod.Logf("warning: cleanup pending drill result for attempt %s: %v", attemptID, err)
	}
}

func PendingMatchesAttempt(pending *s3store.PendingDrillResult, attemptID, liveContext, requestedRunID, resolvedRunID string) bool {
	return pendingMatchesAttemptAt(pending, attemptID, liveContext, requestedRunID, resolvedRunID, time.Now().UTC())
}

func pendingMatchesAttemptAt(pending *s3store.PendingDrillResult, attemptID, liveContext, requestedRunID, resolvedRunID string, now time.Time) bool {
	if pending == nil || pending.Schema != 1 || pending.AttemptID == "" || pending.AttemptID != attemptID {
		return false
	}
	if pending.LiveContext != liveContext || pending.RequestedRunID != requestedRunID {
		return false
	}
	if pending.Timestamp == "" || pending.ExpiresAt == "" {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, pending.ExpiresAt)
	if err != nil || !expiresAt.After(now) {
		return false
	}
	timestamp, err := time.Parse(time.RFC3339Nano, pending.Timestamp)
	if err != nil || timestamp.After(now.Add(time.Minute)) || !expiresAt.After(timestamp) {
		return false
	}
	if timestamp.Before(now.Add(-2 * livePendingTTL)) {
		return false
	}
	if pending.Result.SourceRunID == "" {
		return false
	}
	if resolvedRunID != "" && resolvedRunID != DrillUnknownRunID && pending.Result.SourceRunID != resolvedRunID {
		return false
	}
	if pending.Result.DryRun || pending.Result.Profile != config.ProfileRestore {
		return false
	}
	if pending.Result.Success != pending.Result.Verification.OK {
		return false
	}
	return true
}

func RecordFailureLiveAttempt(ctx context.Context, prod *Runtime, attemptID, targetHost, requestedRun string, cause error) error {
	if prod == nil || prod.PrivateKey == nil {
		return nil
	}
	if requestedRun == "" {
		requestedRun = DrillUnknownRunID
	}
	requestedRun = capStringBytes(requestedRun, liveResultMaxRunIDBytes)
	errorText := capStringBytes(cause.Error(), liveResultMaxErrorBytes)
	attempt := s3store.DrillAttempt{
		AttemptID: attemptID, RunID: requestedRun, Timestamp: time.Now().UTC().Format(time.RFC3339),
		Result: s3store.DrillResultFailure, TargetHost: targetHost, Error: errorText,
		Verification: s3store.Verification{OK: false, Errors: []string{errorText}},
	}
	if _, err := recordDrillMarker(ctx, prod, "live", attempt); err != nil {
		return fmt.Errorf("write live drill failure marker: %w", err)
	}
	return nil
}

func DrillAttemptFromRestore(result *RestoreResult, targetHost, liveContext, requestedRun, attemptID string) s3store.DrillAttempt {
	attempt := s3store.DrillAttempt{
		AttemptID: attemptID, RunID: requestedRun, Timestamp: time.Now().UTC().Format(time.RFC3339),
		TargetHost: targetHost + " (" + liveContext + ")",
		Result:     s3store.DrillResultFailure,
	}
	if result != nil {
		capped := cappedUntrustedRestoreResult(result)
		attempt.RunID = capped.SourceRunID
		attempt.Verification = capped.Verification
		attempt.Error = capped.Error
		if capped.Success {
			attempt.Result = s3store.DrillResultSuccess
		}
	}
	if attempt.RunID == "" {
		attempt.RunID = requestedRun
	}
	if attempt.RunID == "" {
		attempt.RunID = DrillUnknownRunID
	}
	attempt.RunID = capStringBytes(attempt.RunID, liveResultMaxRunIDBytes)
	return attempt
}

func RestorePayloadFromResult(rt *Runtime, result *RestoreResult) s3store.RestorePayload {
	if result == nil {
		return s3store.RestorePayload{}
	}
	capped := cappedUntrustedRestoreResult(result)
	verification := core.RedactVerification(rt, capped.Verification)
	checks := make([]s3store.CheckResult, len(capped.Checks))
	copy(checks, capped.Checks)
	for index := range checks {
		checks[index].Detail = core.RedactText(rt, checks[index].Detail)
	}
	warnings := make([]string, len(capped.Warnings))
	copy(warnings, capped.Warnings)
	for index := range warnings {
		warnings[index] = core.RedactText(rt, warnings[index])
	}
	return s3store.RestorePayload{
		DryRun: capped.DryRun, Profile: capped.Profile, Success: capped.Success,
		SourceRunID: capped.SourceRunID, MutatedComponents: capped.MutatedComponents,
		SafetyCopies: append([]string(nil), capped.SafetyCopies...),
		Lifecycle:    capped.Lifecycle, Checks: checks, Verification: verification,
		VerificationCompletedAt: capped.VerificationCompletedAt,
		Warnings:                warnings,
		Error:                   core.RedactText(rt, capped.Error),
	}
}

const (
	liveResultMaxChecks       = 32
	liveResultMaxErrors       = 32
	liveResultMaxErrorBytes   = 1024
	liveResultMaxDetailBytes  = 1024
	liveResultMaxFieldBytes   = 256
	liveResultMaxListEntries  = 64
	liveResultMaxListEntry    = 512
	liveResultMaxRunIDBytes   = 128
	liveResultMaxPayloadBytes = 32 * 1024
)

func sanitizeUntrustedRestoreResult(result *RestoreResult) error {
	if result == nil {
		return fmt.Errorf("live drill result is missing")
	}
	if err := validateUntrustedRunID(result.SourceRunID); err != nil {
		return err
	}
	result.Checks = stripReservedLiveVerifyChecks(result.Checks)
	result.Verification.Checks = stripReservedLiveVerifyChecks(result.Verification.Checks)
	capUntrustedRestoreFields(result, false)
	if err := fitUntrustedRestoreResult(result, false); err != nil {
		return err
	}
	result.Plan = nil
	return nil
}

func validateUntrustedRunID(runID string) error {
	if runID == "" {
		return fmt.Errorf("live drill result source_run_id is required")
	}
	if len(runID) > liveResultMaxRunIDBytes {
		return fmt.Errorf("live drill result source_run_id exceeds %d bytes", liveResultMaxRunIDBytes)
	}
	for index := range len(runID) {
		value := runID[index]
		if value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9' ||
			value == '-' || value == '_' || value == '.' || value == ':' {
			continue
		}
		return fmt.Errorf("live drill result source_run_id contains unsupported characters")
	}
	return nil
}

func cappedUntrustedRestoreResult(result *RestoreResult) RestoreResult {
	capped := *result
	capped.Verification = result.Verification
	capUntrustedRestoreFields(&capped, true)
	_ = fitUntrustedRestoreResult(&capped, true)
	return capped
}

func capUntrustedRestoreFields(result *RestoreResult, preserveTrusted bool) {
	result.SourceRunID = capStringBytes(result.SourceRunID, liveResultMaxRunIDBytes)
	result.Profile = capStringBytes(result.Profile, liveResultMaxFieldBytes)
	result.Lifecycle = capStringBytes(result.Lifecycle, liveResultMaxFieldBytes)
	result.VerificationCompletedAt = capStringBytes(result.VerificationCompletedAt, liveResultMaxFieldBytes)
	result.Error = capStringBytes(result.Error, liveResultMaxErrorBytes)
	result.MutatedComponents = capStringList(result.MutatedComponents, liveResultMaxListEntries, liveResultMaxListEntry)
	result.SafetyCopies = capStringList(result.SafetyCopies, liveResultMaxListEntries, liveResultMaxListEntry)
	result.Warnings = capStringList(result.Warnings, liveResultMaxListEntries, liveResultMaxListEntry)
	result.Checks = capCheckResults(result.Checks, preserveTrusted)
	result.Verification.Checks = capCheckResults(result.Verification.Checks, preserveTrusted)
	result.Verification.Errors = capStringList(result.Verification.Errors, liveResultMaxErrors, liveResultMaxErrorBytes)
}

func capStringList(values []string, maxEntries, maxEntryBytes int) []string {
	if values == nil {
		return nil
	}
	count := len(values)
	if count > maxEntries {
		count = maxEntries
	}
	capped := make([]string, count)
	for index := range count {
		capped[index] = capStringBytes(values[index], maxEntryBytes)
	}
	return capped
}

func capCheckResults(checks []s3store.CheckResult, preserveTrusted bool) []s3store.CheckResult {
	if checks == nil {
		return nil
	}
	trustedTotal := 0
	if preserveTrusted {
		for _, check := range checks {
			if isTrustedLiveVerifyCheck(check) {
				trustedTotal++
			}
		}
	}
	trustedSkip := 0
	if trustedTotal > liveResultMaxChecks {
		trustedSkip = trustedTotal - liveResultMaxChecks
		trustedTotal = liveResultMaxChecks
	}
	untrustedBudget := liveResultMaxChecks - trustedTotal
	capped := make([]s3store.CheckResult, 0, len(checks))
	keptTrusted := 0
	for _, check := range checks {
		if preserveTrusted && isTrustedLiveVerifyCheck(check) {
			if trustedSkip > 0 {
				trustedSkip--
				continue
			}
			if keptTrusted >= trustedTotal {
				continue
			}
			keptTrusted++
			capped = append(capped, capCheckResult(check, LiveVerifyOutputLimit))
			continue
		}
		if untrustedBudget <= 0 {
			continue
		}
		untrustedBudget--
		capped = append(capped, capCheckResult(check, liveResultMaxDetailBytes))
	}
	return capped
}

func capCheckResult(check s3store.CheckResult, detailLimit int) s3store.CheckResult {
	check.Component = capStringBytes(check.Component, liveResultMaxFieldBytes)
	check.Driver = capStringBytes(check.Driver, liveResultMaxFieldBytes)
	check.Detail = capStringBytes(check.Detail, detailLimit)
	return check
}

func isTrustedLiveVerifyCheck(check s3store.CheckResult) bool {
	return check.Component == "live-verify" && check.Driver == "command"
}

// isReservedLiveVerifyCheck reports whether a check claims the operator-local
// live-verify namespace, which untrusted live-target output must never supply.
func isReservedLiveVerifyCheck(check s3store.CheckResult) bool {
	return check.Component == "live-verify" || check.Driver == "command"
}

func stripReservedLiveVerifyChecks(checks []s3store.CheckResult) []s3store.CheckResult {
	if len(checks) == 0 {
		return checks
	}
	kept := make([]s3store.CheckResult, 0, len(checks))
	for _, check := range checks {
		if isReservedLiveVerifyCheck(check) {
			continue
		}
		kept = append(kept, check)
	}
	if len(kept) == 0 {
		return nil
	}
	return kept
}

func capStringBytes(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

func fitUntrustedRestoreResult(result *RestoreResult, excludeTrustedChecks bool) error {
	for {
		size, err := untrustedRestorePayloadSize(result, excludeTrustedChecks)
		if err != nil {
			return err
		}
		if size <= liveResultMaxPayloadBytes {
			return nil
		}
		if !trimUntrustedRestoreResult(result, excludeTrustedChecks) {
			return fmt.Errorf("live drill result exceeds %d byte payload bound", liveResultMaxPayloadBytes)
		}
	}
}

func untrustedRestorePayloadSize(result *RestoreResult, excludeTrustedChecks bool) (int, error) {
	measured := *result
	measured.Verification = result.Verification
	if excludeTrustedChecks {
		measured.Checks = untrustedChecksOnly(result.Checks)
		measured.Verification.Checks = untrustedChecksOnly(result.Verification.Checks)
	}
	data, err := json.Marshal(restorePayloadFields(&measured))
	if err != nil {
		return 0, err
	}
	return len(data), nil
}

func untrustedChecksOnly(checks []s3store.CheckResult) []s3store.CheckResult {
	untrusted := make([]s3store.CheckResult, 0, len(checks))
	for _, check := range checks {
		if !isTrustedLiveVerifyCheck(check) {
			untrusted = append(untrusted, check)
		}
	}
	return untrusted
}

func restorePayloadFields(result *RestoreResult) s3store.RestorePayload {
	checks := make([]s3store.CheckResult, len(result.Checks))
	copy(checks, result.Checks)
	return s3store.RestorePayload{
		DryRun: result.DryRun, Profile: result.Profile, Success: result.Success,
		SourceRunID: result.SourceRunID, MutatedComponents: append([]string(nil), result.MutatedComponents...),
		SafetyCopies: append([]string(nil), result.SafetyCopies...),
		Lifecycle:    result.Lifecycle, Checks: checks, Verification: result.Verification,
		VerificationCompletedAt: result.VerificationCompletedAt,
		Warnings:                append([]string(nil), result.Warnings...),
		Error:                   result.Error,
	}
}

func trimUntrustedRestoreResult(result *RestoreResult, preserveTrusted bool) bool {
	changed := false
	if trimmed, ok := trimLastUntrustedCheck(result.Checks, preserveTrusted); ok {
		result.Checks = trimmed
		changed = true
	}
	if trimmed, ok := trimLastUntrustedCheck(result.Verification.Checks, preserveTrusted); ok {
		result.Verification.Checks = trimmed
		changed = true
	}
	if changed {
		return true
	}
	if len(result.Verification.Errors) > 0 {
		result.Verification.Errors = result.Verification.Errors[:len(result.Verification.Errors)-1]
		return true
	}
	if len(result.MutatedComponents) > 0 {
		result.MutatedComponents = result.MutatedComponents[:len(result.MutatedComponents)-1]
		return true
	}
	if len(result.SafetyCopies) > 0 {
		result.SafetyCopies = result.SafetyCopies[:len(result.SafetyCopies)-1]
		return true
	}
	if len(result.Warnings) > 0 {
		result.Warnings = result.Warnings[:len(result.Warnings)-1]
		return true
	}
	for _, field := range []*string{&result.Error, &result.Profile, &result.Lifecycle, &result.VerificationCompletedAt} {
		if *field != "" {
			*field = ""
			return true
		}
	}
	return false
}

func trimLastUntrustedCheck(checks []s3store.CheckResult, preserveTrusted bool) ([]s3store.CheckResult, bool) {
	for index := len(checks) - 1; index >= 0; index-- {
		if preserveTrusted && isTrustedLiveVerifyCheck(checks[index]) {
			continue
		}
		trimmed := make([]s3store.CheckResult, 0, len(checks)-1)
		trimmed = append(trimmed, checks[:index]...)
		trimmed = append(trimmed, checks[index+1:]...)
		return trimmed, true
	}
	return checks, false
}

func RestoreResultFromPayload(payload s3store.RestorePayload) RestoreResult {
	return RestoreResult{
		DryRun: payload.DryRun, Profile: payload.Profile, Success: payload.Success,
		SourceRunID: payload.SourceRunID, MutatedComponents: payload.MutatedComponents,
		SafetyCopies: append([]string(nil), payload.SafetyCopies...),
		Lifecycle:    payload.Lifecycle, Checks: payload.Checks, Verification: payload.Verification,
		VerificationCompletedAt: payload.VerificationCompletedAt,
		Warnings:                append([]string(nil), payload.Warnings...),
		Error:                   payload.Error,
	}
}

func hostname() string {
	name, err := os.Hostname()
	if err != nil {
		return "operator"
	}
	return name
}
