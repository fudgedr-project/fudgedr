package operator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

// CoordinatorTarget returns the operator SSH target for the configured coordinator.
func CoordinatorTarget(ctx context.Context, rt *Runtime) (sshx.Target, error) {
	host, ok := rt.Config.Hosts[rt.Config.Project.Coordinator]
	if !ok {
		return sshx.Target{}, fmt.Errorf("coordinator %q has no SSH host entry", rt.Config.Project.Coordinator)
	}
	return rt.ResolveOperatorTarget(ctx, host.SSH, host.HostKey)
}

// RunCoordinatorFudge executes a fudge subcommand on the coordinator over SSH.
func RunCoordinatorFudge(ctx context.Context, rt *Runtime, subcommand string, args []string) (string, string, int, error) {
	return RunCoordinatorFudgeInput(ctx, rt, subcommand, args, nil)
}

// RunCoordinatorFudgeInput executes a fudge subcommand on the coordinator over SSH with optional stdin.
func RunCoordinatorFudgeInput(ctx context.Context, rt *Runtime, subcommand string, args []string, stdin []byte) (string, string, int, error) {
	if err := rejectLiveTargetCoordinatorCommand(rt, subcommand); err != nil {
		return "", "", 1, err
	}
	target, err := CoordinatorTarget(ctx, rt)
	if err != nil {
		return "", "", 1, err
	}
	if target.CommandTimeout == 0 {
		switch subcommand {
		case "restore", "recover":
			target.CommandTimeout = rt.RestoreDeadline() + core.SSHDeadlineMargin
		case "prune":
			target.CommandTimeout = rt.PruneDeadline() + core.SSHDeadlineMargin
		default:
			target.CommandTimeout = rt.AdhocBackupWaitDeadline() + core.SSHDeadlineMargin
		}
	}
	configPath, envPath, binaryPath := core.RemoteHostPaths(coordinatorProjectName(rt), coordinatorEnvName(rt))
	parts := []string{
		sshx.ShellQuote(binaryPath), "--config", sshx.ShellQuote(configPath),
		"--env", sshx.ShellQuote(coordinatorEnvName(rt)), "--env-file", sshx.ShellQuote(envPath),
		"--json", subcommand,
	}
	if rt.IsLiveTarget() && (subcommand == "verify-repo" || subcommand == "repo-probe") {
		parts = append(parts,
			"--source-project", sshx.ShellQuote(rt.SourceProject),
			"--source-env", sshx.ShellQuote(rt.SourceEnv))
	}
	for _, arg := range args {
		parts = append(parts, sshx.ShellQuote(arg))
	}
	result, err := rt.SSH.Run(ctx, target, strings.Join(parts, " "), stdin)
	if err != nil {
		return result.RawStdout, result.Stderr, result.ExitCode, err
	}
	return result.RawStdout, result.Stderr, result.ExitCode, nil
}

func coordinatorProjectName(rt *Runtime) string {
	if rt != nil && rt.Config != nil && rt.Config.Project.Name != "" {
		return rt.Config.Project.Name
	}
	if rt != nil {
		return rt.SourceProject
	}
	return ""
}

func coordinatorEnvName(rt *Runtime) string {
	if rt != nil && rt.EnvName != "" {
		return rt.EnvName
	}
	if rt != nil {
		return rt.SourceEnv
	}
	return ""
}

func rejectLiveTargetCoordinatorCommand(rt *Runtime, subcommand string) error {
	if rt == nil || !rt.IsLiveTarget() {
		return nil
	}
	switch subcommand {
	case "backup", "restore", "recover", "prune", "offline-drill", "drill-offline", "repo-key-add", "repo-key-remove":
		return fmt.Errorf("%w: %s is not permitted on a live-target operator environment", config.ErrUsage, subcommand)
	default:
		return nil
	}
}

// ExitCodeError carries a remote operation exit code so the CLI can relay it.
type ExitCodeError struct {
	Code int
	Err  error
}

func (e *ExitCodeError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit code %d", e.Code)
}

func (e *ExitCodeError) Unwrap() error { return e.Err }

func (e *ExitCodeError) ExitCode() int { return e.Code }

// RunBackupRunOperator starts an adhoc backup or performs a dry-run.
func RunBackupRunOperator(ctx context.Context, rt *Runtime, opts BackupOptions) (*BackupResult, string, error) {
	if !opts.DryRun && rt.IsLiveTarget() {
		return nil, "", fmt.Errorf("%w: backup run is not permitted on a live-target operator environment", config.ErrUsage)
	}
	if opts.DryRun {
		stdout, stderr, exitCode, err := RunCoordinatorFudge(ctx, rt, "backup", []string{"--dry-run"})
		stderr = sign.RedactDefault(stderr)
		if err != nil {
			return nil, stderr, err
		}
		var result BackupResult
		if unmarshalErr := json.Unmarshal([]byte(stdout), &result); unmarshalErr != nil {
			cause := fmt.Errorf("backup dry-run failed (exit %d): %s", exitCode, strings.TrimSpace(stderr))
			if exitCode != 0 {
				return nil, stderr, &ExitCodeError{Code: exitCode, Err: cause}
			}
			return nil, stderr, cause
		}
		if exitCode != 0 {
			return &result, stderr, &ExitCodeError{Code: exitCode, Err: fmt.Errorf("backup dry-run failed (exit %d)", exitCode)}
		}
		return &result, stderr, nil
	}
	target, err := CoordinatorTarget(ctx, rt)
	if err != nil {
		return nil, "", err
	}
	runCtx, cancel := context.WithTimeout(ctx, rt.AdhocBackupWaitDeadline())
	defer cancel()
	target.CommandTimeout = rt.AdhocBackupWaitDeadline()
	adhocID := s3store.NewRunID(time.Now().UTC())
	unit := AdhocUnitName(rt.SourceProject, rt.SourceEnv, adhocID)
	configPath, envPath, binaryPath := core.RemoteHostPaths(rt.SourceProject, rt.SourceEnv)
	script := fmt.Sprintf(`set -euo pipefail
UNIT=%s
LOG=/run/$UNIT.log
RES=/run/$UNIT.json
rm -f "$LOG" "$RES"
unit_running() {
  state=$(systemctl show -p ActiveState --value "$UNIT.service" 2>/dev/null || true)
  case "$state" in active|activating|deactivating|reloading) return 0 ;; esac
  return 1
}
trap 'rc=$?; if ! systemctl is-active --quiet "$UNIT.service" && ! unit_running; then rm -f "$LOG" "$RES"; systemctl reset-failed "$UNIT.service" >/dev/null 2>&1 || true; fi; exit $rc' EXIT
umask 077
: > "$LOG"
set +e
systemd-run --no-block --unit="$UNIT" \
  --property=Type=oneshot --property=TimeoutStartSec=%s --property=KillMode=control-group \
  --property=StandardOutput=append:$LOG --property=StandardError=append:$LOG \
  %s --config %s --env %s --env-file %s --json backup --result-file "$RES"
run_status=$?
set -e
for _ in 1 2 3 4 5; do
  if unit_running || [ -s "$RES" ]; then break; fi
  state=$(systemctl show -p ActiveState --value "$UNIT.service" 2>/dev/null || true)
  case "$state" in failed) break ;; esac
  sleep 1
done
tail -n +1 -f "$LOG" >&2 &
TAIL=$!
while unit_running; do sleep 1; done
sleep 1
kill "$TAIL" 2>/dev/null || true
wait "$TAIL" 2>/dev/null || true
status=$(systemctl show -p ExecMainStatus --value "$UNIT.service" 2>/dev/null || true)
case "$status" in ''|*[!0-9]*) status=1 ;; esac
if [ "$run_status" -gt 1 ]; then status=$run_status; fi
if [ -s "$RES" ]; then
  cat "$RES"
  if [ "$status" -eq 0 ] && [ "$run_status" -le 1 ] && grep -q '"status": "committed"' "$RES"; then exit 0; fi
  if [ "$status" -gt 0 ]; then exit "$status"; fi
  if [ "$run_status" -gt 1 ]; then exit "$run_status"; fi
  exit 1
fi
if [ -f "$LOG" ]; then cat "$LOG" >&2 || true; fi
if [ "$status" -gt 1 ]; then exit "$status"; fi
exit 1
`, sshx.ShellQuote(unit), sshx.ShellQuote(rt.AdhocBackupUnitDeadline().String()), sshx.ShellQuote(binaryPath), sshx.ShellQuote(configPath), sshx.ShellQuote(rt.SourceEnv), sshx.ShellQuote(envPath))
	stdout := &BoundedOutput{Limit: 4 << 20}
	logStream := sign.NewRedactingWriter(os.Stderr)
	runResult, err := rt.SSH.RunStreaming(runCtx, target, script, nil, stdout, logStream)
	flushErr := logStream.Flush()
	runResult.Stdout = stdout.String()
	if err != nil {
		return nil, "", err
	}
	if flushErr != nil {
		return nil, "", flushErr
	}
	if stdout.Truncated {
		return nil, "", fmt.Errorf("adhoc backup output exceeded %d byte capture limit", stdout.Limit)
	}
	var result BackupResult
	if unmarshalErr := json.Unmarshal([]byte(runResult.Stdout), &result); unmarshalErr != nil {
		cause := fmt.Errorf("adhoc backup failed (exit %d): %s", runResult.ExitCode, sign.RedactDefault(strings.TrimSpace(runResult.Stderr)))
		if runResult.ExitCode != 0 {
			return nil, "", &ExitCodeError{Code: runResult.ExitCode, Err: cause}
		}
		return nil, "", cause
	}
	if runResult.ExitCode != 0 {
		return &result, "", &ExitCodeError{
			Code: runResult.ExitCode,
			Err:  fmt.Errorf("adhoc backup failed (exit %d)", runResult.ExitCode),
		}
	}
	return &result, "", nil
}

type BoundedOutput struct {
	buffer    bytes.Buffer
	Limit     int
	Truncated bool
}

func (b *BoundedOutput) Write(data []byte) (int, error) {
	remaining := b.Limit - b.buffer.Len()
	if remaining > 0 {
		if len(data) <= remaining {
			_, _ = b.buffer.Write(data)
		} else {
			_, _ = b.buffer.Write(data[:remaining])
			b.Truncated = true
		}
	} else if len(data) > 0 {
		b.Truncated = true
	}
	return len(data), nil
}

func (b *BoundedOutput) String() string { return b.buffer.String() }

func AdhocUnitName(project, env, id string) string {
	return "fudge-adhoc-" + safeUnit(project) + "-" + safeUnit(env) + "-" + safeUnit(id)
}

func safeUnit(value string) string {
	var builder strings.Builder
	for _, ch := range value {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			builder.WriteRune(ch)
		} else {
			builder.WriteByte('-')
		}
	}
	return builder.String()
}

// RunRestoreOperator invokes coordinator restore/recover.
func RunRestoreOperator(ctx context.Context, rt *Runtime, profile string, opts RestoreOptions) (*RestoreResult, error) {
	args := []string{}
	if opts.RunID != "" {
		args = append(args, "--run", opts.RunID)
	}
	for old, newName := range opts.Map {
		args = append(args, "--map", old+"="+newName)
	}
	for _, component := range opts.Components {
		args = append(args, "--component", component)
	}
	if opts.AllowUnbacked {
		args = append(args, "--allow-unbacked")
	}
	if opts.AllowMajorVersionUpgrade {
		args = append(args, "--allow-major-version-upgrade")
	}
	if opts.DryRun {
		args = append(args, "--dry-run")
	}
	if opts.SkipPreflight {
		args = append(args, "--skip-preflight")
	}
	stdout, stderr, exitCode, err := RunCoordinatorFudge(ctx, rt, profile, args)
	if err != nil {
		return nil, fmt.Errorf("%s", sign.RedactDefault(err.Error()))
	}
	var result RestoreResult
	if unmarshalErr := json.Unmarshal([]byte(stdout), &result); unmarshalErr != nil {
		return nil, fmt.Errorf("%s failed (exit %d): %s", profile, exitCode, sign.RedactDefault(strings.TrimSpace(stderr)))
	}
	if exitCode != 0 {
		if result.Error == "" {
			result.Error = strings.TrimSpace(stderr)
		}
		result.Error = sign.RedactDefault(result.Error)
		return &result, fmt.Errorf("%s failed: %s", profile, result.Error)
	}
	return &result, nil
}

// RunPruneOperator invokes coordinator prune.
func RunPruneOperator(ctx context.Context, rt *Runtime, opts PruneOptions) (*PruneResult, error) {
	args := []string{}
	if opts.DryRun {
		args = append(args, "--dry-run")
	}
	stdout, stderr, exitCode, err := RunCoordinatorFudge(ctx, rt, "prune", args)
	if err != nil {
		return nil, err
	}
	var result PruneResult
	if unmarshalErr := json.Unmarshal([]byte(stdout), &result); unmarshalErr != nil {
		return nil, fmt.Errorf("prune failed (exit %d): %s", exitCode, sign.RedactDefault(strings.TrimSpace(stderr)))
	}
	if exitCode != 0 {
		return &result, fmt.Errorf("prune failed: %s", sign.RedactDefault(strings.TrimSpace(stderr)))
	}
	return &result, nil
}

// RunVerifyOperator verifies records locally and repository/snapshots on the coordinator.
func RunVerifyOperator(ctx context.Context, rt *Runtime) (*VerifyResult, error) {
	result := &VerifyResult{RecordsOK: true, RepositoryOK: true, SnapshotsOK: true}
	entries, err := s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.Valid {
			result.RecordsOK = false
			result.Errors = append(result.Errors, fmt.Sprintf("run %s invalid: %s", entry.RunID, entry.Error))
		}
	}
	stdout, stderr, exitCode, err := RunCoordinatorFudge(ctx, rt, "verify-repo", nil)
	if err != nil {
		result.RepositoryOK = false
		result.SnapshotsOK = false
		message := sign.RedactDefault(strings.TrimSpace(err.Error()))
		if trimmed := sign.RedactDefault(strings.TrimSpace(stderr)); trimmed != "" {
			message = trimmed + ": " + message
		}
		result.Errors = append(result.Errors, "verify-repo failed before JSON: "+message)
		return result, err
	}
	var remote VerifyResult
	if unmarshalErr := json.Unmarshal([]byte(stdout), &remote); unmarshalErr != nil {
		result.RepositoryOK = false
		result.SnapshotsOK = false
		result.Errors = append(result.Errors, fmt.Sprintf("verify-repo failed (exit %d): %s", exitCode, sign.RedactDefault(strings.TrimSpace(stderr))))
		return result, fmt.Errorf("verify failed")
	}
	result.RepositoryOK = remote.RepositoryOK
	result.SnapshotsOK = remote.SnapshotsOK
	result.CheckedRuns = remote.CheckedRuns
	result.CheckedSnapshots = remote.CheckedSnapshots
	result.Errors = append(result.Errors, remote.Errors...)
	if exitCode != 0 {
		result.RecordsOK = result.RecordsOK && remote.RecordsOK
		return result, fmt.Errorf("verification failed")
	}
	result.RecordsOK = result.RecordsOK && remote.RecordsOK
	if !result.RecordsOK || !result.RepositoryOK || !result.SnapshotsOK {
		return result, fmt.Errorf("verification failed")
	}
	return result, nil
}

// BackupListEntry is one row of backup list output.
type BackupListEntry struct {
	RunID          string `json:"run_id"`
	Status         string `json:"status"`
	Valid          bool   `json:"valid"`
	Error          string `json:"error,omitempty"`
	StartedAt      string `json:"started_at,omitempty"`
	FinishedAt     string `json:"finished_at,omitempty"`
	ComponentCount int    `json:"component_count"`
	Tombstoned     bool   `json:"tombstoned,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// ListBackupRunsOperator lists committed and failed run records.
func ListBackupRunsOperator(ctx context.Context, rt *Runtime) ([]BackupListEntry, error) {
	entries, err := s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
	if err != nil {
		return nil, err
	}
	list := make([]BackupListEntry, 0, len(entries))
	for _, entry := range entries {
		list = append(list, BackupListEntry{
			RunID: entry.RunID, Status: entry.Record.Status, Valid: entry.Valid, Error: entry.Error,
			StartedAt: entry.Record.StartedAt, FinishedAt: entry.Record.FinishedAt,
			ComponentCount: len(entry.Record.Components), Tombstoned: entry.Record.TombstonedAt != "",
			Reason: entry.Record.Reason,
		})
	}
	return list, nil
}

// StatusResult reports operational state.
type StatusResult struct {
	LatestCommitted         *s3store.RunRecord          `json:"latest_committed,omitempty"`
	LatestCommittedEligible bool                        `json:"latest_committed_eligible"`
	OfflineDrill            *s3store.DrillMarker        `json:"offline_drill,omitempty"`
	LiveDrill               *s3store.DrillMarker        `json:"live_drill,omitempty"`
	Lease                   *s3store.LeaseInfo          `json:"lease,omitempty"`
	LeaseExpired            bool                        `json:"lease_expired,omitempty"`
	QuiesceState            *s3store.QuiesceState       `json:"quiesce_state,omitempty"`
	LiveQuiesceState        *s3store.QuiesceState       `json:"live_quiesce_state,omitempty"`
	PendingDrill            *s3store.PendingDrillResult `json:"pending_drill,omitempty"`
	Prune                   *s3store.PruneState         `json:"prune,omitempty"`
	LatestRunAge            string                      `json:"latest_run_age,omitempty"`
	NextTimer               string                      `json:"next_timer,omitempty"`
	DrillOverdue            []string                    `json:"drill_overdue,omitempty"`
	Warnings                []string                    `json:"warnings,omitempty"`
}

// StatusOperator collects latest run, markers, lease, and quiesce state.
func StatusOperator(ctx context.Context, rt *Runtime) (*StatusResult, error) {
	result := &StatusResult{}
	if err := loadStatusRun(ctx, rt, result); err != nil {
		return nil, err
	}
	loadStatusMarkers(ctx, rt, result)
	if err := loadStatusLease(ctx, rt, result); err != nil {
		return nil, err
	}
	if err := loadStatusState(ctx, rt, result); err != nil {
		return nil, err
	}
	if err := LoadStatusPrune(ctx, rt, result); err != nil {
		return nil, err
	}
	populateStatusSummary(result, rt.Config, time.Now().UTC())
	return result, nil
}

func populateStatusSummary(result *StatusResult, cfg *config.Config, now time.Time) {
	if result == nil {
		return
	}
	populateStatusAge(result, now)
	if cfg == nil {
		return
	}
	if schedule, err := config.ParseSchedule(cfg.Project.Schedule); err == nil {
		result.NextTimer = nextScheduleTime(schedule, now).UTC().Format(time.RFC3339)
	}
	populateStatusDrillOverdue(result, cfg, now)
}

func populateStatusAge(result *StatusResult, now time.Time) {
	if result.LatestCommitted == nil {
		return
	}
	started := result.LatestCommitted.StartedAt
	if started == "" {
		started = result.LatestCommitted.FinishedAt
	}
	if parsed, err := time.Parse(time.RFC3339, started); err == nil {
		age := now.Sub(parsed)
		if age < 0 {
			age = 0
		}
		result.LatestRunAge = age.Round(time.Second).String()
	}
}

func populateStatusDrillOverdue(result *StatusResult, cfg *config.Config, now time.Time) {
	grace, err := config.ParseDuration(cfg.Drill.Grace)
	if err != nil {
		grace = 24 * time.Hour
	}
	for _, item := range []struct {
		kind    string
		cadence string
		marker  *s3store.DrillMarker
	}{
		{"offline", cfg.Drill.OfflineEvery, result.OfflineDrill},
		{"live", cfg.Drill.LiveEvery, result.LiveDrill},
	} {
		period, enabled, parseErr := config.ParseCadence(item.cadence)
		if parseErr != nil || !enabled {
			continue
		}
		if drillMarkerOverdue(item.marker, now, period+grace) {
			result.DrillOverdue = append(result.DrillOverdue, item.kind)
		}
	}
}

func drillMarkerOverdue(marker *s3store.DrillMarker, now time.Time, sla time.Duration) bool {
	if marker == nil || marker.LastSuccess == nil {
		return true
	}
	last, err := time.Parse(time.RFC3339, marker.LastSuccess.Timestamp)
	return err != nil || now.After(last.Add(sla))
}

func nextScheduleTime(schedule config.Schedule, now time.Time) time.Time {
	now = now.UTC()
	switch schedule.Kind {
	case "hourly":
		return now.Truncate(time.Hour).Add(time.Hour)
	case "daily":
		next := time.Date(now.Year(), now.Month(), now.Day(), schedule.Hour, schedule.Minute, 0, 0, time.UTC)
		if !next.After(now) {
			next = next.Add(24 * time.Hour)
		}
		return next
	case "every":
		if schedule.EveryUnit == "d" {
			next := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Add(24 * time.Hour)
			return next
		}
		next := now.Truncate(time.Hour).Add(time.Hour)
		for next.Hour()%schedule.EveryN != 0 {
			next = next.Add(time.Hour)
		}
		return next
	default:
		return now
	}
}

func LoadStatusPrune(ctx context.Context, rt *Runtime, result *StatusResult) error {
	if rt.IsLiveTarget() {
		result.Warnings = append(result.Warnings, "prune state skipped for live-target runtime")
		return nil
	}
	pruneKeys := append([]ed25519.PublicKey{rt.PublicKey}, rt.TrustedPublicKeys...)
	prune, err := s3store.LoadPruneStateSignedWithHistorical(ctx, rt.Store, pruneKeys, rt.HistoricalKeys)
	if err != nil {
		return err
	}
	result.Prune = prune
	if prune != nil && prune.Status == "failed" {
		warning := "prune failed: " + prune.Error
		if prune.ExitCode != 0 {
			warning = fmt.Sprintf("%s (exit %d)", warning, prune.ExitCode)
		}
		result.Warnings = append(result.Warnings, warning)
	}
	keys := []ed25519.PublicKey{}
	if len(rt.PublicKey) > 0 {
		keys = append(keys, rt.PublicKey)
	}
	keys = append(keys, rt.TrustedPublicKeys...)
	intent, intentErr := s3store.LoadPruneIntentWithHistorical(ctx, rt.Store, keys, rt.HistoricalKeys)
	if intentErr != nil {
		result.Warnings = append(result.Warnings, "prune intent invalid: "+intentErr.Error())
	} else if intent != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("prune in progress: intent targets %d runs and %d snapshots", len(intent.TargetRuns), len(intent.TargetSnapshots)))
	}
	return nil
}

func loadStatusRun(ctx context.Context, rt *Runtime, result *StatusResult) error {
	entries, err := s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
	if err != nil {
		return err
	}
	latest := core.LatestValidCommittedRun(entries)
	if latest == nil {
		for _, entry := range entries {
			if !entry.Valid {
				result.Warnings = append(result.Warnings, fmt.Sprintf("run record %s is invalid: %s", entry.RunID, entry.Error))
				continue
			}
			if entry.Record.Status == s3store.RunStatusFailed {
				result.Warnings = append(result.Warnings, fmt.Sprintf("run record %s is failed: %s", entry.RunID, entry.Record.Error))
			}
		}
		return nil
	}
	for index := range entries {
		entry := entries[index]
		if entry.RunID == latest.RunID {
			break
		}
		if !entry.Valid {
			result.Warnings = append(result.Warnings, fmt.Sprintf("newer run record %s is invalid: %s", entry.RunID, entry.Error))
			continue
		}
		if entry.Record.Status == s3store.RunStatusFailed {
			result.Warnings = append(result.Warnings, fmt.Sprintf("newer run record %s is failed: %s", entry.RunID, entry.Record.Error))
		}
	}
	record := latest.Record
	result.LatestCommitted = &record
	result.LatestCommittedEligible = latest.Eligible()
	if !result.LatestCommittedEligible {
		result.Warnings = append(result.Warnings, ineligibleRunWarning(latest))
	}
	return nil
}

func loadStatusMarkers(ctx context.Context, rt *Runtime, result *StatusResult) {
	if marker, _, markerErr := s3store.LoadDrillMarkerWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys, "offline"); markerErr == nil {
		result.OfflineDrill = marker
	} else if markerErr != nil && !core.IsNotFound(markerErr) {
		result.Warnings = append(result.Warnings, "offline drill marker invalid: "+markerErr.Error())
	}
	if marker, _, markerErr := s3store.LoadDrillMarkerWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys, "live"); markerErr == nil {
		result.LiveDrill = marker
	} else if markerErr != nil && !core.IsNotFound(markerErr) {
		result.Warnings = append(result.Warnings, "live drill marker invalid: "+markerErr.Error())
	}
}

func loadStatusLease(ctx context.Context, rt *Runtime, result *StatusResult) error {
	LeaseStore := rt.LeaseStore()
	if LeaseStore == nil {
		LeaseStore = rt.Store
	}
	lease, _, err := s3store.LoadLease(ctx, LeaseStore)
	if err != nil {
		return err
	}
	if lease == nil {
		return nil
	}
	result.Lease = lease
	now, nowErr := LeaseStore.Now(ctx)
	if nowErr != nil {
		return fmt.Errorf("status lease server time: %w", nowErr)
	}
	if expires, parseErr := time.Parse(time.RFC3339Nano, lease.ExpiresAt); parseErr == nil && !expires.After(now) {
		result.LeaseExpired = true
	}
	return nil
}

func loadStatusState(ctx context.Context, rt *Runtime, result *StatusResult) error {
	StateStore := rt.StateStore()
	state, err := rt.LoadQuiesceState(ctx, StateStore)
	if err != nil {
		return err
	}
	result.QuiesceState = state
	pendingStore := StateStore
	liveStore, liveErr := rt.LiveStateStore(ctx)
	if liveErr != nil {
		result.Warnings = append(result.Warnings, "live control store unavailable: "+liveErr.Error())
	} else if liveStore != nil {
		pendingStore = liveStore
		if liveStore != StateStore {
			liveState, liveStateErr := rt.LoadQuiesceState(ctx, liveStore)
			if liveStateErr != nil {
				return liveStateErr
			}
			result.LiveQuiesceState = liveState
		}
	}
	pending, err := s3store.LoadPendingDrillResult(ctx, pendingStore)
	if err != nil {
		return err
	}
	result.PendingDrill = pending
	return nil
}

func ineligibleRunWarning(entry *s3store.RecordEntry) string {
	reasons := []string{}
	if entry.Record.TombstonedAt != "" {
		reasons = append(reasons, "tombstoned")
	}
	if !entry.Record.Verification.OK {
		reasons = append(reasons, "verification failed")
	}
	if !entry.Record.ResticCheck.Performed {
		reasons = append(reasons, "restic check not performed")
	} else if !entry.Record.ResticCheck.OK {
		reasons = append(reasons, "restic check failed")
	}
	if len(entry.Record.Components) == 0 || len(entry.Record.ExpectedComponents) == 0 ||
		len(entry.Record.Components) != len(entry.Record.ExpectedComponents) {
		reasons = append(reasons, "components incomplete")
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "record not eligible")
	}
	return fmt.Sprintf("latest committed run %s is not eligible for restore: %s", entry.RunID, strings.Join(reasons, ", "))
}

// FindConfigEnvName returns the env name from a config path and flag/env fallback.
func FindConfigEnvName(configPath, envFlag string) (string, error) {
	if envFlag != "" {
		return envFlag, nil
	}
	if env := strings.TrimSpace(os.Getenv("FUDGE_ENV")); env != "" {
		return env, nil
	}
	return "", fmt.Errorf("%w: environment is required (--env or FUDGE_ENV)", config.ErrUsage)
}
