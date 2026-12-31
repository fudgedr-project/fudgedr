package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func parseBackupRunOptions(args []string) (backup.BackupOptions, error) {
	set := flagSetFor("backup run")
	if err := parseUsageFlags(args, set); err != nil {
		return backup.BackupOptions{}, err
	}
	return backup.BackupOptions{DryRun: set.bool("dry-run")}, nil
}

func runBackupRun(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	options, err := parseBackupRunOptions(args)
	if err != nil {
		return 2, nil, err
	}
	rt, err := loadRuntime(ctx, globals)
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	emitProgress("backup run", globals, progressMessage(options.DryRun, "starting backup run"))
	stopProgress := startProgressHeartbeat(ctx, "backup run", globals)
	defer stopProgress()
	result, logs, runErr := operator.RunBackupRunOperator(ctx, rt, options)
	stopProgress()
	if logs != "" {
		fmt.Fprint(os.Stderr, sign.RedactDefault(logs))
	}
	if runErr != nil {
		var exitErr *operator.ExitCodeError
		if errors.As(runErr, &exitErr) && exitErr.Code > 0 {
			return exitErr.Code, result, runErr
		}
		return 1, result, runErr
	}
	return 0, result, nil
}

func runBackupList(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	set := flagSetFor("backup list")
	if err := parseUsageFlags(args, set); err != nil {
		return 2, nil, err
	}
	limit := 0
	limitSet := false
	if value := set.value("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 0 {
			return 2, nil, fmt.Errorf("%w: --limit must be a non-negative integer", config.ErrUsage)
		}
		limit = parsed
		limitSet = true
	}
	statusFilter := strings.TrimSpace(set.value("status"))
	if statusFilter != "" && statusFilter != s3store.RunStatusCommitted && statusFilter != s3store.RunStatusFailed {
		return 2, nil, fmt.Errorf("%w: --status must be committed or failed", config.ErrUsage)
	}
	var since time.Time
	if value := strings.TrimSpace(set.value("since")); value != "" {
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			since = parsed
		} else if duration, durationErr := config.ParseDuration(value); durationErr == nil {
			since = time.Now().UTC().Add(-duration)
		} else {
			return 2, nil, fmt.Errorf("%w: --since must be RFC3339 time or duration", config.ErrUsage)
		}
	}
	if limitSet && limit == 0 {
		return 0, &backupListResult{Runs: []operator.BackupListEntry{}}, nil
	}
	rt, err := loadRuntimeReadOnly(ctx, globals)
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	runs, err := operator.ListBackupRunsOperator(ctx, rt)
	if err != nil {
		return 1, nil, err
	}
	return 0, &backupListResult{Runs: filterBackupListRunsWithLimit(runs, limit, limitSet, statusFilter, since)}, nil
}

func filterBackupListRuns(runs []operator.BackupListEntry, limit int, status string, since time.Time) []operator.BackupListEntry {
	return filterBackupListRunsWithLimit(runs, limit, limit > 0, status, since)
}

func filterBackupListRunsWithLimit(runs []operator.BackupListEntry, limit int, limitSet bool, status string, since time.Time) []operator.BackupListEntry {
	filtered := make([]operator.BackupListEntry, 0, len(runs))
	for _, run := range runs {
		if status != "" && run.Status != status {
			continue
		}
		if !since.IsZero() {
			if run.StartedAt == "" {
				continue
			}
			started, parseErr := time.Parse(time.RFC3339, run.StartedAt)
			if parseErr != nil || started.Before(since) {
				continue
			}
		}
		if limitSet && len(filtered) >= limit {
			break
		}
		filtered = append(filtered, run)
	}
	return filtered
}

func parsePruneInvocation(args []string) (backup.PruneOptions, bool, error) {
	set := flagSetFor("prune")
	if err := parseUsageFlags(args, set); err != nil {
		return backup.PruneOptions{}, false, err
	}
	return backup.PruneOptions{DryRun: set.bool("dry-run")}, set.bool("yes"), nil
}

func parsePruneOptions(args []string) (backup.PruneOptions, error) {
	options, _, err := parsePruneInvocation(args)
	return options, err
}

func runPrune(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	options, yes, err := parsePruneInvocation(args)
	if err != nil {
		return 2, nil, err
	}
	if err := requireMutationConfirmation("prune", options.DryRun, yes); err != nil {
		return 2, nil, err
	}
	rt, err := loadRuntimeForMode(ctx, globals, options.DryRun)
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	if err := confirmMutation("prune", globals, options.DryRun, yes, rt, ""); err != nil {
		return 1, nil, err
	}
	emitProgress("prune", globals, progressMessage(options.DryRun, "starting prune"))
	stopProgress := startProgressHeartbeat(ctx, "prune", globals)
	defer stopProgress()
	result, err := operator.RunPruneOperator(ctx, rt, options)
	stopProgress()
	if err != nil {
		return 1, result, err
	}
	return 0, result, nil
}
