package core

import (
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

const (
	PeerPreflightTimeout   = 5 * time.Minute
	CleanupTimeout         = 5 * time.Minute
	CleanupUnitTimeout     = 6 * time.Minute
	SSHDeadlineMargin      = 2 * time.Minute
	FailureWriteTimeout    = 30 * time.Second
	ResticVersionTimeout   = 10 * time.Second
	FinalizationReserve    = config.DefaultFinalizationReserve
	MinFinalizationTimeout = 5 * time.Second
)

func (r *Runtime) BackupDeadline() time.Duration {
	if r == nil {
		return config.DefaultBackupDeadline
	}
	return r.Config.BackupDeadline()
}

func (r *Runtime) BackupUnitDeadline() time.Duration {
	if r == nil {
		return config.DefaultBackupUnitDeadline
	}
	return r.Config.BackupUnitDeadline()
}

func (r *Runtime) PruneDeadline() time.Duration {
	if r == nil {
		return config.DefaultPruneDeadline
	}
	return r.Config.PruneDeadline()
}

func (r *Runtime) RestoreDeadline() time.Duration {
	if r == nil {
		return config.DefaultRestoreDeadline
	}
	return r.Config.RestoreDeadline()
}

func (r *Runtime) OfflineDrillDeadline() time.Duration {
	if r == nil {
		return config.DefaultOfflineDrillDeadline
	}
	return r.Config.OfflineDrillDeadline()
}

func (r *Runtime) LiveDrillDeadline() time.Duration {
	if r == nil {
		return config.DefaultLiveDrillDeadline
	}
	return r.Config.LiveDrillDeadline()
}

func (r *Runtime) AdhocBackupUnitDeadline() time.Duration {
	if r == nil {
		return config.DefaultBackupUnitDeadline
	}
	return r.Config.BackupUnitDeadline()
}

func (r *Runtime) AdhocBackupWaitDeadline() time.Duration {
	if r == nil {
		return config.DefaultAdhocWaitDeadline
	}
	return r.Config.AdhocBackupWaitDeadline()
}

// CleanupTimeoutFor returns the bounded in-process cleanup work timeout for
// operation. Recover cleanup stops services, so it covers the configured stop
// grace plus the stop convergence budget instead of the fixed pre-mutation cap.
func CleanupTimeoutFor(rt *Runtime, operation string) time.Duration {
	if operation != s3store.OperationRecover {
		return CleanupTimeout
	}
	stopGrace := time.Duration(0)
	if rt != nil && rt.Config != nil {
		stopGrace = rt.Config.StopGraceDuration()
	}
	return stopGrace + config.QuiesceStopBudget
}

func cleanupTimeoutForRequest(req CleanupRequest) time.Duration {
	if req.Operation != s3store.OperationRecover {
		return CleanupTimeout
	}
	stopGrace := time.Duration(0)
	if strings.TrimSpace(req.StopGrace) != "" {
		if duration, err := config.ParseDuration(req.StopGrace); err == nil {
			stopGrace = duration
		}
	}
	return stopGrace + config.QuiesceStopBudget
}

func cleanupUnitTimeoutFor(req CleanupRequest) time.Duration {
	timeout := CleanupUnitTimeout
	if req.Operation != s3store.OperationRecover {
		return timeout
	}
	derived := cleanupTimeoutForRequest(req) + time.Minute
	if derived > timeout {
		return derived
	}
	return timeout
}

func cleanupWaitTimeoutFor(req CleanupRequest) time.Duration {
	wait := CleanupWaitTimeoutDuration()
	if req.Operation != s3store.OperationRecover {
		return wait
	}
	derived := cleanupUnitTimeoutFor(req) + 30*time.Second
	if derived > wait {
		return derived
	}
	return wait
}
