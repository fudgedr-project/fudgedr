package config

import (
	"fmt"
	"strings"
	"time"
)

const (
	DefaultBackupDeadline       = 30 * time.Minute
	DefaultPruneDeadline        = 30 * time.Minute
	DefaultRestoreDeadline      = 45 * time.Minute
	DefaultOfflineDrillDeadline = 30 * time.Minute
	DefaultLiveDrillDeadline    = 45 * time.Minute
	DefaultFinalizationReserve  = 5 * time.Minute
	DefaultAdhocWaitMargin      = 5 * time.Minute
	DefaultBackupUnitDeadline   = DefaultBackupDeadline + DefaultPruneDeadline + DefaultFinalizationReserve
	DefaultAdhocWaitDeadline    = DefaultBackupUnitDeadline + DefaultAdhocWaitMargin

	MinDeadline = time.Minute
	MaxDeadline = 24 * time.Hour
	// MinBackupDeadline is the minimum expressible [deadlines].backup value
	// after the SAF-007/SAF-008 quiesce budget floor (CFG-025).
	MinBackupDeadline = 16*time.Minute + 2*time.Second

	// QuiesceStopBudget is the bounded quiesce stop convergence timeout (SAF-007).
	QuiesceStopBudget = 10 * time.Minute
	// QuiesceStartAttemptBudget is the per-attempt timeout for normal quiesce start retries (SAF-008).
	QuiesceStartAttemptBudget = 2 * time.Minute
	QuiesceStartAttempts      = 3
	QuiesceStartRetryBudget   = QuiesceStartAttemptBudget * QuiesceStartAttempts
	// QuiesceStartBackoffBudget is the 500ms then 1s backoff between normal quiesce start attempts.
	QuiesceStartBackoffBudget = 1500 * time.Millisecond
	// BackupQuiesceBudget is the combined quiesce stop, quiesce start retry, and backoff budget
	// that the backup phase deadline must exceed (CFG-025).
	BackupQuiesceBudget = QuiesceStopBudget + QuiesceStartRetryBudget + QuiesceStartBackoffBudget
)

// DeadlinesConfig holds operator-configurable operation deadlines.
type DeadlinesConfig struct {
	Backup       string `toml:"backup"`
	Prune        string `toml:"prune"`
	Restore      string `toml:"restore"`
	OfflineDrill string `toml:"offline_drill"`
	LiveDrill    string `toml:"live_drill"`
}

type deadlineField struct {
	key          string
	value        *string
	defaultValue string
}

func (c *Config) deadlineFields() []deadlineField {
	return []deadlineField{
		{"backup", &c.Deadlines.Backup, "30m"},
		{"prune", &c.Deadlines.Prune, "30m"},
		{"restore", &c.Deadlines.Restore, "45m"},
		{"offline_drill", &c.Deadlines.OfflineDrill, "30m"},
		{"live_drill", &c.Deadlines.LiveDrill, "45m"},
	}
}

func (c *Config) validateDeadlines() error {
	for _, field := range c.deadlineFields() {
		if strings.TrimSpace(*field.value) == "" {
			*field.value = field.defaultValue
		}
	}
	durations := map[string]time.Duration{}
	for _, field := range c.deadlineFields() {
		deadline, err := ParseDuration(*field.value)
		if err != nil {
			return fmt.Errorf("[deadlines].%s: %w", field.key, err)
		}
		if deadline < MinDeadline {
			return fmt.Errorf("[deadlines].%s must be at least %s", field.key, MinDeadline)
		}
		if deadline > MaxDeadline {
			return fmt.Errorf("[deadlines].%s must be at most %s", field.key, MaxDeadline)
		}
		durations[field.key] = deadline
	}
	floor := c.backupDeadlineFloor()
	if durations["backup"] < floor {
		stopBudget := QuiesceStopBudget
		if stopGrace := c.StopGraceDuration(); stopGrace > stopBudget {
			stopBudget = stopGrace
		}
		return fmt.Errorf("[deadlines].backup must exceed quiesce stop (%s) plus quiesce start retry (%s) and backoff (%s) budgets; minimum accepted value is %s", stopBudget, QuiesceStartRetryBudget, QuiesceStartBackoffBudget, floor)
	}
	combined := durations["backup"] + durations["prune"]
	maxCombined := MaxDeadline - DefaultFinalizationReserve - DefaultAdhocWaitMargin
	if combined > maxCombined {
		return fmt.Errorf("[deadlines].backup + [deadlines].prune must be at most %s (23h50m) so the derived backup unit deadline and adhoc backup wait deadline stay within %s", maxCombined, MaxDeadline)
	}
	unit := c.BackupUnitDeadline()
	if unit > MaxDeadline {
		return fmt.Errorf("[deadlines] derived backup unit deadline %s must be at most %s", unit, MaxDeadline)
	}
	adhocWait := c.AdhocBackupWaitDeadline()
	if adhocWait > MaxDeadline {
		return fmt.Errorf("[deadlines] derived adhoc backup wait deadline %s must be at most %s", adhocWait, MaxDeadline)
	}
	return nil
}

func (c *Config) backupDeadlineFloor() time.Duration {
	if c == nil || len(c.Quiesce.Services) == 0 {
		return MinDeadline
	}
	stopBudget := QuiesceStopBudget
	if stopGrace := c.StopGraceDuration(); stopGrace > stopBudget {
		stopBudget = stopGrace
	}
	floor := stopBudget + QuiesceStartRetryBudget + QuiesceStartBackoffBudget
	if remainder := floor % time.Second; remainder != 0 {
		floor += time.Second - remainder
	}
	return floor
}

func (c *Config) parsedDeadline(value string, fallback time.Duration) time.Duration {
	if c == nil || strings.TrimSpace(value) == "" {
		return fallback
	}
	deadline, err := ParseDuration(value)
	if err != nil {
		return fallback
	}
	return deadline
}

// BackupDeadline returns the configured backup phase deadline or its default.
func (c *Config) BackupDeadline() time.Duration {
	if c == nil {
		return DefaultBackupDeadline
	}
	return c.parsedDeadline(c.Deadlines.Backup, DefaultBackupDeadline)
}

// PruneDeadline returns the configured prune deadline or its default.
func (c *Config) PruneDeadline() time.Duration {
	if c == nil {
		return DefaultPruneDeadline
	}
	return c.parsedDeadline(c.Deadlines.Prune, DefaultPruneDeadline)
}

// RestoreDeadline returns the configured restore/recover deadline or its default.
func (c *Config) RestoreDeadline() time.Duration {
	if c == nil {
		return DefaultRestoreDeadline
	}
	return c.parsedDeadline(c.Deadlines.Restore, DefaultRestoreDeadline)
}

// OfflineDrillDeadline returns the configured offline drill deadline or its default.
func (c *Config) OfflineDrillDeadline() time.Duration {
	if c == nil {
		return DefaultOfflineDrillDeadline
	}
	return c.parsedDeadline(c.Deadlines.OfflineDrill, DefaultOfflineDrillDeadline)
}

// LiveDrillDeadline returns the configured live drill deadline or its default.
func (c *Config) LiveDrillDeadline() time.Duration {
	if c == nil {
		return DefaultLiveDrillDeadline
	}
	return c.parsedDeadline(c.Deadlines.LiveDrill, DefaultLiveDrillDeadline)
}

// BackupUnitDeadline returns the scheduled/adhoc backup unit deadline derived
// from the backup and prune budgets plus the finalization reserve.
func (c *Config) BackupUnitDeadline() time.Duration {
	return c.BackupDeadline() + c.PruneDeadline() + DefaultFinalizationReserve
}

// AdhocBackupWaitDeadline returns the operator adhoc backup wait deadline,
// which exceeds the systemd unit timeout.
func (c *Config) AdhocBackupWaitDeadline() time.Duration {
	return c.BackupUnitDeadline() + DefaultAdhocWaitMargin
}
