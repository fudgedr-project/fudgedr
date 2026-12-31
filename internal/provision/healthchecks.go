package provision

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/healthchecks"
)

// CheckSpec describes one provisioned Healthchecks check.
type CheckSpec struct {
	Kind   string
	Slug   string
	Name   string
	Period time.Duration
	Grace  time.Duration
}

// DeriveChecks computes the three check specs from config.
func DeriveChecks(cfg *config.Config, env string) ([]CheckSpec, error) {
	schedule, err := config.ParseSchedule(cfg.Project.Schedule)
	if err != nil {
		return nil, err
	}
	backupPeriod := schedule.Period()
	backupGrace := time.Hour
	if cfg.Healthchecks.Period != "" {
		backupPeriod, err = config.ParseDuration(cfg.Healthchecks.Period)
		if err != nil {
			return nil, err
		}
	}
	if cfg.Healthchecks.Grace != "" {
		backupGrace, err = config.ParseDuration(cfg.Healthchecks.Grace)
		if err != nil {
			return nil, err
		}
	}
	drillGrace, err := config.ParseDuration(cfg.Drill.Grace)
	if err != nil {
		drillGrace = 24 * time.Hour
	}
	offlinePeriod, offlineEnabled, err := config.ParseCadence(cfg.Drill.OfflineEvery)
	if err != nil {
		return nil, err
	}
	livePeriod, liveEnabled, err := config.ParseCadence(cfg.Drill.LiveEvery)
	if err != nil {
		return nil, err
	}
	if !offlineEnabled {
		offlinePeriod = 365 * 24 * time.Hour
	}
	if !liveEnabled {
		livePeriod = 365 * 24 * time.Hour
	}
	specs := []CheckSpec{
		{Kind: "backup", Slug: "backup", Name: cfg.Project.Name + "-" + env + "-backup", Period: backupPeriod, Grace: backupGrace},
		{Kind: "offline-drill", Slug: "offline-drill", Name: cfg.Project.Name + "-" + env + "-offline-drill", Period: offlinePeriod, Grace: drillGrace},
		{Kind: "live-drill", Slug: "live-drill", Name: cfg.Project.Name + "-" + env + "-live-drill", Period: livePeriod, Grace: drillGrace},
	}
	for index := range specs {
		specs[index].Name = configCheckSlug(cfg.Project.Name, env, specs[index].Slug)
		specs[index].Slug = specs[index].Name
	}
	return specs, nil
}

func sanitizeCheckSlug(raw string) string {
	raw = strings.ToLower(raw)
	var builder strings.Builder
	lastDash := false
	for _, ch := range raw {
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			builder.WriteRune(ch)
			lastDash = false
		} else if !lastDash {
			builder.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(builder.String(), "-")
}

func configCheckSlug(project, env, kind string) string {
	return sanitizeCheckSlug(config.EnvKey(project, env) + "-" + kind)
}

// HealthcheckTag returns the ownership tag applied to provisioned checks.
func HealthcheckTag(project, env string) string {
	return sanitizeCheckSlug("fudgedr-" + config.EnvKey(project, env))
}

// EnsureChecksWithClient provisions or updates all checks for an env.
func EnsureChecksWithClient(ctx context.Context, client *healthchecks.Client, cfg *config.Config, env string) ([]string, error) {
	if client == nil {
		return nil, fmt.Errorf("healthchecks client is required")
	}
	specs, err := DeriveChecks(cfg, env)
	if err != nil {
		return nil, err
	}
	tag := HealthcheckTag(cfg.Project.Name, env)
	warnings := []string{}
	for _, spec := range specs {
		if _, err := client.EnsureCheck(ctx, spec.Slug, spec.Slug, spec.Period, spec.Grace, tag); err != nil {
			return warnings, fmt.Errorf("ensure healthchecks check %s: %w", spec.Slug, err)
		}
	}
	return warnings, nil
}

// CleanupChecksWithClient deletes the three checks for a removed project/env.
func CleanupChecksWithClient(ctx context.Context, client *healthchecks.Client, project, env string) error {
	if client == nil {
		return fmt.Errorf("healthchecks client is required")
	}
	tag := HealthcheckTag(project, env)
	for _, kind := range []string{"backup", "offline-drill", "live-drill"} {
		slug := configCheckSlug(project, env, kind)
		check, err := client.FindCheck(ctx, slug)
		if err != nil {
			return err
		}
		if check == nil {
			continue
		}
		if check.Tags != tag {
			return fmt.Errorf("refusing to delete healthchecks check %s owned by tag %q (want %q)", slug, check.Tags, tag)
		}
		if err := client.DeleteCheck(ctx, check.UUID); err != nil {
			return err
		}
	}
	return nil
}
