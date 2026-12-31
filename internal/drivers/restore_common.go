package drivers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// resource. Callers must not delete such resources during failure cleanup.
var ErrScratchCollision = errors.New("scratch resource collision")

func databaseObjectName(prefix, componentName, operationID string) string {
	suffix := safeIdentifier(operationID)
	component := safeIdentifier(componentName)
	limit := 63
	available := limit - len(prefix) - 1 - len(suffix)
	if available < 1 {
		keep := limit - len(prefix) - 1
		if len(suffix) > keep {
			suffix = suffix[len(suffix)-keep:]
		}
		return prefix + suffix
	}
	if len(component) > available {
		if available >= 8 {
			hash := sha256.Sum256([]byte(componentName))
			component = component[:available-7] + "_" + hex.EncodeToString(hash[:3])
		} else {
			component = component[:available]
		}
	}
	return prefix + component + "_" + suffix
}

func databaseResourceContainerID(driverType string, outcome *PreflightOutcome) string {
	if outcome == nil {
		return ""
	}
	return outcome.ContainerID
}

// SafetyResource returns the deterministic safety location for an operation.
func SafetyResource(componentName, driverType string, outcome *PreflightOutcome, operationID string) string {
	op := safeIdentifier(operationID)
	switch driverType {
	case "postgres", "mysql", "sqlite":
		if driverType == "sqlite" && outcome != nil && outcome.TargetAbsent {
			return ""
		}
		host := ""
		if outcome != nil {
			host = outcome.Host
		}
		container := databaseResourceContainerID(driverType, outcome)
		return "db:" + driverType + ":" + host + ":" + container + ":" + databaseObjectName("fudge_safety_", componentName, operationID)
	case "volume":
		if outcome != nil {
			return outcome.Mountpoint + ".fudge-safety-" + op
		}
	case "path":
		if outcome != nil {
			return outcome.Path + ".fudge-safety-" + op
		}
	}
	return ""
}

// ScratchResource returns the deterministic pre-mutation scratch location for an operation.
func ScratchResource(componentName, driverType string, outcome *PreflightOutcome, operationID string) string {
	host := ""
	if outcome != nil {
		host = outcome.Host
	}
	switch driverType {
	case "postgres", "mysql", "sqlite":
		container := databaseResourceContainerID(driverType, outcome)
		return "db:" + driverType + ":" + host + ":" + container + ":" + databaseObjectName("fudge_tmp_", componentName, operationID)
	case "volume":
		if outcome != nil {
			staging, _ := restorePaths(outcome.Mountpoint, operationID, componentName)
			return "path:" + host + ":" + staging
		}
	case "path":
		if outcome != nil {
			staging, _ := restorePaths(outcome.Path, operationID, componentName)
			return "path:" + host + ":" + staging
		}
	}
	return ""
}

func freshCleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
}

// RestoreComponent stages and swaps one component into its live target.
func RestoreComponent(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, opts RestoreOptions) (RestoreOutcome, error) {
	result := RestoreOutcome{Component: componentName}
	if opts.OperationID == "" {
		opts.OperationID = randomSuffix()
	}
	switch driver.Type {
	case "postgres":
		return restorePostgres(ctx, runtime, componentName, driver, source, outcome, opts, result)
	case "mysql":
		return restoreMySQL(ctx, runtime, componentName, driver, source, outcome, opts, result)
	case "sqlite":
		return restoreSQLite(ctx, runtime, componentName, driver, source, outcome, opts, result)
	case "volume":
		return restoreVolume(ctx, runtime, componentName, driver, source, outcome, opts, result)
	case "path":
		return restorePath(ctx, runtime, componentName, driver, source, outcome, opts, result)
	default:
		return result, fmt.Errorf("unsupported driver type %q", driver.Type)
	}
}

func beginMutation(opts RestoreOptions, result *RestoreOutcome) error {
	if opts.BeforeMutation != nil {
		if err := opts.BeforeMutation(); err != nil {
			return err
		}
	}
	result.Mutated = true
	return nil
}

func recordSafety(opts RestoreOptions, result *RestoreOutcome, location string) error {
	if location != "" {
		result.SafetyCopy = location
		if opts.RecordSafety != nil {
			if err := opts.RecordSafety(location); err != nil {
				return err
			}
		}
	}
	return nil
}

func recordSafetyWriteAhead(opts RestoreOptions, location string) error {
	if location == "" || opts.RecordSafety == nil {
		return nil
	}
	return opts.RecordSafety(location)
}

func appendUniqueString(values []string, value string) []string {
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func RunComponentCheck(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, outcome *PreflightOutcome) (s3store.CheckResult, error) {
	result := s3store.CheckResult{Component: componentName, Driver: driver.Type}
	switch driver.Type {
	case "postgres":
		inspect, err := runtime.Docker.InspectContainer(ctx, outcome.ContainerID)
		if err != nil {
			return result, err
		}
		user := inspect.EnvValue("POSTGRES_USER")
		if user == "" {
			user = "postgres"
		}
		database := outcome.Database
		if database == "" {
			return result, fmt.Errorf("component %q target database is unknown", componentName)
		}
		if err := VerifyPostgresDatabase(ctx, runtime.Docker, outcome.ContainerID, user, database, outcome.Manifest); err != nil {
			return result, err
		}
		result.OK = true
		result.Detail = fmt.Sprintf("postgres query, table, row-count, and object checks passed on %s", database)
	case "mysql":
		database := outcome.Database
		if database == "" {
			return result, fmt.Errorf("component %q target database is unknown", componentName)
		}
		if err := VerifyMySQLDatabase(ctx, runtime.Docker, outcome.ContainerID, database, outcome.Manifest); err != nil {
			return result, err
		}
		result.OK = true
		result.Detail = fmt.Sprintf("mysql query, table, row-count, and object checks passed on %s", database)
	case "sqlite":
		if err := checkSQLiteComponent(ctx, runtime, componentName, driver, outcome, &result); err != nil {
			return result, err
		}
	case "volume":
		if err := VerifyTreeManifest(outcome.Mountpoint, outcome.Manifest); err != nil {
			return result, err
		}
		result.OK = true
		result.Detail = fmt.Sprintf("volume %s tree manifest check passed", outcome.VolumeName)
	case "path":
		if err := VerifyTreeManifest(outcome.Path, outcome.Manifest); err != nil {
			return result, err
		}
		result.OK = true
		result.Detail = fmt.Sprintf("path %s tree manifest check passed", driver.Path)
	default:
		return result, fmt.Errorf("unsupported driver type %q", driver.Type)
	}
	return result, nil
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
