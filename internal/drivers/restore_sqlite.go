package drivers

import (
	"context"
	"fmt"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

func checkSQLiteComponent(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, outcome *PreflightOutcome, result *s3store.CheckResult) error {
	target := firstNonEmpty(outcome.Path, outcome.Database, driver.Path)
	if target == "" {
		return fmt.Errorf("component %q sqlite target path is unknown", componentName)
	}
	mount, err := resolveSQLiteMount(ctx, runtime, driver, outcome.ContainerID)
	if err != nil {
		return err
	}
	helper, err := startSQLiteHelper(ctx, runtime, driver, mount, "check")
	if err != nil {
		return err
	}
	defer helper.remove(ctx)
	return checkSQLiteOnHelper(ctx, helper.docker, componentName, driver, outcome, helper.containerID, result)
}

func checkSQLiteOnHelper(ctx context.Context, docker *dockerx.Client, componentName string, driver config.DriverConfig, outcome *PreflightOutcome, helperID string, result *s3store.CheckResult) error {
	target := firstNonEmpty(outcome.Path, outcome.Database, driver.Path)
	if target == "" {
		return fmt.Errorf("component %q sqlite target path is unknown", componentName)
	}
	if err := VerifySQLiteDatabaseRestored(ctx, docker, helperID, target, outcome.Manifest); err != nil {
		return err
	}
	result.OK = true
	result.Detail = fmt.Sprintf("sqlite query, integrity, and manifest table checks passed on %s (manifest row/object checks passed on staged copy)", target)
	return nil
}
