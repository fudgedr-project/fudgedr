package drivers

import (
	"context"
	"fmt"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

func mysqlDatabaseExists(ctx context.Context, runtime Runtime, containerID, database string) (bool, error) {
	output, err := mysqlQuery(ctx, runtime.Docker, containerID,
		fmt.Sprintf("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s", mysqlLiteral(database)))
	if err != nil {
		return false, err
	}
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return false, fmt.Errorf("empty mysql database existence result for %q", database)
	}
	return trimmed != "0", nil
}

func requireMySQLDatabaseAbsent(ctx context.Context, runtime Runtime, containerID, database string) error {
	exists, err := mysqlDatabaseExists(ctx, runtime, containerID, database)
	if err != nil {
		return fmt.Errorf("check mysql database %s availability: %w", database, err)
	}
	if exists {
		return fmt.Errorf("%w: mysql database %q already exists; inspect and remove or rename it before retrying", ErrScratchCollision, database)
	}
	return nil
}

func mysqlSafetyRetainedFresh(ctx context.Context, runtime Runtime, containerID, database string) bool {
	cleanupCtx, cancel := freshCleanupContext(ctx)
	defer cancel()
	output, err := mysqlQuery(cleanupCtx, runtime.Docker, containerID,
		fmt.Sprintf("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s", mysqlLiteral(database)))
	if err != nil {
		return true
	}
	return strings.TrimSpace(output) != "0" && strings.TrimSpace(output) != ""
}

func restoreMySQL(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, opts RestoreOptions, result RestoreOutcome) (RestoreOutcome, error) {
	if err := s3store.ValidateVerificationManifest("mysql", source.Manifest); err != nil {
		return result, fmt.Errorf("component %q snapshot manifest invalid: %w", componentName, err)
	}
	if err := revalidateComponentContainer(ctx, runtime, componentName, driver, outcome); err != nil {
		return result, err
	}
	stage, err := prepareMySQLRestore(ctx, runtime, componentName, driver, source, outcome, opts, &result)
	if err != nil {
		return result, err
	}
	result.SafetyRetained = true
	if err := revalidateComponentContainer(ctx, runtime, componentName, driver, outcome); err != nil {
		return result, err
	}
	if err := swapMySQLDatabase(ctx, runtime, outcome.ContainerID, stage.database, stage.tempDB, stage.safetyDB, stage.targetTables, stage.tempTables, stage.targetObjects, stage.tempObjects, stage.charset, stage.collation); err != nil {
		result.SafetyRetained = true
		return result, fmt.Errorf("%w (safety database %s and temp database %s retained)", err, stage.safetyDB, stage.tempDB)
	}
	if err := stage.cleanupTemp(); err != nil {
		result.SafetyRetained = mysqlSafetyRetainedFresh(ctx, runtime, outcome.ContainerID, stage.safetyDB)
		return result, fmt.Errorf("drop mysql staging database %s: %w (safety database %s retained)", stage.tempDB, err, stage.safetyDB)
	}
	if err := verifyMySQLRestoredViews(ctx, runtime.Docker, outcome.ContainerID, stage.database); err != nil {
		result.SafetyRetained = mysqlSafetyRetainedFresh(ctx, runtime, outcome.ContainerID, stage.safetyDB)
		return result, fmt.Errorf("verify restored mysql views: %w (safety database %s retained)", err, stage.safetyDB)
	}
	if err := verifyMySQLSafetyCopy(ctx, runtime, outcome.ContainerID, stage.safetyDB, len(stage.targetTables)); err != nil {
		result.SafetyRetained = mysqlSafetyRetainedFresh(ctx, runtime, outcome.ContainerID, stage.safetyDB)
		return result, fmt.Errorf("verify mysql safety database %s: %w (safety database %s retained)", stage.safetyDB, err, stage.safetyDB)
	}
	check, err := RunComponentCheck(ctx, runtime, componentName, driver, outcome)
	if err != nil {
		result.SafetyRetained = true
		return result, fmt.Errorf("%w (safety database %s retained)", err, stage.safetyDB)
	}
	result.Checks = append(result.Checks, check)
	if opts.RetainSafety {
		result.SafetyRetained = true
		result.Detail = fmt.Sprintf("restored mysql database %s (safety database %s retained until all components verify)", stage.database, stage.safetyDB)
		return result, nil
	}
	if _, err := mysqlQuery(ctx, runtime.Docker, outcome.ContainerID, fmt.Sprintf("DROP DATABASE IF EXISTS %s", mysqlIdentifier(stage.safetyDB))); err != nil {
		result.SafetyRetained = mysqlSafetyRetainedFresh(ctx, runtime, outcome.ContainerID, stage.safetyDB)
		return result, fmt.Errorf("drop safety database %s: %w", stage.safetyDB, err)
	}
	result.SafetyRetained = false
	result.Detail = fmt.Sprintf("restored mysql database %s (safety database %s removed after checks)", stage.database, stage.safetyDB)
	return result, nil
}

type mysqlRestoreStage struct {
	database, tempDB, safetyDB string
	charset, collation         string
	targetTables, tempTables   []string
	targetObjects, tempObjects []mysqlObjectDefinition
	cleanupTemp                func() error
}

func mysqlRestoreDatabase(source s3store.ComponentRecord) (string, error) {
	if source.Database == "" {
		return "", fmt.Errorf("mysql target database is unknown")
	}
	if err := validateMySQLTargetDatabase(source.Database); err != nil {
		return "", err
	}
	return source.Database, nil
}

func prepareMySQLRestore(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, opts RestoreOptions, result *RestoreOutcome) (stage *mysqlRestoreStage, retErr error) {
	registerContainerSecretsForID(ctx, runtime.Docker, outcome.ContainerID)
	database, err := mysqlRestoreDatabase(source)
	if err != nil {
		return nil, err
	}
	if err := verifyMySQLRestoreVersion(ctx, runtime, source, outcome, opts.AllowMajorVersionUpgrade); err != nil {
		return nil, err
	}
	tempDB := databaseObjectName("fudge_tmp_", componentName, opts.OperationID)
	safetyDB := databaseObjectName("fudge_safety_", componentName, opts.OperationID)
	charset, collation, err := resolveMySQLRestoreCharset(source, outcome)
	if err != nil {
		return nil, err
	}
	if err := requireMySQLDatabasesAbsent(ctx, runtime, outcome.ContainerID, tempDB, safetyDB); err != nil {
		return nil, err
	}
	if err := createMySQLTempDatabase(ctx, runtime, outcome.ContainerID, tempDB, charset, collation); err != nil {
		return nil, err
	}
	cleanupTemp := func() error { return dropMySQLDatabaseFreshChecked(ctx, runtime, outcome.ContainerID, tempDB) }
	created := &mysqlCreatedDatabases{
		runtime: runtime, containerID: outcome.ContainerID, tempDB: tempDB, safetyDB: safetyDB, tempCreated: true,
	}
	prepared := false
	defer func() {
		if !prepared {
			created.cleanup(ctx, result)
		}
	}()
	restoreSource := source
	restoreSource.Charset = charset
	restoreSource.Collation = collation
	if err := RestoreMySQLDump(ctx, runtime, outcome.ContainerID, tempDB, charset, restoreSource); err != nil {
		return nil, err
	}
	targetTables, tempTables, targetObjects, tempObjects, err := captureMySQLRestoreState(ctx, runtime, outcome.ContainerID, database, tempDB)
	if err != nil {
		return nil, err
	}
	if err := requireMySQLDatabaseAbsent(ctx, runtime, outcome.ContainerID, safetyDB); err != nil {
		return nil, err
	}
	if err := createMySQLSafetyDatabase(ctx, runtime, outcome.ContainerID, safetyDB, charset, collation); err != nil {
		return nil, err
	}
	created.safetyCreated = true
	safetyResource := SafetyResource(componentName, driver.Type, outcome, opts.OperationID)
	if err := recordSafety(opts, result, safetyResource); err != nil {
		return nil, err
	}
	if err := persistMySQLSwapMetadata(ctx, runtime, outcome.ContainerID, safetyDB, targetObjects, tempObjects); err != nil {
		return nil, fmt.Errorf("persist mysql safety metadata: %w", err)
	}
	if err := beginMutation(opts, result); err != nil {
		return nil, err
	}
	prepared = true
	return &mysqlRestoreStage{
		database: database, tempDB: tempDB, safetyDB: safetyDB,
		charset: charset, collation: collation,
		targetTables: targetTables, tempTables: tempTables,
		targetObjects: targetObjects, tempObjects: tempObjects,
		cleanupTemp: cleanupTemp,
	}, nil
}

type mysqlCreatedDatabases struct {
	runtime       Runtime
	containerID   string
	tempDB        string
	safetyDB      string
	tempCreated   bool
	safetyCreated bool
}

func (c *mysqlCreatedDatabases) cleanup(ctx context.Context, result *RestoreOutcome) {
	if c.safetyCreated {
		dropMySQLDatabaseFresh(ctx, c.runtime, c.containerID, c.safetyDB)
	}
	if c.tempCreated {
		dropMySQLDatabaseFresh(ctx, c.runtime, c.containerID, c.tempDB)
	}
	result.SafetyRetained = c.safetyCreated && mysqlSafetyRetainedFresh(ctx, c.runtime, c.containerID, c.safetyDB)
}

func requireMySQLDatabasesAbsent(ctx context.Context, runtime Runtime, containerID string, databases ...string) error {
	for _, database := range databases {
		if err := requireMySQLDatabaseAbsent(ctx, runtime, containerID, database); err != nil {
			return err
		}
	}
	return nil
}

func registerContainerSecretsForID(ctx context.Context, docker *dockerx.Client, containerID string) {
	if docker == nil {
		return
	}
	if inspect, err := docker.InspectContainer(ctx, containerID); err == nil {
		registerContainerSecrets(inspect)
	}
}

func verifyMySQLRestoreVersion(ctx context.Context, runtime Runtime, source s3store.ComponentRecord, outcome *PreflightOutcome, allowMajorVersionUpgrade bool) error {
	version := outcome.DBVersion
	if outcome.DBVersionUnverified || strings.TrimSpace(version) == "" {
		output, err := mysqlQuery(ctx, runtime.Docker, outcome.ContainerID, "SELECT VERSION()")
		if err != nil {
			return fmt.Errorf("revalidate unverified mysql target version: %w", err)
		}
		version = strings.TrimSpace(output)
		if version == "" {
			return fmt.Errorf("revalidate unverified mysql target version: empty version output")
		}
		outcome.DBVersion = version
		outcome.DBVersionUnverified = false
	}
	return checkVersionCompatibility(source.DBVersion, version, "mysql", allowMajorVersionUpgrade)
}

func resolveMySQLRestoreCharset(source s3store.ComponentRecord, outcome *PreflightOutcome) (string, string, error) {
	charset, collation := source.Charset, source.Collation
	if charset == "" {
		charset = outcome.Charset
	}
	if collation == "" {
		collation = outcome.Collation
	}
	if err := ValidateMySQLCharsetCollation(charset, collation); err != nil {
		return "", "", err
	}
	return charset, collation, nil
}

func createMySQLTempDatabase(ctx context.Context, runtime Runtime, containerID, tempDB, charset, collation string) error {
	createSQL := fmt.Sprintf("CREATE DATABASE %s", mysqlIdentifier(tempDB))
	if charset != "" {
		createSQL += fmt.Sprintf(` CHARACTER SET %s COLLATE %s`, charset, collation)
	}
	if _, err := mysqlQuery(ctx, runtime.Docker, containerID, createSQL); err != nil {
		return fmt.Errorf("create temp mysql database: %w", err)
	}
	return nil
}

func captureMySQLRestoreState(ctx context.Context, runtime Runtime, containerID, database, tempDB string) ([]string, []string, []mysqlObjectDefinition, []mysqlObjectDefinition, error) {
	targetTables, err := mysqlBaseTables(ctx, runtime, containerID, database)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	tempTables, err := mysqlBaseTables(ctx, runtime, containerID, tempDB)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	targetObjects, err := captureMySQLObjects(ctx, runtime, containerID, database)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	tempObjects, err := captureMySQLObjects(ctx, runtime, containerID, tempDB)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return targetTables, tempTables, targetObjects, tempObjects, nil
}

func createMySQLSafetyDatabase(ctx context.Context, runtime Runtime, containerID, safetyDB, charset, collation string) error {
	metadataCharset, metadataCollation := charset, collation
	if metadataCharset == "" {
		metadataCharset, metadataCollation = "utf8mb4", "utf8mb4_bin"
	}
	if err := validateMySQLIdentifier(metadataCharset, "charset"); err != nil {
		return err
	}
	if err := validateMySQLIdentifier(metadataCollation, "collation"); err != nil {
		return err
	}
	safetyCreateSQL := fmt.Sprintf("CREATE DATABASE %s CHARACTER SET %s COLLATE %s", mysqlIdentifier(safetyDB), metadataCharset, metadataCollation)
	if _, err := mysqlQuery(ctx, runtime.Docker, containerID, safetyCreateSQL); err != nil {
		return fmt.Errorf("create safety mysql database: %w", err)
	}
	return nil
}

func dropMySQLDatabaseFresh(ctx context.Context, runtime Runtime, containerID, database string) {
	_ = dropMySQLDatabaseFreshChecked(ctx, runtime, containerID, database)
}

func dropMySQLDatabaseFreshChecked(ctx context.Context, runtime Runtime, containerID, database string) error {
	cleanupCtx, cancel := freshCleanupContext(ctx)
	defer cancel()
	_, err := mysqlQuery(cleanupCtx, runtime.Docker, containerID, fmt.Sprintf("DROP DATABASE IF EXISTS %s", mysqlIdentifier(database)))
	return err
}

// RestoreMySQLDump streams a mysql dump into database, verifies the hash, and checks the manifest.
func RestoreMySQLDump(ctx context.Context, runtime Runtime, containerID, database, charset string, source s3store.ComponentRecord) error {
	if err := s3store.ValidateVerificationManifest("mysql", source.Manifest); err != nil {
		return fmt.Errorf("snapshot manifest invalid: %w", err)
	}
	if err := validateMySQLTargetDatabase(database); err != nil {
		return err
	}
	if err := ValidateMySQLCharsetCollation(charset, source.Collation); err != nil {
		return err
	}
	script := fmt.Sprintf(`MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}" exec mysql -u root --default-character-set=%s %s --database=%s`,
		shellQuote(defaultString(charset, "utf8mb4")), mysqlInitCommand("FOREIGN_KEY_CHECKS = 0"), shellQuote(database))
	if err := streamSnapshotToDocker(ctx, runtime.Restic, source.SnapshotID, "/db.sql", runtime.Docker, containerID, []string{"sh", "-c", script}, source.Manifest.StreamSHA256); err != nil {
		return err
	}
	if err := VerifyMySQLDatabaseForSource(ctx, runtime.Docker, containerID, database, source.Database, source.Manifest); err != nil {
		return fmt.Errorf("verify staged mysql database: %w", err)
	}
	return nil
}
func mysqlExecSQL(ctx context.Context, docker *dockerx.Client, containerID, database, sql string) error {
	if err := validateMySQLTargetDatabase(database); err != nil {
		return err
	}
	script := fmt.Sprintf(`MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}" exec mysql -u root %s --default-character-set=utf8mb4 --database=%s`, mysqlInitCommand(), shellQuote(database))
	result, err := docker.ExecShell(ctx, containerID, script, []byte(sql))
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return commandFailureError("mysql exec failed", result.ExitCode, result.Stderr)
	}
	return nil
}
