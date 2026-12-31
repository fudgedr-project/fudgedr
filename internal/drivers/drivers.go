package drivers

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

const maxDriverErrorOutputBytes = 4096

func boundedRedactedOutput(output string) string {
	return sign.BoundedRedact(strings.TrimSpace(output), nil, maxDriverErrorOutputBytes)
}

func commandFailureError(prefix string, exitCode int, output string) error {
	return fmt.Errorf("%s (exit %d): %s", prefix, exitCode, boundedRedactedOutput(output))
}

func registerContainerSecrets(inspect *dockerx.ContainerInspect) {
	if inspect == nil {
		return
	}
	for _, entry := range inspect.Config.Env {
		separator := strings.IndexByte(entry, '=')
		if separator <= 0 {
			continue
		}
		name := entry[:separator]
		value := entry[separator+1:]
		if value == "" {
			continue
		}
		if sign.IsSecretEnvironmentName(name) {
			sign.RegisterSecrets([]string{value})
		}
	}
}

// Runtime bundles host-local clients for driver operations.
type Runtime struct {
	Cfg                  *config.Config
	Project              string
	EnvName              string
	UC                   *uncloudx.Client
	Docker               *dockerx.Client
	Restic               *resticx.Client
	ReadOnly             bool
	CacheDir             string
	ScratchDir           string
	VerifyLease          func(context.Context) error
	RecordFailedSnapshot func(snapshotID string)
	Warn                 func(format string, args ...any)
}

// RestoreOptions controls one component restore.
type RestoreOptions struct {
	RunID                    string
	OperationID              string
	Profile                  string // restore or recover
	BeforeMutation           func() error
	RecordSafety             func(location string) error
	RetainSafety             bool
	AllowMajorVersionUpgrade bool
}

// RestoreOutcome reports the result of restoring one component.
type RestoreOutcome struct {
	Component              string
	Mutated                bool
	SafetyCopy             string
	SafetyRetained         bool
	AdditionalSafetyCopies []string
	Checks                 []s3store.CheckResult
	Detail                 string
}

// PreflightOutcome holds validated target metadata for restore.
type PreflightOutcome struct {
	Component   string
	Host        string
	Type        string
	SnapshotID  string
	MediaKind   string
	ContainerID string
	Image       string
	DBVersion   string
	// DBVersionUnverified marks a stopped target whose database version could not be queried during preflight.
	DBVersionUnverified bool
	Database            string
	Charset             string
	Collation           string
	Mountpoint          string
	Path                string
	VolumeName          string
	StagingRoot         string
	SpoolRoot           string
	SnapshotSize        int64
	TargetSize          int64
	ServiceExists       bool
	TargetAbsent        bool
	Manifest            *s3store.VerificationManifest
}

// MediaKind returns the media kind for a driver type.
func MediaKind(driverType string) string {
	switch driverType {
	case "postgres", "mysql", "sqlite":
		return s3store.MediaKindStream
	case "volume":
		return s3store.MediaKindVolume
	case "path":
		return s3store.MediaKindPath
	default:
		return ""
	}
}

// Tags builds snapshot tags for a component.
func Tags(project, env, host, runID, component, driverType string) []string {
	return []string{
		"project=" + project,
		"env=" + env,
		"host=" + host,
		"run=" + runID,
		"component=" + component,
		"type=" + driverType,
	}
}

// DumpComponent dumps one component into restic and returns its record metadata.
func DumpComponent(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, runID string) (s3store.ComponentRecord, error) {
	local, err := runtime.UC.LocalMachine(ctx)
	if err != nil {
		return s3store.ComponentRecord{}, err
	}
	if local.Name != driver.Host {
		return s3store.ComponentRecord{}, fmt.Errorf("component %q assigned to host %q, local machine is %q", componentName, driver.Host, local.Name)
	}
	services, err := runtime.UC.ListServices(ctx)
	if err != nil {
		return s3store.ComponentRecord{}, err
	}
	container, err := resolveDumpContainer(services, driver)
	if err != nil {
		return s3store.ComponentRecord{}, fmt.Errorf("component %q: %w", componentName, err)
	}
	record := s3store.ComponentRecord{
		Name: componentName, Host: driver.Host, Type: driver.Type, MediaKind: MediaKind(driver.Type),
		Service: driver.Service, Primary: driver.Primary,
	}
	tags := Tags(runtime.Project, runtime.EnvName, driver.Host, runID, componentName, driver.Type)
	switch driver.Type {
	case "postgres":
		err = dumpPostgres(ctx, runtime, componentName, driver, container, tags, &record)
	case "mysql":
		err = dumpMySQL(ctx, runtime, componentName, driver, container, tags, &record)
	case "sqlite":
		err = dumpSQLite(ctx, runtime, componentName, driver, container, runID, tags, &record)
	case "volume":
		err = dumpVolume(ctx, runtime, componentName, driver, container, tags, &record)
	case "path":
		err = dumpPath(ctx, runtime, componentName, driver, container, tags, &record)
	default:
		err = fmt.Errorf("unsupported driver type %q", driver.Type)
	}
	if err != nil {
		return s3store.ComponentRecord{}, err
	}
	if err := s3store.ValidateComponentManifest(record); err != nil {
		return s3store.ComponentRecord{}, cleanupFailedSnapshot(ctx, runtime, record.SnapshotID, fmt.Errorf("validate component %q record: %w", componentName, err))
	}
	return record, nil
}

func validateDatabaseDriverImageIfSet(componentName string, driver config.DriverConfig) error {
	if driver.Type != "postgres" && driver.Type != "mysql" && driver.Type != "sqlite" {
		return nil
	}
	if driver.Image == "" {
		return nil
	}
	if err := s3store.ValidateImageReference(driver.Image); err != nil {
		return fmt.Errorf("component %q image %q is invalid: %w", componentName, driver.Image, err)
	}
	return nil
}

func resolveDumpContainer(services []uncloudx.ServiceInfo, driver config.DriverConfig) (uncloudx.ContainerInfo, error) {
	if driver.Type == "postgres" || driver.Type == "mysql" {
		return uncloudx.ResolveContainer(services, driver.Service, driver.Host, driver.Primary)
	}
	container, err := uncloudx.ResolveContainerAnyState(services, driver.Service, driver.Host, driver.Primary)
	if driver.Type == "sqlite" && isServiceNotFoundError(err) {
		return uncloudx.ContainerInfo{}, nil
	}
	return container, err
}

// revalidateComponentContainer re-resolves the target service container under the active
// lease immediately before mutation and fails closed when the container identity drifted.
func revalidateComponentContainer(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, outcome *PreflightOutcome) error {
	if outcome == nil || outcome.ContainerID == "" || !outcome.ServiceExists {
		return nil
	}
	if runtime.VerifyLease != nil {
		if err := runtime.VerifyLease(ctx); err != nil {
			return fmt.Errorf("component %q: verify lease before container identity revalidation: %w", componentName, err)
		}
	}
	if runtime.UC == nil {
		return fmt.Errorf("component %q: uncloud client unavailable to revalidate container identity", componentName)
	}
	services, err := runtime.UC.ListServices(ctx)
	if err != nil {
		return fmt.Errorf("component %q: revalidate container identity: %w", componentName, err)
	}
	container, err := uncloudx.ResolveContainer(services, driver.Service, driver.Host, driver.Primary)
	if err != nil {
		return fmt.Errorf("component %q: revalidate container identity: %w", componentName, err)
	}
	if container.ID != outcome.ContainerID {
		return fmt.Errorf("component %q: container identity drift: preflight resolved %q, current container is %q; rerun preflight", componentName, outcome.ContainerID, container.ID)
	}
	return nil
}

func dumpPostgres(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, container uncloudx.ContainerInfo, tags []string, record *s3store.ComponentRecord) error {
	inspect, err := runtime.Docker.InspectContainer(ctx, container.ID)
	if err != nil {
		return fmt.Errorf("inspect container %s: %w", container.ID, err)
	}
	registerContainerSecrets(inspect)
	if err := validateDatabaseDriverImageIfSet(componentName, driver); err != nil {
		return err
	}
	if driver.Image != "" && inspect.Config.Image != driver.Image {
		return fmt.Errorf("component %q container image %q does not match configured image %q", componentName, inspect.Config.Image, driver.Image)
	}
	user := postgresSessionUser(inspect)
	database := postgresSessionDatabase(driver, inspect, user)
	if err := validatePostgresTargetDatabase(database); err != nil {
		return err
	}
	version, err := postgresVersion(ctx, runtime.Docker, container.ID, user)
	if err != nil {
		return err
	}
	uncompressed, err := postgresDatabaseSize(ctx, runtime.Docker, container.ID, user, database)
	if err != nil {
		return fmt.Errorf("postgres database size: %w", err)
	}
	globalsPolicy := driver.EffectiveGlobals()
	snapshotSession, snapshotID, err := exportPostgresSnapshot(ctx, runtime.Docker, container.ID, user, database)
	if err != nil {
		return fmt.Errorf("export postgres snapshot: %w", err)
	}
	sessionClosed := false
	defer func() {
		if !sessionClosed {
			_ = snapshotSession.close()
		}
	}()
	if globalsPolicy == "tar" {
		spoolRoot, err := SpoolRootDir()
		if err != nil {
			return fmt.Errorf("postgres globals=tar spool preflight: %w", err)
		}
		if err := checkDiskSpace(spoolRoot, uncompressed+1<<20); err != nil {
			return fmt.Errorf("postgres globals=tar spool preflight: %w", err)
		}
	}
	pipeline, err := dumpPostgresPipeline(ctx, runtime, container.ID, user, database, snapshotID, globalsPolicy, tags)
	if err != nil {
		return err
	}
	data, err := capturePostgresSnapshot(ctx, runtime.Docker, container.ID, user, database, snapshotID, 3)
	if err != nil {
		return wrapPostgresDumpCleanup(ctx, runtime, pipeline.snapshotID, "capture postgres manifest", err)
	}
	metadata, err := capturePostgresDumpMetadata(ctx, runtime, snapshotSession, container.ID, user, database, globalsPolicy, pipeline)
	if err != nil {
		return wrapPostgresDumpCleanup(ctx, runtime, pipeline.snapshotID, "capture postgres database metadata", err)
	}
	if err := snapshotSession.commitAndClose(); err != nil {
		return wrapPostgresDumpCleanup(ctx, runtime, pipeline.snapshotID, "close postgres snapshot session", err)
	}
	sessionClosed = true
	manifest := buildDatabaseManifest("postgres", database, 3, pipeline.sha256, data)
	if globalsPolicy == "tar" {
		manifest.GlobalsSHA256 = pipeline.globalsSHA256
	}
	record.Database = database
	record.DBEngine = "postgres"
	record.DBVersion = version
	record.Image = inspect.Config.Image
	record.GlobalsPolicy = globalsPolicy
	record.SnapshotID = pipeline.snapshotID
	record.UncompressedBytes = &uncompressed
	record.PostgresDatabase = metadata
	record.Manifest = manifest
	return nil
}

func capturePostgresDumpMetadata(ctx context.Context, runtime Runtime, snapshotSession *psqlSession, containerID, user, database, globalsPolicy string, pipeline dumpPipelineResult) (*s3store.PostgresDatabaseMetadata, error) {
	metadata, err := postgresDatabaseMetadataOnSession(snapshotSession, database)
	if err != nil {
		return nil, err
	}
	live, err := postgresDatabaseMetadata(ctx, runtime.Docker, containerID, user, database)
	if err != nil {
		return nil, fmt.Errorf("verify live postgres database metadata: %w", err)
	}
	if !reflect.DeepEqual(metadata, live) {
		return nil, fmt.Errorf("postgres database metadata changed during backup")
	}
	if globalsPolicy == "tar" {
		globals, err := capturePostgresGlobals(ctx, runtime.Docker, containerID, user)
		if err != nil {
			return nil, fmt.Errorf("verify postgres globals unchanged: %w", err)
		}
		sum := sha256.Sum256(globals)
		if hex.EncodeToString(sum[:]) != pipeline.globalsSHA256 {
			return nil, fmt.Errorf("postgres globals changed during backup")
		}
	}
	return metadata, nil
}

func postgresSessionUser(inspect *dockerx.ContainerInspect) string {
	user := inspect.EnvValue("POSTGRES_USER")
	if user == "" {
		user = "postgres"
	}
	return user
}

func postgresSessionDatabase(driver config.DriverConfig, inspect *dockerx.ContainerInspect, user string) string {
	database := driver.Database
	if database == "" {
		database = inspect.EnvValue("POSTGRES_DB")
	}
	if database == "" {
		database = user
	}
	return database
}

func dumpPostgresPipeline(ctx context.Context, runtime Runtime, containerID, user, database, snapshotID, globalsPolicy string, tags []string) (dumpPipelineResult, error) {
	dumpArgs := []string{
		"sh", "-c", `PGPASSWORD="${POSTGRES_PASSWORD:-}" exec pg_dump -Fc --snapshot="$3" -U "$1" -d "$2"`,
		"_", user, database, snapshotID,
	}
	if globalsPolicy != "tar" {
		return streamDumpToRestic(ctx, runtime, containerID, dumpArgs, "db.dump", tags)
	}
	globalsResult, globalsErr := runtime.Docker.ExecCapture(ctx, containerID, []string{
		"sh", "-c", `PGPASSWORD="${POSTGRES_PASSWORD:-}" exec pg_dumpall --globals-only -U "$1"`,
		"_", user,
	}, maxPostgresGlobals)
	if globalsErr != nil {
		return dumpPipelineResult{}, globalsErr
	}
	if globalsResult.ExitCode != 0 {
		return dumpPipelineResult{}, commandFailureError("pg_dumpall failed", globalsResult.ExitCode, globalsResult.Stderr)
	}
	return streamTarDumpToResticFile(ctx, runtime, containerID, dumpArgs, []byte(globalsResult.RawStdout), "component.tar", tags)
}

func wrapPostgresDumpCleanup(ctx context.Context, runtime Runtime, snapshotID, message string, cause error) error {
	return cleanupFailedSnapshot(ctx, runtime, snapshotID, fmt.Errorf("%s: %w", message, cause))
}

func postgresVersion(ctx context.Context, docker *dockerx.Client, containerID, user string) (string, error) {
	script := `PGPASSWORD="${POSTGRES_PASSWORD:-}" exec psql -X -At -v ON_ERROR_STOP=1 -U "$1" -d postgres -c "SHOW server_version"`
	result, err := docker.Exec(ctx, containerID, []string{"sh", "-c", script, "_", user}, nil)
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(result.RawStdout)
	if result.ExitCode != 0 || version == "" {
		return "", commandFailureError("determine postgres server version failed", result.ExitCode, result.Stderr)
	}
	return version, nil
}

func resolveMySQLDatabase(componentName string, driver config.DriverConfig, inspect *dockerx.ContainerInspect) (string, error) {
	database := driver.Database
	if database == "" {
		database = inspect.EnvValue("MYSQL_DATABASE")
	}
	if database == "" {
		database = inspect.EnvValue("MARIADB_DATABASE")
	}
	if database == "" {
		return "", fmt.Errorf("mysql driver %q could not resolve database from config or container env", componentName)
	}
	return database, nil
}

func configureMySQLSessionWaitTimeouts(ctx context.Context, session *mysqlSession) error {
	waitSeconds := mysqlLockWaitSeconds(ctx)
	_, err := session.execSQL(fmt.Sprintf("SET SESSION wait_timeout = %d, lock_wait_timeout = %d", waitSeconds, waitSeconds))
	return err
}

func acquireMySQLBackupLock(ctx context.Context, runtime Runtime, containerID string) (*mysqlSession, error) {
	session, err := startMySQLSession(ctx, runtime.Docker, containerID)
	if err != nil {
		return nil, fmt.Errorf("start mysql backup lock session: %w", err)
	}
	if err := configureMySQLSessionWaitTimeouts(ctx, session); err != nil {
		_ = session.close()
		return nil, fmt.Errorf("configure mysql backup lock session: %w", err)
	}
	if _, err := session.execSQL("FLUSH TABLES WITH READ LOCK"); err != nil {
		_ = session.close()
		return nil, fmt.Errorf("acquire mysql backup lock: %w", err)
	}
	return session, nil
}

func startMySQLDDLSession(ctx context.Context, runtime Runtime, containerID string) (*mysqlSession, error) {
	session, err := startMySQLSession(ctx, runtime.Docker, containerID)
	if err != nil {
		return nil, fmt.Errorf("start mysql ddl lock session: %w", err)
	}
	if err := configureMySQLSessionWaitTimeouts(ctx, session); err != nil {
		_ = session.close()
		return nil, fmt.Errorf("configure mysql ddl lock session: %w", err)
	}
	return session, nil
}

func dumpMySQL(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, container uncloudx.ContainerInfo, tags []string, record *s3store.ComponentRecord) error {
	inspect, err := runtime.Docker.InspectContainer(ctx, container.ID)
	if err != nil {
		return fmt.Errorf("inspect container %s: %w", container.ID, err)
	}
	registerContainerSecrets(inspect)
	if err := validateDatabaseDriverImageIfSet(componentName, driver); err != nil {
		return err
	}
	if driver.Image != "" && inspect.Config.Image != driver.Image {
		return fmt.Errorf("component %q container image %q does not match configured image %q", componentName, inspect.Config.Image, driver.Image)
	}
	database, err := resolveMySQLDatabase(componentName, driver, inspect)
	if err != nil {
		return err
	}
	versionResult, err := mysqlQuery(ctx, runtime.Docker, container.ID, "SELECT VERSION()")
	if err != nil {
		return err
	}
	version := strings.TrimSpace(versionResult)
	charset, collation, err := mysqlDatabaseCharset(ctx, runtime.Docker, container.ID, database)
	if err != nil {
		return err
	}
	if err := ValidateMySQLCharsetCollation(charset, collation); err != nil {
		return err
	}
	if err := validateMySQLTargetDatabase(database); err != nil {
		return err
	}
	uncompressed, err := mysqlDatabaseSize(ctx, runtime.Docker, container.ID, database)
	if err != nil {
		return fmt.Errorf("mysql database size: %w", err)
	}
	strategy := mysqlBackupLockStrategyForVersion(version)
	lockSession, err := acquireMySQLBackupLock(ctx, runtime, container.ID)
	if err != nil {
		return err
	}
	lock := &mysqlBackupLock{session: lockSession, strategy: strategy}
	defer lock.cleanup()
	if err := lock.startDDLSession(ctx, runtime, container.ID); err != nil {
		return err
	}
	if err := lock.acquireDDL(); err != nil {
		return err
	}
	script, err := mysqlDumpScript(version, charset, database)
	if err != nil {
		return err
	}
	var onSnapshotReady func() error
	if strategy != mysqlBackupLockFTWRLOnly {
		onSnapshotReady = func() error {
			if err := lock.beginConsistentManifestSnapshot(); err != nil {
				return err
			}
			return lock.releaseFTWRL()
		}
	}
	pipeline, err := streamDumpToResticWithHook(ctx, runtime, container.ID, []string{"sh", "-c", script}, "db.sql", tags, onSnapshotReady)
	if err != nil {
		return err
	}
	data, err := captureMySQLDumpManifest(ctx, runtime, lock, lockSession, database, pipeline.snapshotID)
	if err != nil {
		return err
	}
	manifest := buildDatabaseManifest("mysql", database, 3, pipeline.sha256, data)
	record.Database = database
	record.DBEngine = "mysql"
	record.DBVersion = version
	record.Image = inspect.Config.Image
	record.Charset = charset
	record.Collation = collation
	record.SnapshotID = pipeline.snapshotID
	record.UncompressedBytes = &uncompressed
	record.Manifest = manifest
	return nil
}

func captureMySQLDumpManifest(ctx context.Context, runtime Runtime, lock *mysqlBackupLock, lockSession *mysqlSession, database, snapshotID string) (dbSnapshotData, error) {
	data, err := captureMySQLData(lockSession, database)
	if err != nil {
		cause := fmt.Errorf("capture mysql manifest: %w", err)
		if releaseErr := lock.releaseAll(); releaseErr != nil {
			cause = fmt.Errorf("%w; release mysql backup lock: %v", cause, releaseErr)
		}
		return dbSnapshotData{}, forgetFailedDumpSnapshot(ctx, runtime, snapshotID, cause)
	}
	if err := lock.commitManifestSnapshot(); err != nil {
		if releaseErr := lock.releaseAll(); releaseErr != nil {
			err = fmt.Errorf("%w; release mysql backup lock: %v", err, releaseErr)
		}
		return dbSnapshotData{}, forgetFailedDumpSnapshot(ctx, runtime, snapshotID, err)
	}
	if err := lock.releaseFTWRL(); err != nil {
		return dbSnapshotData{}, forgetFailedDumpSnapshot(ctx, runtime, snapshotID, err)
	}
	if err := lock.releaseDDL(); err != nil {
		return dbSnapshotData{}, forgetFailedDumpSnapshot(ctx, runtime, snapshotID, err)
	}
	return data, nil
}

type mysqlBackupLockStrategy int

const (
	mysqlBackupLockFTWRLOnly mysqlBackupLockStrategy = iota
	mysqlBackupLockInstance
	mysqlBackupLockMariaDBStage
)

var mysqlNumericVersionPattern = regexp.MustCompile(`(\d+)\.(\d+)`)

func mysqlBackupLockStrategyForVersion(version string) mysqlBackupLockStrategy {
	lower := strings.ToLower(version)
	if index := strings.Index(lower, "mariadb"); index >= 0 {
		matches := mysqlNumericVersionPattern.FindAllStringSubmatch(version[:index], -1)
		if len(matches) == 0 {
			return mysqlBackupLockFTWRLOnly
		}
		return mariaDBBackupLockStrategy(matches[len(matches)-1])
	}
	match := mysqlNumericVersionPattern.FindStringSubmatch(version)
	if match == nil {
		return mysqlBackupLockFTWRLOnly
	}
	major, err := strconv.Atoi(match[1])
	if err != nil {
		return mysqlBackupLockFTWRLOnly
	}
	if major == 8 || major == 9 {
		return mysqlBackupLockInstance
	}
	return mysqlBackupLockFTWRLOnly
}

func mariaDBBackupLockStrategy(match []string) mysqlBackupLockStrategy {
	major, majorErr := strconv.Atoi(match[1])
	minor, minorErr := strconv.Atoi(match[2])
	if majorErr != nil || minorErr != nil {
		return mysqlBackupLockFTWRLOnly
	}
	if major > 10 || (major == 10 && minor >= 4) {
		return mysqlBackupLockMariaDBStage
	}
	return mysqlBackupLockFTWRLOnly
}

type mysqlBackupLock struct {
	mu                sync.Mutex
	session           *mysqlSession
	ddlSession        *mysqlSession
	strategy          mysqlBackupLockStrategy
	ftwrlAttempted    bool
	ftwrlErr          error
	snapshotStarted   bool
	snapshotCommitted bool
	ddlHeld           bool
	ddlReleaseSQL     string
	ddlAttempted      bool
	ddlErr            error
}

// beginConsistentManifestSnapshot opens the REPEATABLE READ snapshot transaction used
// for manifest queries before the FTWRL lock is released on engines with a DDL backup lock.
func (l *mysqlBackupLock) beginConsistentManifestSnapshot() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.strategy == mysqlBackupLockFTWRLOnly || l.snapshotStarted {
		return nil
	}
	if _, err := l.session.execSQL("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"); err != nil {
		return fmt.Errorf("begin mysql manifest snapshot: %w", err)
	}
	if _, err := l.session.execSQL("START TRANSACTION WITH CONSISTENT SNAPSHOT"); err != nil {
		return fmt.Errorf("begin mysql manifest snapshot: %w", err)
	}
	l.snapshotStarted = true
	return nil
}

func (l *mysqlBackupLock) commitManifestSnapshot() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.snapshotStarted || l.snapshotCommitted {
		return nil
	}
	l.snapshotCommitted = true
	if _, err := l.session.execSQL("COMMIT"); err != nil {
		return fmt.Errorf("commit mysql manifest snapshot: %w", err)
	}
	return nil
}

func (l *mysqlBackupLock) startDDLSession(ctx context.Context, runtime Runtime, containerID string) error {
	if l.strategy == mysqlBackupLockFTWRLOnly {
		return nil
	}
	session, err := startMySQLDDLSession(ctx, runtime, containerID)
	if err != nil {
		return err
	}
	l.mu.Lock()
	l.ddlSession = session
	l.mu.Unlock()
	return nil
}

func (l *mysqlBackupLock) acquireDDL() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.strategy == mysqlBackupLockFTWRLOnly {
		return nil
	}
	if l.ddlSession == nil {
		return fmt.Errorf("acquire mysql backup lock (ddl): ddl session unavailable")
	}
	switch l.strategy {
	case mysqlBackupLockInstance:
		if _, err := l.ddlSession.execSQL("LOCK INSTANCE FOR BACKUP"); err != nil {
			return fmt.Errorf("acquire mysql backup lock (ddl): %w", err)
		}
		l.ddlHeld = true
		l.ddlReleaseSQL = "UNLOCK INSTANCE"
	case mysqlBackupLockMariaDBStage:
		if _, err := l.ddlSession.execSQL("BACKUP STAGE START"); err != nil {
			return fmt.Errorf("acquire mysql backup lock (ddl): %w", err)
		}
		l.ddlHeld = true
		l.ddlReleaseSQL = "BACKUP STAGE END"
		if _, err := l.ddlSession.execSQL("BACKUP STAGE BLOCK_DDL"); err != nil {
			return fmt.Errorf("acquire mysql backup lock (ddl): %w", err)
		}
	}
	return nil
}

func (l *mysqlBackupLock) releaseFTWRL() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ftwrlAttempted {
		return l.ftwrlErr
	}
	l.ftwrlAttempted = true
	if _, err := l.session.execSQL("UNLOCK TABLES"); err != nil {
		l.ftwrlErr = fmt.Errorf("release mysql backup lock: %w", err)
	}
	return l.ftwrlErr
}

func (l *mysqlBackupLock) releaseDDL() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.ddlHeld || l.ddlAttempted {
		return l.ddlErr
	}
	l.ddlAttempted = true
	if l.ddlSession == nil {
		l.ddlErr = fmt.Errorf("release mysql backup lock (ddl): ddl session unavailable")
		return l.ddlErr
	}
	if _, err := l.ddlSession.execSQL(l.ddlReleaseSQL); err != nil {
		l.ddlErr = fmt.Errorf("release mysql backup lock (ddl): %w", err)
	}
	return l.ddlErr
}

func (l *mysqlBackupLock) releaseAll() error {
	ftwrlErr := l.releaseFTWRL()
	ddlErr := l.releaseDDL()
	if ftwrlErr != nil {
		return ftwrlErr
	}
	return ddlErr
}

func (l *mysqlBackupLock) cleanup() {
	_ = l.releaseAll()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.session != nil {
		_ = l.session.close()
	}
	if l.ddlSession != nil {
		_ = l.ddlSession.close()
	}
}

func mysqlLockWaitSeconds(ctx context.Context) int {
	const defaultSeconds = 24 * 60 * 60
	if deadline, ok := ctx.Deadline(); ok {
		remaining := int(time.Until(deadline).Seconds()) + 300
		if remaining > defaultSeconds {
			return defaultSeconds
		}
		if remaining < 600 {
			return 600
		}
		return remaining
	}
	return defaultSeconds
}

func mysqlDumpScript(version, charset, database string) (string, error) {
	if err := validateMySQLTargetDatabase(database); err != nil {
		return "", err
	}
	dumpCharset := charset
	if dumpCharset == "" {
		dumpCharset = "utf8mb4"
	}
	if err := validateMySQLIdentifier(dumpCharset, "charset"); err != nil {
		return "", err
	}
	flags := "--single-transaction --routines --triggers --events --default-character-set=" + dumpCharset
	if mysqlNeedsGtidPurgeOff(version) {
		flags += " --set-gtid-purged=OFF"
	}
	return fmt.Sprintf(`MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}" exec mysqldump -u root %s -- %s`, flags, shellQuote(database)), nil
}

func mysqlNeedsGtidPurgeOff(version string) bool {
	if strings.Contains(strings.ToLower(version), "mariadb") {
		return false
	}
	match := mysqlNumericVersionPattern.FindStringSubmatch(version)
	if match == nil {
		return false
	}
	major, majorErr := strconv.Atoi(match[1])
	minor, minorErr := strconv.Atoi(match[2])
	if majorErr != nil || minorErr != nil {
		return false
	}
	return major >= 8 || (major == 5 && minor >= 6)
}

func mysqlDatabaseCharset(ctx context.Context, docker *dockerx.Client, containerID, database string) (string, string, error) {
	if err := validateMySQLTargetDatabase(database); err != nil {
		return "", "", err
	}
	query := fmt.Sprintf("SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s", mysqlLiteral(database))
	output, err := mysqlQuery(ctx, docker, containerID, query)
	if err != nil {
		return "", "", err
	}
	fields := strings.Fields(output)
	if len(fields) < 2 {
		return "", "", fmt.Errorf("mysql database %q has no charset/collation metadata", database)
	}
	return fields[0], fields[1], nil
}

const mysqlSessionSQLModeInit = "SET SESSION sql_mode = REPLACE(@@SESSION.sql_mode, 'NO_BACKSLASH_ESCAPES', '')"

// mysqlInitCommand builds a client --init-command that disables NO_BACKSLASH_ESCAPES
// before any SQL so backslash-escaped literals remain safe on every session.
func mysqlInitCommand(extraAssignments ...string) string {
	statement := mysqlSessionSQLModeInit
	if len(extraAssignments) > 0 {
		statement += ", " + strings.Join(extraAssignments, ", ")
	}
	return "--init-command=" + shellQuote(statement)
}

func mysqlQuery(ctx context.Context, docker *dockerx.Client, containerID, query string) (string, error) {
	script := fmt.Sprintf(`MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}" mysql -u root %s --default-character-set=utf8mb4 -N -B --raw -e %s`, mysqlInitCommand(), shellQuote(query))
	return runMySQLScript(ctx, docker, containerID, script)
}

func mysqlQueryDB(ctx context.Context, docker *dockerx.Client, containerID, database, query string) (string, error) {
	if err := validateMySQLTargetDatabase(database); err != nil {
		return "", err
	}
	script := fmt.Sprintf(`MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}" mysql -u root %s --default-character-set=utf8mb4 -N -B --raw -e %s --database=%s`, mysqlInitCommand(), shellQuote(query), shellQuote(database))
	return runMySQLScript(ctx, docker, containerID, script)
}

func runMySQLScript(ctx context.Context, docker *dockerx.Client, containerID, script string) (string, error) {
	result, err := docker.ExecShell(ctx, containerID, script, nil)
	if err != nil {
		return "", err
	}
	if result.ExitCode != 0 {
		return "", commandFailureError("mysql query failed", result.ExitCode, result.Stderr)
	}
	return result.RawStdout, nil
}

func dumpVolume(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, container uncloudx.ContainerInfo, tags []string, record *s3store.ComponentRecord) error {
	dockerInspect, err := runtime.Docker.InspectContainer(ctx, container.ID)
	if err != nil {
		return fmt.Errorf("volume driver %q: inspect container %s: %w", componentName, container.ID, err)
	}
	volumeName, err := resolveVolumeName(container, dockerInspect, driver.Volume)
	if err != nil {
		return fmt.Errorf("volume driver %q: %w", componentName, err)
	}
	volume, err := runtime.Docker.InspectVolume(ctx, volumeName)
	if err != nil {
		return fmt.Errorf("inspect volume %q: %w", volumeName, err)
	}
	if volume.Mountpoint == "" {
		return fmt.Errorf("volume %q has empty mountpoint", volumeName)
	}
	info, err := os.Lstat(volume.Mountpoint)
	if err != nil {
		return fmt.Errorf("volume %q mountpoint %s: %w", volumeName, volume.Mountpoint, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("volume %q mountpoint %s is a symlink", volumeName, volume.Mountpoint)
	}
	if !info.IsDir() {
		return fmt.Errorf("volume %q mountpoint %s is not a directory", volumeName, volume.Mountpoint)
	}
	manifest, err := TreeManifest(volume.Mountpoint)
	if err != nil {
		return fmt.Errorf("volume %q manifest: %w", volumeName, err)
	}
	snapshotID, err := runtime.Restic.BackupPath(ctx, volume.Mountpoint, tags)
	if err != nil {
		return cleanupFailedSnapshot(ctx, runtime, snapshotID, err)
	}
	if err := verifyTreeUnchangedAfterBackup(ctx, runtime, volume.Mountpoint, manifest, snapshotID); err != nil {
		return fmt.Errorf("volume %q: %w", volumeName, err)
	}
	record.Volume = volumeName
	record.SnapshotID = snapshotID
	record.Manifest = manifest
	return nil
}

func dumpPath(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, container uncloudx.ContainerInfo, tags []string, record *s3store.ComponentRecord) error {
	if !filepath.IsAbs(driver.Path) {
		return fmt.Errorf("path driver %q requires absolute path", componentName)
	}
	info, err := os.Lstat(driver.Path)
	if err != nil {
		return fmt.Errorf("path %s: %w", driver.Path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("path %s is a symlink", driver.Path)
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return fmt.Errorf("path %s is neither a regular file nor a directory", driver.Path)
	}
	if err := validatePathRootMetadata(driver.Path, info, driver); err != nil {
		return fmt.Errorf("path %s: %w", driver.Path, err)
	}
	manifest, err := TreeManifest(driver.Path)
	if err != nil {
		return fmt.Errorf("path %s manifest: %w", driver.Path, err)
	}
	snapshotID, err := runtime.Restic.BackupPath(ctx, driver.Path, tags)
	if err != nil {
		return cleanupFailedSnapshot(ctx, runtime, snapshotID, err)
	}
	if err := verifyTreeUnchangedAfterBackup(ctx, runtime, driver.Path, manifest, snapshotID); err != nil {
		return fmt.Errorf("path %s: %w", driver.Path, err)
	}
	record.Path = driver.Path
	record.SnapshotID = snapshotID
	record.Manifest = manifest
	return nil
}

func verifyTreeUnchangedAfterBackup(ctx context.Context, runtime Runtime, root string, manifest *s3store.VerificationManifest, snapshotID string) error {
	if err := VerifyTreeManifest(root, manifest); err != nil {
		return cleanupFailedSnapshot(ctx, runtime, snapshotID, fmt.Errorf("source tree changed during backup: %w", err))
	}
	return nil
}

func resolveVolumeName(container uncloudx.ContainerInfo, inspect *dockerx.ContainerInspect, declared string) (string, error) {
	names := []string{}
	seen := map[string]bool{}
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		names = append(names, name)
	}
	for _, mount := range container.Mounts {
		if mount.Type == "" || mount.Type == "volume" {
			add(mount.Name)
		}
	}
	if inspect != nil {
		for _, mount := range inspect.Mounts {
			if mount.Type == "" || mount.Type == "volume" {
				add(mount.Name)
			}
		}
	}
	return resolveDeclaredVolumeName(names, declared)
}

func resolveDeclaredVolumeName(mountNames []string, declared string) (string, error) {
	unique := []string{}
	seen := map[string]bool{}
	for _, name := range mountNames {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		unique = append(unique, name)
	}
	sortStrings(unique)
	for _, name := range unique {
		if name == declared {
			return name, nil
		}
	}
	if declared == "" {
		return "", fmt.Errorf("declared volume name is empty")
	}
	if len(unique) == 1 {
		name := unique[0]
		if strings.HasSuffix(name, "_"+declared) || strings.HasSuffix(name, "-"+declared) {
			return name, nil
		}
	}
	if len(unique) == 0 {
		return "", fmt.Errorf("declared volume %q does not match any container volume mount", declared)
	}
	return "", fmt.Errorf("declared volume %q does not match container volume mounts %v", declared, unique)
}

const (
	maxTarEntries        = 32
	maxTarEntryBytes     = 16 << 20
	maxTarTotalBytes     = 64 << 20
	maxPostgresGlobals   = 16 << 20
	maxComponentTarEntry = 4
)

// ReadTar extracts regular files from a tar archive.
func ReadTar(data []byte) (map[string][]byte, error) {
	return readTar(data)
}

func readTar(data []byte) (map[string][]byte, error) {
	reader := tar.NewReader(bytes.NewReader(data))
	files := map[string][]byte{}
	seen := map[string]bool{}
	var total int64
	entries := 0
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		entries++
		if entries > maxTarEntries {
			return nil, fmt.Errorf("tar archive exceeds %d entries", maxTarEntries)
		}
		if seen[header.Name] {
			return nil, fmt.Errorf("duplicate tar entry %q", header.Name)
		}
		seen[header.Name] = true
		if header.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("unsupported tar entry %q type %d", header.Name, header.Typeflag)
		}
		if header.Size < 0 || header.Size > maxTarEntryBytes {
			return nil, fmt.Errorf("tar entry %q size %d exceeds bounds", header.Name, header.Size)
		}
		total += header.Size
		if total > maxTarTotalBytes {
			return nil, fmt.Errorf("tar archive size exceeds %d bytes", maxTarTotalBytes)
		}
		content, err := io.ReadAll(io.LimitReader(reader, maxTarEntryBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(content)) > maxTarEntryBytes {
			return nil, fmt.Errorf("tar entry %q exceeds %d bytes", header.Name, maxTarEntryBytes)
		}
		files[header.Name] = content
	}
	return files, nil
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

var identifierPattern = regexp.MustCompile(`[^A-Za-z0-9_]`)

func safeIdentifier(value string) string {
	sanitized := identifierPattern.ReplaceAllString(value, "_")
	if sanitized == "" {
		return "x"
	}
	if len(sanitized) > 48 {
		sanitized = sanitized[:48]
	}
	return sanitized
}

func randomSuffix() string {
	random := make([]byte, 3)
	_, _ = rand.Read(random)
	return hex.EncodeToString(random)
}

var (
	postgresToolVersionPattern = regexp.MustCompile(`(?i)(?:postgresql|pg_dump|psql)[^0-9]*([0-9]+)`)
	mysqlDistribVersionPattern = regexp.MustCompile(`(?i)distrib\s+([0-9]+)`)
	leadingMajorVersionPattern = regexp.MustCompile(`^\s*v?([0-9]+)(?:\.|\s|$)`)
)

func majorVersion(version string) string {
	if match := postgresToolVersionPattern.FindStringSubmatch(version); match != nil {
		return match[1]
	}
	if match := mysqlDistribVersionPattern.FindStringSubmatch(version); match != nil {
		return match[1]
	}
	if match := leadingMajorVersionPattern.FindStringSubmatch(version); match != nil {
		return match[1]
	}
	return ""
}

// CheckVersionCompatibility validates major version compatibility for offline drills.
func CheckVersionCompatibility(sourceVersion, targetVersion, engine string) error {
	return checkVersionCompatibility(sourceVersion, targetVersion, engine, false)
}

func checkDiskSpace(path string, required int64) error {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return fmt.Errorf("statfs %s: %w", path, err)
	}
	free := int64(stat.Bavail) * int64(stat.Bsize)
	if required > 0 && free < required {
		return fmt.Errorf("insufficient disk space on %s: free %d bytes, required %d bytes", path, free, required)
	}
	if free < 1<<20 {
		return fmt.Errorf("insufficient disk space on %s: free %d bytes", path, free)
	}
	return nil
}

func inspectToJSON(inspect *dockerx.ContainerInspect) string {
	data, _ := json.Marshal(inspect)
	return string(data)
}
