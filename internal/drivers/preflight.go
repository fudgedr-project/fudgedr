package drivers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

// PreflightOptions controls optional preflight relaxations.
type PreflightOptions struct {
	AllowStopped             bool
	AllowMajorVersionUpgrade bool
}

// PreflightComponent validates one restore target before any mutation.
func PreflightComponent(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, profile string) (*PreflightOutcome, error) {
	return preflightComponent(ctx, runtime, componentName, driver, source, profile, PreflightOptions{})
}

// PreflightComponentAllowingStopped validates one restore target while allowing cleanly stopped
// containers, skipping live database queries and target-size disk checks for stopped containers.
func PreflightComponentAllowingStopped(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, profile string) (*PreflightOutcome, error) {
	return preflightComponent(ctx, runtime, componentName, driver, source, profile, PreflightOptions{AllowStopped: true})
}

// PreflightComponentWithOptions validates one restore target with explicit relaxations.
func PreflightComponentWithOptions(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, profile string, opts PreflightOptions) (*PreflightOutcome, error) {
	return preflightComponent(ctx, runtime, componentName, driver, source, profile, opts)
}

func preflightComponent(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, profile string, opts PreflightOptions) (*PreflightOutcome, error) {
	allowStopped := opts.AllowStopped
	if err := validateSourceMatch(componentName, driver, source); err != nil {
		return nil, err
	}
	if err := requireResolvedDatabaseDriverImage(componentName, driver); err != nil {
		return nil, err
	}
	local, err := runtime.UC.LocalMachine(ctx)
	if err != nil {
		return nil, err
	}
	if local.Name != driver.Host {
		return nil, fmt.Errorf("component %q assigned to host %q, local machine is %q", componentName, driver.Host, local.Name)
	}
	outcome := &PreflightOutcome{
		Component: componentName, Host: driver.Host, Type: driver.Type,
		SnapshotID: source.SnapshotID, MediaKind: source.MediaKind,
		Manifest: source.Manifest,
	}
	services, err := runtime.UC.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	container, containerErr := resolveComponentContainer(services, driver, profile, allowStopped)
	if driver.Type == "sqlite" {
		if err := preflightSQLiteComponent(ctx, runtime, componentName, driver, source, profile, outcome, container, containerErr, opts); err != nil {
			return nil, err
		}
		return finishPreflightOutcome(ctx, runtime, componentName, source, outcome)
	}
	if allowStopped && containerErr == nil && container.CleanlyStopped() {
		if err := preflightStoppedTarget(ctx, runtime, componentName, driver, source, profile, outcome, container, containerErr); err != nil {
			return nil, err
		}
		return finishPreflightOutcome(ctx, runtime, componentName, source, outcome)
	}
	if err := preflightTarget(ctx, runtime, componentName, driver, source, profile, outcome, container, containerErr, opts.AllowMajorVersionUpgrade); err != nil {
		return nil, err
	}
	if driver.Type == "postgres" {
		if err := preflightPostgresArchiveRoles(ctx, runtime, componentName, source, outcome); err != nil {
			return nil, err
		}
	}
	return finishPreflightOutcome(ctx, runtime, componentName, source, outcome)
}

func finishPreflightOutcome(ctx context.Context, runtime Runtime, componentName string, source s3store.ComponentRecord, outcome *PreflightOutcome) (*PreflightOutcome, error) {
	if err := finishPreflight(ctx, runtime, componentName, source, outcome); err != nil {
		return nil, err
	}
	return outcome, nil
}

func resolveComponentContainer(services []uncloudx.ServiceInfo, driver config.DriverConfig, profile string, allowStopped bool) (uncloudx.ContainerInfo, error) {
	if driver.Type == "sqlite" || allowStopped {
		return uncloudx.ResolveContainerAnyState(services, driver.Service, driver.Host, driver.Primary)
	}
	return resolvePreflightContainer(services, driver, profile)
}

func preflightSQLiteComponent(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, profile string, outcome *PreflightOutcome, container uncloudx.ContainerInfo, containerErr error, opts PreflightOptions) error {
	if containerErr != nil && !isServiceNotFoundError(containerErr) {
		return fmt.Errorf("component %q: %w", componentName, containerErr)
	}
	var inspect *dockerx.ContainerInspect
	if containerErr == nil {
		setExistingContainer(outcome, container)
		var err error
		inspect, err = runtime.Docker.InspectContainer(ctx, outcome.ContainerID)
		if err != nil {
			return fmt.Errorf("component %q: inspect container %s: %w", componentName, outcome.ContainerID, err)
		}
		registerContainerSecrets(inspect)
	} else {
		outcome.Image = driver.Image
	}
	if err := preflightSQLite(ctx, runtime, driver, source, inspect, outcome, opts.AllowMajorVersionUpgrade, profile); err != nil {
		return fmt.Errorf("component %q: %w", componentName, err)
	}
	return nil
}

func isServiceNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, uncloudx.ErrNotFound) || strings.Contains(err.Error(), "not found")
}

func preflightStoppedTarget(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, profile string, outcome *PreflightOutcome, container uncloudx.ContainerInfo, containerErr error) error {
	switch driver.Type {
	case "postgres", "mysql":
		if containerErr != nil {
			return fmt.Errorf("component %q: %w", componentName, containerErr)
		}
		setExistingContainer(outcome, container)
		if err := preflightStoppedDatabase(ctx, runtime, driver, source, outcome); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
	case "sqlite":
		return preflightSQLiteComponent(ctx, runtime, componentName, driver, source, profile, outcome, container, containerErr, PreflightOptions{})
	case "volume":
		if err := preflightAbsentAllowed(runtime.Cfg, profile, driver, containerErr); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
		if containerErr == nil {
			setExistingContainer(outcome, container)
		}
		if err := preflightVolume(ctx, runtime, driver, outcome, container); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
	case "path":
		if err := preflightAbsentAllowed(runtime.Cfg, profile, driver, containerErr); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
		if containerErr == nil {
			setExistingContainer(outcome, container)
		}
		if err := preflightPath(ctx, runtime, driver, outcome, profile); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
	default:
		return fmt.Errorf("component %q has unsupported type %q", componentName, driver.Type)
	}
	return nil
}

func preflightStoppedDatabase(ctx context.Context, runtime Runtime, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome) error {
	inspect, err := runtime.Docker.InspectContainer(ctx, outcome.ContainerID)
	if err != nil {
		return err
	}
	registerContainerSecrets(inspect)
	outcome.Image = inspect.Config.Image
	outcome.Database = source.Database
	if outcome.Database == "" {
		return fmt.Errorf("%s target database is unknown", driver.Type)
	}
	if driver.Type == "mysql" {
		outcome.Charset = source.Charset
		outcome.Collation = source.Collation
		if err := ValidateMySQLCharsetCollation(outcome.Charset, outcome.Collation); err != nil {
			return err
		}
	}
	outcome.DBVersion = ""
	outcome.DBVersionUnverified = true
	dataDirectory := containerDataDirectory(driver.Type, inspect)
	outcome.StagingRoot = containerDataHostPath(ctx, runtime, inspect, dataDirectory)
	// A stopped container cannot answer live database queries. Target size is estimated
	// from the host data directory; existence, version, and charset are revalidated under
	// lease after quiesce start before any mutation.
	if mountSource := containerDataMountSource(inspect, dataDirectory); mountSource != "" {
		size, sizeErr := treeSize(mountSource)
		if sizeErr != nil {
			return sizeErr
		}
		outcome.TargetSize = size
	}
	if driver.Type == "postgres" && source.GlobalsPolicy == "tar" {
		spoolRoot, err := SpoolRootDir()
		if err != nil {
			return err
		}
		outcome.SpoolRoot = spoolRoot
	}
	return nil
}

func resolvePreflightContainer(services []uncloudx.ServiceInfo, driver config.DriverConfig, profile string) (uncloudx.ContainerInfo, error) {
	if profile == config.ProfileRecover && (driver.Type == "volume" || driver.Type == "path") {
		return uncloudx.ResolveContainerAnyState(services, driver.Service, driver.Host, driver.Primary)
	}
	return uncloudx.ResolveContainer(services, driver.Service, driver.Host, driver.Primary)
}

func requireResolvedDatabaseDriverImage(componentName string, driver config.DriverConfig) error {
	if driver.Type != "postgres" && driver.Type != "mysql" && driver.Type != "sqlite" {
		return nil
	}
	if strings.TrimSpace(driver.Image) == "" {
		return fmt.Errorf("component %q: %s driver requires a non-empty image", componentName, driver.Type)
	}
	if err := s3store.ValidateImageReference(driver.Image); err != nil {
		return fmt.Errorf("component %q image %q is invalid: %w", componentName, driver.Image, err)
	}
	return nil
}

func validateSourceMatch(componentName string, driver config.DriverConfig, source s3store.ComponentRecord) error {
	if source.Type != driver.Type {
		return fmt.Errorf("component %q: source type %q does not match target type %q", componentName, source.Type, driver.Type)
	}
	if source.MediaKind != MediaKind(driver.Type) {
		return fmt.Errorf("component %q: source media kind %q does not match target type %q", componentName, source.MediaKind, driver.Type)
	}
	if (driver.Type == "postgres" || driver.Type == "mysql" || driver.Type == "sqlite") && source.Database == "" {
		return fmt.Errorf("component %q: source record has an empty recorded database", componentName)
	}
	if driver.Type == "postgres" {
		if err := validatePostgresTargetDatabase(source.Database); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
	}
	if driver.Type == "mysql" {
		if err := validateMySQLTargetDatabase(source.Database); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
	}
	if driver.Type == "sqlite" {
		if err := validateSQLitePath(source.Database); err != nil {
			return fmt.Errorf("component %q: recorded sqlite database %w", componentName, err)
		}
	}
	if driver.Image != "" && source.Image != "" && source.Image != driver.Image {
		return fmt.Errorf("component %q: source image %q does not match configured image %q", componentName, source.Image, driver.Image)
	}
	if err := s3store.ValidateVerificationManifest(driver.Type, source.Manifest); err != nil {
		return fmt.Errorf("component %q snapshot manifest invalid: %w", componentName, err)
	}
	return nil
}

func preflightTarget(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, profile string, outcome *PreflightOutcome, container uncloudx.ContainerInfo, containerErr error, allowMajorVersionUpgrade bool) error {
	switch driver.Type {
	case "postgres", "mysql":
		if containerErr != nil {
			return fmt.Errorf("component %q: %w", componentName, containerErr)
		}
		setExistingContainer(outcome, container)
		if err := preflightDatabase(ctx, runtime, driver, source, outcome, allowMajorVersionUpgrade); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
	case "sqlite":
		if err := preflightSQLiteComponent(ctx, runtime, componentName, driver, source, profile, outcome, container, containerErr, PreflightOptions{AllowMajorVersionUpgrade: allowMajorVersionUpgrade}); err != nil {
			return err
		}
	case "volume":
		if err := preflightAbsentAllowed(runtime.Cfg, profile, driver, containerErr); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
		if containerErr == nil {
			setExistingContainer(outcome, container)
		}
		if err := preflightVolume(ctx, runtime, driver, outcome, container); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
	case "path":
		if err := preflightAbsentAllowed(runtime.Cfg, profile, driver, containerErr); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
		if containerErr == nil {
			setExistingContainer(outcome, container)
		}
		if err := preflightPath(ctx, runtime, driver, outcome, profile); err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
	default:
		return fmt.Errorf("component %q has unsupported type %q", componentName, driver.Type)
	}
	return nil
}

func preflightAbsentAllowed(cfg *config.Config, profile string, driver config.DriverConfig, containerErr error) error {
	if containerErr == nil {
		return nil
	}
	if allowAbsentQuiesceService(cfg, profile, driver, containerErr) {
		return nil
	}
	return containerErr
}

func setExistingContainer(outcome *PreflightOutcome, container uncloudx.ContainerInfo) {
	outcome.ContainerID = container.ID
	outcome.ServiceExists = true
}

func finishPreflight(ctx context.Context, runtime Runtime, componentName string, source s3store.ComponentRecord, outcome *PreflightOutcome) error {
	return finishPreflightWithMode(ctx, runtime, componentName, source, outcome, true)
}

func finishPreflightWithMode(ctx context.Context, runtime Runtime, componentName string, source s3store.ComponentRecord, outcome *PreflightOutcome, checkTargetDisk bool) error {
	if err := verifySnapshotReadable(ctx, runtime, source.SnapshotID); err != nil {
		return fmt.Errorf("component %q: %w", componentName, err)
	}
	size, err := runtime.Restic.Stats(ctx, source.SnapshotID, true)
	if err != nil {
		return fmt.Errorf("component %q snapshot size: %w", componentName, err)
	}
	outcome.SnapshotSize = size
	if checkTargetDisk {
		required, err := requiredRestoreDiskBytes(source.Type, size, outcome.TargetSize, source.UncompressedBytes)
		if err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
		if err := checkDiskSpace(outcome.StagingRoot, required); err != nil {
			return fmt.Errorf("component %q (snapshot=%d target=%d required=%d): %w", componentName, size, outcome.TargetSize, required, err)
		}
	}
	if outcome.SpoolRoot != "" {
		spoolRequired := size + 1<<20
		if err := checkDiskSpace(outcome.SpoolRoot, spoolRequired); err != nil {
			return fmt.Errorf("component %q (snapshot=%d spool_required=%d): %w", componentName, size, spoolRequired, err)
		}
	}
	return nil
}

func preflightDatabase(ctx context.Context, runtime Runtime, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, allowMajorVersionUpgrade bool) error {
	inspect, err := runtime.Docker.InspectContainer(ctx, outcome.ContainerID)
	if err != nil {
		return err
	}
	registerContainerSecrets(inspect)
	outcome.Image = inspect.Config.Image
	outcome.Database = source.Database
	if outcome.Database == "" {
		return fmt.Errorf("%s target database is unknown", driver.Type)
	}
	switch driver.Type {
	case "postgres":
		if err := preflightPostgres(ctx, runtime, source, inspect, outcome, allowMajorVersionUpgrade); err != nil {
			return err
		}
	case "mysql":
		if err := preflightMySQL(ctx, runtime, source, inspect, outcome, allowMajorVersionUpgrade); err != nil {
			return err
		}
	}
	outcome.StagingRoot = containerDataHostPath(ctx, runtime, inspect, containerDataDirectory(driver.Type, inspect))
	if driver.Type == "postgres" && source.GlobalsPolicy == "tar" {
		spoolRoot, err := SpoolRootDir()
		if err != nil {
			return err
		}
		outcome.SpoolRoot = spoolRoot
	}
	return nil
}

func containerDataDirectory(engine string, inspect *dockerx.ContainerInspect) string {
	switch engine {
	case "postgres":
		if value := inspect.EnvValue("PGDATA"); value != "" {
			return filepath.Clean(value)
		}
		return "/var/lib/postgresql/data"
	case "mysql":
		if value := inspect.EnvValue("MYSQL_DATADIR"); value != "" {
			return filepath.Clean(value)
		}
		return "/var/lib/mysql"
	default:
		return ""
	}
}

func containerDataMountSource(inspect *dockerx.ContainerInspect, containerPath string) string {
	longestDestination := ""
	hostPath := ""
	if containerPath == "" {
		return ""
	}
	for _, mount := range inspect.Mounts {
		destination := filepath.Clean(mount.Destination)
		if mount.Source == "" || destination == "." || destination == "/" {
			continue
		}
		if containerPath != destination && !strings.HasPrefix(containerPath, destination+"/") {
			continue
		}
		if len(destination) > len(longestDestination) {
			longestDestination = destination
			hostPath = mount.Source
		}
	}
	return hostPath
}

func containerDataHostPath(ctx context.Context, runtime Runtime, inspect *dockerx.ContainerInspect, containerPath string) string {
	if hostPath := containerDataMountSource(inspect, containerPath); hostPath != "" {
		return hostPath
	}
	if rootDir := dockerRootDir(ctx, runtime.Docker); rootDir != "" {
		return rootDir
	}
	if _, err := os.Stat("/var/lib/docker"); err == nil {
		return "/var/lib/docker"
	}
	return "/"
}

func dockerRootDir(ctx context.Context, docker *dockerx.Client) string {
	if docker == nil {
		return ""
	}
	result, err := docker.Run(ctx, []string{"info", "--format", "{{.DockerRootDir}}"}, nil)
	if err != nil || result.ExitCode != 0 {
		return ""
	}
	root := strings.TrimSpace(result.RawStdout)
	if root == "" || !filepath.IsAbs(root) {
		return ""
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return ""
	}
	return filepath.Clean(root)
}

func preflightPostgres(ctx context.Context, runtime Runtime, source s3store.ComponentRecord, inspect *dockerx.ContainerInspect, outcome *PreflightOutcome, allowMajorVersionUpgrade bool) error {
	user := inspect.EnvValue("POSTGRES_USER")
	if user == "" {
		user = "postgres"
	}
	if err := validatePostgresTargetDatabase(outcome.Database); err != nil {
		return err
	}
	if err := requirePostgresDatabaseExists(ctx, runtime.Docker, outcome.ContainerID, user, outcome.Database); err != nil {
		return err
	}
	version, err := postgresVersion(ctx, runtime.Docker, outcome.ContainerID, user)
	if err != nil {
		return err
	}
	outcome.DBVersion = version
	if err := checkVersionCompatibility(source.DBVersion, version, "postgres", allowMajorVersionUpgrade); err != nil {
		return err
	}
	if source.GlobalsPolicy != "tar" {
		metadata := source.PostgresDatabase
		if metadata == nil {
			metadata, err = postgresDatabaseMetadata(ctx, runtime.Docker, outcome.ContainerID, user, outcome.Database)
			if err != nil {
				return fmt.Errorf("read postgres database metadata for role preflight: %w", err)
			}
		}
		if err := requirePostgresMetadataRoles(ctx, runtime.Docker, outcome.ContainerID, user, metadata); err != nil {
			return err
		}
	}
	size, err := postgresDatabaseSize(ctx, runtime.Docker, outcome.ContainerID, user, outcome.Database)
	if err != nil {
		return err
	}
	outcome.TargetSize = size
	return nil
}

func preflightMySQL(ctx context.Context, runtime Runtime, source s3store.ComponentRecord, inspect *dockerx.ContainerInspect, outcome *PreflightOutcome, allowMajorVersionUpgrade bool) error {
	if err := requireMySQLDatabaseExists(ctx, runtime.Docker, outcome.ContainerID, outcome.Database); err != nil {
		return err
	}
	version, err := mysqlQuery(ctx, runtime.Docker, outcome.ContainerID, "SELECT VERSION()")
	if err != nil {
		return err
	}
	outcome.DBVersion = strings.TrimSpace(version)
	if err := checkVersionCompatibility(source.DBVersion, outcome.DBVersion, "mysql", allowMajorVersionUpgrade); err != nil {
		return err
	}
	charset, collation, err := mysqlDatabaseCharset(ctx, runtime.Docker, outcome.ContainerID, outcome.Database)
	if err != nil {
		return err
	}
	if err := ValidateMySQLCharsetCollation(charset, collation); err != nil {
		return err
	}
	outcome.Charset = charset
	outcome.Collation = collation
	size, err := mysqlDatabaseSize(ctx, runtime.Docker, outcome.ContainerID, outcome.Database)
	if err != nil {
		return err
	}
	outcome.TargetSize = size
	return nil
}

func checkVersionCompatibility(sourceVersion, targetVersion, engine string, allowMajorVersionUpgrade bool) error {
	if engine == "sqlite" {
		sourceKey, sourceOK := sqliteMajorMinorVersion(sourceVersion)
		targetKey, targetOK := sqliteMajorMinorVersion(targetVersion)
		if !sourceOK || !targetOK {
			return fmt.Errorf("sqlite version incompatibility: cannot determine major.minor version (snapshot %q, target %q)", sourceVersion, targetVersion)
		}
		if sourceKey != targetKey && !allowMajorVersionUpgrade {
			return fmt.Errorf("sqlite version incompatibility: snapshot major.minor %s, target major.minor %s", sourceKey, targetKey)
		}
		return nil
	}
	sourceMajor := majorVersion(sourceVersion)
	targetMajor := majorVersion(targetVersion)
	if sourceMajor == "" || targetMajor == "" {
		return fmt.Errorf("%s version incompatibility: cannot determine major version (snapshot %q, target %q)", engine, sourceVersion, targetVersion)
	}
	if sourceMajor != targetMajor && !allowMajorVersionUpgrade {
		return fmt.Errorf("%s version incompatibility: snapshot major %s, target major %s", engine, sourceMajor, targetMajor)
	}
	return nil
}

func sqliteMajorMinorVersion(version string) (string, bool) {
	fields := strings.Fields(version)
	if len(fields) == 0 {
		return "", false
	}
	token := strings.TrimPrefix(fields[0], "v")
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return "", false
	}
	major, majorErr := strconv.Atoi(parts[0])
	minor, minorErr := strconv.Atoi(parts[1])
	if majorErr != nil || minorErr != nil || major < 0 || minor < 0 {
		return "", false
	}
	return fmt.Sprintf("%d.%d", major, minor), true
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func preflightVolume(ctx context.Context, runtime Runtime, driver config.DriverConfig, outcome *PreflightOutcome, container uncloudx.ContainerInfo) error {
	if err := CheckVolumeQuiesce(ctx, runtime.Cfg, driver, runtime.UC, false); err != nil {
		return err
	}
	volumeName := driver.Volume
	if outcome.ServiceExists {
		inspect, err := runtime.Docker.InspectContainer(ctx, outcome.ContainerID)
		if err != nil {
			return fmt.Errorf("inspect container %s: %w", outcome.ContainerID, err)
		}
		volumeName, err = resolveVolumeName(container, inspect, driver.Volume)
		if err != nil {
			return err
		}
	} else {
		if volumeName == "" {
			return fmt.Errorf("declared volume is required when the target container is absent")
		}
		resolved, err := resolveAbsentServiceVolume(ctx, runtime, volumeName)
		if err != nil {
			return err
		}
		volumeName = resolved
	}
	volume, err := runtime.Docker.InspectVolume(ctx, volumeName)
	if err != nil {
		return fmt.Errorf("target volume %q: %w", volumeName, err)
	}
	if volume.Mountpoint == "" {
		return fmt.Errorf("target volume %q has empty mountpoint", volumeName)
	}
	info, err := os.Lstat(volume.Mountpoint)
	if err != nil {
		return fmt.Errorf("target volume %q mountpoint: %w", volumeName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("target volume %q mountpoint %s must be a non-symlink directory", volumeName, volume.Mountpoint)
	}
	if err := checkTargetFilesystem(volume.Mountpoint, info); err != nil {
		return fmt.Errorf("target volume %q: %w", volumeName, err)
	}
	outcome.VolumeName = volumeName
	outcome.Mountpoint = volume.Mountpoint
	outcome.StagingRoot = filepath.Dir(volume.Mountpoint)
	size, err := treeSize(volume.Mountpoint)
	if err != nil {
		return err
	}
	outcome.TargetSize = size
	return nil
}

func preflightPath(ctx context.Context, runtime Runtime, driver config.DriverConfig, outcome *PreflightOutcome, profile string) error {
	if err := CheckPathQuiesce(ctx, runtime.Cfg, driver, runtime.UC, false); err != nil {
		return err
	}
	driver.Path = filepath.Clean(driver.Path)
	if !filepath.IsAbs(driver.Path) {
		return fmt.Errorf("target path %s must be absolute", driver.Path)
	}
	info, err := os.Lstat(driver.Path)
	if err != nil {
		if profile == config.ProfileRecover && errors.Is(err, os.ErrNotExist) {
			return preflightRecoverMissingPath(driver.Path, outcome)
		}
		return fmt.Errorf("target path %s: %w", driver.Path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("target path %s must not be a symlink", driver.Path)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return fmt.Errorf("target path %s must be a directory or regular file", driver.Path)
	}
	if err := checkTargetFilesystem(driver.Path, info); err != nil {
		return fmt.Errorf("target path %s: %w", driver.Path, err)
	}
	if profile == config.ProfileRestore && info.IsDir() {
		// Existing target directory is expected; app writer service presence is checked by container resolution.
	}
	outcome.Path = driver.Path
	outcome.StagingRoot = filepath.Dir(driver.Path)
	size, err := treeSize(driver.Path)
	if err != nil {
		return err
	}
	outcome.TargetSize = size
	return nil
}

func parsePathOwner(owner string) (uint32, uint32, error) {
	parts := strings.Split(owner, ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("path owner %q must be <uid>:<gid>", owner)
	}
	uid, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("path owner uid %q is invalid", parts[0])
	}
	gid, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("path owner gid %q is invalid", parts[1])
	}
	return uint32(uid), uint32(gid), nil
}

func parsePathMode(mode string) (uint32, error) {
	parsed, err := strconv.ParseUint(mode, 8, 32)
	if err != nil || parsed > 0o7777 {
		return 0, fmt.Errorf("path mode %q must be octal permission bits", mode)
	}
	return uint32(parsed), nil
}

func validatePathRootMetadata(path string, info os.FileInfo, driver config.DriverConfig) error {
	if driver.Owner == "" && driver.Mode == "" {
		return nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot inspect path root metadata for %s", path)
	}
	if driver.Owner != "" {
		uid, gid, err := parsePathOwner(driver.Owner)
		if err != nil {
			return err
		}
		if stat.Uid != uid || stat.Gid != gid {
			return fmt.Errorf("path root owner is %d:%d, declared owner is %s", stat.Uid, stat.Gid, driver.Owner)
		}
	}
	if driver.Mode != "" {
		mode, err := parsePathMode(driver.Mode)
		if err != nil {
			return err
		}
		if uint32(stat.Mode)&0o7777 != mode {
			return fmt.Errorf("path root mode is %04o, declared mode is %s", uint32(stat.Mode)&0o7777, driver.Mode)
		}
	}
	return nil
}

// CheckPathRootMetadata verifies a declared path owner/mode against the live root.
func CheckPathRootMetadata(driver config.DriverConfig) error {
	if driver.Type != "path" || (driver.Owner == "" && driver.Mode == "") {
		return nil
	}
	info, err := os.Lstat(driver.Path)
	if err != nil {
		return fmt.Errorf("path %s: %w", driver.Path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("path %s must not be a symlink", driver.Path)
	}
	if err := validatePathRootMetadata(driver.Path, info, driver); err != nil {
		return fmt.Errorf("path %s: %w", driver.Path, err)
	}
	return nil
}

// VerifyPathRestoredRootMetadata verifies restored path root ownership/mode
// against the declared path metadata. Version-5 manifest root metadata is
// verified separately by VerifyTreeManifest.
func VerifyPathRestoredRootMetadata(path string, driver config.DriverConfig) error {
	if driver.Type != "path" {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect restored path root %s: %w", path, err)
	}
	if err := validatePathRootMetadata(path, info, driver); err != nil {
		return fmt.Errorf("restored path %s: %w", path, err)
	}
	return nil
}

func preflightRecoverMissingPath(path string, outcome *PreflightOutcome) error {
	parent := filepath.Dir(path)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("target path %s parent %s: %w", path, parent, err)
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
		return fmt.Errorf("target path %s parent %s must be a non-symlink directory", path, parent)
	}
	outcome.Path = path
	outcome.StagingRoot = parent
	outcome.TargetSize = 0
	return nil
}

func requirePostgresDatabaseExists(ctx context.Context, docker *dockerx.Client, containerID, user, database string) error {
	if err := validatePostgresTargetDatabase(database); err != nil {
		return err
	}
	literal, err := quotePostgresLiteralChecked(database)
	if err != nil {
		return err
	}
	query := fmt.Sprintf("SELECT count(*) FROM pg_database WHERE datname = %s", literal)
	output, err := postgresQuery(ctx, docker, containerID, user, "postgres", query)
	if err != nil {
		return fmt.Errorf("check postgres target database existence: %w", err)
	}
	if strings.TrimSpace(output) == "0" || strings.TrimSpace(output) == "" {
		return fmt.Errorf("postgres target database %q does not exist", database)
	}
	return nil
}

func requireMySQLDatabaseExists(ctx context.Context, docker *dockerx.Client, containerID, database string) error {
	if err := validateMySQLTargetDatabase(database); err != nil {
		return err
	}
	query := fmt.Sprintf("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s", mysqlLiteral(database))
	output, err := mysqlQuery(ctx, docker, containerID, query)
	if err != nil {
		return fmt.Errorf("check mysql target database existence: %w", err)
	}
	if strings.TrimSpace(output) == "0" || strings.TrimSpace(output) == "" {
		return fmt.Errorf("mysql target database %q does not exist", database)
	}
	return nil
}

func postgresDatabaseSize(ctx context.Context, docker *dockerx.Client, containerID, user, database string) (int64, error) {
	if err := validatePostgresTargetDatabase(database); err != nil {
		return 0, err
	}
	literal, err := quotePostgresLiteralChecked(database)
	if err != nil {
		return 0, err
	}
	query := fmt.Sprintf("SELECT COALESCE(pg_database_size(%s), 0)", literal)
	output, err := postgresQuery(ctx, docker, containerID, user, "postgres", query)
	if err != nil {
		return 0, fmt.Errorf("query postgres database size: %w", err)
	}
	value, err := strconv.ParseInt(strings.TrimSpace(output), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse postgres database size %q: %w", output, err)
	}
	return value, nil
}

func mysqlDatabaseSize(ctx context.Context, docker *dockerx.Client, containerID, database string) (int64, error) {
	if err := validateMySQLTargetDatabase(database); err != nil {
		return 0, err
	}
	query := fmt.Sprintf("SELECT COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables WHERE table_schema = %s", mysqlLiteral(database))
	output, err := mysqlQuery(ctx, docker, containerID, query)
	if err != nil {
		return 0, fmt.Errorf("query mysql database size: %w", err)
	}
	value, err := strconv.ParseInt(strings.TrimSpace(output), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse mysql database size %q: %w", output, err)
	}
	return value, nil
}

func treeSize(path string) (int64, error) {
	rootInfo, err := os.Lstat(path)
	if err != nil {
		return 0, fmt.Errorf("measure tree size %s: %w", path, err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("measure tree size %s: refusing symlink root", path)
	}
	if rootInfo.Mode().IsRegular() {
		return rootInfo.Size(), nil
	}
	if !rootInfo.IsDir() {
		return 0, fmt.Errorf("measure tree size %s: unsupported file type", path)
	}
	var total int64
	err = filepath.WalkDir(path, func(entryPath string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return infoErr
		}
		if info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("measure tree size %s: %w", path, err)
	}
	return total, nil
}

const (
	maxInt64Value = int64(^uint64(0) >> 1)
	mebibyte      = int64(1 << 20)
	gibibyte      = int64(1 << 30)
)

func ceilPercentBytes(value, percent int64) int64 {
	if value <= 0 || percent <= 0 {
		return 0
	}
	whole := value / 100
	remainder := value % 100
	return satAddInt64(satMulInt64(whole, percent), (remainder*percent+99)/100)
}

func satAddInt64(a, b int64) int64 {
	if b > 0 && a > maxInt64Value-b {
		return maxInt64Value
	}
	return a + b
}

func satMulInt64(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > maxInt64Value/b {
		return maxInt64Value
	}
	return a * b
}

func maxInt64ValueOf(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func requiredRestoreDiskBytes(componentType string, snapshotBytes, targetBytes int64, uncompressed *int64) (int64, error) {
	if snapshotBytes < 0 || targetBytes < 0 {
		return 0, fmt.Errorf("snapshot_bytes and current_target_bytes must be non-negative")
	}
	switch componentType {
	case "postgres", "mysql", "sqlite":
		var estimate int64
		if uncompressed != nil {
			if *uncompressed < 0 {
				return 0, fmt.Errorf("uncompressed_bytes must be non-negative")
			}
			estimate = *uncompressed
		} else {
			if componentType == "sqlite" {
				return 0, fmt.Errorf("sqlite component record requires uncompressed_bytes")
			}
			estimate = maxInt64ValueOf(targetBytes, satMulInt64(snapshotBytes, 10))
		}
		percent := ceilPercentBytes(estimate, 5)
		if componentType == "postgres" {
			return satAddInt64(ceilPercentBytes(estimate, 125), maxInt64ValueOf(gibibyte, percent)), nil
		}
		return satAddInt64(satMulInt64(estimate, 2), maxInt64ValueOf(100*mebibyte, percent)), nil
	case "volume", "path":
		return satAddInt64(snapshotBytes, maxInt64ValueOf(100*mebibyte, ceilPercentBytes(snapshotBytes, 5))), nil
	default:
		return 0, fmt.Errorf("unsupported component type %q", componentType)
	}
}

func checkTargetFilesystem(path string, info os.FileInfo) error {
	parent := filepath.Dir(path)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("inspect staging parent %s: %w", parent, err)
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
		return fmt.Errorf("staging parent %s must be a non-symlink directory", parent)
	}
	targetDev, targetOK := fileDevice(info)
	parentDev, parentOK := fileDevice(parentInfo)
	if !targetOK || !parentOK {
		return fmt.Errorf("cannot determine filesystem device for %s or %s", path, parent)
	}
	if targetDev != parentDev {
		return fmt.Errorf("target %s is a mountpoint or on a different filesystem than staging parent %s", path, parent)
	}
	return nil
}

func fileDevice(info os.FileInfo) (uint64, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return 0, false
	}
	return uint64(stat.Dev), true
}

// CheckVolumeQuiesce enforces DRV-007 before and after quiesce stop.
func CheckVolumeQuiesce(ctx context.Context, cfg *config.Config, driver config.DriverConfig, uc *uncloudx.Client, afterStop bool) error {
	services, err := uc.ListServices(ctx)
	if err != nil {
		return err
	}
	actualVolume, mounting, err := volumeMountingServices(services, driver)
	if err != nil {
		return err
	}
	for serviceName := range mounting {
		if err := checkVolumeServiceQuiesced(cfg, actualVolume, services, serviceName, afterStop); err != nil {
			return err
		}
	}
	return nil
}

func volumeMountingServices(services []uncloudx.ServiceInfo, driver config.DriverConfig) (string, map[string]bool, error) {
	driverService, ok := uncloudx.FindService(services, driver.Service)
	if !ok {
		return absentServiceVolumeMounts(services, driver)
	}
	actualVolume, err := resolveDeclaredVolumeName(volumeMountNames(driverService), driver.Volume)
	if err != nil {
		return "", nil, fmt.Errorf("volume driver service %q: %w", driver.Service, err)
	}
	mounting := servicesMountingVolume(services, actualVolume)
	if len(mounting) == 0 {
		mounting[driver.Service] = true
	}
	return actualVolume, mounting, nil
}

func absentServiceVolumeMounts(services []uncloudx.ServiceInfo, driver config.DriverConfig) (string, map[string]bool, error) {
	if driver.Volume == "" {
		return "", nil, fmt.Errorf("declared volume is required when volume driver service %q is absent", driver.Service)
	}
	matches := matchingDeclaredVolumes(allVolumeMountNames(services), driver.Volume)
	if len(matches) > 1 {
		return "", nil, fmt.Errorf("volume driver service %q is absent and declared volume %q is ambiguous: matches %v", driver.Service, driver.Volume, matches)
	}
	if len(matches) == 0 {
		return driver.Volume, map[string]bool{}, nil
	}
	actualVolume := matches[0]
	return actualVolume, servicesMountingVolume(services, actualVolume), nil
}

func allVolumeMountNames(services []uncloudx.ServiceInfo) []string {
	names := []string{}
	for index := range services {
		names = append(names, volumeMountNames(&services[index])...)
	}
	return names
}

func matchingDeclaredVolumes(names []string, declared string) []string {
	if declared == "" {
		return nil
	}
	unique := []string{}
	seen := map[string]bool{}
	for _, name := range names {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		if name == declared || strings.HasSuffix(name, "_"+declared) || strings.HasSuffix(name, "-"+declared) || strings.HasSuffix(name, "/"+declared) {
			unique = append(unique, name)
		}
	}
	sortStrings(unique)
	return unique
}

func resolveAbsentServiceVolume(ctx context.Context, runtime Runtime, declared string) (string, error) {
	if runtime.UC == nil {
		return "", fmt.Errorf("uncloud client unavailable to resolve declared volume %q", declared)
	}
	services, err := runtime.UC.ListServices(ctx)
	if err != nil {
		return "", fmt.Errorf("list services to resolve declared volume %q: %w", declared, err)
	}
	names := allVolumeMountNames(services)
	dockerNames, dockerErr := listDockerVolumeNames(ctx, runtime.Docker)
	names = append(names, dockerNames...)
	matches := matchingDeclaredVolumes(names, declared)
	if len(matches) == 0 {
		if dockerErr != nil {
			return "", fmt.Errorf("declared volume %q does not match any service mount and docker volume listing failed: %v", declared, dockerErr)
		}
		return "", fmt.Errorf("declared volume %q does not match any existing docker volume or service mount", declared)
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("declared volume %q is ambiguous: matches %v", declared, matches)
	}
	return matches[0], nil
}

func listDockerVolumeNames(ctx context.Context, docker *dockerx.Client) ([]string, error) {
	if docker == nil {
		return nil, fmt.Errorf("docker client unavailable")
	}
	result, err := docker.Run(ctx, []string{"volume", "ls", "--format", "{{.Name}}"}, nil)
	if err != nil {
		return nil, err
	}
	if result.ExitCode != 0 {
		return nil, commandFailureError("docker volume ls failed", result.ExitCode, result.Stderr)
	}
	names := []string{}
	for _, line := range strings.Split(result.RawStdout, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			names = append(names, trimmed)
		}
	}
	return names, nil
}

func volumeMountNames(service *uncloudx.ServiceInfo) []string {
	names := []string{}
	for _, container := range service.Containers {
		for _, mount := range container.Mounts {
			if mount.Name != "" && (mount.Type == "" || mount.Type == "volume") {
				names = append(names, mount.Name)
			}
		}
	}
	return names
}

func servicesMountingVolume(services []uncloudx.ServiceInfo, volume string) map[string]bool {
	mounting := map[string]bool{}
	for _, service := range services {
		for _, container := range service.Containers {
			for _, mount := range container.Mounts {
				if mount.Name == volume || mount.Source == volume {
					mounting[service.Name] = true
				}
			}
		}
	}
	return mounting
}

func checkVolumeServiceQuiesced(cfg *config.Config, actualVolume string, services []uncloudx.ServiceInfo, serviceName string, afterStop bool) error {
	service, ok := uncloudx.FindService(services, serviceName)
	if !ok {
		return nil
	}
	running := serviceHasRunningContainer(*service)
	if afterStop {
		if running {
			return fmt.Errorf("volume %q: service %q still running after quiesce stop", actualVolume, serviceName)
		}
		return nil
	}
	if isQuiesced(cfg, serviceName) {
		return nil
	}
	if running {
		return fmt.Errorf("volume %q: service %q mounts the volume and is not in [quiesce].services", actualVolume, serviceName)
	}
	return nil
}

func serviceHasRunningContainer(service uncloudx.ServiceInfo) bool {
	for _, container := range service.Containers {
		if container.Active() {
			return true
		}
	}
	return false
}

// CheckPathQuiesce enforces DRV-008 for path drivers.
func allowAbsentQuiesceService(cfg *config.Config, profile string, driver config.DriverConfig, containerErr error) bool {
	if profile != config.ProfileRecover {
		return false
	}
	if !errors.Is(containerErr, uncloudx.ErrNotFound) && !strings.Contains(containerErr.Error(), "not found") {
		return false
	}
	return isQuiesced(cfg, driver.Service)
}

func CheckPathQuiesce(ctx context.Context, cfg *config.Config, driver config.DriverConfig, uc *uncloudx.Client, afterStop bool) error {
	if !isQuiesced(cfg, driver.Service) {
		return fmt.Errorf("path driver service %q must be in [quiesce].services", driver.Service)
	}
	if uc == nil {
		return nil
	}
	services, err := uc.ListServices(ctx)
	if err != nil {
		return err
	}
	target := filepath.Clean(driver.Path)
	mounting := servicesWithOverlappingBindMounts(services, driver.Host, target)
	mounting[driver.Service] = true
	for serviceName := range mounting {
		if err := checkPathServiceQuiesced(cfg, target, services, serviceName, afterStop); err != nil {
			return err
		}
	}
	return nil
}

func servicesWithOverlappingBindMounts(services []uncloudx.ServiceInfo, host, target string) map[string]bool {
	mounting := map[string]bool{}
	for _, service := range services {
		for _, container := range service.Containers {
			if host != "" && container.MachineName != host {
				continue
			}
			for _, mount := range container.Mounts {
				if mount.Type != "bind" || mount.Source == "" || !filepath.IsAbs(mount.Source) {
					continue
				}
				if pathsOverlap(target, filepath.Clean(mount.Source)) {
					mounting[service.Name] = true
				}
			}
		}
	}
	return mounting
}

func pathsOverlap(left, right string) bool {
	left = filepath.Clean(left)
	right = filepath.Clean(right)
	if left == right {
		return true
	}
	return pathWithin(left, right) || pathWithin(right, left)
}

func pathWithin(child, parent string) bool {
	if parent == string(filepath.Separator) {
		return strings.HasPrefix(child, parent)
	}
	return strings.HasPrefix(child, parent+string(filepath.Separator))
}

func checkPathServiceQuiesced(cfg *config.Config, target string, services []uncloudx.ServiceInfo, serviceName string, afterStop bool) error {
	service, ok := uncloudx.FindService(services, serviceName)
	if !ok {
		return nil
	}
	running := serviceHasRunningContainer(*service)
	if afterStop {
		if running {
			return fmt.Errorf("path %q: service %q still running after quiesce stop", target, serviceName)
		}
		return nil
	}
	if isQuiesced(cfg, serviceName) {
		return nil
	}
	if running {
		return fmt.Errorf("path %q: service %q bind-mounts the path and is not in [quiesce].services", target, serviceName)
	}
	return nil
}

func isQuiesced(cfg *config.Config, service string) bool {
	if cfg == nil {
		return false
	}
	for _, quiesced := range cfg.Quiesce.Services {
		if quiesced == service {
			return true
		}
	}
	return false
}

func verifySnapshotReadable(ctx context.Context, runtime Runtime, snapshotID string) error {
	result, err := runtime.Restic.Run(ctx, true, []string{"cat", "snapshot", snapshotID}, nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("snapshot %s is not readable: %s", snapshotID, boundedRedactedOutput(result.Stderr))
	}
	return nil
}

// InspectContainerForTests exposes inspect helper used by contract tests.
func InspectContainerForTests(ctx context.Context, docker *dockerx.Client, id string) (*dockerx.ContainerInspect, error) {
	return docker.InspectContainer(ctx, id)
}
