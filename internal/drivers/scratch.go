package drivers

import (
	"context"
	"errors"
	"fmt"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"golang.org/x/sys/unix"
)

var scratchOperationIDPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)
var scratchIdentifierPattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
var spoolRunIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// CleanupScratchResourcesForOperation removes pre-mutation scratch resources belonging to host
// after validating each resource against the configured driver and operation ID.
func CleanupScratchResourcesForOperation(ctx context.Context, runtime Runtime, host, operationID string, resources []string) error {
	if err := validateScratchOperationID(operationID); err != nil {
		return err
	}
	if host == "" {
		return fmt.Errorf("scratch cleanup host is required")
	}
	if runtime.Cfg == nil {
		return fmt.Errorf("scratch cleanup requires configured drivers")
	}
	errorsList := []string{}
	for _, resource := range resources {
		if err := cleanupScratchResource(ctx, runtime, host, operationID, resource); err != nil {
			errorsList = append(errorsList, err.Error())
		}
	}
	if len(errorsList) > 0 {
		return fmt.Errorf("cleanup scratch: %s", strings.Join(errorsList, "; "))
	}
	return nil
}

func cleanupScratchResource(ctx context.Context, runtime Runtime, host, operationID, resource string) error {
	parts := strings.Split(resource, ":")
	switch {
	case len(parts) >= 3 && parts[0] == "path":
		if parts[1] != host {
			return nil
		}
		return cleanupValidatedScratchPath(ctx, runtime, host, operationID, strings.Join(parts[2:], ":"))
	case len(parts) == 5 && parts[0] == "db":
		engine, resourceHost, containerID, name := parts[1], parts[2], parts[3], parts[4]
		if resourceHost != host {
			return nil
		}
		return cleanupValidatedScratchDatabase(ctx, runtime, host, operationID, engine, containerID, name)
	case len(parts) >= 3 && parts[0] == "spool":
		if parts[1] != host {
			return nil
		}
		return cleanupValidatedScratchSpool(runtime, operationID, strings.Join(parts[2:], ":"))
	case len(parts) == 1 && isDatabaseScratchName(parts[0]):
		return cleanupValidatedScratchDatabaseByName(ctx, runtime, host, operationID, parts[0])
	default:
		return fmt.Errorf("unrecognized scratch resource %q", resource)
	}
}

func validateSpoolRunID(runID string) error {
	if !spoolRunIDPattern.MatchString(runID) || strings.Contains(runID, "..") {
		return fmt.Errorf("invalid spool run ID %q", runID)
	}
	return nil
}

func spoolRootForCleanup(runtime Runtime) (string, error) {
	root := strings.TrimSpace(runtime.ScratchDir)
	if root != "" {
		if !filepath.IsAbs(root) || filepath.Clean(root) != root {
			return "", fmt.Errorf("spool cleanup root %q must be a clean absolute path", root)
		}
		return root, nil
	}
	root, err := SpoolRootDir()
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", fmt.Errorf("spool cleanup root %q must be a clean absolute path", root)
	}
	return root, nil
}

func cleanupValidatedScratchSpool(runtime Runtime, operationID, runID string) error {
	if err := validateSpoolRunID(runID); err != nil {
		return err
	}
	if runID != operationID {
		return fmt.Errorf("refusing spool cleanup for run ID %q: operation ID is %q", runID, operationID)
	}
	root, err := spoolRootForCleanup(runtime)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(root); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect spool root %s: %w", root, err)
	}
	targets := []string{filepath.Join(root, spoolOperationDirName(runID))}
	if literal := filepath.Join(root, runID); literal != targets[0] {
		targets = append(targets, literal)
	}
	for _, target := range targets {
		if filepath.Dir(target) != root {
			return fmt.Errorf("refusing spool path %q outside spool root %q", target, root)
		}
		if err := removeValidatedScratchPath(target, root); err != nil {
			return err
		}
	}
	return nil
}

func isDatabaseScratchName(name string) bool {
	return strings.HasPrefix(name, "fudge_tmp_") || strings.HasPrefix(name, "fudge_safety_") || strings.HasPrefix(name, "fudge_roles_")
}

// CleanupScratchResources is retained for callers that do not pass an operation ID.
// The operation ID is inferred from the deterministic resource names.
func CleanupScratchResources(ctx context.Context, runtime Runtime, host string, resources []string) error {
	operationID, err := inferScratchOperationID(runtime, host, resources)
	if err != nil {
		return err
	}
	if operationID == "" {
		return nil
	}
	return CleanupScratchResourcesForOperation(ctx, runtime, host, operationID, resources)
}

func validateScratchOperationID(operationID string) error {
	if operationID == "" {
		return fmt.Errorf("scratch cleanup requires a non-empty operation ID")
	}
	if operationID == "." || operationID == ".." || strings.Contains(operationID, "..") ||
		!scratchOperationIDPattern.MatchString(operationID) {
		return fmt.Errorf("invalid scratch cleanup operation ID %q", operationID)
	}
	return nil
}

func inferScratchOperationID(runtime Runtime, host string, resources []string) (string, error) {
	if runtime.Cfg == nil {
		return "", fmt.Errorf("scratch cleanup requires configured drivers")
	}
	inferred := ""
	for _, resource := range resources {
		candidate, err := inferScratchResourceOperationID(runtime, host, resource)
		if err != nil {
			return "", err
		}
		if candidate == "" {
			continue
		}
		if inferred != "" && inferred != candidate {
			return "", fmt.Errorf("scratch resources disagree on operation ID")
		}
		inferred = candidate
	}
	return inferred, nil
}

func inferScratchResourceOperationID(runtime Runtime, host, resource string) (string, error) {
	parts := strings.Split(resource, ":")
	switch {
	case len(parts) >= 3 && parts[0] == "path":
		if parts[1] != host {
			return "", nil
		}
		return inferPathOperationID(runtime, host, strings.Join(parts[2:], ":"))
	case len(parts) == 5 && parts[0] == "db":
		engine, resourceHost, _, name := parts[1], parts[2], parts[3], parts[4]
		if resourceHost != host {
			return "", nil
		}
		return inferDatabaseOperationID(runtime, host, engine, name)
	case len(parts) >= 3 && parts[0] == "spool":
		if parts[1] != host {
			return "", nil
		}
		return strings.Join(parts[2:], ":"), nil
	case len(parts) == 1 && isDatabaseScratchName(parts[0]):
		return inferDatabaseOperationID(runtime, host, "", parts[0])
	default:
		return "", fmt.Errorf("unrecognized scratch resource %q", resource)
	}
}

func inferPathOperationID(runtime Runtime, host, resourcePath string) (string, error) {
	base := filepath.Base(resourcePath)
	for componentName, driver := range runtime.Cfg.Drivers {
		if driver.Host != host {
			continue
		}
		var mountpoint string
		switch driver.Type {
		case "path":
			mountpoint = filepath.Clean(driver.Path)
		case "volume":
			resolved, err := resolveVolumeMountpointForCleanup(context.Background(), runtime, driver)
			if err != nil {
				continue
			}
			mountpoint = resolved
		default:
			continue
		}
		prefix := ".fudge-staging-"
		suffix := "-" + safeIdentifier(componentName)
		if !strings.HasPrefix(base, prefix) || !strings.HasSuffix(base, suffix) {
			continue
		}
		operationID := strings.TrimSuffix(strings.TrimPrefix(base, prefix), suffix)
		if operationID == "" {
			continue
		}
		staging, _ := restorePaths(mountpoint, operationID, componentName)
		if staging == resourcePath {
			return operationID, nil
		}
	}
	return "", fmt.Errorf("scratch path %q does not match any configured driver staging path on host %q", resourcePath, host)
}

func inferDatabaseOperationID(runtime Runtime, host, engine, name string) (string, error) {
	for componentName, driver := range runtime.Cfg.Drivers {
		if driver.Host != host {
			continue
		}
		if engine != "" && driver.Type != engine {
			continue
		}
		if driver.Type != "postgres" && driver.Type != "mysql" && driver.Type != "sqlite" {
			continue
		}
		for _, resourcePrefix := range scratchResourcePrefixes(driver.Type) {
			if operationID, ok := matchDatabaseObjectName(resourcePrefix, componentName, name); ok {
				return operationID, nil
			}
		}
	}
	return "", fmt.Errorf("scratch database %q does not match any configured driver on host %q", name, host)
}

func cleanupValidatedScratchPath(ctx context.Context, runtime Runtime, host, operationID, resourcePath string) error {
	if err := validateScratchPathSyntax(resourcePath); err != nil {
		return err
	}
	expectedParent, err := findScratchPathParent(ctx, runtime, host, operationID, resourcePath)
	if err != nil {
		return err
	}
	return removeValidatedScratchPath(resourcePath, expectedParent)
}

func validateScratchPathSyntax(resourcePath string) error {
	if resourcePath == "" {
		return fmt.Errorf("scratch path is empty")
	}
	if !filepath.IsAbs(resourcePath) || filepath.Clean(resourcePath) != resourcePath {
		return fmt.Errorf("refusing relative or unclean scratch path %q", resourcePath)
	}
	for _, segment := range strings.Split(resourcePath, "/") {
		if segment == ".." {
			return fmt.Errorf("refusing scratch path traversal %q", resourcePath)
		}
	}
	return nil
}

func findScratchPathParent(ctx context.Context, runtime Runtime, host, operationID, resourcePath string) (string, error) {
	matches := 0
	var expectedParent string
	var matchedErr error
	for componentName, driver := range runtime.Cfg.Drivers {
		if driver.Host != host {
			continue
		}
		var mountpoint string
		switch driver.Type {
		case "path":
			if driver.Path == "" {
				continue
			}
			mountpoint = filepath.Clean(driver.Path)
		case "volume":
			resolved, err := resolveVolumeMountpointForCleanup(ctx, runtime, driver)
			if err != nil {
				matchedErr = err
				continue
			}
			mountpoint = resolved
		default:
			continue
		}
		staging, _ := restorePaths(mountpoint, operationID, componentName)
		if staging != resourcePath {
			continue
		}
		matches++
		expectedParent = filepath.Dir(mountpoint)
	}
	if matches == 0 {
		if matchedErr != nil {
			return "", fmt.Errorf("scratch path %q: cannot resolve configured volume mountpoint: %v", resourcePath, matchedErr)
		}
		return "", fmt.Errorf("scratch path %q does not match deterministic staging path for any configured driver on host %q", resourcePath, host)
	}
	return expectedParent, nil
}

func resolveVolumeMountpointForCleanup(ctx context.Context, runtime Runtime, driver config.DriverConfig) (string, error) {
	if runtime.Docker == nil {
		return "", fmt.Errorf("docker client unavailable to resolve volume %q", driver.Volume)
	}
	volumeName := ""
	if runtime.UC != nil {
		services, err := runtime.UC.ListServices(ctx)
		if err != nil {
			return "", fmt.Errorf("list services to resolve volume %q: %w", driver.Volume, err)
		}
		if service, ok := uncloudx.FindService(services, driver.Service); ok {
			resolved, err := resolveDeclaredVolumeName(volumeMountNames(service), driver.Volume)
			if err != nil {
				return "", err
			}
			volumeName = resolved
		}
	}
	if volumeName == "" {
		if driver.Volume == "" {
			return "", fmt.Errorf("declared volume is required to resolve service %q", driver.Service)
		}
		volumeName = driver.Volume
	}
	volume, err := runtime.Docker.InspectVolume(ctx, volumeName)
	if err != nil {
		return "", fmt.Errorf("inspect volume %q: %w", volumeName, err)
	}
	if volume.Mountpoint == "" {
		return "", fmt.Errorf("volume %q has empty mountpoint", volumeName)
	}
	info, err := os.Lstat(volume.Mountpoint)
	if err != nil {
		return "", fmt.Errorf("volume %q mountpoint: %w", volumeName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("volume %q mountpoint %s must be a non-symlink directory", volumeName, volume.Mountpoint)
	}
	return filepath.Clean(volume.Mountpoint), nil
}

func removeValidatedScratchPath(path, expectedParent string) error {
	if expectedParent == "" || filepath.Dir(path) != filepath.Clean(expectedParent) {
		return fmt.Errorf("refusing scratch path %q outside expected parent %q", path, expectedParent)
	}
	parentInfo, err := os.Lstat(expectedParent)
	if err != nil {
		return fmt.Errorf("inspect scratch parent %s: %w", expectedParent, err)
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
		return fmt.Errorf("scratch parent %s must be a non-symlink directory", expectedParent)
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect scratch path %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink scratch path %s", path)
	}
	if !info.IsDir() {
		return fmt.Errorf("refusing non-directory scratch path %s", path)
	}
	parentFD, err := unix.Open(expectedParent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open scratch parent %s: %w", expectedParent, err)
	}
	defer unix.Close(parentFD)
	var stat unix.Stat_t
	if err := unix.Fstatat(parentFD, filepath.Base(path), &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("inspect scratch path %s: %w", path, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("refusing non-directory scratch path %s", path)
	}
	dirFD, err := unix.Openat(parentFD, filepath.Base(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open scratch path %s: %w", path, err)
	}
	removeErr := removeTreeNoFollow(dirFD)
	_ = unix.Close(dirFD)
	if removeErr != nil {
		return fmt.Errorf("remove scratch path %s: %w", path, removeErr)
	}
	if err := unix.Unlinkat(parentFD, filepath.Base(path), unix.AT_REMOVEDIR); err != nil {
		return fmt.Errorf("remove scratch path %s: %w", path, err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return fmt.Errorf("scratch path %s still exists after cleanup", path)
	}
	return nil
}

func findScratchDatabaseMatch(runtime Runtime, host, engine, operationID, name string) (config.DriverConfig, string, error) {
	matches := 0
	var matchedDriver config.DriverConfig
	matchedPrefix := ""
	for componentName, driver := range runtime.Cfg.Drivers {
		if driver.Host != host {
			continue
		}
		if engine != "" && driver.Type != engine {
			continue
		}
		if driver.Type != "postgres" && driver.Type != "mysql" && driver.Type != "sqlite" {
			continue
		}
		for _, resourcePrefix := range scratchResourcePrefixes(driver.Type) {
			if databaseObjectName(resourcePrefix, componentName, operationID) == name {
				matches++
				matchedDriver = driver
				matchedPrefix = resourcePrefix
			}
		}
	}
	if matches != 1 {
		engineLabel := engine
		if engineLabel == "" {
			engineLabel = "database"
		}
		return config.DriverConfig{}, "", fmt.Errorf("scratch database %q does not match exactly one configured %s driver on host %q", name, engineLabel, host)
	}
	return matchedDriver, matchedPrefix, nil
}

func resolveScratchDatabaseContainer(ctx context.Context, runtime Runtime, host, name string, matchedDriver config.DriverConfig) (uncloudx.ContainerInfo, error) {
	if runtime.UC == nil {
		return uncloudx.ContainerInfo{}, fmt.Errorf("uncloud client unavailable to resolve container for scratch database %s", name)
	}
	services, err := runtime.UC.ListServices(ctx)
	if err != nil {
		return uncloudx.ContainerInfo{}, fmt.Errorf("list services to validate scratch database %s: %w", name, err)
	}
	var container uncloudx.ContainerInfo
	if matchedDriver.Type == "sqlite" {
		container, err = uncloudx.ResolveContainer(services, matchedDriver.Service, host, matchedDriver.Primary)
	} else {
		container, err = uncloudx.ResolveContainerAnyState(services, matchedDriver.Service, host, matchedDriver.Primary)
	}
	if err != nil {
		return uncloudx.ContainerInfo{}, fmt.Errorf("resolve container for scratch database %s: %w", name, err)
	}
	return container, nil
}

func cleanupValidatedScratchDatabase(ctx context.Context, runtime Runtime, host, operationID, engine, containerID, name string) error {
	switch engine {
	case "postgres", "mysql", "sqlite":
	default:
		return fmt.Errorf("unsupported scratch database engine %q", engine)
	}
	matchedDriver, matchedPrefix, err := findScratchDatabaseMatch(runtime, host, engine, operationID, name)
	if err != nil {
		return err
	}
	if matchedDriver.Type == "sqlite" {
		return dropDatabaseWithPrefixForHost(ctx, runtime, host, engine, "", name, matchedPrefix)
	}
	container, err := resolveScratchDatabaseContainer(ctx, runtime, host, name, matchedDriver)
	if err != nil {
		return err
	}
	if container.ID != containerID {
		return fmt.Errorf("scratch database %s container ID %q does not match resolved container %q", name, containerID, container.ID)
	}
	return dropDatabaseWithPrefixForHost(ctx, runtime, host, engine, containerID, name, matchedPrefix)
}

func cleanupValidatedScratchDatabaseByName(ctx context.Context, runtime Runtime, host, operationID, name string) error {
	if runtime.Cfg == nil {
		return fmt.Errorf("scratch cleanup requires configured drivers")
	}
	matchedDriver, matchedPrefix, err := findScratchDatabaseMatch(runtime, host, "", operationID, name)
	if err != nil {
		return err
	}
	if matchedDriver.Type == "sqlite" {
		return dropDatabaseWithPrefixForHost(ctx, runtime, host, matchedDriver.Type, "", name, matchedPrefix)
	}
	container, err := resolveScratchDatabaseContainer(ctx, runtime, host, name, matchedDriver)
	if err != nil {
		return err
	}
	return dropDatabaseWithPrefixForHost(ctx, runtime, host, matchedDriver.Type, container.ID, name, matchedPrefix)
}

func dropScratchDatabase(ctx context.Context, runtime Runtime, engine, containerID, name string) error {
	prefix := "fudge_tmp_"
	switch {
	case strings.HasPrefix(name, "fudge_roles_"):
		prefix = "fudge_roles_"
	case strings.HasPrefix(name, "fudge_safety_"):
		prefix = "fudge_safety_"
	}
	return dropDatabaseWithPrefixForHost(ctx, runtime, "", engine, containerID, name, prefix)
}

func dropDatabaseWithPrefix(ctx context.Context, runtime Runtime, engine, containerID, name, requiredPrefix string) error {
	return dropDatabaseWithPrefixForHost(ctx, runtime, "", engine, containerID, name, requiredPrefix)
}

func dropDatabaseWithPrefixForHost(ctx context.Context, runtime Runtime, host, engine, containerID, name, requiredPrefix string) error {
	if containerID == "" && engine != "sqlite" {
		return fmt.Errorf("scratch database %s has no container ID", name)
	}
	if !strings.HasPrefix(name, requiredPrefix) || !scratchIdentifierPattern.MatchString(name) {
		return fmt.Errorf("refusing to drop non-scratch database %q", name)
	}
	if runtime.Docker == nil {
		return fmt.Errorf("docker client unavailable for scratch database %s", name)
	}
	switch engine {
	case "postgres":
		return dropPostgresScratchDatabase(ctx, runtime, containerID, name)
	case "mysql":
		return dropMySQLScratchDatabase(ctx, runtime, containerID, name)
	case "sqlite":
		driver, err := resolveSQLiteDriverForScratch(runtime, host, name)
		if err != nil {
			return err
		}
		if err := validateSQLitePath(driver.Path); err != nil {
			return err
		}
		mount, err := resolveSQLiteMountForCleanup(ctx, runtime, driver)
		if err != nil {
			return fmt.Errorf("resolve sqlite scratch cleanup mount: %w", err)
		}
		runID := "cleanup"
		if inferred, inferErr := inferDatabaseOperationID(runtime, driver.Host, "sqlite", name); inferErr == nil {
			runID = inferred
		}
		helper, err := startSQLiteHelper(ctx, runtime, driver, mount, runID)
		if err != nil {
			return err
		}
		defer helper.remove(ctx)
		scratchPath := pathpkg.Join(pathpkg.Dir(driver.Path), name)
		if err := removeSQLitePaths(ctx, helper.docker, helper.containerID, scratchPath); err != nil {
			return fmt.Errorf("remove scratch sqlite file %s: %w", scratchPath, err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported scratch database engine %q", engine)
	}
}

func matchDatabaseObjectName(prefix, componentName, name string) (string, bool) {
	if !strings.HasPrefix(name, prefix) {
		return "", false
	}
	remainder := strings.TrimPrefix(name, prefix)
	for index := range len(remainder) {
		if remainder[index] != '_' {
			continue
		}
		candidate := remainder[index+1:]
		if candidate == "" {
			continue
		}
		if databaseObjectName(prefix, componentName, candidate) == name {
			return candidate, true
		}
	}
	return "", false
}

func scratchResourcePrefixes(driverType string) []string {
	if driverType == "sqlite" {
		return []string{"fudge_tmp_", "fudge_safety_"}
	}
	return []string{"fudge_tmp_", "fudge_safety_", "fudge_roles_"}
}

func resolveSQLiteDriverForScratch(runtime Runtime, host, name string) (config.DriverConfig, error) {
	if runtime.Cfg == nil {
		return config.DriverConfig{}, fmt.Errorf("scratch cleanup requires configured drivers")
	}
	if host != "" {
		operationID, err := inferDatabaseOperationID(runtime, host, "sqlite", name)
		if err != nil {
			return config.DriverConfig{}, err
		}
		driver, _, err := findScratchDatabaseMatch(runtime, host, "sqlite", operationID, name)
		return driver, err
	}
	matches := 0
	var matched config.DriverConfig
	for componentName, driver := range runtime.Cfg.Drivers {
		if driver.Type != "sqlite" {
			continue
		}
		for _, prefix := range scratchResourcePrefixes("sqlite") {
			if _, ok := matchDatabaseObjectName(prefix, componentName, name); ok {
				matches++
				matched = driver
			}
		}
	}
	if matches != 1 {
		return config.DriverConfig{}, fmt.Errorf("scratch sqlite file %q does not match exactly one configured sqlite driver", name)
	}
	return matched, nil
}

func dropPostgresScratchDatabase(ctx context.Context, runtime Runtime, containerID, name string) error {
	inspect, err := runtime.Docker.InspectContainer(ctx, containerID)
	if err != nil {
		return fmt.Errorf("inspect container %s for scratch database %s: %w", containerID, name, err)
	}
	registerContainerSecrets(inspect)
	user := inspect.EnvValue("POSTGRES_USER")
	if user == "" {
		user = "postgres"
	}
	if _, err := postgresQuery(ctx, runtime.Docker, containerID, user, "postgres", fmt.Sprintf(`DROP DATABASE IF EXISTS %s`, quotePostgresIdentifier(name))); err != nil {
		return fmt.Errorf("drop scratch postgres database %s: %w", name, err)
	}
	literal, err := quotePostgresLiteralChecked(name)
	if err != nil {
		return err
	}
	output, err := postgresQuery(ctx, runtime.Docker, containerID, user, "postgres", fmt.Sprintf("SELECT count(*) FROM pg_database WHERE datname = %s", literal))
	if err != nil {
		return err
	}
	if strings.TrimSpace(output) != "0" {
		return fmt.Errorf("scratch postgres database %s still exists", name)
	}
	return nil
}

func dropMySQLScratchDatabase(ctx context.Context, runtime Runtime, containerID, name string) error {
	if _, err := mysqlQuery(ctx, runtime.Docker, containerID, fmt.Sprintf("DROP DATABASE IF EXISTS %s", mysqlIdentifier(name))); err != nil {
		return fmt.Errorf("drop scratch mysql database %s: %w", name, err)
	}
	output, err := mysqlQuery(ctx, runtime.Docker, containerID, fmt.Sprintf("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s", mysqlLiteral(name)))
	if err != nil {
		return err
	}
	if strings.TrimSpace(output) != "0" {
		return fmt.Errorf("scratch mysql database %s still exists", name)
	}
	return nil
}
