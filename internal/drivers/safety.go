package drivers

import (
	"context"
	"errors"
	"fmt"
	pathpkg "path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// ValidateSafetyCleanupResources verifies that every resource is a deterministic
// safety copy for this component/operation on the given preflight outcome.
func ValidateSafetyCleanupResources(resources []string, componentName, driverType string, outcome *PreflightOutcome, operationID string) error {
	if len(resources) == 0 {
		return nil
	}
	if strings.TrimSpace(operationID) == "" {
		return fmt.Errorf("safety cleanup requires an operation ID")
	}
	expected := SafetyResource(componentName, driverType, outcome, operationID)
	for _, resource := range resources {
		if err := validateSafetyCleanupResource(resource, expected, componentName, driverType, outcome, operationID); err != nil {
			return err
		}
	}
	return nil
}

func validateSafetyCleanupResource(resource, expected, componentName, driverType string, outcome *PreflightOutcome, operationID string) error {
	if resource == "" {
		return fmt.Errorf("empty safety cleanup resource")
	}
	if expected != "" && resource == expected {
		return nil
	}
	switch driverType {
	case "postgres", "mysql", "sqlite":
		return validateSafetyDatabaseResource(resource, componentName, driverType, outcome, operationID)
	case "volume", "path":
		if !isSafetyPathResource(resource) {
			return fmt.Errorf("safety resource %q is not a safety path", resource)
		}
		if expected == "" || resource != expected {
			return fmt.Errorf("safety resource %q does not match expected safety path %q", resource, expected)
		}
		return nil
	default:
		return fmt.Errorf("unsupported driver type %q for safety cleanup", driverType)
	}
}

func validateSafetyDatabaseResource(resource, componentName, driverType string, outcome *PreflightOutcome, operationID string) error {
	parts := strings.SplitN(resource, ":", 5)
	if len(parts) != 5 || parts[0] != "db" || parts[1] != driverType {
		return fmt.Errorf("unexpected safety resource %q for %s component", resource, driverType)
	}
	if outcome == nil || parts[2] != outcome.Host {
		return fmt.Errorf("safety resource %q does not belong to local target host", resource)
	}
	if driverType != "sqlite" && parts[3] != outcome.ContainerID {
		return fmt.Errorf("safety resource %q does not belong to local target container", resource)
	}
	if driverType == "sqlite" && parts[3] != "" && outcome.ContainerID != "" && parts[3] != outcome.ContainerID {
		return fmt.Errorf("safety resource %q does not belong to local target container", resource)
	}
	allowed := []string{
		databaseObjectName("fudge_safety_", componentName, operationID),
		databaseObjectName("fudge_roles_", componentName, operationID),
		databaseObjectName("fudge_tmp_", componentName, operationID),
	}
	for _, name := range allowed {
		if parts[4] == name {
			return nil
		}
	}
	return fmt.Errorf("safety resource %q database %q is not a safety copy for component %q operation %q", resource, parts[4], componentName, operationID)
}

// CleanupSafetyResources drops retained safety databases and removes retained
// safety directories/files for one component.
func CleanupSafetyResources(ctx context.Context, runtime Runtime, resources []string) error {
	errorsList := []string{}
	for _, resource := range resources {
		if err := cleanupSafetyResource(ctx, runtime, resource); err != nil {
			errorsList = append(errorsList, fmt.Sprintf("%s: %v", resource, err))
		}
	}
	if len(errorsList) > 0 {
		return fmt.Errorf("cleanup safety resources: %s", strings.Join(errorsList, "; "))
	}
	return nil
}

func cleanupSafetyResource(ctx context.Context, runtime Runtime, resource string) error {
	switch {
	case strings.HasPrefix(resource, "db:"):
		return cleanupSafetyDatabase(ctx, runtime, resource)
	case isSafetyPathResource(resource):
		return removeSafetyPath(resource)
	default:
		return fmt.Errorf("unrecognized safety resource")
	}
}

func cleanupSafetyDatabase(ctx context.Context, runtime Runtime, resource string) error {
	parts := strings.SplitN(resource, ":", 5)
	if len(parts) != 5 || parts[0] != "db" {
		return fmt.Errorf("invalid database safety resource")
	}
	host, engine, containerID, database := parts[2], parts[1], parts[3], parts[4]
	if !strings.HasPrefix(database, "fudge_safety_") && !strings.HasPrefix(database, "fudge_roles_") && !strings.HasPrefix(database, "fudge_tmp_") {
		return fmt.Errorf("refusing to drop non-safety database %q", database)
	}
	docker := runtime.Docker
	if docker == nil {
		return fmt.Errorf("docker client unavailable")
	}
	switch engine {
	case "sqlite":
		return cleanupSQLiteSafetyFile(ctx, runtime, host, containerID, database)
	case "postgres":
		inspect, err := docker.InspectContainer(ctx, containerID)
		if err != nil {
			return fmt.Errorf("inspect container %s: %w", containerID, err)
		}
		registerContainerSecrets(inspect)
		user := inspect.EnvValue("POSTGRES_USER")
		if user == "" {
			user = "postgres"
		}
		if _, err := postgresQuery(ctx, docker, containerID, user, "postgres", fmt.Sprintf(`DROP DATABASE IF EXISTS %s`, quotePostgresIdentifier(database))); err != nil {
			return fmt.Errorf("drop safety database %s: %w", database, err)
		}
		return nil
	case "mysql":
		if _, err := mysqlQuery(ctx, docker, containerID, fmt.Sprintf("DROP DATABASE IF EXISTS %s", mysqlIdentifier(database))); err != nil {
			return fmt.Errorf("drop safety database %s: %w", database, err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported database engine %q", engine)
	}
}

func cleanupSQLiteSafetyFile(ctx context.Context, runtime Runtime, host, containerID, name string) error {
	if runtime.Cfg == nil {
		return fmt.Errorf("sqlite safety cleanup requires configured drivers")
	}
	operationID, err := inferDatabaseOperationID(runtime, host, "sqlite", name)
	if err != nil {
		return err
	}
	driver, _, err := findScratchDatabaseMatch(runtime, host, "sqlite", operationID, name)
	if err != nil {
		return err
	}
	if err := validateSQLitePath(driver.Path); err != nil {
		return err
	}
	mount, err := resolveSQLiteMountForCleanup(ctx, runtime, driver)
	if err != nil {
		return fmt.Errorf("resolve sqlite safety cleanup mount: %w", err)
	}
	helper, err := startSQLiteHelper(ctx, runtime, driver, mount, operationID)
	if err != nil {
		return err
	}
	defer helper.remove(ctx)
	safetyPath := pathpkg.Join(pathpkg.Dir(driver.Path), name)
	if err := removeSQLitePaths(ctx, helper.docker, helper.containerID, safetyPath); err != nil {
		return fmt.Errorf("remove sqlite safety file %s: %w", safetyPath, err)
	}
	return nil
}

func isSafetyPathResource(resource string) bool {
	if !filepath.IsAbs(resource) {
		return false
	}
	return strings.Contains(filepath.Base(resource), ".fudge-safety-")
}

func removeSafetyPath(path string) error {
	clean := filepath.Clean(path)
	if !isSafetyPathResource(clean) {
		return fmt.Errorf("refusing to remove non-safety path")
	}
	parent := filepath.Dir(clean)
	name := filepath.Base(clean)
	parentFD, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open safety parent %s: %w", parent, err)
	}
	defer unix.Close(parentFD)
	var stat unix.Stat_t
	err = unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect safety path %s: %w", clean, err)
	}
	if stat.Mode&unix.S_IFMT == unix.S_IFDIR {
		dirFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open safety directory %s: %w", clean, err)
		}
		removeErr := removeTreeNoFollow(dirFD)
		_ = unix.Close(dirFD)
		if removeErr != nil {
			return fmt.Errorf("remove safety directory %s: %w", clean, removeErr)
		}
		if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil {
			return fmt.Errorf("remove safety directory %s: %w", clean, err)
		}
		return nil
	}
	if err := unix.Unlinkat(parentFD, name, 0); err != nil {
		return fmt.Errorf("remove safety file %s: %w", clean, err)
	}
	return nil
}
