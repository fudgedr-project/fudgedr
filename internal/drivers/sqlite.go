package drivers

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

func validateSQLitePath(value string) error {
	if value == "" {
		return fmt.Errorf("sqlite path is required")
	}
	if !pathpkg.IsAbs(value) {
		return fmt.Errorf("sqlite path %q must be absolute", value)
	}
	if pathpkg.Clean(value) != value {
		return fmt.Errorf("sqlite path %q must be clean", value)
	}
	if value == "/" {
		return fmt.Errorf("sqlite path must not be root")
	}
	if pathpkg.Dir(value) == "/" {
		return fmt.Errorf("sqlite path parent directory must not be root")
	}
	if strings.IndexFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("sqlite path %q contains control characters", value)
	}
	if strings.ContainsRune(value, '\'') {
		return fmt.Errorf("sqlite path %q must not contain single quotes", value)
	}
	if strings.ContainsRune(value, ',') {
		return fmt.Errorf("sqlite path %q must not contain commas", value)
	}
	return nil
}

func sqliteExec(ctx context.Context, docker *dockerx.Client, containerID string, args ...string) (dockerx.Result, error) {
	if docker == nil {
		return dockerx.Result{}, fmt.Errorf("docker client unavailable")
	}
	return docker.Exec(ctx, containerID, append([]string{"sqlite3"}, args...), nil)
}

func sqliteQuery(ctx context.Context, docker *dockerx.Client, containerID, dbPath, query string) (string, error) {
	result, err := sqliteExec(ctx, docker, containerID, "-batch", "-cmd", ".timeout 30000", dbPath, query)
	if err != nil {
		return "", err
	}
	if result.ExitCode != 0 {
		return "", commandFailureError("sqlite3 query failed", result.ExitCode, result.Stderr)
	}
	return result.RawStdout, nil
}

func sqliteVersion(ctx context.Context, docker *dockerx.Client, containerID, dbPath string) (string, error) {
	output, err := sqliteQuery(ctx, docker, containerID, dbPath, "SELECT sqlite_version();")
	if err != nil {
		return "", fmt.Errorf("determine sqlite version: %w", err)
	}
	version := strings.TrimSpace(output)
	if version == "" {
		return "", fmt.Errorf("determine sqlite version: empty output")
	}
	return version, nil
}

func sqliteTargetVersion(ctx context.Context, docker *dockerx.Client, containerID string) (string, error) {
	result, err := sqliteExec(ctx, docker, containerID, "--version")
	if err != nil {
		return "", err
	}
	if result.ExitCode != 0 {
		return "", commandFailureError("determine sqlite3 client version failed", result.ExitCode, result.Stderr)
	}
	fields := strings.Fields(result.RawStdout)
	if len(fields) == 0 {
		return "", fmt.Errorf("determine sqlite3 client version failed: empty output")
	}
	return fields[0], nil
}

func sqliteCheckpoint(ctx context.Context, docker *dockerx.Client, containerID, dbPath, mode string) error {
	query := "PRAGMA wal_checkpoint(" + mode + ");"
	if _, err := sqliteQuery(ctx, docker, containerID, dbPath, query); err != nil {
		return fmt.Errorf("sqlite checkpoint %s: %w", mode, err)
	}
	return nil
}

func sqliteBackupDiskRequired(size int64) int64 {
	if size < 0 {
		size = 0
	}
	return satAddInt64(size, maxInt64ValueOf(100*mebibyte, ceilPercentBytes(size, 5)))
}

func sqliteBackupCopy(ctx context.Context, docker *dockerx.Client, containerID, dbPath, tempPath string) error {
	if _, err := sqliteQuery(ctx, docker, containerID, dbPath, ".backup '"+tempPath+"'"); err != nil {
		return fmt.Errorf("sqlite backup copy: %w", err)
	}
	return nil
}

func sqliteIntegrityCheck(ctx context.Context, docker *dockerx.Client, containerID, dbPath string) error {
	output, err := sqliteQuery(ctx, docker, containerID, dbPath, "PRAGMA integrity_check;")
	if err != nil {
		return fmt.Errorf("sqlite integrity check: %w", err)
	}
	if strings.TrimSpace(output) != "ok" {
		return fmt.Errorf("sqlite integrity check failed: %s", boundedRedactedOutput(output))
	}
	return nil
}

func sqliteSelectOne(ctx context.Context, docker *dockerx.Client, containerID, dbPath string) error {
	output, err := sqliteQuery(ctx, docker, containerID, dbPath, "SELECT 1;")
	if err != nil {
		return fmt.Errorf("sqlite SELECT 1: %w", err)
	}
	if strings.TrimSpace(output) != "1" {
		return fmt.Errorf("sqlite SELECT 1 failed: %s", boundedRedactedOutput(output))
	}
	return nil
}

func sqliteShellTest(ctx context.Context, docker *dockerx.Client, containerID, expression string) (bool, error) {
	if docker == nil {
		return false, fmt.Errorf("docker client unavailable")
	}
	result, err := docker.ExecShell(ctx, containerID, "test "+expression, nil)
	if err != nil {
		return false, err
	}
	switch result.ExitCode {
	case 0:
		return true, nil
	case 1:
		return false, nil
	default:
		return false, commandFailureError("sqlite path test failed", result.ExitCode, result.Stderr)
	}
}

func sqlitePathExists(ctx context.Context, docker *dockerx.Client, containerID, dbPath string) (bool, error) {
	return sqliteShellTest(ctx, docker, containerID, "-e "+shellQuote(dbPath))
}

func sqlitePathAbsent(ctx context.Context, docker *dockerx.Client, containerID, dbPath string) (bool, error) {
	absent, err := sqliteShellTest(ctx, docker, containerID, "! -e "+shellQuote(dbPath))
	if err != nil || !absent {
		return absent, err
	}
	return sqliteShellTest(ctx, docker, containerID, "! -L "+shellQuote(dbPath))
}

func sqliteFileSize(ctx context.Context, docker *dockerx.Client, containerID, dbPath string) (int64, error) {
	if docker == nil {
		return 0, fmt.Errorf("docker client unavailable")
	}
	result, err := docker.ExecShell(ctx, containerID, "wc -c < "+shellQuote(dbPath), nil)
	if err != nil {
		return 0, err
	}
	if result.ExitCode != 0 {
		return 0, commandFailureError("sqlite file size failed", result.ExitCode, result.Stderr)
	}
	value, err := strconv.ParseInt(strings.TrimSpace(result.RawStdout), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse sqlite file size %q: %w", result.RawStdout, err)
	}
	if value < 0 {
		return 0, fmt.Errorf("sqlite file size %d must be non-negative", value)
	}
	return value, nil
}

func sqlitePathSet(dbPath string) []string {
	return []string{dbPath, dbPath + "-wal", dbPath + "-shm", dbPath + "-journal"}
}

func removeSQLitePaths(ctx context.Context, docker *dockerx.Client, containerID, dbPath string) error {
	if docker == nil {
		return fmt.Errorf("docker client unavailable")
	}
	parts := []string{"rm", "-f", "--"}
	for _, path := range sqlitePathSet(dbPath) {
		parts = append(parts, shellQuote(path))
	}
	result, err := docker.ExecShell(ctx, containerID, strings.Join(parts, " "), nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return commandFailureError("remove sqlite files failed", result.ExitCode, result.Stderr)
	}
	return nil
}

func requireSQLitePathsAbsent(ctx context.Context, docker *dockerx.Client, containerID string, bases ...string) error {
	for _, base := range bases {
		for _, path := range sqlitePathSet(base) {
			absent, err := sqlitePathAbsent(ctx, docker, containerID, path)
			if err != nil {
				return err
			}
			if !absent {
				return fmt.Errorf("%w: sqlite path %s already exists", ErrScratchCollision, path)
			}
		}
	}
	return nil
}

func requireSQLiteExistingFile(ctx context.Context, docker *dockerx.Client, containerID, target string) error {
	parentExists, err := sqliteShellTest(ctx, docker, containerID, "-d "+shellQuote(pathpkg.Dir(target)))
	if err != nil {
		return err
	}
	if !parentExists {
		return fmt.Errorf("sqlite target parent directory %s does not exist", pathpkg.Dir(target))
	}
	symlink, err := sqliteShellTest(ctx, docker, containerID, "-L "+shellQuote(target))
	if err != nil {
		return err
	}
	if symlink {
		return fmt.Errorf("sqlite target %s must not be a symlink", target)
	}
	exists, err := sqlitePathExists(ctx, docker, containerID, target)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("sqlite target %s does not exist", target)
	}
	regular, err := sqliteShellTest(ctx, docker, containerID, "-f "+shellQuote(target))
	if err != nil {
		return err
	}
	if !regular {
		return fmt.Errorf("sqlite target %s must be a regular file", target)
	}
	return nil
}

func sqliteSchemaQuery() string {
	return `SELECT 'T|' || hex(name) FROM main.sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*' ORDER BY name;
SELECT 'O|' || type || '|' || hex(name) FROM main.sqlite_master WHERE type IN ('view', 'trigger') AND name NOT GLOB 'sqlite_*' ORDER BY type, name;`
}

const sqliteCountBatchSize = 100

func sqliteCountQueries(tables []string) []string {
	queries := make([]string, 0, (len(tables)+sqliteCountBatchSize-1)/sqliteCountBatchSize)
	for start := 0; start < len(tables); start += sqliteCountBatchSize {
		end := start + sqliteCountBatchSize
		if end > len(tables) {
			end = len(tables)
		}
		queries = append(queries, sqliteCountQuery(tables[start:end]))
	}
	return queries
}

func sqliteCountQuery(tables []string) string {
	parts := make([]string, 0, len(tables))
	for _, table := range tables {
		encoded := hex.EncodeToString([]byte(table))
		identifier := strings.ReplaceAll(table, `"`, `""`)
		parts = append(parts, fmt.Sprintf("SELECT 'C|' || '%s' || '|' || count(*) FROM main.\"%s\"", encoded, identifier))
	}
	return strings.Join(parts, " UNION ALL ")
}

func parseSQLiteSnapshotData(output string, tables map[string]bool, counts map[string]int64, objects *[]dbObject) error {
	for _, line := range nonEmptyLines(output) {
		if err := parseSQLiteSnapshotLine(line, tables, counts, objects); err != nil {
			return err
		}
	}
	return nil
}

func parseSQLiteSnapshotLine(line string, tables map[string]bool, counts map[string]int64, objects *[]dbObject) error {
	parts := strings.SplitN(line, "|", 3)
	if len(parts) < 2 {
		return fmt.Errorf("invalid sqlite manifest line %q", line)
	}
	switch parts[0] {
	case "T":
		name, err := decodeSQLiteHex(parts[1])
		if err != nil {
			return fmt.Errorf("invalid sqlite table entry %q", line)
		}
		tables[name] = true
		return nil
	case "O":
		return parseSQLiteObjectEntry(line, parts, objects)
	case "C":
		return parseSQLiteCountEntry(line, parts, tables, counts)
	default:
		return fmt.Errorf("invalid sqlite manifest line %q", line)
	}
}

func parseSQLiteObjectEntry(line string, parts []string, objects *[]dbObject) error {
	if len(parts) != 3 || (parts[1] != "view" && parts[1] != "trigger") {
		return fmt.Errorf("invalid sqlite object entry %q", line)
	}
	name, err := decodeSQLiteHex(parts[2])
	if err != nil {
		return fmt.Errorf("invalid sqlite object entry %q", line)
	}
	*objects = append(*objects, dbObject{Kind: parts[1], Name: name})
	return nil
}

func parseSQLiteCountEntry(line string, parts []string, tables map[string]bool, counts map[string]int64) error {
	if len(parts) != 3 {
		return fmt.Errorf("invalid sqlite count entry %q", line)
	}
	name, err := decodeSQLiteHex(parts[1])
	if err != nil {
		return fmt.Errorf("invalid sqlite count entry %q", line)
	}
	count, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || count < 0 {
		return fmt.Errorf("invalid sqlite count entry %q", line)
	}
	tables[name] = true
	counts[name] = count
	return nil
}

func decodeSQLiteHex(value string) (string, error) {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) == 0 {
		return "", fmt.Errorf("invalid sqlite hex value %q", value)
	}
	return string(decoded), nil
}

func captureSQLiteSnapshot(ctx context.Context, docker *dockerx.Client, containerID, dbPath string) (dbSnapshotData, error) {
	output, err := sqliteQuery(ctx, docker, containerID, dbPath, sqliteSchemaQuery())
	if err != nil {
		return dbSnapshotData{}, err
	}
	tables := map[string]bool{}
	counts := map[string]int64{}
	objects := []dbObject{}
	if err := parseSQLiteSnapshotData(output, tables, counts, &objects); err != nil {
		return dbSnapshotData{}, err
	}
	missing := []string{}
	for table := range tables {
		if _, ok := counts[table]; !ok {
			missing = append(missing, table)
		}
	}
	sort.Strings(missing)
	for _, query := range sqliteCountQueries(missing) {
		countOutput, err := sqliteQuery(ctx, docker, containerID, dbPath, query)
		if err != nil {
			return dbSnapshotData{}, err
		}
		if err := parseSQLiteSnapshotData(countOutput, tables, counts, &objects); err != nil {
			return dbSnapshotData{}, err
		}
	}
	tableNames := make([]string, 0, len(tables))
	for table := range tables {
		tableNames = append(tableNames, table)
	}
	sort.Strings(tableNames)
	data := dbSnapshotData{Objects: objects}
	for _, table := range tableNames {
		count, ok := counts[table]
		if !ok {
			return dbSnapshotData{}, fmt.Errorf("sqlite manifest missing row count for table %q", table)
		}
		data.Tables = append(data.Tables, dbTableCount{Schema: "main", Table: table, Count: count})
	}
	return data, nil
}

func validateSQLiteManifest(manifest *s3store.VerificationManifest) error {
	if err := s3store.ValidateVerificationManifest("sqlite", manifest); err != nil {
		return err
	}
	if manifest.Version != 2 {
		return fmt.Errorf("sqlite verification manifest must be version 2, got %d", manifest.Version)
	}
	return nil
}

// VerifySQLiteDatabase checks integrity, query health, and manifest contents.
func VerifySQLiteDatabase(ctx context.Context, docker *dockerx.Client, containerID, dbPath string, manifest *s3store.VerificationManifest) error {
	return VerifySQLiteDatabaseForSource(ctx, docker, containerID, dbPath, "", manifest)
}

// VerifySQLiteDatabaseOnline checks a live database after an online restore.
// Exact manifest row counts/objects are verified on the staged copy before
// mutation; the live service may write concurrently immediately after .restore.
func VerifySQLiteDatabaseOnline(ctx context.Context, docker *dockerx.Client, containerID, dbPath string) error {
	if err := sqliteSelectOne(ctx, docker, containerID, dbPath); err != nil {
		return err
	}
	return sqliteIntegrityCheck(ctx, docker, containerID, dbPath)
}

// VerifySQLiteDatabaseForSource verifies a sqlite database copied from sourcePath.
func VerifySQLiteDatabaseForSource(ctx context.Context, docker *dockerx.Client, containerID, actualPath, sourcePath string, manifest *s3store.VerificationManifest) error {
	if err := validateSQLiteManifest(manifest); err != nil {
		return fmt.Errorf("invalid verification manifest for sqlite database %s (source %s): %w", actualPath, sourcePath, err)
	}
	if err := sqliteSelectOne(ctx, docker, containerID, actualPath); err != nil {
		return err
	}
	if err := sqliteIntegrityCheck(ctx, docker, containerID, actualPath); err != nil {
		return err
	}
	data, err := captureSQLiteSnapshot(ctx, docker, containerID, actualPath)
	if err != nil {
		return fmt.Errorf("capture sqlite manifest for %s: %w", actualPath, err)
	}
	actual := buildDatabaseManifest("sqlite", "main", 2, "", data)
	return compareDatabaseManifest(manifest, actual.Tables, actual.Objects)
}

type sqliteMount struct {
	source      string
	kind        string
	volumeName  string
	hostPath    string
	destination string
}

type sqliteHelper struct {
	docker      *dockerx.Client
	containerID string
	mount       sqliteMount
}

func (h *sqliteHelper) remove(ctx context.Context) {
	if h == nil || h.docker == nil || h.containerID == "" {
		return
	}
	cleanupCtx, cancel := freshCleanupContext(ctx)
	defer cancel()
	_ = h.docker.RemoveContainer(cleanupCtx, h.containerID)
}

func validateSQLiteHostPath(value string) error {
	if !filepath.IsAbs(value) {
		return fmt.Errorf("sqlite host_path %q must be absolute", value)
	}
	if filepath.Clean(value) != value || filepath.Clean(value) == "/" {
		return fmt.Errorf("sqlite host_path %q must be a clean non-root path", value)
	}
	if strings.ContainsRune(value, ',') || strings.IndexFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("sqlite host_path %q must not contain commas or control characters", value)
	}
	return nil
}

func resolveSQLiteMount(ctx context.Context, runtime Runtime, driver config.DriverConfig, appContainerID string) (sqliteMount, error) {
	if err := validateSQLitePath(driver.Path); err != nil {
		return sqliteMount{}, err
	}
	parent := pathpkg.Dir(driver.Path)
	var inspect *dockerx.ContainerInspect
	if appContainerID != "" {
		var err error
		inspect, err = runtime.Docker.InspectContainer(ctx, appContainerID)
		if err != nil {
			return sqliteMount{}, fmt.Errorf("inspect app container %s: %w", appContainerID, err)
		}
	}
	if driver.HostPath != "" {
		return resolveSQLiteHostPathMount(driver, inspect, parent)
	}
	if inspect != nil {
		return resolveSQLiteInspectMount(ctx, runtime, driver, inspect, parent)
	}
	if driver.Volume == "" {
		return sqliteMount{}, fmt.Errorf("sqlite driver requires volume or host_path when the app container is absent")
	}
	volumeName, err := resolveSQLiteAbsentVolume(ctx, runtime, driver.Volume)
	if err != nil {
		return sqliteMount{}, err
	}
	return sqliteVolumeMount(ctx, runtime.Docker, volumeName, parent)
}

func resolveSQLiteMountForCleanup(ctx context.Context, runtime Runtime, driver config.DriverConfig) (sqliteMount, error) {
	mount, err := resolveSQLiteMount(ctx, runtime, driver, "")
	if err == nil {
		return mount, nil
	}
	if runtime.UC == nil {
		return sqliteMount{}, err
	}
	services, listErr := runtime.UC.ListServices(ctx)
	if listErr != nil {
		return sqliteMount{}, err
	}
	container, resolveErr := uncloudx.ResolveContainerAnyState(services, driver.Service, driver.Host, driver.Primary)
	if resolveErr != nil {
		return sqliteMount{}, err
	}
	return resolveSQLiteMount(ctx, runtime, driver, container.ID)
}

func resolveSQLiteHostPathMount(driver config.DriverConfig, inspect *dockerx.ContainerInspect, parent string) (sqliteMount, error) {
	if err := validateSQLiteHostPath(driver.HostPath); err != nil {
		return sqliteMount{}, err
	}
	if inspect != nil {
		index, ok := findSQLiteInspectMount(inspect, parent)
		if !ok {
			return sqliteMount{}, fmt.Errorf("sqlite host_path parent %s is not a mount destination in app container", parent)
		}
		mount := inspect.Mounts[index]
		if mount.Type != "bind" || filepath.Clean(mount.Source) != filepath.Clean(driver.HostPath) {
			return sqliteMount{}, fmt.Errorf("sqlite host_path %s does not match app container bind mount %s at %s", driver.HostPath, mount.Source, parent)
		}
	}
	if err := requireHostDirectory(driver.HostPath, "sqlite host_path"); err != nil {
		return sqliteMount{}, err
	}
	return sqliteMount{source: driver.HostPath, kind: "bind", hostPath: driver.HostPath, destination: parent}, nil
}

func resolveSQLiteInspectMount(ctx context.Context, runtime Runtime, driver config.DriverConfig, inspect *dockerx.ContainerInspect, parent string) (sqliteMount, error) {
	index, ok := findSQLiteInspectMount(inspect, parent)
	if !ok {
		return sqliteMount{}, fmt.Errorf("sqlite database parent %s is not an exact mount destination in app container", parent)
	}
	mount := inspect.Mounts[index]
	switch mount.Type {
	case "bind":
		if driver.Volume != "" {
			return sqliteMount{}, fmt.Errorf("sqlite driver declares volume %q but app container mount at %s is a bind mount", driver.Volume, parent)
		}
		if err := requireHostDirectory(mount.Source, "sqlite bind mount source"); err != nil {
			return sqliteMount{}, err
		}
		return sqliteMount{source: mount.Source, kind: "bind", hostPath: mount.Source, destination: parent}, nil
	case "volume", "":
		if mount.Name == "" {
			return sqliteMount{}, fmt.Errorf("sqlite volume mount at %s has no volume name", parent)
		}
		if driver.Volume != "" {
			if _, err := resolveDeclaredVolumeName([]string{mount.Name}, driver.Volume); err != nil {
				return sqliteMount{}, err
			}
		}
		return sqliteVolumeMount(ctx, runtime.Docker, mount.Name, parent)
	default:
		return sqliteMount{}, fmt.Errorf("sqlite mount at %s has unsupported type %q", parent, mount.Type)
	}
}

func findSQLiteInspectMount(inspect *dockerx.ContainerInspect, parent string) (int, bool) {
	cleanedParent := pathpkg.Clean(parent)
	for index, mount := range inspect.Mounts {
		if pathpkg.Clean(mount.Destination) == cleanedParent {
			return index, true
		}
	}
	return -1, false
}

func requireHostDirectory(path, label string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%s %s: %w", label, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%s %s must be a non-symlink directory", label, path)
	}
	return nil
}

func sqliteVolumeMount(ctx context.Context, docker *dockerx.Client, volumeName, parent string) (sqliteMount, error) {
	if docker == nil {
		return sqliteMount{}, fmt.Errorf("docker client unavailable")
	}
	volume, err := docker.InspectVolume(ctx, volumeName)
	if err != nil {
		return sqliteMount{}, fmt.Errorf("inspect sqlite volume %s: %w", volumeName, err)
	}
	if volume.Mountpoint == "" {
		return sqliteMount{}, fmt.Errorf("sqlite volume %s has empty mountpoint", volumeName)
	}
	if err := requireHostDirectory(volume.Mountpoint, "sqlite volume mountpoint"); err != nil {
		return sqliteMount{}, err
	}
	return sqliteMount{source: volumeName, kind: "volume", volumeName: volumeName, hostPath: volume.Mountpoint, destination: parent}, nil
}

func resolveSQLiteAbsentVolume(ctx context.Context, runtime Runtime, declared string) (string, error) {
	if runtime.Docker == nil {
		return "", fmt.Errorf("docker client unavailable to resolve sqlite volume %q", declared)
	}
	if _, err := runtime.Docker.InspectVolume(ctx, declared); err == nil {
		return declared, nil
	}
	if runtime.UC != nil {
		return resolveAbsentServiceVolume(ctx, runtime, declared)
	}
	names, err := listDockerVolumeNames(ctx, runtime.Docker)
	if err != nil {
		return "", fmt.Errorf("resolve sqlite volume %q: %w", declared, err)
	}
	matches := matchingDeclaredVolumes(names, declared)
	if len(matches) == 0 {
		return "", fmt.Errorf("declared sqlite volume %q does not match any existing docker volume", declared)
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("declared sqlite volume %q is ambiguous: matches %v", declared, matches)
	}
	return matches[0], nil
}

func startSQLiteHelper(ctx context.Context, runtime Runtime, driver config.DriverConfig, mount sqliteMount, runID string) (*sqliteHelper, error) {
	if runtime.Docker == nil {
		return nil, fmt.Errorf("docker client unavailable")
	}
	image := strings.TrimSpace(driver.HelperImage)
	if image == "" {
		image = config.DefaultSQLiteHelperImage
	}
	if err := s3store.ValidateImageReference(image); err != nil {
		return nil, fmt.Errorf("sqlite helper image %q is invalid: %w", image, err)
	}
	mountArg, err := sqliteHelperMountArg(mount)
	if err != nil {
		return nil, err
	}
	exists, err := runtime.Docker.ImageExists(ctx, image)
	if err != nil {
		return nil, err
	}
	if !exists {
		if err := runtime.Docker.PullImage(ctx, image); err != nil {
			return nil, fmt.Errorf("pull sqlite helper image %s: %w", image, err)
		}
	}
	if strings.TrimSpace(runID) == "" {
		runID = "unknown"
	}
	args := []string{
		"--rm", "--user", "0:0",
		"--label", "fudge.managed=sqlite-helper",
		"--label", "fudge.run=" + runID,
		"--entrypoint", "sh",
		"--mount", mountArg,
		image, "-c", fmt.Sprintf("sleep %d", sqliteHelperSleepSeconds(ctx)),
	}
	containerID, err := runtime.Docker.ContainerRun(ctx, args)
	if err != nil {
		return nil, fmt.Errorf("start sqlite helper container: %w", err)
	}
	if strings.TrimSpace(containerID) == "" {
		return nil, fmt.Errorf("start sqlite helper container returned empty container ID")
	}
	return &sqliteHelper{docker: runtime.Docker, containerID: containerID, mount: mount}, nil
}

func sqliteHelperMountArg(mount sqliteMount) (string, error) {
	if mount.destination == "" || strings.ContainsRune(mount.destination, ',') || strings.IndexByte(mount.destination, 0) >= 0 {
		return "", fmt.Errorf("sqlite helper mount destination %q is invalid", mount.destination)
	}
	switch mount.kind {
	case "volume":
		if mount.volumeName == "" || strings.ContainsAny(mount.volumeName, ",\x00") {
			return "", fmt.Errorf("sqlite helper volume name %q is invalid", mount.volumeName)
		}
		return "type=volume,source=" + mount.volumeName + ",target=" + mount.destination, nil
	case "bind":
		if mount.hostPath == "" || strings.ContainsRune(mount.hostPath, ',') || strings.IndexByte(mount.hostPath, 0) >= 0 {
			return "", fmt.Errorf("sqlite helper bind source %q is invalid", mount.hostPath)
		}
		return "type=bind,source=" + mount.hostPath + ",target=" + mount.destination, nil
	default:
		return "", fmt.Errorf("sqlite helper mount kind %q is unsupported", mount.kind)
	}
}

func sqliteHelperSleepSeconds(ctx context.Context) int64 {
	const maxLifetime = 24*time.Hour + 5*time.Minute
	lifetime := maxLifetime
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline) + 5*time.Minute
		if remaining < lifetime {
			lifetime = remaining
		}
	}
	if lifetime < time.Minute {
		lifetime = time.Minute
	}
	return int64(lifetime / time.Second)
}

type sqliteFileMetadata struct {
	uid  uint32
	gid  uint32
	mode uint32
}

func sqliteStatPath(ctx context.Context, docker *dockerx.Client, containerID, path string) (sqliteFileMetadata, error) {
	if docker == nil {
		return sqliteFileMetadata{}, fmt.Errorf("docker client unavailable")
	}
	result, err := docker.Exec(ctx, containerID, []string{"stat", "-c", "%u %g %a", path}, nil)
	if err != nil {
		return sqliteFileMetadata{}, err
	}
	if result.ExitCode != 0 {
		return sqliteFileMetadata{}, commandFailureError("stat sqlite path failed", result.ExitCode, result.Stderr)
	}
	fields := strings.Fields(result.RawStdout)
	if len(fields) < 3 {
		return sqliteFileMetadata{}, fmt.Errorf("stat sqlite path %s returned unexpected output %q", path, result.RawStdout)
	}
	uid, err := strconv.ParseUint(fields[0], 10, 32)
	if err != nil {
		return sqliteFileMetadata{}, fmt.Errorf("parse sqlite path uid %q: %w", fields[0], err)
	}
	gid, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return sqliteFileMetadata{}, fmt.Errorf("parse sqlite path gid %q: %w", fields[1], err)
	}
	mode, err := strconv.ParseUint(fields[2], 8, 32)
	if err != nil {
		return sqliteFileMetadata{}, fmt.Errorf("parse sqlite path mode %q: %w", fields[2], err)
	}
	return sqliteFileMetadata{uid: uint32(uid), gid: uint32(gid), mode: uint32(mode)}, nil
}

func sqliteVerifyDeclaredOwnership(ctx context.Context, docker *dockerx.Client, containerID, path string, driver config.DriverConfig) error {
	if driver.Owner == "" && driver.Mode == "" {
		return nil
	}
	meta, err := sqliteStatPath(ctx, docker, containerID, path)
	if err != nil {
		return fmt.Errorf("verify sqlite target ownership: %w", err)
	}
	if driver.Owner != "" {
		uid, gid, err := parsePathOwner(driver.Owner)
		if err != nil {
			return err
		}
		if meta.uid != uid || meta.gid != gid {
			return fmt.Errorf("sqlite target owner is %d:%d, declared owner is %s", meta.uid, meta.gid, driver.Owner)
		}
	}
	if driver.Mode != "" {
		mode, err := parsePathMode(driver.Mode)
		if err != nil {
			return err
		}
		if meta.mode != mode {
			return fmt.Errorf("sqlite target mode is %04o, declared mode is %s", meta.mode, driver.Mode)
		}
	}
	return nil
}

func sqliteApplyOwnership(ctx context.Context, docker *dockerx.Client, containerID, dbPath, owner, mode string) error {
	uid, gid, err := parsePathOwner(owner)
	if err != nil {
		return err
	}
	modeValue, err := parsePathMode(mode)
	if err != nil {
		return err
	}
	for _, path := range sqlitePathSet(dbPath) {
		symlink, err := sqliteShellTest(ctx, docker, containerID, "-L "+shellQuote(path))
		if err != nil {
			return err
		}
		if symlink {
			return fmt.Errorf("sqlite path %s must not be a symlink", path)
		}
		exists, err := sqlitePathExists(ctx, docker, containerID, path)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		result, err := docker.Exec(ctx, containerID, []string{"chown", fmt.Sprintf("%d:%d", uid, gid), "--", path}, nil)
		if err != nil {
			return err
		}
		if result.ExitCode != 0 {
			return commandFailureError("chown sqlite path failed", result.ExitCode, result.Stderr)
		}
		result, err = docker.Exec(ctx, containerID, []string{"chmod", fmt.Sprintf("%04o", modeValue), "--", path}, nil)
		if err != nil {
			return err
		}
		if result.ExitCode != 0 {
			return commandFailureError("chmod sqlite path failed", result.ExitCode, result.Stderr)
		}
	}
	return nil
}

func sqliteFreshOwnership(driver config.DriverConfig) (string, string) {
	owner := driver.Owner
	if owner == "" {
		owner = "0:0"
	}
	mode := driver.Mode
	if mode == "" {
		mode = "0644"
	}
	return owner, mode
}

func sqliteTargetExists(ctx context.Context, docker *dockerx.Client, containerID, target string) (bool, error) {
	parentExists, err := sqliteShellTest(ctx, docker, containerID, "-d "+shellQuote(pathpkg.Dir(target)))
	if err != nil {
		return false, err
	}
	if !parentExists {
		return false, fmt.Errorf("sqlite target parent directory %s does not exist", pathpkg.Dir(target))
	}
	symlink, err := sqliteShellTest(ctx, docker, containerID, "-L "+shellQuote(target))
	if err != nil {
		return false, err
	}
	if symlink {
		return false, fmt.Errorf("sqlite target %s must not be a symlink", target)
	}
	exists, err := sqlitePathExists(ctx, docker, containerID, target)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}
	regular, err := sqliteShellTest(ctx, docker, containerID, "-f "+shellQuote(target))
	if err != nil {
		return false, err
	}
	if !regular {
		return false, fmt.Errorf("sqlite target %s must be a regular file", target)
	}
	return true, nil
}

func sqlitePathsSize(ctx context.Context, docker *dockerx.Client, containerID, dbPath string) (int64, error) {
	var total int64
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-journal"} {
		exists, err := sqlitePathExists(ctx, docker, containerID, path)
		if err != nil {
			return 0, err
		}
		if !exists {
			continue
		}
		size, err := sqliteFileSize(ctx, docker, containerID, path)
		if err != nil {
			return 0, err
		}
		total = satAddInt64(total, size)
	}
	return total, nil
}

func sqliteManifestTableName(key string) (string, error) {
	const prefix = `"main".`
	if !strings.HasPrefix(key, prefix) {
		return "", fmt.Errorf("sqlite manifest table key %q is not in main schema", key)
	}
	quoted := strings.TrimPrefix(key, prefix)
	if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
		return "", fmt.Errorf("sqlite manifest table key %q is not quoted", key)
	}
	return strings.ReplaceAll(quoted[1:len(quoted)-1], `""`, `"`), nil
}

func sqliteVerifyManifestTables(ctx context.Context, docker *dockerx.Client, containerID, dbPath string, manifest *s3store.VerificationManifest) error {
	if manifest == nil || len(manifest.Tables) == 0 {
		return nil
	}
	output, err := sqliteQuery(ctx, docker, containerID, dbPath, "SELECT 'T|' || hex(name) FROM main.sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*';")
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, line := range nonEmptyLines(output) {
		if !strings.HasPrefix(line, "T|") {
			continue
		}
		name, err := decodeSQLiteHex(strings.TrimPrefix(line, "T|"))
		if err != nil {
			return err
		}
		present[name] = true
	}
	for key := range manifest.Tables {
		table, err := sqliteManifestTableName(key)
		if err != nil {
			return err
		}
		if !present[table] {
			return fmt.Errorf("sqlite restored database %s is missing manifest table %q", dbPath, table)
		}
	}
	return nil
}

// VerifySQLiteDatabaseRestored verifies a restored live database without
// reasserting row counts that a started service may change concurrently.
func VerifySQLiteDatabaseRestored(ctx context.Context, docker *dockerx.Client, containerID, dbPath string, manifest *s3store.VerificationManifest) error {
	if err := validateSQLiteManifest(manifest); err != nil {
		return fmt.Errorf("invalid verification manifest for sqlite database %s: %w", dbPath, err)
	}
	if err := sqliteSelectOne(ctx, docker, containerID, dbPath); err != nil {
		return err
	}
	if err := sqliteIntegrityCheck(ctx, docker, containerID, dbPath); err != nil {
		return err
	}
	return sqliteVerifyManifestTables(ctx, docker, containerID, dbPath, manifest)
}

func sqliteWarnSiblingFiles(ctx context.Context, docker *dockerx.Client, containerID, dbPath, componentName string, warn func(string, ...any)) {
	if warn == nil {
		return
	}
	parent := pathpkg.Dir(dbPath)
	script := "ls -A " + shellQuote(parent)
	result, err := docker.ExecShell(ctx, containerID, script, nil)
	if err != nil || result.ExitCode != 0 {
		return
	}
	base := pathpkg.Base(dbPath)
	allowed := map[string]bool{base: true, base + "-wal": true, base + "-shm": true, base + "-journal": true}
	extras := []string{}
	for _, line := range nonEmptyLines(result.RawStdout) {
		name := strings.TrimSpace(line)
		if name != "" && !allowed[name] {
			extras = append(extras, name)
		}
	}
	if len(extras) > 0 {
		warn("sqlite driver %q: database directory %s contains sibling entries not backed up by the sqlite driver: %s", componentName, parent, strings.Join(extras, ", "))
	}
}

func dumpSQLite(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, container uncloudx.ContainerInfo, runID string, tags []string, record *s3store.ComponentRecord) error {
	if err := validateSQLitePath(driver.Path); err != nil {
		return fmt.Errorf("sqlite driver %q: %w", componentName, err)
	}
	if strings.TrimSpace(driver.Image) == "" {
		return fmt.Errorf("sqlite driver %q requires a configured image", componentName)
	}
	if err := s3store.ValidateImageReference(driver.Image); err != nil {
		return fmt.Errorf("sqlite driver %q image %q is invalid: %w", componentName, driver.Image, err)
	}
	appImage := driver.Image
	if container.ID != "" {
		inspect, err := runtime.Docker.InspectContainer(ctx, container.ID)
		if err != nil {
			return fmt.Errorf("inspect container %s: %w", container.ID, err)
		}
		registerContainerSecrets(inspect)
		if inspect.Config.Image != driver.Image {
			return fmt.Errorf("component %q container image %q does not match configured image %q", componentName, inspect.Config.Image, driver.Image)
		}
		appImage = inspect.Config.Image
	}
	mount, err := resolveSQLiteMount(ctx, runtime, driver, container.ID)
	if err != nil {
		return fmt.Errorf("resolve sqlite mount: %w", err)
	}
	helper, err := startSQLiteHelper(ctx, runtime, driver, mount, runID)
	if err != nil {
		return err
	}
	defer helper.remove(ctx)
	return sqliteDumpFromHelper(ctx, runtime, componentName, driver, helper, mount, runID, tags, record, appImage)
}

func sqliteDumpFromHelper(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, helper *sqliteHelper, mount sqliteMount, runID string, tags []string, record *s3store.ComponentRecord, appImage string) error {
	if err := requireSQLiteExistingFile(ctx, helper.docker, helper.containerID, driver.Path); err != nil {
		return fmt.Errorf("sqlite source precheck: %w", err)
	}
	if err := sqliteVerifyDeclaredOwnership(ctx, helper.docker, helper.containerID, driver.Path, driver); err != nil {
		return err
	}
	sqliteWarnSiblingFiles(ctx, helper.docker, helper.containerID, driver.Path, componentName, runtime.Warn)
	version, err := sqliteVersion(ctx, helper.docker, helper.containerID, driver.Path)
	if err != nil {
		return err
	}
	tempPath := pathpkg.Join(pathpkg.Dir(driver.Path), databaseObjectName("fudge_tmp_", componentName, runID))
	if err := requireSQLitePathsAbsent(ctx, helper.docker, helper.containerID, tempPath); err != nil {
		return err
	}
	sourceSize, err := sqlitePathsSize(ctx, helper.docker, helper.containerID, driver.Path)
	if err != nil {
		return fmt.Errorf("sqlite source size: %w", err)
	}
	if err := checkDiskSpace(mount.hostPath, sqliteBackupDiskRequired(sourceSize)); err != nil {
		return fmt.Errorf("sqlite backup disk space: %w", err)
	}
	defer func() {
		cleanupCtx, cancel := freshCleanupContext(ctx)
		defer cancel()
		_ = removeSQLitePaths(cleanupCtx, helper.docker, helper.containerID, tempPath)
	}()
	if err := sqliteCheckpoint(ctx, helper.docker, helper.containerID, driver.Path, "PASSIVE"); err != nil {
		return err
	}
	if err := sqliteBackupCopy(ctx, helper.docker, helper.containerID, driver.Path, tempPath); err != nil {
		return err
	}
	if err := sqliteIntegrityCheck(ctx, helper.docker, helper.containerID, tempPath); err != nil {
		return err
	}
	data, err := captureSQLiteSnapshot(ctx, helper.docker, helper.containerID, tempPath)
	if err != nil {
		return fmt.Errorf("capture sqlite manifest: %w", err)
	}
	size, err := sqliteFileSize(ctx, helper.docker, helper.containerID, tempPath)
	if err != nil {
		return fmt.Errorf("sqlite copy size: %w", err)
	}
	pipeline, err := streamDumpToRestic(ctx, runtime, helper.containerID, []string{"sh", "-c", "exec cat " + shellQuote(tempPath)}, "db.sqlite", tags)
	if err != nil {
		return err
	}
	record.Database = driver.Path
	record.DBEngine = "sqlite"
	record.DBVersion = version
	record.Image = appImage
	record.SnapshotID = pipeline.snapshotID
	record.UncompressedBytes = &size
	record.Manifest = buildDatabaseManifest("sqlite", "main", 2, pipeline.sha256, data)
	return nil
}

func preflightSQLite(ctx context.Context, runtime Runtime, driver config.DriverConfig, source s3store.ComponentRecord, inspect *dockerx.ContainerInspect, outcome *PreflightOutcome, allowMajorVersionUpgrade bool, profile string) error {
	if err := validateSQLitePath(driver.Path); err != nil {
		return err
	}
	if strings.TrimSpace(driver.Image) == "" {
		return fmt.Errorf("sqlite driver requires a configured image")
	}
	if inspect != nil && inspect.Config.Image != driver.Image {
		return fmt.Errorf("container image %q does not match configured image %q", inspect.Config.Image, driver.Image)
	}
	if inspect != nil {
		outcome.Image = inspect.Config.Image
	} else {
		outcome.Image = driver.Image
	}
	mount, err := resolveSQLiteMount(ctx, runtime, driver, outcome.ContainerID)
	if err != nil {
		return err
	}
	helper, err := startSQLiteHelper(ctx, runtime, driver, mount, "preflight")
	if err != nil {
		return err
	}
	defer helper.remove(ctx)
	version, err := sqliteTargetVersion(ctx, helper.docker, helper.containerID)
	if err != nil {
		return err
	}
	outcome.DBVersion = version
	if err := checkVersionCompatibility(source.DBVersion, version, "sqlite", allowMajorVersionUpgrade); err != nil {
		return err
	}
	exists, err := sqliteTargetExists(ctx, helper.docker, helper.containerID, driver.Path)
	if err != nil {
		return err
	}
	outcome.Database = driver.Path
	outcome.Path = driver.Path
	outcome.StagingRoot = mount.hostPath
	outcome.Mountpoint = mount.hostPath
	if mount.kind == "volume" {
		outcome.VolumeName = mount.volumeName
	}
	if !exists {
		if profile != config.ProfileRecover {
			return fmt.Errorf("sqlite target %s does not exist", driver.Path)
		}
		outcome.TargetAbsent = true
		outcome.TargetSize = 0
		return nil
	}
	outcome.TargetAbsent = false
	size, err := sqlitePathsSize(ctx, helper.docker, helper.containerID, driver.Path)
	if err != nil {
		return err
	}
	outcome.TargetSize = size
	return nil
}

func sqliteRestoreTarget(driver config.DriverConfig, outcome *PreflightOutcome) (string, error) {
	target := driver.Path
	if target == "" && outcome != nil {
		target = outcome.Path
	}
	if err := validateSQLitePath(target); err != nil {
		return "", err
	}
	return target, nil
}

func restoreSQLite(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, opts RestoreOptions, result RestoreOutcome) (RestoreOutcome, error) {
	if err := validateSQLiteManifest(source.Manifest); err != nil {
		return result, fmt.Errorf("component %q snapshot manifest invalid: %w", componentName, err)
	}
	target, err := sqliteRestoreTarget(driver, outcome)
	if err != nil {
		return result, err
	}
	if outcome == nil {
		return result, fmt.Errorf("component %q sqlite restore requires preflight outcome", componentName)
	}
	helper, err := sqliteOpenRestoreHelper(ctx, runtime, driver, source, outcome, opts)
	if err != nil {
		return result, err
	}
	defer helper.remove(ctx)
	tempPath := pathpkg.Join(pathpkg.Dir(target), databaseObjectName("fudge_tmp_", componentName, opts.OperationID))
	defer func() {
		cleanupCtx, cancel := freshCleanupContext(ctx)
		defer cancel()
		_ = removeSQLitePaths(cleanupCtx, helper.docker, helper.containerID, tempPath)
	}()
	staged, err := sqliteStageRestore(ctx, runtime, componentName, driver, source, outcome, opts, target, helper)
	if err != nil {
		return result, err
	}
	if staged.exists {
		safetyResource := SafetyResource(componentName, driver.Type, outcome, opts.OperationID)
		if err := recordSafety(opts, &result, safetyResource); err != nil {
			return result, err
		}
		if err := createSQLiteSafetyCopy(ctx, helper.docker, helper.containerID, target, staged.safetyPath); err != nil {
			result.SafetyCopy = ""
			result.SafetyRetained = false
			return result, err
		}
	}
	if err := sqliteBeginRestoreMutation(ctx, opts, helper, staged, &result); err != nil {
		return result, err
	}
	if err := sqliteRestoreOnline(ctx, helper.docker, helper.containerID, target, staged.tempPath); err != nil {
		return sqliteRestorePostMutationFailure(result, target, staged.safetyPath, staged.exists, err)
	}
	if err := sqliteApplyOwnership(ctx, helper.docker, helper.containerID, target, staged.owner, staged.mode); err != nil {
		return sqliteRestorePostMutationFailure(result, target, staged.safetyPath, staged.exists, err)
	}
	checkOutcome := *outcome
	checkOutcome.Path = target
	checkOutcome.Database = target
	checkOutcome.Manifest = source.Manifest
	check := s3store.CheckResult{Component: componentName, Driver: "sqlite"}
	if err := checkSQLiteOnHelper(ctx, helper.docker, componentName, driver, &checkOutcome, helper.containerID, &check); err != nil {
		return sqliteRestorePostMutationFailure(result, target, staged.safetyPath, staged.exists, err)
	}
	result.Checks = append(result.Checks, check)
	return sqliteFinishRestoreResult(ctx, helper, result, target, staged.safetyPath, staged.exists, opts)
}

type sqliteStagedRestore struct {
	tempPath   string
	safetyPath string
	owner      string
	mode       string
	exists     bool
}

func sqliteOpenRestoreHelper(ctx context.Context, runtime Runtime, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, opts RestoreOptions) (*sqliteHelper, error) {
	if err := checkVersionCompatibility(source.DBVersion, outcome.DBVersion, "sqlite", opts.AllowMajorVersionUpgrade); err != nil {
		return nil, err
	}
	mount, err := resolveSQLiteMount(ctx, runtime, driver, outcome.ContainerID)
	if err != nil {
		return nil, fmt.Errorf("resolve sqlite restore mount: %w", err)
	}
	helper, err := startSQLiteHelper(ctx, runtime, driver, mount, firstNonEmpty(opts.RunID, opts.OperationID))
	if err != nil {
		return nil, err
	}
	helperVersion, err := sqliteTargetVersion(ctx, helper.docker, helper.containerID)
	if err != nil {
		helper.remove(ctx)
		return nil, err
	}
	if err := checkVersionCompatibility(source.DBVersion, helperVersion, "sqlite", opts.AllowMajorVersionUpgrade); err != nil {
		helper.remove(ctx)
		return nil, err
	}
	return helper, nil
}

func sqliteStageRestore(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, opts RestoreOptions, target string, helper *sqliteHelper) (sqliteStagedRestore, error) {
	if err := requireSQLiteRestoreQuiesced(ctx, runtime, driver, outcome, helper, target); err != nil {
		return sqliteStagedRestore{}, err
	}
	exists, err := sqliteTargetExists(ctx, helper.docker, helper.containerID, target)
	if err != nil {
		return sqliteStagedRestore{}, fmt.Errorf("sqlite target precheck: %w", err)
	}
	if !exists && opts.Profile != config.ProfileRecover {
		return sqliteStagedRestore{}, fmt.Errorf("sqlite target %s does not exist", target)
	}
	directory := pathpkg.Dir(target)
	staged := sqliteStagedRestore{
		tempPath:   pathpkg.Join(directory, databaseObjectName("fudge_tmp_", componentName, opts.OperationID)),
		safetyPath: pathpkg.Join(directory, databaseObjectName("fudge_safety_", componentName, opts.OperationID)),
		exists:     exists,
	}
	absenceBases := []string{staged.tempPath, staged.safetyPath}
	if !exists {
		absenceBases = append(absenceBases, target)
	}
	if err := requireSQLitePathsAbsent(ctx, helper.docker, helper.containerID, absenceBases...); err != nil {
		return sqliteStagedRestore{}, err
	}
	if err := streamSnapshotToDocker(ctx, runtime.Restic, source.SnapshotID, "/db.sqlite", runtime.Docker, helper.containerID, []string{"sh", "-c", "exec cat > " + shellQuote(staged.tempPath)}, source.Manifest.StreamSHA256); err != nil {
		return sqliteStagedRestore{}, err
	}
	if err := VerifySQLiteDatabaseForSource(ctx, helper.docker, helper.containerID, staged.tempPath, source.Database, source.Manifest); err != nil {
		return sqliteStagedRestore{}, fmt.Errorf("verify staged sqlite database: %w", err)
	}
	staged.owner, staged.mode, err = sqliteRestoreOwnership(ctx, helper.docker, helper.containerID, target, exists, driver)
	if err != nil {
		return sqliteStagedRestore{}, err
	}
	return staged, nil
}

func requireSQLiteRestoreQuiesced(ctx context.Context, runtime Runtime, driver config.DriverConfig, outcome *PreflightOutcome, helper *sqliteHelper, target string) error {
	quiesced := isQuiesced(runtime.Cfg, driver.Service)
	containerRunning := false
	if outcome != nil && outcome.ContainerID != "" {
		inspect, err := runtime.Docker.InspectContainer(ctx, outcome.ContainerID)
		if err != nil {
			return fmt.Errorf("sqlite restore: inspect service container %s: %w", outcome.ContainerID, err)
		}
		containerRunning = inspect.State.Running
	}
	active, err := sqliteActiveSidecarPaths(ctx, helper.docker, helper.containerID, target)
	if err != nil {
		return fmt.Errorf("sqlite restore: check WAL/SHM sidecars: %w", err)
	}
	if containerRunning && len(active) > 0 {
		return fmt.Errorf("sqlite restore refused: service %q container is running and active WAL/SHM file(s) %s exist for %s; add service %q to [quiesce].services or stop its container before restoring", driver.Service, strings.Join(active, ", "), target, driver.Service)
	}
	if containerRunning && !quiesced {
		return fmt.Errorf("sqlite restore refused: service %q is not quiesced; add it to [quiesce].services or stop its container before restoring %s", driver.Service, target)
	}
	if len(active) > 0 && runtime.Warn != nil {
		runtime.Warn("sqlite driver %q: restoring %s while WAL/SHM sidecar file(s) exist: %s", driver.Service, target, strings.Join(active, ", "))
	}
	return nil
}

func sqliteActiveSidecarPaths(ctx context.Context, docker *dockerx.Client, containerID, dbPath string) ([]string, error) {
	active := []string{}
	for _, suffix := range []string{"-wal", "-shm"} {
		path := dbPath + suffix
		exists, err := sqlitePathExists(ctx, docker, containerID, path)
		if err != nil {
			return nil, err
		}
		if exists {
			active = append(active, path)
		}
	}
	return active, nil
}

func sqliteBeginRestoreMutation(ctx context.Context, opts RestoreOptions, helper *sqliteHelper, staged sqliteStagedRestore, result *RestoreOutcome) error {
	if err := beginMutation(opts, result); err != nil {
		if staged.exists {
			cleanupCtx, cancel := freshCleanupContext(ctx)
			removeErr := removeSQLitePaths(cleanupCtx, helper.docker, helper.containerID, staged.safetyPath)
			cancel()
			if removeErr != nil {
				return fmt.Errorf("%w (remove sqlite safety copy failed: %v)", err, removeErr)
			}
		}
		result.SafetyCopy = ""
		result.SafetyRetained = false
		return err
	}
	return nil
}

func sqliteFinishRestoreResult(ctx context.Context, helper *sqliteHelper, result RestoreOutcome, target, safetyPath string, hasSafety bool, opts RestoreOptions) (RestoreOutcome, error) {
	if !hasSafety {
		result.SafetyRetained = false
		result.Detail = fmt.Sprintf("restored sqlite database %s (fresh target created; no prior safety copy existed)", target)
		return result, nil
	}
	if opts.RetainSafety {
		result.SafetyRetained = true
		result.Detail = fmt.Sprintf("restored sqlite database %s (safety copy %s retained)", target, safetyPath)
		return result, nil
	}
	if err := removeSQLitePaths(ctx, helper.docker, helper.containerID, safetyPath); err != nil {
		result.SafetyRetained = true
		return result, fmt.Errorf("remove sqlite safety copy %s: %w (safety copy %s retained)", safetyPath, err, safetyPath)
	}
	result.SafetyRetained = false
	result.Detail = fmt.Sprintf("restored sqlite database %s (safety copy %s removed after checks)", target, safetyPath)
	return result, nil
}

func sqliteRestoreOwnership(ctx context.Context, docker *dockerx.Client, containerID, target string, exists bool, driver config.DriverConfig) (string, string, error) {
	if !exists {
		owner, mode := sqliteFreshOwnership(driver)
		return owner, mode, nil
	}
	meta, err := sqliteStatPath(ctx, docker, containerID, target)
	if err != nil {
		return "", "", fmt.Errorf("stat sqlite target ownership: %w", err)
	}
	return fmt.Sprintf("%d:%d", meta.uid, meta.gid), fmt.Sprintf("%04o", meta.mode), nil
}

func createSQLiteSafetyCopy(ctx context.Context, docker *dockerx.Client, containerID, target, safetyPath string) error {
	if err := sqliteBackupCopy(ctx, docker, containerID, target, safetyPath); err != nil {
		cleanupCtx, cancel := freshCleanupContext(ctx)
		_ = removeSQLitePaths(cleanupCtx, docker, containerID, safetyPath)
		cancel()
		return fmt.Errorf("create sqlite safety copy %s: %w", safetyPath, err)
	}
	if err := sqliteIntegrityCheck(ctx, docker, containerID, safetyPath); err != nil {
		cleanupCtx, cancel := freshCleanupContext(ctx)
		_ = removeSQLitePaths(cleanupCtx, docker, containerID, safetyPath)
		cancel()
		return fmt.Errorf("verify sqlite safety copy %s: %w", safetyPath, err)
	}
	return nil
}

func sqliteRestoreOnline(ctx context.Context, docker *dockerx.Client, containerID, target, sourcePath string) error {
	result, err := sqliteExec(ctx, docker, containerID, "-batch", "-cmd", ".timeout 30000", target, ".restore '"+sourcePath+"'")
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return commandFailureError("sqlite online restore failed", result.ExitCode, result.Stderr)
	}
	return nil
}

func sqliteRestorePostMutationFailure(result RestoreOutcome, target, safetyPath string, hasSafety bool, err error) (RestoreOutcome, error) {
	if !hasSafety {
		result.SafetyRetained = false
		return result, fmt.Errorf("%w (sqlite target %s was created; no prior safety copy existed)", err, target)
	}
	result.SafetyRetained = true
	return result, fmt.Errorf("%w (safety copy %s retained)", err, safetyPath)
}

// RestoreSQLiteOffline streams a snapshot into a throwaway container target and verifies it.
func RestoreSQLiteOffline(ctx context.Context, runtime Runtime, containerID, targetPath string, source s3store.ComponentRecord) error {
	if err := validateSQLiteManifest(source.Manifest); err != nil {
		return fmt.Errorf("component %q snapshot manifest invalid: %w", source.Name, err)
	}
	if err := validateSQLitePath(source.Database); err != nil {
		return fmt.Errorf("component %q recorded sqlite database: %w", source.Name, err)
	}
	if err := validateSQLitePath(targetPath); err != nil {
		return err
	}
	if err := streamSnapshotToDocker(ctx, runtime.Restic, source.SnapshotID, "/db.sqlite", runtime.Docker, containerID, []string{"sh", "-c", "exec cat > " + shellQuote(targetPath)}, source.Manifest.StreamSHA256); err != nil {
		return err
	}
	return VerifySQLiteDatabaseForSource(ctx, runtime.Docker, containerID, targetPath, source.Database, source.Manifest)
}
