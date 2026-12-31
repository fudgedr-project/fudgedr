package drivers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// TreeManifest hashes every entry under root, including the root directory
// metadata, every entry's mode and ownership (uid/gid), and hardlink grouping,
// using manifest version 6. Special files (FIFOs, sockets, device nodes) are
// rejected fail-closed.
func TreeManifest(root string) (*s3store.VerificationManifest, error) {
	return treeManifestForVersion(root, 6)
}

func treeManifestForVersion(root string, version int) (*s3store.VerificationManifest, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink root %s", root)
	}
	manifest := &s3store.VerificationManifest{Version: version}
	aggregate := sha256.New()
	var contentHash hash.Hash
	var content io.Writer
	if version >= 3 {
		contentHash = sha256.New()
		content = contentHash
	}
	if !info.IsDir() {
		return singleFileManifest(root, info, aggregate, content, contentHash, version)
	}
	if version >= 5 {
		appendTreeDirectory(aggregate, content, ".", info, version)
	}
	paths, dirCount, err := collectTreePaths(root)
	if err != nil {
		return nil, err
	}
	var hardlinks map[hardlinkKey][]string
	if version >= 6 {
		hardlinks = map[hardlinkKey][]string{}
	}
	for _, path := range paths {
		if err := appendTreeManifestEntry(aggregate, content, root, path, manifest, version, hardlinks); err != nil {
			return nil, err
		}
	}
	manifest.HardlinkGroups = buildHardlinkGroups(hardlinks)
	appendTreeHardlinkSection(aggregate, content, manifest.HardlinkGroups, version)
	manifest.Empty = manifest.FileCount == 0 && dirCount == 0
	manifest.TreeHash = hex.EncodeToString(aggregate.Sum(nil))
	if contentHash != nil {
		manifest.TreeContentHash = hex.EncodeToString(contentHash.Sum(nil))
	}
	return manifest, nil
}

func singleFileManifest(root string, info os.FileInfo, aggregate hash.Hash, content io.Writer, contentHash hash.Hash, version int) (*s3store.VerificationManifest, error) {
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("unsupported file type at %s", root)
	}
	fileHash, err := hashFile(root)
	if err != nil {
		return nil, err
	}
	if version >= 3 {
		mode, uid, gid := fileOwnership(info, version)
		fmt.Fprintf(aggregate, ".\x00%d\x00%s\x00%o\x00%d\x00%d\n", info.Size(), fileHash, mode, uid, gid)
		if content != nil {
			fmt.Fprintf(content, ".\x00%d\x00%s\x00%o\n", info.Size(), fileHash, mode)
		}
	} else {
		fmt.Fprintf(aggregate, ".\x00%d\x00%s\n", info.Size(), fileHash)
	}
	appendTreeHardlinkSection(aggregate, content, nil, version)
	manifest := &s3store.VerificationManifest{
		Version: version, FileCount: 1, TotalBytes: info.Size(), TreeHash: hex.EncodeToString(aggregate.Sum(nil)),
	}
	if contentHash != nil {
		manifest.TreeContentHash = hex.EncodeToString(contentHash.Sum(nil))
	}
	return manifest, nil
}

type hardlinkKey struct {
	dev uint64
	ino uint64
}

func recordTreeHardlink(hardlinks map[hardlinkKey][]string, relative string, info os.FileInfo) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink <= 1 {
		return
	}
	key := hardlinkKey{dev: uint64(stat.Dev), ino: uint64(stat.Ino)}
	hardlinks[key] = append(hardlinks[key], relative)
}

func buildHardlinkGroups(hardlinks map[hardlinkKey][]string) [][]string {
	if len(hardlinks) == 0 {
		return nil
	}
	groups := make([][]string, 0, len(hardlinks))
	for _, paths := range hardlinks {
		if len(paths) < 2 {
			continue
		}
		group := append([]string(nil), paths...)
		sort.Strings(group)
		groups = append(groups, group)
	}
	if len(groups) == 0 {
		return nil
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i][0] < groups[j][0] })
	return groups
}

func appendTreeHardlinkSection(aggregate, content io.Writer, groups [][]string, version int) {
	if version < 6 {
		return
	}
	fmt.Fprintf(aggregate, "hardlinks\x00%d\n", len(groups))
	if content != nil {
		fmt.Fprintf(content, "hardlinks\x00%d\n", len(groups))
	}
	for _, group := range groups {
		line := strings.Join(group, "\x00")
		fmt.Fprintf(aggregate, "hardlink\x00%s\n", line)
		if content != nil {
			fmt.Fprintf(content, "hardlink\x00%s\n", line)
		}
	}
}

func fileOwnership(info os.FileInfo, version int) (uint32, uint32, uint32) {
	mode := uint32(info.Mode().Perm())
	if version >= 4 {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			mode = uint32(stat.Mode) & 0o7777
		} else {
			if info.Mode()&os.ModeSetuid != 0 {
				mode |= 0o4000
			}
			if info.Mode()&os.ModeSetgid != 0 {
				mode |= 0o2000
			}
			if info.Mode()&os.ModeSticky != 0 {
				mode |= 0o1000
			}
		}
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return mode, 0, 0
	}
	return mode, stat.Uid, stat.Gid
}

func collectTreePaths(root string) ([]string, int, error) {
	paths := []string{}
	dirCount := 0
	cleanRoot := filepath.Clean(root)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if filepath.Clean(path) == cleanRoot {
			return nil
		}
		if entry.IsDir() {
			dirCount++
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	sort.Strings(paths)
	return paths, dirCount, nil
}

func appendTreeManifestEntry(aggregate, content io.Writer, root, path string, manifest *s3store.VerificationManifest, version int, hardlinks map[hardlinkKey][]string) error {
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return err
	}
	relative = filepath.ToSlash(relative)
	entryInfo, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if entryInfo.IsDir() {
		appendTreeDirectory(aggregate, content, relative, entryInfo, version)
		return nil
	}
	if entryInfo.Mode()&os.ModeSymlink != 0 {
		return appendTreeSymlink(aggregate, content, relative, path, entryInfo, manifest, version)
	}
	if !entryInfo.Mode().IsRegular() {
		if version >= 6 {
			return fmt.Errorf("unsupported special file type at %s: mode %s (tree manifest v6 rejects FIFOs, sockets, and device nodes)", relative, entryInfo.Mode().String())
		}
		return nil
	}
	return appendTreeRegularFile(aggregate, content, relative, path, entryInfo, manifest, version, hardlinks)
}

func appendTreeDirectory(aggregate, content io.Writer, relative string, info os.FileInfo, version int) {
	if version < 3 {
		fmt.Fprintf(aggregate, "%s\x00dir\n", relative)
		return
	}
	mode, uid, gid := fileOwnership(info, version)
	fmt.Fprintf(aggregate, "%s\x00dir\x00%o\x00%d\x00%d\n", relative, mode, uid, gid)
	if content != nil {
		fmt.Fprintf(content, "%s\x00dir\x00%o\n", relative, mode)
	}
}

func appendTreeSymlink(aggregate, content io.Writer, relative, path string, info os.FileInfo, manifest *s3store.VerificationManifest, version int) error {
	target, err := os.Readlink(path)
	if err != nil {
		return err
	}
	if version < 3 {
		fmt.Fprintf(aggregate, "%s\x00link\x00%s\n", relative, target)
	} else {
		mode, uid, gid := fileOwnership(info, version)
		fmt.Fprintf(aggregate, "%s\x00link\x00%s\x00%o\x00%d\x00%d\n", relative, target, mode, uid, gid)
		if content != nil {
			fmt.Fprintf(content, "%s\x00link\x00%s\x00%o\n", relative, target, mode)
		}
	}
	manifest.FileCount++
	return nil
}

func appendTreeRegularFile(aggregate, content io.Writer, relative, path string, info os.FileInfo, manifest *s3store.VerificationManifest, version int, hardlinks map[hardlinkKey][]string) error {
	if version >= 6 && hardlinks != nil {
		recordTreeHardlink(hardlinks, relative, info)
	}
	fileHash, err := hashFile(path)
	if err != nil {
		return err
	}
	if version < 3 {
		fmt.Fprintf(aggregate, "%s\x00%d\x00%s\n", relative, info.Size(), fileHash)
	} else {
		mode, uid, gid := fileOwnership(info, version)
		fmt.Fprintf(aggregate, "%s\x00%d\x00%s\x00%o\x00%d\x00%d\n", relative, info.Size(), fileHash, mode, uid, gid)
		if content != nil {
			fmt.Fprintf(content, "%s\x00%d\x00%s\x00%o\n", relative, info.Size(), fileHash, mode)
		}
	}
	manifest.FileCount++
	manifest.TotalBytes += info.Size()
	return nil
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// VerifyExtractedTreeManifest verifies a locally extracted tree. Version-3+
// manifests include ownership that a non-root operator cannot preserve during
// restic restore, so non-root extraction verifies the ownership-independent
// content/mode hash when present; root extraction and all restore/drill paths
// still verify the exact ownership-inclusive tree hash.
func VerifyExtractedTreeManifest(root string, expected *s3store.VerificationManifest) error {
	if err := s3store.ValidateVerificationManifest("volume", expected); err != nil {
		return fmt.Errorf("invalid verification manifest for %s: %w", root, err)
	}
	if expected.Version < 3 || os.Geteuid() == 0 {
		return VerifyTreeManifest(root, expected)
	}
	if expected.TreeContentHash == "" {
		return fmt.Errorf("tree manifest at %s has no tree_content_hash; extract as root to verify ownership", root)
	}
	actual, err := treeManifestForVersion(root, expected.Version)
	if err != nil {
		return err
	}
	if expected.Version >= 6 {
		if err := verifyHardlinkGroups(root, actual.HardlinkGroups, expected.HardlinkGroups); err != nil {
			return err
		}
	}
	if actual.Empty != expected.Empty || actual.FileCount != expected.FileCount ||
		actual.TotalBytes != expected.TotalBytes || actual.TreeContentHash != expected.TreeContentHash {
		return fmt.Errorf("extracted tree content mismatch at %s: files %d/%d bytes %d/%d content_hash %s/%s",
			root, actual.FileCount, expected.FileCount, actual.TotalBytes, expected.TotalBytes, actual.TreeContentHash, expected.TreeContentHash)
	}
	return nil
}

// VerifyTreeManifest recomputes the tree manifest and compares it to expected.
func VerifyTreeManifest(root string, expected *s3store.VerificationManifest) error {
	if err := s3store.ValidateVerificationManifest("volume", expected); err != nil {
		return fmt.Errorf("invalid verification manifest for %s: %w", root, err)
	}
	version := expected.Version
	if version < 3 {
		version = 2
	}
	actual, err := treeManifestForVersion(root, version)
	if err != nil {
		return err
	}
	if version >= 6 {
		if err := verifyHardlinkGroups(root, actual.HardlinkGroups, expected.HardlinkGroups); err != nil {
			return err
		}
	}
	if actual.Empty != expected.Empty || actual.FileCount != expected.FileCount ||
		actual.TotalBytes != expected.TotalBytes || actual.TreeHash != expected.TreeHash {
		return fmt.Errorf("tree manifest mismatch at %s: files %d/%d bytes %d/%d hash %s/%s",
			root, actual.FileCount, expected.FileCount, actual.TotalBytes, expected.TotalBytes, actual.TreeHash, expected.TreeHash)
	}
	return nil
}

func verifyHardlinkGroups(root string, actual, expected [][]string) error {
	if len(actual) != len(expected) {
		return fmt.Errorf("tree manifest hardlink mismatch at %s: groups %d/%d", root, len(actual), len(expected))
	}
	for groupIndex := range actual {
		if len(actual[groupIndex]) != len(expected[groupIndex]) {
			return fmt.Errorf("tree manifest hardlink mismatch at %s: group %d paths %d/%d", root, groupIndex, len(actual[groupIndex]), len(expected[groupIndex]))
		}
		for pathIndex := range actual[groupIndex] {
			if actual[groupIndex][pathIndex] != expected[groupIndex][pathIndex] {
				return fmt.Errorf("tree manifest hardlink mismatch at %s: group %d path %q/%q", root, groupIndex, actual[groupIndex][pathIndex], expected[groupIndex][pathIndex])
			}
		}
	}
	return nil
}

type dbTableCount struct {
	Schema string `json:"schema"`
	Table  string `json:"table"`
	Count  int64  `json:"count"`
}

type dbObject struct {
	Kind        string `json:"kind"`
	RoutineKind string `json:"routine_kind"`
	Schema      string `json:"schema"`
	Table       string `json:"table"`
	Name        string `json:"name"`
}

type dbSnapshotData struct {
	Tables  []dbTableCount
	Objects []dbObject
}

func buildDatabaseManifest(engine, database string, version int, streamSHA string, data dbSnapshotData) *s3store.VerificationManifest {
	manifest := &s3store.VerificationManifest{
		Version: version, StreamSHA256: streamSHA, Tables: map[string]int64{},
	}
	for _, table := range data.Tables {
		var key string
		switch {
		case version == 1 && engine == "mysql":
			key = table.Table
		case version == 1:
			key = table.Schema + "." + table.Table
		case engine == "mysql":
			key = s3store.MySQLTableKey(database, table.Table)
		case engine == "sqlite":
			key = s3store.SQLiteTableKey(table.Table)
		default:
			key = s3store.PostgresTableKey(table.Schema, table.Table)
		}
		manifest.Tables[key] = table.Count
	}
	manifest.Objects = formatDatabaseObjects(engine, database, version, data.Objects)
	manifest.Empty = len(manifest.Tables) == 0 && len(manifest.Objects) == 0
	return manifest
}

func formatDatabaseObjects(engine, database string, version int, objects []dbObject) []string {
	formatted := make([]string, 0, len(objects))
	for _, object := range objects {
		switch engine {
		case "postgres":
			if entry := formatPostgresObject(object, version); entry != "" {
				formatted = append(formatted, entry)
			}
		case "mysql":
			if entry := formatMySQLObject(object, database, version); entry != "" {
				formatted = append(formatted, entry)
			}
		case "sqlite":
			if entry := formatSQLiteObject(object); entry != "" {
				formatted = append(formatted, entry)
			}
		}
	}
	sort.Strings(formatted)
	return formatted
}

func formatPostgresObject(object dbObject, version int) string {
	if version == 1 {
		switch object.Kind {
		case "view":
			return "view:" + object.Schema + "." + object.Name
		case "routine":
			return "routine:" + object.RoutineKind + ":" + object.Schema + "." + object.Name
		case "trigger":
			return "trigger:" + object.Schema + "." + object.Table + ":" + object.Name
		}
		return ""
	}
	switch object.Kind {
	case "view":
		return "view:" + quotePostgresIdentifier(object.Schema) + "." + quotePostgresIdentifier(object.Name)
	case "routine":
		return "routine:" + object.RoutineKind + ":" + quotePostgresIdentifier(object.Schema) + "." + quotePostgresIdentifier(object.Name)
	case "trigger":
		return "trigger:" + quotePostgresIdentifier(object.Schema) + "." + quotePostgresIdentifier(object.Table) + ":" + quotePostgresIdentifier(object.Name)
	case "matview":
		return "matview:" + quotePostgresIdentifier(object.Schema) + "." + quotePostgresIdentifier(object.Name)
	case "extension":
		return "extension:" + quotePostgresIdentifier(object.Schema) + "." + quotePostgresIdentifier(object.Name)
	}
	return ""
}

func formatSQLiteObject(object dbObject) string {
	switch object.Kind {
	case "view":
		return "view:" + quotePostgresIdentifier(object.Name)
	case "trigger":
		return "trigger:" + quotePostgresIdentifier(object.Name)
	}
	return ""
}

func formatMySQLObject(object dbObject, database string, version int) string {
	if version == 1 {
		switch object.Kind {
		case "view":
			return "view:" + object.Name
		case "routine":
			return "routine:" + object.RoutineKind + ":" + object.Name
		case "trigger":
			return "trigger:" + object.Name
		case "event":
			return "event:" + object.Name
		}
		return ""
	}
	qualifier := mysqlIdentifier(database) + "." + mysqlIdentifier(object.Name)
	switch object.Kind {
	case "view":
		return "view:" + qualifier
	case "routine":
		return "routine:" + object.RoutineKind + ":" + qualifier
	case "trigger":
		return "trigger:" + qualifier
	case "event":
		return "event:" + qualifier
	}
	return ""
}

const postgresSentinel = "FUDGE_SENTINEL_END"
const mysqlSentinel = "FUDGE_SENTINEL_END"

var postgresSnapshotIDPattern = regexp.MustCompile(`^[0-9A-Fa-f-]+$`)

type psqlSession struct {
	exec   *dockerx.InteractiveExec
	closed bool
}

func startPSQLSession(ctx context.Context, docker *dockerx.Client, containerID, user, database string) (*psqlSession, error) {
	script := `PGPASSWORD="${POSTGRES_PASSWORD:-}" exec psql -X -At -q -v ON_ERROR_STOP=1 -U "$1" -d "$2"`
	exec, err := docker.StartInteractiveExec(ctx, containerID, []string{"sh", "-c", script, "_", user, database})
	if err != nil {
		return nil, err
	}
	return &psqlSession{exec: exec}, nil
}

func (s *psqlSession) readUntilSentinel() ([]string, error) {
	lines := []string{}
	for {
		line, err := s.exec.ReadLine()
		if err != nil {
			_ = s.close()
			return nil, fmt.Errorf("postgres session read: %w (%s)", err, boundedRedactedOutput(s.exec.Stderr()))
		}
		if line == postgresSentinel {
			return lines, nil
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
}

func (s *psqlSession) execSQL(sql string) ([]string, error) {
	statement := strings.TrimSpace(sql)
	if !strings.HasSuffix(statement, ";") {
		statement += ";"
	}
	if err := s.exec.WriteLine(statement); err != nil {
		return nil, err
	}
	if err := s.exec.WriteLine("SELECT '" + postgresSentinel + "';"); err != nil {
		return nil, err
	}
	return s.readUntilSentinel()
}

func (s *psqlSession) begin(snapshotID string) error {
	if snapshotID != "" {
		if !postgresSnapshotIDPattern.MatchString(snapshotID) {
			return fmt.Errorf("invalid postgres snapshot id %q", snapshotID)
		}
		literal, err := quotePostgresLiteralChecked(snapshotID)
		if err != nil {
			return err
		}
		statement := "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET TRANSACTION SNAPSHOT " +
			literal + "; SELECT '" + postgresSentinel + "';"
		if err := s.exec.WriteLine(statement); err != nil {
			return err
		}
		_, err = s.readUntilSentinel()
		return err
	}
	_, err := s.execSQL("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;")
	return err
}

func (s *psqlSession) commitAndClose() error {
	if s.closed {
		return nil
	}
	_, err := s.execSQL("COMMIT;")
	closeErr := s.close()
	if err != nil {
		return err
	}
	return closeErr
}

func (s *psqlSession) close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	return s.exec.Close()
}

func exportPostgresSnapshot(ctx context.Context, docker *dockerx.Client, containerID, user, database string) (*psqlSession, string, error) {
	session, err := startPSQLSession(ctx, docker, containerID, user, database)
	if err != nil {
		return nil, "", err
	}
	if _, err := session.execSQL("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;"); err != nil {
		_ = session.close()
		return nil, "", err
	}
	lines, err := session.execSQL("SELECT pg_export_snapshot();")
	if err != nil {
		_ = session.close()
		return nil, "", err
	}
	if len(lines) != 1 || !postgresSnapshotIDPattern.MatchString(lines[0]) {
		_ = session.close()
		return nil, "", fmt.Errorf("unexpected pg_export_snapshot output %q", strings.Join(lines, ","))
	}
	return session, lines[0], nil
}

func capturePostgresSnapshot(ctx context.Context, docker *dockerx.Client, containerID, user, database, snapshotID string, versions ...int) (dbSnapshotData, error) {
	version := 2
	if len(versions) > 0 {
		version = versions[0]
	}
	session, err := startPSQLSession(ctx, docker, containerID, user, database)
	if err != nil {
		return dbSnapshotData{}, err
	}
	if err := session.begin(snapshotID); err != nil {
		_ = session.close()
		return dbSnapshotData{}, err
	}
	tableNames, err := queryPostgresTables(session, version)
	if err != nil {
		_ = session.close()
		return dbSnapshotData{}, err
	}
	counts, err := capturePostgresTableCounts(ctx, docker, containerID, user, database, snapshotID, session, tableNames)
	if err != nil {
		_ = session.close()
		return dbSnapshotData{}, err
	}
	objects, err := queryPostgresObjects(session, version)
	if err != nil {
		_ = session.close()
		return dbSnapshotData{}, err
	}
	if err := session.commitAndClose(); err != nil {
		return dbSnapshotData{}, err
	}
	return dbSnapshotData{Tables: counts, Objects: objects}, nil
}

func capturePostgresTableCounts(ctx context.Context, docker *dockerx.Client, containerID, user, database, snapshotID string, session *psqlSession, tableNames []dbTableCount) ([]dbTableCount, error) {
	if snapshotID != "" && len(tableNames) > manifestCountBatchSize {
		return queryPostgresTableCountsParallel(ctx, docker, containerID, user, database, snapshotID, tableNames)
	}
	return queryPostgresTableCounts(session, tableNames)
}

func queryPostgresTables(session *psqlSession, version int) ([]dbTableCount, error) {
	query := "SELECT json_build_object('schema', schemaname, 'table', tablename)::text FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema') ORDER BY schemaname, tablename"
	if version >= 3 {
		query = postgresTablesV3Query
	}
	tableLines, err := session.execSQL(query)
	if err != nil {
		return nil, err
	}
	tableNames := make([]dbTableCount, 0, len(tableLines))
	for _, line := range tableLines {
		var entry dbTableCount
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("parse postgres table entry %q: %w", line, err)
		}
		if entry.Schema == "" || entry.Table == "" {
			return nil, fmt.Errorf("invalid postgres table entry %q", line)
		}
		tableNames = append(tableNames, entry)
	}
	return tableNames, nil
}

const (
	manifestCountBatchSize   = 100
	manifestCountConcurrency = 4
)

func queryPostgresTableCounts(session *psqlSession, tableNames []dbTableCount) ([]dbTableCount, error) {
	return queryBatchedTableCounts(session, tableNames, "postgres", postgresTableCountSelect, parseTableCountLines)
}

func queryPostgresTableCountsParallel(ctx context.Context, docker *dockerx.Client, containerID, user, database, snapshotID string, tableNames []dbTableCount) ([]dbTableCount, error) {
	batches := tableCountBatches(tableNames)
	results := make([][]dbTableCount, len(batches))
	errs := make([]error, len(batches))
	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	semaphore := make(chan struct{}, manifestCountConcurrency)
	var waitGroup sync.WaitGroup
	for index, batch := range batches {
		waitGroup.Add(1)
		go func(index int, batch []dbTableCount) {
			defer waitGroup.Done()
			results[index], errs[index] = runPostgresCountBatch(workerCtx, semaphore, docker, containerID, user, database, snapshotID, batch)
			if errs[index] != nil {
				cancel()
			}
		}(index, batch)
	}
	waitGroup.Wait()
	counts := make([]dbTableCount, 0, len(tableNames))
	for index := range batches {
		if errs[index] != nil {
			return nil, errs[index]
		}
		counts = append(counts, results[index]...)
	}
	if len(counts) != len(tableNames) {
		return nil, fmt.Errorf("postgres row count query returned %d rows for %d tables", len(counts), len(tableNames))
	}
	return counts, nil
}

func runPostgresCountBatch(ctx context.Context, semaphore chan struct{}, docker *dockerx.Client, containerID, user, database, snapshotID string, batch []dbTableCount) ([]dbTableCount, error) {
	select {
	case semaphore <- struct{}{}:
		defer func() { <-semaphore }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session, err := startPSQLSession(ctx, docker, containerID, user, database)
	if err != nil {
		return nil, err
	}
	if err := session.begin(snapshotID); err != nil {
		_ = session.close()
		return nil, err
	}
	counts, err := queryPostgresTableCountBatch(session, batch)
	if err != nil {
		_ = session.close()
		return nil, err
	}
	if err := session.commitAndClose(); err != nil {
		return nil, err
	}
	return counts, nil
}

func queryPostgresTableCountBatch(session *psqlSession, batch []dbTableCount) ([]dbTableCount, error) {
	statement, err := buildTableCountSelect(batch, "postgres", postgresTableCountSelect)
	if err != nil {
		return nil, err
	}
	lines, err := session.execSQL(statement)
	if err != nil {
		return nil, err
	}
	counts, err := parseTableCountLines(lines, "postgres")
	if err != nil {
		return nil, err
	}
	if len(counts) != len(batch) {
		return nil, fmt.Errorf("postgres row count query returned %d rows for %d tables", len(counts), len(batch))
	}
	return counts, nil
}

func postgresTableCountSelect(table dbTableCount) (string, error) {
	schemaLiteral, err := quotePostgresLiteralChecked(table.Schema)
	if err != nil {
		return "", err
	}
	tableLiteral, err := quotePostgresLiteralChecked(table.Table)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("SELECT json_build_object('schema', %s, 'table', %s, 'count', COUNT(*))::text FROM %s.%s",
		schemaLiteral, tableLiteral,
		quotePostgresIdentifier(table.Schema), quotePostgresIdentifier(table.Table)), nil
}

func parseTableCountLines(lines []string, engine string) ([]dbTableCount, error) {
	counts := make([]dbTableCount, 0, len(lines))
	for _, line := range lines {
		var entry dbTableCount
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("parse %s row count %q: %w", engine, line, err)
		}
		if entry.Count < 0 {
			return nil, fmt.Errorf("negative %s row count for %s.%s", engine, entry.Schema, entry.Table)
		}
		counts = append(counts, entry)
	}
	return counts, nil
}

func tableCountBatches(tableNames []dbTableCount) [][]dbTableCount {
	batches := make([][]dbTableCount, 0, (len(tableNames)+manifestCountBatchSize-1)/manifestCountBatchSize)
	for start := 0; start < len(tableNames); start += manifestCountBatchSize {
		end := min(start+manifestCountBatchSize, len(tableNames))
		batches = append(batches, tableNames[start:end])
	}
	return batches
}

func buildTableCountSelect(batch []dbTableCount, engine string, build func(dbTableCount) (string, error)) (string, error) {
	selects := make([]string, 0, len(batch))
	for _, table := range batch {
		statement, err := build(table)
		if err != nil {
			return "", err
		}
		selects = append(selects, statement)
	}
	return strings.Join(selects, " UNION ALL "), nil
}

func queryBatchedTableCounts(session interface {
	execSQL(string) ([]string, error)
}, tableNames []dbTableCount, engine string, build func(dbTableCount) (string, error), parse func([]string, string) ([]dbTableCount, error)) ([]dbTableCount, error) {
	counts := make([]dbTableCount, 0, len(tableNames))
	for _, batch := range tableCountBatches(tableNames) {
		statement, err := buildTableCountSelect(batch, engine, build)
		if err != nil {
			return nil, err
		}
		countLines, err := session.execSQL(statement)
		if err != nil {
			return nil, err
		}
		parsed, err := parse(countLines, engine)
		if err != nil {
			return nil, err
		}
		counts = append(counts, parsed...)
	}
	if len(counts) != len(tableNames) {
		return nil, fmt.Errorf("%s row count query returned %d rows for %d tables", engine, len(counts), len(tableNames))
	}
	return counts, nil
}

const postgresTablesV3Query = "SELECT json_build_object('schema', n.nspname, 'table', c.relname)::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p') AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast%' AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e') ORDER BY n.nspname, c.relname"

var postgresObjectsV3Queries = []string{
	"SELECT json_build_object('kind', 'view', 'schema', n.nspname, 'name', c.relname)::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'v' AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast%' AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')",
	"SELECT json_build_object('kind', 'routine', 'routine_kind', p.prokind::text, 'schema', n.nspname, 'name', p.proname)::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast%' AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')",
	"SELECT json_build_object('kind', 'trigger', 'schema', n.nspname, 'table', c.relname, 'name', t.tgname)::text FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE NOT t.tgisinternal AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast%' AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_trigger'::regclass AND d.objid = t.oid AND d.deptype = 'e')",
	"SELECT json_build_object('kind', 'matview', 'schema', n.nspname, 'name', c.relname)::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'm' AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast%' AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')",
	"SELECT json_build_object('kind', 'extension', 'schema', n.nspname, 'name', e.extname)::text FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace",
}

func queryPostgresObjects(session *psqlSession, version int) ([]dbObject, error) {
	objectQueries := []string{
		"SELECT json_build_object('kind', 'view', 'schema', schemaname, 'name', viewname)::text FROM pg_views WHERE schemaname NOT IN ('pg_catalog','information_schema')",
		"SELECT json_build_object('kind', 'routine', 'routine_kind', p.prokind::text, 'schema', n.nspname, 'name', p.proname)::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema')",
		"SELECT json_build_object('kind', 'trigger', 'schema', n.nspname, 'table', c.relname, 'name', t.tgname)::text FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE NOT t.tgisinternal AND n.nspname NOT IN ('pg_catalog','information_schema')",
		"SELECT json_build_object('kind', 'matview', 'schema', schemaname, 'name', matviewname)::text FROM pg_matviews WHERE schemaname NOT IN ('pg_catalog','information_schema')",
		"SELECT json_build_object('kind', 'extension', 'schema', n.nspname, 'name', e.extname)::text FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace",
	}
	if version >= 3 {
		objectQueries = postgresObjectsV3Queries
	}
	objects := []dbObject{}
	for _, query := range objectQueries {
		lines, err := session.execSQL(query)
		if err != nil {
			return nil, err
		}
		for _, line := range lines {
			var object dbObject
			if err := json.Unmarshal([]byte(line), &object); err != nil {
				return nil, fmt.Errorf("parse postgres object entry %q: %w", line, err)
			}
			if object.Kind == "" || object.Schema == "" || object.Name == "" {
				return nil, fmt.Errorf("invalid postgres object entry %q", line)
			}
			objects = append(objects, object)
		}
	}
	return objects, nil
}

// postgresDatabaseMetadata captures database-level attributes omitted by
// pg_dump -Fc without --create. An empty result (for example from minimal test
// stubs) returns nil so legacy behavior remains available.
func postgresDatabaseMetadata(ctx context.Context, docker *dockerx.Client, containerID, user, database string) (*s3store.PostgresDatabaseMetadata, error) {
	return capturePostgresDatabaseMetadata(func(query string) (string, error) {
		return postgresQuery(ctx, docker, containerID, user, "postgres", query)
	}, database)
}

// postgresDatabaseMetadataOnSession captures database metadata inside an existing
// session transaction so it reflects the same snapshot as the dump.
func postgresDatabaseMetadataOnSession(session *psqlSession, database string) (*s3store.PostgresDatabaseMetadata, error) {
	return capturePostgresDatabaseMetadata(func(query string) (string, error) {
		lines, err := session.execSQL(query)
		if err != nil {
			return "", err
		}
		return strings.Join(lines, "\n"), nil
	}, database)
}

func capturePostgresDatabaseMetadata(queryFn func(string) (string, error), database string) (*s3store.PostgresDatabaseMetadata, error) {
	if err := validatePostgresTargetDatabase(database); err != nil {
		return nil, err
	}
	literal, err := quotePostgresLiteralChecked(database)
	if err != nil {
		return nil, err
	}
	query := fmt.Sprintf("SELECT json_build_object('encoding', pg_encoding_to_char(d.encoding), 'collate', d.datcollate, 'ctype', d.datctype, 'locale_provider', COALESCE(to_jsonb(d)->>'datlocprovider', ''), 'locale', COALESCE(to_jsonb(d)->>'daticulocale', to_jsonb(d)->>'datlocale', ''), 'owner', pg_get_userbyid(d.datdba), 'acl_set', d.datacl IS NOT NULL, 'acl', COALESCE((SELECT json_agg(a::text ORDER BY a::text) FROM unnest(COALESCE(d.datacl, ARRAY[]::aclitem[])) a), '[]'::json))::text FROM pg_database d WHERE d.datname = %s", literal)
	output, err := queryFn(query)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return nil, nil
	}
	var row struct {
		Encoding       string   `json:"encoding"`
		Collate        string   `json:"collate"`
		Ctype          string   `json:"ctype"`
		LocaleProvider string   `json:"locale_provider"`
		Locale         string   `json:"locale"`
		Owner          string   `json:"owner"`
		ACLSet         bool     `json:"acl_set"`
		ACL            []string `json:"acl"`
	}
	if err := json.Unmarshal([]byte(trimmed), &row); err != nil {
		return nil, fmt.Errorf("parse postgres database metadata: %w", err)
	}
	if strings.TrimSpace(row.Encoding) == "" || strings.TrimSpace(row.Collate) == "" || strings.TrimSpace(row.Ctype) == "" || strings.TrimSpace(row.Owner) == "" {
		return nil, fmt.Errorf("postgres database metadata is incomplete for %q", database)
	}
	settingsQuery := fmt.Sprintf("SELECT json_build_object('role', COALESCE(r.rolname, ''), 'config', s.setconfig)::text FROM pg_db_role_setting s LEFT JOIN pg_roles r ON r.oid = s.setrole WHERE s.setdatabase = (SELECT oid FROM pg_database WHERE datname = %s) ORDER BY r.rolname NULLS FIRST", literal)
	settingLines, err := queryFn(settingsQuery)
	if err != nil {
		return nil, err
	}
	metadata := &s3store.PostgresDatabaseMetadata{
		Encoding: row.Encoding, Collate: row.Collate, Ctype: row.Ctype,
		LocaleProvider: row.LocaleProvider, Locale: row.Locale, Owner: row.Owner, ACLSet: row.ACLSet, ACL: row.ACL,
	}
	for _, line := range strings.Split(settingLines, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var setting s3store.PostgresRoleSetting
		if err := json.Unmarshal([]byte(line), &setting); err != nil {
			return nil, fmt.Errorf("parse postgres role setting %q: %w", line, err)
		}
		if len(setting.Config) > 0 {
			metadata.RoleSettings = append(metadata.RoleSettings, setting)
		}
	}
	return metadata, nil
}

// PostgresTableCounts returns schema-qualified table row counts and objects.
func PostgresTableCounts(ctx context.Context, docker *dockerx.Client, containerID, user, database string) (map[string]int64, []string, error) {
	data, err := capturePostgresSnapshot(ctx, docker, containerID, user, database, "", 2)
	if err != nil {
		return nil, nil, err
	}
	manifest := buildDatabaseManifest("postgres", database, 2, "", data)
	return manifest.Tables, manifest.Objects, nil
}

type mysqlSession struct {
	exec   *dockerx.InteractiveExec
	closed bool
}

func startMySQLSession(ctx context.Context, docker *dockerx.Client, containerID string) (*mysqlSession, error) {
	script := `MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}" exec mysql --unbuffered -u root -N -B --raw`
	exec, err := docker.StartInteractiveExec(ctx, containerID, []string{"sh", "-c", script})
	if err != nil {
		return nil, err
	}
	session := &mysqlSession{exec: exec}
	if _, err := session.execSQL(mysqlSessionSQLModeInit); err != nil {
		_ = session.close()
		return nil, fmt.Errorf("initialize mysql session sql_mode: %w", err)
	}
	return session, nil
}

func (s *mysqlSession) readUntilSentinel() ([]string, error) {
	lines := []string{}
	for {
		line, err := s.exec.ReadLine()
		if err != nil {
			_ = s.close()
			return nil, fmt.Errorf("mysql session read: %w (%s)", err, boundedRedactedOutput(s.exec.Stderr()))
		}
		if line == mysqlSentinel {
			return lines, nil
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
}

func (s *mysqlSession) execSQL(sql string) ([]string, error) {
	statement := strings.TrimSpace(sql)
	if !strings.HasSuffix(statement, ";") {
		statement += ";"
	}
	if err := s.exec.WriteLine(statement); err != nil {
		return nil, err
	}
	if err := s.exec.WriteLine("SELECT '" + mysqlSentinel + "';"); err != nil {
		return nil, err
	}
	return s.readUntilSentinel()
}

func (s *mysqlSession) beginConsistentReadOnly() error {
	if err := s.exec.WriteLine("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY; SELECT '" + mysqlSentinel + "';"); err != nil {
		return err
	}
	_, err := s.readUntilSentinel()
	return err
}

func (s *mysqlSession) commitAndClose() error {
	if s.closed {
		return nil
	}
	_, err := s.execSQL("COMMIT;")
	closeErr := s.close()
	if err != nil {
		return err
	}
	return closeErr
}

func (s *mysqlSession) close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	return s.exec.Close()
}

func captureMySQLSnapshot(ctx context.Context, docker *dockerx.Client, containerID, database string) (dbSnapshotData, error) {
	session, err := startMySQLSession(ctx, docker, containerID)
	if err != nil {
		return dbSnapshotData{}, err
	}
	if err := session.beginConsistentReadOnly(); err != nil {
		_ = session.close()
		return dbSnapshotData{}, err
	}
	data, err := captureMySQLData(session, database)
	if err != nil {
		_ = session.close()
		return dbSnapshotData{}, err
	}
	if err := session.commitAndClose(); err != nil {
		return dbSnapshotData{}, err
	}
	return data, nil
}

func captureMySQLData(session *mysqlSession, database string) (dbSnapshotData, error) {
	tableNames, err := queryMySQLTables(session, database)
	if err != nil {
		return dbSnapshotData{}, err
	}
	counts, err := queryMySQLTableCounts(session, database, tableNames)
	if err != nil {
		return dbSnapshotData{}, err
	}
	objects, err := queryMySQLObjects(session, database)
	if err != nil {
		return dbSnapshotData{}, err
	}
	return dbSnapshotData{Tables: counts, Objects: objects}, nil
}

func queryMySQLTables(session *mysqlSession, database string) ([]dbTableCount, error) {
	literal := mysqlLiteral(database)
	tableLines, err := session.execSQL(fmt.Sprintf("SELECT JSON_OBJECT('schema', table_schema, 'table', table_name) FROM information_schema.tables WHERE table_schema = %s AND table_type = 'BASE TABLE' ORDER BY table_name", literal))
	if err != nil {
		return nil, err
	}
	tableNames := make([]dbTableCount, 0, len(tableLines))
	for _, line := range tableLines {
		var entry dbTableCount
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("parse mysql table entry %q: %w", line, err)
		}
		if entry.Table == "" {
			return nil, fmt.Errorf("invalid mysql table entry %q", line)
		}
		tableNames = append(tableNames, entry)
	}
	return tableNames, nil
}

func queryMySQLTableCounts(session *mysqlSession, database string, tableNames []dbTableCount) ([]dbTableCount, error) {
	literal := mysqlLiteral(database)
	build := func(table dbTableCount) (string, error) {
		return fmt.Sprintf("SELECT JSON_OBJECT('schema', %s, 'table', %s, 'count', COUNT(*)) FROM %s.%s",
			literal, mysqlLiteral(table.Table), mysqlIdentifier(database), mysqlIdentifier(table.Table)), nil
	}
	return queryBatchedTableCounts(session, tableNames, "mysql", build, parseTableCountLines)
}

func queryMySQLObjects(session *mysqlSession, database string) ([]dbObject, error) {
	literal := mysqlLiteral(database)
	objectQueries := []string{
		fmt.Sprintf("SELECT JSON_OBJECT('kind', 'view', 'name', table_name) FROM information_schema.views WHERE table_schema = %s", literal),
		fmt.Sprintf("SELECT JSON_OBJECT('kind', 'routine', 'routine_kind', routine_type, 'name', routine_name) FROM information_schema.routines WHERE routine_schema = %s", literal),
		fmt.Sprintf("SELECT JSON_OBJECT('kind', 'trigger', 'name', trigger_name) FROM information_schema.triggers WHERE trigger_schema = %s", literal),
		fmt.Sprintf("SELECT JSON_OBJECT('kind', 'event', 'name', event_name) FROM information_schema.events WHERE event_schema = %s", literal),
	}
	objects := []dbObject{}
	for _, query := range objectQueries {
		lines, err := session.execSQL(query)
		if err != nil {
			return nil, err
		}
		for _, line := range lines {
			var object dbObject
			if err := json.Unmarshal([]byte(line), &object); err != nil {
				return nil, fmt.Errorf("parse mysql object entry %q: %w", line, err)
			}
			if object.Kind == "" || object.Name == "" {
				return nil, fmt.Errorf("invalid mysql object entry %q", line)
			}
			objects = append(objects, object)
		}
	}
	return objects, nil
}

// MySQLTableCounts returns database-qualified table row counts and non-table objects.
func MySQLTableCounts(ctx context.Context, docker *dockerx.Client, containerID, database string) (map[string]int64, []string, error) {
	data, err := captureMySQLSnapshot(ctx, docker, containerID, database)
	if err != nil {
		return nil, nil, err
	}
	manifest := buildDatabaseManifest("mysql", database, 2, "", data)
	return manifest.Tables, manifest.Objects, nil
}

// VerifyPostgresDatabase checks query health and compares tables/objects to manifest.
func VerifyPostgresDatabase(ctx context.Context, docker *dockerx.Client, containerID, user, database string, manifest *s3store.VerificationManifest) error {
	if err := s3store.ValidateVerificationManifest("postgres", manifest); err != nil {
		return fmt.Errorf("invalid verification manifest for postgres database %s: %w", database, err)
	}
	if _, err := postgresQuery(ctx, docker, containerID, user, database, "SELECT 1"); err != nil {
		return err
	}
	data, err := capturePostgresSnapshot(ctx, docker, containerID, user, database, "", manifest.Version)
	if err != nil {
		return err
	}
	actual := buildDatabaseManifest("postgres", database, manifest.Version, "", data)
	return compareDatabaseManifest(manifest, actual.Tables, actual.Objects)
}

// VerifyMySQLDatabase checks query health and compares tables/objects to manifest.
func VerifyMySQLDatabase(ctx context.Context, docker *dockerx.Client, containerID, database string, manifest *s3store.VerificationManifest) error {
	return VerifyMySQLDatabaseForSource(ctx, docker, containerID, database, "", manifest)
}

// VerifyMySQLDatabaseForSource verifies a mysql database against a manifest recorded for sourceDatabase,
// normalizing the manifest database qualifier to actualDatabase (for example a temporary restore database).
func VerifyMySQLDatabaseForSource(ctx context.Context, docker *dockerx.Client, containerID, actualDatabase, sourceDatabase string, manifest *s3store.VerificationManifest) error {
	if err := s3store.ValidateVerificationManifest("mysql", manifest); err != nil {
		return fmt.Errorf("invalid verification manifest for mysql database %s: %w", actualDatabase, err)
	}
	if _, err := mysqlQueryDB(ctx, docker, containerID, actualDatabase, "SELECT 1"); err != nil {
		return err
	}
	data, err := captureMySQLSnapshot(ctx, docker, containerID, actualDatabase)
	if err != nil {
		return err
	}
	actual := buildDatabaseManifest("mysql", actualDatabase, manifest.Version, "", data)
	expected := normalizeMySQLManifest(manifest, sourceDatabase, actualDatabase)
	if err := compareDatabaseManifest(expected, actual.Tables, actual.Objects); err != nil {
		return err
	}
	return verifyMySQLRestoredViews(ctx, docker, containerID, actualDatabase)
}

func normalizeMySQLManifest(manifest *s3store.VerificationManifest, sourceDatabase, actualDatabase string) *s3store.VerificationManifest {
	if manifest.Version < 2 {
		return manifest
	}
	normalized := *manifest
	normalized.Tables = make(map[string]int64, len(manifest.Tables))
	for key, count := range manifest.Tables {
		database, table, ok := parseMySQLQualifiedKey(key)
		if !ok || (sourceDatabase != "" && !strings.EqualFold(database, sourceDatabase)) {
			normalized.Tables[key] = count
			continue
		}
		normalized.Tables[s3store.MySQLTableKey(actualDatabase, table)] = count
	}
	normalized.Objects = make([]string, 0, len(manifest.Objects))
	for _, object := range manifest.Objects {
		normalized.Objects = append(normalized.Objects, normalizeMySQLObject(object, sourceDatabase, actualDatabase))
	}
	return &normalized
}

func parseMySQLQualifiedKey(key string) (string, string, bool) {
	database, rest, ok := parseQuotedIdentifierPrefix(key, '`')
	if !ok || len(rest) < 2 || rest[0] != '.' {
		return "", "", false
	}
	table, tail, ok := parseQuotedIdentifierPrefix(rest[1:], '`')
	if !ok || tail != "" {
		return "", "", false
	}
	return database, table, true
}

func parseQuotedIdentifierPrefix(value string, quote byte) (string, string, bool) {
	if len(value) == 0 || value[0] != quote {
		return "", value, false
	}
	var builder strings.Builder
	for index := 1; index < len(value); index++ {
		if value[index] != quote {
			builder.WriteByte(value[index])
			continue
		}
		if index+1 < len(value) && value[index+1] == quote {
			builder.WriteByte(quote)
			index++
			continue
		}
		return builder.String(), value[index+1:], true
	}
	return "", "", false
}

func normalizeMySQLObject(object, sourceDatabase, actualDatabase string) string {
	var prefix, qualifier string
	switch {
	case strings.HasPrefix(object, "view:"):
		prefix, qualifier = "view:", strings.TrimPrefix(object, "view:")
	case strings.HasPrefix(object, "trigger:"):
		prefix, qualifier = "trigger:", strings.TrimPrefix(object, "trigger:")
	case strings.HasPrefix(object, "event:"):
		prefix, qualifier = "event:", strings.TrimPrefix(object, "event:")
	case strings.HasPrefix(object, "routine:"):
		rest := strings.TrimPrefix(object, "routine:")
		kind, remaining, ok := strings.Cut(rest, ":")
		if !ok {
			return object
		}
		prefix, qualifier = "routine:"+kind+":", remaining
	default:
		return object
	}
	database, name, ok := parseMySQLQualifiedKey(qualifier)
	if !ok {
		return object
	}
	if sourceDatabase != "" && !strings.EqualFold(database, sourceDatabase) {
		return object
	}
	return prefix + mysqlIdentifier(actualDatabase) + "." + mysqlIdentifier(name)
}

func compareDatabaseManifest(expected *s3store.VerificationManifest, counts map[string]int64, objects []string) error {
	if expected.Empty {
		if len(counts) == 0 && len(objects) == 0 {
			return nil
		}
		return fmt.Errorf("expected empty database, found %d tables and %d objects", len(counts), len(objects))
	}
	if len(counts) == 0 && len(objects) == 0 {
		return fmt.Errorf("restored database is empty but manifest expects %d tables and %d objects", len(expected.Tables), len(expected.Objects))
	}
	if len(counts) != len(expected.Tables) {
		return fmt.Errorf("table count mismatch: got %d, want %d", len(counts), len(expected.Tables))
	}
	for name, want := range expected.Tables {
		got, ok := counts[name]
		if !ok {
			return fmt.Errorf("restored database is missing table %s", name)
		}
		if got != want {
			return fmt.Errorf("table %s row count mismatch: got %d, want %d", name, got, want)
		}
	}
	sort.Strings(objects)
	wantObjects := append([]string{}, expected.Objects...)
	sort.Strings(wantObjects)
	if strings.Join(objects, "\n") != strings.Join(wantObjects, "\n") {
		return fmt.Errorf("database object mismatch: got %v, want %v", objects, wantObjects)
	}
	return nil
}

func nonEmptyLines(value string) []string {
	lines := []string{}
	for _, line := range strings.Split(value, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	return lines
}

func quotePostgresIdentifier(value string) string {
	return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
}

func quotePostgresLiteral(value string) string {
	quoted, err := quotePostgresLiteralChecked(value)
	if err != nil {
		panic(err)
	}
	return quoted
}

// quotePostgresLiteralChecked emits an E-string literal so backslashes and quotes
// are safe regardless of standard_conforming_strings, and rejects NUL bytes.
func quotePostgresLiteralChecked(value string) (string, error) {
	if strings.IndexByte(value, 0) >= 0 {
		return "", fmt.Errorf("postgres literal contains NUL byte")
	}
	escaped := strings.ReplaceAll(value, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `'`, `\'`)
	return "E'" + escaped + "'", nil
}

func mysqlIdentifier(value string) string {
	return "`" + strings.ReplaceAll(value, "`", "``") + "`"
}

func mysqlLiteral(value string) string {
	escaped := strings.ReplaceAll(value, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, "\x00", `\0`)
	escaped = strings.ReplaceAll(escaped, "\n", `\n`)
	escaped = strings.ReplaceAll(escaped, "\r", `\r`)
	escaped = strings.ReplaceAll(escaped, "\x1a", `\Z`)
	escaped = strings.ReplaceAll(escaped, "'", "''")
	return "'" + escaped + "'"
}

var mysqlIdentifierValuePattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

func validateMySQLIdentifier(value, label string) error {
	if !mysqlIdentifierValuePattern.MatchString(value) {
		return fmt.Errorf("invalid mysql %s %q", label, value)
	}
	return nil
}

func validateMySQLTargetDatabase(database string) error {
	if strings.TrimSpace(database) == "" {
		return fmt.Errorf("mysql database is required")
	}
	if strings.HasPrefix(database, "-") {
		return fmt.Errorf("mysql database %q must not begin with '-'", database)
	}
	if strings.IndexFunc(database, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("mysql database %q contains control characters", database)
	}
	return nil
}

// ValidateMySQLCharsetCollation validates charset/collation before SQL interpolation.
// Both may be empty; otherwise both must be non-empty identifiers matching [A-Za-z0-9_]+.
func ValidateMySQLCharsetCollation(charset, collation string) error {
	if charset == "" && collation == "" {
		return nil
	}
	if charset == "" || collation == "" {
		return fmt.Errorf("mysql charset and collation must both be set or both be empty (charset=%q collation=%q)", charset, collation)
	}
	if err := validateMySQLIdentifier(charset, "charset"); err != nil {
		return err
	}
	if err := validateMySQLIdentifier(collation, "collation"); err != nil {
		return err
	}
	return nil
}

// ApplyPostgresGlobals applies pg_dumpall globals output idempotently.
// Existing roles keep their credentials and attributes: CREATE ROLE/USER and
// ALTER ROLE/USER attribute or password mutations for existing roles are
// skipped while SET/RESET settings, GRANTs, and other statements apply.
// CREATE TABLESPACE for an existing tablespace is skipped.
func ApplyPostgresGlobals(ctx context.Context, runtime Runtime, containerID, user string, globals []byte) error {
	if strings.TrimSpace(string(globals)) == "" {
		return nil
	}
	existingRoles, err := postgresGlobalNames(ctx, runtime.Docker, containerID, user, "SELECT rolname FROM pg_roles", "list existing postgres roles")
	if err != nil {
		return err
	}
	existingTablespaces, err := postgresGlobalNames(ctx, runtime.Docker, containerID, user, "SELECT spcname FROM pg_tablespace", "list existing postgres tablespaces")
	if err != nil {
		return err
	}
	cleaned, err := sanitizePostgresGlobalsSQL(string(globals))
	if err != nil {
		return err
	}
	filtered := filterPostgresGlobalStatements(splitSQLStatements(cleaned), existingRoles, existingTablespaces)
	if len(filtered) == 0 {
		return nil
	}
	result, err := runtime.Docker.ExecWithInput(ctx, containerID, []string{
		"sh", "-c", `PGPASSWORD="${POSTGRES_PASSWORD:-}" exec psql -X -v ON_ERROR_STOP=1 -U "$1" -d postgres`,
		"_", user,
	}, strings.NewReader(strings.Join(filtered, "\n")+"\n"))
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return commandFailureError("apply postgres globals failed", result.ExitCode, result.Stderr)
	}
	return nil
}

func postgresGlobalNames(ctx context.Context, docker *dockerx.Client, containerID, user, query, contextLabel string) (map[string]bool, error) {
	output, err := postgresQuery(ctx, docker, containerID, user, "postgres", query)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", contextLabel, err)
	}
	names := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		name := strings.TrimSuffix(line, "\r")
		if name != "" {
			names[name] = true
		}
	}
	return names, nil
}

func filterPostgresGlobalStatements(statements []string, existingRoles, existingTablespaces map[string]bool) []string {
	filtered := make([]string, 0, len(statements))
	for _, statement := range statements {
		trimmed := strings.TrimSpace(statement)
		if trimmed == "" {
			continue
		}
		if role, ok := parseCreateRole(trimmed); ok && existingRoles[role] {
			continue
		}
		if role, rest, ok := parseAlterRole(trimmed); ok && existingRoles[role] && !alterRoleIsSetting(rest) {
			continue
		}
		if tablespace, ok := parseCreateTablespace(trimmed); ok && existingTablespaces[tablespace] {
			continue
		}
		filtered = append(filtered, trimmed)
	}
	return filtered
}

const postgresRoleIdentifierPattern = `(?:"(?:[^"]|"")+"|[\p{L}_][\p{L}\p{N}_$]*)`

var (
	createRolePattern       = regexp.MustCompile(`(?i)^CREATE\s+(?:ROLE|USER)\s+(` + postgresRoleIdentifierPattern + `)`)
	alterRolePattern        = regexp.MustCompile(`(?i)^ALTER\s+(?:ROLE|USER)\s+(` + postgresRoleIdentifierPattern + `)(?:\s+(.*))?$`)
	createTablespacePattern = regexp.MustCompile(`(?i)^CREATE\s+TABLESPACE\s+(` + postgresRoleIdentifierPattern + `)`)
)

func parseCreateRole(statement string) (string, bool) {
	return parseRolePattern(createRolePattern, statement)
}

func parseAlterRole(statement string) (string, string, bool) {
	match := alterRolePattern.FindStringSubmatch(statement)
	if match == nil {
		return "", "", false
	}
	name := unquotePostgresRole(match[1])
	rest := ""
	if len(match) > 2 {
		rest = strings.TrimSpace(match[2])
	}
	return name, rest, true
}

func alterRoleIsSetting(rest string) bool {
	upper := strings.ToUpper(strings.TrimSpace(rest))
	if strings.HasPrefix(upper, "SET ") || strings.HasPrefix(upper, "RESET ") {
		return true
	}
	if strings.HasPrefix(upper, "IN DATABASE ") {
		return strings.Contains(upper, " SET ") || strings.Contains(upper, " RESET ")
	}
	return false
}

func parseCreateTablespace(statement string) (string, bool) {
	return parseRolePattern(createTablespacePattern, statement)
}

func unquotePostgresRole(name string) string {
	if strings.HasPrefix(name, `"`) {
		name = name[1 : len(name)-1]
		return strings.ReplaceAll(name, `""`, `"`)
	}
	return strings.ToLower(name)
}

func parseRolePattern(pattern *regexp.Regexp, statement string) (string, bool) {
	match := pattern.FindStringSubmatch(statement)
	if match == nil {
		return "", false
	}
	return unquotePostgresRole(match[1]), true
}

type sqlLexState struct {
	singleQuoted      bool
	escapeString      bool
	doubleQuoted      bool
	blockCommentDepth int
	dollarTag         string
}

func (s sqlLexState) plain() bool {
	return !s.singleQuoted && !s.doubleQuoted && s.blockCommentDepth == 0 && s.dollarTag == ""
}

// sanitizePostgresGlobalsSQL strips comments and the paired \restrict /
// \unrestrict markers emitted by modern pg_dumpall, then rejects every other
// unquoted backslash so psql meta-commands can never reach the server.
func sanitizePostgresGlobalsSQL(sql string) (string, error) {
	cleaned := stripSQLComments(sql)
	withoutRestrict, err := stripPostgresRestrictCommands(cleaned)
	if err != nil {
		return "", err
	}
	if err := rejectUnquotedPostgresBackslash(withoutRestrict); err != nil {
		return "", err
	}
	return withoutRestrict, nil
}

func stripPostgresRestrictCommands(sql string) (string, error) {
	var builder strings.Builder
	state := sqlLexState{}
	pendingToken := ""
	for _, line := range strings.SplitAfter(sql, "\n") {
		trimmed := strings.TrimSpace(line)
		if state.plain() && strings.HasPrefix(trimmed, `\`) {
			nextToken, err := applyPostgresRestrictLine(trimmed, pendingToken)
			if err != nil {
				return "", err
			}
			pendingToken = nextToken
			if strings.HasSuffix(line, "\n") {
				builder.WriteByte('\n')
			}
			continue
		}
		builder.WriteString(line)
		advanceSQLLexState(strings.TrimSuffix(line, "\n"), &state)
	}
	if pendingToken != "" {
		return "", fmt.Errorf("postgres globals contain unterminated \\restrict command")
	}
	return builder.String(), nil
}

func applyPostgresRestrictLine(trimmed, pendingToken string) (string, error) {
	command, token, ok := parsePostgresRestrictCommand(trimmed)
	if !ok {
		return "", fmt.Errorf("postgres globals contain unsupported psql meta-command %q", trimmed)
	}
	if command == `\restrict` {
		if pendingToken != "" {
			return "", fmt.Errorf("postgres globals contain nested \\restrict command")
		}
		return token, nil
	}
	if pendingToken == "" || pendingToken != token {
		return "", fmt.Errorf("postgres globals contain unmatched \\unrestrict command")
	}
	return "", nil
}

func parsePostgresRestrictCommand(line string) (string, string, bool) {
	fields := strings.Fields(line)
	if len(fields) != 2 || (fields[0] != `\restrict` && fields[0] != `\unrestrict`) {
		return "", "", false
	}
	token := fields[1]
	if strings.ContainsAny(token, "\\\x00\r\n") {
		return "", "", false
	}
	return fields[0], token, true
}

func rejectUnquotedPostgresBackslash(sql string) error {
	for index := 0; index < len(sql); {
		switch sql[index] {
		case '\'':
			index = skipSQLQuoted(sql, index, '\'') + 1
		case '"':
			index = skipSQLQuoted(sql, index, '"') + 1
		case '-':
			if index+1 < len(sql) && sql[index+1] == '-' {
				index = skipSQLLineComment(sql, index) + 1
				continue
			}
			index++
		case '/':
			if index+1 < len(sql) && sql[index+1] == '*' {
				index = skipSQLBlockComment(sql, index) + 1
				continue
			}
			index++
		case '$':
			if tag, ok := parseDollarTag(sql[index:]); ok {
				index = skipSQLDollarQuote(sql, index, tag) + 1
				continue
			}
			index++
		case '\\':
			return fmt.Errorf("postgres globals contain an unquoted psql meta-command")
		default:
			index++
		}
	}
	return nil
}

func advanceSQLLexState(line string, state *sqlLexState) {
	index := 0
	for index < len(line) {
		switch {
		case state.singleQuoted:
			next, closed := advanceSQLQuotedByte(line, index, '\'', state.escapeString)
			if closed {
				state.singleQuoted = false
				state.escapeString = false
			}
			index = next
		case state.doubleQuoted:
			next, closed := advanceSQLQuotedByte(line, index, '"', false)
			if closed {
				state.doubleQuoted = false
			}
			index = next
		case state.dollarTag != "":
			if strings.HasPrefix(line[index:], state.dollarTag) {
				index += len(state.dollarTag)
				state.dollarTag = ""
			} else {
				index++
			}
		case state.blockCommentDepth > 0:
			switch {
			case line[index] == '/' && index+1 < len(line) && line[index+1] == '*':
				state.blockCommentDepth++
				index += 2
			case line[index] == '*' && index+1 < len(line) && line[index+1] == '/':
				state.blockCommentDepth--
				index += 2
			default:
				index++
			}
		default:
			index = advanceSQLPlainState(line, index, state)
		}
	}
}

func advanceSQLQuotedByte(line string, index int, quote byte, escapeString bool) (int, bool) {
	if escapeString && line[index] == '\\' {
		if index+1 < len(line) {
			return index + 2, false
		}
		return index + 1, false
	}
	if line[index] != quote {
		return index + 1, false
	}
	if index+1 < len(line) && line[index+1] == quote {
		return index + 2, false
	}
	return index + 1, true
}

func advanceSQLPlainState(line string, index int, state *sqlLexState) int {
	switch line[index] {
	case '\'':
		state.singleQuoted = true
		state.escapeString = isEscapeStringPrefix(line, index)
	case '"':
		state.doubleQuoted = true
	case '-':
		if index+1 < len(line) && line[index+1] == '-' {
			return len(line)
		}
	case '/':
		if index+1 < len(line) && line[index+1] == '*' {
			state.blockCommentDepth = 1
			return index + 2
		}
	case '$':
		if tag, ok := parseDollarTag(line[index:]); ok {
			state.dollarTag = tag
			return index + len(tag)
		}
	}
	return index + 1
}

// stripSQLComments removes line and block comments outside quoted strings,
// preserving newlines so SQL following a comment is retained.
func stripSQLComments(sql string) string {
	var builder strings.Builder
	for index := 0; index < len(sql); {
		switch sql[index] {
		case '\'', '"':
			end := skipSQLQuoted(sql, index, sql[index])
			builder.WriteString(sql[index : end+1])
			index = end + 1
		default:
			if next, handled := writeSQLCommentOrDollar(sql, index, &builder); handled {
				index = next + 1
				continue
			}
			builder.WriteByte(sql[index])
			index++
		}
	}
	return builder.String()
}

func writeSQLCommentOrDollar(sql string, index int, builder *strings.Builder) (int, bool) {
	switch sql[index] {
	case '-':
		if index+1 < len(sql) && sql[index+1] == '-' {
			end := skipSQLLineComment(sql, index)
			if end < len(sql) && sql[end] == '\n' {
				builder.WriteByte('\n')
			}
			return end, true
		}
	case '/':
		if index+1 < len(sql) && sql[index+1] == '*' {
			end := skipSQLBlockComment(sql, index)
			writeSQLNewlines(sql, index+2, end, builder)
			return end, true
		}
	case '$':
		if tag, ok := parseDollarTag(sql[index:]); ok {
			end := skipSQLDollarQuote(sql, index, tag)
			builder.WriteString(sql[index : end+1])
			return end, true
		}
	}
	return 0, false
}

func writeSQLNewlines(sql string, start, end int, builder *strings.Builder) {
	for position := start; position <= end && position < len(sql); position++ {
		if sql[position] == '\n' {
			builder.WriteByte('\n')
		}
	}
}

// splitSQLStatements splits SQL text on semicolons outside quotes and comments,
// preserving each statement's terminating semicolon.
func splitSQLStatements(sql string) []string {
	statements := []string{}
	start := 0
	for {
		boundary := nextSQLBoundary(sql, start)
		if boundary < 0 {
			break
		}
		statements = append(statements, sql[start:boundary+1])
		start = boundary + 1
	}
	if start < len(sql) {
		statements = append(statements, sql[start:])
	}
	return statements
}

func nextSQLBoundary(sql string, start int) int {
	for index := start; index < len(sql); index++ {
		switch sql[index] {
		case '\'':
			index = skipSQLQuoted(sql, index, '\'')
		case '"':
			index = skipSQLQuoted(sql, index, '"')
		case '-':
			if index+1 < len(sql) && sql[index+1] == '-' {
				index = skipSQLLineComment(sql, index)
			}
		case '/':
			if index+1 < len(sql) && sql[index+1] == '*' {
				index = skipSQLBlockComment(sql, index)
			}
		case '$':
			if tag, ok := parseDollarTag(sql[index:]); ok {
				index = skipSQLDollarQuote(sql, index, tag)
			}
		case ';':
			return index
		}
	}
	return -1
}

func isEscapeStringPrefix(sql string, quoteIndex int) bool {
	if quoteIndex <= 0 {
		return false
	}
	prefix := sql[quoteIndex-1]
	if prefix != 'E' && prefix != 'e' {
		return false
	}
	if quoteIndex == 1 {
		return true
	}
	return !isSQLIdentifierByte(sql[quoteIndex-2])
}

func isSQLIdentifierByte(value byte) bool {
	return isSQLIdentifierStart(value) ||
		(value >= '0' && value <= '9') || value == '$'
}

func isSQLIdentifierStart(value byte) bool {
	return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
		value == '_' || value >= 0x80
}

func skipSQLQuoted(sql string, start int, quote byte) int {
	escapeString := quote == '\'' && isEscapeStringPrefix(sql, start)
	for index := start + 1; index < len(sql); index++ {
		if escapeString && sql[index] == '\\' && index+1 < len(sql) {
			index++
			continue
		}
		if sql[index] != quote {
			continue
		}
		if index+1 < len(sql) && sql[index+1] == quote {
			index++
			continue
		}
		return index
	}
	return len(sql) - 1
}

func skipSQLLineComment(sql string, start int) int {
	for index := start + 2; index < len(sql); index++ {
		if sql[index] == '\n' {
			return index
		}
	}
	return len(sql) - 1
}

func skipSQLBlockComment(sql string, start int) int {
	depth := 1
	for index := start + 2; index+1 < len(sql); {
		switch {
		case sql[index] == '/' && sql[index+1] == '*':
			depth++
			index += 2
		case sql[index] == '*' && sql[index+1] == '/':
			depth--
			index += 2
			if depth == 0 {
				return index - 1
			}
		default:
			index++
		}
	}
	return len(sql) - 1
}

func skipSQLDollarQuote(sql string, start int, tag string) int {
	offset := start + len(tag)
	if end := strings.Index(sql[offset:], tag); end >= 0 {
		return offset + end + len(tag) - 1
	}
	return len(sql) - 1
}

func parseDollarTag(value string) (string, bool) {
	if len(value) < 2 || value[0] != '$' {
		return "", false
	}
	if value[1] == '$' {
		return "$$", true
	}
	if !isSQLIdentifierStart(value[1]) {
		return "", false
	}
	for index := 2; index < len(value); index++ {
		ch := value[index]
		if ch == '$' {
			return value[:index+1], true
		}
		if !isSQLIdentifierByte(ch) {
			return "", false
		}
	}
	return "", false
}

// ValidatePostgresTargetDatabase validates a postgres restore target name.
func ValidatePostgresTargetDatabase(database string) error {
	return validatePostgresTargetDatabase(database)
}

// ValidateMySQLTargetDatabase validates a mysql restore target name.
func ValidateMySQLTargetDatabase(database string) error {
	return validateMySQLTargetDatabase(database)
}

func validatePostgresTargetDatabase(database string) error {
	if strings.TrimSpace(database) == "" {
		return fmt.Errorf("postgres database is required")
	}
	if database == "postgres" {
		return fmt.Errorf("postgres database %q is reserved and cannot be a restore target", database)
	}
	if strings.IndexFunc(database, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("postgres database %q contains control characters", database)
	}
	return nil
}

func postgresQuery(ctx context.Context, docker *dockerx.Client, containerID, user, database, sql string) (string, error) {
	script := `PGPASSWORD="${POSTGRES_PASSWORD:-}" exec psql -X -At -v ON_ERROR_STOP=1 -U "$1" -d "$2" -c "$3"`
	result, err := docker.Exec(ctx, containerID, []string{"sh", "-c", script, "_", user, database, sql}, nil)
	if err != nil {
		return "", err
	}
	if result.ExitCode != 0 {
		return "", commandFailureError("postgres query failed", result.ExitCode, result.Stderr)
	}
	return result.RawStdout, nil
}
