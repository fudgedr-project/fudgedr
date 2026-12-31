package drivers

import (
	"context"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

func TestTreeManifestMatchesAndDetectsChange(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nested", "empty.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	manifest, err := TreeManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version != 6 || manifest.Empty || manifest.FileCount != 2 || manifest.TotalBytes != 5 || manifest.TreeHash == "" {
		t.Fatalf("manifest = %+v", manifest)
	}
	if err := VerifyTreeManifest(dir, manifest); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := VerifyTreeManifest(dir, nil); err == nil {
		t.Fatal("nil manifest accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeManifest(dir, manifest); err == nil {
		t.Fatal("changed tree passed verification")
	}
}

func TestTreeManifestEmptyDirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	manifest, err := TreeManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Empty || manifest.FileCount != 0 || manifest.TreeHash == "" {
		t.Fatalf("empty manifest = %+v", manifest)
	}
	if err := VerifyTreeManifest(dir, manifest); err != nil {
		t.Fatalf("empty verify: %v", err)
	}
	withEmpty := t.TempDir()
	if err := os.MkdirAll(filepath.Join(withEmpty, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	changed, err := TreeManifest(withEmpty)
	if err != nil {
		t.Fatal(err)
	}
	if changed.TreeHash == manifest.TreeHash {
		t.Fatal("tree manifest ignores empty directories")
	}
	if changed.Empty || changed.FileCount != 0 || changed.TotalBytes != 0 {
		t.Fatalf("directory-only tree manifest = %+v", changed)
	}
	if err := VerifyTreeManifest(withEmpty, changed); err != nil {
		t.Fatalf("directory-only tree verify: %v", err)
	}
	if err := VerifyTreeManifest(withEmpty, manifest); err == nil {
		t.Fatal("tree with extra empty directory passed old manifest")
	}
}

// Spec: DRV-010
func TestSplitSQLStatementsAndRoleParsing(t *testing.T) {
	t.Parallel()
	sql := `CREATE ROLE postgres;
CREATE ROLE "a;b" WITH LOGIN;
DO $$ BEGIN
  RAISE NOTICE 'semi;colon';
END $$;
-- comment; with semicolon
GRANT ALL ON DATABASE postgres TO "a;b";`
	statements := splitSQLStatements(sql)
	if len(statements) != 4 {
		t.Fatalf("statements = %d: %q", len(statements), statements)
	}
	if !strings.HasSuffix(strings.TrimSpace(statements[0]), ";") || !strings.HasSuffix(strings.TrimSpace(statements[3]), ";") {
		t.Fatalf("statement terminators not preserved: %q", statements)
	}
	globals := `--
-- PostgreSQL database cluster dump
--
SET default_transaction_read_only = off;
-- comment header before role
CREATE ROLE app LOGIN PASSWORD 'secret';
GRANT app TO postgres;`
	cleaned := stripSQLComments(globals)
	reconstructed := splitSQLStatements(cleaned)
	if len(reconstructed) != 3 {
		t.Fatalf("globals statements = %d: %q", len(reconstructed), reconstructed)
	}
	joined := strings.Join(reconstructed, "\n")
	for _, want := range []string{"SET default_transaction_read_only = off;", "CREATE ROLE app LOGIN PASSWORD 'secret';", "GRANT app TO postgres;"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("globals reconstruction missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "--") {
		t.Fatalf("comments retained in globals SQL:\n%s", joined)
	}
	if role, ok := parseCreateRole(strings.TrimSpace(reconstructed[1])); !ok || role != "app" {
		t.Fatalf("role after comment header not parsed: %q %v", role, ok)
	}
	if role, ok := parseCreateRole(strings.TrimSpace(statements[0])); !ok || role != "postgres" {
		t.Fatalf("parse postgres role = %q %v", role, ok)
	}
	if role, ok := parseCreateRole(strings.TrimSpace(statements[1])); !ok || role != "a;b" {
		t.Fatalf("parse quoted role = %q %v", role, ok)
	}
	if _, ok := parseCreateRole("GRANT ALL ON DATABASE postgres"); ok {
		t.Fatal("non-create statement parsed as role")
	}
}

// Spec: DRV-005
func TestResolveVolumeNameUsesContainerMount(t *testing.T) {
	t.Parallel()
	container := uncloudx.ContainerInfo{Mounts: []uncloudx.Mount{{Type: "volume", Name: "proj_data", Destination: "/data"}}}
	name, err := resolveVolumeName(container, nil, "data")
	if err != nil || name != "proj_data" {
		t.Fatalf("resolved = %q err=%v", name, err)
	}
	if name, err := resolveVolumeName(container, nil, "proj_data"); err != nil || name != "proj_data" {
		t.Fatalf("declared match = %q err=%v", name, err)
	}
	if _, err := resolveVolumeName(container, nil, "compose-logical"); err == nil {
		t.Fatal("mismatched declared volume accepted")
	}
	multiple := uncloudx.ContainerInfo{Mounts: []uncloudx.Mount{
		{Type: "volume", Name: "one"}, {Type: "volume", Name: "two"},
	}}
	if _, err := resolveVolumeName(multiple, nil, "composed"); err == nil {
		t.Fatal("ambiguous volume mounts accepted")
	}
	if _, err := resolveVolumeName(uncloudx.ContainerInfo{}, nil, "data"); err == nil {
		t.Fatal("volume with no container mounts accepted")
	}
}

// Spec: BKP-008, DRV-019
func TestDatabaseManifestComparison(t *testing.T) {
	t.Parallel()
	expected := &s3store.VerificationManifest{
		Version: 1, Tables: map[string]int64{"public.users": 2}, Objects: []string{"view:public.v"},
	}
	if err := compareDatabaseManifest(expected, map[string]int64{"public.users": 2}, []string{"view:public.v"}); err != nil {
		t.Fatalf("matching manifest rejected: %v", err)
	}
	if err := compareDatabaseManifest(expected, map[string]int64{"public.users": 3}, []string{"view:public.v"}); err == nil {
		t.Fatal("row count mismatch accepted")
	}
	if err := compareDatabaseManifest(expected, nil, nil); err == nil {
		t.Fatal("empty database accepted against non-empty manifest")
	}
	empty := &s3store.VerificationManifest{Version: 1, Empty: true}
	if err := compareDatabaseManifest(empty, nil, nil); err != nil {
		t.Fatalf("explicit empty manifest rejected: %v", err)
	}
	if err := compareDatabaseManifest(empty, map[string]int64{"t": 1}, nil); err == nil {
		t.Fatal("non-empty database accepted against empty manifest")
	}
}

func TestSafetyAndScratchResourcesDeterministic(t *testing.T) {
	t.Parallel()
	outcome := &PreflightOutcome{Host: "host-a", ContainerID: "cid", Mountpoint: "/var/lib/docker/volumes/x/_data", Path: "/srv/config"}
	if got := SafetyResource("data", "volume", outcome, "op-1"); got != "/var/lib/docker/volumes/x/_data.fudge-safety-op_1" {
		t.Fatalf("volume safety = %q", got)
	}
	if got := SafetyResource("db", "postgres", outcome, "op-1"); got != "db:postgres:host-a:cid:fudge_safety_db_op_1" {
		t.Fatalf("postgres safety = %q", got)
	}
	if got := SafetyResource("db", "mysql", outcome, "op-1"); got != "db:mysql:host-a:cid:fudge_safety_db_op_1" {
		t.Fatalf("mysql safety = %q", got)
	}
	if got := ScratchResource("cfg", "path", outcome, "op-1"); got != "path:host-a:/srv/.fudge-staging-op_1-cfg" {
		t.Fatalf("path scratch = %q", got)
	}
	if got := ScratchResource("db", "postgres", outcome, "op-1"); got != "db:postgres:host-a:cid:fudge_tmp_db_op_1" {
		t.Fatalf("db scratch = %q", got)
	}
}

// Spec: DRV-016
func TestMySQLAtomicRenameSQL(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "docker.log")
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		if err := appendFakeLog(logPath, strings.Join(args, " ")+"\n"); err != nil {
			return dockerx.Result{}, err
		}
		return dockerx.Result{}, nil
	})
	runtime := Runtime{Docker: docker}
	ctx := context.Background()
	if err := renameMySQLTables(ctx, runtime, "cid", "live", "temp", "safety", []string{"a", "b"}, []string{"c"}); err != nil {
		t.Fatal(err)
	}
	if err := rollbackMySQLTables(ctx, runtime, "cid", "live", "temp", "safety", []string{"a", "b"}, []string{"c"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected two mysql statements, got %d: %v", len(lines), lines)
	}
	if strings.Count(lines[0], "RENAME TABLE") != 1 || strings.Count(lines[0], " TO ") != 3 ||
		!strings.Contains(lines[0], "`live`.`a` TO `safety`.`a`") || !strings.Contains(lines[0], "`temp`.`c` TO `live`.`c`") {
		t.Fatalf("atomic rename statement wrong: %s", lines[0])
	}
	if strings.Count(lines[1], "RENAME TABLE") != 1 || !strings.Contains(lines[1], "`safety`.`a` TO `live`.`a`") {
		t.Fatalf("rollback rename statement wrong: %s", lines[1])
	}
}

// Spec: DRV-016
func TestMySQLManifestUsesDatabaseIndependentTablesAndFiltersViews(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	writeFakeTool(t, binDir, "mysql", `#!/usr/bin/env -S python3 -S
import sys, json
args = sys.argv[1:]
def respond(q):
    if "information_schema.tables" in q:
        return json.dumps({"schema":"source_db","table":"users"})+"\n"
    if "COUNT(*)" in q:
        return json.dumps({"schema":"source_db","table":"users","count":7})+"\n"
    if "information_schema.views" in q:
        return json.dumps({"kind":"view","name":"users_view"})+"\n"
    if "information_schema.routines" in q or "information_schema.triggers" in q or "information_schema.events" in q:
        return ""
    return ""
if "-e" in args:
    q = args[args.index("-e")+1]
    sys.stdout.write(respond(q))
    sys.exit(0)
for line in sys.stdin:
    line=line.strip()
    if not line: continue
    if "FUDGE_SENTINEL_END" in line:
        sys.stdout.write("FUDGE_SENTINEL_END\n"); sys.stdout.flush(); continue
    sys.stdout.write(respond(line)); sys.stdout.flush()
`)
	counts, objects, err := MySQLTableCounts(context.Background(), fakeDockerClient(binDir), "cid", "source_db")
	if err != nil {
		t.Fatal(err)
	}
	if counts["`source_db`.`users`"] != 7 || len(counts) != 1 {
		t.Fatalf("counts = %+v", counts)
	}
	if len(objects) != 1 || objects[0] != "view:`source_db`.`users_view`" {
		t.Fatalf("objects = %v", objects)
	}
}

func TestShowCreateMySQLColumnSelection(t *testing.T) {
	t.Parallel()
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, "SHOW CREATE TRIGGER"):
			return dockerx.Result{RawStdout: `<?xml version="1.0"?><resultset><row><field name="Trigger">trg</field><field name="SQL Original Statement">CREATE TRIGGER trg BEFORE INSERT ON users FOR EACH ROW&#10;SET @x=1</field></row></resultset>` + "\n"}, nil
		case strings.Contains(command, "SHOW CREATE VIEW"):
			return dockerx.Result{RawStdout: `<?xml version="1.0"?><resultset><row><field name="View">v1</field><field name="Create View">CREATE VIEW v1 AS SELECT 1</field></row></resultset>` + "\n"}, nil
		case strings.Contains(command, "SHOW CREATE PROCEDURE"):
			return dockerx.Result{RawStdout: `<?xml version="1.0"?><resultset><row><field name="Procedure">p1</field><field name="Create Procedure">CREATE PROCEDURE p1() SELECT 1</field></row></resultset>` + "\n"}, nil
		case strings.Contains(command, "SHOW CREATE EVENT"):
			return dockerx.Result{RawStdout: `<?xml version="1.0"?><resultset><row><field name="Event">e1</field><field name="Create Event">CREATE EVENT e1 ON SCHEDULE EVERY 1 DAY DO SELECT 1</field></row></resultset>` + "\n"}, nil
		default:
			return dockerx.Result{}, nil
		}
	})
	runtime := Runtime{Docker: docker}
	ctx := context.Background()
	cases := []struct{ kind, want string }{
		{"TRIGGER", "CREATE TRIGGER trg BEFORE INSERT ON users FOR EACH ROW\nSET @x=1"},
		{"VIEW", "CREATE VIEW v1 AS SELECT 1"},
		{"PROCEDURE", "CREATE PROCEDURE p1() SELECT 1"},
		{"EVENT", "CREATE EVENT e1 ON SCHEDULE EVERY 1 DAY DO SELECT 1"},
	}
	for _, tc := range cases {
		got, err := showCreateMySQL(ctx, runtime, "cid", "db", tc.kind, "obj")
		if err != nil || got != tc.want {
			t.Fatalf("showCreateMySQL(%s) = %q err=%v, want %q", tc.kind, got, err, tc.want)
		}
	}
	if mysqlObjectRank("view") >= mysqlObjectRank("trigger") {
		t.Fatal("views must be created before triggers")
	}
}

func TestDatabaseObjectNamePreservesOperationSuffix(t *testing.T) {
	t.Parallel()
	longComponent := strings.Repeat("component", 10)
	name := databaseObjectName("fudge_safety_", longComponent, "20261219T051231Z-abcdef")
	if len(name) > 63 {
		t.Fatalf("database name length %d exceeds 63: %s", len(name), name)
	}
	if !strings.HasSuffix(name, "_20261219T051231Z_abcdef") {
		t.Fatalf("operation suffix lost: %s", name)
	}
}

func TestMySQLSafetyMetadataPersistsAndLoads(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "docker.log")
	docker := hookDocker(t, func(_ context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
		command := strings.Join(args, " ")
		if err := appendFakeLog(logPath, command+"\n"); err != nil {
			return dockerx.Result{}, err
		}
		if strings.Contains(command, "HEX") && strings.Contains(command, "sql") {
			out := `{"source":"target","kind":"view","name":"7631","sql":"` + hex.EncodeToString([]byte("CREATE VIEW v1 AS SELECT 1")) +
				`","sql_mode":"","character_set_client":"","collation_connection":"","time_zone":""}` + "\n" +
				`{"source":"temp","kind":"procedure","name":"7031","sql":"` + hex.EncodeToString([]byte("CREATE PROCEDURE p1() SELECT 1")) +
				`","sql_mode":"","character_set_client":"","collation_connection":"","time_zone":""}` + "\n"
			return dockerx.Result{RawStdout: out}, nil
		}
		if stdin != nil {
			data, err := io.ReadAll(stdin)
			if err != nil {
				return dockerx.Result{}, err
			}
			if err := appendFakeLog(logPath+".stdin", string(data)); err != nil {
				return dockerx.Result{}, err
			}
		}
		return dockerx.Result{}, nil
	})
	runtime := Runtime{Docker: docker}
	ctx := context.Background()
	target := []mysqlObjectDefinition{{kind: "view", name: "v1", sql: "CREATE VIEW v1 AS SELECT 1"}}
	temp := []mysqlObjectDefinition{{kind: "procedure", name: "p1", sql: "CREATE PROCEDURE p1() SELECT 1"}}
	if err := persistMySQLSwapMetadata(ctx, runtime, "cid", "fudge_safety_db", target, temp); err != nil {
		t.Fatalf("persist metadata: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := os.ReadFile(logPath + ".stdin")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "--default-character-set=utf8mb4") || !strings.Contains(string(logged), "fudge_safety_db") {
		t.Fatalf("metadata write did not target safety db: %s", logged)
	}
	if !strings.Contains(string(stdin), "_fudge_safety_objects") || !strings.Contains(string(stdin), "CREATE TABLE") || !strings.Contains(string(stdin), "X'") {
		t.Fatalf("metadata SQL missing table or hex definitions: %s", stdin)
	}
	loadedTarget, loadedTemp, err := loadMySQLSwapMetadata(ctx, runtime, "cid", "fudge_safety_db")
	if err != nil {
		t.Fatalf("load metadata: %v", err)
	}
	if len(loadedTarget) != 1 || loadedTarget[0].sql != target[0].sql || len(loadedTemp) != 1 || loadedTemp[0].sql != temp[0].sql {
		t.Fatalf("loaded metadata = %+v / %+v", loadedTarget, loadedTemp)
	}
}

func TestVerifyExtractedTreeManifestAllowsNonRootOwnershipMismatch(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; restic restore preserves ownership")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := TreeManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.TreeContentHash == "" {
		t.Fatal("current tree manifest missing tree_content_hash")
	}
	manifest.TreeHash = strings.Repeat("0", 64)
	if err := VerifyExtractedTreeManifest(dir, manifest); err != nil {
		t.Fatalf("non-root extract verification rejected matching content/mode: %v", err)
	}
	if err := VerifyTreeManifest(dir, manifest); err == nil {
		t.Fatal("exact verification accepted an ownership mismatch")
	}
}

type fakeOwnershipInfo struct {
	mode os.FileMode
	stat *syscall.Stat_t
}

func (f fakeOwnershipInfo) Name() string       { return "entry" }
func (f fakeOwnershipInfo) Size() int64        { return 0 }
func (f fakeOwnershipInfo) Mode() os.FileMode  { return f.mode }
func (f fakeOwnershipInfo) ModTime() time.Time { return time.Time{} }
func (f fakeOwnershipInfo) IsDir() bool        { return false }
func (f fakeOwnershipInfo) Sys() any           { return f.stat }

// Spec: STO-006, DRV-019
func TestTreeManifestV4IncludesSpecialModeBits(t *testing.T) {
	t.Parallel()
	info := fakeOwnershipInfo{mode: 0o4755, stat: &syscall.Stat_t{Mode: 0o104755, Uid: 1000, Gid: 1001}}
	mode4, uid4, gid4 := fileOwnership(info, 4)
	if mode4 != 0o4755 || uid4 != 1000 || gid4 != 1001 {
		t.Fatalf("v4 ownership = %o %d %d, want 4755 1000 1001", mode4, uid4, gid4)
	}
	mode3, _, _ := fileOwnership(info, 3)
	if mode3 != 0o755 {
		t.Fatalf("v3 ownership mode = %o, want 755", mode3)
	}
	var v4, v3 strings.Builder
	appendTreeDirectory(&v4, nil, "sub", info, 4)
	appendTreeDirectory(&v3, nil, "sub", info, 3)
	if v4.String() == v3.String() {
		t.Fatalf("v4 tree entry ignored special mode bits: %q", v4.String())
	}
}

func TestTreeManifestV6TracksRootMetadataWithLegacyCompatibility(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	v6, err := TreeManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v6.Version != 6 {
		t.Fatalf("TreeManifest version = %d, want 6", v6.Version)
	}
	if len(v6.HardlinkGroups) != 0 {
		t.Fatalf("v6 manifest recorded hardlinks for unlinked tree: %+v", v6.HardlinkGroups)
	}
	if err := VerifyTreeManifest(dir, v6); err != nil {
		t.Fatalf("v6 verify: %v", err)
	}
	v5, err := treeManifestForVersion(dir, 5)
	if err != nil {
		t.Fatal(err)
	}
	if v5.Version != 5 {
		t.Fatalf("v5 version = %d, want 5", v5.Version)
	}
	if err := VerifyTreeManifest(dir, v5); err != nil {
		t.Fatalf("v5 compatibility verify: %v", err)
	}
	v4, err := treeManifestForVersion(dir, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeManifest(dir, v4); err != nil {
		t.Fatalf("v4 compatibility verify: %v", err)
	}
	v3, err := treeManifestForVersion(dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeManifest(dir, v3); err != nil {
		t.Fatalf("v3 compatibility verify: %v", err)
	}
	v2, err := treeManifestForVersion(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if v2.Version != 2 || v2.TreeHash == v4.TreeHash || v5.TreeHash == v4.TreeHash || v6.TreeHash == v5.TreeHash {
		t.Fatalf("v2/v4/v5/v6 hashes not distinct: v2=%+v v4=%+v v5=%+v v6=%+v", v2, v4, v5, v6)
	}
	if v3.TreeHash != v4.TreeHash {
		t.Fatalf("v3/v4 hashes differ without special mode bits: v3=%+v v4=%+v", v3, v4)
	}
	if v3.TreeContentHash != v4.TreeContentHash {
		t.Fatalf("v3/v4 content hashes differ without special mode bits: v3=%+v v4=%+v", v3, v4)
	}
	if err := VerifyTreeManifest(dir, v2); err != nil {
		t.Fatalf("v2 compatibility verify: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeManifest(dir, v6); err == nil {
		t.Fatal("v6 manifest accepted root mode change")
	}
	if err := VerifyTreeManifest(dir, v5); err == nil {
		t.Fatal("v5 manifest accepted root mode change")
	}
	if err := VerifyTreeManifest(dir, v4); err != nil {
		t.Fatalf("v4 manifest should ignore root mode change: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeManifest(dir, v6); err == nil {
		t.Fatal("v6 manifest accepted file mode change")
	}
	if err := VerifyTreeManifest(dir, v5); err == nil {
		t.Fatal("v5 manifest accepted file mode change")
	}
	if err := VerifyTreeManifest(dir, v4); err == nil {
		t.Fatal("v4 manifest accepted mode change")
	}
	if err := VerifyTreeManifest(dir, v2); err != nil {
		t.Fatalf("v2 manifest should ignore mode change: %v", err)
	}
}

func TestTreeManifestV6RootEntryDoesNotChangeEmptySemantics(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	manifest, err := TreeManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version != 6 || !manifest.Empty || manifest.FileCount != 0 || manifest.TotalBytes != 0 {
		t.Fatalf("empty v6 manifest = %+v", manifest)
	}
	if err := VerifyTreeManifest(dir, manifest); err != nil {
		t.Fatalf("empty v6 verify: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	changed, err := TreeManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Empty || changed.FileCount != 0 || changed.TotalBytes != 0 {
		t.Fatalf("directory-only v6 manifest = %+v", changed)
	}
	if changed.TreeHash == manifest.TreeHash {
		t.Fatal("v6 root entry made empty and directory-only hashes equal")
	}
}

func TestTreeManifestV6HardlinkGroupingAndBreakDetection(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(first, []byte("shared"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(first, filepath.Join(dir, "b.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(first, filepath.Join(dir, "nested", "c.txt")); err != nil {
		t.Fatal(err)
	}
	manifest, err := TreeManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	wantGroups := [][]string{{"a.txt", "b.txt", "nested/c.txt"}}
	if !reflect.DeepEqual(manifest.HardlinkGroups, wantGroups) {
		t.Fatalf("hardlink groups = %+v, want %+v", manifest.HardlinkGroups, wantGroups)
	}
	if err := VerifyTreeManifest(dir, manifest); err != nil {
		t.Fatalf("v6 hardlink verify: %v", err)
	}
	if err := VerifyExtractedTreeManifest(dir, manifest); err != nil {
		t.Fatalf("v6 extracted hardlink verify: %v", err)
	}
	v5, err := treeManifestForVersion(dir, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(v5.HardlinkGroups) != 0 {
		t.Fatalf("v5 compatibility manifest recorded hardlinks: %+v", v5.HardlinkGroups)
	}
	if err := VerifyTreeManifest(dir, v5); err != nil {
		t.Fatalf("v5 compatibility verify with hardlinks: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "b.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("shared"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeManifest(dir, manifest); err == nil || !strings.Contains(err.Error(), "hardlink") {
		t.Fatalf("broken hardlink verify error = %v", err)
	}
	if err := VerifyExtractedTreeManifest(dir, manifest); err == nil || !strings.Contains(err.Error(), "hardlink") {
		t.Fatalf("broken hardlink extracted verify error = %v", err)
	}
	if err := VerifyTreeManifest(dir, v5); err != nil {
		t.Fatalf("v5 compatibility rejected broken hardlink: %v", err)
	}

	unexpected := t.TempDir()
	if err := os.WriteFile(filepath.Join(unexpected, "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unexpected, "y"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	noLinks, err := TreeManifest(unexpected)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(unexpected, "y")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(unexpected, "x"), filepath.Join(unexpected, "y")); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeManifest(unexpected, noLinks); err == nil || !strings.Contains(err.Error(), "hardlink") {
		t.Fatalf("unexpected hardlink verify error = %v", err)
	}
}

func TestTreeManifestV6RejectsSpecialFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "regular.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("regular.txt", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := TreeManifest(dir); err == nil || !strings.Contains(err.Error(), "special file") || !strings.Contains(err.Error(), "pipe") {
		t.Fatalf("v6 TreeManifest special file error = %v", err)
	}
	v5, err := treeManifestForVersion(dir, 5)
	if err != nil {
		t.Fatalf("v5 compatibility rejected special file: %v", err)
	}
	if err := VerifyTreeManifest(dir, v5); err != nil {
		t.Fatalf("v5 compatibility verify with special file: %v", err)
	}
	if err := os.Remove(fifo); err != nil {
		t.Fatal(err)
	}
	socketDir, err := os.MkdirTemp("/tmp", "fudge-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(socketDir)
	socketPath := filepath.Join(socketDir, "sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if _, err := TreeManifest(socketDir); err == nil || !strings.Contains(err.Error(), "special file") || !strings.Contains(err.Error(), "sock") {
		t.Fatalf("v6 TreeManifest socket error = %v", err)
	}
}
