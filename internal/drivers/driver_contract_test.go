package drivers

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

func TestMySQLApplyDefinitionUsesShellQuoteWithoutSubstitution(t *testing.T) {
	t.Parallel()
	binDir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "mysql-argv.log")
	mysqlScript := `#!/bin/sh
{
  printf '['
  sep=''
  for arg in "$@"; do
    printf '%s"%s"' "$sep" "$arg"
    sep=','
  done
  printf ']\n'
} >> ` + shellQuote(logPath) + `
`
	if err := os.WriteFile(filepath.Join(binDir, "mysql"), []byte(mysqlScript), 0o755); err != nil {
		t.Fatal(err)
	}
	docker := hookDocker(t, func(ctx context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
		if len(args) < 6 || args[0] != "exec" || args[3] != "sh" || args[4] != "-c" {
			return dockerx.Result{}, fmt.Errorf("unexpected docker args: %v", args)
		}
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", args[5])
		cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
		if stdin != nil {
			cmd.Stdin = stdin
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		result := dockerx.Result{RawStdout: stdout.String(), RawStderr: stderr.String()}
		if runErr == nil {
			return result, nil
		}
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
			return result, nil
		}
		return result, runErr
	})
	ctx := context.Background()
	if err := mysqlApplyDefinition(ctx, docker, "cid", "appdb", "CREATE VIEW v AS SELECT 1"); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), `--database=appdb`) {
		t.Fatalf("mysql database argument missing or transformed: %s", logged)
	}
	if strings.Contains(string(logged), "`appdb`") {
		t.Fatalf("backticked identifier reached shell/mysql argv: %s", logged)
	}
	marker := filepath.Join(t.TempDir(), "pwned")
	marker2 := marker + "2"
	database := "db`touch " + marker + "`$(touch " + marker + "2)"
	if err := mysqlApplyDefinition(ctx, docker, "cid", database, "CREATE VIEW v AS SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("shell substitution executed via database name: %v", err)
	}
	if _, err := os.Lstat(marker2); !os.IsNotExist(err) {
		t.Fatalf("dollar substitution executed via database name: %v", err)
	}
	logged, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), `"--database=db`+"`"+`touch `+marker+``+"`"+`$(touch `+marker+`2)"`) {
		t.Fatalf("database argument was not passed literally: %s", logged)
	}
}

// Spec: DRV-019
func TestDatabaseManifestV2AndLegacyVerification(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	streamHash := strings.Repeat("a", 64)

	t.Run("postgres v1 legacy", func(t *testing.T) {
		t.Parallel()
		binDir := writeFakeExecDocker(t)
		writeFakePSQL(t, binDir, `
if "FROM pg_tables" in q:
    return '{"schema":"public","table":"users"}\n'
if "COUNT(*)" in q:
    return '{"schema":"public","table":"users","count":2}\n'
if "FROM pg_views" in q:
    return '{"kind":"view","schema":"public","name":"v1"}\n'
if "FROM pg_proc" in q or "FROM pg_trigger" in q:
    return ""
if "SELECT 1" in q:
    return "1\n"
return ""
`)
		docker := fakeDockerClient(binDir)
		legacy := &s3store.VerificationManifest{
			Version: 1, Tables: map[string]int64{"public.users": 2},
			Objects: []string{"view:public.v1"}, StreamSHA256: streamHash,
		}
		if err := VerifyPostgresDatabase(ctx, docker, "cid", "postgres", "db", legacy); err != nil {
			t.Fatalf("legacy v1 postgres manifest rejected: %v", err)
		}
	})

	t.Run("postgres v2 and view-only", func(t *testing.T) {
		t.Parallel()
		binDir := writeFakeExecDocker(t)
		writeFakePSQL(t, binDir, `
if "FROM pg_tables" in q:
    return '{"schema":"public","table":"users"}\n'
if "COUNT(*)" in q:
    return '{"schema":"public","table":"users","count":2}\n'
if "FROM pg_views" in q:
    return '{"kind":"view","schema":"public","name":"v1"}\n'
if "FROM pg_proc" in q:
    return '{"kind":"routine","routine_kind":"f","schema":"public","name":"fn"}\n'
if "FROM pg_trigger" in q:
    return ""
if "SELECT 1" in q:
    return "1\n"
return ""
`)
		docker := fakeDockerClient(binDir)
		manifest := &s3store.VerificationManifest{
			Version: 2, Tables: map[string]int64{`"public"."users"`: 2},
			Objects: []string{`view:"public"."v1"`, `routine:f:"public"."fn"`}, StreamSHA256: streamHash,
		}
		if err := VerifyPostgresDatabase(ctx, docker, "cid", "postgres", "db", manifest); err != nil {
			t.Fatalf("v2 postgres manifest rejected: %v", err)
		}
		writeFakePSQL(t, binDir, `
if "FROM pg_tables" in q:
    return ""
if "FROM pg_views" in q:
    return '{"kind":"view","schema":"public","name":"only_view"}\n'
if "FROM pg_proc" in q or "FROM pg_trigger" in q:
    return ""
if "SELECT 1" in q:
    return "1\n"
return ""
`)
		viewOnly := &s3store.VerificationManifest{
			Version: 2, Objects: []string{`view:"public"."only_view"`}, StreamSHA256: streamHash,
		}
		if viewOnly.Empty {
			t.Fatal("view-only manifest marked empty")
		}
		if err := VerifyPostgresDatabase(ctx, docker, "cid", "postgres", "db", viewOnly); err != nil {
			t.Fatalf("view-only manifest rejected: %v", err)
		}
	})

	t.Run("mysql v1 legacy and v2 qualifier normalization", func(t *testing.T) {
		t.Parallel()
		binDir := writeFakeExecDocker(t)
		writeFakeMySQL(t, binDir, `
if "information_schema.tables" in q:
    return '{"schema":"fudge_tmp_db","table":"users"}\n'
if "COUNT(*)" in q:
    return '{"schema":"fudge_tmp_db","table":"users","count":2}\n'
if "information_schema.views" in q:
    if "HEX(table_name)" in q:
        return "7631\n"
    return '{"kind":"view","name":"v1"}\n'
if "SELECT 1" in q:
    return "1\n"
return ""
`)
		docker := fakeDockerClient(binDir)
		legacy := &s3store.VerificationManifest{
			Version: 1, Tables: map[string]int64{"users": 2},
			Objects: []string{"view:v1"}, StreamSHA256: streamHash,
		}
		if err := VerifyMySQLDatabaseForSource(ctx, docker, "cid", "fudge_tmp_db", "source_db", legacy); err != nil {
			t.Fatalf("legacy v1 mysql manifest rejected: %v", err)
		}
		v2 := &s3store.VerificationManifest{
			Version: 2, Tables: map[string]int64{"`source_db`.`users`": 2},
			Objects: []string{"view:`source_db`.`v1`"}, StreamSHA256: streamHash,
		}
		if err := VerifyMySQLDatabaseForSource(ctx, docker, "cid", "fudge_tmp_db", "source_db", v2); err != nil {
			t.Fatalf("v2 mysql temp-db verification rejected: %v", err)
		}
		if err := VerifyMySQLDatabase(ctx, docker, "cid", "target_db", v2); err != nil {
			t.Fatalf("v2 mysql live-target verification rejected: %v", err)
		}
		wrong := &s3store.VerificationManifest{
			Version: 2, Tables: map[string]int64{"`source_db`.`users`": 3},
			Objects: []string{"view:`source_db`.`v1`"}, StreamSHA256: streamHash,
		}
		if err := VerifyMySQLDatabaseForSource(ctx, docker, "cid", "fudge_tmp_db", "source_db", wrong); err == nil {
			t.Fatal("row count mismatch accepted")
		}
	})
}

// Spec: DRV-019
func TestTreeManifestSymlinkRootAndUnifiedValidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := TreeManifest(link); err == nil {
		t.Fatal("TreeManifest accepted symlink root")
	}
	if _, err := treeSize(link); err == nil {
		t.Fatal("treeSize accepted symlink root")
	}
	cfg := &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"app"}}}
	driver := config.DriverConfig{Type: "path", Host: "h", Service: "app", Path: link}
	if err := preflightPath(context.Background(), Runtime{Cfg: cfg}, driver, &PreflightOutcome{}, config.ProfileRestore); err == nil {
		t.Fatal("preflightPath accepted symlink target")
	}
	manifest, err := TreeManifest(realDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeManifest(realDir, &s3store.VerificationManifest{Version: 3, TreeHash: manifest.TreeHash}); err == nil {
		t.Fatal("VerifyTreeManifest accepted unsupported manifest version")
	}
	if err := VerifyTreeManifest(realDir, &s3store.VerificationManifest{Version: 2, TreeHash: "short"}); err == nil {
		t.Fatal("VerifyTreeManifest accepted malformed hash")
	}
	if err := VerifyTreeManifest(realDir, manifest); err != nil {
		t.Fatalf("valid tree manifest rejected: %v", err)
	}
}

func TestValidateMySQLCharsetCollationAndEscaping(t *testing.T) {
	t.Parallel()
	if err := ValidateMySQLCharsetCollation("", ""); err != nil {
		t.Fatalf("empty charset/collation rejected: %v", err)
	}
	if err := ValidateMySQLCharsetCollation("utf8mb4", "utf8mb4_0900_ai_ci"); err != nil {
		t.Fatalf("valid charset/collation rejected: %v", err)
	}
	for _, pair := range [][2]string{{"utf8mb4", ""}, {"", "utf8mb4_bin"}, {"utf8mb4;DROP", "utf8mb4_bin"}, {"utf8mb4", "utf8mb4`x"}} {
		if err := ValidateMySQLCharsetCollation(pair[0], pair[1]); err == nil {
			t.Fatalf("invalid charset/collation %q/%q accepted", pair[0], pair[1])
		}
	}
	if got := mysqlLiteral(`a\b'c`); got != `'a\\b''c'` {
		t.Fatalf("mysqlLiteral = %q", got)
	}
	if got := quotePostgresIdentifier(`a"b`); got != `"a""b"` {
		t.Fatalf("quotePostgresIdentifier = %q", got)
	}
	if got := quotePostgresLiteral(`a'b`); got != `E'a\'b'` {
		t.Fatalf("quotePostgresLiteral = %q", got)
	}
}

func TestPostgresSwapEscapesIdentifiersAndLiterals(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "psql.log")
	writeFakePSQLWithLog(t, binDir, `return ""`, logPath)
	docker := fakeDockerClient(binDir)
	runtime := Runtime{Docker: docker}
	if err := swapPostgresDatabase(context.Background(), runtime, "cid", "postgres", `app"x'`, "fudge_tmp", "fudge_safety"); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(logged)
	for _, want := range []string{
		`datname = E'app"x\''`,
		`ALTER DATABASE "app""x'" RENAME TO "fudge_safety"`,
		`ALTER DATABASE "fudge_safety" WITH ALLOW_CONNECTIONS true`,
		`ALTER DATABASE "fudge_tmp" RENAME TO "app""x'"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("swap SQL missing %q:\n%s", want, text)
		}
	}
}

// Spec: DRV-010
func TestApplyPostgresGlobalsSkipsExistingRoleAlter(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "psql.log")
	writeFakePSQLWithLog(t, binDir, `
if "SELECT rolname FROM pg_roles" in q:
    return "postgres\nexisting\n"
return ""
`, logPath)
	docker := fakeDockerClient(binDir)
	runtime := Runtime{Docker: docker}
	globals := []byte(`CREATE ROLE existing LOGIN PASSWORD 'oldsecret';
ALTER ROLE existing WITH SUPERUSER PASSWORD 'oldsecret';
CREATE ROLE "existing" LOGIN;
ALTER ROLE "existing" PASSWORD 'oldsecret';
CREATE ROLE fresh LOGIN PASSWORD 'newsecret';
ALTER ROLE fresh WITH LOGIN PASSWORD 'newsecret';
GRANT CONNECT ON DATABASE postgres TO fresh;
`)
	if err := ApplyPostgresGlobals(context.Background(), runtime, "cid", "postgres", globals); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(logged)
	if strings.Contains(text, "oldsecret") {
		t.Fatalf("existing role credentials/attributes applied:\n%s", text)
	}
	for _, want := range []string{"CREATE ROLE fresh", "ALTER ROLE fresh", "GRANT CONNECT ON DATABASE postgres TO fresh"} {
		if !strings.Contains(text, want) {
			t.Fatalf("globals missing %q:\n%s", want, text)
		}
	}
}

// Spec: SAF-009
func TestScratchCleanupValidatesDeterministicPathAndOperation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Drivers: map[string]config.DriverConfig{
		"cfg": {Type: "path", Host: "h", Service: "app", Path: target},
		"db":  {Type: "postgres", Host: "h", Service: "db", Database: "app"},
	}}
	runtime := Runtime{Cfg: cfg}
	staging, _ := restorePaths(target, "op-1", "cfg")
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CleanupScratchResourcesForOperation(ctx, runtime, "h", "op-1", []string{"path:h:" + staging}); err != nil {
		t.Fatalf("valid scratch path cleanup failed: %v", err)
	}
	if _, err := os.Lstat(staging); !os.IsNotExist(err) {
		t.Fatalf("staging path still exists: %v", err)
	}
	assertScratchOperationIDRejected(t, ctx, runtime, staging)
	assertScratchPathValidation(t, ctx, runtime, root, target, staging)
	assertScratchDatabaseValidation(t, ctx, runtime)
}

func assertScratchOperationIDRejected(t *testing.T, ctx context.Context, runtime Runtime, staging string) {
	if err := CleanupScratchResourcesForOperation(ctx, runtime, "h", "", []string{"path:h:" + staging}); err == nil {
		t.Fatal("empty operation ID accepted")
	}
	if err := CleanupScratchResourcesForOperation(ctx, runtime, "h", "op-2", []string{"path:h:" + staging}); err == nil {
		t.Fatal("unknown operation ID accepted")
	}
}

func assertScratchPathValidation(t *testing.T, ctx context.Context, runtime Runtime, root, target, staging string) {
	otherParent := filepath.Join(root, "other")
	unrelated := filepath.Join(otherParent, ".fudge-staging-op_1-cfg")
	if err := os.MkdirAll(unrelated, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, resource := range []string{
		"path:h:" + unrelated,
		"path:h:.fudge-staging-op_1-cfg",
		"path:h:" + filepath.Join(root, "..", "escape"),
	} {
		if err := CleanupScratchResourcesForOperation(ctx, runtime, "h", "op-1", []string{resource}); err == nil {
			t.Fatalf("invalid scratch path %q accepted", resource)
		}
	}
	if _, err := os.Lstat(unrelated); err != nil {
		t.Fatalf("unrelated directory removed: %v", err)
	}

	victim := filepath.Join(root, "victim")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkStaging, _ := restorePaths(target, "op-1", "cfg")
	if err := os.Symlink(victim, symlinkStaging); err != nil {
		t.Fatal(err)
	}
	if err := CleanupScratchResourcesForOperation(ctx, runtime, "h", "op-1", []string{"path:h:" + symlinkStaging}); err == nil {
		t.Fatal("symlink scratch path accepted")
	}
	if _, err := os.Lstat(victim); err != nil {
		t.Fatalf("symlink target removed: %v", err)
	}
	_ = os.Remove(symlinkStaging)

	fileStaging, _ := restorePaths(target, "op-1", "cfg")
	if err := os.WriteFile(fileStaging, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CleanupScratchResourcesForOperation(ctx, runtime, "h", "op-1", []string{"path:h:" + fileStaging}); err == nil {
		t.Fatal("non-directory scratch path accepted")
	}
	if _, err := os.Lstat(fileStaging); err != nil {
		t.Fatalf("non-directory scratch path removed: %v", err)
	}
	_ = os.Remove(fileStaging)
}

func assertScratchDatabaseValidation(t *testing.T, ctx context.Context, runtime Runtime) {
	expectedDB := databaseObjectName("fudge_tmp_", "db", "op-1")
	for _, resource := range []string{
		"db:postgres:h:cid:fudge_tmp_other_op_1",
		"db:mysql:h:cid:" + expectedDB,
		"db:postgres:h:cid:fudge_safety_db_op_2",
	} {
		if err := CleanupScratchResourcesForOperation(ctx, runtime, "h", "op-1", []string{resource}); err == nil {
			t.Fatalf("invalid scratch database resource %q accepted", resource)
		}
	}
	if err := dropScratchDatabase(ctx, runtime, "postgres", "cid", "live_db"); err == nil {
		t.Fatal("non-scratch database dropped")
	}
	if err := dropScratchDatabase(ctx, runtime, "postgres", "cid", "fudge_tmp_x;drop"); err == nil {
		t.Fatal("unsafe scratch database name accepted")
	}
}

func TestScratchCleanupResolvesVolumeMountpoint(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	mountpoint := filepath.Join(root, "vol", "_data")
	if err := os.MkdirAll(mountpoint, 0o755); err != nil {
		t.Fatal(err)
	}
	staging, _ := restorePaths(mountpoint, "op-1", "data")
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		if len(args) >= 2 && args[0] == "volume" && args[1] == "inspect" {
			return dockerx.Result{RawStdout: fmt.Sprintf(`[{"Name":"proj_data","Driver":"local","Mountpoint":%q}]`, mountpoint) + "\n"}, nil
		}
		return dockerx.Result{ExitCode: 1}, nil
	})
	cfg := &config.Config{Drivers: map[string]config.DriverConfig{
		"data": {Type: "volume", Host: "h", Service: "app", Volume: "proj_data"},
	}}
	runtime := Runtime{Cfg: cfg, Docker: docker}
	if err := CleanupScratchResourcesForOperation(ctx, runtime, "h", "op-1", []string{"path:h:" + staging}); err != nil {
		t.Fatalf("valid volume scratch cleanup failed: %v", err)
	}
	if _, err := os.Lstat(staging); !os.IsNotExist(err) {
		t.Fatalf("volume staging path still exists: %v", err)
	}
	unrelated := filepath.Join(root, ".fudge-staging-op_1-data")
	if err := os.MkdirAll(unrelated, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CleanupScratchResourcesForOperation(ctx, runtime, "h", "op-1", []string{"path:h:" + unrelated}); err == nil {
		t.Fatal("unrelated volume scratch path accepted")
	}
}

// Spec: DRV-017, DRV-018
func TestOpenStagedRestoreHardeningAndContainment(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	staging, safety := restorePaths(target, "op-1", "cfg")
	assertOpenStagedRestoreHardening(t, root, target, staging, safety)
	assertStagingContainment(t, root, target, staging, safety)
	_ = os.RemoveAll(staging)
}

func assertOpenStagedRestoreHardening(t *testing.T, root, target, staging, safety string) {
	t.Helper()
	staged, err := openStagedRestore(target, staging, safety)
	if err != nil {
		t.Fatalf("openStagedRestore: %v", err)
	}
	if info, err := os.Lstat(staging); err != nil || !info.IsDir() {
		t.Fatalf("staging not created: %v", err)
	}
	if _, err := openStagedRestore(target, staging, safety); !errors.Is(err, ErrScratchCollision) {
		t.Fatalf("existing staging path error = %v, want ErrScratchCollision", err)
	}
	staged.close()
	_ = os.RemoveAll(staging)

	if err := os.Symlink(target, staging); err != nil {
		t.Fatal(err)
	}
	if _, err := openStagedRestore(target, staging, safety); !errors.Is(err, ErrScratchCollision) {
		t.Fatalf("symlink staging path error = %v, want ErrScratchCollision", err)
	}
	_ = os.Remove(staging)
	if err := os.WriteFile(staging, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openStagedRestore(target, staging, safety); !errors.Is(err, ErrScratchCollision) {
		t.Fatalf("non-directory staging path error = %v, want ErrScratchCollision", err)
	}
	_ = os.Remove(staging)

	linkTarget := filepath.Join(root, "target-link")
	if err := os.Symlink(target, linkTarget); err != nil {
		t.Fatal(err)
	}
	linkStaging, linkSafety := restorePaths(linkTarget, "op-1", "cfg")
	if _, err := openStagedRestore(linkTarget, linkStaging, linkSafety); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink target accepted by openStagedRestore: %v", err)
	}
	wrongStaging := filepath.Join(root, "elsewhere", ".fudge-staging-op_1-cfg")
	if _, err := openStagedRestore(target, wrongStaging, safety); err == nil || !strings.Contains(err.Error(), "target parent") {
		t.Fatalf("staging outside target parent accepted: %v", err)
	}
}

func assertStagingContainment(t *testing.T, root, target, staging, safety string) {
	t.Helper()
	staged, err := openStagedRestore(target, staging, safety)
	if err != nil {
		t.Fatalf("openStagedRestore for containment: %v", err)
	}
	defer staged.close()
	if err := os.MkdirAll(filepath.Join(staging, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(staging, "data", "file")
	if err := os.WriteFile(restored, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureWithinStaging(staging, restored); err != nil {
		t.Fatalf("valid restored path rejected: %v", err)
	}
	if err := ensureWithinStaging(staging, filepath.Join(staging, "..", "escape")); err == nil {
		t.Fatal("escaping restored path accepted")
	}
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(staging, "link")); err != nil {
		t.Fatal(err)
	}
	if err := ensureWithinStaging(staging, filepath.Join(staging, "link", "secret")); err == nil {
		t.Fatal("symlink escape accepted")
	}
	if _, err := stagedPath(staging, "/srv/../etc"); err == nil {
		t.Fatal("traversal source path accepted")
	}
	if _, err := stagedPath(staging, "relative/path"); err == nil {
		t.Fatal("relative source path accepted")
	}
	got, err := stagedPath(staging, "/data/file")
	if err != nil || got != restored {
		t.Fatalf("stagedPath = %q err=%v", got, err)
	}
	staged.restoredRel = filepath.Join("data", "file")
	if err := staged.captureRestoredIdentity(); err != nil {
		t.Fatalf("captureRestoredIdentity: %v", err)
	}
	if err := staged.verifyBeforeSwap(); err != nil {
		t.Fatalf("valid swap preconditions rejected: %v", err)
	}
	if err := os.Remove(restored); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), restored); err != nil {
		t.Fatal(err)
	}
	if err := staged.verifyBeforeSwap(); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink restored path passed swap preconditions: %v", err)
	}
}

// Spec: DRV-005, DRV-006
func TestResolvePreflightContainerStoppedRecover(t *testing.T) {
	t.Parallel()
	services := []uncloudx.ServiceInfo{{Name: "app", Containers: []uncloudx.ContainerInfo{{
		ID: "c1", MachineName: "h", Running: false,
	}}}}
	pathDriver := config.DriverConfig{Type: "path", Host: "h", Service: "app"}
	container, err := resolvePreflightContainer(services, pathDriver, config.ProfileRecover)
	if err != nil || container.ID != "c1" {
		t.Fatalf("recover stopped path container = %+v err=%v", container, err)
	}
	if _, err := resolvePreflightContainer(services, pathDriver, config.ProfileRestore); err == nil {
		t.Fatal("restore accepted stopped path container")
	}
	volumeDriver := config.DriverConfig{Type: "volume", Host: "h", Service: "app", Volume: "data"}
	if container, err := resolvePreflightContainer(services, volumeDriver, config.ProfileRecover); err != nil || container.ID != "c1" {
		t.Fatalf("recover stopped volume container = %+v err=%v", container, err)
	}
	dbDriver := config.DriverConfig{Type: "postgres", Host: "h", Service: "app"}
	if _, err := resolvePreflightContainer(services, dbDriver, config.ProfileRecover); err == nil {
		t.Fatal("recover accepted stopped database container")
	}

	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"app"}}}
	driver := config.DriverConfig{Type: "path", Host: "h", Service: "app", Path: target}
	outcome := &PreflightOutcome{}
	source := s3store.ComponentRecord{Type: "path", MediaKind: s3store.MediaKindPath}
	if err := preflightTarget(context.Background(), Runtime{Cfg: cfg}, "cfg", driver, source, config.ProfileRecover, outcome, container, nil, false); err != nil {
		t.Fatalf("recover preflight with stopped container failed: %v", err)
	}
	if !outcome.ServiceExists || outcome.ContainerID != "c1" {
		t.Fatalf("outcome = %+v", outcome)
	}
}

func TestPostgresSnapshotExportAndCaptureTransaction(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "psql.log")
	writeFakePSQLWithLog(t, binDir, `
if "pg_export_snapshot" in q:
    return "00000003-0000001B-1\n"
if "FROM pg_tables" in q:
    return '{"schema":"public","table":"users"}\n'
if "COUNT(*)" in q:
    return '{"schema":"public","table":"users","count":2}\n'
if "FROM pg_views" in q:
    return '{"kind":"view","schema":"public","name":"v1"}\n'
if "FROM pg_proc" in q or "FROM pg_trigger" in q:
    return ""
return ""
`, logPath)
	docker := fakeDockerClient(binDir)
	ctx := context.Background()
	session, snapshotID, err := exportPostgresSnapshot(ctx, docker, "cid", "postgres", "db")
	if err != nil {
		t.Fatal(err)
	}
	if snapshotID != "00000003-0000001B-1" {
		t.Fatalf("snapshotID = %q", snapshotID)
	}
	data, err := capturePostgresSnapshot(ctx, docker, "cid", "postgres", "db", snapshotID)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.commitAndClose(); err != nil {
		t.Fatal(err)
	}
	if len(data.Tables) != 1 || data.Tables[0].Count != 2 || len(data.Objects) != 1 {
		t.Fatalf("captured data = %+v", data)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(logged)
	for _, want := range []string{
		"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;",
		"SELECT pg_export_snapshot();",
		"SET TRANSACTION SNAPSHOT E'00000003-0000001B-1'",
		"COMMIT;",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("postgres session log missing %q:\n%s", want, text)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasSuffix(line, ";") {
			t.Fatalf("postgres session line is not terminated with ';': %q\n%s", line, text)
		}
	}
}

// Spec: DRV-011
func TestMySQLCaptureUsesConsistentReadOnlyTransaction(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "mysql.log")
	writeFakeMySQLWithLog(t, binDir, `
if "--unbuffered" not in args:
    sys.stderr.write("mysql interactive session must use --unbuffered\n")
    sys.exit(2)
if "information_schema.tables" in q:
    return '{"schema":"db","table":"users"}\n'
if "COUNT(*)" in q:
    return '{"schema":"db","table":"users","count":3}\n'
if "information_schema.views" in q:
    return '{"kind":"view","name":"v1"}\n'
if "information_schema.routines" in q or "information_schema.triggers" in q or "information_schema.events" in q:
    return ""
return ""
`, logPath)
	docker := fakeDockerClient(binDir)
	data, err := captureMySQLSnapshot(context.Background(), docker, "cid", "db")
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Tables) != 1 || data.Tables[0].Count != 3 || len(data.Objects) != 1 {
		t.Fatalf("captured data = %+v", data)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(logged)
	if !strings.Contains(text, "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY;") || !strings.Contains(text, "COMMIT;") {
		t.Fatalf("mysql capture did not use consistent read-only transaction:\n%s", text)
	}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasSuffix(line, ";") {
			t.Fatalf("mysql session line is not terminated with ';': %q\n%s", line, text)
		}
	}
}

// Spec: BKP-008
func TestExtractTarEntriesRejectsDuplicatesAndHashesSingleDump(t *testing.T) {
	t.Parallel()
	buildTar := func(entries [][2]string) []byte {
		var buffer bytes.Buffer
		writer := tar.NewWriter(&buffer)
		for _, entry := range entries {
			if err := writer.WriteHeader(&tar.Header{Name: entry[0], Mode: 0o600, Size: int64(len(entry[1]))}); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write([]byte(entry[1])); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.Bytes()
	}
	duplicate := buildTar([][2]string{{"db.dump", "one"}, {"db.dump", "two"}})
	if _, _, _, err := extractTarEntries(tar.NewReader(bytes.NewReader(duplicate))); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate db.dump accepted: %v", err)
	}
	duplicateGlobals := buildTar([][2]string{{"globals.sql", "a"}, {"globals.sql", "b"}, {"db.dump", "x"}})
	if _, _, _, err := extractTarEntries(tar.NewReader(bytes.NewReader(duplicateGlobals))); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate globals.sql accepted: %v", err)
	}
	valid := buildTar([][2]string{{"globals.sql", "GLOBALS"}, {"db.dump", "PAYLOAD"}})
	dumpFile, dumpSHA, globals, err := extractTarEntries(tar.NewReader(bytes.NewReader(valid)))
	if err != nil {
		t.Fatal(err)
	}
	defer closeTempDump(dumpFile)
	sum := sha256.Sum256([]byte("PAYLOAD"))
	if dumpSHA != hex.EncodeToString(sum[:]) {
		t.Fatalf("dumpSHA = %s", dumpSHA)
	}
	content, err := os.ReadFile(dumpFile.Name())
	if err != nil || string(content) != "PAYLOAD" {
		t.Fatalf("dump content = %q err=%v", content, err)
	}
	if string(globals) != "GLOBALS" {
		t.Fatalf("globals = %q", globals)
	}
}

// Spec: BKP-014
func TestForgetSnapshotVerifiesLeaseAndPreservesFailure(t *testing.T) {
	t.Parallel()
	orderPath := filepath.Join(t.TempDir(), "order.log")
	resticClient := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, _, stderr io.Writer) (int, error) {
		if err := appendFakeLog(orderPath, "forget:"+strings.Join(args, " ")+"\n"); err != nil {
			return 1, err
		}
		_, _ = io.WriteString(stderr, "boom\n")
		return 1, nil
	})
	runtime := Runtime{
		Restic: resticClient,
		VerifyLease: func(context.Context) error {
			f, err := os.OpenFile(orderPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = f.WriteString("lease\n")
			return err
		},
	}
	err := forgetSnapshot(context.Background(), runtime, "00000001")
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("forget failure not preserved: %v", err)
	}
	order, readErr := os.ReadFile(orderPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	lines := strings.Split(strings.TrimSpace(string(order)), "\n")
	if len(lines) < 2 || lines[0] != "lease" || !strings.HasPrefix(lines[1], "forget:") {
		t.Fatalf("lease not verified before forget: %q", lines)
	}

	beforeLoss, readErr := os.ReadFile(orderPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	lostRuntime := runtime
	lostRuntime.VerifyLease = func(context.Context) error { return errors.New("lease lost") }
	err = forgetSnapshot(context.Background(), lostRuntime, "00000002")
	if err == nil || !strings.Contains(err.Error(), "lease") {
		t.Fatalf("lease loss not reported: %v", err)
	}
	afterLoss, readErr := os.ReadFile(orderPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(afterLoss) != string(beforeLoss) {
		t.Fatal("forget ran after lease loss")
	}
}

func TestPostgresVersionFailsClosedWithoutClientFallback(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	writeFakeToolHandler(t, binDir, "psql", func([]string, io.Reader) (string, string, int) {
		return "", "denied\n", 1
	})
	writeFakeToolHandler(t, binDir, "pg_dump", func([]string, io.Reader) (string, string, int) {
		return "pg_dump (PostgreSQL) 16.1\n", "", 0
	})
	docker := fakeDockerClient(binDir)
	if version, err := postgresVersion(context.Background(), docker, "cid", "postgres"); err == nil {
		t.Fatalf("postgresVersion fell back to client version: %q", version)
	}
}

func TestResolveDeclaredVolumeNameTightened(t *testing.T) {
	t.Parallel()
	if name, err := resolveDeclaredVolumeName([]string{"proj_data"}, "data"); err != nil || name != "proj_data" {
		t.Fatalf("single suffix mount = %q err=%v", name, err)
	}
	if _, err := resolveDeclaredVolumeName([]string{"proj_data", "other"}, "data"); err == nil {
		t.Fatal("suffix matched despite unrelated extra mount")
	}
	if _, err := resolveDeclaredVolumeName([]string{"proj_data"}, ""); err == nil {
		t.Fatal("empty declared volume accepted")
	}
	if name, err := resolveDeclaredVolumeName([]string{"proj_data"}, "proj_data"); err != nil || name != "proj_data" {
		t.Fatalf("exact volume = %q err=%v", name, err)
	}
}

func TestRecordSafetyWriteAheadDoesNotMarkRetained(t *testing.T) {
	t.Parallel()
	recorded := ""
	opts := RestoreOptions{RecordSafety: func(location string) error {
		recorded = location
		return nil
	}}
	result := RestoreOutcome{}
	if err := recordSafety(opts, &result, "fudge_safety_db_op_1"); err != nil {
		t.Fatal(err)
	}
	if recorded != "fudge_safety_db_op_1" || result.SafetyCopy != "fudge_safety_db_op_1" {
		t.Fatalf("safety not recorded write-ahead: %+v recorded=%q", result, recorded)
	}
	if result.SafetyRetained {
		t.Fatal("safety marked retained before it exists")
	}
}

// Spec: DRV-015
func TestLegacyV1PostgresManifestRestore(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	writeFakePSQL(t, binDir, `
if "FROM pg_tables" in q:
    return '{"schema":"public","table":"users"}\n'
if "COUNT(*)" in q:
    return '{"schema":"public","table":"users","count":2}\n'
if "FROM pg_views" in q:
    return '{"kind":"view","schema":"public","name":"v1"}\n'
if "FROM pg_proc" in q or "FROM pg_trigger" in q:
    return ""
if "SELECT 1" in q:
    return "1\n"
return ""
`)
	writeFakeToolHandler(t, binDir, "pg_restore", func(_ []string, stdin io.Reader) (string, string, int) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		return "", "", 0
	})
	resticClient := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := io.WriteString(stdout, "DUMPDATA")
		return 0, err
	})
	sum := sha256.Sum256([]byte("DUMPDATA"))
	legacy := &s3store.VerificationManifest{
		Version: 1, Tables: map[string]int64{"public.users": 2},
		Objects: []string{"view:public.v1"}, StreamSHA256: hex.EncodeToString(sum[:]),
	}
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "db", Manifest: legacy,
	}
	runtime := Runtime{
		Docker: fakeDockerClient(binDir),
		Restic: resticClient,
	}
	if err := RestorePostgresDump(context.Background(), runtime, "cid", "postgres", "db", source, "iac"); err != nil {
		t.Fatalf("legacy v1 manifest restore failed: %v", err)
	}
}

func TestStreamTarDumpWritesSnapshotAndClosesProcess(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	writeFakeToolHandler(t, binDir, "pg_dump", func([]string, io.Reader) (string, string, int) {
		return "DUMPDATA", "", 0
	})
	tarOut := filepath.Join(t.TempDir(), "component.tar")
	resticClient := hookRestic(t, func(_ context.Context, _ []string, stdin io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		handle, err := os.Create(tarOut)
		if err != nil {
			return 1, err
		}
		_, copyErr := io.Copy(handle, stdin)
		closeErr := handle.Close()
		if copyErr != nil {
			return 1, copyErr
		}
		if closeErr != nil {
			return 1, closeErr
		}
		_, err = io.WriteString(stdout, `{"message_type":"summary","snapshot_id":"00000001"}`+"\n")
		return 0, err
	})
	runtime := Runtime{
		Docker: fakeDockerClient(binDir),
		Restic: resticClient,
	}
	args := []string{"sh", "-c", `PGPASSWORD="${POSTGRES_PASSWORD:-}" exec pg_dump -Fc --snapshot="$3" -U "$1" -d "$2"`, "_", "postgres", "db", "00000003-0000001B-1"}
	result, err := streamTarDumpToResticFile(context.Background(), runtime, "cid", args, []byte("GLOBALS"), "component.tar", []string{"run=x"})
	if err != nil {
		t.Fatal(err)
	}
	if result.snapshotID != "00000001" {
		t.Fatalf("snapshotID = %q", result.snapshotID)
	}
	sum := sha256.Sum256([]byte("DUMPDATA"))
	if result.sha256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha256 = %q", result.sha256)
	}
	tarData, err := os.ReadFile(tarOut)
	if err != nil {
		t.Fatal(err)
	}
	reader := tar.NewReader(bytes.NewReader(tarData))
	entries := map[string]string{}
	for {
		header, nextErr := reader.Next()
		if nextErr != nil {
			break
		}
		content, readErr := io.ReadAll(reader)
		if readErr != nil {
			t.Fatal(readErr)
		}
		entries[header.Name] = string(content)
	}
	if entries["db.dump"] != "DUMPDATA" || entries["globals.sql"] != "GLOBALS" {
		t.Fatalf("tar entries = %+v", entries)
	}
}
