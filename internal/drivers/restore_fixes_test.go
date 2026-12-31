package drivers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func writeInspectExecDocker(t *testing.T, inspectJSON string) (*dockerx.Client, string) {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dockerPath := filepath.Join(root, "docker")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "inspect" ]; then
  printf '%%s\n' %q
  exit 0
fi
if [ "$1" = "exec" ]; then
  shift
  if [ "$1" = "-i" ]; then shift; fi
  shift
  PATH=%q:"$PATH" exec "$@"
fi
exit 1
`, inspectJSON, binDir)
	if err := os.WriteFile(dockerPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	docker := registerFakeDockerHook(t, dockerPath, binDir, inspectJSON)
	return docker, binDir
}

func emptyDatabaseManifest(t *testing.T, data []byte) *s3store.VerificationManifest {
	t.Helper()
	sum := sha256.Sum256(data)
	return &s3store.VerificationManifest{Version: 2, Empty: true, StreamSHA256: hex.EncodeToString(sum[:])}
}

func failingRestic(t *testing.T) *resticx.Client {
	t.Helper()
	return hookRestic(t, func(context.Context, []string, io.Reader, []*os.File, io.Writer, io.Writer) (int, error) {
		return 1, nil
	})
}

func TestDatabaseDataPathsPreserveSecretsCollidingWithNames(t *testing.T) {
	registrySnapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(registrySnapshot) })
	sign.RegisterSecrets([]string{"postgres", "mysql"})
	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "psql.log")
	writeFakePSQLWithLog(t, binDir, `
if "SELECT rolname FROM pg_roles" in q:
    return "postgres\nexisting\n"
if "SELECT raw_value" in q:
    return "postgres\n"
return ""
`, logPath)
	runtime := Runtime{Docker: fakeDockerClient(binDir)}
	globals := []byte("CREATE ROLE postgres LOGIN PASSWORD 'secret';\nCREATE ROLE fresh LOGIN;\nGRANT CONNECT ON DATABASE postgres TO postgres;\n")
	if err := ApplyPostgresGlobals(context.Background(), runtime, "cid", "postgres", globals); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(logged)
	if strings.Contains(text, "CREATE ROLE postgres") {
		t.Fatalf("existing postgres role was not recognized from raw query output:\n%s", text)
	}
	for _, want := range []string{"CREATE ROLE fresh", "GRANT CONNECT ON DATABASE postgres TO postgres"} {
		if !strings.Contains(text, want) {
			t.Fatalf("globals apply missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "[REDACTED]") {
		t.Fatalf("globals apply received redacted query output:\n%s", text)
	}
	rawValue, err := postgresQuery(context.Background(), runtime.Docker, "cid", "postgres", "postgres", "SELECT raw_value")
	if err != nil || strings.TrimSpace(rawValue) != "postgres" {
		t.Fatalf("postgresQuery raw output = %q err=%v", rawValue, err)
	}

	mysqlLog := filepath.Join(t.TempDir(), "mysql.log")
	writeFakeMySQLWithLog(t, binDir, `
if "SHOW CREATE VIEW" in q:
    return '<?xml version="1.0"?><resultset><row><field name="View">postgres</field><field name="Create View">CREATE VIEW \x60postgres\x60 AS SELECT 1</field></row></resultset>'
if "raw_value" in q:
    return "postgres\n"
return ""
`, mysqlLog)
	queryValue, err := mysqlQuery(context.Background(), runtime.Docker, "cid", "SELECT raw_value")
	if err != nil || strings.TrimSpace(queryValue) != "postgres" {
		t.Fatalf("mysqlQuery raw output = %q err=%v", queryValue, err)
	}
	definition, err := showCreateMySQL(context.Background(), runtime, "cid", "postgres", "VIEW", "postgres")
	if err != nil || definition != "CREATE VIEW `postgres` AS SELECT 1" {
		t.Fatalf("showCreateMySQL = %q err=%v", definition, err)
	}
	diagnostic := commandFailureError("failed", 1, "stderr postgres")
	if strings.Contains(diagnostic.Error(), "postgres") || !strings.Contains(diagnostic.Error(), "[REDACTED]") {
		t.Fatalf("diagnostic error not redacted: %v", diagnostic)
	}
}

func writePostgresProbePSQL(t *testing.T, binDir, logPath, tempCount, safetyCount string) {
	t.Helper()
	body := fmt.Sprintf(`#!/usr/bin/env -S python3 -S
import sys
log = %q
def record(q):
    with open(log, "a") as f:
        f.write(q + "\n")
args = sys.argv[1:]
if "-c" in args:
    q = args[args.index("-c")+1]
    record(q)
    if "FROM pg_database WHERE datname" in q:
        if "fudge_safety_db_op_1" in q:
            sys.stdout.write(%q + "\n")
        else:
            sys.stdout.write(%q + "\n")
        sys.exit(0)
    if "pg_stat_activity" in q:
        sys.stdout.write("0\n")
    sys.exit(0)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    record(line)
    if "FUDGE_SENTINEL_END" in line:
        sys.stdout.write("FUDGE_SENTINEL_END\n")
        sys.stdout.flush()
`, logPath, safetyCount, tempCount)
	writeFakeTool(t, binDir, "psql", body)
}

const postgresInspectFixture = `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`

func postgresRestoreFixture(t *testing.T) (s3store.ComponentRecord, *PreflightOutcome, config.DriverConfig, RestoreOptions) {
	t.Helper()
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream, SnapshotID: "00000001",
		Database: "app", DBVersion: "16.4", GlobalsPolicy: "iac", Manifest: emptyDatabaseManifest(t, nil),
	}
	outcome := &PreflightOutcome{ContainerID: "cid", Host: "host-a", Database: "app", DBVersion: "16.4"}
	return source, outcome, config.DriverConfig{Type: "postgres", Database: "app"}, RestoreOptions{OperationID: "op-1"}
}

// Spec: DRV-015, DRV-016
func TestRestoreRejectsContainerIdentityDrift(t *testing.T) {
	ctx := context.Background()
	server := &reviewFakeUncloudServer{containers: []reviewFakeUncloudContainer{
		{id: "cid-new", serviceID: "svc-db", serviceName: "db", running: true},
	}}
	uc := startReviewUncloud(t, server)
	runtime := Runtime{UC: uc}
	postgresSource := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream, SnapshotID: "00000001",
		Database: "app", DBVersion: "16.4", GlobalsPolicy: "iac", Manifest: emptyDatabaseManifest(t, nil),
	}
	postgresOutcome := &PreflightOutcome{ContainerID: "cid-old", ServiceExists: true, Host: "host-a", Database: "app", DBVersion: "16.4"}
	postgresDriver := config.DriverConfig{Type: "postgres", Host: "host-a", Service: "db", Database: "app"}
	if _, err := restorePostgres(ctx, runtime, "db", postgresDriver, postgresSource, postgresOutcome, RestoreOptions{OperationID: "op-1"}, RestoreOutcome{Component: "db"}); err == nil || !strings.Contains(err.Error(), "container identity drift") {
		t.Fatalf("postgres drift error = %v", err)
	}
	mysqlSource := s3store.ComponentRecord{
		Name: "db", Type: "mysql", MediaKind: s3store.MediaKindStream, SnapshotID: "00000001",
		Database: "app", DBVersion: "8.0.36", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci", Manifest: emptyDatabaseManifest(t, nil),
	}
	mysqlOutcome := &PreflightOutcome{ContainerID: "cid-old", ServiceExists: true, Host: "host-a", Database: "app", DBVersion: "8.0.36"}
	mysqlDriver := config.DriverConfig{Type: "mysql", Host: "host-a", Service: "db", Database: "app"}
	if _, err := restoreMySQL(ctx, runtime, "db", mysqlDriver, mysqlSource, mysqlOutcome, RestoreOptions{OperationID: "op-1"}, RestoreOutcome{Component: "db"}); err == nil || !strings.Contains(err.Error(), "container identity drift") {
		t.Fatalf("mysql drift error = %v", err)
	}
	matching := &PreflightOutcome{ContainerID: "cid-new", ServiceExists: true, Host: "host-a", Database: "app", DBVersion: "16.4"}
	if err := revalidateComponentContainer(ctx, runtime, "db", postgresDriver, matching); err != nil {
		t.Fatalf("matching container identity rejected: %v", err)
	}
	leaseLost := runtime
	leaseLost.VerifyLease = func(context.Context) error { return errors.New("lease lost") }
	if err := revalidateComponentContainer(ctx, leaseLost, "db", postgresDriver, matching); err == nil || !strings.Contains(err.Error(), "lease lost") {
		t.Fatalf("lease loss not enforced before identity revalidation: %v", err)
	}
	if err := revalidateComponentContainer(ctx, Runtime{}, "db", postgresDriver, matching); err == nil {
		t.Fatal("missing uncloud client did not fail closed")
	}
}

// Spec: DRV-015, DRV-016
func TestContainerDataHostPathResolvesDockerRootDir(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dockerRoot := filepath.Join(t.TempDir(), "docker-root")
	if err := os.MkdirAll(dockerRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	inspectJSON := `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		switch {
		case len(args) > 0 && args[0] == "inspect":
			return dockerx.Result{RawStdout: inspectJSON + "\n"}, nil
		case len(args) > 0 && args[0] == "info":
			return dockerx.Result{RawStdout: dockerRoot + "\n"}, nil
		default:
			return dockerx.Result{ExitCode: 1}, nil
		}
	})
	if got := dockerRootDir(ctx, docker); got != dockerRoot {
		t.Fatalf("dockerRootDir = %q, want %q", got, dockerRoot)
	}
	if got := containerDataHostPath(ctx, Runtime{Docker: docker}, &dockerx.ContainerInspect{}, "/var/lib/postgresql/data"); got != dockerRoot {
		t.Fatalf("containerDataHostPath = %q, want %q", got, dockerRoot)
	}
	source := s3store.ComponentRecord{Type: "postgres", Database: "app", DBVersion: "16.4", GlobalsPolicy: "iac", Manifest: emptyDatabaseManifest(t, nil)}
	outcome := &PreflightOutcome{ContainerID: "cid"}
	if err := preflightStoppedDatabase(ctx, Runtime{Docker: docker}, config.DriverConfig{Type: "postgres", Database: "app"}, source, outcome); err != nil {
		t.Fatal(err)
	}
	if outcome.StagingRoot != dockerRoot || outcome.DBVersion != "" || !outcome.DBVersionUnverified {
		t.Fatalf("stopped postgres outcome = %+v", outcome)
	}
	failing := hookDocker(t, func(context.Context, []string, io.Reader) (dockerx.Result, error) {
		return dockerx.Result{ExitCode: 1}, nil
	})
	if got := dockerRootDir(ctx, failing); got != "" {
		t.Fatalf("dockerRootDir fallback = %q, want empty", got)
	}
}

// Spec: DRV-015, DRV-016
func TestUnverifiedTargetVersionRevalidatesLive(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("postgres", func(t *testing.T) {
		binDir := writeFakeExecDocker(t)
		writeFakePSQL(t, binDir, `
if "SHOW server_version" in q:
    return "16.4\n"
return ""
`)
		runtime := Runtime{Docker: fakeDockerClient(binDir)}
		source := s3store.ComponentRecord{Type: "postgres", Database: "app", DBVersion: "16.4"}
		outcome := &PreflightOutcome{ContainerID: "cid", DBVersionUnverified: true}
		if err := verifyPostgresRestoreVersion(ctx, runtime, source, outcome, "postgres", false); err != nil {
			t.Fatalf("verifyPostgresRestoreVersion: %v", err)
		}
		if outcome.DBVersion != "16.4" || outcome.DBVersionUnverified {
			t.Fatalf("postgres outcome after live revalidation = %+v", outcome)
		}
		mismatch := source
		mismatch.DBVersion = "15.4"
		if err := verifyPostgresRestoreVersion(ctx, runtime, mismatch, &PreflightOutcome{ContainerID: "cid", DBVersionUnverified: true}, "postgres", false); err == nil || !strings.Contains(err.Error(), "version incompatibility") {
			t.Fatalf("postgres live revalidation accepted version mismatch: %v", err)
		}
	})
	t.Run("mysql", func(t *testing.T) {
		binDir := writeFakeExecDocker(t)
		writeFakeMySQL(t, binDir, `
if "SELECT VERSION()" in q:
    return "8.0.36\n"
return ""
`)
		runtime := Runtime{Docker: fakeDockerClient(binDir)}
		source := s3store.ComponentRecord{Type: "mysql", Database: "app", DBVersion: "8.0.36"}
		outcome := &PreflightOutcome{ContainerID: "cid", DBVersionUnverified: true}
		if err := verifyMySQLRestoreVersion(ctx, runtime, source, outcome, false); err != nil {
			t.Fatalf("verifyMySQLRestoreVersion: %v", err)
		}
		if outcome.DBVersion != "8.0.36" || outcome.DBVersionUnverified {
			t.Fatalf("mysql outcome after live revalidation = %+v", outcome)
		}
		emptyBin := writeFakeExecDocker(t)
		writeFakeMySQL(t, emptyBin, `return ""`)
		if err := verifyMySQLRestoreVersion(ctx, Runtime{Docker: fakeDockerClient(emptyBin)}, source, &PreflightOutcome{ContainerID: "cid", DBVersionUnverified: true}, false); err == nil || !strings.Contains(err.Error(), "empty version output") {
			t.Fatalf("empty mysql version revalidation error = %v", err)
		}
	})
}

// Spec: DRV-015
func TestPostgresRestoreCollision(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, outcome, driver, opts := postgresRestoreFixture(t)
	for _, tc := range []struct {
		name, tempCount, safetyCount string
	}{
		{"temp collision", "1", "0"},
		{"safety collision", "0", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docker, binDir := writeInspectExecDocker(t, postgresInspectFixture)
			logPath := filepath.Join(t.TempDir(), "psql.log")
			writePostgresProbePSQL(t, binDir, logPath, tc.tempCount, tc.safetyCount)
			runtime := Runtime{Docker: docker, Restic: failingRestic(t)}
			_, err := restorePostgres(ctx, runtime, "db", driver, source, outcome, opts, RestoreOutcome{Component: "db"})
			if err == nil || !strings.Contains(err.Error(), "already exists") {
				t.Fatalf("collision error = %v", err)
			}
			logged, readErr := os.ReadFile(logPath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			text := string(logged)
			if strings.Contains(text, "DROP DATABASE") || strings.Contains(text, "CREATE DATABASE") {
				t.Fatalf("collision cleanup mutated pre-existing databases:\n%s", text)
			}
		})
	}
}

// Spec: DRV-015
func TestPostgresRestoreStageFailureDropsOnlyCreatedTemp(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, outcome, driver, opts := postgresRestoreFixture(t)
	docker, binDir := writeInspectExecDocker(t, postgresInspectFixture)
	logPath := filepath.Join(t.TempDir(), "psql.log")
	writePostgresProbePSQL(t, binDir, logPath, "0", "0")
	runtime := Runtime{Docker: docker, Restic: failingRestic(t)}
	if _, err := restorePostgres(ctx, runtime, "db", driver, source, outcome, opts, RestoreOutcome{Component: "db"}); err == nil {
		t.Fatal("expected staging failure")
	}
	logged, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	text := string(logged)
	if !strings.Contains(text, `DROP DATABASE IF EXISTS "fudge_tmp_db_op_1"`) {
		t.Fatalf("created temp database not dropped:\n%s", text)
	}
	if strings.Contains(text, `DROP DATABASE IF EXISTS "fudge_safety_db_op_1"`) {
		t.Fatalf("uncreated safety database dropped:\n%s", text)
	}
}

// Spec: DRV-015, RST-009
func TestPostgresRestoreRollbackFailureRetainsStagedTemp(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, outcome, driver, opts := postgresRestoreFixture(t)
	docker, binDir := writeInspectExecDocker(t, postgresInspectFixture)
	root := t.TempDir()
	logPath := filepath.Join(root, "psql.log")
	writePostgresRetentionPSQL(t, binDir, logPath, filepath.Join(root, "safety-exists"))
	dump := []byte("DUMPDATA")
	dumpPath := filepath.Join(root, "db.dump")
	if err := os.WriteFile(dumpPath, dump, 0o600); err != nil {
		t.Fatal(err)
	}
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := stdout.Write(dump)
		return 0, err
	})
	pgRestoreLog := filepath.Join(root, "pg_restore.args")
	writeFakeToolHandler(t, binDir, "pg_restore", func(args []string, stdin io.Reader) (string, string, int) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		if err := appendFakeLog(pgRestoreLog, strings.Join(args, " ")+"\n"); err != nil {
			return "", err.Error(), 1
		}
		return "", "", 0
	})
	source.Manifest = emptyDatabaseManifest(t, dump)
	runtime := Runtime{Docker: docker, Restic: resticClient}
	result, err := restorePostgres(ctx, runtime, "db", driver, source, outcome, opts, RestoreOutcome{Component: "db"})
	if err == nil || !strings.Contains(err.Error(), "staged temp database fudge_tmp_db_op_1 retained") {
		t.Fatalf("retention error = %v", err)
	}
	if !result.SafetyRetained || result.SafetyCopy != SafetyResource("db", "postgres", outcome, "op-1") {
		t.Fatalf("safety retention not reported: %+v", result)
	}
	logged, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if strings.Contains(string(logged), `DROP DATABASE IF EXISTS "fudge_tmp_db_op_1"`) {
		t.Fatalf("staged temp database dropped after failed rollback:\n%s", logged)
	}
	args, readErr := os.ReadFile(pgRestoreLog)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if strings.Contains(string(args), "--no-owner") || strings.Contains(string(args), "--no-privileges") {
		t.Fatalf("pg_restore disables ownership/privileges: %s", args)
	}
}

func writePostgresRetentionPSQL(t *testing.T, binDir, logPath, markerPath string) {
	t.Helper()
	body := fmt.Sprintf(`#!/usr/bin/env -S python3 -S
import os, sys
log = %q
marker = %q
def record(q):
    with open(log, "a") as f:
        f.write(q + "\n")
def handle(q):
    record(q)
    if "FROM pg_database WHERE datname" in q:
        if "fudge_safety_db_op_1" in q:
            sys.stdout.write("1\n" if os.path.exists(marker) else "0\n")
        else:
            sys.stdout.write("0\n")
        return
    if "SELECT 1" in q:
        sys.stdout.write("1\n")
        return
    if "pg_stat_activity" in q:
        sys.stdout.write("0\n")
        return
    if "ALTER DATABASE" in q and 'RENAME TO "app"' in q:
        sys.exit(1)
    if 'ALTER DATABASE "app" RENAME TO "fudge_safety_db_op_1"' in q:
        open(marker, "w").close()
args = sys.argv[1:]
if "-c" in args:
    handle(args[args.index("-c")+1])
    sys.exit(0)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    if "FUDGE_SENTINEL_END" in line:
        sys.stdout.write("FUDGE_SENTINEL_END\n")
        sys.stdout.flush()
        continue
    record(line)
`, logPath, markerPath)
	writeFakeTool(t, binDir, "psql", body)
}

func writeMySQLProbe(t *testing.T, binDir, logPath, tempCount, safetyCount string) {
	t.Helper()
	body := fmt.Sprintf(`#!/usr/bin/env -S python3 -S
import sys
log = %q
def record(q):
    with open(log, "a") as f:
        f.write(q + "\n")
args = sys.argv[1:]
if "-e" in args:
    q = args[args.index("-e")+1]
    record(q)
    if "information_schema.SCHEMATA WHERE SCHEMA_NAME" in q:
        if "fudge_safety_db_op_1" in q:
            sys.stdout.write(%q + "\n")
        else:
            sys.stdout.write(%q + "\n")
    sys.exit(0)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    record(line)
    if "FUDGE_SENTINEL_END" in line:
        sys.stdout.write("FUDGE_SENTINEL_END\n")
        sys.stdout.flush()
`, logPath, safetyCount, tempCount)
	writeFakeTool(t, binDir, "mysql", body)
}

// Spec: DRV-016
func TestMySQLRestoreCollisionAndCreatedTracking(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	inspectJSON := `[{"Id":"cid","Config":{"Image":"mysql:8.0","Env":["MYSQL_ROOT_PASSWORD=secret","MYSQL_DATABASE=app"]},"Mounts":[]}]`
	source := s3store.ComponentRecord{
		Name: "db", Type: "mysql", MediaKind: s3store.MediaKindStream, SnapshotID: "00000001",
		Database: "app", DBVersion: "8.0.36", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci",
		Manifest: emptyDatabaseManifest(t, nil),
	}
	outcome := &PreflightOutcome{ContainerID: "cid", Host: "host-a", Database: "app", DBVersion: "8.0.36"}
	driver := config.DriverConfig{Type: "mysql", Database: "app"}
	opts := RestoreOptions{OperationID: "op-1"}
	for _, tc := range []struct {
		name, tempCount, safetyCount string
	}{
		{"temp collision", "1", "0"},
		{"safety collision", "0", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docker, binDir := writeInspectExecDocker(t, inspectJSON)
			logPath := filepath.Join(t.TempDir(), "mysql.log")
			writeMySQLProbe(t, binDir, logPath, tc.tempCount, tc.safetyCount)
			runtime := Runtime{Docker: docker, Restic: failingRestic(t)}
			_, err := restoreMySQL(ctx, runtime, "db", driver, source, outcome, opts, RestoreOutcome{Component: "db"})
			if err == nil || !strings.Contains(err.Error(), "already exists") {
				t.Fatalf("collision error = %v", err)
			}
			logged, readErr := os.ReadFile(logPath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			text := string(logged)
			if strings.Contains(text, "DROP DATABASE") || strings.Contains(text, "CREATE DATABASE") {
				t.Fatalf("collision cleanup mutated pre-existing databases:\n%s", text)
			}
		})
	}

	t.Run("stage failure drops only created temp", func(t *testing.T) {
		docker, binDir := writeInspectExecDocker(t, inspectJSON)
		logPath := filepath.Join(t.TempDir(), "mysql.log")
		writeMySQLProbe(t, binDir, logPath, "0", "0")
		runtime := Runtime{Docker: docker, Restic: failingRestic(t)}
		if _, err := restoreMySQL(ctx, runtime, "db", driver, source, outcome, opts, RestoreOutcome{Component: "db"}); err == nil {
			t.Fatal("expected staging failure")
		}
		logged, readErr := os.ReadFile(logPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		text := string(logged)
		if !strings.Contains(text, "DROP DATABASE IF EXISTS `fudge_tmp_db_op_1`") {
			t.Fatalf("created temp database not dropped:\n%s", text)
		}
		if strings.Contains(text, "DROP DATABASE IF EXISTS `fudge_safety_db_op_1`") {
			t.Fatalf("uncreated safety database dropped:\n%s", text)
		}
	})
}

func TestPreflightRejectsEmptyRecordedDatabase(t *testing.T) {
	t.Parallel()
	for _, driverType := range []string{"postgres", "mysql"} {
		driver := config.DriverConfig{Type: driverType}
		source := s3store.ComponentRecord{Type: driverType, MediaKind: s3store.MediaKindStream, Manifest: emptyDatabaseManifest(t, nil)}
		if err := validateSourceMatch("db", driver, source); err == nil || !strings.Contains(err.Error(), "empty recorded database") {
			t.Fatalf("%s empty recorded database accepted: %v", driverType, err)
		}
	}
}

func TestPreflightRunningUsesRecordedDatabase(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("postgres", func(t *testing.T) {
		docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres","POSTGRES_DB=envdb"]},"Mounts":[]}]`)
		writeFakePSQL(t, binDir, `
if "FROM pg_database WHERE datname" in q:
    return "1\n" if "recordeddb" in q else "0\n"
if "SHOW server_version" in q:
    return "16.4\n"
if "pg_database_size" in q:
    return "0\n"
return ""
`)
		driver := config.DriverConfig{Type: "postgres", Database: "configdb"}
		source := s3store.ComponentRecord{Type: "postgres", Database: "recordeddb", DBVersion: "16.4", GlobalsPolicy: "iac", Manifest: emptyDatabaseManifest(t, nil)}
		outcome := &PreflightOutcome{ContainerID: "cid"}
		runtime := Runtime{Docker: docker}
		if err := preflightDatabase(ctx, runtime, driver, source, outcome, false); err != nil {
			t.Fatal(err)
		}
		if outcome.Database != "recordeddb" {
			t.Fatalf("postgres outcome database = %q", outcome.Database)
		}
	})
	t.Run("mysql", func(t *testing.T) {
		docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"mysql:8.0","Env":["MYSQL_DATABASE=envdb"]},"Mounts":[]}]`)
		writeFakeMySQL(t, binDir, `
if "DEFAULT_CHARACTER_SET_NAME" in q:
    return "utf8mb4\tutf8mb4_0900_ai_ci\n" if "recordeddb" in q else ""
if "SCHEMA_NAME" in q and "COUNT(*)" in q:
    return "1\n" if "recordeddb" in q else "0\n"
if "SELECT VERSION()" in q:
    return "8.0.36\n"
if "SUM(data_length" in q:
    return "0\n" if "recordeddb" in q else "0\n"
return ""
`)
		driver := config.DriverConfig{Type: "mysql", Database: "configdb"}
		source := s3store.ComponentRecord{Type: "mysql", Database: "recordeddb", DBVersion: "8.0.36", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci", Manifest: emptyDatabaseManifest(t, nil)}
		outcome := &PreflightOutcome{ContainerID: "cid"}
		runtime := Runtime{Docker: docker}
		if err := preflightDatabase(ctx, runtime, driver, source, outcome, false); err != nil {
			t.Fatal(err)
		}
		if outcome.Database != "recordeddb" {
			t.Fatalf("mysql outcome database = %q", outcome.Database)
		}
	})
}

// Spec: DRV-015, DRV-016, RST-001
func TestPreflightMajorVersionUpgradeOverride(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres","POSTGRES_DB=app"]},"Mounts":[]}]`)
	writeFakePSQL(t, binDir, `
if "FROM pg_database WHERE datname" in q:
    return "1\n"
if "SHOW server_version" in q:
    return "15.2\n"
if "pg_database_size" in q:
    return "0\n"
return ""
`)
	driver := config.DriverConfig{Type: "postgres", Database: "app"}
	source := s3store.ComponentRecord{Type: "postgres", Database: "app", DBVersion: "16.4", GlobalsPolicy: "iac", Manifest: emptyDatabaseManifest(t, nil)}
	runtime := Runtime{Docker: docker}
	if err := preflightDatabase(ctx, runtime, driver, source, &PreflightOutcome{ContainerID: "cid"}, false); err == nil || !strings.Contains(err.Error(), "version incompatibility") {
		t.Fatalf("strict preflight accepted major version mismatch: %v", err)
	}
	outcome := &PreflightOutcome{ContainerID: "cid"}
	if err := preflightDatabase(ctx, runtime, driver, source, outcome, true); err != nil {
		t.Fatalf("allow-major-version-upgrade preflight rejected parseable mismatch: %v", err)
	}
	if outcome.DBVersion != "15.2" {
		t.Fatalf("allowed preflight DBVersion = %q", outcome.DBVersion)
	}
	if _, _, _, err := preparePostgresRestore(ctx, runtime, "db", source, outcome, false); err == nil || !strings.Contains(err.Error(), "version incompatibility") {
		t.Fatalf("strict preparePostgresRestore accepted major version mismatch: %v", err)
	}
	if _, database, _, err := preparePostgresRestore(ctx, runtime, "db", source, outcome, true); err != nil || database != "app" {
		t.Fatalf("allow-major-version-upgrade preparePostgresRestore = %q, %v", database, err)
	}
	unparseable := source
	unparseable.DBVersion = "not-a-version"
	if err := preflightDatabase(ctx, runtime, driver, unparseable, &PreflightOutcome{ContainerID: "cid"}, true); err == nil || !strings.Contains(err.Error(), "cannot determine major version") {
		t.Fatalf("allow-major-version-upgrade accepted unparseable version: %v", err)
	}
}

func TestPreflightRunningRejectsMissingTarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("postgres", func(t *testing.T) {
		docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`)
		writeFakePSQL(t, binDir, `
if "FROM pg_database WHERE datname" in q:
    return "0\n"
if "SHOW server_version" in q:
    return "16.4\n"
return ""
`)
		driver := config.DriverConfig{Type: "postgres"}
		source := s3store.ComponentRecord{Type: "postgres", Database: "recordeddb", DBVersion: "16.4", GlobalsPolicy: "iac", Manifest: emptyDatabaseManifest(t, nil)}
		runtime := Runtime{Docker: docker}
		if err := preflightDatabase(ctx, runtime, driver, source, &PreflightOutcome{ContainerID: "cid"}, false); err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Fatalf("missing postgres target accepted: %v", err)
		}
	})
	t.Run("mysql", func(t *testing.T) {
		mysqlClient, mysqlBin := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"mysql:8.0","Env":[]},"Mounts":[]}]`)
		writeFakeMySQL(t, mysqlBin, `
if "SCHEMA_NAME" in q and "COUNT(*)" in q:
    return "0\n"
return ""
`)
		mysqlDriver := config.DriverConfig{Type: "mysql"}
		mysqlSource := s3store.ComponentRecord{Type: "mysql", Database: "recordeddb", DBVersion: "8.0.36", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci", Manifest: emptyDatabaseManifest(t, nil)}
		mysqlRuntime := Runtime{Docker: mysqlClient}
		if err := preflightDatabase(ctx, mysqlRuntime, mysqlDriver, mysqlSource, &PreflightOutcome{ContainerID: "cid"}, false); err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Fatalf("missing mysql target accepted: %v", err)
		}
	})
}

func writeDataDirWithFile(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data.bin"), bytes.Repeat([]byte("x"), 1234), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPreflightStoppedUsesRecordedDatabaseAndEstimatesTargetSize(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("postgres", func(t *testing.T) {
		pgData := writeDataDirWithFile(t)
		pgInspect := fmt.Sprintf(`[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[{"Type":"volume","Destination":"/var/lib/postgresql/data","Source":%q}]}]`, pgData)
		docker, _ := writeInspectExecDocker(t, pgInspect)
		runtime := Runtime{Docker: docker}
		pgDriver := config.DriverConfig{Type: "postgres", Database: "configdb"}
		pgSource := s3store.ComponentRecord{Type: "postgres", Database: "recordeddb", DBVersion: "16.4", GlobalsPolicy: "iac", Manifest: emptyDatabaseManifest(t, nil)}
		pgOutcome := &PreflightOutcome{ContainerID: "cid"}
		if err := preflightStoppedDatabase(ctx, runtime, pgDriver, pgSource, pgOutcome); err != nil {
			t.Fatal(err)
		}
		if pgOutcome.Database != "recordeddb" || pgOutcome.TargetSize != 1234 {
			t.Fatalf("stopped postgres outcome = %+v", pgOutcome)
		}
	})
	t.Run("mysql", func(t *testing.T) {
		mysqlData := writeDataDirWithFile(t)
		mysqlInspect := fmt.Sprintf(`[{"Id":"cid","Config":{"Image":"mysql:8.0","Env":[]},"Mounts":[{"Type":"volume","Destination":"/var/lib/mysql","Source":%q}]}]`, mysqlData)
		mysqlClient, _ := writeInspectExecDocker(t, mysqlInspect)
		mysqlRuntime := Runtime{Docker: mysqlClient}
		mysqlDriver := config.DriverConfig{Type: "mysql", Database: "configdb"}
		mysqlSource := s3store.ComponentRecord{Type: "mysql", Database: "recordeddb", DBVersion: "8.0.36", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci", Manifest: emptyDatabaseManifest(t, nil)}
		mysqlOutcome := &PreflightOutcome{ContainerID: "cid"}
		if err := preflightStoppedDatabase(ctx, mysqlRuntime, mysqlDriver, mysqlSource, mysqlOutcome); err != nil {
			t.Fatal(err)
		}
		if mysqlOutcome.Database != "recordeddb" || mysqlOutcome.TargetSize != 1234 {
			t.Fatalf("stopped mysql outcome = %+v", mysqlOutcome)
		}
	})
}

func TestRestoreTargetsUseRecordedDatabase(t *testing.T) {
	t.Parallel()
	t.Run("targets", func(t *testing.T) {
		inspect := &dockerx.ContainerInspect{}
		inspect.Config.Env = []string{"POSTGRES_USER=postgres"}
		source := s3store.ComponentRecord{Database: "recordeddb"}
		if _, database, err := postgresRestoreTarget(inspect, source); err != nil || database != "recordeddb" {
			t.Fatalf("postgres restore target = %q err=%v", database, err)
		}
		if _, _, err := postgresRestoreTarget(inspect, s3store.ComponentRecord{}); err == nil {
			t.Fatal("empty postgres recorded database accepted")
		}
		if database, err := mysqlRestoreDatabase(source); err != nil || database != "recordeddb" {
			t.Fatalf("mysql restore target = %q err=%v", database, err)
		}
		if _, err := mysqlRestoreDatabase(s3store.ComponentRecord{}); err == nil {
			t.Fatal("empty mysql recorded database accepted")
		}
	})
}

func TestComponentCheckUsesOutcomeDatabase(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("postgres", func(t *testing.T) {
		pgClient, pgBin := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`)
		writeFakePSQL(t, pgBin, `
if "-d" in args:
    db = args[args.index("-d")+1]
    if db not in ("postgres", "recordeddb"):
        sys.exit(1)
if "SELECT 1" in q:
    return "1\n"
return ""
`)
		pgRuntime := Runtime{Docker: pgClient}
		pgOutcome := &PreflightOutcome{ContainerID: "cid", Database: "recordeddb", Manifest: emptyDatabaseManifest(t, nil)}
		if _, err := RunComponentCheck(ctx, pgRuntime, "db", config.DriverConfig{Type: "postgres", Database: "configdb"}, pgOutcome); err != nil {
			t.Fatalf("postgres component check: %v", err)
		}
		if _, err := RunComponentCheck(ctx, pgRuntime, "db", config.DriverConfig{Type: "postgres", Database: "configdb"}, &PreflightOutcome{ContainerID: "cid", Manifest: emptyDatabaseManifest(t, nil)}); err == nil {
			t.Fatal("postgres component check fell back to config database")
		}
	})
	t.Run("mysql", func(t *testing.T) {
		mysqlClient, mysqlBin := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"mysql:8.0","Env":[]},"Mounts":[]}]`)
		writeFakeMySQL(t, mysqlBin, `
if args and not args[-1].startswith("-") and args[-1] != "recordeddb":
    sys.exit(1)
if "configdb" in q:
    sys.exit(1)
if "information_schema.SCHEMATA WHERE SCHEMA_NAME = 'recordeddb'" in q and "COUNT(*)" in q:
    return "1\n"
return ""
`)
		mysqlRuntime := Runtime{Docker: mysqlClient}
		mysqlOutcome := &PreflightOutcome{ContainerID: "cid", Database: "recordeddb", Manifest: emptyDatabaseManifest(t, nil)}
		if _, err := RunComponentCheck(ctx, mysqlRuntime, "db", config.DriverConfig{Type: "mysql", Database: "configdb"}, mysqlOutcome); err != nil {
			t.Fatalf("mysql component check: %v", err)
		}
		if _, err := RunComponentCheck(ctx, mysqlRuntime, "db", config.DriverConfig{Type: "mysql", Database: "configdb"}, &PreflightOutcome{ContainerID: "cid", Manifest: emptyDatabaseManifest(t, nil)}); err == nil {
			t.Fatal("mysql component check fell back to config database")
		}
	})
}

func TestSafetyResourceCleanupAcceptsNewAndLegacyFormats(t *testing.T) {
	ctx := context.Background()
	docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`)
	logPath := filepath.Join(t.TempDir(), "psql.log")
	writeFakePSQLWithLog(t, binDir, `
if "SELECT count(*)" in q:
    return "0\n"
return ""
`, logPath)
	server := &reviewFakeUncloudServer{containers: []reviewFakeUncloudContainer{
		{id: "cid", serviceID: "svc-db", serviceName: "db", running: false},
	}}
	cfg := &config.Config{Drivers: map[string]config.DriverConfig{
		"db": {Type: "postgres", Host: "host-a", Service: "db"},
	}}
	runtime := Runtime{
		Cfg: cfg, UC: startReviewUncloud(t, server),
		Docker: docker,
	}
	outcome := &PreflightOutcome{Host: "host-a", ContainerID: "cid"}
	safety := SafetyResource("db", "postgres", outcome, "op-1")
	if safety != "db:postgres:host-a:cid:fudge_safety_db_op_1" {
		t.Fatalf("safety resource = %q", safety)
	}
	resources := []string{safety, "fudge_safety_db_op_1"}
	if err := CleanupScratchResourcesForOperation(ctx, runtime, "host-a", "op-1", resources); err != nil {
		t.Fatalf("safety cleanup failed: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(logged), `DROP DATABASE IF EXISTS "fudge_safety_db_op_1"`) != 2 {
		t.Fatalf("expected both safety resource formats cleaned:\n%s", logged)
	}
}

func assertCanonicalSafetyOutcome(t *testing.T, result RestoreOutcome, err error, wantErr, wantRetain bool, safety string, recorded []string) {
	t.Helper()
	if (err != nil) != wantErr {
		t.Fatalf("restore error = %v, wantErr=%v", err, wantErr)
	}
	if result.SafetyCopy != safety {
		t.Fatalf("SafetyCopy = %q, want %q (result=%+v)", result.SafetyCopy, safety, result)
	}
	if result.SafetyRetained != wantRetain {
		t.Fatalf("SafetyRetained = %v, want %v", result.SafetyRetained, wantRetain)
	}
	if !slices.Contains(recorded, safety) {
		t.Fatalf("recorded safety missing canonical resource %q: %v", safety, recorded)
	}
}

func TestPostgresRestoreReportsCanonicalSafetyResource(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		mode       string
		wantErr    bool
		wantRetain bool
	}{
		{"success", "success", false, false},
		{"check failure retains safety", "postcheck", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result, recorded, safety, err := runPostgresCanonicalSafetyRestore(t, tc.mode)
			assertCanonicalSafetyOutcome(t, result, err, tc.wantErr, tc.wantRetain, safety, recorded)
		})
	}
}

func runPostgresCanonicalSafetyRestore(t *testing.T, mode string) (RestoreOutcome, []string, string, error) {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	resticRun := writeSliceDPostgresTools(t, binDir, root, mode, []byte("CREATE ROLE existing LOGIN;\n"), filepath.Join(root, "order.log"), filepath.Join(root, "psql-args.log"), filepath.Join(root, "psql-stdin.log"), filepath.Join(root, "dbs.txt"))
	dockerPath := filepath.Join(root, "docker")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "inspect" ]; then
  printf '%%s\n' %q
  exit 0
fi
if [ "$1" = "exec" ]; then
  shift
  if [ "$1" = "-i" ]; then shift; fi
  shift
  PATH=%q:"$PATH" exec "$@"
fi
exit 1
`, `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`, binDir)
	if err := os.WriteFile(dockerPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	docker := registerFakeDockerHook(t, dockerPath, binDir, `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`)
	dumpSum := sha256.Sum256([]byte("DUMPDATA"))
	globalsSum := sha256.Sum256([]byte("CREATE ROLE existing LOGIN;\n"))
	manifest := &s3store.VerificationManifest{Version: 2, Empty: true, StreamSHA256: hex.EncodeToString(dumpSum[:]), GlobalsSHA256: hex.EncodeToString(globalsSum[:])}
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "app", DBVersion: "16.4", GlobalsPolicy: "tar", Manifest: manifest,
	}
	outcome := &PreflightOutcome{ContainerID: "cid", Host: "host-a", Database: "app", DBVersion: "16.4", Manifest: manifest}
	var recorded []string
	opts := RestoreOptions{
		OperationID:    "op-1",
		BeforeMutation: func() error { return nil },
		RecordSafety: func(location string) error {
			recorded = append(recorded, location)
			return nil
		},
	}
	runtime := Runtime{
		Docker: docker,
		Restic: resticx.New(resticx.Repo{Binary: filepath.Join(root, "restic")}),
	}
	runtime.Restic.RunFunc = resticRun
	result, err := restorePostgres(context.Background(), runtime, "db", config.DriverConfig{Type: "postgres", Database: "app"}, source, outcome, opts, RestoreOutcome{Component: "db"})
	safety := SafetyResource("db", "postgres", outcome, "op-1")
	if safety != "db:postgres:host-a:cid:fudge_safety_db_op_1" {
		t.Fatalf("canonical safety resource = %q", safety)
	}
	return result, recorded, safety, err
}

func writeMySQLRestoreFake(t *testing.T, binDir, logPath, statePath, markerPath, mode string) {
	t.Helper()
	body := fmt.Sprintf(`#!/usr/bin/env -S python3 -S
import os, re, sys
log = %q
state = %q
marker = %q
mode = %q
def load_dbs():
    if not os.path.exists(state):
        return set(["app"])
    with open(state) as f:
        return set(line.strip() for line in f if line.strip())
def save_dbs(dbs):
    with open(state, "w") as f:
        for name in sorted(dbs):
            f.write(name + "\n")
def handle(q, db):
    with open(log, "a") as f:
        f.write(q + "\n")
    if "CREATE DATABASE" in q:
        m = re.search(r"CREATE DATABASE \x60([^\x60]+)\x60", q)
        if m:
            dbs = load_dbs(); dbs.add(m.group(1)); save_dbs(dbs)
        return ""
    if "DROP DATABASE IF EXISTS" in q:
        m = re.search(r"DROP DATABASE IF EXISTS \x60([^\x60]+)\x60", q)
        if m:
            dbs = load_dbs(); dbs.discard(m.group(1)); save_dbs(dbs)
        return ""
    if "SCHEMA_NAME" in q and "COUNT(*)" in q:
        m = re.search(r"SCHEMA_NAME = '([^']*)'", q)
        name = m.group(1) if m else ""
        return ("1\n" if name in load_dbs() else "0\n")
    if "@@GLOBAL.read_only" in q:
        return "0\n"
    if "SET GLOBAL read_only" in q:
        return ""
    return ""
args = sys.argv[1:]
if "-e" in args:
    query = args[args.index("-e") + 1]
    db = args[-1] if args[-1] != query else ""
    sys.stdout.write(handle(query, db))
    sys.exit(0)
for raw in sys.stdin:
    line = raw.rstrip("\n")
    if not line.strip():
        continue
    if "FUDGE_SENTINEL_END" in line:
        sys.stdout.write("FUDGE_SENTINEL_END\n")
        sys.stdout.flush()
        continue
    if mode == "checkfail" and os.path.exists(marker) and "information_schema.tables" in line and "'app'" in line:
        sys.stderr.write("injected mysql check failure\n")
        sys.exit(1)
    if "INSERT INTO" in line or "_fudge_safety_objects" in line:
        open(marker, "w").close()
    handle(line, "")
sys.exit(0)
`, logPath, statePath, markerPath, mode)
	writeFakeTool(t, binDir, "mysql", body)
}

func TestMySQLRestoreReportsCanonicalSafetyResource(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		mode       string
		wantErr    bool
		wantRetain bool
	}{
		{"success", "success", false, false},
		{"check failure retains safety", "checkfail", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result, recorded, safety, err := runMySQLCanonicalSafetyRestore(t, tc.mode)
			assertCanonicalSafetyOutcome(t, result, err, tc.wantErr, tc.wantRetain, safety, recorded)
		})
	}
}

func runMySQLCanonicalSafetyRestore(t *testing.T, mode string) (RestoreOutcome, []string, string, error) {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dump := []byte("SELECT 1;\n")
	dumpPath := filepath.Join(root, "db.sql")
	if err := os.WriteFile(dumpPath, dump, 0o600); err != nil {
		t.Fatal(err)
	}
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := stdout.Write(dump)
		return 0, err
	})
	dockerPath := filepath.Join(root, "docker")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "inspect" ]; then
  printf '%%s\n' %q
  exit 0
fi
if [ "$1" = "exec" ]; then
  shift
  if [ "$1" = "-i" ]; then shift; fi
  shift
  PATH=%q:"$PATH" exec "$@"
fi
exit 1
`, `[{"Id":"cid","Config":{"Image":"mysql:8.0","Env":["MYSQL_ROOT_PASSWORD=secret","MYSQL_DATABASE=app"]},"Mounts":[]}]`, binDir)
	if err := os.WriteFile(dockerPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	docker := registerFakeDockerHook(t, dockerPath, binDir, `[{"Id":"cid","Config":{"Image":"mysql:8.0","Env":["MYSQL_ROOT_PASSWORD=secret","MYSQL_DATABASE=app"]},"Mounts":[]}]`)
	writeMySQLRestoreFake(t, binDir, filepath.Join(root, "mysql.log"), filepath.Join(root, "dbs.txt"), filepath.Join(root, "swapped.marker"), mode)
	sum := sha256.Sum256(dump)
	manifest := &s3store.VerificationManifest{Version: 2, Empty: true, StreamSHA256: hex.EncodeToString(sum[:])}
	source := s3store.ComponentRecord{
		Name: "db", Type: "mysql", MediaKind: s3store.MediaKindStream, SnapshotID: "00000001",
		Database: "app", DBVersion: "8.0.36", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci",
		Manifest: manifest,
	}
	outcome := &PreflightOutcome{ContainerID: "cid", Host: "host-a", Database: "app", DBVersion: "8.0.36", Manifest: manifest}
	var recorded []string
	opts := RestoreOptions{
		OperationID:    "op-1",
		BeforeMutation: func() error { return nil },
		RecordSafety: func(location string) error {
			recorded = append(recorded, location)
			return nil
		},
	}
	runtime := Runtime{
		Docker: docker,
		Restic: resticClient,
	}
	result, err := restoreMySQL(context.Background(), runtime, "db", config.DriverConfig{Type: "mysql", Database: "app"}, source, outcome, opts, RestoreOutcome{Component: "db"})
	safety := SafetyResource("db", "mysql", outcome, "op-1")
	if safety != "db:mysql:host-a:cid:fudge_safety_db_op_1" {
		t.Fatalf("canonical safety resource = %q", safety)
	}
	return result, recorded, safety, err
}

func TestMySQLApplyDefinitionRandomDelimiterResistsStoredObjectBreakout(t *testing.T) {
	t.Parallel()
	statement := "CREATE PROCEDURE p()\nBEGIN\n  SELECT '$$fudge$$';\nEND"
	var script string
	var input string
	docker := hookDocker(t, func(_ context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
		if len(args) < 6 || args[0] != "exec" || args[3] != "sh" || args[4] != "-c" {
			return dockerx.Result{}, fmt.Errorf("unexpected docker args: %v", args)
		}
		script = args[5]
		data, err := io.ReadAll(stdin)
		if err != nil {
			return dockerx.Result{}, err
		}
		input = string(data)
		return dockerx.Result{}, nil
	})
	if err := mysqlApplyDefinition(context.Background(), docker, "cid", "appdb", statement); err != nil {
		t.Fatalf("mysqlApplyDefinition: %v", err)
	}
	if !strings.Contains(script, "--database='appdb'") {
		t.Fatalf("mysql definition script missing explicit database flag: %s", script)
	}
	lines := strings.Split(input, "\n")
	if len(lines) < 4 || !strings.HasPrefix(lines[0], "DELIMITER ") {
		t.Fatalf("mysql definition input malformed: %q", input)
	}
	delimiter := strings.TrimPrefix(lines[0], "DELIMITER ")
	hexPart := strings.TrimSuffix(strings.TrimPrefix(delimiter, "$$fudge_"), "$$")
	if delimiter == "$$fudge$$" || len(hexPart) != 16 || strings.Trim(hexPart, "0123456789abcdef") != "" {
		t.Fatalf("mysql definition delimiter = %q, want $$fudge_<16-hex>$$", delimiter)
	}
	if !strings.Contains(input, statement) {
		t.Fatalf("mysql definition statement was altered: %q", input)
	}
	if !strings.HasSuffix(input, "\n"+delimiter+"\nDELIMITER ;\n") {
		t.Fatalf("mysql definition input did not terminate with random delimiter: %q", input)
	}
}

func TestMySQLTerminateSessionsExcludesSystemThreads(t *testing.T) {
	t.Parallel()
	killed := false
	sawFilter := false
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		if len(args) < 6 || args[0] != "exec" || args[3] != "sh" || args[4] != "-c" {
			return dockerx.Result{}, fmt.Errorf("unexpected docker args: %v", args)
		}
		script := args[5]
		if strings.Contains(script, "information_schema.PROCESSLIST") {
			if strings.Contains(script, "user NOT IN") && strings.Contains(script, "event_scheduler") && strings.Contains(script, "Daemon") {
				sawFilter = true
				return dockerx.Result{}, nil
			}
			return dockerx.Result{RawStdout: "7\n8\n9\n"}, nil
		}
		if strings.Contains(script, "KILL ") {
			killed = true
			return dockerx.Result{ExitCode: 1, RawStderr: "system thread must not be killed"}, nil
		}
		return dockerx.Result{}, nil
	})
	if err := terminateMySQLDatabaseSessions(context.Background(), Runtime{Docker: docker}, "cid", "app"); err != nil {
		t.Fatalf("terminateMySQLDatabaseSessions: %v", err)
	}
	if !sawFilter {
		t.Fatal("mysql session termination query did not exclude system/daemon threads")
	}
	if killed {
		t.Fatal("mysql session termination issued KILL for system/daemon threads")
	}
}

// Spec: DRV-017, DRV-018
func TestStagedPathExportedContainment(t *testing.T) {
	t.Parallel()
	staging := t.TempDir()
	if err := os.MkdirAll(filepath.Join(staging, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "data", "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StagedPath(staging, "/srv/../etc"); err == nil {
		t.Fatal("traversal accepted")
	}
	if _, err := StagedPath(staging, "relative/path"); err == nil {
		t.Fatal("relative source accepted")
	}
	got, err := StagedPath(staging, "/data/file")
	if err != nil || got != filepath.Join(staging, "data", "file") {
		t.Fatalf("StagedPath = %q err=%v", got, err)
	}
}
