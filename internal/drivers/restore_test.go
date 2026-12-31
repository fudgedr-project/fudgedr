package drivers

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"github.com/psviderski/uncloud/api/pb"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Spec: DRV-017, DRV-018, RST-001, RST-008
func TestRestoreSwapPreconditionsRunBeforeBeginMutation(t *testing.T) {
	t.Parallel()
	for _, driverType := range []string{"path", "volume"} {
		t.Run(driverType, func(t *testing.T) {
			t.Parallel()
			assertSwapPreconditionsBeforeMutation(t, driverType)
		})
	}
}

func assertSwapPreconditionsBeforeMutation(t *testing.T, driverType string) {
	t.Helper()
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "data.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "other")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest, err := TreeManifest(target)
	if err != nil {
		t.Fatal(err)
	}
	stagingPath, _ := restorePaths(target, "op-1", "cfg")
	restoreRoot := filepath.Join(stagingPath, stagedRestoreRoot)
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		command := ""
		for _, arg := range args {
			if arg == "restore" || arg == "snapshots" {
				command = arg
			}
		}
		switch command {
		case "snapshots":
			_, err := io.WriteString(stdout, fmt.Sprintf(`[{"Paths":[%q]}]`, target)+"\n")
			return 0, err
		case "restore":
			dir := restoreRoot + target
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return 1, err
			}
			if err := os.WriteFile(filepath.Join(dir, "data.txt"), []byte("hello"), 0o644); err != nil {
				return 1, err
			}
			if err := os.RemoveAll(target); err != nil {
				return 1, err
			}
			if err := os.Symlink(other, target); err != nil {
				return 1, err
			}
			return 0, nil
		default:
			return 1, nil
		}
	})
	mutationCalled := false
	source := s3store.ComponentRecord{
		Name: "cfg", Type: driverType, MediaKind: MediaKind(driverType),
		SnapshotID: "00000001", Path: target, Manifest: manifest,
	}
	outcome := &PreflightOutcome{Path: target, Mountpoint: target}
	opts := RestoreOptions{
		OperationID: "op-1",
		BeforeMutation: func() error {
			mutationCalled = true
			return nil
		},
	}
	runtime := Runtime{Restic: resticClient}
	var result RestoreOutcome
	if driverType == "path" {
		result, err = restorePath(context.Background(), runtime, "cfg", config.DriverConfig{Type: "path", Path: target}, source, outcome, opts, RestoreOutcome{Component: "cfg"})
	} else {
		source.Path = ""
		result, err = restoreVolume(context.Background(), runtime, "cfg", config.DriverConfig{Type: "volume", Volume: "data"}, source, outcome, opts, RestoreOutcome{Component: "cfg"})
	}
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected swap precondition failure, got %v", err)
	}
	if mutationCalled || result.Mutated {
		t.Fatalf("beginMutation ran before swap preconditions: called=%v result=%+v", mutationCalled, result)
	}
}

// Spec: DRV-010
func TestApplyPostgresGlobalsModernFixtureAndQuotedRoles(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "psql.log")
	writeFakePSQLWithLog(t, binDir, `
if "SELECT rolname FROM pg_roles" in q:
    return "postgres\nexisting\n spaced role \nweird\"name\n"
return ""
`, logPath)
	docker := fakeDockerClient(binDir)
	runtime := Runtime{Docker: docker}
	globals := []byte(`--
-- PostgreSQL database cluster dump
--
\restrict abc123
CREATE ROLE existing LOGIN PASSWORD 'oldsecret';
CREATE ROLE "existing" LOGIN;
CREATE ROLE " spaced role " LOGIN;
CREATE ROLE "weird""name" LOGIN;
CREATE ROLE fresh LOGIN PASSWORD 'newsecret';
CREATE ROLE "new""quote" LOGIN;
\unrestrict abc123
`)
	if err := ApplyPostgresGlobals(context.Background(), runtime, "cid", "postgres", globals); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(logged)
	for _, forbidden := range []string{"\\restrict", "\\unrestrict", "oldsecret", `CREATE ROLE "existing"`, `CREATE ROLE " spaced role "`, `CREATE ROLE "weird""name"`} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("globals log contains forbidden %q:\n%s", forbidden, text)
		}
	}
	for _, required := range []string{"CREATE ROLE fresh", `CREATE ROLE "new""quote"`} {
		if !strings.Contains(text, required) {
			t.Fatalf("globals log missing %q:\n%s", required, text)
		}
	}
	if role, ok := parseCreateRole(`CREATE ROLE " spaced role " LOGIN`); !ok || role != " spaced role " {
		t.Fatalf("quoted role name altered: %q %v", role, ok)
	}
	if role, ok := parseCreateRole(`CREATE ROLE "weird""name" LOGIN`); !ok || role != `weird"name` {
		t.Fatalf("escaped quoted role name altered: %q %v", role, ok)
	}
}

func TestMySQLObjectOrderingUsesRoutinesBeforeTopologicalViews(t *testing.T) {
	t.Parallel()
	objects := []mysqlObjectDefinition{
		{kind: "view", name: "v3", sql: "CREATE VIEW `v3` AS SELECT * FROM `v2`"},
		{kind: "view", name: "v2", sql: "CREATE VIEW `v2` AS SELECT * FROM `v1`"},
		{kind: "view", name: "v1", sql: "CREATE VIEW `v1` AS SELECT * FROM `users`"},
		{kind: "view", name: "vf", sql: "CREATE VIEW `vf` AS SELECT `fn`(`id`) FROM `users`"},
		{kind: "function", name: "fn", sql: "CREATE FUNCTION `fn`(x INT) RETURNS INT RETURN x"},
		{kind: "trigger", name: "trg", sql: "CREATE TRIGGER `trg` BEFORE INSERT ON `users` FOR EACH ROW SET @x=1"},
		{kind: "event", name: "ev", sql: "CREATE EVENT `ev` ON SCHEDULE EVERY 1 DAY DO SELECT 1"},
	}
	ordered := orderMySQLObjects(objects)
	positions := map[string]int{}
	for index, object := range ordered {
		positions[object.kind+":"+object.name] = index
	}
	if positions["function:fn"] > positions["view:v1"] {
		t.Fatalf("routine ordered after view: %+v", ordered)
	}
	if positions["view:v1"] > positions["view:v2"] || positions["view:v2"] > positions["view:v3"] {
		t.Fatalf("views not topologically ordered: %+v", ordered)
	}
	if positions["view:vf"] > positions["trigger:trg"] || positions["event:ev"] > positions["trigger:trg"] {
		t.Fatalf("event/trigger ordering wrong: %+v", ordered)
	}

	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "stdin.log")
	writeFakeMySQLWithLog(t, binDir, `return ""`, logPath)
	runtime := Runtime{Docker: fakeDockerClient(binDir)}
	if err := createMySQLObjects(context.Background(), runtime, "cid", "app", "app", objects); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(logged)
	functionIndex := strings.Index(text, "CREATE FUNCTION `fn`")
	v1Index := strings.Index(text, "CREATE VIEW `v1`")
	v2Index := strings.Index(text, "CREATE VIEW `v2`")
	v3Index := strings.Index(text, "CREATE VIEW `v3`")
	if functionIndex < 0 || v1Index < 0 || v2Index < 0 || v3Index < 0 {
		t.Fatalf("create log missing definitions:\n%s", text)
	}
	if functionIndex > v1Index || v1Index > v2Index || v2Index > v3Index {
		t.Fatalf("create order wrong:\n%s", text)
	}
}

// Spec: DRV-005, DRV-006, DRV-007
func TestVolumeMountingServicesAbsentServiceAndActiveState(t *testing.T) {
	t.Parallel()
	driver := config.DriverConfig{Type: "volume", Host: "h", Service: "files", Volume: "data"}
	single := []uncloudx.ServiceInfo{
		{Name: "other", Containers: []uncloudx.ContainerInfo{{Running: true, Mounts: []uncloudx.Mount{{Type: "volume", Name: "proj_data"}}}}},
	}
	actual, mounting, err := volumeMountingServices(single, driver)
	if err != nil || actual != "proj_data" || !mounting["other"] {
		t.Fatalf("absent service resolution = %q %v err=%v", actual, mounting, err)
	}
	ambiguous := []uncloudx.ServiceInfo{
		{Name: "one", Containers: []uncloudx.ContainerInfo{{Running: true, Mounts: []uncloudx.Mount{{Type: "volume", Name: "proj_data"}}}}},
		{Name: "two", Containers: []uncloudx.ContainerInfo{{Running: true, Mounts: []uncloudx.Mount{{Type: "volume", Name: "other_data"}}}}},
	}
	if _, _, err := volumeMountingServices(ambiguous, driver); err == nil {
		t.Fatal("ambiguous absent service volume accepted")
	}
	for _, container := range []uncloudx.ContainerInfo{
		{Paused: true, State: "paused"},
		{Restarting: true, State: "restarting"},
	} {
		if !serviceHasRunningContainer(uncloudx.ServiceInfo{Containers: []uncloudx.ContainerInfo{container}}) {
			t.Fatalf("active container treated as stopped: %+v", container)
		}
	}
	if serviceHasRunningContainer(uncloudx.ServiceInfo{Containers: []uncloudx.ContainerInfo{{State: "exited"}}}) {
		t.Fatal("exited container treated as active")
	}
}

func TestDatabasePreflightUsesContainerDataAndSpoolFilesystems(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "pgdata")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFakePSQL(t, binDir, `
if "FROM pg_database WHERE datname" in q:
    return "1\n"
if "SHOW server_version" in q:
    return "16.4\n"
if "pg_database_size" in q:
    return "0\n"
return ""
`)
	inspectJSON := fmt.Sprintf(`[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[{"Type":"volume","Name":"pgdata","Source":%q,"Destination":"/var/lib/postgresql/data"}]}]`, dataDir)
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
	driver := config.DriverConfig{Type: "postgres", Host: "h", Service: "db", Database: "app"}
	source := s3store.ComponentRecord{Type: "postgres", Database: "app", DBVersion: "16.4", GlobalsPolicy: "tar"}
	outcome := &PreflightOutcome{ContainerID: "cid"}
	runtime := Runtime{Docker: docker}
	if err := preflightDatabase(context.Background(), runtime, driver, source, outcome, false); err != nil {
		t.Fatal(err)
	}
	if outcome.StagingRoot != dataDir {
		t.Fatalf("staging root = %q, want %q", outcome.StagingRoot, dataDir)
	}
	spoolRoot, err := SpoolRootDir()
	if err != nil {
		t.Fatalf("SpoolRootDir: %v", err)
	}
	if outcome.SpoolRoot != spoolRoot {
		t.Fatalf("spool root = %q, want %q", outcome.SpoolRoot, spoolRoot)
	}
	if containerDataDirectory("mysql", &dockerx.ContainerInspect{}) != "/var/lib/mysql" {
		t.Fatal("mysql data directory default wrong")
	}
}

func TestExtractTarSnapshotStreamsSingleCopy(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	var tarBuffer bytes.Buffer
	tarWriter := tar.NewWriter(&tarBuffer)
	dump := []byte("DUMPDATA")
	globals := []byte("GLOBALS")
	for _, entry := range []struct {
		name string
		data []byte
	}{{"globals.sql", globals}, {"db.dump", dump}} {
		if err := tarWriter.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o600, Size: int64(len(entry.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	tarPath := filepath.Join(root, "component.tar")
	if err := os.WriteFile(tarPath, tarBuffer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := stdout.Write(tarBuffer.Bytes())
		return 0, err
	})
	dumpPath, dumpSHA, gotGlobals, cleanup, err := extractTarSnapshot(context.Background(), resticClient, "00000001", "/component.tar")
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(dumpPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(dump)
	if string(content) != string(dump) || dumpSHA != hex.EncodeToString(sum[:]) || string(gotGlobals) != string(globals) {
		t.Fatalf("extracted dump=%q sha=%s globals=%q", content, dumpSHA, gotGlobals)
	}
	cleanup()
	if _, err := os.Stat(dumpPath); !os.IsNotExist(err) {
		t.Fatalf("cleanup did not remove extracted dump: %v", err)
	}
}

// Spec: DRV-011
func TestMySQLDumpScriptAndMetadataCharset(t *testing.T) {
	t.Parallel()
	script, err := mysqlDumpScript("8.0.36", "utf8mb4", "nextcloud")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--default-character-set=utf8mb4", "--set-gtid-purged=OFF", "--single-transaction --routines --triggers --events"} {
		if !strings.Contains(script, want) {
			t.Fatalf("dump script missing %q: %s", want, script)
		}
	}
	script9, err := mysqlDumpScript("9.1.0", "utf8mb4", "nextcloud")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script9, "--set-gtid-purged=OFF") {
		t.Fatalf("mysql 9.x dump script missing gtid opt-out: %s", script9)
	}
	for _, version := range []string{"5.6.51", "5.7.44", "5.7.44-log"} {
		script57, err := mysqlDumpScript(version, "utf8mb4", "nextcloud")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(script57, "--set-gtid-purged=OFF") {
			t.Fatalf("mysql %s dump script missing gtid opt-out: %s", version, script57)
		}
	}
	for _, version := range []string{"10.6.12-MariaDB", "5.5.5-10.4.28-MariaDB", "5.5.68-MariaDB"} {
		scriptMaria, err := mysqlDumpScript(version, "utf8mb4", "nextcloud")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(scriptMaria, "--set-gtid-purged=OFF") {
			t.Fatalf("mariadb %s dump script unexpectedly set gtid opt-out: %s", version, scriptMaria)
		}
	}
	if _, err := mysqlDumpScript("8.0.36", "utf8mb4;DROP", "nextcloud"); err == nil {
		t.Fatal("invalid charset accepted in dump script")
	}
	if statement := mysqlSafetyMetadataStatement(); !strings.Contains(statement, "DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin") {
		t.Fatalf("metadata table charset missing: %s", statement)
	}
	binDir := writeFakeExecDocker(t)
	argLog := filepath.Join(t.TempDir(), "mysql-args.log")
	writeFakeToolHandler(t, binDir, "mysql", func(args []string, _ io.Reader) (string, string, int) {
		if err := appendFakeLog(argLog, strings.Join(args, " ")+"\n"); err != nil {
			return "", err.Error(), 1
		}
		return "ok\n", "", 0
	})
	docker := fakeDockerClient(binDir)
	if _, err := mysqlQuery(context.Background(), docker, "cid", "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := mysqlQueryDB(context.Background(), docker, "cid", "db", "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(argLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(logged), "--default-character-set=utf8mb4") != 2 {
		t.Fatalf("mysql queries missing explicit charset: %s", logged)
	}
}

func TestScratchSafetyResourceValidationAndReadTarDuplicates(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{Drivers: map[string]config.DriverConfig{
		"db": {Type: "postgres", Host: "h", Service: "db"},
	}}
	runtime := Runtime{Cfg: cfg}
	operationID, err := inferDatabaseOperationID(runtime, "h", "postgres", "fudge_safety_db_op_1")
	if err != nil || operationID != "op_1" {
		t.Fatalf("inferred safety operation = %q err=%v", operationID, err)
	}
	for _, resource := range []string{
		"db:postgres:h:cid:fudge_safety_db_other",
		"db:postgres:h:cid:fudge_safety_other_op_1",
		"db:postgres:h:cid:fudge_safety_live_db",
	} {
		if err := CleanupScratchResourcesForOperation(context.Background(), runtime, "h", "op-1", []string{resource}); err == nil {
			t.Fatalf("arbitrary safety resource %q accepted", resource)
		}
	}
	for _, resource := range []string{"db:postgres:h:cid:fudge_safety_db_op_1", "fudge_safety_db_op_1"} {
		validErr := CleanupScratchResourcesForOperation(context.Background(), runtime, "h", "op-1", []string{resource})
		if validErr == nil || !strings.Contains(validErr.Error(), "uncloud client unavailable") {
			t.Fatalf("validated safety resource %q rejected before container resolution: %v", resource, validErr)
		}
	}
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, entry := range [][2]string{{"a.txt", "one"}, {"a.txt", "two"}} {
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
	if _, err := ReadTar(buffer.Bytes()); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("ReadTar accepted duplicate entries: %v", err)
	}
}

func TestTreeManifestSingleFileIsRootIndependent(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	original := filepath.Join(root, "original.txt")
	if err := os.WriteFile(original, []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest, err := TreeManifest(original)
	if err != nil {
		t.Fatal(err)
	}
	renamed := filepath.Join(root, "renamed.txt")
	if err := os.Rename(original, renamed); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeManifest(renamed, manifest); err != nil {
		t.Fatalf("renamed single file failed manifest verification: %v", err)
	}
	if err := os.WriteFile(renamed, []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeManifest(renamed, manifest); err == nil {
		t.Fatal("changed single file passed manifest verification")
	}
}

// Spec: DRV-015
func TestRestorePostgresRecordedPolicyAndSafetyCopyReporting(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inspectJSON := `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`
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
	writeFakePSQL(t, binDir, `
if "SELECT rolname FROM pg_roles" in q:
    return ""
if "SHOW server_version" in q:
    return "16.4\n"
if "FROM pg_database WHERE datname" in q:
    return "0\n"
return ""
`)
	runtime := Runtime{Docker: docker}
	streamHash := strings.Repeat("a", 64)
	manifest := &s3store.VerificationManifest{
		Version: 2, Tables: map[string]int64{`"public"."users"`: 1}, StreamSHA256: streamHash,
	}
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "db", DBVersion: "16.4", GlobalsPolicy: "", Manifest: manifest,
	}
	outcome := &PreflightOutcome{ContainerID: "cid", Database: "db", DBVersion: "16.4"}
	mutationCalled := false
	opts := RestoreOptions{
		OperationID: "op-1",
		BeforeMutation: func() error {
			mutationCalled = true
			return nil
		},
	}
	_, err := restorePostgres(context.Background(), runtime, "db", config.DriverConfig{Type: "postgres", Database: "db"}, source, outcome, opts, RestoreOutcome{Component: "db"})
	if err == nil || !strings.Contains(err.Error(), "globals policy") {
		t.Fatalf("missing recorded globals policy was not rejected: %v", err)
	}
	if mutationCalled {
		t.Fatal("mutation started with invalid recorded globals policy")
	}

	dump := []byte("DUMPDATA")
	sum := sha256.Sum256(dump)
	var tarBuffer bytes.Buffer
	tarWriter := tar.NewWriter(&tarBuffer)
	for _, entry := range []struct {
		name string
		data []byte
	}{{"globals.sql", []byte("CREATE ROLE fresh LOGIN;\n")}, {"db.dump", dump}} {
		if err := tarWriter.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o600, Size: int64(len(entry.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	tarPath := filepath.Join(root, "component.tar")
	if err := os.WriteFile(tarPath, tarBuffer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := stdout.Write(tarBuffer.Bytes())
		return 0, err
	})
	writeFakeToolHandler(t, binDir, "pg_dumpall", func([]string, io.Reader) (string, string, int) {
		return "CREATE ROLE existing LOGIN;\n", "", 0
	})
	writeFakeToolHandler(t, binDir, "pg_restore", func(_ []string, stdin io.Reader) (string, string, int) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		return "", "", 0
	})
	writeFakeTool(t, binDir, "psql", `#!/usr/bin/env -S python3 -S
import sys
args = sys.argv[1:]
if "-c" in args:
    q = args[args.index("-c")+1]
    if "FROM pg_database WHERE datname" in q:
        sys.stdout.write("0\n")
        sys.exit(0)
    if "SELECT rolname FROM pg_roles" in q:
        sys.exit(0)
    sys.exit(0)
data = sys.stdin.read()
if "CREATE ROLE" in data:
    sys.stderr.write("injected globals failure\n")
    sys.exit(1)
sys.exit(0)
`)
	globalsSum := sha256.Sum256([]byte("CREATE ROLE fresh LOGIN;\n"))
	tarManifest := &s3store.VerificationManifest{
		Version: 2, Tables: map[string]int64{`"public"."users"`: 1}, StreamSHA256: hex.EncodeToString(sum[:]), GlobalsSHA256: hex.EncodeToString(globalsSum[:]),
	}
	tarSource := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "db", DBVersion: "16.4", GlobalsPolicy: "tar", Manifest: tarManifest,
	}
	tarRuntime := Runtime{
		Docker: docker,
		Restic: resticClient,
	}
	safetyRecorded := false
	tarOpts := RestoreOptions{
		OperationID: "op-1",
		BeforeMutation: func() error {
			return nil
		},
		RecordSafety: func(location string) error {
			safetyRecorded = location != ""
			return nil
		},
	}
	tarResult, err := restorePostgres(context.Background(), tarRuntime, "db", config.DriverConfig{Type: "postgres", Database: "db"}, tarSource, outcome, tarOpts, RestoreOutcome{Component: "db"})
	if err == nil || !strings.Contains(err.Error(), "injected globals failure") {
		t.Fatalf("expected globals failure, got %v", err)
	}
	if !safetyRecorded {
		t.Fatal("safety database was not recorded write-ahead")
	}
	if tarResult.SafetyCopy != "" {
		t.Fatalf("safety copy reported before safety database existed: %+v", tarResult)
	}
	if tarResult.SafetyRetained {
		t.Fatalf("uncreated safety database marked retained: %+v", tarResult)
	}
}

func TestPostgresRestoreOwnershipFlagsByMode(t *testing.T) {
	t.Parallel()
	t.Run("offline iac skips ownership and acl", func(t *testing.T) {
		t.Parallel()
		testOfflinePostgresOwnershipFlags(t)
	})
	t.Run("online iac preserves ownership and acl", func(t *testing.T) {
		t.Parallel()
		testOnlinePostgresOwnershipFlags(t)
	})
}

func postgresOwnershipTestSource() s3store.ComponentRecord {
	dump := []byte("DUMPDATA")
	sum := sha256.Sum256(dump)
	return s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "db", DBVersion: "16.4", GlobalsPolicy: "iac",
		Manifest: &s3store.VerificationManifest{
			Version: 1, Tables: map[string]int64{"public.users": 2},
			Objects: []string{"view:public.v1"}, StreamSHA256: hex.EncodeToString(sum[:]),
		},
	}
}

func setupPostgresOwnershipFixture(t *testing.T) (Runtime, string) {
	t.Helper()
	binDir := writeFakeExecDocker(t)
	argLog := filepath.Join(t.TempDir(), "pg_restore.log")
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
	writeFakeToolHandler(t, binDir, "pg_restore", func(args []string, stdin io.Reader) (string, string, int) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		if err := appendFakeLog(argLog, strings.Join(args, " ")+"\n"); err != nil {
			return "", err.Error(), 1
		}
		return "", "", 0
	})
	resticClient := registerResticHook(t, filepath.Join(filepath.Dir(binDir), "restic"), func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := io.WriteString(stdout, "DUMPDATA")
		return 0, err
	})
	runtime := Runtime{
		Docker: fakeDockerClient(binDir),
		Restic: resticClient,
	}
	return runtime, argLog
}

func testOfflinePostgresOwnershipFlags(t *testing.T) {
	t.Helper()
	runtime, argLog := setupPostgresOwnershipFixture(t)
	source := postgresOwnershipTestSource()
	if err := RestorePostgresDumpOffline(context.Background(), runtime, "cid", "appdb", "db", source, "iac"); err != nil {
		t.Fatalf("offline restore failed: %v", err)
	}
	logged, err := os.ReadFile(argLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--no-owner", "--no-acl"} {
		if !strings.Contains(string(logged), flag) {
			t.Fatalf("offline iac pg_restore missing %s: %s", flag, logged)
		}
	}
}

func testOnlinePostgresOwnershipFlags(t *testing.T) {
	t.Helper()
	runtime, argLog := setupPostgresOwnershipFixture(t)
	source := postgresOwnershipTestSource()
	outcome := &PreflightOutcome{ContainerID: "cid", Database: "db", DBVersion: "16.4"}
	opts := RestoreOptions{
		OperationID:    "op-1",
		BeforeMutation: func() error { return nil },
		RecordSafety:   func(string) error { return nil },
	}
	result := RestoreOutcome{Component: "db"}
	prepared := &preparedPostgresSource{globalsPolicy: "iac"}
	if _, err := stagePostgresRestore(context.Background(), runtime, outcome, opts, &result, "postgres", "fudge_tmp_db_op-1", "db:postgres:host:cid:fudge_safety_db_op-1", source, prepared, "iac", nil); err != nil {
		t.Fatalf("online staging failed: %v", err)
	}
	logged, err := os.ReadFile(argLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--no-owner", "--no-acl"} {
		if strings.Contains(string(logged), flag) {
			t.Fatalf("online iac pg_restore unexpectedly included %s: %s", flag, logged)
		}
	}
	if !strings.Contains(string(logged), "--single-transaction --exit-on-error") {
		t.Fatalf("online iac pg_restore missing base flags: %s", logged)
	}
}

func TestDriverErrorsRedactAndBoundContainerSecrets(t *testing.T) {
	t.Parallel()
	secret := "driver-review-secret-value-42"
	inspect := &dockerx.ContainerInspect{}
	inspect.Config.Env = []string{"POSTGRES_PASSWORD=" + secret, "MYSQL_ROOT_PASSWORD=" + secret}
	registerContainerSecrets(inspect)
	err := commandFailureError("docker failed", 1, "boom "+secret+" "+strings.Repeat("z", 8000))
	message := err.Error()
	if strings.Contains(message, secret) {
		t.Fatalf("secret leaked in driver error: %s", message)
	}
	if !strings.Contains(message, "[REDACTED]") || !strings.Contains(message, "truncated") {
		t.Fatalf("driver error not redacted/bounded: %s", message)
	}
	if len(message) > maxDriverErrorOutputBytes+64 {
		t.Fatalf("driver error too long: %d", len(message))
	}
}

type reviewFakeUncloudContainer struct {
	id          string
	serviceID   string
	serviceName string
	running     bool
	mounts      []any
}

type reviewFakeUncloudServer struct {
	pb.UnimplementedMachineServer
	pb.UnimplementedDockerServer
	containers []reviewFakeUncloudContainer
}

func (s *reviewFakeUncloudServer) Inspect(context.Context, *emptypb.Empty) (*pb.MachineInfo, error) {
	return &pb.MachineInfo{Id: "m-a", Name: "host-a"}, nil
}

func (s *reviewFakeUncloudServer) ListServiceContainers(context.Context, *pb.ListServiceContainersRequest) (*pb.ListServiceContainersResponse, error) {
	encoded := []*pb.ServiceContainer{}
	for _, container := range s.containers {
		status := "exited"
		if container.running {
			status = "running"
		}
		labels := map[string]string{
			"uncloud.managed":      "",
			"uncloud.service.id":   container.serviceID,
			"uncloud.service.name": container.serviceName,
			"uncloud.service.mode": "replicated",
		}
		mounts := container.mounts
		if mounts == nil {
			mounts = []any{}
		}
		inspect := map[string]any{
			"Id":   container.id,
			"Name": "/" + container.id,
			"Config": map[string]any{
				"Image":  "busybox",
				"Labels": labels,
			},
			"State":  map[string]any{"Running": container.running, "Status": status},
			"Mounts": mounts,
		}
		raw, err := json.Marshal(inspect)
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, &pb.ServiceContainer{Container: raw, ServiceSpec: []byte(`{"Mode":"replicated"}`)})
	}
	return &pb.ListServiceContainersResponse{Messages: []*pb.MachineServiceContainers{{
		Metadata:   &pb.Metadata{MachineId: "m-a", MachineName: "host-a"},
		Containers: encoded,
	}}}, nil
}

func startReviewUncloud(t *testing.T, server *reviewFakeUncloudServer) *uncloudx.Client {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "drv-uc-")
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(dir, "uncloud.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	grpcServer := grpc.NewServer()
	pb.RegisterMachineServer(grpcServer, server)
	pb.RegisterDockerServer(grpcServer, server)
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(func() {
		grpcServer.Stop()
		_ = os.RemoveAll(dir)
	})
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	client, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestPreflightComponentAllowingStoppedSkipsLiveDatabaseQueries(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "pgdata")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	postgresInspect := fmt.Sprintf(`[{"Id":"cid-db","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres","POSTGRES_DB=app","POSTGRES_PASSWORD=secret"]},"Mounts":[{"Type":"volume","Destination":"/var/lib/postgresql/data","Source":%q}]}]`, dataDir)
	mysqlInspect := `[{"Id":"cid-mysql","Config":{"Image":"mysql:8.0","Env":["MYSQL_ROOT_PASSWORD=secret","MYSQL_DATABASE":"app"]},"Mounts":[]}]`
	mysqlInspect = strings.Replace(mysqlInspect, `"MYSQL_DATABASE":"app"`, `"MYSQL_DATABASE=app"`, 1)
	dockerPath := filepath.Join(root, "docker")
	dockerScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "inspect" ]; then
  if [ "$2" = "cid-mysql" ]; then
    printf '%%s\n' %q
  else
    printf '%%s\n' %q
  fi
  exit 0
fi
echo "unexpected docker command $*" >&2
exit 1
`, mysqlInspect, postgresInspect)
	if err := os.WriteFile(dockerPath, []byte(dockerScript), 0o755); err != nil {
		t.Fatal(err)
	}
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), fakeResticHook("", func(args []string) (string, string, int) {
		if strings.Contains(strings.Join(args, " "), "stats --json") {
			return `{"total_size":123}` + "\n", "", 0
		}
		return "", "", 0
	}))
	server := &reviewFakeUncloudServer{containers: []reviewFakeUncloudContainer{
		{id: "cid-db", serviceID: "svc-db", serviceName: "db", running: false},
		{id: "cid-mysql", serviceID: "svc-mysql", serviceName: "mysql", running: false},
	}}
	uncloudClient := startReviewUncloud(t, server)
	target := filepath.Join(root, "path-target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "file.txt"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	pathManifest, err := TreeManifest(target)
	if err != nil {
		t.Fatal(err)
	}
	server.containers = append(server.containers, reviewFakeUncloudContainer{id: "cid-web", serviceID: "svc-web", serviceName: "web", running: false})
	cfg := &config.Config{
		Quiesce: config.QuiesceConfig{Services: []string{"web"}},
		Drivers: map[string]config.DriverConfig{
			"db":    {Type: "postgres", Host: "host-a", Service: "db", Database: "app", Image: "postgres:16"},
			"mysql": {Type: "mysql", Host: "host-a", Service: "mysql", Database: "app", Image: "mysql:8.0"},
			"cfg":   {Type: "path", Host: "host-a", Service: "web", Path: target},
		},
	}
	runtime := Runtime{
		Cfg: cfg, UC: uncloudClient,
		Docker: &dockerx.Client{Binary: dockerPath},
		Restic: resticClient,
	}
	postgresSource := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream, SnapshotID: "00000001",
		Database: "app", DBVersion: "16.4", GlobalsPolicy: "iac",
		Manifest: &s3store.VerificationManifest{
			Version: 2, Tables: map[string]int64{`"public"."users"`: 1}, StreamSHA256: strings.Repeat("a", 64),
		},
	}
	if _, err := PreflightComponent(context.Background(), runtime, "db", cfg.Drivers["db"], postgresSource, config.ProfileRestore); err == nil {
		t.Fatal("strict preflight accepted stopped database container")
	}
	outcome, err := PreflightComponentAllowingStopped(context.Background(), runtime, "db", cfg.Drivers["db"], postgresSource, config.ProfileRestore)
	if err != nil {
		t.Fatalf("relaxed preflight failed for stopped postgres: %v", err)
	}
	if outcome.ContainerID != "cid-db" || !outcome.ServiceExists || outcome.Image != "postgres:16" ||
		outcome.Database != "app" || outcome.DBVersion != "" || !outcome.DBVersionUnverified || outcome.StagingRoot != dataDir ||
		outcome.SnapshotSize != 123 || outcome.TargetSize != 0 || outcome.Manifest == nil {
		t.Fatalf("stopped postgres outcome = %+v", outcome)
	}
	mysqlSource := s3store.ComponentRecord{
		Name: "mysql", Type: "mysql", MediaKind: s3store.MediaKindStream, SnapshotID: "00000001",
		Database: "app", DBVersion: "8.0.36", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci",
		Manifest: &s3store.VerificationManifest{
			Version: 2, Tables: map[string]int64{"`app`.`users`": 1}, StreamSHA256: strings.Repeat("b", 64),
		},
	}
	mysqlOutcome, err := PreflightComponentAllowingStopped(context.Background(), runtime, "mysql", cfg.Drivers["mysql"], mysqlSource, config.ProfileRestore)
	if err != nil {
		t.Fatalf("relaxed preflight failed for stopped mysql: %v", err)
	}
	if mysqlOutcome.ContainerID != "cid-mysql" || mysqlOutcome.Database != "app" ||
		mysqlOutcome.Charset != "utf8mb4" || mysqlOutcome.Collation != "utf8mb4_0900_ai_ci" ||
		mysqlOutcome.DBVersion != "" || !mysqlOutcome.DBVersionUnverified || mysqlOutcome.SnapshotSize != 123 {
		t.Fatalf("stopped mysql outcome = %+v", mysqlOutcome)
	}
	pathSource := s3store.ComponentRecord{
		Name: "cfg", Type: "path", MediaKind: s3store.MediaKindPath, SnapshotID: "00000001",
		Path: target, Manifest: pathManifest,
	}
	if _, err := PreflightComponent(context.Background(), runtime, "cfg", cfg.Drivers["cfg"], pathSource, config.ProfileRestore); err == nil {
		t.Fatal("strict preflight accepted stopped path container")
	}
	pathOutcome, err := PreflightComponentAllowingStopped(context.Background(), runtime, "cfg", cfg.Drivers["cfg"], pathSource, config.ProfileRestore)
	if err != nil {
		t.Fatalf("relaxed preflight failed for stopped path container: %v", err)
	}
	if pathOutcome.ContainerID != "cid-web" || pathOutcome.Path != target || pathOutcome.SnapshotSize != 123 || pathOutcome.TargetSize == 0 {
		t.Fatalf("stopped path outcome = %+v", pathOutcome)
	}
}

func TestPostgresTarRolesSafetyRecordedBeforeCreateDatabase(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	createLog := filepath.Join(root, "create.log")
	inspectJSON := `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`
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
	writeFakeToolHandler(t, binDir, "pg_dumpall", func([]string, io.Reader) (string, string, int) {
		return "CREATE ROLE existing LOGIN;\n", "", 0
	})
	writeFakeToolHandler(t, binDir, "pg_restore", func(_ []string, stdin io.Reader) (string, string, int) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		return "", "", 0
	})
	writeFakeToolHandler(t, binDir, "psql", func(args []string, _ io.Reader) (string, string, int) {
		for _, arg := range args {
			if strings.Contains(arg, "pg_encoding_to_char") {
				return "", "", 0
			}
			if strings.Contains(arg, "CREATE DATABASE") {
				if err := appendFakeLog(createLog, arg+"\n"); err != nil {
					return "", err.Error(), 1
				}
			}
		}
		return "0\n", "", 0
	})
	dump := []byte("DUMPDATA")
	sum := sha256.Sum256(dump)
	var tarBuffer bytes.Buffer
	tarWriter := tar.NewWriter(&tarBuffer)
	for _, entry := range []struct {
		name string
		data []byte
	}{{"globals.sql", []byte("CREATE ROLE existing LOGIN;\n")}, {"db.dump", dump}} {
		if err := tarWriter.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o600, Size: int64(len(entry.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	tarPath := filepath.Join(root, "component.tar")
	if err := os.WriteFile(tarPath, tarBuffer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := stdout.Write(tarBuffer.Bytes())
		return 0, err
	})
	globalsSum := sha256.Sum256([]byte("CREATE ROLE existing LOGIN;\n"))
	manifest := &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{`"public"."users"`: 1}, StreamSHA256: hex.EncodeToString(sum[:]), GlobalsSHA256: hex.EncodeToString(globalsSum[:])}
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "db", DBVersion: "16.4", GlobalsPolicy: "tar", Manifest: manifest,
	}
	outcome := &PreflightOutcome{ContainerID: "cid", Database: "db", DBVersion: "16.4"}
	opts := RestoreOptions{
		OperationID: "op-1",
		RecordSafety: func(location string) error {
			if strings.Contains(location, "fudge_roles_") {
				return fmt.Errorf("safety write-ahead failed")
			}
			return nil
		},
	}
	runtime := Runtime{
		Docker: docker,
		Restic: resticClient,
	}
	_, err := restorePostgres(context.Background(), runtime, "db", config.DriverConfig{Type: "postgres", Database: "db"}, source, outcome, opts, RestoreOutcome{Component: "db"})
	if err == nil || !strings.Contains(err.Error(), "safety write-ahead failed") {
		t.Fatalf("expected write-ahead failure, got %v", err)
	}
	logged, readErr := os.ReadFile(createLog)
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatal(readErr)
	}
	if strings.Contains(string(logged), "fudge_roles_") {
		t.Fatalf("roles safety database created before RecordSafety succeeded: %s", logged)
	}
}

func TestStreamSnapshotToDockerPrefersDockerFailure(t *testing.T) {
	t.Parallel()
	resticClient := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := io.WriteString(stdout, "DUMPDATA")
		return 0, err
	})
	docker := hookDocker(t, func(context.Context, []string, io.Reader) (dockerx.Result, error) {
		return dockerx.Result{RawStderr: "restore stream failed\n", ExitCode: 7}, nil
	})
	sum := sha256.Sum256([]byte("DUMPDATA"))
	err := streamSnapshotToDocker(context.Background(), resticClient, "00000003", "/db.dump",
		docker, "cid", []string{"sh", "-c", "exit 7"}, hex.EncodeToString(sum[:]))
	if err == nil || !strings.Contains(err.Error(), "restore stream failed") || strings.Contains(err.Error(), "read snapshot dump") {
		t.Fatalf("stream error = %v, want docker failure precedence", err)
	}
}

func TestMySQLTerminateIgnoresUnknownThreadAndRenameFencesForeignKeys(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	statePath := filepath.Join(t.TempDir(), "processlist")
	logPath := filepath.Join(t.TempDir(), "mysql.log")
	script := `#!/usr/bin/env -S python3 -S
import os, sys
state = ` + quotePythonString(statePath) + `
log = ` + quotePythonString(logPath) + `
args = sys.argv[1:]
q = args[args.index("-e") + 1] if "-e" in args else ""
with open(log, "a") as f:
    f.write(q + "\n")
if "information_schema.PROCESSLIST" in q:
    if not os.path.exists(state):
        open(state, "w").write("1")
        print("42")
    sys.exit(0)
if q.startswith("KILL "):
    sys.stderr.write("ERROR 1094 (HY000): Unknown thread id: 42\n")
    sys.exit(1)
sys.exit(0)
`
	writeFakeTool(t, binDir, "mysql", script)
	runtime := Runtime{Docker: fakeDockerClient(binDir)}
	if err := terminateMySQLDatabaseSessions(context.Background(), runtime, "cid", "app"); err != nil {
		t.Fatalf("terminate sessions: %v", err)
	}
	if err := renameMySQLTables(context.Background(), runtime, "cid", "app", "tmp", "safety", []string{"users"}, []string{"users"}); err != nil {
		t.Fatalf("rename tables: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "SET SESSION FOREIGN_KEY_CHECKS=0; RENAME TABLE") {
		t.Fatalf("rename did not disable foreign key checks in same session:\n%s", logged)
	}
}

func TestPreparePostgresRestoreSourceRejectsGlobalsHashMismatch(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tarPath := filepath.Join(dir, "component.tar")
	file, err := os.Create(tarPath)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(file)
	for _, entry := range []struct {
		name string
		body []byte
	}{{"globals.sql", []byte("GLOBALS")}, {"db.dump", []byte("DUMPDATA")}} {
		if err := tw.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o600, Size: int64(len(entry.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	tarData, err := os.ReadFile(tarPath)
	if err != nil {
		t.Fatal(err)
	}
	resticClient := registerResticHook(t, filepath.Join(dir, "restic"), func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := stdout.Write(tarData)
		return 0, err
	})
	dumpSum := sha256.Sum256([]byte("DUMPDATA"))
	otherSum := sha256.Sum256([]byte("OTHER"))
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000003", Database: "app", DBVersion: "16.4", GlobalsPolicy: "tar",
		Manifest: &s3store.VerificationManifest{
			Version: 2, Empty: true, StreamSHA256: hex.EncodeToString(dumpSum[:]), GlobalsSHA256: hex.EncodeToString(otherSum[:]),
		},
	}
	runtime := Runtime{Restic: resticClient, ScratchDir: dir}
	_, err = preparePostgresRestoreSource(context.Background(), runtime, source, "tar", "op-1")
	if err == nil || !strings.Contains(err.Error(), "globals.sql hash mismatch") {
		t.Fatalf("prepare restore globals mismatch error = %v", err)
	}
}

func quotePythonString(value string) string {
	return `"` + strings.ReplaceAll(value, `\`, `\\`) + `"`
}
