package drivers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

// Spec: DRV-002, DRV-003, DRV-008, TST-001
func TestDriverCommandConstruction(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "argv.log")
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		command := strings.Join(args, " ")
		if err := appendFakeLog(logPath, command+"\n"); err != nil {
			return dockerx.Result{}, err
		}
		switch {
		case strings.Contains(command, "SHOW server_version"):
			return dockerx.Result{RawStdout: "16.4\n"}, nil
		case strings.Contains(command, "SELECT VERSION()"):
			return dockerx.Result{RawStdout: "8.0.36\n"}, nil
		case strings.Contains(command, "information_schema.SCHEMATA"):
			return dockerx.Result{RawStdout: "utf8mb4\tutf8mb4_0900_ai_ci\n"}, nil
		default:
			return dockerx.Result{RawStdout: "ok\n"}, nil
		}
	})
	ctx := context.Background()

	version, err := postgresVersion(ctx, docker, "db-container", "nextcloud")
	if err != nil {
		t.Fatalf("postgresVersion: %v", err)
	}
	if version != "16.4" {
		t.Fatalf("postgres version = %q", version)
	}
	mysqlVersion, err := mysqlQuery(ctx, docker, "mysql-container", "SELECT VERSION()")
	if err != nil {
		t.Fatalf("mysqlQuery: %v", err)
	}
	if strings.TrimSpace(mysqlVersion) != "8.0.36" {
		t.Fatalf("mysql version = %q", mysqlVersion)
	}
	charset, collation, err := mysqlDatabaseCharset(ctx, docker, "mysql-container", "erpnext")
	if err != nil || charset != "utf8mb4" || collation != "utf8mb4_0900_ai_ci" {
		t.Fatalf("mysqlDatabaseCharset = %q/%q err=%v", charset, collation, err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(logged)
	if !strings.Contains(text, "exec -i db-container sh -c") || !strings.Contains(text, "SHOW server_version") {
		t.Fatalf("postgres command construction missing expected args: %s", text)
	}
	if !strings.Contains(text, "exec -i mysql-container sh -c") || !strings.Contains(text, "SELECT VERSION()") {
		t.Fatalf("mysql command construction missing expected args: %s", text)
	}
	if !strings.Contains(text, "--raw") || !strings.Contains(text, "information_schema.SCHEMATA") {
		t.Fatalf("mysql query construction missing --raw or charset query: %s", text)
	}
	if strings.Contains(text, "MYSQL_ROOT_PASSWORD=") {
		t.Fatalf("secret expanded into argv: %s", text)
	}
}

// Spec: DRV-015, DRV-016
func TestCheckVersionCompatibilityAllowMajorVersionUpgrade(t *testing.T) {
	t.Parallel()
	if err := CheckVersionCompatibility("16.16", "15.2", "postgres"); err == nil {
		t.Fatal("exported strict check accepted major version mismatch")
	}
	if err := CheckVersionCompatibility("16.4", "unknown", "postgres"); err == nil {
		t.Fatal("exported strict check accepted unparseable target version")
	}
	if err := checkVersionCompatibility("16.16", "15.2", "postgres", true); err != nil {
		t.Fatalf("allowed postgres major mismatch rejected: %v", err)
	}
	if err := checkVersionCompatibility("8.0.36", "5.7.44", "mysql", true); err != nil {
		t.Fatalf("allowed mysql major mismatch rejected: %v", err)
	}
	if err := checkVersionCompatibility("16.16", "15.2", "postgres", false); err == nil {
		t.Fatal("strict postgres major mismatch accepted")
	}
	if err := checkVersionCompatibility("", "15.2", "postgres", true); err == nil {
		t.Fatal("allowed override accepted unparseable source version")
	}
	if err := checkVersionCompatibility("16.4", "unknown", "postgres", true); err == nil {
		t.Fatal("allowed override accepted unparseable target version")
	}
}

func TestRequiredRestoreDiskBytesFormulas(t *testing.T) {
	t.Parallel()
	zero := int64(0)
	cases := []struct {
		name     string
		typ      string
		snapshot int64
		target   int64
		uncomp   *int64
		want     int64
		wantErr  bool
	}{
		{name: "postgres zero", typ: "postgres", uncomp: &zero, want: 1 << 30},
		{name: "postgres 2GiB", typ: "postgres", uncomp: ptrInt64(int64(2) << 30), want: int64(7) << 29},
		{name: "postgres large percent", typ: "postgres", uncomp: ptrInt64(int64(30) << 30), want: int64(39) << 30},
		{name: "mysql 2GiB", typ: "mysql", uncomp: ptrInt64(int64(2) << 30), want: int64(4)<<30 + 107374183},
		{name: "mysql 100MiB floor", typ: "mysql", uncomp: ptrInt64(100 << 20), want: 300 << 20},
		{name: "sqlite 2GiB", typ: "sqlite", uncomp: ptrInt64(int64(2) << 30), want: int64(4)<<30 + 107374183},
		{name: "sqlite missing uncompressed", typ: "sqlite", snapshot: 100 << 20, target: 500 << 20, wantErr: true},
		{name: "volume 1GiB", typ: "volume", snapshot: int64(1) << 30, want: int64(1)<<30 + 100<<20},
		{name: "path 4GiB", typ: "path", snapshot: int64(4) << 30, want: int64(4)<<30 + 214748365},
		{name: "legacy postgres snapshot fallback", typ: "postgres", snapshot: 100 << 20, target: 500 << 20, want: (1250 + 1024) << 20},
		{name: "legacy postgres target fallback", typ: "postgres", snapshot: 100 << 20, target: int64(2) << 30, want: int64(7) << 29},
		{name: "negative uncompressed", typ: "postgres", uncomp: ptrInt64(-1), wantErr: true},
		{name: "negative snapshot", typ: "volume", snapshot: -1, wantErr: true},
		{name: "unsupported type", typ: "exec", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := requiredRestoreDiskBytes(tc.typ, tc.snapshot, tc.target, tc.uncomp)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("requiredRestoreDiskBytes = %d, want error", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("requiredRestoreDiskBytes = %d, %v, want %d", got, err, tc.want)
			}
		})
	}
}

func ptrInt64(value int64) *int64 { return &value }

// Spec: DRV-001, DRV-004
func TestDriverMetadataAndIdentifierHelpers(t *testing.T) {
	t.Parallel()
	if MediaKind("postgres") != s3store.MediaKindStream || MediaKind("mysql") != s3store.MediaKindStream {
		t.Fatal("database media kind wrong")
	}
	if MediaKind("volume") != s3store.MediaKindVolume || MediaKind("path") != s3store.MediaKindPath {
		t.Fatal("file media kind wrong")
	}
	if MediaKind("exec") != "" {
		t.Fatal("unsupported type accepted")
	}
	tags := Tags("p", "e", "host", "run", "db", "postgres")
	joined := strings.Join(tags, ",")
	for _, want := range []string{"project=p", "env=e", "host=host", "run=run", "component=db", "type=postgres"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("tags missing %s: %v", want, tags)
		}
	}
	if majorVersion("16.16 (Debian 16.16-1.pgdg13+1)") != "16" || majorVersion("PostgreSQL 15.2") != "15" || majorVersion("8.0.36") != "8" ||
		majorVersion("pg_dump (PostgreSQL) 16.1") != "16" || majorVersion("mysql  Ver 15.1 Distrib 10.11.6-MariaDB") != "10" || majorVersion("unknown") != "" {
		t.Fatal("majorVersion parsing wrong")
	}
	if safeIdentifier(`db"name;drop`) != "db_name_drop" {
		t.Fatalf("safeIdentifier = %q", safeIdentifier(`db"name;drop`))
	}
	if shellQuote("a'b") != `'a'"'"'b'` {
		t.Fatalf("shellQuote = %q", shellQuote("a'b"))
	}
	if mysqlIdentifier("erpnext") != "`erpnext`" || mysqlIdentifier("a`b") != "`a``b`" {
		t.Fatalf("mysqlIdentifier quoting wrong")
	}
}

// Spec: DRV-014, TST-001
func TestPreflightPathAndVersionChecks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"app"}}}
	driver := config.DriverConfig{Type: "path", Host: "host-a", Service: "app", Path: path}
	outcome := &PreflightOutcome{Component: "cfg", Host: "host-a", Type: "path"}
	if err := preflightPath(context.Background(), Runtime{Cfg: cfg}, driver, outcome, config.ProfileRestore); err != nil {
		t.Fatalf("preflightPath: %v", err)
	}
	if outcome.Path != path || outcome.StagingRoot != dir {
		t.Fatalf("outcome = %+v", outcome)
	}
	missing := driver
	missing.Path = filepath.Join(dir, "missing")
	if err := preflightPath(context.Background(), Runtime{Cfg: cfg}, missing, &PreflightOutcome{}, config.ProfileRestore); err == nil {
		t.Fatal("missing target path accepted")
	}
	unquiesced := driver
	unquiesced.Service = "worker"
	if err := CheckPathQuiesce(context.Background(), cfg, unquiesced, nil, false); err == nil {
		t.Fatal("unquiesced path writer accepted")
	}
	if err := checkVersionCompatibility("16.16", "15.2", "postgres", false); err == nil {
		t.Fatal("major version mismatch accepted")
	}
	if err := checkVersionCompatibility("16.16", "16.4", "postgres", false); err != nil {
		t.Fatalf("same major version rejected: %v", err)
	}
	if err := checkVersionCompatibility("pg_dump (PostgreSQL) 16.1", "16.4", "postgres", false); err != nil {
		t.Fatalf("pg_dump version fallback rejected: %v", err)
	}
	if err := checkVersionCompatibility("", "16.4", "postgres", false); err == nil {
		t.Fatal("empty source version accepted")
	}
	if err := checkVersionCompatibility("16.4", "unknown", "postgres", false); err == nil {
		t.Fatal("unparseable target version accepted")
	}
	// Recover may allow an absent quiesced service only when the service is not found.
	if !allowAbsentQuiesceService(cfg, config.ProfileRecover, driver, uncloudx.ErrNotFound) {
		t.Fatal("recover should allow absent quiesced service")
	}
	if allowAbsentQuiesceService(cfg, config.ProfileRestore, driver, uncloudx.ErrNotFound) {
		t.Fatal("restore must not allow absent service")
	}
	if allowAbsentQuiesceService(cfg, config.ProfileRecover, unquiesced, errors.New("placement drift")) {
		t.Fatal("recover must fail on non-absent placement errors")
	}
}

// Spec: DRV-008
func TestCheckPathQuiesceDetectsOverlappingBindMounts(t *testing.T) {
	server := &reviewFakeUncloudServer{containers: []reviewFakeUncloudContainer{
		{
			id: "cid-app", serviceID: "svc-app", serviceName: "app", running: true,
			mounts: []any{map[string]any{"Type": "bind", "Source": "/srv/data", "Destination": "/data"}},
		},
		{
			id: "cid-sibling", serviceID: "svc-sibling", serviceName: "sibling", running: true,
			mounts: []any{map[string]any{"Type": "bind", "Source": "/srv/data2", "Destination": "/data2"}},
		},
	}}
	uc := startReviewUncloud(t, server)
	cfg := &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"app"}}}
	driver := config.DriverConfig{Type: "path", Host: "host-a", Service: "app", Path: "/srv/data"}
	if err := CheckPathQuiesce(context.Background(), cfg, driver, uc, false); err != nil {
		t.Fatalf("non-overlapping sibling bind mount rejected: %v", err)
	}
	server.containers = append(server.containers, reviewFakeUncloudContainer{
		id: "cid-child", serviceID: "svc-child", serviceName: "child", running: true,
		mounts: []any{map[string]any{"Type": "bind", "Source": "/srv/data/cache", "Destination": "/cache"}},
	})
	if err := CheckPathQuiesce(context.Background(), cfg, driver, uc, false); err == nil || !strings.Contains(err.Error(), "child") {
		t.Fatalf("overlapping child bind mount error = %v", err)
	}
	quiescedCfg := &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"app", "child"}}}
	if err := CheckPathQuiesce(context.Background(), quiescedCfg, driver, uc, false); err != nil {
		t.Fatalf("quiesced overlapping child rejected: %v", err)
	}
	server.containers[0].running = false
	if err := CheckPathQuiesce(context.Background(), quiescedCfg, driver, uc, true); err == nil || !strings.Contains(err.Error(), "still running") {
		t.Fatalf("running overlapping child accepted after stop: %v", err)
	}
	server.containers[2].running = false
	if err := CheckPathQuiesce(context.Background(), quiescedCfg, driver, uc, true); err != nil {
		t.Fatalf("stopped overlapping child rejected after stop: %v", err)
	}
	server.containers = append(server.containers, reviewFakeUncloudContainer{
		id: "cid-parent", serviceID: "svc-parent", serviceName: "parent", running: true,
		mounts: []any{map[string]any{"Type": "bind", "Source": "/srv", "Destination": "/srv"}},
	})
	if err := CheckPathQuiesce(context.Background(), cfg, driver, uc, false); err == nil || !strings.Contains(err.Error(), "parent") {
		t.Fatalf("overlapping parent bind mount error = %v", err)
	}
}

func TestPreflightPathRecoverMissingLeaf(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"app"}}}
	driver := config.DriverConfig{Type: "path", Host: "host-a", Service: "app", Path: filepath.Join(dir, "missing")}
	outcome := &PreflightOutcome{Component: "cfg", Host: "host-a", Type: "path"}
	if err := preflightPath(context.Background(), Runtime{Cfg: cfg}, driver, outcome, config.ProfileRecover); err != nil {
		t.Fatalf("recover rejected missing leaf with existing parent: %v", err)
	}
	if outcome.Path != driver.Path || outcome.StagingRoot != dir || outcome.TargetSize != 0 {
		t.Fatalf("recover outcome = %+v", outcome)
	}
	if err := preflightPath(context.Background(), Runtime{Cfg: cfg}, driver, &PreflightOutcome{}, config.ProfileRestore); err == nil {
		t.Fatal("restore accepted missing target path")
	}
	missingParent := driver
	missingParent.Path = filepath.Join(dir, "missing-parent", "leaf")
	if err := preflightPath(context.Background(), Runtime{Cfg: cfg}, missingParent, &PreflightOutcome{}, config.ProfileRecover); err == nil {
		t.Fatal("recover accepted missing parent directory")
	}
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkParent := filepath.Join(dir, "link-parent")
	if err := os.Symlink(realDir, linkParent); err != nil {
		t.Fatal(err)
	}
	symlinkParent := driver
	symlinkParent.Path = filepath.Join(linkParent, "leaf")
	if err := preflightPath(context.Background(), Runtime{Cfg: cfg}, symlinkParent, &PreflightOutcome{}, config.ProfileRecover); err == nil {
		t.Fatal("recover accepted symlink parent directory")
	}
	linkLeaf := filepath.Join(dir, "leaf-link")
	if err := os.Symlink(filepath.Join(dir, "target"), linkLeaf); err != nil {
		t.Fatal(err)
	}
	symlinkLeaf := driver
	symlinkLeaf.Path = linkLeaf
	if err := preflightPath(context.Background(), Runtime{Cfg: cfg}, symlinkLeaf, &PreflightOutcome{}, config.ProfileRecover); err == nil {
		t.Fatal("recover accepted symlink leaf")
	}
}

func TestMySQLDumpUnlockFailureForgetsSnapshot(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		forgetExit string
		wantForget bool
	}{
		{name: "forgets snapshot", forgetExit: "0", wantForget: true},
		{name: "joins forget failure", forgetExit: "1", wantForget: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runMySQLDumpUnlockFailureCase(t, tc.forgetExit, tc.wantForget)
		})
	}
}

func runMySQLDumpUnlockFailureCase(t *testing.T, forgetExit string, wantForget bool) {
	t.Helper()
	docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"mysql:8","Env":["MYSQL_DATABASE=appdb"]},"Mounts":[]}]`)
	writeMySQLUnlockFailureStubs(t, binDir, "DUMPDATA")
	resticLog, resticClient := writeMySQLUnlockFailureRestic(t, filepath.Dir(docker.Binary), forgetExit)
	runtime := Runtime{
		Docker: docker,
		Restic: resticClient,
	}
	record := s3store.ComponentRecord{}
	err := dumpMySQL(context.Background(), runtime, "db", config.DriverConfig{Type: "mysql", Database: "appdb"}, uncloudx.ContainerInfo{ID: "cid"}, []string{"run=x"}, &record)
	if err == nil || !strings.Contains(err.Error(), "release mysql backup lock") {
		t.Fatalf("dumpMySQL error = %v, want unlock failure", err)
	}
	logged, readErr := os.ReadFile(resticLog)
	if readErr != nil {
		t.Fatal(readErr)
	}
	assertMySQLUnlockFailureForget(t, err, string(logged), wantForget)
	if record.SnapshotID != "" {
		t.Fatalf("record retained failed snapshot: %+v", record)
	}
}

func writeMySQLUnlockFailureStubs(t *testing.T, binDir, dumpOutput string) {
	t.Helper()
	writeMySQLStub(t, binDir, "8.0.36", "", "        sys.exit(1)\n", "")
	writeFakeToolHandler(t, binDir, "mysqldump", func([]string, io.Reader) (string, string, int) {
		return dumpOutput, "", 0
	})
}

func writeMySQLStub(t *testing.T, binDir, version, statementLog, unlockAction, failStatement string) {
	t.Helper()
	if unlockAction == "" {
		unlockAction = "        pass\n"
	}
	script := fmt.Sprintf(`#!/usr/bin/env -S python3 -S
import sys
args = sys.argv[1:]
if "-e" in args:
    q = args[args.index("-e") + 1]
    if "SELECT VERSION()" in q:
        sys.stdout.write(%q)
    elif "DEFAULT_CHARACTER_SET_NAME" in q:
        sys.stdout.write("utf8mb4 utf8mb4_general_ci\n")
    elif "data_length + index_length" in q:
        sys.stdout.write("1234\n")
    sys.exit(0)
log_path = %q
fail_statement = %q
for line in sys.stdin:
    s = line.strip()
    if not s:
        continue
    if "FUDGE_SENTINEL_END" in s:
        sys.stdout.write("FUDGE_SENTINEL_END\n")
        sys.stdout.flush()
        continue
    if log_path:
        with open(log_path, "a") as handle:
            handle.write(s + "\n")
    if fail_statement and s.upper().startswith(fail_statement.upper()):
        sys.exit(1)
    if s.upper().startswith("UNLOCK TABLES"):
%s`, version+"\n", statementLog, failStatement, unlockAction)
	writeFakeTool(t, binDir, "mysql", script)
}

func writeMySQLUnlockFailureRestic(t *testing.T, root, forgetExit string) (string, *resticx.Client) {
	t.Helper()
	resticLog := filepath.Join(root, "restic.log")
	exitCode, err := strconv.Atoi(forgetExit)
	if err != nil {
		t.Fatalf("invalid forget exit code %q: %v", forgetExit, err)
	}
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), fakeResticHook(resticLog, func(args []string) (string, string, int) {
		command := " " + strings.Join(args, " ") + " "
		switch {
		case strings.Contains(command, " backup "):
			return `{"message_type":"summary","snapshot_id":"00000001"}` + "\n", "", 0
		case strings.Contains(command, " forget "):
			return "", "", exitCode
		default:
			return "", "", 0
		}
	}))
	return resticLog, resticClient
}

func assertMySQLUnlockFailureForget(t *testing.T, err error, logged string, wantForget bool) {
	t.Helper()
	if !strings.Contains(logged, "forget 00000001") {
		t.Fatalf("orphan snapshot was not forgotten: %s", logged)
	}
	if !wantForget && !strings.Contains(err.Error(), "forget snapshot 00000001") {
		t.Fatalf("forget failure not surfaced: %v", err)
	}
}

// Spec: DRV-007
func TestVolumeQuiesceMatchesResolvedActualVolume(t *testing.T) {
	t.Parallel()
	services := []uncloudx.ServiceInfo{
		{Name: "app", Containers: []uncloudx.ContainerInfo{{
			Running: true, Mounts: []uncloudx.Mount{{Type: "volume", Name: "proj_data"}},
		}}},
		{Name: "worker", Containers: []uncloudx.ContainerInfo{{
			Running: true, Mounts: []uncloudx.Mount{{Type: "volume", Name: "proj_data"}},
		}}},
	}
	driver := config.DriverConfig{Type: "volume", Host: "a", Service: "app", Volume: "data"}
	actual, mounting, err := volumeMountingServices(services, driver)
	if err != nil {
		t.Fatalf("volumeMountingServices: %v", err)
	}
	if actual != "proj_data" || !mounting["app"] || !mounting["worker"] {
		t.Fatalf("actual=%q mounting=%v", actual, mounting)
	}
	cfg := &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"app"}}}
	if err := checkVolumeServiceQuiesced(cfg, actual, services, "worker", false); err == nil {
		t.Fatal("unquiesced worker mounting actual volume accepted")
	}
	if err := checkVolumeServiceQuiesced(cfg, actual, services, "app", true); err == nil {
		t.Fatal("running app after quiesce stop accepted")
	}
	mismatched := []uncloudx.ServiceInfo{
		{Name: "app", Containers: []uncloudx.ContainerInfo{{Running: true, Mounts: []uncloudx.Mount{{Type: "volume", Name: "other"}}}}},
	}
	if _, _, err := volumeMountingServices(mismatched, driver); err == nil {
		t.Fatal("volume mismatch did not fail closed")
	}
}
