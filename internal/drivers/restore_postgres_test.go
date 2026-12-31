package drivers

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

func postgresRolePreflightSource(owner string) s3store.ComponentRecord {
	sum := sha256.Sum256([]byte("DUMPDATA"))
	return s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "app", DBVersion: "16.4", GlobalsPolicy: "iac",
		PostgresDatabase: &s3store.PostgresDatabaseMetadata{
			Encoding: "UTF8", Collate: "C", Ctype: "C", Owner: owner,
			ACL: []string{"missing_grantee=c/app", "PUBLIC=c/app"},
			RoleSettings: []s3store.PostgresRoleSetting{
				{Role: "missing_setting_role", Config: []string{"search_path=public"}},
			},
		},
		Manifest: &s3store.VerificationManifest{Version: 3, Empty: true, StreamSHA256: hex.EncodeToString(sum[:])},
	}
}

func writePostgresRolePSQLStub(t *testing.T, binDir string, roles string) {
	t.Helper()
	writeFakePSQL(t, binDir, `
if "SELECT rolname FROM pg_roles" in q:
    return `+strconv.Quote(roles)+`
if "SELECT count(*) FROM pg_database WHERE datname" in q:
    return "1\n"
if "SHOW server_version" in q:
    return "16.4\n"
if "pg_database_size" in q:
    return "1024\n"
if q.strip().rstrip(";") == "SELECT 1":
    return "1\n"
return ""
`)
}

// Spec: DRV-010, DRV-020
func TestPreflightPostgresFailsClosedWhenRecordedRolesMissing(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	writePostgresRolePSQLStub(t, binDir, "postgres\n")
	runtime := Runtime{Docker: fakeDockerClient(binDir)}
	inspect := &dockerx.ContainerInspect{}
	inspect.Config.Env = []string{"POSTGRES_USER=postgres"}
	outcome := &PreflightOutcome{ContainerID: "cid", Database: "app"}
	source := postgresRolePreflightSource("missing_owner")
	err := preflightPostgres(context.Background(), runtime, source, inspect, outcome, false)
	if err == nil || !strings.Contains(err.Error(), "missing_owner") || !strings.Contains(err.Error(), "missing_grantee") || !strings.Contains(err.Error(), "missing_setting_role") {
		t.Fatalf("preflight postgres role error = %v", err)
	}
	writePostgresRolePSQLStub(t, binDir, "postgres\nmissing_owner\nmissing_grantee\nmissing_setting_role\n")
	if err := preflightPostgres(context.Background(), runtime, source, inspect, outcome, false); err != nil {
		t.Fatalf("preflight postgres with all roles failed: %v", err)
	}
}

// Spec: DRV-010, DRV-020
func TestRestorePostgresDumpOfflineFailsClosedWhenRolesMissingBeforeMutation(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	writePostgresRolePSQLStub(t, binDir, "postgres\n")
	resticCalled := false
	resticClient := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, _, _ io.Writer) (int, error) {
		resticCalled = true
		return 0, nil
	})
	runtime := Runtime{Docker: fakeDockerClient(binDir), Restic: resticClient}
	source := postgresRolePreflightSource("missing_owner")
	err := RestorePostgresDumpOffline(context.Background(), runtime, "cid", "postgres", "app", source, "iac")
	if err == nil || !strings.Contains(err.Error(), "missing_owner") {
		t.Fatalf("offline restore role preflight error = %v", err)
	}
	if resticCalled {
		t.Fatal("offline restore streamed snapshot after role preflight failure")
	}
}

// Spec: DRV-010, DRV-020
func TestRestorePostgresDumpOfflineTarChecksRolesAfterGlobals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	binDir := writeFakeExecDocker(t)
	writeFakeTool(t, binDir, "pg_restore", "#!/bin/sh\nexit 0\n")
	logPath := filepath.Join(t.TempDir(), "psql.log")
	markerPath := filepath.Join(dir, "role-created")
	writeFakePSQLWithLog(t, binDir, `
import os
if "CREATE ROLE created_by_globals" in q:
    open(`+strconv.Quote(markerPath)+`, "w").write("1")
if "SELECT rolname FROM pg_roles" in q:
    return "postgres\n" + ("created_by_globals\n" if os.path.exists(`+strconv.Quote(markerPath)+`) else "")
if "SELECT spcname FROM pg_tablespace" in q:
    return "pg_default\n"
if q.strip().rstrip(";") == "SELECT 1":
    return "1\n"
return ""
`, logPath)
	dump := []byte("DUMPDATA")
	globals := []byte("CREATE ROLE created_by_globals LOGIN;\n")
	tarData := sliceDBuildTar(t, []tar.Header{
		{Name: "db.dump", Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(dump))},
		{Name: "globals.sql", Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(globals))},
	}, [][]byte{dump, globals})
	tarPath := filepath.Join(dir, "component.tar")
	if err := os.WriteFile(tarPath, tarData, 0o600); err != nil {
		t.Fatal(err)
	}
	dumpSum := sha256.Sum256(dump)
	globalsSum := sha256.Sum256(globals)
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "app", DBVersion: "16.4", GlobalsPolicy: "tar",
		PostgresDatabase: &s3store.PostgresDatabaseMetadata{
			Encoding: "UTF8", Collate: "C", Ctype: "C", Owner: "created_by_globals",
		},
		Manifest: &s3store.VerificationManifest{
			Version: 3, Empty: true, StreamSHA256: hex.EncodeToString(dumpSum[:]),
			GlobalsSHA256: hex.EncodeToString(globalsSum[:]),
		},
	}
	resticClient := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, _ = io.WriteString(stdout, string(tarData))
		return 0, nil
	})
	resticClient.Repo.ReadOnly = true
	runtime := Runtime{Docker: fakeDockerClient(binDir), Restic: resticClient}
	if err := RestorePostgresDumpOffline(context.Background(), runtime, "cid", "postgres", "app", source, "tar"); err != nil {
		t.Fatalf("offline tar restore with globals-created role failed: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "CREATE ROLE created_by_globals") {
		t.Fatalf("globals were not applied before role check:\n%s", logged)
	}
}

// Spec: DRV-015
func TestParsePostgresTOCRoles(t *testing.T) {
	t.Parallel()
	toc := `;
; Archive created at Mon Sep 14 13:00:00 2026
;     dbname: app
;     TOC Entries: 12
; Selected TOC Entries:
;
205; 1259 16389 TABLE public users owner_one
219; 1259 16388 TABLE public notes owner_two
3428; 0 0 ACL public TABLE notes grantee_one
3429; 0 0 ACL - TABLE notes grantee_two
3430; 0 0 ACL - public PUBLIC
2880; 0 0 COMMENT - SCHEMA public owner_one
3349; 0 0 COMMENT EXTENSION plpgsql
4000; 1259 16400 SEQUENCE public seq owner_three
4001; 0 0 TABLE DATA public users owner_one
4002; 0 0 EXTENSION - plpgsql owner_four
4003; 0 0 SEQUENCE OWNED BY public seq
4004; 0 0 TABLE ATTACH public child_table
4005; 0 0 DATABASE PROPERTIES - app
`
	roles, err := parsePostgresTOCRoles(toc)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"grantee_one", "grantee_two", "owner_four", "owner_one", "owner_three", "owner_two"}
	if strings.Join(roles, ",") != strings.Join(want, ",") {
		t.Fatalf("TOC roles = %v, want %v", roles, want)
	}
	if _, err := parsePostgresTOCRoles("not a toc line\n"); err == nil {
		t.Fatal("malformed postgres TOC line accepted")
	}
}

// Spec: DRV-015
func TestPreflightPostgresArchiveTOCRoles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dump := []byte("DUMPDATA")
	sum := sha256.Sum256(dump)
	manifest := &s3store.VerificationManifest{Version: 3, Empty: true, StreamSHA256: hex.EncodeToString(sum[:])}
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "app", DBVersion: "16.4", GlobalsPolicy: "iac", Manifest: manifest,
	}
	inspectJSON := `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`
	docker, binDir := writeInspectExecDocker(t, inspectJSON)
	writeFakeToolHandler(t, binDir, "pg_restore", func(_ []string, stdin io.Reader) (string, string, int) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		return "205; 1259 16389 TABLE public users missing_owner\n3100; 0 0 ACL public TABLE users missing_grantee\n", "", 0
	})
	roles := "postgres\n"
	writeFakeToolHandler(t, binDir, "psql", func(_ []string, _ io.Reader) (string, string, int) {
		return roles, "", 0
	})
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := stdout.Write(dump)
		return 0, err
	})
	runtime := Runtime{Docker: docker, Restic: resticClient}
	outcome := &PreflightOutcome{ContainerID: "cid"}
	err := preflightPostgresArchiveRoles(context.Background(), runtime, "db", source, outcome)
	if err == nil || !strings.Contains(err.Error(), "missing_owner") || !strings.Contains(err.Error(), "missing_grantee") {
		t.Fatalf("archive TOC role preflight error = %v", err)
	}
	roles = "postgres\nmissing_owner\nmissing_grantee\n"
	if err := preflightPostgresArchiveRoles(context.Background(), runtime, "db", source, outcome); err != nil {
		t.Fatalf("archive TOC role preflight with all roles failed: %v", err)
	}
	source.GlobalsPolicy = "tar"
	if err := preflightPostgresArchiveRoles(context.Background(), Runtime{}, "db", source, outcome); err != nil {
		t.Fatalf("tar globals archive TOC preflight should be skipped: %v", err)
	}
}

// Spec: DRV-015
func TestDumpPostgresCapturesMetadataInSnapshotAndRejectsDrift(t *testing.T) {
	t.Parallel()
	t.Run("matching metadata", func(t *testing.T) {
		t.Parallel()
		runPostgresDumpMetadataCase(t, false)
	})
	t.Run("metadata drift", func(t *testing.T) {
		t.Parallel()
		runPostgresDumpMetadataCase(t, true)
	})
}

func runPostgresDumpMetadataCase(t *testing.T, drift bool) {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inspectJSON := `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres","POSTGRES_DB=app"]},"Mounts":[]}]`
	docker, binDir := writeInspectExecDocker(t, inspectJSON)
	logPath := filepath.Join(root, "psql.log")
	mode := "match"
	if drift {
		mode = "drift"
	}
	writeFakeTool(t, binDir, "psql", `#!/usr/bin/env -S python3 -S
import json, sys
log = `+quotePythonString(logPath)+`
mode = `+quotePythonString(mode)+`
def respond(q, batch):
    with open(log, "a") as handle:
        handle.write(("BATCH:" if batch else "SESSION:") + q.replace("\n", " ") + "\n")
    if "SHOW server_version" in q:
        return "16.4\n"
    if "pg_database_size" in q:
        return "1024\n"
    if "pg_export_snapshot" in q:
        return "00000003-0000001B-1\n"
    if "FROM pg_tables" in q or "relkind IN ('r','p')" in q:
        return json.dumps({"schema":"public","table":"users"})+"\n"
    if "COUNT(*)" in q:
        return json.dumps({"schema":"public","table":"users","count":2})+"\n"
    if "FROM pg_views" in q:
        return ""
    if "pg_encoding_to_char" in q:
        owner = "otherowner" if (mode == "drift" and batch) else "appowner"
        return json.dumps({"encoding":"UTF8","collate":"C","ctype":"C","locale_provider":"c","locale":"","owner":owner,"acl_set":False,"acl":[]})+"\n"
    if "FROM pg_db_role_setting" in q:
        return ""
    return ""
args = sys.argv[1:]
if "-c" in args:
    sys.stdout.write(respond(args[args.index("-c")+1], True))
    sys.exit(0)
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    if "FUDGE_SENTINEL_END" in line:
        sys.stdout.write("FUDGE_SENTINEL_END\n")
        sys.stdout.flush()
        continue
    sys.stdout.write(respond(line, False))
    sys.stdout.flush()
`)
	writeFakeToolHandler(t, binDir, "pg_dump", func(_ []string, stdin io.Reader) (string, string, int) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		return "DUMPDATA", "", 0
	})
	resticLog := filepath.Join(root, "restic.log")
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), func(_ context.Context, args []string, stdin io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		command := " " + strings.Join(args, " ") + " "
		if err := appendFakeLog(resticLog, command+"\n"); err != nil {
			return 1, err
		}
		switch {
		case strings.Contains(command, " backup "):
			_, _ = io.Copy(io.Discard, stdin)
			_, _ = io.WriteString(stdout, `{"message_type":"summary","snapshot_id":"00000001"}`+"\n")
		case strings.Contains(command, " forget "):
		}
		return 0, nil
	})
	runtime := Runtime{Docker: docker, Restic: resticClient}
	record := s3store.ComponentRecord{}
	err := dumpPostgres(context.Background(), runtime, "db", config.DriverConfig{Type: "postgres", Database: "app"}, uncloudx.ContainerInfo{ID: "cid"}, Tags("p", "e", "host", "run-1", "db", "postgres"), &record)
	if drift {
		if err == nil || !strings.Contains(err.Error(), "metadata changed during backup") {
			t.Fatalf("dumpPostgres error = %v, want metadata drift rejection", err)
		}
		if record.SnapshotID != "" {
			t.Fatalf("drifted dump retained snapshot record: %+v", record)
		}
		if !strings.Contains(readFileString(t, resticLog), "forget 00000001") {
			t.Fatalf("drifted snapshot was not forgotten: %s", readFileString(t, resticLog))
		}
		return
	}
	if err != nil {
		t.Fatalf("dumpPostgres: %v", err)
	}
	if record.PostgresDatabase == nil || record.PostgresDatabase.Owner != "appowner" {
		t.Fatalf("recorded metadata = %+v", record.PostgresDatabase)
	}
	if record.SnapshotID != "00000001" || record.Manifest == nil || record.Manifest.Tables[`"public"."users"`] != 2 {
		t.Fatalf("record = %+v manifest=%+v", record, record.Manifest)
	}
	logged := readFileString(t, logPath)
	sessionMeta := strings.Index(logged, "SESSION:SELECT json_build_object('encoding'")
	batchMeta := strings.Index(logged, "BATCH:SELECT json_build_object('encoding'")
	commit := strings.LastIndex(logged, "SESSION:COMMIT;")
	if sessionMeta < 0 || batchMeta < 0 || commit < 0 || sessionMeta > batchMeta || batchMeta > commit {
		t.Fatalf("metadata not captured inside snapshot and verified before commit:\n%s", logged)
	}
}

// Spec: DRV-015
func TestPostgresParallelCountsForLargeTableSets(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	writeFakePSQL(t, binDir, `
import json, re
if "relkind IN ('r','p')" in q or "FROM pg_tables" in q:
    return "".join(json.dumps({"schema":"public","table":f"t{i}"})+"\n" for i in range(101))
if "COUNT(*)" in q:
    values = re.findall(r"E'([^']*)'", q)
    lines = []
    for index in range(0, len(values)-1, 2):
        lines.append(json.dumps({"schema": values[index], "table": values[index+1], "count": 1})+"\n")
    return "".join(lines)
return ""
`)
	docker := fakeDockerClient(binDir)
	data, err := capturePostgresSnapshot(context.Background(), docker, "cid", "postgres", "db", "00000003-0000001B-1", 3)
	if err != nil {
		t.Fatalf("capturePostgresSnapshot: %v", err)
	}
	if len(data.Tables) != 101 {
		t.Fatalf("captured %d tables, want 101", len(data.Tables))
	}
	for _, table := range data.Tables {
		if table.Count != 1 {
			t.Fatalf("table count = %+v", table)
		}
	}
	if len(data.Objects) != 0 {
		t.Fatalf("objects = %+v", data.Objects)
	}
}

// Spec: DRV-015
func TestPreparePostgresRestoreRevalidatesUnverifiedTarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	dump := []byte("DUMPDATA")
	sum := sha256.Sum256(dump)
	manifest := &s3store.VerificationManifest{Version: 3, Empty: true, StreamSHA256: hex.EncodeToString(sum[:])}
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "app", DBVersion: "16.4", GlobalsPolicy: "iac", Manifest: manifest,
	}
	inspectJSON := `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`
	docker, binDir := writeInspectExecDocker(t, inspectJSON)
	roles := "postgres\n"
	writeFakeToolHandler(t, binDir, "psql", func(args []string, _ io.Reader) (string, string, int) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "SHOW server_version") {
			return "16.4\n", "", 0
		}
		if strings.Contains(joined, "SELECT rolname FROM pg_roles") {
			return roles, "", 0
		}
		return "", "", 0
	})
	writeFakeToolHandler(t, binDir, "pg_restore", func(_ []string, stdin io.Reader) (string, string, int) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		return "205; 1259 16389 TABLE public users missing_owner\n", "", 0
	})
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := stdout.Write(dump)
		return 0, err
	})
	runtime := Runtime{Docker: docker, Restic: resticClient}
	outcome := &PreflightOutcome{ContainerID: "cid", Database: "app", DBVersionUnverified: true}
	if _, _, _, err := preparePostgresRestore(ctx, runtime, "db", source, outcome, false); err == nil || !strings.Contains(err.Error(), "missing_owner") {
		t.Fatalf("unverified restore with missing TOC role error = %v", err)
	}
	if outcome.DBVersion != "16.4" || outcome.DBVersionUnverified {
		t.Fatalf("unverified target was not live-revalidated: %+v", outcome)
	}
	roles = "postgres\nmissing_owner\n"
	outcome = &PreflightOutcome{ContainerID: "cid", Database: "app", DBVersionUnverified: true}
	if _, database, _, err := preparePostgresRestore(ctx, runtime, "db", source, outcome, false); err != nil || database != "app" {
		t.Fatalf("preparePostgresRestore = %q err=%v", database, err)
	}
}

// Spec: DRV-015
func TestDumpPostgresRejectsGlobalsDrift(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inspectJSON := `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres","POSTGRES_DB=app"]},"Mounts":[]}]`
	docker, binDir := writeInspectExecDocker(t, inspectJSON)
	writeFakePSQL(t, binDir, `
import json
if "SHOW server_version" in q:
    return "16.4\n"
if "pg_database_size" in q:
    return "1024\n"
if "pg_export_snapshot" in q:
    return "00000003-0000001B-1\n"
if "pg_encoding_to_char" in q:
    return json.dumps({"encoding":"UTF8","collate":"C","ctype":"C","locale_provider":"c","locale":"","owner":"appowner","acl_set":False,"acl":[]})+"\n"
if "FROM pg_db_role_setting" in q:
    return ""
return ""
`)
	writeFakeToolHandler(t, binDir, "pg_dump", func(_ []string, stdin io.Reader) (string, string, int) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		return "DUMPDATA", "", 0
	})
	globalsCalls := 0
	writeFakeToolHandler(t, binDir, "pg_dumpall", func(_ []string, stdin io.Reader) (string, string, int) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		globalsCalls++
		if globalsCalls == 1 {
			return "CREATE ROLE first LOGIN;\n", "", 0
		}
		return "CREATE ROLE second LOGIN;\n", "", 0
	})
	resticLog := filepath.Join(root, "restic.log")
	resticClient := registerResticHook(t, filepath.Join(root, "restic"), func(_ context.Context, args []string, stdin io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		command := " " + strings.Join(args, " ") + " "
		if err := appendFakeLog(resticLog, command+"\n"); err != nil {
			return 1, err
		}
		if strings.Contains(command, " backup ") {
			_, _ = io.Copy(io.Discard, stdin)
			_, _ = io.WriteString(stdout, `{"message_type":"summary","snapshot_id":"00000001"}`+"\n")
		}
		return 0, nil
	})
	runtime := Runtime{Docker: docker, Restic: resticClient}
	record := s3store.ComponentRecord{}
	err := dumpPostgres(context.Background(), runtime, "db", config.DriverConfig{Type: "postgres", Database: "app", Globals: "tar"}, uncloudx.ContainerInfo{ID: "cid"}, Tags("p", "e", "host", "run-1", "db", "postgres"), &record)
	if err == nil || !strings.Contains(err.Error(), "globals changed during backup") {
		t.Fatalf("dumpPostgres error = %v, want globals drift rejection", err)
	}
	if record.SnapshotID != "" || !strings.Contains(readFileString(t, resticLog), "forget 00000001") {
		t.Fatalf("globals drift snapshot not cleaned: record=%+v log=%s", record, readFileString(t, resticLog))
	}
}

// Spec: DRV-002, CFG-008
func TestPreflightRejectsUnresolvedDatabaseDriverImage(t *testing.T) {
	t.Parallel()
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream, SnapshotID: "00000001",
		Database: "app", DBVersion: "16.4", GlobalsPolicy: "iac",
		Manifest: &s3store.VerificationManifest{Version: 3, Empty: true, StreamSHA256: strings.Repeat("a", 64)},
	}
	for _, image := range []string{"", "bad image"} {
		driver := config.DriverConfig{Type: "postgres", Host: "host-a", Service: "db", Database: "app", Image: image}
		if _, err := PreflightComponent(context.Background(), Runtime{}, "db", driver, source, config.ProfileRestore); err == nil {
			t.Fatalf("preflight accepted unresolved database driver image %q", image)
		}
	}
}
