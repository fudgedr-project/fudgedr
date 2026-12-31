package drivers

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

// Spec: DRV-011, BKP-008
func TestMySQLBackupLockStrategyForVersion(t *testing.T) {
	t.Parallel()
	cases := []struct {
		version string
		want    mysqlBackupLockStrategy
	}{
		{version: "8.0.36", want: mysqlBackupLockInstance},
		{version: "9.1.0", want: mysqlBackupLockInstance},
		{version: "5.7.44", want: mysqlBackupLockFTWRLOnly},
		{version: "10.6.12-MariaDB", want: mysqlBackupLockMariaDBStage},
		{version: "5.5.5-10.4.28-MariaDB", want: mysqlBackupLockMariaDBStage},
		{version: "10.6.12-MariaDB-0ubuntu0.22.04.1", want: mysqlBackupLockMariaDBStage},
		{version: "11.4.2-MariaDB", want: mysqlBackupLockMariaDBStage},
		{version: "10.3.39-MariaDB", want: mysqlBackupLockFTWRLOnly},
		{version: "5.5.68-MariaDB", want: mysqlBackupLockFTWRLOnly},
		{version: "unknown", want: mysqlBackupLockFTWRLOnly},
	}
	for _, tc := range cases {
		if got := mysqlBackupLockStrategyForVersion(tc.version); got != tc.want {
			t.Errorf("mysqlBackupLockStrategyForVersion(%q) = %v, want %v", tc.version, got, tc.want)
		}
	}
}

// Spec: DRV-011, BKP-008
func TestMySQLDumpReleasesLockBeforeDumpCompletes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		version   string
		wantOrder []string
		forbidden []string
	}{
		{
			name:      "mysql 8 instance lock",
			version:   "8.0.36",
			wantOrder: []string{"FLUSH TABLES WITH READ LOCK", "LOCK INSTANCE FOR BACKUP", "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ", "START TRANSACTION WITH CONSISTENT SNAPSHOT", "UNLOCK TABLES", "MYSQLDUMP_END", "information_schema.tables", "COMMIT", "UNLOCK INSTANCE"},
			forbidden: []string{"BACKUP STAGE"},
		},
		{
			name:      "mariadb 10.6 backup stage",
			version:   "10.6.12-MariaDB",
			wantOrder: []string{"FLUSH TABLES WITH READ LOCK", "BACKUP STAGE START", "BACKUP STAGE BLOCK_DDL", "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ", "START TRANSACTION WITH CONSISTENT SNAPSHOT", "UNLOCK TABLES", "MYSQLDUMP_END", "information_schema.tables", "COMMIT", "BACKUP STAGE END"},
			forbidden: []string{"LOCK INSTANCE", "UNLOCK INSTANCE"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			sentinel := filepath.Join(root, "unlock.sentinel")
			statementLog := filepath.Join(root, "mysql.log")
			docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"mysql:8","Env":["MYSQL_DATABASE=appdb"]},"Mounts":[]}]`)
			writeMySQLStub(t, binDir, tc.version, "", "", "")
			registerMySQLSessionHook(t, docker, fakeMySQLSessionConfig{
				statementLog:       statementLog,
				sentinel:           sentinel,
				refuseStageOnFTWRL: strings.Contains(tc.version, "MariaDB"),
			})
			writeMySQLDumpFake(t, binDir, statementLog, sentinel, true)
			docker.StartExecFunc = streamingDumpStartExecHook(t, binDir)
			resticLog, resticClient := writeMySQLUnlockFailureRestic(t, root, "0")
			record, err := runMySQLDumpForTest(docker, resticClient)
			if err != nil {
				t.Fatalf("dumpMySQL: %v", err)
			}
			if record.SnapshotID != "00000001" {
				t.Fatalf("snapshot id = %q", record.SnapshotID)
			}
			if _, statErr := os.Stat(sentinel); statErr != nil {
				t.Fatalf("unlock sentinel missing: %v", statErr)
			}
			entries := readMySQLLog(t, statementLog)
			assertMySQLLogOrder(t, entries, tc.wantOrder, tc.forbidden)
			mainSession := mysqlLogSession(t, entries, "FLUSH TABLES WITH READ LOCK")
			if got := mysqlLogSession(t, entries, "UNLOCK TABLES"); got != mainSession {
				t.Fatalf("UNLOCK TABLES on session %s, want FTWRL session %s", got, mainSession)
			}
			if got := mysqlLogSession(t, entries, "information_schema.tables"); got != mainSession {
				t.Fatalf("manifest query on session %s, want FTWRL session %s", got, mainSession)
			}
			for _, statement := range []string{"SET TRANSACTION ISOLATION LEVEL REPEATABLE READ", "START TRANSACTION WITH CONSISTENT SNAPSHOT", "COMMIT"} {
				if got := mysqlLogSession(t, entries, statement); got != mainSession {
					t.Fatalf("%s on session %s, want FTWRL session %s", statement, got, mainSession)
				}
			}
			ddlSession := mysqlLogSessionOptional(entries, "BACKUP STAGE START")
			if ddlSession == "" {
				ddlSession = mysqlLogSession(t, entries, "LOCK INSTANCE FOR BACKUP")
			}
			if ddlSession == mainSession {
				t.Fatalf("DDL lock ran on FTWRL session %s", mainSession)
			}
			if got := mysqlLogSessionOptional(entries, "UNLOCK INSTANCE"); got != "" && got != ddlSession {
				t.Fatalf("UNLOCK INSTANCE on session %s, want ddl session %s", got, ddlSession)
			}
			if got := mysqlLogSessionOptional(entries, "BACKUP STAGE END"); got != "" && got != ddlSession {
				t.Fatalf("BACKUP STAGE END on session %s, want ddl session %s", got, ddlSession)
			}
			if strings.Contains(readFileString(t, resticLog), "forget") {
				t.Fatalf("successful dump forgot snapshot: %s", readFileString(t, resticLog))
			}
		})
	}
}

// Spec: DRV-011, BKP-008
func TestMySQLDumpFTWRLOnlyFallbackHoldsLockThroughDump(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"5.7.44", "unknown"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			sentinel := filepath.Join(root, "unlock.sentinel")
			statementLog := filepath.Join(root, "mysql.log")
			docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"mysql:5.7","Env":["MYSQL_DATABASE=appdb"]},"Mounts":[]}]`)
			writeMySQLStub(t, binDir, version, "", "", "")
			registerMySQLSessionHook(t, docker, fakeMySQLSessionConfig{statementLog: statementLog, sentinel: sentinel})
			writeMySQLDumpFake(t, binDir, statementLog, sentinel, false)
			docker.StartExecFunc = streamingDumpStartExecHook(t, binDir)
			_, resticClient := writeMySQLUnlockFailureRestic(t, root, "0")
			record, err := runMySQLDumpForTest(docker, resticClient)
			if err != nil {
				t.Fatalf("dumpMySQL: %v", err)
			}
			if record.SnapshotID != "00000001" {
				t.Fatalf("snapshot id = %q", record.SnapshotID)
			}
			entries := readMySQLLog(t, statementLog)
			assertMySQLLogOrder(t, entries,
				[]string{"FLUSH TABLES WITH READ LOCK", "MYSQLDUMP_END", "UNLOCK TABLES"},
				[]string{"LOCK INSTANCE", "BACKUP STAGE", "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ", "START TRANSACTION WITH CONSISTENT SNAPSHOT", "COMMIT"},
			)
			if sessions := mysqlLogSessions(t, entries); len(sessions) != 2 || sessions[0] == sessions[1] {
				t.Fatalf("expected one MySQL session plus dump marker, got %v", sessions)
			}
		})
	}
}

// Spec: DRV-011, BKP-008
func TestMySQLDumpConsistentSnapshotFailureForgetsSnapshot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	sentinel := filepath.Join(root, "unlock.sentinel")
	statementLog := filepath.Join(root, "mysql.log")
	docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"mysql:8","Env":["MYSQL_DATABASE=appdb"]},"Mounts":[]}]`)
	writeMySQLStub(t, binDir, "8.0.36", "", "", "")
	registerMySQLSessionHook(t, docker, fakeMySQLSessionConfig{
		statementLog:  statementLog,
		sentinel:      sentinel,
		failStatement: "START TRANSACTION WITH CONSISTENT SNAPSHOT",
	})
	writeMySQLDumpFake(t, binDir, statementLog, sentinel, false)
	docker.StartExecFunc = streamingDumpStartExecHook(t, binDir)
	resticLog, resticClient := writeMySQLUnlockFailureRestic(t, root, "0")
	record, err := runMySQLDumpForTest(docker, resticClient)
	if err == nil || !strings.Contains(err.Error(), "begin mysql manifest snapshot") {
		t.Fatalf("dumpMySQL error = %v, want snapshot transaction failure", err)
	}
	if record.SnapshotID != "" {
		t.Fatalf("record retained failed snapshot: %+v", record)
	}
	if !strings.Contains(readFileString(t, resticLog), "forget 00000001") {
		t.Fatalf("failed snapshot was not forgotten: %s", readFileString(t, resticLog))
	}
}

// Spec: DRV-011, BKP-008
func TestMySQLDumpEarlyUnlockFailureForgetsSnapshot(t *testing.T) {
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
			runMySQLDumpEarlyUnlockFailureCase(t, tc.forgetExit, tc.wantForget)
		})
	}
}

func runMySQLDumpEarlyUnlockFailureCase(t *testing.T, forgetExit string, wantForget bool) {
	t.Helper()
	docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"mysql:8","Env":["MYSQL_DATABASE=appdb"]},"Mounts":[]}]`)
	writeMySQLUnlockFailureStubs(t, binDir, "-- Table structure for table `t`\nCREATE TABLE `t` (id int);\n")
	resticLog, resticClient := writeMySQLUnlockFailureRestic(t, filepath.Dir(docker.Binary), forgetExit)
	record, err := runMySQLDumpForTest(docker, resticClient)
	if err == nil || !strings.Contains(err.Error(), "release mysql backup lock") {
		t.Fatalf("dumpMySQL error = %v, want unlock failure", err)
	}
	assertMySQLUnlockFailureForget(t, err, readFileString(t, resticLog), wantForget)
	if record.SnapshotID != "" {
		t.Fatalf("record retained failed snapshot: %+v", record)
	}
}

// Spec: DRV-011, BKP-008
func TestMySQLDumpDDLReleaseFailureForgetsSnapshot(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name          string
		version       string
		failStatement string
		wantOrder     []string
	}{
		{
			name:          "mysql 8 unlock instance failure",
			version:       "8.0.36",
			failStatement: "UNLOCK INSTANCE",
			wantOrder:     []string{"LOCK INSTANCE FOR BACKUP", "UNLOCK TABLES", "MYSQLDUMP_END", "UNLOCK INSTANCE"},
		},
		{
			name:          "mariadb 10.6 backup stage end failure",
			version:       "10.6.12-MariaDB",
			failStatement: "BACKUP STAGE END",
			wantOrder:     []string{"BACKUP STAGE START", "BACKUP STAGE BLOCK_DDL", "UNLOCK TABLES", "MYSQLDUMP_END", "BACKUP STAGE END"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			sentinel := filepath.Join(root, "unlock.sentinel")
			statementLog := filepath.Join(root, "mysql.log")
			docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"mysql:8","Env":["MYSQL_DATABASE=appdb"]},"Mounts":[]}]`)
			writeMySQLStub(t, binDir, tc.version, "", "", "")
			registerMySQLSessionHook(t, docker, fakeMySQLSessionConfig{
				statementLog:       statementLog,
				sentinel:           sentinel,
				failStatement:      tc.failStatement,
				refuseStageOnFTWRL: strings.Contains(tc.version, "MariaDB"),
			})
			writeMySQLDumpFake(t, binDir, statementLog, sentinel, true)
			docker.StartExecFunc = streamingDumpStartExecHook(t, binDir)
			resticLog, resticClient := writeMySQLUnlockFailureRestic(t, root, "0")
			record, err := runMySQLDumpForTest(docker, resticClient)
			if err == nil || !strings.Contains(err.Error(), "release mysql backup lock") {
				t.Fatalf("dumpMySQL error = %v, want DDL release failure", err)
			}
			entries := readMySQLLog(t, statementLog)
			assertMySQLLogOrder(t, entries, tc.wantOrder, nil)
			mainSession := mysqlLogSession(t, entries, "FLUSH TABLES WITH READ LOCK")
			ddlSession := mysqlLogSessionOptional(entries, "BACKUP STAGE START")
			if ddlSession == "" {
				ddlSession = mysqlLogSession(t, entries, "LOCK INSTANCE FOR BACKUP")
			}
			if ddlSession == mainSession {
				t.Fatalf("DDL lock ran on FTWRL session %s", mainSession)
			}
			if got := mysqlLogSession(t, entries, "UNLOCK TABLES"); got != mainSession {
				t.Fatalf("UNLOCK TABLES on session %s, want FTWRL session %s", got, mainSession)
			}
			if got := mysqlLogSession(t, entries, tc.failStatement); got != ddlSession {
				t.Fatalf("%s on session %s, want ddl session %s", tc.failStatement, got, ddlSession)
			}
			assertMySQLUnlockFailureForget(t, err, readFileString(t, resticLog), true)
			if record.SnapshotID != "" {
				t.Fatalf("record retained failed snapshot: %+v", record)
			}
		})
	}
}

// Spec: DRV-011, BKP-008
func TestMySQLDumpDDLAcquireFailureFailsDump(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name          string
		version       string
		failStatement string
		wantOrder     []string
	}{
		{
			name:          "mysql 8 lock instance failure",
			version:       "8.0.36",
			failStatement: "LOCK INSTANCE FOR BACKUP",
			wantOrder:     []string{"FLUSH TABLES WITH READ LOCK", "LOCK INSTANCE FOR BACKUP", "UNLOCK TABLES"},
		},
		{
			name:          "mariadb 10.6 block ddl failure",
			version:       "10.6.12-MariaDB",
			failStatement: "BACKUP STAGE BLOCK_DDL",
			wantOrder:     []string{"FLUSH TABLES WITH READ LOCK", "BACKUP STAGE START", "BACKUP STAGE BLOCK_DDL", "UNLOCK TABLES"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			sentinel := filepath.Join(root, "unlock.sentinel")
			statementLog := filepath.Join(root, "mysql.log")
			docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"mysql:8","Env":["MYSQL_DATABASE=appdb"]},"Mounts":[]}]`)
			writeMySQLStub(t, binDir, tc.version, "", "", "")
			registerMySQLSessionHook(t, docker, fakeMySQLSessionConfig{
				statementLog:       statementLog,
				sentinel:           sentinel,
				failStatement:      tc.failStatement,
				refuseStageOnFTWRL: strings.Contains(tc.version, "MariaDB"),
			})
			resticLog, resticClient := writeMySQLUnlockFailureRestic(t, root, "0")
			record, err := runMySQLDumpForTest(docker, resticClient)
			if err == nil || !strings.Contains(err.Error(), "acquire mysql backup lock") {
				t.Fatalf("dumpMySQL error = %v, want DDL acquire failure", err)
			}
			entries := readMySQLLog(t, statementLog)
			assertMySQLLogOrder(t, entries, tc.wantOrder, nil)
			mainSession := mysqlLogSession(t, entries, "FLUSH TABLES WITH READ LOCK")
			if got := mysqlLogSession(t, entries, tc.failStatement); got == mainSession {
				t.Fatalf("%s ran on FTWRL session %s", tc.failStatement, mainSession)
			}
			if got := mysqlLogSession(t, entries, "UNLOCK TABLES"); got != mainSession {
				t.Fatalf("cleanup UNLOCK TABLES on session %s, want FTWRL session %s", got, mainSession)
			}
			if record.SnapshotID != "" {
				t.Fatalf("record retained failed snapshot: %+v", record)
			}
			if _, statErr := os.Stat(resticLog); statErr == nil {
				t.Fatalf("restic called after DDL acquire failure: %s", readFileString(t, resticLog))
			}
		})
	}
}

type fakeMySQLSessionConfig struct {
	statementLog       string
	sentinel           string
	failStatement      string
	refuseStageOnFTWRL bool
}

func registerMySQLSessionHook(t *testing.T, docker *dockerx.Client, cfg fakeMySQLSessionConfig) {
	t.Helper()
	scriptPath := filepath.Join(t.TempDir(), "fake_mysql_session.py")
	refuse := "0"
	if cfg.refuseStageOnFTWRL {
		refuse = "1"
	}
	script := `import sys

session_id = sys.argv[1]
log_path = sys.argv[2]
sentinel = sys.argv[3]
fail_statement = sys.argv[4]
refuse_stage_on_ftwrl = sys.argv[5] == "1"
ftwrl_seen = False

def log(message):
    if log_path:
        with open(log_path, "a") as handle:
            handle.write("session=" + session_id + " " + message + "\n")

for line in sys.stdin:
    statement = line.strip()
    if not statement:
        continue
    if "FUDGE_SENTINEL_END" in statement:
        sys.stdout.write("FUDGE_SENTINEL_END\n")
        sys.stdout.flush()
        continue
    upper = statement.upper()
    log(statement)
    if refuse_stage_on_ftwrl and upper.startswith("BACKUP STAGE") and ftwrl_seen:
        sys.stderr.write("ERROR: BACKUP STAGE refused on FTWRL session\n")
        sys.stderr.flush()
        sys.exit(1)
    if fail_statement and upper.startswith(fail_statement.upper()):
        sys.stderr.write("ERROR: simulated failure\n")
        sys.stderr.flush()
        sys.exit(1)
    if upper.startswith("FLUSH TABLES WITH READ LOCK"):
        ftwrl_seen = True
    if upper.startswith("UNLOCK TABLES"):
        with open(sentinel, "w") as handle:
            handle.write("unlocked\n")
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	var nextSession atomic.Int64
	docker.StartInteractiveFunc = func(ctx context.Context, _ []string, stderr io.Writer) (io.WriteCloser, io.Reader, func() (dockerx.Result, error), error) {
		sessionID := fmt.Sprintf("s%d", nextSession.Add(1))
		cmd := exec.CommandContext(ctx, "python3", "-u", scriptPath, sessionID, cfg.statementLog, cfg.sentinel, cfg.failStatement, refuse)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, nil, nil, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			_ = stdin.Close()
			return nil, nil, nil, err
		}
		cmd.Stderr = stderr
		if err := cmd.Start(); err != nil {
			_ = stdin.Close()
			return nil, nil, nil, err
		}
		wait := func() (dockerx.Result, error) {
			waitErr := cmd.Wait()
			result := dockerx.Result{}
			if waitErr == nil {
				return result, nil
			}
			if exitErr, ok := waitErr.(*exec.ExitError); ok {
				result.ExitCode = exitErr.ExitCode()
				return result, nil
			}
			return result, waitErr
		}
		return stdin, stdout, wait, nil
	}
}

func writeMySQLDumpFake(t *testing.T, binDir, logPath, sentinel string, waitForUnlock bool) {
	t.Helper()
	behavior := `time.sleep(0.2)
if os.path.exists(sentinel):
    sys.stderr.write("unexpected early unlock\n")
    sys.exit(3)
`
	if waitForUnlock {
		behavior = `deadline = time.time() + 10
while not os.path.exists(sentinel):
    if time.time() > deadline:
        sys.stderr.write("timed out waiting for unlock\n")
        sys.exit(2)
    time.sleep(0.01)
`
	}
	script := fmt.Sprintf(`#!/usr/bin/env python3
import os, sys, time
log_path = %q
sentinel = %q
sys.stdout.write("-- MySQL dump 10.13\n-- Host: localhost\n/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n-- Table structure for table `+"`t`"+`\n")
sys.stdout.flush()
%sif log_path:
    with open(log_path, "a") as handle:
        handle.write("session=dump MYSQLDUMP_END\n")
sys.stdout.write("CREATE TABLE `+"`t`"+` (id int);\n-- Dump completed\n")
sys.stdout.flush()
`, logPath, sentinel, behavior)
	if err := os.WriteFile(filepath.Join(binDir, "mysqldump"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func streamingDumpStartExecHook(t *testing.T, binDir string) dockerx.TestStartExecFunc {
	t.Helper()
	return func(ctx context.Context, args []string, _ io.Reader) (io.ReadCloser, func() (dockerx.Result, error), error) {
		if len(args) < 4 || args[0] != "exec" || args[3] != "sh" {
			return nil, nil, fmt.Errorf("unexpected exec args: %v", args)
		}
		cmd := exec.CommandContext(ctx, args[3], args[4:]...)
		cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
		reader, writer, err := os.Pipe()
		if err != nil {
			return nil, nil, err
		}
		var stderr bytes.Buffer
		cmd.Stdout = writer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			_ = reader.Close()
			_ = writer.Close()
			return nil, nil, err
		}
		_ = writer.Close()
		wait := func() (dockerx.Result, error) {
			waitErr := cmd.Wait()
			result := dockerx.Result{RawStderr: stderr.String()}
			if waitErr == nil {
				return result, nil
			}
			if exitErr, ok := waitErr.(*exec.ExitError); ok {
				result.ExitCode = exitErr.ExitCode()
				return result, nil
			}
			return result, waitErr
		}
		return reader, wait, nil
	}
}

func runMySQLDumpForTest(docker *dockerx.Client, restic *resticx.Client) (s3store.ComponentRecord, error) {
	runtime := Runtime{
		Docker: docker,
		Restic: restic,
	}
	record := s3store.ComponentRecord{}
	err := dumpMySQL(context.Background(), runtime, "db", config.DriverConfig{Type: "mysql", Database: "appdb"}, uncloudx.ContainerInfo{ID: "cid"}, []string{"run=x"}, &record)
	return record, err
}

type mysqlLogEntry struct {
	session   string
	statement string
}

func readMySQLLog(t *testing.T, logPath string) []mysqlLogEntry {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(readFileString(t, logPath)), "\n")
	entries := make([]mysqlLogEntry, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "session=") {
			t.Fatalf("unexpected log line %q", line)
		}
		parts := strings.SplitN(strings.TrimPrefix(line, "session="), " ", 2)
		if len(parts) != 2 {
			t.Fatalf("malformed log line %q", line)
		}
		entries = append(entries, mysqlLogEntry{session: parts[0], statement: parts[1]})
	}
	return entries
}

func assertMySQLLogOrder(t *testing.T, entries []mysqlLogEntry, wantOrder, forbidden []string) {
	t.Helper()
	position := 0
	for _, want := range wantOrder {
		found := -1
		for index := position; index < len(entries); index++ {
			if strings.Contains(entries[index].statement, want) {
				found = index
				break
			}
		}
		if found < 0 {
			t.Fatalf("missing %q after entry %d in log: %+v", want, position, entries)
		}
		position = found + 1
	}
	for _, forbid := range forbidden {
		for _, entry := range entries {
			if strings.Contains(entry.statement, forbid) {
				t.Fatalf("unexpected %q in log: %+v", forbid, entries)
			}
		}
	}
}

func mysqlLogSession(t *testing.T, entries []mysqlLogEntry, statement string) string {
	t.Helper()
	if session := mysqlLogSessionOptional(entries, statement); session != "" {
		return session
	}
	t.Fatalf("missing %q in log: %+v", statement, entries)
	return ""
}

func mysqlLogSessionOptional(entries []mysqlLogEntry, statement string) string {
	for _, entry := range entries {
		if strings.Contains(entry.statement, statement) {
			return entry.session
		}
	}
	return ""
}

func mysqlLogSessions(t *testing.T, entries []mysqlLogEntry) []string {
	t.Helper()
	sessions := []string{}
	seen := map[string]bool{}
	for _, entry := range entries {
		if seen[entry.session] {
			continue
		}
		seen[entry.session] = true
		sessions = append(sessions, entry.session)
	}
	return sessions
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
