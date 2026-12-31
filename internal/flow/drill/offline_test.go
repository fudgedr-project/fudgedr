package drill_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeEmptyDocker(t *testing.T) *dockerx.Client {
	t.Helper()
	return HookDocker(t, func(context.Context, []string, io.Reader) (dockerx.Result, error) {
		return dockerx.Result{}, nil
	})
}

type offlinePostgresTarFixture struct {
	runtime      *Runtime
	component    s3store.ComponentRecord
	runLog       string
	psqlLog      string
	pgRestoreLog string
	isReadyLog   string
	orderLog     string
}

func TestOfflinePostgresTarUsesPostgresUserAndAppliesGlobalsFirst(t *testing.T) {
	t.Parallel()
	fixture := setupOfflinePostgresTarFixture(t)
	if err := drill.OfflinePostgres(context.Background(), fixture.runtime, "inv-1", "run-1", time.Now().UTC(), fixture.component); err != nil {
		t.Fatalf("offline postgres: %v", err)
	}
	assertOfflinePostgresTarFixture(t, fixture)
}

func setupOfflinePostgresTarFixture(t *testing.T) offlinePostgresTarFixture {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture := offlinePostgresTarFixture{
		runLog:       filepath.Join(root, "run.log"),
		psqlLog:      filepath.Join(root, "psql.log"),
		pgRestoreLog: filepath.Join(root, "pg_restore.log"),
		isReadyLog:   filepath.Join(root, "pg_isready.log"),
		orderLog:     filepath.Join(root, "order.log"),
	}
	dockerClient := writeOfflinePostgresDockerStub(t, root, binDir, fixture)
	writeOfflinePostgresPsqlStub(t, binDir, fixture.orderLog, fixture.psqlLog)
	writeOfflinePostgresRestoreStubs(t, binDir, fixture)
	resticClient, component := writeOfflinePostgresTarFixture(t, root)
	fixture.component = component
	fixture.runtime = &Runtime{
		Config:     &config.Config{Drivers: map[string]config.DriverConfig{"db": {Type: "postgres", Image: "postgres:16"}}},
		Docker:     dockerClient,
		Restic:     resticClient,
		ScratchDir: filepath.Join(root, "spool"),
	}
	return fixture
}

func writeOfflinePostgresFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func writeOfflinePostgresDockerStub(t *testing.T, root, binDir string, fixture offlinePostgresTarFixture) *dockerx.Client {
	t.Helper()
	dockerPath := filepath.Join(root, "docker")
	dockerScript := "#!/bin/sh\n" +
		"if [ \"$1\" = \"image\" ] && [ \"$2\" = \"inspect\" ]; then exit 0; fi\n" +
		"if [ \"$1\" = \"run\" ]; then printf '%s\\n' \"$*\" >> " + ShellQuoteForTest(fixture.runLog) + "; printf 'cid123\\n'; exit 0; fi\n" +
		"if [ \"$1\" = \"rm\" ]; then exit 0; fi\n" +
		"if [ \"$1\" = \"exec\" ]; then\n" +
		"  shift\n" +
		"  if [ \"$1\" = \"-i\" ]; then shift; fi\n" +
		"  shift\n" +
		"  PATH=" + ShellQuoteForTest(binDir) + ":\"$PATH\" exec \"$@\"\n" +
		"fi\n" +
		"exit 1\n"
	writeOfflinePostgresFile(t, dockerPath, dockerScript, 0o755)
	hook := func(ctx context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
		if len(args) == 0 {
			return dockerx.Result{}, fmt.Errorf("offline fake docker: empty args")
		}
		switch args[0] {
		case "image":
			return dockerx.Result{}, nil
		case "run":
			if err := appendOfflineLog(fixture.runLog, strings.Join(args, " ")+"\n"); err != nil {
				return dockerx.Result{}, err
			}
			return dockerx.Result{RawStdout: "cid123\n"}, nil
		case "rm":
			return dockerx.Result{}, nil
		case "exec":
			rest := args[1:]
			if len(rest) > 0 && rest[0] == "-i" {
				rest = rest[1:]
			}
			if len(rest) < 2 {
				return dockerx.Result{}, fmt.Errorf("offline fake docker exec: %v", args)
			}
			return runOfflineFakeExec(ctx, dockerPath, fixture, rest[1:], stdin)
		}
		return runOfflineFallbackDocker(ctx, dockerPath, args, stdin)
	}
	return &dockerx.Client{Binary: dockerPath, RunFunc: hook}
}

func appendOfflineLog(path, text string) error {
	handle, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := handle.WriteString(text)
	closeErr := handle.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func runOfflineFakeExec(ctx context.Context, dockerPath string, fixture offlinePostgresTarFixture, command []string, stdin io.Reader) (dockerx.Result, error) {
	if len(command) == 0 {
		return dockerx.Result{}, fmt.Errorf("offline fake docker: empty command")
	}
	switch command[0] {
	case "psql":
		return runOfflineFakePSQL(fixture, command[1:], stdin)
	case "pg_isready":
		if err := appendOfflineLog(fixture.isReadyLog, strings.Join(command, " ")+"\n"); err != nil {
			return dockerx.Result{}, err
		}
		return dockerx.Result{}, nil
	case "pg_restore":
		if err := appendOfflineLog(fixture.pgRestoreLog, strings.Join(command, " ")+"\n"); err != nil {
			return dockerx.Result{}, err
		}
		if err := appendOfflineLog(fixture.orderLog, "PG_RESTORE:"+strings.Join(command, " ")+"\n"); err != nil {
			return dockerx.Result{}, err
		}
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		return dockerx.Result{}, nil
	}
	return runOfflineFallbackDocker(ctx, dockerPath, append([]string{"exec", "-i", "cid123"}, command...), stdin)
}

func runOfflineFakePSQL(fixture offlinePostgresTarFixture, args []string, stdin io.Reader) (dockerx.Result, error) {
	if err := appendOfflineLog(fixture.psqlLog, "ARGS:"+strings.Join(args, " ")+"\n"); err != nil {
		return dockerx.Result{}, err
	}
	respond := func(q string) string {
		switch {
		case strings.Contains(q, "SHOW server_version"):
			return "16.4\n"
		case strings.Contains(q, "SELECT rolname FROM pg_roles"):
			return ""
		case strings.Contains(q, "SELECT 1"):
			return "1\n"
		case strings.Contains(q, "FROM pg_tables"):
			return "{\"schema\":\"public\",\"table\":\"users\"}\n"
		case strings.Contains(q, "COUNT(*)"):
			return "{\"schema\":\"public\",\"table\":\"users\",\"count\":2}\n"
		case strings.Contains(q, "FROM pg_views"):
			return "{\"kind\":\"view\",\"schema\":\"public\",\"name\":\"v1\"}\n"
		default:
			return ""
		}
	}
	if index := indexOfString(args, "-c"); index >= 0 && index+1 < len(args) {
		query := args[index+1]
		if err := appendOfflineLog(fixture.orderLog, "PSQL_QUERY:"+query+"\n"); err != nil {
			return dockerx.Result{}, err
		}
		return dockerx.Result{RawStdout: respond(query)}, nil
	}
	if indexOfString(args, "-q") >= 0 {
		data, err := io.ReadAll(stdin)
		if err != nil {
			return dockerx.Result{}, err
		}
		var out strings.Builder
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" {
				continue
			}
			if strings.Contains(line, "FUDGE_SENTINEL_END") {
				out.WriteString("FUDGE_SENTINEL_END\n")
				continue
			}
			if err := appendOfflineLog(fixture.orderLog, "PSQL_QUERY:"+line+"\n"); err != nil {
				return dockerx.Result{}, err
			}
			out.WriteString(respond(line))
		}
		return dockerx.Result{RawStdout: out.String()}, nil
	}
	data, err := io.ReadAll(stdin)
	if err != nil {
		return dockerx.Result{}, err
	}
	if err := appendOfflineLog(fixture.orderLog, "PSQL_STDIN:"+string(data)+"\n"); err != nil {
		return dockerx.Result{}, err
	}
	return dockerx.Result{}, nil
}

func indexOfString(values []string, target string) int {
	for index, value := range values {
		if value == target {
			return index
		}
	}
	return -1
}

func runOfflineFallbackDocker(ctx context.Context, dockerPath string, args []string, stdin io.Reader) (dockerx.Result, error) {
	cmd := exec.CommandContext(ctx, dockerPath, args...)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	result := dockerx.Result{RawStdout: stdout.String(), RawStderr: stderr.String()}
	if err == nil {
		return result, nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		result.ExitCode = exitErr.ExitCode()
		return result, nil
	}
	return result, err
}

func writeOfflinePostgresPsqlStub(t *testing.T, binDir, orderLog, psqlLog string) {
	t.Helper()
	psqlScript := fmt.Sprintf(`#!/usr/bin/env -S python3 -S
import sys
order_log = %q
psql_log = %q
args = sys.argv[1:]
def log(line):
    with open(order_log, "a") as f:
        f.write(line + "\n")
def respond(q):
    if "SHOW server_version" in q:
        return "16.4\n"
    if "SELECT rolname FROM pg_roles" in q:
        return ""
    if "SELECT 1" in q:
        return "1\n"
    if "FROM pg_tables" in q:
        return '{"schema":"public","table":"users"}\n'
    if "COUNT(*)" in q:
        return '{"schema":"public","table":"users","count":2}\n'
    if "FROM pg_views" in q:
        return '{"kind":"view","schema":"public","name":"v1"}\n'
    if "FROM pg_proc" in q or "FROM pg_trigger" in q:
        return ""
    return ""
with open(psql_log, "a") as f:
    f.write("ARGS:" + " ".join(args) + "\n")
if "-c" in args:
    q = args[args.index("-c") + 1]
    log("PSQL_QUERY:" + q)
    sys.stdout.write(respond(q))
    sys.stdout.flush()
    sys.exit(0)
if "-q" in args:
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        if "FUDGE_SENTINEL_END" in s:
            sys.stdout.write("FUDGE_SENTINEL_END\n")
            sys.stdout.flush()
            continue
        log("PSQL_QUERY:" + s)
        out = respond(s)
        if out:
            sys.stdout.write(out)
            sys.stdout.flush()
    sys.exit(0)
log("PSQL_STDIN:" + sys.stdin.read())
sys.exit(0)
`, orderLog, psqlLog)
	writeOfflinePostgresFile(t, filepath.Join(binDir, "psql"), psqlScript, 0o755)
}

func writeOfflinePostgresRestoreStubs(t *testing.T, binDir string, fixture offlinePostgresTarFixture) {
	t.Helper()
	pgRestoreScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + ShellQuoteForTest(fixture.pgRestoreLog) + "\nprintf 'PG_RESTORE:%s\\n' \"$*\" >> " + ShellQuoteForTest(fixture.orderLog) + "\ncat >/dev/null\nexit 0\n"
	writeOfflinePostgresFile(t, filepath.Join(binDir, "pg_restore"), pgRestoreScript, 0o755)
	isReadyScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + ShellQuoteForTest(fixture.isReadyLog) + "\nexit 0\n"
	writeOfflinePostgresFile(t, filepath.Join(binDir, "pg_isready"), isReadyScript, 0o755)
}

func writeOfflinePostgresTarFixture(t *testing.T, root string) (*resticx.Client, s3store.ComponentRecord) {
	t.Helper()
	dump := []byte("DUMPDATA")
	sum := sha256.Sum256(dump)
	var tarBuffer bytes.Buffer
	tarWriter := tar.NewWriter(&tarBuffer)
	for _, entry := range []struct {
		name string
		data []byte
	}{{"globals.sql", []byte("CREATE ROLE original LOGIN;\n")}, {"db.dump", dump}} {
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
	tarData := append([]byte(nil), tarBuffer.Bytes()...)
	resticClient := HookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		if !HasResticArg(args, "dump") {
			return 0, nil
		}
		_, err := stdout.Write(tarData)
		return 0, err
	})
	component := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "appdb", DBVersion: "16.4", GlobalsPolicy: "tar",
		Manifest: &s3store.VerificationManifest{
			Version: 1, Tables: map[string]int64{"public.users": 2},
			Objects: []string{"view:public.v1"}, StreamSHA256: hex.EncodeToString(sum[:]),
			GlobalsSHA256: hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("CREATE ROLE original LOGIN;\n")); return s[:] }()),
		},
	}
	return resticClient, component
}

func readOfflinePostgresLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func assertOfflinePostgresTarFixture(t *testing.T, fixture offlinePostgresTarFixture) {
	t.Helper()
	runLogged := readOfflinePostgresLog(t, fixture.runLog)
	if !strings.Contains(runLogged, "POSTGRES_USER=postgres") || strings.Contains(runLogged, "POSTGRES_USER=appdb") {
		t.Fatalf("tar offline container user wrong: %s", runLogged)
	}
	readyLogged := readOfflinePostgresLog(t, fixture.isReadyLog)
	if !strings.Contains(readyLogged, "-U postgres") {
		t.Fatalf("pg_isready did not use postgres user: %s", readyLogged)
	}
	restoreLogged := readOfflinePostgresLog(t, fixture.pgRestoreLog)
	if !strings.Contains(restoreLogged, "-U postgres") || !strings.Contains(restoreLogged, "-d appdb") {
		t.Fatalf("pg_restore did not use postgres user: %s", restoreLogged)
	}
	if strings.Contains(restoreLogged, "--no-owner") || strings.Contains(restoreLogged, "--no-acl") {
		t.Fatalf("tar offline pg_restore skipped ownership after globals: %s", restoreLogged)
	}
	psqlLogged := readOfflinePostgresLog(t, fixture.psqlLog)
	if !strings.Contains(psqlLogged, "-U postgres") || strings.Contains(psqlLogged, "-U appdb") {
		t.Fatalf("psql calls did not use postgres user: %s", psqlLogged)
	}
	order := readOfflinePostgresLog(t, fixture.orderLog)
	globalsIndex := strings.Index(order, "PSQL_STDIN:CREATE ROLE original LOGIN;")
	restoreIndex := strings.Index(order, "PG_RESTORE:")
	if globalsIndex < 0 || restoreIndex < 0 || globalsIndex > restoreIndex {
		t.Fatalf("globals were not applied before pg_restore: %s", order)
	}
}

func TestOfflineCleanupScopedToInvocation(t *testing.T) {
	t.Parallel()
	scratchRoot := t.TempDir()
	now := time.Now().UTC()
	invocations := []string{"run-1-aaa", "run-1-bbb"}
	for _, invocation := range invocations {
		dir := filepath.Join(scratchRoot, invocation)
		if err := os.MkdirAll(filepath.Join(dir, "cache"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := drill.WriteDrillOwnerMarker(dir, invocation, now); err != nil {
			t.Fatal(err)
		}
	}
	rt := &Runtime{Docker: fakeEmptyDocker(t)}
	target := filepath.Join(scratchRoot, invocations[0])
	if err := drill.CleanupCurrentDrillResources(context.Background(), rt, invocations[0], target, scratchRoot); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("current invocation dir not removed: %v", err)
	}
	other := filepath.Join(scratchRoot, invocations[1])
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("concurrent invocation dir removed: %v", err)
	}
}

func TestOfflineStaleCleanupRequiresOwnershipAndAge(t *testing.T) {
	t.Parallel()
	scratchRoot := t.TempDir()
	now := time.Now().UTC()
	oldDir := filepath.Join(scratchRoot, "old-run-aaa")
	youngDir := filepath.Join(scratchRoot, "young-run-bbb")
	unownedDir := filepath.Join(scratchRoot, "unowned-run-ccc")
	for _, dir := range []string{oldDir, youngDir, unownedDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := drill.WriteDrillOwnerMarker(oldDir, "old-run-aaa", now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := drill.WriteDrillOwnerMarker(youngDir, "young-run-bbb", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unownedDir, ".fudge-drill-owner"), []byte(`{"owner":"other","invocation":"unowned-run-ccc"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Docker: fakeEmptyDocker(t)}
	if err := drill.CleanupStaleDrillResources(context.Background(), rt, scratchRoot, now.Add(-24*time.Hour)); err != nil {
		t.Fatalf("stale cleanup: %v", err)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("stale owned dir not removed: %v", err)
	}
	for _, keep := range []string{youngDir, unownedDir} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("unrelated dir removed: %s: %v", keep, err)
		}
	}
}

func TestOfflineInvocationDirValidation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := drill.ValidateInvocationDir(root, filepath.Join(root, "inv-1"), "inv-1"); err != nil {
		t.Fatalf("valid dir rejected: %v", err)
	}
	if err := drill.ValidateInvocationDir(root, filepath.Join(filepath.Dir(root), "inv-1"), "inv-1"); err == nil {
		t.Fatal("dir outside scratch root accepted")
	}
	if err := drill.ValidateInvocationDir(root, filepath.Join(root, "other"), "inv-1"); err == nil {
		t.Fatal("mismatched invocation name accepted")
	}
}

func TestCleanupStateMergePreservesFields(t *testing.T) {
	t.Parallel()
	existing := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "r", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Owner: "owner", Coordinator: "host-a", Mutated: true,
		MutatedComponents: []string{"db"}, SafetyResources: []string{"safety-db"},
		Lifecycle: "pre_mutation_cleanup", Error: "boom", Phase: s3store.PhaseFailed,
	}
	req := CleanupRequest{
		Project: "p", Env: "e", RunID: "r", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Owner: "owner", Coordinator: "host-a", Mutated: true,
		MutatedComponents: []string{"data"}, SafetyResources: []string{"safety-path"},
		Lifecycle: "pre_mutation_cleanup", Error: "boom",
	}
	policy, err := core.CleanupPolicyFor(req)
	if err != nil {
		t.Fatal(err)
	}
	state := core.BuildCleanupState(req, existing, policy, nil, nil)
	if state.Coordinator != "host-a" || state.Error != "boom" || state.Lifecycle != "post_mutation_failure" {
		t.Fatalf("preserved fields lost: %+v", state)
	}
	if len(state.MutatedComponents) != 2 || state.MutatedComponents[0] != "db" || state.MutatedComponents[1] != "data" {
		t.Fatalf("mutated components not merged: %v", state.MutatedComponents)
	}
	if len(state.SafetyResources) != 2 || state.Phase != s3store.PhaseFailed {
		t.Fatalf("state = %+v", state)
	}
}

func TestDriverRuntimeReadOnlyOverride(t *testing.T) {
	t.Parallel()
	rt := &Runtime{Restic: &resticx.Client{Repo: resticx.Repo{ReadOnly: false}}, ResticReadOnly: false}
	readOnly := core.DriverRuntimeWithReadOnly(rt, true)
	if !readOnly.ReadOnly || !readOnly.Restic.Repo.ReadOnly {
		t.Fatal("read-only override not applied to driver runtime")
	}
	if rt.Restic.Repo.ReadOnly {
		t.Fatal("read-only override mutated shared restic client")
	}
}

func TestDrillOwnerMarkerRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	if err := drill.WriteDrillOwnerMarker(dir, "inv-1", now); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, ".fudge-drill-owner"))
	if err != nil {
		t.Fatal(err)
	}
	var marker drill.DrillOwnerMarker
	if err := json.Unmarshal(data, &marker); err != nil || marker.Owner != "fudgedr" || marker.Invocation != "inv-1" {
		t.Fatalf("marker = %+v err=%v", marker, err)
	}
}

func TestOfflinePostgresRejectsInvalidImageReference(t *testing.T) {
	t.Parallel()
	rt := &Runtime{Config: &config.Config{Drivers: map[string]config.DriverConfig{"db": {Type: "postgres"}}}}
	component := s3store.ComponentRecord{Name: "db", Type: "postgres", Database: "appdb", Image: "bad image"}
	if err := drill.OfflinePostgres(context.Background(), rt, "inv", "run", time.Now().UTC(), component); err == nil || !strings.Contains(err.Error(), "offline image") {
		t.Fatalf("offline postgres invalid image error = %v", err)
	}
}

// Spec: DRV-020, DRV-022, DRV-023, DRV-019
func TestOfflineSQLiteRestoresIntoThrowawayContainer(t *testing.T) {
	t.Parallel()
	dump := []byte("SQLITE-DB-BYTES")
	sum := sha256.Sum256(dump)
	resticClient := HookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		if !HasResticArg(args, "dump") {
			return 0, nil
		}
		_, err := stdout.Write(dump)
		return 0, err
	})
	dockerPath := filepath.Join(t.TempDir(), "docker")
	if err := os.WriteFile(dockerPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runLog := filepath.Join(t.TempDir(), "run.log")
	hook := func(ctx context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
		if len(args) == 0 {
			return dockerx.Result{}, fmt.Errorf("empty docker args")
		}
		switch args[0] {
		case "image":
			return dockerx.Result{}, nil
		case "run":
			if err := appendOfflineLog(runLog, strings.Join(args, " ")+"\n"); err != nil {
				return dockerx.Result{}, err
			}
			return dockerx.Result{RawStdout: "cid-sqlite\n"}, nil
		case "rm":
			return dockerx.Result{}, nil
		case "exec":
			command := args[3:]
			if len(command) >= 3 && command[0] == "sh" && command[1] == "-c" && strings.HasPrefix(command[2], "exec cat > ") {
				if stdin != nil {
					_, _ = io.Copy(io.Discard, stdin)
				}
				return dockerx.Result{}, nil
			}
			if len(command) >= 2 && command[0] == "stat" {
				return dockerx.Result{RawStdout: "700\n"}, nil
			}
			if len(command) >= 2 && command[0] == "sqlite3" && command[1] == "--version" {
				return dockerx.Result{RawStdout: "3.45.0 2024-01-01 00:00:00\n"}, nil
			}
			if len(command) >= 2 && command[0] == "sqlite3" {
				query := command[len(command)-1]
				switch {
				case query == "SELECT 1;":
					return dockerx.Result{RawStdout: "1\n"}, nil
				case query == "PRAGMA integrity_check;":
					return dockerx.Result{RawStdout: "ok\n"}, nil
				case strings.Contains(query, "sqlite_master"):
					return dockerx.Result{RawStdout: "T|" + hex.EncodeToString([]byte("users")) + "\nO|view|" + hex.EncodeToString([]byte("v1")) + "\n"}, nil
				case strings.Contains(query, "SELECT 'C|'"):
					return dockerx.Result{RawStdout: "C|" + hex.EncodeToString([]byte("users")) + "|2\n"}, nil
				}
			}
		}
		return dockerx.Result{}, fmt.Errorf("unexpected docker args: %v", args)
	}
	dockerClient := &dockerx.Client{Binary: dockerPath, RunFunc: hook}
	component := s3store.ComponentRecord{
		Name: "db", Type: "sqlite", Database: "/data/app.db", DBVersion: "3.45.0", Image: "app:1",
		SnapshotID: "00000002",
		Manifest: &s3store.VerificationManifest{
			Version: 2, StreamSHA256: hex.EncodeToString(sum[:]),
			Tables:  map[string]int64{s3store.SQLiteTableKey("users"): 2},
			Objects: []string{`view:"v1"`},
		},
	}
	rt := &Runtime{
		Config: &config.Config{Drivers: map[string]config.DriverConfig{"db": {Type: "sqlite", Image: "app:1"}}},
		Docker: dockerClient,
		Restic: resticClient,
	}
	invocationDir := t.TempDir()
	if err := drill.OfflineSQLite(context.Background(), rt, "inv-sqlite", invocationDir, "run-1", time.Now().UTC(), component); err != nil {
		t.Fatalf("offline sqlite: %v", err)
	}
	logged, err := os.ReadFile(runLog)
	if err != nil {
		t.Fatal(err)
	}
	run := string(logged)
	for _, want := range []string{
		"--name fudge-drill-inv-sqlite-db", "--user 0:0", "--entrypoint sh",
		"-v " + filepath.Join(invocationDir, "sqlite-db") + ":/fudge-drill",
		config.DefaultSQLiteHelperImage, "fudge.drill.invocation=inv-sqlite", "sleep ",
	} {
		if !strings.Contains(run, want) {
			t.Fatalf("sqlite throwaway run args missing %q: %s", want, run)
		}
	}
}

// Spec: DRV-020, DRV-022
func TestOfflineSQLiteRejectsMissingDatabaseAndInvalidHelperImage(t *testing.T) {
	t.Parallel()
	invocationDir := t.TempDir()
	rt := &Runtime{Config: &config.Config{Drivers: map[string]config.DriverConfig{"db": {Type: "sqlite", Image: "sqlite:3"}}}}
	missing := s3store.ComponentRecord{Name: "db", Type: "sqlite", Image: "sqlite:3"}
	if err := drill.OfflineSQLite(context.Background(), rt, "inv", invocationDir, "run", time.Now().UTC(), missing); err == nil || !strings.Contains(err.Error(), "empty recorded database") {
		t.Fatalf("offline sqlite missing database error = %v", err)
	}
	rt.Config.Drivers["db"] = config.DriverConfig{Type: "sqlite", HelperImage: "bad image"}
	invalid := s3store.ComponentRecord{Name: "db", Type: "sqlite", Database: "/data/app.db", Image: "app:1"}
	if err := drill.OfflineSQLite(context.Background(), rt, "inv", invocationDir, "run", time.Now().UTC(), invalid); err == nil || !strings.Contains(err.Error(), "offline helper image") {
		t.Fatalf("offline sqlite invalid helper image error = %v", err)
	}
}

// Spec: DRV-019, DRV-020
func TestOfflinePathUsesSubdirRestoreAndSnapshotPathsFallback(t *testing.T) {
	t.Parallel()
	sourceDir := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(sourceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "data.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := drivers.TreeManifest(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	component := s3store.ComponentRecord{
		Name: "cfg", Type: "path", MediaKind: s3store.MediaKindPath, SnapshotID: "00000001", Manifest: manifest,
	}
	var restoreTarget string
	extraFileCount := 0
	resticClient := HookRestic(t, func(_ context.Context, args []string, _ io.Reader, extraFiles []*os.File, stdout, _ io.Writer) (int, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, "snapshots --json 00000001"):
			_, _ = io.WriteString(stdout, `[{"id":"00000001","paths":["/srv/app"]}]`)
			return 0, nil
		case strings.Contains(command, "restore 00000001"):
			extraFileCount = len(extraFiles)
			for index := 0; index+1 < len(args); index++ {
				if args[index] == "--target" {
					restoreTarget = args[index+1]
				}
			}
			appDir := filepath.Join(extraFiles[0].Name(), ".fudge-restore-root", "srv", "app")
			if err := os.MkdirAll(appDir, 0o755); err != nil {
				return 1, err
			}
			if err := os.WriteFile(filepath.Join(appDir, "data.txt"), []byte("hello"), 0o600); err != nil {
				return 1, err
			}
			return 0, nil
		default:
			return 1, fmt.Errorf("unexpected restic args: %v", args)
		}
	})
	rt := &Runtime{Restic: resticClient}
	invocationDir := t.TempDir()
	if err := drill.OfflinePath(context.Background(), rt, invocationDir, component); err != nil {
		t.Fatalf("OfflinePath with SnapshotPaths fallback: %v", err)
	}
	if extraFileCount != 1 || !strings.HasSuffix(restoreTarget, ".fudge-restore-root") {
		t.Fatalf("restore was not fd-anchored into subdir: extraFiles=%d target=%q", extraFileCount, restoreTarget)
	}
	mismatch := component
	copyManifest := *manifest
	copyManifest.TreeHash = strings.Repeat("0", 64)
	mismatch.Manifest = &copyManifest
	if err := drill.OfflinePath(context.Background(), rt, t.TempDir(), mismatch); err == nil {
		t.Fatal("OfflinePath accepted v5 root/tree mismatch")
	}
}
