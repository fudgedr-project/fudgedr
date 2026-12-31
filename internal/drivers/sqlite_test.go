package drivers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	pathpkg "path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

const sqliteTestCanary = "SQLITE-CANARY"

func sqliteTestInspectJSONFor(root string) string {
	return sqliteTestInspectJSONForState(root, false)
}

func sqliteTestInspectJSONForState(root string, running bool) string {
	mounts := []map[string]any{{"Type": "bind", "Source": root, "Destination": root}}
	status := "exited"
	if running {
		status = "running"
	}
	payload := []any{map[string]any{
		"Id": "cid", "Name": "db",
		"Config": map[string]any{"Image": "postgres:16", "Env": []string{}},
		"State":  map[string]any{"Running": running, "Status": status},
		"Mounts": mounts,
	}}
	data, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return string(data)
}

func sqliteTestInspectJSON() string {
	return `[{"Id":"cid","Name":"db","Config":{"Image":"postgres:16","Env":[]},"State":{"Running":false,"Status":"exited"},"Mounts":[]}]`
}

func writeFakeSQLite3(t *testing.T, binDir, failTarget string) {
	t.Helper()
	writeFakeSQLite3WithMarker(t, binDir, failTarget, "")
}

func writeFakeSQLite3WithMarker(t *testing.T, binDir, failTarget, postRestoreMarker string) {
	t.Helper()
	encodedFail, err := json.Marshal(failTarget)
	if err != nil {
		t.Fatal(err)
	}
	encodedMarker, err := json.Marshal(postRestoreMarker)
	if err != nil {
		t.Fatal(err)
	}
	script := `#!/usr/bin/env -S python3 -S
import os
import sys
args = sys.argv[1:]
fail_target = ` + string(encodedFail) + `
post_restore_marker = ` + string(encodedMarker) + `
if "--version" in args:
    print("3.45.1 2024-01-01 00:00:00 (stub)")
    sys.exit(0)
if "-cmd" not in args or args[args.index("-cmd") + 1] != ".timeout 30000":
    print("sqlite3 query missing busy timeout", file=sys.stderr)
    sys.exit(9)
path = ""
query = ""
i = 0
while i < len(args):
    if args[i] == "-batch":
        i += 1
        continue
    if args[i] == "-cmd":
        i += 2
        continue
    if path == "":
        path = args[i]
    else:
        query = args[i]
    i += 1
if "sqlite_master" in query:
    print("T|7573657273")
    print("O|view|7631")
    sys.exit(0)
if "count(*)" in query and "main." in query:
    if post_restore_marker and os.path.exists(post_restore_marker):
        print("C|7573657273|6")
    else:
        print("C|7573657273|5")
    sys.exit(0)
if "sqlite_version" in query:
    print("3.45.1")
    sys.exit(0)
if "PRAGMA wal_checkpoint" in query:
    print("0|-1|-1")
    sys.exit(0)
if ".backup" in query:
    start = query.find(".backup '") + len(".backup '")
    end = query.rfind("'")
    with open(query[start:end], "w") as handle:
        if path and os.path.exists(path):
            with open(path, "r") as source:
                handle.write(source.read())
        else:
            handle.write("` + sqliteTestCanary + `")
    sys.exit(0)
if ".restore" in query:
    start = query.find(".restore '") + len(".restore '")
    end = query.rfind("'")
    with open(query[start:end], "r") as source:
        data = source.read()
    with open(path, "w") as handle:
        handle.write(data)
    if post_restore_marker:
        with open(post_restore_marker, "w") as handle:
            handle.write("concurrent writer")
    sys.exit(0)
if "PRAGMA integrity_check" in query:
    print("ok")
    sys.exit(0)
if "SELECT 1" in query:
    if fail_target and path == fail_target:
        print("post-swap verify failed", file=sys.stderr)
        sys.exit(1)
    print("1")
    sys.exit(0)
sys.exit(0)
`
	if err := os.WriteFile(filepath.Join(binDir, "sqlite3"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

type sqliteFakeState struct {
	mu          sync.Mutex
	inspectJSON string
	binDir      string
	volumes     map[string]string
	containers  map[string]bool
	next        int
	runArgs     []string
	chownCalls  []string
	chmodCalls  []string
}

func newSQLiteFakeDocker(t *testing.T, inspectJSON, binDir string, volumes map[string]string) (*dockerx.Client, *sqliteFakeState) {
	t.Helper()
	state := &sqliteFakeState{
		inspectJSON: inspectJSON, binDir: binDir, volumes: volumes,
		containers: map[string]bool{}, next: 1,
	}
	client := &dockerx.Client{
		Binary: filepath.Join(t.TempDir(), "docker"),
		RunFunc: func(ctx context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
			return state.run(ctx, args, stdin)
		},
		StartExecFunc: func(ctx context.Context, args []string, stdin io.Reader) (io.ReadCloser, func() (dockerx.Result, error), error) {
			return state.startExec(ctx, args, stdin)
		},
	}
	return client, state
}

func (s *sqliteFakeState) run(ctx context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
	if len(args) == 0 {
		return dockerx.Result{ExitCode: 1, RawStderr: "empty docker args"}, nil
	}
	switch args[0] {
	case "inspect":
		if len(args) > 1 && args[1] == "cid" {
			return dockerx.Result{RawStdout: s.inspectJSON + "\n"}, nil
		}
		return dockerx.Result{RawStdout: `[{"Id":"helper","Config":{"Image":"helper"},"State":{"Running":true},"Mounts":[]}]`}, nil
	case "image", "pull":
		return dockerx.Result{}, nil
	case "volume":
		return s.volume(args), nil
	case "run":
		s.mu.Lock()
		defer s.mu.Unlock()
		id := fmt.Sprintf("helper-%d", s.next)
		s.next++
		s.containers[id] = true
		s.runArgs = append(s.runArgs, strings.Join(args, " "))
		return dockerx.Result{RawStdout: id + "\n"}, nil
	case "rm":
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, arg := range args[1:] {
			if !strings.HasPrefix(arg, "-") {
				delete(s.containers, arg)
			}
		}
		return dockerx.Result{}, nil
	case "exec":
		return s.exec(ctx, args, stdin)
	default:
		return dockerx.Result{ExitCode: 1, RawStderr: "unsupported docker " + strings.Join(args, " ")}, nil
	}
}

func (s *sqliteFakeState) volume(args []string) dockerx.Result {
	if len(args) < 2 {
		return dockerx.Result{ExitCode: 1}
	}
	switch args[1] {
	case "inspect":
		name := args[len(args)-1]
		mountpoint, ok := s.volumes[name]
		if !ok {
			return dockerx.Result{ExitCode: 1, RawStderr: "no such volume " + name}
		}
		return dockerx.Result{RawStdout: `[{"Name":"` + name + `","Mountpoint":"` + mountpoint + `"}]` + "\n"}
	case "ls":
		names := []string{}
		for name := range s.volumes {
			names = append(names, name)
		}
		return dockerx.Result{RawStdout: strings.Join(names, "\n") + "\n"}
	default:
		return dockerx.Result{ExitCode: 1}
	}
}

func (s *sqliteFakeState) exec(ctx context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
	i := 1
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		i++
	}
	if i+1 >= len(args) {
		return dockerx.Result{ExitCode: 1, RawStderr: "invalid exec args"}, nil
	}
	command := args[i+1:]
	return s.runCommand(ctx, command, stdin, nil)
}

func (s *sqliteFakeState) runCommand(ctx context.Context, command []string, stdin io.Reader, stdout io.Writer) (dockerx.Result, error) {
	if len(command) == 0 {
		return dockerx.Result{}, nil
	}
	env := append(os.Environ(), "PATH="+s.binDir+":"+os.Getenv("PATH"))
	var cmd *exec.Cmd
	switch {
	case command[0] == "sqlite3":
		cmd = exec.CommandContext(ctx, filepath.Join(s.binDir, "sqlite3"), command[1:]...)
	case command[0] == "stat":
		path := command[len(command)-1]
		info, err := os.Stat(path)
		if err != nil {
			return dockerx.Result{ExitCode: 1, RawStderr: err.Error()}, nil
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return dockerx.Result{ExitCode: 1, RawStderr: "no stat"}, nil
		}
		return dockerx.Result{RawStdout: fmt.Sprintf("%d %d %o\n", stat.Uid, stat.Gid, info.Mode().Perm())}, nil
	case command[0] == "chown":
		s.mu.Lock()
		s.chownCalls = append(s.chownCalls, strings.Join(command, " "))
		s.mu.Unlock()
		return dockerx.Result{}, nil
	case command[0] == "chmod":
		s.mu.Lock()
		s.chmodCalls = append(s.chmodCalls, strings.Join(command, " "))
		s.mu.Unlock()
		return dockerx.Result{}, nil
	case command[0] == "sh" && len(command) >= 3 && command[1] == "-c":
		cmd = exec.CommandContext(ctx, "/bin/sh", "-c", command[2])
	default:
		return dockerx.Result{ExitCode: 1, RawStderr: "unsupported exec " + strings.Join(command, " ")}, nil
	}
	cmd.Env = env
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	if stdout != nil {
		cmd.Stdout = stdout
	}
	cmd.Stderr = &errOut
	err := cmd.Run()
	result := dockerx.Result{RawStdout: out.String(), RawStderr: errOut.String()}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
			return result, nil
		}
		return result, err
	}
	return result, nil
}

func (s *sqliteFakeState) startExec(ctx context.Context, args []string, stdin io.Reader) (io.ReadCloser, func() (dockerx.Result, error), error) {
	i := 1
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		i++
	}
	command := args[i+1:]
	if len(command) < 3 || command[0] != "sh" || command[1] != "-c" {
		return nil, nil, fmt.Errorf("unsupported start exec %v", command)
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command[2])
	cmd.Env = append(os.Environ(), "PATH="+s.binDir+":"+os.Getenv("PATH"))
	if stdin != nil {
		cmd.Stdin = stdin
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	var errOut bytes.Buffer
	cmd.Stdout = writer
	cmd.Stderr = &errOut
	if err := cmd.Start(); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, nil, err
	}
	// Match dockerx.ExecStream: Wait must not close the read end, so the
	// restic consumer can drain stdout without racing command exit.
	_ = writer.Close()
	wait := func() (dockerx.Result, error) {
		err := cmd.Wait()
		result := dockerx.Result{RawStderr: errOut.String()}
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				result.ExitCode = exitErr.ExitCode()
				return result, nil
			}
			return result, err
		}
		return result, nil
	}
	return reader, wait, nil
}

type fakeSQLiteRestic struct {
	mu      sync.Mutex
	content []byte
}

func newFakeSQLiteRestic(t *testing.T) (*resticx.Client, *fakeSQLiteRestic) {
	t.Helper()
	store := &fakeSQLiteRestic{content: []byte(sqliteTestCanary)}
	client := hookRestic(t, func(_ context.Context, args []string, stdin io.Reader, _ []*os.File, stdout, stderr io.Writer) (int, error) {
		command := ""
		for _, arg := range args {
			switch arg {
			case "backup", "dump", "forget", "cat", "stats", "check":
				if command == "" {
					command = arg
				}
			}
		}
		switch command {
		case "backup":
			data, err := io.ReadAll(stdin)
			if err != nil {
				return 1, err
			}
			store.mu.Lock()
			store.content = data
			store.mu.Unlock()
			_, _ = io.WriteString(stdout, `{"message_type":"summary","snapshot_id":"00000001"}`)
		case "dump":
			store.mu.Lock()
			data := append([]byte{}, store.content...)
			store.mu.Unlock()
			_, _ = stdout.Write(data)
		case "forget":
			store.mu.Lock()
			store.content = nil
			store.mu.Unlock()
		case "cat":
			_, _ = io.WriteString(stdout, `{"id":"00000001"}`)
		case "stats":
			_, _ = io.WriteString(stdout, `{"total_size":12}`)
		}
		return 0, nil
	})
	return client, store
}

func sqliteTestManifest(t *testing.T, streamContent []byte) *s3store.VerificationManifest {
	t.Helper()
	sum := sha256.Sum256(streamContent)
	data := dbSnapshotData{
		Tables:  []dbTableCount{{Schema: "main", Table: "users", Count: 5}},
		Objects: []dbObject{{Kind: "view", Name: "v1"}},
	}
	return buildDatabaseManifest("sqlite", "main", 2, hex.EncodeToString(sum[:]), data)
}

func sqliteTestDriver(target string) config.DriverConfig {
	return config.DriverConfig{Type: "sqlite", Host: "h", Service: "db", Image: "postgres:16", Path: target, HostPath: filepath.Dir(target)}
}

func setupSQLiteTest(t *testing.T, target, failTarget string) (*sqliteFakeState, *dockerx.Client, *resticx.Client) {
	t.Helper()
	root := filepath.Dir(target)
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	writeFakeSQLite3(t, binDir, failTarget)
	docker, state := newSQLiteFakeDocker(t, sqliteTestInspectJSONFor(root), binDir, nil)
	restic, _ := newFakeSQLiteRestic(t)
	return state, docker, restic
}

// Spec: DRV-022, DRV-023, DRV-019, STO-006, RST-001
func TestSQLiteDumpRestoreAndPreflight(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "app.sqlite")
	state, docker, restic := setupSQLiteTest(t, target, "")
	runtime := Runtime{Docker: docker, Restic: restic}
	driver := sqliteTestDriver(target)
	if err := os.WriteFile(target, []byte(sqliteTestCanary), 0o600); err != nil {
		t.Fatal(err)
	}
	record := s3store.ComponentRecord{Name: "db", Host: "h", Type: "sqlite", MediaKind: s3store.MediaKindStream}
	tags := Tags("p", "e", "h", "run-1", "db", "sqlite")
	if err := dumpSQLite(ctx, runtime, "db", driver, uncloudx.ContainerInfo{ID: "cid"}, "run-1", tags, &record); err != nil {
		t.Fatalf("dumpSQLite: %v", err)
	}
	if record.DBEngine != "sqlite" || record.DBVersion != "3.45.1" || record.Image != "postgres:16" || record.Database != target {
		t.Fatalf("record metadata = %+v", record)
	}
	if record.SnapshotID != "00000001" || record.UncompressedBytes == nil || *record.UncompressedBytes != int64(len(sqliteTestCanary)) {
		t.Fatalf("record snapshot/size = %+v", record)
	}
	if record.Manifest == nil || record.Manifest.Version != 2 || record.Manifest.Tables[`"main"."users"`] != 5 {
		t.Fatalf("record manifest = %+v", record.Manifest)
	}
	if len(record.Manifest.Objects) != 1 || record.Manifest.Objects[0] != `view:"v1"` {
		t.Fatalf("record manifest objects = %+v", record.Manifest.Objects)
	}
	if err := s3store.ValidateComponentManifest(record); err != nil {
		t.Fatalf("validate component manifest: %v", err)
	}
	tempPath := pathpkg.Join(pathpkg.Dir(target), databaseObjectName("fudge_tmp_", "db", "run-1"))
	if _, err := os.Lstat(tempPath); !os.IsNotExist(err) {
		t.Fatalf("dump left temp file %s: %v", tempPath, err)
	}
	joined := strings.Join(state.runArgs, "\n")
	for _, want := range []string{"--user 0:0", "fudge.managed=sqlite-helper", "fudge.run=run-1", "--entrypoint sh", "sleep "} {
		if !strings.Contains(joined, want) {
			t.Fatalf("helper run args missing %q: %s", want, joined)
		}
	}
	inspect, err := docker.InspectContainer(ctx, "cid")
	if err != nil {
		t.Fatal(err)
	}
	outcome := &PreflightOutcome{Component: "db", Host: "h", Type: "sqlite", ContainerID: "cid"}
	if err := preflightSQLite(ctx, runtime, driver, record, inspect, outcome, false, config.ProfileRestore); err != nil {
		t.Fatalf("preflightSQLite: %v", err)
	}
	if outcome.Path != target || outcome.Database != target || outcome.DBVersion != "3.45.1" || outcome.StagingRoot != root || outcome.TargetAbsent {
		t.Fatalf("preflight outcome = %+v", outcome)
	}
	outcome.Manifest = record.Manifest
	opts := RestoreOptions{RunID: "run-2", OperationID: "op-1", Profile: config.ProfileRestore}
	restored, err := RestoreComponent(ctx, runtime, "db", driver, record, outcome, opts)
	if err != nil {
		t.Fatalf("RestoreComponent: %v", err)
	}
	if !restored.Mutated || restored.SafetyRetained || len(restored.Checks) != 1 || !restored.Checks[0].OK {
		t.Fatalf("restore result = %+v", restored)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != sqliteTestCanary {
		t.Fatalf("restored target = %q err=%v", data, err)
	}
	if err := VerifySQLiteDatabase(ctx, docker, "cid", target, record.Manifest); err != nil {
		t.Fatalf("VerifySQLiteDatabase: %v", err)
	}
}

// Spec: DRV-023, RST-001
func TestSQLiteRestoreSafetyRetentionAndCleanup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "app.sqlite")
	_, docker, restic := setupSQLiteTest(t, target, "")
	runtime := Runtime{Docker: docker, Restic: restic}
	driver := sqliteTestDriver(target)
	manifest := sqliteTestManifest(t, []byte(sqliteTestCanary))
	source := s3store.ComponentRecord{
		Name: "db", Host: "h", Type: "sqlite", SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
		Database: target, DBEngine: "sqlite", DBVersion: "3.45.1", Image: "postgres:16", Manifest: manifest,
	}
	if err := os.WriteFile(target, []byte("old-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.WriteFile(target+suffix, []byte("old"+suffix), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	outcome := &PreflightOutcome{
		Component: "db", Host: "h", Type: "sqlite", ContainerID: "cid",
		Image: "postgres:16", DBVersion: "3.45.1", Database: target, Path: target, Manifest: manifest,
	}
	recorded := []string{}
	opts := RestoreOptions{
		RunID: "run-2", OperationID: "op-1", Profile: config.ProfileRestore, RetainSafety: true,
		RecordSafety: func(location string) error {
			recorded = append(recorded, location)
			return nil
		},
	}
	restored, err := RestoreComponent(ctx, runtime, "db", driver, source, outcome, opts)
	if err != nil {
		t.Fatalf("restore with safety: %v", err)
	}
	if !restored.Mutated || !restored.SafetyRetained || len(recorded) != 1 {
		t.Fatalf("restore result = %+v recorded=%v", restored, recorded)
	}
	wantResource := SafetyResource("db", "sqlite", outcome, "op-1")
	if recorded[0] != wantResource || restored.SafetyCopy != wantResource {
		t.Fatalf("safety resource = %q/%q want %q", recorded[0], restored.SafetyCopy, wantResource)
	}
	safetyPath := pathpkg.Join(pathpkg.Dir(target), databaseObjectName("fudge_safety_", "db", "op-1"))
	for path, want := range map[string]string{target: sqliteTestCanary, safetyPath: "old-db", target + "-wal": "old-wal", target + "-shm": "old-shm"} {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != want {
			t.Fatalf("%s = %q err=%v want %q", path, data, err, want)
		}
	}
	if err := os.WriteFile(safetyPath+"-journal", []byte("old-journal"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanupRuntime := Runtime{Cfg: &config.Config{Drivers: map[string]config.DriverConfig{"db": driver}}, Docker: docker}
	if err := CleanupSafetyResources(ctx, cleanupRuntime, []string{wantResource}); err != nil {
		t.Fatalf("CleanupSafetyResources: %v", err)
	}
	for _, path := range []string{safetyPath, safetyPath + "-wal", safetyPath + "-shm", safetyPath + "-journal"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("safety path %s still exists: %v", path, err)
		}
	}
	if _, err := os.Lstat(target + "-wal"); err != nil {
		t.Fatalf("live target sidecar was removed: %v", err)
	}
	if err := os.WriteFile(target, []byte("old-db-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	restored, err = RestoreComponent(ctx, runtime, "db", driver, source, outcome, RestoreOptions{RunID: "run-3", OperationID: "op-2", Profile: config.ProfileRestore})
	if err != nil {
		t.Fatalf("restore removing safety: %v", err)
	}
	if restored.SafetyRetained {
		t.Fatalf("safety unexpectedly retained: %+v", restored)
	}
	secondSafety := pathpkg.Join(pathpkg.Dir(target), databaseObjectName("fudge_safety_", "db", "op-2"))
	if _, err := os.Lstat(secondSafety); !os.IsNotExist(err) {
		t.Fatalf("safety path %s not removed: %v", secondSafety, err)
	}
}

// Spec: DRV-023, RST-001
func TestSQLiteRestorePostMutationFailureRetainsSafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "app.sqlite")
	_, docker, restic := setupSQLiteTest(t, target, target)
	runtime := Runtime{Docker: docker, Restic: restic}
	driver := sqliteTestDriver(target)
	manifest := sqliteTestManifest(t, []byte(sqliteTestCanary))
	source := s3store.ComponentRecord{
		Name: "db", Host: "h", Type: "sqlite", SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
		Database: target, DBEngine: "sqlite", DBVersion: "3.45.1", Image: "postgres:16", Manifest: manifest,
	}
	if err := os.WriteFile(target, []byte("old-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	outcome := &PreflightOutcome{
		Component: "db", Host: "h", Type: "sqlite", ContainerID: "cid",
		Image: "postgres:16", DBVersion: "3.45.1", Database: target, Path: target, Manifest: manifest,
	}
	restored, err := RestoreComponent(ctx, runtime, "db", driver, source, outcome, RestoreOptions{RunID: "run-2", OperationID: "op-1", Profile: config.ProfileRestore})
	if err == nil {
		t.Fatal("post-mutation verification failure accepted")
	}
	if !restored.Mutated || !restored.SafetyRetained || !strings.Contains(err.Error(), "safety copy") {
		t.Fatalf("post-mutation failure result = %+v err=%v", restored, err)
	}
	safetyPath := pathpkg.Join(pathpkg.Dir(target), databaseObjectName("fudge_safety_", "db", "op-1"))
	data, readErr := os.ReadFile(safetyPath)
	if readErr != nil || string(data) != "old-db" {
		t.Fatalf("safety copy = %q err=%v", data, readErr)
	}
}

// Spec: DRV-023, RST-001
func TestSQLiteFreshRecoverSkipsSafetyAndCreatesTarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "fresh.sqlite")
	state, docker, restic := setupSQLiteTest(t, target, "")
	runtime := Runtime{Docker: docker, Restic: restic}
	driver := sqliteTestDriver(target)
	driver.Owner = "10001:10001"
	driver.Mode = "0640"
	manifest := sqliteTestManifest(t, []byte(sqliteTestCanary))
	source := s3store.ComponentRecord{
		Name: "db", Host: "h", Type: "sqlite", SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
		Database: target, DBEngine: "sqlite", DBVersion: "3.45.1", Image: "postgres:16", Manifest: manifest,
	}
	outcome := &PreflightOutcome{
		Component: "db", Host: "h", Type: "sqlite", ContainerID: "cid",
		Image: "postgres:16", DBVersion: "3.45.1", Database: target, Path: target, Manifest: manifest, TargetAbsent: true,
	}
	if got := SafetyResource("db", "sqlite", outcome, "op-1"); got != "" {
		t.Fatalf("fresh target safety resource = %q, want empty", got)
	}
	recorded := []string{}
	restored, err := RestoreComponent(ctx, runtime, "db", driver, source, outcome, RestoreOptions{
		RunID: "run-2", OperationID: "op-1", Profile: config.ProfileRecover,
		RecordSafety: func(location string) error { recorded = append(recorded, location); return nil },
	})
	if err != nil {
		t.Fatalf("fresh recover restore: %v", err)
	}
	if !restored.Mutated || restored.SafetyRetained || restored.SafetyCopy != "" || len(recorded) != 0 {
		t.Fatalf("fresh recover result = %+v recorded=%v", restored, recorded)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != sqliteTestCanary {
		t.Fatalf("fresh restored target = %q err=%v", data, err)
	}
	joinedChown := strings.Join(state.chownCalls, "\n")
	joinedChmod := strings.Join(state.chmodCalls, "\n")
	if !strings.Contains(joinedChown, "10001:10001") || !strings.Contains(joinedChmod, "0640") {
		t.Fatalf("fresh ownership not applied: chown=%q chmod=%q", joinedChown, joinedChmod)
	}
}

// Spec: DRV-023, RST-001
func TestSQLiteFreshRecoverPostMutationFailureReportsNoSafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "fresh.sqlite")
	_, docker, restic := setupSQLiteTest(t, target, target)
	runtime := Runtime{Docker: docker, Restic: restic}
	driver := sqliteTestDriver(target)
	manifest := sqliteTestManifest(t, []byte(sqliteTestCanary))
	source := s3store.ComponentRecord{
		Name: "db", Host: "h", Type: "sqlite", SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
		Database: target, DBEngine: "sqlite", DBVersion: "3.45.1", Image: "postgres:16", Manifest: manifest,
	}
	outcome := &PreflightOutcome{
		Component: "db", Host: "h", Type: "sqlite", ContainerID: "cid",
		Image: "postgres:16", DBVersion: "3.45.1", Database: target, Path: target, Manifest: manifest, TargetAbsent: true,
	}
	restored, err := RestoreComponent(ctx, runtime, "db", driver, source, outcome, RestoreOptions{RunID: "run-2", OperationID: "op-1", Profile: config.ProfileRecover})
	if err == nil {
		t.Fatal("fresh post-mutation verification failure accepted")
	}
	if !restored.Mutated || restored.SafetyRetained || restored.SafetyCopy != "" {
		t.Fatalf("fresh post-mutation result = %+v err=%v", restored, err)
	}
	if strings.Contains(err.Error(), "retained") {
		t.Fatalf("fresh failure falsely claims retained safety copy: %v", err)
	}
}

// Spec: DRV-023, DRV-019
func TestSQLiteOfflineRestoreAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "restored.sqlite")
	_, docker, restic := setupSQLiteTest(t, target, "")
	runtime := Runtime{Docker: docker, Restic: restic}
	manifest := sqliteTestManifest(t, []byte(sqliteTestCanary))
	source := s3store.ComponentRecord{
		Name: "db", Host: "h", Type: "sqlite", SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
		Database: target, DBEngine: "sqlite", DBVersion: "3.45.1", Image: "postgres:16", Manifest: manifest,
	}
	if err := RestoreSQLiteOffline(ctx, runtime, "cid", target, source); err != nil {
		t.Fatalf("RestoreSQLiteOffline: %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != sqliteTestCanary {
		t.Fatalf("offline target = %q err=%v", data, err)
	}
	legacy := source
	legacy.Manifest = &s3store.VerificationManifest{Version: 1, Empty: true, StreamSHA256: strings.Repeat("a", 64)}
	if err := RestoreSQLiteOffline(ctx, runtime, "cid", target, legacy); err == nil {
		t.Fatal("sqlite offline restore accepted version-1 manifest")
	}
	badRecordedPath := source
	badRecordedPath.Database = "relative/app.sqlite"
	if err := RestoreSQLiteOffline(ctx, runtime, "cid", filepath.Join(root, "other.sqlite"), badRecordedPath); err == nil {
		t.Fatal("sqlite offline restore accepted invalid recorded database path")
	}
	missingDatabase := source
	missingDatabase.Database = ""
	if err := validateSourceMatch("db", sqliteTestDriver(target), missingDatabase); err == nil {
		t.Fatal("sqlite source with empty database path accepted")
	}
	wrongImage := sqliteTestDriver(target)
	wrongImage.Image = "postgres:15"
	inspect, err := docker.InspectContainer(ctx, "cid")
	if err != nil {
		t.Fatal(err)
	}
	if err := preflightSQLite(ctx, runtime, wrongImage, source, inspect, &PreflightOutcome{ContainerID: "cid"}, false, config.ProfileRestore); err == nil {
		t.Fatal("sqlite preflight accepted image mismatch")
	}
	outcome := &PreflightOutcome{Host: "h", ContainerID: ""}
	resource := SafetyResource("db", "sqlite", outcome, "op-1")
	if resource != "db:sqlite:h::"+databaseObjectName("fudge_safety_", "db", "op-1") {
		t.Fatalf("sqlite safety resource = %q", resource)
	}
	if scratch := ScratchResource("db", "sqlite", outcome, "op-1"); scratch != "db:sqlite:h::"+databaseObjectName("fudge_tmp_", "db", "op-1") {
		t.Fatalf("sqlite scratch resource = %q", scratch)
	}
	if err := ValidateSafetyCleanupResources([]string{resource}, "db", "sqlite", outcome, "op-1"); err != nil {
		t.Fatalf("sqlite safety resource rejected: %v", err)
	}
	if err := ValidateSafetyCleanupResources([]string{"db:sqlite:h:cid:other_db"}, "db", "sqlite", outcome, "op-1"); err == nil {
		t.Fatal("foreign sqlite safety resource accepted")
	}
	estimate := int64(2) << 30
	wantBytes := int64(4)<<30 + 107374183
	if got, err := requiredRestoreDiskBytes("sqlite", 0, 0, &estimate); err != nil || got != wantBytes {
		t.Fatalf("requiredRestoreDiskBytes sqlite = %d, %v want %d", got, err, wantBytes)
	}
}

// Spec: DRV-022
func TestSQLiteDumpChecksMountAndSizesWAL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "app.sqlite")
	for path, content := range map[string]string{target: sqliteTestCanary, target + "-wal": "wal-bytes", target + "-journal": "jrn"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, docker, restic := setupSQLiteTest(t, target, "")
	runtime := Runtime{Docker: docker, Restic: restic}
	size, err := sqlitePathsSize(ctx, docker, "cid", target)
	if err != nil {
		t.Fatal(err)
	}
	want := int64(len(sqliteTestCanary) + len("wal-bytes") + len("jrn"))
	if size != want {
		t.Fatalf("sqlitePathsSize = %d, want %d", size, want)
	}
	driver := sqliteTestDriver(target)
	driver.HostPath = filepath.Join(t.TempDir(), "missing-mount")
	record := s3store.ComponentRecord{Name: "db", Host: "h", Type: "sqlite", MediaKind: s3store.MediaKindStream}
	err = dumpSQLite(ctx, runtime, "db", driver, uncloudx.ContainerInfo{ID: "cid"}, "run-1", Tags("p", "e", "h", "run-1", "db", "sqlite"), &record)
	if err == nil {
		t.Fatal("missing sqlite host_path accepted")
	}
	tempPath := pathpkg.Join(pathpkg.Dir(target), databaseObjectName("fudge_tmp_", "db", "run-1"))
	if _, statErr := os.Lstat(tempPath); !os.IsNotExist(statErr) {
		t.Fatalf("precheck failure left temp file: %v", statErr)
	}
}

// Spec: DRV-022, DRV-023
func TestSQLiteVolumeMountResolution(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "app.sqlite")
	binDir := t.TempDir()
	writeFakeSQLite3(t, binDir, "")
	inspect := `[{"Id":"cid","Name":"db","Config":{"Image":"postgres:16","Env":[]},"State":{"Running":false,"Status":"exited"},"Mounts":[{"Type":"volume","Name":"effective_data","Source":"` + root + `","Destination":"` + root + `"}]}]`
	docker, _ := newSQLiteFakeDocker(t, inspect, binDir, map[string]string{"effective_data": root})
	driver := config.DriverConfig{Type: "sqlite", Host: "h", Service: "db", Image: "postgres:16", Path: target, Volume: "data"}
	mount, err := resolveSQLiteMount(ctx, Runtime{Docker: docker}, driver, "cid")
	if err != nil {
		t.Fatalf("resolve volume mount: %v", err)
	}
	if mount.kind != "volume" || mount.volumeName != "effective_data" || mount.hostPath != root || mount.destination != root {
		t.Fatalf("mount = %+v", mount)
	}
	absentDriver := driver
	absentDriver.Volume = "effective_data"
	mount, err = resolveSQLiteMount(ctx, Runtime{Docker: docker}, absentDriver, "")
	if err != nil {
		t.Fatalf("resolve absent volume mount: %v", err)
	}
	if mount.volumeName != "effective_data" {
		t.Fatalf("absent mount = %+v", mount)
	}
}

// Spec: DRV-023
func TestSQLiteRestoreToleratesConcurrentWritesAfterSwap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "app.sqlite")
	marker := filepath.Join(t.TempDir(), "post-restore-write")
	binDir := t.TempDir()
	writeFakeSQLite3WithMarker(t, binDir, "", marker)
	docker, _ := newSQLiteFakeDocker(t, sqliteTestInspectJSONFor(root), binDir, nil)
	restic, _ := newFakeSQLiteRestic(t)
	runtime := Runtime{Docker: docker, Restic: restic}
	driver := sqliteTestDriver(target)
	manifest := sqliteTestManifest(t, []byte(sqliteTestCanary))
	source := s3store.ComponentRecord{
		Name: "db", Host: "h", Type: "sqlite", SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
		Database: target, DBEngine: "sqlite", DBVersion: "3.45.1", Image: "postgres:16", Manifest: manifest,
	}
	if err := os.WriteFile(target, []byte("old-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	outcome := &PreflightOutcome{
		Component: "db", Host: "h", Type: "sqlite", ContainerID: "cid",
		Image: "postgres:16", DBVersion: "3.45.1", Database: target, Path: target, Manifest: manifest,
	}
	restored, err := RestoreComponent(ctx, runtime, "db", driver, source, outcome, RestoreOptions{RunID: "run-2", OperationID: "op-1", Profile: config.ProfileRestore})
	if err != nil {
		t.Fatalf("online restore failed under concurrent post-swap writes: %v", err)
	}
	if !restored.Mutated || len(restored.Checks) != 1 || !restored.Checks[0].OK {
		t.Fatalf("restore result = %+v", restored)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("post-restore writer marker missing: %v", err)
	}
}

// Spec: DRV-022, DRV-023
func TestSQLiteScratchCleanupRemovesFileAndSidecars(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "app.sqlite")
	driver := sqliteTestDriver(target)
	_, docker, _ := setupSQLiteTest(t, target, "")
	runtime := Runtime{Cfg: &config.Config{Drivers: map[string]config.DriverConfig{"db": driver}}, Docker: docker}
	name := databaseObjectName("fudge_tmp_", "db", "op-1")
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if err := os.WriteFile(pathpkg.Join(root, name+suffix), []byte("scratch"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	operationID, err := inferDatabaseOperationID(runtime, "h", "sqlite", name)
	if err != nil || operationID != "op_1" {
		t.Fatalf("inferDatabaseOperationID = %q err=%v", operationID, err)
	}
	if err := dropDatabaseWithPrefix(ctx, runtime, "sqlite", "", name, "fudge_tmp_"); err != nil {
		t.Fatalf("dropDatabaseWithPrefix sqlite: %v", err)
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(pathpkg.Join(root, name+suffix)); !os.IsNotExist(err) {
			t.Fatalf("sqlite scratch %s not removed: %v", suffix, err)
		}
	}
	if err := dropDatabaseWithPrefix(ctx, runtime, "sqlite", "", "live_db", "fudge_tmp_"); err == nil {
		t.Fatal("non-scratch sqlite file accepted")
	}
	if err := dropDatabaseWithPrefix(ctx, runtime, "sqlite", "", "fudge_tmp_other_unknown", "fudge_tmp_"); err == nil {
		t.Fatal("unmatched sqlite scratch file accepted")
	}
}

// Spec: DRV-022, DRV-023
func TestSQLiteDumpRejectsMissingSource(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "missing.sqlite")
	_, docker, restic := setupSQLiteTest(t, target, "")
	runtime := Runtime{Docker: docker, Restic: restic}
	driver := sqliteTestDriver(target)
	record := s3store.ComponentRecord{Name: "db", Host: "h", Type: "sqlite", MediaKind: s3store.MediaKindStream}
	tags := Tags("p", "e", "h", "run-1", "db", "sqlite")
	err := dumpSQLite(ctx, runtime, "db", driver, uncloudx.ContainerInfo{ID: "cid"}, "run-1", tags, &record)
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing sqlite source accepted: %v", err)
	}
	if _, statErr := os.Lstat(target); !os.IsNotExist(statErr) {
		t.Fatalf("missing source was created: %v", statErr)
	}
	tempPath := pathpkg.Join(pathpkg.Dir(target), databaseObjectName("fudge_tmp_", "db", "run-1"))
	if _, statErr := os.Lstat(tempPath); !os.IsNotExist(statErr) {
		t.Fatalf("missing source precheck created temp: %v", statErr)
	}
}

// Spec: DRV-023, RST-001
func TestSQLiteRestoreRejectsMissingTarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "absent.sqlite")
	_, docker, restic := setupSQLiteTest(t, target, "")
	runtime := Runtime{Docker: docker, Restic: restic}
	driver := sqliteTestDriver(target)
	manifest := sqliteTestManifest(t, []byte(sqliteTestCanary))
	source := s3store.ComponentRecord{
		Name: "db", Host: "h", Type: "sqlite", SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
		Database: target, DBEngine: "sqlite", DBVersion: "3.45.1", Image: "postgres:16", Manifest: manifest,
	}
	outcome := &PreflightOutcome{
		Component: "db", Host: "h", Type: "sqlite", ContainerID: "cid",
		Image: "postgres:16", DBVersion: "3.45.1", Database: target, Path: target, Manifest: manifest,
	}
	restored, err := RestoreComponent(ctx, runtime, "db", driver, source, outcome, RestoreOptions{RunID: "run-2", OperationID: "op-1", Profile: config.ProfileRestore})
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("absent sqlite target accepted: %v", err)
	}
	if restored.Mutated {
		t.Fatalf("absent target restore reported mutation: %+v", restored)
	}
	tempPath := pathpkg.Join(pathpkg.Dir(target), databaseObjectName("fudge_tmp_", "db", "op-1"))
	if _, statErr := os.Lstat(tempPath); !os.IsNotExist(statErr) {
		t.Fatalf("absent target restore left temp: %v", statErr)
	}
}

// Spec: DRV-023
func TestSQLiteVersionCompatibilityMajorMinor(t *testing.T) {
	t.Parallel()
	if err := checkVersionCompatibility("3.45.1", "3.45.9", "sqlite", false); err != nil {
		t.Fatalf("sqlite patch difference rejected: %v", err)
	}
	if err := checkVersionCompatibility("3.45", "3.45.9", "sqlite", false); err != nil {
		t.Fatalf("sqlite missing patch rejected: %v", err)
	}
	if err := checkVersionCompatibility("3.45", "3.46", "sqlite", false); err == nil {
		t.Fatal("sqlite minor mismatch accepted without upgrade override")
	}
	if err := checkVersionCompatibility("3.45", "3.46", "sqlite", true); err != nil {
		t.Fatalf("sqlite minor mismatch rejected with upgrade override: %v", err)
	}
	if err := checkVersionCompatibility("3.45.1", "bogus", "sqlite", true); err == nil {
		t.Fatal("unparseable sqlite target version accepted")
	}
	if err := checkVersionCompatibility("", "3.45.1", "sqlite", true); err == nil {
		t.Fatal("empty sqlite source version accepted")
	}
	if err := checkVersionCompatibility("16.16", "15.2", "postgres", false); err == nil {
		t.Fatal("postgres major mismatch accepted")
	}
}

// Spec: DRV-022, DRV-023
func TestSQLiteCleanupLongComponentNames(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "app.sqlite")
	component := strings.Repeat("component", 5)
	operationID := "20261219T051231Z-abcdef"
	_, docker, _ := setupSQLiteTest(t, target, "")
	driver := sqliteTestDriver(target)
	runtime := Runtime{Cfg: &config.Config{Drivers: map[string]config.DriverConfig{component: driver}}, Docker: docker}
	if got := databaseObjectName("fudge_safety_", component, operationID); got == "fudge_safety_"+safeIdentifier(component)+"_"+safeIdentifier(operationID) {
		t.Fatalf("component name was not truncated: %s", got)
	}
	outcome := &PreflightOutcome{Host: "h", ContainerID: ""}
	resource := SafetyResource(component, "sqlite", outcome, operationID)
	safetyName := databaseObjectName("fudge_safety_", component, operationID)
	for _, suffix := range sqlitePathSet(safetyName) {
		if err := os.WriteFile(pathpkg.Join(root, suffix), []byte("safety"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := CleanupSafetyResources(ctx, runtime, []string{resource}); err != nil {
		t.Fatalf("CleanupSafetyResources long component: %v", err)
	}
	for _, suffix := range sqlitePathSet(safetyName) {
		if _, err := os.Lstat(pathpkg.Join(root, suffix)); !os.IsNotExist(err) {
			t.Fatalf("long-component safety %s not removed: %v", suffix, err)
		}
	}
	scratchName := databaseObjectName("fudge_tmp_", component, operationID)
	operation, err := inferDatabaseOperationID(runtime, "h", "sqlite", scratchName)
	if err != nil || operation != safeIdentifier(operationID) {
		t.Fatalf("inferDatabaseOperationID long component = %q err=%v", operation, err)
	}
	for _, suffix := range sqlitePathSet(scratchName) {
		if err := os.WriteFile(pathpkg.Join(root, suffix), []byte("scratch"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := dropDatabaseWithPrefix(ctx, runtime, "sqlite", "", scratchName, "fudge_tmp_"); err != nil {
		t.Fatalf("dropDatabaseWithPrefix long component: %v", err)
	}
	for _, suffix := range sqlitePathSet(scratchName) {
		if _, err := os.Lstat(pathpkg.Join(root, suffix)); !os.IsNotExist(err) {
			t.Fatalf("long-component scratch %s not removed: %v", suffix, err)
		}
	}
}

// Spec: DRV-022, DRV-023
func TestSQLiteCountQueryChunksAndMerges(t *testing.T) {
	t.Parallel()
	tables := make([]string, 501)
	for index := range tables {
		tables[index] = fmt.Sprintf("table_%03d", index)
	}
	queries := sqliteCountQueries(tables)
	if len(queries) != 6 {
		t.Fatalf("sqliteCountQueries produced %d queries, want 6", len(queries))
	}
	for index, query := range queries {
		parts := strings.Count(query, "SELECT 'C|'")
		if parts > sqliteCountBatchSize {
			t.Fatalf("query %d has %d table selects, want <= %d", index, parts, sqliteCountBatchSize)
		}
		if index == len(queries)-1 && parts != 1 {
			t.Fatalf("last query has %d table selects, want 1", parts)
		}
	}
	tableSet := map[string]bool{}
	counts := map[string]int64{}
	objects := []dbObject{}
	for chunk := 0; chunk < len(queries); chunk++ {
		start := chunk * sqliteCountBatchSize
		end := start + sqliteCountBatchSize
		if end > len(tables) {
			end = len(tables)
		}
		lines := []string{}
		for index := start; index < end; index++ {
			encoded := hex.EncodeToString([]byte(tables[index]))
			lines = append(lines, fmt.Sprintf("C|%s|%d", encoded, index+1))
		}
		if err := parseSQLiteSnapshotData(strings.Join(lines, "\n"), tableSet, counts, &objects); err != nil {
			t.Fatalf("parse chunk %d: %v", chunk, err)
		}
	}
	if len(tableSet) != 501 || len(counts) != 501 {
		t.Fatalf("merged tables/counts = %d/%d, want 501", len(tableSet), len(counts))
	}
	if counts["table_500"] != 501 {
		t.Fatalf("merged count for table_500 = %d, want 501", counts["table_500"])
	}
}

// Spec: DRV-022, DRV-019
func TestSQLiteSchemaQueryUsesGlob(t *testing.T) {
	t.Parallel()
	query := sqliteSchemaQuery()
	if strings.Contains(query, "NOT LIKE 'sqlite_%'") {
		t.Fatalf("sqlite schema query still uses LIKE wildcard: %s", query)
	}
	if strings.Count(query, "name NOT GLOB 'sqlite_*'") != 2 {
		t.Fatalf("sqlite schema query missing GLOB filters: %s", query)
	}
	if strings.HasPrefix("sqliteX", "sqlite_") {
		t.Fatal("sqliteX must not match the sqlite_ system prefix")
	}
}

// Spec: DRV-022, DRV-023
func TestSQLiteAbsenceRejectsDanglingSymlink(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "app.sqlite")
	if err := os.WriteFile(target, []byte(sqliteTestCanary), 0o600); err != nil {
		t.Fatal(err)
	}
	_, docker, restic := setupSQLiteTest(t, target, "")
	runtime := Runtime{Docker: docker, Restic: restic}
	driver := sqliteTestDriver(target)
	tempPath := pathpkg.Join(pathpkg.Dir(target), databaseObjectName("fudge_tmp_", "db", "run-1"))
	if err := os.Symlink(filepath.Join(root, "dangling-target"), tempPath); err != nil {
		t.Fatal(err)
	}
	absent, err := sqlitePathAbsent(ctx, docker, "cid", tempPath)
	if err != nil || absent {
		t.Fatalf("dangling symlink reported absent: absent=%v err=%v", absent, err)
	}
	if err := requireSQLitePathsAbsent(ctx, docker, "cid", tempPath); !errors.Is(err, ErrScratchCollision) {
		t.Fatalf("dangling temp symlink collision = %v", err)
	}
	record := s3store.ComponentRecord{Name: "db", Host: "h", Type: "sqlite", MediaKind: s3store.MediaKindStream}
	err = dumpSQLite(ctx, runtime, "db", driver, uncloudx.ContainerInfo{ID: "cid"}, "run-1", Tags("p", "e", "h", "run-1", "db", "sqlite"), &record)
	if !errors.Is(err, ErrScratchCollision) {
		t.Fatalf("dump with dangling temp symlink = %v", err)
	}
	if err := os.Remove(tempPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "dangling-wal"), tempPath+"-wal"); err != nil {
		t.Fatal(err)
	}
	if err := requireSQLitePathsAbsent(ctx, docker, "cid", tempPath); !errors.Is(err, ErrScratchCollision) {
		t.Fatalf("dangling temp sidecar symlink collision = %v", err)
	}
}

// Spec: DRV-023, RST-001
func TestSQLiteRestoreBeginMutationFailureRemovesSafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "app.sqlite")
	if err := os.WriteFile(target, []byte("old-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, docker, restic := setupSQLiteTest(t, target, "")
	runtime := Runtime{Docker: docker, Restic: restic}
	driver := sqliteTestDriver(target)
	manifest := sqliteTestManifest(t, []byte(sqliteTestCanary))
	source := s3store.ComponentRecord{
		Name: "db", Host: "h", Type: "sqlite", SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
		Database: target, DBEngine: "sqlite", DBVersion: "3.45.1", Image: "postgres:16", Manifest: manifest,
	}
	outcome := &PreflightOutcome{
		Component: "db", Host: "h", Type: "sqlite", ContainerID: "cid",
		Image: "postgres:16", DBVersion: "3.45.1", Database: target, Path: target, Manifest: manifest,
	}
	opts := RestoreOptions{
		RunID: "run-2", OperationID: "op-1", Profile: config.ProfileRestore,
		BeforeMutation: func() error { return errors.New("before mutation failed") },
	}
	restored, err := RestoreComponent(ctx, runtime, "db", driver, source, outcome, opts)
	if err == nil || !strings.Contains(err.Error(), "before mutation failed") {
		t.Fatalf("beginMutation failure = %v", err)
	}
	if restored.Mutated || restored.SafetyCopy != "" || restored.SafetyRetained {
		t.Fatalf("pre-mutation failure result = %+v", restored)
	}
	safetyPath := pathpkg.Join(pathpkg.Dir(target), databaseObjectName("fudge_safety_", "db", "op-1"))
	for _, path := range sqlitePathSet(safetyPath) {
		if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
			t.Fatalf("pre-mutation failure left safety %s: %v", path, statErr)
		}
	}
	data, readErr := os.ReadFile(target)
	if readErr != nil || string(data) != "old-db" {
		t.Fatalf("pre-mutation failure changed target: %q err=%v", data, readErr)
	}
}

// Spec: DRV-023
func TestSQLiteRestoreOnlineSetsBusyTimeout(t *testing.T) {
	t.Parallel()
	var captured []string
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		captured = append([]string{}, args...)
		return dockerx.Result{}, nil
	})
	if err := sqliteRestoreOnline(context.Background(), docker, "cid", "/data/app.sqlite", "/data/temp.sqlite"); err != nil {
		t.Fatalf("sqliteRestoreOnline: %v", err)
	}
	joined := strings.Join(captured, " ")
	for _, want := range []string{"-cmd .timeout 30000", "/data/app.sqlite", ".restore '/data/temp.sqlite'"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("sqlite restore args missing %q: %s", want, joined)
		}
	}
}

// Spec: DRV-023, RST-001
func TestSQLitePreflightStoppedAndAbsentRecover(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "fresh.sqlite")
	_, docker, restic := setupSQLiteTest(t, target, "")
	runtime := Runtime{Docker: docker, Restic: restic}
	driver := sqliteTestDriver(target)
	manifest := sqliteTestManifest(t, []byte(sqliteTestCanary))
	source := s3store.ComponentRecord{
		Name: "db", Host: "h", Type: "sqlite", SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
		Database: target, DBEngine: "sqlite", DBVersion: "3.45.1", Image: "postgres:16", Manifest: manifest,
	}
	outcome := &PreflightOutcome{Component: "db", Host: "h", Type: "sqlite", ContainerID: "cid"}
	inspect, err := docker.InspectContainer(ctx, "cid")
	if err != nil {
		t.Fatal(err)
	}
	if err := preflightSQLite(ctx, runtime, driver, source, inspect, outcome, false, config.ProfileRestore); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("absent target accepted for restore profile: %v", err)
	}
	if err := preflightSQLite(ctx, runtime, driver, source, inspect, outcome, false, config.ProfileRecover); err != nil {
		t.Fatalf("absent target rejected for recover profile: %v", err)
	}
	if !outcome.TargetAbsent || outcome.StagingRoot != root || outcome.DBVersion != "3.45.1" || outcome.Image != "postgres:16" {
		t.Fatalf("recover preflight outcome = %+v", outcome)
	}
}

// Spec: DRV-023
func TestSQLiteVerifyRestoredRequiresManifestTables(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "app.sqlite")
	_, docker, _ := setupSQLiteTest(t, target, "")
	if err := os.WriteFile(target, []byte(sqliteTestCanary), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := sqliteTestManifest(t, []byte(sqliteTestCanary))
	manifest.Tables[`"main"."missing"`] = 1
	if err := VerifySQLiteDatabaseRestored(ctx, docker, "cid", target, manifest); err == nil || !strings.Contains(err.Error(), "missing manifest table") {
		t.Fatalf("missing manifest table accepted: %v", err)
	}
}

// Spec: DRV-022, DRV-023
func TestSQLiteHelperUsesStructuredMountArgs(t *testing.T) {
	t.Parallel()
	if got, err := sqliteHelperMountArg(sqliteMount{kind: "volume", volumeName: "data", destination: "/data"}); err != nil || got != "type=volume,source=data,target=/data" {
		t.Fatalf("volume mount arg = %q err=%v", got, err)
	}
	if got, err := sqliteHelperMountArg(sqliteMount{kind: "bind", hostPath: "/data/a:b", destination: "/data/a:b"}); err != nil || got != "type=bind,source=/data/a:b,target=/data/a:b" {
		t.Fatalf("bind mount arg = %q err=%v", got, err)
	}
	for _, mount := range []sqliteMount{
		{kind: "bind", hostPath: "/data/a,b", destination: "/data"},
		{kind: "volume", volumeName: "data", destination: "/data,a"},
		{kind: "volume", volumeName: "bad,name", destination: "/data"},
		{kind: "tmpfs", destination: "/data"},
	} {
		if _, err := sqliteHelperMountArg(mount); err == nil {
			t.Fatalf("invalid sqlite mount accepted: %+v", mount)
		}
	}
	if err := validateSQLitePath("/data/a,b/app.sqlite"); err == nil {
		t.Fatal("comma sqlite path accepted")
	}
	if err := validateSQLitePath("/data/a:b/app.sqlite"); err != nil {
		t.Fatalf("colon sqlite path rejected: %v", err)
	}
	if err := validateSQLiteHostPath("/data/a,b"); err == nil {
		t.Fatal("comma sqlite host_path accepted")
	}

	root := t.TempDir()
	colonDir := filepath.Join(root, "a:b")
	if err := os.MkdirAll(colonDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(colonDir, "app.sqlite")
	if err := os.WriteFile(target, []byte(sqliteTestCanary), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	writeFakeSQLite3(t, binDir, "")
	docker, state := newSQLiteFakeDocker(t, sqliteTestInspectJSONForState(colonDir, false), binDir, nil)
	runtime := Runtime{Docker: docker}
	driver := sqliteTestDriver(target)
	helper, err := startSQLiteHelper(context.Background(), runtime, driver, sqliteMount{kind: "bind", hostPath: colonDir, destination: colonDir}, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	defer helper.remove(context.Background())
	joined := strings.Join(state.runArgs, "\n")
	wantMount := "--mount type=bind,source=" + colonDir + ",target=" + colonDir
	if !strings.Contains(joined, wantMount) {
		t.Fatalf("helper run args missing structured mount %q: %s", wantMount, joined)
	}
	if strings.Contains(joined, " -v ") {
		t.Fatalf("helper run args still use legacy -v: %s", joined)
	}
}

// Spec: DRV-022, DRV-023
func TestSQLiteRestoreRefusesLiveWritersAndUnquiescedService(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		running  bool
		sidecars bool
		wantErr  string
		wantWarn bool
	}{
		{name: "running container with WAL/SHM", running: true, sidecars: true, wantErr: "active WAL/SHM"},
		{name: "running unquiesced container", running: true, sidecars: false, wantErr: "not quiesced"},
		{name: "stopped container with sidecars warns", running: false, sidecars: true, wantWarn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			target := filepath.Join(root, "app.sqlite")
			binDir := t.TempDir()
			writeFakeSQLite3(t, binDir, "")
			docker, _ := newSQLiteFakeDocker(t, sqliteTestInspectJSONForState(root, tc.running), binDir, nil)
			restic, _ := newFakeSQLiteRestic(t)
			warnings := []string{}
			runtime := Runtime{Docker: docker, Restic: restic, Warn: func(format string, args ...any) {
				warnings = append(warnings, fmt.Sprintf(format, args...))
			}}
			driver := sqliteTestDriver(target)
			manifest := sqliteTestManifest(t, []byte(sqliteTestCanary))
			source := s3store.ComponentRecord{
				Name: "db", Host: "h", Type: "sqlite", SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
				Database: target, DBEngine: "sqlite", DBVersion: "3.45.1", Image: "postgres:16", Manifest: manifest,
			}
			outcome := &PreflightOutcome{
				Component: "db", Host: "h", Type: "sqlite", ContainerID: "cid", ServiceExists: true,
				Image: "postgres:16", DBVersion: "3.45.1", Database: target, Path: target, Manifest: manifest,
			}
			if err := os.WriteFile(target, []byte("old-db"), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.sidecars {
				for _, suffix := range []string{"-wal", "-shm"} {
					if err := os.WriteFile(target+suffix, []byte("old"+suffix), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			restored, err := RestoreComponent(ctx, runtime, "db", driver, source, outcome, RestoreOptions{RunID: "run-2", OperationID: "op-1", Profile: config.ProfileRestore})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "quiesce") {
					t.Fatalf("restore error = %v, want %q with remediation", err, tc.wantErr)
				}
				if restored.Mutated {
					t.Fatalf("refused restore reported mutation: %+v", restored)
				}
				data, readErr := os.ReadFile(target)
				if readErr != nil || string(data) != "old-db" {
					t.Fatalf("refused restore changed target: %q err=%v", data, readErr)
				}
				safetyPath := pathpkg.Join(pathpkg.Dir(target), databaseObjectName("fudge_safety_", "db", "op-1"))
				if _, statErr := os.Lstat(safetyPath); !os.IsNotExist(statErr) {
					t.Fatalf("refused restore created safety copy: %v", statErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("restore failed: %v", err)
			}
			if !restored.Mutated {
				t.Fatalf("restore did not report mutation: %+v", restored)
			}
			data, readErr := os.ReadFile(target)
			if readErr != nil || string(data) != sqliteTestCanary {
				t.Fatalf("restored target = %q err=%v", data, readErr)
			}
			if tc.wantWarn && (len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "WAL/SHM")) {
				t.Fatalf("expected WAL/SHM warning, got %v", warnings)
			}
		})
	}
}

var _ = sqliteTestInspectJSON
