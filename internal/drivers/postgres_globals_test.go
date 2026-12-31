package drivers

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func TestSliceDQuotePostgresLiteralEscapesAndRejectsNUL(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		`a'b`:          `E'a\'b'`,
		`a\b`:          `E'a\\b'`,
		`\\'`:          `E'\\\\\''`,
		"line1\nline2": "E'line1\nline2'",
		"héllo":        "E'héllo'",
	}
	for input, want := range cases {
		got, err := quotePostgresLiteralChecked(input)
		if err != nil {
			t.Fatalf("quotePostgresLiteralChecked(%q) error = %v", input, err)
		}
		if got != want {
			t.Fatalf("quotePostgresLiteralChecked(%q) = %q, want %q", input, got, want)
		}
	}
	if _, err := quotePostgresLiteralChecked("bad\x00value"); err == nil {
		t.Fatal("NUL byte accepted in postgres literal")
	}
}

func TestSliceDRegisterContainerSecretsUsesTokenRules(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	defer sign.RestoreSecretRegistry(snapshot)
	secret := "slice-d-unique-secret-value"
	inspect := &dockerx.ContainerInspect{}
	inspect.Config.Env = []string{
		"POSTGRES_PASSWORD=" + secret,
		"TOKENIZERS_PARALLELISM=false",
		"PASSWORDLESS_AUTH=true",
		"API_KEY=slice-d-api-key-value",
	}
	registerContainerSecrets(inspect)
	if strings.Contains(sign.RedactDefault("false true"), "[REDACTED]") {
		t.Fatal("non-secret environment values were registered for redaction")
	}
	if got := sign.RedactDefault("value " + secret); strings.Contains(got, secret) || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("secret environment value was not redacted: %q", got)
	}
}

func TestSliceDTarBoundsAndTypeChecks(t *testing.T) {
	t.Parallel()
	assertSliceDComponentTarRejections(t)
	assertSliceDReadTarRejections(t)
}

func sliceDBuildTar(t *testing.T, entries []tar.Header, payloads [][]byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for index, header := range entries {
		if err := writer.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
		if len(payloads) > index && len(payloads[index]) > 0 {
			if _, err := writer.Write(payloads[index]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func assertSliceDComponentTarRejections(t *testing.T) {
	t.Helper()
	symlinkDump := sliceDBuildTar(t, []tar.Header{{Name: "db.dump", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o600}}, nil)
	if _, _, _, err := extractTarEntries(tar.NewReader(bytes.NewReader(symlinkDump))); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("symlink db.dump accepted: %v", err)
	}
	unexpected := sliceDBuildTar(t, []tar.Header{{Name: "extra.txt", Typeflag: tar.TypeReg, Mode: 0o600, Size: 1}}, [][]byte{[]byte("x")})
	if _, _, _, err := extractTarEntries(tar.NewReader(bytes.NewReader(unexpected))); err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Fatalf("unexpected tar entry accepted: %v", err)
	}
	oversizedGlobals := sliceDBuildTar(t, []tar.Header{{Name: "globals.sql", Typeflag: tar.TypeReg, Mode: 0o600, Size: maxPostgresGlobals + 1}}, [][]byte{make([]byte, maxPostgresGlobals+1)})
	if _, _, _, err := extractTarEntries(tar.NewReader(bytes.NewReader(oversizedGlobals))); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized globals.sql accepted: %v", err)
	}
}

func assertSliceDReadTarRejections(t *testing.T) {
	t.Helper()
	symlinkRead := sliceDBuildTar(t, []tar.Header{{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o600}}, nil)
	if _, err := readTar(symlinkRead); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("symlink ReadTar entry accepted: %v", err)
	}
	tooManyHeaders := make([]tar.Header, 0, maxTarEntries+1)
	tooManyPayloads := make([][]byte, 0, maxTarEntries+1)
	for index := 0; index <= maxTarEntries; index++ {
		tooManyHeaders = append(tooManyHeaders, tar.Header{Name: fmt.Sprintf("f%d", index), Typeflag: tar.TypeReg, Mode: 0o600, Size: 1})
		tooManyPayloads = append(tooManyPayloads, []byte("x"))
	}
	if _, err := readTar(sliceDBuildTar(t, tooManyHeaders, tooManyPayloads)); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("excessive ReadTar entries accepted: %v", err)
	}
	oversizedEntry := sliceDBuildTar(t, []tar.Header{{Name: "big", Typeflag: tar.TypeReg, Mode: 0o600, Size: maxTarEntryBytes + 1}}, [][]byte{make([]byte, maxTarEntryBytes+1)})
	if _, err := readTar(oversizedEntry); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized ReadTar entry accepted: %v", err)
	}
}

func TestSliceDScratchFudgeRolesValidation(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{Drivers: map[string]config.DriverConfig{
		"db": {Type: "postgres", Host: "h", Service: "db"},
	}}
	runtime := Runtime{Cfg: cfg}
	rolesDB := databaseObjectName("fudge_roles_", "db", "op-1")
	if !isDatabaseScratchName(rolesDB) {
		t.Fatalf("fudge_roles_ database not recognized as scratch: %s", rolesDB)
	}
	if operationID, err := inferDatabaseOperationID(runtime, "h", "postgres", rolesDB); err != nil || operationID != "op_1" {
		t.Fatalf("inferred roles operation = %q err=%v", operationID, err)
	}
	resource := "db:postgres:h:cid:" + rolesDB
	err := CleanupScratchResourcesForOperation(context.Background(), runtime, "h", "op-1", []string{resource})
	if err == nil || !strings.Contains(err.Error(), "uncloud client unavailable") {
		t.Fatalf("valid roles safety resource did not validate before container resolution: %v", err)
	}
	other := "db:postgres:h:cid:" + databaseObjectName("fudge_roles_", "db", "op-2")
	if err := CleanupScratchResourcesForOperation(context.Background(), runtime, "h", "op-1", []string{other}); err == nil {
		t.Fatal("mismatched roles safety resource accepted")
	}
	if err := dropScratchDatabase(context.Background(), runtime, "postgres", "cid", "live_db"); err == nil {
		t.Fatal("non-scratch database accepted by dropScratchDatabase")
	}
}

func TestSliceDPathRestoreSuccessRemovesStagingWithoutFollowingSymlinks(t *testing.T) {
	t.Parallel()
	fixture := newSliceDPathRestoreFixture(t)
	victim := filepath.Join(fixture.root, "victim")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victim, "keep.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	// An extra symlink inside staging must be unlinked, not followed.
	fixture.afterWrite = func() error {
		return os.Symlink(victim, filepath.Join(fixture.staging, "link"))
	}
	fixture.registerRestic(t)
	result, err := restorePath(context.Background(), fixture.runtime, "cfg", config.DriverConfig{Type: "path", Path: fixture.target}, fixture.source, fixture.outcome, fixture.opts, RestoreOutcome{Component: "cfg"})
	if err != nil {
		t.Fatalf("fd-safe path restore failed: %v", err)
	}
	if !result.Mutated || result.SafetyRetained {
		t.Fatalf("unexpected outcome: %+v", result)
	}
	if _, err := os.Lstat(fixture.staging); !os.IsNotExist(err) {
		t.Fatalf("staging still exists: %v", err)
	}
	if _, err := os.Lstat(fixture.safety); !os.IsNotExist(err) {
		t.Fatalf("safety still exists: %v", err)
	}
	if content, err := os.ReadFile(filepath.Join(victim, "keep.txt")); err != nil || string(content) != "keep" {
		t.Fatalf("symlink target was modified: %q err=%v", content, err)
	}
	if content, err := os.ReadFile(filepath.Join(fixture.target, "data.txt")); err != nil || string(content) != "hello" {
		t.Fatalf("restored target content = %q err=%v", content, err)
	}
}

type sliceDPathRaceCase struct {
	name       string
	inject     func(*sliceDPathRestoreFixture)
	wantErr    string
	wantTarget string
}

func TestSliceDPathRestoreRejectsInjectedRaces(t *testing.T) {
	t.Parallel()
	for _, tc := range sliceDPathRaceCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertSliceDPathRaceRejected(t, tc)
		})
	}
}

func sliceDPathRaceCases() []sliceDPathRaceCase {
	return []sliceDPathRaceCase{
		{
			name: "staging replaced by symlink",
			inject: func(f *sliceDPathRestoreFixture) {
				f.afterWrite = func() error {
					if err := os.RemoveAll(f.staging); err != nil {
						return err
					}
					return os.Symlink(f.victim, f.staging)
				}
			},
			wantErr: "staging",
		},
		{
			name: "safety path created after prepare",
			inject: func(f *sliceDPathRestoreFixture) {
				f.afterWrite = func() error {
					return os.MkdirAll(f.safety, 0o755)
				}
			},
			wantErr: "already exists",
		},
		{
			name: "target replaced before swap",
			inject: func(f *sliceDPathRestoreFixture) {
				f.beforeMutation = func() error {
					displaced := f.target + ".displaced"
					if err := os.Rename(f.target, displaced); err != nil {
						return err
					}
					if err := os.MkdirAll(f.target, 0o755); err != nil {
						return err
					}
					return os.WriteFile(filepath.Join(f.target, "attacker.txt"), []byte("attacker"), 0o600)
				}
			},
			wantErr:    "changed before swap",
			wantTarget: "attacker",
		},
		{
			name: "restored path replaced before swap",
			inject: func(f *sliceDPathRestoreFixture) {
				f.beforeMutation = func() error {
					restored := filepath.Join(f.staging, stagedRestoreRoot, "cfg")
					if err := os.RemoveAll(restored); err != nil {
						return err
					}
					return os.Symlink(f.victim, restored)
				}
			},
			wantErr: "symlink",
		},
	}
}

func assertSliceDPathRaceRejected(t *testing.T, tc sliceDPathRaceCase) {
	t.Helper()
	fixture := newSliceDPathRestoreFixture(t)
	fixture.victim = filepath.Join(fixture.root, "victim")
	if err := os.MkdirAll(fixture.victim, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture.victim, "keep.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	tc.inject(fixture)
	fixture.registerRestic(t)
	_, err := restorePath(context.Background(), fixture.runtime, "cfg", config.DriverConfig{Type: "path", Path: fixture.target}, fixture.source, fixture.outcome, fixture.opts, RestoreOutcome{Component: "cfg"})
	if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
		t.Fatalf("restore error = %v, want %q", err, tc.wantErr)
	}
	if content, readErr := os.ReadFile(filepath.Join(fixture.victim, "keep.txt")); readErr != nil || string(content) != "keep" {
		t.Fatalf("victim modified: %q err=%v", content, readErr)
	}
	assertSliceDRaceTargetUnchanged(t, fixture, tc)
	if tc.name != "safety path created after prepare" {
		if _, statErr := os.Lstat(fixture.safety); !os.IsNotExist(statErr) {
			t.Fatalf("safety path unexpectedly created: %v", statErr)
		}
	}
}

func assertSliceDRaceTargetUnchanged(t *testing.T, fixture *sliceDPathRestoreFixture, tc sliceDPathRaceCase) {
	t.Helper()
	if tc.wantTarget != "" {
		content, readErr := os.ReadFile(filepath.Join(fixture.target, "attacker.txt"))
		if readErr != nil || string(content) != tc.wantTarget {
			t.Fatalf("target was swapped despite race: %q err=%v", content, readErr)
		}
		return
	}
	content, readErr := os.ReadFile(filepath.Join(fixture.target, "data.txt"))
	if readErr != nil || string(content) != "original" {
		t.Fatalf("target modified despite race: %q err=%v", content, readErr)
	}
}

type sliceDPathRestoreFixture struct {
	root           string
	target         string
	staging        string
	safety         string
	victim         string
	afterWrite     func() error
	beforeMutation func() error
	runtime        Runtime
	source         s3store.ComponentRecord
	outcome        *PreflightOutcome
	opts           RestoreOptions
	manifest       *s3store.VerificationManifest
}

func newSliceDPathRestoreFixture(t *testing.T) *sliceDPathRestoreFixture {
	t.Helper()
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "data.txt"), []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	staging, safety := restorePaths(target, "op-1", "cfg")
	fixture := &sliceDPathRestoreFixture{
		root: root, target: target, staging: staging, safety: safety,
		victim:  filepath.Join(root, "victim"),
		outcome: &PreflightOutcome{Path: target},
	}
	restoredTree := filepath.Join(root, "restored-tree")
	if err := os.MkdirAll(restoredTree, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoredTree, "data.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := TreeManifest(restoredTree)
	if err != nil {
		t.Fatal(err)
	}
	fixture.manifest = manifest
	fixture.outcome.Manifest = manifest
	fixture.source = s3store.ComponentRecord{
		Name: "cfg", Type: "path", MediaKind: MediaKind("path"),
		SnapshotID: "00000001", Path: "/cfg", Manifest: manifest,
	}
	fixture.opts = RestoreOptions{
		OperationID: "op-1",
		BeforeMutation: func() error {
			if fixture.beforeMutation != nil {
				return fixture.beforeMutation()
			}
			return nil
		},
	}
	resticPath := filepath.Join(root, "restic")
	fixture.runtime = Runtime{Restic: resticx.New(resticx.Repo{Binary: resticPath})}
	return fixture
}

func (f *sliceDPathRestoreFixture) registerRestic(t *testing.T) {
	t.Helper()
	restoreRoot := filepath.Join(f.staging, stagedRestoreRoot)
	f.runtime.Restic.RunFunc = func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, _, _ io.Writer) (int, error) {
		dir := filepath.Join(restoreRoot, "cfg")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return 1, err
		}
		if err := os.WriteFile(filepath.Join(dir, "data.txt"), []byte("hello"), 0o600); err != nil {
			return 1, err
		}
		if f.afterWrite != nil {
			if err := f.afterWrite(); err != nil {
				return 1, err
			}
		}
		return 0, nil
	}
}

func TestSliceDPostgresGlobalsSafetyArtifact(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		mode string
	}{
		{"success", "success"},
		{"globals failure retains artifacts", "globals"},
		{"post-swap check failure retains roles safety", "postcheck"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runSliceDPostgresGlobalsTest(t, tc.mode)
		})
	}
}

func runSliceDPostgresGlobalsTest(t *testing.T, mode string) {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	orderPath := filepath.Join(root, "order.log")
	argsPath := filepath.Join(root, "psql-args.log")
	storePath := filepath.Join(root, "psql-stdin.log")
	dbStatePath := filepath.Join(root, "dbs.txt")
	dump := []byte("CREATE ROLE existing LOGIN;\nGRANT x TO y;\n")
	resticRun := writeSliceDPostgresTools(t, binDir, root, mode, dump, orderPath, argsPath, storePath, dbStatePath)

	dockerPath := filepath.Join(root, "docker")
	inspectJSON := `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`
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
	dumpSum := sha256.Sum256([]byte("DUMPDATA"))
	globalsSum := sha256.Sum256(dump)
	manifest := &s3store.VerificationManifest{Version: 2, Empty: true, StreamSHA256: hex.EncodeToString(dumpSum[:]), GlobalsSHA256: hex.EncodeToString(globalsSum[:])}
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "app", DBVersion: "16.4", GlobalsPolicy: "tar", Manifest: manifest,
	}
	outcome := &PreflightOutcome{ContainerID: "cid", Host: "host-a", Database: "app", DBVersion: "16.4", Manifest: manifest}
	opts := RestoreOptions{
		OperationID: "op-1",
		BeforeMutation: func() error {
			return appendSliceDEvent(orderPath, "mutation")
		},
		RecordSafety: func(location string) error {
			return appendSliceDEvent(orderPath, "record_safety:"+location)
		},
	}
	runtime := Runtime{
		Docker: docker,
		Restic: resticx.New(resticx.Repo{Binary: filepath.Join(root, "restic")}),
	}
	runtime.Restic.RunFunc = resticRun
	result, err := restorePostgres(context.Background(), runtime, "db", config.DriverConfig{Type: "postgres", Database: "app"}, source, outcome, opts, RestoreOutcome{Component: "db"})
	events := readSliceDEvents(t, orderPath)
	switch mode {
	case "success":
		assertSliceDPostgresSuccess(t, result, err, events, dump, argsPath, storePath)
	case "globals":
		assertSliceDPostgresGlobalsFailure(t, result, err, events)
	case "postcheck":
		assertSliceDPostgresPostcheckFailure(t, result, err, events)
	}
}

func assertSliceDPostgresSuccess(t *testing.T, result RestoreOutcome, err error, events []string, dump []byte, argsPath, storePath string) {
	t.Helper()
	rolesResource := "db:postgres:host-a:cid:fudge_roles_db_op_1"
	if err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if result.AdditionalSafetyCopies != nil || result.SafetyRetained {
		t.Fatalf("successful restore retained safety: %+v", result)
	}
	assertSliceDEventOrder(t, events, []string{
		"pg_dumpall",
		"record_safety:" + rolesResource,
		"create:fudge_roles_db_op_1",
		"store_globals",
		"mutation",
		"apply_globals",
		"pg_restore",
	})
	if !sliceDHasEventAfter(t, events, "select1", "pg_restore", "drop:fudge_roles_db_op_1") {
		t.Fatalf("roles safety dropped before post-swap check: %v", events)
	}
	if indexOf(events, "drop:fudge_roles_db_op_1") >= indexOf(events, "drop:fudge_safety_db_op_1") {
		t.Fatalf("roles safety not dropped before main safety: %v", events)
	}
	assertSliceDGlobalsDumpStoredSafely(t, dump, argsPath, storePath)
}

func assertSliceDGlobalsDumpStoredSafely(t *testing.T, dump []byte, argsPath, storePath string) {
	t.Helper()
	argsLog, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(dump)
	if strings.Contains(string(argsLog), encoded) || strings.Contains(string(argsLog), "CREATE ROLE") {
		t.Fatalf("globals dump appeared in psql argv: %s", argsLog)
	}
	storeLog, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	dumpHash := sha256.Sum256(dump)
	if !strings.Contains(string(storeLog), encoded) || !strings.Contains(string(storeLog), hex.EncodeToString(dumpHash[:])) {
		t.Fatalf("globals safety dump missing base64/sha256:\n%s", storeLog)
	}
}

func assertSliceDPostgresGlobalsFailure(t *testing.T, result RestoreOutcome, err error, events []string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "injected globals failure") {
		t.Fatalf("globals failure error = %v", err)
	}
	if !result.Mutated {
		t.Fatalf("globals failure did not mark mutation: %+v", result)
	}
	assertSliceDContains(t, result.AdditionalSafetyCopies, "db:postgres:host-a:cid:fudge_roles_db_op_1")
	assertSliceDContains(t, result.AdditionalSafetyCopies, "db:postgres:host-a:cid:fudge_tmp_db_op_1")
	for _, event := range events {
		if strings.HasPrefix(event, "drop:fudge_roles_") || strings.HasPrefix(event, "drop:fudge_tmp_") {
			t.Fatalf("failure dropped retained safety artifact: %v", events)
		}
	}
}

func assertSliceDPostgresPostcheckFailure(t *testing.T, result RestoreOutcome, err error, events []string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "post-swap check failure") {
		t.Fatalf("post-swap failure error = %v", err)
	}
	if !result.Mutated || !result.SafetyRetained {
		t.Fatalf("post-swap failure did not retain main safety: %+v", result)
	}
	assertSliceDContains(t, result.AdditionalSafetyCopies, "db:postgres:host-a:cid:fudge_roles_db_op_1")
	if !strings.Contains(err.Error(), "roles safety database") {
		t.Fatalf("post-swap failure did not report roles safety: %v", err)
	}
	for _, event := range events {
		if event == "drop:fudge_roles_db_op_1" {
			t.Fatalf("post-swap failure dropped roles safety: %v", events)
		}
	}
}

func writeSliceDPostgresTools(t *testing.T, binDir, root, mode string, dump []byte, orderPath, argsPath, storePath, dbStatePath string) resticx.TestRunFunc {
	t.Helper()
	tarPath := filepath.Join(root, "component.tar")
	var tarBuffer bytes.Buffer
	tarWriter := tar.NewWriter(&tarBuffer)
	for _, entry := range []struct {
		name string
		data []byte
	}{{"globals.sql", dump}, {"db.dump", []byte("DUMPDATA")}} {
		if err := tarWriter.WriteHeader(&tar.Header{Name: entry.name, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(entry.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tarPath, tarBuffer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	tarData := append([]byte(nil), tarBuffer.Bytes()...)
	resticRun := func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		if !hasResticArg(args, "dump") {
			return 0, nil
		}
		_, err := stdout.Write(tarData)
		return 0, err
	}
	writeFakeToolHandler(t, binDir, "pg_dumpall", func([]string, io.Reader) (string, string, int) {
		if err := appendFakeLog(orderPath, "pg_dumpall\n"); err != nil {
			return "", err.Error(), 1
		}
		return "CREATE ROLE existing LOGIN;\nGRANT x TO y;\n", "", 0
	})
	writeFakeToolHandler(t, binDir, "pg_restore", func(args []string, stdin io.Reader) (string, string, int) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		event := "pg_restore\n"
		if hasResticArg(args, "--list") {
			event = "pg_restore_list\n"
		}
		if err := appendFakeLog(orderPath, event); err != nil {
			return "", err.Error(), 1
		}
		return "", "", 0
	})
	psql := fmt.Sprintf(`#!/usr/bin/env -S python3 -S
import os, re, sys
mode = %q
order = %q
args_log = %q
store_log = %q
db_state = %q
def event(name):
    with open(order, "a") as f:
        f.write(name + "\n")
def load_dbs():
    if not os.path.exists(db_state):
        return set()
    with open(db_state) as f:
        return set(line.strip() for line in f if line.strip())
def save_dbs(dbs):
    with open(db_state, "w") as f:
        for name in sorted(dbs):
            f.write(name + "\n")
def handle_sql(sql, database):
    if "CREATE DATABASE" in sql:
        m = re.search(r'CREATE DATABASE "([^"]+)"', sql)
        if m:
            dbs = load_dbs(); dbs.add(m.group(1)); save_dbs(dbs)
            event("create:" + m.group(1))
        return 0
    if "DROP DATABASE IF EXISTS" in sql:
        m = re.search(r'DROP DATABASE IF EXISTS "([^"]+)"', sql)
        if m:
            dbs = load_dbs(); dbs.discard(m.group(1)); save_dbs(dbs)
            event("drop:" + m.group(1))
        return 0
    if "ALTER DATABASE" in sql and "RENAME TO" in sql:
        m = re.search(r'ALTER DATABASE "([^"]+)" RENAME TO "([^"]+)"', sql)
        if m:
            dbs = load_dbs(); dbs.discard(m.group(1)); dbs.add(m.group(2)); save_dbs(dbs)
            event("rename:" + m.group(1) + "->" + m.group(2))
        return 0
    if "FROM pg_database WHERE datname" in sql:
        m = re.search(r"datname = E'([^']*)'", sql)
        name = m.group(1) if m else ""
        print("1" if name in load_dbs() else "0")
        return 0
    if "pg_stat_activity" in sql:
        print("0")
        return 0
    if "SELECT rolname FROM pg_roles" in sql:
        print("postgres")
        return 0
    if "SELECT 1" in sql:
        event("select1")
        print("1")
        return 0
    if mode == "postcheck" and database == "app" and "FROM pg_tables" in sql:
        sys.stderr.write("post-swap check failure\n")
        return 1
    if "FROM pg_tables" in sql or "FROM pg_views" in sql or "FROM pg_proc" in sql or "FROM pg_trigger" in sql:
        return 0
    return 0
args = sys.argv[1:]
with open(args_log, "a") as f:
    f.write(" ".join(args) + "\n")
database = args[args.index("-d") + 1] if "-d" in args else ""
if "-q" in args and "-c" not in args:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        if "FUDGE_SENTINEL_END" in line:
            sys.stdout.write("FUDGE_SENTINEL_END\n")
            sys.stdout.flush()
            continue
        if mode == "postcheck" and database == "app" and "FROM pg_tables" in line:
            sys.stderr.write("post-swap check failure\n")
            sys.exit(1)
    sys.exit(0)
if "-c" in args:
    query = args[args.index("-c") + 1]
    database = args[args.index("-d") + 1] if "-d" in args else ""
    sys.exit(handle_sql(query, database))
data = sys.stdin.read()
with open(store_log, "a") as f:
    f.write(data + "\n")
database = args[args.index("-d") + 1] if "-d" in args else ""
if "INSERT INTO fudge_globals_dump" in data:
    event("store_globals")
    sys.exit(0)
if "CREATE ROLE" in data:
    event("apply_globals")
    if mode == "globals":
        sys.stderr.write("injected globals failure\n")
        sys.exit(1)
    sys.exit(0)
sys.exit(0)
	`, mode, orderPath, argsPath, storePath, dbStatePath)
	writeFakeTool(t, binDir, "psql", psql)
	return resticRun
}

func appendSliceDEvent(path, event string) error {
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = fmt.Fprintln(file, event)
	return err
}

func readSliceDEvents(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return nonEmptyLines(string(data))
}

func assertSliceDEventOrder(t *testing.T, events, expected []string) {
	t.Helper()
	previous := -1
	for _, name := range expected {
		index := indexOf(events, name)
		if index < 0 {
			t.Fatalf("missing event %q in %v", name, events)
		}
		if index <= previous {
			t.Fatalf("event %q out of order in %v", name, events)
		}
		previous = index
	}
}

func sliceDHasEventAfter(t *testing.T, events []string, middle, after, before string) bool {
	t.Helper()
	afterIndex := indexOf(events, after)
	beforeIndex := indexOf(events, before)
	if afterIndex < 0 || beforeIndex < 0 || beforeIndex <= afterIndex {
		return false
	}
	for index := afterIndex + 1; index < beforeIndex; index++ {
		if events[index] == middle {
			return true
		}
	}
	return false
}

func indexOf(events []string, target string) int {
	for index, event := range events {
		if event == target {
			return index
		}
	}
	return -1
}

func assertSliceDContains(t *testing.T, values []string, target string) {
	t.Helper()
	for _, value := range values {
		if value == target {
			return
		}
	}
	t.Fatalf("%q missing from %v", target, values)
}

func TestSanitizePostgresGlobalsAllowsPairedRestrictAndRejectsMetaCommands(t *testing.T) {
	t.Parallel()
	valid := []byte("-- header\n\\restrict token123\nCREATE ROLE app LOGIN PASSWORD E'p\\'w';\nGRANT app TO postgres;\n\\unrestrict token123\n")
	cleaned, err := sanitizePostgresGlobalsSQL(string(valid))
	if err != nil {
		t.Fatalf("sanitize valid globals: %v", err)
	}
	if strings.Contains(cleaned, `\restrict`) || strings.Contains(cleaned, `\unrestrict`) {
		t.Fatalf("restrict markers retained: %q", cleaned)
	}
	statements := []string{}
	for _, statement := range splitSQLStatements(cleaned) {
		if strings.TrimSpace(statement) != "" {
			statements = append(statements, statement)
		}
	}
	if len(statements) != 2 {
		t.Fatalf("E-string statement splitting = %d: %q", len(statements), statements)
	}
	if role, ok := parseCreateRole(strings.TrimSpace(statements[0])); !ok || role != "app" {
		t.Fatalf("E-string role statement not parsed: %q %v", statements[0], role)
	}
	invalid := map[string]string{
		"comment-hidden meta-command":          "/* x */ \\! id\nCREATE ROLE app LOGIN;\n",
		"mid-line meta-command":                "SELECT 1; \\! id\n",
		"unpaired restrict":                    "\\restrict token\nCREATE ROLE app LOGIN;\n",
		"unmatched unrestrict":                 "CREATE ROLE app LOGIN;\n\\unrestrict token\n",
		"other meta-command":                   "\\connect otherdb\nCREATE ROLE app LOGIN;\n",
		"digit-leading dollar tag":             "$1$\n\\! id\n$1$\n",
		"non-ascii identifier before E-string": "éE'a\\'\n\\! id\n'\n",
	}
	for name, input := range invalid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := sanitizePostgresGlobalsSQL(input); err == nil {
				t.Fatalf("accepted unsafe globals %q", input)
			}
		})
	}
}

func TestSanitizePostgresGlobalsHandlesNestedBlockComments(t *testing.T) {
	t.Parallel()
	input := "/* outer\n/* inner */\n\\! id\n*/\nCREATE ROLE app LOGIN;\n"
	cleaned, err := sanitizePostgresGlobalsSQL(input)
	if err != nil {
		t.Fatalf("nested block comment rejected: %v", err)
	}
	if strings.Contains(cleaned, `\! id`) {
		t.Fatalf("meta-command inside nested comment survived: %q", cleaned)
	}
	statements := []string{}
	for _, statement := range splitSQLStatements(cleaned) {
		if strings.TrimSpace(statement) != "" {
			statements = append(statements, statement)
		}
	}
	if len(statements) != 1 {
		t.Fatalf("nested comment split statements = %d: %q", len(statements), statements)
	}
	if role, ok := parseCreateRole(strings.TrimSpace(statements[0])); !ok || role != "app" {
		t.Fatalf("role after nested comment = %q %v", statements[0], ok)
	}
}

func TestWaitPostgresConnectionsTerminatedPollsUntilZeroAndTimesOut(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	counted := false
	writeFakeToolHandler(t, binDir, "psql", func(args []string, _ io.Reader) (string, string, int) {
		query := ""
		for index := 0; index+1 < len(args); index++ {
			if args[index] == "-c" {
				query = args[index+1]
			}
		}
		if strings.Contains(query, "pg_stat_activity") {
			if counted {
				return "0\n", "", 0
			}
			counted = true
			return "1\n", "", 0
		}
		return "0\n", "", 0
	})
	runtime := Runtime{Docker: fakeDockerClient(binDir)}
	if err := waitPostgresConnectionsTerminated(context.Background(), runtime, "cid", "postgres", "app", 15*time.Second); err != nil {
		t.Fatalf("poll until zero failed: %v", err)
	}
	writeFakeToolHandler(t, binDir, "psql", func([]string, io.Reader) (string, string, int) {
		return "1\n", "", 0
	})
	start := time.Now()
	err := waitPostgresConnectionsTerminated(context.Background(), runtime, "cid", "postgres", "app", 150*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "active connection") {
		t.Fatalf("timeout error = %v", err)
	}
	if time.Since(start) > 15*time.Second {
		t.Fatalf("timeout poll took too long: %s", time.Since(start))
	}
}
