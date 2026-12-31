package resticx

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func hookRestic(t *testing.T, run TestRunFunc) *Client {
	t.Helper()
	client := New(testRepo(filepath.Join(t.TempDir(), "restic")))
	client.RunFunc = run
	return client
}

func hasArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func testRepo(binary string) Repo {
	return Repo{
		Endpoint: "http://s3.example.test", Bucket: "bucket", Project: "proj", Env: "prod",
		AccessKey: "access-key-canary", SecretKey: "secret-key-canary", Region: "us-east-1",
		Password: "restic-password-canary", Binary: binary, CacheDir: "/tmp/restic-cache-test",
	}
}

func TestEnvironmentIsMinimal(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "restic", "#!/bin/sh\nenv | sort\n")
	t.Setenv("FUDGE_SIGNING_PRIVATE_KEY", "signing-key-canary-1234")
	t.Setenv("HEALTHCHECKS_API_KEY", "health-key-canary-1234")
	t.Setenv("AWS_ACCESS_KEY_ID", "inherited-access-key-should-not-leak")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/agent.sock")
	client := New(testRepo(script))
	result, err := client.Run(context.Background(), false, []string{"version"}, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	output := result.RawStdout
	for _, forbidden := range []string{
		"FUDGE_SIGNING_PRIVATE_KEY", "HEALTHCHECKS_API_KEY", "inherited-access-key-should-not-leak",
		"signing-key-canary-1234", "health-key-canary-1234", "SSH_AUTH_SOCK",
	} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("child env leaked %q:\n%s", forbidden, output)
		}
	}
	for _, expected := range []string{
		"PATH=", "AWS_ACCESS_KEY_ID=access-key-canary", "AWS_SECRET_ACCESS_KEY=secret-key-canary",
		"RESTIC_PASSWORD=restic-password-canary", "RESTIC_CACHE_DIR=/tmp/restic-cache-test",
		"RESTIC_REPOSITORY=s3:http://s3.example.test/bucket/proj/prod/restic",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("child env missing %q:\n%s", expected, output)
		}
	}
}

func TestReadOnlyOpsUseNoLock(t *testing.T) {
	t.Parallel()
	logged := []string{}
	client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		logged = append(logged, strings.Join(args, " "))
		switch {
		case hasArg(args, "dump"):
			_, _ = io.WriteString(stdout, "dumped-content")
		case hasArg(args, "snapshots"):
			_, _ = io.WriteString(stdout, "[]")
		}
		return 0, nil
	})
	ctx := context.Background()
	if _, err := client.Snapshots(ctx, []string{"run=x"}, true); err != nil {
		t.Fatalf("snapshots: %v", err)
	}
	var buffer bytes.Buffer
	if err := client.DumpTo(ctx, "00000001", "/db.sql", true, &buffer); err != nil {
		t.Fatalf("dump: %v", err)
	}
	if buffer.String() != "dumped-content" {
		t.Fatalf("dump output = %q", buffer.String())
	}
	if err := client.Check(ctx, "10%"); err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(logged) != 3 {
		t.Fatalf("restic calls = %d, want 3: %v", len(logged), logged)
	}
	for _, line := range logged {
		if !strings.HasPrefix(line, "--no-lock ") {
			t.Fatalf("read-only restic call missing --no-lock: %q", line)
		}
	}
}

func TestBackupStdinReaderStreamsInput(t *testing.T) {
	t.Parallel()
	captured := ""
	client := hookRestic(t, func(_ context.Context, _ []string, stdin io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		data, err := io.ReadAll(stdin)
		if err != nil {
			return 1, err
		}
		captured = string(data)
		_, _ = io.WriteString(stdout, `{"message_type":"summary","snapshot_id":"deadbeef"}`+"\n")
		return 0, nil
	})
	reader := strings.NewReader("streamed-dump-payload")
	snapshotID, err := client.BackupStdinReader(context.Background(), "/db.sql", reader, []string{"run=1", "component=db"})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if snapshotID != "deadbeef" {
		t.Fatalf("snapshot id = %q", snapshotID)
	}
	if captured != "streamed-dump-payload" {
		t.Fatalf("captured stdin = %q", captured)
	}
}

// Spec: STO-013
func TestProbeDistinguishesMissingFromAuthAndNetworkErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		stderr     string
		wantExists bool
		wantErr    bool
	}{
		{name: "repository does not exist", stderr: "Fatal: repository does not exist", wantErr: false},
		{name: "s3 missing key", stderr: "The specified key does not exist.", wantErr: false},
		{name: "local missing", stderr: "Fatal: unable to open config file: open /repo/config: no such file or directory", wantErr: false},
		{name: "s3 access denied", stderr: "Fatal: unable to open config file: AccessDenied (status code: 403)", wantErr: true},
		{name: "network timeout", stderr: "Fatal: unable to open config file: dial tcp: i/o timeout", wantErr: true},
		{name: "generic unable to open", stderr: "Fatal: unable to open config file: unexpected backend failure", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, _, stderr io.Writer) (int, error) {
				_, _ = io.WriteString(stderr, tc.stderr+"\n")
				return 1, nil
			})
			exists, err := client.Probe(context.Background())
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got exists=%v", exists)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if exists {
				t.Fatal("expected missing repository")
			}
		})
	}
}

func TestErrorOutputRedacted(t *testing.T) {
	canary := "restic-stderr-secret-canary-55aa"
	sign.RegisterSecrets([]string{canary})
	client := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, _, stderr io.Writer) (int, error) {
		_, _ = io.WriteString(stderr, "failed with "+canary+"\n")
		return 1, nil
	})
	_, err := client.Snapshots(context.Background(), nil, false)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("secret leaked in error: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected redaction marker: %v", err)
	}
}

// Spec: STO-021
func TestRunResultStdoutRedactedAndRawPreserved(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	canary := "restic-stdout-canary-44bb"
	sign.RegisterSecrets([]string{canary})
	client := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, _ = io.WriteString(stdout, `{"value":"`+canary+`"}`)
		return 0, nil
	})
	result, err := client.Run(context.Background(), false, []string{"version"}, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(result.RawStdout, canary) {
		t.Fatalf("raw stdout redacted: %q", result.RawStdout)
	}
	if strings.Contains(result.Stdout, canary) || !strings.Contains(result.Stdout, "[REDACTED]") {
		t.Fatalf("diagnostic stdout not redacted: %q", result.Stdout)
	}
}

// Spec: STO-021
func TestCommandErrorRedactsStdoutWhenStderrEmpty(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	canary := "restic-command-stdout-canary-55cc"
	sign.RegisterSecrets([]string{canary})
	client := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, _ = io.WriteString(stdout, "failed with "+canary+"\n")
		return 2, nil
	})
	if err := client.Check(context.Background(), ""); err == nil {
		t.Fatal("expected error")
	} else if strings.Contains(err.Error(), canary) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("stdout canary leaked in error: %v", err)
	}
}

// Spec: STO-021
func TestRunWithInputBoundsCapturedOutput(t *testing.T) {
	t.Parallel()
	client := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := io.WriteString(stdout, strings.Repeat("x", 5_000_000))
		return 0, err
	})
	result, err := client.Run(context.Background(), false, []string{"version"}, nil)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncation error, got result=%+v err=%v", result, err)
	}
	if len(result.RawStdout) != maxCapturedOutputBytes || len(result.Stdout) != maxCapturedOutputBytes {
		t.Fatalf("bounded stdout lengths raw=%d redacted=%d, want %d", len(result.RawStdout), len(result.Stdout), maxCapturedOutputBytes)
	}
}

func TestSnapshotsStreamsLargeOutputAndIgnoresVerboseStderr(t *testing.T) {
	t.Parallel()
	client := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, stderr io.Writer) (int, error) {
		buffered := bufio.NewWriter(stdout)
		_, _ = buffered.WriteString("[")
		for index := range 60000 {
			if index > 0 {
				_ = buffered.WriteByte(',')
			}
			_, _ = buffered.WriteString(`{"id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","short_id":"0123456789abcdef","time":"2026-01-01T00:00:00Z"}`)
		}
		_, _ = buffered.WriteString("]\n")
		if err := buffered.Flush(); err != nil {
			return 1, err
		}
		_, err := io.WriteString(stderr, strings.Repeat("x", 5_000_000))
		return 0, err
	})
	snapshots, err := client.Snapshots(context.Background(), nil, true)
	if err != nil {
		t.Fatalf("large snapshots failed: %v", err)
	}
	if len(snapshots) != 60000 {
		t.Fatalf("snapshots = %d, want 60000", len(snapshots))
	}
	if snapshots[0].ID == "" || snapshots[len(snapshots)-1].Time.IsZero() {
		t.Fatalf("snapshot decode incomplete: %+v", snapshots[0])
	}
}

// Spec: BKP-003
func TestBackupLargeProgressStreamsAndKeepsSnapshotID(t *testing.T) {
	t.Parallel()
	client := hookRestic(t, func(_ context.Context, _ []string, stdin io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, _ = io.Copy(io.Discard, stdin)
		buffered := bufio.NewWriter(stdout)
		for range 150000 {
			_, _ = buffered.WriteString(`{"message_type":"status","bytes_done":1}` + "\n")
		}
		_, _ = buffered.WriteString(`{"message_type":"summary","snapshot_id":"1a2b3c4d5e6f7890"}` + "\n")
		if err := buffered.Flush(); err != nil {
			return 1, err
		}
		return 0, nil
	})
	snapshotID, err := client.BackupStdinReader(context.Background(), "/db.sql", strings.NewReader("dump"), []string{"run=large"})
	if err != nil {
		t.Fatalf("large backup failed: %v", err)
	}
	if snapshotID != "1a2b3c4d5e6f7890" {
		t.Fatalf("snapshot id = %q, want 1a2b3c4d5e6f7890", snapshotID)
	}
}

func TestBackupStdinReaderReturnsSnapshotIDOnNonzeroExit(t *testing.T) {
	t.Parallel()
	client := hookRestic(t, func(_ context.Context, _ []string, stdin io.Reader, _ []*os.File, stdout, stderr io.Writer) (int, error) {
		_, _ = io.Copy(io.Discard, stdin)
		_, _ = io.WriteString(stdout, `{"message_type":"summary","snapshot_id":"2b3c4d5e6f708192"}`+"\n")
		_, _ = io.WriteString(stderr, "warning: incomplete\n")
		return 3, nil
	})
	snapshotID, err := client.BackupStdinReader(context.Background(), "/db.sql", strings.NewReader("dump"), []string{"run=1"})
	if err == nil || !strings.Contains(err.Error(), "exit 3") {
		t.Fatalf("backup error = %v, want exit 3", err)
	}
	if snapshotID != "2b3c4d5e6f708192" {
		t.Fatalf("snapshot id = %q, want 2b3c4d5e6f708192", snapshotID)
	}
}

// Spec: CFG-026
func TestGlobalArgsIncludeTransferLimits(t *testing.T) {
	t.Parallel()
	repo := testRepo("/bin/restic")
	client := New(repo)
	without := strings.Join(client.globalArgs(false), " ")
	if strings.Contains(without, "--limit-upload") || strings.Contains(without, "--limit-download") {
		t.Fatalf("zero limits must be omitted: %q", without)
	}
	repo.LimitUpload = 512
	repo.LimitDownload = 2048
	client = New(repo)
	args := client.globalArgs(false)
	joined := strings.Join(args, " ")
	for _, want := range []string{"--limit-upload 512", "--limit-download 2048"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("global args %q missing %q", joined, want)
		}
	}
	negative := repo
	negative.LimitUpload = -1
	negative.LimitDownload = -1
	if joined := strings.Join(New(negative).globalArgs(false), " "); strings.Contains(joined, "--limit-") {
		t.Fatalf("negative limits must be omitted: %q", joined)
	}
}
