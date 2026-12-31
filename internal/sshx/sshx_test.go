package sshx

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv("FUDGE_SSHX_HELPER"); mode != "" {
		os.Exit(runSSHXHelper(mode))
	}
	os.Exit(m.Run())
}

func runSSHXHelper(mode string) int {
	if mode == "exit" {
		return 0
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, "read payload:", err)
		return 1
	}
	extra := make(chan error, 1)
	go func() {
		_, readErr := reader.ReadByte()
		extra <- readErr
	}()
	select {
	case <-extra:
		fmt.Fprintln(os.Stderr, "stdin reached EOF before helper exited")
		return 1
	case <-time.After(100 * time.Millisecond):
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"payload": strings.TrimSpace(line)}); err != nil {
		return 1
	}
	return 0
}

func writeScript(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "ssh")
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSSHEnvironmentIsMinimal(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\nenv | sort\n")
	t.Setenv("FUDGE_SIGNING_PRIVATE_KEY", "ssh-signing-canary-1234")
	t.Setenv("HEALTHCHECKS_API_KEY", "ssh-health-canary-1234")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/ssh-agent-test.sock")
	runner := &Runner{SSHBinary: script}
	result, err := runner.Run(context.Background(), Target{SSH: "root@host"}, "true", nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	output := result.Stdout
	for _, forbidden := range []string{
		"FUDGE_SIGNING_PRIVATE_KEY", "HEALTHCHECKS_API_KEY", "ssh-signing-canary-1234", "ssh-health-canary-1234",
	} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("child env leaked %q:\n%s", forbidden, output)
		}
	}
	if !strings.Contains(output, "PATH=") {
		t.Fatalf("child env missing PATH:\n%s", output)
	}
	if strings.Contains(output, "SSH_AUTH_SOCK=") {
		t.Fatalf("child env leaked SSH_AUTH_SOCK without opt-in:\n%s", output)
	}
	t.Setenv("FUDGE_SSH_ALLOW_AGENT", "1")
	result, err = runner.Run(context.Background(), Target{SSH: "root@host"}, "true", nil)
	if err != nil {
		t.Fatalf("run with agent opt-in: %v", err)
	}
	if !strings.Contains(result.Stdout, "SSH_AUTH_SOCK=/tmp/ssh-agent-test.sock") {
		t.Fatalf("child env missing SSH_AUTH_SOCK with explicit opt-in:\n%s", result.Stdout)
	}
}

// Spec: SAF-013
func TestSSHCommandTimeout(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\nexec sleep 1\n")
	runner := &Runner{SSHBinary: script}
	started := time.Now()
	result, err := runner.Run(context.Background(), Target{SSH: "root@host", CommandTimeout: 100 * time.Millisecond}, "true", nil)
	if err == nil {
		t.Fatalf("expected timeout error, got result %+v", result)
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("unexpected timeout error: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("timeout took too long: %s", elapsed)
	}
}

// Spec: SAF-013
func TestSSHInteractiveTimeout(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\nexec sleep 1\n")
	runner := &Runner{SSHBinary: script}
	process, err := runner.StartInteractive(context.Background(), Target{SSH: "root@host", CommandTimeout: 100 * time.Millisecond}, "true")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	select {
	case waitErr := <-process.Done:
		if waitErr == nil {
			t.Fatal("expected interactive timeout failure")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("interactive process did not time out")
	}
}

// Spec: STO-021, TST-013
func TestResultRedactsCapturedOutput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	canary := "ssh-result-secret-canary-7c1e"
	sign.RegisterSecrets([]string{canary})
	script := writeScript(t, dir, "#!/bin/sh\nprintf 'out "+canary+"\\n'\nprintf 'err "+canary+"\\n' >&2\nexit 0\n")
	runner := &Runner{SSHBinary: script}
	result, err := runner.Run(context.Background(), Target{SSH: "root@host"}, "true", nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if strings.Contains(result.Stdout, canary) || strings.Contains(result.Stderr, canary) {
		t.Fatalf("ssh result leaked secret: %+v", result)
	}
	if !strings.Contains(result.Stdout, "[REDACTED]") || !strings.Contains(result.Stderr, "[REDACTED]") {
		t.Fatalf("ssh result missing redaction marker: %+v", result)
	}
}

func TestRunWithKeepaliveKeepsStdinOpenUntilExit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\nexec env FUDGE_SSHX_HELPER=keepalive "+ShellQuote(os.Args[0])+"\n")
	runner := &Runner{SSHBinary: script}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := runner.RunWithKeepalive(ctx, Target{SSH: "root@host"}, "true", []byte(`{"ping":true}`+"\n"))
	if err != nil {
		t.Fatalf("run with keepalive: %v", err)
	}
	var response map[string]any
	if err := json.Unmarshal([]byte(result.RawStdout), &response); err != nil {
		t.Fatalf("helper stdout = %q: %v", result.RawStdout, err)
	}
	if response["payload"] != `{"ping":true}` {
		t.Fatalf("helper payload = %#v", response["payload"])
	}
}

func TestRunWithKeepaliveStartFailureWrapsContextError(t *testing.T) {
	t.Parallel()
	runner := &Runner{SSHBinary: "/nonexistent/fudge-ssh"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := runner.RunWithKeepalive(ctx, Target{SSH: "root@host"}, "true", []byte("payload"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("start failure error = %v, want context.Canceled", err)
	}
}

func TestRunWithKeepalivePropagatesWriteErrorAfterReap(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\nexec env FUDGE_SSHX_HELPER=exit "+ShellQuote(os.Args[0])+"\n")
	runner := &Runner{SSHBinary: script}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := runner.RunWithKeepalive(ctx, Target{SSH: "root@host"}, "true", bytes.Repeat([]byte("x"), 1<<20))
	if err == nil || !strings.Contains(err.Error(), "write stdin") {
		t.Fatalf("expected write error after reap, got %v", err)
	}
}

func TestRunWithKeepaliveTestHookPassesPayloadAndHonorsContext(t *testing.T) {
	t.Parallel()
	payload := []byte("hook-payload")
	runner := &Runner{RunFunc: func(ctx context.Context, _ Target, _ string, stdin []byte, _, _ io.Writer) (Result, error) {
		if string(stdin) != string(payload) {
			return Result{}, fmt.Errorf("stdin = %q, want %q", stdin, payload)
		}
		<-ctx.Done()
		return Result{}, ctx.Err()
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := runner.RunWithKeepalive(ctx, Target{SSH: "root@host"}, "true", payload)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("test hook error = %v, want deadline exceeded", err)
	}
}

// Spec: BKP-003
func TestRunStreamingCapturesAndStreams(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
cat >/dev/null
printf 'out-line\n'
printf 'err-line\n' >&2
exit 0
`)
	runner := &Runner{SSHBinary: script}
	var stdout, stderr bytes.Buffer
	result, err := runner.RunStreaming(context.Background(), Target{SSH: "root@host"}, "true", []byte("stdin-data"), &stdout, &stderr)
	if err != nil {
		t.Fatalf("run streaming: %v", err)
	}
	if result.Stdout != "out-line\n" || stdout.String() != "out-line\n" {
		t.Fatalf("stdout capture/stream mismatch: result=%q writer=%q", result.Stdout, stdout.String())
	}
	if result.Stderr != "err-line\n" || stderr.String() != "err-line\n" {
		t.Fatalf("stderr capture/stream mismatch: result=%q writer=%q", result.Stderr, stderr.String())
	}
}

func TestWriteFilePreservesExistingDirectoryMode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
for last; do :; done
case "$last" in
  "timeout --signal=TERM --kill-after=10s "*)
    last=${last#* sh -c }
    eval "last=$last"
    ;;
esac
exec sh -c "$last"
`)
	runner := &Runner{SSHBinary: script}
	parent := filepath.Join(dir, "shared")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	remotePath := filepath.Join(parent, "fudge.conf")
	if err := runner.WriteFile(context.Background(), Target{SSH: "root@host"}, remotePath, []byte("payload"), "0600", ""); err != nil {
		t.Fatalf("write file: %v", err)
	}
	info, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("parent directory mode changed to %04o, want 0755", info.Mode().Perm())
	}
	fileInfo, err := os.Stat(remotePath)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %04o, want 0600", fileInfo.Mode().Perm())
	}
	data, err := os.ReadFile(remotePath)
	if err != nil || string(data) != "payload" {
		t.Fatalf("file content = %q err=%v", data, err)
	}
}

func TestSSHStderrTruncationDoesNotFailAndPreservesJSONStdout(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
printf '{"ok":true}'
printf 'start' >&2
head -c 5000000 /dev/zero | tr '\0' 'x' >&2
printf 'end' >&2
`)
	runner := &Runner{SSHBinary: script}
	result, err := runner.Run(context.Background(), Target{SSH: "root@host"}, "true", nil)
	if err != nil {
		t.Fatalf("stderr truncation failed command: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(result.RawStdout), &parsed); err != nil || parsed["ok"] != true {
		t.Fatalf("stdout JSON = %q err=%v", result.RawStdout, err)
	}
	if len(result.RawStderr) != maxCapturedOutputBytes {
		t.Fatalf("raw stderr length = %d, want %d", len(result.RawStderr), maxCapturedOutputBytes)
	}
	if !strings.HasPrefix(result.RawStderr, "start") || !strings.HasSuffix(result.RawStderr, "end") ||
		!strings.Contains(result.RawStderr, outputTruncationMarker) {
		t.Fatalf("truncated stderr missing head/tail/marker")
	}
}

func TestSSHOutputTruncationReturnsError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
head -c 4194305 /dev/zero | tr '\0' 'x'
`)
	runner := &Runner{SSHBinary: script}
	result, err := runner.Run(context.Background(), Target{SSH: "root@host"}, "true", nil)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncation error, got result=%+v err=%v", result, err)
	}
	if len(result.Stdout) != 4<<20 {
		t.Fatalf("captured stdout length = %d, want %d", len(result.Stdout), 4<<20)
	}
}

func TestSSHRemoteCommandWrappedWithTimeoutAndSudo(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "args.log")
	script := writeScript(t, dir, "#!/bin/sh\nprintf '%s\\n' \"$*\" > "+logPath+"\n")
	runner := &Runner{SSHBinary: script}
	_, err := runner.Run(context.Background(), Target{SSH: "root@host", Sudo: true, CommandTimeout: 2 * time.Minute}, "id -u", nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	args := string(data)
	for _, want := range []string{"sudo -n sh -c", "timeout --signal=TERM --kill-after=10s 120s sh -c", "id -u"} {
		if !strings.Contains(args, want) {
			t.Fatalf("ssh args missing %q: %s", want, args)
		}
	}
}

func TestSSHErrorRedacted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	canary := "ssh-stderr-secret-canary-77cc"
	sign.RegisterSecrets([]string{canary})
	script := writeScript(t, dir, "#!/bin/sh\necho 'failed "+canary+"' >&2\nexit 1\n")
	runner := &Runner{SSHBinary: script}
	_, err := runner.MustRun(context.Background(), Target{SSH: "root@host"}, "true", nil)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), canary) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("error not redacted: %v", err)
	}
}

// Spec: BKP-003
func TestRunStreamingLargeOutputSucceedsWhenStreamed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
head -c 4194320 /dev/zero | tr '\0' 'x'
head -c 4194320 /dev/zero | tr '\0' 'y' >&2
`)
	runner := &Runner{SSHBinary: script}
	var stdout, stderr bytes.Buffer
	result, err := runner.RunStreaming(context.Background(), Target{SSH: "root@host"}, "true", nil, &stdout, &stderr)
	if err != nil {
		t.Fatalf("streamed large command failed: %v", err)
	}
	const captureLimit = 4 << 20
	if len(result.Stdout) != captureLimit || len(result.Stderr) != captureLimit {
		t.Fatalf("captured lengths stdout=%d stderr=%d, want %d", len(result.Stdout), len(result.Stderr), captureLimit)
	}
	if stdout.Len() != 4194320 || stderr.Len() != 4194320 {
		t.Fatalf("streamed lengths stdout=%d stderr=%d, want 4194320", stdout.Len(), stderr.Len())
	}
}

func TestWriteFileCleansUpTempFileOnFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
for last; do :; done
case "$last" in
  "timeout --signal=TERM --kill-after=10s "*)
    last=${last#* sh -c }
    eval "last=$last"
    ;;
esac
exec sh -c "$last"
`)
	runner := &Runner{SSHBinary: script}
	parent := filepath.Join(dir, "target")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	remotePath := filepath.Join(parent, "fudge.env")
	if err := os.WriteFile(remotePath, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runner.WriteFile(context.Background(), Target{SSH: "root@host"}, remotePath, []byte("secret-payload"), "not-a-mode", ""); err == nil {
		t.Fatal("expected chmod failure")
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".fudge.tmp.") {
			t.Fatalf("temp file left behind after failure: %s", entry.Name())
		}
	}
	data, err := os.ReadFile(remotePath)
	if err != nil || string(data) != "original" {
		t.Fatalf("target modified on failed write: %q err=%v", data, err)
	}
}

func TestSSHStrictHostKeyCheckingByDefault(t *testing.T) {
	t.Setenv("FUDGE_SSH_KNOWN_HOSTS", "")
	t.Setenv("FUDGE_SSH_STRICT", "")
	t.Setenv("FUDGE_SSH_IDENTITY", "")
	t.Setenv("FUDGE_SSH_ALLOW_AGENT", "")
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\"; done\n")
	runner := &Runner{SSHBinary: script}
	result, err := runner.Run(context.Background(), Target{SSH: "root@host"}, "true", nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, want := range []string{
		"StrictHostKeyChecking=yes",
		"ForwardAgent=no",
		"ClearAllForwardings=yes",
		"ControlMaster=no",
		"IdentitiesOnly=yes",
	} {
		if !strings.Contains(result.Stdout, want) {
			t.Fatalf("ssh args missing %s:\n%s", want, result.Stdout)
		}
	}
	if strings.Contains(result.Stdout, "UserKnownHostsFile=") {
		t.Fatalf("ssh args unexpectedly overrode system known_hosts:\n%s", result.Stdout)
	}
	agentResult, err := runner.Run(context.Background(), Target{SSH: "root@host", StrictHostKeys: false}, "true", nil)
	if err != nil {
		t.Fatalf("run with explicit false StrictHostKeys: %v", err)
	}
	if !strings.Contains(agentResult.Stdout, "StrictHostKeyChecking=yes") {
		t.Fatalf("StrictHostKeys=false weakened host key checking:\n%s", agentResult.Stdout)
	}
	t.Setenv("FUDGE_SSH_ALLOW_AGENT", "1")
	agentResult, err = runner.Run(context.Background(), Target{SSH: "root@host"}, "true", nil)
	if err != nil {
		t.Fatalf("run with agent opt-in: %v", err)
	}
	if strings.Contains(agentResult.Stdout, "IdentitiesOnly=yes") {
		t.Fatalf("agent opt-in still forced IdentitiesOnly=yes:\n%s", agentResult.Stdout)
	}
}

func TestWritePinnedKnownHosts(t *testing.T) {
	t.Parallel()
	path, cleanup, err := WritePinnedKnownHosts("10.210.6.1 ssh-ed25519 AAAA\necdsa-sha2-nistp256 a2V5ZGF0YQ== comment", "host-b")
	if err != nil {
		t.Fatalf("write pinned known hosts: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat pinned known hosts: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("pinned known hosts mode = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pinned known hosts: %v", err)
	}
	content := string(data)
	for _, want := range []string{
		"10.210.6.1 ssh-ed25519 AAAA\n",
		"host-b ssh-ed25519 AAAA\n",
		"host-b ecdsa-sha2-nistp256 a2V5ZGF0YQ== comment\n",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("pinned known hosts missing %q:\n%s", want, content)
		}
	}
	cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("cleanup left pinned known hosts file: %v", err)
	}
}

// Spec: CFG-010, COORD-007
func TestWritePinnedKnownHostsHostFirstPortsAndFallback(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		hostKey string
		target  string
		want    []string
		lines   int
	}{
		{
			name:    "hostname host-first",
			hostKey: "ssh-gateway.example.com ssh-ed25519 AAAA",
			target:  "root@ssh-gateway.example.com",
			want:    []string{"ssh-gateway.example.com ssh-ed25519 AAAA"},
			lines:   1,
		},
		{
			name:    "wireguard pin with public operator target",
			hostKey: "10.210.6.1 ssh-ed25519 AAAA",
			target:  "root@203.0.113.5",
			want:    []string{"10.210.6.1 ssh-ed25519 AAAA", "203.0.113.5 ssh-ed25519 AAAA"},
			lines:   2,
		},
		{
			name:    "non-22 IPv4 target",
			hostKey: "ssh-ed25519 AAAA",
			target:  "root@10.0.0.5:2222",
			want:    []string{"[10.0.0.5]:2222 ssh-ed25519 AAAA"},
			lines:   1,
		},
		{
			name:    "non-22 hostname fallback",
			hostKey: "10.210.6.1 ssh-ed25519 AAAA",
			target:  "root@host-b.example:2222",
			want:    []string{"10.210.6.1 ssh-ed25519 AAAA", "[host-b.example]:2222 ssh-ed25519 AAAA"},
			lines:   2,
		},
		{
			name:    "IPv6 configured and target",
			hostKey: "fdcc::1 ssh-ed25519 AAAA",
			target:  "root@[fdcc::1]:2222",
			want:    []string{"fdcc::1 ssh-ed25519 AAAA", "[fdcc::1]:2222 ssh-ed25519 AAAA"},
			lines:   2,
		},
		{
			name:    "ssh-keyscan mixed lines",
			hostKey: "ssh-gateway.example.com ssh-ed25519 AAAA\n[fdcc::1]:2222 rsa-sha2-512 a2V5ZGF0YQ== comment",
			target:  "root@ssh-gateway.example.com:2222",
			want: []string{
				"ssh-gateway.example.com ssh-ed25519 AAAA",
				"[ssh-gateway.example.com]:2222 ssh-ed25519 AAAA",
				"[fdcc::1]:2222 rsa-sha2-512 a2V5ZGF0YQ== comment",
				"[ssh-gateway.example.com]:2222 rsa-sha2-512 a2V5ZGF0YQ== comment",
			},
			lines: 4,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path, cleanup, err := WritePinnedKnownHostsInDir(t.TempDir(), tc.hostKey, tc.target)
			if err != nil {
				t.Fatalf("write pinned known hosts: %v", err)
			}
			defer cleanup()
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			content := strings.TrimSuffix(string(data), "\n")
			lines := strings.Split(content, "\n")
			if len(lines) != tc.lines {
				t.Fatalf("pinned known hosts lines = %d, want %d:\n%s", len(lines), tc.lines, content)
			}
			lineSet := map[string]bool{}
			for _, line := range lines {
				lineSet[line] = true
			}
			for _, want := range tc.want {
				if !lineSet[want] {
					t.Fatalf("pinned known hosts missing %q:\n%s", want, content)
				}
			}
		})
	}
}

func TestWritePinnedKnownHostsRejectsMalformedInput(t *testing.T) {
	t.Parallel()
	for _, hostKey := range []string{
		"", "   ", "# only comment", "not-a-key", "10.210.6.1 ssh-ed25519",
		"ssh-ed25519 !!!", "10.210.6.1 ssh-ed25519 AAAA\nbad",
		"* ssh-ed25519 AAAA", "!host.example ssh-ed25519 AAAA", "@cert-authority ssh-ed25519 AAAA",
		"host.example,other ssh-ed25519 AAAA", "[10.0.0.5]:0 ssh-ed25519 AAAA",
		"[fdcc::1] ssh-ed25519 AAAA", "rsa-sha2-256 AAAA",
		"ssh-rsa a2V5ZGF0YQ==", "ssh-dss a2V5ZGF0YQ==", "ecdsa-sha2-nistp384 a2V5ZGF0YQ==",
		"sk-ssh-ed25519@openssh.com a2V5ZGF0YQ==", "sk-ecdsa-sha2-nistp256@openssh.com a2V5ZGF0YQ==",
	} {
		if _, _, err := WritePinnedKnownHosts(hostKey, "root@host-b"); err == nil {
			t.Errorf("host_key %q accepted", hostKey)
		}
	}
}

func TestWritePinnedKnownHostsRejectsEmptyAndPatternHosts(t *testing.T) {
	t.Parallel()
	for _, hosts := range [][]string{
		nil,
		{""},
		{"*"},
		{"host?"},
		{"host,other"},
		{"!host"},
	} {
		if _, _, err := WritePinnedKnownHosts("ssh-ed25519 AAAA", hosts...); err == nil {
			t.Errorf("hosts %v accepted", hosts)
		}
	}
}

func TestSSHTestOverridesRequireE2ETestMode(t *testing.T) {
	t.Setenv("FUDGE_E2E_TEST_MODE", "")
	t.Setenv("FUDGE_SSH_BIN", "/tmp/custom-ssh")
	t.Setenv("FAKE_EVENT_LOG", "/tmp/event")
	t.Setenv("FUDGE_REMOTE_CONFIG_DIR", "/tmp/remote")
	runner := NewRunner()
	if runner.SSHBinary != "ssh" {
		t.Fatalf("SSH binary without test mode = %q", runner.SSHBinary)
	}
	env := strings.Join(sshEnvironment(), "\n")
	if strings.Contains(env, "FUDGE_SSH_BIN=") || strings.Contains(env, "FAKE_EVENT_LOG=") || strings.Contains(env, "FUDGE_REMOTE_CONFIG_DIR=") {
		t.Fatalf("test overrides forwarded without test mode:\n%s", env)
	}
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	runner = NewRunner()
	env = strings.Join(sshEnvironment(), "\n")
	if testmode.Enabled() {
		if runner.SSHBinary != "/tmp/custom-ssh" {
			t.Fatalf("SSH binary with test mode = %q", runner.SSHBinary)
		}
		for _, want := range []string{"FUDGE_SSH_BIN=/tmp/custom-ssh", "FAKE_EVENT_LOG=/tmp/event", "FUDGE_REMOTE_CONFIG_DIR=/tmp/remote"} {
			if !strings.Contains(env, want) {
				t.Fatalf("test mode environment missing %q:\n%s", want, env)
			}
		}
	} else {
		if runner.SSHBinary != "ssh" {
			t.Fatalf("production build honored FUDGE_SSH_BIN = %q", runner.SSHBinary)
		}
		if strings.Contains(env, "FUDGE_SSH_BIN=") || strings.Contains(env, "FAKE_EVENT_LOG=") || strings.Contains(env, "FUDGE_REMOTE_CONFIG_DIR=") {
			t.Fatalf("production build forwarded test overrides:\n%s", env)
		}
	}
}

func TestSSHStrictHostKeyCheckingWhenKnownHostsSet(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\"; done\n")
	runner := &Runner{SSHBinary: script}
	result, err := runner.Run(context.Background(), Target{SSH: "root@host", KnownHostsFile: "/tmp/pinned-known-hosts"}, "true", nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, want := range []string{"UserKnownHostsFile=/tmp/pinned-known-hosts", "StrictHostKeyChecking=yes"} {
		if !strings.Contains(result.Stdout, want) {
			t.Fatalf("ssh args missing %q:\n%s", want, result.Stdout)
		}
	}
}
