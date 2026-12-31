package dockerx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "fudge-dockerx-large-output" {
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("x"), 5_000_000))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func writeScript(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "docker")
	// Write through a child process so parallel tests never inherit an open
	// writable descriptor to the script and hit ETXTBSY when they exec it.
	cmd := exec.Command("sh", "-c", `cat > "$1" && chmod 755 "$1"`, "sh", path)
	cmd.Stdin = strings.NewReader(body)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("write script: %v\n%s", err, output)
	}
	return path
}

// Spec: DRV-014
func TestDockerEnvironmentIsMinimal(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\nenv | sort\n")
	t.Setenv("FUDGE_SIGNING_PRIVATE_KEY", "docker-signing-canary-1234")
	t.Setenv("HEALTHCHECKS_API_KEY", "docker-health-canary-1234")
	t.Setenv("DOCKER_HOST", "unix:///tmp/docker.sock")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/should-not-pass.sock")
	client := &Client{Binary: script}
	result, err := client.Run(context.Background(), []string{"version"}, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	output := result.Stdout
	for _, forbidden := range []string{
		"FUDGE_SIGNING_PRIVATE_KEY", "HEALTHCHECKS_API_KEY", "docker-signing-canary-1234",
		"docker-health-canary-1234", "SSH_AUTH_SOCK",
	} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("child env leaked %q:\n%s", forbidden, output)
		}
	}
	for _, expected := range []string{"PATH=", "DOCKER_HOST=unix:///tmp/docker.sock"} {
		if !strings.Contains(output, expected) {
			t.Fatalf("child env missing %q:\n%s", expected, output)
		}
	}
}

// Spec: DRV-014
func TestExecWithInputAndStartExecStreaming(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
if [ "$1" = "exec" ] && [ "$4" = "cat" ]; then
  cat
  exit 0
fi
if [ "$1" = "exec" ] && [ "$4" = "stream" ]; then
  cat >/dev/null
  printf 'streamed-out'
  printf 'streamed-err' >&2
  exit 3
fi
exit 0
`)
	client := &Client{Binary: script}
	ctx := context.Background()
	result, err := client.ExecWithInput(ctx, "container1", []string{"cat"}, strings.NewReader("input-payload"))
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if result.Stdout != "input-payload" {
		t.Fatalf("exec stdout = %q", result.Stdout)
	}
	stream, err := client.StartExec(ctx, "container1", []string{"stream"}, strings.NewReader("ignored"))
	if err != nil {
		t.Fatalf("start exec: %v", err)
	}
	data, err := io.ReadAll(stream.Stdout)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	waitResult, err := stream.Wait()
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if string(data) != "streamed-out" {
		t.Fatalf("streamed stdout = %q", string(data))
	}
	if waitResult.Stderr != "streamed-err" || waitResult.ExitCode != 3 {
		t.Fatalf("wait result = %+v", waitResult)
	}
}

func TestStartExecSlowConsumerReceivesAllOutput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
if [ "$1" = "exec" ] && [ "$4" = "slow" ]; then
  head -c 262144 /dev/zero | tr '\0' 'x'
  exit 0
fi
exit 0
`)
	client := &Client{Binary: script}
	stream, err := client.StartExec(context.Background(), "container1", []string{"slow"}, nil)
	if err != nil {
		t.Fatalf("start exec: %v", err)
	}
	waitCh := make(chan struct {
		result Result
		err    error
	}, 1)
	go func() {
		result, waitErr := stream.Wait()
		waitCh <- struct {
			result Result
			err    error
		}{result: result, err: waitErr}
	}()
	var output bytes.Buffer
	buffer := make([]byte, 1024)
	for {
		n, readErr := stream.Stdout.Read(buffer)
		if n > 0 {
			output.Write(buffer[:n])
			time.Sleep(100 * time.Microsecond)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			t.Fatalf("read stdout: %v", readErr)
		}
	}
	waited := <-waitCh
	if waited.err != nil || waited.result.ExitCode != 0 {
		t.Fatalf("wait result = %+v err=%v", waited.result, waited.err)
	}
	if output.Len() != 262144 {
		t.Fatalf("slow consumer got %d bytes, want 262144", output.Len())
	}
	if strings.Trim(output.String(), "x") != "" {
		t.Fatal("slow consumer got corrupted output")
	}
}

// Spec: TST-013
func TestDockerErrorRedacted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	canary := "docker-stderr-secret-canary-66bb"
	sign.RegisterSecrets([]string{canary})
	script := writeScript(t, dir, "#!/bin/sh\necho 'boom "+canary+"' >&2\nexit 1\n")
	client := &Client{Binary: script}
	_, err := client.MustRun(context.Background(), []string{"ps"}, nil)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), canary) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("error not redacted: %v", err)
	}
}

func TestInteractiveExecReturnsRawLineAndRedactedDiagnostics(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	canary := "docker-interactive-secret-canary-11dd"
	sign.RegisterSecrets([]string{canary})
	script := writeScript(t, dir, "#!/bin/sh\nprintf 'line "+canary+"\\n'\nprintf 'line "+canary+"\\n'\nprintf 'stderr "+canary+"\\n' >&2\nexit 2\n")
	client := &Client{Binary: script}
	exec, err := client.StartInteractiveExec(context.Background(), "container1", []string{"sh"})
	if err != nil {
		t.Fatalf("start interactive exec: %v", err)
	}
	rawLine, readErr := exec.ReadLine()
	if readErr != nil {
		t.Fatalf("read line: %v", readErr)
	}
	if !strings.Contains(rawLine, canary) {
		t.Fatalf("interactive raw line was redacted: %q", rawLine)
	}
	redactedLine, redactedErr := exec.RedactedLine()
	if redactedErr != nil {
		t.Fatalf("read redacted line: %v", redactedErr)
	}
	if strings.Contains(redactedLine, canary) || !strings.Contains(redactedLine, "[REDACTED]") {
		t.Fatalf("interactive diagnostic line not redacted: %q", redactedLine)
	}
	closeErr := exec.Close()
	if closeErr == nil {
		t.Fatal("expected close error")
	}
	if strings.Contains(closeErr.Error(), canary) || !strings.Contains(closeErr.Error(), "[REDACTED]") {
		t.Fatalf("interactive close error not redacted: %v", closeErr)
	}
	stderr := exec.Stderr()
	if strings.Contains(stderr, canary) || !strings.Contains(stderr, "[REDACTED]") {
		t.Fatalf("interactive stderr not redacted: %q", stderr)
	}
}

func TestDockerStderrTruncationDoesNotFailAndPreservesJSONStdout(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
printf '{"ok":true}'
printf 'start' >&2
head -c 5000000 /dev/zero | tr '\0' 'x' >&2
printf 'end' >&2
`)
	client := &Client{Binary: script}
	result, err := client.Run(context.Background(), []string{"version"}, nil)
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

func TestExecCaptureFailsOnStdoutTruncationAndIgnoresStderrTruncation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
case "$4" in
  bigstderr)
    printf '{"ok":true}'
    head -c 5000000 /dev/zero | tr '\0' 'x' >&2
    ;;
  bigstdout)
    head -c 5000000 /dev/zero | tr '\0' 'x'
    ;;
esac
`)
	client := &Client{Binary: script}
	result, err := client.ExecCapture(context.Background(), "container", []string{"bigstderr"}, maxCapturedOutputBytes)
	if err != nil {
		t.Fatalf("stderr truncation failed ExecCapture: %v", err)
	}
	if result.RawStdout != `{"ok":true}` || len(result.RawStderr) != maxCapturedOutputBytes {
		t.Fatalf("ExecCapture result lengths stdout=%d stderr=%d", len(result.RawStdout), len(result.RawStderr))
	}
	if _, err := client.ExecCapture(context.Background(), "container", []string{"bigstdout"}, maxCapturedOutputBytes); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("stdout truncation error = %v", err)
	}
}

// Spec: BKP-003, STO-021
func TestRunWithInputRedactsAndBoundsCapturedOutput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	canary := "docker-captured-secret-canary-22ee"
	sign.RegisterSecrets([]string{canary})
	redactScript := writeScript(t, dir, "#!/bin/sh\nprintf 'out "+canary+"\\n'\nprintf 'err "+canary+"\\n' >&2\nexit 0\n")
	client := &Client{Binary: redactScript}
	result, err := client.Run(context.Background(), []string{"version"}, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if strings.Contains(result.Stdout, canary) || strings.Contains(result.Stderr, canary) {
		t.Fatalf("captured docker diagnostic output leaked secret: %+v", result)
	}
	if !strings.Contains(result.Stdout, "[REDACTED]") || !strings.Contains(result.Stderr, "[REDACTED]") {
		t.Fatalf("captured docker diagnostic output missing redaction marker: %+v", result)
	}
	if !strings.Contains(result.RawStdout, canary) {
		t.Fatalf("raw docker stdout was redacted: %+v", result)
	}
	largeClient := &Client{Binary: os.Args[0]}
	largeResult, largeErr := largeClient.RunWithInput(context.Background(), []string{"fudge-dockerx-large-output"}, strings.NewReader(""))
	if largeErr == nil || !strings.Contains(largeErr.Error(), "truncated") {
		t.Fatalf("expected truncation error, got result=%+v err=%v", largeResult, largeErr)
	}
	if len(largeResult.Stdout) != maxCapturedOutputBytes || len(largeResult.RawStdout) != maxCapturedOutputBytes {
		t.Fatalf("bounded stdout lengths = %d/%d, want %d", len(largeResult.RawStdout), len(largeResult.Stdout), maxCapturedOutputBytes)
	}
}

func TestInspectParsesRawStdoutWhenSecretCollidesWithData(t *testing.T) {
	t.Parallel()
	sign.RegisterSecrets([]string{"postgres"})
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
case "$1" in
inspect)
  printf '%s\n' '[{"Id":"cid","Name":"/db","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres","POSTGRES_PASSWORD=postgres"]},"Mounts":[{"Type":"volume","Name":"postgres_data","Source":"/var/lib/docker/volumes/postgres_data/_data","Destination":"/var/lib/postgresql/data"}]}]'
  ;;
volume)
  printf '%s\n' '[{"Name":"postgres_data","Driver":"local","Mountpoint":"/var/lib/docker/volumes/postgres_data/_data"}]'
  ;;
*)
  exit 1
  ;;
esac
`)
	client := &Client{Binary: script}
	inspect, err := client.InspectContainer(context.Background(), "cid")
	if err != nil {
		t.Fatalf("inspect container: %v", err)
	}
	if inspect.Config.Image != "postgres:16" || inspect.EnvValue("POSTGRES_USER") != "postgres" || inspect.Mounts[0].Name != "postgres_data" {
		t.Fatalf("inspect parsed redacted data: %+v", inspect)
	}
	volume, err := client.InspectVolume(context.Background(), "postgres_data")
	if err != nil {
		t.Fatalf("inspect volume: %v", err)
	}
	if volume.Name != "postgres_data" || volume.Mountpoint != "/var/lib/docker/volumes/postgres_data/_data" {
		t.Fatalf("volume inspect parsed redacted data: %+v", volume)
	}
}

func TestBoundedBufferAllocatesTailLazilyAndFailsFastOnOverflow(t *testing.T) {
	t.Parallel()
	buffer := newBoundedBuffer(maxCapturedOutputBytes)
	if len(buffer.tail) != 0 {
		t.Fatalf("new buffer eagerly allocated tail of %d bytes", len(buffer.tail))
	}
	if _, err := buffer.Write([]byte("small")); err != nil {
		t.Fatalf("write small: %v", err)
	}
	if len(buffer.tail) > 4096 || buffer.String() != "small" {
		t.Fatalf("small write tail=%d output=%q", len(buffer.tail), buffer.String())
	}

	failFast := newOverflowFailingBuffer(64)
	if len(failFast.tail) != 0 {
		t.Fatalf("fail-fast buffer eagerly allocated tail of %d bytes", len(failFast.tail))
	}
	if n, err := failFast.Write(bytes.Repeat([]byte("a"), 32)); err != nil || n != 32 {
		t.Fatalf("under-limit write n=%d err=%v", n, err)
	}
	if _, err := failFast.Write(bytes.Repeat([]byte("b"), 33)); !errors.Is(err, errOutputOverflow) {
		t.Fatalf("overflow write error = %v, want errOutputOverflow", err)
	}
	if !failFast.truncated {
		t.Fatal("overflow did not mark buffer truncated")
	}
	if got := failFast.String(); len(got) != 64 || !strings.Contains(got, outputTruncationMarker) {
		t.Fatalf("truncated output len=%d value=%q", len(got), got)
	}
}

func TestBoundedBufferPreservesHeadAndTailAcrossGrowth(t *testing.T) {
	t.Parallel()
	buffer := newBoundedBuffer(1024)
	for index := range 500 {
		chunk := []byte(strings.Repeat(string(rune('a'+index%26)), 13))
		if _, err := buffer.Write(chunk); err != nil {
			t.Fatalf("write %d: %v", index, err)
		}
	}
	output := buffer.String()
	if len(output) != 1024 || !strings.Contains(output, outputTruncationMarker) {
		t.Fatalf("output len=%d marker=%v", len(output), strings.Contains(output, outputTruncationMarker))
	}
	head, tail, found := strings.Cut(output, outputTruncationMarker)
	if !found {
		t.Fatal("missing truncation marker")
	}
	if len(head) != 512 {
		t.Fatalf("head len=%d, want 512", len(head))
	}
	lastChunk := strings.Repeat(string(rune('a'+499%26)), 13)
	if !strings.HasSuffix(tail, lastChunk) {
		t.Fatalf("tail did not preserve latest bytes: %q", tail)
	}
}
