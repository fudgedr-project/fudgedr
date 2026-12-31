package dockerx

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

// Client invokes the local Docker CLI (over /var/run/docker.sock).
type Client struct {
	Binary string
	// RunFunc replaces invoking the docker binary when non-nil.
	RunFunc TestRunFunc
	// StartExecFunc replaces starting a streaming docker exec when non-nil.
	StartExecFunc TestStartExecFunc
	// StartInteractiveFunc replaces starting an interactive docker exec when non-nil.
	StartInteractiveFunc TestStartInteractiveFunc
}

// TestRunFunc replaces invoking the Docker CLI in tests.
type TestRunFunc func(ctx context.Context, args []string, stdin io.Reader) (Result, error)

// TestStartExecFunc replaces starting a streaming docker exec in tests.
// It returns the stdout stream and a wait function yielding the result.
type TestStartExecFunc func(ctx context.Context, args []string, stdin io.Reader) (io.ReadCloser, func() (Result, error), error)

// TestStartInteractiveFunc replaces starting a line-oriented docker exec in tests.
// It receives a stderr writer and returns the stdin writer, stdout reader, and a
// wait function yielding the result.
type TestStartInteractiveFunc func(ctx context.Context, args []string, stderr io.Writer) (io.WriteCloser, io.Reader, func() (Result, error), error)

// New returns a Docker client using FUDGE_DOCKER_BIN in e2e test mode or docker.
func New() *Client {
	binary := "docker"
	if testmode.Enabled() {
		if override := os.Getenv("FUDGE_DOCKER_BIN"); override != "" {
			binary = override
		}
	}
	return &Client{Binary: binary}
}

// Result is command output and exit status. RawStdout is unredacted bounded stdout
// for programmatic parsing; Stdout and Stderr are redacted diagnostics.
type Result struct {
	RawStdout string
	RawStderr string
	Stdout    string
	Stderr    string
	ExitCode  int
}

const (
	maxCapturedOutputBytes = 4 << 20
	outputTruncationMarker = "\n... [truncated] ...\n"
)

var errOutputOverflow = errors.New("bounded output overflow")

type boundedBuffer struct {
	limit          int
	headLimit      int
	tailLimit      int
	head           bytes.Buffer
	tail           []byte
	tailStart      int
	tailLen        int
	total          int64
	truncated      bool
	failOnOverflow bool
}

func newBoundedBuffer(limit int) *boundedBuffer {
	headLimit := (limit + 1) / 2
	tailLimit := limit - headLimit
	return &boundedBuffer{limit: limit, headLimit: headLimit, tailLimit: tailLimit}
}

func newOverflowFailingBuffer(limit int) *boundedBuffer {
	buffer := newBoundedBuffer(limit)
	buffer.failOnOverflow = true
	return buffer
}

func (b *boundedBuffer) Write(data []byte) (int, error) {
	written := len(data)
	if written == 0 {
		return 0, nil
	}
	b.total += int64(written)
	if room := b.headLimit - b.head.Len(); room > 0 {
		take := written
		if take > room {
			take = room
		}
		_, _ = b.head.Write(data[:take])
		data = data[take:]
	}
	if len(data) > 0 {
		b.appendTail(data)
	}
	if b.total > int64(b.limit) {
		b.truncated = true
		if b.failOnOverflow {
			return written, errOutputOverflow
		}
	}
	return written, nil
}

func (b *boundedBuffer) ensureTailCapacity(required int) {
	if required > b.tailLimit {
		required = b.tailLimit
	}
	if required <= len(b.tail) {
		return
	}
	if b.tail == nil {
		initial := max(required, 4096)
		if initial > b.tailLimit {
			initial = b.tailLimit
		}
		b.tail = make([]byte, initial)
		return
	}
	newCapacity := len(b.tail) * 2
	for newCapacity < required {
		newCapacity *= 2
	}
	if newCapacity > b.tailLimit {
		newCapacity = b.tailLimit
	}
	ordered := b.tailBytes()
	grown := make([]byte, newCapacity)
	copy(grown, ordered)
	b.tail = grown
	b.tailStart = 0
	b.tailLen = len(ordered)
}

func (b *boundedBuffer) appendTail(data []byte) {
	if b.tailLimit <= 0 || len(data) == 0 {
		return
	}
	if len(data) >= b.tailLimit {
		if len(b.tail) < b.tailLimit {
			b.tail = make([]byte, b.tailLimit)
		}
		copy(b.tail, data[len(data)-b.tailLimit:])
		b.tailStart = 0
		b.tailLen = b.tailLimit
		return
	}
	b.ensureTailCapacity(b.tailLen + len(data))
	capacity := len(b.tail)
	if capacity == 0 {
		return
	}
	end := (b.tailStart + b.tailLen) % capacity
	first := copy(b.tail[end:], data)
	if first < len(data) {
		copy(b.tail, data[first:])
	}
	b.tailLen += len(data)
	if b.tailLen > b.tailLimit {
		overflow := b.tailLen - b.tailLimit
		b.tailStart = (b.tailStart + overflow) % capacity
		b.tailLen = b.tailLimit
	}
}

func (b *boundedBuffer) tailBytes() []byte {
	if b.tailLen == 0 {
		return nil
	}
	if b.tailStart == 0 {
		return b.tail[:b.tailLen]
	}
	ordered := make([]byte, b.tailLen)
	first := copy(ordered, b.tail[b.tailStart:])
	copy(ordered[first:], b.tail[:b.tailLen-first])
	return ordered
}

func (b *boundedBuffer) String() string {
	head := b.head.String()
	tail := b.tailBytes()
	if b.total <= int64(b.limit) {
		if len(tail) == 0 {
			return head
		}
		return head + string(tail)
	}
	if b.limit <= len(outputTruncationMarker) {
		return outputTruncationMarker[:b.limit]
	}
	available := b.limit - len(head) - len(outputTruncationMarker)
	if available < 0 {
		head = head[:max(0, b.limit-len(outputTruncationMarker))]
		available = b.limit - len(head) - len(outputTruncationMarker)
	}
	if len(tail) > available {
		tail = tail[len(tail)-available:]
	}
	return head + outputTruncationMarker + string(tail)
}

var dockerEnvironmentAllowlist = []string{
	"PATH", "HOME", "TMPDIR", "DOCKER_HOST", "DOCKER_CONFIG", "XDG_RUNTIME_DIR", "LANG", "LC_ALL",
}

func dockerEnvironment() []string {
	names := dockerEnvironmentAllowlist
	var prefixes []string
	if testmode.Enabled() {
		names = append(append([]string{}, names...), "GORACE")
		prefixes = []string{"FAKE_"}
	}
	return sign.SubprocessEnvironment(names, prefixes)
}

// Run executes docker with args.
func (c *Client) Run(ctx context.Context, args []string, stdin []byte) (Result, error) {
	var input io.Reader
	if stdin != nil {
		input = bytes.NewReader(stdin)
	}
	return c.runWithInput(ctx, args, input)
}

// RunWithInput executes docker with a streaming stdin reader.
func (c *Client) RunWithInput(ctx context.Context, args []string, stdin io.Reader) (Result, error) {
	return c.runWithInput(ctx, args, stdin)
}

func (c *Client) runWithInput(ctx context.Context, args []string, stdin io.Reader) (Result, error) {
	if c.RunFunc != nil {
		result, err := c.RunFunc(ctx, args, stdin)
		if err != nil {
			return result, err
		}
		result.Stdout = sign.RedactDefault(result.RawStdout)
		result.Stderr = sign.RedactDefault(result.RawStderr)
		return result, nil
	}
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = dockerEnvironment()
	if stdin != nil {
		cmd.Stdin = stdin
	}
	stdout := newOverflowFailingBuffer(maxCapturedOutputBytes)
	stderr := newBoundedBuffer(maxCapturedOutputBytes)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	rawStdout := stdout.String()
	rawStderr := stderr.String()
	result := Result{
		RawStdout: rawStdout,
		RawStderr: rawStderr,
		Stdout:    sign.RedactDefault(rawStdout),
		Stderr:    sign.RedactDefault(rawStderr),
	}
	if ctx.Err() != nil {
		return result, fmt.Errorf("docker %v: command canceled: %w", args, ctx.Err())
	}
	exitErr, isExitError := err.(*exec.ExitError)
	if isExitError {
		result.ExitCode = exitErr.ExitCode()
	}
	if stdout.truncated {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker %v: captured output truncated at %d bytes", args, maxCapturedOutputBytes)))
	}
	if err == nil || isExitError {
		return result, nil
	}
	return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker %v: %v", args, err)))
}

// MustRun runs docker and fails on nonzero exit.
func (c *Client) MustRun(ctx context.Context, args []string, stdin []byte) (Result, error) {
	result, err := c.Run(ctx, args, stdin)
	if err != nil {
		return result, err
	}
	if result.ExitCode != 0 {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker %s failed (exit %d): %s", strings.Join(args, " "), result.ExitCode, strings.TrimSpace(result.Stderr))))
	}
	return result, nil
}

// ContainerInspect is the subset of Docker inspect used by drivers.
type ContainerInspect struct {
	ID     string `json:"Id"`
	Name   string `json:"Name"`
	Config struct {
		Image  string            `json:"Image"`
		Env    []string          `json:"Env"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	State struct {
		Running bool   `json:"Running"`
		Status  string `json:"Status"`
	} `json:"State"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
	} `json:"Mounts"`
}

// InspectContainer returns container details.
func (c *Client) InspectContainer(ctx context.Context, id string) (*ContainerInspect, error) {
	result, err := c.MustRun(ctx, []string{"inspect", id}, nil)
	if err != nil {
		return nil, err
	}
	var entries []ContainerInspect
	if err := json.Unmarshal([]byte(result.RawStdout), &entries); err != nil {
		return nil, fmt.Errorf("parse docker inspect: %w", err)
	}
	if len(entries) != 1 {
		return nil, fmt.Errorf("docker inspect returned %d entries", len(entries))
	}
	entries[0].Name = strings.TrimPrefix(entries[0].Name, "/")
	return &entries[0], nil
}

// EnvValue returns a container environment value.
func (c *ContainerInspect) EnvValue(key string) string {
	prefix := key + "="
	for _, entry := range c.Config.Env {
		if strings.HasPrefix(entry, prefix) {
			return strings.TrimPrefix(entry, prefix)
		}
	}
	return ""
}

// VolumeInspect is the subset of Docker volume inspect used by drivers.
type VolumeInspect struct {
	Name       string            `json:"Name"`
	Driver     string            `json:"Driver"`
	Mountpoint string            `json:"Mountpoint"`
	Labels     map[string]string `json:"Labels"`
}

// InspectVolume resolves a Docker volume by name.
func (c *Client) InspectVolume(ctx context.Context, name string) (*VolumeInspect, error) {
	result, err := c.MustRun(ctx, []string{"volume", "inspect", name}, nil)
	if err != nil {
		return nil, err
	}
	var entries []VolumeInspect
	if err := json.Unmarshal([]byte(result.RawStdout), &entries); err != nil {
		return nil, fmt.Errorf("parse docker volume inspect: %w", err)
	}
	if len(entries) != 1 {
		return nil, fmt.Errorf("docker volume inspect returned %d entries", len(entries))
	}
	return &entries[0], nil
}

// Exec runs a command inside a container. Credentials stay in container env; never pass secrets in argv.
func (c *Client) Exec(ctx context.Context, containerID string, argv []string, stdin []byte) (Result, error) {
	var input io.Reader
	if stdin != nil {
		input = bytes.NewReader(stdin)
	}
	return c.ExecWithInput(ctx, containerID, argv, input)
}

// ExecWithInput runs a command inside a container, streaming stdin from reader.
func (c *Client) ExecWithInput(ctx context.Context, containerID string, argv []string, stdin io.Reader) (Result, error) {
	args := append([]string{"exec", "-i", containerID}, argv...)
	return c.runWithInput(ctx, args, stdin)
}

// ExecCapture runs a command inside a container and captures raw stdout up to limit bytes.
// Output exceeding the limit fails closed instead of being truncated.
func (c *Client) ExecCapture(ctx context.Context, containerID string, argv []string, limit int) (Result, error) {
	if limit <= 0 {
		return Result{}, fmt.Errorf("docker exec capture limit must be positive")
	}
	args := append([]string{"exec", "-i", containerID}, argv...)
	if c.RunFunc != nil {
		result, err := c.RunFunc(ctx, args, nil)
		if err != nil {
			return result, err
		}
		if len(result.RawStdout) > limit {
			return result, fmt.Errorf("docker exec %s: captured stdout exceeded %d bytes", containerID, limit)
		}
		result.Stdout = sign.RedactDefault(result.RawStdout)
		result.Stderr = sign.RedactDefault(result.RawStderr)
		return result, nil
	}
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = dockerEnvironment()
	stdout := newOverflowFailingBuffer(limit)
	stderr := newBoundedBuffer(maxCapturedOutputBytes)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	rawStdout := stdout.String()
	rawStderr := stderr.String()
	result := Result{
		RawStdout: rawStdout,
		RawStderr: rawStderr,
		Stdout:    sign.RedactDefault(rawStdout),
		Stderr:    sign.RedactDefault(rawStderr),
	}
	if ctx.Err() != nil {
		return result, fmt.Errorf("docker exec %s: command canceled: %w", containerID, ctx.Err())
	}
	exitErr, isExitError := err.(*exec.ExitError)
	if isExitError {
		result.ExitCode = exitErr.ExitCode()
	}
	if stdout.truncated {
		return result, fmt.Errorf("docker exec %s: captured stdout exceeded %d bytes", containerID, limit)
	}
	if err == nil || isExitError {
		return result, nil
	}
	return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker exec %s: %v", containerID, err)))
}

// ExecStream is a running docker exec with streamed stdout.
type ExecStream struct {
	cmd    *exec.Cmd
	Stdout io.ReadCloser
	stderr *boundedBuffer
	wait   func() (Result, error)
}

// StartExec starts a command inside a container and exposes its stdout stream.
// Stdout uses an OS pipe owned by the stream: Wait never closes the read end, so
// callers may drain stdout before or concurrently with Wait without losing bytes.
func (c *Client) StartExec(ctx context.Context, containerID string, argv []string, stdin io.Reader) (*ExecStream, error) {
	args := append([]string{"exec", "-i", containerID}, argv...)
	if c.StartExecFunc != nil {
		stdout, wait, err := c.StartExecFunc(ctx, args, stdin)
		if err != nil {
			return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker exec %s start: %v", containerID, err)))
		}
		return &ExecStream{Stdout: stdout, stderr: newBoundedBuffer(maxCapturedOutputBytes), wait: wait}, nil
	}
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = dockerEnvironment()
	if stdin != nil {
		cmd.Stdin = stdin
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker exec stdout pipe: %v", err)))
	}
	stream := &ExecStream{cmd: cmd, Stdout: reader, stderr: newBoundedBuffer(maxCapturedOutputBytes)}
	cmd.Stdout = writer
	cmd.Stderr = stream.stderr
	if err := cmd.Start(); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker exec %s start: %v", containerID, err)))
	}
	// Close the parent's copy of the write end; the child owns the remaining fd and
	// closing it on exit produces EOF for the reader.
	_ = writer.Close()
	return stream, nil
}

// Wait waits for the exec to finish and returns captured stderr and exit code.
// It does not close Stdout; callers drain or close Stdout themselves.
func (s *ExecStream) Wait() (Result, error) {
	if s.wait != nil {
		return s.wait()
	}
	err := s.cmd.Wait()
	result := Result{Stderr: sign.RedactDefault(s.stderr.String())}
	if err == nil {
		return result, nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		result.ExitCode = exitErr.ExitCode()
		return result, nil
	}
	return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker exec wait: %v", err)))
}

// InteractiveExec is a running docker exec with line-oriented stdin/stdout.
type InteractiveExec struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stdout   *bufio.Reader
	stderr   *boundedBuffer
	waited   bool
	exitCode int
	wait     func() (Result, error)
}

// StartInteractiveExec starts a docker exec whose stdin can be written and stdout read line by line.
func (c *Client) StartInteractiveExec(ctx context.Context, containerID string, argv []string) (*InteractiveExec, error) {
	args := append([]string{"exec", "-i", containerID}, argv...)
	if c.StartInteractiveFunc != nil {
		stderr := newBoundedBuffer(maxCapturedOutputBytes)
		stdin, stdout, wait, err := c.StartInteractiveFunc(ctx, args, stderr)
		if err != nil {
			return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker exec %s start: %v", containerID, err)))
		}
		return &InteractiveExec{
			stdin: stdin, stdout: bufio.NewReader(stdout),
			stderr: stderr, wait: wait,
		}, nil
	}
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = dockerEnvironment()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker exec stdin pipe: %v", err)))
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker exec stdout pipe: %v", err)))
	}
	stream := &InteractiveExec{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout), stderr: newBoundedBuffer(maxCapturedOutputBytes)}
	cmd.Stderr = stream.stderr
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker exec %s start: %v", containerID, err)))
	}
	return stream, nil
}

// WriteLine sends one line to the interactive command's stdin.
func (e *InteractiveExec) WriteLine(line string) error {
	if e.stdin == nil {
		return fmt.Errorf("interactive exec stdin is closed")
	}
	_, err := io.WriteString(e.stdin, line+"\n")
	return err
}

// ReadLine reads one raw line from the interactive command's stdout for parsing.
func (e *InteractiveExec) ReadLine() (string, error) {
	line, err := e.stdout.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if err != nil {
		return line, err
	}
	return line, nil
}

// RedactedLine reads one line and returns it redacted for diagnostics.
func (e *InteractiveExec) RedactedLine() (string, error) {
	line, err := e.ReadLine()
	return sign.RedactDefault(line), err
}

// Stderr returns captured stderr; valid after Close.
func (e *InteractiveExec) Stderr() string { return sign.RedactDefault(e.stderr.String()) }

// Close closes stdin and waits for the command to exit.
func (e *InteractiveExec) Close() error {
	if e.stdin != nil {
		_ = e.stdin.Close()
		e.stdin = nil
	}
	if e.waited {
		return nil
	}
	e.waited = true
	if e.wait != nil {
		result, err := e.wait()
		if err != nil {
			return err
		}
		e.exitCode = result.ExitCode
		if result.ExitCode != 0 {
			return fmt.Errorf("interactive exec failed (exit %d): %s", e.exitCode, strings.TrimSpace(sign.RedactDefault(result.Stderr)))
		}
		return nil
	}
	err := e.cmd.Wait()
	if err == nil {
		e.exitCode = 0
		return nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		e.exitCode = exitErr.ExitCode()
		return fmt.Errorf("interactive exec failed (exit %d): %s", e.exitCode, strings.TrimSpace(e.Stderr()))
	}
	return fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker exec wait: %v", err)))
}

// ExecMust runs a command inside a container and fails on nonzero exit.
func (c *Client) ExecMust(ctx context.Context, containerID string, argv []string, stdin []byte) (Result, error) {
	result, err := c.Exec(ctx, containerID, argv, stdin)
	if err != nil {
		return result, err
	}
	if result.ExitCode != 0 {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("docker exec %s failed (exit %d): %s", strings.Join(argv, " "), result.ExitCode, strings.TrimSpace(result.Stderr))))
	}
	return result, nil
}

// ExecShell runs a POSIX shell script inside the container (variables expand from container env).
func (c *Client) ExecShell(ctx context.Context, containerID, script string, stdin []byte) (Result, error) {
	return c.Exec(ctx, containerID, []string{"sh", "-c", script}, stdin)
}

// ContainerRunning reports whether a container exists and is running.
func (c *Client) ContainerRunning(ctx context.Context, id string) (bool, error) {
	info, err := c.InspectContainer(ctx, id)
	if err != nil {
		return false, err
	}
	return info.State.Running, nil
}

// ListContainersByLabel returns container IDs matching a label.
func (c *Client) ListContainersByLabel(ctx context.Context, label string) ([]string, error) {
	result, err := c.MustRun(ctx, []string{"ps", "-a", "--filter", "label=" + label, "--format", "{{.ID}}"}, nil)
	if err != nil {
		return nil, err
	}
	return splitLines(result.RawStdout), nil
}

// ListVolumesByLabel returns volume names matching a label.
func (c *Client) ListVolumesByLabel(ctx context.Context, label string) ([]string, error) {
	result, err := c.MustRun(ctx, []string{"volume", "ls", "--filter", "label=" + label, "-q"}, nil)
	if err != nil {
		return nil, err
	}
	return splitLines(result.RawStdout), nil
}

// RemoveContainer force-removes a container.
func (c *Client) RemoveContainer(ctx context.Context, id string) error {
	_, err := c.MustRun(ctx, []string{"rm", "-f", id}, nil)
	return err
}

// RemoveVolume removes a Docker volume.
func (c *Client) RemoveVolume(ctx context.Context, name string) error {
	_, err := c.MustRun(ctx, []string{"volume", "rm", "-f", name}, nil)
	return err
}

// PullImage pulls an image.
func (c *Client) PullImage(ctx context.Context, image string) error {
	_, err := c.MustRun(ctx, []string{"pull", image}, nil)
	return err
}

// ImageExists reports whether an image is present locally.
func (c *Client) ImageExists(ctx context.Context, image string) (bool, error) {
	result, err := c.Run(ctx, []string{"image", "inspect", image}, nil)
	if err != nil {
		return false, err
	}
	return result.ExitCode == 0, nil
}

// VolumeCreate creates a labeled Docker volume and returns its name.
func (c *Client) VolumeCreate(ctx context.Context, name string, labels []string) error {
	args := []string{"volume", "create"}
	for _, label := range labels {
		args = append(args, "--label", label)
	}
	args = append(args, name)
	_, err := c.MustRun(ctx, args, nil)
	return err
}

// ContainerRun starts a detached container and returns its ID.
func (c *Client) ContainerRun(ctx context.Context, args []string) (string, error) {
	result, err := c.MustRun(ctx, append([]string{"run", "-d"}, args...), nil)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(result.RawStdout), nil
}

func splitLines(value string) []string {
	lines := []string{}
	for _, line := range strings.Split(value, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	return lines
}
