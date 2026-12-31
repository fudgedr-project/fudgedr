package resticx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

// Repo identifies the shared restic repository and credentials.
type Repo struct {
	Endpoint      string
	Bucket        string
	Project       string
	Env           string
	AccessKey     string
	SecretKey     string
	Region        string
	Password      string
	ReadOnly      bool
	CacheDir      string
	Binary        string
	LimitUpload   int
	LimitDownload int
}

// URL returns the restic S3 repository URL.
func (r Repo) URL() string {
	endpoint := strings.TrimRight(r.Endpoint, "/")
	return fmt.Sprintf("s3:%s/%s/%s/%s/restic", endpoint, r.Bucket, r.Project, r.Env)
}

// Key is one restic repository key from `restic key list --json`.
type Key struct {
	Current  bool   `json:"current"`
	ID       string `json:"id"`
	UserName string `json:"userName"`
	HostName string `json:"hostName"`
	Created  string `json:"created,omitempty"`
}

// Client runs restic commands.
type Client struct {
	Repo Repo
	// RunFunc replaces invoking the restic binary when non-nil.
	RunFunc TestRunFunc
}

// TestRunFunc replaces invoking the restic CLI in tests. It receives the full
// argument list, stdin, inherited files, and output writers, and returns the
// process exit code.
type TestRunFunc func(ctx context.Context, args []string, stdin io.Reader, extraFiles []*os.File, stdout, stderr io.Writer) (int, error)

// New creates a restic client.
func New(repo Repo) *Client {
	if repo.Region == "" {
		repo.Region = "us-east-1"
	}
	if repo.Binary == "" && testmode.Enabled() {
		repo.Binary = os.Getenv("FUDGE_RESTIC_BIN")
	}
	if repo.Binary == "" {
		repo.Binary = "restic"
	}
	return &Client{Repo: repo}
}

const maxCapturedOutputBytes = 4 << 20

const maxSnapshotLineBytes = 1 << 20

type boundedBuffer struct {
	buffer    bytes.Buffer
	limit     int
	truncated bool
}

func newBoundedBuffer(limit int) *boundedBuffer {
	return &boundedBuffer{limit: limit}
}

func (b *boundedBuffer) Write(data []byte) (int, error) {
	remaining := b.limit - b.buffer.Len()
	if remaining > 0 {
		if len(data) <= remaining {
			_, _ = b.buffer.Write(data)
		} else {
			_, _ = b.buffer.Write(data[:remaining])
			b.truncated = true
		}
	} else if len(data) > 0 {
		b.truncated = true
	}
	return len(data), nil
}

func (b *boundedBuffer) String() string { return b.buffer.String() }

type snapshotIDCollector struct {
	pending    []byte
	snapshotID string
	discarding bool
}

func (c *snapshotIDCollector) Write(data []byte) (int, error) {
	total := len(data)
	for len(data) > 0 {
		if c.discarding {
			index := bytes.IndexByte(data, '\n')
			if index < 0 {
				return total, nil
			}
			c.discarding = false
			data = data[index+1:]
			continue
		}
		index := bytes.IndexByte(data, '\n')
		if index >= 0 {
			if len(c.pending)+index <= maxSnapshotLineBytes {
				c.pending = append(c.pending, data[:index]...)
				c.observeLine(c.pending)
			}
			c.pending = c.pending[:0]
			data = data[index+1:]
			continue
		}
		if len(c.pending)+len(data) > maxSnapshotLineBytes {
			c.pending = c.pending[:0]
			c.discarding = true
			return total, nil
		}
		c.pending = append(c.pending, data...)
		data = nil
	}
	return total, nil
}

func (c *snapshotIDCollector) Finish() {
	if len(c.pending) == 0 {
		return
	}
	c.observeLine(c.pending)
	c.pending = c.pending[:0]
}

func (c *snapshotIDCollector) observeLine(line []byte) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return
	}
	var message struct {
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal(trimmed, &message); err == nil && message.SnapshotID != "" {
		c.snapshotID = message.SnapshotID
	}
}

// ValidateHexID rejects any restic snapshot or key ID that is not 8-64
// lowercase hexadecimal characters, preventing option injection and
// whitespace/control-character smuggling into restic argv.
func ValidateHexID(id string) error {
	if len(id) < 8 || len(id) > 64 {
		return fmt.Errorf("invalid restic snapshot/key ID %q: must be 8-64 lowercase hexadecimal characters", id)
	}
	for index := range len(id) {
		character := id[index]
		if (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') {
			continue
		}
		return fmt.Errorf("invalid restic snapshot/key ID %q: must be 8-64 lowercase hexadecimal characters", id)
	}
	return nil
}

// ValidateTag rejects restic tag values that are empty, option-like, or contain
// control characters.
func ValidateTag(tag string) error {
	if tag == "" {
		return fmt.Errorf("restic tag must not be empty")
	}
	if strings.HasPrefix(tag, "-") {
		return fmt.Errorf("invalid restic tag %q: must not start with '-'", tag)
	}
	for index := range len(tag) {
		if tag[index] < 0x20 || tag[index] == 0x7f {
			return fmt.Errorf("invalid restic tag %q: must not contain control characters", tag)
		}
	}
	return nil
}

func validateTags(tags []string) error {
	for _, tag := range tags {
		if err := ValidateTag(tag); err != nil {
			return err
		}
	}
	return nil
}

var resticEnvironmentAllowlist = []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ"}

func (c *Client) environment() []string {
	var prefixes []string
	if testmode.Enabled() {
		prefixes = []string{"FAKE_"}
	}
	env := sign.SubprocessEnvironment(resticEnvironmentAllowlist, prefixes)
	env = append(env,
		"AWS_ACCESS_KEY_ID="+c.Repo.AccessKey,
		"AWS_SECRET_ACCESS_KEY="+c.Repo.SecretKey,
		"AWS_DEFAULT_REGION="+c.Repo.Region,
		"RESTIC_REPOSITORY="+c.Repo.URL(),
		"RESTIC_PASSWORD="+c.Repo.Password,
	)
	if c.Repo.CacheDir != "" {
		env = append(env, "RESTIC_CACHE_DIR="+c.Repo.CacheDir)
	}
	return env
}

// Result is restic command output. RawStdout is bounded unredacted stdout for
// internal parsing; Stdout and Stderr are redacted diagnostics.
type Result struct {
	RawStdout string
	Stdout    string
	Stderr    string
	ExitCode  int
}

// CommandError reports a restic subprocess that exited nonzero.
type CommandError struct {
	ExitCode int
	Err      error
}

func (e *CommandError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("restic command failed (exit %d)", e.ExitCode)
	}
	return e.Err.Error()
}

func (e *CommandError) Unwrap() error { return e.Err }

func commandError(args []string, result Result) error {
	detail := strings.TrimSpace(sign.RedactDefault(result.Stderr))
	if detail == "" {
		detail = strings.TrimSpace(sign.RedactDefault(result.Stdout))
	}
	message := fmt.Sprintf("restic %s failed (exit %d): %s", strings.Join(args, " "), result.ExitCode, detail)
	return &CommandError{ExitCode: result.ExitCode, Err: fmt.Errorf("%s", sign.RedactDefault(message))}
}

var readOnlySubcommands = map[string]struct{}{
	"cat": {}, "check": {}, "dump": {}, "snapshots": {}, "stats": {}, "version": {}, "restore": {},
}

func validateReadOnlyArgs(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("restic read-only mode: missing subcommand")
	}
	if args[0] == "key" {
		if len(args) >= 2 && args[1] == "list" {
			return nil
		}
		operation := "key"
		if len(args) >= 2 {
			operation = "key " + args[1]
		}
		return fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic read-only mode: operation %q is not allowed", operation)))
	}
	if _, allowed := readOnlySubcommands[args[0]]; !allowed {
		return fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic read-only mode: operation %q is not allowed", args[0])))
	}
	return nil
}

func (c *Client) globalArgs(readOnly bool) []string {
	args := []string{}
	if readOnly || c.Repo.ReadOnly {
		args = append(args, "--no-lock")
	}
	if c.Repo.CacheDir != "" {
		args = append(args, "--cache-dir", c.Repo.CacheDir)
	}
	if c.Repo.LimitUpload > 0 {
		args = append(args, "--limit-upload", strconv.Itoa(c.Repo.LimitUpload))
	}
	if c.Repo.LimitDownload > 0 {
		args = append(args, "--limit-download", strconv.Itoa(c.Repo.LimitDownload))
	}
	return args
}

// Run executes restic with global flags.
func (c *Client) Run(ctx context.Context, readOnly bool, args []string, stdin []byte) (Result, error) {
	var input io.Reader
	if stdin != nil {
		input = bytes.NewReader(stdin)
	}
	return c.runWithInput(ctx, readOnly, args, input, nil, nil, nil)
}

func (c *Client) runWithInput(ctx context.Context, readOnly bool, args []string, stdin io.Reader, stdoutWriter, stderrWriter io.Writer, extraFiles []*os.File) (Result, error) {
	if readOnly || c.Repo.ReadOnly {
		if err := validateReadOnlyArgs(args); err != nil {
			return Result{}, err
		}
	}
	fullArgs := append(c.globalArgs(readOnly), args...)
	if c.RunFunc != nil {
		return c.runWithInputHook(ctx, c.RunFunc, fullArgs, args, stdin, stdoutWriter, stderrWriter, extraFiles)
	}
	cmd := exec.CommandContext(ctx, c.Repo.Binary, fullArgs...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = c.environment()
	if stdin != nil {
		cmd.Stdin = stdin
	}
	if len(extraFiles) > 0 {
		cmd.ExtraFiles = extraFiles
	}
	stdout := newBoundedBuffer(maxCapturedOutputBytes)
	stderr := newBoundedBuffer(maxCapturedOutputBytes)
	if stdoutWriter != nil {
		cmd.Stdout = stdoutWriter
	} else {
		cmd.Stdout = stdout
	}
	if stderrWriter != nil {
		cmd.Stderr = stderrWriter
	} else {
		cmd.Stderr = stderr
	}
	err := cmd.Run()
	rawStdout := stdout.String()
	result := Result{
		RawStdout: rawStdout,
		Stdout:    sign.RedactDefault(rawStdout),
		Stderr:    sign.RedactDefault(stderr.String()),
	}
	if err == nil {
		if stdoutWriter == nil && stdout.truncated {
			return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: captured output truncated at %d bytes", args, maxCapturedOutputBytes)))
		}
		return result, nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		result.ExitCode = exitErr.ExitCode()
		return result, nil
	}
	return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: %v", args, err)))
}

func (c *Client) runWithInputHook(ctx context.Context, hook TestRunFunc, fullArgs, args []string, stdin io.Reader, stdoutWriter, stderrWriter io.Writer, extraFiles []*os.File) (Result, error) {
	stdout := newBoundedBuffer(maxCapturedOutputBytes)
	stderr := newBoundedBuffer(maxCapturedOutputBytes)
	outputTarget := io.Writer(stdout)
	if stdoutWriter != nil {
		outputTarget = stdoutWriter
	}
	errorTarget := io.Writer(stderr)
	if stderrWriter != nil {
		errorTarget = stderrWriter
	}
	exitCode, err := hook(ctx, fullArgs, stdin, extraFiles, outputTarget, errorTarget)
	rawStdout := stdout.String()
	result := Result{
		RawStdout: rawStdout,
		Stdout:    sign.RedactDefault(rawStdout),
		Stderr:    sign.RedactDefault(stderr.String()),
		ExitCode:  exitCode,
	}
	if err != nil {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: %v", args, err)))
	}
	if exitCode == 0 && stdoutWriter == nil && stdout.truncated {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: captured output truncated at %d bytes", args, maxCapturedOutputBytes)))
	}
	return result, nil
}

func (c *Client) mustRun(ctx context.Context, readOnly bool, args []string, stdin []byte) (Result, error) {
	result, err := c.Run(ctx, readOnly, args, stdin)
	if err != nil {
		return result, err
	}
	if result.ExitCode != 0 {
		return result, commandError(args, result)
	}
	return result, nil
}

// Probe checks whether the repository exists, distinguishing missing from auth/network errors.
func (c *Client) Probe(ctx context.Context) (bool, error) {
	result, err := c.Run(ctx, true, []string{"cat", "config"}, nil)
	if err != nil {
		return false, err
	}
	if result.ExitCode == 0 {
		return true, nil
	}
	combined := strings.ToLower(result.RawStdout + "\n" + result.Stderr)
	failureMarkers := []string{
		"accessdenied", "access denied", "forbidden", "status code: 403", "403 forbidden", "http 403",
		"timeout", "timed out", "connection refused", "connection reset", "no such host", "i/o timeout",
		"dial tcp", "network is unreachable", "temporary failure", "tls handshake",
	}
	for _, marker := range failureMarkers {
		if strings.Contains(combined, marker) {
			return false, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic repository probe failed: %s", strings.TrimSpace(result.Stderr))))
		}
	}
	missingMarkers := []string{
		"repository does not exist",
		"the specified key does not exist",
		"nosuchkey",
	}
	for _, marker := range missingMarkers {
		if strings.Contains(combined, marker) {
			return false, nil
		}
	}
	if strings.Contains(combined, "unable to open config file") && strings.Contains(combined, "no such file or directory") {
		return false, nil
	}
	return false, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic repository probe failed: %s", strings.TrimSpace(result.Stderr))))
}

// EnsureRepo initializes the repository if the probe reports it missing.
func (c *Client) EnsureRepo(ctx context.Context) error {
	exists, err := c.Probe(ctx)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	_, err = c.mustRun(ctx, false, []string{"init"}, nil)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "already exists") {
		return fmt.Errorf("initialize restic repository: %w", err)
	}
	return nil
}

// ListKeys lists repository keys using the client's configured password.
func (c *Client) ListKeys(ctx context.Context, readOnly bool) ([]Key, error) {
	result, err := c.mustRun(ctx, readOnly, []string{"key", "list", "--json"}, nil)
	if err != nil {
		return nil, err
	}
	keys := []Key{}
	if err := json.Unmarshal([]byte(result.RawStdout), &keys); err != nil {
		return nil, fmt.Errorf("parse restic key list: %w", err)
	}
	return keys, nil
}

// ListKeysWithPassword lists repository keys using an explicit password without
// mutating the client's configured repository password.
func (c *Client) ListKeysWithPassword(ctx context.Context, password string) ([]Key, error) {
	clone := *c
	clone.Repo.Password = password
	return clone.ListKeys(ctx, true)
}

// AddKey adds a repository key, passing the new password through an inherited
// file descriptor (fd 3) rather than disk or argv, and returns the parsed new
// key ID when present.
func (c *Client) AddKey(ctx context.Context, user, host, newPassword string) (string, error) {
	if strings.TrimSpace(user) == "" || strings.TrimSpace(host) == "" || newPassword == "" {
		return "", fmt.Errorf("restic key add requires user, host, and new password")
	}
	args := []string{"key", "add", "--user", user, "--host", host, "--new-password-file", resticPasswordFilePath()}
	result, err := c.runKeyAdd(ctx, args, newPassword)
	if err != nil {
		return "", err
	}
	if result.ExitCode != 0 {
		return "", commandError(args, result)
	}
	keyID := parseAddedKeyID(result.RawStdout)
	if keyID == "" {
		return "", fmt.Errorf("restic key add: unable to parse new key ID from output")
	}
	if err := ValidateHexID(keyID); err != nil {
		return "", fmt.Errorf("restic key add: %w", err)
	}
	return keyID, nil
}

func resticPasswordFilePath() string {
	if runtime.GOOS == "linux" {
		if info, err := os.Stat("/proc/self/fd"); err == nil && info.IsDir() {
			return "/proc/self/fd/3"
		}
	}
	return "/dev/fd/3"
}

func (c *Client) runKeyAdd(ctx context.Context, args []string, newPassword string) (Result, error) {
	if c.Repo.ReadOnly {
		if err := validateReadOnlyArgs(args); err != nil {
			return Result{}, err
		}
	}
	fullArgs := append(c.globalArgs(false), args...)
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		return Result{}, fmt.Errorf("restic %v: create password pipe: %v", args, err)
	}
	if c.RunFunc != nil {
		return c.runKeyAddHook(ctx, c.RunFunc, fullArgs, args, newPassword, readEnd, writeEnd)
	}
	cmd := exec.CommandContext(ctx, c.Repo.Binary, fullArgs...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = c.environment()
	cmd.ExtraFiles = []*os.File{readEnd}
	stdout := newBoundedBuffer(maxCapturedOutputBytes)
	stderr := newBoundedBuffer(maxCapturedOutputBytes)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		_ = readEnd.Close()
		_ = writeEnd.Close()
		return Result{}, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: %v", args, err)))
	}
	_ = readEnd.Close()
	writeErrCh := make(chan error, 1)
	go func() {
		writeErrCh <- writePasswordAndClose(writeEnd, newPassword)
	}()
	waitErr := cmd.Wait()
	writeErr := <-writeErrCh
	rawStdout := stdout.String()
	result := Result{
		RawStdout: rawStdout,
		Stdout:    sign.RedactDefault(rawStdout),
		Stderr:    sign.RedactDefault(stderr.String()),
	}
	if waitErr != nil {
		exitErr, ok := waitErr.(*exec.ExitError)
		if !ok {
			return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: %v", args, waitErr)))
		}
		result.ExitCode = exitErr.ExitCode()
	}
	if result.ExitCode == 0 && stdout.truncated {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: captured output truncated at %d bytes", args, maxCapturedOutputBytes)))
	}
	if writeErr != nil && result.ExitCode == 0 {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: write new password: %v", args, writeErr)))
	}
	return result, nil
}

func (c *Client) runKeyAddHook(ctx context.Context, hook TestRunFunc, fullArgs, args []string, newPassword string, readEnd, writeEnd *os.File) (Result, error) {
	stdout := newBoundedBuffer(maxCapturedOutputBytes)
	stderr := newBoundedBuffer(maxCapturedOutputBytes)
	writeErrCh := make(chan error, 1)
	go func() {
		writeErrCh <- writePasswordAndClose(writeEnd, newPassword)
	}()
	exitCode, err := hook(ctx, fullArgs, nil, []*os.File{readEnd}, stdout, stderr)
	_ = readEnd.Close()
	writeErr := <-writeErrCh
	rawStdout := stdout.String()
	result := Result{
		RawStdout: rawStdout,
		Stdout:    sign.RedactDefault(rawStdout),
		Stderr:    sign.RedactDefault(stderr.String()),
		ExitCode:  exitCode,
	}
	if err != nil {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: %v", args, err)))
	}
	if exitCode == 0 && stdout.truncated {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: captured output truncated at %d bytes", args, maxCapturedOutputBytes)))
	}
	if writeErr != nil && exitCode == 0 {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: write new password: %v", args, writeErr)))
	}
	return result, nil
}

func writePasswordAndClose(file *os.File, newPassword string) error {
	_, writeErr := io.WriteString(file, newPassword)
	if closeErr := file.Close(); writeErr == nil {
		writeErr = closeErr
	}
	return writeErr
}

func parseAddedKeyID(output string) string {
	const marker = "saved new key with id "
	lower := strings.ToLower(output)
	index := strings.Index(lower, marker)
	if index < 0 {
		return ""
	}
	fields := strings.Fields(output[index+len(marker):])
	if len(fields) == 0 {
		return ""
	}
	return strings.Trim(fields[0], ".,;:\"'")
}

// RemoveKey removes a repository key by ID. It refuses to remove the current
// key or the last remaining key, and verifies the key exists in key list first.
func (c *Client) RemoveKey(ctx context.Context, keyID string) error {
	if err := ValidateHexID(keyID); err != nil {
		return fmt.Errorf("restic key remove: %w", err)
	}
	keys, err := c.ListKeys(ctx, true)
	if err != nil {
		return fmt.Errorf("restic key remove: list keys: %w", err)
	}
	matched := false
	for _, key := range keys {
		if key.ID == keyID || strings.HasPrefix(key.ID, keyID) {
			matched = true
			if key.Current {
				return fmt.Errorf("restic key remove: refusing to remove current key %s", keyID)
			}
		}
	}
	if len(keys) <= 1 {
		return fmt.Errorf("restic key remove: refusing to remove last repository key %s", keyID)
	}
	if !matched {
		return fmt.Errorf("restic key remove: key %s not found in repository key list", keyID)
	}
	_, err = c.mustRun(ctx, false, []string{"key", "remove", keyID}, nil)
	return err
}

// Snapshot is the subset of restic snapshot JSON used by fudgedr.
type Snapshot struct {
	ID      string    `json:"id"`
	ShortID string    `json:"short_id"`
	Time    time.Time `json:"time"`
	Tags    []string  `json:"tags"`
	Paths   []string  `json:"paths"`
	Summary struct {
		TotalBytesProcessed int64 `json:"total_bytes_processed"`
	} `json:"summary"`
}

// Snapshots lists snapshots matching tags by streaming the JSON response
// directly into the decoder, so large repositories are not capped by the
// captured-output buffer.
func (c *Client) Snapshots(ctx context.Context, tags []string, readOnly bool) ([]Snapshot, error) {
	if err := validateTags(tags); err != nil {
		return nil, err
	}
	args := []string{"snapshots", "--json"}
	for _, tag := range tags {
		args = append(args, "--tag", tag)
	}
	return c.streamSnapshots(ctx, readOnly, args)
}

func (c *Client) streamSnapshots(ctx context.Context, readOnly bool, args []string) ([]Snapshot, error) {
	if readOnly || c.Repo.ReadOnly {
		if err := validateReadOnlyArgs(args); err != nil {
			return nil, err
		}
	}
	fullArgs := append(c.globalArgs(readOnly), args...)
	if c.RunFunc != nil {
		return c.streamSnapshotsWithHook(ctx, c.RunFunc, fullArgs, args)
	}
	cmd := exec.CommandContext(ctx, c.Repo.Binary, fullArgs...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = c.environment()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: %v", args, err)))
	}
	stderr := newBoundedBuffer(maxCapturedOutputBytes)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: %v", args, err)))
	}
	snapshots := []Snapshot{}
	decodeErr := json.NewDecoder(stdout).Decode(&snapshots)
	_, _ = io.Copy(io.Discard, stdout)
	waitErr := cmd.Wait()
	result := Result{Stderr: sign.RedactDefault(stderr.String())}
	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
			return nil, commandError(args, result)
		}
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: %v", args, waitErr)))
	}
	if decodeErr != nil && !errors.Is(decodeErr, io.EOF) {
		return nil, fmt.Errorf("parse restic snapshots: %w", decodeErr)
	}
	if decodeErr != nil {
		return []Snapshot{}, nil
	}
	return snapshots, nil
}

func (c *Client) streamSnapshotsWithHook(ctx context.Context, hook TestRunFunc, fullArgs, args []string) ([]Snapshot, error) {
	reader, writer := io.Pipe()
	stderr := newBoundedBuffer(maxCapturedOutputBytes)
	var (
		exitCode int
		hookErr  error
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		exitCode, hookErr = hook(ctx, fullArgs, nil, nil, writer, stderr)
		_ = writer.Close()
	}()
	snapshots := []Snapshot{}
	decodeErr := json.NewDecoder(reader).Decode(&snapshots)
	_, _ = io.Copy(io.Discard, reader)
	<-done
	result := Result{Stderr: sign.RedactDefault(stderr.String()), ExitCode: exitCode}
	if hookErr != nil {
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic %v: %v", args, hookErr)))
	}
	if exitCode != 0 {
		return nil, commandError(args, result)
	}
	if decodeErr != nil && !errors.Is(decodeErr, io.EOF) {
		return nil, fmt.Errorf("parse restic snapshots: %w", decodeErr)
	}
	if decodeErr != nil {
		return []Snapshot{}, nil
	}
	return snapshots, nil
}

// SnapshotPaths returns the recorded paths for one snapshot.
func (c *Client) SnapshotPaths(ctx context.Context, snapshotID string, readOnly bool) ([]string, error) {
	if err := ValidateHexID(snapshotID); err != nil {
		return nil, err
	}
	result, err := c.mustRun(ctx, readOnly, []string{"snapshots", "--json", snapshotID}, nil)
	if err != nil {
		return nil, err
	}
	var snapshots []Snapshot
	if err := json.Unmarshal([]byte(result.RawStdout), &snapshots); err != nil {
		return nil, fmt.Errorf("parse restic snapshot paths: %w", err)
	}
	if len(snapshots) != 1 {
		return nil, fmt.Errorf("snapshot %s lookup returned %d snapshots", snapshotID, len(snapshots))
	}
	return snapshots[0].Paths, nil
}

// SnapshotInfos converts snapshots to retention metadata.
func SnapshotInfos(snapshots []Snapshot) []struct {
	ID   string
	Tags []string
	Time time.Time
} {
	infos := make([]struct {
		ID   string
		Tags []string
		Time time.Time
	}, len(snapshots))
	for index, snapshot := range snapshots {
		infos[index] = struct {
			ID   string
			Tags []string
			Time time.Time
		}{ID: snapshot.ID, Tags: snapshot.Tags, Time: snapshot.Time}
	}
	return infos
}

// BackupPath backs up a filesystem path and returns the snapshot ID.
func (c *Client) BackupPath(ctx context.Context, path string, tags []string) (string, error) {
	if err := validateTags(tags); err != nil {
		return "", err
	}
	args := []string{"backup", path, "--json"}
	for _, tag := range tags {
		args = append(args, "--tag", tag)
	}
	return c.backupReader(ctx, args, nil)
}

// BackupStdin backs up a stream with the given filename and returns the snapshot ID.
func (c *Client) BackupStdin(ctx context.Context, filename string, data []byte, tags []string) (string, error) {
	return c.BackupStdinReader(ctx, filename, bytes.NewReader(data), tags)
}

// BackupStdinReader backs up a stream without buffering it and returns the snapshot ID.
func (c *Client) BackupStdinReader(ctx context.Context, filename string, reader io.Reader, tags []string) (string, error) {
	if err := validateTags(tags); err != nil {
		return "", err
	}
	args := []string{"backup", "--stdin", "--stdin-filename", filename, "--json"}
	for _, tag := range tags {
		args = append(args, "--tag", tag)
	}
	return c.backupReader(ctx, args, reader)
}

func (c *Client) backupReader(ctx context.Context, args []string, stdin io.Reader) (string, error) {
	collector := &snapshotIDCollector{}
	result, err := c.runWithInput(ctx, false, args, stdin, collector, nil, nil)
	collector.Finish()
	if err != nil {
		return collector.snapshotID, err
	}
	if result.ExitCode != 0 {
		return collector.snapshotID, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic backup failed (exit %d): %s", result.ExitCode, strings.TrimSpace(result.Stderr))))
	}
	if collector.snapshotID == "" {
		return "", fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic backup produced no snapshot id: %s", strings.TrimSpace(result.Stderr))))
	}
	return collector.snapshotID, nil
}

// Check runs restic check with an optional read-data-subset without acquiring a lock.
func (c *Client) Check(ctx context.Context, readDataSubset string) error {
	args := []string{"check"}
	if readDataSubset != "" {
		args = append(args, "--read-data-subset", readDataSubset)
	}
	_, err := c.mustRun(ctx, true, args, nil)
	return err
}

// Restore restores a snapshot into target.
func (c *Client) Restore(ctx context.Context, snapshotID, target string, readOnly bool) error {
	if err := ValidateHexID(snapshotID); err != nil {
		return err
	}
	_, err := c.mustRun(ctx, readOnly, []string{"restore", snapshotID, "--target", target}, nil)
	return err
}

func restoreDirectoryTarget() string {
	if runtime.GOOS == "linux" {
		return "/proc/self/fd/3"
	}
	return "/dev/fd/3"
}

// RestoreToDir restores a snapshot through an already-open target directory descriptor
// passed to restic as file descriptor 3, avoiding path-based symlink races.
func (c *Client) RestoreToDir(ctx context.Context, snapshotID string, dir *os.File, readOnly bool) error {
	return c.RestoreToDirSubdir(ctx, snapshotID, dir, "", readOnly)
}

// RestoreToDirSubdir restores a snapshot into a child directory beneath the
// open descriptor. restic may remove/recreate the target path while restoring a
// snapshot rooted at "/", which fails for the /proc/self/fd/N magic symlink; a
// real child directory reached through the descriptor keeps the restore
// fd-relative while allowing restic to manage that directory.
func (c *Client) RestoreToDirSubdir(ctx context.Context, snapshotID string, dir *os.File, subdir string, readOnly bool) error {
	if err := ValidateHexID(snapshotID); err != nil {
		return err
	}
	if dir == nil {
		return fmt.Errorf("restic restore directory is required")
	}
	if subdir != "" {
		if subdir == "." || subdir == ".." || strings.ContainsAny(subdir, "/\\\x00") {
			return fmt.Errorf("invalid restic restore subdirectory %q", subdir)
		}
	}
	target := restoreDirectoryTarget()
	if subdir != "" {
		target += "/" + subdir
	}
	args := []string{"restore", snapshotID, "--target", target}
	result, err := c.runWithInput(ctx, readOnly, args, nil, nil, nil, []*os.File{dir})
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return commandError(args, result)
	}
	return nil
}

// Dump returns a file from a snapshot.
func (c *Client) Dump(ctx context.Context, snapshotID, path string, readOnly bool) ([]byte, error) {
	var buffer bytes.Buffer
	if err := c.DumpTo(ctx, snapshotID, path, readOnly, &buffer); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// DumpTo streams a file from a snapshot into writer.
func (c *Client) DumpTo(ctx context.Context, snapshotID, path string, readOnly bool, writer io.Writer) error {
	if err := ValidateHexID(snapshotID); err != nil {
		return err
	}
	result, err := c.runWithInput(ctx, readOnly, []string{"dump", snapshotID, path}, nil, writer, nil, nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("restic dump %s %s failed (exit %d): %s", snapshotID, path, result.ExitCode, strings.TrimSpace(result.Stderr))))
	}
	return nil
}

// Unlock removes stale restic locks. It is never allowed in read-only mode.
func (c *Client) Unlock(ctx context.Context) error {
	_, err := c.mustRun(ctx, false, []string{"unlock"}, nil)
	return err
}

// UnlockAll removes all restic locks, including fresh locks left by a crashed
// process. Callers must hold a verified project lease and ensure no local
// restic process is active; read-only repositories are rejected.
func (c *Client) UnlockAll(ctx context.Context) error {
	if c.Repo.ReadOnly {
		return fmt.Errorf("restic unlock --remove-all is not allowed on a read-only repository")
	}
	_, err := c.mustRun(ctx, false, []string{"unlock", "--remove-all"}, nil)
	return err
}

// Forget prunes exact snapshot IDs with exclusive locking.
func (c *Client) Forget(ctx context.Context, snapshotIDs []string) error {
	if len(snapshotIDs) == 0 {
		return nil
	}
	for _, snapshotID := range snapshotIDs {
		if err := ValidateHexID(snapshotID); err != nil {
			return err
		}
	}
	args := append([]string{"forget", "--prune"}, snapshotIDs...)
	_, err := c.mustRun(ctx, false, args, nil)
	return err
}

// Stats returns the total size of a snapshot.
func (c *Client) Stats(ctx context.Context, snapshotID string, readOnly bool) (int64, error) {
	if err := ValidateHexID(snapshotID); err != nil {
		return 0, err
	}
	result, err := c.mustRun(ctx, readOnly, []string{"stats", "--json", snapshotID}, nil)
	if err != nil {
		return 0, err
	}
	var stats struct {
		TotalSize int64 `json:"total_size"`
	}
	if err := json.Unmarshal([]byte(result.RawStdout), &stats); err != nil {
		return 0, fmt.Errorf("parse restic stats: %w", err)
	}
	return stats.TotalSize, nil
}

// Version returns the restic version string.
func (c *Client) Version(ctx context.Context) (string, error) {
	result, err := c.mustRun(ctx, false, []string{"version"}, nil)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(strings.Split(result.RawStdout, "\n")[0])
	if line == "" {
		return "", errors.New("empty restic version output")
	}
	return line, nil
}

// SortedSnapshotIDs returns snapshot IDs sorted.
func SortedSnapshotIDs(snapshots []Snapshot) []string {
	ids := make([]string, len(snapshots))
	for index, snapshot := range snapshots {
		ids[index] = snapshot.ID
	}
	sort.Strings(ids)
	return ids
}
