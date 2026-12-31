package sshx

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

const (
	defaultCommandTimeout  = 30 * time.Minute
	commandWaitDelay       = 5 * time.Second
	maxCapturedOutputBytes = 4 << 20
	outputTruncationMarker = "\n... [truncated] ...\n"
)

// Target identifies an SSH destination and optional authentication settings.
type Target struct {
	SSH            string
	IdentityFile   string
	KnownHostsFile string
	// StrictHostKeys is retained for source compatibility; host-key checking
	// is always strict and cannot be disabled by this field.
	StrictHostKeys bool
	Sudo           bool
	ConnectTimeout time.Duration
	CommandTimeout time.Duration
	ExtraOptions   []string
}

// Result is the outcome of a remote command. RawStdout and RawStderr are bounded
// unredacted captures for programmatic parsing; Stdout and Stderr are redacted diagnostics.
type Result struct {
	RawStdout string
	RawStderr string
	Stdout    string
	Stderr    string
	ExitCode  int
}

// Runner executes commands over system ssh.
type Runner struct {
	SSHBinary string
	// RunFunc replaces execution of the ssh binary when non-nil.
	RunFunc TestRunFunc
}

// TestRunFunc replaces executing a remote SSH command in tests.
type TestRunFunc func(ctx context.Context, target Target, command string, stdin []byte, stdout, stderr io.Writer) (Result, error)

func e2eTestMode() bool {
	return testmode.Enabled()
}

// NewRunner returns a Runner using FUDGE_SSH_BIN in e2e test mode or system ssh.
func NewRunner() *Runner {
	binary := "ssh"
	if e2eTestMode() {
		if override := os.Getenv("FUDGE_SSH_BIN"); override != "" {
			binary = override
		}
	}
	return &Runner{SSHBinary: binary}
}

func (r *Runner) sshArgs(target Target, command string) []string {
	if target.IdentityFile == "" {
		target.IdentityFile = os.Getenv("FUDGE_SSH_IDENTITY")
	}
	if target.KnownHostsFile == "" {
		target.KnownHostsFile = os.Getenv("FUDGE_SSH_KNOWN_HOSTS")
	}
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ForwardAgent=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ControlMaster=no",
	}
	connectTimeout := target.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = 10 * time.Second
	}
	args = append(args, "-o", fmt.Sprintf("ConnectTimeout=%d", int(connectTimeout.Seconds())))
	args = append(args, "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3")
	if target.IdentityFile != "" {
		args = append(args, "-i", target.IdentityFile)
	}
	if target.IdentityFile != "" || !sshAgentAllowed() {
		args = append(args, "-o", "IdentitiesOnly=yes")
	}
	if target.KnownHostsFile != "" {
		args = append(args, "-o", "UserKnownHostsFile="+target.KnownHostsFile, "-o", "GlobalKnownHostsFile=/dev/null")
	}
	args = append(args, "-o", "StrictHostKeyChecking=yes")
	for _, option := range target.ExtraOptions {
		args = append(args, "-o", option)
	}
	destination, port := splitSSHTargetPort(target.SSH)
	if port != "" {
		args = append(args, "-p", port)
	}
	args = append(args, "--", destination)
	if target.Sudo {
		args = append(args, "sudo -n sh -c "+ShellQuote(command))
	} else {
		args = append(args, command)
	}
	return args
}

// TargetHost extracts the host portion of an SSH target such as user@host or user@host:port.
func TargetHost(sshTarget string) string {
	host := sshTarget
	if _, after, ok := strings.Cut(sshTarget, "@"); ok {
		host = after
	}
	host, _ = splitSSHHostPort(host)
	return host
}

// KnownHostsHost formats the host token for an SSH target, using [host]:port
// for non-22 ports and bracketing IPv6 hosts when a port is present.
func KnownHostsHost(fullTarget string) string {
	trimmed := strings.TrimSpace(fullTarget)
	hostPort := trimmed
	if _, after, ok := strings.Cut(trimmed, "@"); ok {
		hostPort = after
	}
	host, port := splitSSHHostPort(hostPort)
	if port != "" && port != "22" {
		return "[" + host + "]:" + port
	}
	return host
}

func splitSSHTargetPort(sshTarget string) (string, string) {
	user := ""
	hostPort := sshTarget
	if before, after, ok := strings.Cut(sshTarget, "@"); ok {
		user = before + "@"
		hostPort = after
	}
	host, port := splitSSHHostPort(hostPort)
	return user + host, port
}

func splitSSHHostPort(value string) (string, string) {
	if strings.HasPrefix(value, "[") {
		if closeIndex := strings.LastIndex(value, "]"); closeIndex > 0 {
			host := value[1:closeIndex]
			rest := value[closeIndex+1:]
			if strings.HasPrefix(rest, ":") && len(rest) > 1 {
				return host, rest[1:]
			}
			return host, ""
		}
	}
	if strings.Count(value, ":") == 1 {
		parts := strings.SplitN(value, ":", 2)
		return parts[0], parts[1]
	}
	return value, ""
}

// WritePinnedKnownHosts writes validated host_key lines to a temporary 0600
// known_hosts file and returns its path plus a cleanup function.
func WritePinnedKnownHosts(hostKey string, hosts ...string) (string, func(), error) {
	return WritePinnedKnownHostsInDir("", hostKey, hosts...)
}

// WritePinnedKnownHostsInDir writes validated host_key lines to a temporary
// 0600 known_hosts file inside dir (or the system temp dir when dir is empty).
// Hosts are full SSH targets such as user@host or user@[addr]:port.
func WritePinnedKnownHostsInDir(dir, hostKey string, hosts ...string) (string, func(), error) {
	lines, err := pinnedKnownHostsLines(hostKey, hosts...)
	if err != nil {
		return "", nil, err
	}
	file, err := os.CreateTemp(dir, "fudge-known-hosts-*")
	if err != nil {
		return "", nil, fmt.Errorf("create pinned known_hosts: %w", err)
	}
	path := file.Name()
	cleanup := func() { _ = os.Remove(path) }
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		cleanup()
		return "", nil, fmt.Errorf("set pinned known_hosts mode: %w", err)
	}
	if _, err := file.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		_ = file.Close()
		cleanup()
		return "", nil, fmt.Errorf("write pinned known_hosts: %w", err)
	}
	if err := file.Close(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("close pinned known_hosts: %w", err)
	}
	return path, cleanup, nil
}

func pinnedKnownHostsLines(hostKey string, hosts ...string) ([]string, error) {
	fallbackHost, err := normalizePinnedFallbackHost(hosts)
	if err != nil {
		return nil, err
	}
	lines := []string{}
	seen := map[string]bool{}
	appendLine := func(host string, keyFields []string) {
		line := host + " " + strings.Join(keyFields, " ")
		if seen[line] {
			return
		}
		seen[line] = true
		lines = append(lines, line)
	}
	for _, raw := range strings.Split(hostKey, "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		configuredHost, keyFields, err := parsePinnedKnownHostsLine(trimmed)
		if err != nil {
			return nil, err
		}
		if configuredHost == "" {
			appendLine(fallbackHost, keyFields)
			continue
		}
		appendLine(configuredHost, keyFields)
		if configuredHost != fallbackHost {
			appendLine(fallbackHost, keyFields)
		}
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("pinned host key is empty")
	}
	return lines, nil
}

func normalizePinnedFallbackHost(hosts []string) (string, error) {
	if len(hosts) == 0 || strings.TrimSpace(hosts[0]) == "" {
		return "", fmt.Errorf("pinned known_hosts host is required")
	}
	fallbackHost, err := knownHostsHostFromSSHTarget(hosts[0])
	if err != nil {
		return "", fmt.Errorf("pinned known_hosts host %q is invalid: %w", hosts[0], err)
	}
	for _, host := range hosts[1:] {
		if _, err := knownHostsHostFromSSHTarget(host); err != nil {
			return "", fmt.Errorf("pinned known_hosts host %q is invalid: %w", host, err)
		}
	}
	return fallbackHost, nil
}

func parsePinnedKnownHostsLine(trimmed string) (string, []string, error) {
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return "", nil, fmt.Errorf("pinned host key line is empty")
	}
	configuredHost := ""
	keyFields := fields
	if !IsKnownHostKeyType(fields[0]) {
		if len(fields) < 3 {
			return "", nil, fmt.Errorf("pinned host key must be 'host keytype key' or 'keytype key'")
		}
		if err := ValidateKnownHostsHostToken(fields[0]); err != nil {
			return "", nil, fmt.Errorf("pinned host key host %q is invalid: %w", fields[0], err)
		}
		configuredHost = fields[0]
		keyFields = fields[1:]
	}
	if err := validateKnownHostKeyFields(keyFields); err != nil {
		return "", nil, err
	}
	return configuredHost, keyFields, nil
}

// IsKnownHostKeyType reports whether value is an OpenSSH public key type
// accepted in known_hosts entries.
func IsKnownHostKeyType(value string) bool {
	_, ok := openSSHKeyTypes[value]
	return ok
}

var openSSHKeyTypes = map[string]struct{}{
	"ssh-ed25519":         {},
	"ecdsa-sha2-nistp256": {},
	"rsa-sha2-512":        {},
}

var knownHostsHostnamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

var sshTargetUserPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

// ValidateKnownHostsHostToken validates a known_hosts host token: hostname,
// IPv4, IPv6, or [host]:port. Wildcards, negation, hashed hosts, @ markers,
// control characters, and invalid ports are rejected.
func ValidateKnownHostsHostToken(token string) error {
	if token == "" {
		return fmt.Errorf("host token is empty")
	}
	if strings.IndexFunc(token, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("host token %q contains whitespace or control characters", token)
	}
	if strings.ContainsAny(token, "*?!@#,") {
		return fmt.Errorf("host token %q contains unsupported pattern or marker characters", token)
	}
	if strings.HasPrefix(token, "[") {
		if strings.Count(token, "]") != 1 {
			return fmt.Errorf("host token %q has invalid brackets", token)
		}
		closeIndex := strings.IndexByte(token, ']')
		if closeIndex <= 1 {
			return fmt.Errorf("host token %q has invalid brackets", token)
		}
		host := token[1:closeIndex]
		rest := token[closeIndex+1:]
		if err := validateKnownHostsHost(host); err != nil {
			return err
		}
		if !strings.HasPrefix(rest, ":") {
			return fmt.Errorf("host token %q must be [host]:port", token)
		}
		return validateKnownHostsPort(rest[1:])
	}
	if strings.Contains(token, ":") {
		addr, err := netip.ParseAddr(token)
		if err != nil || !addr.Is6() {
			return fmt.Errorf("host token %q is not a valid IPv6 address or [host]:port", token)
		}
		return nil
	}
	return validateKnownHostsHost(token)
}

func validateKnownHostsHost(host string) error {
	if host == "" {
		return fmt.Errorf("host is empty")
	}
	if strings.Contains(host, ":") {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() {
			return fmt.Errorf("host %q is not a valid IPv6 address", host)
		}
		return nil
	}
	if strings.Trim(host, "0123456789.") == "" {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is4() {
			return fmt.Errorf("host %q is not a valid IPv4 address", host)
		}
		return nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4() {
			return nil
		}
		return fmt.Errorf("host %q is not a valid host address", host)
	}
	if !knownHostsHostnamePattern.MatchString(host) {
		return fmt.Errorf("host %q is not a valid hostname, IPv4, or IPv6 address", host)
	}
	return nil
}

func validateKnownHostsPort(port string) error {
	if port == "" {
		return fmt.Errorf("port is empty")
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return fmt.Errorf("port %q is invalid", port)
		}
	}
	parsed, err := strconv.Atoi(port)
	if err != nil || parsed < 1 || parsed > 65535 {
		return fmt.Errorf("port %q is invalid", port)
	}
	return nil
}

func knownHostsHostFromSSHTarget(fullTarget string) (string, error) {
	trimmed := strings.TrimSpace(fullTarget)
	if trimmed == "" {
		return "", fmt.Errorf("SSH target is empty")
	}
	if strings.IndexFunc(trimmed, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return "", fmt.Errorf("SSH target %q contains whitespace or control characters", fullTarget)
	}
	hostPort := trimmed
	if strings.Contains(trimmed, "@") {
		parts := strings.Split(trimmed, "@")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" || !sshTargetUserPattern.MatchString(parts[0]) {
			return "", fmt.Errorf("SSH target %q must be user@host or host", fullTarget)
		}
		hostPort = parts[1]
	}
	if err := validateSSHTargetHostPort(hostPort); err != nil {
		return "", err
	}
	return KnownHostsHost(trimmed), nil
}

func validateSSHTargetHostPort(hostPort string) error {
	if strings.HasPrefix(hostPort, "[") {
		if strings.Count(hostPort, "]") != 1 {
			return fmt.Errorf("SSH host %q has invalid brackets", hostPort)
		}
		closeIndex := strings.IndexByte(hostPort, ']')
		if closeIndex <= 1 {
			return fmt.Errorf("SSH host %q has invalid brackets", hostPort)
		}
		if err := validateKnownHostsHost(hostPort[1:closeIndex]); err != nil {
			return err
		}
		rest := hostPort[closeIndex+1:]
		if rest == "" {
			return nil
		}
		if !strings.HasPrefix(rest, ":") {
			return fmt.Errorf("SSH host %q has invalid port suffix", hostPort)
		}
		return validateKnownHostsPort(rest[1:])
	}
	if strings.Count(hostPort, ":") == 1 {
		host, port, _ := strings.Cut(hostPort, ":")
		if err := validateKnownHostsHost(host); err != nil {
			return err
		}
		return validateKnownHostsPort(port)
	}
	return validateKnownHostsHost(hostPort)
}

func validateKnownHostKeyFields(keyFields []string) error {
	if len(keyFields) < 2 || !IsKnownHostKeyType(keyFields[0]) {
		return fmt.Errorf("pinned host key has invalid key type or key data")
	}
	decoded, err := base64.StdEncoding.DecodeString(keyFields[1])
	if err != nil || len(decoded) == 0 {
		return fmt.Errorf("pinned host key data is not valid non-empty base64")
	}
	for _, field := range keyFields[2:] {
		if !safeKnownHostsField(field) {
			return fmt.Errorf("pinned host key contains invalid characters")
		}
	}
	return nil
}

func safeKnownHostsField(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e || strings.ContainsRune("*?,!", r) {
			return false
		}
	}
	return true
}

var sshEnvironmentAllowlist = []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"}

var sshControlEnvironment = []string{
	"FUDGE_UNCLOUD_SOCKET", "FUDGE_RESTIC_CACHE_DIR",
	"FUDGE_SCRATCH_ROOT", "FUDGE_SSH_IDENTITY", "FUDGE_SSH_KNOWN_HOSTS",
	"FUDGE_SSH_STRICT",
}

var sshTestEnvironment = []string{
	"FUDGE_DOCKER_BIN", "FUDGE_RESTIC_BIN", "FUDGE_SSH_BIN", "FUDGE_UC_BIN",
	"FUDGE_PEER_KEY", "FUDGE_PEER_KNOWN_HOSTS", "FUDGE_REMOTE_CONFIG_DIR",
	"FUDGE_REMOTE_FUDGE_BIN", "FUDGE_TEST_PROD_CONFIG_DIR", "FUDGE_TEST_STAGING_CONFIG_DIR",
}

func sshAgentAllowed() bool {
	return os.Getenv("FUDGE_SSH_ALLOW_AGENT") == "1"
}

func sshEnvironment() []string {
	names := append(append([]string{}, sshEnvironmentAllowlist...), sshControlEnvironment...)
	if sshAgentAllowed() {
		names = append(names, "SSH_AUTH_SOCK")
	}
	var prefixes []string
	if e2eTestMode() {
		names = append(names, "FUDGE_E2E_TEST_MODE", "GORACE")
		names = append(names, sshTestEnvironment...)
		prefixes = []string{"FAKE_"}
	}
	return sign.SubprocessEnvironment(names, prefixes)
}

func (r *Runner) commandContext(ctx context.Context, target Target) (context.Context, context.CancelFunc, time.Duration) {
	timeout := target.CommandTimeout
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	return commandCtx, cancel, timeout
}

// Run executes a command remotely, returning stdout/stderr/exit code.
func (r *Runner) Run(ctx context.Context, target Target, command string, stdin []byte) (Result, error) {
	var input io.Reader
	if stdin != nil {
		input = bytes.NewReader(stdin)
	}
	return r.runStreaming(ctx, target, command, input, nil, nil)
}

// RunStreaming executes a command, capturing output while streaming it to writers.
func (r *Runner) RunStreaming(ctx context.Context, target Target, command string, stdin []byte, stdout, stderr io.Writer) (Result, error) {
	var input io.Reader
	if stdin != nil {
		input = bytes.NewReader(stdin)
	}
	return r.runStreaming(ctx, target, command, input, stdout, stderr)
}

// RunWithKeepalive executes a command whose stdin pipe stays open until the
// remote process exits, so a peer that decodes one JSON request never waits
// for EOF before acting.
func (r *Runner) RunWithKeepalive(ctx context.Context, target Target, command string, payload []byte) (Result, error) {
	if r.RunFunc != nil {
		var input io.Reader
		if payload != nil {
			input = bytes.NewReader(payload)
		}
		return r.runStreaming(ctx, target, command, input, nil, nil)
	}
	commandCtx, cancel, timeout := r.commandContext(ctx, target)
	defer cancel()
	cmd := r.newCommand(commandCtx, target, command, timeout)
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		return Result{}, fmt.Errorf("ssh %s: stdin pipe: %v", target.SSH, err)
	}
	cmd.Stdin = readEnd
	capture := attachCapturedOutput(cmd, nil, nil)
	if err := cmd.Start(); err != nil {
		_ = readEnd.Close()
		_ = writeEnd.Close()
		if commandCtx.Err() != nil {
			return Result{}, remoteCommandContextError(target, timeout, commandCtx.Err())
		}
		return Result{}, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("start ssh %s: %v", target.SSH, err)))
	}
	_ = readEnd.Close()
	writeErrCh := make(chan error, 1)
	go func() {
		_, writeErr := writeEnd.Write(payload)
		writeErrCh <- writeErr
	}()
	waitErr := cmd.Wait()
	_ = writeEnd.Close()
	writeErr := <-writeErrCh
	result, runErr := r.finishStreaming(target, commandCtx, timeout, capture, waitErr)
	if runErr != nil {
		return result, runErr
	}
	if writeErr != nil {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("ssh %s: write stdin: %v", target.SSH, writeErr)))
	}
	return result, nil
}

func wrapRemoteCommand(command string, timeout time.Duration) string {
	seconds := int(math.Ceil(timeout.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	return fmt.Sprintf("timeout --signal=TERM --kill-after=10s %ds sh -c %s", seconds, ShellQuote(command))
}

func (r *Runner) runTestHook(ctx context.Context, target Target, command string, stdin io.Reader, stdoutWriter, stderrWriter io.Writer) (Result, bool, error) {
	if r.RunFunc == nil {
		return Result{}, false, nil
	}
	var input []byte
	if stdin != nil {
		var err error
		input, err = io.ReadAll(stdin)
		if err != nil {
			return Result{}, true, err
		}
	}
	result, err := r.RunFunc(ctx, target, command, input, stdoutWriter, stderrWriter)
	if err != nil {
		return result, true, err
	}
	if result.RawStdout != "" && result.Stdout == "" {
		result.Stdout = sign.RedactDefault(result.RawStdout)
	}
	if result.RawStderr != "" && result.Stderr == "" {
		result.Stderr = sign.RedactDefault(result.RawStderr)
	}
	return result, true, nil
}

func (r *Runner) newCommand(commandCtx context.Context, target Target, command string, timeout time.Duration) *exec.Cmd {
	cmd := exec.CommandContext(commandCtx, r.SSHBinary, r.sshArgs(target, wrapRemoteCommand(command, timeout))...)
	cmd.WaitDelay = commandWaitDelay
	cmd.Env = sshEnvironment()
	return cmd
}

func (r *Runner) runStreaming(ctx context.Context, target Target, command string, stdin io.Reader, stdoutWriter, stderrWriter io.Writer) (Result, error) {
	if result, ok, err := r.runTestHook(ctx, target, command, stdin, stdoutWriter, stderrWriter); ok {
		return result, err
	}
	commandCtx, cancel, timeout := r.commandContext(ctx, target)
	defer cancel()
	cmd := r.newCommand(commandCtx, target, command, timeout)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	capture := attachCapturedOutput(cmd, stdoutWriter, stderrWriter)
	runErr := cmd.Run()
	return r.finishStreaming(target, commandCtx, timeout, capture, runErr)
}

type capturedOutput struct {
	stdout       *boundedBuffer
	stderr       *boundedBuffer
	stdoutWriter io.Writer
	stderrWriter io.Writer
}

func attachCapturedOutput(cmd *exec.Cmd, stdoutWriter, stderrWriter io.Writer) *capturedOutput {
	capture := &capturedOutput{
		stdout:       newBoundedBuffer(maxCapturedOutputBytes),
		stderr:       newBoundedBuffer(maxCapturedOutputBytes),
		stdoutWriter: stdoutWriter,
		stderrWriter: stderrWriter,
	}
	if stdoutWriter != nil {
		cmd.Stdout = io.MultiWriter(capture.stdout, stdoutWriter)
	} else {
		cmd.Stdout = capture.stdout
	}
	if stderrWriter != nil {
		cmd.Stderr = io.MultiWriter(capture.stderr, stderrWriter)
	} else {
		cmd.Stderr = capture.stderr
	}
	return capture
}

func (c *capturedOutput) result() Result {
	rawStdout := c.stdout.String()
	rawStderr := c.stderr.String()
	return Result{
		RawStdout: rawStdout,
		RawStderr: rawStderr,
		Stdout:    sign.RedactDefault(rawStdout),
		Stderr:    sign.RedactDefault(rawStderr),
	}
}

func (c *capturedOutput) truncationError(target Target) error {
	if c.stdout.truncated && c.stdoutWriter == nil {
		return fmt.Errorf("ssh %s: captured output truncated at %d bytes per stream", target.SSH, c.stdout.limit)
	}
	return nil
}

func remoteCommandContextError(target Target, timeout time.Duration, ctxErr error) error {
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		return fmt.Errorf("ssh %s: command timed out after %s: %w", target.SSH, timeout, ctxErr)
	}
	return fmt.Errorf("ssh %s: command canceled: %w", target.SSH, ctxErr)
}

func (r *Runner) finishStreaming(target Target, commandCtx context.Context, timeout time.Duration, capture *capturedOutput, runErr error) (Result, error) {
	result := capture.result()
	if runErr == nil {
		if truncErr := capture.truncationError(target); truncErr != nil {
			return result, truncErr
		}
		return result, nil
	}
	if commandCtx.Err() != nil {
		return result, remoteCommandContextError(target, timeout, commandCtx.Err())
	}
	var exitErr *exec.ExitError
	if ok := asExitError(runErr, &exitErr); ok {
		result.ExitCode = exitErr.ExitCode()
		if truncErr := capture.truncationError(target); truncErr != nil {
			return result, truncErr
		}
		return result, nil
	}
	return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("ssh %s: %v (stderr: %s)", target.SSH, runErr, strings.TrimSpace(result.Stderr))))
}

type boundedBuffer struct {
	limit     int
	headLimit int
	tailLimit int
	head      bytes.Buffer
	tail      []byte
	tailStart int
	tailLen   int
	total     int64
	truncated bool
}

func newBoundedBuffer(limit int) *boundedBuffer {
	headLimit := (limit + 1) / 2
	tailLimit := limit - headLimit
	return &boundedBuffer{limit: limit, headLimit: headLimit, tailLimit: tailLimit}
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
	}
	return written, nil
}

func (b *boundedBuffer) appendTail(data []byte) {
	if b.tailLimit <= 0 || len(data) == 0 {
		return
	}
	if b.tail == nil {
		b.tail = make([]byte, b.tailLimit)
	}
	if len(data) >= b.tailLimit {
		copy(b.tail, data[len(data)-b.tailLimit:])
		b.tailStart = 0
		b.tailLen = b.tailLimit
		return
	}
	end := (b.tailStart + b.tailLen) % b.tailLimit
	first := copy(b.tail[end:], data)
	if first < len(data) {
		copy(b.tail, data[first:])
	}
	b.tailLen += len(data)
	if b.tailLen > b.tailLimit {
		overflow := b.tailLen - b.tailLimit
		b.tailStart = (b.tailStart + overflow) % b.tailLimit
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

func asExitError(err error, target **exec.ExitError) bool {
	exitErr, ok := err.(*exec.ExitError)
	if ok {
		*target = exitErr
	}
	return ok
}

// InteractiveProcess is a running SSH command with pipes for handshake protocols.
type InteractiveProcess struct {
	cmd    *exec.Cmd
	Stdin  io.WriteCloser
	Stdout io.ReadCloser
	Stderr io.ReadCloser
	Done   chan error
}

// StartInteractive starts a remote command and exposes stdin/stdout/stderr pipes.
func (r *Runner) StartInteractive(ctx context.Context, target Target, command string) (*InteractiveProcess, error) {
	commandCtx, cancel, timeout := r.commandContext(ctx, target)
	cmd := exec.CommandContext(commandCtx, r.SSHBinary, r.sshArgs(target, wrapRemoteCommand(command, timeout))...)
	cmd.WaitDelay = commandWaitDelay
	cmd.Env = sshEnvironment()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("ssh %s stdin pipe: %v", target.SSH, err)))
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("ssh %s stdout pipe: %v", target.SSH, err)))
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("ssh %s stderr pipe: %v", target.SSH, err)))
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("start ssh %s: %v", target.SSH, err)))
	}
	done := make(chan error, 1)
	go func() {
		waitErr := cmd.Wait()
		cancel()
		done <- waitErr
	}()
	return &InteractiveProcess{cmd: cmd, Stdin: stdin, Stdout: stdout, Stderr: stderr, Done: done}, nil
}

// WriteFile atomically writes data to remotePath with permissions and ownership.
// The parent directory must already exist; WriteFile never creates or chmods shared directories.
func (r *Runner) WriteFile(ctx context.Context, target Target, remotePath string, data []byte, mode string, uidGID string) error {
	dir := parentDir(remotePath)
	script := fmt.Sprintf("set -euo pipefail\numask 077\ntmp=$(mktemp %s/.fudge.tmp.XXXXXX)\ntrap 'rm -f \"$tmp\"' EXIT\ncat > \"$tmp\"\nchmod %s \"$tmp\"\n", ShellQuote(dir), ShellQuote(mode))
	if uidGID != "" {
		script += fmt.Sprintf("chown %s \"$tmp\"\n", ShellQuote(uidGID))
	}
	script += fmt.Sprintf("mv -f \"$tmp\" %s\n", ShellQuote(remotePath))
	result, err := r.Run(ctx, target, script, data)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("write %s on %s: exit %d: %s", remotePath, target.SSH, result.ExitCode, strings.TrimSpace(result.Stderr))))
	}
	return nil
}

// ReadFile reads a remote file.
func (r *Runner) ReadFile(ctx context.Context, target Target, remotePath string) ([]byte, error) {
	result, err := r.Run(ctx, target, "cat "+ShellQuote(remotePath), nil)
	if err != nil {
		return nil, err
	}
	if result.ExitCode != 0 {
		return nil, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("read %s on %s: exit %d: %s", remotePath, target.SSH, result.ExitCode, strings.TrimSpace(result.Stderr))))
	}
	return []byte(result.RawStdout), nil
}

// MustRun executes a command and returns an error on nonzero exit.
func (r *Runner) MustRun(ctx context.Context, target Target, command string, stdin []byte) (Result, error) {
	result, err := r.Run(ctx, target, command, stdin)
	if err != nil {
		return result, err
	}
	if result.ExitCode != 0 {
		return result, fmt.Errorf("%s", sign.RedactDefault(fmt.Sprintf("command on %s failed (exit %d): %s", target.SSH, result.ExitCode, strings.TrimSpace(result.Stderr))))
	}
	return result, nil
}

// ShellQuote quotes a value for POSIX shell.
func ShellQuote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

func parentDir(path string) string {
	index := strings.LastIndex(path, "/")
	if index <= 0 {
		return "/"
	}
	return path[:index]
}
