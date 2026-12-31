package provision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"golang.org/x/crypto/ssh"
)

type sshTransportError struct {
	err error
}

func (e *sshTransportError) Error() string { return e.err.Error() }
func (e *sshTransportError) Unwrap() error { return e.err }

func isSSHTransportError(err error) bool {
	var target *sshTransportError
	return errors.As(err, &target)
}

var sshUnreachableErrorPatterns = []string{
	"connection refused",
	"connection timed out",
	"operation timed out",
	"connection reset",
	"network is unreachable",
	"no route to host",
	"host is down",
	"could not resolve hostname",
	"name or service not known",
	"temporary failure in name resolution",
	"nodename nor servname",
	"no address associated with hostname",
	"i/o timeout",
	"server not responding",
	"kex_exchange_identification",
	"connection closed by",
	"broken pipe",
}

var sshNonTransportErrorPatterns = []string{
	"host key verification failed",
	"remote host identification has changed",
	"offending ",
	"permission denied",
	"authentication failed",
	"unable to authenticate",
	"authenticating user",
	"too many authentication failures",
	"no supported authentication methods",
	"publickey",
	"load key",
	"invalid format",
}

// isSSHUnreachableStderr classifies only network, DNS, and timeout failures
// as unreachable; host-key verification and authentication failures fail closed.
func isSSHUnreachableStderr(stderr string) bool {
	lowered := strings.ToLower(stderr)
	for _, pattern := range sshNonTransportErrorPatterns {
		if strings.Contains(lowered, pattern) {
			return false
		}
	}
	for _, pattern := range sshUnreachableErrorPatterns {
		if strings.Contains(lowered, pattern) {
			return true
		}
	}
	return false
}

func isSSHUnreachableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return isSSHUnreachableStderr(err.Error())
}

func resolveSSHTarget(ctx context.Context, runner *sshx.Runner, machine, sshTarget, hostKey, tempDir string) (sshx.Target, func(), error) {
	target := sshx.Target{SSH: sshTarget, StrictHostKeys: true}
	var cleanup func()
	if strings.TrimSpace(hostKey) != "" {
		path, remove, err := sshx.WritePinnedKnownHostsInDir(tempDir, hostKey, sshTarget)
		if err != nil {
			return target, nil, fmt.Errorf("host %s configured host_key: %w", machine, err)
		}
		target.KnownHostsFile = path
		if tempDir == "" {
			cleanup = remove
		}
	}
	fail := func(err error) (sshx.Target, func(), error) {
		if cleanup != nil {
			cleanup()
		}
		return target, nil, err
	}
	result, err := runner.Run(ctx, target, "id -u", nil)
	if err != nil {
		if isSSHUnreachableError(err) {
			return fail(&sshTransportError{err: fmt.Errorf("host %s ssh: %w", machine, err)})
		}
		return fail(fmt.Errorf("host %s ssh: %w", machine, err))
	}
	if result.ExitCode == 255 {
		message := fmt.Errorf("host %s ssh failed: %s", machine, strings.TrimSpace(result.Stderr))
		if isSSHUnreachableStderr(result.Stderr) {
			return fail(&sshTransportError{err: message})
		}
		return fail(message)
	}
	if result.ExitCode != 0 {
		return fail(fmt.Errorf("host %s ssh failed: %s", machine, strings.TrimSpace(result.Stderr)))
	}
	if strings.TrimSpace(result.Stdout) != "0" {
		sudoCheck, sudoErr := runner.Run(ctx, target, "sudo -n true", nil)
		if sudoErr != nil {
			return fail(fmt.Errorf("host %s ssh: %w", machine, sudoErr))
		}
		if sudoCheck.ExitCode != 0 {
			return fail(fmt.Errorf("host %s requires root or passwordless sudo", machine))
		}
		target.Sudo = true
	}
	return target, cleanup, nil
}

// RemoteSHA256 returns the remote file SHA-256 or empty when missing.
func RemoteSHA256(ctx context.Context, runner *sshx.Runner, target sshx.Target, path string) (string, error) {
	quotedPath := sshx.ShellQuote(path)
	script := fmt.Sprintf("set -euo pipefail\nif [ -L %s ]; then echo 'refusing symlink' >&2; exit 44; fi\nif [ -f %s ]; then sha256sum %s | awk '{print $1}'; fi",
		quotedPath, quotedPath, quotedPath)
	result, err := runner.Run(ctx, target, script, nil)
	if err != nil {
		return "", err
	}
	if result.ExitCode != 0 {
		return "", fmt.Errorf("sha256 %s: %s", path, strings.TrimSpace(result.Stderr))
	}
	return strings.TrimSpace(result.Stdout), nil
}

// RemoteFileExists reports whether a remote path exists.
func RemoteFileExists(ctx context.Context, runner *sshx.Runner, target sshx.Target, path string) (bool, error) {
	result, err := runner.Run(ctx, target, "test -f "+sshx.ShellQuote(path), nil)
	if err != nil {
		return false, err
	}
	switch result.ExitCode {
	case 0:
		return true, nil
	case 1:
		return false, nil
	default:
		return false, fmt.Errorf("check remote file %s on %s failed (exit %d): %s", path, target.SSH, result.ExitCode, strings.TrimSpace(result.Stderr))
	}
}

var directoryModePattern = regexp.MustCompile(`^[0-7]{3,4}$`)

// EnsureDirectory creates a root-owned mode directory.
func EnsureDirectory(ctx context.Context, runner *sshx.Runner, target sshx.Target, path, mode string) error {
	if !directoryModePattern.MatchString(mode) {
		return fmt.Errorf("invalid directory mode %q for %s", mode, path)
	}
	result, err := runner.Run(ctx, target, fmt.Sprintf("install -d -m %s -o root -g root %s", sshx.ShellQuote(mode), sshx.ShellQuote(path)), nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("mkdir %s: %s", path, strings.TrimSpace(result.Stderr))
	}
	return nil
}

// ensureSharedDirectory creates a shared directory only when missing, never
// changes its mode, and verifies it is a root-owned directory that is not
// group- or world-writable before callers write into it.
func ensureSharedDirectory(ctx context.Context, runner *sshx.Runner, target sshx.Target, path string) error {
	quotedPath := sshx.ShellQuote(path)
	script := fmt.Sprintf(`set -euo pipefail
dir=%s
if [ -L "$dir" ]; then echo "shared directory must not be a symlink" >&2; exit 44; fi
mkdir -p "$dir"
if [ -L "$dir" ] || [ ! -d "$dir" ]; then echo "shared path is not a directory" >&2; exit 44; fi
stat -c '%%a %%U:%%G' "$dir"
`, quotedPath)
	result, err := runner.Run(ctx, target, script, nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("prepare shared directory %s: %s", path, strings.TrimSpace(result.Stderr))
	}
	fields := strings.Fields(strings.TrimSpace(result.Stdout))
	if len(fields) != 2 {
		return fmt.Errorf("verify shared directory %s: unexpected stat output %q", path, strings.TrimSpace(result.Stdout))
	}
	perm, parseErr := strconv.ParseUint(fields[0], 8, 32)
	if parseErr != nil {
		return fmt.Errorf("verify shared directory %s: invalid mode %q", path, fields[0])
	}
	if fields[1] != "root:root" {
		return fmt.Errorf("verify shared directory %s: must be owned by root:root, got %s", path, fields[1])
	}
	if perm&0o022 != 0 {
		return fmt.Errorf("verify shared directory %s: mode %04o must not be group- or world-writable", path, perm)
	}
	return nil
}

func normalizeFileMode(mode string) string {
	trimmed := strings.TrimLeft(strings.TrimSpace(mode), "0")
	if trimmed == "" {
		return "0"
	}
	return trimmed
}

func ensureRemoteMetadata(ctx context.Context, runner *sshx.Runner, target sshx.Target, remotePath, mode, owner string) error {
	quotedPath := sshx.ShellQuote(remotePath)
	script := fmt.Sprintf("set -euo pipefail\nif [ -L %s ]; then echo 'refusing symlink' >&2; exit 44; fi\nif [ ! -f %s ]; then echo 'not a regular file' >&2; exit 44; fi\nchmod %s %s\nchown %s %s\nstat -c '%%a %%U:%%G' %s\n",
		quotedPath, quotedPath, sshx.ShellQuote(mode), quotedPath, sshx.ShellQuote(owner), quotedPath, quotedPath)
	result, err := runner.Run(ctx, target, script, nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("enforce mode/owner on %s: %s", remotePath, strings.TrimSpace(result.Stderr))
	}
	fields := strings.Fields(strings.TrimSpace(result.Stdout))
	if len(fields) != 2 {
		return fmt.Errorf("verify mode/owner on %s: unexpected stat output %q", remotePath, strings.TrimSpace(result.Stdout))
	}
	if normalizeFileMode(fields[0]) != normalizeFileMode(mode) || fields[1] != owner {
		return fmt.Errorf("verify mode/owner on %s: got %s %s, want %s %s", remotePath, fields[0], fields[1], mode, owner)
	}
	return nil
}

// UploadIfChanged writes a file atomically when its hash differs and always enforces mode/owner.
func UploadIfChanged(ctx context.Context, runner *sshx.Runner, target sshx.Target, remotePath string, data []byte, mode string, expectedHash string) (bool, error) {
	current, err := RemoteSHA256(ctx, runner, target, remotePath)
	if err != nil {
		return false, err
	}
	dataHash := sha256.Sum256(data)
	if expectedHash == "" {
		expectedHash = hex.EncodeToString(dataHash[:])
	} else if hex.EncodeToString(dataHash[:]) != expectedHash {
		return false, fmt.Errorf("refusing to upload %s: content changed after verification", remotePath)
	}
	if current == expectedHash {
		if err := ensureRemoteMetadata(ctx, runner, target, remotePath, mode, "root:root"); err != nil {
			return false, err
		}
		return false, nil
	}
	dir := filepath.Dir(remotePath)
	script := fmt.Sprintf(`set -euo pipefail
umask 077
tmp=$(mktemp %s/.fudge.tmp.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
chmod %s "$tmp"
chown %s "$tmp"
printf '%%s  %%s\n' %s "$tmp" | sha256sum -c - >/dev/null
mv -f "$tmp" %s
`, sshx.ShellQuote(dir), sshx.ShellQuote(mode), sshx.ShellQuote("root:root"), sshx.ShellQuote(expectedHash), sshx.ShellQuote(remotePath))
	result, err := runner.Run(ctx, target, script, data)
	if err != nil {
		return false, err
	}
	if result.ExitCode != 0 {
		return false, fmt.Errorf("upload %s failed (exit %d): %s", remotePath, result.ExitCode, strings.TrimSpace(result.Stderr))
	}
	if err := ensureRemoteMetadata(ctx, runner, target, remotePath, mode, "root:root"); err != nil {
		return true, err
	}
	after, err := RemoteSHA256(ctx, runner, target, remotePath)
	if err != nil {
		return true, err
	}
	if after != expectedHash {
		return true, fmt.Errorf("checksum mismatch after writing %s: got %s, want %s", remotePath, after, expectedHash)
	}
	return true, nil
}

// UploadBinary ships a host binary if its hash differs and verifies the checksum.
func UploadBinary(ctx context.Context, runner *sshx.Runner, target sshx.Target, remotePath string, artifact *BinaryArtifact) (bool, error) {
	data, err := artifact.readBytes()
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != strings.ToLower(strings.TrimSpace(artifact.SHA256)) {
		if artifact.Path == "" {
			return false, fmt.Errorf("embedded binary %s checksum mismatch: got %s, want %s", artifact.displayName(), hex.EncodeToString(sum[:]), artifact.SHA256)
		}
		return false, fmt.Errorf("binary %s changed after verification", artifact.displayName())
	}
	changed, err := UploadIfChanged(ctx, runner, target, remotePath, data, "0755", artifact.SHA256)
	if err != nil {
		return changed, err
	}
	return changed, nil
}

// verifyRemoteBinaryVersion compares a configured artifact version with the installed binary.
func verifyRemoteBinaryVersion(ctx context.Context, runner *sshx.Runner, target sshx.Target, remotePath, tool, expected string) error {
	expected = normalizeBinaryVersion(tool, expected)
	if expected == "" {
		return fmt.Errorf("configured %s version is empty for %s; refusing unverified binary", tool, target.SSH)
	}
	command := sshx.ShellQuote(remotePath) + " --version"
	if tool == "restic" {
		command = sshx.ShellQuote(remotePath) + " version"
	}
	result, err := runner.Run(ctx, target, command, nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("query %s version on %s: %s", tool, target.SSH, strings.TrimSpace(result.Stderr))
	}
	actual := normalizeBinaryVersion(tool, result.Stdout)
	if actual == "" {
		return fmt.Errorf("parse %s version on %s from %q", tool, target.SSH, strings.TrimSpace(result.Stdout))
	}
	if actual != expected {
		return fmt.Errorf("%s binary version mismatch on %s: remote %s, configured %s", tool, target.SSH, actual, expected)
	}
	return nil
}

// NormalizeBinaryVersion extracts the normalized version token from tool output.
func NormalizeBinaryVersion(tool, value string) string {
	return normalizeBinaryVersion(tool, value)
}

func normalizeBinaryVersion(tool, value string) string {
	fields := strings.Fields(strings.TrimSpace(value))
	if len(fields) == 0 {
		return ""
	}
	version := fields[0]
	if fields[0] == tool && len(fields) >= 2 {
		version = fields[1]
	}
	return strings.TrimPrefix(version, "v")
}

// EnsureCoordinatorPeerAccess installs the dedicated coordinator->peer key and pinned host keys.
func EnsureCoordinatorPeerAccess(ctx context.Context, runner *sshx.Runner, cfg *config.Config, env string, preflights map[string]*HostPreflight, machines map[string]UCMachine) error {
	return ensureCoordinatorPeerAccessMode(ctx, runner, cfg, env, preflights, machines, true)
}

func ensureCoordinatorPeerAccessMode(ctx context.Context, runner *sshx.Runner, cfg *config.Config, env string, preflights map[string]*HostPreflight, machines map[string]UCMachine, generateKey bool) error {
	plan, err := planCoordinatorPeerAccess(ctx, runner, cfg, env, preflights, machines, generateKey, false, false, true)
	if err != nil {
		return err
	}
	return executeCoordinatorPeerAccess(ctx, runner, cfg, env, plan, nil)
}

func validateCoordinationPreflight(cfg *config.Config, machines map[string]UCMachine) error {
	if cfg.Drill.LiveTarget {
		return nil
	}
	for _, host := range cfg.HostList() {
		machine, ok := machines[host]
		if !ok {
			return fmt.Errorf("host machine %q is missing from Uncloud machines", host)
		}
		if _, err := machine.MachineIPv4(); err != nil {
			return fmt.Errorf("host %q subnet: %w", host, err)
		}
	}
	for _, peer := range cfg.PeerHosts() {
		ip, err := machines[peer].MachineIPv4()
		if err != nil {
			return fmt.Errorf("peer %q subnet: %w", peer, err)
		}
		configuredHostKey := cfg.Hosts[peer].HostKey
		if strings.TrimSpace(configuredHostKey) != "" {
			if _, err := pinnedHostKeyLines(configuredHostKey, ip); err != nil {
				return fmt.Errorf("peer %s configured host_key: %w", peer, err)
			}
		}
	}
	return nil
}

type coordinatorPeerPlan struct {
	peerName          string
	preflight         *HostPreflight
	ip                netip.Addr
	hostKeyLines      []string
	configuredHostKey bool
}

type coordinatorAccessPlan struct {
	keyPath            string
	knownHostsPath     string
	coordinatorTarget  sshx.Target
	coordinatorIPv4    netip.Addr
	publicKey          string
	needsKeyGeneration bool
	rotateKey          bool
	repinHostKeys      bool
	allowTOFU          bool
	peers              []coordinatorPeerPlan
}

func planPeerAccess(cfg *config.Config, peer string, preflight *HostPreflight, machines map[string]UCMachine) (coordinatorPeerPlan, error) {
	if preflight == nil {
		return coordinatorPeerPlan{}, fmt.Errorf("peer %s preflight missing", peer)
	}
	machine, ok := machines[peer]
	if !ok {
		return coordinatorPeerPlan{}, fmt.Errorf("peer machine %q missing from Uncloud machines", peer)
	}
	ip, err := machine.MachineIPv4()
	if err != nil {
		return coordinatorPeerPlan{}, fmt.Errorf("peer %q IPv4 unavailable: %w", peer, err)
	}
	configuredHostKey := strings.TrimSpace(cfg.Hosts[peer].HostKey) != ""
	var hostKeyLines []string
	if configuredHostKey {
		hostKeyLines, err = pinnedHostKeyLines(cfg.Hosts[peer].HostKey, ip)
		if err != nil {
			return coordinatorPeerPlan{}, fmt.Errorf("peer %s configured host_key: %w", peer, err)
		}
	}
	return coordinatorPeerPlan{
		peerName: peer, preflight: preflight, ip: ip, hostKeyLines: hostKeyLines, configuredHostKey: configuredHostKey,
	}, nil
}

func planCoordinatorPeerAccess(ctx context.Context, runner *sshx.Runner, cfg *config.Config, env string, preflights map[string]*HostPreflight, machines map[string]UCMachine, generateKey, repinHostKeys, allowTOFU, migrateLegacy bool, rotateKey ...bool) (*coordinatorAccessPlan, error) {
	peers := cfg.PeerHosts()
	if len(peers) == 0 {
		return &coordinatorAccessPlan{}, nil
	}
	plan, err := newCoordinatorAccessPlan(cfg, env, preflights, machines, peers, repinHostKeys, allowTOFU)
	if err != nil {
		return nil, err
	}
	rotate := len(rotateKey) > 0 && rotateKey[0]
	if rotate {
		plan.rotateKey = true
		plan.needsKeyGeneration = true
	}
	if migrateLegacy {
		if err := migrateLegacyCoordinatorPaths(ctx, runner, plan.coordinatorTarget, cfg.Project.Name, env, plan.keyPath, plan.knownHostsPath); err != nil {
			return nil, err
		}
	}
	if err := validatePeerHostKeyPins(ctx, runner, plan.coordinatorTarget, plan.knownHostsPath, plan.peers, repinHostKeys, allowTOFU); err != nil {
		return nil, err
	}
	if rotate {
		return plan, nil
	}
	if err := inspectAndValidateCoordinatorKey(ctx, runner, cfg, env, plan, generateKey, migrateLegacy); err != nil {
		return nil, err
	}
	return plan, nil
}

func newCoordinatorAccessPlan(cfg *config.Config, env string, preflights map[string]*HostPreflight, machines map[string]UCMachine, peers []string, repinHostKeys, allowTOFU bool) (*coordinatorAccessPlan, error) {
	coordinator := preflights[cfg.Project.Coordinator]
	if coordinator == nil {
		return nil, fmt.Errorf("coordinator preflight missing")
	}
	coordinatorMachine, ok := machines[cfg.Project.Coordinator]
	if !ok {
		return nil, fmt.Errorf("coordinator machine %q missing from Uncloud machines", cfg.Project.Coordinator)
	}
	coordinatorIPv4, err := coordinatorMachine.MachineIPv4()
	if err != nil {
		return nil, fmt.Errorf("coordinator %q IPv4 unavailable: %w", cfg.Project.Coordinator, err)
	}
	plan := &coordinatorAccessPlan{
		keyPath:           PeerKeyPath(cfg.Project.Name, env),
		knownHostsPath:    PeerKnownHostsPath(cfg.Project.Name, env),
		coordinatorTarget: coordinator.Target,
		coordinatorIPv4:   coordinatorIPv4,
		repinHostKeys:     repinHostKeys,
		allowTOFU:         allowTOFU,
	}
	for _, peer := range peers {
		peerPlan, err := planPeerAccess(cfg, peer, preflights[peer], machines)
		if err != nil {
			return nil, err
		}
		plan.peers = append(plan.peers, peerPlan)
	}
	return plan, nil
}

func inspectAndValidateCoordinatorKey(ctx context.Context, runner *sshx.Runner, cfg *config.Config, env string, plan *coordinatorAccessPlan, generateKey, migrateLegacy bool) error {
	legacyKey := ""
	if !migrateLegacy {
		legacyKey = legacyPeerKeyPath(cfg.Project.Name, env)
	}
	publicKey, needsGeneration, err := inspectCoordinatorPeerKeyWithLegacy(ctx, runner, plan.coordinatorTarget, plan.keyPath, legacyKey)
	if err != nil {
		return err
	}
	if needsGeneration {
		if !generateKey {
			return fmt.Errorf("coordinator-to-peer SSH key %s is missing on coordinator %s and no coordinator change is recorded in sync state; run fudgectl init to generate it or manually rotate the key and rerun init", plan.keyPath, plan.coordinatorTarget.SSH)
		}
		plan.needsKeyGeneration = true
		return nil
	}
	if err := validateCoordinatorPublicKey(publicKey, plan.keyPath, plan.coordinatorTarget.SSH); err != nil {
		return err
	}
	if err := verifyCoordinatorKeyPairWithLegacy(ctx, runner, plan.coordinatorTarget, plan.keyPath, legacyKey, publicKey); err != nil {
		return err
	}
	plan.publicKey = publicKey
	return nil
}

func callPersist(persist func() error) error {
	if persist == nil {
		return nil
	}
	return persist()
}

func executeCoordinatorPeerAccess(ctx context.Context, runner *sshx.Runner, cfg *config.Config, env string, plan *coordinatorAccessPlan, persist func() error) error {
	if plan == nil || len(plan.peers) == 0 {
		return nil
	}
	publicKey, err := prepareCoordinatorPeerKey(ctx, runner, cfg, env, plan, persist)
	if err != nil {
		return err
	}
	if err := connectCoordinatorPeers(ctx, runner, cfg, env, plan, publicKey, persist); err != nil {
		return err
	}
	if plan.rotateKey {
		return pruneStaleCoordinatorKeys(ctx, runner, plan.coordinatorTarget, cfg.Project.Coordinator, cfg.Project.Name, env, publicKey, plan.coordinatorIPv4)
	}
	return nil
}

func prepareCoordinatorPeerKey(ctx context.Context, runner *sshx.Runner, cfg *config.Config, env string, plan *coordinatorAccessPlan, persist func() error) (string, error) {
	if !plan.needsKeyGeneration {
		return plan.publicKey, nil
	}
	var generated string
	var err error
	if plan.rotateKey {
		generated, err = rotateCoordinatorPeerKey(ctx, runner, plan.coordinatorTarget, cfg.Project.Name, env, plan.keyPath)
	} else {
		generated, err = ensureCoordinatorPeerKey(ctx, runner, plan.coordinatorTarget, cfg.Project.Name, env, plan.keyPath)
	}
	if err != nil {
		return "", err
	}
	if err := validateCoordinatorPublicKey(generated, plan.keyPath, plan.coordinatorTarget.SSH); err != nil {
		return "", err
	}
	if err := verifyCoordinatorKeyPair(ctx, runner, plan.coordinatorTarget, plan.keyPath, generated); err != nil {
		return "", err
	}
	if err := callPersist(persist); err != nil {
		return "", err
	}
	return generated, nil
}

func connectCoordinatorPeers(ctx context.Context, runner *sshx.Runner, cfg *config.Config, env string, plan *coordinatorAccessPlan, publicKey string, persist func() error) error {
	for _, peer := range plan.peers {
		if err := connectCoordinatorToPeer(ctx, runner, plan.coordinatorTarget, cfg, env, peer, plan.keyPath, plan.knownHostsPath, publicKey, plan.coordinatorIPv4, plan.needsKeyGeneration || plan.rotateKey, plan.repinHostKeys, plan.allowTOFU); err != nil {
			return err
		}
		if err := callPersist(persist); err != nil {
			return err
		}
	}
	return nil
}

func rotateCoordinatorPeerKey(ctx context.Context, runner *sshx.Runner, target sshx.Target, project, env, keyPath string) (string, error) {
	comment := sshx.ShellQuote(PeerKeyComment(project, env))
	tmpPath := keyPath + ".new"
	keyScript := fmt.Sprintf(`set -euo pipefail
install -d -m 0700 -o root -g root /root/.ssh
rm -f %s %s
ssh-keygen -t ed25519 -N "" -C %s -f %s >/dev/null
mv -f %s %s
mv -f %s %s
chown root:root %s %s
chmod 600 %s
cat %s
`, sshx.ShellQuote(tmpPath), sshx.ShellQuote(tmpPath+".pub"), comment, sshx.ShellQuote(tmpPath), sshx.ShellQuote(tmpPath), sshx.ShellQuote(keyPath), sshx.ShellQuote(tmpPath+".pub"), sshx.ShellQuote(keyPath+".pub"), sshx.ShellQuote(keyPath), sshx.ShellQuote(keyPath+".pub"), sshx.ShellQuote(keyPath), sshx.ShellQuote(keyPath+".pub"))
	keyResult, err := runner.MustRun(ctx, target, keyScript, nil)
	if err != nil {
		return "", fmt.Errorf("rotate coordinator peer key: %w", err)
	}
	publicKey := strings.TrimSpace(keyResult.Stdout)
	parsed, parseErr := parseCoordinatorPublicKey(publicKey)
	if parseErr != nil {
		return "", fmt.Errorf("rotated coordinator peer key on %s is malformed (%v)", target.SSH, parseErr)
	}
	return parsed.authorizedKeyLine(), nil
}

func ensureCoordinatorPeerKey(ctx context.Context, runner *sshx.Runner, target sshx.Target, project, env, keyPath string) (string, error) {
	comment := sshx.ShellQuote(PeerKeyComment(project, env))
	keyScript := fmt.Sprintf(`set -euo pipefail
install -d -m 0700 -o root -g root /root/.ssh
if [ ! -f %s ]; then
  ssh-keygen -t ed25519 -N "" -C %s -f %s >/dev/null
  chown root:root %s %s.pub
  chmod 600 %s
fi
if [ ! -f %s.pub ]; then
  echo "coordinator peer key public file is missing" >&2
  exit 43
fi
cat %s.pub
`, sshx.ShellQuote(keyPath), comment, sshx.ShellQuote(keyPath), sshx.ShellQuote(keyPath), sshx.ShellQuote(keyPath), sshx.ShellQuote(keyPath), sshx.ShellQuote(keyPath), sshx.ShellQuote(keyPath))
	keyResult, err := runner.MustRun(ctx, target, keyScript, nil)
	if err != nil {
		return "", fmt.Errorf("generate coordinator peer key: %w (manual rotation required if key files are incomplete)", err)
	}
	publicKey := strings.TrimSpace(keyResult.Stdout)
	parsed, parseErr := parseCoordinatorPublicKey(publicKey)
	if parseErr != nil {
		return "", fmt.Errorf("coordinator peer key on %s is malformed (%v); manual rotation required: remove %s and %s.pub and rerun fudgectl init", target.SSH, parseErr, keyPath, keyPath)
	}
	return parsed.authorizedKeyLine(), nil
}

func inspectCoordinatorPeerKey(ctx context.Context, runner *sshx.Runner, target sshx.Target, keyPath string) (string, bool, error) {
	return inspectCoordinatorPeerKeyWithLegacy(ctx, runner, target, keyPath, "")
}

func inspectCoordinatorPeerKeyWithLegacy(ctx context.Context, runner *sshx.Runner, target sshx.Target, keyPath, legacyKeyPath string) (string, bool, error) {
	keyScript := fmt.Sprintf(`set -euo pipefail
key=%s
legacy=%s
if [ ! -e "$key" ] && [ ! -e "$key.pub" ] && [ -n "$legacy" ] && [ -e "$legacy" ]; then key="$legacy"; fi
pub="$key.pub"
if [ ! -e "$key" ] && [ ! -e "$pub" ]; then exit 42; fi
if [ -L "$key" ] || [ -L "$pub" ]; then echo "coordinator peer key files must not be symlinks" >&2; exit 45; fi
if [ ! -f "$key" ] || [ ! -f "$pub" ]; then echo "coordinator peer key files are incomplete" >&2; exit 43; fi
if [ ! -s "$key" ]; then echo "coordinator peer key private file is empty" >&2; exit 44; fi
if head -c 64 "$key" | grep -Eq '^(ssh-|ecdsa-|sk-)'; then echo "coordinator peer key private file contains a public key" >&2; exit 44; fi
meta=$(stat -c '%%a %%U:%%G' "$key")
mode=$(printf '%%s\n' "$meta" | awk '{print $1}')
owner=$(printf '%%s\n' "$meta" | awk '{print $2}')
if [ "$owner" != "root:root" ]; then echo "coordinator peer key must be owned by root:root (got $owner)" >&2; exit 45; fi
case "$mode" in 600|0600) ;; *) echo "coordinator peer key must have mode 0600 (got $mode)" >&2; exit 45 ;; esac
cat "$pub"
`, sshx.ShellQuote(keyPath), sshx.ShellQuote(legacyKeyPath))
	result, err := runner.Run(ctx, target, keyScript, nil)
	if err != nil {
		return "", false, fmt.Errorf("verify coordinator peer key on %s: %w", target.SSH, err)
	}
	switch result.ExitCode {
	case 0:
		parsed, parseErr := parseCoordinatorPublicKey(strings.TrimSpace(result.Stdout))
		if parseErr != nil {
			return "", false, fmt.Errorf("coordinator-to-peer SSH key %s on %s is malformed (%v); manual rotation required: remove %s and %s.pub and rerun fudgectl init", keyPath, target.SSH, parseErr, keyPath, keyPath)
		}
		return parsed.authorizedKeyLine(), false, nil
	case 42:
		return "", true, nil
	case 43, 44:
		return "", false, fmt.Errorf("coordinator-to-peer SSH key %s on %s is incomplete or inconsistent (%s); manual rotation required: remove %s and %s.pub and rerun fudgectl init", keyPath, target.SSH, strings.TrimSpace(result.Stderr), keyPath, keyPath)
	case 45:
		return "", false, fmt.Errorf("coordinator-to-peer SSH key %s on %s failed ownership/mode/symlink validation (%s); manual remediation required: chown root:root and chmod 600 %s", keyPath, target.SSH, strings.TrimSpace(result.Stderr), keyPath)
	default:
		return "", false, fmt.Errorf("verify coordinator peer key on %s failed (exit %d): %s", target.SSH, result.ExitCode, strings.TrimSpace(result.Stderr))
	}
}

type coordinatorPublicKey struct {
	keyType string
	blob    string
	comment string
	marshal []byte
}

func parseCoordinatorPublicKey(publicKey string) (coordinatorPublicKey, error) {
	if strings.ContainsAny(publicKey, "\n\r\x00") {
		return coordinatorPublicKey{}, fmt.Errorf("public key contains control characters")
	}
	trimmed := strings.TrimSpace(publicKey)
	if trimmed == "" {
		return coordinatorPublicKey{}, fmt.Errorf("public key is empty")
	}
	parsed, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil {
		return coordinatorPublicKey{}, fmt.Errorf("parse public key: %w", err)
	}
	if len(options) != 0 {
		return coordinatorPublicKey{}, fmt.Errorf("public key must not contain authorized_keys options")
	}
	if strings.TrimSpace(string(rest)) != "" {
		return coordinatorPublicKey{}, fmt.Errorf("public key contains trailing data")
	}
	if parsed.Type() != "ssh-ed25519" {
		return coordinatorPublicKey{}, fmt.Errorf("public key type %q is not ssh-ed25519", parsed.Type())
	}
	if strings.ContainsAny(comment, "\x00\r\n") {
		return coordinatorPublicKey{}, fmt.Errorf("public key comment contains control characters")
	}
	marshal := parsed.Marshal()
	return coordinatorPublicKey{
		keyType: parsed.Type(),
		blob:    base64.StdEncoding.EncodeToString(marshal),
		comment: comment,
		marshal: marshal,
	}, nil
}

func (k coordinatorPublicKey) authorizedKeyLine() string {
	return k.authorizedKeyLineWithComment(k.comment)
}

func (k coordinatorPublicKey) authorizedKeyLineWithComment(comment string) string {
	line := k.keyType + " " + k.blob
	if comment != "" {
		line += " " + comment
	}
	return line
}

var peerDispatchArgPattern = regexp.MustCompile(`^[A-Za-z0-9._/:@+-]+$`)

func peerDispatchForcedCommand(project, env string) (string, error) {
	if err := config.ValidateName(env); err != nil {
		return "", fmt.Errorf("peer-dispatch env: %w", err)
	}
	dir := HostDir(project, env)
	if err := validateSystemdPathOverride("FUDGE_REMOTE_CONFIG_DIR", dir); err != nil {
		return "", err
	}
	binaryPath := FudgeBinaryPath()
	if err := validateSystemdPathOverride("FUDGE_REMOTE_FUDGE_BIN", binaryPath); err != nil {
		return "", fmt.Errorf("peer-dispatch binary: %w", err)
	}
	if !peerDispatchArgPattern.MatchString(dir) || !peerDispatchArgPattern.MatchString(env) || !peerDispatchArgPattern.MatchString(binaryPath) {
		return "", fmt.Errorf("peer-dispatch scope contains unsupported characters")
	}
	return fmt.Sprintf("%s peer-dispatch --allowed-dir %s --allowed-env %s", binaryPath, sshx.ShellQuote(dir), sshx.ShellQuote(env)), nil
}

func validateCoordinatorPublicKey(publicKey, keyPath, targetSSH string) error {
	if _, err := parseCoordinatorPublicKey(publicKey); err != nil {
		return fmt.Errorf("coordinator-to-peer SSH key %s on %s is malformed or mismatched (%v); manual rotation required: remove %s and %s.pub and rerun fudgectl init", keyPath, targetSSH, err, keyPath, keyPath)
	}
	return nil
}

func verifyCoordinatorKeyPair(ctx context.Context, runner *sshx.Runner, target sshx.Target, keyPath, publicKey string) error {
	return verifyCoordinatorKeyPairWithLegacy(ctx, runner, target, keyPath, "", publicKey)
}

func verifyCoordinatorKeyPairWithLegacy(ctx context.Context, runner *sshx.Runner, target sshx.Target, keyPath, legacyKeyPath, publicKey string) error {
	parsedPublic, err := parseCoordinatorPublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("coordinator-to-peer SSH key %s on %s is malformed (%v); manual rotation required: remove %s and %s.pub and rerun fudgectl init", keyPath, target.SSH, err, keyPath, keyPath)
	}
	verifyScript := "ssh-keygen -y -f " + sshx.ShellQuote(keyPath)
	if legacyKeyPath != "" {
		verifyScript = fmt.Sprintf(`set -euo pipefail
key=%s
legacy=%s
if [ ! -e "$key" ] && [ -e "$legacy" ]; then key="$legacy"; fi
ssh-keygen -y -f "$key"
`, sshx.ShellQuote(keyPath), sshx.ShellQuote(legacyKeyPath))
	}
	result, err := runner.Run(ctx, target, verifyScript, nil)
	if err != nil {
		return fmt.Errorf("verify coordinator-to-peer SSH key pair on %s: %w", target.SSH, err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("coordinator-to-peer SSH key %s on %s cannot be derived from its private key (%s); manual rotation required: remove %s and %s.pub and rerun fudgectl init", keyPath, target.SSH, strings.TrimSpace(result.Stderr), keyPath, keyPath)
	}
	derived, parseErr := parseCoordinatorPublicKey(strings.TrimSpace(result.Stdout))
	if parseErr != nil {
		return fmt.Errorf("coordinator-to-peer SSH key %s on %s cannot be derived from its private key (%v); manual rotation required: remove %s and %s.pub and rerun fudgectl init", keyPath, target.SSH, parseErr, keyPath, keyPath)
	}
	if !bytes.Equal(parsedPublic.marshal, derived.marshal) {
		return fmt.Errorf("coordinator-to-peer SSH key %s on %s has a public/private key mismatch; manual rotation required: remove %s and %s.pub and rerun fudgectl init", keyPath, target.SSH, keyPath, keyPath)
	}
	return nil
}
