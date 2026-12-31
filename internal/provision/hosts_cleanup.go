package provision

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"golang.org/x/crypto/ssh"
)

// migrateLegacyCoordinatorPaths moves legacy project-env key and known_hosts
// files to their EnvKey-derived paths without rotating key material.
func migrateLegacyCoordinatorPaths(ctx context.Context, runner *sshx.Runner, target sshx.Target, project, env, keyPath, knownHostsPath string) error {
	if testPathOverride("FUDGE_PEER_KEY") != "" || testPathOverride("FUDGE_PEER_KNOWN_HOSTS") != "" {
		return nil
	}
	legacyKey := legacyPeerKeyPath(project, env)
	legacyKnownHosts := legacyPeerKnownHostsPath(project, env)
	if keyPath == legacyKey && knownHostsPath == legacyKnownHosts {
		return nil
	}
	script := fmt.Sprintf(`set -euo pipefail
install -d -m 0700 -o root -g root /root/.ssh
if [ ! -e %s ] && [ ! -e %s.pub ] && [ -e %s ]; then
  mv -f %s %s
  if [ -e %s.pub ]; then mv -f %s.pub %s.pub; fi
  chmod 600 %s
fi
if [ ! -e %s ] && [ -e %s ]; then
  mv -f %s %s
  chmod 600 %s
fi
`, sshx.ShellQuote(keyPath), sshx.ShellQuote(keyPath), sshx.ShellQuote(legacyKey),
		sshx.ShellQuote(legacyKey), sshx.ShellQuote(keyPath),
		sshx.ShellQuote(legacyKey), sshx.ShellQuote(legacyKey), sshx.ShellQuote(keyPath), sshx.ShellQuote(keyPath),
		sshx.ShellQuote(knownHostsPath), sshx.ShellQuote(legacyKnownHosts),
		sshx.ShellQuote(legacyKnownHosts), sshx.ShellQuote(knownHostsPath), sshx.ShellQuote(knownHostsPath))
	result, err := runner.Run(ctx, target, script, nil)
	if err != nil {
		return fmt.Errorf("migrate legacy coordinator SSH paths: %w", err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("migrate legacy coordinator SSH paths failed (exit %d): %s", result.ExitCode, strings.TrimSpace(result.Stderr))
	}
	return nil
}
func connectCoordinatorToPeer(ctx context.Context, runner *sshx.Runner, coordinatorTarget sshx.Target, cfg *config.Config, env string, peer coordinatorPeerPlan, keyPath, knownHostsPath, publicKey string, coordinatorIPv4 netip.Addr, pruneOldKeys, repinHostKeys, allowTOFU bool) error {
	if peer.preflight == nil {
		return fmt.Errorf("peer %s preflight missing", peer.peerName)
	}
	existing, err := readKnownHostsFile(ctx, runner, coordinatorTarget, knownHostsPath)
	if err != nil {
		return fmt.Errorf("read pinned peer host keys: %w", err)
	}
	hostKeyLines, err := resolvePeerHostKeyLines(ctx, runner, coordinatorTarget, peer, existing, repinHostKeys, allowTOFU)
	if err != nil {
		return err
	}
	if len(hostKeyLines) > 0 {
		if err := writePinnedHostKeyLines(ctx, runner, coordinatorTarget, peer.peerName, knownHostsPath, hostKeyLines); err != nil {
			return err
		}
	}
	var authorizeErr error
	if pruneOldKeys {
		authorizeErr = authorizeCoordinatorKey(ctx, runner, peer.preflight.Target, peer.peerName, cfg.Project.Name, env, publicKey, coordinatorIPv4)
	} else {
		authorizeErr = verifyOrAuthorizeCoordinatorKey(ctx, runner, peer.preflight.Target, peer.peerName, cfg.Project.Name, env, publicKey, coordinatorIPv4)
	}
	if authorizeErr != nil {
		return authorizeErr
	}
	if err := verifyPeerReachability(ctx, runner, coordinatorTarget, peer.peerName, keyPath, knownHostsPath, peer.ip.String()); err != nil {
		return err
	}
	return pruneStaleCoordinatorKeys(ctx, runner, peer.preflight.Target, peer.peerName, cfg.Project.Name, env, publicKey, coordinatorIPv4)
}

func validatePeerHostKeyPins(ctx context.Context, runner *sshx.Runner, coordinatorTarget sshx.Target, knownHostsPath string, peers []coordinatorPeerPlan, repinHostKeys, allowTOFU bool) error {
	if repinHostKeys || allowTOFU {
		return nil
	}
	needsCheck := false
	for _, peer := range peers {
		if !peer.configuredHostKey {
			needsCheck = true
			break
		}
	}
	if !needsCheck {
		return nil
	}
	existing, err := readKnownHostsFile(ctx, runner, coordinatorTarget, knownHostsPath)
	if err != nil {
		return fmt.Errorf("read pinned peer host keys: %w", err)
	}
	for _, peer := range peers {
		if peer.configuredHostKey {
			continue
		}
		if len(knownHostsLinesForIP(existing, peer.ip.String())) == 0 {
			return fmt.Errorf("peer %s has no pinned host key for %s; configure [hosts.%s].host_key or pass --allow-tofu/--repin-host-keys", peer.peerName, peer.ip, peer.peerName)
		}
	}
	return nil
}

func hostKeyFingerprints(lines []string) []string {
	fingerprints := []string{}
	for _, line := range lines {
		fields := strings.Fields(line)
		keyFields := fields
		if len(fields) > 0 && !sshx.IsKnownHostKeyType(fields[0]) {
			keyFields = fields[1:]
		}
		if len(keyFields) < 2 {
			continue
		}
		parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.Join(keyFields, " ")))
		if err != nil {
			continue
		}
		fingerprints = append(fingerprints, ssh.FingerprintSHA256(parsed))
	}
	return fingerprints
}

func resolvePeerHostKeyLines(ctx context.Context, runner *sshx.Runner, coordinatorTarget sshx.Target, peer coordinatorPeerPlan, existing string, repinHostKeys, allowTOFU bool) ([]string, error) {
	if peer.configuredHostKey {
		return peer.hostKeyLines, nil
	}
	existingForPeer := knownHostsLinesForIP(existing, peer.ip.String())
	if len(existingForPeer) > 0 && !repinHostKeys {
		return nil, nil
	}
	if len(existingForPeer) == 0 && !repinHostKeys && !allowTOFU {
		return nil, fmt.Errorf("peer %s has no pinned host key for %s; configure [hosts.%s].host_key or pass --allow-tofu/--repin-host-keys", peer.peerName, peer.ip, peer.peerName)
	}
	scanResult, err := runner.MustRun(ctx, coordinatorTarget, fmt.Sprintf("ssh-keyscan -T 10 %s", sshx.ShellQuote(peer.ip.String())), nil)
	if err != nil {
		return nil, fmt.Errorf("pin peer %s host key: %w", peer.peerName, err)
	}
	hostKeyLines, err := validateScannedHostKeyLines(scanHostKeyLines(scanResult.Stdout), peer.ip)
	if err != nil {
		return nil, fmt.Errorf("pin peer %s host key: %w", peer.peerName, err)
	}
	fingerprints := strings.Join(hostKeyFingerprints(hostKeyLines), ",")
	if len(existingForPeer) > 0 {
		oldFingerprints := strings.Join(hostKeyFingerprints(existingForPeer), ",")
		fmt.Fprintf(os.Stderr, "warning: repinning peer %s host key via unauthenticated ssh-keyscan (--repin-host-keys) old=%s new=%s\n", peer.peerName, oldFingerprints, fingerprints)
	} else {
		fmt.Fprintf(os.Stderr, "warning: pinning peer %s host key via unauthenticated ssh-keyscan (TOFU; --allow-tofu) fingerprint=%s\n", peer.peerName, fingerprints)
	}
	return hostKeyLines, nil
}

const authorizedKeysGuard = `if [ -L "$auth" ]; then echo "authorized_keys must not be a symlink" >&2; exit 44; fi
if [ -e "$auth" ]; then
  if [ ! -f "$auth" ]; then echo "authorized_keys is not a regular file" >&2; exit 44; fi
  meta=$(stat -c '%a %U:%G' "$auth")
  mode=$(printf '%s\n' "$meta" | awk '{print $1}')
  owner=$(printf '%s\n' "$meta" | awk '{print $2}')
  if [ "$owner" != "root:root" ]; then echo "authorized_keys is not owned by root: $owner" >&2; exit 45; fi
  case "$mode" in 600|0600) ;; *) echo "authorized_keys must have mode 0600 (got $mode)" >&2; exit 46 ;; esac
fi
`

func authorizedKeysGuardError(peer string, exitCode int, stderr string) error {
	switch exitCode {
	case 44, 45, 46:
		return fmt.Errorf("authorize coordinator key on peer %s refused: %s", peer, strings.TrimSpace(stderr))
	default:
		return fmt.Errorf("authorize coordinator key on peer %s failed (exit %d): %s", peer, exitCode, strings.TrimSpace(stderr))
	}
}

func verifyOrAuthorizeCoordinatorKey(ctx context.Context, runner *sshx.Runner, target sshx.Target, peer, project, env, publicKey string, coordinatorIPv4 netip.Addr) error {
	if !coordinatorIPv4.Is4() {
		return fmt.Errorf("coordinator IPv4 address unavailable for peer %s", peer)
	}
	parsed, err := parseCoordinatorPublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("invalid coordinator public key for peer %s: %w", peer, err)
	}
	forcedCommand, err := peerDispatchForcedCommand(project, env)
	if err != nil {
		return fmt.Errorf("peer-dispatch forced command for peer %s: %w", peer, err)
	}
	keyBlob := parsed.blob
	comment := PeerKeyComment(project, env)
	legacyComment := legacyPeerKeyComment(project, env)
	restrictedKey := fmt.Sprintf(`restrict,from="%s",command="%s" %s`, coordinatorIPv4.String(), forcedCommand, parsed.authorizedKeyLineWithComment(comment))
	legacyRestrictedKey := fmt.Sprintf(`restrict,from="%s",command="%s" %s`, coordinatorIPv4.String(), forcedCommand, parsed.authorizedKeyLineWithComment(legacyComment))
	script := fmt.Sprintf(`set -euo pipefail
install -d -m 0700 -o root -g root /root/.ssh
auth=/root/.ssh/authorized_keys
%s
if [ -e "$auth" ]; then
  if grep -Fxq -- %s "$auth"; then
    exit 0
  fi
  if grep -Fxq -- %s "$auth"; then
    tmp=$(mktemp /root/.ssh/.fudge-authorized.XXXXXX)
    trap 'rm -f "$tmp"' EXIT
    awk -v old=%s -v new=%s '{ if ($0 == old) print new; else print }' "$auth" > "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$auth"
    exit 0
  fi
  if awk -v blob=%s -v comment=%s -v legacy=%s '
  {
    for (i = 1; i <= NF; i++) if ($i == blob) found = 1
    if (NF > 0 && ($NF == comment || $NF == legacy)) found = 1
  }
  END { exit(found ? 0 : 1) }' "$auth"; then
    echo "existing fudge coordinator key entry differs from coordinator key" >&2
    exit 43
  fi
fi
tmp=$(mktemp /root/.ssh/.fudge-authorized.XXXXXX)
trap 'rm -f "$tmp"' EXIT
if [ -e "$auth" ]; then
  cat "$auth" > "$tmp"
fi
printf '%%s\n' %s >> "$tmp"
chmod 600 "$tmp"
mv -f "$tmp" "$auth"
`, authorizedKeysGuard, sshx.ShellQuote(restrictedKey), sshx.ShellQuote(legacyRestrictedKey), sshx.ShellQuote(legacyRestrictedKey), sshx.ShellQuote(restrictedKey), sshx.ShellQuote(keyBlob), sshx.ShellQuote(comment), sshx.ShellQuote(legacyComment), sshx.ShellQuote(restrictedKey))
	result, err := runner.Run(ctx, target, script, nil)
	if err != nil {
		return fmt.Errorf("authorize coordinator key on peer %s: %w", peer, err)
	}
	if result.ExitCode == 43 {
		return fmt.Errorf("coordinator-to-peer SSH key mismatch on peer %s; manual rotation required: remove the old %s authorized_keys entry and rerun fudgectl init", peer, comment)
	}
	if result.ExitCode != 0 {
		return authorizedKeysGuardError(peer, result.ExitCode, result.Stderr)
	}
	return nil
}

func authorizeCoordinatorKey(ctx context.Context, runner *sshx.Runner, target sshx.Target, peer, project, env, publicKey string, coordinatorIPv4 netip.Addr) error {
	if !coordinatorIPv4.Is4() {
		return fmt.Errorf("coordinator IPv4 address unavailable for peer %s", peer)
	}
	parsed, err := parseCoordinatorPublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("invalid coordinator public key for peer %s: %w", peer, err)
	}
	forcedCommand, err := peerDispatchForcedCommand(project, env)
	if err != nil {
		return fmt.Errorf("peer-dispatch forced command for peer %s: %w", peer, err)
	}
	restrictedKey := fmt.Sprintf(`restrict,from="%s",command="%s" %s`, coordinatorIPv4.String(), forcedCommand, parsed.authorizedKeyLineWithComment(PeerKeyComment(project, env)))
	authorizeScript := fmt.Sprintf(`set -euo pipefail
install -d -m 0700 -o root -g root /root/.ssh
auth=/root/.ssh/authorized_keys
%s
if [ -e "$auth" ] && grep -Fxq -- %s "$auth"; then
  exit 0
fi
tmp=$(mktemp /root/.ssh/.fudge-authorized.XXXXXX)
trap 'rm -f "$tmp"' EXIT
if [ -e "$auth" ]; then
  cat "$auth" > "$tmp"
fi
printf '%%s\n' %s >> "$tmp"
chmod 600 "$tmp"
mv -f "$tmp" "$auth"
`, authorizedKeysGuard, sshx.ShellQuote(restrictedKey), sshx.ShellQuote(restrictedKey))
	result, err := runner.Run(ctx, target, authorizeScript, nil)
	if err != nil {
		return fmt.Errorf("authorize coordinator key on peer %s: %w", peer, err)
	}
	if result.ExitCode != 0 {
		return authorizedKeysGuardError(peer, result.ExitCode, result.Stderr)
	}
	return nil
}

func pruneStaleCoordinatorKeys(ctx context.Context, runner *sshx.Runner, target sshx.Target, peer, project, env, publicKey string, coordinatorIPv4 netip.Addr) error {
	if !coordinatorIPv4.Is4() {
		return fmt.Errorf("coordinator IPv4 address unavailable for peer %s", peer)
	}
	parsed, err := parseCoordinatorPublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("invalid coordinator public key for peer %s: %w", peer, err)
	}
	forcedCommand, err := peerDispatchForcedCommand(project, env)
	if err != nil {
		return fmt.Errorf("peer-dispatch forced command for peer %s: %w", peer, err)
	}
	keyBlob := parsed.blob
	comment := PeerKeyComment(project, env)
	legacyComment := legacyPeerKeyComment(project, env)
	restrictedKey := fmt.Sprintf(`restrict,from="%s",command="%s" %s`, coordinatorIPv4.String(), forcedCommand, parsed.authorizedKeyLineWithComment(comment))
	pruneScript := fmt.Sprintf(`set -euo pipefail
auth=/root/.ssh/authorized_keys
%s
if [ ! -e "$auth" ]; then exit 0; fi
tmp=$(mktemp /root/.ssh/.fudge-authorized.XXXXXX)
trap 'rm -f "$tmp"' EXIT
awk -v keep=%s -v blob=%s -v comment=%s -v legacy=%s '
{
  if ($0 == keep) { print; next }
  drop = 0
  for (i = 1; i <= NF; i++) if ($i == blob) drop = 1
  if (NF > 0 && ($NF == comment || $NF == legacy)) drop = 1
  if (!drop) print
}' "$auth" > "$tmp"
chmod 600 "$tmp"
mv -f "$tmp" "$auth"
`, authorizedKeysGuard, sshx.ShellQuote(restrictedKey), sshx.ShellQuote(keyBlob), sshx.ShellQuote(comment), sshx.ShellQuote(legacyComment))
	result, err := runner.Run(ctx, target, pruneScript, nil)
	if err != nil {
		return fmt.Errorf("prune stale coordinator keys on peer %s: %w", peer, err)
	}
	if result.ExitCode != 0 {
		return authorizedKeysGuardError(peer, result.ExitCode, result.Stderr)
	}
	return nil
}
func pinnedHostKeyLines(configuredHostKey string, ip netip.Addr) ([]string, error) {
	lines := []string{}
	host := ip.String()
	for _, raw := range strings.Split(configuredHostKey, "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		line, err := parsePinnedPeerHostKeyLine(trimmed, host)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("pinned host key is empty")
	}
	return lines, nil
}

func parsePinnedPeerHostKeyLine(trimmed, host string) (string, error) {
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return "", fmt.Errorf("pinned host key line is empty")
	}
	if len(fields) < 2 {
		return "", fmt.Errorf("pinned host key must be 'ip keytype key' or 'keytype key'")
	}
	keyFields := fields
	if !sshx.IsKnownHostKeyType(fields[0]) {
		if len(fields) < 3 {
			return "", fmt.Errorf("pinned host key must be 'ip keytype key' or 'keytype key'")
		}
		if err := sshx.ValidateKnownHostsHostToken(fields[0]); err != nil {
			return "", fmt.Errorf("pinned host key host %q is invalid: %w", fields[0], err)
		}
		if fields[0] != host {
			return "", fmt.Errorf("pinned host key host %q does not match peer IP %s", fields[0], host)
		}
		keyFields = fields[1:]
	}
	if len(keyFields) < 2 || !sshx.IsKnownHostKeyType(keyFields[0]) || keyFields[1] == "" {
		return "", fmt.Errorf("pinned host key has invalid key type or key data")
	}
	return host + " " + strings.Join(keyFields, " "), nil
}

func writePinnedHostKeyLines(ctx context.Context, runner *sshx.Runner, target sshx.Target, peer, knownHostsPath string, hostKeyLines []string) error {
	existing, readErr := readKnownHostsFile(ctx, runner, target, knownHostsPath)
	if readErr != nil {
		return fmt.Errorf("read pinned peer host keys: %w", readErr)
	}
	merged := mergeKnownHosts(existing, hostKeyLines)
	if err := EnsureDirectory(ctx, runner, target, "/root/.ssh", "0700"); err != nil {
		return fmt.Errorf("ensure /root/.ssh: %w", err)
	}
	if err := runner.WriteFile(ctx, target, knownHostsPath, []byte(merged), "0600", "root:root"); err != nil {
		return fmt.Errorf("write pinned peer host keys for %s: %w", peer, err)
	}
	return nil
}

func removeAuthorizedKeyEntries(ctx context.Context, runner *sshx.Runner, target sshx.Target, peer, project, env, keyBlob string) error {
	comment := PeerKeyComment(project, env)
	legacyComment := legacyPeerKeyComment(project, env)
	script := fmt.Sprintf(`set -euo pipefail
auth=/root/.ssh/authorized_keys
%s
if [ ! -e "$auth" ]; then exit 0; fi
tmp=$(mktemp /root/.ssh/.fudge-authorized.XXXXXX)
trap 'rm -f "$tmp"' EXIT
awk -v blob=%s -v comment=%s -v legacy=%s '
{
  drop = 0
  for (i = 1; i <= NF; i++) if ($i == blob) drop = 1
  if (NF > 0 && ($NF == comment || $NF == legacy)) drop = 1
  if (!drop) print
}' "$auth" > "$tmp"
chmod 600 "$tmp"
mv -f "$tmp" "$auth"
`, authorizedKeysGuard, sshx.ShellQuote(keyBlob), sshx.ShellQuote(comment), sshx.ShellQuote(legacyComment))
	result, err := runner.Run(ctx, target, script, nil)
	if err != nil {
		return fmt.Errorf("remove coordinator key from peer %s: %w", peer, err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("remove coordinator key from peer %s failed (exit %d): %s", peer, result.ExitCode, strings.TrimSpace(result.Stderr))
	}
	return nil
}

func filterKnownHostsIP(content, ip string) (string, bool) {
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	kept := make([]string, 0, len(lines))
	removed := false
	for _, line := range lines {
		fields := strings.Fields(line)
		drop := false
		if len(fields) > 0 {
			for _, host := range strings.Split(fields[0], ",") {
				if host == ip {
					drop = true
					break
				}
			}
		}
		if drop {
			removed = true
			continue
		}
		kept = append(kept, line)
	}
	if !removed {
		return content, false
	}
	if len(kept) == 0 {
		return "", true
	}
	return strings.Join(kept, "\n") + "\n", true
}

func removeKnownHostsIP(ctx context.Context, runner *sshx.Runner, target sshx.Target, knownHostsPath, ip string) error {
	exists, err := RemoteFileExists(ctx, runner, target, knownHostsPath)
	if err != nil {
		return fmt.Errorf("check coordinator known_hosts: %w", err)
	}
	if !exists {
		return nil
	}
	content, err := runner.ReadFile(ctx, target, knownHostsPath)
	if err != nil {
		return fmt.Errorf("read coordinator known_hosts: %w", err)
	}
	updated, removed := filterKnownHostsIP(string(content), ip)
	if !removed {
		return nil
	}
	if err := runner.WriteFile(ctx, target, knownHostsPath, []byte(updated), "0600", "root:root"); err != nil {
		return fmt.Errorf("write coordinator known_hosts: %w", err)
	}
	return nil
}

func scanHostKeyLines(stdout string) []string {
	scanLines := []string{}
	for _, line := range strings.Split(stdout, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			scanLines = append(scanLines, trimmed)
		}
	}
	return scanLines
}

func validateScannedHostKeyLines(lines []string, ip netip.Addr) ([]string, error) {
	if len(lines) == 0 {
		return nil, fmt.Errorf("ssh-keyscan returned no host key for %s", ip)
	}
	validated := make([]string, 0, len(lines))
	for _, line := range lines {
		normalized, supported, err := validateScannedHostKeyLine(line, ip)
		if err != nil {
			return nil, err
		}
		if supported {
			validated = append(validated, normalized)
		}
	}
	if len(validated) == 0 {
		return nil, fmt.Errorf("ssh-keyscan returned no supported host key for %s", ip)
	}
	return validated, nil
}

func validateScannedHostKeyLine(line string, ip netip.Addr) (string, bool, error) {
	marker, hosts, _, _, rest, err := ssh.ParseKnownHosts([]byte(line))
	if err != nil {
		return "", false, fmt.Errorf("ssh-keyscan returned invalid host key %q: %w", line, err)
	}
	if marker != "" || len(bytes.TrimSpace(rest)) > 0 {
		return "", false, fmt.Errorf("ssh-keyscan returned unexpected host key entry %q", line)
	}
	matched := false
	for _, host := range hosts {
		if host == ip.String() {
			matched = true
			break
		}
	}
	if !matched {
		return "", false, fmt.Errorf("ssh-keyscan returned host key for %v, want %s", hosts, ip)
	}
	fields := strings.Fields(line)
	keyFields := fields
	if len(fields) == 0 {
		return "", false, fmt.Errorf("ssh-keyscan returned host key without key type %q", line)
	}
	if !sshx.IsKnownHostKeyType(fields[0]) {
		if len(fields) < 2 {
			return "", false, fmt.Errorf("ssh-keyscan returned host key without key type %q", line)
		}
		keyFields = fields[1:]
	}
	if len(keyFields) < 2 {
		return "", false, fmt.Errorf("ssh-keyscan returned host key without key type %q", line)
	}
	if !sshx.IsKnownHostKeyType(keyFields[0]) {
		return "", false, nil
	}
	return ip.String() + " " + strings.Join(keyFields, " "), true, nil
}

func readKnownHostsFile(ctx context.Context, runner *sshx.Runner, target sshx.Target, knownHostsPath string) (string, error) {
	exists, err := RemoteFileExists(ctx, runner, target, knownHostsPath)
	if err != nil {
		return "", err
	}
	if !exists {
		return "", nil
	}
	content, err := runner.ReadFile(ctx, target, knownHostsPath)
	if err != nil {
		return "", err
	}
	return string(content), nil
}

func knownHostsLinesForIP(content, ip string) []string {
	lines := []string{}
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		for _, host := range strings.Split(fields[0], ",") {
			if host == ip {
				lines = append(lines, trimmed)
				break
			}
		}
	}
	return lines
}

func verifyPeerReachability(ctx context.Context, runner *sshx.Runner, target sshx.Target, peer, keyPath, knownHostsPath, ip string) error {
	verifyScript := fmt.Sprintf("ssh -i %s -o IdentitiesOnly=yes -o UserKnownHostsFile=%s -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 root@%s true",
		sshx.ShellQuote(keyPath), sshx.ShellQuote(knownHostsPath), ip)
	if _, err := runner.MustRun(ctx, target, verifyScript, nil); err != nil {
		return fmt.Errorf("coordinator->peer %s reachability failed (manual firewall tcp/22 on uncloud interface prerequisite): %w", peer, err)
	}
	return nil
}

func knownHostsLineHosts(line string) []string {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil
	}
	return strings.Split(fields[0], ",")
}

func mergeKnownHosts(existing string, lines []string) string {
	incomingHosts := map[string]bool{}
	incoming := []string{}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, host := range knownHostsLineHosts(trimmed) {
			incomingHosts[host] = true
		}
		incoming = append(incoming, trimmed)
	}
	seen := map[string]bool{}
	merged := []string{}
	appendUnique := func(line string) {
		if line == "" || seen[line] {
			return
		}
		seen[line] = true
		merged = append(merged, line)
	}
	for _, line := range strings.Split(existing, "\n") {
		trimmed := strings.TrimSpace(line)
		replaced := false
		for _, host := range knownHostsLineHosts(trimmed) {
			if incomingHosts[host] {
				replaced = true
				break
			}
		}
		if !replaced {
			appendUnique(trimmed)
		}
	}
	for _, trimmed := range incoming {
		appendUnique(trimmed)
	}
	sort.Strings(merged)
	if len(merged) == 0 {
		return ""
	}
	return strings.Join(merged, "\n") + "\n"
}
