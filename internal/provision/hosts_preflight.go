package provision

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

const ClockSkewTolerance = 30 * time.Second

// CheckHostClockSkew verifies the host clock is within ClockSkewTolerance of
// the S3 endpoint Date header. Empty endpoints skip the check.
func CheckHostClockSkew(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine, endpoint string) error {
	return CheckHostClockSkewWithOption(ctx, runner, target, machine, endpoint, s3store.InsecureEndpointAllowed(endpoint))
}

// CheckHostClockSkewWithOption verifies host clock skew with an explicit
// plain-HTTP endpoint opt-in (the e2e gateway exception).
func CheckHostClockSkewWithOption(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine, endpoint string, allowInsecure bool) error {
	if strings.TrimSpace(endpoint) == "" {
		return nil
	}
	serverDate, err := s3store.ServerDateWithOption(ctx, endpoint, allowInsecure || s3store.InsecureEndpointAllowed(endpoint))
	if err != nil {
		return fmt.Errorf("host %s clock skew check: %w", machine, err)
	}
	result, err := runner.Run(ctx, target, "date -u +%s", nil)
	if err != nil {
		return fmt.Errorf("host %s clock check: %w", machine, err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("host %s clock check failed (exit %d): %s", machine, result.ExitCode, strings.TrimSpace(result.Stderr))
	}
	epoch, err := strconv.ParseInt(strings.TrimSpace(result.Stdout), 10, 64)
	if err != nil {
		return fmt.Errorf("host %s clock check parse %q: %w", machine, strings.TrimSpace(result.Stdout), err)
	}
	skew := time.Unix(epoch, 0).Sub(serverDate)
	if skew < 0 {
		skew = -skew
	}
	if skew > ClockSkewTolerance {
		return fmt.Errorf("host %s clock skew %s exceeds tolerance %s", machine, skew.Round(time.Second), ClockSkewTolerance)
	}
	return nil
}

// CheckHostNTP returns a warning message when NTP is explicitly disabled or
// unavailable on the host. NTP state is a lease prerequisite warning, not a gate.
func CheckHostNTP(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string) string {
	script := `if command -v timedatectl >/dev/null 2>&1; then timedatectl show -p NTP --value 2>/dev/null; else exit 42; fi`
	result, err := runner.Run(ctx, target, script, nil)
	if err != nil {
		return fmt.Sprintf("NTP status unavailable on host %s: %v", machine, err)
	}
	if result.ExitCode != 0 {
		return fmt.Sprintf("NTP status unavailable on host %s (timedatectl exit %d); clock sync is a lease prerequisite", machine, result.ExitCode)
	}
	value := strings.TrimSpace(result.Stdout)
	if value == "yes" {
		return ""
	}
	return fmt.Sprintf("NTP is not enabled on host %s (timedatectl NTP=%q); clock sync is a lease prerequisite", machine, value)
}

var uncloudVersionPattern = regexp.MustCompile(`Version:\s*([0-9]+\.[0-9]+\.[0-9A-Za-z.-]+)`)

// PreflightHost validates Linux/systemd capabilities, root/sudo, arch, and role prerequisites without mutation.
// When tempDirs is provided, pinned known_hosts files are created there and owned by the caller.
func PreflightHost(ctx context.Context, runner *sshx.Runner, cfg *config.Config, machine, sshTarget, role string, tempDirs ...string) (*HostPreflight, error) {
	tempDir := ""
	if len(tempDirs) > 0 {
		tempDir = tempDirs[0]
	}
	hostKey := ""
	if cfg != nil {
		if role == string(config.RoleDrill) {
			hostKey = cfg.Drill.HostKey
		} else {
			hostKey = cfg.Hosts[machine].HostKey
		}
	}
	target, cleanup, err := resolveSSHTarget(ctx, runner, machine, sshTarget, hostKey, tempDir)
	if err != nil {
		return nil, err
	}
	preflight, err := preflightHostChecks(ctx, runner, cfg, target, machine, sshTarget, role)
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	preflight.cleanup = cleanup
	return preflight, nil
}

func preflightHostChecks(ctx context.Context, runner *sshx.Runner, cfg *config.Config, target sshx.Target, machine, sshTarget, role string) (*HostPreflight, error) {
	if err := CheckHostCapabilities(ctx, runner, target, machine); err != nil {
		return nil, err
	}
	arch, err := resolveHostArch(ctx, runner, target, machine)
	if err != nil {
		return nil, err
	}
	preflight := &HostPreflight{Machine: machine, SSH: sshTarget, Role: role, Arch: arch, Target: target}
	if err := CheckHostClockSkewWithOption(ctx, runner, target, machine, cfg.S3.Endpoint, cfg.AllowInsecureS3()); err != nil {
		return nil, err
	}
	if warning := CheckHostNTP(ctx, runner, target, machine); warning != "" {
		preflight.Warnings = append(preflight.Warnings, warning)
	}
	if role == string(config.RoleDrill) {
		if err := CheckDrillIsolation(ctx, runner, cfg, target, machine, nil); err != nil {
			return nil, err
		}
		if err := checkDrillDocker(ctx, runner, cfg, target, machine, preflight); err != nil {
			return nil, err
		}
		return preflight, nil
	}
	if err := checkUncloudd(ctx, runner, target, machine, preflight); err != nil {
		return nil, err
	}
	if err := checkUncloudMachineNameForRole(ctx, runner, target, machine, role == string(config.RoleLiveTarget)); err != nil {
		return nil, err
	}
	if err := checkProductionDocker(ctx, runner, target, machine); err != nil {
		return nil, err
	}
	return preflight, nil
}

func dockerVersionProbeCommand() string {
	return "if ! command -v docker >/dev/null 2>&1; then exit 127; fi; docker version --format '{{.Server.Version}}'"
}

func normalizeDockerVersion(version string) string {
	return strings.TrimPrefix(strings.TrimSpace(version), "v")
}

func dockerCommandNotFound(stderr string) bool {
	lowered := strings.ToLower(stderr)
	if !strings.Contains(lowered, "docker") {
		return false
	}
	return strings.Contains(lowered, "command not found") || strings.Contains(lowered, ": not found")
}

func probeDockerVersion(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string) (string, bool, error) {
	result, err := runner.Run(ctx, target, dockerVersionProbeCommand(), nil)
	if err != nil {
		return "", false, fmt.Errorf("host %s docker check: %w", machine, err)
	}
	if result.ExitCode == 255 {
		return "", false, fmt.Errorf("host %s docker check ssh failed: %s", machine, strings.TrimSpace(result.Stderr))
	}
	if result.ExitCode == 127 || dockerCommandNotFound(result.Stderr) {
		return "", true, nil
	}
	if result.ExitCode != 0 {
		return "", false, fmt.Errorf("host %s Docker daemon unavailable: %s", machine, strings.TrimSpace(result.Stderr))
	}
	version := normalizeDockerVersion(result.Stdout)
	if version == "" {
		return "", false, fmt.Errorf("host %s docker version returned empty output", machine)
	}
	return version, false, nil
}

func dockerMajorMinor(version string) string {
	parts := strings.Split(normalizeDockerVersion(version), ".")
	if len(parts) < 3 {
		return ""
	}
	return parts[0] + "." + parts[1]
}

func checkPinnedDockerVersion(machine, version string) error {
	if dockerMajorMinor(version) != dockerMajorMinor(PinnedDockerVersion) {
		return fmt.Errorf("host %s Docker version %q does not match pinned %s.x compatibility floor", machine, version, dockerMajorMinor(PinnedDockerVersion))
	}
	return nil
}

func checkProductionDocker(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string) error {
	version, missing, err := probeDockerVersion(ctx, runner, target, machine)
	if err != nil {
		return err
	}
	if missing {
		return fmt.Errorf("host %s is missing a running Docker daemon: docker binary not found", machine)
	}
	return checkPinnedDockerVersion(machine, version)
}

const hostSystemdProbe = "test -d /run/systemd/system && command -v systemctl >/dev/null 2>&1"

// CheckHostCapabilities verifies the host runs the Linux kernel and operational
// systemd (PID 1 with systemctl), failing closed on any probe error.
func CheckHostCapabilities(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string) error {
	kernelResult, err := runner.Run(ctx, target, "uname -s", nil)
	if err != nil {
		return err
	}
	if kernelResult.ExitCode != 0 {
		return fmt.Errorf("host %s kernel probe failed: %s", machine, strings.TrimSpace(kernelResult.Stderr))
	}
	if kernel := strings.TrimSpace(kernelResult.Stdout); kernel != "Linux" {
		return fmt.Errorf("host %s kernel is %q, want Linux", machine, kernel)
	}
	systemdResult, err := runner.Run(ctx, target, hostSystemdProbe, nil)
	if err != nil {
		return err
	}
	if systemdResult.ExitCode != 0 {
		return fmt.Errorf("host %s does not run operational systemd (PID 1 with systemctl)", machine)
	}
	return nil
}

func resolveHostArch(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string) (string, error) {
	archResult, err := runner.Run(ctx, target, "uname -m", nil)
	if err != nil {
		return "", err
	}
	if archResult.ExitCode != 0 {
		return "", fmt.Errorf("host %s uname failed: %s", machine, strings.TrimSpace(archResult.Stderr))
	}
	arch, err := mapArch(strings.TrimSpace(archResult.Stdout))
	if err != nil {
		return "", fmt.Errorf("host %s: %w", machine, err)
	}
	return arch, nil
}
func checkUncloudMachineName(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string) error {
	return checkUncloudMachineNameForRole(ctx, runner, target, machine, false)
}

func checkUncloudMachineNameForRole(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string, allowUninitialized bool) error {
	script := "if [ ! -e " + sshx.ShellQuote(uncloudMachineIdentityPath) + " ]; then exit 42; fi; cat " + sshx.ShellQuote(uncloudMachineIdentityPath)
	result, err := runner.Run(ctx, target, script, nil)
	if err != nil {
		return err
	}
	if result.ExitCode == 42 {
		if allowUninitialized {
			return nil
		}
		return fmt.Errorf("host %s: cannot read %s: file does not exist", machine, uncloudMachineIdentityPath)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("host %s: cannot read %s: %s", machine, uncloudMachineIdentityPath, strings.TrimSpace(result.Stderr))
	}
	if strings.TrimSpace(result.Stdout) == "" {
		if allowUninitialized {
			return nil
		}
		return fmt.Errorf("host %s: %s does not contain a machine name", machine, uncloudMachineIdentityPath)
	}
	var identity uncloudMachineIdentity
	if err := json.Unmarshal([]byte(result.Stdout), &identity); err != nil {
		return fmt.Errorf("host %s: parse %s: %w", machine, uncloudMachineIdentityPath, err)
	}
	if identity.Name == "" {
		if allowUninitialized {
			return nil
		}
		return fmt.Errorf("host %s: %s does not contain a machine name", machine, uncloudMachineIdentityPath)
	}
	if identity.Name != machine {
		return fmt.Errorf("host %s: local uncloud machine name %q does not match configured host key", machine, identity.Name)
	}
	return nil
}

func checkUncloudd(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string, preflight *HostPreflight) error {
	versionResult, err := runner.Run(ctx, target, "uncloudd version 2>/dev/null || /usr/local/bin/uncloudd version", nil)
	if err != nil {
		return err
	}
	if versionResult.ExitCode != 0 {
		return fmt.Errorf("host %s is missing uncloudd: %s", machine, strings.TrimSpace(versionResult.Stderr))
	}
	match := uncloudVersionPattern.FindStringSubmatch(versionResult.Stdout)
	if match == nil {
		return fmt.Errorf("host %s could not determine uncloudd version", machine)
	}
	preflight.DaemonVersion = match[1]
	if !strings.HasPrefix(match[1], PinnedUncloudMajorMinor+".") {
		return fmt.Errorf("host %s uncloudd version %s is incompatible with pinned %s.x", machine, match[1], PinnedUncloudMajorMinor)
	}
	socketResult, err := runner.Run(ctx, target, "test -S /run/uncloud/api/uncloud.sock", nil)
	if err != nil {
		return err
	}
	if socketResult.ExitCode != 0 {
		return fmt.Errorf("host %s has no uncloud API socket", machine)
	}
	return nil
}

func mapArch(value string) (string, error) {
	switch value {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("unsupported architecture %q (want amd64 or arm64)", value)
	}
}

// ProbeAndInitRepo initializes the restic repository on the coordinator via the host fudge probe.
func ProbeAndInitRepo(ctx context.Context, runner *sshx.Runner, preflight *HostPreflight, cfg *config.Config, env string) error {
	dir := HostDir(cfg.Project.Name, env)
	command := fmt.Sprintf("%s --config %s --env %s --env-file %s --json ensure-repo",
		sshx.ShellQuote(FudgeBinaryPath()), sshx.ShellQuote(dir+"/fudge.toml"), sshx.ShellQuote(env), sshx.ShellQuote(dir+"/fudge.env"))
	result, err := runner.Run(ctx, preflight.Target, command, nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("restic repo probe/init on %s: %s", preflight.Machine, strings.TrimSpace(result.Stderr))
	}
	return nil
}
