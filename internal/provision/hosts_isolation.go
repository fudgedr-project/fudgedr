package provision

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

// CheckDrillIsolation enforces DRL-001 standalone drill-host isolation.
func CheckDrillIsolation(ctx context.Context, runner *sshx.Runner, cfg *config.Config, target sshx.Target, machine string, liveTargetSSHs []string) error {
	if cfg == nil {
		return fmt.Errorf("drill host %s isolation check: config is required", machine)
	}
	drillTargets := drillTargetSSHList(target, cfg)
	if len(drillTargets) == 0 {
		return fmt.Errorf("drill host %s isolation check: drill SSH target is empty", machine)
	}
	if err := validateDrillTargetSeparation(cfg, machine, drillTargets, liveTargetSSHs); err != nil {
		return err
	}
	if err := checkDrillSocketAbsent(ctx, runner, target, machine); err != nil {
		return err
	}
	productionNames := productionMachineNames(cfg)
	return checkDrillMachineIdentity(ctx, runner, target, machine, productionNames)
}

func drillTargetSSHList(target sshx.Target, cfg *config.Config) []string {
	drillTargets := []string{}
	if sshTarget := strings.TrimSpace(target.SSH); sshTarget != "" {
		drillTargets = append(drillTargets, sshTarget)
	}
	if configured := strings.TrimSpace(cfg.Drill.Host); configured != "" && !containsString(drillTargets, configured) {
		drillTargets = append(drillTargets, configured)
	}
	return drillTargets
}

func validateDrillTargetSeparation(cfg *config.Config, machine string, drillTargets, liveTargetSSHs []string) error {
	for _, host := range cfg.HostList() {
		productionIdentity := config.SSHHostIdentity(cfg.Hosts[host].SSH)
		for _, drillTarget := range drillTargets {
			if productionIdentity != "" && productionIdentity == config.SSHHostIdentity(drillTarget) {
				return fmt.Errorf("drill host %s (%s) must be distinct from production host %q ssh target", machine, drillTarget, host)
			}
		}
	}
	for _, liveTargetSSH := range liveTargetSSHs {
		liveIdentity := config.SSHHostIdentity(liveTargetSSH)
		if liveIdentity == "" {
			continue
		}
		for _, host := range cfg.HostList() {
			if config.SSHHostIdentity(cfg.Hosts[host].SSH) == liveIdentity {
				return fmt.Errorf("live-target host ssh target %q must be distinct from production host %q ssh target", liveTargetSSH, host)
			}
		}
		for _, drillTarget := range drillTargets {
			if liveIdentity == config.SSHHostIdentity(drillTarget) {
				return fmt.Errorf("drill host %s (%s) must be distinct from live-target host ssh target %q", machine, drillTarget, liveTargetSSH)
			}
		}
	}
	return nil
}

// CheckLiveTargetIsolation verifies the live-target host is distinct from
// production and drill hosts and does not expose a production machine identity.
func CheckLiveTargetIsolation(ctx context.Context, runner *sshx.Runner, production, live *config.Config, target sshx.Target, machine string) error {
	return CheckLiveTargetIsolationWithOptions(ctx, runner, production, live, target, machine, LiveTargetIsolationOptions{})
}

// CheckLiveTargetIsolationWithOptions is CheckLiveTargetIsolation with explicit
// bootstrap options.
func CheckLiveTargetIsolationWithOptions(ctx context.Context, runner *sshx.Runner, production, live *config.Config, target sshx.Target, machine string, opts LiveTargetIsolationOptions) error {
	if production == nil || live == nil {
		return fmt.Errorf("live-target isolation check requires production and live-target configs")
	}
	if err := config.ValidateLiveTargetHostIsolation(production, live); err != nil {
		return err
	}
	probeHosts := resolveLiveTargetIsolationProbeHosts(ctx, runner, production)
	defer closeIsolationProbeHosts(probeHosts)
	productionNames := productionMachineNames(production)
	for _, host := range probeHosts {
		if host.role != config.RoleDrill {
			continue
		}
		if name := readHostMachineNameBestEffort(ctx, runner, host.target); name != "" {
			productionNames[name] = true
		}
	}
	if err := checkLiveTargetMachineIdentity(ctx, runner, target, machine, productionNames, opts.AllowMissingMachineIdentity); err != nil {
		return err
	}
	return checkLiveTargetMachineID(ctx, runner, target, machine, probeHosts)
}

type isolationProbeHost struct {
	label   string
	role    config.Role
	target  sshx.Target
	cleanup func()
}

func resolveLiveTargetIsolationProbeHosts(ctx context.Context, runner *sshx.Runner, production *config.Config) []isolationProbeHost {
	hosts := make([]isolationProbeHost, 0, len(production.Hosts)+1)
	for _, name := range production.HostList() {
		host := production.Hosts[name]
		target, cleanup, err := resolveSSHTarget(ctx, runner, name, host.SSH, host.HostKey, "")
		if err != nil {
			continue
		}
		hosts = append(hosts, isolationProbeHost{label: name, role: RoleForHost(production, name), target: target, cleanup: cleanup})
	}
	if strings.TrimSpace(production.Drill.Host) != "" {
		target, cleanup, err := resolveSSHTarget(ctx, runner, "drill", production.Drill.Host, production.Drill.HostKey, "")
		if err == nil {
			hosts = append(hosts, isolationProbeHost{label: "drill", role: config.RoleDrill, target: target, cleanup: cleanup})
		}
	}
	return hosts
}

func closeIsolationProbeHosts(hosts []isolationProbeHost) {
	for _, host := range hosts {
		if host.cleanup != nil {
			host.cleanup()
		}
	}
}

func readHostMachineNameBestEffort(ctx context.Context, runner *sshx.Runner, target sshx.Target) string {
	identityScript := "if [ ! -e " + sshx.ShellQuote(uncloudMachineIdentityPath) + " ]; then exit 42; fi; cat " + sshx.ShellQuote(uncloudMachineIdentityPath)
	result, err := runner.Run(ctx, target, identityScript, nil)
	if err != nil || result.ExitCode != 0 {
		return ""
	}
	var identity uncloudMachineIdentity
	if err := json.Unmarshal([]byte(result.Stdout), &identity); err != nil {
		return ""
	}
	name := strings.TrimSpace(identity.Name)
	if name == "" {
		return ""
	}
	return name
}

func checkLiveTargetMachineIdentity(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string, productionNames map[string]bool, allowMissing bool) error {
	identityScript := "if [ ! -e " + sshx.ShellQuote(uncloudMachineIdentityPath) + " ]; then exit 42; fi; cat " + sshx.ShellQuote(uncloudMachineIdentityPath)
	result, err := runner.Run(ctx, target, identityScript, nil)
	if err != nil {
		return fmt.Errorf("live-target host %s uncloud identity check: %w", machine, err)
	}
	if result.ExitCode == 42 {
		if allowMissing {
			return nil
		}
		return fmt.Errorf("live-target host %s: %s is missing", machine, uncloudMachineIdentityPath)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("live-target host %s: cannot inspect %s (exit %d): %s", machine, uncloudMachineIdentityPath, result.ExitCode, strings.TrimSpace(result.Stderr))
	}
	if strings.TrimSpace(result.Stdout) == "" {
		if allowMissing {
			return nil
		}
		return fmt.Errorf("live-target host %s: %s is empty", machine, uncloudMachineIdentityPath)
	}
	var identity uncloudMachineIdentity
	if err := json.Unmarshal([]byte(result.Stdout), &identity); err != nil {
		return fmt.Errorf("live-target host %s: parse %s: %w", machine, uncloudMachineIdentityPath, err)
	}
	name := strings.TrimSpace(identity.Name)
	if name == "" {
		if allowMissing {
			return nil
		}
		return fmt.Errorf("live-target host %s: %s does not contain a machine name", machine, uncloudMachineIdentityPath)
	}
	if productionNames[name] {
		return fmt.Errorf("live-target host %s has production uncloud machine identity %q", machine, name)
	}
	return nil
}

const etcMachineIDPath = "/etc/machine-id"

func checkLiveTargetMachineID(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string, probeHosts []isolationProbeHost) error {
	liveMachineID, err := readHostMachineID(ctx, runner, target, machine)
	if err != nil {
		return fmt.Errorf("live-target host %s machine-id check: %w", machine, err)
	}
	for _, host := range probeHosts {
		hostMachineID, err := readHostMachineID(ctx, runner, host.target, host.label)
		if err != nil {
			continue
		}
		if hostMachineID == liveMachineID {
			return fmt.Errorf("live-target host %s shares %s with host %s", machine, etcMachineIDPath, host.label)
		}
	}
	return nil
}

func readHostMachineID(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string) (string, error) {
	script := "if [ ! -r " + sshx.ShellQuote(etcMachineIDPath) + " ]; then exit 42; fi; cat " + sshx.ShellQuote(etcMachineIDPath)
	result, err := runner.Run(ctx, target, script, nil)
	if err != nil {
		return "", err
	}
	if result.ExitCode != 0 {
		return "", fmt.Errorf("host %s: cannot inspect %s (exit %d): %s", machine, etcMachineIDPath, result.ExitCode, strings.TrimSpace(result.Stderr))
	}
	machineID := strings.TrimSpace(result.Stdout)
	if machineID == "" {
		return "", fmt.Errorf("host %s: %s is empty", machine, etcMachineIDPath)
	}
	return machineID, nil
}

func productionMachineNames(cfg *config.Config) map[string]bool {
	productionNames := map[string]bool{}
	for _, host := range cfg.HostList() {
		productionNames[host] = true
	}
	if cfg.Project.Coordinator != "" {
		productionNames[cfg.Project.Coordinator] = true
	}
	return productionNames
}

func checkDrillSocketAbsent(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string) error {
	socketResult, err := runner.Run(ctx, target, "test -S /run/uncloud/api/uncloud.sock", nil)
	if err != nil {
		return fmt.Errorf("drill host %s uncloud socket check: %w", machine, err)
	}
	switch socketResult.ExitCode {
	case 0:
		return fmt.Errorf("drill host %s must be standalone: /run/uncloud/api/uncloud.sock is present", machine)
	case 1:
		return nil
	default:
		return fmt.Errorf("drill host %s uncloud socket check failed (exit %d): %s", machine, socketResult.ExitCode, strings.TrimSpace(socketResult.Stderr))
	}
}

func checkDrillMachineIdentity(ctx context.Context, runner *sshx.Runner, target sshx.Target, machine string, productionNames map[string]bool) error {
	identityScript := "if [ ! -e " + sshx.ShellQuote(uncloudMachineIdentityPath) + " ]; then exit 42; fi; cat " + sshx.ShellQuote(uncloudMachineIdentityPath)
	identityResult, err := runner.Run(ctx, target, identityScript, nil)
	if err != nil {
		return fmt.Errorf("drill host %s uncloud identity check: %w", machine, err)
	}
	if identityResult.ExitCode == 42 {
		return nil
	}
	if identityResult.ExitCode != 0 {
		return fmt.Errorf("drill host %s: cannot inspect %s (exit %d): %s", machine, uncloudMachineIdentityPath, identityResult.ExitCode, strings.TrimSpace(identityResult.Stderr))
	}
	var identity uncloudMachineIdentity
	if err := json.Unmarshal([]byte(identityResult.Stdout), &identity); err != nil {
		return fmt.Errorf("drill host %s: parse %s: %w", machine, uncloudMachineIdentityPath, err)
	}
	if identity.Name == "" {
		return fmt.Errorf("drill host %s: %s does not contain a machine name", machine, uncloudMachineIdentityPath)
	}
	if productionNames[identity.Name] {
		return fmt.Errorf("drill host %s has production uncloud machine identity %q", machine, identity.Name)
	}
	return nil
}

func checkDrillDocker(ctx context.Context, runner *sshx.Runner, cfg *config.Config, target sshx.Target, machine string, preflight *HostPreflight) error {
	_ = cfg
	_ = preflight
	version, missing, err := probeDockerVersion(ctx, runner, target, machine)
	if err != nil {
		return err
	}
	if missing {
		return fmt.Errorf("host %s is missing Docker; provision Docker via IaC before running fudgedr", machine)
	}
	return checkPinnedDockerVersion(machine, version)
}
