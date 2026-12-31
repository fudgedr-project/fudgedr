package provision

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

// HostPreflight captures validated host facts before any mutation.
type HostPreflight struct {
	Machine       string
	SSH           string
	Role          string
	Arch          string
	Target        sshx.Target
	DaemonVersion string
	Warnings      []string
	cleanup       func()
}

// Close removes any temporary pinned known_hosts file owned by the preflight.
func (p *HostPreflight) Close() {
	if p == nil || p.cleanup == nil {
		return
	}
	p.cleanup()
	p.cleanup = nil
}

// UCMachine is the subset of `uc machine ls -o json` used by provisioning.
type UCMachine struct {
	Name          string
	ID            string
	State         string
	Hostname      string
	Arch          string
	DaemonVersion string
	Network       struct {
		Subnet       string
		ManagementIP string
	}
}

// UCMachines loads machines for an Uncloud context via the operator uc CLI.
func UCMachines(ctx context.Context, contextName string) (map[string]UCMachine, error) {
	binary := "uc"
	if testmode.Enabled() {
		if override := os.Getenv("FUDGE_UC_BIN"); override != "" {
			binary = override
		}
	}
	command := exec.CommandContext(ctx, binary, "machine", "ls", "-o", "json", "--context", contextName)
	command.Env = sign.SubprocessEnvironment([]string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "UNCLOUD_CONFIG"}, nil)
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("uc machine ls --context %s: %v: %s", contextName, err, sign.RedactDefault(strings.TrimSpace(stderr.String())))
	}
	var machines []UCMachine
	if err := json.Unmarshal([]byte(stdout.String()), &machines); err != nil {
		return nil, fmt.Errorf("parse uc machine ls: %w", err)
	}
	result := map[string]UCMachine{}
	for _, machine := range machines {
		result[machine.Name] = machine
	}
	return result, nil
}

// ValidateMachineNames verifies configured hosts and coordinator exist in the Uncloud context.
func ValidateMachineNames(ctx context.Context, cfg *config.Config) (map[string]UCMachine, error) {
	machines, err := UCMachines(ctx, cfg.UncloudContext)
	if err != nil {
		return nil, err
	}
	for _, host := range cfg.HostList() {
		if _, ok := machines[host]; !ok {
			return nil, fmt.Errorf("host machine %q is not present in Uncloud context %q", host, cfg.UncloudContext)
		}
	}
	if _, ok := machines[cfg.Project.Coordinator]; !ok {
		return nil, fmt.Errorf("coordinator machine %q is not present in Uncloud context %q", cfg.Project.Coordinator, cfg.UncloudContext)
	}
	return machines, nil
}

// MachineIPv4 derives the Uncloud WireGuard IPv4 management address: the first
// host address of the machine's IPv4 /24 subnet. Missing, malformed, non-IPv4,
// or non-/24 subnets fail closed.
func (m UCMachine) MachineIPv4() (netip.Addr, error) {
	prefix, err := netip.ParsePrefix(m.Network.Subnet)
	if err != nil || !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Bits() != 24 {
		return netip.Addr{}, fmt.Errorf("machine %q has invalid subnet %q (want an IPv4 /24 subnet)", m.Name, m.Network.Subnet)
	}
	return prefix.Masked().Addr().Next(), nil
}

// LiveTargetIsolationOptions controls live-target isolation checks.
type LiveTargetIsolationOptions struct {
	// AllowMissingMachineIdentity permits an absent or empty uncloud machine
	// identity. Reconcile sets this only during initial init before the live
	// target joins its uncloud cluster.
	AllowMissingMachineIdentity bool
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

const uncloudMachineIdentityPath = "/var/lib/uncloud/machine.json"

type uncloudMachineIdentity struct {
	Name string `json:"Name"`
}

// RoleForHost returns the credential/systemd role for a host in an env.
func RoleForHost(cfg *config.Config, machine string) config.Role {
	if cfg.Drill.LiveTarget {
		return config.RoleLiveTarget
	}
	if machine == cfg.Project.Coordinator {
		return config.RoleCoordinator
	}
	return config.RolePeer
}
