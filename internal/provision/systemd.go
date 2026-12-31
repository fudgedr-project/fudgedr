package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

// UnitNames returns collision-free systemd service and timer names for a project/env.
func UnitNames(project, env string) (string, string) {
	sum := sha256.Sum256([]byte(project + "\x00" + env))
	base := "fudge-" + hex.EncodeToString(sum[:8])
	return base + ".service", base + ".timer"
}

// LegacyUnitNames returns the pre-scoped systemd service and timer names for a project/env.
func LegacyUnitNames(project, env string) (string, string) {
	base := "fudge-" + project + "-" + env
	return base + ".service", base + ".timer"
}

func testPathOverride(name string) string {
	if !testmode.Enabled() {
		return ""
	}
	return strings.TrimSpace(os.Getenv(name))
}

// HostDir returns the per-project-env host config directory.
func HostDir(project, env string) string {
	if override := testPathOverride("FUDGE_REMOTE_CONFIG_DIR"); override != "" {
		return override
	}
	return "/etc/fudge/" + config.EnvKey(project, env)
}

// FudgeBinaryPath returns the host fudge binary path, honoring FUDGE_REMOTE_FUDGE_BIN in test mode.
func FudgeBinaryPath() string {
	if override := testPathOverride("FUDGE_REMOTE_FUDGE_BIN"); override != "" {
		return override
	}
	return "/usr/local/bin/fudge"
}

// PeerKeyPath returns the EnvKey-derived coordinator-to-peer SSH key path,
// honoring FUDGE_PEER_KEY in test mode.
func PeerKeyPath(project, env string) string {
	if override := testPathOverride("FUDGE_PEER_KEY"); override != "" {
		return override
	}
	return "/root/.ssh/fudge_" + config.EnvKey(project, env) + "_ed25519"
}

// PeerKnownHostsPath returns the EnvKey-derived coordinator peer known_hosts
// path, honoring FUDGE_PEER_KNOWN_HOSTS in test mode.
func PeerKnownHostsPath(project, env string) string {
	if override := testPathOverride("FUDGE_PEER_KNOWN_HOSTS"); override != "" {
		return override
	}
	return "/root/.ssh/fudge_" + config.EnvKey(project, env) + "_known_hosts"
}

// PeerKeyComment returns the EnvKey-derived authorized_keys comment for the
// coordinator-to-peer SSH key.
func PeerKeyComment(project, env string) string {
	return "fudge-" + config.EnvKey(project, env)
}

func legacyPeerKeyPath(project, env string) string {
	return fmt.Sprintf("/root/.ssh/fudge_%s-%s_ed25519", project, env)
}

func legacyPeerKnownHostsPath(project, env string) string {
	return fmt.Sprintf("/root/.ssh/fudge_%s-%s_known_hosts", project, env)
}

func legacyPeerKeyComment(project, env string) string {
	return fmt.Sprintf("fudge-%s-%s", project, env)
}

func systemdQuote(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`)
	return `"` + replacer.Replace(value) + `"`
}

func validateUnitNames(project, env string) error {
	if err := config.ValidateName(project); err != nil {
		return fmt.Errorf("project name: %w", err)
	}
	if err := config.ValidateName(env); err != nil {
		return fmt.Errorf("environment name: %w", err)
	}
	return nil
}

// RenderServiceUnit renders the fudge service unit.
func RenderServiceUnit(cfg *config.Config, env string) (string, error) {
	if err := validateUnitNames(cfg.Project.Name, env); err != nil {
		return "", err
	}
	dir := HostDir(cfg.Project.Name, env)
	binaryPath := FudgeBinaryPath()
	for name, value := range map[string]string{"FUDGE_REMOTE_CONFIG_DIR": dir, "FUDGE_REMOTE_FUDGE_BIN": binaryPath} {
		if err := validateSystemdPathOverride(name, value); err != nil {
			return "", err
		}
	}
	configPath := dir + "/fudge.toml"
	envPath := dir + "/fudge.env"
	timeoutStart := systemdTimeoutDuration(cfg.BackupUnitDeadline())
	unit := fmt.Sprintf(`[Unit]
Description=fudgedr backup for %s-%s
After=network-online.target docker.service uncloud.service
Wants=network-online.target

[Service]
Type=oneshot
User=root
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_KILL CAP_SETGID CAP_SETUID CAP_SYS_CHROOT
EnvironmentFile=%s
ExecStartPre=/bin/sh -c 'for i in $(seq 1 180); do if [ -S /run/uncloud/api/uncloud.sock ] && [ "$(cut -d. -f1 /proc/uptime)" -ge 120 ]; then exit 0; fi; sleep 1; done; exit 1'
ExecStart=%s --config %s --env %s --env-file %s backup
TimeoutStartSec=%s
KillMode=control-group

[Install]
WantedBy=multi-user.target
`, cfg.Project.Name, env, systemdQuote(envPath), systemdQuote(binaryPath), systemdQuote(configPath), systemdQuote(env), systemdQuote(envPath), timeoutStart)
	return unit, nil
}

func systemdTimeoutDuration(duration time.Duration) string {
	if duration%time.Minute == 0 {
		return fmt.Sprintf("%dmin", int64(duration/time.Minute))
	}
	return fmt.Sprintf("%ds", int64(duration/time.Second))
}

func validateSystemdPathOverride(name, value string) error {
	if value == "" || !filepath.IsAbs(value) || filepath.Clean(value) != value {
		return fmt.Errorf("%s must be a clean absolute path", name)
	}
	if strings.ContainsAny(value, " \t\r\n\x00") {
		return fmt.Errorf("%s must not contain whitespace or control characters", name)
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return fmt.Errorf("%s must not contain path traversal", name)
		}
	}
	return nil
}

// RenderTimerUnit renders the systemd timer unit.
func RenderTimerUnit(cfg *config.Config, env string) (string, error) {
	if err := validateUnitNames(cfg.Project.Name, env); err != nil {
		return "", err
	}
	schedule, err := config.ParseSchedule(cfg.Project.Schedule)
	if err != nil {
		return "", err
	}
	service, _ := UnitNames(cfg.Project.Name, env)
	timer := fmt.Sprintf(`[Unit]
Description=fudgedr schedule for %s-%s

[Timer]
OnCalendar=%s
Persistent=true
RandomizedDelaySec=5m
Unit=%s

[Install]
WantedBy=timers.target
`, cfg.Project.Name, env, schedule.OnCalendar(), service)
	return timer, nil
}

// TimerReloadCommand returns the systemd commands to reload/restart a changed timer.
func TimerReloadCommand(project, env string) string {
	_, timer := UnitNames(project, env)
	quotedTimer := sshx.ShellQuote(timer)
	return strings.Join([]string{
		"systemctl daemon-reload",
		"systemctl enable " + quotedTimer,
		"systemctl restart " + quotedTimer,
		"systemctl start " + quotedTimer,
		"systemctl is-enabled " + quotedTimer,
		"systemctl is-active " + quotedTimer,
	}, " && ")
}

// TimerRemoveCommand returns the systemd commands to remove a timer and service.
// It fails on systemctl disable errors; only absent units skip the disable call.
func TimerRemoveCommand(project, env string) string {
	service, timer := UnitNames(project, env)
	return timerRemoveCommandForUnits(service, timer)
}

func timerRemoveCommandForUnits(service, timer string) string {
	unitDir := UnitDir()
	quotedTimer := sshx.ShellQuote(timer)
	return strings.Join([]string{
		"if systemctl is-enabled --quiet " + quotedTimer + " 2>/dev/null || systemctl is-active --quiet " + quotedTimer + " 2>/dev/null; then systemctl disable --now " + quotedTimer + "; fi",
		"rm -f " + sshx.ShellQuote(unitDir+"/"+timer) + " " + sshx.ShellQuote(unitDir+"/"+service),
		"systemctl daemon-reload",
	}, " && ")
}

// LegacyTimerRemoveCommand returns the systemd commands to remove legacy units.
func LegacyTimerRemoveCommand(project, env string) string {
	service, timer := LegacyUnitNames(project, env)
	return timerRemoveCommandForUnits(service, timer)
}

// UnitDir returns the systemd unit directory.
func UnitDir() string { return "/etc/systemd/system" }
