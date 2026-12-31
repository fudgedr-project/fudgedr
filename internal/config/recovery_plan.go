package config

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// RecoveryPlan describes the Phase 1 IaC recovery resources derived from the
// merged config and compose files. It is read-only and does not contact hosts.
type RecoveryPlan struct {
	ComposeFiles   []string              `json:"compose_files"`
	Phase1Services []string              `json:"phase1_services"`
	Volumes        []RecoveryPlanVolume  `json:"volumes"`
	PathDirs       []RecoveryPlanPathDir `json:"path_dirs"`
}

// RecoveryPlanVolume is one effective compose volume name and its host.
type RecoveryPlanVolume struct {
	Name    string `json:"name"`
	Machine string `json:"machine"`
}

// RecoveryPlanPathDir is one path-driver directory and its host. SSH retains
// the configured target for compatibility; User, Host, and Port are parsed per
// CFG-010. An omitted user defaults to "root" and an omitted port defaults to
// 22; valid CFG-010 targets normally declare both explicitly.
type RecoveryPlanPathDir struct {
	Machine string `json:"machine"`
	SSH     string `json:"ssh"`
	User    string `json:"user"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Path    string `json:"path"`
	Owner   string `json:"owner,omitempty"`
	Mode    string `json:"mode,omitempty"`
}

// BuildRecoveryPlan computes Phase 1 data services, effective volume names,
// and path directories from the merged config and compose files.
func BuildRecoveryPlan(cfg *Config, configDir string, variables map[string]string) (*RecoveryPlan, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is required")
	}
	if err := ValidateComposeWithVariables(cfg, configDir, variables); err != nil {
		return nil, err
	}
	merged, err := loadCompose(cfg, configDir, variables)
	if err != nil {
		return nil, err
	}
	plan := &RecoveryPlan{
		ComposeFiles:   append([]string{}, cfg.Project.Compose...),
		Phase1Services: []string{},
		Volumes:        []RecoveryPlanVolume{},
		PathDirs:       []RecoveryPlanPathDir{},
	}
	seen := &recoveryPlanSeen{services: map[string]bool{}, volumes: map[string]bool{}, paths: map[string]bool{}}
	for _, name := range cfg.DriverNames() {
		if err := appendRecoveryDriver(plan, cfg, merged, seen, cfg.Drivers[name]); err != nil {
			return nil, err
		}
	}
	sort.Slice(plan.Volumes, func(i, j int) bool { return plan.Volumes[i].Name < plan.Volumes[j].Name })
	sort.Slice(plan.PathDirs, func(i, j int) bool {
		if plan.PathDirs[i].Machine != plan.PathDirs[j].Machine {
			return plan.PathDirs[i].Machine < plan.PathDirs[j].Machine
		}
		return plan.PathDirs[i].Path < plan.PathDirs[j].Path
	})
	return plan, nil
}

type recoveryPlanSeen struct {
	services map[string]bool
	volumes  map[string]bool
	paths    map[string]bool
}

func appendRecoveryDriver(plan *RecoveryPlan, cfg *Config, merged *composeFile, seen *recoveryPlanSeen, driver DriverConfig) error {
	switch driver.Type {
	case "postgres", "mysql":
		if driver.Service != "" && !seen.services[driver.Service] {
			seen.services[driver.Service] = true
			plan.Phase1Services = append(plan.Phase1Services, driver.Service)
		}
	case "sqlite":
		return appendSQLiteRecoveryResources(plan, cfg, merged, seen, driver)
	case "volume":
		appendRecoveryVolume(plan, merged, seen, driver.Volume, driver.Host)
	case "path":
		return appendRecoveryPathDir(plan, cfg, seen, driver.Host, driver.Path, driver.Owner, driver.Mode)
	}
	return nil
}

func appendSQLiteRecoveryResources(plan *RecoveryPlan, cfg *Config, merged *composeFile, seen *recoveryPlanSeen, driver DriverConfig) error {
	if driver.Volume != "" {
		appendRecoveryVolume(plan, merged, seen, driver.Volume, driver.Host)
	}
	if driver.HostPath != "" {
		return appendRecoveryPathDir(plan, cfg, seen, driver.Host, driver.HostPath, driver.Owner, "0770")
	}
	return nil
}

func appendRecoveryVolume(plan *RecoveryPlan, merged *composeFile, seen *recoveryPlanSeen, logicalVolume, host string) {
	effective := resolvedVolumeName(merged, logicalVolume)
	if effective == "" || seen.volumes[effective] {
		return
	}
	seen.volumes[effective] = true
	plan.Volumes = append(plan.Volumes, RecoveryPlanVolume{Name: effective, Machine: host})
}

func appendRecoveryPathDir(plan *RecoveryPlan, cfg *Config, seen *recoveryPlanSeen, host, path, owner, mode string) error {
	key := host + "\x00" + path
	if path == "" || seen.paths[key] {
		return nil
	}
	seen.paths[key] = true
	sshTarget := ""
	if entry, ok := cfg.Hosts[host]; ok {
		sshTarget = entry.SSH
	}
	parsed, err := parseRecoveryPlanSSHTarget(sshTarget)
	if err != nil {
		return fmt.Errorf("path driver host %q: %w", host, err)
	}
	plan.PathDirs = append(plan.PathDirs, RecoveryPlanPathDir{
		Machine: host,
		SSH:     sshTarget,
		User:    parsed.user,
		Host:    parsed.host,
		Port:    parsed.port,
		Path:    path,
		Owner:   owner,
		Mode:    mode,
	})
	return nil
}

type parsedRecoverySSHTarget struct {
	user string
	host string
	port int
}

func parseRecoveryPlanSSHTarget(value string) (parsedRecoverySSHTarget, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return parsedRecoverySSHTarget{}, fmt.Errorf("ssh target is required")
	}
	if strings.HasPrefix(trimmed, "-") {
		return parsedRecoverySSHTarget{}, fmt.Errorf("ssh target %q must not begin with '-'", value)
	}
	if strings.IndexFunc(trimmed, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return parsedRecoverySSHTarget{}, fmt.Errorf("ssh target %q contains whitespace or control characters", value)
	}
	user := "root"
	hostPort := trimmed
	if strings.Contains(trimmed, "@") {
		if strings.Count(trimmed, "@") != 1 {
			return parsedRecoverySSHTarget{}, fmt.Errorf("ssh target %q must be user@host", value)
		}
		parts := strings.SplitN(trimmed, "@", 2)
		user, hostPort = parts[0], parts[1]
		if !sshUserPattern.MatchString(user) {
			return parsedRecoverySSHTarget{}, fmt.Errorf("ssh user %q is invalid", user)
		}
	}
	host, portText, err := splitRecoveryPlanHostPort(hostPort)
	if err != nil {
		return parsedRecoverySSHTarget{}, err
	}
	if err := validateRecoveryPlanHost(host); err != nil {
		return parsedRecoverySSHTarget{}, err
	}
	port := 22
	if portText != "" {
		parsed, parseErr := strconv.Atoi(portText)
		if parseErr != nil || parsed < 1 || parsed > 65535 {
			return parsedRecoverySSHTarget{}, fmt.Errorf("ssh port %q is invalid", portText)
		}
		port = parsed
	}
	return parsedRecoverySSHTarget{user: user, host: host, port: port}, nil
}

func splitRecoveryPlanHostPort(value string) (string, string, error) {
	if value == "" {
		return "", "", fmt.Errorf("ssh host is required")
	}
	if strings.HasPrefix(value, "[") {
		closeIndex := strings.LastIndex(value, "]")
		if closeIndex <= 1 {
			return "", "", fmt.Errorf("ssh host %q has invalid brackets", value)
		}
		host := value[1:closeIndex]
		if !strings.Contains(host, ":") {
			return "", "", fmt.Errorf("bracketed ssh host %q must be IPv6", host)
		}
		rest := value[closeIndex+1:]
		if rest == "" {
			return host, "", nil
		}
		if !strings.HasPrefix(rest, ":") || len(rest) == 1 {
			return "", "", fmt.Errorf("ssh host %q has invalid port", value)
		}
		return host, rest[1:], nil
	}
	if strings.ContainsAny(value, "[]") {
		return "", "", fmt.Errorf("ssh host %q has invalid brackets", value)
	}
	if strings.Count(value, ":") == 1 {
		parts := strings.SplitN(value, ":", 2)
		if parts[0] == "" || parts[1] == "" {
			return "", "", fmt.Errorf("ssh host %q has invalid port", value)
		}
		return parts[0], parts[1], nil
	}
	return value, "", nil
}

func validateRecoveryPlanHost(host string) error {
	if host == "" {
		return fmt.Errorf("ssh host is required")
	}
	if strings.HasPrefix(host, "-") {
		return fmt.Errorf("ssh host %q must not begin with '-'", host)
	}
	if strings.Trim(host, "0123456789.") == "" {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is4() {
			return fmt.Errorf("ssh host %q is not a valid IPv4 address", host)
		}
		return nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.Is6() {
			return fmt.Errorf("ssh host %q is invalid", host)
		}
		return nil
	}
	if !hostnamePattern.MatchString(host) {
		return fmt.Errorf("ssh host %q is invalid", host)
	}
	return nil
}
