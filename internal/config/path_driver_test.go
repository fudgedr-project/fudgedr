package config_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
)

// Spec: DRV-004
func TestPathDriverOwnerModeValidationAndRecoveryPlan(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"), `services:
  app:
    image: alpine
    volumes:
      - /srv/app/config:/srv/app/config
`)
	cfg := baseValidationConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"cfg": {Type: "path", Host: "a", Service: "app", Path: "/srv/app/config", Owner: "1000:1001", Mode: "0770"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid path owner/mode rejected: %v", err)
	}
	plan, err := config.BuildRecoveryPlan(cfg, dir, nil)
	if err != nil {
		t.Fatalf("BuildRecoveryPlan: %v", err)
	}
	if len(plan.PathDirs) != 1 || plan.PathDirs[0].Owner != "1000:1001" || plan.PathDirs[0].Mode != "0770" {
		t.Fatalf("path_dirs = %+v", plan.PathDirs)
	}
	for _, tc := range []struct {
		name  string
		owner string
		mode  string
		want  string
	}{
		{"bad owner", "1000", "", "<uid>:<gid>"},
		{"bad owner name", "app:app", "", "<uid>:<gid>"},
		{"bad mode", "", "888", "octal"},
		{"large mode", "", "17777", "octal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.Drivers["cfg"] = config.DriverConfig{Type: "path", Host: "a", Service: "app", Path: "/srv/app/config", Owner: tc.owner, Mode: tc.mode}
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("invalid owner/mode accepted: %v", err)
			}
		})
	}
	cfg.Drivers = map[string]config.DriverConfig{
		"vol": {Type: "volume", Host: "a", Service: "app", Volume: "data", Owner: "1000:1000"},
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "cannot declare owner or mode") {
		t.Fatalf("volume owner accepted: %v", err)
	}
}

// Spec: CFG-010, DRV-004
func TestRecoveryPlanPathDirParsesSSHTarget(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"), `services:
  app:
    image: alpine
    volumes:
      - /srv/app/config:/srv/app/config
`)
	cases := []struct {
		name     string
		ssh      string
		wantUser string
		wantHost string
		wantPort int
	}{
		{"IPv4 default port", "root@10.0.0.10", "root", "10.0.0.10", 22},
		{"hostname explicit port", "deploy@host-a.example:2222", "deploy", "host-a.example", 2222},
		{"IPv4 explicit port", "admin@10.0.0.11:2200", "admin", "10.0.0.11", 2200},
		{"bracketed IPv6 default port", "root@[fdcc::1]", "root", "fdcc::1", 22},
		{"bracketed IPv6 explicit port", "ops@[fdcc::1]:2222", "ops", "fdcc::1", 2222},
		{"bare IPv6 default port", "root@fdcc::2", "root", "fdcc::2", 22},
		{"default user", "host-a", "root", "host-a", 22},
		{"explicit port 22", "root@host-a:22", "root", "host-a", 22},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseValidationConfig(t)
			cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
			cfg.Hosts = map[string]config.HostConfig{"a": {SSH: tc.ssh}}
			cfg.Drivers = map[string]config.DriverConfig{
				"cfg": {Type: "path", Host: "a", Service: "app", Path: "/srv/app/config", Owner: "1000:1001", Mode: "0770"},
			}
			plan, err := config.BuildRecoveryPlan(cfg, dir, nil)
			if err != nil {
				t.Fatalf("BuildRecoveryPlan(%q): %v", tc.ssh, err)
			}
			if len(plan.PathDirs) != 1 {
				t.Fatalf("path_dirs = %+v", plan.PathDirs)
			}
			dirEntry := plan.PathDirs[0]
			if dirEntry.SSH != tc.ssh || dirEntry.User != tc.wantUser || dirEntry.Host != tc.wantHost || dirEntry.Port != tc.wantPort {
				t.Fatalf("path_dirs[0] = %+v, want user=%q host=%q port=%d", dirEntry, tc.wantUser, tc.wantHost, tc.wantPort)
			}
		})
	}
	for _, ssh := range []string{
		"",
		"-oProxyCommand=evil@host",
		"root@",
		"root@host:0",
		"root@host:65536",
		"root@host:notaport",
		"root@[fdcc::1",
		"root@[fdcc::1]extra",
		"root@10.0.0.1:2222:3333",
		"root@@host",
		"root@[10.0.0.1]:2222",
		"root@bad host",
	} {
		cfg := baseValidationConfig(t)
		cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
		cfg.Hosts = map[string]config.HostConfig{"a": {SSH: ssh}}
		cfg.Drivers = map[string]config.DriverConfig{
			"cfg": {Type: "path", Host: "a", Service: "app", Path: "/srv/app/config"},
		}
		if _, err := config.BuildRecoveryPlan(cfg, dir, nil); err == nil {
			t.Fatalf("BuildRecoveryPlan accepted malformed ssh target %q", ssh)
		}
	}
}
