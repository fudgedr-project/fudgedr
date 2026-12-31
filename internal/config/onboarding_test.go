package config_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// Spec: CFG-001, CFG-008, CFG-015
func TestLoadEnvironmentAllowsMissingOverlayAndDefaultsSingleHost(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := fmt.Sprintf(`schema = 1
uncloud_context = "prod-ctx"

[project]
name = "p"
schedule = "hourly"
compose = ["compose.yaml"]

[retention]
keep_last = 1
keep_failed_days = 1

[s3]
endpoint = "https://s3.example.com"
bucket = "bucket"

[signing]
public_key = %q

[hosts.solo]
ssh = "root@solo"

[drill]
host = "root@drill"
offline_every = "off"
live_every = "off"

[quiesce]
services = ["app"]

[drivers.db]
type = "postgres"
service = "db"
database = "db"
`, publicKey)
	writeFile(t, filepath.Join(dir, "fudge.toml"), base)
	writeFile(t, filepath.Join(dir, "compose.yaml"), "services:\n  app:\n    image: nginx:latest\n")
	cfg, canonical, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("LoadEnvironment without overlay: %v", err)
	}
	if cfg.Project.Coordinator != "solo" || cfg.Drivers["db"].Host != "solo" {
		t.Fatalf("single-host defaults not applied: coordinator=%q driver=%+v", cfg.Project.Coordinator, cfg.Drivers["db"])
	}
	for _, want := range []string{`coordinator = "solo"`, `host = "solo"`} {
		if !strings.Contains(canonical, want) {
			t.Fatalf("canonical config missing %q:\n%s", want, canonical)
		}
	}
}

// Spec: CFG-005, CFG-008, CFG-015
func TestSingleHostDefaultsPreserveExplicitBaseHosts(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := fmt.Sprintf(`schema = 1
uncloud_context = "prod-ctx"

[project]
name = "p"
coordinator = "a"
schedule = "hourly"
compose = ["compose.yaml"]

[retention]
keep_last = 1
keep_failed_days = 1

[s3]
endpoint = "https://s3.example.com"
bucket = "bucket"

[signing]
public_key = %q

[hosts.a]
ssh = "root@a"

[drill]
host = "root@drill"
offline_every = "off"
live_every = "off"

[quiesce]
services = ["app"]

[drivers.db]
type = "postgres"
host = "a"
service = "db"
database = "base"
`, publicKey)
	overlay := `uncloud_context = "prod-ctx"
replace_hosts = true
[project]
coordinator = "b"
[hosts.b]
ssh = "root@b"
[drivers.db]
database = "overlay"
`
	writeFile(t, filepath.Join(dir, "fudge.toml"), base)
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), overlay)
	writeFile(t, filepath.Join(dir, "compose.yaml"), "services:\n  app:\n    image: nginx:latest\n")
	if _, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production"); err == nil || !strings.Contains(err.Error(), "unknown host") {
		t.Fatalf("explicit base driver host was silently overwritten: %v", err)
	}
}

// Spec: CFG-008
func TestLoadEnvironmentInfersMultiHostDriverFromSingleXMachines(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := fmt.Sprintf(`schema = 1
uncloud_context = "prod-ctx"

[project]
name = "p"
coordinator = "a"
schedule = "hourly"
compose = ["compose.yaml"]

[retention]
keep_last = 1
keep_failed_days = 1

[s3]
endpoint = "https://s3.example.com"
bucket = "bucket"

[signing]
public_key = %q

[hosts.a]
ssh = "root@a"

[hosts.b]
ssh = "root@b"

[drill]
host = "root@drill"
offline_every = "off"
live_every = "off"

[quiesce]
services = ["app"]

[drivers.db]
type = "postgres"
service = "db"
database = "db"
`, publicKey)
	compose := `services:
  db:
    image: postgres:16
    x-machines: b
  app:
    image: nginx:latest
`
	writeFile(t, filepath.Join(dir, "fudge.toml"), base)
	writeFile(t, filepath.Join(dir, "compose.yaml"), compose)
	cfg, canonical, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("LoadEnvironment with x-machines host inference: %v", err)
	}
	if cfg.Drivers["db"].Host != "b" {
		t.Fatalf("inferred driver host = %q, want b", cfg.Drivers["db"].Host)
	}
	if !strings.Contains(canonical, `host = "b"`) {
		t.Fatalf("canonical config missing inferred host:\n%s", canonical)
	}
	if err := config.ValidateCompose(cfg, dir); err != nil {
		t.Fatalf("ValidateCompose with inferred host: %v", err)
	}
	writeFile(t, filepath.Join(dir, "compose.yaml"), strings.Replace(compose, "x-machines: b", "x-machines: [a, b]", 1))
	if _, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production"); err == nil || !strings.Contains(err.Error(), "unknown host") {
		t.Fatalf("multi-entry x-machines did not leave host unresolved: %v", err)
	}
}

// Spec: CFG-013
func TestLoadEnvironmentSurfacesMissingComposeFile(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "fudge.toml"), minimalBaseConfig(publicKey, "https://s3.example.com"))
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), minimalProductionOverlay())
	_, _, err = config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production")
	if err == nil || !strings.Contains(err.Error(), "read compose file") || !strings.Contains(err.Error(), "compose.yaml") {
		t.Fatalf("missing compose file error = %v", err)
	}
	if strings.Contains(err.Error(), "unknown host") {
		t.Fatalf("missing compose file masked as unknown host: %v", err)
	}
}
