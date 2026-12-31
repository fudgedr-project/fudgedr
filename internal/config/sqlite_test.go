package config_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// Spec: DRV-022, CFG-008
func TestValidateSQLiteDriverConfig(t *testing.T) {
	t.Parallel()
	valid := func() *config.Config {
		cfg := baseValidationConfig(t)
		cfg.Quiesce = config.QuiesceConfig{}
		cfg.Drivers = map[string]config.DriverConfig{
			"appdb": {
				Type: "sqlite", Host: "a", Service: "app",
				Path: "/data/app.sqlite", Image: "keinos/sqlite3:3.46", Primary: "primary",
				Volume: "data", Owner: "10001:10001", Mode: "0640",
				HelperImage: "keinos/sqlite3@sha256:abc",
			},
		}
		return cfg
	}
	if err := valid().Validate(); err != nil {
		t.Fatalf("valid sqlite driver rejected: %v", err)
	}
	noImage := valid()
	driver := noImage.Drivers["appdb"]
	driver.Image = ""
	noImage.Drivers["appdb"] = driver
	if err := noImage.Validate(); err != nil {
		t.Fatalf("sqlite driver without explicit image rejected before compose population: %v", err)
	}
	hostPath := valid()
	driver = hostPath.Drivers["appdb"]
	driver.Volume = ""
	driver.HostPath = "/srv/app"
	hostPath.Drivers["appdb"] = driver
	if err := hostPath.Validate(); err != nil {
		t.Fatalf("valid sqlite host_path rejected: %v", err)
	}
	reject := map[string]func(*config.DriverConfig){
		"relative path":             func(d *config.DriverConfig) { d.Path = "data/app.sqlite" },
		"root path":                 func(d *config.DriverConfig) { d.Path = "/" },
		"root parent path":          func(d *config.DriverConfig) { d.Path = "/app.db" },
		"unclean path":              func(d *config.DriverConfig) { d.Path = "/data//app.db" },
		"parent path":               func(d *config.DriverConfig) { d.Path = "/data/../app.db" },
		"control char":              func(d *config.DriverConfig) { d.Path = "/data/app\n.sqlite" },
		"single quote":              func(d *config.DriverConfig) { d.Path = "/data/app's.sqlite" },
		"database":                  func(d *config.DriverConfig) { d.Database = "app" },
		"globals":                   func(d *config.DriverConfig) { d.Globals = "iac" },
		"data_dir":                  func(d *config.DriverConfig) { d.DataDir = "/data" },
		"both volume and host_path": func(d *config.DriverConfig) { d.HostPath = "/srv/app" },
		"invalid image":             func(d *config.DriverConfig) { d.Image = "bad image" },
		"invalid helper":            func(d *config.DriverConfig) { d.HelperImage = "bad image" },
		"invalid owner":             func(d *config.DriverConfig) { d.Owner = "app:app" },
		"invalid mode":              func(d *config.DriverConfig) { d.Mode = "888" },
		"relative host_path":        func(d *config.DriverConfig) { d.Volume = ""; d.HostPath = "srv/app" },
		"root host_path":            func(d *config.DriverConfig) { d.Volume = ""; d.HostPath = "/" },
		"empty path value":          func(d *config.DriverConfig) { d.Path = "" },
	}
	for name, mutate := range reject {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := valid()
			driver := cfg.Drivers["appdb"]
			mutate(&driver)
			cfg.Drivers["appdb"] = driver
			if err := cfg.Validate(); err == nil {
				t.Fatalf("invalid sqlite driver accepted: %s", name)
			}
		})
	}
	for name, driver := range map[string]config.DriverConfig{
		"postgres helper_image": {Type: "postgres", Host: "a", Service: "app", Database: "app", HelperImage: "keinos/sqlite3:3.46"},
		"volume host_path":      {Type: "volume", Host: "a", Service: "app", Volume: "data", HostPath: "/srv/app"},
		"path helper_image":     {Type: "path", Host: "a", Service: "app", Path: "/srv/app", HelperImage: "keinos/sqlite3:3.46"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := baseValidationConfig(t)
			cfg.Drivers = map[string]config.DriverConfig{"db": driver}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("invalid driver field accepted: %s", name)
			}
		})
	}
}

// Spec: DRV-022, CFG-008
func TestSQLiteComposeImageVolumeAndQuiesceValidation(t *testing.T) {
	t.Parallel()
	sqliteCompose := func(mount string) string {
		return `services:
  app:
    image: keinos/sqlite3:3.46
    volumes:
      - ` + mount + `
volumes:
  db_data:
`
	}
	sqliteConfig := func() *config.Config {
		cfg := composeFixtureConfig(t)
		cfg.Drivers = map[string]config.DriverConfig{
			"appdb": {Type: "sqlite", Host: "a", Service: "app", Path: "/data/app.sqlite"},
		}
		return cfg
	}

	named := sqliteConfig()
	if err := validateComposeFixture(t, named, sqliteCompose("db_data:/data")); err != nil {
		t.Fatalf("named sqlite volume exemption rejected: %v", err)
	}
	if named.Drivers["appdb"].Image != "keinos/sqlite3:3.46" {
		t.Fatalf("compose image not populated: %q", named.Drivers["appdb"].Image)
	}
	if err := validateComposeFixture(t, sqliteConfig(), sqliteCompose("/data")); err != nil {
		t.Fatalf("anonymous sqlite volume exemption rejected: %v", err)
	}
	if err := validateComposeFixture(t, sqliteConfig(), sqliteCompose("db_data:/other")); err == nil {
		t.Fatal("sqlite volume not containing db parent accepted")
	}
	if err := validateComposeFixture(t, sqliteConfig(), sqliteCompose("db_data:/")); err == nil {
		t.Fatal("sqlite root volume mount accepted")
	}
	if err := validateComposeFixture(t, sqliteConfig(), sqliteCompose("/srv/sqlite:/data")); err == nil {
		t.Fatal("sqlite undeclared bind mount accepted")
	}
	ancestor := sqliteConfig()
	ancestor.Drivers["appdb"] = config.DriverConfig{Type: "sqlite", Host: "a", Service: "app", Path: "/var/lib/app/db/app.sqlite"}
	if err := validateComposeFixture(t, ancestor, sqliteCompose("db_data:/var/lib/app")); err == nil {
		t.Fatal("sqlite ancestor volume mount accepted")
	}

	declaredVolume := sqliteConfig()
	declaredVolume.Drivers["appdb"] = config.DriverConfig{Type: "sqlite", Host: "a", Service: "app", Path: "/data/app.sqlite", Volume: "db_data"}
	if err := validateComposeFixture(t, declaredVolume, sqliteCompose("db_data:/data")); err != nil {
		t.Fatalf("declared sqlite volume rejected: %v", err)
	}
	wrongVolume := sqliteConfig()
	wrongVolume.Drivers["appdb"] = config.DriverConfig{Type: "sqlite", Host: "a", Service: "app", Path: "/data/app.sqlite", Volume: "other"}
	if err := validateComposeFixture(t, wrongVolume, sqliteCompose("db_data:/data")); err == nil {
		t.Fatal("sqlite unknown declared volume accepted")
	}

	hostPath := sqliteConfig()
	hostPath.Drivers["appdb"] = config.DriverConfig{Type: "sqlite", Host: "a", Service: "app", Path: "/data/app.sqlite", HostPath: "/srv/sqlite"}
	if err := validateComposeFixture(t, hostPath, sqliteCompose("/srv/sqlite:/data")); err != nil {
		t.Fatalf("sqlite declared host_path bind rejected: %v", err)
	}
	wrongHostPath := sqliteConfig()
	wrongHostPath.Drivers["appdb"] = config.DriverConfig{Type: "sqlite", Host: "a", Service: "app", Path: "/data/app.sqlite", HostPath: "/srv/other"}
	if err := validateComposeFixture(t, wrongHostPath, sqliteCompose("/srv/sqlite:/data")); err == nil {
		t.Fatal("sqlite mismatched host_path bind accepted")
	}
	wrongTarget := sqliteConfig()
	wrongTarget.Drivers["appdb"] = config.DriverConfig{Type: "sqlite", Host: "a", Service: "app", Path: "/data/app.sqlite", HostPath: "/srv/sqlite"}
	if err := validateComposeFixture(t, wrongTarget, sqliteCompose("/srv/sqlite:/other")); err == nil {
		t.Fatal("sqlite host_path bind at wrong target accepted")
	}

	quiesced := sqliteConfig()
	quiesced.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	if err := quiesced.Validate(); err != nil {
		t.Fatalf("quiesced sqlite service rejected: %v", err)
	}

	noImageCompose := `services:
  app:
    command: ["true"]
    volumes:
      - db_data:/data
volumes:
  db_data:
`
	if err := validateComposeFixture(t, sqliteConfig(), noImageCompose); err == nil || !strings.Contains(err.Error(), "requires a non-empty image") {
		t.Fatalf("sqlite driver without image accepted: %v", err)
	}
}

// Spec: DRV-022
func TestSQLiteRecoveryPlanResources(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"), `services:
  app:
    image: keinos/sqlite3:3.46
    volumes:
      - db_data:/data
      - /srv/sqlite:/hostdata
volumes:
  db_data:
    name: memos_prod_data
`)
	cfg := composeFixtureConfig(t)
	cfg.Drivers = map[string]config.DriverConfig{
		"appdb":  {Type: "sqlite", Host: "a", Service: "app", Path: "/data/app.sqlite", Volume: "db_data", Owner: "10001:10001", Mode: "0640"},
		"hostdb": {Type: "sqlite", Host: "a", Service: "app", Path: "/hostdata/app.sqlite", HostPath: "/srv/sqlite", Owner: "10001:10001", Mode: "0600"},
	}
	plan, err := config.BuildRecoveryPlan(cfg, dir, nil)
	if err != nil {
		t.Fatalf("BuildRecoveryPlan: %v", err)
	}
	if len(plan.Phase1Services) != 0 {
		t.Fatalf("phase1 services = %v, want none", plan.Phase1Services)
	}
	if len(plan.Volumes) != 1 || plan.Volumes[0].Name != "memos_prod_data" {
		t.Fatalf("recovery plan volumes = %+v", plan.Volumes)
	}
	if len(plan.PathDirs) != 1 || plan.PathDirs[0].Path != "/srv/sqlite" || plan.PathDirs[0].Mode != "0770" || plan.PathDirs[0].Owner != "10001:10001" {
		t.Fatalf("recovery plan path dirs = %+v", plan.PathDirs)
	}
}

// Spec: CFG-008, DRV-022
func TestLoadEnvironmentSQLiteKeysAndEffectiveVolume(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "fudge.toml"), `schema = 1
uncloud_context = "ctx"
[project]
name = "app"
coordinator = "a"
schedule = "daily 02:00"
compose = ["compose.yaml"]
[retention]
keep_last = 1
keep_failed_days = 1
[s3]
endpoint = "https://s3.example.com"
bucket = "bucket"
[signing]
public_key = "`+publicKey+`"
[lease]
ttl = "15m"
[drill]
host = "root@drill.example.com"
live_context = "staging-ctx"
offline_every = "30d"
live_every = "90d"
grace = "24h"
[quiesce]
services = ["app"]
[hosts.a]
ssh = "root@10.0.0.1"
[drivers.db]
type = "sqlite"
host = "a"
service = "app"
path = "/data/app.sqlite"
volume = "db_data"
`)
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), "")
	writeFile(t, filepath.Join(dir, "compose.yaml"), `services:
  app:
    image: app:1
    volumes:
      - db_data:/data
volumes:
  db_data:
    name: prod_data
`)
	cfg, canonical, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("LoadEnvironment sqlite keys: %v", err)
	}
	if cfg.Drivers["db"].HelperImage != config.DefaultSQLiteHelperImage {
		t.Fatalf("helper_image default = %q", cfg.Drivers["db"].HelperImage)
	}
	if !strings.Contains(canonical, `volume = "prod_data"`) {
		t.Fatalf("canonical config missing effective volume:\n%s", canonical)
	}
	hostBytes, err := config.RenderHostShippedTOML([]byte(canonical))
	if err != nil {
		t.Fatal(err)
	}
	hostPath := filepath.Join(dir, "host.toml")
	writeFile(t, hostPath, string(hostBytes))
	hostCfg, _, err := config.LoadMergedFile(hostPath)
	if err != nil {
		t.Fatalf("LoadMergedFile host config: %v", err)
	}
	if hostCfg.Drivers["db"].Volume != "prod_data" {
		t.Fatalf("host shipped volume = %q, want prod_data", hostCfg.Drivers["db"].Volume)
	}
}
