package config_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func composeFixtureConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := baseValidationConfig(t)
	cfg.Drivers = map[string]config.DriverConfig{}
	cfg.Quiesce = config.QuiesceConfig{}
	return cfg
}

func TestValidateComposeRejectsStorageAffectingKeys(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"mounts":       "    mounts:\n      - type: volume\n        source: data\n        target: /data\n",
		"volumes_from": "    volumes_from:\n      - db\n",
		"extends":      "    extends:\n      service: base\n",
		"devices":      "    devices:\n      - /dev/sda:/dev/sda\n",
	}
	for key, block := range cases {
		t.Run(key, func(t *testing.T) {
			compose := "services:\n  app:\n    image: nextcloud:30-apache\n" + block
			cfg := composeFixtureConfig(t)
			err := validateComposeFixture(t, cfg, compose)
			if err == nil || !strings.Contains(err.Error(), "unsupported") {
				t.Fatalf("storage key %s accepted: %v", key, err)
			}
		})
	}
}

// Spec: CFG-013
func TestValidateComposeAcceptsYAMLMergeAndAliases(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"merge key": `x-base: &base
  image: nextcloud:30-apache
services:
  app:
    <<: *base
`,
		"alias": `x-base: &base
  image: nextcloud:30-apache
services:
  app: *base
`,
		"merge mapping": `services:
  app:
    <<: {image: nextcloud:30-apache}
`,
	}
	for name, compose := range cases {
		t.Run(name, func(t *testing.T) {
			if err := validateComposeFixture(t, composeFixtureConfig(t), compose); err != nil {
				t.Fatalf("YAML feature %s rejected: %v", name, err)
			}
		})
	}
	badMerge := `services:
  app:
    <<: not-a-mapping
`
	if err := validateComposeFixture(t, composeFixtureConfig(t), badMerge); err == nil || !strings.Contains(err.Error(), "merge key") {
		t.Fatalf("invalid YAML merge value accepted: %v", err)
	}
	var huge strings.Builder
	huge.WriteString("x-large:\n")
	for range 10005 {
		huge.WriteString("  - item\n")
	}
	if err := validateComposeFixture(t, composeFixtureConfig(t), huge.String()); err == nil || !strings.Contains(err.Error(), "node count") {
		t.Fatalf("compose YAML node cap not enforced: %v", err)
	}
}

func TestValidateComposeAllowsServiceSecretsAndConfigsOnLongRunningService(t *testing.T) {
	t.Parallel()
	compose := `services:
  app:
    image: nextcloud:30-apache
    secrets:
      - app_secret
    configs:
      - app_config
secrets:
  app_secret:
    environment: APP_SECRET
configs:
  app_config:
    file: app.conf
`
	if err := validateComposeFixture(t, composeFixtureConfig(t), compose); err != nil {
		t.Fatalf("long-running service secrets/configs rejected: %v", err)
	}
}

func TestValidateComposeAllowsOneShotServiceMountingDeclaredVolume(t *testing.T) {
	t.Parallel()
	compose := `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - data:/data
  migrate:
    image: nextcloud:30-apache
    restart: "no"
    volumes:
      - data:/data
volumes:
  data:
`
	cfg := composeFixtureConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"data": {Type: "volume", Host: "a", Service: "app", Volume: "data"},
	}
	if err := validateComposeFixture(t, cfg, compose); err != nil {
		t.Fatalf("one-shot migration service rejected: %v", err)
	}
	longRunning := strings.Replace(compose, "    restart: \"no\"\n", "", 1)
	if err := validateComposeFixture(t, cfg, longRunning); err == nil || !strings.Contains(err.Error(), "must be in [quiesce].services") {
		t.Fatalf("long-running service without restart accepted: %v", err)
	}
}

// Spec: CFG-013
func TestValidateComposeAcceptsNonStorageKeysAndTopLevelSecrets(t *testing.T) {
	t.Parallel()
	compose := `x-context: ctx
services:
  app:
    image: nextcloud:30-apache
    command: ["--foo"]
    environment:
      A: "b"
    depends_on:
      - db
    healthcheck:
      test: ["CMD", "true"]
      interval: 10s
    ports:
      - "8080:80"
    labels:
      x: "y"
    restart: unless-stopped
    networks:
      - default
    env_file:
      - app.env
    x-extra: value
  db:
    image: postgres:16
    volumes:
      - db_data:/var/lib/postgresql/data
volumes:
  db_data:
secrets:
  db_password:
    environment: DB_PASSWORD
`
	cfg := composeFixtureConfig(t)
	cfg.Drivers = map[string]config.DriverConfig{
		"db": {Type: "postgres", Host: "a", Service: "db", Database: "db"},
	}
	if err := validateComposeFixture(t, cfg, compose); err != nil {
		t.Fatalf("non-storage compose keys rejected: %v", err)
	}
}

func TestValidateComposeMergesOverlayVolumesByTarget(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "base.yaml"), `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - data:/data
      - /srv/cfg:/cfg
volumes:
  data:
`)
	writeFile(t, filepath.Join(dir, "overlay.yaml"), `services:
  app:
    volumes:
      - extra:/extra
      - replacement:/data
volumes:
  extra:
  replacement:
`)
	cfg := composeFixtureConfig(t)
	cfg.Project.Compose = []string{"base.yaml", "overlay.yaml"}
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"extra":       {Type: "volume", Host: "a", Service: "app", Volume: "extra"},
		"replacement": {Type: "volume", Host: "a", Service: "app", Volume: "replacement"},
		"cfg":         {Type: "path", Host: "a", Service: "app", Path: "/srv/cfg"},
	}
	if err := config.ValidateCompose(cfg, dir); err != nil {
		t.Fatalf("merged compose volumes rejected: %v", err)
	}
	cfg.Drivers["data"] = config.DriverConfig{Type: "volume", Host: "a", Service: "app", Volume: "data"}
	if err := config.ValidateCompose(cfg, dir); err == nil || !strings.Contains(err.Error(), "does not mount") {
		t.Fatalf("overridden volume still mounted: %v", err)
	}
}

func TestValidateComposeRejectsDuplicateAndEmptyVolumeTargets(t *testing.T) {
	t.Parallel()
	cfg := composeFixtureConfig(t)
	duplicate := `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - data:/data
      - data:/data/
volumes:
  data:
`
	if err := validateComposeFixture(t, cfg, duplicate); err == nil || !strings.Contains(err.Error(), "duplicate volume target") {
		t.Fatalf("duplicate target accepted: %v", err)
	}
	empty := `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - type: volume
        source: data
        target: ""
volumes:
  data:
`
	if err := validateComposeFixture(t, cfg, empty); err == nil || !strings.Contains(err.Error(), "empty target") {
		t.Fatalf("empty target accepted: %v", err)
	}
}

func TestValidateComposeResolvesBindSourcesPerFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	subDir := filepath.Join(dir, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "base.yaml"), `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - ./base-data:/base
`)
	writeFile(t, filepath.Join(subDir, "overlay.yaml"), `services:
  app:
    volumes:
      - ./overlay-data:/overlay
`)
	cfg := composeFixtureConfig(t)
	cfg.Project.Compose = []string{"base.yaml", "sub/overlay.yaml"}
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"base":    {Type: "path", Host: "a", Service: "app", Path: filepath.Join(dir, "base-data")},
		"overlay": {Type: "path", Host: "a", Service: "app", Path: filepath.Join(subDir, "overlay-data")},
	}
	if err := config.ValidateCompose(cfg, dir); err != nil {
		t.Fatalf("per-file bind resolution failed: %v", err)
	}
}

func TestOverlayReplaceHostsAndDrivers(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := minimalBaseConfig(publicKey, "https://s3.example.com") + `
[hosts.basehost]
ssh = "root@basehost"
[drivers.base]
type = "postgres"
host = "basehost"
service = "db"
database = "db"
`
	production := minimalProductionOverlay()
	writeEnvironmentConfig(t, dir, base, production)
	staging := `uncloud_context = "staging-ctx"
replace_hosts = true
replace_drivers = true
[project]
coordinator = "s"
[hosts.s]
ssh = "root@s"
[drill]
live_target = true
[drivers.db]
type = "postgres"
host = "s"
service = "db"
database = "db"
`
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), staging)
	configPath := filepath.Join(dir, "fudge.toml")
	cfg, canonical, err := config.LoadEnvironment(configPath, "staging")
	if err != nil {
		t.Fatalf("replace overlay rejected: %v", err)
	}
	if len(cfg.Hosts) != 1 || cfg.Hosts["s"].SSH != "root@s" {
		t.Fatalf("replace_hosts did not discard base hosts: %+v", cfg.Hosts)
	}
	if len(cfg.Drivers) != 1 || cfg.Drivers["db"].Host != "s" {
		t.Fatalf("replace_drivers did not discard base drivers: %+v", cfg.Drivers)
	}
	if strings.Contains(string(canonical), "replace_hosts") || strings.Contains(string(canonical), "replace_drivers") {
		t.Fatalf("replace flags leaked into canonical config:\n%s", canonical)
	}
	stagingFalse := strings.Replace(staging, "replace_hosts = true", "replace_hosts = false", 1)
	stagingFalse = strings.Replace(stagingFalse, "replace_drivers = true", "replace_drivers = false", 1)
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), stagingFalse)
	if _, _, err := config.LoadEnvironment(configPath, "staging"); err == nil || !strings.Contains(err.Error(), "single host") {
		t.Fatalf("replace=false overlay did not retain base hosts: %v", err)
	}
	writeFile(t, filepath.Join(dir, "fudge.toml"), strings.Replace(base, "schema = 1", "schema = 1\nreplace_hosts = true", 1))
	if _, _, err := config.LoadEnvironment(configPath, "production"); err == nil || !strings.Contains(err.Error(), "overlay") {
		t.Fatalf("replace_hosts in base accepted: %v", err)
	}
	mergedPath := filepath.Join(dir, "merged.toml")
	writeFile(t, mergedPath, strings.Replace(base, "schema = 1", "schema = 1\nreplace_drivers = false", 1))
	if _, _, err := config.LoadMergedFile(mergedPath); err == nil || !strings.Contains(err.Error(), "overlay") {
		t.Fatalf("replace_drivers in merged config accepted: %v", err)
	}
}

func TestResolveLiveTargetSourceEnv(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := minimalBaseConfig(publicKey, "https://s3.example.com")
	writeEnvironmentConfig(t, dir, base, minimalProductionOverlay())
	staging := `uncloud_context = "staging-ctx"
[project]
coordinator = "s"
[hosts.s]
ssh = "root@s"
[drill]
live_target = true
[drivers.db]
type = "postgres"
host = "s"
service = "db"
database = "db"
`
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), staging)
	configPath := filepath.Join(dir, "fudge.toml")
	stagingCfg, _, err := config.LoadEnvironment(configPath, "staging")
	if err != nil {
		t.Fatalf("load staging: %v", err)
	}
	envName, err := config.ResolveLiveTargetSourceEnv(configPath, stagingCfg)
	if err != nil || envName != "production" {
		t.Fatalf("ResolveLiveTargetSourceEnv = %q %v, want production", envName, err)
	}
	other := `uncloud_context = "other-ctx"
[project]
coordinator = "o"
[hosts.o]
ssh = "root@o"
[drill]
host = "root@other-drill"
live_context = "staging-ctx"
[drivers.db]
type = "postgres"
host = "o"
service = "db"
database = "db"
`
	writeFile(t, filepath.Join(dir, "fudge.other.toml"), other)
	if _, err := config.ResolveLiveTargetSourceEnv(configPath, stagingCfg); err == nil || !strings.Contains(err.Error(), "multiple") {
		t.Fatalf("multiple source overlays accepted: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "fudge.other.toml")); err != nil {
		t.Fatal(err)
	}
	missing := *stagingCfg
	missing.UncloudContext = "missing-ctx"
	if _, err := config.ResolveLiveTargetSourceEnv(configPath, &missing); err == nil || !strings.Contains(err.Error(), "no source overlay") {
		t.Fatalf("missing source overlay accepted: %v", err)
	}
}

func TestValidateLiveTargetIsolationRequiresSigningKeyParity(t *testing.T) {
	t.Parallel()
	productionKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	stagingKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	configPath := writeEnvironmentConfig(t, dir,
		minimalBaseConfig(productionKey, "https://s3.example.com"),
		minimalProductionOverlay())
	staging := fmt.Sprintf(`uncloud_context = "staging-ctx"
[project]
coordinator = "s"
[signing]
public_key = %q
[hosts.s]
ssh = "root@s"
[drill]
live_target = true
[drivers.db]
type = "postgres"
host = "s"
service = "db"
database = "db"
`, stagingKey)
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), staging)
	production, _, err := config.LoadEnvironment(configPath, "production")
	if err != nil {
		t.Fatalf("load production: %v", err)
	}
	if err := config.ValidateLiveTargetIsolation(configPath, production); err == nil || !strings.Contains(err.Error(), "signing.public_key") {
		t.Fatalf("mismatched live target signing key accepted: %v", err)
	}
}

func TestEnvFileSafeOpenerAndApply(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "env.real.sh")
	writeFile(t, realPath, "RESTIC_PASSWORD=file-secret\n")
	if err := os.Chmod(realPath, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "env.link.sh")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := config.ResolveEnvFile(linkPath); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink env file accepted: %v", err)
	}
	if err := config.ApplyEnvFile(linkPath); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("ApplyEnvFile accepted symlink: %v", err)
	}
	if _, err := config.ResolveEnvFile(dir); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("directory env file accepted: %v", err)
	}
	if err := os.Chmod(realPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := config.ApplyEnvFile(realPath); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("ApplyEnvFile accepted loose mode: %v", err)
	}
	if err := os.Chmod(realPath, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RESTIC_PASSWORD", "")
	if err := config.ApplyEnvFile(realPath); err != nil {
		t.Fatalf("ApplyEnvFile: %v", err)
	}
	if os.Getenv("RESTIC_PASSWORD") != "file-secret" {
		t.Fatalf("ApplyEnvFile did not set value: %q", os.Getenv("RESTIC_PASSWORD"))
	}
}

func TestApplyEnvFileRejectsUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	originalPath := os.Getenv("PATH")
	t.Setenv("FUDGE_DOCKER_BIN", "original-docker")
	t.Setenv("RESTIC_PASSWORD", "original-password")
	for _, tc := range []struct {
		name    string
		content string
		key     string
	}{
		{"path", "PATH=/tmp/evil\n", "PATH"},
		{"docker", "FUDGE_DOCKER_BIN=/tmp/evil\n", "FUDGE_DOCKER_BIN"},
		{"mixed", "RESTIC_PASSWORD=repo-password\nPATH=/tmp/evil\n", "PATH"},
	} {
		path := filepath.Join(dir, tc.name+".env")
		writeFile(t, path, tc.content)
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := config.ApplyEnvFile(path); err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Fatalf("ApplyEnvFile accepted unknown key %s: %v", tc.key, err)
		}
	}
	if os.Getenv("PATH") != originalPath || os.Getenv("FUDGE_DOCKER_BIN") != "original-docker" || os.Getenv("RESTIC_PASSWORD") != "original-password" {
		t.Fatalf("ApplyEnvFile mutated environment despite rejection")
	}
}

func TestRenderHostEnvChecksCoordinatorKeyParityAndPathOverrides(t *testing.T) {
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	publicKey, privateKey, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, otherPrivateKey, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Signing: config.SigningConfig{PublicKey: publicKey}}
	values := map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "id",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "secret",
		"RESTIC_PASSWORD":                  "repo-password",
		"RESTIC_PASSWORD_PEER":             "peer-repo-password",
		"FUDGE_SIGNING_PRIVATE_KEY":        privateKey,
	}
	if _, err := config.RenderHostEnv(config.RoleCoordinator, cfg, &config.Secrets{Values: values}); err != nil {
		t.Fatalf("matching coordinator key rejected: %v", err)
	}
	values["FUDGE_SIGNING_PRIVATE_KEY"] = otherPrivateKey
	if _, err := config.RenderHostEnv(config.RoleCoordinator, cfg, &config.Secrets{Values: values}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched coordinator key accepted: %v", err)
	}
	values["FUDGE_SIGNING_PRIVATE_KEY"] = privateKey
	for _, key := range []string{"FUDGE_REMOTE_CONFIG_DIR", "FUDGE_REMOTE_FUDGE_BIN", "FUDGE_PEER_KEY", "FUDGE_PEER_KNOWN_HOSTS"} {
		t.Setenv(key, "")
	}
	values["FUDGE_S3_PEER_ACCESS_KEY_ID"] = "peer-key"
	values["FUDGE_S3_PEER_SECRET_ACCESS_KEY"] = "peer-secret"
	values["FUDGE_REMOTE_CONFIG_DIR"] = "/opt/fudge/etc"
	values["FUDGE_PEER_KEY"] = "/opt/fudge/id_ed25519"
	rendered, err := config.RenderHostEnv(config.RolePeer, cfg, &config.Secrets{Values: values})
	if err != nil {
		t.Fatalf("RenderHostEnv peer: %v", err)
	}
	parsed, err := config.ParseEnvFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	if testmode.Enabled() {
		if parsed["FUDGE_REMOTE_CONFIG_DIR"] != "/opt/fudge/etc" || parsed["FUDGE_PEER_KEY"] != "/opt/fudge/id_ed25519" {
			t.Fatalf("host path overrides missing: %v", parsed)
		}
	} else if _, ok := parsed["FUDGE_REMOTE_CONFIG_DIR"]; ok {
		t.Fatalf("production build rendered host path overrides: %v", parsed)
	}
	if _, ok := parsed["FUDGE_REMOTE_FUDGE_BIN"]; ok {
		t.Fatalf("unset override rendered: %v", parsed)
	}
	for _, key := range []string{"FUDGE_REMOTE_CONFIG_DIR", "FUDGE_REMOTE_FUDGE_BIN", "FUDGE_PEER_KEY", "FUDGE_PEER_KNOWN_HOSTS"} {
		found := false
		for _, known := range config.KnownEnvKeys {
			if known == key {
				found = true
			}
		}
		if !found {
			t.Fatalf("KnownEnvKeys missing %s", key)
		}
	}
}

func TestValidateRejectsQuiescingDatastoreService(t *testing.T) {
	t.Parallel()
	cfg := baseValidationConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"db"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "datastore service") {
		t.Fatalf("quiescing datastore service accepted: %v", err)
	}
}

func TestE2EIaCComposeFilesValidate(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, app := range []string{"nextcloud", "memos", "erpnext"} {
		t.Run(app, func(t *testing.T) {
			dir := t.TempDir()
			copyIaCFixture(t, filepath.Join("..", "..", "e2e", "iac", app), dir, publicKey)
			configPath := filepath.Join(dir, "fudge.toml")
			for _, env := range []string{"production", "staging"} {
				validateIaCEnvironment(t, configPath, dir, env)
			}
		})
	}
}

func copyIaCFixture(t *testing.T, sourceDir, targetDir, publicKey string) {
	t.Helper()
	entries, err := os.ReadDir(sourceDir)
	if err != nil {
		t.Fatalf("read iac dir: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sourceDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if entry.Name() == "fudge.toml" {
			data = []byte(strings.ReplaceAll(string(data), "base64-ed25519-public-key", publicKey))
		}
		writeFile(t, filepath.Join(targetDir, entry.Name()), string(data))
	}
}

func validateIaCEnvironment(t *testing.T, configPath, dir, env string) {
	t.Helper()
	cfg, _, err := config.LoadEnvironment(configPath, env)
	if err != nil {
		t.Fatalf("load %s: %v", env, err)
	}
	if err := config.ValidateCompose(cfg, dir); err != nil {
		t.Fatalf("validate compose %s: %v", env, err)
	}
}

func TestDriverOverlayFieldMergeAndLiveTargetHostDefault(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := minimalBaseConfig(publicKey, "https://s3.example.com") + `
[drivers.db]
type = "postgres"
host = "a"
service = "db"
database = "base"
globals = "iac"
aliases = ["old_db"]
`
	production := `uncloud_context = "prod-ctx"
[project]
coordinator = "a"
[hosts.a]
ssh = "root@a"
[drill]
host = "root@drill"
[drivers.db]
database = "prod"
`
	configPath := writeEnvironmentConfig(t, dir, base, production)
	cfg, canonical, err := config.LoadEnvironment(configPath, "production")
	if err != nil {
		t.Fatalf("load production: %v", err)
	}
	db := cfg.Drivers["db"]
	if db.Type != "postgres" || db.Host != "a" || db.Service != "db" || db.Globals != "iac" || db.Database != "prod" {
		t.Fatalf("driver fields not merged: %+v", db)
	}
	if len(db.Aliases) != 1 || db.Aliases[0] != "old_db" {
		t.Fatalf("driver aliases lost: %+v", db)
	}
	if !strings.Contains(string(canonical), `[drivers.db]`) || !strings.Contains(string(canonical), `type = "postgres"`) {
		t.Fatalf("canonical config lost merged driver fields:\n%s", canonical)
	}
	staging := `uncloud_context = "staging-ctx"
replace_hosts = true
replace_drivers = true
[project]
coordinator = "s"
[hosts.s]
ssh = "root@s"
[drill]
live_target = true
[drivers.db]
type = "postgres"
service = "db"
database = "live"
`
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), staging)
	liveCfg, _, err := config.LoadEnvironment(configPath, "staging")
	if err != nil {
		t.Fatalf("load live target: %v", err)
	}
	if liveCfg.Drivers["db"].Host != "s" || liveCfg.Drivers["db"].Type != "postgres" || liveCfg.Drivers["db"].Database != "live" {
		t.Fatalf("live target driver host not auto-bound: %+v", liveCfg.Drivers["db"])
	}
}

func TestDriverOverlayRejectsMissingProductionHostAndUnknownKeys(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	base := minimalBaseConfig(publicKey, "https://s3.example.com")
	overlayFor := func(driverBlock string) string {
		return `uncloud_context = "prod-ctx"
[project]
coordinator = "a"
[hosts.a]
ssh = "root@a"
[hosts.b]
ssh = "root@b"
[drill]
host = "root@drill"
[drivers.db]
` + driverBlock
	}
	dir := t.TempDir()
	configPath := writeEnvironmentConfig(t, dir, base, overlayFor("type = \"postgres\"\nservice = \"db\"\ndatabase = \"db\"\n"))
	if _, _, err := config.LoadEnvironment(configPath, "production"); err == nil || !strings.Contains(err.Error(), "unknown host") {
		t.Fatalf("production driver without host accepted: %v", err)
	}
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), overlayFor("type = \"postgres\"\nhost = \"a\"\nservice = \"db\"\ndatabase = \"db\"\nbogus = \"x\"\n"))
	if _, _, err := config.LoadEnvironment(configPath, "production"); err == nil || !strings.Contains(err.Error(), "unknown key drivers.db.bogus") {
		t.Fatalf("unknown driver key accepted: %v", err)
	}
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), overlayFor("type = \"postgres\"\nhost = \"a\"\nservice = \"db\"\ndatabase = 5\n"))
	if _, _, err := config.LoadEnvironment(configPath, "production"); err == nil || !strings.Contains(err.Error(), "drivers.db.database must be a string") {
		t.Fatalf("wrong driver field type accepted: %v", err)
	}
}

// Spec: CFG-013
func TestComposeEphemeralServicesAndIgnoreMounts(t *testing.T) {
	t.Parallel()
	ephemeralCompose := `services:
  app:
    image: nextcloud:30-apache
  cache:
    image: redis:7
    tmpfs:
      - /tmp
    secrets:
      - cache_secret
    configs:
      - cache_config
secrets:
  cache_secret:
    environment: CACHE_SECRET
configs:
  cache_config:
    file: cache.conf
`
	cfg := composeFixtureConfig(t)
	cfg.Compose = config.ComposeConfig{EphemeralServices: []string{"cache"}}
	if err := validateComposeFixture(t, cfg, ephemeralCompose); err != nil {
		t.Fatalf("ephemeral service rejected: %v", err)
	}
	cfg = composeFixtureConfig(t)
	if err := validateComposeFixture(t, cfg, ephemeralCompose); err == nil || !strings.Contains(err.Error(), "unsupported") ||
		!strings.Contains(err.Error(), "[compose].ephemeral_services") {
		t.Fatalf("ephemeral opt-out not required: %v", err)
	}
	sharedVolumeCompose := `services:
  db:
    image: nextcloud:30-apache
    volumes:
      - db_data:/var/lib/postgresql/data
  cache:
    image: redis:7
    volumes:
      - db_data:/cache
volumes:
  db_data:
`
	cfg = composeFixtureConfig(t)
	cfg.Drivers = map[string]config.DriverConfig{"data": {Type: "volume", Host: "a", Service: "db", Volume: "db_data"}}
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"db"}}
	if err := validateComposeFixture(t, cfg, sharedVolumeCompose); err == nil ||
		!strings.Contains(err.Error(), "must be in [quiesce].services") {
		t.Fatalf("ephemeral quiesce coverage mismatch: %v", err)
	}
	cfg.Compose = config.ComposeConfig{EphemeralServices: []string{"cache"}}
	if err := validateComposeFixture(t, cfg, sharedVolumeCompose); err == nil ||
		!strings.Contains(err.Error(), "must be in [quiesce].services") {
		t.Fatalf("ephemeral service bypassed quiesce coverage: %v", err)
	}
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"db", "cache"}}
	if err := validateComposeFixture(t, cfg, sharedVolumeCompose); err == nil ||
		!strings.Contains(err.Error(), "[compose].ephemeral_services") ||
		!strings.Contains(err.Error(), "must not mount declared volume") {
		t.Fatalf("ephemeral service mounting declared volume accepted: %v", err)
	}
	mountCompose := `services:
  cache:
    image: redis:7
    mounts:
      - type: tmpfs
        target: /tmp
`
	cfg = composeFixtureConfig(t)
	cfg.Compose = config.ComposeConfig{EphemeralServices: []string{"cache"}}
	if err := validateComposeFixture(t, cfg, mountCompose); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("mounts key allowed by ephemeral opt-out: %v", err)
	}
	ignoreCompose := `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - /var/run:/var/run
      - extra:/data
volumes:
  extra:
`
	cfg = composeFixtureConfig(t)
	cfg.Compose = config.ComposeConfig{IgnoreMounts: []string{"/var/run", "app:/data"}}
	if err := validateComposeFixture(t, cfg, ignoreCompose); err != nil {
		t.Fatalf("ignored mounts rejected: %v", err)
	}
	cfg.Compose = config.ComposeConfig{IgnoreMounts: []string{"other:/data"}}
	if err := validateComposeFixture(t, cfg, ignoreCompose); err == nil || !strings.Contains(err.Error(), "does not match any compose mount") ||
		!strings.Contains(err.Error(), "[compose].ignore_mounts") {
		t.Fatalf("service-scoped ignore matched wrong service: %v", err)
	}
	cfg = composeFixtureConfig(t)
	cfg.Compose = config.ComposeConfig{IgnoreMounts: []string{"relative", "/var/run", "/var/run"}, EphemeralServices: []string{"Bad_Name", "dup", "dup"}}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "ignore_mounts") || !strings.Contains(err.Error(), "invalid service name") ||
		!strings.Contains(err.Error(), "duplicate") || !strings.Contains(err.Error(), "duplicate entry") {
		t.Fatalf("compose opt-out validation errors not accumulated: %v", err)
	}
	cfg = composeFixtureConfig(t)
	cfg.Compose = config.ComposeConfig{EphemeralServices: []string{"cache"}}
	cfg.Drivers = map[string]config.DriverConfig{"data": {Type: "volume", Host: "a", Service: "cache", Volume: "db_data"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "must not include driver service") {
		t.Fatalf("ephemeral driver service accepted: %v", err)
	}
}

func TestDriverDataDirOverridesDatastoreVolumeMount(t *testing.T) {
	t.Parallel()
	postgresCompose := `services:
  db:
    image: postgres:18
    volumes:
      - db_data:/var/lib/postgresql
volumes:
  db_data:
`
	cfg := composeFixtureConfig(t)
	cfg.Drivers = map[string]config.DriverConfig{
		"db": {Type: "postgres", Host: "a", Service: "db", Database: "db", DataDir: "/var/lib/postgresql"},
	}
	if err := validateComposeFixture(t, cfg, postgresCompose); err != nil {
		t.Fatalf("postgres data_dir mount rejected: %v", err)
	}
	defaultCompose := `services:
  db:
    image: postgres:18
    volumes:
      - db_data:/var/lib/postgresql/data
volumes:
  db_data:
`
	if err := validateComposeFixture(t, cfg, defaultCompose); err == nil || !strings.Contains(err.Error(), "undeclared volume") {
		t.Fatalf("data_dir override did not replace default data dir: %v", err)
	}
	mysqlCompose := `services:
  db:
    image: mysql:8
    volumes:
      - db_data:/custom/mysql
volumes:
  db_data:
`
	cfg = composeFixtureConfig(t)
	cfg.Drivers = map[string]config.DriverConfig{
		"db": {Type: "mysql", Host: "a", Service: "db", Database: "db", DataDir: "/custom/mysql"},
	}
	if err := validateComposeFixture(t, cfg, mysqlCompose); err != nil {
		t.Fatalf("mysql data_dir mount rejected: %v", err)
	}
	bad := composeFixtureConfig(t)
	bad.Drivers = map[string]config.DriverConfig{
		"db": {Type: "postgres", Host: "a", Service: "db", Database: "db", DataDir: "relative"},
	}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "data_dir") {
		t.Fatalf("relative data_dir accepted: %v", err)
	}
	bad.Drivers = map[string]config.DriverConfig{
		"db": {Type: "volume", Host: "a", Service: "db", Volume: "data", DataDir: "/data"},
	}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "data_dir") {
		t.Fatalf("volume driver with data_dir accepted: %v", err)
	}
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := minimalBaseConfig(publicKey, "https://s3.example.com") + `
[drivers.db]
type = "postgres"
host = "a"
service = "db"
database = "db"
data_dir = "/var/lib/postgresql"
`
	configPath := writeEnvironmentConfig(t, dir, base, minimalProductionOverlay())
	loaded, _, err := config.LoadEnvironment(configPath, "production")
	if err != nil {
		t.Fatalf("load data_dir config: %v", err)
	}
	if loaded.Drivers["db"].DataDir != "/var/lib/postgresql" {
		t.Fatalf("data_dir not decoded: %+v", loaded.Drivers["db"])
	}
}

func TestStrayOverlayFilesDoNotBreakProductionOrLiveTargetResolution(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	configPath := writeEnvironmentConfig(t, dir,
		minimalBaseConfig(publicKey, "https://s3.example.com"),
		minimalProductionOverlay())
	staging := `uncloud_context = "staging-ctx"
[project]
coordinator = "s"
[hosts.s]
ssh = "root@s"
[drill]
live_target = true
[drivers.db]
type = "postgres"
host = "s"
service = "db"
database = "db"
`
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), staging)
	writeFile(t, filepath.Join(dir, "fudge.draft.toml"), "schema = 1\n[drivers.db]\nhost = \"missing\"\n")
	writeFile(t, filepath.Join(dir, "fudge.Bad.toml"), "not valid toml ====")
	if _, _, err := config.LoadEnvironment(configPath, "production"); err != nil {
		t.Fatalf("stray overlay broke production load: %v", err)
	}
	envName, cfg, err := config.FindLiveTargetEnv(configPath, "staging-ctx")
	if err != nil || envName != "staging" || cfg.UncloudContext != "staging-ctx" {
		t.Fatalf("stray overlay broke live target resolution: %q %v %v", envName, cfg, err)
	}
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), "schema = 1\n")
	if _, _, err := config.LoadEnvironment(configPath, "staging"); err == nil || !strings.Contains(err.Error(), "schema must only be declared") {
		t.Fatalf("selected overlay not strictly validated: %v", err)
	}
}

func TestEnvInlineCommentsPreserveQuotedHashes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	envPath := filepath.Join(dir, "env.production.sh")
	writeFile(t, envPath, `# leading comment
export RESTIC_PASSWORD="pw # not comment" # trailing comment
FUDGE_ALLOW_INSECURE_S3=1 # opt in
FUDGE_S3_WRITE_ACCESS_KEY_ID='key # keep' # trailing
`)
	if err := os.Chmod(envPath, 0o600); err != nil {
		t.Fatal(err)
	}
	secrets, err := config.ResolveEnvFile(envPath)
	if err != nil {
		t.Fatalf("ResolveEnvFile: %v", err)
	}
	if got, _ := secrets.Get("RESTIC_PASSWORD"); got != "pw # not comment" {
		t.Fatalf("quoted double hash mangled: %q", got)
	}
	if got, _ := secrets.Get("FUDGE_ALLOW_INSECURE_S3"); got != "1" {
		t.Fatalf("unquoted trailing comment not stripped: %q", got)
	}
	if got, _ := secrets.Get("FUDGE_S3_WRITE_ACCESS_KEY_ID"); got != "key # keep" {
		t.Fatalf("quoted single hash mangled: %q", got)
	}
	parsed, err := config.ParseEnvFile([]byte(`A="x # y" # c
B=plain # c
C='s # t'
D=hash#inside
`))
	if err != nil {
		t.Fatalf("ParseEnvFile: %v", err)
	}
	if parsed["A"] != "x # y" || parsed["B"] != "plain" || parsed["C"] != "s # t" || parsed["D"] != "hash#inside" {
		t.Fatalf("ParseEnvFile inline comments wrong: %v", parsed)
	}
}

func TestPeerS3CredentialsOptionalOverrideAndFallback(t *testing.T) {
	publicKey, privateKey, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Signing: config.SigningConfig{PublicKey: publicKey}}
	base := map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "write-key",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "write-secret",
		"RESTIC_PASSWORD":                  "repo-password",
		"RESTIC_PASSWORD_PEER":             "peer-repo-password",
		"FUDGE_SIGNING_PRIVATE_KEY":        privateKey,
	}
	assertKnownEnvKeys(t, "FUDGE_S3_PEER_ACCESS_KEY_ID", "FUDGE_S3_PEER_SECRET_ACCESS_KEY")
	withPeer := copyStringMap(base)
	withPeer["FUDGE_S3_PEER_ACCESS_KEY_ID"] = "peer-key"
	withPeer["FUDGE_S3_PEER_SECRET_ACCESS_KEY"] = "peer-secret-canary"
	secrets := &config.Secrets{Values: withPeer}

	parsedPeer := renderHostEnvParsed(t, config.RolePeer, cfg, secrets)
	if parsedPeer["AWS_ACCESS_KEY_ID"] != "peer-key" || parsedPeer["AWS_SECRET_ACCESS_KEY"] != "peer-secret-canary" {
		t.Fatalf("peer did not use peer credentials: %v", parsedPeer)
	}
	parsedCoordinator := renderHostEnvParsed(t, config.RoleCoordinator, cfg, secrets)
	if parsedCoordinator["AWS_ACCESS_KEY_ID"] != "write-key" || parsedCoordinator["AWS_SECRET_ACCESS_KEY"] != "write-secret" {
		t.Fatalf("coordinator credentials changed: %v", parsedCoordinator)
	}
	if _, err := config.RenderHostEnv(config.RolePeer, cfg, &config.Secrets{Values: base}); err == nil {
		t.Fatal("peer fallback accepted without explicit opt-in")
	}
	legacy := copyStringMap(base)
	legacy["FUDGE_ALLOW_SHARED_PEER_CREDENTIALS"] = "1"
	parsedFallback := renderHostEnvParsed(t, config.RolePeer, cfg, &config.Secrets{Values: legacy})
	if parsedFallback["AWS_ACCESS_KEY_ID"] != "write-key" || parsedFallback["AWS_SECRET_ACCESS_KEY"] != "write-secret" {
		t.Fatalf("peer legacy fallback credentials wrong: %v", parsedFallback)
	}
	assertPeerPartialCredentialsRejected(t, cfg, base)
	assertPeerRedaction(t, secrets)
}

func assertKnownEnvKeys(t *testing.T, keys ...string) {
	t.Helper()
	for _, key := range keys {
		found := false
		for _, known := range config.KnownEnvKeys {
			if known == key {
				found = true
			}
		}
		if !found {
			t.Fatalf("KnownEnvKeys missing %s", key)
		}
	}
}

func copyStringMap(source map[string]string) map[string]string {
	copied := make(map[string]string, len(source))
	for key, value := range source {
		copied[key] = value
	}
	return copied
}

func renderHostEnvParsed(t *testing.T, role config.Role, cfg *config.Config, secrets *config.Secrets) map[string]string {
	t.Helper()
	rendered, err := config.RenderHostEnv(role, cfg, secrets)
	if err != nil {
		t.Fatalf("RenderHostEnv %s: %v", role, err)
	}
	parsed, err := config.ParseEnvFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func assertPeerPartialCredentialsRejected(t *testing.T, cfg *config.Config, base map[string]string) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		key    string
		value  string
		absent string
	}{
		{name: "access only", key: "FUDGE_S3_PEER_ACCESS_KEY_ID", value: "peer-key", absent: "FUDGE_S3_PEER_SECRET_ACCESS_KEY"},
		{name: "secret only", key: "FUDGE_S3_PEER_SECRET_ACCESS_KEY", value: "peer-secret", absent: "FUDGE_S3_PEER_ACCESS_KEY_ID"},
	} {
		partial := copyStringMap(base)
		partial[tc.key] = tc.value
		_, err := config.RenderHostEnv(config.RolePeer, cfg, &config.Secrets{Values: partial})
		if err == nil || !strings.Contains(err.Error(), tc.absent) {
			t.Fatalf("%s partial peer credentials not rejected clearly: %v", tc.name, err)
		}
	}
}

func assertPeerRedaction(t *testing.T, secrets *config.Secrets) {
	t.Helper()
	redaction := secrets.RedactionValues()
	joined := strings.Join(redaction, "\n")
	if !strings.Contains(joined, "peer-secret-canary") {
		t.Fatalf("peer secret missing from redaction values: %v", redaction)
	}
	if strings.Contains(joined, "peer-key") {
		t.Fatalf("peer access key id should not be registered for redaction: %v", redaction)
	}
}

// Spec: CFG-005, CFG-024
func TestLiveTargetInheritedHostsAndDriversIncludeReplaceHints(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := minimalBaseConfig(publicKey, "https://s3.example.com") + `
[hosts.base]
ssh = "root@base"
[drivers.base]
type = "postgres"
host = "base"
service = "db"
database = "base"
`
	production := minimalProductionOverlay() + `
[hosts.b]
ssh = "root@b"
`
	writeEnvironmentConfig(t, dir, base, production)
	configPath := filepath.Join(dir, "fudge.toml")
	staging := `uncloud_context = "staging-ctx"
[project]
coordinator = "s"
[hosts.s]
ssh = "root@s"
[drill]
live_target = true
[drivers.db]
type = "postgres"
host = "s"
service = "db"
database = "live"
`
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), staging)
	if _, _, err := config.LoadEnvironment(configPath, "staging"); err == nil || !strings.Contains(err.Error(), "replace_hosts = true") {
		t.Fatalf("inherited hosts error missing replace_hosts hint: %v", err)
	}
	withHosts := strings.Replace(staging, "[project]\n", "replace_hosts = true\n[project]\n", 1)
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), withHosts)
	if _, _, err := config.LoadEnvironment(configPath, "staging"); err == nil || !strings.Contains(err.Error(), "replace_drivers = true") {
		t.Fatalf("inherited drivers error missing replace_drivers hint: %v", err)
	}
	withBoth := strings.Replace(withHosts, "replace_hosts = true\n", "replace_hosts = true\nreplace_drivers = true\n", 1)
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), withBoth)
	if _, _, err := config.LoadEnvironment(configPath, "staging"); err != nil {
		t.Fatalf("live-target overlay with replace flags rejected: %v", err)
	}
}

// Spec: CFG-005, CFG-014
func TestOverlayEmptyStringClearsInheritedScalars(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"),
		"[drill]\nlive_context = \"staging-ctx\"",
		"[drill]\nhost = \"root@drill\"\nlive_context = \"staging-ctx\"\noffline_every = \"off\"\nlive_every = \"90d\"", 1)
	production := strings.Replace(minimalProductionOverlay(), `[drill]
host = "root@drill"`, `[drill]
host = ""
live_context = ""
live_every = "off"`, 1)
	configPath := writeEnvironmentConfig(t, dir, base, production)
	cfg, canonical, err := config.LoadEnvironment(configPath, "production")
	if err != nil {
		t.Fatalf("overlay clearing inherited scalars rejected: %v", err)
	}
	if cfg.Drill.Host != "" || cfg.Drill.LiveContext != "" {
		t.Fatalf("cleared drill scalars retained: %+v", cfg.Drill)
	}
	if strings.Contains(canonical, `root@drill`) || strings.Contains(canonical, `staging-ctx`) {
		t.Fatalf("cleared scalar leaked into canonical config:\n%s", canonical)
	}
	baseEmpty := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"), "[drill]\n", "[drill]\nhost = \"\"\n", 1)
	emptyDir := t.TempDir()
	emptyPath := writeEnvironmentConfig(t, emptyDir, baseEmpty, minimalProductionOverlay())
	if _, _, err := config.LoadEnvironment(emptyPath, "production"); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("base empty scalar accepted: %v", err)
	}
}

// Spec: CFG-014
func TestLiveEveryOffSkipsLiveContextResolution(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"),
		"[drill]\nlive_context", "[drill]\nlive_every = \"off\"\nlive_context", 1)
	production := minimalProductionOverlay() + `
[hosts.b]
ssh = "root@b"
`
	configPath := writeEnvironmentConfig(t, dir, base, production)
	staging := `uncloud_context = "staging-ctx"
[project]
coordinator = "a"
[hosts.a]
ssh = "root@a"
[drill]
live_target = true
[drivers.db]
type = "postgres"
host = "a"
service = "db"
database = "live"
`
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), staging)
	cfg, _, err := config.LoadEnvironment(configPath, "production")
	if err != nil {
		t.Fatalf("load production with live_every off: %v", err)
	}
	if cfg.Drill.LiveTargetEnv != "" {
		t.Fatalf("live_every=off resolved live_target_env = %q", cfg.Drill.LiveTargetEnv)
	}
	if err := config.ValidateLiveTargetIsolation(configPath, cfg); err != nil {
		t.Fatalf("live_every=off resolved/validated live_context: %v", err)
	}
}

// Spec: CFG-008
func TestValidateDriversAccumulatesSortedErrors(t *testing.T) {
	t.Parallel()
	cfg := baseValidationConfig(t)
	cfg.Drivers = map[string]config.DriverConfig{
		"zeta":  {Type: "postgres", Host: "missing-zeta", Service: "z", Database: "z"},
		"alpha": {Type: "bogus", Host: "a", Service: "a"},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected accumulated driver errors")
	}
	message := err.Error()
	alphaIndex := strings.Index(message, "alpha")
	zetaIndex := strings.Index(message, "zeta")
	if alphaIndex < 0 || zetaIndex < 0 || alphaIndex > zetaIndex {
		t.Fatalf("driver errors not sorted/accumulated: %v", err)
	}
	if !strings.Contains(message, "unknown host") || !strings.Contains(message, "unsupported type") {
		t.Fatalf("driver errors missing expected fragments: %v", err)
	}
}
