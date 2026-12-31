package config_test

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Spec: CFG-001, CFG-004, CFG-005, CFG-016, CFG-017, CFG-021, TST-001
func TestLoadEnvironmentMergeAndValidation(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := `schema = 1
uncloud_context = "prod-ctx"

[project]
name = "nextcloud"
schedule = "daily 02:00"
compose = ["compose.yaml"]

[retention]
keep_last = 7
keep_failed_days = 7

[s3]
endpoint = "https://s3.example.com"
bucket = "bucket"

[signing]
public_key = "` + publicKey + `"

[drill]
live_context = "staging-ctx"
offline_every = "30d"
live_every = "90d"
grace = "24h"

[quiesce]
services = ["app"]
`
	overlay := `uncloud_context = "prod-ctx"

[project]
coordinator = "host-a"
compose = ["compose.yaml", "compose.prod.yaml"]

[hosts.host-a]
ssh = "root@10.0.0.10"

[hosts.host-b]
ssh = "root@10.0.0.11"

[drill]
host = "root@drill.example.com"

[drivers.db]
type = "postgres"
host = "host-a"
service = "db"
database = "nextcloud"
globals = "iac"
aliases = ["old_db"]

[drivers.data]
type = "volume"
host = "host-b"
service = "app"
volume = "app_data"
`
	writeFile(t, filepath.Join(dir, "fudge.toml"), base)
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), overlay)
	compose := `services:
  db:
    image: postgres:16
    volumes:
      - db_data:/var/lib/postgresql/data
  app:
    image: nextcloud:30-apache
    volumes:
      - app_data:/var/www/html/data
volumes:
  db_data:
  app_data:
`
	composeProd := `services:
  db:
    x-machines: host-a
  app:
    x-machines: host-b
`
	writeFile(t, filepath.Join(dir, "compose.yaml"), compose)
	writeFile(t, filepath.Join(dir, "compose.prod.yaml"), composeProd)

	cfg, canonical, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("LoadEnvironment: %v", err)
	}
	if cfg.Project.Coordinator != "host-a" || len(cfg.Hosts) != 2 || len(cfg.Drivers) != 2 {
		t.Fatalf("unexpected merged config: %+v", cfg)
	}
	if len(cfg.Project.Compose) != 2 {
		t.Fatalf("array replace failed: %v", cfg.Project.Compose)
	}
	if cfg.Drivers["db"].Globals != "iac" || cfg.Drivers["data"].Volume != "app_data" {
		t.Fatalf("drivers merge failed")
	}
	for _, want := range []string{
		"schema = 1\n",
		"[project]\n",
		`name = "nextcloud"`,
		`coordinator = "host-a"`,
		`compose = ["compose.yaml", "compose.prod.yaml"]`,
		"[drivers.db]\n",
		`type = "postgres"`,
		"[drivers.data]\n",
		`type = "volume"`,
	} {
		if !strings.Contains(string(canonical), want) {
			t.Fatalf("canonical config missing %q:\n%s", want, canonical)
		}
	}
	if err := config.ValidateCompose(cfg, dir); err != nil {
		t.Fatalf("ValidateCompose: %v", err)
	}
}

// Spec: CFG-003
func TestStrictUnknownKeysAndSchema(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "fudge.toml"), "schema = 1\nunknown = true\n")
	if _, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production"); err == nil {
		t.Fatal("expected unknown key rejection")
	}
	writeFile(t, filepath.Join(dir, "fudge.toml"), "schema = 2\n")
	if _, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production"); err == nil {
		t.Fatal("expected schema rejection")
	}
}

// Spec: CFG-015, CFG-019, CFG-020, CFG-022, PROV-017
func TestScheduleAndDuration(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"daily 02:30": "*-*-* 02:30:00",
		"daily 2:00":  "*-*-* 02:00:00",
		"hourly":      "*-*-* *:00:00",
		"every 1 h":   "*-*-* *:00:00",
		"every 6 h":   "*-*-* 00/6:00:00",
		"every 24 h":  "*-*-* 00:00:00",
		"every 1 d":   "*-*-* 00:00:00",
	}
	for expression, want := range cases {
		schedule, err := config.ParseSchedule(expression)
		if err != nil {
			t.Fatalf("ParseSchedule(%q): %v", expression, err)
		}
		if schedule.OnCalendar() != want {
			t.Errorf("OnCalendar(%q) = %q, want %q", expression, schedule.OnCalendar(), want)
		}
	}
	schedule, err := config.ParseSchedule("daily 2:00")
	if err != nil || schedule.Raw != "daily 02:00" {
		t.Fatalf("ParseSchedule daily 2:00 normalization = %+v, %v", schedule, err)
	}
	for _, expression := range []string{"weekly", "daily 2:0", "daily 24:00", "daily 02:60", "every 0 h", "every 5 h", "every 48 h", "every 3 d", "every 32 d"} {
		if _, err := config.ParseSchedule(expression); err == nil {
			t.Errorf("expected ParseSchedule(%q) rejection", expression)
		}
	}
	if duration, err := config.ParseDuration("30d"); err != nil || duration.Hours() != 720 {
		t.Fatalf("ParseDuration 30d = %v, %v", duration, err)
	}
	if _, enabled, err := config.ParseCadence("off"); err != nil || enabled {
		t.Fatalf("ParseCadence off failed")
	}
}

// Spec: CFG-006
func TestComposeValidationRejectsUndeclaredAndQuiesceCoverage(t *testing.T) {
	t.Parallel()
	publicKey, _, _ := sign.GenerateKeyPair()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "fudge.toml"), `schema = 1
uncloud_context = "ctx"
[project]
name = "p"
coordinator = "a"
schedule = "hourly"
compose = ["compose.yaml"]
[retention]
keep_last = 1
keep_failed_days = 1
[s3]
endpoint = "https://s3"
bucket = "bucket"
[signing]
public_key = "`+publicKey+`"
[drill]
host = "root@drill"
live_context = "other"
offline_every = "off"
live_every = "off"
grace = "24h"
[quiesce]
services = ["app"]
[hosts.a]
ssh = "root@a"
[drivers.data]
type = "volume"
host = "a"
service = "app"
volume = "data"
`)
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), `[project]
coordinator = "a"
`)
	writeFile(t, filepath.Join(dir, "compose.yaml"), `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - data:/data
      - /srv/extra:/extra
volumes:
  data:
`)
	cfg, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := config.ValidateCompose(cfg, dir); err == nil {
		t.Fatal("expected undeclared bind mount rejection")
	}
}

// Spec: STO-022
func TestEnvRenderingRoleScoping(t *testing.T) {
	t.Parallel()
	publicKey, privateKey, _ := sign.GenerateKeyPair()
	cfg := &config.Config{
		Signing: config.SigningConfig{PublicKey: publicKey},
	}
	secrets := &config.Secrets{Values: map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":        "write-key",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY":    "write-secret",
		"FUDGE_S3_PEER_ACCESS_KEY_ID":         "peer-key",
		"FUDGE_S3_PEER_SECRET_ACCESS_KEY":     "peer-secret",
		"FUDGE_S3_READONLY_ACCESS_KEY_ID":     "ro-key",
		"FUDGE_S3_READONLY_SECRET_ACCESS_KEY": "ro-secret",
		"FUDGE_S3_ACCESS_KEY_ID":              "scoped-key",
		"FUDGE_S3_SECRET_ACCESS_KEY":          "scoped-secret",
		"RESTIC_PASSWORD":                     "repo-password",
		"RESTIC_PASSWORD_PEER":                "peer-repo-password",
		"RESTIC_PASSWORD_DRILL":               "drill-repo-password",
		"RESTIC_PASSWORD_LIVE_TARGET":         "live-repo-password",
		"FUDGE_SIGNING_PRIVATE_KEY":           privateKey,
		"HEALTHCHECKS_API_KEY":                "hc-api",
		"HEALTHCHECKS_PING_KEY":               "hc-ping",
	}}
	coordinator, err := config.RenderHostEnv(config.RoleCoordinator, cfg, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(coordinator), "FUDGE_SIGNING_PRIVATE_KEY") || strings.Contains(string(coordinator), "HEALTHCHECKS_API_KEY") {
		t.Fatalf("coordinator env scoping wrong: %s", coordinator)
	}
	peer, err := config.RenderHostEnv(config.RolePeer, cfg, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(peer), "FUDGE_SIGNING_PRIVATE_KEY") || strings.Contains(string(peer), "HEALTHCHECKS_PING_KEY") || !strings.Contains(string(peer), "AWS_ACCESS_KEY_ID=\"peer-key\"") {
		t.Fatalf("peer env scoping wrong: %s", peer)
	}
	drill, err := config.RenderHostEnv(config.RoleDrill, cfg, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(drill), "AWS_ACCESS_KEY_ID=\"ro-key\"") || !strings.Contains(string(drill), "FUDGE_SIGNING_PUBLIC_KEY") || strings.Contains(string(drill), "FUDGE_SIGNING_PRIVATE_KEY") {
		t.Fatalf("drill env scoping wrong: %s", drill)
	}
	live, err := config.RenderHostEnv(config.RoleLiveTarget, cfg, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(live), "AWS_ACCESS_KEY_ID=\"scoped-key\"") || strings.Contains(string(live), "HEALTHCHECKS") {
		t.Fatalf("live target env scoping wrong: %s", live)
	}
	if _, err := config.RenderHostEnv(config.RoleDrill, cfg, &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "repo-password"}}); err == nil {
		t.Fatal("expected missing read-only credentials failure")
	}
}

func baseValidationConfig(t *testing.T) *config.Config {
	t.Helper()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return &config.Config{
		Schema:         1,
		UncloudContext: "ctx",
		Project: config.ProjectConfig{
			Name:        "p",
			Coordinator: "a",
			Schedule:    "hourly",
			Compose:     []string{"compose.yaml"},
		},
		Retention: config.RetentionConfig{KeepLast: 1, KeepFailedDays: 1},
		S3:        config.S3Config{Endpoint: "https://s3", Bucket: "bucket"},
		Signing:   config.SigningConfig{PublicKey: publicKey},
		Hosts:     map[string]config.HostConfig{"a": {SSH: "root@a"}},
		Drill:     config.DrillConfig{Host: "root@drill", LiveContext: "other", OfflineEvery: "off", LiveEvery: "off", Grace: "24h"},
		Drivers: map[string]config.DriverConfig{
			"db": {Type: "postgres", Host: "a", Service: "db", Database: "db"},
		},
	}
}

// Spec: CFG-014, CFG-023, CFG-024
func TestValidateDrillPersistsDefaultsAndRejectsMultiHostLiveTarget(t *testing.T) {
	t.Parallel()
	cfg := baseValidationConfig(t)
	cfg.Drill = config.DrillConfig{LiveTarget: true}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.Drill.OfflineEvery != "30d" || cfg.Drill.LiveEvery != "90d" || cfg.Drill.Grace != "24h" {
		t.Fatalf("drill defaults not persisted: %+v", cfg.Drill)
	}
	production := baseValidationConfig(t)
	production.Drill = config.DrillConfig{Host: "root@drill", LiveContext: "other"}
	if err := production.Validate(); err != nil {
		t.Fatalf("Validate production: %v", err)
	}
	if production.Drill.OfflineEvery != "30d" || production.Drill.LiveEvery != "90d" || production.Drill.Grace != "24h" {
		t.Fatalf("production drill defaults not persisted: %+v", production.Drill)
	}
	cfg.Hosts["b"] = config.HostConfig{SSH: "root@b"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "single host") {
		t.Fatalf("expected multi-host live_target rejection, got %v", err)
	}
}

// Spec: CFG-014
func TestValidateDrillHostSSHAndProductionOverlap(t *testing.T) {
	t.Parallel()
	cfg := baseValidationConfig(t)
	cfg.Drill.Host = "-oProxyCommand=evil@host"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "[drill].host") {
		t.Fatalf("expected invalid drill host rejection, got %v", err)
	}
	cfg = baseValidationConfig(t)
	cfg.Drill.Host = cfg.Hosts["a"].SSH
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "production host") {
		t.Fatalf("expected drill host overlap rejection, got %v", err)
	}
	cfg = baseValidationConfig(t)
	cfg.Drill.Host = "root@drill"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid drill host rejected: %v", err)
	}
}

// Spec: CFG-019
func TestParseDurationRejectsOverflow(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"99999999999999999999d",
		"106752d",
		"9223372037s",
		"6000000000s6000000000s",
	} {
		if _, err := config.ParseDuration(value); err == nil {
			t.Errorf("expected overflow rejection for %q", value)
		}
	}
	if duration, err := config.ParseDuration("1h30m"); err != nil || duration != 90*time.Minute {
		t.Fatalf("ParseDuration 1h30m = %v, %v", duration, err)
	}
}

// Spec: CFG-020
func TestValidateLeaseTTLBounds(t *testing.T) {
	t.Parallel()
	for _, ttl := range []string{"15m", "2m", "24h"} {
		cfg := baseValidationConfig(t)
		cfg.Lease.TTL = ttl
		if err := cfg.Validate(); err != nil {
			t.Errorf("ttl %q unexpected rejection: %v", ttl, err)
		}
	}
	for _, ttl := range []string{"1m", "59s", "25h"} {
		cfg := baseValidationConfig(t)
		cfg.Lease.TTL = ttl
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "[lease].ttl") {
			t.Errorf("ttl %q expected rejection, got %v", ttl, err)
		}
	}
}

// Spec: CFG-001
func TestRenderTOMLQuotesDottedKeys(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "fudge.toml"), `schema = 1
uncloud_context = "ctx"
[project]
name = "p"
coordinator = "host.a"
schedule = "hourly"
compose = ["compose.yaml"]
[retention]
keep_last = 1
keep_failed_days = 1
[s3]
endpoint = "https://s3"
bucket = "bucket"
[signing]
public_key = "`+publicKey+`"
[hosts."host.a"]
ssh = "root@10.0.0.10"
[drill]
host = "root@drill"
live_context = "other"
[quiesce]
services = ["app"]
[drivers."db.v1"]
type = "postgres"
host = "host.a"
service = "db"
database = "db"
`)
	_, canonical, err := config.LoadMergedFile(filepath.Join(dir, "fudge.toml"))
	if err != nil {
		t.Fatalf("LoadMergedFile: %v", err)
	}
	if !strings.Contains(string(canonical), `[hosts."host.a"]`) || !strings.Contains(string(canonical), `[drivers."db.v1"]`) {
		t.Fatalf("dotted keys not quoted:\n%s", canonical)
	}
}

func TestValidateComposeRejectsNullService(t *testing.T) {
	t.Parallel()
	cfg := baseValidationConfig(t)
	for _, compose := range []string{
		"services:\n  db:\n    image: postgres:16\n  broken:\n",
		"services:\n  broken: null\n",
	} {
		err := validateComposeFixture(t, cfg, compose)
		if err == nil || !strings.Contains(err.Error(), "null") {
			t.Fatalf("expected null service rejection for %q, got %v", compose, err)
		}
	}
}

func TestValidateComposeAnonymousDatastoreMountExemption(t *testing.T) {
	t.Parallel()
	postgresCompose := `services:
  db:
    image: postgres:16
    volumes:
      - /var/lib/postgresql/data
`
	cfg := baseValidationConfig(t)
	if err := validateComposeFixture(t, cfg, postgresCompose); err != nil {
		t.Fatalf("anonymous postgres data mount rejected: %v", err)
	}
	mysqlCompose := `services:
  db:
    image: mysql:8
    volumes:
      - /var/lib/mysql
`
	cfg = baseValidationConfig(t)
	cfg.Drivers = map[string]config.DriverConfig{
		"db": {Type: "mysql", Host: "a", Service: "db", Database: "db"},
	}
	if err := validateComposeFixture(t, cfg, mysqlCompose); err != nil {
		t.Fatalf("anonymous mysql data mount rejected: %v", err)
	}
	otherCompose := `services:
  db:
    image: postgres:16
    volumes:
      - /var/lib/postgresql/data
      - /tmp/other
`
	cfg = baseValidationConfig(t)
	if err := validateComposeFixture(t, cfg, otherCompose); err == nil || !strings.Contains(err.Error(), "undeclared anonymous volume") {
		t.Fatalf("expected undeclared anonymous mount rejection, got %v", err)
	}
}

// Spec: CFG-018
func TestValidateRejectsInvalidSigningPublicKey(t *testing.T) {
	t.Parallel()
	cfg := baseValidationConfig(t)
	cfg.Signing.PublicKey = "not-a-valid-key"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "[signing].public_key") {
		t.Fatalf("expected invalid signing public key rejection, got %v", err)
	}
}

// Spec: CFG-008, RST-006
func TestValidateAliasCollisionMessage(t *testing.T) {
	t.Parallel()
	cfg := baseValidationConfig(t)
	cfg.Drivers["db"] = config.DriverConfig{
		Type: "postgres", Host: "a", Service: "db", Database: "db", Aliases: []string{"app"},
	}
	cfg.Drivers["app"] = config.DriverConfig{
		Type: "postgres", Host: "a", Service: "app", Database: "app",
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected alias collision rejection")
	}
	for _, fragment := range []string{`alias "app"`, `component "db"`, `component name "app"`} {
		if !strings.Contains(err.Error(), fragment) {
			t.Errorf("alias collision error %q missing %q", err, fragment)
		}
	}
}

func validateComposeFixture(t *testing.T, cfg *config.Config, compose string) error {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"), compose)
	return config.ValidateCompose(cfg, dir)
}

// Spec: CFG-008
func TestValidateComposeRejectsDuplicateDriverTargets(t *testing.T) {
	t.Parallel()
	compose := `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - data:/data
      - /srv/data:/srv/data
volumes:
  data:
`
	cfg := baseValidationConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"vol_a":  {Type: "volume", Host: "a", Service: "app", Volume: "data"},
		"vol_b":  {Type: "volume", Host: "a", Service: "app", Volume: "data"},
		"path_a": {Type: "path", Host: "a", Service: "app", Path: "/srv/data"},
		"path_b": {Type: "path", Host: "a", Service: "app", Path: "/srv/data"},
	}
	err := validateComposeFixture(t, cfg, compose)
	if err == nil || !strings.Contains(err.Error(), "declared by both") {
		t.Fatalf("expected duplicate target rejection, got %v", err)
	}
	cfg.Drivers = map[string]config.DriverConfig{
		"path_a": {Type: "path", Host: "a", Service: "app", Path: "/srv/data"},
		"path_b": {Type: "path", Host: "a", Service: "app", Path: "/srv/data"},
	}
	err = validateComposeFixture(t, cfg, compose)
	if err == nil || !strings.Contains(err.Error(), "declared by both") {
		t.Fatalf("expected duplicate path rejection, got %v", err)
	}
}

func TestValidateComposeStorageCoverageDatastoreVolumes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		compose   string
		driver    config.DriverConfig
		wantError string
	}{
		{
			name: "postgres data dir exempt",
			compose: `services:
  db:
    image: postgres:16
    volumes:
      - db_data:/var/lib/postgresql/data
volumes:
  db_data:
`,
			driver: config.DriverConfig{Type: "postgres", Host: "a", Service: "db", Database: "db"},
		},
		{
			name: "mysql data dir exempt",
			compose: `services:
  db:
    image: mysql:8
    volumes:
      - db_data:/var/lib/mysql
volumes:
  db_data:
`,
			driver: config.DriverConfig{Type: "mysql", Host: "a", Service: "db", Database: "db"},
		},
		{
			name: "extra volume on database service rejected",
			compose: `services:
  db:
    image: postgres:16
    volumes:
      - db_data:/var/lib/postgresql/data
      - extra:/backup
volumes:
  db_data:
  extra:
`,
			driver:    config.DriverConfig{Type: "postgres", Host: "a", Service: "db", Database: "db"},
			wantError: "undeclared volume",
		},
		{
			name: "database volume outside data dir rejected",
			compose: `services:
  db:
    image: postgres:16
    volumes:
      - db_data:/data
volumes:
  db_data:
`,
			driver:    config.DriverConfig{Type: "postgres", Host: "a", Service: "db", Database: "db"},
			wantError: "undeclared volume",
		},
		{
			name: "postgres sibling volume under base dir rejected",
			compose: `services:
  db:
    image: postgres:16
    volumes:
      - db_data:/var/lib/postgresql/other
volumes:
  db_data:
`,
			driver:    config.DriverConfig{Type: "postgres", Host: "a", Service: "db", Database: "db"},
			wantError: "undeclared volume",
		},
		{
			name: "postgres subdirectory of data dir rejected",
			compose: `services:
  db:
    image: postgres:16
    volumes:
      - db_data:/var/lib/postgresql/data/sub
volumes:
  db_data:
`,
			driver:    config.DriverConfig{Type: "postgres", Host: "a", Service: "db", Database: "db"},
			wantError: "undeclared volume",
		},
		{
			name: "mysql subdirectory of data dir rejected",
			compose: `services:
  db:
    image: mysql:8
    volumes:
      - db_data:/var/lib/mysql/extra
volumes:
  db_data:
`,
			driver:    config.DriverConfig{Type: "mysql", Host: "a", Service: "db", Database: "db"},
			wantError: "undeclared volume",
		},
		{
			name: "non-database service undeclared volume rejected",
			compose: `services:
  db:
    image: postgres:16
  app:
    image: nextcloud:30-apache
    volumes:
      - shared:/data
volumes:
  shared:
`,
			driver:    config.DriverConfig{Type: "postgres", Host: "a", Service: "db", Database: "db"},
			wantError: "undeclared volume",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := baseValidationConfig(t)
			cfg.Drivers = map[string]config.DriverConfig{"db": testCase.driver}
			err := validateComposeFixture(t, cfg, testCase.compose)
			if testCase.wantError == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), testCase.wantError) {
				t.Fatalf("expected error containing %q, got %v", testCase.wantError, err)
			}
		})
	}
}

func TestValidateComposeInterpolationAndRelativeBinds(t *testing.T) {
	t.Setenv("FUDGE_TEST_IMAGE", "nextcloud:30-apache")
	t.Setenv("FUDGE_TEST_TAG", "30")
	t.Setenv("FUDGE_TEST_ABS", "/srv/abs")
	unsetName := "FUDGE_TEST_DEFINITELY_UNSET_VAR"
	original, hadOriginal := os.LookupEnv(unsetName)
	if err := os.Unsetenv(unsetName); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadOriginal {
			_ = os.Setenv(unsetName, original)
		} else {
			_ = os.Unsetenv(unsetName)
		}
	})
	dir := t.TempDir()
	compose := `services:
  app:
    image: ${FUDGE_TEST_IMAGE}
    volumes:
      - ${FUDGE_TEST_REL:-./data}:/data
      - ${FUDGE_TEST_ABS-./fallback}:/abs
      - ${` + unsetName + `-./other}:/other
  cache:
    image: nextcloud:${FUDGE_TEST_TAG:?tag required}
`
	writeFile(t, filepath.Join(dir, "compose.yaml"), compose)
	cfg := baseValidationConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"data":  {Type: "path", Host: "a", Service: "app", Path: filepath.Join(dir, "data")},
		"abs":   {Type: "path", Host: "a", Service: "app", Path: "/srv/abs"},
		"other": {Type: "path", Host: "a", Service: "app", Path: filepath.Join(dir, "other")},
	}
	if err := config.ValidateCompose(cfg, dir); err != nil {
		t.Fatalf("ValidateCompose interpolation: %v", err)
	}

	cfg.Drivers = map[string]config.DriverConfig{
		"data": {Type: "path", Host: "a", Service: "app", Path: filepath.Join(dir, "data")},
	}
	writeFile(t, filepath.Join(dir, "compose.yaml"), `services:
  app:
    image: ${`+unsetName+`}
`)
	err := config.ValidateCompose(cfg, dir)
	if err == nil || !strings.Contains(err.Error(), "unresolved compose variable") {
		t.Fatalf("expected unresolved variable error, got %v", err)
	}
	writeFile(t, filepath.Join(dir, "compose.yaml"), `services:
  app:
    image: ${`+unsetName+`:?missing image}
`)
	err = config.ValidateCompose(cfg, dir)
	if err == nil || !strings.Contains(err.Error(), "missing image") {
		t.Fatalf("expected required variable error, got %v", err)
	}
}

// Spec: CFG-012
func TestComposeRelativeBindResolvedAgainstComposeFileDir(t *testing.T) {
	t.Parallel()
	publicKey, _, _ := sign.GenerateKeyPair()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "compose"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "fudge.toml"), `schema = 1
uncloud_context = "ctx"
[project]
name = "p"
coordinator = "a"
schedule = "hourly"
compose = ["compose/app.yaml"]
[retention]
keep_last = 1
keep_failed_days = 1
[s3]
endpoint = "https://s3"
bucket = "bucket"
[signing]
public_key = "`+publicKey+`"
[drill]
host = "root@drill"
live_context = "other"
offline_every = "off"
live_every = "off"
grace = "24h"
[quiesce]
services = ["app"]
[hosts.a]
ssh = "root@a"
[drivers.cfg]
type = "path"
host = "a"
service = "app"
path = "`+filepath.Join(dir, "compose", "config")+`"
`)
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), `[project]
coordinator = "a"
`)
	writeFile(t, filepath.Join(dir, "compose", "app.yaml"), `services:
  app:
    image: busybox
    volumes:
      - ./config:/config
`)
	cfg, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := config.ValidateCompose(cfg, dir); err != nil {
		t.Fatalf("relative bind path not resolved against compose file dir: %v", err)
	}
}

func TestValidateNameAndConfigRejectsUnsafeNames(t *testing.T) {
	t.Parallel()
	valid := []string{"a", "nextcloud", "prod-1", "a-b-c", "abcdefghijklmnopqrstuvwxyz123456"}
	for _, name := range valid {
		if err := config.ValidateName(name); err != nil {
			t.Errorf("ValidateName(%q) unexpected error: %v", name, err)
		}
	}
	invalid := []string{
		"", "Prod", "-prod", "prod-", "a_b", "a.b", "a/b", "..", "a b",
		"a;b", "a'b", `a"b`, "a\nb", "a..b", strings.Repeat("a", 33),
	}
	for _, name := range invalid {
		if err := config.ValidateName(name); err == nil {
			t.Errorf("ValidateName(%q) expected error", name)
		}
	}
	cfg := baseValidationConfig(t)
	cfg.Project.Name = "bad/name"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "[project].name") {
		t.Fatalf("expected invalid project name rejection, got %v", err)
	}
	if _, _, err := config.LoadEnvironment(filepath.Join(t.TempDir(), "fudge.toml"), "../evil"); err == nil || !strings.Contains(err.Error(), "environment name") {
		t.Fatalf("expected invalid environment name rejection, got %v", err)
	}
}

// Spec: CFG-002
func TestBaseSchemaRequirementAndOverlayRejection(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		base    string
		overlay string
	}{
		{name: "base schema 2 overlay schema 1", base: "schema = 2\n", overlay: "schema = 1\n"},
		{name: "base omits schema", base: "uncloud_context = \"ctx\"\n", overlay: "schema = 1\n"},
		{name: "base schema wrong type", base: "schema = \"1\"\n", overlay: ""},
		{name: "overlay declares schema", base: "schema = 1\n", overlay: "schema = 1\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "fudge.toml"), tc.base)
			writeFile(t, filepath.Join(dir, "fudge.production.toml"), tc.overlay)
			if _, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production"); err == nil {
				t.Fatal("expected schema validation failure")
			}
		})
	}
}

// Spec: CFG-010
func TestValidateHostsSSHAndHostKey(t *testing.T) {
	t.Parallel()
	validSSH := []string{"root@10.0.0.10", "deploy@host-a", "root@drill.example.com", "user_1@10.210.5.1"}
	for _, ssh := range validSSH {
		cfg := baseValidationConfig(t)
		cfg.Hosts = map[string]config.HostConfig{"a": {SSH: ssh}}
		if err := cfg.Validate(); err != nil {
			t.Errorf("ssh %q unexpected error: %v", ssh, err)
		}
	}
	invalidSSH := []string{
		"", "-oProxyCommand=evil@host", "root@", "@host", "root@host name",
		"root@host;rm", "root@host'x", `root@host"x`, "root", "root@host\nx",
		"root@-host", "root@10.0.0.999", "root@010.0.0.1",
	}
	for _, ssh := range invalidSSH {
		cfg := baseValidationConfig(t)
		cfg.Hosts = map[string]config.HostConfig{"a": {SSH: ssh}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "[hosts.a].ssh") {
			t.Errorf("ssh %q expected rejection, got %v", ssh, err)
		}
	}
	keyData := base64.StdEncoding.EncodeToString([]byte("keydata"))
	validHostKeys := []string{
		"",
		"ssh-ed25519 " + keyData,
		"10.210.5.1 ssh-ed25519 " + keyData + " comment",
		"# comment\nssh-ed25519 " + keyData + "\necdsa-sha2-nistp256 " + keyData,
		"ssh-gateway.example.com ssh-ed25519 " + keyData + " comment",
		"[10.210.5.1]:2222 rsa-sha2-512 " + keyData,
		"fdcc::1 ssh-ed25519 " + keyData,
		"[fdcc::1]:2222 ecdsa-sha2-nistp256 " + keyData,
	}
	for _, hostKey := range validHostKeys {
		cfg := baseValidationConfig(t)
		cfg.Hosts = map[string]config.HostConfig{"a": {SSH: "root@a", HostKey: hostKey}}
		if err := cfg.Validate(); err != nil {
			t.Errorf("host_key %q unexpected error: %v", hostKey, err)
		}
	}
	invalidHostKeys := []string{
		"not-a-key",
		"ssh-ed25519 !!!",
		"rsa-sha2-256 " + keyData,
		"10.210.5.1 ssh-ed25519",
		"# only a comment",
		"ssh-ed25519 ====",
		"* ssh-ed25519 " + keyData,
		"!host.example ssh-ed25519 " + keyData,
		"@cert-authority ssh-ed25519 " + keyData,
		"host.example,other ssh-ed25519 " + keyData,
		"[10.210.5.1]:0 ssh-ed25519 " + keyData,
		"[10.210.5.1]:70000 ssh-ed25519 " + keyData,
		"[10.210.5.1]:bad ssh-ed25519 " + keyData,
		"[fdcc::1] ssh-ed25519 " + keyData,
		"host:2222 ssh-ed25519 " + keyData,
		"10.0.0.999 ssh-ed25519 " + keyData,
		"host.example ssh-ed25519 " + keyData + "\x01",
	}
	for _, hostKey := range invalidHostKeys {
		cfg := baseValidationConfig(t)
		cfg.Hosts = map[string]config.HostConfig{"a": {SSH: "root@a", HostKey: hostKey}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "[hosts.a].host_key") {
			t.Errorf("host_key %q expected rejection, got %v", hostKey, err)
		}
	}
}

// Spec: DRV-004
func TestPathDriverNormalizationAndDuplicateDetection(t *testing.T) {
	t.Parallel()
	compose := `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - /srv/./data/:/data
`
	cfg := baseValidationConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"path_a": {Type: "path", Host: "a", Service: "app", Path: "/srv/./data/"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Drivers["path_a"].Path != "/srv/data" {
		t.Fatalf("path not normalized: %q", cfg.Drivers["path_a"].Path)
	}
	if err := validateComposeFixture(t, cfg, compose); err != nil {
		t.Fatalf("normalized path should match bind mount: %v", err)
	}
	cfg.Drivers = map[string]config.DriverConfig{
		"path_a": {Type: "path", Host: "a", Service: "app", Path: "/srv/data/"},
		"path_b": {Type: "path", Host: "a", Service: "app", Path: "/srv/./data"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := validateComposeFixture(t, cfg, compose); err == nil || !strings.Contains(err.Error(), "declared by both") {
		t.Fatalf("expected duplicate normalized path rejection, got %v", err)
	}
	cfg.Drivers = map[string]config.DriverConfig{
		"root": {Type: "path", Host: "a", Service: "app", Path: "/"},
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("expected root path rejection, got %v", err)
	}
}

// Spec: STO-014
func TestResolveEnvFileParsesDeclarativeAndRejectsUnknown(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "env.production.sh")
	writeFile(t, path, `# operator secrets
export FUDGE_S3_WRITE_ACCESS_KEY_ID="access"
export FUDGE_S3_WRITE_SECRET_ACCESS_KEY="secret-canary"
RESTIC_PASSWORD="repo-password"
`)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	secrets, err := config.ResolveEnvFile(path)
	if err != nil {
		t.Fatalf("ResolveEnvFile: %v", err)
	}
	if secrets.Values["FUDGE_S3_WRITE_SECRET_ACCESS_KEY"] != "secret-canary" || secrets.Values["RESTIC_PASSWORD"] != "repo-password" {
		t.Fatalf("unexpected resolved secrets: %+v", secrets.Values)
	}
	badPath := filepath.Join(dir, "env.bad.sh")
	writeFile(t, badPath, "RESTIC_PASSWORD=stderr-secret-canary\nRESTIC_PASSWROD=typo\n")
	if err := os.Chmod(badPath, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = config.ResolveEnvFile(badPath)
	if err == nil {
		t.Fatal("expected env resolution error")
	}
	if !strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("error missing line/unknown-key context: %v", err)
	}
	if strings.Contains(err.Error(), "stderr-secret-canary") {
		t.Fatalf("error leaked secret value: %v", err)
	}
}

func TestResolveEnvFileRejectsGroupOrWorldReadable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0o640, 0o644, 0o604, 0o660, 0o600} {
		path := filepath.Join(dir, fmt.Sprintf("env.%04o.sh", mode))
		if err := os.WriteFile(path, []byte("export RESTIC_PASSWORD=repo-password\n"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		_, err := config.ResolveEnvFile(path)
		if mode == 0o600 {
			if err != nil {
				t.Fatalf("mode 0600 rejected: %v", err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "0600") {
			t.Fatalf("mode %04o accepted: %v", mode, err)
		}
	}
}

// Spec: CFG-017
func TestValidateEndpointURL(t *testing.T) {
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	makeConfig := func(endpoint string) *config.Config {
		cfg := baseValidationConfig(t)
		cfg.Signing.PublicKey = publicKey
		cfg.S3.Endpoint = endpoint
		return cfg
	}
	if err := makeConfig("https://s3.example.com").Validate(); err != nil {
		t.Fatalf("https endpoint rejected: %v", err)
	}
	if err := makeConfig("http://s3.example.com").Validate(); err == nil || !strings.Contains(err.Error(), "[s3].endpoint") {
		t.Fatalf("plain http endpoint accepted: %v", err)
	}
	if err := makeConfig("http://127.0.0.1:9000").Validate(); err != nil {
		t.Fatalf("loopback http endpoint rejected: %v", err)
	}
	t.Setenv("FUDGE_ALLOW_INSECURE_S3", "1")
	if err := makeConfig("http://s3.example.com").Validate(); err == nil {
		t.Fatal("insecure opt-in without test mode accepted")
	}
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	if testmode.Enabled() {
		if err := makeConfig("http://s3.example.com").Validate(); err != nil {
			t.Fatalf("explicit insecure test-mode opt-in rejected: %v", err)
		}
	} else if err := makeConfig("http://s3.example.com").Validate(); err == nil {
		t.Fatal("production build accepted FUDGE_E2E_TEST_MODE env opt-in")
	}
}

// Spec: CFG-014
func TestCanonicalConfigIncludesAppliedDefaults(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"), "services:\n  app:\n    image: nginx:latest\n")
	writeFile(t, filepath.Join(dir, "fudge.toml"), `schema = 1
uncloud_context = "ctx"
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
public_key = "`+publicKey+`"
[hosts.a]
ssh = "root@a"
[drill]
host = "root@drill"
live_context = "other"
[drivers.db]
type = "postgres"
host = "a"
service = "db"
database = "db"
`)
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), "[project]\ncoordinator = \"a\"\n")
	cfg, canonical, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("LoadEnvironment: %v", err)
	}
	for _, want := range []string{
		"[lease]\nttl = \"15m\"",
		"[deadlines]",
		"backup = \"30m\"",
		"prune = \"30m\"",
		"restore = \"45m\"",
		"offline_drill = \"30m\"",
		"live_drill = \"45m\"",
		"offline_every = \"30d\"",
		"live_every = \"90d\"",
		"grace = \"24h\"",
	} {
		if !strings.Contains(string(canonical), want) {
			t.Fatalf("canonical config missing default %q:\n%s", want, canonical)
		}
	}
	if cfg.Lease.TTL != "15m" || cfg.Drill.OfflineEvery != "30d" || cfg.Drill.LiveEvery != "90d" || cfg.Drill.Grace != "24h" {
		t.Fatalf("defaults not applied to config: %+v %+v", cfg.Lease, cfg.Drill)
	}
	merged, mergedCanonical, err := config.LoadMergedFile(filepath.Join(dir, "fudge.toml"))
	if err != nil {
		t.Fatalf("LoadMergedFile: %v", err)
	}
	if !strings.Contains(string(mergedCanonical), "ttl = \"15m\"") || merged.Lease.TTL != "15m" {
		t.Fatalf("merged config missing lease default: %+v\n%s", merged.Lease, mergedCanonical)
	}
}

func TestEnvKeyIsCollisionFreeAcrossSeparators(t *testing.T) {
	t.Parallel()
	if config.EnvKey("a-b", "c") == config.EnvKey("a", "b-c") {
		t.Fatal("project/env separator collision")
	}
	if config.EnvKey("nextcloud", "production") == config.EnvKey("nextcloud", "staging") {
		t.Fatal("distinct envs produced same key")
	}
	if err := config.ValidateEnvKeys("nextcloud", []string{"production", "staging"}); err != nil {
		t.Fatalf("distinct env keys rejected: %v", err)
	}
}

// Spec: CFG-014, CFG-024
func TestValidateLiveTargetRequiresSingleHostAndAllComponents(t *testing.T) {
	t.Parallel()
	cfg := baseValidationConfig(t)
	cfg.Drill = config.DrillConfig{LiveTarget: true}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid live target rejected: %v", err)
	}
	cfg.Drivers["db"] = config.DriverConfig{Type: "postgres", Host: "other", Service: "db", Database: "db"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "all components assigned") {
		t.Fatalf("live target component on other host accepted: %v", err)
	}
	cfg = baseValidationConfig(t)
	cfg.Drill = config.DrillConfig{LiveTarget: true}
	cfg.Hosts = map[string]config.HostConfig{}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "at least one") {
		t.Fatalf("live target without host accepted: %v", err)
	}
}

// Spec: CFG-014, CFG-024
func TestFindLiveTargetEnvMatchesContext(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := `schema = 1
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
public_key = "` + publicKey + `"
[drill]
live_context = "staging-ctx"
[drivers.db]
type = "postgres"
host = "a"
service = "db"
database = "db"
`
	writeFile(t, filepath.Join(dir, "fudge.toml"), base)
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), "[project]\ncoordinator = \"a\"\n[hosts.a]\nssh = \"root@a\"\n[drill]\nhost = \"root@drill\"\n")
	writeFile(t, filepath.Join(dir, "compose.yaml"), "services:\n  app:\n    image: nginx:latest\n")
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), `uncloud_context = "staging-ctx"
[project]
coordinator = "s"
compose = ["compose.yaml"]
[hosts.s]
ssh = "root@s"
[drill]
live_target = true
[drivers.db]
type = "postgres"
host = "s"
service = "db"
database = "db"
`)
	envName, cfg, err := config.FindLiveTargetEnv(filepath.Join(dir, "fudge.toml"), "staging-ctx")
	if err != nil || envName != "staging" || cfg.UncloudContext != "staging-ctx" {
		t.Fatalf("FindLiveTargetEnv = %q %+v %v", envName, cfg, err)
	}
	if _, _, err := config.FindLiveTargetEnv(filepath.Join(dir, "fudge.toml"), "missing-ctx"); err == nil {
		t.Fatal("unresolved live context accepted")
	}
}

func TestRenderHostEnvGatesInsecureTestFlags(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{}
	base := map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "id",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "secret",
		"FUDGE_S3_PEER_ACCESS_KEY_ID":      "peer-id",
		"FUDGE_S3_PEER_SECRET_ACCESS_KEY":  "peer-secret",
		"RESTIC_PASSWORD":                  "repo-password",
		"RESTIC_PASSWORD_PEER":             "peer-repo-password",
		"FUDGE_ALLOW_INSECURE_S3":          "1",
	}
	rendered, err := config.RenderHostEnv(config.RolePeer, cfg, &config.Secrets{Values: base})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := config.ParseEnvFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed["FUDGE_ALLOW_INSECURE_S3"]; ok {
		t.Fatalf("insecure flag rendered without test mode: %v", parsed)
	}
	if _, ok := parsed["FUDGE_E2E_TEST_MODE"]; ok {
		t.Fatalf("test mode flag rendered without insecure opt-in: %v", parsed)
	}
	base["FUDGE_E2E_TEST_MODE"] = "1"
	rendered, err = config.RenderHostEnv(config.RolePeer, cfg, &config.Secrets{Values: base})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = config.ParseEnvFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	if testmode.EnabledBySecret("1") {
		if parsed["FUDGE_ALLOW_INSECURE_S3"] != "1" || parsed["FUDGE_E2E_TEST_MODE"] != "1" {
			t.Fatalf("explicit test flags not rendered in e2e build: %v", parsed)
		}
	} else if _, ok := parsed["FUDGE_E2E_TEST_MODE"]; ok {
		t.Fatalf("production build rendered test flags: %v", parsed)
	}
}

func TestRedactionValuesIncludesDerivedSigningSeed(t *testing.T) {
	t.Parallel()
	_, privateSeed, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base64.StdEncoding.DecodeString(privateSeed)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	secrets := &config.Secrets{Values: map[string]string{"FUDGE_SIGNING_PRIVATE_KEY": pemKey}}
	values := strings.Join(secrets.RedactionValues(), "\n")
	if !strings.Contains(values, privateSeed) {
		t.Fatalf("derived signing seed missing from redaction values: %v", secrets.RedactionValues())
	}
}

func TestRenderHostEnvAcceptsPEMPrivateKey(t *testing.T) {
	t.Parallel()
	publicKey, privateSeed, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base64.StdEncoding.DecodeString(privateSeed)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	cfg := &config.Config{Signing: config.SigningConfig{PublicKey: publicKey}}
	values := map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "id",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "secret",
		"RESTIC_PASSWORD":                  "repo-password",
		"FUDGE_SIGNING_PRIVATE_KEY":        pemKey,
	}
	rendered, err := config.RenderHostEnv(config.RoleCoordinator, cfg, &config.Secrets{Values: values})
	if err != nil {
		t.Fatalf("RenderHostEnv PEM: %v", err)
	}
	if strings.Contains(string(rendered), "BEGIN") || strings.Count(strings.TrimSpace(string(rendered)), "\n") < 1 {
		t.Fatalf("PEM key was not rendered as single-line value:\n%s", rendered)
	}
	parsed, err := config.ParseEnvFile(rendered)
	if err != nil {
		t.Fatalf("ParseEnvFile: %v", err)
	}
	if parsed["FUDGE_SIGNING_PRIVATE_KEY"] != privateSeed {
		t.Fatalf("rendered key %q, want seed %q", parsed["FUDGE_SIGNING_PRIVATE_KEY"], privateSeed)
	}
	values["FUDGE_SIGNING_PRIVATE_KEY"] = "not-a-valid-key"
	if _, err := config.RenderHostEnv(config.RoleCoordinator, cfg, &config.Secrets{Values: values}); err == nil {
		t.Fatal("expected invalid private key rejection")
	}
}

// Spec: CFG-013
func TestComposeReadOnlyMountsAreNotQuiesceWriters(t *testing.T) {
	t.Parallel()
	compose := `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - data:/data
      - /srv/config:/config
  reader:
    image: busybox
    volumes:
      - data:/read:ro
      - type: volume
        source: data
        target: /read-long
        read_only: true
  path-reader:
    image: busybox
    volumes:
      - /srv/config:/readonly:ro
volumes:
  data:
`
	cfg := baseValidationConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"vol": {Type: "volume", Host: "a", Service: "app", Volume: "data"},
		"cfg": {Type: "path", Host: "a", Service: "app", Path: "/srv/config"},
	}
	if err := validateComposeFixture(t, cfg, compose); err != nil {
		t.Fatalf("read-only mounts rejected as writers: %v", err)
	}
	writable := strings.Replace(compose, "      - data:/read:ro\n", "      - data:/read\n", 1)
	if err := validateComposeFixture(t, cfg, writable); err == nil || !strings.Contains(err.Error(), "must be in [quiesce].services") {
		t.Fatalf("writable sidecar volume accepted: %v", err)
	}
	writableBind := strings.Replace(compose, "      - /srv/config:/readonly:ro\n", "      - /srv/config:/readonly\n", 1)
	if err := validateComposeFixture(t, cfg, writableBind); err == nil || !strings.Contains(err.Error(), "overlapping path") {
		t.Fatalf("writable sidecar bind accepted: %v", err)
	}
}

// Spec: CFG-013
func TestComposeCacheQueueImageGuidance(t *testing.T) {
	t.Parallel()
	for _, image := range []string{"redis:7", "valkey:8", "memcached:1.6", "rabbitmq:3"} {
		cfg := baseValidationConfig(t)
		cfg.Drivers = map[string]config.DriverConfig{}
		compose := fmt.Sprintf("services:\n  app:\n    image: nginx:latest\n  cache:\n    image: %s\n", image)
		err := validateComposeFixture(t, cfg, compose)
		if err == nil || !strings.Contains(err.Error(), "ephemeral_services") || !strings.Contains(err.Error(), "cache/queue") {
			t.Fatalf("image %s error = %v, want ephemeral_services guidance", image, err)
		}
	}
}

// Spec: CFG-013
func TestLoadEnvironmentSurfacesComposeYAMLErrors(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		compose    string
		wantSubstr string
	}{
		{name: "yaml syntax", compose: "services:\n  app: [unterminated\n", wantSubstr: "parse compose file"},
		{name: "interpolation", compose: "services:\n  app:\n    image: ${FUDGE_DEFINITELY_UNSET_COMPOSE_VAR}\n", wantSubstr: "unresolved compose variable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			configPath := writeEnvironmentConfig(t, dir, minimalBaseConfig(publicKey, "https://s3.example.com"), minimalProductionOverlay())
			writeFile(t, filepath.Join(dir, "compose.yaml"), tc.compose)
			_, _, err := config.LoadEnvironment(configPath, "production")
			if err == nil || !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("LoadEnvironment error = %v, want substring %q", err, tc.wantSubstr)
			}
		})
	}
}

// Spec: CFG-013
func TestFindLiveTargetEnvWithOptionsCarriesComposeVariables(t *testing.T) {
	oldPassword, hadPassword := os.LookupEnv("DB_PASSWORD")
	if err := os.Unsetenv("DB_PASSWORD"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadPassword {
			_ = os.Setenv("DB_PASSWORD", oldPassword)
		} else {
			_ = os.Unsetenv("DB_PASSWORD")
		}
	})
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeEnvironmentConfig(t, dir, minimalBaseConfig(publicKey, "https://s3.example.com"), minimalProductionOverlay())
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), `uncloud_context = "staging-ctx"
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
`)
	writeFile(t, filepath.Join(dir, "compose.yaml"), `services:
  app:
    image: nextcloud:30-apache
    environment:
      DB_PASSWORD: ${DB_PASSWORD}
      SIBLING_PING_KEY: ${HEALTHCHECKS_PING_KEY}
`)
	productionEnvPath := filepath.Join(dir, "env.production.sh")
	writeFile(t, productionEnvPath, "FUDGE_S3_WRITE_ACCESS_KEY_ID=\"production-key\"\n")
	if err := os.Chmod(productionEnvPath, 0o600); err != nil {
		t.Fatal(err)
	}
	productionSecrets, err := config.ResolveEnvFile(productionEnvPath)
	if err != nil {
		t.Fatal(err)
	}
	stagingEnvPath := filepath.Join(dir, "env.staging.sh")
	writeFile(t, stagingEnvPath, "HEALTHCHECKS_PING_KEY=\"staging-ping-key\"\n")
	if err := os.Chmod(stagingEnvPath, 0o600); err != nil {
		t.Fatal(err)
	}
	baseVariables := map[string]string{"DB_PASSWORD": "from-production-env"}
	for key, value := range productionSecrets.Values {
		baseVariables[key] = value
	}
	envName, cfg, err := config.FindLiveTargetEnvWithOptions(filepath.Join(dir, "fudge.toml"), "staging-ctx",
		config.LoadOptions{ComposeVariables: baseVariables})
	if err != nil || envName != "staging" || cfg.UncloudContext != "staging-ctx" {
		t.Fatalf("FindLiveTargetEnvWithOptions = %q %+v err=%v", envName, cfg, err)
	}
	if _, leaked := baseVariables["HEALTHCHECKS_PING_KEY"]; leaked {
		t.Fatalf("overlay discovery mutated base ComposeVariables: %v", baseVariables)
	}
}
