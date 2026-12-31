package config_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
)

func TestValidateComposeWithVariablesResolvesEnvFileValues(t *testing.T) {
	t.Parallel()
	cfg := baseValidationConfig(t)
	compose := `services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: ${DB_PASSWORD}
`
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"), compose)
	if err := config.ValidateComposeWithVariables(cfg, dir, map[string]string{"DB_PASSWORD": "from-env-file"}); err != nil {
		t.Fatalf("compose with env-file variable rejected: %v", err)
	}
	if err := config.ValidateComposeWithVariables(cfg, dir, nil); err == nil || !strings.Contains(err.Error(), "unresolved compose variable DB_PASSWORD") {
		t.Fatalf("missing compose variable error = %v", err)
	}
}

func TestValidateComposeShortMountSyntaxWithModes(t *testing.T) {
	t.Parallel()
	compose := `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - /srv/data:/data:ro
      - data:/more:rw
volumes:
  data:
`
	cfg := baseValidationConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"path": {Type: "path", Host: "a", Service: "app", Path: "/srv/data"},
		"vol":  {Type: "volume", Host: "a", Service: "app", Volume: "data"},
	}
	if err := validateComposeFixture(t, cfg, compose); err != nil {
		t.Fatalf("short mount syntax with modes rejected: %v", err)
	}
}

func TestValidateComposeRejectsUnsupportedMountTypes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		compose string
	}{
		{
			name: "long npipe",
			compose: `services:
  db:
    image: postgres:16
    volumes:
      - type: npipe
        target: /tmp
`,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := baseValidationConfig(t)
			err := validateComposeFixture(t, cfg, testCase.compose)
			if err == nil || !strings.Contains(err.Error(), "unsupported mount type") {
				t.Fatalf("expected unsupported mount type rejection, got %v", err)
			}
		})
	}
}

// Spec: CFG-013
func TestValidateComposeLoadsDotEnvAndBareAltInterpolation(t *testing.T) {
	for _, name := range []string{"FUDGE_DOTENV_TEST_IMAGE", "FUDGE_DOTENV_TEST_DIR"} {
		old, ok := os.LookupEnv(name)
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if ok {
				_ = os.Setenv(name, old)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".env"), `# compose dotenv
FUDGE_DOTENV_TEST_IMAGE="nextcloud:30-apache" # pinned
FUDGE_DOTENV_TEST_DIR="data" # bind source
`)
	compose := `services:
  app:
    image: $FUDGE_DOTENV_TEST_IMAGE
    volumes:
      - ./${FUDGE_DOTENV_TEST_DIR:+data}:/data
`
	writeFile(t, filepath.Join(dir, "compose.yaml"), compose)
	cfg := baseValidationConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"data": {Type: "path", Host: "a", Service: "app", Path: filepath.Join(dir, "data")},
	}
	if err := config.ValidateCompose(cfg, dir); err != nil {
		t.Fatalf("compose .env and interpolation rejected: %v", err)
	}
	t.Setenv("FUDGE_DOTENV_TEST_IMAGE", "redis:7")
	if err := config.ValidateCompose(cfg, dir); err == nil || !strings.Contains(err.Error(), "unsupported datastore image") {
		t.Fatalf("process env did not override .env: %v", err)
	}
}

// Spec: CFG-013
func TestValidateComposeExemptsTmpfsAndReadOnlyBindMounts(t *testing.T) {
	t.Parallel()
	compose := `services:
  db:
    image: postgres:16
    tmpfs:
      - /tmp
    volumes:
      - /etc/localtime:/etc/localtime:ro
      - /srv/readonly:/readonly:ro,z
      - type: tmpfs
        target: /run
      - type: bind
        source: /etc/hosts
        target: /hosts
        read_only: true
`
	if err := validateComposeFixture(t, baseValidationConfig(t), compose); err != nil {
		t.Fatalf("tmpfs/read-only bind mounts rejected: %v", err)
	}
	writable := `services:
  db:
    image: postgres:16
    volumes:
      - /srv/readwrite:/data:rw
`
	if err := validateComposeFixture(t, baseValidationConfig(t), writable); err == nil || !strings.Contains(err.Error(), "undeclared bind mount") {
		t.Fatalf("writable undeclared bind mount accepted: %v", err)
	}
}

func TestValidateComposeRejectsDuplicateResolvedVolumes(t *testing.T) {
	t.Parallel()
	compose := `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - primary:/one
      - alias:/two
volumes:
  primary:
    name: shared-volume
  alias:
    external: true
    name: shared-volume
`
	cfg := baseValidationConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"vol_a": {Type: "volume", Host: "a", Service: "app", Volume: "primary"},
		"vol_b": {Type: "volume", Host: "a", Service: "app", Volume: "alias"},
	}
	err := validateComposeFixture(t, cfg, compose)
	if err == nil || !strings.Contains(err.Error(), "declared by both") {
		t.Fatalf("expected duplicate resolved volume rejection, got %v", err)
	}
	cfg.Drivers = map[string]config.DriverConfig{
		"vol_a": {Type: "volume", Host: "a", Service: "app", Volume: "primary"},
	}
	if err := validateComposeFixture(t, cfg, compose); err != nil {
		t.Fatalf("service mounting resolved alias rejected: %v", err)
	}
}

func TestValidateComposeRejectsDuplicateExternalVolumeAliases(t *testing.T) {
	t.Parallel()
	compose := `services:
  app:
    image: nextcloud:30-apache
    volumes:
      - data:/one
      - mirror:/two
volumes:
  data:
  mirror:
    external: true
    name: data
`
	cfg := baseValidationConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"vol_a": {Type: "volume", Host: "a", Service: "app", Volume: "data"},
		"vol_b": {Type: "volume", Host: "a", Service: "app", Volume: "mirror"},
	}
	err := validateComposeFixture(t, cfg, compose)
	if err == nil || !strings.Contains(err.Error(), "declared by both") {
		t.Fatalf("expected external alias duplicate rejection, got %v", err)
	}
}

func TestValidateComposePreservesFinalSymlinkAndCanonicalizesAncestors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	realDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link")
	if err := os.Symlink(realDir, linkPath); err != nil {
		t.Fatal(err)
	}
	compose := fmt.Sprintf(`services:
  app:
    image: nextcloud:30-apache
    volumes:
      - %s:/data
`, linkPath)
	writeFile(t, filepath.Join(dir, "compose.yaml"), compose)
	cfg := baseValidationConfig(t)
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"app"}}
	cfg.Drivers = map[string]config.DriverConfig{
		"path": {Type: "path", Host: "a", Service: "app", Path: realDir},
	}
	if err := config.ValidateCompose(cfg, dir); err == nil || !strings.Contains(err.Error(), "does not bind mount") {
		t.Fatalf("final symlink alias accepted for real path, got %v", err)
	}
	cfg.Drivers = map[string]config.DriverConfig{
		"path": {Type: "path", Host: "a", Service: "app", Path: linkPath},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.Drivers["path"].Path != linkPath {
		t.Fatalf("configured final symlink was resolved: %q, want %q", cfg.Drivers["path"].Path, linkPath)
	}
	if err := config.ValidateCompose(cfg, dir); err != nil {
		t.Fatalf("configured symlink path rejected: %v", err)
	}
	ancestorReal := filepath.Join(dir, "parent", "sub")
	if err := os.MkdirAll(ancestorReal, 0o755); err != nil {
		t.Fatal(err)
	}
	ancestorLink := filepath.Join(dir, "parent-link")
	if err := os.Symlink(filepath.Join(dir, "parent"), ancestorLink); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "compose.yaml"), fmt.Sprintf(`services:
  app:
    image: nextcloud:30-apache
    volumes:
      - %s:/data
`, filepath.Join(ancestorLink, "sub")))
	cfg.Drivers = map[string]config.DriverConfig{
		"path_a": {Type: "path", Host: "a", Service: "app", Path: ancestorReal},
		"path_b": {Type: "path", Host: "a", Service: "app", Path: filepath.Join(ancestorLink, "sub")},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate ancestor alias: %v", err)
	}
	err := config.ValidateCompose(cfg, dir)
	if err == nil || !strings.Contains(err.Error(), "declared by both") {
		t.Fatalf("expected ancestor symlink duplicate path rejection, got %v", err)
	}
}

func TestValidateComposeDatastorePolicy(t *testing.T) {
	t.Parallel()
	postgresDriver := map[string]config.DriverConfig{
		"db": {Type: "postgres", Host: "a", Service: "db", Database: "db"},
	}
	mysqlDriver := map[string]config.DriverConfig{
		"db": {Type: "mysql", Host: "a", Service: "db", Database: "db"},
	}
	cases := []struct {
		name      string
		image     string
		drivers   map[string]config.DriverConfig
		wantError string
	}{
		{name: "redis rejected", image: "redis:7", wantError: "unsupported datastore"},
		{name: "namespaced redis rejected", image: "bitnami/redis:7", wantError: "unsupported datastore"},
		{name: "mongo rejected", image: "mongo:6", wantError: "unsupported datastore"},
		{name: "official postgres with driver", image: "docker.io/library/postgres:16", drivers: postgresDriver},
		{name: "official postgres without driver", image: "docker.io/library/postgres:16", wantError: "has no postgres driver"},
		{name: "mariadb with mysql driver", image: "mariadb:11", drivers: mysqlDriver},
		{name: "mysql with postgres driver", image: "mysql:8", drivers: postgresDriver, wantError: "has no mysql driver"},
		{name: "redis exporter app image", image: "ghcr.io/example/redis-exporter:1"},
		{name: "plain app image", image: "nextcloud:30-apache"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			compose := fmt.Sprintf("services:\n  db:\n    image: %s\n", testCase.image)
			cfg := baseValidationConfig(t)
			if testCase.drivers == nil {
				cfg.Drivers = map[string]config.DriverConfig{}
			} else {
				cfg.Drivers = testCase.drivers
			}
			err := validateComposeFixture(t, cfg, compose)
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

func TestValidateComposeRequiresQuiesceForOverlappingBindMounts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		workerPath string
		quiesce    []string
		wantError  bool
	}{
		{name: "same path not quiesced", workerPath: "/srv/data", quiesce: []string{"app"}, wantError: true},
		{name: "same path both quiesced", workerPath: "/srv/data", quiesce: []string{"app", "worker"}, wantError: false},
		{name: "subpath not quiesced", workerPath: "/srv/data/sub", quiesce: []string{"app"}, wantError: true},
		{name: "parent path not quiesced", workerPath: "/srv", quiesce: []string{"app"}, wantError: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			compose := fmt.Sprintf(`services:
  app:
    image: nextcloud:30-apache
    volumes:
      - /srv/data:/data
  worker:
    image: busybox
    volumes:
      - %s:/worker
`, testCase.workerPath)
			cfg := baseValidationConfig(t)
			cfg.Quiesce = config.QuiesceConfig{Services: testCase.quiesce}
			cfg.Drivers = map[string]config.DriverConfig{
				"data": {Type: "path", Host: "a", Service: "app", Path: "/srv/data"},
			}
			err := validateComposeFixture(t, cfg, compose)
			if testCase.wantError {
				if err == nil || !strings.Contains(err.Error(), "overlapping path") {
					t.Fatalf("expected overlapping bind quiesce rejection, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
