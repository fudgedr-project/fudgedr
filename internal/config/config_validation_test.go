package config_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func minimalBaseConfig(publicKey, endpoint string) string {
	return fmt.Sprintf(`schema = 1
uncloud_context = "prod-ctx"
[project]
name = "p"
schedule = "hourly"
compose = ["compose.yaml"]
[retention]
keep_last = 1
keep_failed_days = 1
[s3]
endpoint = %q
bucket = "bucket"
[signing]
public_key = %q
[drill]
live_context = "staging-ctx"
[quiesce]
services = ["app"]
`, endpoint, publicKey)
}

func minimalProductionOverlay() string {
	return `uncloud_context = "prod-ctx"
[project]
coordinator = "a"
[hosts.a]
ssh = "root@a"
[drill]
host = "root@drill"
[drivers.db]
type = "postgres"
host = "a"
service = "db"
database = "db"
`
}

func writeEnvironmentConfig(t *testing.T, dir, base, overlay string) string {
	t.Helper()
	writeFile(t, filepath.Join(dir, "fudge.toml"), base)
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), overlay)
	composePath := filepath.Join(dir, "compose.yaml")
	if _, err := os.Stat(composePath); errors.Is(err, os.ErrNotExist) {
		writeFile(t, composePath, "services:\n  app:\n    image: nginx:latest\n")
	}
	return filepath.Join(dir, "fudge.toml")
}

// Spec: CFG-006, CFG-007
func TestQuiesceRejectsCustomScriptsAndRequiresServiceArray(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		base string
	}{
		{
			name: "custom scripts",
			base: strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"), "[quiesce]\nservices = [\"app\"]", "[quiesce]\nservices = [\"app\"]\nscripts = [\"echo\"]", 1),
		},
		{
			name: "non-array services",
			base: strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"), "services = [\"app\"]", "services = \"app\"", 1),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := writeEnvironmentConfig(t, dir, tc.base, minimalProductionOverlay())
			if _, _, err := config.LoadEnvironment(path, "production"); err == nil {
				t.Fatalf("invalid quiesce configuration accepted: %s", tc.name)
			}
		})
	}
}

func TestLoadEnvironmentRejectsMalformedRawTypesAndEmpties(t *testing.T) {
	t.Parallel()
	baseCases := []string{
		"lease = \"bad\"\n",
		"[lease]\nttl = 5\n",
		"[lease]\nttl = \"\"\n",
		"drill = \"bad\"\n",
		"[drill]\noffline_every = \"\"\n",
		"[drill]\nlive_every = 5\n",
		"[drill]\ngrace = \"\"\n",
		"[drill]\ninstall_docker = \"yes\"\n",
		"project = \"bad\"\n",
		"[project]\ncompose = \"compose.yaml\"\n",
		"[project]\ncompose = [\"compose.yaml\", \"\"]\n",
		"[retention]\nkeep_last = \"7\"\n",
		"[quiesce]\nservices = \"app\"\n",
		"[signing]\ntrusted_public_keys = \"key\"\n",
		"[signing]\ntrusted_public_keys = [\"\"]\n",
		"[hosts.a]\nssh = 5\n",
		"[drivers.db]\naliases = [\"a\", 2]\n",
		"schema = \"1\"\n",
		"[s3]\nendpoint = \"\"\n",
	}
	for _, snippet := range baseCases {
		t.Run("base "+snippet, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := writeEnvironmentConfig(t, dir, "schema = 1\n"+snippet, "")
			if _, _, err := config.LoadEnvironment(path, "production"); err == nil {
				t.Fatalf("expected malformed base rejection for %q", snippet)
			}
		})
	}
	overlayCases := []string{
		"lease = \"bad\"\n",
		"[lease]\nttl = 5\n",
		"[project]\ncompose = [\"\"]\n",
	}
	for _, snippet := range overlayCases {
		t.Run("overlay "+snippet, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := writeEnvironmentConfig(t, dir, "schema = 1\n", snippet)
			if _, _, err := config.LoadEnvironment(path, "production"); err == nil {
				t.Fatalf("expected malformed overlay rejection for %q", snippet)
			}
		})
	}
}

func TestLoadEnvironmentKeepsExplicitValuesAndOmittedDefaults(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"),
		"[drill]\nlive_context", "[lease]\nttl = \"30m\"\n[drill]\noffline_every = \"12h\"\nlive_context", 1)
	path := writeEnvironmentConfig(t, dir, base, minimalProductionOverlay())
	cfg, canonical, err := config.LoadEnvironment(path, "production")
	if err != nil {
		t.Fatalf("LoadEnvironment: %v", err)
	}
	if cfg.Lease.TTL != "30m" || cfg.Drill.OfflineEvery != "12h" {
		t.Fatalf("explicit values overwritten: %+v %+v", cfg.Lease, cfg.Drill)
	}
	if cfg.Drill.LiveEvery != "90d" || cfg.Drill.Grace != "24h" {
		t.Fatalf("omitted defaults not applied: %+v", cfg.Drill)
	}
	if !strings.Contains(string(canonical), "ttl = \"30m\"") {
		t.Fatalf("canonical config lost explicit ttl:\n%s", canonical)
	}
}

func TestRenderTOMLStringEscapingRoundTrip(t *testing.T) {
	t.Parallel()
	controlValue := "nul\x00 bell\a esc\x1b del\x7f tab\t newline\n cr\r quote\" slash\\ unicode é😀 \u0085"
	raw := map[string]any{
		"control": controlValue,
		"keys": map[string]any{
			"line\nbreak": "value1",
			"quote\"key":  "value2",
			"unicode-é":   "value3",
		},
	}
	rendered, err := config.RenderTOML(raw)
	if err != nil {
		t.Fatalf("RenderTOML: %v", err)
	}
	if strings.Contains(string(rendered), `\x`) {
		t.Fatalf("rendered TOML uses non-TOML hex escape:\n%s", rendered)
	}
	var decoded map[string]any
	if _, err := toml.Decode(string(rendered), &decoded); err != nil {
		t.Fatalf("decode rendered TOML: %v\n%s", err, rendered)
	}
	if decoded["control"] != controlValue {
		t.Fatalf("control string round-trip mismatch: %q", decoded["control"])
	}
	keys := decoded["keys"].(map[string]any)
	if keys["line\nbreak"] != "value1" || keys["quote\"key"] != "value2" || keys["unicode-é"] != "value3" {
		t.Fatalf("key escaping round-trip mismatch: %v", keys)
	}
}

func TestRenderTOMLRejectsInvalidUTF8(t *testing.T) {
	t.Parallel()
	cases := []map[string]any{
		{"bad": string([]byte{0xff, 0xfe})},
		{"bad\xff": "ok"},
		{"list": []string{"ok", string([]byte{0xc3})}},
	}
	for _, raw := range cases {
		if _, err := config.RenderTOML(raw); err == nil || !strings.Contains(err.Error(), "UTF-8") {
			t.Fatalf("expected invalid UTF-8 rejection, got %v", err)
		}
	}
}

func TestValidateSigningTrustedPublicKeys(t *testing.T) {
	t.Parallel()
	primary, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	third, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := baseValidationConfig(t)
	cfg.Signing = config.SigningConfig{PublicKey: primary, TrustedPublicKeys: []string{second, third}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid trusted keys rejected: %v", err)
	}
	cases := []struct {
		name  string
		keys  []string
		field string
	}{
		{"duplicate primary", []string{primary}, "trusted_public_keys"},
		{"duplicate trusted", []string{second, second}, "trusted_public_keys"},
		{"invalid key", []string{"not-a-key"}, "trusted_public_keys"},
		{"empty entry", []string{second, ""}, "trusted_public_keys"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := baseValidationConfig(t)
			cfg.Signing = config.SigningConfig{PublicKey: primary, TrustedPublicKeys: testCase.keys}
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), testCase.field) {
				t.Fatalf("expected trusted key rejection, got %v", err)
			}
		})
	}
}

func TestValidateSigningHistoricalPublicKeys(t *testing.T) {
	t.Parallel()
	primary, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	oldKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	valid := oldKey + "@2026-02-01T00:00:00Z"
	cfg := baseValidationConfig(t)
	cfg.Signing = config.SigningConfig{PublicKey: primary, HistoricalPublicKeys: []string{valid}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid historical key rejected: %v", err)
	}
	for _, entry := range []string{
		oldKey,
		oldKey + "@not-a-time",
		primary + "@2026-02-01T00:00:00Z",
		oldKey + "@2026-02-01T00:00:00Z@" + valid,
	} {
		cfg := baseValidationConfig(t)
		cfg.Signing = config.SigningConfig{PublicKey: primary, HistoricalPublicKeys: []string{entry}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "historical_public_keys") {
			t.Fatalf("invalid historical key %q accepted: %v", entry, err)
		}
	}
}

func TestLoadEnvironmentTrustedPublicKeysRawSchemaAndValidation(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, snippet := range []string{
		"trusted_public_keys = \"key\"\n",
		"trusted_public_keys = [\"\"]\n",
		"trusted_public_keys = [\"" + publicKey + "\"]\n",
	} {
		dir := t.TempDir()
		base := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"),
			"public_key = \""+publicKey+"\"\n", "public_key = \""+publicKey+"\"\n"+snippet, 1)
		path := writeEnvironmentConfig(t, dir, base, minimalProductionOverlay())
		if _, _, err := config.LoadEnvironment(path, "production"); err == nil {
			t.Fatalf("expected trusted_public_keys rejection for %q", snippet)
		}
	}
	dir := t.TempDir()
	base := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"),
		"public_key = \""+publicKey+"\"\n", "public_key = \""+publicKey+"\"\ntrusted_public_keys = [\""+second+"\"]\n", 1)
	path := writeEnvironmentConfig(t, dir, base, minimalProductionOverlay())
	cfg, _, err := config.LoadEnvironment(path, "production")
	if err != nil {
		t.Fatalf("valid trusted_public_keys rejected: %v", err)
	}
	if len(cfg.Signing.TrustedPublicKeys) != 1 || cfg.Signing.TrustedPublicKeys[0] != second {
		t.Fatalf("trusted keys not decoded: %+v", cfg.Signing)
	}
}

func TestValidateDriversRejectsSanitizedIdentifierCollisions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		drivers map[string]config.DriverConfig
	}{
		{
			name: "separator collision",
			drivers: map[string]config.DriverConfig{
				"a-b": {Type: "postgres", Host: "a", Service: "db", Database: "one"},
				"a_b": {Type: "postgres", Host: "a", Service: "db", Database: "two"},
			},
		},
		{
			name: "truncation collision",
			drivers: map[string]config.DriverConfig{
				strings.Repeat("a", 48) + "-one": {Type: "postgres", Host: "a", Service: "db", Database: "one"},
				strings.Repeat("a", 48) + "_two": {Type: "postgres", Host: "a", Service: "db", Database: "two"},
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := baseValidationConfig(t)
			cfg.Drivers = testCase.drivers
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "collide on sanitized identifier") {
				t.Fatalf("expected sanitized identifier collision, got %v", err)
			}
		})
	}
}

func TestResolveEnvFileDoesNotCaptureAmbientSecrets(t *testing.T) {
	t.Setenv("FUDGE_S3_WRITE_SECRET_ACCESS_KEY", "ambient-secret")
	t.Setenv("RESTIC_PASSWORD", "ambient-restic")
	t.Setenv("FUDGE_S3_WRITE_ACCESS_KEY_ID", "ambient-access")
	t.Setenv("BASH_FUNC_leak%%", "() { export FUDGE_S3_READONLY_ACCESS_KEY_ID=leaked; }")
	bashEnvPath := filepath.Join(t.TempDir(), "bash_env.sh")
	writeFile(t, bashEnvPath, "export FUDGE_SIGNING_PRIVATE_KEY=from-bash-env\n")
	t.Setenv("BASH_ENV", bashEnvPath)
	dir := t.TempDir()
	path := filepath.Join(dir, "env.production.sh")
	writeFile(t, path, "export RESTIC_PASSWORD=\"file-restic\"\nexport FUDGE_ALLOW_INSECURE_S3=\"1\"\n")
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	secrets, err := config.ResolveEnvFile(path)
	if err != nil {
		t.Fatalf("ResolveEnvFile: %v", err)
	}
	for _, key := range []string{"FUDGE_S3_WRITE_SECRET_ACCESS_KEY", "FUDGE_S3_WRITE_ACCESS_KEY_ID", "FUDGE_S3_READONLY_ACCESS_KEY_ID", "FUDGE_SIGNING_PRIVATE_KEY"} {
		if _, ok := secrets.Get(key); ok {
			t.Fatalf("ambient value captured for %s: %+v", key, secrets.Values)
		}
	}
	if value, _ := secrets.Get("RESTIC_PASSWORD"); value != "file-restic" {
		t.Fatalf("env file value not captured: %+v", secrets.Values)
	}
	if value, _ := secrets.Get("FUDGE_ALLOW_INSECURE_S3"); value != "1" {
		t.Fatalf("env file opt-in not captured: %+v", secrets.Values)
	}
}

func TestResolveEnvFileContextTimeoutAndCancellation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	slowPath := filepath.Join(dir, "env.slow.sh")
	writeFile(t, slowPath, "RESTIC_PASSWORD=repo-password\n")
	if err := os.Chmod(slowPath, 0o600); err != nil {
		t.Fatal(err)
	}
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := config.ResolveEnvFileContext(expired, slowPath); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
	canceled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := config.ResolveEnvFileContext(canceled, slowPath); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context canceled, got %v", err)
	}
	okPath := filepath.Join(dir, "env.ok.sh")
	writeFile(t, okPath, "export RESTIC_PASSWORD=repo-password\n")
	if err := os.Chmod(okPath, 0o600); err != nil {
		t.Fatal(err)
	}
	secrets, err := config.ResolveEnvFileContext(context.Background(), okPath)
	if err != nil {
		t.Fatalf("ResolveEnvFileContext success: %v", err)
	}
	if value, _ := secrets.Get("RESTIC_PASSWORD"); value != "repo-password" {
		t.Fatalf("unexpected resolved secrets: %+v", secrets.Values)
	}
}

func TestLoadEnvironmentWithOptionsAllowInsecureS3(t *testing.T) {
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := minimalBaseConfig(publicKey, "http://s3.example.com")
	path := writeEnvironmentConfig(t, dir, base, minimalProductionOverlay())
	if _, _, err := config.LoadEnvironment(path, "production"); err == nil {
		t.Fatal("plain http endpoint accepted without opt-in")
	}
	allow := true
	if _, _, err := config.LoadEnvironmentWithOptions(path, "production", config.LoadOptions{AllowInsecureS3: &allow}); err != nil {
		t.Fatalf("explicit opt-in rejected: %v", err)
	}
	t.Setenv("FUDGE_ALLOW_INSECURE_S3", "1")
	t.Setenv("FUDGE_E2E_TEST_MODE", "0")
	deny := false
	if _, _, err := config.LoadEnvironmentWithOptions(path, "production", config.LoadOptions{AllowInsecureS3: &deny}); err == nil {
		t.Fatal("explicit opt-out did not override process environment")
	}
	if _, _, err := config.LoadEnvironment(path, "production"); err == nil {
		t.Fatal("process opt-in without test mode accepted non-loopback HTTP")
	}
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	if testmode.Enabled() {
		if _, _, err := config.LoadEnvironment(path, "production"); err != nil {
			t.Fatalf("wrapper did not allow process opt-in in test mode: %v", err)
		}
	} else if _, _, err := config.LoadEnvironment(path, "production"); err == nil {
		t.Fatal("production build accepted process opt-in via FUDGE_E2E_TEST_MODE")
	}
}

func TestValidateWithOptionsAllowInsecureS3(t *testing.T) {
	t.Setenv("FUDGE_ALLOW_INSECURE_S3", "1")
	t.Setenv("FUDGE_E2E_TEST_MODE", "0")
	cfg := baseValidationConfig(t)
	cfg.S3.Endpoint = "http://s3.example.com"
	deny := false
	if err := cfg.ValidateWithOptions(config.ValidateOptions{AllowInsecureS3: &deny}); err == nil || !strings.Contains(err.Error(), "[s3].endpoint") {
		t.Fatalf("explicit opt-out not enforced, got %v", err)
	}
	allow := true
	if err := cfg.ValidateWithOptions(config.ValidateOptions{AllowInsecureS3: &allow}); err != nil {
		t.Fatalf("explicit opt-in rejected: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate wrapper accepted process opt-in without test mode")
	}
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	if testmode.Enabled() {
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate wrapper rejected process opt-in in test mode: %v", err)
		}
	} else if err := cfg.Validate(); err == nil {
		t.Fatal("production build accepted process opt-in via FUDGE_E2E_TEST_MODE")
	}
}

func TestFindLiveTargetEnvResolvesEnvFileInsecureOptIn(t *testing.T) {
	t.Setenv("FUDGE_ALLOW_INSECURE_S3", "")
	t.Setenv("FUDGE_E2E_TEST_MODE", "")
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := minimalBaseConfig(publicKey, "https://s3.example.com")
	writeFile(t, filepath.Join(dir, "fudge.toml"), base)
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), minimalProductionOverlay())
	writeFile(t, filepath.Join(dir, "compose.yaml"), "services:\n  app:\n    image: nginx:latest\n")
	staging := `uncloud_context = "staging-ctx"
[s3]
endpoint = "http://s3.example.com"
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
	if _, _, err := config.FindLiveTargetEnv(configPath, "staging-ctx"); err == nil {
		t.Fatal("expected insecure endpoint rejection without env file opt-in")
	}
	envPath := filepath.Join(dir, "env.staging.sh")
	writeFile(t, envPath, "export FUDGE_ALLOW_INSECURE_S3=1\n")
	if err := os.Chmod(envPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.FindLiveTargetEnv(configPath, "staging-ctx"); err == nil {
		t.Fatal("expected env file opt-in without test mode to be rejected")
	}
	writeFile(t, envPath, "export FUDGE_ALLOW_INSECURE_S3=1\nexport FUDGE_E2E_TEST_MODE=1\n")
	if err := os.Chmod(envPath, 0o600); err != nil {
		t.Fatal(err)
	}
	envName, cfg, err := config.FindLiveTargetEnv(configPath, "staging-ctx")
	if testmode.EnabledBySecret("1") {
		if err != nil {
			t.Fatalf("FindLiveTargetEnv with env file opt-in and test mode: %v", err)
		}
		if envName != "staging" || cfg.UncloudContext != "staging-ctx" {
			t.Fatalf("unexpected live target result: %q %+v", envName, cfg)
		}
	} else if err == nil {
		t.Fatal("production build accepted env-file test mode opt-in")
	}
}

func TestRedactionValuesExcludeNonSecretSettings(t *testing.T) {
	t.Parallel()
	secrets := &config.Secrets{Values: map[string]string{
		"RESTIC_PASSWORD":              "repo-secret-canary",
		"AWS_DEFAULT_REGION":           "us-east-1",
		"FUDGE_ALLOW_INSECURE_S3":      "1",
		"FUDGE_S3_WRITE_ACCESS_KEY_ID": "access-id-not-secret",
	}}
	values := secrets.RedactionValues()
	joined := strings.Join(values, "\n")
	if !strings.Contains(joined, "repo-secret-canary") {
		t.Fatalf("secret missing from redaction values: %v", values)
	}
	for _, nonSecret := range []string{"us-east-1", "FUDGE_ALLOW_INSECURE_S3", "access-id-not-secret"} {
		if strings.Contains(joined, nonSecret) {
			t.Fatalf("non-secret %q registered for redaction: %v", nonSecret, values)
		}
	}
}

// Spec: CFG-025
func TestDeadlinesNormalizeValidateAndDerive(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	base := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"), "[drill]\n", `[deadlines]
backup = "2h"
prune = "1h"
restore = "3h"
offline_drill = "4h"
live_drill = "5h"
[drill]
`, 1)
	dir := t.TempDir()
	path := writeEnvironmentConfig(t, dir, base, minimalProductionOverlay())
	cfg, canonical, err := config.LoadEnvironment(path, "production")
	if err != nil {
		t.Fatalf("LoadEnvironment: %v", err)
	}
	if cfg.Deadlines.Backup != "2h" || cfg.Deadlines.Prune != "1h" || cfg.Deadlines.Restore != "3h" ||
		cfg.Deadlines.OfflineDrill != "4h" || cfg.Deadlines.LiveDrill != "5h" {
		t.Fatalf("explicit deadlines overwritten: %+v", cfg.Deadlines)
	}
	if cfg.BackupDeadline() != 2*time.Hour || cfg.PruneDeadline() != time.Hour || cfg.RestoreDeadline() != 3*time.Hour ||
		cfg.OfflineDrillDeadline() != 4*time.Hour || cfg.LiveDrillDeadline() != 5*time.Hour {
		t.Fatalf("deadline accessors mismatch: %+v", cfg.Deadlines)
	}
	if cfg.BackupUnitDeadline() != 3*time.Hour+5*time.Minute {
		t.Fatalf("backup unit deadline = %s, want 3h5m", cfg.BackupUnitDeadline())
	}
	if cfg.AdhocBackupWaitDeadline() != 3*time.Hour+10*time.Minute {
		t.Fatalf("adhoc wait deadline = %s, want 3h10m", cfg.AdhocBackupWaitDeadline())
	}
	boundaryBase := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"), "[drill]\n", "[deadlines]\nbackup = \"16m2s\"\n[drill]\n", 1)
	boundaryDir := t.TempDir()
	boundaryPath := writeEnvironmentConfig(t, boundaryDir, boundaryBase, minimalProductionOverlay())
	boundaryCfg, _, err := config.LoadEnvironment(boundaryPath, "production")
	if err != nil || boundaryCfg.BackupDeadline() != 16*time.Minute+2*time.Second {
		t.Fatalf("backup deadline just above quiesce budget = %v, err=%v", boundaryCfg, err)
	}
	for _, want := range []string{
		`[deadlines]`, `backup = "2h"`, `prune = "1h"`, `restore = "3h"`,
		`offline_drill = "4h"`, `live_drill = "5h"`,
	} {
		if !strings.Contains(string(canonical), want) {
			t.Fatalf("canonical config missing %q:\n%s", want, canonical)
		}
	}
}

// Spec: CFG-025
func TestDeadlinesRejectInvalidBoundsAndDerivedOverflow(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		snippet string
		want    string
	}{
		{"invalid duration", "[deadlines]\nbackup = \"bogus\"\n", "[deadlines].backup"},
		{"backup below quiesce budgets", "[deadlines]\nbackup = \"5m\"\n", "must exceed quiesce"},
		{"backup equal to quiesce budgets", "[deadlines]\nbackup = \"16m\"\n", "must exceed quiesce"},
		{"backup misses retry backoff", "[deadlines]\nbackup = \"16m1s\"\n", "16m2s"},
		{"below minimum", "[deadlines]\nrestore = \"30s\"\n", "at least 1m0s"},
		{"above maximum", "[deadlines]\nlive_drill = \"25h\"\n", "at most 24h0m0s"},
		{"derived unit overflow", "[deadlines]\nbackup = \"20h\"\nprune = \"4h\"\n", "derived backup unit deadline"},
		{"unknown key", "[deadlines]\nunknown = \"1h\"\n", "unknown key deadlines.unknown"},
		{"non-string", "[deadlines]\nbackup = 5\n", "must be a string"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"), "[drill]\n", tc.snippet+"[drill]\n", 1)
			dir := t.TempDir()
			path := writeEnvironmentConfig(t, dir, base, minimalProductionOverlay())
			if _, _, err := config.LoadEnvironment(path, "production"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

// Spec: CFG-025
func TestDeadlinesDynamicBackupFloorAndCombinedCeiling(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	baseWithoutQuiesce := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"), "[quiesce]\nservices = [\"app\"]", "[quiesce]\nservices = []", 1)
	baseWithoutQuiesce = strings.Replace(baseWithoutQuiesce, "[drill]\n", "[deadlines]\nbackup = \"1m\"\n[drill]\n", 1)
	dir := t.TempDir()
	path := writeEnvironmentConfig(t, dir, baseWithoutQuiesce, minimalProductionOverlay())
	cfg, _, err := config.LoadEnvironment(path, "production")
	if err != nil || cfg.BackupDeadline() != time.Minute {
		t.Fatalf("1m backup deadline without quiesce services = %v, err=%v", cfg, err)
	}

	baseBoundary := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"), "[drill]\n", "[deadlines]\nbackup = \"23h\"\nprune = \"50m\"\n[drill]\n", 1)
	boundaryDir := t.TempDir()
	boundaryPath := writeEnvironmentConfig(t, boundaryDir, baseBoundary, minimalProductionOverlay())
	if _, _, err := config.LoadEnvironment(boundaryPath, "production"); err != nil {
		t.Fatalf("backup+prune=23h50m rejected: %v", err)
	}
	overBase := strings.Replace(baseBoundary, "prune = \"50m\"", "prune = \"51m\"", 1)
	overDir := t.TempDir()
	overPath := writeEnvironmentConfig(t, overDir, overBase, minimalProductionOverlay())
	if _, _, err := config.LoadEnvironment(overPath, "production"); err == nil || !strings.Contains(err.Error(), "23h50m") {
		t.Fatalf("backup+prune=23h51m error = %v", err)
	}
}

// Spec: CFG-021
func TestReadDataSubsetGrammar(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	load := func(value string) error {
		base := strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"), "[drill]\n", fmt.Sprintf("[validation]\nread_data_subset = %q\n[drill]\n", value), 1)
		dir := t.TempDir()
		path := writeEnvironmentConfig(t, dir, base, minimalProductionOverlay())
		_, _, err := config.LoadEnvironment(path, "production")
		return err
	}
	for _, valid := range []string{"5%", "100%", "1", "1024", "10M", "10m", "10k", "10T", "1/10", "256/256"} {
		if err := load(valid); err != nil {
			t.Fatalf("valid read_data_subset %q rejected: %v", valid, err)
		}
	}
	for _, invalid := range []string{"0%", "101%", "0", "10MB", "10MiB", "1/0", "0/1", "11/10", "1/257", "1/2/3", "abc", "-1"} {
		if err := load(invalid); err == nil || !strings.Contains(err.Error(), "read_data_subset") {
			t.Fatalf("invalid read_data_subset %q accepted: %v", invalid, err)
		}
	}
}

// Spec: CFG-014
func TestDrillLiveVerifyCommandValidation(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	baseWith := func(snippet string) string {
		return strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"), "[drill]\n", "[drill]\n"+snippet+"\n", 1)
	}
	command := "/usr/local/bin/verify-live.sh --env staging"
	dir := t.TempDir()
	path := writeEnvironmentConfig(t, dir, baseWith("live_verify_command = "+strconv.Quote(command)), minimalProductionOverlay())
	cfg, canonical, err := config.LoadEnvironment(path, "production")
	if err != nil {
		t.Fatalf("valid live_verify_command rejected: %v", err)
	}
	if cfg.Drill.LiveVerifyCommand != command || !strings.Contains(string(canonical), `live_verify_command = "/usr/local/bin/verify-live.sh --env staging"`) {
		t.Fatalf("live_verify_command = %q canonical=%s", cfg.Drill.LiveVerifyCommand, canonical)
	}
	liveTargetOverlay := func(extraDrill string) string {
		return `uncloud_context = "staging-ctx"
replace_hosts = true
replace_drivers = true
[project]
coordinator = "stage"
[hosts.stage]
ssh = "root@stage"
[drill]
live_target = true
` + extraDrill + `
[drivers.db]
type = "postgres"
host = "stage"
service = "db"
database = "db"
`
	}
	inheritedDir := t.TempDir()
	writeFile(t, filepath.Join(inheritedDir, "compose.yaml"), "services:\n  app:\n    image: nginx:latest\n")
	writeFile(t, filepath.Join(inheritedDir, "fudge.toml"), baseWith("live_verify_command = "+strconv.Quote(command)))
	writeFile(t, filepath.Join(inheritedDir, "fudge.staging.toml"), liveTargetOverlay(""))
	inheritedPath := filepath.Join(inheritedDir, "fudge.toml")
	inheritedCfg, _, err := config.LoadEnvironment(inheritedPath, "staging")
	if err != nil || inheritedCfg.Drill.LiveVerifyCommand != command {
		t.Fatalf("inherited live_verify_command on live target = %+v, err=%v", inheritedCfg, err)
	}
	overlayDir := t.TempDir()
	writeFile(t, filepath.Join(overlayDir, "compose.yaml"), "services:\n  app:\n    image: nginx:latest\n")
	writeFile(t, filepath.Join(overlayDir, "fudge.toml"), minimalBaseConfig(publicKey, "https://s3.example.com"))
	writeFile(t, filepath.Join(overlayDir, "fudge.staging.toml"), liveTargetOverlay("live_verify_command = "+strconv.Quote(command)))
	overlayPath := filepath.Join(overlayDir, "fudge.toml")
	if _, _, err := config.LoadEnvironment(overlayPath, "staging"); err == nil || !strings.Contains(err.Error(), "live-target overlay") {
		t.Fatalf("live-target overlay live_verify_command accepted: %v", err)
	}
	for _, tc := range []struct {
		name    string
		snippet string
		want    string
	}{
		{name: "empty", snippet: `live_verify_command = ""`, want: "live_verify_command"},
		{name: "blank", snippet: `live_verify_command = "   "`, want: "live_verify_command"},
		{name: "newline", snippet: `live_verify_command = "echo a\necho b"`, want: "[drill].live_verify_command"},
		{name: "carriage return", snippet: `live_verify_command = "echo a\recho b"`, want: "[drill].live_verify_command"},
		{name: "nul", snippet: `live_verify_command = "echo a\u0000b"`, want: "[drill].live_verify_command"},
		{name: "non-string", snippet: `live_verify_command = 5`, want: "must be a string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			invalidDir := t.TempDir()
			invalidPath := writeEnvironmentConfig(t, invalidDir, baseWith(tc.snippet), minimalProductionOverlay())
			if _, _, err := config.LoadEnvironment(invalidPath, "production"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestValidateWithOptionsAccumulatesErrors(t *testing.T) {
	t.Parallel()
	cfg := baseValidationConfig(t)
	cfg.Project.Schedule = "weekly"
	cfg.Lease.TTL = "1m"
	cfg.Healthchecks.Period = "bogus"
	cfg.Hosts["a"] = config.HostConfig{SSH: "bad"}
	cfg.Drill.Host = "-bad"
	cfg.Quiesce = config.QuiesceConfig{Services: []string{"Bad"}}
	cfg.Drivers["db"] = config.DriverConfig{Type: "bogus", Host: "a", Service: "db"}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	for _, fragment := range []string{
		"[project].schedule", "[lease].ttl", "[healthchecks].period",
		"[hosts.a].ssh", "[drill].host", "[quiesce].services", "unsupported type",
	} {
		if !strings.Contains(err.Error(), fragment) {
			t.Errorf("joined validation error missing %q: %v", fragment, err)
		}
	}
}

func TestLoadEnvironmentAccumulatesRawLayerErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := writeEnvironmentConfig(t, dir, "schema = 1\n[lease]\nttl = 5\n[drill]\ngrace = 5\n", "")
	_, _, err := config.LoadEnvironment(path, "production")
	if err == nil {
		t.Fatal("expected raw layer errors")
	}
	for _, fragment := range []string{"lease.ttl must be a string", "drill.grace must be a string"} {
		if !strings.Contains(err.Error(), fragment) {
			t.Errorf("joined raw error missing %q: %v", fragment, err)
		}
	}
}

// Spec: CFG-017
func TestValidateBucketNameRejectsUnsafeValues(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"*", "prod/*", "bucket/../other", "${aws:username}", "Bucket", "a..b", "ab", "bucket_name", "bucket?x", " bucket ", "bucket.", "-bucket", "bucket-"} {
		if err := config.ValidateBucketName(bad); err == nil {
			t.Errorf("ValidateBucketName(%q) accepted invalid bucket", bad)
		}
	}
	for _, good := range []string{"bucket", "my-bucket.1", "abc"} {
		if err := config.ValidateBucketName(good); err != nil {
			t.Errorf("ValidateBucketName(%q) rejected valid bucket: %v", good, err)
		}
	}
	for _, bad := range []string{"*", "prod/*", "bucket/../other", "${aws:username}"} {
		cfg := baseValidationConfig(t)
		cfg.S3.Bucket = bad
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "[s3].bucket") {
			t.Errorf("config with [s3].bucket = %q accepted: %v", bad, err)
		}
	}
}

func TestValidateEndpointURLWithOption(t *testing.T) {
	t.Parallel()
	valid := []string{"https://s3.example.com", "https://s3.example.com/base/path", "http://127.0.0.1:9000", "http://localhost:9000"}
	for _, endpoint := range valid {
		if err := config.ValidateEndpointURLWithOption(endpoint, false); err != nil {
			t.Errorf("ValidateEndpointURLWithOption(%q, false) = %v", endpoint, err)
		}
	}
	if err := config.ValidateEndpointURLWithOption("http://s3.example.com", true); err != nil {
		t.Errorf("allowInsecure opt-in rejected: %v", err)
	}
	for _, endpoint := range []string{"http://s3.example.com", "ftp://s3.example.com", "https://user:pass@s3.example.com", "https://s3.example.com?q=1", "https://s3.example.com/a/../b"} {
		if err := config.ValidateEndpointURLWithOption(endpoint, false); err == nil {
			t.Errorf("ValidateEndpointURLWithOption(%q, false) accepted", endpoint)
		}
	}
}

// Spec: CFG-025
func TestDeadlineAccessorsFallbackToDefaults(t *testing.T) {
	t.Parallel()
	var nilConfig *config.Config
	empty := &config.Config{}
	for _, cfg := range []*config.Config{nilConfig, empty} {
		if cfg.BackupDeadline() != 30*time.Minute || cfg.PruneDeadline() != 30*time.Minute ||
			cfg.RestoreDeadline() != 45*time.Minute || cfg.OfflineDrillDeadline() != 30*time.Minute ||
			cfg.LiveDrillDeadline() != 45*time.Minute || cfg.BackupUnitDeadline() != 65*time.Minute ||
			cfg.AdhocBackupWaitDeadline() != 70*time.Minute {
			t.Fatalf("deadline defaults not applied: %+v", cfg)
		}
	}
	validated := baseValidationConfig(t)
	if err := validated.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if validated.Deadlines.Backup != "30m" || validated.Deadlines.Prune != "30m" ||
		validated.Deadlines.Restore != "45m" || validated.Deadlines.OfflineDrill != "30m" ||
		validated.Deadlines.LiveDrill != "45m" {
		t.Fatalf("validated config did not persist deadline defaults: %+v", validated.Deadlines)
	}
}

func writeReviewConfigFixture(t *testing.T, productionExtra, drillHost string, hostB string) string {
	t.Helper()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := `schema = 1
uncloud_context = "prod-ctx"

[project]
name = "p"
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
offline_every = "off"
live_every = "90d"
grace = "24h"

[quiesce]
services = ["app"]
`
	production := `uncloud_context = "prod-ctx"

[project]
coordinator = "host-a"

[hosts.host-a]
ssh = "root@10.0.0.10"

[hosts.host-b]
ssh = "` + hostB + `"

[drill]
host = "` + drillHost + `"

[drivers.db]
type = "postgres"
host = "host-a"
service = "db"
database = "app"
globals = "iac"
` + productionExtra
	staging := `replace_hosts = true
replace_drivers = true
uncloud_context = "staging-ctx"

[project]
coordinator = "stage"

[hosts.stage]
ssh = "root@10.0.0.20"

[drill]
live_target = true

[drivers.db]
type = "postgres"
host = "stage"
service = "db"
database = "app"
globals = "iac"
`
	compose := `services:
  db:
    image: postgres:16
  app:
    image: alpine:3.20
    volumes:
      - app_data:/data
volumes:
  app_data: {}
`
	writeFile(t, filepath.Join(dir, "fudge.toml"), base)
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), production)
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), staging)
	writeFile(t, filepath.Join(dir, "compose.yaml"), compose)
	return dir
}

func TestLoadEnvironmentPersistsLiveTargetEnvStopGraceAndDriverImage(t *testing.T) {
	t.Parallel()
	dir := writeReviewConfigFixture(t, "", "root@10.0.0.11", "root@10.0.0.12")
	configPath := filepath.Join(dir, "fudge.toml")
	cfg, canonical, err := config.LoadEnvironment(configPath, "production")
	if err != nil {
		t.Fatalf("load production config: %v", err)
	}
	if cfg.Drill.LiveTargetEnv != "staging" {
		t.Fatalf("live_target_env = %q, want staging", cfg.Drill.LiveTargetEnv)
	}
	if cfg.Quiesce.StopGrace != "30s" {
		t.Fatalf("stop_grace = %q, want 30s", cfg.Quiesce.StopGrace)
	}
	if cfg.Validation.ReadDataSubset != "5%" {
		t.Fatalf("read_data_subset = %q, want 5%%", cfg.Validation.ReadDataSubset)
	}
	if cfg.Drivers["db"].Image != "postgres:16" {
		t.Fatalf("driver image = %q, want postgres:16", cfg.Drivers["db"].Image)
	}
	for _, want := range []string{`live_target_env = "staging"`, `stop_grace = "30s"`, `image = "postgres:16"`, `read_data_subset = "5%"`} {
		if !strings.Contains(canonical, want) {
			t.Fatalf("canonical config missing %q:\n%s", want, canonical)
		}
	}
	hostPath := filepath.Join(dir, "host.toml")
	if err := os.WriteFile(hostPath, []byte(canonical), 0o600); err != nil {
		t.Fatal(err)
	}
	hostCfg, _, err := config.LoadMergedFile(hostPath)
	if err != nil {
		t.Fatalf("load merged host config: %v", err)
	}
	if hostCfg.Drill.LiveTargetEnv != cfg.Drill.LiveTargetEnv || hostCfg.Drivers["db"].Image != cfg.Drivers["db"].Image {
		t.Fatalf("host/operator config parity lost: host=%+v operator=%+v", hostCfg, cfg)
	}
}

func TestLoadEnvironmentRejectsMissingDatabaseDriverImage(t *testing.T) {
	t.Parallel()
	dir := writeReviewConfigFixture(t, "", "root@10.0.0.11", "root@10.0.0.12")
	composePath := filepath.Join(dir, "compose.yaml")
	data, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, composePath, strings.Replace(string(data), "  db:\n    image: postgres:16\n", "  db:\n    command: [\"true\"]\n", 1))
	cfg, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if err := config.ValidateComposeWithVariables(cfg, dir, nil); err == nil || !strings.Contains(err.Error(), "requires a non-empty image") {
		t.Fatalf("missing database driver image error = %v", err)
	}
}

func TestLoadEnvironmentValidatesStopGraceBounds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value   string
		wantErr bool
	}{
		{"45s", false},
		{"bogus", true},
		{"11m", true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Parallel()
			extra := "\n[quiesce]\nstop_grace = \"" + tc.value + "\"\n"
			dir := writeReviewConfigFixture(t, extra, "root@10.0.0.11", "root@10.0.0.12")
			cfg, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production")
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "stop_grace") {
					t.Fatalf("stop_grace %q error = %v", tc.value, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("stop_grace %q rejected: %v", tc.value, err)
			}
			if cfg.Quiesce.StopGrace != tc.value {
				t.Fatalf("stop_grace = %q, want %q", cfg.Quiesce.StopGrace, tc.value)
			}
		})
	}
}

func TestLoadEnvironmentRejectsDuplicateHostAndCanonicalDrillHostAliases(t *testing.T) {
	t.Parallel()
	dir := writeReviewConfigFixture(t, "", "root@10.0.0.11", "admin@10.0.0.10")
	if _, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production"); err == nil || !strings.Contains(err.Error(), "aliases") {
		t.Fatalf("duplicate host identity error = %v", err)
	}
	dir = writeReviewConfigFixture(t, "", "admin@10.0.0.10", "root@10.0.0.12")
	if _, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production"); err == nil || !strings.Contains(err.Error(), "must not equal production host") {
		t.Fatalf("drill host alias error = %v", err)
	}
}

// Spec: CFG-026
func TestResticTransferLimitsConfig(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	base := minimalBaseConfig(publicKey, "https://s3.example.com")
	for _, tc := range []struct {
		name     string
		section  string
		upload   int
		download int
	}{
		{name: "omitted", section: ""},
		{name: "zero", section: "[restic]\nlimit_upload = 0\nlimit_download = 0\n"},
		{name: "positive", section: "[restic]\nlimit_upload = 1024\nlimit_download = 2048\n", upload: 1024, download: 2048},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := writeEnvironmentConfig(t, dir, base+tc.section, minimalProductionOverlay())
			cfg, _, err := config.LoadEnvironment(path, "production")
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if cfg.Restic.LimitUpload != tc.upload || cfg.Restic.LimitDownload != tc.download {
				t.Fatalf("limits = (%d, %d), want (%d, %d)", cfg.Restic.LimitUpload, cfg.Restic.LimitDownload, tc.upload, tc.download)
			}
		})
	}
	for _, tc := range []struct {
		name    string
		section string
		want    string
	}{
		{name: "negative upload", section: "[restic]\nlimit_upload = -1\n", want: "limit_upload"},
		{name: "negative download", section: "[restic]\nlimit_download = -5\n", want: "limit_download"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := writeEnvironmentConfig(t, dir, base+tc.section, minimalProductionOverlay())
			_, _, err := config.LoadEnvironment(path, "production")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error mentioning %q, got %v", tc.want, err)
			}
		})
	}
}

// Spec: CFG-014, DRL-001
func TestDrillHostKeyValidationAndLiveTargetOverlayRejection(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyData := base64.StdEncoding.EncodeToString([]byte("drill-keydata"))
	baseWith := func(snippet string) string {
		return strings.Replace(minimalBaseConfig(publicKey, "https://s3.example.com"), "[drill]\n", "[drill]\n"+snippet+"\n", 1)
	}
	for _, valid := range []string{
		`host_key = "10.210.7.1 ssh-ed25519 ` + keyData + `"`,
		`host_key = "ssh-gateway.example.com ssh-ed25519 ` + keyData + `"`,
		`host_key = "[fdcc::1]:2222 ssh-ed25519 ` + keyData + `"`,
	} {
		dir := t.TempDir()
		path := writeEnvironmentConfig(t, dir, baseWith(valid), minimalProductionOverlay())
		cfg, canonical, err := config.LoadEnvironment(path, "production")
		if err != nil {
			t.Fatalf("valid [drill].host_key %q rejected: %v", valid, err)
		}
		if !strings.Contains(cfg.Drill.HostKey, "ssh-ed25519") || !strings.Contains(string(canonical), "host_key") {
			t.Fatalf("drill host_key not loaded/canonical: cfg=%+v canonical=%s", cfg.Drill, canonical)
		}
	}
	for _, tc := range []struct {
		name    string
		snippet string
		want    string
	}{
		{name: "malformed", snippet: `host_key = "not-a-key"`, want: "[drill].host_key"},
		{name: "wildcard host", snippet: `host_key = "* ssh-ed25519 ` + keyData + `"`, want: "[drill].host_key"},
		{name: "non-string", snippet: `host_key = 5`, want: "must be a string"},
	} {
		dir := t.TempDir()
		path := writeEnvironmentConfig(t, dir, baseWith(tc.snippet), minimalProductionOverlay())
		if _, _, err := config.LoadEnvironment(path, "production"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s [drill].host_key error = %v, want %q", tc.name, err, tc.want)
		}
	}
	liveTargetOverlay := func(extraDrill string) string {
		return `uncloud_context = "staging-ctx"
replace_hosts = true
replace_drivers = true
[project]
coordinator = "stage"
[hosts.stage]
ssh = "root@stage"
[drill]
live_target = true
` + extraDrill + `
[drivers.db]
type = "postgres"
host = "stage"
service = "db"
database = "db"
`
	}
	overlayDir := t.TempDir()
	writeFile(t, filepath.Join(overlayDir, "compose.yaml"), "services:\n  app:\n    image: nginx:latest\n")
	writeFile(t, filepath.Join(overlayDir, "fudge.toml"), minimalBaseConfig(publicKey, "https://s3.example.com"))
	writeFile(t, filepath.Join(overlayDir, "fudge.staging.toml"), liveTargetOverlay(`host_key = "10.210.7.1 ssh-ed25519 `+keyData+`"`))
	if _, _, err := config.LoadEnvironment(filepath.Join(overlayDir, "fudge.toml"), "staging"); err == nil || !strings.Contains(err.Error(), "live-target overlay") || !strings.Contains(err.Error(), "host_key") {
		t.Fatalf("live-target overlay host_key accepted: %v", err)
	}
	inheritedDir := t.TempDir()
	writeFile(t, filepath.Join(inheritedDir, "compose.yaml"), "services:\n  app:\n    image: nginx:latest\n")
	writeFile(t, filepath.Join(inheritedDir, "fudge.toml"), baseWith(`host_key = "10.210.7.1 ssh-ed25519 `+keyData+`"`))
	writeFile(t, filepath.Join(inheritedDir, "fudge.staging.toml"), liveTargetOverlay(""))
	inheritedCfg, _, err := config.LoadEnvironment(filepath.Join(inheritedDir, "fudge.toml"), "staging")
	if err != nil || inheritedCfg.Drill.HostKey == "" {
		t.Fatalf("inherited production drill host_key on live target = %+v, err=%v", inheritedCfg, err)
	}
}

// Spec: CFG-027
func TestMetricsTextfileConfig(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	base := minimalBaseConfig(publicKey, "https://s3.example.com")
	for _, tc := range []struct {
		name     string
		section  string
		textfile string
	}{
		{name: "omitted", section: ""},
		{name: "empty", section: "[metrics]\ntextfile = \"\"\n"},
		{name: "absolute", section: "[metrics]\ntextfile = \"/var/lib/node_exporter/textfile/fudge.prom\"\n", textfile: "/var/lib/node_exporter/textfile/fudge.prom"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := writeEnvironmentConfig(t, dir, base+tc.section, minimalProductionOverlay())
			cfg, _, err := config.LoadEnvironment(path, "production")
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if cfg.Metrics.Textfile != tc.textfile {
				t.Fatalf("textfile = %q, want %q", cfg.Metrics.Textfile, tc.textfile)
			}
		})
	}
	t.Run("relative rejected", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		path := writeEnvironmentConfig(t, dir, base+"[metrics]\ntextfile = \"metrics/fudge.prom\"\n", minimalProductionOverlay())
		_, _, err := config.LoadEnvironment(path, "production")
		if err == nil || !strings.Contains(err.Error(), "absolute") {
			t.Fatalf("expected absolute path error, got %v", err)
		}
	})
}
