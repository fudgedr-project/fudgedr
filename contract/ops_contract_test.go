package contract

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/healthchecks"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func reviewFakeSSH(t *testing.T, body string) *sshx.Runner {
	t.Helper()
	scriptPath := filepath.Join(t.TempDir(), "fake-ssh")
	script := `#!/bin/sh
for last; do :; done
case "$last" in
  "timeout --signal=TERM --kill-after=10s "*)
    last=${last#* sh -c }
    eval "last=$last"
    ;;
esac
` + body
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return &sshx.Runner{SSHBinary: scriptPath}
}

func reviewDrillConfig(t *testing.T) *config.Config {
	t.Helper()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return &config.Config{
		Schema:         1,
		UncloudContext: "prod-ctx",
		Project: config.ProjectConfig{
			Name: "ct", Coordinator: "host-a", Schedule: "daily 02:00", Compose: []string{"compose.yaml"},
		},
		Retention: config.RetentionConfig{KeepLast: 1, KeepFailedDays: 1},
		S3:        config.S3Config{Endpoint: "https://s3.example.com", Bucket: "bucket"},
		Signing:   config.SigningConfig{PublicKey: publicKey},
		Hosts: map[string]config.HostConfig{
			"host-a": {SSH: "root@host-a"},
			"host-b": {SSH: "root@host-b"},
		},
		Drill: config.DrillConfig{Host: "root@drill", LiveContext: "staging-ctx", OfflineEvery: "off", LiveEvery: "off", Grace: "24h"},
		Drivers: map[string]config.DriverConfig{
			"db": {Type: "postgres", Host: "host-a", Service: "db", Database: "db"},
		},
	}
}

// Spec: DRL-001
func TestReviewOpsCheckDrillIsolation(t *testing.T) {
	t.Parallel()
	standalone := reviewFakeSSH(t, `case "$last" in
  "test -S /run/uncloud/api/uncloud.sock") exit 1 ;;
  *"machine.json"*) exit 42 ;;
  *) echo "unexpected: $last" >&2; exit 99 ;;
esac`)
	cfg := reviewDrillConfig(t)
	target := sshx.Target{SSH: "root@drill"}
	if err := provision.CheckDrillIsolation(context.Background(), standalone, cfg, target, "drill", nil); err != nil {
		t.Fatalf("standalone drill host rejected: %v", err)
	}
	if err := provision.CheckDrillIsolation(context.Background(), standalone, cfg, target, "drill", []string{"root@drill"}); err == nil || !strings.Contains(err.Error(), "live-target") {
		t.Fatalf("live-target overlap accepted: %v", err)
	}
	if err := provision.CheckDrillIsolation(context.Background(), standalone, cfg, sshx.Target{SSH: "root@host-a"}, "drill", nil); err == nil || !strings.Contains(err.Error(), "production host") {
		t.Fatalf("production overlap accepted: %v", err)
	}
	socketPresent := reviewFakeSSH(t, `case "$last" in
  "test -S /run/uncloud/api/uncloud.sock") exit 0 ;;
  *) exit 1 ;;
esac`)
	if err := provision.CheckDrillIsolation(context.Background(), socketPresent, cfg, target, "drill", nil); err == nil || !strings.Contains(err.Error(), "standalone") {
		t.Fatalf("uncloud socket accepted: %v", err)
	}
	productionIdentity := reviewFakeSSH(t, `case "$last" in
  "test -S /run/uncloud/api/uncloud.sock") exit 1 ;;
  *"machine.json"*) printf '{"Name":"host-a"}' ;;
  *) exit 1 ;;
esac`)
	if err := provision.CheckDrillIsolation(context.Background(), productionIdentity, cfg, target, "drill", nil); err == nil || !strings.Contains(err.Error(), "production uncloud machine identity") {
		t.Fatalf("production identity accepted: %v", err)
	}
	transportFailure := reviewFakeSSH(t, `echo "ssh: connect failed" >&2; exit 255`)
	if err := provision.CheckDrillIsolation(context.Background(), transportFailure, cfg, target, "drill", nil); err == nil {
		t.Fatal("transport failure accepted")
	}
}

// Spec: CFG-017, CFG-019, CFG-024
func TestReviewOpsConfigValidation(t *testing.T) {
	cfg := reviewDrillConfig(t)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cfg.S3.Endpoint = "http://s3.example.com"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "[s3].endpoint") {
		t.Fatalf("plain http endpoint accepted: %v", err)
	}
	cfg.S3.Endpoint = "http://127.0.0.1:9000"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loopback endpoint rejected: %v", err)
	}
	cfg = reviewDrillConfig(t)
	t.Setenv("FUDGE_ALLOW_INSECURE_S3", "1")
	cfg.S3.Endpoint = "http://s3.example.com"
	if err := cfg.Validate(); err == nil {
		t.Fatal("insecure opt-in without test mode accepted")
	}
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	if testmode.Enabled() {
		if err := cfg.Validate(); err != nil {
			t.Fatalf("explicit insecure test-mode opt-in rejected: %v", err)
		}
	} else if err := cfg.Validate(); err == nil {
		t.Fatal("production build accepted FUDGE_E2E_TEST_MODE env opt-in")
	}
	if schedule, err := config.ParseSchedule("daily 2:00"); err != nil || schedule.Raw != "daily 02:00" {
		t.Fatalf("single-digit hour schedule normalization = %+v, %v", schedule, err)
	}
	liveTarget := reviewDrillConfig(t)
	liveTarget.Drill = config.DrillConfig{LiveTarget: true}
	liveTarget.Hosts = map[string]config.HostConfig{"host-a": {SSH: "root@host-a"}}
	if err := liveTarget.Validate(); err != nil {
		t.Fatalf("valid live target rejected: %v", err)
	}
	liveTarget.Drivers["db"] = config.DriverConfig{Type: "postgres", Host: "host-b", Service: "db", Database: "db"}
	if err := liveTarget.Validate(); err == nil || !strings.Contains(err.Error(), "all components assigned") {
		t.Fatalf("live target component on other host accepted: %v", err)
	}
}

// Spec: CFG-014, CFG-025, STO-022
func TestReviewOpsEnvFilePermissionsAndDefaults(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	envPath := filepath.Join(dir, "env.production.sh")
	if err := os.WriteFile(envPath, []byte("export RESTIC_PASSWORD=repo-password\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := config.ResolveEnvFile(envPath); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("group/world-readable env file accepted: %v", err)
	}
	if err := os.Chmod(envPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.ResolveEnvFile(envPath); err != nil {
		t.Fatalf("0600 env file rejected: %v", err)
	}
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	writeFile := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("fudge.toml", `schema = 1
uncloud_context = "prod-ctx"
[project]
name = "ct"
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
[drill]
live_context = "staging-ctx"
[drivers.db]
type = "postgres"
host = "host-a"
service = "db"
database = "db"
`)
	writeFile("fudge.production.toml", "[project]\ncoordinator = \"host-a\"\n[hosts.host-a]\nssh = \"root@host-a\"\n[drill]\nhost = \"root@drill\"\n")
	writeFile("compose.yaml", "services:\n  db:\n    image: postgres:16\n")
	_, canonical, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("LoadEnvironment: %v", err)
	}
	for _, want := range []string{`ttl = "15m"`, `offline_every = "30d"`, `live_every = "90d"`, `grace = "24h"`} {
		if !strings.Contains(string(canonical), want) {
			t.Fatalf("canonical config missing default %q:\n%s", want, canonical)
		}
	}
}

// Spec: CFG-022, OPS-003, PROV-012
func TestReviewOpsScopedNamingAndHealthchecksOwnership(t *testing.T) {
	t.Parallel()
	key := config.EnvKey("ct", "production")
	verifyReviewScopedNaming(t, key)
	verifyReviewHealthchecksOverrides(t)
	verifyReviewHealthchecksOwnership(t, key)
}

func verifyReviewScopedNaming(t *testing.T, key string) {
	t.Helper()
	if key == config.EnvKey("ct", "staging") || key == config.EnvKey("ct-prod", "uction") {
		t.Fatalf("scoped key collision: %s", key)
	}
	if got := provision.HostDir("ct", "production"); got != "/etc/fudge/"+key {
		t.Fatalf("HostDir = %q, want key %q", got, key)
	}
	if got := provision.StatePath("/repo", "ct", "production"); got != filepath.Join("/repo", ".fudgectl-state", key+".json") {
		t.Fatalf("StatePath = %q", got)
	}
	cfg := reviewDrillConfig(t)
	specs, err := provision.DeriveChecks(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	for index, kind := range []string{"backup", "offline-drill", "live-drill"} {
		if specs[index].Slug != key+"-"+kind {
			t.Fatalf("slug %d = %q, want %q", index, specs[index].Slug, key+"-"+kind)
		}
	}
	if tag := provision.HealthcheckTag("ct", "production"); tag != "fudgedr-"+key {
		t.Fatalf("tag = %q, want fudgedr-%s", tag, key)
	}
}

func verifyReviewHealthchecksOverrides(t *testing.T) {
	t.Helper()
	cfg := reviewDrillConfig(t)
	cfg.Healthchecks = config.HealthchecksConfig{Period: "2h", Grace: "15m"}
	cfg.Drill.Grace = "12h"
	specs, err := provision.DeriveChecks(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	if specs[0].Period.Seconds() != 7200 || specs[0].Grace.Seconds() != 900 {
		t.Fatalf("backup override wrong: %+v", specs[0])
	}
	if specs[1].Grace.Seconds() != 12*3600 || specs[2].Grace.Seconds() != 12*3600 {
		t.Fatalf("drill grace wrongly overridden: %+v", specs)
	}
}

func verifyReviewHealthchecksOwnership(t *testing.T, key string) {
	t.Helper()
	cfg := reviewDrillConfig(t)
	var mutations int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"checks": []map[string]any{{
				"name": "check", "slug": key + "-backup", "uuid": "uuid-1", "timeout": 60, "grace": 30, "tags": "foreign-tag",
			}}})
			return
		}
		mutations++
		http.Error(w, "mutation not allowed", http.StatusInternalServerError)
	}))
	defer server.Close()
	client := healthchecks.New("api-key", "")
	client.APIBaseURL = server.URL
	client.HTTPClient = server.Client()
	if _, err := provision.EnsureChecksWithClient(context.Background(), client, cfg, "production"); err == nil || !strings.Contains(err.Error(), "refusing to update") {
		t.Fatalf("foreign-owned check update accepted: %v", err)
	}
	if err := provision.CleanupChecksWithClient(context.Background(), client, "ct", "production"); err == nil || !strings.Contains(err.Error(), "refusing to delete") {
		t.Fatalf("foreign-owned check delete accepted: %v", err)
	}
	if mutations != 0 {
		t.Fatalf("foreign-owned check mutations = %d", mutations)
	}
}
