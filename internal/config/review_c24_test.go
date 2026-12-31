package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// Spec: CFG-019
func TestParseScheduleNormalizesUnpaddedDaily(t *testing.T) {
	t.Parallel()
	schedule, err := config.ParseSchedule("daily 2:05")
	if err != nil {
		t.Fatal(err)
	}
	if schedule.Raw != "daily 02:05" || schedule.OnCalendar() != "*-*-* 02:05:00" {
		t.Fatalf("schedule = %+v oncalendar=%q", schedule, schedule.OnCalendar())
	}
}

// Spec: CFG-010
func TestSSHHostIdentitySupportsPortsAndIPv6(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"root@host-a:2222":    "host-a",
		"root@10.0.0.1:2222":  "10.0.0.1",
		"root@[fdcc::1]:2222": "fdcc::1",
		"root@[FDCC::1]":      "fdcc::1",
		"root@host-a.":        "host-a",
	}
	for input, want := range cases {
		if got := config.SSHHostIdentity(input); got != want {
			t.Errorf("SSHHostIdentity(%q) = %q, want %q", input, got, want)
		}
	}
}

// Spec: CFG-024
func TestConfigRejectsUserLiveTargetEnv(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := `schema = 1
uncloud_context = "prod"
[project]
name = "app"
schedule = "hourly"
compose = ["compose.yaml"]
[retention]
keep_last = 7
keep_failed_days = 7
[s3]
endpoint = "https://s3.example.com"
bucket = "bucket"
[signing]
public_key = "` + publicKey + `"
[hosts.a]
ssh = "root@10.0.0.1:2222"
[drivers.db]
type = "postgres"
host = "a"
service = "db"
database = "app"
image = "postgres:16"
`
	if err := os.WriteFile(filepath.Join(dir, "fudge.toml"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fudge.production.toml"), []byte(`[project]
coordinator = "a"
[drill]
host = "root@10.0.0.2"
offline_every = "off"
live_every = "off"
live_target_env = "staging"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.LoadEnvironment(filepath.Join(dir, "fudge.toml"), "production"); err == nil || !strings.Contains(err.Error(), "live_target_env") {
		t.Fatalf("user live_target_env error = %v", err)
	}
}

func TestRenderHostShippedTOMLStripsOperatorFieldsAndLoads(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	canonical := []byte(`schema = 1
uncloud_context = "prod"
[project]
name = "app"
coordinator = "a"
schedule = "hourly"
compose = ["compose.yaml"]
[retention]
keep_last = 7
keep_failed_days = 7
[s3]
endpoint = "https://s3.example.com"
bucket = "bucket"
[signing]
public_key = "` + publicKey + `"
[hosts.a]
ssh = "root@10.0.0.1:2222"
[drill]
host = "root@10.0.0.2"
offline_every = "off"
live_every = "off"
live_verify_command = "true"
[compose]
ephemeral_services = []
[drivers.db]
type = "postgres"
host = "a"
service = "db"
database = "app"
image = "postgres:16"
`)
	hostBytes, err := config.RenderHostShippedTOML(canonical)
	if err != nil {
		t.Fatal(err)
	}
	text := string(hostBytes)
	if strings.Contains(text, "live_verify_command") || strings.Contains(text, "compose =") || strings.Contains(text, "[compose]") {
		t.Fatalf("host config retained operator fields:\n%s", text)
	}
	path := filepath.Join(t.TempDir(), "fudge.toml")
	if err := os.WriteFile(path, hostBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.LoadMergedFile(path); err != nil {
		t.Fatalf("host-shipped config rejected: %v", err)
	}
}
