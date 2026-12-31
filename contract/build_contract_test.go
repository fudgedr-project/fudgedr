package contract

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Spec: PROV-010
func TestProductionBuildSucceedsAndIgnoresE2ETestMode(t *testing.T) {
	t.Parallel()
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "fudge")
	buildEnv := filteredEnv("GOFLAGS", "FUDGE_")
	buildEnv = append(buildEnv, "GOFLAGS=")
	build := exec.Command("go", "build", "-o", binary, "./cmd/fudge")
	build.Dir = repoRoot
	build.Env = buildEnv
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("production go build ./cmd/fudge failed: %v\n%s", err, output)
	}

	publicKey := "l3C5YyKcHfW2z3O8k1nW9f3NnqR4iJ5x6v7b8c9d0e1="
	configPath := filepath.Join(dir, "fudge.toml")
	config := fmt.Sprintf(`schema = 1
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
public_key = %q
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
`, publicKey)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(dir, "fudge.env")
	envText := "AWS_ACCESS_KEY_ID=\"key\"\nAWS_SECRET_ACCESS_KEY=\"secret\"\nAWS_DEFAULT_REGION=\"us-east-1\"\nRESTIC_PASSWORD=\"repo-password\"\n"
	if err := os.WriteFile(envPath, []byte(envText), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "restic.log")
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeRestic := func(path, label string) error {
		script := fmt.Sprintf(`#!/bin/sh
printf '%%s %%s\n' %q "$*" >> %q
case "$*" in
  *" cat config"*) echo "repository does not exist" >&2; exit 1 ;;
  *" init"*) exit 0 ;;
  *) exit 0 ;;
esac
`, label, logPath)
		return os.WriteFile(path, []byte(script), 0o755)
	}
	if err := writeRestic(filepath.Join(binDir, "restic"), "path-restic"); err != nil {
		t.Fatal(err)
	}
	overridePath := filepath.Join(dir, "override-restic")
	if err := writeRestic(overridePath, "override-restic"); err != nil {
		t.Fatal(err)
	}

	runEnv := filteredEnv("GOFLAGS", "FUDGE_")
	runEnv = append(runEnv,
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FUDGE_E2E_TEST_MODE=1",
		"FUDGE_RESTIC_BIN="+overridePath,
		"FUDGE_RESTIC_CACHE_DIR="+filepath.Join(dir, "cache"),
	)
	run := exec.Command(binary, "--config", configPath, "--env", "production", "--env-file", envPath, "ensure-repo")
	run.Env = runEnv
	if output, err := run.CombinedOutput(); err != nil {
		t.Fatalf("production fudge ensure-repo failed: %v\n%s", err, output)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "path-restic") {
		t.Fatalf("production binary did not use PATH restic: %s", logged)
	}
	if strings.Contains(string(logged), "override-restic") {
		t.Fatalf("production binary honored FUDGE_RESTIC_BIN via FUDGE_E2E_TEST_MODE: %s", logged)
	}
}

func filteredEnv(prefixes ...string) []string {
	result := []string{}
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		skip := false
		for _, prefix := range prefixes {
			if strings.HasPrefix(name, prefix) {
				skip = true
				break
			}
		}
		if !skip {
			result = append(result, entry)
		}
	}
	return result
}
