package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadEnvFileIntoProcess(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("bad env line %q", line)
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}
		t.Setenv(strings.TrimSpace(key), value)
	}
}

func envChecksContain(t *testing.T, stdout, want string) {
	t.Helper()
	payload := decodeEnvelope(t, stdout)
	data, _ := payload["data"].(map[string]any)
	checks, _ := data["checks"].([]any)
	for _, check := range checks {
		if check == want {
			return
		}
	}
	t.Fatalf("config validate checks missing %q: %v", want, data["checks"])
}

// Spec: CLI-002, CLI-014
func TestConfigValidateWithExplicitEnvFileAndEnvFallback(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	t.Setenv("FUDGE_ENV_FILE", "")
	t.Setenv("FUDGE_SECRETS_FROM_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	envData, err := os.ReadFile(filepath.Join(dir, "env.production.sh"))
	if err != nil {
		t.Fatal(err)
	}
	envData = append(envData, []byte("RESTIC_PASSWORD_PEER=\"peer-repo-pass\"\nRESTIC_PASSWORD_DRILL=\"drill-repo-pass\"\n")...)
	explicitDir := t.TempDir()
	explicitPath := filepath.Join(explicitDir, "ci-secrets.sh")
	if err := os.WriteFile(explicitPath, envData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "env.production.sh")); err != nil {
		t.Fatal(err)
	}
	args := []string{"--json", "--env", "production", "--config", configPath, "--env-file", explicitPath, "config", "validate"}
	code, stdout, stderr := captureMain(t, args)
	if code != 0 {
		t.Fatalf("explicit env file validate exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	envChecksContain(t, stdout, "env-file: valid")

	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "--env-file", explicitPath, "config", "get", "project.name"})
	if code != 0 {
		t.Fatalf("explicit env file config get exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "--env-file", explicitPath, "iam", "policy", "--role", "coordinator"})
	if code != 0 {
		t.Fatalf("explicit env file iam policy exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}

	t.Setenv("FUDGE_ENV_FILE", explicitPath)
	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "config", "validate"})
	if code != 0 {
		t.Fatalf("FUDGE_ENV_FILE validate exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	envChecksContain(t, stdout, "env-file: valid")

	badPath := filepath.Join(explicitDir, "world-readable.sh")
	if err := os.WriteFile(badPath, envData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badPath, 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "--env-file", badPath, "config", "validate"})
	if code != 2 || !strings.Contains(stdout, "0600") {
		t.Fatalf("world-readable explicit env file exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}

// Spec: CLI-002, CLI-014
func TestConfigValidateWithProcessEnvironmentSecrets(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	t.Setenv("FUDGE_ENV_FILE", "")
	t.Setenv("FUDGE_SECRETS_FROM_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	loadEnvFileIntoProcess(t, filepath.Join(dir, "env.production.sh"))
	loadEnvFileIntoProcess(t, filepath.Join(dir, "env.staging.sh"))
	t.Setenv("RESTIC_PASSWORD", "restic-password")
	t.Setenv("RESTIC_PASSWORD_PEER", "peer-repo-pass")
	t.Setenv("RESTIC_PASSWORD_DRILL", "drill-repo-pass")
	t.Setenv("RESTIC_PASSWORD_LIVE_TARGET", "live-repo-pass")
	t.Setenv("UNRELATED_SECRET", "ambient-unrelated")
	if err := os.Remove(filepath.Join(dir, "env.production.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "env.staging.sh"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "--env-from-process", "config", "validate"})
	if code != 0 {
		t.Fatalf("process env validate exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	envChecksContain(t, stdout, "env-file: process environment")

	t.Setenv("FUDGE_SECRETS_FROM_ENV", "1")
	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "config", "validate"})
	if code != 0 {
		t.Fatalf("FUDGE_SECRETS_FROM_ENV validate exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	envChecksContain(t, stdout, "env-file: process environment")

	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "--env-file", "/tmp/ignored-env.sh", "--env-from-process", "config", "validate"})
	if code != 2 || !strings.Contains(stdout, "mutually exclusive") {
		t.Fatalf("mutual exclusion exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "--env-from-process=false", "config", "validate"})
	if code != 2 {
		t.Fatalf("explicit --env-from-process=false should use missing env file: exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	t.Setenv("FUDGE_S3_WRITE_SECRET_ACCESS_KEY", "")
	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "config", "validate"})
	if code != 2 || !strings.Contains(stdout, "secrets:coordinator") {
		t.Fatalf("missing process secret exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}
