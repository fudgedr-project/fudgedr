package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
)

func replaceScaffoldEnvValues(t *testing.T, path string, replacements map[string]string) {
	t.Helper()
	content := readTestFile(t, path)
	for old, replacement := range replacements {
		if !strings.Contains(content, old) {
			t.Fatalf("scaffold env %s missing %q:\n%s", path, old, content)
		}
		content = strings.ReplaceAll(content, old, replacement)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeFakeSSH(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "ssh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

const fakeLiveDrillSSH = `dest=""
cmd=""
seen=0
for arg in "$@"; do
  if [ "$seen" -eq 1 ]; then
    if [ -z "$dest" ]; then dest="$arg"; else cmd="$arg"; fi
  elif [ "$arg" = "--" ]; then
    seen=1
  fi
done
case "$cmd" in
  *"id -u"*) printf '0\n' ;;
  *"/etc/machine-id"*)
    case "$dest" in
      *203.0.113.30*) printf 'machine-id-live\n' ;;
      *) printf 'machine-id-%s\n' "$dest" ;;
    esac ;;
  *"/var/lib/uncloud/machine.json"*)
    case "$dest" in
      *203.0.113.30*) printf '{"Name":"app-production-live-1"}\n' ;;
      *) printf '{"Name":"app-production-1"}\n' ;;
    esac ;;
  *"live-drill"*) printf '{"dry_run":true,"profile":"restore","success":true}\n' ;;
  *) printf '{}\n' ;;
esac
`

// Spec: CLI-017
func TestScaffoldOnlyLiveTargetEndToEndConfigValidateAndDrillDryRun(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	t.Setenv("FUDGE_ENV_FILE", "")
	t.Setenv("FUDGE_SECRETS_FROM_ENV", "")
	dir := t.TempDir()
	code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app"})
	if code != 0 || stderr != "" {
		t.Fatalf("base scaffold exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	envPath := filepath.Join(dir, "env.production.sh")
	replaceScaffoldEnvValues(t, envPath, map[string]string{
		`FUDGE_S3_WRITE_ACCESS_KEY_ID=""`:        `FUDGE_S3_WRITE_ACCESS_KEY_ID="write-key"`,
		`FUDGE_S3_WRITE_SECRET_ACCESS_KEY=""`:    `FUDGE_S3_WRITE_SECRET_ACCESS_KEY="write-secret"`,
		`FUDGE_S3_PEER_ACCESS_KEY_ID=""`:         `FUDGE_S3_PEER_ACCESS_KEY_ID="peer-key"`,
		`FUDGE_S3_PEER_SECRET_ACCESS_KEY=""`:     `FUDGE_S3_PEER_SECRET_ACCESS_KEY="peer-secret"`,
		`FUDGE_S3_READONLY_ACCESS_KEY_ID=""`:     `FUDGE_S3_READONLY_ACCESS_KEY_ID="read-key"`,
		`FUDGE_S3_READONLY_SECRET_ACCESS_KEY=""`: `FUDGE_S3_READONLY_SECRET_ACCESS_KEY="read-secret"`,
		`RESTIC_PASSWORD=""`:                     `RESTIC_PASSWORD="restic-password"`,
		`RESTIC_PASSWORD_PEER=""`:                `RESTIC_PASSWORD_PEER="peer-repo-pass"`,
		`RESTIC_PASSWORD_DRILL=""`:               `RESTIC_PASSWORD_DRILL="drill-repo-pass"`,
	})
	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app", "--only-live-target"})
	if code != 0 || stderr != "" {
		t.Fatalf("only-live-target exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	productionOverlay := readTestFile(t, filepath.Join(dir, "fudge.production.toml"))
	for _, want := range []string{`live_context = "app-production-live"`, `live_every = "90d"`} {
		if !strings.Contains(productionOverlay, want) {
			t.Fatalf("production overlay missing %q:\n%s", want, productionOverlay)
		}
	}
	liveEnvPath := filepath.Join(dir, "env.production-live.sh")
	replaceScaffoldEnvValues(t, liveEnvPath, map[string]string{
		`FUDGE_S3_ACCESS_KEY_ID=""`:     `FUDGE_S3_ACCESS_KEY_ID="live-key"`,
		`FUDGE_S3_SECRET_ACCESS_KEY=""`: `FUDGE_S3_SECRET_ACCESS_KEY="live-secret"`,
		`RESTIC_PASSWORD=""`:            `RESTIC_PASSWORD="live-repo-pass"`,
	})
	configPath := filepath.Join(dir, "fudge.toml")
	validateCode, validateOut, validateErr := captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "config", "validate",
	})
	if validateCode != 0 {
		t.Fatalf("scaffold config validate exit=%d stdout=%s stderr=%s", validateCode, validateOut, validateErr)
	}
	sshDir := writeFakeSSH(t, fakeLiveDrillSSH)
	t.Setenv("PATH", sshDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	drillCode, drillOut, drillErr := captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "drill", "live", "--dry-run",
	})
	if drillCode != 0 {
		t.Fatalf("drill live --dry-run exit=%d stdout=%s stderr=%s", drillCode, drillOut, drillErr)
	}
	payload := decodeEnvelope(t, drillOut)
	if payload["ok"] != true || payload["command"] != "drill live" {
		t.Fatalf("drill live --dry-run envelope = %s", drillOut)
	}
}

func writeOpEnvFixture(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	envPath := filepath.Join(dir, "env.production.sh")
	content := readTestFile(t, envPath)
	for old, replacement := range map[string]string{
		`FUDGE_S3_WRITE_ACCESS_KEY_ID="write-key"`:          `FUDGE_S3_WRITE_ACCESS_KEY_ID="op://vault/item/write-key"`,
		`FUDGE_S3_WRITE_SECRET_ACCESS_KEY="write-secret"`:   `FUDGE_S3_WRITE_SECRET_ACCESS_KEY="op://vault/item/write-secret"`,
		`FUDGE_S3_READONLY_ACCESS_KEY_ID="read-key"`:        `FUDGE_S3_READONLY_ACCESS_KEY_ID="op://vault/item/read-key"`,
		`FUDGE_S3_READONLY_SECRET_ACCESS_KEY="read-secret"`: `FUDGE_S3_READONLY_SECRET_ACCESS_KEY="op://vault/item/read-secret"`,
		`RESTIC_PASSWORD="restic-password"`:                 `RESTIC_PASSWORD="op://vault/item/restic-password"`,
	} {
		content = strings.ReplaceAll(content, old, replacement)
	}
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, configPath
}

// Spec: CLI-015, CLI-008
func TestConfigGetAndRecoverPlanUseLazySecretResolution(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	t.Setenv("FUDGE_ENV_FILE", "")
	t.Setenv("FUDGE_SECRETS_FROM_ENV", "")
	dir, configPath := writeOpEnvFixture(t)
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "op-called")
	if err := os.WriteFile(filepath.Join(binDir, "op"), []byte("#!/bin/sh\n: > "+marker+"\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "config", "get", "--raw"})
	if code != 0 {
		t.Fatalf("config get with op:// exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("config get invoked op provider: %v", err)
	}
	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "recover", "--plan"})
	if code != 0 {
		t.Fatalf("recover --plan with op:// exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("recover --plan invoked op provider: %v", err)
	}

	explicitEnv := filepath.Join(dir, "explicit-op.sh")
	if err := os.WriteFile(explicitEnv, []byte("RESTIC_PASSWORD=\"op://vault/item/restic-password\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "--env-file", explicitEnv, "config", "get", "project.name",
	})
	if code != 0 {
		t.Fatalf("explicit env-file lazy config get exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	missingEnv := filepath.Join(dir, "missing-env.sh")
	code, stdout, _ = captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "--env-file", missingEnv, "config", "get", "project.name",
	})
	if code != 2 || !strings.Contains(stdout, "env-file") {
		t.Fatalf("explicit missing env-file exit=%d stdout=%s", code, stdout)
	}
	t.Setenv("FUDGE_S3_WRITE_ACCESS_KEY_ID", "op://vault/item/process-write-key")
	t.Setenv("FUDGE_S3_WRITE_SECRET_ACCESS_KEY", "op://vault/item/process-write-secret")
	t.Setenv("RESTIC_PASSWORD", "op://vault/item/process-restic-password")
	code, stdout, stderr = captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "--env-from-process", "config", "get", "project.name",
	})
	if code != 0 {
		t.Fatalf("process env lazy config get exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("lazy config get variants invoked op provider: %v", err)
	}
}

// Spec: CLI-014, CLI-015
func TestConfigGetAlignsComposeValidationWithValidate(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services:\n  db:\n    image: postgres:16\n  web:\n    image: nginx:latest\n    volumes:\n      - undeclared:/data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range [][]string{
		{"--json", "--env", "production", "--config", configPath, "config", "validate"},
		{"--json", "--env", "production", "--config", configPath, "config", "get"},
	} {
		code, stdout, _ := captureMain(t, command)
		if code != 2 {
			t.Fatalf("%v exit=%d want 2; stdout=%s", command, code, stdout)
		}
		payload := decodeEnvelope(t, stdout)
		errorPayload, _ := payload["error"].(map[string]any)
		if errorPayload["code"] != "usage_error" || !strings.Contains(errorPayload["message"].(string), "compose") {
			t.Fatalf("%v error = %s", command, stdout)
		}
	}
}

// Spec: CLI-002
func TestEnvFromProcessOverridesInheritedEnvFile(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	t.Setenv("FUDGE_SECRETS_FROM_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	envPath := filepath.Join(dir, "env.production.sh")
	loadEnvFileIntoProcess(t, envPath)
	t.Setenv("RESTIC_PASSWORD_LIVE_TARGET", "live-repo-pass")
	t.Setenv("FUDGE_S3_ACCESS_KEY_ID", "live-key")
	t.Setenv("FUDGE_S3_SECRET_ACCESS_KEY", "live-secret")
	if err := os.Remove(envPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FUDGE_ENV_FILE", filepath.Join(dir, "missing-inherited.sh"))
	code, stdout, stderr := captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "--env-from-process", "config", "validate",
	})
	if code != 0 {
		t.Fatalf("inherited FUDGE_ENV_FILE with --env-from-process exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	envChecksContain(t, stdout, "env-file: process environment")
	code, stdout, _ = captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "--env-file", envPath, "--env-from-process", "config", "validate",
	})
	if code != 2 || !strings.Contains(stdout, "FUDGE_ENV_FILE") || !strings.Contains(stdout, "mutually exclusive") {
		t.Fatalf("explicit conflict exit=%d stdout=%s", code, stdout)
	}
}

// Spec: CLI-008
func TestRecoverPlanRejectsSkipPreflight(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	for _, args := range [][]string{
		{"--env", "production", "recover", "--plan", "--skip-preflight"},
		{"--env", "production", "recover", "--plan", "--dry-run", "--skip-preflight"},
	} {
		code, _, stderr := captureMain(t, args)
		if code != 2 || !strings.Contains(stderr, "skip-preflight") {
			t.Fatalf("%v exit=%d stderr=%q", args, code, stderr)
		}
	}
}

// Spec: CLI-002, CLI-018
func TestFlagParsingTerminatorAndFlagValuesNotHelp(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	globals, remaining, err := extractGlobals([]string{"status", "--", "--env", "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if globals.EnvName != "" || strings.Join(remaining, " ") != "status -- --env prod" {
		t.Fatalf("terminator globals=%+v remaining=%v", globals, remaining)
	}
	set := newFlagSet(nil, []string{"name"})
	set.maxPositionals = 2
	if err := set.parse([]string{"--", "--name", "--help"}); err != nil {
		t.Fatalf("parse after --: %v", err)
	}
	if len(set.positionals) != 2 || set.positionals[0] != "--name" || set.positionals[1] != "--help" || set.bool("name") {
		t.Fatalf("positionals after -- = %v parsed=%v", set.positionals, set.parsed)
	}
	path, raw, lines, err := parseConfigGetArgs([]string{"--", "--raw"})
	if err != nil || path != "--raw" || raw || lines {
		t.Fatalf("config get -- --raw = path=%q raw=%v lines=%v err=%v", path, raw, lines, err)
	}
	for _, args := range [][]string{
		{"--env", "--help"},
		{"--env", "production", "restore", "--map", "--help"},
	} {
		code, stdout, _ := captureMain(t, args)
		if code == 0 || strings.Contains(stdout, "usage: fudgectl") {
			t.Fatalf("%v treated flag value as help: exit=%d stdout=%q", args, code, stdout)
		}
	}
	code, stdout, _ := captureMain(t, []string{"--env", "production", "restore", "--", "--help"})
	if code != 2 || strings.Contains(stdout, "usage: fudgectl") {
		t.Fatalf("restore -- --help exit=%d stdout=%q", code, stdout)
	}
}

// Spec: CLI-018
func TestHelpRejectsUnknownTargetsWithExitTwo(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	for _, args := range [][]string{
		{"help", "--version"},
		{"help", "unknown"},
		{"--json", "help", "unknown"},
		{"backup", "--help"},
		{"bogus", "--help"},
	} {
		code, stdout, stderr := captureMain(t, args)
		if code != 2 {
			t.Fatalf("%v exit=%d want 2; stdout=%s stderr=%s", args, code, stdout, stderr)
		}
	}
	code, stdout, stderr := captureMain(t, []string{"help", "restore"})
	if code != 0 || stderr != "" || !strings.Contains(stdout, "--yes") {
		t.Fatalf("help restore exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestBackupListLimitZeroShortCircuitsRuntime(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	code, stdout, stderr := captureMain(t, []string{
		"--json", "--env", "production", "--config", filepath.Join(t.TempDir(), "missing.toml"), "backup", "list", "--limit", "0",
	})
	if code != 0 {
		t.Fatalf("backup list --limit 0 without config exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	payload := decodeEnvelope(t, stdout)
	data, _ := payload["data"].(map[string]any)
	runs, ok := data["runs"].([]any)
	if !ok || len(runs) != 0 {
		t.Fatalf("runs = %v", data["runs"])
	}
	for _, args := range [][]string{
		{"--json", "--env", "production", "backup", "list", "--limit", "0", "--status", "bogus"},
		{"--json", "--env", "production", "backup", "list", "--limit", "0", "--since", "bogus"},
		{"--json", "--env", "production", "backup", "list", "--limit", "-1"},
	} {
		code, stdout, _ := captureMain(t, args)
		if code != 2 {
			t.Fatalf("%v exit=%d want 2; stdout=%s", args, code, stdout)
		}
	}
}

func TestBackupListSinceExcludesEmptyStartedAt(t *testing.T) {
	t.Parallel()
	runs := []operator.BackupListEntry{
		{RunID: "empty", Status: "committed", StartedAt: ""},
		{RunID: "bad", Status: "committed", StartedAt: "not-a-time"},
		{RunID: "old", Status: "committed", StartedAt: "2026-01-01T00:00:00Z"},
		{RunID: "new", Status: "committed", StartedAt: "2026-01-03T00:00:00Z"},
	}
	since := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	got := filterBackupListRunsWithLimit(runs, 0, false, "", since)
	if len(got) != 1 || got[0].RunID != "new" {
		t.Fatalf("since filter = %+v", got)
	}
	all := filterBackupListRunsWithLimit(runs, 0, false, "", time.Time{})
	if len(all) != 4 {
		t.Fatalf("no-since filter = %+v", all)
	}
}
