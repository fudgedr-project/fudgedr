package fudgecmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func captureMain(t *testing.T, args []string) (int, string, string) {
	t.Helper()
	oldStdout, oldStderr := os.Stdout, os.Stderr
	stdoutReader, stdoutWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderrReader, stderrWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = stdoutWriter, stderrWriter
	code := Main(args)
	_ = stdoutWriter.Close()
	_ = stderrWriter.Close()
	os.Stdout, os.Stderr = oldStdout, oldStderr
	stdoutData, _ := io.ReadAll(stdoutReader)
	stderrData, _ := io.ReadAll(stderrReader)
	return code, string(stdoutData), string(stderrData)
}

// Spec: CLI-002
func TestExtractGlobalsReadOnly(t *testing.T) {
	t.Parallel()
	values, subcommand, args, err := extractGlobals([]string{
		"--read-only", "--config", "/etc/fudge.toml", "--env", "prod", "backup-peer", "--run-id", "run-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if subcommand != "backup-peer" || len(args) != 2 || args[0] != "--run-id" || args[1] != "run-1" {
		t.Fatalf("subcommand=%q args=%v", subcommand, args)
	}
	if !hasFlag(values, "read-only") || firstValue(values, "config") != "/etc/fudge.toml" || firstValue(values, "env") != "prod" {
		t.Fatalf("globals = %v", values)
	}
}

// Spec: CLI-007, CLI-008
func TestRestoreCommandParsesAllowMajorVersionUpgrade(t *testing.T) {
	t.Parallel()
	for _, profile := range []string{config.ProfileRestore, config.ProfileRecover} {
		options, err := parseRestoreCommand([]string{
			"--run", "run-1", "--allow-unbacked", "--allow-major-version-upgrade", "--dry-run",
		}, profile)
		if err != nil {
			t.Fatalf("%s flags: %v", profile, err)
		}
		if options.RunID != "run-1" || !options.AllowUnbacked || !options.AllowMajorVersionUpgrade || !options.DryRun || options.Profile != profile {
			t.Fatalf("%s options = %+v", profile, options)
		}
		strict, err := parseRestoreCommand([]string{"--run", "run-1"}, profile)
		if err != nil || strict.AllowMajorVersionUpgrade {
			t.Fatalf("%s default allow-major-version-upgrade = %+v, %v", profile, strict, err)
		}
		if _, err := parseRestoreCommand([]string{"--allow-major-version-upgrade=maybe"}, profile); err == nil {
			t.Fatalf("%s accepted invalid allow-major-version-upgrade value", profile)
		}
	}
	if _, err := parseRestoreCommand([]string{"--allow-major-version-upgrade"}, config.ProfileRecover); err != nil {
		t.Fatalf("recover --allow-major-version-upgrade rejected: %v", err)
	}
}

// Spec: CLI-002
func TestExtractGlobalsStopsAtSubcommand(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		args    []string
		sub     string
		subArgs []string
	}{
		{
			name:    "backup-peer value looks like json global",
			args:    []string{"--config", "/c", "--env", "prod", "backup-peer", "--machine", "--json"},
			sub:     "backup-peer",
			subArgs: []string{"--machine", "--json"},
		},
		{
			name:    "result-file value looks like env global",
			args:    []string{"--config", "/c", "--env", "prod", "backup", "--result-file", "--env"},
			sub:     "backup",
			subArgs: []string{"--result-file", "--env"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertExtractGlobalsCase(t, tc.args, tc.sub, tc.subArgs)
		})
	}
	if _, _, _, err := extractGlobals([]string{"--bogus", "backup"}); err == nil {
		t.Fatal("unknown global before subcommand accepted")
	}
}

func assertExtractGlobalsCase(t *testing.T, input []string, wantSub string, wantArgs []string) {
	values, sub, args, err := extractGlobals(input)
	if err != nil {
		t.Fatal(err)
	}
	if sub != wantSub || len(args) != len(wantArgs) {
		t.Fatalf("subcommand=%q args=%v", sub, args)
	}
	for i := range args {
		if args[i] != wantArgs[i] {
			t.Fatalf("subArgs=%v want %v", args, wantArgs)
		}
	}
	if firstValue(values, "config") != "/c" || firstValue(values, "env") != "prod" {
		t.Fatalf("globals=%v", values)
	}
	if hasFlag(values, "json") {
		t.Fatalf("subcommand value consumed as global --json: %v", values)
	}
}

func TestJSONRedactionOnlyTouchesStringValues(t *testing.T) {
	secret := "987654321"
	sign.RegisterSecrets([]string{secret})
	value := map[string]any{
		secret:    "key literal must survive",
		"count":   987654321,
		"ok":      true,
		"message": "contains " + secret,
	}
	check := func(t *testing.T, raw []byte) {
		t.Helper()
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("invalid JSON after redaction: %v\n%s", err, raw)
		}
		if _, ok := payload[secret]; !ok {
			t.Fatalf("object key was redacted: %s", raw)
		}
		if payload["count"] != float64(987654321) {
			t.Fatalf("number literal was modified: %s", raw)
		}
		if payload["ok"] != true {
			t.Fatalf("boolean literal was modified: %s", raw)
		}
		if payload["message"] != "contains [REDACTED]" {
			t.Fatalf("string value was not redacted: %s", raw)
		}
	}
	var buffer bytes.Buffer
	emitJSON(&buffer, value)
	check(t, buffer.Bytes())
	path := filepath.Join(t.TempDir(), "result.json")
	if err := writeResultFile(path, value); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	check(t, data)
}

// Spec: STO-013
func TestEnsureRepoDoesNotPassNoLockToInit(t *testing.T) {
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "fudge.toml")
	configText := fmt.Sprintf(`schema = 1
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
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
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
	resticPath := filepath.Join(binDir, "restic")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %s
case "$*" in
  *" cat config"*) echo "repository does not exist" >&2; exit 1 ;;
  *" init"*) exit 0 ;;
  *) exit 0 ;;
esac
`, "'"+strings.ReplaceAll(logPath, "'", `'"'"'`)+"'")
	if err := os.WriteFile(resticPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FUDGE_RESTIC_BIN", "")
	t.Setenv("FUDGE_RESTIC_CACHE_DIR", filepath.Join(dir, "cache"))
	code, stdout, stderr := captureMain(t, []string{"--config", configPath, "--env", "production", "--env-file", envPath, "ensure-repo"})
	if code != 0 {
		t.Fatalf("ensure-repo exit = %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	initSeen := false
	for _, line := range strings.Split(string(logged), "\n") {
		if !strings.Contains(line, " init") {
			continue
		}
		initSeen = true
		if strings.Contains(line, "--no-lock") {
			t.Fatalf("restic init received --no-lock: %q", line)
		}
	}
	if !initSeen {
		t.Fatalf("restic init was not invoked:\n%s", logged)
	}
}

// Spec: CLI-001
func TestMainVersionAndTopLevelErrorRedaction(t *testing.T) {
	code, stdout, _ := captureMain(t, []string{"version"})
	if code != 0 || !strings.Contains(stdout, "fudge "+core.Version) {
		t.Fatalf("version: code=%d stdout=%q", code, stdout)
	}
	canary := "fudge-error-secret-canary-99ee"
	sign.RegisterSecrets([]string{canary})
	configPath := filepath.Join(t.TempDir(), canary, "fudge.toml")
	code, _, stderr := captureMain(t, []string{"--config", configPath, "--env", "prod", "backup"})
	if code != 2 {
		t.Fatalf("missing config exit code = %d stderr=%q", code, stderr)
	}
	if strings.Contains(stderr, canary) || !strings.Contains(stderr, "[REDACTED]") {
		t.Fatalf("stderr not redacted: %q", stderr)
	}
}
