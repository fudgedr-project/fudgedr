package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// Spec: CLI-019
func TestMutationYesFlagParsing(t *testing.T) {
	t.Parallel()
	restore, yes, err := parseRestoreInvocation("restore", []string{"--run", "run-1", "--yes"})
	if err != nil || !yes || restore.RunID != "run-1" {
		t.Fatalf("restore --yes = %+v %v %v", restore, yes, err)
	}
	recoverOptions, yes, err := parseRestoreInvocation("restore", []string{"--yes=false"})
	if err != nil || yes || recoverOptions.RunID != "" {
		t.Fatalf("restore --yes=false = %+v %v %v", recoverOptions, yes, err)
	}
	live, yes, err := parseLiveDrillInvocation([]string{"--yes"})
	if err != nil || !yes {
		t.Fatalf("live drill --yes = %+v %v %v", live, yes, err)
	}
	prune, yes, err := parsePruneInvocation([]string{"--yes"})
	if err != nil || !yes || prune.DryRun {
		t.Fatalf("prune --yes = %+v %v %v", prune, yes, err)
	}
}

// Spec: CLI-021, RST-017
func TestExtractAndComponentFlagParsing(t *testing.T) {
	t.Parallel()
	restore, yes, err := parseRestoreInvocation("restore", []string{"--component", "db,data", "--component", "extra", "--yes"})
	if err != nil || !yes || strings.Join(restore.Components, ",") != "db,data,extra" {
		t.Fatalf("component restore parse = %+v %v %v", restore, yes, err)
	}
	if _, _, err := parseRestoreInvocation("restore", []string{"--component", ""}); err == nil {
		t.Fatal("empty --component accepted")
	}
	toDir := filepath.Join(t.TempDir(), "out")
	options, err := parseExtractOptions([]string{"--component", "db", "--to-dir", toDir, "--run", "run-1"})
	if err != nil || options.Component != "db" || options.ToDir != toDir || options.RunID != "run-1" {
		t.Fatalf("extract parse = %+v err=%v", options, err)
	}
	if _, err := parseExtractOptions([]string{"--component", "db"}); err == nil || !strings.Contains(err.Error(), "--to-dir") {
		t.Fatalf("extract missing --to-dir error = %v", err)
	}
	if _, err := parseExtractOptions([]string{"--to-dir", toDir}); err == nil || !strings.Contains(err.Error(), "--component") {
		t.Fatalf("extract missing --component error = %v", err)
	}
	if !strings.Contains(commandHelp("extract"), "--to-dir") {
		t.Fatal("extract help missing --to-dir")
	}
}

// Spec: CLI-019
func TestNonInteractiveDestructiveCommandsRequireYes(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	oldTerminal := terminalInteractive
	terminalInteractive = func() bool { return false }
	t.Cleanup(func() { terminalInteractive = oldTerminal })
	cases := [][]string{
		{"restore"},
		{"recover"},
		{"prune"},
		{"drill", "live"},
	}
	for _, commandArgs := range cases {
		args := append([]string{"--json", "--env", "production", "--config", "fudge.toml"}, commandArgs...)
		code, stdout, stderr := captureMain(t, args)
		if code != 2 {
			t.Fatalf("%v exit=%d want 2; stdout=%s stderr=%s", commandArgs, code, stdout, stderr)
		}
		payload := decodeEnvelope(t, stdout)
		errorPayload, _ := payload["error"].(map[string]any)
		message, _ := errorPayload["message"].(string)
		if errorPayload["code"] != "usage_error" || !strings.Contains(message, "--yes") {
			t.Fatalf("%v error = %s", commandArgs, stdout)
		}
	}
}

// Spec: CLI-019, PROV-015
func TestSyncForgetUnreachableHostRequiresConfirmationAndRejectsDryRun(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	oldTerminal := terminalInteractive
	terminalInteractive = func() bool { return false }
	t.Cleanup(func() { terminalInteractive = oldTerminal })
	oldRead := readConfirmation
	readConfirmation = func() (string, error) {
		t.Fatal("confirmation prompted unexpectedly")
		return "", nil
	}
	t.Cleanup(func() { readConfirmation = oldRead })
	missingConfig := filepath.Join(t.TempDir(), "missing.toml")
	code, stdout, stderr := captureMain(t, []string{
		"--json", "--env", "production", "--config", missingConfig,
		"sync", "--forget-unreachable-host", "host-old",
	})
	if code != 2 || !strings.Contains(stdout, "--yes") || !strings.Contains(stdout, "usage_error") {
		t.Fatalf("non-interactive forget exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = captureMain(t, []string{
		"--json", "--env", "production", "--config", missingConfig,
		"sync", "--dry-run", "--forget-unreachable-host", "host-old", "--yes",
	})
	if code != 2 || !strings.Contains(stdout, "dry-run") || !strings.Contains(stdout, "usage_error") {
		t.Fatalf("dry-run forget exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	code, stdout, _ = captureMain(t, []string{
		"--json", "--env", "production", "--config", missingConfig,
		"sync", "--forget-unreachable-host", "host-old", "--forget-unreachable-host", "host-old", "--yes",
	})
	if code != 2 || !strings.Contains(stdout, "duplicate") || !strings.Contains(stdout, "usage_error") {
		t.Fatalf("duplicate forget exit=%d stdout=%s", code, stdout)
	}
}

// Spec: CLI-019, PROV-015
func TestSyncForgetUnreachableHostInteractivePromptDecline(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	oldTerminal := terminalInteractive
	terminalInteractive = func() bool { return true }
	t.Cleanup(func() { terminalInteractive = oldTerminal })
	oldRead := readConfirmation
	readConfirmation = func() (string, error) { return "n\n", nil }
	t.Cleanup(func() { readConfirmation = oldRead })
	code, stdout, stderr := captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath,
		"sync", "--forget-unreachable-host", "host-old",
	})
	if code != 1 || !strings.Contains(stdout, "confirmation declined") {
		t.Fatalf("declined forget exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	for _, want := range []string{"forget unreachable host(s): host-old", "rotate S3 access keys"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("confirmation stderr missing %q:\n%s", want, stderr)
		}
	}
}

// Spec: CLI-019
func TestDryRunDoesNotRequireYesOrPrompt(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	oldTerminal := terminalInteractive
	terminalInteractive = func() bool { return false }
	t.Cleanup(func() { terminalInteractive = oldTerminal })
	oldRead := readConfirmation
	readConfirmation = func() (string, error) {
		t.Fatal("dry-run prompted for confirmation")
		return "", nil
	}
	t.Cleanup(func() { readConfirmation = oldRead })
	code, stdout, _ := captureMain(t, []string{
		"--json", "--env", "production", "--config", filepath.Join(t.TempDir(), "missing.toml"),
		"restore", "--dry-run",
	})
	if code != 2 {
		t.Fatalf("dry-run missing config exit=%d stdout=%s", code, stdout)
	}
	payload := decodeEnvelope(t, stdout)
	errorPayload, _ := payload["error"].(map[string]any)
	message, _ := errorPayload["message"].(string)
	if strings.Contains(message, "requires --yes") {
		t.Fatalf("dry-run gated on --yes: %s", stdout)
	}
	if err := confirmMutation("restore", globalOptions{EnvName: "production", ConfigPath: "fudge.toml"}, true, false, nil, ""); err != nil {
		t.Fatalf("dry-run confirmMutation error: %v", err)
	}
}

// Spec: CLI-019
func TestInteractiveConfirmationShowsSummaryAndHandlesAnswers(t *testing.T) {
	canary := "cli-confirm-secret-canary-77aa"
	sign.RegisterSecrets([]string{canary})
	rt := &core.Runtime{
		EnvName:    "production",
		ConfigPath: "/etc/fudge/" + canary + "/fudge.toml",
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "app"},
			Hosts: map[string]config.HostConfig{
				"host-b": {SSH: "root@10.0.0.11"},
				"host-a": {SSH: "root@10.0.0.10"},
			},
			Drivers: map[string]config.DriverConfig{
				"db":   {Type: "postgres", Host: "host-a"},
				"data": {Type: "volume", Host: "host-b"},
			},
		},
	}
	globals := globalOptions{EnvName: "production", ConfigPath: "/etc/fudge/fudge.toml"}
	oldRead := readConfirmation
	t.Cleanup(func() { readConfirmation = oldRead })
	answers := []string{"n\n", "\n", "no\n"}
	for _, answer := range answers {
		readConfirmation = func() (string, error) { return answer, nil }
		_, stderr := captureStderr(t, func() {
			if err := confirmMutation("restore", globals, false, false, rt, "run-1"); err == nil ||
				!strings.Contains(err.Error(), "declined") {
				t.Fatalf("answer %q error = %v", answer, err)
			}
		})
		for _, want := range []string{
			"confirmation required", "command: restore", "env: production",
			"config: /etc/fudge/[REDACTED]/fudge.toml", "project: app", "run: run-1",
			"hosts: host-a, host-b", "components: data, db", "Proceed? [y/N]:",
		} {
			if !strings.Contains(stderr, want) {
				t.Fatalf("prompt missing %q:\n%s", want, stderr)
			}
		}
		if strings.Contains(stderr, canary) || !strings.Contains(stderr, "[REDACTED]") {
			t.Fatalf("prompt not redacted:\n%s", stderr)
		}
	}
	for _, answer := range []string{"y\n", "YES\n", " Yes \n"} {
		readConfirmation = func() (string, error) { return answer, nil }
		_, stderr := captureStderr(t, func() {
			if err := confirmMutation("restore", globals, false, false, rt, "run-1"); err != nil {
				t.Fatalf("answer %q error = %v", answer, err)
			}
		})
		if !strings.Contains(stderr, "Proceed? [y/N]: ") {
			t.Fatalf("accepted answer %q did not prompt:\n%s", answer, stderr)
		}
	}
}

// Spec: CLI-019
func TestConfirmMutationJSONYesSuppressesStderr(t *testing.T) {
	globals := globalOptions{EnvName: "production", ConfigPath: "/etc/fudge/fudge.toml", JSON: true}
	_, stderr := captureStderr(t, func() {
		if err := confirmMutation("prune", globals, false, true, nil, ""); err != nil {
			t.Fatalf("confirmMutation: %v", err)
		}
	})
	if stderr != "" {
		t.Fatalf("json --yes confirmation wrote stderr: %q", stderr)
	}
}

func TestVerifyTextIncludesCheckedCounts(t *testing.T) {
	out := captureStdout(t, func() {
		printVerifyText(&backup.VerifyResult{RecordsOK: true, RepositoryOK: true, SnapshotsOK: true, CheckedRuns: 2, CheckedSnapshots: 5})
	})
	for _, want := range []string{"verify: records=true", "checked_runs=2", "checked_snapshots=5"} {
		if !strings.Contains(out, want) {
			t.Fatalf("verify text missing %q: %q", want, out)
		}
	}
}

// Spec: CLI-020
func TestProgressOnlyInHumanModeAndRedacted(t *testing.T) {
	canary := "cli-progress-secret-canary-55bb"
	sign.RegisterSecrets([]string{canary})
	_, stderr := captureStderr(t, func() {
		emitProgress("restore", globalOptions{}, "starting restore for "+canary)
	})
	if stderr != "fudgectl: restore: starting restore for [REDACTED]\n" {
		t.Fatalf("human progress stderr = %q", stderr)
	}
	_, jsonStderr := captureStderr(t, func() {
		emitProgress("restore", globalOptions{JSON: true}, "starting restore")
	})
	if jsonStderr != "" {
		t.Fatalf("json mode emitted progress: %q", jsonStderr)
	}
	if got := progressMessage(true, "starting prune"); got != "starting prune (dry-run)" {
		t.Fatalf("dry-run progress message = %q", got)
	}
}

type scaffoldTestPaths struct {
	config    string
	overlay   string
	envFile   string
	publicKey string
	compose   string
	gitignore string
}

// Spec: CLI-017
func TestScaffoldJSONGeneratesStarterFiles(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := filepath.Join(t.TempDir(), "starter")
	code, stdout, stderr := captureMain(t, []string{
		"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "myapp",
	})
	if code != 0 || stderr != "" {
		t.Fatalf("scaffold exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	data, publicKey := assertScaffoldJSONData(t, stdout, dir)
	paths := scaffoldTestPathsFromData(t, data)
	assertScaffoldFileModes(t, paths)
	assertScaffoldConfigContent(t, paths, publicKey)
	assertScaffoldKeyContent(t, paths, publicKey, stdout)
}

func assertScaffoldJSONData(t *testing.T, stdout, dir string) (map[string]any, string) {
	t.Helper()
	payload := decodeEnvelope(t, stdout)
	if payload["command"] != "scaffold" || payload["ok"] != true {
		t.Fatalf("scaffold envelope = %s", stdout)
	}
	data, _ := payload["data"].(map[string]any)
	if data["project"] != "myapp" || data["env"] != "production" || data["dir"] != dir {
		t.Fatalf("scaffold data = %v", data)
	}
	publicKey, _ := data["public_key"].(string)
	if publicKey == "" || data["private_key"] != nil {
		t.Fatalf("scaffold key data = %s", stdout)
	}
	files, _ := data["files"].([]any)
	if len(files) != 6 {
		t.Fatalf("scaffold files = %v", data["files"])
	}
	steps, _ := data["next_steps"].([]any)
	if len(steps) == 0 {
		t.Fatalf("scaffold next_steps missing: %s", stdout)
	}
	joinedSteps := ""
	for _, step := range steps {
		text, _ := step.(string)
		joinedSteps += text + "\n"
		if strings.Contains(text, "re-run scaffold") {
			t.Fatalf("scaffold next_steps suggests re-running scaffold over existing files: %q", text)
		}
	}
	ordered := []string{
		"config validate", "iam policy --role coordinator", " init", " sync", " doctor", "backup run", "drill offline",
	}
	last := -1
	for _, want := range ordered {
		index := strings.Index(joinedSteps, want)
		if index < 0 || index <= last {
			t.Fatalf("scaffold next_steps missing or out-of-order %q: %q", want, joinedSteps)
		}
		last = index
	}
	if !strings.Contains(joinedSteps, "--only-live-target") || !strings.Contains(joinedSteps, "--project myapp") {
		t.Fatalf("scaffold next_steps missing --only-live-target/--project guidance: %q", joinedSteps)
	}
	return data, publicKey
}

func scaffoldTestPathsFromData(t *testing.T, data map[string]any) scaffoldTestPaths {
	t.Helper()
	return scaffoldTestPaths{
		config:    data["config_path"].(string),
		overlay:   data["overlay_path"].(string),
		envFile:   data["env_file_path"].(string),
		publicKey: data["public_key_path"].(string),
		compose:   data["compose_path"].(string),
		gitignore: data["gitignore_path"].(string),
	}
}

func assertScaffoldFileModes(t *testing.T, paths scaffoldTestPaths) {
	t.Helper()
	for path, wantMode := range map[string]os.FileMode{
		paths.config:    0o644,
		paths.overlay:   0o644,
		paths.envFile:   0o600,
		paths.publicKey: 0o644,
		paths.compose:   0o644,
		paths.gitignore: 0o644,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm() != wantMode {
			t.Fatalf("%s mode = %04o, want %04o", path, info.Mode().Perm(), wantMode)
		}
	}
}

func assertScaffoldConfigContent(t *testing.T, paths scaffoldTestPaths, publicKey string) {
	t.Helper()
	baseContent := readTestFile(t, paths.config)
	if !strings.Contains(baseContent, `name = "myapp"`) || !strings.Contains(baseContent, publicKey) {
		t.Fatalf("base config missing project/public key:\n%s", baseContent)
	}
	overlayContent := readTestFile(t, paths.overlay)
	if !strings.Contains(overlayContent, `uncloud_context = "myapp-production"`) ||
		!strings.Contains(overlayContent, `coordinator = "myapp-production-1"`) {
		t.Fatalf("overlay config = %s", overlayContent)
	}
}

func assertScaffoldKeyContent(t *testing.T, paths scaffoldTestPaths, publicKey, stdout string) {
	t.Helper()
	envContent := readTestFile(t, paths.envFile)
	privateKey := envSigningPrivateKey(t, envContent)
	if strings.Contains(stdout, privateKey) {
		t.Fatalf("scaffold stdout leaked private key: %s", stdout)
	}
	parsedPrivateKey, err := sign.ParsePrivateKey(privateKey)
	if err != nil {
		t.Fatalf("parse scaffold private key: %v", err)
	}
	if sign.PublicKeyBase64(parsedPrivateKey) != publicKey {
		t.Fatal("scaffold public key does not match private key")
	}
	if got := strings.TrimSpace(readTestFile(t, paths.publicKey)); got != publicKey {
		t.Fatalf("public key file = %q, want %q", got, publicKey)
	}
	if !strings.Contains(envContent, `RESTIC_PASSWORD=""`) {
		t.Fatalf("env template missing RESTIC_PASSWORD placeholder:\n%s", envContent)
	}
	envName := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(paths.envFile), "env."), ".sh")
	if _, err := os.Stat(filepath.Join(filepath.Dir(paths.config), "fudge."+envName+".signing.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scaffold wrote a separate signing key file: %v", err)
	}
	if ignore := readTestFile(t, paths.gitignore); !strings.Contains(ignore, "env.*.sh") || !strings.Contains(ignore, ".signing.key") {
		t.Fatalf(".gitignore = %q", ignore)
	}
}

func envSigningPrivateKey(t *testing.T, content string) string {
	t.Helper()
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "FUDGE_SIGNING_PRIVATE_KEY=") {
			value := strings.TrimPrefix(line, "FUDGE_SIGNING_PRIVATE_KEY=")
			unquoted, err := strconv.Unquote(value)
			if err != nil {
				t.Fatalf("parse FUDGE_SIGNING_PRIVATE_KEY %q: %v", value, err)
			}
			return unquoted
		}
	}
	t.Fatal("env file missing FUDGE_SIGNING_PRIVATE_KEY")
	return ""
}

// Spec: CLI-017
func TestScaffoldDefaultsToExampleProjectAndTextOutput(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	code, stdout, stderr := captureMain(t, []string{"--env", "staging", "scaffold", "--dir", dir})
	if code != 0 || stderr != "" {
		t.Fatalf("scaffold exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"scaffold: project=example env=staging dir=" + dir,
		"created: " + filepath.Join(dir, "fudge.toml"),
		"created: " + filepath.Join(dir, "fudge.staging.toml"),
		"created: " + filepath.Join(dir, "env.staging.sh"),
		"created: " + filepath.Join(dir, "compose.yaml"),
		"created: " + filepath.Join(dir, ".gitignore"),
		"public_key: ",
		"next steps:",
		"config validate",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("scaffold text missing %q:\n%s", want, stdout)
		}
	}
	privateKey := envSigningPrivateKey(t, readTestFile(t, filepath.Join(dir, "env.staging.sh")))
	if strings.Contains(stdout, privateKey) {
		t.Fatalf("scaffold text leaked private key:\n%s", stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "fudge.staging.signing.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scaffold wrote separate signing key file: %v", err)
	}
	if !strings.Contains(readTestFile(t, filepath.Join(dir, "fudge.toml")), `name = "example"`) {
		t.Fatal("default project name not applied")
	}
}

// Spec: CLI-017
func TestScaffoldRefusesToOverwriteExistingFiles(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	existing := filepath.Join(dir, "fudge.toml")
	if err := os.WriteFile(existing, []byte("original = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := captureMain(t, []string{
		"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app",
	})
	if code != 2 {
		t.Fatalf("scaffold overwrite exit=%d stdout=%s", code, stdout)
	}
	payload := decodeEnvelope(t, stdout)
	errorPayload, _ := payload["error"].(map[string]any)
	message, _ := errorPayload["message"].(string)
	if errorPayload["code"] != "usage_error" || !strings.Contains(message, "already exists") {
		t.Fatalf("scaffold overwrite error = %s", stdout)
	}
	if got := readTestFile(t, existing); got != "original = true\n" {
		t.Fatalf("existing fudge.toml modified: %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "fudge.toml" {
		t.Fatalf("scaffold left partial files: %v", entries)
	}
}

// Spec: CLI-017
func TestScaffoldRejectsInvalidNames(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	cases := []struct {
		name string
		args []string
	}{
		{"invalid project", []string{"--json", "--env", "production", "scaffold", "--dir", t.TempDir(), "--project", "Bad Name"}},
		{"path project", []string{"--json", "--env", "production", "scaffold", "--dir", t.TempDir(), "--project", "../escape"}},
		{"long project", []string{"--json", "--env", "production", "scaffold", "--dir", t.TempDir(), "--project", strings.Repeat("a", 33)}},
		{"invalid env", []string{"--json", "--env", "Bad Env", "scaffold", "--dir", t.TempDir()}},
		{"missing project value", []string{"--json", "--env", "production", "scaffold", "--project"}},
	}
	for _, tc := range cases {
		code, stdout, _ := captureMain(t, tc.args)
		if code != 2 {
			t.Fatalf("%s exit=%d want 2; stdout=%s", tc.name, code, stdout)
		}
		payload := decodeEnvelope(t, stdout)
		errorPayload, _ := payload["error"].(map[string]any)
		if errorPayload["code"] != "usage_error" {
			t.Fatalf("%s error = %s", tc.name, stdout)
		}
	}
	dir := t.TempDir()
	code, stdout, _ := captureMain(t, []string{
		"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "Bad Name",
	})
	if code != 2 {
		t.Fatalf("invalid project exit=%d stdout=%s", code, stdout)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("invalid project created files: %v", entries)
	}
}

// Spec: CLI-018
func TestCommandHelpMatchesDeclarativeFlagMetadata(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	flagTokenPattern := regexp.MustCompile(`--[a-z0-9-]+`)
	seen := map[string]bool{}
	for _, spec := range commandSpecs {
		if spec.Name == "" || strings.TrimSpace(spec.Summary) == "" {
			t.Fatalf("command spec missing name or summary: %+v", spec)
		}
		if seen[spec.Name] {
			t.Fatalf("duplicate command spec %q", spec.Name)
		}
		seen[spec.Name] = true

		parsed, rest, err := parseCommand(strings.Fields(spec.Name))
		if err != nil || parsed != spec.Name || len(rest) != 0 {
			t.Fatalf("parseCommand(%q) = %q %v %v", spec.Name, parsed, rest, err)
		}
		help := commandHelp(spec.Name)
		if !strings.Contains(help, "usage: fudgectl [--config <path>] [--env <env>]") || !strings.Contains(help, spec.Name) || !strings.Contains(help, spec.Summary) {
			t.Fatalf("help for %q missing usage/name/summary:\n%s", spec.Name, help)
		}
		allowed := map[string]bool{"config": true, "env": true, "env-file": true, "env-from-process": true, "json": true, "help": true}
		set := flagSetFor(spec.Name)
		for _, flag := range spec.Flags {
			allowed[flag.Name] = true
			if !strings.Contains(help, "--"+flag.Name) || !strings.Contains(help, flag.Description) {
				t.Fatalf("help for %q missing registered flag --%s or description:\n%s", spec.Name, flag.Name, help)
			}
			if flag.Default != "" && !strings.Contains(help, `default "`+flag.Default+`"`) {
				t.Fatalf("help for %q missing default %q for --%s:\n%s", spec.Name, flag.Default, flag.Name, help)
			}
			args := []string{"--" + flag.Name}
			if flag.Kind == valueFlag {
				args = append(args, "value")
			}
			if err := set.parse(args); err != nil {
				t.Fatalf("parser for %q rejected documented flag --%s: %v", spec.Name, flag.Name, err)
			}
		}
		for _, token := range flagTokenPattern.FindAllString(help, -1) {
			name := strings.TrimPrefix(token, "--")
			if !allowed[name] {
				t.Fatalf("help for %q documents unregistered flag %s:\n%s", spec.Name, token, help)
			}
		}
		if err := flagSetFor(spec.Name).parse([]string{"--definitely-not-registered"}); err == nil {
			t.Fatalf("parser for %q accepted unregistered flag", spec.Name)
		}
	}
	top := commandHelp("")
	for _, group := range commandGroups() {
		if !strings.Contains(top, group) {
			t.Fatalf("top-level help missing command group %q:\n%s", group, top)
		}
	}
	for _, spec := range commandSpecs {
		code, stdout, stderr := captureMain(t, append([]string{"help"}, strings.Fields(spec.Name)...))
		if code != 0 || stderr != "" || stdout != commandHelp(spec.Name) {
			t.Fatalf("help %q exit=%d stderr=%q output mismatch", spec.Name, code, stderr)
		}
		jsonArgs := append([]string{"--json"}, strings.Fields(spec.Name)...)
		jsonArgs = append(jsonArgs, "--help")
		jsonCode, jsonOut, jsonErr := captureMain(t, jsonArgs)
		if jsonCode != 0 || jsonErr != "" {
			t.Fatalf("%s --help --json exit=%d stderr=%q", spec.Name, jsonCode, jsonErr)
		}
		payload := decodeEnvelope(t, jsonOut)
		data, _ := payload["data"].(map[string]any)
		if payload["command"] != "help" || data["command"] != spec.Name || data["usage"] != sign.RedactDefault(commandHelp(spec.Name)) {
			t.Fatalf("%s --help --json = %s", spec.Name, jsonOut)
		}
	}
}

// Spec: CLI-018
func TestCommandHelpDocumentsNewFlags(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	scaffoldCode, scaffoldOut, _ := captureMain(t, []string{"--env", "production", "scaffold", "--help"})
	if scaffoldCode != 0 || !strings.Contains(scaffoldOut, "--dir") ||
		!strings.Contains(scaffoldOut, "--project") || !strings.Contains(scaffoldOut, "example") {
		t.Fatalf("scaffold help code=%d output=%q", scaffoldCode, scaffoldOut)
	}
	for _, command := range [][]string{
		{"restore"}, {"recover"}, {"prune"}, {"drill", "live"},
	} {
		args := append([]string{"--env", "production"}, command...)
		args = append(args, "--help")
		code, stdout, _ := captureMain(t, args)
		if code != 0 || !strings.Contains(stdout, "--yes") {
			t.Fatalf("%v --help code=%d output=%q", command, code, stdout)
		}
	}
	jsonCode, jsonOut, _ := captureMain(t, []string{"--json", "--env", "production", "scaffold", "--help"})
	if jsonCode != 0 {
		t.Fatalf("json scaffold help exit=%d output=%s", jsonCode, jsonOut)
	}
	payload := decodeEnvelope(t, jsonOut)
	data, _ := payload["data"].(map[string]any)
	if payload["command"] != "help" || data["command"] != "scaffold" ||
		!strings.Contains(data["usage"].(string), "--dir") {
		t.Fatalf("json scaffold help = %s", jsonOut)
	}
}

func TestScaffoldWithLiveTargetValidates(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := filepath.Join(t.TempDir(), "starter")
	code, stdout, stderr := captureMain(t, []string{
		"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app", "--with-live-target",
	})
	if code != 0 || stderr != "" {
		t.Fatalf("scaffold --with-live-target exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	payload := decodeEnvelope(t, stdout)
	data, _ := payload["data"].(map[string]any)
	files, _ := data["files"].([]any)
	if len(files) != 8 {
		t.Fatalf("scaffold --with-live-target files = %v", data["files"])
	}
	livePath, _ := data["live_target_overlay_path"].(string)
	if livePath == "" {
		t.Fatalf("scaffold missing live_target_overlay_path: %s", stdout)
	}
	liveContent := readTestFile(t, livePath)
	if !strings.Contains(liveContent, "live_target = true") ||
		!strings.Contains(liveContent, `uncloud_context = "app-production-live"`) {
		t.Fatalf("live target overlay = %s", liveContent)
	}
	liveEnvPath, _ := data["live_target_env_file_path"].(string)
	if liveEnvPath == "" || filepath.Base(liveEnvPath) != "env.production-live.sh" {
		t.Fatalf("scaffold live_target_env_file_path = %q", liveEnvPath)
	}
	envPath, _ := data["env_file_path"].(string)
	filled := readTestFile(t, envPath)
	replacements := map[string]string{
		`FUDGE_S3_WRITE_ACCESS_KEY_ID=""`:        `FUDGE_S3_WRITE_ACCESS_KEY_ID="write-key"`,
		`FUDGE_S3_WRITE_SECRET_ACCESS_KEY=""`:    `FUDGE_S3_WRITE_SECRET_ACCESS_KEY="write-secret"`,
		`FUDGE_S3_READONLY_ACCESS_KEY_ID=""`:     `FUDGE_S3_READONLY_ACCESS_KEY_ID="read-key"`,
		`FUDGE_S3_READONLY_SECRET_ACCESS_KEY=""`: `FUDGE_S3_READONLY_SECRET_ACCESS_KEY="read-secret"`,
		`RESTIC_PASSWORD=""`:                     `RESTIC_PASSWORD="restic-password"`,
		`RESTIC_PASSWORD_PEER=""`:                `RESTIC_PASSWORD_PEER="peer-repo-pass"`,
		`RESTIC_PASSWORD_DRILL=""`:               `RESTIC_PASSWORD_DRILL="drill-repo-pass"`,
	}
	for old, new := range replacements {
		filled = strings.ReplaceAll(filled, old, new)
	}
	if err := os.WriteFile(envPath, []byte(filled), 0o600); err != nil {
		t.Fatal(err)
	}
	liveFilled := readTestFile(t, liveEnvPath)
	liveReplacements := map[string]string{
		`FUDGE_S3_ACCESS_KEY_ID=""`:     `FUDGE_S3_ACCESS_KEY_ID="live-key"`,
		`FUDGE_S3_SECRET_ACCESS_KEY=""`: `FUDGE_S3_SECRET_ACCESS_KEY="live-secret"`,
		`RESTIC_PASSWORD=""`:            `RESTIC_PASSWORD="live-repo-pass"`,
	}
	for old, new := range liveReplacements {
		liveFilled = strings.ReplaceAll(liveFilled, old, new)
	}
	if err := os.WriteFile(liveEnvPath, []byte(liveFilled), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath, _ := data["config_path"].(string)
	validateCode, validateOut, validateErr := captureMain(t, []string{
		"--env", "production", "--config", configPath, "config", "validate",
	})
	if validateCode != 0 {
		t.Fatalf("scaffold config validate exit=%d stdout=%s stderr=%s", validateCode, validateOut, validateErr)
	}
	if !strings.Contains(validateOut, "config valid:") {
		t.Fatalf("scaffold config validate output = %q", validateOut)
	}
}

func TestBooleanFlagsParseStandardValuesAndRejectInvalid(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	cases := []struct {
		arg     string
		wantYes bool
		wantErr bool
	}{
		{arg: "--yes", wantYes: true},
		{arg: "--yes=true", wantYes: true},
		{arg: "--yes=1", wantYes: true},
		{arg: "--yes=false", wantYes: false},
		{arg: "--yes=0", wantYes: false},
		{arg: "--yes=FALSE", wantYes: false},
		{arg: "--yes=no", wantErr: true},
		{arg: "--yes=maybe", wantErr: true},
	}
	for _, tc := range cases {
		_, yes, err := parseRestoreInvocation("restore", []string{tc.arg})
		if tc.wantErr {
			if err == nil {
				t.Fatalf("%s accepted", tc.arg)
			}
			continue
		}
		if err != nil || yes != tc.wantYes {
			t.Fatalf("%s: yes=%v err=%v, want %v", tc.arg, yes, err, tc.wantYes)
		}
	}
	code, stdout, _ := captureMain(t, []string{"--json=no", "status"})
	if code != 2 {
		t.Fatalf("invalid global --json exit=%d stdout=%s", code, stdout)
	}
}

func TestScaffoldDefaultsToProductionAndValidates(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := filepath.Join(t.TempDir(), "starter")
	code, stdout, stderr := captureMain(t, []string{"--json", "scaffold", "--dir", dir, "--project", "app"})
	if code != 0 || stderr != "" {
		t.Fatalf("scaffold default env exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	payload := decodeEnvelope(t, stdout)
	data, _ := payload["data"].(map[string]any)
	if data["env"] != "production" {
		t.Fatalf("scaffold default env = %v", data["env"])
	}
	envPath := filepath.Join(dir, "env.production.sh")
	filled := readTestFile(t, envPath)
	for old, replacement := range map[string]string{
		`FUDGE_S3_WRITE_ACCESS_KEY_ID=""`:        `FUDGE_S3_WRITE_ACCESS_KEY_ID="write-key"`,
		`FUDGE_S3_WRITE_SECRET_ACCESS_KEY=""`:    `FUDGE_S3_WRITE_SECRET_ACCESS_KEY="write-secret"`,
		`FUDGE_S3_READONLY_ACCESS_KEY_ID=""`:     `FUDGE_S3_READONLY_ACCESS_KEY_ID="read-key"`,
		`FUDGE_S3_READONLY_SECRET_ACCESS_KEY=""`: `FUDGE_S3_READONLY_SECRET_ACCESS_KEY="read-secret"`,
		`RESTIC_PASSWORD=""`:                     `RESTIC_PASSWORD="restic-password"`,
		`RESTIC_PASSWORD_PEER=""`:                `RESTIC_PASSWORD_PEER="peer-repo-pass"`,
		`RESTIC_PASSWORD_DRILL=""`:               `RESTIC_PASSWORD_DRILL="drill-repo-pass"`,
	} {
		filled = strings.ReplaceAll(filled, old, replacement)
	}
	if err := os.WriteFile(envPath, []byte(filled), 0o600); err != nil {
		t.Fatal(err)
	}
	validateCode, validateOut, validateErr := captureMain(t, []string{
		"--env", "production", "--config", filepath.Join(dir, "fudge.toml"), "config", "validate",
	})
	if validateCode != 0 {
		t.Fatalf("default scaffold config validate exit=%d stdout=%s stderr=%s", validateCode, validateOut, validateErr)
	}
}

type manualProgressTicker struct {
	ch      chan time.Time
	stopped bool
}

func (t *manualProgressTicker) C() <-chan time.Time { return t.ch }
func (t *manualProgressTicker) Stop()               { t.stopped = true }

func TestProgressHeartbeatStreamsTimestampedLines(t *testing.T) {
	ticker := &manualProgressTicker{ch: make(chan time.Time)}
	oldFactory := newProgressTicker
	newProgressTicker = func(time.Duration) progressTicker { return ticker }
	t.Cleanup(func() { newProgressTicker = oldFactory })
	_, stderr := captureStderr(t, func() {
		stop := startProgressHeartbeat(context.Background(), "restore", globalOptions{})
		ticker.ch <- time.Now()
		stop()
		stop()
	})
	if !strings.HasPrefix(stderr, "[") || !strings.Contains(stderr, "] restore: waiting (") ||
		!strings.Contains(stderr, "s elapsed)") {
		t.Fatalf("heartbeat stderr = %q", stderr)
	}
	if !ticker.stopped {
		t.Fatal("progress ticker was not stopped")
	}
	jsonTicker := &manualProgressTicker{ch: make(chan time.Time)}
	newProgressTicker = func(time.Duration) progressTicker { return jsonTicker }
	_, jsonStderr := captureStderr(t, func() {
		stop := startProgressHeartbeat(context.Background(), "restore", globalOptions{JSON: true})
		stop()
	})
	if jsonStderr != "" {
		t.Fatalf("json mode emitted heartbeat: %q", jsonStderr)
	}
	if jsonTicker.stopped {
		t.Fatal("json mode started a progress ticker")
	}
}

func captureStderr(t *testing.T, fn func()) (string, string) {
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
	fn()
	_ = stdoutWriter.Close()
	_ = stderrWriter.Close()
	os.Stdout, os.Stderr = oldStdout, oldStderr
	stdoutData, _ := io.ReadAll(stdoutReader)
	stderrData, _ := io.ReadAll(stderrReader)
	return string(stdoutData), string(stderrData)
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

type cliFakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (f *cliFakeS3) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.TrimPrefix(request.URL.Path, "/")
	switch request.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(request.Body)
		f.objects[key] = body
		sum := md5.Sum(body)
		writer.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
	case http.MethodGet:
		if request.URL.Query().Get("list-type") == "2" {
			f.handleList(writer, request)
			return
		}
		body, ok := f.objects[key]
		if !ok {
			writer.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(writer, `<Error><Code>NoSuchKey</Code><Message>NoSuchKey</Message></Error>`)
			return
		}
		sum := md5.Sum(body)
		writer.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
		_, _ = writer.Write(body)
	case http.MethodDelete:
		delete(f.objects, key)
		writer.WriteHeader(http.StatusNoContent)
	default:
		writer.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *cliFakeS3) handleList(writer http.ResponseWriter, request *http.Request) {
	prefix := request.URL.Query().Get("prefix")
	bucket := strings.Trim(request.URL.Path, "/")
	var body strings.Builder
	body.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>b</Name><IsTruncated>false</IsTruncated>`)
	for name, object := range f.objects {
		key := strings.TrimPrefix(name, bucket+"/")
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		sum := md5.Sum(object)
		body.WriteString("<Contents><Key>" + key + "</Key><ETag>\"" + hex.EncodeToString(sum[:]) + "\"</ETag><Size>" + strconv.Itoa(len(object)) + "</Size></Contents>")
	}
	body.WriteString("</ListBucketResult>")
	writer.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(writer, body.String())
}

func newCLIMutationRuntime(t *testing.T) (*core.Runtime, string) {
	t.Helper()
	fake := &cliFakeS3{objects: map[string][]byte{}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runID := "20260101T000000Z-abcdef"
	record := s3store.RunRecord{
		Schema: 1, RunID: runID, Project: "p", Env: "e", Status: s3store.RunStatusCommitted,
		StartedAt: "2026-01-01T00:00:00Z", FinishedAt: "2026-01-01T00:01:00Z",
		ExpectedComponents: []string{"cfg"},
		Components: []s3store.ComponentRecord{{
			Name: "cfg", Host: "h", Type: "path", SnapshotID: "00000001", MediaKind: "path",
			Path: "/data", Manifest: &s3store.VerificationManifest{Version: 1, TreeHash: strings.Repeat("a", 64), FileCount: 1, TotalBytes: 1},
		}},
		ResticCheck:  s3store.ResticCheck{Performed: true, OK: true},
		Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, record); err != nil {
		t.Fatal(err)
	}
	rt := &core.Runtime{
		EnvName: "production", ConfigPath: "/etc/fudge/fudge.toml",
		Store: store, PublicKey: publicKey,
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "app"},
			Hosts:   map[string]config.HostConfig{"host-a": {SSH: "root@10.0.0.10"}},
			Drivers: map[string]config.DriverConfig{
				"cfg":   {Type: "path", Host: "host-a"},
				"db":    {Type: "postgres", Host: "host-a"},
				"extra": {Type: "volume", Host: "host-a"},
			},
		},
	}
	return rt, runID
}

func TestMutationSummaryShowsResolvedRunAndScopedComponents(t *testing.T) {
	t.Parallel()
	rt, runID := newCLIMutationRuntime(t)
	globals := globalOptions{EnvName: "production", ConfigPath: "/etc/fudge/fudge.toml"}
	summary := newMutationSummary("restore", globals, rt, "", mutationDetails{
		Components: []string{"cfg"}, Map: map[string]string{"oldcfg": "cfg"},
	})
	rendered := summary.render()
	for _, want := range []string{
		"run: " + runID + " (timestamp: 2026-01-01T00:00:00Z)",
		"components: oldcfg->cfg",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("prompt missing %q:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "db") || strings.Contains(rendered, "extra") {
		t.Fatalf("prompt listed unrelated components:\n%s", rendered)
	}
	unrelatedMap := newMutationSummary("restore", globals, rt, "", mutationDetails{
		Components: []string{"extra"}, Map: map[string]string{"oldcfg": "cfg"},
	}).render()
	if strings.Contains(unrelatedMap, "oldcfg->cfg") || !strings.Contains(unrelatedMap, "components: extra") {
		t.Fatalf("filtered map leaked unrelated component:\n%s", unrelatedMap)
	}
	explicit := newMutationSummary("restore", globals, rt, runID).render()
	if !strings.Contains(explicit, "run: "+runID+" (timestamp: 2026-01-01T00:00:00Z)") {
		t.Fatalf("explicit run not resolved:\n%s", explicit)
	}
	unresolved := newMutationSummary("restore", globals, &core.Runtime{Config: rt.Config}, "run-1").render()
	if !strings.Contains(unresolved, "run: run-1") || !strings.Contains(unresolved, "note: run resolution failed") {
		t.Fatalf("unresolved run not surfaced:\n%s", unresolved)
	}
}

func TestMutationSummaryLiveDrillShowsLiveTargetHosts(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	configPath := writeSliceIConfig(t, t.TempDir())
	rt := &core.Runtime{
		EnvName: "production", ConfigPath: configPath,
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "app"},
			Drill:   config.DrillConfig{LiveContext: "staging-ctx"},
			Hosts:   map[string]config.HostConfig{"host-a": {SSH: "root@10.0.0.10"}},
			Drivers: map[string]config.DriverConfig{"db": {Type: "postgres", Host: "host-a"}},
		},
	}
	globals := globalOptions{EnvName: "production", ConfigPath: configPath}
	rendered := newMutationSummary("drill live", globals, rt, "", mutationDetails{LiveDrill: true}).render()
	for _, want := range []string{"live_context: staging-ctx", "hosts: staging-host"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("live drill prompt missing %q:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "hosts: host-a") {
		t.Fatalf("live drill prompt showed production hosts:\n%s", rendered)
	}
	rt.Config.Drill.LiveContext = "missing-ctx"
	failed := newMutationSummary("drill live", globals, rt, "", mutationDetails{LiveDrill: true}).render()
	if !strings.Contains(failed, "note: live target resolution failed") {
		t.Fatalf("live target resolution failure not surfaced:\n%s", failed)
	}
	if strings.Contains(failed, "hosts: host-a") {
		t.Fatalf("failed live target resolution fell back to production hosts:\n%s", failed)
	}
}

func TestHelpCommandShowsTopLevelAndCommandHelp(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	code, stdout, stderr := captureMain(t, []string{"help"})
	if code != 0 || stderr != "" || !strings.Contains(stdout, "commands:") {
		t.Fatalf("help exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, _ = captureMain(t, []string{"help", "restore"})
	if code != 0 || !strings.Contains(stdout, "--yes") || !strings.Contains(stdout, "Restore a committed verified run") {
		t.Fatalf("help restore exit=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = captureMain(t, []string{"--json", "help", "drill", "live"})
	if code != 0 || !strings.Contains(stdout, `"command": "drill live"`) {
		t.Fatalf("json help drill live exit=%d stdout=%q", code, stdout)
	}
}

func TestConfigValidateRolesSkipsDisabledDrillCredentials(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{Drill: config.DrillConfig{OfflineEvery: "off"}, Hosts: map[string]config.HostConfig{"host-a": {SSH: "root@10.0.0.10"}}}
	roles := configValidateRoles(cfg, "fudge.toml")
	for _, role := range roles {
		if role == config.RoleDrill {
			t.Fatalf("drill role required while offline drills are off and no drill host is set: %v", roles)
		}
	}
	cfg.Drill.Host = "root@10.0.0.11"
	roles = configValidateRoles(cfg, "fudge.toml")
	found := false
	for _, role := range roles {
		if role == config.RoleDrill {
			found = true
		}
	}
	if !found {
		t.Fatalf("drill role not required when drill host is set: %v", roles)
	}
}

func TestRecoverSkipPreflightRequiresRecoverDryRun(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	options, _, err := parseRestoreInvocation("recover", []string{"--dry-run", "--skip-preflight", "--map", "db=db"})
	if err != nil || !options.SkipPreflight || !options.DryRun {
		t.Fatalf("parse skip-preflight = %+v, %v", options, err)
	}
	for _, args := range [][]string{
		{"--env", "production", "recover", "--skip-preflight"},
		{"--env", "production", "restore", "--dry-run", "--skip-preflight"},
	} {
		code, _, stderr := captureMain(t, args)
		if code != 2 || !strings.Contains(stderr, "skip-preflight") {
			t.Fatalf("%v exit=%d stderr=%q", args, code, stderr)
		}
	}
}
