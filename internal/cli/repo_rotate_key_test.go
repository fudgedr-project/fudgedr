package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// Spec: CLI-023, STO-020
func TestRepoRotateKeyFlagParsingAndHelp(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"peer", "drill", "live-target", "coordinator"} {
		options, yes, err := parseRepoRotateKeyInvocation([]string{"--role", role, "--yes"})
		if err != nil || options.Role != role || options.DryRun || !yes {
			t.Fatalf("parse --role %s = %+v yes=%v err=%v", role, options, yes, err)
		}
	}
	options, yes, err := parseRepoRotateKeyInvocation([]string{"--role", "drill", "--dry-run"})
	if err != nil || !options.DryRun || yes {
		t.Fatalf("parse dry-run = %+v yes=%v err=%v", options, yes, err)
	}
	for _, args := range [][]string{
		{},
		{"--role", "bogus"},
		{"--role", "drill", "extra"},
		{"--role", "drill", "--unknown"},
	} {
		if _, _, err := parseRepoRotateKeyInvocation(args); err == nil {
			t.Fatalf("args %v accepted", args)
		}
	}
	help := commandHelp("repo rotate-key")
	for _, want := range []string{"repo rotate-key", "--role <peer|drill|live-target|coordinator>", "--dry-run", "--yes", "sync", "remove"} {
		if !strings.Contains(help, want) {
			t.Fatalf("help missing %q:\n%s", want, help)
		}
	}
}

// Spec: CLI-019, CLI-023
func TestRepoRotateKeyRequiresYesAndDryRunNeverPrompts(t *testing.T) {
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
	code, stdout, stderr := captureMain(t, []string{
		"--json", "--env", "production", "--config", filepath.Join(t.TempDir(), "missing.toml"),
		"repo", "rotate-key", "--role", "drill",
	})
	if code != 2 {
		t.Fatalf("non-interactive rotate exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "--yes") || !strings.Contains(stdout, "usage_error") {
		t.Fatalf("non-interactive rotate output = %s", stdout)
	}
	code, stdout, _ = captureMain(t, []string{
		"--json", "--env", "production", "--config", filepath.Join(t.TempDir(), "missing.toml"),
		"repo", "rotate-key", "--role", "drill", "--dry-run",
	})
	if strings.Contains(stdout, "requires --yes") {
		t.Fatalf("dry-run gated on --yes: %s", stdout)
	}
	if code != 2 && code != 1 {
		t.Fatalf("dry-run missing config exit=%d stdout=%s", code, stdout)
	}
}

// Spec: CLI-023
func TestRepoRotateKeyMissingRoleUsageBeforeLoad(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	code, stdout, _ := captureMain(t, []string{
		"--json", "--env", "production", "--config", filepath.Join(t.TempDir(), "missing.toml"),
		"repo", "rotate-key", "--dry-run",
	})
	if code != 2 || !strings.Contains(stdout, "--role") || !strings.Contains(stdout, "usage_error") {
		t.Fatalf("missing role: code=%d stdout=%s", code, stdout)
	}
}

func writeRoleFallbackConfig(t *testing.T, extraEnv string) string {
	t.Helper()
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	overlayPath := filepath.Join(dir, "fudge.production.toml")
	overlay, err := os.ReadFile(overlayPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(overlay), "[drill]\n", "[hosts.host-b]\nssh = \"root@10.0.0.11\"\n\n[drill]\n", 1)
	if updated == string(overlay) {
		t.Fatal("production overlay drill section not found")
	}
	if err := os.WriteFile(overlayPath, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(dir, "env.production.sh")
	envData, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{}
	for _, line := range strings.Split(string(envData), "\n") {
		if strings.HasPrefix(line, "RESTIC_PASSWORD_PEER=") || strings.HasPrefix(line, "RESTIC_PASSWORD_DRILL=") {
			continue
		}
		lines = append(lines, line)
	}
	content := strings.Join(lines, "\n")
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	content += "FUDGE_S3_PEER_ACCESS_KEY_ID=\"peer-key\"\nFUDGE_S3_PEER_SECRET_ACCESS_KEY=\"peer-secret\"\n" + extraEnv
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return configPath
}

// Spec: CLI-014, CLI-023
func TestConfigValidateWarnsOnRoleResticKeyFallback(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})
	cases := []struct {
		name        string
		extraEnv    string
		wantCode    int
		wantChecks  []string
		wantIssues  []string
		noSubstring []string
	}{
		{
			name:       "unset role keys",
			wantCode:   2,
			wantIssues: []string{"secrets:peer: RESTIC_PASSWORD_PEER is required", "secrets:drill: RESTIC_PASSWORD_DRILL is required"},
		},
		{
			name:       "role keys equal coordinator",
			extraEnv:   "RESTIC_PASSWORD_PEER=\"restic-password\"\nRESTIC_PASSWORD_DRILL=\"restic-password\"\n",
			wantCode:   2,
			wantIssues: []string{"RESTIC_PASSWORD_PEER must differ from RESTIC_PASSWORD", "RESTIC_PASSWORD_DRILL must differ from RESTIC_PASSWORD"},
		},
		{
			name:       "role keys equal each other",
			extraEnv:   "RESTIC_PASSWORD_PEER=\"shared-role-password\"\nRESTIC_PASSWORD_DRILL=\"shared-role-password\"\n",
			wantCode:   2,
			wantIssues: []string{"must differ"},
		},
		{
			name:        "distinct role keys",
			extraEnv:    "RESTIC_PASSWORD_PEER=\"peer-password\"\nRESTIC_PASSWORD_DRILL=\"drill-password\"\n",
			wantCode:    0,
			wantChecks:  []string{"secrets:peer: valid", "secrets:drill: valid"},
			noSubstring: []string{"warning:secrets:peer:", "warning:secrets:drill:"},
		},
		{
			name:       "compat shared fallback opt-in",
			extraEnv:   "FUDGE_ALLOW_SHARED_RESTIC_KEYS=\"1\"\n",
			wantCode:   0,
			wantChecks: []string{"secrets:peer: valid", "secrets:drill: valid", "warning:secrets:peer: RESTIC_PASSWORD_PEER", "warning:secrets:drill: RESTIC_PASSWORD_DRILL"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			configPath := writeRoleFallbackConfig(t, tc.extraEnv)
			sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})
			code, stdout, stderr := captureMain(t, []string{
				"--json", "--env", "production", "--config", configPath, "config", "validate",
			})
			if code != tc.wantCode {
				t.Fatalf("config validate exit=%d want=%d stdout=%s stderr=%s", code, tc.wantCode, stdout, stderr)
			}
			payload := decodeEnvelope(t, stdout)
			data, _ := payload["data"].(map[string]any)
			checks := stringList(data["checks"])
			issues := stringList(data["issues"])
			joinedChecks := strings.Join(checks, "\n")
			joinedIssues := strings.Join(issues, "\n")
			for _, want := range tc.wantChecks {
				if !strings.Contains(joinedChecks, want) {
					t.Fatalf("checks missing %q:\n%s", want, joinedChecks)
				}
			}
			for _, want := range tc.wantIssues {
				if !strings.Contains(joinedIssues, want) {
					t.Fatalf("issues missing %q:\n%s", want, joinedIssues)
				}
			}
			for _, unwanted := range tc.noSubstring {
				if strings.Contains(joinedChecks, unwanted) || strings.Contains(joinedIssues, unwanted) {
					t.Fatalf("output unexpectedly contains %q:\nchecks=%s\nissues=%s", unwanted, joinedChecks, joinedIssues)
				}
			}
			if tc.wantCode == 0 && (payload["ok"] != true || data["valid"] != true) {
				t.Fatalf("config validate envelope = %s", stdout)
			}
			if tc.wantCode != 0 && payload["ok"] != false {
				t.Fatalf("config validate failure envelope = %s", stdout)
			}
		})
	}
}

// Spec: CLI-019, CLI-023
func TestRepoRotateKeyMutationSummarySkipsRunLine(t *testing.T) {
	rt := &core.Runtime{
		EnvName:    "production",
		ConfigPath: "/etc/fudge/fudge.toml",
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "app"},
			Hosts:   map[string]config.HostConfig{"host-a": {SSH: "root@host-a"}},
		},
	}
	globals := globalOptions{EnvName: "production", ConfigPath: "/etc/fudge/fudge.toml"}
	_, stderr := captureStderr(t, func() {
		if err := confirmMutation("repo rotate-key", globals, false, true, rt, ""); err != nil {
			t.Fatalf("confirmMutation: %v", err)
		}
	})
	if !strings.Contains(stderr, "command: repo rotate-key") || !strings.Contains(stderr, "hosts: host-a") {
		t.Fatalf("summary missing fields:\n%s", stderr)
	}
	if strings.Contains(stderr, "run:") {
		t.Fatalf("repo rotate-key summary included run line:\n%s", stderr)
	}
}
