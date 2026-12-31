package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func roleResticSecrets(t *testing.T) (*config.Config, map[string]string) {
	t.Helper()
	publicKey, privateKey, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Signing: config.SigningConfig{PublicKey: publicKey}}
	return cfg, map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":        "write-key",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY":    "write-secret",
		"FUDGE_S3_PEER_ACCESS_KEY_ID":         "peer-key",
		"FUDGE_S3_PEER_SECRET_ACCESS_KEY":     "peer-secret",
		"FUDGE_S3_READONLY_ACCESS_KEY_ID":     "ro-key",
		"FUDGE_S3_READONLY_SECRET_ACCESS_KEY": "ro-secret",
		"FUDGE_S3_ACCESS_KEY_ID":              "scoped-key",
		"FUDGE_S3_SECRET_ACCESS_KEY":          "scoped-secret",
		"RESTIC_PASSWORD":                     "coordinator-repo-password",
		"RESTIC_PASSWORD_PEER":                "peer-repo-password",
		"RESTIC_PASSWORD_DRILL":               "drill-repo-password",
		"RESTIC_PASSWORD_LIVE_TARGET":         "live-target-repo-password",
		"FUDGE_SIGNING_PRIVATE_KEY":           privateKey,
	}
}

// Spec: STO-016, STO-017, STO-020, STO-022
func TestRoleResticPasswordRenderingAndFallback(t *testing.T) {
	t.Parallel()
	cfg, values := roleResticSecrets(t)
	secrets := &config.Secrets{Values: values}
	cases := []struct {
		role     config.Role
		expected string
	}{
		{role: config.RoleCoordinator, expected: "coordinator-repo-password"},
		{role: config.RolePeer, expected: "peer-repo-password"},
		{role: config.RoleDrill, expected: "drill-repo-password"},
		{role: config.RoleLiveTarget, expected: "live-target-repo-password"},
	}
	for _, tc := range cases {
		t.Run(string(tc.role), func(t *testing.T) {
			password, err := secrets.ResticPassword(tc.role)
			if err != nil {
				t.Fatalf("ResticPassword: %v", err)
			}
			if password != tc.expected {
				t.Fatalf("ResticPassword(%s) = %q, want %q", tc.role, password, tc.expected)
			}
			rendered := string(mustRenderHostEnv(t, tc.role, cfg, secrets))
			for _, forbidden := range []string{"RESTIC_PASSWORD_PEER", "RESTIC_PASSWORD_DRILL", "RESTIC_PASSWORD_LIVE_TARGET"} {
				if strings.Contains(rendered, forbidden) {
					t.Fatalf("rendered env leaked role key %s: %s", forbidden, rendered)
				}
			}
			parsed := renderHostEnvParsed(t, tc.role, cfg, secrets)
			if parsed["RESTIC_PASSWORD"] != tc.expected {
				t.Fatalf("rendered RESTIC_PASSWORD = %q, want %q", parsed["RESTIC_PASSWORD"], tc.expected)
			}
		})
	}

	fallbackValues := copyStringMap(values)
	delete(fallbackValues, "RESTIC_PASSWORD_PEER")
	delete(fallbackValues, "RESTIC_PASSWORD_DRILL")
	delete(fallbackValues, "RESTIC_PASSWORD_LIVE_TARGET")
	fallback := &config.Secrets{Values: fallbackValues}
	for _, role := range []config.Role{config.RolePeer, config.RoleDrill} {
		if _, err := fallback.ResticPassword(role); err == nil || !strings.Contains(err.Error(), "is required") {
			t.Fatalf("fallback ResticPassword(%s) without opt-in = %v, want required error", role, err)
		}
	}
	compatValues := copyStringMap(fallbackValues)
	compatValues["FUDGE_ALLOW_SHARED_RESTIC_KEYS"] = "1"
	compat := &config.Secrets{Values: compatValues}
	for _, role := range []config.Role{config.RolePeer, config.RoleDrill} {
		password, err := compat.ResticPassword(role)
		if err != nil {
			t.Fatalf("compat fallback ResticPassword(%s): %v", role, err)
		}
		if password != "coordinator-repo-password" {
			t.Fatalf("compat fallback ResticPassword(%s) = %q", role, password)
		}
		parsed := renderHostEnvParsed(t, role, cfg, compat)
		if parsed["RESTIC_PASSWORD"] != "coordinator-repo-password" {
			t.Fatalf("compat fallback rendered RESTIC_PASSWORD(%s) = %q", role, parsed["RESTIC_PASSWORD"])
		}
	}
	equalRole := &config.Secrets{Values: map[string]string{
		"RESTIC_PASSWORD":      "coordinator-repo-password",
		"RESTIC_PASSWORD_PEER": "coordinator-repo-password",
	}}
	if _, err := equalRole.ResticPassword(config.RolePeer); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("equal peer role password accepted: %v", err)
	}
	sharedPair := &config.Secrets{Values: map[string]string{
		"RESTIC_PASSWORD":       "coordinator-repo-password",
		"RESTIC_PASSWORD_PEER":  "shared-role-password",
		"RESTIC_PASSWORD_DRILL": "shared-role-password",
	}}
	if _, err := sharedPair.ResticPassword(config.RolePeer); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("equal peer/drill role passwords accepted: %v", err)
	}
	equalLive := &config.Secrets{Values: map[string]string{
		"RESTIC_PASSWORD":             "coordinator-repo-password",
		"RESTIC_PASSWORD_LIVE_TARGET": "coordinator-repo-password",
	}}
	if _, err := equalLive.ResticPassword(config.RoleLiveTarget); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("equal live-target restic password accepted: %v", err)
	}
	if err := equalLive.ValidateLiveTargetResticPassword("coordinator-repo-password"); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("live-target distinctness check accepted equal password: %v", err)
	}
	distinctLive := &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "live-target-repo-password"}}
	if err := distinctLive.ValidateLiveTargetResticPassword("coordinator-repo-password"); err != nil {
		t.Fatalf("distinct live-target restic password rejected: %v", err)
	}

	missingValues := copyStringMap(fallbackValues)
	delete(missingValues, "RESTIC_PASSWORD")
	missingValues["FUDGE_ALLOW_SHARED_RESTIC_KEYS"] = "1"
	missing := &config.Secrets{Values: missingValues}
	for _, role := range []config.Role{config.RoleCoordinator, config.RolePeer, config.RoleDrill, config.RoleLiveTarget} {
		if _, err := missing.ResticPassword(role); err == nil || !strings.Contains(err.Error(), "RESTIC_PASSWORD is required") {
			t.Fatalf("missing ResticPassword(%s) = %v, want RESTIC_PASSWORD required", role, err)
		}
		if _, err := config.RenderHostEnv(role, cfg, missing); err == nil || !strings.Contains(err.Error(), "RESTIC_PASSWORD is required") {
			t.Fatalf("missing RenderHostEnv(%s) = %v, want RESTIC_PASSWORD required", role, err)
		}
	}
}

// Spec: STO-020, STO-022
func TestRoleResticEnvKeysAcceptedAndRedacted(t *testing.T) {
	t.Parallel()
	roleKeys := []string{"RESTIC_PASSWORD_PEER", "RESTIC_PASSWORD_DRILL", "RESTIC_PASSWORD_LIVE_TARGET", "RESTIC_PASSWORD_COORDINATOR"}
	assertKnownEnvKeys(t, roleKeys...)
	for _, key := range roleKeys {
		if !config.SecretEnvKeys[key] {
			t.Fatalf("SecretEnvKeys missing %s", key)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "env.prod.sh")
	content := "RESTIC_PASSWORD_PEER=peer-secret-canary\nRESTIC_PASSWORD_DRILL=drill-secret-canary\nRESTIC_PASSWORD_LIVE_TARGET=live-secret-canary\nRESTIC_PASSWORD_COORDINATOR=coordinator-secret-canary\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets, err := config.ResolveEnvFile(path)
	if err != nil {
		t.Fatalf("ResolveEnvFile role keys: %v", err)
	}
	for key, want := range map[string]string{
		"RESTIC_PASSWORD_PEER":        "peer-secret-canary",
		"RESTIC_PASSWORD_DRILL":       "drill-secret-canary",
		"RESTIC_PASSWORD_LIVE_TARGET": "live-secret-canary",
		"RESTIC_PASSWORD_COORDINATOR": "coordinator-secret-canary",
	} {
		if got, _ := secrets.Get(key); got != want {
			t.Fatalf("resolved %s = %q, want %q", key, got, want)
		}
	}
	parsed, err := config.ParseEnvFile([]byte("RESTIC_PASSWORD_PEER=\"peer\"\nRESTIC_PASSWORD_DRILL=\"drill\"\n"))
	if err != nil {
		t.Fatalf("ParseEnvFile role keys: %v", err)
	}
	if parsed["RESTIC_PASSWORD_PEER"] != "peer" || parsed["RESTIC_PASSWORD_DRILL"] != "drill" {
		t.Fatalf("ParseEnvFile role keys wrong: %v", parsed)
	}
	joined := strings.Join(secrets.RedactionValues(), "\n")
	for _, canary := range []string{"peer-secret-canary", "drill-secret-canary", "live-secret-canary", "coordinator-secret-canary"} {
		if !strings.Contains(joined, canary) {
			t.Fatalf("redaction values missing %s: %v", canary, secrets.RedactionValues())
		}
	}
}

func mustRenderHostEnv(t *testing.T, role config.Role, cfg *config.Config, secrets *config.Secrets) []byte {
	t.Helper()
	rendered, err := config.RenderHostEnv(role, cfg, secrets)
	if err != nil {
		t.Fatalf("RenderHostEnv %s: %v", role, err)
	}
	return rendered
}
