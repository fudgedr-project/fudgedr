package config_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func writeFakeOp(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "op")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "op.log")
	t.Setenv("OP_FAKE_LOG", logPath)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func readFakeOpLog(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func writeEnvFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Spec: CFG-001, STO-014
func TestResolveEnvFileBatchesOpInjectForMultipleReferences(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})

	logPath := writeFakeOp(t, `printf '%s\n' "$*" >> "$OP_FAKE_LOG"
case "$1" in
inject)
  sed -e 's#{{ op://v/a/w }}#op-secret-one#g' -e 's#{{ op://v/a/r }}#op-secret-two#g'
  ;;
read)
  case "$2" in
  op://v/a/w) printf 'op-secret-one\n' ;;
  op://v/a/r) printf 'op-secret-two\n' ;;
  *) printf 'unexpected ref\n' >&2; exit 1 ;;
  esac
  ;;
*)
  printf 'unexpected command\n' >&2; exit 1
  ;;
esac
`)
	dir := t.TempDir()
	path := writeEnvFile(t, dir, "env.production.sh", `FUDGE_S3_WRITE_SECRET_ACCESS_KEY="op://v/a/w"
RESTIC_PASSWORD='op://v/a/r'
`)
	secrets, err := config.ResolveEnvFile(path)
	if err != nil {
		t.Fatalf("ResolveEnvFile: %v", err)
	}
	if secrets.Values["FUDGE_S3_WRITE_SECRET_ACCESS_KEY"] != "op-secret-one" || secrets.Values["RESTIC_PASSWORD"] != "op-secret-two" {
		t.Fatalf("unexpected resolved secrets: %+v", secrets.Values)
	}
	lines := readFakeOpLog(t, logPath)
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "inject") {
		t.Fatalf("expected one op inject invocation, got %v", lines)
	}
	if redacted := sign.RedactDefault("one=op-secret-one two=op-secret-two"); strings.Contains(redacted, "op-secret") || !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("resolved op secrets were not registered for redaction: %q", redacted)
	}
}

// Spec: CFG-001, STO-014
func TestResolveEnvFileUsesOpReadForSingleReference(t *testing.T) {
	logPath := writeFakeOp(t, `printf '%s\n' "$*" >> "$OP_FAKE_LOG"
case "$1" in
inject)
  printf 'unexpected inject\n' >&2; exit 1
  ;;
read)
  if [ "$2" = "op://v/a/w" ]; then printf 'op-secret-one\n'; exit 0; fi
  printf 'unexpected ref\n' >&2; exit 1
  ;;
esac
`)
	dir := t.TempDir()
	path := writeEnvFile(t, dir, "env.production.sh", `FUDGE_S3_WRITE_SECRET_ACCESS_KEY="op://v/a/w"
`)
	secrets, err := config.ResolveEnvFile(path)
	if err != nil {
		t.Fatalf("ResolveEnvFile: %v", err)
	}
	if secrets.Values["FUDGE_S3_WRITE_SECRET_ACCESS_KEY"] != "op-secret-one" {
		t.Fatalf("unexpected resolved secrets: %+v", secrets.Values)
	}
	lines := readFakeOpLog(t, logPath)
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "read ") {
		t.Fatalf("expected one op read invocation, got %v", lines)
	}
}

// Spec: CFG-001, STO-014
func TestResolveEnvFileFallsBackToOpReadWhenInjectUnavailable(t *testing.T) {
	logPath := writeFakeOp(t, `printf '%s\n' "$*" >> "$OP_FAKE_LOG"
case "$1" in
inject)
  printf 'unknown command "inject"\n' >&2; exit 1
  ;;
read)
  case "$2" in
  op://v/a/w) printf 'op-secret-one\n' ;;
  op://v/a/r) printf 'op-secret-two\n' ;;
  *) printf 'unexpected ref\n' >&2; exit 1 ;;
  esac
  ;;
esac
`)
	dir := t.TempDir()
	path := writeEnvFile(t, dir, "env.production.sh", `FUDGE_S3_WRITE_SECRET_ACCESS_KEY="op://v/a/w"
RESTIC_PASSWORD="op://v/a/r"
`)
	secrets, err := config.ResolveEnvFile(path)
	if err != nil {
		t.Fatalf("ResolveEnvFile: %v", err)
	}
	if secrets.Values["FUDGE_S3_WRITE_SECRET_ACCESS_KEY"] != "op-secret-one" || secrets.Values["RESTIC_PASSWORD"] != "op-secret-two" {
		t.Fatalf("unexpected resolved secrets: %+v", secrets.Values)
	}
	lines := readFakeOpLog(t, logPath)
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "inject") || !strings.HasPrefix(lines[1], "read ") || !strings.HasPrefix(lines[2], "read ") {
		t.Fatalf("expected inject then two op read fallbacks, got %v", lines)
	}
}

// Spec: CFG-001, STO-014
func TestResolveEnvFileDoesNotFallBackOnOpInjectFailure(t *testing.T) {
	logPath := writeFakeOp(t, `printf '%s\n' "$*" >> "$OP_FAKE_LOG"
case "$1" in
inject)
  printf 'unauthorized\n' >&2; exit 1
  ;;
read)
  printf 'unexpected read\n' >&2; exit 1
  ;;
esac
`)
	dir := t.TempDir()
	path := writeEnvFile(t, dir, "env.production.sh", `FUDGE_S3_WRITE_SECRET_ACCESS_KEY="op://v/a/w"
RESTIC_PASSWORD="op://v/a/r"
`)
	_, err := config.ResolveEnvFile(path)
	if err == nil || !strings.Contains(err.Error(), "op inject") {
		t.Fatalf("expected op inject error, got %v", err)
	}
	lines := readFakeOpLog(t, logPath)
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "inject") {
		t.Fatalf("expected no op read fallback after inject failure, got %v", lines)
	}
}

// Spec: CFG-001, STO-014
func TestSecretsFromEnvironmentUsesAllowlistAndRegistersRedaction(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})
	t.Setenv("FUDGE_S3_WRITE_SECRET_ACCESS_KEY", "env-secret-one")
	t.Setenv("RESTIC_PASSWORD", "env-restic")
	t.Setenv("UNRELATED_SECRET", "ambient-unrelated")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient-aws")
	secrets := config.SecretsFromEnvironment()
	if secrets.Values["FUDGE_S3_WRITE_SECRET_ACCESS_KEY"] != "env-secret-one" || secrets.Values["RESTIC_PASSWORD"] != "env-restic" {
		t.Fatalf("allowlisted process secrets missing: %+v", secrets.Values)
	}
	for _, key := range []string{"UNRELATED_SECRET", "AWS_SECRET_ACCESS_KEY"} {
		if _, ok := secrets.Get(key); ok {
			t.Fatalf("non-allowlisted ambient key captured: %s", key)
		}
	}
	redacted := sign.RedactDefault("one=env-secret-one restic=env-restic")
	if strings.Contains(redacted, "env-secret-one") || strings.Contains(redacted, "env-restic") || !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("process secrets were not registered for redaction: %q", redacted)
	}
}

// Spec: CFG-001, STO-014
func TestFindLiveTargetEnvWithOptionsIgnoresSiblingEnvFileWhenSelectedSource(t *testing.T) {
	t.Setenv("FUDGE_ALLOW_INSECURE_S3", "")
	t.Setenv("FUDGE_E2E_TEST_MODE", "")
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "fudge.toml"), minimalBaseConfig(publicKey, "https://s3.example.com"))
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
	envPath := filepath.Join(dir, "env.staging.sh")
	writeFile(t, envPath, "export FUDGE_ALLOW_INSECURE_S3=1\nexport FUDGE_E2E_TEST_MODE=1\n")
	if err := os.Chmod(envPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.FindLiveTargetEnv(configPath, "staging-ctx"); err == nil {
		t.Fatal("default discovery accepted a loose sibling env file")
	}
	allow := true
	envName, cfg, err := config.FindLiveTargetEnvWithOptions(configPath, "staging-ctx", config.LoadOptions{
		AllowInsecureS3:    &allow,
		IgnoreEnvFileOptIn: true,
	})
	if err != nil || envName != "staging" || cfg.UncloudContext != "staging-ctx" {
		t.Fatalf("selected-source discovery = %q %+v err=%v", envName, cfg, err)
	}
}

// Spec: CFG-001, STO-021
func TestFindLiveTargetEnvRegistersOptionalEnvSecretsForRedaction(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "fudge.toml"), minimalBaseConfig(publicKey, "https://s3.example.com"))
	writeFile(t, filepath.Join(dir, "fudge.production.toml"), minimalProductionOverlay())
	writeFile(t, filepath.Join(dir, "compose.yaml"), "services:\n  app:\n    image: nginx:latest\n")
	writeFile(t, filepath.Join(dir, "fudge.staging.toml"), `uncloud_context = "staging-ctx"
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
`)
	envPath := filepath.Join(dir, "env.staging.sh")
	writeFile(t, envPath, "RESTIC_PASSWORD=\"optional-register-canary-77aa\"\n")
	if err := os.Chmod(envPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.FindLiveTargetEnv(filepath.Join(dir, "fudge.toml"), "staging-ctx"); err != nil {
		t.Fatalf("FindLiveTargetEnv: %v", err)
	}
	redacted := sign.RedactDefault("value=optional-register-canary-77aa")
	if strings.Contains(redacted, "optional-register-canary-77aa") || !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("optional env file secret was not registered for redaction: %q", redacted)
	}
}

// Spec: STO-021
func TestApplyEnvFileRegistersHostSecretsForRedaction(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})
	if !config.SecretEnvKeys["AWS_SECRET_ACCESS_KEY"] {
		t.Fatal("AWS_SECRET_ACCESS_KEY missing from SecretEnvKeys")
	}
	path := writeEnvFile(t, t.TempDir(), "fudge.env", "AWS_SECRET_ACCESS_KEY=aws-secret-canary\nFUDGE_SIGNING_PUBLIC_KEY=public-key\n")
	t.Cleanup(func() {
		_ = os.Unsetenv("AWS_SECRET_ACCESS_KEY")
		_ = os.Unsetenv("FUDGE_SIGNING_PUBLIC_KEY")
	})
	if err := config.ApplyEnvFile(path); err != nil {
		t.Fatalf("ApplyEnvFile: %v", err)
	}
	if redacted := sign.RedactDefault("aws=aws-secret-canary"); strings.Contains(redacted, "aws-secret-canary") || !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("ApplyEnvFile secret not registered for redaction: %q", redacted)
	}
}

// Spec: STO-021
func TestSecretValueMinimumValidation(t *testing.T) {
	cases := []struct {
		key     string
		value   string
		wantErr bool
	}{
		{key: "RESTIC_PASSWORD", value: "", wantErr: false},
		{key: "RESTIC_PASSWORD", value: "1234567", wantErr: true},
		{key: "RESTIC_PASSWORD", value: "12345678", wantErr: false},
		{key: "RESTIC_PASSWORD_PEER", value: "1234567", wantErr: true},
		{key: "RESTIC_PASSWORD_DRILL", value: "12345678", wantErr: false},
		{key: "FUDGE_S3_WRITE_SECRET_ACCESS_KEY", value: "abc", wantErr: true},
		{key: "FUDGE_S3_WRITE_SECRET_ACCESS_KEY", value: "abcd", wantErr: false},
		{key: "FUDGE_SIGNING_PRIVATE_KEY", value: "abc", wantErr: true},
		{key: "AWS_DEFAULT_REGION", value: "x", wantErr: false},
	}
	for _, tc := range cases {
		err := config.ValidateSecretValue(tc.key, tc.value)
		if tc.wantErr && err == nil {
			t.Errorf("ValidateSecretValue(%q, %q) accepted short value", tc.key, tc.value)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("ValidateSecretValue(%q, %q) = %v", tc.key, tc.value, err)
		}
	}

	dir := t.TempDir()
	shortPassword := writeEnvFile(t, dir, "short-password.sh", "RESTIC_PASSWORD=1234567\n")
	if _, err := config.ResolveEnvFile(shortPassword); err == nil || !strings.Contains(err.Error(), "RESTIC_PASSWORD") || !strings.Contains(err.Error(), "8") {
		t.Fatalf("short RESTIC_PASSWORD env file = %v, want minimum error", err)
	}
	shortSecret := writeEnvFile(t, dir, "short-secret.sh", "FUDGE_S3_WRITE_SECRET_ACCESS_KEY=abc\n")
	if _, err := config.ResolveEnvFile(shortSecret); err == nil || !strings.Contains(err.Error(), "FUDGE_S3_WRITE_SECRET_ACCESS_KEY") || !strings.Contains(err.Error(), "4") {
		t.Fatalf("short secret env file = %v, want minimum error", err)
	}
	empty := writeEnvFile(t, dir, "empty.sh", "RESTIC_PASSWORD=\nFUDGE_S3_WRITE_SECRET_ACCESS_KEY=\n")
	if _, err := config.ResolveEnvFile(empty); err != nil {
		t.Fatalf("empty secret placeholders rejected: %v", err)
	}
	t.Setenv("RESTIC_PASSWORD", "original-password")
	if err := config.ApplyEnvFile(shortPassword); err == nil || !strings.Contains(err.Error(), "RESTIC_PASSWORD") {
		t.Fatalf("ApplyEnvFile accepted short password: %v", err)
	}
	if os.Getenv("RESTIC_PASSWORD") != "original-password" {
		t.Fatalf("ApplyEnvFile mutated environment on validation failure: %q", os.Getenv("RESTIC_PASSWORD"))
	}
	t.Setenv("RESTIC_PASSWORD", "short")
	secrets := config.SecretsFromEnvironment()
	if secrets.ValidationError() == nil || !strings.Contains(secrets.ValidationError().Error(), "RESTIC_PASSWORD") {
		t.Fatalf("SecretsFromEnvironment validation error = %v", secrets.ValidationError())
	}
	if _, _, err := config.ResolveOperatorSecrets(context.Background(), "", "", true); err == nil || !strings.Contains(err.Error(), "RESTIC_PASSWORD") {
		t.Fatalf("ResolveOperatorSecrets process env accepted short password: %v", err)
	}
	if _, err := config.RenderHostEnv(config.RoleDrill, &config.Config{}, &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "short"}}); err == nil || !strings.Contains(err.Error(), "RESTIC_PASSWORD") {
		t.Fatalf("RenderHostEnv accepted short password: %v", err)
	}
}

// Spec: STO-021
func TestResolveEnvFileValidatesSecretsAfterOpResolution(t *testing.T) {
	logPath := writeFakeOp(t, `printf '%s\n' "$*" >> "$OP_FAKE_LOG"
case "$1" in
read)
  printf 'short\n'
  ;;
*) exit 1 ;;
esac
`)
	dir := t.TempDir()
	path := writeEnvFile(t, dir, "env.production.sh", "RESTIC_PASSWORD=\"op://v/a/r\"\n")
	_, err := config.ResolveEnvFile(path)
	if err == nil || !strings.Contains(err.Error(), "RESTIC_PASSWORD") || !strings.Contains(err.Error(), "8") {
		t.Fatalf("short op-resolved password error = %v", err)
	}
	if lines := readFakeOpLog(t, logPath); len(lines) != 1 || !strings.HasPrefix(lines[0], "read ") {
		t.Fatalf("expected one op read before validation, got %v", lines)
	}
}

// Spec: CFG-001, STO-021
func TestResolveEnvFileRejectsInvalidOpReferencesBeforeInvokingOp(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantKey string
		wantRef string
	}{
		{
			name:    "single read",
			content: "RESTIC_PASSWORD=\"op://v/a/{{ bad }}\"\n",
			wantKey: "RESTIC_PASSWORD",
			wantRef: "{{",
		},
		{
			name:    "multi inject",
			content: "FUDGE_S3_WRITE_SECRET_ACCESS_KEY=\"op://v/a/ok\"\nRESTIC_PASSWORD=\"op://v/a/}}\"\n",
			wantKey: "RESTIC_PASSWORD",
			wantRef: "}}",
		},
		{
			name:    "multi fallback inject unavailable",
			content: "FUDGE_S3_WRITE_SECRET_ACCESS_KEY=\"op://v/a/ok\"\nRESTIC_PASSWORD=\"op://v/a/\x01bad\"\n",
			wantKey: "RESTIC_PASSWORD",
			wantRef: "control",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logPath := writeFakeOp(t, `printf '%s\n' "$*" >> "$OP_FAKE_LOG"
case "$1" in
inject) printf 'unknown command "inject"\n' >&2; exit 1 ;;
read) printf 'ok\n' ;;
esac
`)
			dir := t.TempDir()
			path := writeEnvFile(t, dir, "env.production.sh", tc.content)
			_, err := config.ResolveEnvFile(path)
			if err == nil || !strings.Contains(err.Error(), "line") || !strings.Contains(err.Error(), tc.wantKey) || !strings.Contains(err.Error(), tc.wantRef) {
				t.Fatalf("invalid op ref error = %v, want line/key/%q", err, tc.wantRef)
			}
			if lines := readFakeOpLog(t, logPath); len(lines) != 0 {
				t.Fatalf("op invoked for invalid reference: %v", lines)
			}
		})
	}
}

// Spec: CFG-001, CLI-002
func TestResolveOperatorSecretsMutualExclusionAndOptionalMissing(t *testing.T) {
	t.Setenv("FUDGE_S3_WRITE_SECRET_ACCESS_KEY", "process-secret")
	dir := t.TempDir()
	defaultPath := filepath.Join(dir, "env.production.sh")
	if _, _, err := config.ResolveOperatorSecrets(context.Background(), defaultPath, defaultPath, true); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected mutual exclusion error, got %v", err)
	}
	secrets, source, err := config.ResolveOperatorSecrets(context.Background(), defaultPath, "", true)
	if err != nil || source != "process-environment" {
		t.Fatalf("process source = %q, %v", source, err)
	}
	if value, _ := secrets.Get("FUDGE_S3_WRITE_SECRET_ACCESS_KEY"); value != "process-secret" {
		t.Fatalf("process secret missing: %+v", secrets.Values)
	}
	optional, _, err := config.ResolveOptionalOperatorSecrets(context.Background(), defaultPath, "", false)
	if err != nil || optional != nil {
		t.Fatalf("missing default optional env file = %+v, %v", optional, err)
	}
	if _, _, err := config.ResolveOptionalOperatorSecrets(context.Background(), defaultPath, defaultPath, false); err == nil {
		t.Fatal("missing explicit env file accepted")
	}
}
