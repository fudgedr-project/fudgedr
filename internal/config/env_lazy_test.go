package config_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
)

func TestParseEnvFileLazyPreservesOpReferences(t *testing.T) {
	data := []byte(`# operator env file
export FUDGE_S3_WRITE_ACCESS_KEY_ID="op://vault/item/key"
FUDGE_S3_WRITE_SECRET_ACCESS_KEY='op://vault/item/secret'
RESTIC_PASSWORD = "restic-password" # inline comment
`)
	values, err := config.ParseEnvFileLazy(data)
	if err != nil {
		t.Fatalf("ParseEnvFileLazy: %v", err)
	}
	if values["FUDGE_S3_WRITE_ACCESS_KEY_ID"] != "op://vault/item/key" {
		t.Fatalf("access key = %q", values["FUDGE_S3_WRITE_ACCESS_KEY_ID"])
	}
	if values["FUDGE_S3_WRITE_SECRET_ACCESS_KEY"] != "op://vault/item/secret" {
		t.Fatalf("secret key = %q", values["FUDGE_S3_WRITE_SECRET_ACCESS_KEY"])
	}
	if values["RESTIC_PASSWORD"] != "restic-password" {
		t.Fatalf("restic password = %q", values["RESTIC_PASSWORD"])
	}
	if _, err := config.ParseEnvFileLazy([]byte("UNKNOWN_KEY=\"value\"\n")); err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("unknown key error = %v", err)
	}
	if _, err := config.ParseEnvFileLazy([]byte("RESTIC_PASSWORD=\"unterminated\n")); err == nil {
		t.Fatal("unterminated quote accepted")
	}
}

func TestResolveOptionalOperatorSecretsLazySkipsOpProvider(t *testing.T) {
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "op-called")
	script := "#!/bin/sh\n: > " + marker + "\nexit 1\n"
	if err := os.WriteFile(filepath.Join(binDir, "op"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	dir := t.TempDir()
	envPath := filepath.Join(dir, "env.production.sh")
	content := `export FUDGE_S3_WRITE_ACCESS_KEY_ID="op://vault/item/key"
FUDGE_S3_WRITE_SECRET_ACCESS_KEY="op://vault/item/secret"
RESTIC_PASSWORD="op://a/b"
`
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets, source, err := config.ResolveOptionalOperatorSecretsLazy(context.Background(), envPath, "", false)
	if err != nil {
		t.Fatalf("lazy resolve: %v", err)
	}
	if source != envPath {
		t.Fatalf("source = %q, want %q", source, envPath)
	}
	for key, want := range map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "op://vault/item/key",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "op://vault/item/secret",
		"RESTIC_PASSWORD":                  "op://a/b",
	} {
		if got, ok := secrets.Get(key); !ok || got != want {
			t.Fatalf("%s = %q (ok=%v), want %q", key, got, ok, want)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("lazy resolver invoked op provider: %v", err)
	}

	secrets, source, err = config.ResolveOptionalOperatorSecretsLazy(context.Background(), filepath.Join(dir, "missing.sh"), "", false)
	if err != nil || secrets != nil || source != filepath.Join(dir, "missing.sh") {
		t.Fatalf("optional missing default = %+v %q %v", secrets, source, err)
	}
	missingPath := filepath.Join(dir, "missing-explicit.sh")
	if _, _, err := config.ResolveOptionalOperatorSecretsLazy(context.Background(), envPath, missingPath, false); err == nil {
		t.Fatal("explicit missing env file accepted")
	}
	if _, _, err := config.ResolveOptionalOperatorSecretsLazy(context.Background(), envPath, envPath, true); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("from-process conflict = %v", err)
	}
	t.Setenv("FUDGE_S3_WRITE_ACCESS_KEY_ID", "op://vault/item/process-key")
	secrets, source, err = config.ResolveOptionalOperatorSecretsLazy(context.Background(), envPath, "", true)
	if err != nil || source != "process-environment" {
		t.Fatalf("process env lazy = %+v %q %v", secrets, source, err)
	}
	if value, ok := secrets.Get("FUDGE_S3_WRITE_ACCESS_KEY_ID"); !ok || value != "op://vault/item/process-key" {
		t.Fatalf("process op value = %q (ok=%v)", value, ok)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("process-env lazy resolver invoked op provider: %v", err)
	}
}

func TestResolveEnvFileLazyEnforcesModeAndSecretLengths(t *testing.T) {
	dir := t.TempDir()
	badMode := filepath.Join(dir, "env.bad-mode.sh")
	if err := os.WriteFile(badMode, []byte("RESTIC_PASSWORD=\"restic-password\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := config.ResolveEnvFileLazy(badMode); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("world-readable lazy env file error = %v", err)
	}
	shortSecret := filepath.Join(dir, "env.short.sh")
	if err := os.WriteFile(shortSecret, []byte("RESTIC_PASSWORD=\"short\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.ResolveEnvFileLazy(shortSecret); err == nil || !strings.Contains(err.Error(), "at least 8 bytes") {
		t.Fatalf("short lazy secret error = %v", err)
	}
	opSecret := filepath.Join(dir, "env.op.sh")
	if err := os.WriteFile(opSecret, []byte("RESTIC_PASSWORD=\"op://a/b/c\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets, err := config.ResolveEnvFileLazy(opSecret)
	if err != nil {
		t.Fatalf("short op reference rejected by lazy resolver: %v", err)
	}
	if value, ok := secrets.Get("RESTIC_PASSWORD"); !ok || value != "op://a/b/c" {
		t.Fatalf("lazy op value = %q (ok=%v)", value, ok)
	}
}
