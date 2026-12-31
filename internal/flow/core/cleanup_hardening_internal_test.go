package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: SAF-010
func TestCleanupTimeoutForDerivesRecoverBudget(t *testing.T) {
	t.Parallel()
	if got := CleanupTimeoutFor(nil, s3store.OperationBackup); got != CleanupTimeout {
		t.Fatalf("backup cleanup timeout = %s, want %s", got, CleanupTimeout)
	}
	if got := CleanupTimeoutFor(nil, s3store.OperationRecover); got != config.QuiesceStopBudget {
		t.Fatalf("nil runtime recover cleanup timeout = %s, want %s", got, config.QuiesceStopBudget)
	}
	rt := &Runtime{Config: &config.Config{Quiesce: config.QuiesceConfig{StopGrace: "30s"}}}
	if got, want := CleanupTimeoutFor(rt, s3store.OperationRecover), 30*time.Second+config.QuiesceStopBudget; got != want {
		t.Fatalf("default stop grace recover cleanup timeout = %s, want %s", got, want)
	}
	rt.Config.Quiesce.StopGrace = "10m"
	if got, want := CleanupTimeoutFor(rt, s3store.OperationRecover), 20*time.Minute; got != want {
		t.Fatalf("max stop grace recover cleanup timeout = %s, want %s", got, want)
	}
	if got := CleanupTimeoutFor(rt, s3store.OperationRestore); got != CleanupTimeout {
		t.Fatalf("restore cleanup timeout = %s, want %s", got, CleanupTimeout)
	}
}

// Spec: SAF-010
func TestCleanupDetachedTimeoutsScaleForRecover(t *testing.T) {
	req := CleanupRequest{Operation: s3store.OperationRecover, StopGrace: "10m"}
	if got, want := cleanupTimeoutForRequest(req), 20*time.Minute; got != want {
		t.Fatalf("recover request timeout = %s, want %s", got, want)
	}
	if got, want := cleanupUnitTimeoutFor(req), 21*time.Minute; got != want {
		t.Fatalf("recover unit timeout = %s, want %s", got, want)
	}
	if got, want := cleanupWaitTimeoutFor(req), 21*time.Minute+30*time.Second; got != want {
		t.Fatalf("recover wait timeout = %s, want %s", got, want)
	}
	args := strings.Join(systemdCleanupArgs("unit", "", "/run/req.json", "/bin/fudge", false, cleanupUnitTimeoutFor(req)), " ")
	if !strings.Contains(args, "--property=TimeoutStartSec=1260s") {
		t.Fatalf("recover systemd args = %q, want scaled TimeoutStartSec", args)
	}
	backupReq := CleanupRequest{Operation: s3store.OperationBackup, StopGrace: "10m"}
	if got := cleanupUnitTimeoutFor(backupReq); got != CleanupUnitTimeout {
		t.Fatalf("backup unit timeout = %s, want %s", got, CleanupUnitTimeout)
	}
	backupArgs := strings.Join(systemdCleanupArgs("unit", "", "/run/req.json", "/bin/fudge", false, cleanupUnitTimeoutFor(backupReq)), " ")
	if !strings.Contains(backupArgs, "--property=TimeoutStartSec=6min") {
		t.Fatalf("backup systemd args = %q, want 6min", backupArgs)
	}
}

// Spec: SAF-010
func TestCreateCleanupProcessEnvFileModeContentAndCleanup(t *testing.T) {
	t.Setenv("FUDGE_S3_WRITE_ACCESS_KEY_ID", "process-access")
	t.Setenv("FUDGE_S3_WRITE_SECRET_ACCESS_KEY", "process-secret")
	t.Setenv("AWS_DEFAULT_REGION", "eu-west-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "host-access")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "host-secret")
	t.Setenv("FUDGE_SIGNING_PRIVATE_KEY", "signing-private")
	t.Setenv("RESTIC_PASSWORD", "restic-password")
	t.Setenv("FUDGE_SIGNING_PUBLIC_KEY", "signing-public")
	t.Setenv("UNRELATED_PROCESS_VALUE", "must-not-be-written")
	secrets := &config.Secrets{Values: map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "secret-access",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "secret-secret",
		"FUDGE_SIGNING_PRIVATE_KEY":        "secret-signing",
		"RESTIC_PASSWORD":                  "secret-restic",
	}}
	path, err := createCleanupProcessEnvFile(secrets)
	if err != nil {
		t.Fatalf("create cleanup env file: %v", err)
	}
	defer os.Remove(path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cleanup env file mode = %o, want 0600", info.Mode().Perm())
	}
	if os.Geteuid() == 0 {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid != 0 {
			t.Fatalf("cleanup env file uid = %d, want 0", stat.Uid)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values, err := config.ParseEnvFile(data)
	if err != nil {
		t.Fatalf("parse cleanup env file: %v", err)
	}
	want := map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "secret-access",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "secret-secret",
		"FUDGE_SIGNING_PRIVATE_KEY":        "secret-signing",
		"RESTIC_PASSWORD":                  "secret-restic",
		"AWS_DEFAULT_REGION":               "eu-west-1",
		"AWS_ACCESS_KEY_ID":                "host-access",
		"AWS_SECRET_ACCESS_KEY":            "host-secret",
		"FUDGE_SIGNING_PUBLIC_KEY":         "signing-public",
	}
	for key, value := range want {
		if values[key] != value {
			t.Fatalf("cleanup env %s = %q, want %q", key, values[key], value)
		}
	}
	if _, ok := values["UNRELATED_PROCESS_VALUE"]; ok {
		t.Fatal("cleanup env file included an unrelated process value")
	}
	if strings.Contains(string(data), "must-not-be-written") {
		t.Fatal("cleanup env file leaked unrelated process value")
	}
}

// Spec: SAF-010
func TestNewCleanupRuntimeRemovesTempEnvFileAfterLoad(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "cleanup.env")
	if err := os.WriteFile(envPath, []byte("AWS_DEFAULT_REGION=\"us-east-1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "fudge.toml")
	invalidConfig := `schema = 1
uncloud_context = "ctx"

[project]
name = "ct"
schedule = "hourly"
compose = ["compose.yaml"]

[s3]
endpoint = "http://127.0.0.1:9"
bucket = "bucket"

[signing]
public_key = "not-a-valid-public-key"

[lease]
ttl = "15m"
`
	if err := os.WriteFile(configPath, []byte(invalidConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := NewCleanupRuntime(context.Background(), CleanupRequest{
		ConfigPath: configPath, EnvName: "production", Project: "ct", Env: "production",
		EnvFile: envPath, TempEnvFile: true, ScratchOnly: true,
	})
	if err == nil {
		t.Fatal("invalid signing config cleanup runtime succeeded")
	}
	if _, statErr := os.Stat(envPath); !os.IsNotExist(statErr) {
		t.Fatalf("temp cleanup env file not removed after load: %v", statErr)
	}
}

// Spec: SAF-010
func TestRunCleanupDetachedRemovesProcessEnvFileOnChildFailure(t *testing.T) {
	stubDir := t.TempDir()
	recordPath := filepath.Join(stubDir, "request.json")
	script := fmt.Sprintf(`#!/bin/sh
prev=""
for arg in "$@"; do
  if [ "$prev" = "--request-file" ]; then cp "$arg" %q; fi
  prev="$arg"
done
exit 1
`, recordPath)
	if err := os.WriteFile(filepath.Join(stubDir, "systemd-run"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INVOCATION_ID", "test-systemd")
	t.Setenv("PATH", stubDir+":"+os.Getenv("PATH"))
	t.Setenv("FUDGE_S3_WRITE_ACCESS_KEY_ID", "key")
	t.Setenv("FUDGE_S3_WRITE_SECRET_ACCESS_KEY", "secret")
	t.Setenv("FUDGE_SIGNING_PRIVATE_KEY", "signing")
	t.Setenv("RESTIC_PASSWORD", "password")
	err := RunCleanupDetached(context.Background(), CleanupRequest{
		Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationBackup, EnvFromProcess: true,
	}, true)
	if err == nil {
		t.Fatal("detached cleanup child failure succeeded")
	}
	data, readErr := os.ReadFile(recordPath)
	if readErr != nil {
		t.Fatalf("read recorded cleanup request: %v", readErr)
	}
	var recorded CleanupRequest
	if err := json.Unmarshal(data, &recorded); err != nil {
		t.Fatalf("decode recorded cleanup request: %v", err)
	}
	if !recorded.TempEnvFile || recorded.EnvFile == "" {
		t.Fatalf("recorded cleanup request missing temp env file: %+v", recorded)
	}
	if _, statErr := os.Stat(recorded.EnvFile); !os.IsNotExist(statErr) {
		t.Fatalf("temp cleanup env file not removed after spawn failure: %v", statErr)
	}
}

// Spec: SAF-010
func TestCleanupSubprocessEnvironmentStripsSecrets(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "host-access")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "host-secret")
	t.Setenv("FUDGE_S3_WRITE_SECRET_ACCESS_KEY", "write-secret")
	t.Setenv("RESTIC_PASSWORD", "restic-secret")
	t.Setenv("FUDGE_SIGNING_PRIVATE_KEY", "signing-secret")
	env := CleanupSubprocessEnvironment()
	for _, entry := range env {
		key := entry
		if index := strings.IndexByte(entry, '='); index >= 0 {
			key = entry[:index]
		}
		switch key {
		case "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "FUDGE_S3_WRITE_SECRET_ACCESS_KEY", "RESTIC_PASSWORD", "FUDGE_SIGNING_PRIVATE_KEY":
			t.Fatalf("CleanupSubprocessEnvironment included secret key %s", key)
		}
		if strings.Contains(entry, "host-secret") || strings.Contains(entry, "write-secret") || strings.Contains(entry, "restic-secret") || strings.Contains(entry, "signing-secret") {
			t.Fatalf("CleanupSubprocessEnvironment included secret value in %s", key)
		}
	}
}

// Spec: SAF-010
func TestBuildCleanupRequestCarriesProcessEnvAndStopGrace(t *testing.T) {
	secrets := &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "pw"}}
	rt := &Runtime{
		Config:         &config.Config{Quiesce: config.QuiesceConfig{StopGrace: "45s"}},
		EnvFromProcess: true, Secrets: secrets,
		SourceProject: "p", SourceEnv: "e",
	}
	req := BuildCleanupRequest(rt, s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationRecover,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseFailed, Owner: "owner", Coordinator: "coord",
	}, nil, "reason")
	if !req.EnvFromProcess || req.ProcessSecrets != secrets || req.StopGrace != "45s" || req.EnvFile != "" {
		t.Fatalf("cleanup request env fields = %+v", req)
	}
}
