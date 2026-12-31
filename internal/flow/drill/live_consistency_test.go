package drill_test

import (
	"context"
	"errors"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Spec: DRL-011
func TestLiveHandshakePendingDeleteFailurePreservesSuccessMarker(t *testing.T) {
	t.Parallel()
	failure := &ReviewStoreFailure{FailDel: func(key string, _ int) bool {
		return strings.Contains(key, "state/pending-drill.json")
	}}
	rt, controlStore, lease := NewLiveConsistencyFixture(t, failure)
	SeedMatchingLivePending(t, controlStore, lease)

	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	proc := &sshx.InteractiveProcess{Stdin: stdinW, Stdout: stdoutR, Stderr: stderrR, Done: make(chan error, 1)}
	go func() {
		_, _ = io.WriteString(stdoutW, `FUDGE_FINALIZE {"profile":"restore","success":true,"source_run_id":"run-1","verification":{"ok":true}}`+"\n")
		_ = stdoutW.Close()
	}()
	stdinCh := make(chan string, 1)
	go func() {
		data, _ := io.ReadAll(stdinR)
		stdinCh <- string(data)
	}()
	state := &drill.LiveHandshakeState{}
	drill.ConsumeLiveHandshake(context.Background(), rt, controlStore, proc, "root@stage", "ctx", LiveDrillOperatorOptions{RunID: "run-1"}, "attempt-1", "run-1", state)
	_ = stdinW.Close()
	_ = stderrW.Close()
	if state.MarkerErr != nil {
		t.Fatalf("handshake marker error = %v, want cleanup warning only", state.MarkerErr)
	}
	if !state.PendingDeleteFailed {
		t.Fatal("handshake did not record pending delete failure")
	}
	if got := <-stdinCh; got != "ok\n" {
		t.Fatalf("handshake stdin response = %q, want ok", got)
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
	if err != nil {
		t.Fatalf("load live marker: %v", err)
	}
	if marker.Result != s3store.DrillResultSuccess {
		t.Fatalf("live success marker was overwritten after pending delete failure: %+v", marker)
	}
	if pending, err := s3store.LoadPendingDrillResult(context.Background(), controlStore); err != nil || pending == nil {
		t.Fatalf("pending result lost after delete failure: %+v err=%v", pending, err)
	}
}

// Spec: DRL-011
func TestRecoverPendingLiveResultRetainsPendingWhenMarkerWriteFails(t *testing.T) {
	t.Parallel()
	failure := &ReviewStoreFailure{FailPut: func(key string, _ []byte) bool {
		return strings.Contains(key, "drills/live/latest.json")
	}}
	rt, controlStore, lease := NewLiveConsistencyFixture(t, failure)
	SeedMatchingLivePending(t, controlStore, lease)
	state := &drill.LiveHandshakeState{}
	_, handled, retainPending, markerErr := drill.RecoverPendingLiveResult(
		context.Background(), rt, controlStore, "root@stage", "ctx",
		LiveDrillOperatorOptions{RunID: "run-1"}, "attempt-1", "run-1",
		errors.New("live drill exited without finalize handshake"), state,
	)
	if handled || !retainPending || markerErr == nil {
		t.Fatalf("recover pending = handled=%v retainPending=%v markerErr=%v", handled, retainPending, markerErr)
	}
	if pending, err := s3store.LoadPendingDrillResult(context.Background(), controlStore); err != nil || pending == nil {
		t.Fatalf("pending result was not retained after marker write failure: %+v err=%v", pending, err)
	}
}

func writeLiveOperatorConfig(t *testing.T, dir, serverURL, publicKey string) string {
	t.Helper()
	base := `schema = 1
uncloud_context = "prod-ctx"
[project]
name = "p"
schedule = "hourly"
compose = ["compose.yaml"]
[retention]
keep_last = 1
keep_failed_days = 1
[s3]
endpoint = "` + serverURL + `"
bucket = "bucket"
[signing]
public_key = "` + publicKey + `"
[drill]
live_context = "staging-ctx"
[drivers.db]
type = "postgres"
host = "prod-a"
service = "db"
database = "db"
`
	production := `[project]
coordinator = "prod-a"
[hosts.prod-a]
ssh = "root@prod-a"
[drill]
host = "root@drill"
`
	staging := `uncloud_context = "staging-ctx"
[project]
coordinator = "stage"
compose = ["compose.yaml"]
[hosts.stage]
ssh = "root@stage"
[drill]
live_target = true
[drivers.db]
type = "postgres"
host = "stage"
service = "db"
database = "db"
`
	for name, content := range map[string]string{
		"fudge.toml": base, "fudge.production.toml": production, "fudge.staging.toml": staging,
		"compose.yaml": "services:\n  db:\n    image: postgres:16\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "env.staging.sh"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "fudge.toml")
}

// Spec: DRL-010, DRL-011
func TestLiveDrillVerifyAndWaitErrorsAreJoined(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	dir := t.TempDir()
	publicKey, privateKey := QuiesceSigningKeys(t)
	publicB64 := sign.PublicKeyBase64(privateKey)
	configPath := writeLiveOperatorConfig(t, dir, server.URL, publicB64)
	sshScript := filepath.Join(dir, "ssh")
	script := `#!/bin/sh
printf '%s\n' 'FUDGE_FINALIZE {"profile":"restore","success":true,"source_run_id":"run-1","verification":{"ok":true}}'
IFS= read -r ack || true
exit 1
`
	if err := os.WriteFile(sshScript, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	prodStore := NewReviewStore(t, server, "p/production")
	prod := &Runtime{
		Config: &config.Config{
			Project:        config.ProjectConfig{Name: "p", Coordinator: "prod-a"},
			UncloudContext: "prod-ctx",
			S3:             config.S3Config{Endpoint: server.URL, Bucket: "bucket"},
			Signing:        config.SigningConfig{PublicKey: publicB64},
			Drill:          config.DrillConfig{LiveContext: "staging-ctx", LiveTargetEnv: "staging", LiveVerifyCommand: "exit 7"},
			Hosts:          map[string]config.HostConfig{"prod-a": {SSH: "root@prod-a"}},
		},
		ConfigPath: configPath, ConfigDir: dir,
		SourceProject: "p", SourceEnv: "production",
		Store: prodStore, PublicKey: publicKey, PrivateKey: privateKey,
		Secrets: &config.Secrets{Values: map[string]string{
			"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "k",
			"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "s",
		}},
		SSH: &sshx.Runner{
			SSHBinary: sshScript,
			RunFunc: func(_ context.Context, target sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
				switch {
				case strings.Contains(command, "id -u"):
					return sshx.Result{ExitCode: 0, Stdout: "0\n"}, nil
				case strings.Contains(command, "/var/lib/uncloud/machine.json"):
					if strings.Contains(target.SSH, "stage") {
						return sshx.Result{ExitCode: 0, Stdout: `{"Name":"stage"}`}, nil
					}
					return sshx.Result{ExitCode: 42}, nil
				case strings.Contains(command, "/etc/machine-id"):
					return sshx.Result{ExitCode: 0, Stdout: "machine-id-" + target.SSH + "\n"}, nil
				}
				return sshx.Result{ExitCode: 0, Stdout: "0\n"}, nil
			},
		},
	}
	result, err := drill.RunLiveDrillOperator(context.Background(), prod, LiveDrillOperatorOptions{RunID: "run-1"})
	if err == nil {
		t.Fatal("live drill succeeded despite verify and wait errors")
	}
	if result == nil || result.Success {
		t.Fatalf("live drill result = %+v err = %v, want failed result", result, err)
	}
	message := err.Error()
	if !strings.Contains(message, "live verify command failed") || !strings.Contains(message, "exit status 7") {
		t.Fatalf("joined error missing verify failure: %s", message)
	}
	if !strings.Contains(message, "exit status 1") {
		t.Fatalf("joined error missing wait error: %s", message)
	}
}

func TestLivePostHandshakeFailurePreservesPriorLastSuccess(t *testing.T) {
	t.Parallel()
	rt, controlStore, _ := NewLiveConsistencyFixture(t, nil)
	ctx := context.Background()
	now := time.Now().UTC()
	prior := s3store.DrillAttempt{
		AttemptID: "attempt-0", RunID: "run-0", Timestamp: now.Add(-time.Hour).Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "root@stage (ctx)", Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(ctx, rt.Store, rt.PrivateKey, "live", "p", "e", prior); err != nil {
		t.Fatal(err)
	}
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	proc := &sshx.InteractiveProcess{Stdin: stdinW, Stdout: stdoutR, Stderr: stderrR, Done: make(chan error, 1)}
	go func() {
		_, _ = io.WriteString(stdoutW, `FUDGE_FINALIZE {"profile":"restore","success":true,"source_run_id":"run-1","verification":{"ok":true}}`+"\n")
		_ = stdoutW.Close()
	}()
	go func() {
		_, _ = io.Copy(io.Discard, stdinR)
	}()
	state := &drill.LiveHandshakeState{}
	drill.ConsumeLiveHandshake(ctx, rt, controlStore, proc, "root@stage", "ctx", LiveDrillOperatorOptions{RunID: "run-1"}, "attempt-1", "run-1", state)
	if state.MarkerErr != nil {
		t.Fatalf("handshake marker error = %v", state.MarkerErr)
	}
	_ = stdinW.Close()
	_ = stderrW.Close()
	if state.PriorLastSuccess == nil || state.PriorLastSuccess.AttemptID != "attempt-0" {
		t.Fatalf("prior last_success not captured: %+v", state.PriorLastSuccess)
	}
	provisional, _, err := s3store.LoadDrillMarker(ctx, rt.Store, rt.PublicKey, "live")
	if err != nil || provisional.LastSuccess == nil || provisional.LastSuccess.AttemptID != "attempt-1" {
		t.Fatalf("provisional marker = %+v err=%v", provisional, err)
	}
	result, err := drill.LiveDrillPostHandshakeFailure(ctx, rt, controlStore, "root@stage", "ctx", "attempt-1", "run-1", state, errors.New("target exited 1"), "")
	if err == nil || result == nil || result.Success {
		t.Fatalf("post-handshake failure result=%+v err=%v", result, err)
	}
	marker, _, err := s3store.LoadDrillMarker(ctx, rt.Store, rt.PublicKey, "live")
	if err != nil {
		t.Fatal(err)
	}
	if marker.Result != s3store.DrillResultFailure || marker.LastAttempt.AttemptID != "attempt-1" || marker.LastAttempt.Result != s3store.DrillResultFailure {
		t.Fatalf("failed last_attempt not recorded: %+v", marker)
	}
	if marker.LastSuccess == nil || marker.LastSuccess.AttemptID != "attempt-0" || marker.LastSuccess.RunID != "run-0" {
		t.Fatalf("prior last_success erased: %+v", marker.LastSuccess)
	}
}

func liveIsolationTestRuntime(t *testing.T, serverURL, publicB64, configPath string) *Runtime {
	t.Helper()
	return &Runtime{
		Config: &config.Config{
			Project:        config.ProjectConfig{Name: "p", Coordinator: "prod-a"},
			UncloudContext: "prod-ctx",
			S3:             config.S3Config{Endpoint: serverURL, Bucket: "bucket"},
			Signing:        config.SigningConfig{PublicKey: publicB64},
			Drill:          config.DrillConfig{LiveContext: "staging-ctx", LiveTargetEnv: "staging"},
			Hosts:          map[string]config.HostConfig{"prod-a": {SSH: "root@prod-a"}},
		},
		ConfigPath: configPath, ConfigDir: filepath.Dir(configPath),
		SourceProject: "p", SourceEnv: "production",
		SSH: &sshx.Runner{RunFunc: func(_ context.Context, target sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
			switch {
			case strings.Contains(command, "id -u"):
				return sshx.Result{ExitCode: 0, Stdout: "0\n"}, nil
			case strings.Contains(command, "/var/lib/uncloud/machine.json"):
				return sshx.Result{ExitCode: 42}, nil
			case strings.Contains(command, "/etc/machine-id"):
				return sshx.Result{ExitCode: 0, Stdout: "machine-id-" + target.SSH + "\n"}, nil
			}
			return sshx.Result{ExitCode: 0}, nil
		}},
	}
}

// Spec: DRL-001, CFG-024
func TestLiveDrillOperatorRejectsLiveTargetIsolationViolations(t *testing.T) {
	t.Parallel()
	t.Run("missing machine identity fails closed", func(t *testing.T) {
		t.Parallel()
		_, server := NewFlowFakeS3(t)
		dir := t.TempDir()
		_, privateKey := QuiesceSigningKeys(t)
		publicB64 := sign.PublicKeyBase64(privateKey)
		configPath := writeLiveOperatorConfig(t, dir, server.URL, publicB64)
		prod := liveIsolationTestRuntime(t, server.URL, publicB64, configPath)
		_, err := drill.RunLiveDrillOperator(context.Background(), prod, LiveDrillOperatorOptions{RunID: "run-1"})
		if err == nil || !strings.Contains(err.Error(), "refusing live drill") || !strings.Contains(err.Error(), "machine.json is missing") {
			t.Fatalf("missing live-target identity error = %v, want machine.json is missing", err)
		}
	})
	t.Run("DNS alias to production IP fails closed", func(t *testing.T) {
		t.Parallel()
		_, server := NewFlowFakeS3(t)
		dir := t.TempDir()
		_, privateKey := QuiesceSigningKeys(t)
		publicB64 := sign.PublicKeyBase64(privateKey)
		configPath := writeLiveOperatorConfig(t, dir, server.URL, publicB64)
		stagingPath := filepath.Join(dir, "fudge.staging.toml")
		data, err := os.ReadFile(stagingPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stagingPath, []byte(strings.Replace(string(data), `ssh = "root@stage"`, `ssh = "root@localhost"`, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		prod := liveIsolationTestRuntime(t, server.URL, publicB64, configPath)
		prod.Config.Hosts["prod-a"] = config.HostConfig{SSH: "root@127.0.0.1"}
		_, err = drill.RunLiveDrillOperator(context.Background(), prod, LiveDrillOperatorOptions{RunID: "run-1"})
		if err == nil || !strings.Contains(err.Error(), "resolves to production host") {
			t.Fatalf("DNS alias live drill error = %v, want resolves to production host", err)
		}
	})
}
