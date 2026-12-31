package sshx

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func TestResultRawOutputUnredactedAndDiagnosticsRedacted(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	canary := "ssh-raw-output-canary-3b9f"
	sign.RegisterSecrets([]string{canary})
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\nprintf '{\"success\":false,\"token\":\""+canary+"\"}\\n'\nprintf 'err "+canary+"\\n' >&2\nexit 0\n")
	runner := &Runner{SSHBinary: script}
	result, err := runner.Run(context.Background(), Target{SSH: "root@host"}, "true", nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(result.RawStdout, canary) || !strings.Contains(result.RawStderr, canary) {
		t.Fatalf("raw output unexpectedly redacted: %+v", result)
	}
	if strings.Contains(result.Stdout, canary) || strings.Contains(result.Stderr, canary) {
		t.Fatalf("diagnostic output leaked secret: %+v", result)
	}
	if !strings.Contains(result.Stdout, "[REDACTED]") || !strings.Contains(result.Stderr, "[REDACTED]") {
		t.Fatalf("diagnostic output missing redaction marker: %+v", result)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(result.RawStdout), &parsed); err != nil {
		t.Fatalf("raw stdout is not valid JSON: %v", err)
	}
	if parsed["success"] != false {
		t.Fatalf("raw JSON success field = %#v, want false", parsed["success"])
	}
	if parsed["token"] != canary {
		t.Fatalf("raw JSON token field = %#v, want canary", parsed["token"])
	}
}

func TestReadFileReturnsRawBytes(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	canary := "ssh-readfile-raw-canary-6a2d"
	sign.RegisterSecrets([]string{canary})
	payload := `{"success":false,"password":"` + canary + `"}`
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\nprintf '%s' '"+payload+"'\n")
	runner := &Runner{SSHBinary: script}
	data, err := runner.ReadFile(context.Background(), Target{SSH: "root@host"}, "/etc/fudge/app.json")
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if string(data) != payload {
		t.Fatalf("ReadFile returned %q, want raw %q", string(data), payload)
	}
	if !strings.Contains(string(data), canary) {
		t.Fatalf("ReadFile redacted secret bytes: %q", string(data))
	}
}

func TestRawOutputBoundedOnTruncation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\nhead -c 4194305 /dev/zero | tr '\\0' 'x'\nhead -c 4194305 /dev/zero | tr '\\0' 'y' >&2\n")
	runner := &Runner{SSHBinary: script}
	result, err := runner.Run(context.Background(), Target{SSH: "root@host"}, "true", nil)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncation error, got result=%+v err=%v", result, err)
	}
	const captureLimit = 4 << 20
	if len(result.RawStdout) != captureLimit || len(result.RawStderr) != captureLimit {
		t.Fatalf("raw lengths stdout=%d stderr=%d, want %d", len(result.RawStdout), len(result.RawStderr), captureLimit)
	}
	if len(result.Stdout) != captureLimit || len(result.Stderr) != captureLimit {
		t.Fatalf("redacted lengths stdout=%d stderr=%d, want %d", len(result.Stdout), len(result.Stderr), captureLimit)
	}
}

func TestReadFileMissingFileErrorRedacted(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	canary := "ssh-readfile-error-canary-8c4e"
	sign.RegisterSecrets([]string{canary})
	dir := t.TempDir()
	script := writeScript(t, dir, "#!/bin/sh\necho 'cat failed "+canary+"' >&2\nexit 1\n")
	runner := &Runner{SSHBinary: script}
	_, err := runner.ReadFile(context.Background(), Target{SSH: "root@host"}, filepath.Join(os.TempDir(), "missing"))
	if err == nil {
		t.Fatal("expected read failure")
	}
	if strings.Contains(err.Error(), canary) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("read error not redacted: %v", err)
	}
}
