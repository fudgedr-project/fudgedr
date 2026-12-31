package dockerx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func TestExecCaptureReturnsRawOutputAndBoundsOutput(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	defer sign.RestoreSecretRegistry(snapshot)
	secret := "exec-capture-secret-value"
	sign.RegisterSecrets([]string{secret})
	dir := t.TempDir()
	script := writeScript(t, dir, `#!/bin/sh
if [ "$1" = "exec" ] && [ "$4" = "echo" ]; then
  printf 'raw %s\n' 'exec-capture-secret-value'
  exit 0
fi
if [ "$1" = "exec" ] && [ "$4" = "large" ]; then
  head -c 64 /dev/zero | tr '\0' 'x'
  exit 0
fi
exit 1
`)
	client := &Client{Binary: script}
	result, err := client.ExecCapture(context.Background(), "container1", []string{"echo"}, 1024)
	if err != nil {
		t.Fatalf("exec capture: %v", err)
	}
	if !strings.Contains(result.RawStdout, secret) {
		t.Fatalf("raw stdout redacted or missing: %q", result.RawStdout)
	}
	if strings.Contains(result.Stdout, secret) || !strings.Contains(result.Stdout, "[REDACTED]") {
		t.Fatalf("diagnostic stdout not redacted: %q", result.Stdout)
	}
	if _, err := client.ExecCapture(context.Background(), "container1", []string{"large"}, 16); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("oversized capture error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "docker")); err != nil {
		t.Fatal(err)
	}
}
