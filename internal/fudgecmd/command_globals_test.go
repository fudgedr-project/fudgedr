package fudgecmd

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestSliceFRepoCommandsAcceptSourceFlags(t *testing.T) {
	missingConfig := filepath.Join(t.TempDir(), "missing.toml")
	args := []string{"--source-project", "ct", "--source-env", "production"}
	code, err := runRepoProbe(context.Background(), args, missingConfig, "staging", "", false, true)
	if code != 2 || err == nil || strings.Contains(err.Error(), "unknown flag") {
		t.Fatalf("repo-probe source flags: code=%d err=%v", code, err)
	}
	code, err = runVerifyRepo(context.Background(), args, missingConfig, "staging", "", true)
	if code != 2 || err == nil || strings.Contains(err.Error(), "unknown flag") {
		t.Fatalf("verify-repo source flags: code=%d err=%v", code, err)
	}
	if _, err := ParseFlags([]string{"--source-project", "ct", "--source-env", "production"}, map[string]bool{}, map[string]bool{"source-project": true, "source-env": true}); err != nil {
		t.Fatalf("ParseFlags source flags: %v", err)
	}
}
