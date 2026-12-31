package fudgecmd

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withStdin(t *testing.T, input string) {
	t.Helper()
	old := os.Stdin
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(writer, input); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	os.Stdin = reader
	t.Cleanup(func() {
		os.Stdin = old
		_ = reader.Close()
	})
}

// Spec: CLI-023
func TestRepoKeyFudgeHelpDocumentsSubcommands(t *testing.T) {
	t.Parallel()
	addHelp := fudgeHelp("repo-key-add")
	if !strings.Contains(addHelp, "repo-key-add") || !strings.Contains(addHelp, "--role") || !strings.Contains(addHelp, "--dry-run") {
		t.Fatalf("repo-key-add help = %q", addHelp)
	}
	removeHelp := fudgeHelp("repo-key-remove")
	if !strings.Contains(removeHelp, "repo-key-remove") || !strings.Contains(removeHelp, "--role") || !strings.Contains(removeHelp, "--key-id") {
		t.Fatalf("repo-key-remove help = %q", removeHelp)
	}
	top := fudgeHelp("")
	if !strings.Contains(top, "repo-key-add") || !strings.Contains(top, "repo-key-remove") {
		t.Fatalf("top-level fudge help missing repo key subcommands: %q", top)
	}
}

// Spec: CLI-023
func TestRepoKeyAddInvalidStdinJSONReturnsUsage(t *testing.T) {
	withStdin(t, "not-json")
	missing := filepath.Join(t.TempDir(), "missing.toml")
	code, err := runRepoKeyAdd(context.Background(), []string{"--role", "drill"}, missing, "production", "", false)
	if code != 2 || err == nil || !strings.Contains(err.Error(), "decode repo-key-add request") {
		t.Fatalf("invalid stdin: code=%d err=%v", code, err)
	}
}

// Spec: CLI-023
func TestRepoKeyAddRejectsUnknownFlag(t *testing.T) {
	withStdin(t, `{"password":"drill-pass"}`)
	missing := filepath.Join(t.TempDir(), "missing.toml")
	code, err := runRepoKeyAdd(context.Background(), []string{"--role", "drill", "--bogus"}, missing, "production", "", false)
	if code != 2 || err == nil || !strings.Contains(err.Error(), "unknown flag") {
		t.Fatalf("unknown flag: code=%d err=%v", code, err)
	}
}

// Spec: CLI-023
func TestRepoKeyRemoveAcceptsRepeatedKeyIDs(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "missing.toml")
	code, err := runRepoKeyRemove(context.Background(), []string{"--role", "drill", "--key-id", "00000001", "--key-id", "00000002"}, missing, "production", "", false)
	if code != 2 || err == nil || strings.Contains(err.Error(), "unknown flag") {
		t.Fatalf("repo-key-remove flags: code=%d err=%v", code, err)
	}
}
