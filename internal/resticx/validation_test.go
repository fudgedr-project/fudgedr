package resticx

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateHexID(t *testing.T) {
	t.Parallel()
	valid := []string{"deadbeef", "0123456789abcdef", strings.Repeat("a", 64)}
	for _, id := range valid {
		if err := ValidateHexID(id); err != nil {
			t.Fatalf("ValidateHexID(%q) = %v, want nil", id, err)
		}
	}
	invalid := []string{
		"", "snap", "0000000", "deadbeefg",
		"--dry-run", "--target=/tmp/evil", "-v",
		"DEADBEEF", "deadBEEF", "dead beef", "deadbeef\n", "\tdeadbeef",
		"deadbeef\x00", "deadbeef\x1b", strings.Repeat("a", 65),
	}
	for _, id := range invalid {
		err := ValidateHexID(id)
		if err == nil {
			t.Fatalf("ValidateHexID(%q) = nil, want error", id)
		}
		if !strings.Contains(err.Error(), "restic") || !strings.Contains(err.Error(), "snapshot/key ID") {
			t.Fatalf("ValidateHexID(%q) error %q not actionable", id, err)
		}
	}
}

func TestAdversarialSnapshotIDRejectedBeforeSubprocess(t *testing.T) {
	t.Parallel()
	adversarial := []string{"--dry-run", "--target=/tmp/evil", "-v", "DEADBEEF", "short", "", " deadbeef", "deadbeef\n", "deadbeef\x00"}
	targetDir := filepath.Join(t.TempDir(), "target")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dirFile, err := os.Open(targetDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dirFile.Close()
	for _, id := range adversarial {
		t.Run(strings.ReplaceAll(id, "\n", `\n`), func(t *testing.T) {
			called := false
			client := hookRestic(t, func(context.Context, []string, io.Reader, []*os.File, io.Writer, io.Writer) (int, error) {
				called = true
				return 0, nil
			})
			ctx := context.Background()
			if err := client.Restore(ctx, id, "/tmp/target", true); err == nil {
				t.Fatalf("Restore accepted %q", id)
			}
			if err := client.RestoreToDir(ctx, id, dirFile, true); err == nil {
				t.Fatalf("RestoreToDir accepted %q", id)
			}
			if err := client.RestoreToDirSubdir(ctx, id, dirFile, "sub", true); err == nil {
				t.Fatalf("RestoreToDirSubdir accepted %q", id)
			}
			if _, err := client.Dump(ctx, id, "/db.sql", true); err == nil {
				t.Fatalf("Dump accepted %q", id)
			}
			if err := client.DumpTo(ctx, id, "/db.sql", true, io.Discard); err == nil {
				t.Fatalf("DumpTo accepted %q", id)
			}
			if _, err := client.SnapshotPaths(ctx, id, true); err == nil {
				t.Fatalf("SnapshotPaths accepted %q", id)
			}
			if _, err := client.Stats(ctx, id, true); err == nil {
				t.Fatalf("Stats accepted %q", id)
			}
			if err := client.Forget(ctx, []string{id}); err == nil {
				t.Fatalf("Forget accepted %q", id)
			}
			if err := client.RemoveKey(ctx, id); err == nil {
				t.Fatalf("RemoveKey accepted %q", id)
			}
			if called {
				t.Fatalf("restic executed for adversarial ID %q", id)
			}
		})
	}
}

func TestAdversarialTagsRejectedBeforeSubprocess(t *testing.T) {
	t.Parallel()
	invalid := []string{"", "-v", "--tag=x", "ok\x00bad", "ok\nbad", "ok\x1fbad", "ok\x7fbad"}
	for _, tag := range invalid {
		t.Run(strings.ReplaceAll(tag, "\n", `\n`), func(t *testing.T) {
			called := false
			client := hookRestic(t, func(context.Context, []string, io.Reader, []*os.File, io.Writer, io.Writer) (int, error) {
				called = true
				return 0, nil
			})
			ctx := context.Background()
			if _, err := client.Snapshots(ctx, []string{tag}, true); err == nil {
				t.Fatalf("Snapshots accepted tag %q", tag)
			}
			if _, err := client.BackupPath(ctx, "/data", []string{tag}); err == nil {
				t.Fatalf("BackupPath accepted tag %q", tag)
			}
			if _, err := client.BackupStdin(ctx, "/db.sql", []byte("data"), []string{tag}); err == nil {
				t.Fatalf("BackupStdin accepted tag %q", tag)
			}
			if _, err := client.BackupStdinReader(ctx, "/db.sql", strings.NewReader("data"), []string{tag}); err == nil {
				t.Fatalf("BackupStdinReader accepted tag %q", tag)
			}
			if called {
				t.Fatalf("restic executed for invalid tag %q", tag)
			}
		})
	}
}

func TestValidTagsAndIDsReachRestic(t *testing.T) {
	t.Parallel()
	called := 0
	client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		called++
		switch {
		case hasArg(args, "backup"):
			_, _ = io.WriteString(stdout, `{"message_type":"summary","snapshot_id":"deadbeef"}`+"\n")
		case hasArg(args, "stats"):
			_, _ = io.WriteString(stdout, `{"total_size":1}`)
		case hasArg(args, "snapshots"):
			_, _ = io.WriteString(stdout, `[]`)
		}
		return 0, nil
	})
	ctx := context.Background()
	if _, err := client.Snapshots(ctx, []string{"run=abc", "component=db"}, true); err != nil {
		t.Fatalf("Snapshots valid tag: %v", err)
	}
	if _, err := client.BackupPath(ctx, "/data", []string{"run=abc"}); err != nil {
		t.Fatalf("BackupPath valid tag: %v", err)
	}
	if err := client.Restore(ctx, "deadbeef", "/tmp/target", true); err != nil {
		t.Fatalf("Restore valid ID: %v", err)
	}
	if _, err := client.Stats(ctx, "0123456789abcdef", true); err != nil {
		t.Fatalf("Stats valid ID: %v", err)
	}
	if err := client.Forget(ctx, []string{"deadbeef", "0123456789abcdef"}); err != nil {
		t.Fatalf("Forget valid IDs: %v", err)
	}
	if called != 5 {
		t.Fatalf("restic call count = %d, want 5", called)
	}
}
