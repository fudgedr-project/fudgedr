package resticx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func TestMustRunReturnsCommandErrorWithExitCode(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	canary := "restic-command-error-canary-91aa"
	sign.RegisterSecrets([]string{canary})
	client := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, _, stderr io.Writer) (int, error) {
		_, _ = io.WriteString(stderr, "failed "+canary+"\n")
		return 7, nil
	})
	_, err := client.Snapshots(context.Background(), nil, false)
	if err == nil {
		t.Fatal("expected command failure")
	}
	var commandErr *CommandError
	if !errors.As(err, &commandErr) {
		t.Fatalf("error is not CommandError: %T %v", err, err)
	}
	if commandErr.ExitCode != 7 {
		t.Fatalf("ExitCode = %d, want 7", commandErr.ExitCode)
	}
	if strings.Contains(err.Error(), canary) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("command error not redacted: %v", err)
	}
}

func TestReadOnlyRejectsMutatingSubcommands(t *testing.T) {
	t.Parallel()
	blocked := []string{"init", "backup", "forget", "prune", "key", "copy", "unlock", "repair", "rebuild-index", "migrate"}
	modes := []struct {
		name         string
		readOnlyArg  bool
		repoReadOnly bool
	}{
		{name: "read-only argument", readOnlyArg: true},
		{name: "read-only repository", repoReadOnly: true},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			for _, subcommand := range blocked {
				t.Run(subcommand, func(t *testing.T) {
					called := false
					client := hookRestic(t, func(context.Context, []string, io.Reader, []*os.File, io.Writer, io.Writer) (int, error) {
						called = true
						return 0, nil
					})
					client.Repo.ReadOnly = mode.repoReadOnly
					_, err := client.Run(context.Background(), mode.readOnlyArg, []string{subcommand}, nil)
					if err == nil {
						t.Fatalf("mutating subcommand %q allowed in read-only mode", subcommand)
					}
					if !strings.Contains(err.Error(), "read-only") {
						t.Fatalf("unexpected error for %q: %v", subcommand, err)
					}
					if called {
						t.Fatalf("restic was executed for blocked subcommand %q", subcommand)
					}
				})
			}
		})
	}
}

func TestReadOnlyAllowsOnlyListedSubcommands(t *testing.T) {
	t.Parallel()
	allowed := []string{"cat", "check", "dump", "snapshots", "stats", "version", "restore"}
	for _, subcommand := range allowed {
		t.Run(subcommand, func(t *testing.T) {
			var logged []string
			client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, _, _ io.Writer) (int, error) {
				logged = append([]string{}, args...)
				return 0, nil
			})
			client.Repo.CacheDir = ""
			if _, err := client.Run(context.Background(), true, []string{subcommand, "arg"}, nil); err != nil {
				t.Fatalf("allowed read-only subcommand %q rejected: %v", subcommand, err)
			}
			line := strings.Join(logged, " ")
			if !strings.HasPrefix(line, "--no-lock "+subcommand) {
				t.Fatalf("logged args = %q, want --no-lock %s", line, subcommand)
			}
		})
	}
}

func TestReadOnlyRepositoryBlocksForgetAndBackup(t *testing.T) {
	t.Parallel()
	called := false
	client := hookRestic(t, func(context.Context, []string, io.Reader, []*os.File, io.Writer, io.Writer) (int, error) {
		called = true
		return 0, nil
	})
	client.Repo.ReadOnly = true
	if err := client.Forget(context.Background(), []string{"00000001"}); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("Forget on read-only repo = %v, want read-only rejection", err)
	}
	if _, err := client.BackupStdin(context.Background(), "/db.sql", []byte("data"), nil); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("BackupStdin on read-only repo = %v, want read-only rejection", err)
	}
	if called {
		t.Fatal("restic executed for blocked read-only repository operations")
	}
}

func TestRestoreToDirPassesOpenDirectoryDescriptor(t *testing.T) {
	t.Parallel()
	targetDir := filepath.Join(t.TempDir(), "restore-target")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dirFile, err := os.Open(targetDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dirFile.Close()
	var loggedArgs []string
	descriptorMatches := false
	client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, extraFiles []*os.File, _, _ io.Writer) (int, error) {
		loggedArgs = append([]string{}, args...)
		if len(extraFiles) != 1 {
			return 1, fmt.Errorf("inherited file count = %d, want 1", len(extraFiles))
		}
		inheritedInfo, statErr := extraFiles[0].Stat()
		if statErr != nil {
			return 1, statErr
		}
		targetInfo, statErr := os.Stat(targetDir)
		if statErr != nil {
			return 1, statErr
		}
		descriptorMatches = os.SameFile(inheritedInfo, targetInfo)
		return 0, nil
	})
	client.Repo.CacheDir = ""
	if err := client.RestoreToDir(context.Background(), "a1b2c3d4", dirFile, true); err != nil {
		t.Fatalf("restore to dir: %v", err)
	}
	expectedTarget := "/dev/fd/3"
	if runtime.GOOS == "linux" {
		expectedTarget = "/proc/self/fd/3"
	}
	expectedArgs := "--no-lock restore a1b2c3d4 --target " + expectedTarget
	if strings.Join(loggedArgs, " ") != expectedArgs {
		t.Fatalf("restic args = %q, want %q", strings.Join(loggedArgs, " "), expectedArgs)
	}
	if !descriptorMatches {
		t.Fatal("inherited descriptor is not the target directory")
	}
}

func TestRestoreToDirRejectsNilDirectoryAndPropagatesExitCode(t *testing.T) {
	t.Parallel()
	client := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, _, stderr io.Writer) (int, error) {
		_, _ = io.WriteString(stderr, "restore failed\n")
		return 5, nil
	})
	if err := client.RestoreToDir(context.Background(), "00000001", nil, true); err == nil {
		t.Fatal("expected nil directory rejection")
	}
	targetDir := filepath.Join(t.TempDir(), "target")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dirFile, err := os.Open(targetDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dirFile.Close()
	err = client.RestoreToDir(context.Background(), "00000001", dirFile, true)
	if err == nil {
		t.Fatal("expected restore failure")
	}
	var commandErr *CommandError
	if !errors.As(err, &commandErr) || commandErr.ExitCode != 5 {
		t.Fatalf("RestoreToDir error = %v, want CommandError exit 5", err)
	}
}

func TestUnlockRejectsReadOnlyRepository(t *testing.T) {
	t.Parallel()
	called := false
	client := hookRestic(t, func(context.Context, []string, io.Reader, []*os.File, io.Writer, io.Writer) (int, error) {
		called = true
		return 0, nil
	})
	client.Repo.ReadOnly = true
	err := client.Unlock(context.Background())
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("Unlock on read-only repo = %v, want read-only rejection", err)
	}
	if called {
		t.Fatal("restic unlock executed in read-only mode")
	}
}

func TestUnlockRunsUnlockWithoutNoLock(t *testing.T) {
	t.Parallel()
	var logged []string
	client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, _, _ io.Writer) (int, error) {
		logged = append([]string{}, args...)
		return 0, nil
	})
	client.Repo.CacheDir = ""
	if err := client.Unlock(context.Background()); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if line := strings.Join(logged, " "); line != "unlock" {
		t.Fatalf("logged args = %q, want unlock", line)
	}
}

func TestUnlockAllRemovesAllLocksAndRejectsReadOnly(t *testing.T) {
	t.Parallel()
	var logged []string
	client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, _, _ io.Writer) (int, error) {
		logged = append([]string{}, args...)
		return 0, nil
	})
	client.Repo.CacheDir = ""
	if err := client.UnlockAll(context.Background()); err != nil {
		t.Fatalf("UnlockAll: %v", err)
	}
	if line := strings.Join(logged, " "); line != "unlock --remove-all" {
		t.Fatalf("logged args = %q, want unlock --remove-all", line)
	}
	called := false
	readOnly := hookRestic(t, func(context.Context, []string, io.Reader, []*os.File, io.Writer, io.Writer) (int, error) {
		called = true
		return 0, nil
	})
	readOnly.Repo.ReadOnly = true
	if err := readOnly.UnlockAll(context.Background()); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("UnlockAll on read-only repo = %v, want read-only rejection", err)
	}
	if called {
		t.Fatal("restic unlock --remove-all executed on read-only repository")
	}
	if _, err := client.Run(context.Background(), true, []string{"unlock", "--remove-all"}, nil); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("read-only UnlockAll args = %v, want read-only rejection", err)
	}
}
