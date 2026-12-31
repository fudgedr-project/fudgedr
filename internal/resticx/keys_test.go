package resticx

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// Spec: STO-020, STO-022
func TestListKeysParsesJSONAndUsesReadOnly(t *testing.T) {
	t.Parallel()
	var logged []string
	client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		logged = append([]string{}, args...)
		_, _ = io.WriteString(stdout, `[{"current":true,"id":"00000001","userName":"","hostName":"","created":"2026-01-01T00:00:00Z"},{"current":false,"id":"00000002","userName":"fudge:proj:prod:peer","hostName":"fudgedr"}]`)
		return 0, nil
	})
	keys, err := client.ListKeys(context.Background(), true)
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("keys = %d, want 2: %+v", len(keys), keys)
	}
	if !keys[0].Current || keys[0].ID != "00000001" || keys[0].UserName != "" || keys[0].HostName != "" {
		t.Fatalf("first key wrong: %+v", keys[0])
	}
	if keys[1].Current || keys[1].ID != "00000002" || keys[1].UserName != "fudge:proj:prod:peer" || keys[1].HostName != "fudgedr" || keys[1].Created != "" {
		t.Fatalf("second key wrong: %+v", keys[1])
	}
	if !hasArg(logged, "--no-lock") || !hasArg(logged, "key") || !hasArg(logged, "list") || !hasArg(logged, "--json") {
		t.Fatalf("key list args wrong: %v", logged)
	}
}

// Spec: STO-020, STO-022
func TestListKeysWithPasswordWrongPasswordReturnsExit12(t *testing.T) {
	t.Parallel()
	client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, _, stderr io.Writer) (int, error) {
		if !hasArg(args, "--no-lock") {
			t.Errorf("ListKeysWithPassword missing --no-lock: %v", args)
		}
		_, _ = io.WriteString(stderr, "Fatal: wrong password")
		return 12, nil
	})
	originalPassword := client.Repo.Password
	_, err := client.ListKeysWithPassword(context.Background(), "wrong-password")
	if err == nil {
		t.Fatal("expected wrong password error")
	}
	var commandErr *CommandError
	if !errors.As(err, &commandErr) {
		t.Fatalf("error is not CommandError: %T %v", err, err)
	}
	if commandErr.ExitCode != 12 {
		t.Fatalf("ExitCode = %d, want 12", commandErr.ExitCode)
	}
	if client.Repo.Password != originalPassword {
		t.Fatalf("ListKeysWithPassword mutated Repo.Password to %q", client.Repo.Password)
	}
}

// Spec: STO-020, STO-022
func TestAddKeyUsesInheritedFDPipeAndParsesID(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing-tmpdir"))
	const newPassword = "new-role-password-canary"
	var (
		passwordPath string
		content      string
		seenArgs     []string
	)
	client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, extraFiles []*os.File, stdout, _ io.Writer) (int, error) {
		seenArgs = append([]string{}, args...)
		for index, arg := range args {
			if strings.Contains(arg, newPassword) {
				t.Errorf("new password leaked in argv: %v", args)
			}
			if arg == "--new-password-file" && index+1 < len(args) {
				passwordPath = args[index+1]
			}
		}
		if passwordPath == "" {
			t.Fatal("missing --new-password-file argument")
		}
		if len(extraFiles) != 1 {
			t.Fatalf("inherited files = %d, want 1", len(extraFiles))
		}
		data, err := io.ReadAll(extraFiles[0])
		if err != nil {
			t.Fatalf("read password pipe: %v", err)
		}
		content = string(data)
		_, _ = io.WriteString(stdout, "saved new key with ID 00000002\n")
		return 0, nil
	})
	id, err := client.AddKey(context.Background(), "fudge:proj:prod:peer", "fudgedr", newPassword)
	if err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	if id != "00000002" {
		t.Fatalf("AddKey id = %q, want 00000002", id)
	}
	if content != newPassword {
		t.Fatalf("password pipe content = %q, want %q", content, newPassword)
	}
	if passwordPath != resticPasswordFilePath() {
		t.Fatalf("--new-password-file = %q, want %q", passwordPath, resticPasswordFilePath())
	}
	if passwordPath != "/dev/fd/3" && passwordPath != "/proc/self/fd/3" {
		t.Fatalf("--new-password-file = %q, want fd 3 path", passwordPath)
	}
	for _, want := range []string{"key", "add", "--user", "fudge:proj:prod:peer", "--host", "fudgedr", "--new-password-file"} {
		if !hasArg(seenArgs, want) {
			t.Fatalf("AddKey args missing %q: %v", want, seenArgs)
		}
	}
	if hasArg(seenArgs, "--no-lock") {
		t.Fatalf("AddKey must not run read-only: %v", seenArgs)
	}
}

// Spec: STO-020, STO-022
func TestAddKeyRealSubprocessReadsInheritedFDWithoutTMPDIR(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing-tmpdir"))
	script := writeScript(t, t.TempDir(), "restic", `#!/bin/sh
path=""
while [ $# -gt 0 ]; do
  case "$1" in
    --new-password-file) path="$2"; shift 2 ;;
    *) shift ;;
  esac
done
pw=$(cat "$path") || exit 1
if [ "$pw" != "new-role-password-canary" ]; then
  echo "wrong password" >&2
  exit 1
fi
printf 'saved new key with ID 00000003\n'
`)
	client := New(testRepo(script))
	id, err := client.AddKey(context.Background(), "fudge:proj:prod:peer", "fudgedr", "new-role-password-canary")
	if err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	if id != "00000003" {
		t.Fatalf("AddKey id = %q, want 00000003", id)
	}
}

// Spec: STO-020, STO-021, STO-022
func TestAddKeyCommandFailureRedactsAndValidatesArgs(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	canary := "restic-addkey-stdout-canary-77cc"
	sign.RegisterSecrets([]string{canary})
	var passwordPath string
	called := false
	client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, extraFiles []*os.File, stdout, stderr io.Writer) (int, error) {
		called = true
		if len(extraFiles) == 1 {
			_, _ = io.Copy(io.Discard, extraFiles[0])
		}
		for index, arg := range args {
			if arg == "--new-password-file" && index+1 < len(args) {
				passwordPath = args[index+1]
			}
		}
		_, _ = io.WriteString(stdout, "stdout "+canary+"\n")
		_, _ = io.WriteString(stderr, "stderr "+canary+"\n")
		return 1, nil
	})
	if _, err := client.AddKey(context.Background(), "", "host", "password"); err == nil {
		t.Fatal("empty user accepted")
	}
	if _, err := client.AddKey(context.Background(), "user", "", "password"); err == nil {
		t.Fatal("empty host accepted")
	}
	if _, err := client.AddKey(context.Background(), "user", "host", ""); err == nil {
		t.Fatal("empty password accepted")
	}
	if called {
		t.Fatal("restic executed for invalid AddKey arguments")
	}
	_, err := client.AddKey(context.Background(), "user", "host", "password")
	if err == nil {
		t.Fatal("expected AddKey command failure")
	}
	if strings.Contains(err.Error(), canary) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("AddKey error not redacted: %v", err)
	}
	if passwordPath != resticPasswordFilePath() {
		t.Fatalf("--new-password-file = %q, want %q", passwordPath, resticPasswordFilePath())
	}
}

// Spec: STO-020, STO-022
func TestRemoveKeyRunsNonReadOnlyCommand(t *testing.T) {
	t.Parallel()
	var listArgs, removeArgs []string
	called := 0
	client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		called++
		if hasArg(args, "list") {
			listArgs = append([]string{}, args...)
			_, _ = io.WriteString(stdout, `[{"current":true,"id":"00000001"},{"current":false,"id":"00000002"}]`)
			return 0, nil
		}
		removeArgs = append([]string{}, args...)
		return 0, nil
	})
	if err := client.RemoveKey(context.Background(), "00000002"); err != nil {
		t.Fatalf("RemoveKey: %v", err)
	}
	if !hasArg(listArgs, "--no-lock") || !hasArg(listArgs, "list") {
		t.Fatalf("RemoveKey key list args = %v, want read-only key list", listArgs)
	}
	if hasArg(removeArgs, "--no-lock") {
		t.Fatalf("RemoveKey must not run read-only: %v", removeArgs)
	}
	line := strings.Join(removeArgs, " ")
	if !strings.Contains(line, "key remove 00000002") {
		t.Fatalf("RemoveKey args = %q", line)
	}
	before := called
	if err := client.RemoveKey(context.Background(), ""); err == nil {
		t.Fatal("empty key ID accepted")
	}
	if called != before {
		t.Fatal("restic executed for invalid key ID")
	}
}

// Spec: STO-020, STO-022
func TestRemoveKeyRefusesCurrentLastAndUnknownKey(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		keyID    string
		keysJSON string
		wantErr  string
	}{
		{
			name:     "current key",
			keyID:    "00000002",
			keysJSON: `[{"current":true,"id":"00000002"},{"current":false,"id":"00000003"}]`,
			wantErr:  "current key",
		},
		{
			name:     "last key",
			keyID:    "00000002",
			keysJSON: `[{"current":false,"id":"00000002"}]`,
			wantErr:  "last repository key",
		},
		{
			name:     "unknown key",
			keyID:    "00000002",
			keysJSON: `[{"current":true,"id":"00000001"},{"current":false,"id":"00000003"}]`,
			wantErr:  "not found",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			removeCalled := false
			client := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
				if hasArg(args, "list") {
					_, _ = io.WriteString(stdout, tc.keysJSON)
					return 0, nil
				}
				removeCalled = true
				return 0, nil
			})
			err := client.RemoveKey(context.Background(), tc.keyID)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("RemoveKey error = %v, want %q", err, tc.wantErr)
			}
			if removeCalled {
				t.Fatal("restic key remove executed despite guard")
			}
		})
	}
}

// Spec: STO-020, STO-022
func TestAddKeyRejectsUnparseableOrInvalidKeyID(t *testing.T) {
	t.Parallel()
	for _, output := range []string{
		"",
		"saved new key without an id\n",
		"saved new key with ID not-hex\n",
		"saved new key with ID --dry-run\n",
	} {
		t.Run(output, func(t *testing.T) {
			t.Parallel()
			client := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, extraFiles []*os.File, stdout, _ io.Writer) (int, error) {
				if len(extraFiles) == 1 {
					_, _ = io.Copy(io.Discard, extraFiles[0])
				}
				_, _ = io.WriteString(stdout, output)
				return 0, nil
			})
			if _, err := client.AddKey(context.Background(), "user", "host", "password"); err == nil {
				t.Fatalf("AddKey accepted key add output %q", output)
			}
		})
	}
}

// Spec: STO-020, STO-022
func TestReadOnlyKeyValidationAllowsOnlyList(t *testing.T) {
	t.Parallel()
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
			called := false
			client := hookRestic(t, func(context.Context, []string, io.Reader, []*os.File, io.Writer, io.Writer) (int, error) {
				called = true
				return 0, nil
			})
			client.Repo.ReadOnly = mode.repoReadOnly
			if _, err := client.Run(context.Background(), mode.readOnlyArg, []string{"key", "list", "--json"}, nil); err != nil {
				t.Fatalf("key list rejected in read-only mode: %v", err)
			}
			called = false
			for _, args := range [][]string{
				{"key"},
				{"key", "add", "--user", "u", "--host", "h", "--new-password-file", "/tmp/x"},
				{"key", "remove", "00000002"},
				{"key", "passwd"},
			} {
				_, err := client.Run(context.Background(), mode.readOnlyArg, args, nil)
				if err == nil || !strings.Contains(err.Error(), "read-only") {
					t.Fatalf("mutating key command %v = %v, want read-only rejection", args, err)
				}
			}
			if called {
				t.Fatal("restic executed for blocked key operation")
			}
		})
	}
}
