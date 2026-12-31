package drivers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func TestSpoolRootDirFailsClosedWithoutRootOwnedDefault(t *testing.T) {
	t.Setenv("FUDGE_SPOOL_DIR", "")
	t.Setenv("FUDGE_E2E_TEST_MODE", "")
	defaultDir := filepath.Join(t.TempDir(), "spool")
	if _, err := spoolRootDirFor(defaultDir); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("non-root spool dir error = %v", err)
	}
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	if testmode.Enabled() {
		if root, err := spoolRootDirFor(defaultDir); err != nil || root != os.TempDir() {
			t.Fatalf("test-mode spool fallback = %q, %v", root, err)
		}
	} else if _, err := spoolRootDirFor(defaultDir); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("production build accepted test-mode spool fallback: %v", err)
	}
	t.Setenv("FUDGE_E2E_TEST_MODE", "")
	explicit := filepath.Join(t.TempDir(), "explicit-spool")
	t.Setenv("FUDGE_SPOOL_DIR", explicit)
	previous := allowUntrustedExplicitSpoolDirForTests
	allowUntrustedExplicitSpoolDirForTests = false
	defer func() { allowUntrustedExplicitSpoolDirForTests = previous }()
	if _, err := SpoolRootDir(); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("non-root explicit spool dir error = %v", err)
	}
	link := filepath.Join(t.TempDir(), "spool-link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FUDGE_SPOOL_DIR", link)
	if _, err := SpoolRootDir(); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink explicit spool dir error = %v", err)
	}
	loose := filepath.Join(t.TempDir(), "loose-spool")
	if err := os.MkdirAll(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FUDGE_SPOOL_DIR", loose)
	if _, err := SpoolRootDir(); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("non-0700 explicit spool dir error = %v", err)
	}
}

func TestSpoolDirForIsUniqueAndCleansOperationParent(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	runtime := Runtime{ScratchDir: root}
	first, err := SpoolDirFor(runtime, "op-1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := SpoolDirFor(runtime, "op-1")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("spool directories collided: %s", first)
	}
	parent := filepath.Dir(first)
	if parent != filepath.Join(root, safeIdentifier("op-1")) {
		t.Fatalf("spool parent = %s, want %s", parent, filepath.Join(root, safeIdentifier("op-1")))
	}
	for _, dir := range []string{first, second} {
		info, statErr := os.Stat(dir)
		if statErr != nil || !info.IsDir() {
			t.Fatalf("spool dir %s missing: %v", dir, statErr)
		}
	}
	RemoveSpoolDir(first, true)
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatalf("first spool dir not removed: %v", err)
	}
	if _, err := os.Stat(parent); err != nil {
		t.Fatalf("operation parent removed while second spool dir exists: %v", err)
	}
	RemoveSpoolDir(second, true)
	if _, err := os.Stat(parent); !os.IsNotExist(err) {
		t.Fatalf("empty operation parent not removed: %v", err)
	}
}

func TestSpoolDirForHashesLongOperationIDsWithoutCollision(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	runtime := Runtime{ScratchDir: root}
	sharedPrefix := strings.Repeat("operation-", 8)
	firstID := sharedPrefix + "one"
	secondID := sharedPrefix + "two"
	first, err := SpoolDirFor(runtime, firstID)
	if err != nil {
		t.Fatal(err)
	}
	second, err := SpoolDirFor(runtime, secondID)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(first) == filepath.Dir(second) {
		t.Fatalf("long operation IDs collided: %s", filepath.Dir(first))
	}
	if len(filepath.Base(filepath.Dir(first))) > 48 {
		t.Fatalf("operation spool dir name too long: %q", filepath.Base(filepath.Dir(first)))
	}
	if err := CleanupSpoolDirFor(runtime, firstID); err != nil {
		t.Fatalf("cleanup first spool dir: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(first)); !os.IsNotExist(err) {
		t.Fatalf("first operation spool dir not removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(second)); err != nil {
		t.Fatalf("second operation spool dir removed: %v", err)
	}
	RemoveSpoolDir(second, true)
}
