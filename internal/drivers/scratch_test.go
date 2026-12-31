package drivers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
)

// Spec: DRV-017, SAF-010
func TestCleanupScratchSpoolResourceValidatedAndScoped(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	runtime := Runtime{Cfg: &config.Config{}, ScratchDir: root}
	actual := filepath.Join(root, safeIdentifier("run-1"))
	literal := filepath.Join(root, "run-1")
	for _, dir := range []string{actual, literal} {
		if err := os.MkdirAll(filepath.Join(dir, "nested"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "nested", "dump"), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := filepath.Join(root, "other-run")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CleanupScratchResourcesForOperation(context.Background(), runtime, "host-a", "run-1", []string{"spool:host-a:run-1"}); err != nil {
		t.Fatalf("cleanup spool resource: %v", err)
	}
	for _, dir := range []string{actual, literal} {
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Fatalf("spool dir %s not removed: %v", dir, err)
		}
	}
	if _, err := os.Lstat(other); err != nil {
		t.Fatalf("unrelated spool dir removed: %v", err)
	}
	for _, bad := range []string{"spool:host-a:../evil", "spool:host-a:run/../x", "spool:host-a:", "spool:host-a:run.1"} {
		if err := CleanupScratchResourcesForOperation(context.Background(), runtime, "host-a", "run-1", []string{bad}); err == nil {
			t.Fatalf("unsafe spool resource %q accepted", bad)
		}
	}
	if err := CleanupScratchResourcesForOperation(context.Background(), runtime, "host-a", "other-op", []string{"spool:host-a:run-1"}); err == nil {
		t.Fatal("spool cleanup accepted mismatched run/operation ID")
	}
	hostMismatch := filepath.Join(root, safeIdentifier("run-2"))
	if err := os.MkdirAll(hostMismatch, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CleanupScratchResourcesForOperation(context.Background(), runtime, "host-a", "run-2", []string{"spool:host-b:run-2"}); err != nil {
		t.Fatalf("host-mismatched spool cleanup: %v", err)
	}
	if _, err := os.Lstat(hostMismatch); err != nil {
		t.Fatalf("host-mismatched spool dir removed: %v", err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	linkRun := safeIdentifier("run-3")
	if err := os.Symlink(outside, filepath.Join(root, linkRun)); err != nil {
		t.Fatal(err)
	}
	if err := CleanupScratchResourcesForOperation(context.Background(), runtime, "host-a", "run-3", []string{"spool:host-a:run-3"}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink spool dir cleanup error = %v", err)
	}
	if _, err := os.Lstat(outside); err != nil {
		t.Fatalf("symlink target removed: %v", err)
	}
}
