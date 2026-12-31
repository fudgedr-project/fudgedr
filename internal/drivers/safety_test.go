package drivers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"golang.org/x/sys/unix"
)

// Spec: DRV-017, DRV-018, RST-009
func TestRenameAsideSwapCreatesVerifiedSafetyCopy(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "old.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	staging, safety := restorePaths(target, "op-1", "cfg")
	staged, err := openStagedRestore(target, staging, safety)
	if err != nil {
		t.Fatal(err)
	}
	defer staged.close()
	restoredRel := filepath.Join(stagedRestoreRoot, "restored")
	restoredDir := filepath.Join(staging, restoredRel)
	if err := os.MkdirAll(restoredDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoredDir, "new.txt"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	staged.restoredRel = restoredRel
	if err := staged.captureRestoredIdentity(); err != nil {
		t.Fatal(err)
	}
	var targetStat unix.Stat_t
	if err := unix.Lstat(target, &targetStat); err != nil {
		t.Fatal(err)
	}
	if err := staged.verifyBeforeSwap(); err != nil {
		t.Fatalf("verifyBeforeSwap: %v", err)
	}
	if err := staged.swap(); err != nil {
		t.Fatalf("swap: %v", err)
	}
	if err := verifySafetyCopyIdentity(safety, targetStat, true); err != nil {
		t.Fatalf("verifySafetyCopyIdentity: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(target, "new.txt")); err != nil || string(data) != "new" {
		t.Fatalf("restored target = %q err=%v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(safety, "old.txt")); err != nil || string(data) != "old" {
		t.Fatalf("safety copy = %q err=%v", data, err)
	}
	if _, err := os.Stat(restoredDir); !os.IsNotExist(err) {
		t.Fatalf("staging restored path still present after swap: %v", err)
	}
}

func TestVerifySafetyCopyIdentityRejectsMissingMismatchAndSymlink(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "file.txt"), []byte("baseline"), 0o644); err != nil {
		t.Fatal(err)
	}
	var targetStat unix.Stat_t
	if err := unix.Lstat(target, &targetStat); err != nil {
		t.Fatal(err)
	}
	if err := verifySafetyCopyIdentity(filepath.Join(root, "missing"), targetStat, true); err == nil {
		t.Fatal("missing safety copy accepted")
	}
	mismatch := filepath.Join(root, "mismatch")
	if err := os.MkdirAll(mismatch, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verifySafetyCopyIdentity(mismatch, targetStat, true); err == nil {
		t.Fatal("mismatched safety copy identity accepted")
	}
	if err := verifySafetyCopyIdentity(target, targetStat, false); err == nil {
		t.Fatal("safety copy accepted when target was absent before swap")
	}
	symlink := filepath.Join(root, "symlink")
	if err := os.Symlink(target, symlink); err != nil {
		t.Fatal(err)
	}
	if err := verifySafetyCopyIdentity(symlink, targetStat, true); err == nil {
		t.Fatal("symlinked safety copy accepted")
	}
}

// Spec: DRV-016
func TestRewriteMySQLQualifierSkipsLiteralsAndComments(t *testing.T) {
	t.Parallel()
	statement := "CREATE VIEW `v` AS SELECT 'app.users', `app`.`users` FROM app.users /* app.users */ -- app.users\n"
	rewritten := rewriteMySQLQualifier(statement, "app", "app_tmp")
	for _, preserved := range []string{"'app.users'", "/* app.users */", "-- app.users"} {
		if !strings.Contains(rewritten, preserved) {
			t.Fatalf("rewrite changed literal/comment %q:\n%s", preserved, rewritten)
		}
	}
	if !strings.Contains(rewritten, "`app_tmp`.`users`") || !strings.Contains(rewritten, "FROM `app_tmp`.users") {
		t.Fatalf("rewrite did not qualify identifiers:\n%s", rewritten)
	}
}

func TestDumpPipelineFailurePrioritizesInitiatingSide(t *testing.T) {
	t.Parallel()
	resticErr := errors.New("restic root cause")
	dockerErr := errors.New("docker canceled")
	counter := &byteCounter{}
	err := dumpPipelineFailure(context.Background(), Runtime{Docker: &dockerx.Client{}},
		dumpResticResult{err: resticErr},
		dumpDockerResult{result: dockerx.Result{ExitCode: 1, Stderr: "broken pipe"}, err: dockerErr},
		counter, "restic")
	if err == nil || !strings.Contains(err.Error(), "restic root cause") || strings.Contains(err.Error(), "docker canceled") {
		t.Fatalf("restic-initiated failure = %v", err)
	}
	err = dumpPipelineFailure(context.Background(), Runtime{Docker: &dockerx.Client{}},
		dumpResticResult{err: resticErr},
		dumpDockerResult{result: dockerx.Result{ExitCode: 1, Stderr: "docker root cause"}},
		counter, "docker")
	if err == nil || !strings.Contains(err.Error(), "docker root cause") {
		t.Fatalf("docker-initiated failure = %v", err)
	}
}
