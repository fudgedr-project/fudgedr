package restore

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

func restoreChecksFixture(t *testing.T) (*Runtime, *s3store.Lease, *s3store.VerificationManifest) {
	t.Helper()
	rt, _, lease := revalidateTestRuntime(t)
	source := filepath.Join(t.TempDir(), "source")
	if err := os.MkdirAll(source, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "file.txt"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := drivers.TreeManifest(source)
	if err != nil {
		t.Fatal(err)
	}
	client := resticx.New(resticx.Repo{Endpoint: "http://x", Bucket: "b", Project: "p", Env: "e", Password: "pw"})
	client.RunFunc = func(_ context.Context, args []string, _ io.Reader, extraFiles []*os.File, _, _ io.Writer) (int, error) {
		target := ""
		for index := 0; index+1 < len(args); index++ {
			if args[index] == "--target" {
				target = args[index+1]
			}
		}
		if len(extraFiles) > 0 && extraFiles[0] != nil && extraFiles[0].Name() != "" {
			target = filepath.Join(extraFiles[0].Name(), ".fudge-restore-root")
		}
		dir := filepath.Join(target, "data", "target")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return 1, err
		}
		if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("new"), 0o600); err != nil {
			return 1, err
		}
		return 0, nil
	}
	rt.Restic = client
	return rt, lease, manifest
}

func restoreChecksTarget(t *testing.T, name string, manifest *s3store.VerificationManifest) MappedTarget {
	t.Helper()
	targetDir := filepath.Join(t.TempDir(), "data", "target")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	driver := config.DriverConfig{Type: "path", Host: "coord", Path: targetDir}
	return MappedTarget{
		TargetName: name, Driver: driver,
		Source: s3store.ComponentRecord{
			Name: name, Host: "coord", Type: "path", MediaKind: "path",
			SnapshotID: "00000001", Path: "/data/target", Manifest: manifest,
		},
		Outcome: &drivers.PreflightOutcome{
			Component: name, Host: "coord", Type: "path", SnapshotID: "00000001",
			Path: targetDir, StagingRoot: filepath.Dir(targetDir), Manifest: manifest,
		},
	}
}

func restoreChecksState() *s3store.QuiesceState {
	return &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Owner: "owner", Coordinator: "coord", Phase: s3store.PhaseStopped,
	}
}

func TestRestoreComponentsPopulateVerificationChecks(t *testing.T) {
	rt, lease, manifest := restoreChecksFixture(t)
	state := restoreChecksState()
	result := &RestoreResult{Profile: config.ProfileRestore}
	target := restoreChecksTarget(t, "a", manifest)
	if _, err := restoreComponents(context.Background(), rt, lease, state, result, []MappedTarget{target}, RestoreOptions{Profile: config.ProfileRestore}, "op-1"); err != nil {
		t.Fatalf("restoreComponents: %v", err)
	}
	if len(result.Checks) == 0 {
		t.Fatal("restore produced no driver checks")
	}
	if len(result.Verification.Checks) != len(result.Checks) {
		t.Fatalf("verification checks = %d, want %d", len(result.Verification.Checks), len(result.Checks))
	}
	for index := range result.Checks {
		if result.Verification.Checks[index] != result.Checks[index] {
			t.Fatalf("verification check %d = %+v, want %+v", index, result.Verification.Checks[index], result.Checks[index])
		}
	}
}

func TestRestoreComponentsFailureKeepsExistingVerificationChecks(t *testing.T) {
	rt, lease, manifest := restoreChecksFixture(t)
	state := restoreChecksState()
	result := &RestoreResult{Profile: config.ProfileRestore}
	good := restoreChecksTarget(t, "a", manifest)
	badManifest := *manifest
	badManifest.TreeHash = strings.Repeat("b", 64)
	bad := restoreChecksTarget(t, "b", &badManifest)
	if _, err := restoreComponents(context.Background(), rt, lease, state, result, []MappedTarget{good, bad}, RestoreOptions{Profile: config.ProfileRestore}, "op-1"); err == nil {
		t.Fatal("restoreComponents succeeded with mismatched manifest")
	}
	if len(result.Checks) == 0 {
		t.Fatal("prior component check was dropped on failure")
	}
	if len(result.Verification.Checks) != len(result.Checks) {
		t.Fatalf("failure verification checks = %d, want %d", len(result.Verification.Checks), len(result.Checks))
	}
	for index := range result.Checks {
		if result.Verification.Checks[index] != result.Checks[index] {
			t.Fatalf("failure verification check %d = %+v, want %+v", index, result.Verification.Checks[index], result.Checks[index])
		}
	}
}
