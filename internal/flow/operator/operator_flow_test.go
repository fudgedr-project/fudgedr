package operator_test

import (
	"context"
	"encoding/json"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/doctor"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOfflineCleanupFailureRetainsOwnershipDir(t *testing.T) {
	t.Parallel()
	rt := &Runtime{Docker: HookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		switch args[0] {
		case "ps":
			return dockerx.Result{RawStdout: "cid1\n"}, nil
		case "rm":
			return dockerx.Result{RawStderr: "rm failed\n", ExitCode: 1}, nil
		case "volume":
			return dockerx.Result{}, nil
		}
		return dockerx.Result{}, nil
	})}
	scratchRoot := filepath.Join(t.TempDir(), "drills")
	invocationID := "inv-1"
	invocationDir := filepath.Join(scratchRoot, invocationID)
	if err := os.MkdirAll(invocationDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := drill.DrillOwnerMarker{Owner: "fudgedr", Invocation: invocationID, Created: time.Now().UTC().Format(time.RFC3339)}
	data, _ := json.Marshal(marker)
	if err := os.WriteFile(filepath.Join(invocationDir, ".fudge-drill-owner"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	err := drill.CleanupCurrentDrillResources(context.Background(), rt, invocationID, invocationDir, scratchRoot)
	if err == nil {
		t.Fatal("expected cleanup error")
	}
	if _, statErr := os.Stat(invocationDir); statErr != nil {
		t.Fatalf("ownership directory removed despite cleanup failure: %v", statErr)
	}
}

func TestOfflineStaleCleanupFailureRetainsDir(t *testing.T) {
	t.Parallel()
	old := time.Now().UTC().Add(-48 * time.Hour)
	inspectJSON := `[{"Config":{"Labels":{"fudge.drill.owner":"fudgedr","fudge.drill.invocation":"inv-1","fudge.drill.created":"` + old.Format(time.RFC3339) + `"}}}]`
	rt := &Runtime{Docker: HookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		switch args[0] {
		case "ps":
			return dockerx.Result{RawStdout: "cid1\n"}, nil
		case "inspect":
			return dockerx.Result{RawStdout: inspectJSON + "\n"}, nil
		case "rm":
			return dockerx.Result{ExitCode: 1}, nil
		case "volume":
			return dockerx.Result{}, nil
		}
		return dockerx.Result{}, nil
	})}
	scratchRoot := filepath.Join(t.TempDir(), "drills")
	invocationDir := filepath.Join(scratchRoot, "inv-1")
	if err := os.MkdirAll(invocationDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := drill.DrillOwnerMarker{Owner: "fudgedr", Invocation: "inv-1", Created: old.Format(time.RFC3339)}
	data, _ := json.Marshal(marker)
	if err := os.WriteFile(filepath.Join(invocationDir, ".fudge-drill-owner"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	err := drill.CleanupStaleDrillResources(context.Background(), rt, scratchRoot, time.Now().UTC().Add(-24*time.Hour))
	if err == nil {
		t.Fatal("expected stale cleanup error")
	}
	if _, statErr := os.Stat(invocationDir); statErr != nil {
		t.Fatalf("ownership directory removed despite container removal failure: %v", statErr)
	}
}

// Spec: OPS-024, STO-004
func TestVerifySnapshotsEligibilityAndTags(t *testing.T) {
	t.Parallel()
	snapshots := []map[string]any{{
		"id": "00000001", "short_id": "00000001",
		"tags": []string{"fudge", "run=run-1", "project=p", "env=other", "component=cfg", "host=host-a"},
	}}
	payload, _ := json.Marshal(snapshots)
	resticClient := HookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := stdout.Write(payload)
		return 0, err
	})
	resticClient.Repo.Endpoint = "http://x"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	rt := &Runtime{Restic: resticClient, SourceProject: "p", SourceEnv: "e"}
	record := s3store.RunRecord{
		Schema: 1, RunID: "run-1", Status: s3store.RunStatusCommitted, Project: "p", Env: "e",
		StartedAt: time.Now().UTC().Format(time.RFC3339), FinishedAt: time.Now().UTC().Format(time.RFC3339),
		ExpectedComponents: []string{"cfg", "missing"},
		Components: []s3store.ComponentRecord{{
			Name: "cfg", Type: "path", Host: "host-a", SnapshotID: "00000001",
			Manifest: &s3store.VerificationManifest{Version: 1, Tables: map[string]int64{"t": 1}},
		}},
		ResticCheck:  s3store.ResticCheck{Performed: true, OK: true},
		Verification: s3store.Verification{OK: true},
	}
	entry := s3store.RecordEntry{RunID: "run-1", Record: record, Valid: true}
	result := &VerifyResult{RecordsOK: true, RepositoryOK: true, SnapshotsOK: true}
	backup.VerifySnapshots(context.Background(), rt, result, []s3store.RecordEntry{entry})
	if result.SnapshotsOK || result.RecordsOK {
		t.Fatalf("expected failure for tag mismatch and missing expected component: %+v", result)
	}
	if result.CheckedSnapshots != 0 {
		t.Fatalf("tag-mismatched snapshot counted as verified: %+v", result)
	}
	joined := strings.Join(result.Errors, "; ")
	if !strings.Contains(joined, "tags mismatch") || !strings.Contains(joined, "missing expected component missing") {
		t.Fatalf("missing expected verify errors: %s", joined)
	}
}

// Spec: OPS-024, STO-004
func TestVerifySnapshotsCountsVerifiedSnapshots(t *testing.T) {
	t.Parallel()
	snapshots := []map[string]any{{
		"id": "00000001", "short_id": "00000001",
		"tags": []string{"fudge", "run=run-1", "project=p", "env=e", "component=cfg", "host=host-a"},
	}}
	payload, _ := json.Marshal(snapshots)
	resticClient := HookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := stdout.Write(payload)
		return 0, err
	})
	resticClient.Repo.Endpoint = "http://x"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	rt := &Runtime{Restic: resticClient, SourceProject: "p", SourceEnv: "e"}
	record := s3store.RunRecord{
		Schema: 1, RunID: "run-1", Status: s3store.RunStatusCommitted, Project: "p", Env: "e",
		StartedAt: time.Now().UTC().Format(time.RFC3339), FinishedAt: time.Now().UTC().Format(time.RFC3339),
		ExpectedComponents: []string{"cfg"},
		Components: []s3store.ComponentRecord{{
			Name: "cfg", Type: "path", Host: "host-a", SnapshotID: "00000001", MediaKind: s3store.MediaKindPath,
			Manifest: &s3store.VerificationManifest{Version: 3, TreeHash: strings.Repeat("a", 64), TreeContentHash: strings.Repeat("b", 64), Empty: true},
		}},
		ResticCheck:  s3store.ResticCheck{Performed: true, OK: true},
		Verification: s3store.Verification{OK: true},
	}
	entry := s3store.RecordEntry{RunID: "run-1", Record: record, Valid: true}
	result := &VerifyResult{RecordsOK: true, RepositoryOK: true, SnapshotsOK: true}
	backup.VerifySnapshots(context.Background(), rt, result, []s3store.RecordEntry{entry})
	if !result.SnapshotsOK || result.CheckedRuns != 1 || result.CheckedSnapshots != 1 {
		t.Fatalf("verified snapshot counts = %+v", result)
	}
}

func TestProbeLiveTargetCredentialsAllowsFreshRepo(t *testing.T) {
	t.Parallel()
	fake := &SliceProbeS3{}
	productionStore, controlStore := NewSliceProbeStores(t, fake)
	if err := doctor.ProbeLiveTargetCredentialsForTarget(context.Background(), productionStore, controlStore, "stage", true); err != nil {
		t.Fatalf("fresh repo probe failed: %v", err)
	}
}

// Spec: CLI-007, CLI-008, RST-001
func TestRunRestoreOperatorForwardsAllowMajorVersionUpgrade(t *testing.T) {
	t.Parallel()
	var logged []string
	sshPath := filepath.Join(t.TempDir(), "ssh")
	sshRunner := &sshx.Runner{SSHBinary: sshPath, RunFunc: func(_ context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		if strings.Contains(command, "id -u") {
			return sshx.Result{RawStdout: "0\n"}, nil
		}
		logged = append(logged, command)
		return sshx.Result{RawStdout: `{"success":true}` + "\n"}, nil
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {SSH: "root@coord"}},
		},
		EnvName: "production", SourceProject: "p", SourceEnv: "production",
		SSH: sshRunner,
	}
	for _, profile := range []string{"restore", "recover"} {
		if _, err := RunRestoreOperator(context.Background(), rt, profile, RestoreOptions{
			RunID: "run-1", AllowMajorVersionUpgrade: true,
		}); err != nil {
			t.Fatalf("%s with allow flag: %v", profile, err)
		}
		command := strings.NewReplacer("'", "", `"`, "").Replace(logged[len(logged)-1])
		if !strings.Contains(command, profile+" --run run-1 --allow-major-version-upgrade") {
			t.Fatalf("%s command missing allow flag: %s", profile, command)
		}
		if _, err := RunRestoreOperator(context.Background(), rt, profile, RestoreOptions{RunID: "run-1"}); err != nil {
			t.Fatalf("%s strict: %v", profile, err)
		}
		strict := strings.NewReplacer("'", "", `"`, "").Replace(logged[len(logged)-1])
		if strings.Contains(strict, "allow-major-version-upgrade") {
			t.Fatalf("%s strict command unexpectedly carries allow flag: %s", profile, strict)
		}
	}
}

// Spec: SAF-013
func TestEffectiveDeadlinesMatchMechanism(t *testing.T) {
	t.Parallel()
	rt := &Runtime{}
	if rt.BackupDeadline() != 30*time.Minute || rt.BackupUnitDeadline() != 65*time.Minute ||
		rt.RestoreDeadline() != 45*time.Minute || rt.OfflineDrillDeadline() != 30*time.Minute ||
		rt.LiveDrillDeadline() != 45*time.Minute || rt.PruneDeadline() != 30*time.Minute ||
		core.CleanupTimeout != 5*time.Minute || core.CleanupUnitTimeout != 6*time.Minute ||
		core.CleanupWaitTimeoutDuration() != core.CleanupUnitTimeout+30*time.Second ||
		rt.AdhocBackupWaitDeadline() != 70*time.Minute || rt.AdhocBackupUnitDeadline() != 65*time.Minute ||
		core.FailureWriteTimeout != 30*time.Second || core.SSHDeadlineMargin <= 0 {
		t.Fatal("timeout defaults drifted from review remediation values")
	}
}
