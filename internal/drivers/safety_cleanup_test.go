package drivers

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

func TestValidateSafetyCleanupResourcesRejectsForeignDatabase(t *testing.T) {
	t.Parallel()
	outcome := &PreflightOutcome{Host: "host-a", ContainerID: "cid"}
	expected := SafetyResource("db", "postgres", outcome, "op-1")
	if err := ValidateSafetyCleanupResources([]string{expected}, "db", "postgres", outcome, "op-1"); err != nil {
		t.Fatalf("expected safety resource rejected: %v", err)
	}
	foreign := "db:postgres:host-a:cid:production_db"
	if err := ValidateSafetyCleanupResources([]string{foreign}, "db", "postgres", outcome, "op-1"); err == nil {
		t.Fatal("foreign database accepted as safety cleanup resource")
	}
	wrongContainer := "db:postgres:host-a:other:fudge_safety_db_op-1"
	if err := ValidateSafetyCleanupResources([]string{wrongContainer}, "db", "postgres", outcome, "op-1"); err == nil {
		t.Fatal("wrong container accepted as safety cleanup resource")
	}
}

func TestCleanupSafetyResourcesRemovesSafetyDirectoryWithoutFollowingSymlink(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	safety := filepath.Join(root, "data.fudge-safety-op-1")
	if err := os.MkdirAll(filepath.Join(safety, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(safety, "nested", "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(root, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkSafety := filepath.Join(root, "link.fudge-safety-op-1")
	if err := os.Symlink(victim, linkSafety); err != nil {
		t.Fatal(err)
	}
	if err := CleanupSafetyResources(context.Background(), Runtime{}, []string{safety, linkSafety}); err != nil {
		t.Fatalf("cleanup safety: %v", err)
	}
	if _, err := os.Lstat(safety); !os.IsNotExist(err) {
		t.Fatalf("safety directory still present: %v", err)
	}
	if _, err := os.Lstat(linkSafety); !os.IsNotExist(err) {
		t.Fatalf("safety symlink still present: %v", err)
	}
	data, err := os.ReadFile(victim)
	if err != nil || string(data) != "keep" {
		t.Fatalf("symlink target modified: %q err=%v", data, err)
	}
}

func TestVerifyTreeUnchangedAfterBackupFailsAndForgetsSnapshot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	source := filepath.Join(root, "data")
	if err := os.MkdirAll(source, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(source, "file.txt")
	if err := os.WriteFile(target, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := TreeManifest(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("after"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, "restic.log")
	resticClient := hookRestic(t, fakeResticHook(logPath, func([]string) (string, string, int) {
		return "", "", 0
	}))
	resticClient.Repo.Endpoint = "http://127.0.0.1"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	runtime := Runtime{Restic: resticClient}
	err = verifyTreeUnchangedAfterBackup(context.Background(), runtime, source, manifest, "00000001")
	if err == nil || !strings.Contains(err.Error(), "source tree changed during backup") {
		t.Fatalf("changed tree accepted: %v", err)
	}
	logged, readErr := os.ReadFile(logPath)
	if readErr != nil || !strings.Contains(string(logged), "forget 00000001") {
		t.Fatalf("snapshot not forgotten after drift: %q err=%v", logged, readErr)
	}
}

// Spec: SAF-009, RST-001
func TestTargetIdentityResolvesVolumeAndSkipsResticStats(t *testing.T) {
	root := t.TempDir()
	mountpoint := filepath.Join(root, "vol")
	if err := os.MkdirAll(mountpoint, 0o700); err != nil {
		t.Fatal(err)
	}
	server := &reviewFakeUncloudServer{containers: []reviewFakeUncloudContainer{{
		id: "cid-files", serviceID: "svc-files", serviceName: "files", running: true,
		mounts: []any{map[string]any{"Type": "volume", "Name": "data", "Source": mountpoint, "Destination": "/data"}},
	}}}
	uc := startReviewUncloud(t, server)
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		switch {
		case len(args) >= 2 && args[0] == "inspect":
			return dockerx.Result{RawStdout: `[{"Id":"cid-files","Config":{"Image":"busybox"},"Mounts":[{"Type":"volume","Name":"data","Source":"` + mountpoint + `","Destination":"/data"}]}]`}, nil
		case len(args) >= 3 && args[0] == "volume" && args[1] == "inspect":
			return dockerx.Result{RawStdout: `[{"Name":"data","Mountpoint":"` + mountpoint + `"}]`}, nil
		default:
			return dockerx.Result{ExitCode: 1, RawStderr: "unexpected docker " + strings.Join(args, " ")}, nil
		}
	})
	resticCalls := 0
	restic := hookRestic(t, func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		resticCalls++
		_, _ = io.WriteString(stdout, `{"total_size":1152921504606846976}`+"\n")
		return 0, nil
	})
	runtime := Runtime{
		Cfg: &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"files"}}},
		UC:  uc, Docker: docker, Restic: restic,
	}
	driver := config.DriverConfig{Type: "volume", Host: "host-a", Service: "files", Volume: "data"}
	source := s3store.ComponentRecord{
		Name: "data", Type: "volume", MediaKind: s3store.MediaKindVolume, SnapshotID: "00000001",
		Manifest: &s3store.VerificationManifest{Version: 1, TreeHash: strings.Repeat("a", 64), FileCount: 1, TotalBytes: 1},
	}
	outcome, err := TargetIdentity(context.Background(), runtime, "data", driver, source, config.ProfileRestore)
	if err != nil {
		t.Fatalf("TargetIdentity volume: %v", err)
	}
	if outcome.Host != "host-a" || outcome.Type != "volume" || outcome.SnapshotID != "00000001" ||
		outcome.ContainerID != "cid-files" || !outcome.ServiceExists ||
		outcome.VolumeName != "data" || outcome.Mountpoint != mountpoint {
		t.Fatalf("volume identity = %+v", outcome)
	}
	if resticCalls != 0 {
		t.Fatalf("TargetIdentity called restic %d times", resticCalls)
	}
}

// Spec: SAF-009, DRV-023
func TestTargetIdentitySQLiteAllowsStoppedAndAbsentContainer(t *testing.T) {
	server := &reviewFakeUncloudServer{containers: []reviewFakeUncloudContainer{{
		id: "cid-app", serviceID: "svc-app", serviceName: "app", running: false,
	}}}
	uc := startReviewUncloud(t, server)
	runtime := Runtime{Cfg: &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"app"}}}, UC: uc}
	driver := config.DriverConfig{Type: "sqlite", Host: "host-a", Service: "app", Path: "/data/app.db"}
	source := s3store.ComponentRecord{
		Name: "app", Type: "sqlite", MediaKind: s3store.MediaKindStream, SnapshotID: "00000001",
		Database: "/data/app.db", DBVersion: "3.45.0",
		Manifest: &s3store.VerificationManifest{Version: 2, Empty: true, StreamSHA256: strings.Repeat("b", 64)},
	}
	outcome, err := TargetIdentity(context.Background(), runtime, "app", driver, source, config.ProfileRestore)
	if err != nil {
		t.Fatalf("stopped sqlite identity: %v", err)
	}
	if outcome.ContainerID != "cid-app" {
		t.Fatalf("sqlite identity = %+v", outcome)
	}
	absentRuntime := Runtime{Cfg: &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"app"}}}, UC: startReviewUncloud(t, &reviewFakeUncloudServer{})}
	absent, err := TargetIdentity(context.Background(), absentRuntime, "app", driver, source, config.ProfileRecover)
	if err != nil {
		t.Fatalf("absent sqlite identity: %v", err)
	}
	if absent.ServiceExists || absent.ContainerID != "" {
		t.Fatalf("absent sqlite identity = %+v", absent)
	}
}

// Spec: SAF-009, SAF-015
func TestTargetIdentityRecoverAllowsAbsentQuiescedVolumeService(t *testing.T) {
	root := t.TempDir()
	mountpoint := filepath.Join(root, "vol")
	if err := os.MkdirAll(mountpoint, 0o700); err != nil {
		t.Fatal(err)
	}
	uc := startReviewUncloud(t, &reviewFakeUncloudServer{})
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		switch {
		case len(args) >= 2 && args[0] == "volume" && args[1] == "ls":
			return dockerx.Result{RawStdout: "data\n"}, nil
		case len(args) >= 3 && args[0] == "volume" && args[1] == "inspect":
			return dockerx.Result{RawStdout: `[{"Name":"data","Mountpoint":"` + mountpoint + `"}]`}, nil
		default:
			return dockerx.Result{ExitCode: 1, RawStderr: "unexpected docker " + strings.Join(args, " ")}, nil
		}
	})
	runtime := Runtime{
		Cfg:    &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"files"}}},
		UC:     uc,
		Docker: docker,
	}
	driver := config.DriverConfig{Type: "volume", Host: "host-a", Service: "files", Volume: "data"}
	source := s3store.ComponentRecord{
		Name: "data", Type: "volume", MediaKind: s3store.MediaKindVolume, SnapshotID: "00000001",
		Manifest: &s3store.VerificationManifest{Version: 1, TreeHash: strings.Repeat("a", 64), FileCount: 1, TotalBytes: 1},
	}
	outcome, err := TargetIdentity(context.Background(), runtime, "data", driver, source, config.ProfileRecover)
	if err != nil {
		t.Fatalf("recover absent quiesced volume identity: %v", err)
	}
	if outcome.ServiceExists || outcome.VolumeName != "data" || outcome.Mountpoint != mountpoint {
		t.Fatalf("recover absent volume identity = %+v", outcome)
	}
	if _, err := TargetIdentity(context.Background(), runtime, "data", driver, source, config.ProfileRestore); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("restore absent volume identity error = %v", err)
	}
}
