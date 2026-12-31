package drivers

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

// Spec: DRV-004, DRV-019
func TestPathRootMetadataValidationAndRestoreVerification(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	driver := config.DriverConfig{
		Type: "path", Path: dir,
		Owner: fmt.Sprintf("%d:%d", stat.Uid, stat.Gid),
		Mode:  fmt.Sprintf("%04o", uint32(stat.Mode)&0o7777),
	}
	if err := CheckPathRootMetadata(driver); err != nil {
		t.Fatalf("matching declared path metadata rejected: %v", err)
	}
	if err := VerifyPathRestoredRootMetadata(dir, driver); err != nil {
		t.Fatalf("matching restored path metadata rejected: %v", err)
	}
	wrongMode := driver
	wrongMode.Mode = fmt.Sprintf("%04o", (uint32(stat.Mode)+0o077)&0o7777)
	if err := CheckPathRootMetadata(wrongMode); err == nil || !strings.Contains(err.Error(), "declared mode") {
		t.Fatalf("mode mismatch error = %v", err)
	}
	if err := VerifyPathRestoredRootMetadata(dir, wrongMode); err == nil {
		t.Fatal("restored path accepted mode mismatch")
	}
	wrongOwner := driver
	wrongOwner.Owner = fmt.Sprintf("%d:%d", stat.Uid+1, stat.Gid)
	if err := CheckPathRootMetadata(wrongOwner); err == nil || !strings.Contains(err.Error(), "declared owner") {
		t.Fatalf("owner mismatch error = %v", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	symlinkDriver := driver
	symlinkDriver.Path = link
	if err := CheckPathRootMetadata(symlinkDriver); err == nil {
		t.Fatal("symlink path root accepted")
	}
}

// Spec: DRV-004
func TestDumpPathRejectsDeclaredRootMetadataMismatch(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	driver := config.DriverConfig{Type: "path", Path: dir, Mode: "0700"}
	record := &s3store.ComponentRecord{}
	err := dumpPath(context.Background(), Runtime{}, "cfg", driver, uncloudx.ContainerInfo{}, nil, record)
	if err == nil || !strings.Contains(err.Error(), "declared mode") {
		t.Fatalf("dumpPath metadata mismatch error = %v", err)
	}
}

func TestPathRestoreRevalidatesServiceContainerBeforeSwap(t *testing.T) {
	cases := []struct {
		name       string
		containers []reviewFakeUncloudContainer
		wantErr    string
	}{
		{
			name:       "matching container",
			containers: []reviewFakeUncloudContainer{{id: "cid-old", serviceID: "svc-app", serviceName: "app", running: true}},
		},
		{
			name:       "container replaced before swap",
			containers: []reviewFakeUncloudContainer{{id: "cid-new", serviceID: "svc-app", serviceName: "app", running: true}},
			wantErr:    "changed before swap",
		},
		{
			name:    "container removed before swap",
			wantErr: "re-resolve service",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runPathRevalidationCase(t, tc.containers, tc.wantErr)
		})
	}
}

func runPathRevalidationCase(t *testing.T, containers []reviewFakeUncloudContainer, wantErr string) {
	t.Helper()
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "data.txt"), []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	restoredTree := filepath.Join(root, "restored-tree")
	if err := os.MkdirAll(restoredTree, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoredTree, "data.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := TreeManifest(restoredTree)
	if err != nil {
		t.Fatal(err)
	}
	staging, safety := restorePaths(target, "op-1", "cfg")
	restic := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, _, _ io.Writer) (int, error) {
		if !hasResticArg(args, "restore") {
			return 1, fmt.Errorf("unexpected restic args %v", args)
		}
		dir := filepath.Join(staging, stagedRestoreRoot, "cfg")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return 1, err
		}
		return 0, os.WriteFile(filepath.Join(dir, "data.txt"), []byte("hello"), 0o600)
	})
	runtime := Runtime{
		UC:     startReviewUncloud(t, &reviewFakeUncloudServer{containers: containers}),
		Restic: restic,
	}
	driver := config.DriverConfig{Type: "path", Host: "host-a", Service: "app", Path: target}
	source := s3store.ComponentRecord{
		Name: "cfg", Type: "path", MediaKind: MediaKind("path"), SnapshotID: "00000001", Path: "/cfg", Manifest: manifest,
	}
	outcome := &PreflightOutcome{Path: target, ServiceExists: true, ContainerID: "cid-old", Manifest: manifest}
	result, err := restorePath(context.Background(), runtime, "cfg", driver, source, outcome, RestoreOptions{OperationID: "op-1"}, RestoreOutcome{Component: "cfg"})
	if wantErr != "" {
		if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("restore error = %v, want %q", err, wantErr)
		}
		if data, readErr := os.ReadFile(filepath.Join(target, "data.txt")); readErr != nil || string(data) != "original" {
			t.Fatalf("target modified after rejected swap: %q err=%v", data, readErr)
		}
		if _, statErr := os.Lstat(safety); !os.IsNotExist(statErr) {
			t.Fatalf("safety path created after rejected swap: %v", statErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if !result.Mutated {
		t.Fatalf("successful restore not marked mutated: %+v", result)
	}
	if data, readErr := os.ReadFile(filepath.Join(target, "data.txt")); readErr != nil || string(data) != "hello" {
		t.Fatalf("restored target = %q err=%v", data, readErr)
	}
}

func TestVolumeRestoreRevalidatesContainerAndMountpointBeforeSwap(t *testing.T) {
	cases := []struct {
		name          string
		containers    []reviewFakeUncloudContainer
		serviceExists bool
		currentMount  string
		useNewMount   bool
		wantErr       string
	}{
		{
			name:          "matching container and mountpoint",
			containers:    []reviewFakeUncloudContainer{{id: "cid-files", serviceID: "svc-files", serviceName: "files", running: true, mounts: []any{map[string]any{"Type": "volume", "Name": "data", "Destination": "/data"}}}},
			serviceExists: true,
		},
		{
			name:          "container replaced before swap",
			containers:    []reviewFakeUncloudContainer{{id: "cid-new", serviceID: "svc-files", serviceName: "files", running: true, mounts: []any{map[string]any{"Type": "volume", "Name": "data", "Destination": "/data"}}}},
			serviceExists: true,
			wantErr:       "changed before swap",
		},
		{
			name:          "mountpoint changed before swap",
			containers:    []reviewFakeUncloudContainer{{id: "cid-files", serviceID: "svc-files", serviceName: "files", running: true, mounts: []any{map[string]any{"Type": "volume", "Name": "data", "Destination": "/data"}}}},
			serviceExists: true,
			useNewMount:   true,
			wantErr:       "mountpoint changed before swap",
		},
		{
			name:          "absent service container appeared",
			containers:    []reviewFakeUncloudContainer{{id: "cid-new", serviceID: "svc-files", serviceName: "files", running: true, mounts: []any{map[string]any{"Type": "volume", "Name": "data", "Destination": "/data"}}}},
			serviceExists: false,
			wantErr:       "appeared before swap",
		},
		{
			name:          "absent service volume still matches",
			serviceExists: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runVolumeRevalidationCase(t, tc.containers, tc.serviceExists, tc.useNewMount, tc.wantErr)
		})
	}
}

func runVolumeRevalidationCase(t *testing.T, containers []reviewFakeUncloudContainer, serviceExists, useNewMount bool, wantErr string) {
	t.Helper()
	root := t.TempDir()
	mountpoint := filepath.Join(root, "vol")
	if err := os.MkdirAll(mountpoint, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mountpoint, "data.txt"), []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	newMountpoint := filepath.Join(root, "vol-new")
	if err := os.MkdirAll(newMountpoint, 0o755); err != nil {
		t.Fatal(err)
	}
	currentMountpoint := mountpoint
	if useNewMount {
		currentMountpoint = newMountpoint
	}
	restoredTree := filepath.Join(root, "restored-tree")
	if err := os.MkdirAll(restoredTree, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoredTree, "data.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := TreeManifest(restoredTree)
	if err != nil {
		t.Fatal(err)
	}
	staging, safety := restorePaths(mountpoint, "op-1", "data")
	restic := hookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		switch {
		case hasResticArg(args, "snapshots"):
			_, writeErr := io.WriteString(stdout, `[{"Paths":["/data"]}]`+"\n")
			return 0, writeErr
		case hasResticArg(args, "restore"):
			dir := filepath.Join(staging, stagedRestoreRoot, "data")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return 1, err
			}
			return 0, os.WriteFile(filepath.Join(dir, "data.txt"), []byte("hello"), 0o600)
		default:
			return 1, fmt.Errorf("unexpected restic args %v", args)
		}
	})
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		switch {
		case len(args) >= 2 && args[0] == "inspect":
			return dockerx.Result{RawStdout: fmt.Sprintf(
				`[{"Id":"cid-files","Config":{"Image":"busybox"},"Mounts":[{"Type":"volume","Name":"data","Source":%q,"Destination":"/data"}]}]`,
				currentMountpoint)}, nil
		case len(args) >= 3 && args[0] == "volume" && args[1] == "inspect":
			return dockerx.Result{RawStdout: fmt.Sprintf(`[{"Name":"data","Mountpoint":%q}]`, currentMountpoint)}, nil
		case len(args) >= 2 && args[0] == "volume" && args[1] == "ls":
			return dockerx.Result{RawStdout: "data\n"}, nil
		default:
			return dockerx.Result{ExitCode: 1, RawStderr: "unexpected docker " + strings.Join(args, " ")}, nil
		}
	})
	runtime := Runtime{
		UC:     startReviewUncloud(t, &reviewFakeUncloudServer{containers: containers}),
		Docker: docker,
		Restic: restic,
	}
	driver := config.DriverConfig{Type: "volume", Host: "host-a", Service: "files", Volume: "data"}
	source := s3store.ComponentRecord{
		Name: "data", Type: "volume", MediaKind: MediaKind("volume"), SnapshotID: "00000001", Manifest: manifest,
	}
	outcome := &PreflightOutcome{
		Mountpoint: mountpoint, VolumeName: "data", ServiceExists: serviceExists,
		ContainerID: "cid-files", Manifest: manifest,
	}
	if !serviceExists {
		outcome.ContainerID = ""
	}
	result, err := restoreVolume(context.Background(), runtime, "data", driver, source, outcome, RestoreOptions{OperationID: "op-1"}, RestoreOutcome{Component: "data"})
	if wantErr != "" {
		if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("restore error = %v, want %q", err, wantErr)
		}
		if data, readErr := os.ReadFile(filepath.Join(mountpoint, "data.txt")); readErr != nil || string(data) != "original" {
			t.Fatalf("volume target modified after rejected swap: %q err=%v", data, readErr)
		}
		if _, statErr := os.Lstat(safety); !os.IsNotExist(statErr) {
			t.Fatalf("safety path created after rejected swap: %v", statErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if !result.Mutated {
		t.Fatalf("successful restore not marked mutated: %+v", result)
	}
	if data, readErr := os.ReadFile(filepath.Join(mountpoint, "data.txt")); readErr != nil || string(data) != "hello" {
		t.Fatalf("restored volume = %q err=%v", data, readErr)
	}
}

// Spec: DRV-018
func TestRestoreStagingRemovalWarningUsesRuntimeHook(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	staging, safety := restorePaths(target, "op-1", "cfg")
	staged, err := openStagedRestore(target, staging, safety)
	if err != nil {
		t.Fatal(err)
	}
	defer staged.close()
	victim := filepath.Join(parent, "victim")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(staging); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, staging); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	runtime := Runtime{Warn: func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}}
	staged.removeStagingWithWarning(runtime)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "remove restore staging") {
		t.Fatalf("staging removal warnings = %v", warnings)
	}
	if _, err := os.Lstat(victim); err != nil {
		t.Fatalf("victim directory was removed: %v", err)
	}
}
