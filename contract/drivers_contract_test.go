package contract

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

func writeReviewTool(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func connectReviewUncloud(t *testing.T, fake *fakeUncloud) *uncloudx.Client {
	t.Helper()
	t.Setenv("FUDGE_UNCLOUD_SOCKET", fake.socketPath)
	client, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// Spec: DRV-005, DRV-006
func TestReviewPrefixedVolumeRecoverWithAbsentService(t *testing.T) {
	root := t.TempDir()
	mountDir := filepath.Join(root, "volumes", "proj_data", "_data")
	if err := os.MkdirAll(mountDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mountDir, "file.txt"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	container := &fakeContainer{
		MachineID: "m-a", MachineName: "host-a", ServiceID: "svc-other", ServiceName: "other",
		ID: "other-a", Name: "other-a", Image: "busybox", Running: false,
		Mounts: []map[string]any{{"Type": "volume", "Name": "proj_data", "Source": mountDir, "Destination": "/data"}},
	}
	fake, err := newFakeUncloud("host-a", []fakeMachine{{ID: "m-a", Name: "host-a", Subnet: "10.210.0.0/24"}}, []*fakeContainer{container})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fake.close)
	dockerPath := filepath.Join(root, "docker")
	writeReviewTool(t, dockerPath, fmt.Sprintf(`#!/bin/sh
if [ "$1" = "volume" ] && [ "$2" = "ls" ]; then
  printf 'proj_data\n'
  exit 0
fi
if [ "$1" = "volume" ] && [ "$2" = "inspect" ]; then
  printf '[{"Name":"proj_data","Mountpoint":%q}]\n'
  exit 0
fi
exit 1
`, mountDir))
	resticPath := filepath.Join(root, "restic")
	writeReviewTool(t, resticPath, `#!/bin/sh
case "$*" in
  *"stats --json"*) printf '{"total_size":4}\n' ;;
esac
exit 0
`)
	cfg := &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"files"}}}
	runtime := drivers.Runtime{
		Cfg: cfg, Project: "p", EnvName: "production",
		UC:     connectReviewUncloud(t, fake),
		Docker: &dockerx.Client{Binary: dockerPath},
		Restic: resticx.New(resticx.Repo{Binary: resticPath}),
	}
	driver := config.DriverConfig{Type: "volume", Host: "host-a", Service: "files", Volume: "data"}
	source := s3store.ComponentRecord{
		Name: "data", Type: "volume", MediaKind: s3store.MediaKindVolume, SnapshotID: "00000001",
		Manifest: &s3store.VerificationManifest{Version: 2, Empty: true, TreeHash: strings.Repeat("a", 64)},
	}
	outcome, err := drivers.PreflightComponent(context.Background(), runtime, "data", driver, source, config.ProfileRecover)
	if err != nil {
		t.Fatalf("recover preflight with prefixed volume failed: %v", err)
	}
	if outcome.VolumeName != "proj_data" || outcome.Mountpoint != mountDir || outcome.ServiceExists {
		t.Fatalf("unexpected prefixed volume outcome: %+v", outcome)
	}

	ambiguous := &fakeContainer{
		MachineID: "m-a", MachineName: "host-a", ServiceID: "svc-two", ServiceName: "two",
		ID: "two-a", Name: "two-a", Image: "busybox", Running: false,
		Mounts: []map[string]any{{"Type": "volume", "Name": "other_data", "Source": mountDir, "Destination": "/data"}},
	}
	fakeAmbiguous, err := newFakeUncloud("host-a", []fakeMachine{{ID: "m-a", Name: "host-a", Subnet: "10.210.0.0/24"}}, []*fakeContainer{container, ambiguous})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fakeAmbiguous.close)
	ambiguousRuntime := runtime
	ambiguousRuntime.UC = connectReviewUncloud(t, fakeAmbiguous)
	if _, err := drivers.PreflightComponent(context.Background(), ambiguousRuntime, "data", driver, source, config.ProfileRecover); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous prefixed volume was not rejected: %v", err)
	}
}

func TestReviewScratchCleanupAcceptsValidatedSafetyDatabase(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, "psql.log")
	writeReviewTool(t, filepath.Join(binDir, "psql"), fmt.Sprintf(`#!/usr/bin/env -S python3 -S
import sys
args = sys.argv[1:]
with open(%q, "a") as handle:
    handle.write(" ".join(args) + "\n")
if "-c" in args and "SELECT count(*)" in args[args.index("-c") + 1]:
    sys.stdout.write("0\n")
sys.exit(0)
`, logPath))
	inspectJSON := `[{"Id":"db-a","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres","POSTGRES_PASSWORD=secret"]},"Mounts":[]}]`
	dockerPath := filepath.Join(root, "docker")
	writeReviewTool(t, dockerPath, fmt.Sprintf(`#!/bin/sh
if [ "$1" = "inspect" ]; then
  printf '%%s\n' %q
  exit 0
fi
if [ "$1" = "exec" ]; then
  shift
  if [ "$1" = "-i" ]; then shift; fi
  shift
  PATH=%q:"$PATH" exec "$@"
fi
exit 1
`, inspectJSON, binDir))
	container := &fakeContainer{
		MachineID: "m-a", MachineName: "host-a", ServiceID: "svc-db", ServiceName: "db",
		ID: "db-a", Name: "db-a", Image: "postgres:16", Running: true,
	}
	fake, err := newFakeUncloud("host-a", []fakeMachine{{ID: "m-a", Name: "host-a", Subnet: "10.210.0.0/24"}}, []*fakeContainer{container})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fake.close)
	cfg := &config.Config{Drivers: map[string]config.DriverConfig{
		"db": {Type: "postgres", Host: "host-a", Service: "db", Database: "app"},
	}}
	runtime := drivers.Runtime{
		Cfg:    cfg,
		UC:     connectReviewUncloud(t, fake),
		Docker: &dockerx.Client{Binary: dockerPath},
	}
	for _, resource := range []string{"db:postgres:host-a:db-a:fudge_safety_db_op_1", "fudge_safety_db_op_1"} {
		if err := drivers.CleanupScratchResourcesForOperation(context.Background(), runtime, "host-a", "op-1", []string{resource}); err != nil {
			t.Fatalf("validated safety database cleanup %q failed: %v", resource, err)
		}
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(logged), `DROP DATABASE IF EXISTS "fudge_safety_db_op_1"`) != 2 {
		t.Fatalf("safety database was not dropped twice: %s", logged)
	}
	if err := drivers.CleanupScratchResourcesForOperation(context.Background(), runtime, "host-a", "op-1", []string{"db:postgres:host-a:db-a:fudge_safety_db_other"}); err == nil {
		t.Fatal("arbitrary safety database resource accepted")
	}
}

func TestReviewDriverContractRequiresRecordedGlobalsPolicy(t *testing.T) {
	t.Parallel()
	source := s3store.ComponentRecord{
		Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream,
		SnapshotID: "00000001", Database: "db", GlobalsPolicy: "",
		Manifest: &s3store.VerificationManifest{
			Version: 2, Tables: map[string]int64{`"public"."users"`: 1},
			StreamSHA256: strings.Repeat("a", 64),
		},
	}
	err := drivers.RestorePostgresDump(context.Background(), drivers.Runtime{}, "cid", "postgres", "db", source, "")
	if err == nil || !strings.Contains(err.Error(), "globals policy") {
		t.Fatalf("empty recorded globals policy was not rejected: %v", err)
	}
	invalid := source
	invalid.GlobalsPolicy = "invalid"
	if err := drivers.RestorePostgresDump(context.Background(), drivers.Runtime{}, "cid", "postgres", "db", invalid, ""); err == nil || !strings.Contains(err.Error(), "globals policy") {
		t.Fatalf("invalid recorded globals policy was not rejected: %v", err)
	}
}
