package drivers

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

func TestCleanupFailedSnapshotHonorsRecordFailedSnapshot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	resticLog := filepath.Join(root, "restic.log")
	resticClient := hookRestic(t, fakeResticHook(resticLog, func([]string) (string, string, int) {
		return "", "", 0
	}))
	recorded := []string{}
	runtime := Runtime{
		Restic: resticClient,
		RecordFailedSnapshot: func(snapshotID string) {
			recorded = append(recorded, snapshotID)
		},
	}
	primary := errors.New("primary failure")
	err := cleanupFailedSnapshot(context.Background(), runtime, "00000001", primary)
	if err != primary {
		t.Fatalf("cleanupFailedSnapshot error = %v, want primary", err)
	}
	if len(recorded) != 1 || recorded[0] != "00000001" {
		t.Fatalf("recorded failed snapshots = %v, want [00000001]", recorded)
	}
	if _, statErr := os.Stat(resticLog); statErr == nil {
		t.Fatalf("restic called despite RecordFailedSnapshot: %s", readFileString(t, resticLog))
	}
	err = cleanupFailedSnapshot(context.Background(), runtime, "", primary)
	if err != primary {
		t.Fatalf("empty snapshot error = %v, want primary", err)
	}
	if len(recorded) != 1 {
		t.Fatalf("empty snapshot recorded: %v", recorded)
	}
}

func TestDumpPathForgetsSnapshotOnNonzeroResticBackup(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	target := filepath.Join(root, "data")
	if err := os.WriteFile(target, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	resticLog := filepath.Join(root, "restic.log")
	resticClient := hookRestic(t, fakeResticHook(resticLog, func(args []string) (string, string, int) {
		if hasResticArg(args, "backup") {
			return `{"message_type":"summary","snapshot_id":"11111111"}` + "\n", "warning: incomplete\n", 3
		}
		return "", "", 0
	}))
	runtime := Runtime{Restic: resticClient}
	var record s3store.ComponentRecord
	err := dumpPath(context.Background(), runtime, "files", config.DriverConfig{Type: "path", Host: "h", Path: target}, uncloudx.ContainerInfo{}, []string{"run=x"}, &record)
	if err == nil || !strings.Contains(err.Error(), "exit 3") {
		t.Fatalf("dumpPath error = %v", err)
	}
	if logged := readFileString(t, resticLog); !strings.Contains(logged, "forget 11111111") {
		t.Fatalf("failed snapshot not forgotten: %s", logged)
	}
}

func TestBackupTarFileForgetsSnapshotOnNonzeroResticBackup(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dumpPath := filepath.Join(root, "db.dump")
	if err := os.WriteFile(dumpPath, []byte("DUMPDATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	resticLog := filepath.Join(root, "restic.log")
	resticClient := hookRestic(t, func(_ context.Context, args []string, stdin io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		if hasResticArg(args, "backup") {
			_, _ = io.WriteString(stdout, `{"message_type":"summary","snapshot_id":"22222222"}`+"\n")
			return 3, nil
		}
		if hasResticArg(args, "forget") {
			if err := appendFakeLog(resticLog, strings.Join(args, " ")+"\n"); err != nil {
				return 1, err
			}
		}
		return 0, nil
	})
	runtime := Runtime{Restic: resticClient}
	if _, err := backupTarFile(context.Background(), runtime, dumpPath, []byte("GLOBALS"), "component.tar", []string{"run=x"}); err == nil || !strings.Contains(err.Error(), "exit 3") {
		t.Fatalf("backupTarFile error = %v", err)
	}
	if logged := readFileString(t, resticLog); !strings.Contains(logged, "forget 22222222") {
		t.Fatalf("failed snapshot not forgotten: %s", logged)
	}
}

func TestForgetSnapshotForgetsDirectly(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	resticLog := filepath.Join(root, "restic.log")
	resticClient := hookRestic(t, fakeResticHook(resticLog, func([]string) (string, string, int) {
		return "", "", 0
	}))
	recorded := []string{}
	runtime := Runtime{
		Restic: resticClient,
		RecordFailedSnapshot: func(snapshotID string) {
			recorded = append(recorded, snapshotID)
		},
	}
	if err := ForgetSnapshot(context.Background(), runtime, "00000002"); err != nil {
		t.Fatalf("ForgetSnapshot: %v", err)
	}
	if len(recorded) != 0 {
		t.Fatalf("ForgetSnapshot recorded failed snapshot: %v", recorded)
	}
	if logged := readFileString(t, resticLog); !strings.Contains(logged, "forget 00000002") {
		t.Fatalf("ForgetSnapshot did not run restic forget: %s", logged)
	}
}

// Spec: DRV-011, BKP-008
func TestMySQLDumpUnlockFailureRecordsFailedSnapshotWithoutForget(t *testing.T) {
	t.Parallel()
	docker, binDir := writeInspectExecDocker(t, `[{"Id":"cid","Config":{"Image":"mysql:8","Env":["MYSQL_DATABASE=appdb"]},"Mounts":[]}]`)
	writeMySQLUnlockFailureStubs(t, binDir, "-- Table structure for table `t`\nCREATE TABLE `t` (id int);\n")
	resticLog, resticClient := writeMySQLUnlockFailureRestic(t, filepath.Dir(docker.Binary), "0")
	recorded := []string{}
	runtime := Runtime{
		Docker: docker,
		Restic: resticClient,
		RecordFailedSnapshot: func(snapshotID string) {
			recorded = append(recorded, snapshotID)
		},
	}
	record := s3store.ComponentRecord{}
	err := dumpMySQL(context.Background(), runtime, "db", config.DriverConfig{Type: "mysql", Database: "appdb"}, uncloudx.ContainerInfo{ID: "cid"}, []string{"run=x"}, &record)
	if err == nil || !strings.Contains(err.Error(), "release mysql backup lock") {
		t.Fatalf("dumpMySQL error = %v, want unlock failure", err)
	}
	if len(recorded) != 1 || recorded[0] != "00000001" {
		t.Fatalf("recorded failed snapshots = %v, want [00000001]", recorded)
	}
	logged := readFileString(t, resticLog)
	if strings.Contains(logged, "forget 00000001") {
		t.Fatalf("failed snapshot forgotten despite recorder: %s", logged)
	}
	if record.SnapshotID != "" {
		t.Fatalf("record retained failed snapshot: %+v", record)
	}
}
