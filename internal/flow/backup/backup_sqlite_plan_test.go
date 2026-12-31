package backup_test

import (
	"context"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

// Spec: DRV-022
func TestBackupDryRunPlanSQLiteUsesDumpStream(t *testing.T) {
	t.Setenv("FUDGE_UNCLOUD_SOCKET", startFakeBackupPeerUncloud(t, "coord", "app"))
	uc, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { uc.Close() })
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Coordinator: "coord"},
			Drivers: map[string]config.DriverConfig{
				"db": {Type: "sqlite", Host: "coord", Service: "app", Path: "/data/app.db", Image: "app:1"},
			},
		},
		UC:     uc,
		Restic: &resticx.Client{},
	}
	result, err := backup.RunBackup(context.Background(), rt, backup.BackupOptions{DryRun: true, RunID: "run-sqlite"})
	if err != nil {
		t.Fatalf("backup dry-run: %v", err)
	}
	if result.Plan == nil || len(result.Plan.Components) != 1 {
		t.Fatalf("plan = %+v", result.Plan)
	}
	component := result.Plan.Components[0]
	if component.Name != "db" || component.Type != "sqlite" || component.Action != "dump-stream" {
		t.Fatalf("sqlite plan component = %+v", component)
	}
}
