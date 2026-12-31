package restore

import (
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
)

// Spec: DRV-023
func TestRestoreOrderRanksSQLiteWithDatabases(t *testing.T) {
	t.Parallel()
	targets := []MappedTarget{
		{TargetName: "data", Driver: config.DriverConfig{Type: "path"}},
		{TargetName: "files", Driver: config.DriverConfig{Type: "volume"}},
		{TargetName: "cache", Driver: config.DriverConfig{Type: "sqlite"}},
		{TargetName: "app", Driver: config.DriverConfig{Type: "sqlite"}},
		{TargetName: "db", Driver: config.DriverConfig{Type: "postgres"}},
	}
	ordered := orderMappedTargets(targets)
	want := []string{"app", "cache", "db", "files", "data"}
	for index, name := range want {
		if ordered[index].TargetName != name {
			t.Fatalf("ordered targets = %+v, want %v", ordered, want)
		}
	}
}
