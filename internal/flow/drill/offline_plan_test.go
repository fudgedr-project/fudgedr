package drill

import (
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: DRV-020, DRV-022
func TestBuildOfflinePlanSQLite(t *testing.T) {
	t.Parallel()
	record := s3store.RunRecord{
		RunID: "run-1",
		Components: []s3store.ComponentRecord{
			{Name: "db", Type: "sqlite", SnapshotID: "00000001"},
		},
	}
	plan := buildOfflinePlan(record, "/var/lib/fudge/scratch")
	if len(plan.Components) != 1 {
		t.Fatalf("plan components = %+v", plan.Components)
	}
	item := plan.Components[0]
	if item.Scratch != "throwaway helper container from pinned sqlite3 helper image" {
		t.Fatalf("sqlite scratch = %q", item.Scratch)
	}
	if !strings.Contains(item.Check, "sqlite integrity") || !strings.Contains(item.Check, "table/object manifest") || !strings.Contains(item.Check, "SELECT 1") {
		t.Fatalf("sqlite check = %q", item.Check)
	}
}
