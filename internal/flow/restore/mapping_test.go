package restore_test

import (
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"strings"
	"testing"
)

// Spec: COORD-015, RST-005, RST-006, RST-015, TST-001
func TestMappingPrecedenceAndUnmatched(t *testing.T) {
	t.Parallel()
	cfg := Config()
	record := SourceRecord("old_db", "data", "removed")
	mappings, unmatchedSource, unmatchedTarget, err := restore.MapComponents(cfg, record, map[string]string{"legacy_cfg": "cfg"}, false)
	if err == nil || !strings.Contains(err.Error(), `"cfg"`) || !strings.Contains(err.Error(), "allow-unbacked") {
		t.Fatalf("unmatched target error = %v", err)
	}
	if mappings != nil || unmatchedSource != nil || unmatchedTarget != nil {
		t.Fatalf("error path returned partial results: mappings=%v source=%v target=%v", mappings, unmatchedSource, unmatchedTarget)
	}
	mappings, unmatchedSource, unmatchedTarget, err = restore.MapComponents(cfg, record, map[string]string{"legacy_cfg": "cfg"}, true)
	if err != nil {
		t.Fatal(err)
	}
	byTarget := map[string]string{}
	for _, mapping := range mappings {
		byTarget[mapping.Target] = mapping.Source
	}
	if byTarget["db"] != "old_db" {
		t.Fatalf("alias mapping failed: %v", byTarget)
	}
	if byTarget["data"] != "data" {
		t.Fatalf("direct mapping failed: %v", byTarget)
	}
	if len(unmatchedSource) != 1 || unmatchedSource[0] != "removed" {
		t.Fatalf("unmatched source wrong: %v", unmatchedSource)
	}
	if len(unmatchedTarget) != 1 || unmatchedTarget[0] != "cfg" {
		t.Fatalf("unmatched target wrong: %v", unmatchedTarget)
	}
}

// Spec: RST-005, RST-006
func TestMappingMapPrecedenceAndManyToOne(t *testing.T) {
	t.Parallel()
	cfg := Config()
	record := SourceRecord("legacy_db", "legacy_data", "cfg")
	// legacy_db -> db via --map; legacy_data is not alias old_data; map to data.
	mappings, _, _, err := restore.MapComponents(cfg, record, map[string]string{"legacy_db": "db", "legacy_data": "data"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(mappings) != 3 {
		t.Fatalf("expected 3 mappings, got %v", mappings)
	}
	// Many-to-one --map rejection.
	if _, _, _, err := restore.MapComponents(cfg, record, map[string]string{"legacy_db": "db", "other": "db"}, true); err == nil {
		t.Fatal("expected many-to-one map rejection")
	}
	// Type mismatch rejection.
	bad := SourceRecord("db")
	bad.Components[0].Type = "mysql"
	if _, _, _, err := restore.MapComponents(cfg, bad, nil, true); err == nil {
		t.Fatal("expected type mismatch rejection")
	}
}

func TestDrillAttemptFromRestore(t *testing.T) {
	t.Parallel()
	result := &RestoreResult{SourceRunID: "run-1", Success: true, Verification: s3store.Verification{OK: true}}
	attempt := drill.DrillAttemptFromRestore(result, "root@host", "staging", "", "attempt-1")
	if attempt.Result != s3store.DrillResultSuccess || attempt.RunID != "run-1" || attempt.AttemptID != "attempt-1" || !strings.Contains(attempt.TargetHost, "staging") {
		t.Fatalf("unexpected attempt %+v", attempt)
	}
}
