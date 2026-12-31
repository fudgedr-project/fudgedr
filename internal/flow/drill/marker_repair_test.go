package drill_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: DRL-011
func TestInvalidLiveMarkerRequiresRepairMarker(t *testing.T) {
	t.Parallel()
	rt, _, _ := NewLiveConsistencyFixture(t, nil)
	ctx := context.Background()
	if _, err := rt.Store.Put(ctx, s3store.MarkerKey("live"), []byte("corrupt-marker"), "application/json"); err != nil {
		t.Fatal(err)
	}
	rt.RepairDrillMarker = false
	err := drill.RecordFailureLiveAttempt(ctx, rt, "attempt-1", "host", "run-1", errors.New("boom"))
	if err == nil || !strings.Contains(err.Error(), "--repair-marker") {
		t.Fatalf("invalid marker without --repair-marker error = %v", err)
	}
	raw, _, err := rt.Store.Get(ctx, s3store.MarkerKey("live"))
	if err != nil || string(raw) != "corrupt-marker" {
		t.Fatalf("invalid marker was replaced without repair: %q err=%v", raw, err)
	}
	rt.RepairDrillMarker = true
	if err := drill.RecordFailureLiveAttempt(ctx, rt, "attempt-1", "host", "run-1", errors.New("boom")); err != nil {
		t.Fatalf("invalid marker with --repair-marker: %v", err)
	}
	marker, _, err := s3store.LoadDrillMarker(ctx, rt.Store, rt.PublicKey, "live")
	if err != nil || marker.Result != s3store.DrillResultFailure {
		t.Fatalf("repaired live marker = %+v err=%v", marker, err)
	}
}
