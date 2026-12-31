package s3store_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

const testSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func record(runID, status string, components ...string) s3store.RunRecord {
	started := runIDStart(runID)
	rec := s3store.RunRecord{
		Schema: 1, RunID: runID, Project: "p", Env: "e", Status: status,
		Verification: s3store.Verification{OK: status == s3store.RunStatusCommitted},
		ResticCheck:  s3store.ResticCheck{Performed: true, OK: status == s3store.RunStatusCommitted},
		StartedAt:    started, FinishedAt: started,
		ExpectedComponents: components,
	}
	for _, name := range components {
		rec.Components = append(rec.Components, s3store.ComponentRecord{
			Name: name, Host: "host", Type: "path", SnapshotID: testSnapshotID(name), MediaKind: "path",
			Manifest: &s3store.VerificationManifest{Version: 2, FileCount: 1, TotalBytes: 1, TreeHash: strings.Repeat("a", 64)},
		})
	}
	return rec
}

func testSnapshotID(name string) string {
	sum := sha256.Sum256([]byte("snapshot-" + name))
	return hex.EncodeToString(sum[:8])
}

func runIDStart(runID string) string {
	if len(runID) >= 16 {
		if parsed, err := time.Parse("20060102T150405Z", runID[:16]); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return "2026-01-01T00:00:00Z"
}

func entry(rec s3store.RunRecord) s3store.RecordEntry {
	return s3store.RecordEntry{RunID: rec.RunID, Record: rec, Valid: true}
}

// Spec: BKP-018, BKP-019, TST-001
func TestSelectRunSkipsFailedAndIncomplete(t *testing.T) {
	t.Parallel()
	failed := entry(record("20260101T000000Z-aaaaaa", s3store.RunStatusFailed, "db"))
	partial := record("20260102T000000Z-bbbbbb", s3store.RunStatusCommitted, "db", "data")
	partial.Components = partial.Components[:1]
	committed := entry(record("20260103T000000Z-cccccc", s3store.RunStatusCommitted, "db", "data"))
	tombstoned := record("20260104T000000Z-dddddd", s3store.RunStatusCommitted, "db", "data")
	tombstoned.TombstonedAt = "2026-01-05T00:00:00Z"
	entries := []s3store.RecordEntry{failed, entry(partial), entry(tombstoned), committed}
	selected, err := s3store.SelectRun(entries, "")
	if err != nil {
		t.Fatal(err)
	}
	if selected.Record.RunID != committed.Record.RunID {
		t.Fatalf("selected %s", selected.Record.RunID)
	}
	if _, err := s3store.SelectRun(entries, failed.Record.RunID); err == nil {
		t.Fatal("expected failed run rejection")
	}
	if _, err := s3store.SelectRun(entries, tombstoned.RunID); err == nil {
		t.Fatal("expected tombstoned run rejection")
	}
}

// Spec: BKP-012, BKP-013, BKP-014, TST-001, TST-009
func TestRetentionEdges(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	oldFailed := record("20260101T000000Z-aaaaaa", s3store.RunStatusFailed, "db")
	oldFailed.FinishedAt = now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	recentFailed := record("20260125T000000Z-bbbbbb", s3store.RunStatusFailed, "db")
	recentFailed.FinishedAt = now.Add(-2 * 24 * time.Hour).Format(time.RFC3339)
	committed1 := record("20260110T000000Z-cccccc", s3store.RunStatusCommitted, "db")
	committed2 := record("20260120T000000Z-dddddd", s3store.RunStatusCommitted, "db")
	entries := []s3store.RecordEntry{entry(oldFailed), entry(recentFailed), entry(committed1), entry(committed2)}
	snapshots := []s3store.SnapshotInfo{
		{ID: "22222201", Tags: []string{"run=" + oldFailed.RunID}},
		{ID: "22222202", Tags: []string{"run=" + recentFailed.RunID}},
		{ID: "22222203", Tags: []string{"run=" + committed1.RunID}},
		{ID: "22222204", Tags: []string{"run=" + committed2.RunID}},
		{ID: "22222205", Tags: []string{"run=20250101T000000Z-ffffff"}},
	}
	plan, err := s3store.ComputeRetention(entries, snapshots, now, 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.KeepCommitted) != 1 || plan.KeepCommitted[0] != committed2.RunID {
		t.Fatalf("keep committed wrong: %v", plan.KeepCommitted)
	}
	if len(plan.PruneCommitted) != 1 || plan.PruneCommitted[0] != committed1.RunID {
		t.Fatalf("prune committed wrong: %v", plan.PruneCommitted)
	}
	if len(plan.PruneFailed) != 1 || plan.PruneFailed[0] != oldFailed.RunID {
		t.Fatalf("prune failed wrong: %v", plan.PruneFailed)
	}
	if len(plan.OrphanSnapshots) != 1 || plan.OrphanSnapshots[0] != "22222205" {
		t.Fatalf("orphans wrong: %v", plan.OrphanSnapshots)
	}
	if _, err := s3store.ComputeRetention([]s3store.RecordEntry{entry(oldFailed)}, snapshots, now, 1, 7); err == nil {
		t.Fatal("expected refusal without committed run")
	}
}

func staleStateFixture(operation, phase string) *s3store.QuiesceState {
	return &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-a", Operation: operation,
		OperationID: "op-a", TargetContext: "ctx", Services: []string{"web"},
		Phase: phase, Owner: "owner-a", Coordinator: "host-a", Timestamp: "2026-04-01T12:00:00Z",
	}
}

// Spec: SAF-015, TST-014
func TestStaleStateClassification(t *testing.T) {
	t.Parallel()
	backup := staleStateFixture(s3store.OperationBackup, s3store.PhaseStopped)
	if action, _ := s3store.ClassifyStaleState(backup, "ctx"); action != s3store.StaleCleanupStart {
		t.Fatalf("backup stale action = %s", action)
	}
	if action, _ := s3store.ClassifyStaleState(backup, "other"); action != s3store.StaleFailClosed {
		t.Fatalf("cross-context action = %s", action)
	}
	recoverState := staleStateFixture(s3store.OperationRecover, s3store.PhaseStopped)
	if action, _ := s3store.ClassifyStaleState(recoverState, "ctx"); action != s3store.StaleFailClosed {
		t.Fatalf("recover stale action = %s", action)
	}
	postMutation := staleStateFixture(s3store.OperationRestore, s3store.PhaseFailed)
	postMutation.Mutated = true
	postMutation.MutatedComponents = []string{"db"}
	if action, _ := s3store.ClassifyStaleState(postMutation, "ctx"); action != s3store.StaleFailClosed {
		t.Fatalf("post-mutation action = %s", action)
	}
	preRestore := staleStateFixture(s3store.OperationRestore, s3store.PhaseStaged)
	if action, _ := s3store.ClassifyStaleState(preRestore, "ctx"); action != s3store.StaleCleanupStart {
		t.Fatalf("pre-restore action = %s", action)
	}
	complete := staleStateFixture(s3store.OperationBackup, s3store.PhaseComplete)
	if action, _ := s3store.ClassifyStaleState(complete, "ctx"); action != s3store.StaleNone {
		t.Fatalf("complete action = %s", action)
	}
}

// Spec: STO-005
func TestRunIDFormat(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	id := s3store.NewRunID(now)
	if len(id) != 16+1+6 || id[:16] != "20260304T050607Z" {
		t.Fatalf("run id format %q", id)
	}
}

// Spec: BKP-018, BKP-019, STO-009
func TestSelectRunRejectsManifestlessRecord(t *testing.T) {
	t.Parallel()
	legacy := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	legacy.Components[0].Manifest = nil
	fresh := entry(record("20260102T000000Z-bbbbbb", s3store.RunStatusCommitted, "db"))
	selected, err := s3store.SelectRun([]s3store.RecordEntry{entry(legacy), fresh}, "")
	if err != nil || selected.Record.RunID != fresh.Record.RunID {
		t.Fatalf("selected = %+v err=%v, want manifest-bearing run", selected, err)
	}
	if _, err := s3store.SelectRun([]s3store.RecordEntry{entry(legacy)}, ""); err == nil {
		t.Fatal("manifest-less committed run was selectable")
	}
}
