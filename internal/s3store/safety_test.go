package s3store_test

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

type manualHeartbeatTicker struct {
	ch      chan time.Time
	stopped bool
}

func (t *manualHeartbeatTicker) C() <-chan time.Time { return t.ch }
func (t *manualHeartbeatTicker) Stop()               { t.stopped = true }

func TestHeartbeatRetriesTransientErrorsAndStopCancelsOperationContext(t *testing.T) {
	fake, server := newSliceFakeServer(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-a", "backup", 2*time.Second)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	initialETag := lease.ETag()
	ticker := &manualHeartbeatTicker{ch: make(chan time.Time)}
	backoffCalled := make(chan time.Duration, 1)
	releaseBackoff := make(chan struct{})
	restore := s3store.SetHeartbeatHooksForTest(
		func(time.Duration) s3store.HeartbeatTicker { return ticker },
		func(ctx context.Context, duration time.Duration) bool {
			select {
			case backoffCalled <- duration:
			default:
			}
			select {
			case <-releaseBackoff:
				return true
			case <-ctx.Done():
				return false
			}
		},
	)
	defer restore()
	fake.setFailPutPrefix("p/e/locks/lease.json")
	operationCtx := lease.StartHeartbeatWithInterval(ctx, 20*time.Millisecond)
	ticker.ch <- time.Now()
	select {
	case <-backoffCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat did not enter transient backoff")
	}
	if operationCtx.Err() != nil {
		t.Fatalf("transient heartbeat failure canceled operation: %v", lease.Err())
	}
	fake.setFailPutPrefix("")
	close(releaseBackoff)
	deadline := time.After(2 * time.Second)
	for lease.ETag() == initialETag {
		select {
		case <-deadline:
			t.Fatal("lease was not renewed after transient errors")
		default:
			runtime.Gosched()
		}
	}
	if err := lease.Verify(ctx); err != nil {
		t.Fatalf("lease was not renewed after transient errors: %v", err)
	}
	if lease.Err() != nil {
		t.Fatalf("transient heartbeat error recorded permanently: %v", lease.Err())
	}
	lease.StopHeartbeat()
	select {
	case <-operationCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("StopHeartbeat did not cancel operation context")
	}
	if !ticker.stopped {
		t.Fatal("heartbeat ticker was not stopped")
	}
}

func TestListRunRecordsScopesCorruptTombstoneToItsRun(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	publicKey, privateKey := generateTestKeyPair(t)
	runA := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	runB := record("20260102T000000Z-bbbbbb", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, runA); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, runB); err != nil {
		t.Fatal(err)
	}
	entryA, err := s3store.LoadRunRecord(ctx, store, publicKey, runA.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s3store.TombstoneRunRecord(ctx, store, privateKey, *entryA, "actor", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, "runs/tombstones/"+runB.RunID+".json", []byte("{corrupt"), "application/json"); err != nil {
		t.Fatal(err)
	}
	entries, err := s3store.ListRunRecords(ctx, store, publicKey)
	if err != nil {
		t.Fatalf("ListRunRecords failed globally on one corrupt tombstone: %v", err)
	}
	byID := map[string]s3store.RecordEntry{}
	for _, entry := range entries {
		byID[entry.RunID] = entry
	}
	if !byID[runA.RunID].Valid || byID[runA.RunID].Record.TombstonedAt == "" {
		t.Fatalf("valid tombstoned run affected: %+v", byID[runA.RunID])
	}
	if byID[runB.RunID].Valid || !strings.Contains(byID[runB.RunID].Error, "tombstone") {
		t.Fatalf("corrupt tombstone did not scope failure to run: %+v", byID[runB.RunID])
	}
}

func TestTombstoneVerificationAcceptsTrustedPriorKey(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	oldPub, oldPriv := generateTestKeyPair(t)
	newPub, newPriv := generateTestKeyPair(t)
	rec := record("20260101T000000Z-cccccc", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, oldPriv, rec); err != nil {
		t.Fatal(err)
	}
	entry, err := s3store.LoadRunRecord(ctx, store, oldPub, rec.RunID)
	if err != nil || !entry.Valid {
		t.Fatalf("load old-key record: %+v err=%v", entry, err)
	}
	if err := s3store.TombstoneRunRecord(ctx, store, oldPriv, *entry, "actor", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	reloaded, err := s3store.LoadRunRecord(ctx, store, newPub, rec.RunID, oldPub)
	if err != nil || !reloaded.Valid || reloaded.Record.TombstonedAt == "" {
		t.Fatalf("reload trusted old-key record: %+v err=%v", reloaded, err)
	}
	if err := s3store.EnsureTombstoneObject(ctx, store, newPriv, *reloaded); err == nil {
		t.Fatal("EnsureTombstoneObject accepted prior-key tombstone without trusted key")
	}
	if err := s3store.EnsureTombstoneObject(ctx, store, newPriv, *reloaded, oldPub); err != nil {
		t.Fatalf("EnsureTombstoneObject rejected trusted prior-key tombstone: %v", err)
	}
}

func TestPendingDrillCorruptStateCanBeReplacedAndDeleted(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-a", "live_drill", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, "state/pending-drill.json", []byte("{corrupt"), "application/json"); err != nil {
		t.Fatal(err)
	}
	pending := s3store.PendingDrillResult{
		AttemptID: "attempt-1", LiveContext: "live/stage", RequestedRunID: "run-1",
		Result: s3store.RestorePayload{Profile: "restore", Success: true, SourceRunID: "run-1"},
	}
	if err := s3store.SavePendingDrillResult(ctx, store, pending, lease); err != nil {
		t.Fatalf("save over corrupt pending result: %v", err)
	}
	loaded, err := s3store.LoadPendingDrillResult(ctx, store)
	if err != nil || loaded == nil || loaded.AttemptID != "attempt-1" {
		t.Fatalf("loaded pending result = %+v err=%v", loaded, err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s3store.DeletePendingDrillResultByLeaseInfo(ctx, store, "attempt-1", "", ""); err != nil {
		t.Fatalf("delete pending result after lease release: %v", err)
	}
	if loaded, err := s3store.LoadPendingDrillResult(ctx, store); err != nil || loaded != nil {
		t.Fatalf("pending result after delete = %+v err=%v", loaded, err)
	}
	if _, err := store.Put(ctx, "state/pending-drill.json", []byte("not-json"), "application/json"); err != nil {
		t.Fatal(err)
	}
	if err := s3store.DeletePendingDrillResultByLeaseInfo(ctx, store, "attempt-1", "", ""); err != nil {
		t.Fatalf("delete corrupt pending result without active lease: %v", err)
	}
}

func TestSignedQuiesceStateAndScratchValidation(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	publicKey, privateKey := generateTestKeyPair(t)
	state := s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "run-a", Operation: s3store.OperationRestore,
		OperationID: "op-a", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "owner", Coordinator: "coord",
		ScratchResources: []string{"path:coord:/tmp/.fudge-staging-op-a-db", "db:postgres:coord:cid:fudge_tmp_db_op_a"},
	}
	if err := s3store.SaveQuiesceStateSigned(ctx, store, privateKey, &state); err != nil {
		t.Fatalf("save signed state: %v", err)
	}
	loaded, _, err := s3store.LoadQuiesceStateSignedWithETag(ctx, store, publicKey)
	if err != nil || loaded == nil || loaded.RunID != "run-a" {
		t.Fatalf("load signed state = %+v err=%v", loaded, err)
	}
	_, otherPrivate := generateTestKeyPair(t)
	if err := s3store.SaveQuiesceStateSigned(ctx, store, otherPrivate, &state); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s3store.LoadQuiesceStateSignedWithETag(ctx, store, publicKey); err == nil {
		t.Fatal("signed state with wrong key accepted")
	}
	unsigned := state
	if err := s3store.SaveQuiesceState(ctx, store, &unsigned); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s3store.LoadQuiesceStateSignedWithETag(ctx, store, publicKey); err == nil {
		t.Fatal("unsigned state accepted by signed loader")
	}
	for _, resource := range []string{"path:coord:/etc/critical", "db:postgres:coord:cid:prod_db"} {
		bad := s3store.QuiesceState{
			Project: "p", Env: "e", RunID: "run-b", Operation: s3store.OperationRestore,
			OperationID: "op-b", TargetContext: "ctx", Services: []string{"web"},
			Phase: s3store.PhaseStopped, Owner: "owner", Coordinator: "coord",
			ScratchResources: []string{resource},
		}
		if err := s3store.ValidateQuiesceState(&bad); err == nil {
			t.Fatalf("unsafe scratch resource accepted: %q", resource)
		}
	}
}

// Spec: STO-007
func TestHistoricalKeyVerificationHonorsRevocationCutoff(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	oldPub, oldPriv := generateTestKeyPair(t)
	newPub, _ := generateTestKeyPair(t)
	historical := []s3store.HistoricalKey{{PublicKey: oldPub, RevokedAt: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)}}
	early := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, oldPriv, early); err != nil {
		t.Fatal(err)
	}
	entry, err := s3store.LoadRunRecordWithHistorical(ctx, store, newPub, nil, historical, early.RunID)
	if err != nil || !entry.Valid {
		t.Fatalf("pre-revocation historical record rejected: %+v err=%v", entry, err)
	}
	late := record("20260301T000000Z-bbbbbb", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, oldPriv, late); err != nil {
		t.Fatal(err)
	}
	lateEntry, err := s3store.LoadRunRecordWithHistorical(ctx, store, newPub, nil, historical, late.RunID)
	if err != nil || lateEntry.Valid || !strings.Contains(lateEntry.Error, "revocation") {
		t.Fatalf("post-revocation historical record accepted: %+v err=%v", lateEntry, err)
	}
	earlyAttempt := s3store.DrillAttempt{
		RunID: early.RunID, Timestamp: "2026-01-15T00:00:00Z", Result: s3store.DrillResultSuccess,
		TargetHost: "root@stage", Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(ctx, store, oldPriv, "live", "p", "e", earlyAttempt); err != nil {
		t.Fatal(err)
	}
	if marker, _, err := s3store.LoadDrillMarkerWithHistorical(ctx, store, newPub, nil, historical, "live"); err != nil || marker == nil {
		t.Fatalf("pre-revocation historical marker rejected: %+v err=%v", marker, err)
	}
	lateAttempt := earlyAttempt
	lateAttempt.RunID = late.RunID
	lateAttempt.Timestamp = "2026-03-15T00:00:00Z"
	if _, err := s3store.SaveDrillMarker(ctx, store, oldPriv, "live", "p", "e", lateAttempt); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s3store.LoadDrillMarkerWithHistorical(ctx, store, newPub, nil, historical, "live"); err == nil {
		t.Fatal("post-revocation historical marker accepted")
	}
}
