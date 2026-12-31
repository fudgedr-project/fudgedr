package s3store_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func testKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	publicB64, privateB64, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := sign.ParsePublicKey(publicB64)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := sign.ParsePrivateKey(privateB64)
	if err != nil {
		t.Fatal(err)
	}
	return publicKey, privateKey
}

// Spec: STO-004, STO-005, STO-006, STO-007, TST-016
func TestRunRecordBindingDuplicateAndTombstoneConflict(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	rec := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, rec); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, rec); !errors.Is(err, s3store.ErrRunRecordExists) {
		t.Fatalf("duplicate save err = %v, want ErrRunRecordExists", err)
	}
	loaded, err := s3store.LoadRunRecord(ctx, store, publicKey, rec.RunID)
	if err != nil || !loaded.Valid || loaded.ETag == "" {
		t.Fatalf("load = %+v err=%v", loaded, err)
	}
	copiedKey := s3store.RunKey("20260101T000000Z-bbbbbb")
	data, _, err := store.Get(ctx, s3store.RunKey(rec.RunID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, copiedKey, data, "application/json"); err != nil {
		t.Fatal(err)
	}
	mismatched, err := s3store.LoadRunRecord(ctx, store, publicKey, "20260101T000000Z-bbbbbb")
	if err != nil || mismatched.Valid {
		t.Fatalf("key-mismatched record = %+v err=%v", mismatched, err)
	}
	wrongProject := rec
	wrongProject.RunID = "20260101T000000Z-cccccc"
	wrongProject.Project = "other"
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, wrongProject); err == nil {
		t.Fatal("record with mismatched project/env accepted")
	}
	invalidID := rec
	invalidID.RunID = "not-a-run-id"
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, invalidID); err == nil {
		t.Fatal("invalid run id accepted")
	}
	if err := s3store.TombstoneRunRecord(ctx, store, privateKey, *loaded, "actor", time.Now().UTC()); err != nil {
		t.Fatalf("tombstone: %v", err)
	}
	tombstoned, err := s3store.LoadRunRecord(ctx, store, publicKey, rec.RunID)
	if err != nil || tombstoned.Record.TombstonedAt == "" {
		t.Fatalf("tombstoned record = %+v err=%v", tombstoned, err)
	}
	second := record("20260102T000000Z-dddddd", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, second); err != nil {
		t.Fatal(err)
	}
	secondEntry, err := s3store.LoadRunRecord(ctx, store, publicKey, second.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.RunKey(second.RunID), []byte("changed"), "application/json"); err != nil {
		t.Fatal(err)
	}
	if err := s3store.TombstoneRunRecord(ctx, store, privateKey, *secondEntry, "actor", time.Now().UTC()); !errors.Is(err, s3store.ErrRunRecordConflict) {
		t.Fatalf("stale tombstone err = %v, want ErrRunRecordConflict", err)
	}
}

// Spec: STO-007
func TestDrillMarkerReplayAndBinding(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	now := time.Now().UTC().Format(time.RFC3339)
	attempt := s3store.DrillAttempt{
		RunID: "run-1", Timestamp: now, Result: s3store.DrillResultSuccess,
		TargetHost: "drill", Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(ctx, store, privateKey, "offline", "p", "e", attempt); err != nil {
		t.Fatalf("save offline marker: %v", err)
	}
	if _, _, err := s3store.LoadDrillMarker(ctx, store, publicKey, "offline"); err != nil {
		t.Fatalf("load offline marker: %v", err)
	}
	raw, _, err := store.Get(ctx, s3store.MarkerKey("offline"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.MarkerKey("live"), raw, "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s3store.LoadDrillMarker(ctx, store, publicKey, "live"); err == nil {
		t.Fatal("offline marker replayed as live marker was accepted")
	}
	rec := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, rec); err != nil {
		t.Fatal(err)
	}
	runRaw, _, err := store.Get(ctx, s3store.RunKey(rec.RunID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.MarkerKey("live"), runRaw, "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s3store.LoadDrillMarker(ctx, store, publicKey, "live"); err == nil {
		t.Fatal("run record replayed as drill marker was accepted")
	}
	otherStore, err := s3store.NewStore(ctx, server.URL, "bucket", "p/other",
		s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherStore.Put(ctx, s3store.MarkerKey("offline"), raw, "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s3store.LoadDrillMarker(ctx, otherStore, publicKey, "offline"); err == nil {
		t.Fatal("marker with mismatched project/env prefix was accepted")
	}
	if _, err := s3store.SaveDrillMarker(ctx, store, privateKey, "offline", "other", "e", attempt); err == nil {
		t.Fatal("marker save with mismatched project accepted")
	}
}

func TestRunOrderingByStartedAtAndListSort(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	earlier := record("20260201T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	earlier.StartedAt = "2026-01-01T00:00:00Z"
	earlier.FinishedAt = "2026-01-01T00:05:00Z"
	later := record("20260101T000000Z-bbbbbb", s3store.RunStatusCommitted, "db")
	later.StartedAt = "2026-02-01T00:00:00Z"
	later.FinishedAt = "2026-02-01T00:05:00Z"
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, earlier); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, later); err != nil {
		t.Fatal(err)
	}
	entries, err := s3store.ListRunRecords(ctx, store, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].RunID != later.RunID {
		t.Fatalf("list order = %+v, want %s first", entries, later.RunID)
	}
	selected, err := s3store.SelectRun(entries, "")
	if err != nil || selected.RunID != later.RunID {
		t.Fatalf("selected = %+v err=%v, want %s", selected, err, later.RunID)
	}
	plan, err := s3store.ComputeRetention(entries, nil, time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.KeepCommitted) != 1 || plan.KeepCommitted[0] != later.RunID {
		t.Fatalf("retention keep = %v, want %s", plan.KeepCommitted, later.RunID)
	}
}

// Spec: STO-009, TST-016
func TestEligibilityRequiresCompleteEvidence(t *testing.T) {
	t.Parallel()
	base := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	base.Components[0] = s3store.ComponentRecord{
		Name: "db", Host: "host", Type: "postgres", SnapshotID: "00000003", MediaKind: s3store.MediaKindStream,
		DBEngine: "postgres", DBVersion: "16.1", Image: "postgres:16", Database: "app", GlobalsPolicy: "iac",
		Manifest: &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{s3store.PostgresTableKey("public", "users"): 1}, StreamSHA256: testSHA256},
	}
	if !entry(base).Eligible() {
		t.Fatal("complete record not eligible")
	}
	mutations := map[string]func(*s3store.RunRecord){
		"no restic check": func(r *s3store.RunRecord) { r.ResticCheck.OK = false },
		"no host":         func(r *s3store.RunRecord) { r.Components[0].Host = "" },
		"no globals":      func(r *s3store.RunRecord) { r.Components[0].GlobalsPolicy = "" },
		"bad globals":     func(r *s3store.RunRecord) { r.Components[0].GlobalsPolicy = "invalid" },
		"no engine":       func(r *s3store.RunRecord) { r.Components[0].DBEngine = "" },
		"no version":      func(r *s3store.RunRecord) { r.Components[0].DBVersion = "" },
		"no image":        func(r *s3store.RunRecord) { r.Components[0].Image = "" },
		"no database":     func(r *s3store.RunRecord) { r.Components[0].Database = "" },
		"no stream hash":  func(r *s3store.RunRecord) { r.Components[0].Manifest.StreamSHA256 = "" },
		"short hash":      func(r *s3store.RunRecord) { r.Components[0].Manifest.StreamSHA256 = "abc" },
		"bad media kind":  func(r *s3store.RunRecord) { r.Components[0].MediaKind = s3store.MediaKindPath },
		"empty with table": func(r *s3store.RunRecord) {
			r.Components[0].Manifest.Empty = true
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			candidate := base
			candidate.Components = append([]s3store.ComponentRecord{}, base.Components...)
			manifestCopy := *base.Components[0].Manifest
			candidate.Components[0].Manifest = &manifestCopy
			mutate(&candidate)
			if entry(candidate).Eligible() {
				t.Fatalf("incomplete record eligible: %+v", candidate.Components[0])
			}
		})
	}
	mysql := base
	mysql.Components = append([]s3store.ComponentRecord{}, base.Components...)
	mysql.Components[0].Type = "mysql"
	mysql.Components[0].DBEngine = "mysql"
	mysql.Components[0].Charset = ""
	mysql.Components[0].Collation = ""
	if entry(mysql).Eligible() {
		t.Fatal("mysql record without charset/collation eligible")
	}
	volume := record("20260102T000000Z-bbbbbb", s3store.RunStatusCommitted, "data")
	volume.Components[0].Type = "volume"
	volume.Components[0].MediaKind = s3store.MediaKindVolume
	volume.Components[0].Manifest = &s3store.VerificationManifest{Version: 2, Empty: true, FileCount: 1, TreeHash: testSHA256}
	if entry(volume).Eligible() {
		t.Fatal("empty volume manifest with files eligible")
	}
	viewsOnly := base
	viewsOnly.Components = append([]s3store.ComponentRecord{}, base.Components...)
	viewsManifest := *base.Components[0].Manifest
	viewsManifest.Tables = nil
	viewsManifest.Objects = []string{"view:public.v"}
	viewsOnly.Components[0].Manifest = &viewsManifest
	if !entry(viewsOnly).Eligible() {
		t.Fatal("view-only database manifest should be eligible")
	}
}

// Spec: BKP-014
func TestPendingAndPruneStateConditionalWrites(t *testing.T) {
	t.Parallel()
	fake, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	pending := s3store.PendingDrillResult{
		AttemptID: "attempt-1", RequestedRunID: "run-1", LiveContext: "live-ctx",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Result:    s3store.RestorePayload{Success: true, SourceRunID: "run-1"},
	}
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-1", s3store.OperationLiveDrill, time.Minute)
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}
	if err := s3store.SavePendingDrillResult(ctx, store, pending, lease); err != nil {
		t.Fatalf("save pending: %v", err)
	}
	loaded, err := s3store.LoadPendingDrillResult(ctx, store)
	if err != nil || loaded == nil || loaded.AttemptID != "attempt-1" || loaded.LeaseOwner != "owner" {
		t.Fatalf("load pending = %+v err=%v", loaded, err)
	}
	if err := s3store.DeletePendingDrillResult(ctx, store, "attempt-1", lease); err != nil {
		t.Fatalf("delete pending: %v", err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatalf("release lease: %v", err)
	}
	if loaded, err := s3store.LoadPendingDrillResult(ctx, store); err != nil || loaded != nil {
		t.Fatalf("pending after delete = %+v err=%v", loaded, err)
	}
	racing := true
	fake.beforePut = func(key string) {
		if !racing || !stringsHasSuffix(key, "/state/prune.json") {
			return
		}
		racing = false
		object := fake.objects[key]
		object.etag = `"concurrent-writer"`
		fake.objects[key] = object
	}
	if err := s3store.SavePruneState(ctx, store, s3store.PruneState{Status: "failed", Error: "first"}); err != nil {
		t.Fatalf("first prune state: %v", err)
	}
	if err := s3store.SavePruneState(ctx, store, s3store.PruneState{Status: "success"}); err != nil {
		t.Fatalf("second prune state CAS: %v", err)
	}
	pruneState, err := s3store.LoadPruneState(ctx, store)
	if err != nil || pruneState == nil || pruneState.Status != "success" {
		t.Fatalf("prune state = %+v err=%v", pruneState, err)
	}
}

func stringsHasSuffix(value, suffix string) bool {
	return len(value) >= len(suffix) && value[len(value)-len(suffix):] == suffix
}
