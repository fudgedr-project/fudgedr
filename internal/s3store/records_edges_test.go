package s3store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: BKP-018, BKP-019, STO-009
func TestInvalidRecordShadowingDoesNotShadowValidRun(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	valid := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, valid); err != nil {
		t.Fatal(err)
	}
	unsignedKey := s3store.RunKey("20260102T000000Z-bbbbbb")
	unsigned := []byte(`{"record":{"run_id":"20260101T000000Z-aaaaaa","status":"committed"}}`)
	if _, err := store.Put(ctx, unsignedKey, unsigned, "application/json"); err != nil {
		t.Fatal(err)
	}
	signedData, _, err := store.Get(ctx, s3store.RunKey(valid.RunID))
	if err != nil {
		t.Fatal(err)
	}
	copiedKey := s3store.RunKey("20260103T000000Z-cccccc")
	if _, err := store.Put(ctx, copiedKey, signedData, "application/json"); err != nil {
		t.Fatal(err)
	}
	entries, err := s3store.ListRunRecords(ctx, store, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	assertShadowedEntries(t, entries, valid)
	assertRecordIdentities(t, ctx, store, publicKey, entries, valid)
}

func assertShadowedEntries(t *testing.T, entries []s3store.RecordEntry, valid s3store.RunRecord) {
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(entries))
	}
	for _, item := range entries {
		if item.RunID == valid.RunID {
			if !item.Valid || !item.Eligible() {
				t.Fatalf("valid entry became invalid: %+v", item)
			}
			continue
		}
		if item.Valid {
			t.Fatalf("invalid entry marked valid: %+v", item)
		}
		if item.Record.RunID != item.RunID {
			t.Fatalf("invalid entry record run_id %q shadows key %q", item.Record.RunID, item.RunID)
		}
	}
}

func assertRecordIdentities(t *testing.T, ctx context.Context, store *s3store.Store, publicKey ed25519.PublicKey, entries []s3store.RecordEntry, valid s3store.RunRecord) {
	selected, err := s3store.SelectRun(entries, valid.RunID)
	if err != nil || selected.RunID != valid.RunID || !selected.Valid {
		t.Fatalf("select explicit valid run = %+v err=%v", selected, err)
	}
	invalidKeyEntry, err := s3store.LoadRunRecord(ctx, store, publicKey, "20260102T000000Z-bbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	if invalidKeyEntry.RunID != "20260102T000000Z-bbbbbb" || invalidKeyEntry.Valid {
		t.Fatalf("unsigned record identity = %+v", invalidKeyEntry)
	}
	mismatchEntry, err := s3store.LoadRunRecord(ctx, store, publicKey, "20260103T000000Z-cccccc")
	if err != nil {
		t.Fatal(err)
	}
	if mismatchEntry.RunID != "20260103T000000Z-cccccc" || mismatchEntry.Valid {
		t.Fatalf("key-mismatched record identity = %+v", mismatchEntry)
	}
}

// Spec: STO-006, STO-009
func TestManifestValidationV1V2AndEdgeCases(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("ab", 32)
	if got := s3store.PostgresTableKey(`a"b`, `c"d`); got != `"a""b"."c""d"` {
		t.Fatalf("PostgresTableKey = %q", got)
	}
	if got := s3store.MySQLTableKey("a`b", "c`d"); got != "`a``b`.`c``d`" {
		t.Fatalf("MySQLTableKey = %q", got)
	}
	invalid := []struct {
		name     string
		driver   string
		manifest *s3store.VerificationManifest
	}{
		{"nil", "postgres", nil},
		{"version 3", "postgres", &s3store.VerificationManifest{Version: 3, StreamSHA256: hash}},
		{"v1 postgres table only", "postgres", &s3store.VerificationManifest{Version: 1, Tables: map[string]int64{"users": 1}, StreamSHA256: hash}},
		{"v1 postgres quoted", "postgres", &s3store.VerificationManifest{Version: 1, Tables: map[string]int64{`"public"."users"`: 1}, StreamSHA256: hash}},
		{"v2 postgres unquoted", "postgres", &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{"public.users": 1}, StreamSHA256: hash}},
		{"v2 mysql table only", "mysql", &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{"users": 1}, StreamSHA256: hash}},
		{"short hash", "postgres", &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{"public.users": 1}, StreamSHA256: "abc"}},
		{"uppercase hash", "postgres", &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{"public.users": 1}, StreamSHA256: strings.Repeat("A", 64)}},
		{"negative count", "postgres", &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{"public.users": -1}, StreamSHA256: hash}},
		{"empty with objects", "postgres", &s3store.VerificationManifest{Version: 2, Empty: true, Objects: []string{"view:v"}, StreamSHA256: hash}},
		{"non-empty no tables objects", "postgres", &s3store.VerificationManifest{Version: 2, StreamSHA256: hash}},
		{"tree empty with file", "path", &s3store.VerificationManifest{Version: 2, Empty: true, FileCount: 1, TreeHash: hash}},
		{"tree negative bytes", "path", &s3store.VerificationManifest{Version: 2, FileCount: 1, TotalBytes: -1, TreeHash: hash}},
		{"tree dir only bytes", "path", &s3store.VerificationManifest{Version: 2, FileCount: 0, TotalBytes: 5, TreeHash: hash}},
		{"tree bad hash", "path", &s3store.VerificationManifest{Version: 2, FileCount: 1, TreeHash: "hash"}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := s3store.ValidateVerificationManifest(tc.driver, tc.manifest); err == nil {
				t.Fatalf("manifest accepted: %+v", tc.manifest)
			}
		})
	}
	valid := []struct {
		name     string
		driver   string
		manifest *s3store.VerificationManifest
	}{
		{"v1 postgres schema table", "postgres", &s3store.VerificationManifest{Version: 1, Tables: map[string]int64{"public.users": 2}, StreamSHA256: hash}},
		{"v1 mysql table only", "mysql", &s3store.VerificationManifest{Version: 1, Tables: map[string]int64{"users": 2}, StreamSHA256: hash}},
		{"v2 postgres quoted", "postgres", &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{s3store.PostgresTableKey("public", "users"): 2}, StreamSHA256: hash}},
		{"v2 mysql quoted", "mysql", &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{s3store.MySQLTableKey("app", "users"): 2}, StreamSHA256: hash}},
		{"view only", "postgres", &s3store.VerificationManifest{Version: 2, Objects: []string{"view:public.v"}, StreamSHA256: hash}},
		{"empty db", "postgres", &s3store.VerificationManifest{Version: 2, Empty: true, StreamSHA256: hash}},
		{"directory only tree", "volume", &s3store.VerificationManifest{Version: 2, FileCount: 0, TotalBytes: 0, TreeHash: hash}},
		{"empty tree", "path", &s3store.VerificationManifest{Version: 2, Empty: true, TreeHash: hash}},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := s3store.ValidateVerificationManifest(tc.driver, tc.manifest); err != nil {
				t.Fatalf("manifest rejected: %v", err)
			}
		})
	}
	component := s3store.ComponentRecord{
		Name: "db", Host: "host", Type: "mysql", SnapshotID: "00000003", MediaKind: s3store.MediaKindStream,
		DBEngine: "mysql", DBVersion: "8.0", Image: "mysql:8", Database: "app", Charset: "utf8mb4", Collation: "utf8mb4_bin",
		Manifest: &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{s3store.MySQLTableKey("app", "users"): 1}, StreamSHA256: hash},
	}
	if err := s3store.ValidateComponentManifest(component); err != nil {
		t.Fatalf("valid component rejected: %v", err)
	}
	componentMutations := map[string]func(*s3store.ComponentRecord){
		"no name":        func(c *s3store.ComponentRecord) { c.Name = "" },
		"no host":        func(c *s3store.ComponentRecord) { c.Host = "" },
		"no snapshot":    func(c *s3store.ComponentRecord) { c.SnapshotID = "" },
		"bad media kind": func(c *s3store.ComponentRecord) { c.MediaKind = s3store.MediaKindPath },
		"no engine":      func(c *s3store.ComponentRecord) { c.DBEngine = "" },
		"no version":     func(c *s3store.ComponentRecord) { c.DBVersion = "" },
		"no image":       func(c *s3store.ComponentRecord) { c.Image = "" },
		"no database":    func(c *s3store.ComponentRecord) { c.Database = "" },
		"no charset":     func(c *s3store.ComponentRecord) { c.Charset = "" },
		"no collation":   func(c *s3store.ComponentRecord) { c.Collation = "" },
		"no manifest":    func(c *s3store.ComponentRecord) { c.Manifest = nil },
	}
	for name, mutate := range componentMutations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			candidate := component
			manifestCopy := *component.Manifest
			candidate.Manifest = &manifestCopy
			mutate(&candidate)
			if err := s3store.ValidateComponentManifest(candidate); err == nil {
				t.Fatalf("invalid component accepted: %+v", candidate)
			}
		})
	}
}

// Spec: BKP-012, BKP-013, TST-009
func TestRetentionIneligibleCommittedAndUntaggedOrphans(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	ineligibleOld := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	ineligibleOld.FinishedAt = now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	ineligibleOld.Components[0].SnapshotID = "11111101"
	ineligibleOld.Components[0].Manifest = nil
	ineligibleRecent := record("20260125T000000Z-bbbbbb", s3store.RunStatusCommitted, "db")
	ineligibleRecent.FinishedAt = now.Add(-2 * 24 * time.Hour).Format(time.RFC3339)
	ineligibleRecent.Components[0].Manifest = nil
	eligible := record("20260120T000000Z-cccccc", s3store.RunStatusCommitted, "db")
	eligible.FinishedAt = now.Add(-1 * 24 * time.Hour).Format(time.RFC3339)
	failedNoSnapshot := record("20260101T000000Z-dddddd", s3store.RunStatusFailed, "db")
	failedNoSnapshot.FinishedAt = now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	failedNoSnapshot.Components = nil
	entries := []s3store.RecordEntry{entry(ineligibleOld), entry(ineligibleRecent), entry(eligible), entry(failedNoSnapshot)}
	snapshots := []s3store.SnapshotInfo{
		{ID: "11111101", Tags: []string{"run=" + ineligibleOld.RunID}},
		{ID: "11111102", Tags: []string{"run=" + ineligibleRecent.RunID}},
		{ID: "11111103", Tags: []string{"run=" + eligible.RunID}},
		{ID: "11111104"},
		{ID: "11111105", Tags: []string{"run=20250101T000000Z-ffffff"}},
	}
	plan, err := s3store.ComputeRetention(entries, snapshots, now, 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	assertRetentionPlan(t, plan, eligible.RunID, ineligibleOld.RunID, ineligibleRecent.RunID, failedNoSnapshot.RunID)
	assertRetentionGuards(t, entries, snapshots, now, ineligibleOld, failedNoSnapshot)
	assertRetentionAfterPrune(t, snapshots, eligible, ineligibleRecent)
}

func assertRetentionPlan(t *testing.T, plan s3store.RetentionPlan, keepID, oldID, recentID, tombstoneID string) {
	if len(plan.KeepCommitted) != 1 || plan.KeepCommitted[0] != keepID {
		t.Fatalf("keep committed = %v", plan.KeepCommitted)
	}
	foundOldPrune := false
	for _, id := range plan.PruneFailed {
		if id == oldID {
			foundOldPrune = true
		}
		if id == recentID {
			t.Fatalf("recent ineligible committed record pruned: %v", plan.PruneFailed)
		}
	}
	if !foundOldPrune {
		t.Fatalf("old ineligible committed record not pruned: %v", plan.PruneFailed)
	}
	foundSnapshot := false
	for _, id := range plan.SnapshotIDs {
		if id == "11111101" {
			foundSnapshot = true
		}
	}
	if !foundSnapshot {
		t.Fatalf("ineligible record snapshot not scheduled: %v", plan.SnapshotIDs)
	}
	if len(plan.TombstoneOnly) != 1 || plan.TombstoneOnly[0] != tombstoneID {
		t.Fatalf("tombstone only = %v", plan.TombstoneOnly)
	}
	orphanSet := map[string]bool{}
	for _, id := range plan.OrphanSnapshots {
		orphanSet[id] = true
	}
	if !orphanSet["11111104"] || !orphanSet["11111105"] {
		t.Fatalf("orphans = %v, want untagged and tagged orphan", plan.OrphanSnapshots)
	}
	if orphanSet["11111102"] || orphanSet["11111103"] {
		t.Fatalf("retained snapshots reported as orphans: %v", plan.OrphanSnapshots)
	}
}

func assertRetentionGuards(t *testing.T, entries []s3store.RecordEntry, snapshots []s3store.SnapshotInfo, now time.Time, ineligibleOld s3store.RunRecord, failedNoSnapshot s3store.RunRecord) {
	if _, err := s3store.ComputeRetention([]s3store.RecordEntry{entry(failedNoSnapshot)}, snapshots, now, 1, 7); err == nil {
		t.Fatal("expected refusal with no committed record")
	}
	if _, err := s3store.ComputeRetention([]s3store.RecordEntry{entry(ineligibleOld)}, snapshots, now, 1, 7); err == nil {
		t.Fatal("ineligible committed record must not satisfy the refusal guard")
	}
}

func assertRetentionAfterPrune(t *testing.T, snapshots []s3store.SnapshotInfo, eligible, ineligibleRecent s3store.RunRecord) {
	after := s3store.FindOrphanSnapshotsAfterPrune(snapshots, []s3store.RecordEntry{entry(eligible), entry(ineligibleRecent)})
	afterSet := map[string]bool{}
	for _, id := range after {
		afterSet[id] = true
	}
	if !afterSet["11111104"] || !afterSet["11111105"] || afterSet["11111103"] || afterSet["11111102"] {
		t.Fatalf("after prune orphans = %v", after)
	}
}

type noETagS3 struct {
	mu       sync.Mutex
	objects  map[string][]byte
	putETag  bool
	headETag bool
}

func (f *noETagS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		data, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		f.objects[key] = data
		if f.putETag {
			sum := md5.Sum(data)
			w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
		}
		w.WriteHeader(http.StatusOK)
	case http.MethodGet, http.MethodHead:
		data, exists := f.objects[key]
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if f.headETag {
			sum := md5.Sum(data)
			w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	case http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestEmptyETagFailsClosedAndUnconditionalDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fake := &noETagS3{objects: map[string][]byte{}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	store := newTestStore(t, server.URL)
	if _, err := store.PutConditional(ctx, "state/one", []byte("x"), "text/plain", "*", ""); err == nil {
		t.Fatal("PutConditional accepted empty ETag")
	}
	if _, _, err := store.Get(ctx, "state/one"); err == nil {
		t.Fatal("Get accepted empty ETag")
	}
	if _, err := store.Head(ctx, "state/one"); err == nil {
		t.Fatal("Head accepted empty ETag")
	}
	if err := store.DeleteConditional(ctx, "state/one", ""); err == nil {
		t.Fatal("DeleteConditional accepted empty ifMatch")
	}
	if err := store.DeleteUnconditional(ctx, "state/one"); err != nil {
		t.Fatalf("DeleteUnconditional: %v", err)
	}
	if _, _, err := store.Get(ctx, "state/one"); !errors.Is(err, s3store.ErrNotFound) {
		t.Fatalf("object after unconditional delete err = %v", err)
	}

	probeFake := &noETagS3{objects: map[string][]byte{}, putETag: true, headETag: false}
	probeServer := httptest.NewServer(probeFake)
	t.Cleanup(probeServer.Close)
	probeStore := newTestStore(t, probeServer.URL)
	if err := probeStore.ProbeConditionalWrite(ctx, "state/probe-no-head-etag"); err == nil {
		t.Fatal("probe accepted provider omitting GET/HEAD ETags")
	}
	if len(probeFake.objects) != 0 {
		t.Fatalf("probe cleanup left objects: %v", probeFake.objects)
	}
}

// Spec: SAF-002
func TestHeartbeatSubSecondInterval(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", 250*time.Millisecond)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	heartbeatCtx := lease.StartHeartbeatWithInterval(ctx, 20*time.Millisecond)
	defer lease.StopHeartbeat()
	select {
	case <-heartbeatCtx.Done():
		t.Fatalf("heartbeat canceled: %v", lease.Err())
	case <-time.After(300 * time.Millisecond):
	}
	if err := lease.Verify(ctx); err != nil {
		t.Fatalf("sub-second heartbeat did not renew lease: %v", err)
	}
}

// Spec: SAF-001
func TestReleaseAfterExpiryAndAdoptLease(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	assertLeaseReleaseAfterExpiry(t, ctx, store)
	assertLeaseAdoption(t, ctx, store)
}

func assertLeaseReleaseAfterExpiry(t *testing.T, ctx context.Context, store *s3store.Store) {
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	oldETag := lease.ETag()
	if err := lease.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if lease.ETag() == oldETag {
		t.Fatal("heartbeat did not change ETag")
	}
	if err := s3store.ReleaseLeaseWithETag(ctx, store, "owner-a", "run-a"); err != nil {
		t.Fatalf("release with stale caller ETag: %v", err)
	}
	if current, _, err := s3store.LoadLease(ctx, store); err != nil || current != nil {
		t.Fatalf("lease after release = %+v err=%v", current, err)
	}

	if _, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-b", "run-b", "cleanup", time.Minute); err != nil {
		t.Fatal(err)
	}
	info, etag, err := s3store.LoadLease(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	expireLease(t, ctx, store, info, etag)
	if err := s3store.ReleaseLeaseWithETag(ctx, store, "owner-b", "run-b"); err != nil {
		t.Fatalf("release own expired lease: %v", err)
	}

	expiredLease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-c", "run-c", "backup", 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	if err := expiredLease.Release(ctx); err != nil {
		t.Fatalf("Lease.Release expired own lease: %v", err)
	}
}

func assertLeaseAdoption(t *testing.T, ctx context.Context, store *s3store.Store) {
	adoptedSource, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-d", "run-d", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.AdoptLease(ctx, store, "other", "run-d", time.Minute); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("adopt wrong owner err = %v", err)
	}
	if _, err := s3store.AdoptLease(ctx, store, "owner-d", "other", time.Minute); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("adopt wrong run err = %v", err)
	}
	adopted, err := s3store.AdoptLease(ctx, store, "owner-d", "run-d", time.Minute)
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	info, etag, err := s3store.LoadLease(ctx, store)
	if err != nil || info == nil {
		t.Fatalf("load adopted lease: %+v err=%v", info, err)
	}
	if adopted.ETag() != etag {
		t.Fatalf("adopted ETag = %q, want stored %q after immediate heartbeat", adopted.ETag(), etag)
	}
	if adopted.ETag() == adoptedSource.ETag() {
		t.Fatal("adopt immediate heartbeat did not rotate lease ETag")
	}
	if err := adopted.Verify(ctx); err != nil {
		t.Fatalf("adopted verify: %v", err)
	}
	if err := adopted.Heartbeat(ctx); err != nil {
		t.Fatalf("adopted heartbeat: %v", err)
	}
	info, etag, err = s3store.LoadLease(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	expireLease(t, ctx, store, info, etag)
	if _, err := s3store.AdoptLease(ctx, store, "owner-d", "run-d", time.Minute); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("adopt expired err = %v", err)
	}
}

func expireLease(t *testing.T, ctx context.Context, store *s3store.Store, info *s3store.LeaseInfo, etag string) {
	info.ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	data, _ := json.Marshal(info)
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, data, "application/json", "", etag); err != nil {
		t.Fatal(err)
	}
}

// Spec: STO-007
func TestDrillMarkerValidationAndOverwrite(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	now := time.Now().UTC()
	invalidAttempts := []s3store.DrillAttempt{
		{RunID: "run-1", Timestamp: now.Format(time.RFC3339), Result: "bogus"},
		{RunID: "", Timestamp: now.Format(time.RFC3339), Result: s3store.DrillResultFailure},
		{RunID: "run-1", Timestamp: "", Result: s3store.DrillResultFailure},
	}
	for _, attempt := range invalidAttempts {
		if _, err := s3store.SaveDrillMarker(ctx, store, privateKey, "offline", "p", "e", attempt); err == nil {
			t.Fatalf("invalid attempt accepted: %+v", attempt)
		}
	}
	if _, _, err := s3store.LoadDrillMarker(ctx, store, publicKey, "offline"); !errors.Is(err, s3store.ErrNotFound) {
		t.Fatalf("invalid attempt created marker: %v", err)
	}
	success := s3store.DrillAttempt{
		AttemptID: "attempt-1", RunID: "run-1", Timestamp: now.Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "drill", Verification: s3store.Verification{OK: true},
	}
	marker, err := s3store.SaveDrillMarker(ctx, store, privateKey, "offline", "p", "e", success)
	if err != nil || marker.LastSuccess == nil {
		t.Fatalf("save success = %+v err=%v", marker, err)
	}
	if _, err := s3store.SaveDrillMarker(ctx, store, privateKey, "offline", "p", "e", s3store.DrillAttempt{
		AttemptID: "attempt-1", RunID: "run-1", Timestamp: now.Format(time.RFC3339), Result: "bogus",
	}); err == nil {
		t.Fatal("invalid overwrite attempt accepted")
	}
	failure := s3store.DrillAttempt{
		AttemptID: "attempt-1", RunID: "run-2", Timestamp: now.Add(time.Second).Format(time.RFC3339),
		Result: s3store.DrillResultFailure, TargetHost: "drill", Error: "boom",
	}
	marker, err = s3store.SaveDrillMarker(ctx, store, privateKey, "offline", "p", "e", failure)
	if err != nil {
		t.Fatalf("save failure: %v", err)
	}
	if marker.LastSuccess != nil {
		t.Fatalf("post-success failure kept last_success: %+v", marker.LastSuccess)
	}
	loaded, _, err := s3store.LoadDrillMarker(ctx, store, publicKey, "offline")
	if err != nil || loaded.LastSuccess != nil || loaded.Result != s3store.DrillResultFailure {
		t.Fatalf("loaded marker = %+v err=%v", loaded, err)
	}
	success2 := success
	success2.AttemptID = "attempt-2"
	success2.Timestamp = now.Add(2 * time.Second).Format(time.RFC3339)
	if _, err := s3store.SaveDrillMarker(ctx, store, privateKey, "offline", "p", "e", success2); err != nil {
		t.Fatal(err)
	}
	failure2 := failure
	failure2.AttemptID = "attempt-3"
	failure2.Timestamp = now.Add(3 * time.Second).Format(time.RFC3339)
	marker, err = s3store.SaveDrillMarker(ctx, store, privateKey, "offline", "p", "e", failure2)
	if err != nil {
		t.Fatal(err)
	}
	if marker.LastSuccess == nil || marker.LastSuccess.AttemptID != "attempt-2" {
		t.Fatalf("unrelated failure cleared last_success: %+v", marker.LastSuccess)
	}
	legacySuccess := success
	legacySuccess.AttemptID = ""
	legacySuccess.Timestamp = now.Add(4 * time.Second).Format(time.RFC3339)
	if _, err := s3store.SaveDrillMarker(ctx, store, privateKey, "offline", "p", "e", legacySuccess); err != nil {
		t.Fatal(err)
	}
	legacyFailure := failure
	legacyFailure.AttemptID = ""
	legacyFailure.Timestamp = now.Add(5 * time.Second).Format(time.RFC3339)
	marker, err = s3store.SaveDrillMarker(ctx, store, privateKey, "offline", "p", "e", legacyFailure)
	if err != nil {
		t.Fatal(err)
	}
	if marker.LastSuccess == nil {
		t.Fatal("failure without attempt_id cleared last_success")
	}
}

func TestDrillMarkerPreservingPriorLastSuccessOnFailure(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	now := time.Now().UTC()
	prior := s3store.DrillAttempt{
		AttemptID: "attempt-0", RunID: "run-0", Timestamp: now.Add(-time.Hour).Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "root@stage", Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(ctx, store, privateKey, "live", "p", "e", prior); err != nil {
		t.Fatal(err)
	}
	provisional := s3store.DrillAttempt{
		AttemptID: "attempt-1", RunID: "run-1", Timestamp: now.Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "root@stage", Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(ctx, store, privateKey, "live", "p", "e", provisional); err != nil {
		t.Fatal(err)
	}
	failure := provisional
	failure.Result = s3store.DrillResultFailure
	failure.Error = "target exited nonzero"
	failure.Verification = s3store.Verification{OK: false, Errors: []string{"target exited nonzero"}}
	marker, err := s3store.SaveDrillMarkerPreservingLastSuccess(ctx, store, privateKey, "live", "p", "e", failure, &prior, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if marker.Result != s3store.DrillResultFailure || marker.LastAttempt.AttemptID != "attempt-1" || marker.LastAttempt.Result != s3store.DrillResultFailure {
		t.Fatalf("failure attempt not recorded: %+v", marker)
	}
	if marker.LastSuccess == nil || marker.LastSuccess.AttemptID != "attempt-0" || marker.LastSuccess.RunID != "run-0" {
		t.Fatalf("prior last_success not restored: %+v", marker.LastSuccess)
	}
	loaded, _, err := s3store.LoadDrillMarker(ctx, store, publicKey, "live")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Result != s3store.DrillResultFailure || loaded.LastAttempt.AttemptID != "attempt-1" || loaded.LastSuccess == nil || loaded.LastSuccess.AttemptID != "attempt-0" {
		t.Fatalf("loaded marker = %+v", loaded)
	}
}
