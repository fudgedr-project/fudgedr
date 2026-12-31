package s3store_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func generateTestKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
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

func TestTrustedKeyVerificationAndMarkerRotationRepair(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	oldPub, oldPriv := testKeys(t)
	newPub, newPriv := generateTestKeyPair(t)
	ctx := context.Background()
	rec := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, oldPriv, rec); err != nil {
		t.Fatal(err)
	}
	untrusted, err := s3store.LoadRunRecord(ctx, store, newPub, rec.RunID)
	if err != nil || untrusted.Valid {
		t.Fatalf("old-key record without trusted old key = %+v err=%v", untrusted, err)
	}
	entry, err := s3store.LoadRunRecord(ctx, store, newPub, rec.RunID, oldPub)
	if err != nil || !entry.Valid || !entry.Eligible() {
		t.Fatalf("old-key record with trusted old key = %+v err=%v", entry, err)
	}
	entries, err := s3store.ListRunRecords(ctx, store, newPub, oldPub)
	if err != nil || len(entries) != 1 || !entries[0].Eligible() {
		t.Fatalf("list old-key record with trusted old key = %+v err=%v", entries, err)
	}
	assertMarkerRotationAndRepair(t, store, oldPub, oldPriv, newPub, newPriv, rec, time.Now().UTC())
}

func assertMarkerRotationAndRepair(t *testing.T, store *s3store.Store, oldPub ed25519.PublicKey, oldPriv ed25519.PrivateKey, newPub ed25519.PublicKey, newPriv ed25519.PrivateKey, rec s3store.RunRecord, now time.Time) {
	t.Helper()
	ctx := context.Background()
	success := s3store.DrillAttempt{
		AttemptID: "old-attempt", RunID: rec.RunID, Timestamp: now.Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "drill",
		Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(ctx, store, oldPriv, "offline", "p", "e", success); err != nil {
		t.Fatal(err)
	}
	failure := s3store.DrillAttempt{
		AttemptID: "new-attempt", RunID: rec.RunID, Timestamp: now.Add(time.Second).Format(time.RFC3339),
		Result: s3store.DrillResultFailure, TargetHost: "drill", Error: "new failure",
	}
	marker, err := s3store.SaveDrillMarker(ctx, store, newPriv, "offline", "p", "e", failure, oldPub)
	if err != nil {
		t.Fatalf("rotation marker save: %v", err)
	}
	if marker.LastSuccess == nil || marker.LastSuccess.AttemptID != "old-attempt" {
		t.Fatalf("trusted old marker lost last_success: %+v", marker)
	}
	if _, err := store.Put(ctx, s3store.MarkerKey("live"), []byte("corrupt-marker"), "application/json"); err != nil {
		t.Fatal(err)
	}
	liveFailure := failure
	liveFailure.AttemptID = "live-attempt"
	if _, err := s3store.SaveDrillMarker(ctx, store, newPriv, "live", "p", "e", liveFailure); err == nil || !strings.Contains(err.Error(), "--repair-marker") {
		t.Fatalf("invalid marker without repair accepted: %v", err)
	}
	repaired, err := s3store.SaveDrillMarkerWithRepair(ctx, store, newPriv, "live", "p", "e", liveFailure)
	if err != nil {
		t.Fatalf("repair corrupt marker: %v", err)
	}
	if !repaired.Repaired {
		t.Fatal("repaired marker did not report Repaired")
	}
	archiveKeys, err := store.List(ctx, "drills/live/archive/")
	if err != nil || len(archiveKeys) != 1 {
		t.Fatalf("archive keys = %v err=%v", archiveKeys, err)
	}
	archived, _, err := store.Get(ctx, archiveKeys[0])
	if err != nil || string(archived) != "corrupt-marker" {
		t.Fatalf("archived marker = %q err=%v", archived, err)
	}
	loaded, _, err := s3store.LoadDrillMarker(ctx, store, newPub, "live", oldPub)
	if err != nil || loaded.Result != s3store.DrillResultFailure {
		t.Fatalf("repaired live marker = %+v err=%v", loaded, err)
	}
	badSuccess := failure
	badSuccess.Result = s3store.DrillResultSuccess
	badSuccess.Verification = s3store.Verification{OK: false}
	if _, err := s3store.SaveDrillMarker(ctx, store, newPriv, "live", "p", "e", badSuccess); err == nil {
		t.Fatal("success marker without verification.ok accepted")
	}
}

func TestTombstoneReplayAndDeletionResidualRisk(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	rec := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, rec); err != nil {
		t.Fatal(err)
	}
	oldData, oldETag, err := store.Get(ctx, s3store.RunKey(rec.RunID))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := s3store.LoadRunRecord(ctx, store, publicKey, rec.RunID)
	if err != nil || entry.ETag != oldETag {
		t.Fatalf("load before tombstone = %+v err=%v", entry, err)
	}
	if err := s3store.TombstoneRunRecord(ctx, store, privateKey, *entry, "actor", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.RunKey(rec.RunID), oldData, "application/json"); err != nil {
		t.Fatal(err)
	}
	replayed, err := s3store.LoadRunRecord(ctx, store, publicKey, rec.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if replayed.Record.TombstonedAt == "" || replayed.Eligible() {
		t.Fatalf("replayed old record was eligible over signed tombstone: %+v", replayed)
	}
	if err := store.DeleteUnconditional(ctx, s3store.TombstoneKey(rec.RunID)); err != nil {
		t.Fatal(err)
	}
	afterDelete, err := s3store.LoadRunRecord(ctx, store, publicKey, rec.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if afterDelete.Record.TombstonedAt != "" || !afterDelete.Eligible() {
		t.Fatalf("expected residual replay risk after tombstone deletion to be documented by test, got %+v", afterDelete)
	}
}

func TestPendingDrillResultLeaseAndAttemptFencing(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	pending := s3store.PendingDrillResult{
		AttemptID: "attempt-1", RequestedRunID: "run-1", LiveContext: "live-ctx",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Result:    s3store.RestorePayload{Success: true, SourceRunID: "run-1", Verification: s3store.Verification{OK: true}},
	}
	if err := s3store.SavePendingDrillResult(ctx, store, pending, nil); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("pending without lease err = %v, want ErrLeaseLost", err)
	}
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-1", s3store.OperationLiveDrill, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := s3store.SavePendingDrillResult(ctx, store, pending, lease); err != nil {
		t.Fatal(err)
	}
	other := pending
	other.AttemptID = "attempt-2"
	if err := s3store.SavePendingDrillResult(ctx, store, other, lease); err == nil || !strings.Contains(err.Error(), "another attempt") {
		t.Fatalf("concurrent attempt overwrite err = %v", err)
	}
	if err := s3store.DeletePendingDrillResult(ctx, store, "wrong-attempt", lease); err == nil {
		t.Fatal("wrong attempt deleted pending result")
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s3store.DeletePendingDrillResult(ctx, store, "attempt-1", lease); err == nil {
		t.Fatal("delete with released lease accepted")
	}
	loaded, err := s3store.LoadPendingDrillResult(ctx, store)
	if err != nil || loaded == nil || loaded.AttemptID != "attempt-1" {
		t.Fatalf("pending after rejected deletes = %+v err=%v", loaded, err)
	}
	if err := s3store.DeletePendingDrillResult(ctx, store, "attempt-1", nil); err != nil {
		t.Fatalf("operator attempt-bound delete: %v", err)
	}
}

func TestPendingDrillResultUsesServerClockForExpiry(t *testing.T) {
	t.Parallel()
	fake, _ := newLeaseFakeS3(t)
	serverNow := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", serverNow.Format(http.TimeFormat))
		fake.handle(w, r)
	}))
	t.Cleanup(server.Close)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-1", s3store.OperationLiveDrill, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	old := s3store.PendingDrillResult{
		AttemptID: "attempt-old", RequestedRunID: "run-1", LiveContext: "live-ctx",
		Timestamp: "2029-12-31T23:50:00Z", ExpiresAt: "2029-12-31T23:59:00Z",
		Result: s3store.RestorePayload{Success: true, SourceRunID: "run-1", Verification: s3store.Verification{OK: true}},
	}
	if err := s3store.SavePendingDrillResult(ctx, store, old, lease); err != nil {
		t.Fatal(err)
	}
	fresh := old
	fresh.AttemptID = "attempt-new"
	fresh.Timestamp = ""
	fresh.ExpiresAt = ""
	if err := s3store.SavePendingDrillResult(ctx, store, fresh, lease); err != nil {
		t.Fatalf("server-expired pending result blocked replacement: %v", err)
	}
	loaded, err := s3store.LoadPendingDrillResult(ctx, store)
	if err != nil || loaded == nil || loaded.AttemptID != "attempt-new" || !strings.HasPrefix(loaded.Timestamp, "2030-") {
		t.Fatalf("pending after server-clock replacement = %+v err=%v", loaded, err)
	}
}

func TestExpiredPendingResultCanBeReplacedAndLeaseInfoDeleteVerified(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-1", s3store.OperationLiveDrill, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expired := s3store.PendingDrillResult{
		AttemptID: "attempt-old", RequestedRunID: "run-1", LiveContext: "live-ctx",
		Timestamp: now.Add(-10 * time.Minute).Format(time.RFC3339),
		ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339),
		Result:    s3store.RestorePayload{Success: true, SourceRunID: "run-1", Verification: s3store.Verification{OK: true}},
	}
	if err := s3store.SavePendingDrillResult(ctx, store, expired, lease); err != nil {
		t.Fatal(err)
	}
	fresh := expired
	fresh.AttemptID = "attempt-new"
	fresh.Timestamp = now.Format(time.RFC3339)
	fresh.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339)
	if err := s3store.SavePendingDrillResult(ctx, store, fresh, lease); err != nil {
		t.Fatalf("expired pending result blocked replacement: %v", err)
	}
	if err := s3store.DeletePendingDrillResultByLeaseInfo(ctx, store, "attempt-new", "wrong", "run-1"); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("wrong lease info delete err = %v, want ErrLeaseLost", err)
	}
	if err := s3store.DeletePendingDrillResultByLeaseInfo(ctx, store, "attempt-new", "owner", "run-1"); err != nil {
		t.Fatalf("matching lease info delete: %v", err)
	}
	if loaded, err := s3store.LoadPendingDrillResult(ctx, store); err != nil || loaded != nil {
		t.Fatalf("pending after delete = %+v err=%v", loaded, err)
	}
}

func TestGetRejectsOversizedObject(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	large := strings.Repeat("x", 17<<20)
	if _, err := store.Put(ctx, "state/oversized.json", []byte(large), "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Get(ctx, "state/oversized.json"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized get err = %v", err)
	}
}

func TestRestorePayloadSafetyCopiesRoundTrip(t *testing.T) {
	t.Parallel()
	payload := s3store.RestorePayload{
		Profile: "restore", Success: false, SourceRunID: "run-1",
		SafetyCopies: []string{"db:postgres:h:c:fudge_safety_db_op"},
		Verification: s3store.Verification{OK: false, Errors: []string{"boom"}},
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var decoded s3store.RestorePayload
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.SafetyCopies) != 1 || decoded.SafetyCopies[0] != payload.SafetyCopies[0] {
		t.Fatalf("safety copies lost: %+v", decoded)
	}
}

// Spec: SAF-009
func TestQuiescePriorRunningContainersValidationAndFallback(t *testing.T) {
	t.Parallel()
	valid := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationBackup,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web", "api"},
		PriorRunningRecorded: true, PriorRunningServices: []string{"web"},
		PriorRunningContainers: map[string][]string{"web": {"web-a", "web-b"}},
		Phase:                  s3store.PhaseStopped, Owner: "owner", Coordinator: "coord", Timestamp: "2026-04-01T12:00:00Z",
	}
	if err := s3store.ValidateQuiesceState(&valid); err != nil {
		t.Fatalf("valid prior_running_containers rejected: %v", err)
	}
	invalid := []struct {
		name   string
		mutate func(*s3store.QuiesceState)
	}{
		{name: "empty service key", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningContainers = map[string][]string{"": {"web-a"}}
		}},
		{name: "whitespace service key", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningContainers = map[string][]string{" web": {"web-a"}}
		}},
		{name: "unknown service key", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningContainers = map[string][]string{"other": {"web-a"}}
		}},
		{name: "empty container id", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningContainers = map[string][]string{"web": {"web-a", ""}}
		}},
		{name: "duplicate container id", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningContainers = map[string][]string{"web": {"web-a", "web-a"}}
		}},
		{name: "duplicate container id across services", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningServices = []string{"web", "api"}
			s.PriorRunningContainers = map[string][]string{"web": {"same"}, "api": {"same"}}
		}},
		{name: "empty container list", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningContainers = map[string][]string{"web": {}}
		}},
		{name: "missing prior service container map", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningServices = []string{"web", "api"}
			s.PriorRunningContainers = map[string][]string{"web": {"web-a"}}
		}},
		{name: "empty non-nil container map", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningContainers = map[string][]string{}
		}},
		{name: "container service not in prior services", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningContainers = map[string][]string{"web": {"web-a"}, "api": {"api-a"}}
		}},
		{name: "unknown service with empty services", mutate: func(s *s3store.QuiesceState) {
			s.Services = []string{}
			s.PriorRunningServices = nil
			s.PriorRunningContainers = map[string][]string{"web": {"web-a"}}
		}},
		{name: "containers while not recorded", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningRecorded = false
			s.PriorRunningServices = nil
			s.PriorRunningContainers = map[string][]string{"web": {"web-a"}}
		}},
		{name: "empty non-nil map while not recorded", mutate: func(s *s3store.QuiesceState) {
			s.PriorRunningRecorded = false
			s.PriorRunningServices = nil
			s.PriorRunningContainers = map[string][]string{}
		}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			state := valid
			state.PriorRunningContainers = s3store.ClonePriorRunningContainers(valid.PriorRunningContainers)
			tc.mutate(&state)
			if err := s3store.ValidateQuiesceState(&state); err == nil {
				t.Fatalf("malformed prior_running_containers accepted: %+v", state)
			}
		})
	}
	legacy := valid
	legacy.PriorRunningContainers = nil
	if err := s3store.ValidateQuiesceState(&legacy); err != nil {
		t.Fatalf("legacy state without prior_running_containers rejected: %v", err)
	}
	if legacy.RestartPriorRunningContainers() != nil {
		t.Fatalf("legacy restart containers = %v, want nil fallback", legacy.RestartPriorRunningContainers())
	}
	if got := legacy.ServicesToRestart(); len(got) != 1 || got[0] != "web" {
		t.Fatalf("legacy ServicesToRestart = %v, want [web]", got)
	}
	cloned := valid.RestartPriorRunningContainers()
	cloned["web"][0] = "mutated"
	if valid.PriorRunningContainers["web"][0] != "web-a" {
		t.Fatal("RestartPriorRunningContainers returned shared map")
	}
}

// Spec: STO-006, DRV-019
func TestVerificationManifestDriverVersionValidation(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("a", 64)
	valid := []struct {
		name     string
		driver   string
		manifest *s3store.VerificationManifest
	}{
		{"postgres v1", "postgres", &s3store.VerificationManifest{Version: 1, Tables: map[string]int64{"public.users": 1}, StreamSHA256: hash}},
		{"postgres v2", "postgres", &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{`"public"."users"`: 1}, StreamSHA256: hash}},
		{"postgres v3", "postgres", &s3store.VerificationManifest{Version: 3, Tables: map[string]int64{`"public"."users"`: 1}, StreamSHA256: hash}},
		{"mysql v1", "mysql", &s3store.VerificationManifest{Version: 1, Tables: map[string]int64{"users": 1}, StreamSHA256: hash}},
		{"mysql v2", "mysql", &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{"`app`.`users`": 1}, StreamSHA256: hash}},
		{"mysql v3", "mysql", &s3store.VerificationManifest{Version: 3, Tables: map[string]int64{"`app`.`users`": 1}, StreamSHA256: hash}},
		{"sqlite v2", "sqlite", &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{`"main"."users"`: 1}, StreamSHA256: hash}},
		{"tree v2", "volume", &s3store.VerificationManifest{Version: 2, FileCount: 1, TreeHash: hash}},
		{"tree v3", "path", &s3store.VerificationManifest{Version: 3, FileCount: 1, TreeHash: hash, TreeContentHash: hash}},
		{"tree v4", "volume", &s3store.VerificationManifest{Version: 4, FileCount: 1, TreeHash: hash, TreeContentHash: hash}},
		{"tree v5", "path", &s3store.VerificationManifest{Version: 5, FileCount: 1, TreeHash: hash, TreeContentHash: hash}},
		{"tree v6", "volume", &s3store.VerificationManifest{Version: 6, FileCount: 1, TreeHash: hash, TreeContentHash: hash}},
		{"tree v6 hardlinks", "path", &s3store.VerificationManifest{Version: 6, FileCount: 2, TreeHash: hash, TreeContentHash: hash, HardlinkGroups: [][]string{{"a", "b"}}}},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := s3store.ValidateVerificationManifest(tc.driver, tc.manifest); err != nil {
				t.Fatalf("valid manifest rejected: %v", err)
			}
		})
	}
	invalid := []struct {
		name     string
		driver   string
		manifest *s3store.VerificationManifest
	}{
		{"sqlite v1", "sqlite", &s3store.VerificationManifest{Version: 1, StreamSHA256: hash, Empty: true}},
		{"sqlite v3", "sqlite", &s3store.VerificationManifest{Version: 3, StreamSHA256: hash, Empty: true}},
		{"postgres v4", "postgres", &s3store.VerificationManifest{Version: 4, StreamSHA256: hash, Empty: true}},
		{"mysql v4", "mysql", &s3store.VerificationManifest{Version: 4, StreamSHA256: hash, Empty: true}},
		{"volume v7", "volume", &s3store.VerificationManifest{Version: 7, TreeHash: hash, TreeContentHash: hash}},
		{"path v6 missing content hash", "path", &s3store.VerificationManifest{Version: 6, TreeHash: hash}},
		{"v5 hardlink groups", "path", &s3store.VerificationManifest{Version: 5, FileCount: 2, TreeHash: hash, TreeContentHash: hash, HardlinkGroups: [][]string{{"a", "b"}}}},
		{"v6 singleton hardlink group", "path", &s3store.VerificationManifest{Version: 6, FileCount: 1, TreeHash: hash, TreeContentHash: hash, HardlinkGroups: [][]string{{"a"}}}},
		{"v6 unsorted hardlink group", "path", &s3store.VerificationManifest{Version: 6, FileCount: 2, TreeHash: hash, TreeContentHash: hash, HardlinkGroups: [][]string{{"b", "a"}}}},
		{"v6 duplicate hardlink path", "path", &s3store.VerificationManifest{Version: 6, FileCount: 3, TreeHash: hash, TreeContentHash: hash, HardlinkGroups: [][]string{{"a", "b"}, {"b", "c"}}}},
		{"v6 hardlink traversal", "path", &s3store.VerificationManifest{Version: 6, FileCount: 2, TreeHash: hash, TreeContentHash: hash, HardlinkGroups: [][]string{{"a", "../b"}}}},
		{"v6 hardlink absolute path", "path", &s3store.VerificationManifest{Version: 6, FileCount: 2, TreeHash: hash, TreeContentHash: hash, HardlinkGroups: [][]string{{"/a", "b"}}}},
		{"v6 hardlinks exceed file count", "path", &s3store.VerificationManifest{Version: 6, FileCount: 1, TreeHash: hash, TreeContentHash: hash, HardlinkGroups: [][]string{{"a", "b"}}}},
		{"postgres v3 legacy key", "postgres", &s3store.VerificationManifest{Version: 3, Tables: map[string]int64{"public.users": 1}, StreamSHA256: hash}},
		{"mysql v3 legacy key", "mysql", &s3store.VerificationManifest{Version: 3, Tables: map[string]int64{"users": 1}, StreamSHA256: hash}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := s3store.ValidateVerificationManifest(tc.driver, tc.manifest); err == nil {
				t.Fatalf("invalid manifest accepted: %+v", tc.manifest)
			}
		})
	}
}

func TestVerificationManifestHardlinkGroupsJSON(t *testing.T) {
	t.Parallel()
	manifest := s3store.VerificationManifest{
		Version: 6, FileCount: 3, TreeHash: strings.Repeat("a", 64), TreeContentHash: strings.Repeat("b", 64),
		HardlinkGroups: [][]string{{"a", "b"}, {"nested/c", "nested/d"}},
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"hardlink_groups"`) {
		t.Fatalf("manifest JSON missing hardlink_groups: %s", encoded)
	}
	var decoded s3store.VerificationManifest
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.HardlinkGroups) != 2 || len(decoded.HardlinkGroups[0]) != 2 || decoded.HardlinkGroups[0][0] != "a" || decoded.HardlinkGroups[1][1] != "nested/d" {
		t.Fatalf("hardlink_groups roundtrip = %+v", decoded.HardlinkGroups)
	}
	without := s3store.VerificationManifest{Version: 6, FileCount: 1, TreeHash: strings.Repeat("a", 64), TreeContentHash: strings.Repeat("b", 64)}
	encodedWithout, err := json.Marshal(without)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encodedWithout), "hardlink_groups") {
		t.Fatalf("empty hardlink_groups should be omitted: %s", encodedWithout)
	}
}

func TestValidateComponentManifestRejectsInvalidSnapshotID(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("ab", 32)
	base := s3store.ComponentRecord{
		Name: "cfg", Host: "host", Type: "path", SnapshotID: "deadbeef", MediaKind: s3store.MediaKindPath,
		Path: "/data", Manifest: &s3store.VerificationManifest{Version: 5, FileCount: 1, TreeHash: hash, TreeContentHash: hash},
	}
	if err := s3store.ValidateComponentManifest(base); err != nil {
		t.Fatalf("valid component rejected: %v", err)
	}
	for _, invalidID := range []string{
		"", "snap", "snap-1", "deadbee", "--dry-run", "--target=/tmp/evil", "-v",
		"DEADBEEF", "dead beef", "deadbeef\n", "deadbeef\x00", strings.Repeat("a", 65),
	} {
		t.Run(invalidID, func(t *testing.T) {
			t.Parallel()
			candidate := base
			candidate.SnapshotID = invalidID
			if err := s3store.ValidateComponentManifest(candidate); err == nil {
				t.Fatalf("invalid snapshot ID %q accepted", invalidID)
			}
		})
	}
}
