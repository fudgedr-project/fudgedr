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
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func newTestStore(t *testing.T, endpoint string) *s3store.Store {
	t.Helper()
	store, err := s3store.NewStore(context.Background(), endpoint, "bucket", "p/e", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestProbeConditionalWriteSucceeds(t *testing.T) {
	t.Parallel()
	fake, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	if err := store.ProbeConditionalWrite(context.Background(), "state/probe-ok"); err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(fake.objects) != 0 {
		t.Fatalf("probe left objects: %v", fake.objects)
	}
}

type unconditionalFakeS3 struct {
	mu      sync.Mutex
	objects map[string]struct {
		data []byte
		etag string
	}
}

func (f *unconditionalFakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		data, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		sum := md5.Sum(data)
		etag := `"` + hex.EncodeToString(sum[:]) + `"`
		f.objects[key] = struct {
			data []byte
			etag string
		}{data: data, etag: etag}
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusOK)
	case http.MethodGet, http.MethodHead:
		object, exists := f.objects[key]
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<Error><Code>NoSuchKey</Code></Error>"))
			return
		}
		w.Header().Set("ETag", object.etag)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(object.data)
		}
	case http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestProbeConditionalWriteRejectsProviderIgnoringPreconditions(t *testing.T) {
	t.Parallel()
	fake := &unconditionalFakeS3{objects: map[string]struct {
		data []byte
		etag string
	}{}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	store := newTestStore(t, server.URL)
	if err := store.ProbeConditionalWrite(context.Background(), "state/probe-bad"); err == nil {
		t.Fatal("expected probe failure for provider ignoring preconditions")
	}
}

func TestStaleETagPutAndDeleteFail(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	firstETag, err := store.PutConditional(ctx, "state/etag-test", []byte("one"), "text/plain", "*", "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	secondETag, err := store.PutConditional(ctx, "state/etag-test", []byte("two"), "text/plain", "", firstETag)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if _, err := store.PutConditional(ctx, "state/etag-test", []byte("stale"), "text/plain", "", firstETag); !errors.Is(err, s3store.ErrPrecondition) {
		t.Fatalf("stale put err = %v, want ErrPrecondition", err)
	}
	if err := store.DeleteConditional(ctx, "state/etag-test", firstETag); !errors.Is(err, s3store.ErrPrecondition) {
		t.Fatalf("stale delete err = %v, want ErrPrecondition", err)
	}
	if err := store.DeleteConditional(ctx, "state/etag-test", secondETag); err != nil {
		t.Fatalf("current delete: %v", err)
	}
}

// Spec: SAF-002, TST-007
func TestHeartbeatLossCancelsContextAndRecordsError(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", 2*time.Minute)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	info, etag, err := s3store.LoadLease(ctx, store)
	if err != nil || info == nil {
		t.Fatalf("load lease: %v %+v", err, info)
	}
	info.Owner = "owner-b"
	info.RunID = "run-b"
	data, _ := json.Marshal(info)
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, data, "application/json", "", etag); err != nil {
		t.Fatalf("takeover write: %v", err)
	}
	heartbeatCtx := lease.StartHeartbeatWithInterval(ctx, 20*time.Millisecond)
	defer lease.StopHeartbeat()
	select {
	case <-heartbeatCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("heartbeat context was not canceled after lease loss")
	}
	if err := lease.Err(); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("lease.Err() = %v, want ErrLeaseLost", err)
	}
}

func TestSaveQuiesceStateCASConflict(t *testing.T) {
	t.Parallel()
	fake, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	initial := s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "run-a", Operation: s3store.OperationBackup,
		OperationID: "run-a", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "owner", Coordinator: "coord",
	}
	if err := s3store.SaveQuiesceState(ctx, store, &initial); err != nil {
		t.Fatalf("initial save: %v", err)
	}
	loaded, etag, err := s3store.LoadQuiesceStateWithETag(ctx, store)
	if err != nil || loaded == nil || etag == "" {
		t.Fatalf("load with etag: %v %+v %q", err, loaded, etag)
	}
	racing := true
	fake.beforePut = func(key string) {
		if !racing || !strings.HasSuffix(key, "/state/quiesce.json") {
			return
		}
		racing = false
		object := fake.objects[key]
		object.etag = `"concurrent-writer"`
		fake.objects[key] = object
	}
	updated := *loaded
	updated.Phase = s3store.PhaseComplete
	if err := s3store.SaveQuiesceState(ctx, store, &updated); !errors.Is(err, s3store.ErrPrecondition) {
		t.Fatalf("conflicting save err = %v, want ErrPrecondition", err)
	}
	fake.beforePut = nil
	persisted, _, err := s3store.LoadQuiesceStateWithETag(ctx, store)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if persisted == nil || persisted.Phase != s3store.PhaseStopped {
		t.Fatalf("conflicting save overwrote state: %+v", persisted)
	}
	reloaded, etag2, err := s3store.LoadQuiesceStateWithETag(ctx, store)
	if err != nil || reloaded == nil || etag2 == "" {
		t.Fatalf("reload after conflict: %v %+v", err, reloaded)
	}
	reloaded.Phase = s3store.PhaseComplete
	if err := s3store.SaveQuiesceState(ctx, store, reloaded); err != nil {
		t.Fatalf("save after reload: %v", err)
	}
	persisted, _, err = s3store.LoadQuiesceStateWithETag(ctx, store)
	if err != nil || persisted == nil || persisted.Phase != s3store.PhaseComplete {
		t.Fatalf("updated state = %+v err=%v", persisted, err)
	}
	// A stale caller carrying the previous ETag must not overwrite after takeover.
	stale := *loaded
	stale.Phase = s3store.PhaseStarting
	if err := s3store.SaveQuiesceState(ctx, store, &stale); !errors.Is(err, s3store.ErrPrecondition) {
		t.Fatalf("stale-ETag save err = %v, want ErrPrecondition", err)
	}
}

func TestClassifyStaleStateForActiveLease(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	state := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-a", Operation: s3store.OperationBackup,
		OperationID: "op-a", TargetContext: "ctx", Services: []string{"web"}, Phase: s3store.PhaseStopped,
		Owner: "owner-a", Coordinator: "host-a", Timestamp: now.Format(time.RFC3339),
	}
	activeLease := &s3store.LeaseInfo{Schema: 1, RunID: "run-a", Owner: "owner-a", Operation: "backup", ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)}
	if action, reason := s3store.ClassifyStaleStateFor(state, "ctx", activeLease, now); action != s3store.StaleNone {
		t.Fatalf("active lease action = %s (%s)", action, reason)
	}
	expiredLease := &s3store.LeaseInfo{Schema: 1, RunID: "run-a", Owner: "owner-a", Operation: "backup", ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339)}
	if action, _ := s3store.ClassifyStaleStateFor(state, "ctx", expiredLease, now); action != s3store.StaleCleanupStart {
		t.Fatalf("expired lease action = %s", action)
	}
	otherLease := &s3store.LeaseInfo{Schema: 1, RunID: "run-b", Owner: "owner-a", Operation: "backup", ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)}
	if action, _ := s3store.ClassifyStaleStateFor(state, "ctx", otherLease, now); action != s3store.StaleCleanupStart {
		t.Fatalf("other-run lease action = %s", action)
	}
	invalidLease := &s3store.LeaseInfo{Schema: 1, RunID: "run-a", Owner: "owner-a", Operation: "backup", ExpiresAt: "not-a-time"}
	if action, _ := s3store.ClassifyStaleStateFor(state, "ctx", invalidLease, now); action != s3store.StaleFailClosed {
		t.Fatalf("invalid lease action = %s", action)
	}
	emptyOwnerLease := &s3store.LeaseInfo{Schema: 1, RunID: "run-a", Operation: "backup", ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)}
	if action, _ := s3store.ClassifyStaleStateFor(state, "ctx", emptyOwnerLease, now); action != s3store.StaleFailClosed {
		t.Fatalf("empty-owner lease action = %s", action)
	}
	otherOwnerLease := &s3store.LeaseInfo{Schema: 1, RunID: "run-a", Owner: "owner-b", Operation: "backup", ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)}
	if action, _ := s3store.ClassifyStaleStateFor(state, "ctx", otherOwnerLease, now); action != s3store.StaleCleanupStart {
		t.Fatalf("differing-owner lease action = %s", action)
	}
	emptyStateOwner := *state
	emptyStateOwner.Owner = ""
	if action, _ := s3store.ClassifyStaleStateFor(&emptyStateOwner, "ctx", activeLease, now); action != s3store.StaleFailClosed {
		t.Fatalf("empty-state-owner action = %s", action)
	}
	completeMutated := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-a", Operation: s3store.OperationRestore,
		OperationID: "op-a", TargetContext: "ctx", Services: []string{"web"}, Phase: s3store.PhaseComplete,
		Mutated: true, MutatedComponents: []string{"db"}, Owner: "owner-a", Coordinator: "host-a", Timestamp: now.Format(time.RFC3339),
	}
	if action, _ := s3store.ClassifyStaleStateFor(completeMutated, "ctx", expiredLease, now); action != s3store.StaleNone {
		t.Fatalf("complete mutated action = %s", action)
	}
	emptyContext := *state
	emptyContext.TargetContext = ""
	if action, _ := s3store.ClassifyStaleStateFor(&emptyContext, "ctx", expiredLease, now); action != s3store.StaleFailClosed {
		t.Fatalf("empty target context action = %s", action)
	}
}

func TestHistoricalKeyRejectsPostRevocationStateTimestampWithEarlyExtraField(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	oldPub, oldPriv := generateTestKeyPair(t)
	newPub, _ := generateTestKeyPair(t)
	revokedAt := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	historical := []s3store.HistoricalKey{{PublicKey: oldPub, RevokedAt: revokedAt}}
	payloads := []struct {
		key, domain, path string
		load              func() error
	}{
		{
			key: "state/quiesce.json", domain: "quiesce_state", path: "state/quiesce.json",
			load: func() error {
				_, _, err := s3store.LoadQuiesceStateSignedWithHistoricalWithETag(ctx, store, newPub, nil, historical)
				return err
			},
		},
		{
			key: "state/prune.json", domain: "fudge/prune-state/v1", path: "state/prune.json",
			load: func() error {
				_, err := s3store.LoadPruneStateSignedWithHistorical(ctx, store, []ed25519.PublicKey{newPub}, historical)
				return err
			},
		},
		{
			key: "state/prune-intent.json", domain: "fudge/prune-intent/v1", path: "state/prune-intent.json",
			load: func() error {
				_, err := s3store.LoadPruneIntentWithHistorical(ctx, store, []ed25519.PublicKey{newPub}, historical)
				return err
			},
		},
	}
	for _, tc := range payloads {
		payload := map[string]any{
			"schema": 1, "project": "p", "env": "e", "status": "success",
			"timestamp": "2026-03-01T00:00:00Z", "created_at": "2026-03-01T00:00:00Z",
			"started_at": "2026-01-01T00:00:00Z",
		}
		data, err := sign.SignEnvelope(oldPriv, tc.domain, payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Put(ctx, tc.key, data, "application/json"); err != nil {
			t.Fatal(err)
		}
		if err := tc.load(); err == nil || !strings.Contains(err.Error(), "after revocation") {
			t.Fatalf("%s post-revocation timestamp error = %v", tc.key, err)
		}
	}
}

func TestPruneStateLoadRejectsMalformedContent(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	_, privateKey := generateTestKeyPair(t)
	publicKey, _ := generateTestKeyPair(t)
	for _, state := range []s3store.PruneState{
		{Schema: 2, Project: "p", Env: "e", Timestamp: "2026-01-15T00:00:00Z", Status: "success"},
		{Schema: 1, Project: "p", Env: "e", Timestamp: "not-a-time", Status: "success"},
		{Schema: 1, Project: "p", Env: "e", Timestamp: "2026-01-15T00:00:00Z", Status: "bogus"},
	} {
		data, err := sign.SignEnvelope(privateKey, "fudge/prune-state/v1", state)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Put(ctx, "state/prune.json", data, "application/json"); err != nil {
			t.Fatal(err)
		}
		if _, err := s3store.LoadPruneStateSigned(ctx, store, publicKey); err == nil {
			t.Fatalf("malformed prune state accepted: %+v", state)
		}
	}
}

func TestPruneStateRejectsCrossEnvReplayAndScopedMismatch(t *testing.T) {
	t.Parallel()
	fake, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	otherStore, err := s3store.NewStore(context.Background(), server.URL, "bucket", "other/e", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	publicKey, privateKey := generateTestKeyPair(t)
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-a", "prune", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := s3store.SavePruneStateSigned(ctx, store, privateKey, s3store.PruneState{Status: "success", Project: "other", Env: "e"}, lease); err == nil {
		t.Fatal("prune state with mismatched project accepted on save")
	}
	if err := s3store.SavePruneStateSigned(ctx, store, privateKey, s3store.PruneState{Status: "success", PrunedRuns: []string{"run-a"}}, lease); err != nil {
		t.Fatalf("save scoped prune state: %v", err)
	}
	fake.mu.Lock()
	replay, ok := fake.objects["p/e/state/prune.json"]
	if ok {
		fake.objects["other/e/state/prune.json"] = replay
	}
	fake.mu.Unlock()
	if !ok {
		t.Fatal("saved prune state object not found in fake store")
	}
	loaded, err := s3store.LoadPruneStateSigned(ctx, store, publicKey)
	if err != nil || loaded == nil || loaded.Project != "p" || loaded.Env != "e" || len(loaded.PrunedRuns) != 1 {
		t.Fatalf("load scoped prune state = %+v err=%v", loaded, err)
	}
	if _, err := s3store.LoadPruneStateSigned(ctx, otherStore, publicKey); err == nil || !strings.Contains(err.Error(), "does not match store prefix") {
		t.Fatalf("cross-env prune state replay accepted: %v", err)
	}
}

func TestPruneStateHistoricalKeyAcceptedBeforeRevocation(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	oldPub, oldPriv := generateTestKeyPair(t)
	newPub, _ := generateTestKeyPair(t)
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-a", "prune", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state := s3store.PruneState{Status: "success", Timestamp: "2026-01-15T00:00:00Z", PrunedRuns: []string{"run-a"}}
	if err := s3store.SavePruneStateSigned(ctx, store, oldPriv, state, lease); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.LoadPruneStateSigned(ctx, store, newPub); err == nil {
		t.Fatal("historical prune state accepted without historical key")
	}
	historical := []s3store.HistoricalKey{{PublicKey: oldPub, RevokedAt: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)}}
	loaded, err := s3store.LoadPruneStateSignedWithHistorical(ctx, store, []ed25519.PublicKey{newPub}, historical)
	if err != nil || loaded == nil || loaded.Status != "success" || len(loaded.PrunedRuns) != 1 {
		t.Fatalf("historical prune state = %+v err=%v", loaded, err)
	}
}

// Spec: STO-006, STO-009
func TestVerificationManifestJSON(t *testing.T) {
	t.Parallel()
	component := s3store.ComponentRecord{
		Name: "db", Host: "host", Type: "database", SnapshotID: "00000003", MediaKind: s3store.MediaKindStream,
		Manifest: &s3store.VerificationManifest{
			Version: 1, Empty: false, Tables: map[string]int64{"public.users": 3},
			Objects: []string{"view public.active_users"}, StreamSHA256: "abc123",
			FileCount: 4, TotalBytes: 1024, TreeHash: "treehash",
		},
	}
	encoded, err := json.Marshal(component)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["manifest"]; !ok {
		t.Fatalf("manifest missing from %s", encoded)
	}
	var decoded s3store.ComponentRecord
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Manifest == nil || decoded.Manifest.Version != 1 || decoded.Manifest.Empty || decoded.Manifest.Tables["public.users"] != 3 || decoded.Manifest.FileCount != 4 || decoded.Manifest.TotalBytes != 1024 || decoded.Manifest.TreeHash != "treehash" || decoded.Manifest.StreamSHA256 != "abc123" || len(decoded.Manifest.Objects) != 1 {
		t.Fatalf("manifest roundtrip = %+v", decoded.Manifest)
	}
	var manifestFields map[string]json.RawMessage
	if err := json.Unmarshal(fields["manifest"], &manifestFields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"version", "empty", "tables", "objects", "stream_sha256", "file_count", "total_bytes", "tree_hash"} {
		if _, ok := manifestFields[key]; !ok {
			t.Fatalf("manifest JSON missing %q: %s", key, fields["manifest"])
		}
	}
	withoutManifest, err := json.Marshal(s3store.ComponentRecord{Name: "db"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(withoutManifest), "manifest") {
		t.Fatalf("nil manifest should be omitted: %s", withoutManifest)
	}
}

func TestQuiesceStateOperationFieldsJSON(t *testing.T) {
	t.Parallel()
	state := s3store.QuiesceState{
		OperationID: "op-1", ScratchResources: []string{"scratch/a"}, SafetyResources: []string{"safety/b"},
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"operation_id", "scratch_resources", "safety_resources"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("quiesce state JSON missing %q: %s", key, encoded)
		}
	}
	var decoded s3store.QuiesceState
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.OperationID != "op-1" || len(decoded.ScratchResources) != 1 || len(decoded.SafetyResources) != 1 {
		t.Fatalf("quiesce state roundtrip = %+v", decoded)
	}
}

func TestHistoricalKeyRejectsBackdatedTombstoneForPostRevocationRun(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	oldPub, oldPriv := generateTestKeyPair(t)
	newPub, newPriv := generateTestKeyPair(t)
	revokedAt := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	historical := []s3store.HistoricalKey{{PublicKey: oldPub, RevokedAt: revokedAt}}
	late := record("20260301T000000Z-bbbbbb", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, newPriv, late); err != nil {
		t.Fatal(err)
	}
	tombstone := struct {
		Schema       int    `json:"schema"`
		RunID        string `json:"run_id"`
		Project      string `json:"project"`
		Env          string `json:"env"`
		TombstonedAt string `json:"tombstoned_at"`
		TombstonedBy string `json:"tombstoned_by"`
	}{1, late.RunID, "p", "e", "2026-01-31T00:00:00Z", "attacker"}
	data, err := sign.SignEnvelope(oldPriv, "run_tombstone", tombstone)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.TombstoneKey(late.RunID), data, "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.LoadRunRecordWithHistorical(ctx, store, newPub, nil, historical, late.RunID); err == nil || !strings.Contains(err.Error(), "revocation") {
		t.Fatalf("backdated post-revocation tombstone accepted: err=%v", err)
	}
	early := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, oldPriv, early); err != nil {
		t.Fatal(err)
	}
	earlyTombstone := tombstone
	earlyTombstone.RunID = early.RunID
	earlyTombstone.TombstonedAt = "2026-01-20T00:00:00Z"
	earlyData, err := sign.SignEnvelope(oldPriv, "run_tombstone", earlyTombstone)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.TombstoneKey(early.RunID), earlyData, "application/json"); err != nil {
		t.Fatal(err)
	}
	entry, err := s3store.LoadRunRecordWithHistorical(ctx, store, newPub, nil, historical, early.RunID)
	if err != nil || !entry.Valid || entry.Record.TombstonedAt != earlyTombstone.TombstonedAt {
		t.Fatalf("valid pre-revocation historical tombstone rejected: %+v err=%v", entry, err)
	}
}

func TestHistoricalKeyRejectsPostRevocationRunRecordFields(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	oldPub, oldPriv := generateTestKeyPair(t)
	newPub, _ := generateTestKeyPair(t)
	revokedAt := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	historical := []s3store.HistoricalKey{{PublicKey: oldPub, RevokedAt: revokedAt}}
	cases := []struct {
		name   string
		mutate func(*s3store.RunRecord)
	}{
		{name: "post-revocation run_id", mutate: func(rec *s3store.RunRecord) {
			rec.RunID = "20260301T000000Z-bbbbbb"
			rec.StartedAt = "2026-01-01T00:00:00Z"
			rec.FinishedAt = "2026-01-01T00:00:00Z"
		}},
		{name: "post-revocation started_at", mutate: func(rec *s3store.RunRecord) {
			rec.RunID = "20260101T000000Z-aaaaaa"
			rec.StartedAt = "2026-03-01T00:00:00Z"
			rec.FinishedAt = "2026-01-01T00:00:00Z"
		}},
		{name: "post-revocation finished_at", mutate: func(rec *s3store.RunRecord) {
			rec.RunID = "20260101T000001Z-bbbbbb"
			rec.StartedAt = "2026-01-01T00:00:00Z"
			rec.FinishedAt = "2026-03-01T00:00:00Z"
		}},
	}
	for _, tc := range cases {
		rec := record("20260101T000000Z-cccccc", s3store.RunStatusCommitted, "db")
		tc.mutate(&rec)
		if _, err := s3store.SaveRunRecord(ctx, store, oldPriv, rec); err != nil {
			t.Fatalf("%s save: %v", tc.name, err)
		}
		entry, err := s3store.LoadRunRecordWithHistorical(ctx, store, newPub, nil, historical, rec.RunID)
		if err != nil || entry.Valid || !strings.Contains(entry.Error, "revocation") {
			t.Fatalf("%s accepted: %+v err=%v", tc.name, entry, err)
		}
	}
	inconsistent := record("20260102T000000Z-dddddd", s3store.RunStatusCommitted, "db")
	inconsistent.StartedAt = "2026-01-01T00:00:00Z"
	inconsistent.FinishedAt = "2026-01-01T00:01:00Z"
	if _, err := s3store.SaveRunRecord(ctx, store, oldPriv, inconsistent); err != nil {
		t.Fatal(err)
	}
	entry, err := s3store.LoadRunRecordWithHistorical(ctx, store, newPub, nil, historical, inconsistent.RunID)
	if err != nil || entry.Valid || !strings.Contains(entry.Error, "after started_at") {
		t.Fatalf("inconsistent historical run record accepted: %+v err=%v", entry, err)
	}
	valid := record("20260101T000000Z-eeeeee", s3store.RunStatusCommitted, "db")
	valid.StartedAt = "2026-01-01T00:00:00Z"
	valid.FinishedAt = "2026-01-01T00:05:00Z"
	if _, err := s3store.SaveRunRecord(ctx, store, oldPriv, valid); err != nil {
		t.Fatal(err)
	}
	validEntry, err := s3store.LoadRunRecordWithHistorical(ctx, store, newPub, nil, historical, valid.RunID)
	if err != nil || !validEntry.Valid || !validEntry.Eligible() {
		t.Fatalf("valid historical run record rejected: %+v err=%v", validEntry, err)
	}
}

// Spec: STO-007
func TestQuiesceStateSignedWithHistoricalKeyValidation(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	oldPub, oldPriv := generateTestKeyPair(t)
	newPub, _ := generateTestKeyPair(t)
	revokedAt := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	historical := []s3store.HistoricalKey{{PublicKey: oldPub, RevokedAt: revokedAt}}
	state := s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "20260115T000000Z-aaaaaa", Operation: s3store.OperationRestore,
		OperationID: "op-a", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "owner", Coordinator: "coord",
		Timestamp: "2026-01-15T00:00:00Z",
	}
	earlyData, err := sign.SignEnvelope(oldPriv, "quiesce_state", state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, "state/quiesce.json", earlyData, "application/json"); err != nil {
		t.Fatal(err)
	}
	loaded, etag, err := s3store.LoadQuiesceStateSignedWithHistoricalWithETag(ctx, store, newPub, nil, historical)
	if err != nil || loaded == nil || loaded.RunID != state.RunID || etag == "" {
		t.Fatalf("valid historical quiesce state rejected: %+v etag=%q err=%v", loaded, etag, err)
	}
	if _, _, err := s3store.LoadQuiesceStateSignedWithETag(ctx, store, newPub); err == nil {
		t.Fatal("active-only quiesce loader accepted historical key")
	}
	late := state
	late.Timestamp = "2026-03-15T00:00:00Z"
	lateData, err := sign.SignEnvelope(oldPriv, "quiesce_state", late)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, "state/quiesce.json", lateData, "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s3store.LoadQuiesceStateSignedWithHistoricalWithETag(ctx, store, newPub, nil, historical); err == nil || !strings.Contains(err.Error(), "revocation") {
		t.Fatalf("post-revocation historical quiesce state accepted: %v", err)
	}
}

// Spec: STO-007
func TestHistoricalKeyMissingLastModifiedFailsClosed(t *testing.T) {
	t.Parallel()
	fake, server := newLeaseFakeS3(t)
	fake.omitLastModified = true
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	oldPub, oldPriv := generateTestKeyPair(t)
	newPub, _ := generateTestKeyPair(t)
	revokedAt := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	historical := []s3store.HistoricalKey{{PublicKey: oldPub, RevokedAt: revokedAt}}
	rec := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, oldPriv, rec); err != nil {
		t.Fatal(err)
	}
	entry, err := s3store.LoadRunRecordWithHistorical(ctx, store, newPub, nil, historical, rec.RunID)
	if err != nil || entry.Valid || !strings.Contains(entry.Error, "missing Last-Modified") {
		t.Fatalf("missing Last-Modified accepted: %+v err=%v", entry, err)
	}
}

func TestHistoricalDrillMarkerRejectsPostRevocationLastSuccess(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	oldPub, oldPriv := generateTestKeyPair(t)
	newPub, _ := generateTestKeyPair(t)
	revokedAt := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	historical := []s3store.HistoricalKey{{PublicKey: oldPub, RevokedAt: revokedAt}}
	earlyRunID := "20260101T000000Z-aaaaaa"
	forged := s3store.DrillMarker{
		Schema: 1, Kind: "live", Project: "p", Env: "e",
		RunID: earlyRunID, Timestamp: "2026-01-15T00:00:00Z", Result: s3store.DrillResultFailure,
		LastAttempt: s3store.DrillAttempt{
			RunID: earlyRunID, Timestamp: "2026-01-15T00:00:00Z", Result: s3store.DrillResultFailure,
		},
		LastSuccess: &s3store.DrillAttempt{
			RunID: "20260301T000000Z-bbbbbb", Timestamp: "2026-03-15T00:00:00Z",
			Result: s3store.DrillResultSuccess, Verification: s3store.Verification{OK: true},
		},
	}
	data, err := sign.SignEnvelope(oldPriv, "drill_marker:live", forged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.MarkerKey("live"), data, "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s3store.LoadDrillMarkerWithHistorical(ctx, store, newPub, nil, historical, "live"); err == nil || !strings.Contains(err.Error(), "revocation") {
		t.Fatalf("post-revocation last_success accepted: %v", err)
	}
}

func TestHistoricalKeyRejectsPostRevocationLastModified(t *testing.T) {
	t.Parallel()
	fake := &leaseFakeS3{objects: map[string]struct {
		data         []byte
		etag         string
		lastModified time.Time
	}{}}
	revokedAt := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	modified := revokedAt.Add(24 * time.Hour).UTC().Format(http.TimeFormat)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead || r.Method == http.MethodGet {
			w.Header().Set("Last-Modified", modified)
		}
		fake.handle(w, r)
	}))
	t.Cleanup(server.Close)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	oldPub, oldPriv := generateTestKeyPair(t)
	newPub, _ := generateTestKeyPair(t)
	historical := []s3store.HistoricalKey{{PublicKey: oldPub, RevokedAt: revokedAt}}
	rec := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, oldPriv, rec); err != nil {
		t.Fatal(err)
	}
	entry, err := s3store.LoadRunRecordWithHistorical(ctx, store, newPub, nil, historical, rec.RunID)
	if err != nil || entry.Valid || !strings.Contains(entry.Error, "Last-Modified") {
		t.Fatalf("post-revocation Last-Modified accepted: %+v err=%v", entry, err)
	}
}
