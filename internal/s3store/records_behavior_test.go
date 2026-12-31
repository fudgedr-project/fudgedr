package s3store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

type sliceFakeObject struct {
	data []byte
	etag string
}

type sliceFakeS3 struct {
	mu            sync.Mutex
	objects       map[string]sliceFakeObject
	failPutPrefix string
	hideListed    bool
	forbidList    bool
	staleListKey  string
	blockOps      bool
	blocked       chan string
}

func newSliceFakeS3() *sliceFakeS3 {
	return &sliceFakeS3{objects: map[string]sliceFakeObject{}, blocked: make(chan string, 8)}
}

func (f *sliceFakeS3) setFailPutPrefix(prefix string) {
	f.mu.Lock()
	f.failPutPrefix = prefix
	f.mu.Unlock()
}

func (f *sliceFakeS3) setBlockOps(block bool) {
	f.mu.Lock()
	f.blockOps = block
	f.mu.Unlock()
}

func (f *sliceFakeS3) objectCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.objects)
}

func (f *sliceFakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	parts := strings.SplitN(path, "/", 2)
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}
	f.mu.Lock()
	block := f.blockOps && key != "" && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodPut)
	f.mu.Unlock()
	if block {
		select {
		case f.blocked <- r.Method + " " + key:
		default:
		}
		<-r.Context().Done()
		return
	}
	switch {
	case key == "" && r.Method == http.MethodGet:
		f.list(w, r)
	case r.Method == http.MethodPut:
		f.put(w, r, key)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		f.get(w, r, key)
	case r.Method == http.MethodDelete:
		f.delete(w, r, key)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *sliceFakeS3) list(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	forbid := f.forbidList
	f.mu.Unlock()
	if forbid {
		writeSliceS3Error(w, http.StatusForbidden, "AccessDenied")
		return
	}
	prefix := r.URL.Query().Get("prefix")
	f.mu.Lock()
	keys := []string{}
	seen := map[string]bool{}
	for key := range f.objects {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
			seen[key] = true
		}
	}
	if f.staleListKey != "" && strings.HasPrefix(f.staleListKey, prefix) && !seen[f.staleListKey] {
		keys = append(keys, f.staleListKey)
	}
	hide := f.hideListed
	f.mu.Unlock()
	if hide {
		keys = nil
	}
	sort.Strings(keys)
	type content struct {
		Key  string `xml:"Key"`
		Size int    `xml:"Size"`
	}
	type result struct {
		XMLName  xml.Name  `xml:"ListBucketResult"`
		Xmlns    string    `xml:"xmlns,attr"`
		Name     string    `xml:"Name"`
		Prefix   string    `xml:"Prefix"`
		KeyCount int       `xml:"KeyCount"`
		MaxKeys  int       `xml:"MaxKeys"`
		Contents []content `xml:"Contents"`
	}
	response := result{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", Name: "bucket", Prefix: prefix, KeyCount: len(keys), MaxKeys: 1000}
	for _, key := range keys {
		response.Contents = append(response.Contents, content{Key: key, Size: 0})
	}
	data, _ := xml.Marshal(response)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(data)
}

func (f *sliceFakeS3) put(w http.ResponseWriter, r *http.Request, key string) {
	data, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failPutPrefix != "" && strings.HasPrefix(key, f.failPutPrefix) {
		writeSliceS3Error(w, http.StatusInternalServerError, "InternalError")
		return
	}
	existing, exists := f.objects[key]
	if r.Header.Get("If-None-Match") == "*" && exists {
		writeSliceS3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
		return
	}
	if ifMatch := r.Header.Get("If-Match"); ifMatch != "" {
		if !exists || strings.Trim(ifMatch, `"`) != strings.Trim(existing.etag, `"`) {
			writeSliceS3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
	}
	sum := md5.Sum(data)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	f.objects[key] = sliceFakeObject{data: append([]byte{}, data...), etag: etag}
	w.Header().Set("ETag", etag)
	w.WriteHeader(http.StatusOK)
}

func (f *sliceFakeS3) get(w http.ResponseWriter, r *http.Request, key string) {
	f.mu.Lock()
	object, exists := f.objects[key]
	f.mu.Unlock()
	if !exists {
		writeSliceS3Error(w, http.StatusNotFound, "NoSuchKey")
		return
	}
	w.Header().Set("ETag", object.etag)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(object.data)
	}
}

func (f *sliceFakeS3) delete(w http.ResponseWriter, r *http.Request, key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	existing, exists := f.objects[key]
	if ifMatch := r.Header.Get("If-Match"); ifMatch != "" {
		if !exists || strings.Trim(ifMatch, `"`) != strings.Trim(existing.etag, `"`) {
			writeSliceS3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
	}
	delete(f.objects, key)
	w.WriteHeader(http.StatusNoContent)
}

func writeSliceS3Error(w http.ResponseWriter, status int, code string) {
	type errBody struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}
	body, _ := xml.Marshal(errBody{Code: code, Message: code})
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(body)
}

func newSliceFakeServer(t *testing.T) (*sliceFakeS3, *httptest.Server) {
	t.Helper()
	fake := newSliceFakeS3()
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	return fake, server
}

func TestTombstoneObjectWriteFailureLeavesRecordEligible(t *testing.T) {
	t.Parallel()
	fake, server := newSliceFakeServer(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	rec := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, rec); err != nil {
		t.Fatal(err)
	}
	loaded, err := s3store.LoadRunRecord(ctx, store, publicKey, rec.RunID)
	if err != nil || !loaded.Eligible() {
		t.Fatalf("load before tombstone = %+v err=%v", loaded, err)
	}
	fake.setFailPutPrefix("p/e/runs/tombstones/")
	if err := s3store.TombstoneRunRecord(ctx, store, privateKey, *loaded, "actor", time.Now().UTC()); err == nil {
		t.Fatal("tombstone succeeded despite tombstone object put failure")
	}
	fake.setFailPutPrefix("")
	after, err := s3store.LoadRunRecord(ctx, store, publicKey, rec.RunID)
	if err != nil || after.Record.TombstonedAt != "" || !after.Eligible() {
		t.Fatalf("record changed despite tombstone object failure: %+v err=%v", after, err)
	}
	if _, err := store.Head(ctx, s3store.TombstoneKey(rec.RunID)); !errors.Is(err, s3store.ErrNotFound) {
		t.Fatalf("tombstone object exists after failed put: %v", err)
	}
}

func TestTombstoneWritesObjectBeforeCASAndPreventsReplay(t *testing.T) {
	t.Parallel()
	_, server := newSliceFakeServer(t)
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
	loaded, err := s3store.LoadRunRecord(ctx, store, publicKey, rec.RunID)
	if err != nil || loaded.ETag != oldETag {
		t.Fatalf("load before tombstone = %+v err=%v", loaded, err)
	}
	modified := rec
	modified.Reason = "newer-signed-record"
	newData, err := sign.SignEnvelope(privateKey, "run_record", modified)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.RunKey(rec.RunID), newData, "application/json"); err != nil {
		t.Fatal(err)
	}
	if err := s3store.TombstoneRunRecord(ctx, store, privateKey, *loaded, "actor", time.Now().UTC()); !errors.Is(err, s3store.ErrRunRecordConflict) {
		t.Fatalf("stale CAS tombstone err = %v, want ErrRunRecordConflict", err)
	}
	if _, err := store.Head(ctx, s3store.TombstoneKey(rec.RunID)); err != nil {
		t.Fatalf("tombstone object missing after record CAS conflict: %v", err)
	}
	if _, err := store.Put(ctx, s3store.RunKey(rec.RunID), oldData, "application/json"); err != nil {
		t.Fatal(err)
	}
	replayed, err := s3store.LoadRunRecord(ctx, store, publicKey, rec.RunID)
	if err != nil || replayed.Record.TombstonedAt == "" || replayed.Eligible() {
		t.Fatalf("replayed record was eligible over tombstone object: %+v err=%v", replayed, err)
	}
}

func TestTombstoneExistingObjectReuseAndMismatchFailClosed(t *testing.T) {
	t.Parallel()
	_, server := newSliceFakeServer(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	rec := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, rec); err != nil {
		t.Fatal(err)
	}
	loaded, err := s3store.LoadRunRecord(ctx, store, publicKey, rec.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.TombstoneKey(rec.RunID), []byte("corrupt"), "application/json"); err != nil {
		t.Fatal(err)
	}
	if err := s3store.TombstoneRunRecord(ctx, store, privateKey, *loaded, "actor", time.Now().UTC()); err == nil {
		t.Fatal("tombstone accepted invalid existing tombstone object")
	}
	if err := store.DeleteUnconditional(ctx, s3store.TombstoneKey(rec.RunID)); err != nil {
		t.Fatal(err)
	}
	wrongProject, err := sign.SignEnvelope(privateKey, "run_tombstone", map[string]any{
		"schema": 1, "run_id": rec.RunID, "project": "other", "env": "e",
		"tombstoned_at": "2026-01-01T00:00:00Z", "tombstoned_by": "old-actor",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.TombstoneKey(rec.RunID), wrongProject, "application/json"); err != nil {
		t.Fatal(err)
	}
	if err := s3store.TombstoneRunRecord(ctx, store, privateKey, *loaded, "actor", time.Now().UTC()); err == nil {
		t.Fatal("tombstone accepted mismatched existing tombstone object")
	}
	if err := store.DeleteUnconditional(ctx, s3store.TombstoneKey(rec.RunID)); err != nil {
		t.Fatal(err)
	}
	early := "2026-01-01T00:00:00Z"
	existing, err := sign.SignEnvelope(privateKey, "run_tombstone", map[string]any{
		"schema": 1, "run_id": rec.RunID, "project": "p", "env": "e",
		"tombstoned_at": early, "tombstoned_by": "old-actor",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.TombstoneKey(rec.RunID), existing, "application/json"); err != nil {
		t.Fatal(err)
	}
	if err := s3store.TombstoneRunRecord(ctx, store, privateKey, *loaded, "new-actor", time.Now().UTC()); err != nil {
		t.Fatalf("tombstone with matching existing object failed: %v", err)
	}
	after, err := s3store.LoadRunRecord(ctx, store, publicKey, rec.RunID)
	if err != nil || after.Record.TombstonedAt != early || after.Record.TombstonedBy != "old-actor" {
		t.Fatalf("record did not reuse existing tombstone fields: %+v err=%v", after, err)
	}
	mismatched := *loaded
	mismatched.Record.TombstonedAt = "2027-01-01T00:00:00Z"
	mismatched.Record.TombstonedBy = "other"
	if err := s3store.EnsureTombstoneObject(ctx, store, privateKey, mismatched); err == nil {
		t.Fatal("EnsureTombstoneObject accepted mismatched existing object")
	}
}

func TestRepairTombstoneObjectsRepairsAllTombstonedRecords(t *testing.T) {
	t.Parallel()
	_, server := newSliceFakeServer(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	rec1 := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "db")
	rec2 := record("20260102T000000Z-bbbbbb", s3store.RunStatusCommitted, "db")
	for _, rec := range []s3store.RunRecord{rec1, rec2} {
		if _, err := s3store.SaveRunRecord(ctx, store, privateKey, rec); err != nil {
			t.Fatal(err)
		}
	}
	entry1, err := s3store.LoadRunRecord(ctx, store, publicKey, rec1.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s3store.TombstoneRunRecord(ctx, store, privateKey, *entry1, "actor", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteUnconditional(ctx, s3store.TombstoneKey(rec1.RunID)); err != nil {
		t.Fatal(err)
	}
	entry2, err := s3store.LoadRunRecord(ctx, store, publicKey, rec2.RunID)
	if err != nil {
		t.Fatal(err)
	}
	rec2.TombstonedAt = "2026-01-03T00:00:00Z"
	rec2.TombstonedBy = "legacy-actor"
	data, err := sign.SignEnvelope(privateKey, "run_record", rec2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(ctx, s3store.RunKey(rec2.RunID), data, "application/json", "", entry2.ETag); err != nil {
		t.Fatal(err)
	}
	entries, err := s3store.ListRunRecords(ctx, store, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := s3store.RepairTombstoneObjects(ctx, store, privateKey, entries); err != nil {
		t.Fatalf("repair tombstone objects: %v", err)
	}
	for _, runID := range []string{rec1.RunID, rec2.RunID} {
		if _, err := store.Head(ctx, s3store.TombstoneKey(runID)); err != nil {
			t.Fatalf("tombstone object for %s missing after repair: %v", runID, err)
		}
		reloaded, err := s3store.LoadRunRecord(ctx, store, publicKey, runID)
		if err != nil || reloaded.Record.TombstonedAt == "" || reloaded.Eligible() {
			t.Fatalf("record %s after repair = %+v err=%v", runID, reloaded, err)
		}
	}
}

const pruneIntentRunID = "20260101T000000Z-aaaaaa"

// Spec: STO-024
func TestPruneIntentSignedLeaseCASAndIdempotentDelete(t *testing.T) {
	t.Parallel()
	_, server := newSliceFakeServer(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-a", "prune", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	intent := s3store.PruneIntent{TargetRuns: []string{pruneIntentRunID}, TargetSnapshots: []string{"aaaaaaa1"}}
	assertPruneIntentSaveLoadAndReplace(t, ctx, store, privateKey, publicKey, lease, intent)
	updated := s3store.PruneIntent{TargetRuns: []string{pruneIntentRunID, "20260102T000000Z-bbbbbb"}, TargetSnapshots: []string{"bbbbbbb2"}}
	assertPruneIntentTamperFailsClosed(t, ctx, store, privateKey, publicKey, lease, updated)
	assertPruneIntentDeleteAndPruneState(t, ctx, store, privateKey, publicKey, lease)
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s3store.SavePruneIntent(ctx, store, privateKey, updated, lease); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("save with released lease err = %v, want ErrLeaseLost", err)
	}
}

func assertPruneIntentSaveLoadAndReplace(t *testing.T, ctx context.Context, store *s3store.Store, privateKey ed25519.PrivateKey, publicKey ed25519.PublicKey, lease *s3store.Lease, intent s3store.PruneIntent) {
	t.Helper()
	if err := s3store.SavePruneIntent(ctx, store, privateKey, intent, nil); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("save without lease err = %v, want ErrLeaseLost", err)
	}
	if err := s3store.SavePruneIntent(ctx, store, privateKey, intent, lease); err != nil {
		t.Fatalf("save prune intent: %v", err)
	}
	loaded, err := s3store.LoadPruneIntent(ctx, store, publicKey)
	if err != nil || loaded == nil || loaded.Project != "p" || loaded.Env != "e" ||
		len(loaded.TargetRuns) != 1 || loaded.TargetRuns[0] != pruneIntentRunID || len(loaded.TargetSnapshots) != 1 || loaded.TargetSnapshots[0] != "aaaaaaa1" || loaded.CreatedAt == "" {
		t.Fatalf("loaded prune intent = %+v err=%v", loaded, err)
	}
	raw, _, err := store.Get(ctx, "state/prune-intent.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sign.VerifyEnvelope(publicKey, "fudge/prune-intent/v1", raw); err != nil {
		t.Fatalf("prune intent envelope domain/signature: %v", err)
	}
	updated := s3store.PruneIntent{TargetRuns: []string{pruneIntentRunID, "20260102T000000Z-bbbbbb"}, TargetSnapshots: []string{"bbbbbbb2"}}
	if err := s3store.SavePruneIntent(ctx, store, privateKey, updated, lease); err != nil {
		t.Fatalf("replace prune intent: %v", err)
	}
	replaced, err := s3store.LoadPruneIntent(ctx, store, publicKey)
	if err != nil || replaced == nil || len(replaced.TargetRuns) != 2 || len(replaced.TargetSnapshots) != 1 || replaced.TargetSnapshots[0] != "bbbbbbb2" {
		t.Fatalf("replaced prune intent = %+v err=%v", replaced, err)
	}
}

func assertPruneIntentTamperFailsClosed(t *testing.T, ctx context.Context, store *s3store.Store, privateKey ed25519.PrivateKey, publicKey ed25519.PublicKey, lease *s3store.Lease, updated s3store.PruneIntent) {
	t.Helper()
	raw, _, err := store.Get(ctx, "state/prune-intent.json")
	if err != nil {
		t.Fatal(err)
	}
	var envelope sign.Envelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Record = json.RawMessage(strings.Replace(string(envelope.Record), "bbbbbbb2", "99999999", 1))
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, "state/prune-intent.json", tampered, "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.LoadPruneIntent(ctx, store, publicKey); err == nil {
		t.Fatal("tampered prune intent accepted")
	}
	otherPublic, _ := testKeys(t)
	if _, err := s3store.LoadPruneIntent(ctx, store, otherPublic); err == nil {
		t.Fatal("prune intent accepted under wrong public key")
	}
	if err := s3store.SavePruneIntent(ctx, store, privateKey, updated, lease); err != nil {
		t.Fatal(err)
	}
}

func assertPruneIntentDeleteAndPruneState(t *testing.T, ctx context.Context, store *s3store.Store, privateKey ed25519.PrivateKey, publicKey ed25519.PublicKey, lease *s3store.Lease) {
	t.Helper()
	if err := s3store.DeletePruneIntent(ctx, store, nil); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("delete without lease err = %v, want ErrLeaseLost", err)
	}
	if err := s3store.DeletePruneIntent(ctx, store, lease); err != nil {
		t.Fatalf("delete prune intent: %v", err)
	}
	if loaded, err := s3store.LoadPruneIntent(ctx, store, publicKey); err != nil || loaded != nil {
		t.Fatalf("prune intent after delete = %+v err=%v", loaded, err)
	}
	if err := s3store.DeletePruneIntent(ctx, store, lease); err != nil {
		t.Fatalf("second delete prune intent: %v", err)
	}
	state := s3store.PruneState{Status: s3store.PruneStatusInProgress, TargetRuns: []string{pruneIntentRunID}, TargetSnapshots: []string{"aaaaaaa1"}}
	if err := s3store.SavePruneState(ctx, store, state); err != nil {
		t.Fatalf("save prune state: %v", err)
	}
	loadedState, err := s3store.LoadPruneState(ctx, store)
	if err != nil || loadedState == nil || loadedState.Status != s3store.PruneStatusInProgress ||
		len(loadedState.TargetRuns) != 1 || len(loadedState.TargetSnapshots) != 1 {
		t.Fatalf("loaded prune state = %+v err=%v", loadedState, err)
	}
}

func TestLeaseStopHeartbeatCancelsBlockedIO(t *testing.T) {
	t.Parallel()
	fake, server := newSliceFakeServer(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner", "run-a", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	lease.StartHeartbeatWithInterval(ctx, 10*time.Millisecond)
	fake.setBlockOps(true)
	select {
	case <-fake.blocked:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat did not enter blocked S3 I/O")
	}
	done := make(chan struct{})
	go func() {
		lease.StopHeartbeat()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("StopHeartbeat blocked on S3 I/O")
	}
	fake.setBlockOps(false)
	if err := lease.Verify(ctx); err != nil {
		t.Fatalf("lease verify after blocked heartbeat stop: %v", err)
	}
	if lease.ETag() == "" {
		t.Fatal("lease ETag corrupted after blocked heartbeat stop")
	}
	lease.StopHeartbeat()
}

func TestLiveControlStatePrefixValidation(t *testing.T) {
	t.Parallel()
	_, server := newSliceFakeServer(t)
	ctx := context.Background()
	controlStore, err := s3store.NewLiveControlStore(ctx, server.URL, "bucket", "p", "e", "stage",
		s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	badState := &s3store.QuiesceState{Project: "other", Env: "e", RunID: "run-a", Operation: s3store.OperationRestore, Services: []string{"web"}}
	if err := s3store.SaveQuiesceState(ctx, controlStore, badState); err == nil {
		t.Fatal("live control state save accepted mismatched project/env")
	}
	rawState := []byte(`{"schema":1,"project":"other","env":"e","run_id":"run-a","operation":"restore","services":["web"]}`)
	if _, err := controlStore.Put(ctx, "state/quiesce.json", rawState, "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.LoadQuiesceState(ctx, controlStore); err == nil {
		t.Fatal("live control state load accepted mismatched project/env")
	}
	goodState := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "run-a", Operation: s3store.OperationRestore,
		OperationID: "run-a", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhasePrepared, Owner: "owner", Coordinator: "coord",
	}
	if err := s3store.SaveQuiesceState(ctx, controlStore, goodState); err == nil {
		// Existing raw object has an ETag unknown to the caller; create-only save must fail closed.
		t.Fatal("live control create-only state save overwrote existing object")
	}
	if err := controlStore.DeleteUnconditional(ctx, "state/quiesce.json"); err != nil {
		t.Fatal(err)
	}
	if err := s3store.SaveQuiesceState(ctx, controlStore, goodState); err != nil {
		t.Fatalf("live control state save: %v", err)
	}
	if loaded, err := s3store.LoadQuiesceState(ctx, controlStore); err != nil || loaded == nil || loaded.Project != "p" || loaded.Env != "e" {
		t.Fatalf("live control state load = %+v err=%v", loaded, err)
	}
	malformedStore, err := s3store.NewStore(ctx, server.URL, "bucket", "p/e/live",
		s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s3store.SaveQuiesceState(ctx, malformedStore, goodState); err == nil {
		t.Fatal("malformed 3-part prefix accepted on state save")
	}
	if _, err := s3store.LoadQuiesceState(ctx, malformedStore); err == nil {
		t.Fatal("malformed 3-part prefix accepted on state load")
	}
	if _, err := s3store.LoadPendingDrillResult(ctx, malformedStore); err == nil {
		t.Fatal("malformed 3-part prefix accepted on pending state load")
	}
	if _, err := s3store.LoadPruneState(ctx, malformedStore); err == nil {
		t.Fatal("malformed 3-part prefix accepted on prune state load")
	}
}

func TestQuiesceSafetyAllowsFudgeRolesPrefix(t *testing.T) {
	t.Parallel()
	state := staleStateFixture(s3store.OperationRestore, s3store.PhaseStopped)
	state.SafetyResources = []string{"db:postgres:host:cid:fudge_roles_db_op"}
	state.RetainedSafety = []string{"fudge_roles_db_op"}
	if err := s3store.ValidateQuiesceState(state); err != nil {
		t.Fatalf("valid fudge_roles_ safety resource rejected: %v", err)
	}
	invalid := staleStateFixture(s3store.OperationRestore, s3store.PhaseStopped)
	invalid.SafetyResources = []string{"db:postgres:host:cid:other_safety"}
	if err := s3store.ValidateQuiesceState(invalid); err == nil {
		t.Fatal("invalid database safety resource accepted")
	}
}

func TestProbeConditionalWriteListVisibilityAndAbsence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("create missing from list", func(t *testing.T) {
		t.Parallel()
		fake, server := newSliceFakeServer(t)
		fake.hideListed = true
		store := newTestStore(t, server.URL)
		if err := store.ProbeConditionalWrite(ctx, s3store.ProbeKey("hidden")); err == nil {
			t.Fatal("probe accepted create not visible in LIST")
		}
		if fake.objectCount() != 0 {
			t.Fatal("probe left object behind after list visibility failure")
		}
	})
	t.Run("delete still listed", func(t *testing.T) {
		t.Parallel()
		fake, server := newSliceFakeServer(t)
		relative := s3store.ProbeKey("stale")
		fake.staleListKey = "p/e/" + relative
		store := newTestStore(t, server.URL)
		if err := store.ProbeConditionalWrite(ctx, relative); err == nil || !strings.Contains(err.Error(), "after delete") {
			t.Fatalf("probe accepted delete still visible in LIST: %v", err)
		}
		if fake.objectCount() != 0 {
			t.Fatal("probe left object behind after delete list failure")
		}
	})
	t.Run("visible and absent", func(t *testing.T) {
		t.Parallel()
		fake, server := newSliceFakeServer(t)
		store := newTestStore(t, server.URL)
		if err := store.ProbeConditionalWrite(ctx, s3store.ProbeKey("ok")); err != nil {
			t.Fatalf("probe with visible list: %v", err)
		}
		if fake.objectCount() != 0 {
			t.Fatal("probe left object behind")
		}
	})
}

func TestProbeConditionalWriteWithoutListAllowsForbiddenList(t *testing.T) {
	t.Parallel()
	fake, server := newSliceFakeServer(t)
	fake.forbidList = true
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	if err := store.ProbeConditionalWriteWithoutList(ctx, s3store.ProbeKey("no-list")); err != nil {
		t.Fatalf("no-list probe failed with forbidden LIST: %v", err)
	}
	if fake.objectCount() != 0 {
		t.Fatal("no-list probe left object behind")
	}
	if err := store.ProbeConditionalWrite(ctx, s3store.ProbeKey("list-required")); !errors.Is(err, s3store.ErrForbidden) {
		t.Fatalf("list-required probe err = %v, want ErrForbidden", err)
	}
}

func TestServerDateReturnsEndpointDateHeader(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	wanted := time.Date(2026, 4, 1, 12, 34, 56, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("ServerDate method = %s, want HEAD", r.Method)
		}
		w.Header().Set("Date", wanted.Format(http.TimeFormat))
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	got, err := s3store.ServerDate(ctx, server.URL)
	if err != nil || !got.Equal(wanted) {
		t.Fatalf("ServerDate = %v err=%v, want %v", got, err, wanted)
	}
	if _, err := s3store.ServerDate(ctx, "http://example.com"); err == nil {
		t.Fatal("ServerDate accepted non-loopback HTTP endpoint")
	}
	missingDate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Date"] = nil
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(missingDate.Close)
	if _, err := s3store.ServerDate(ctx, missingDate.URL); err == nil {
		t.Fatal("ServerDate accepted response without Date header")
	}
}
