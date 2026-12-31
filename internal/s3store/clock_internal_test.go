package s3store

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type internalClockObject struct {
	data []byte
	etag string
}

type internalClockFakeS3 struct {
	mu        sync.Mutex
	date      time.Time
	omitDate  bool
	objects   map[string]internalClockObject
	beforeGet func(fake *internalClockFakeS3, key string)
	beforePut func(fake *internalClockFakeS3, key string)
}

func newInternalClockFakeS3(t *testing.T) (*internalClockFakeS3, *httptest.Server) {
	t.Helper()
	fake := &internalClockFakeS3{
		date:    time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC),
		objects: map[string]internalClockObject{},
	}
	server := httptest.NewServer(http.HandlerFunc(fake.handle))
	t.Cleanup(server.Close)
	return fake, server
}

func (f *internalClockFakeS3) setDate(date time.Time) {
	f.mu.Lock()
	f.date = date
	f.omitDate = false
	f.mu.Unlock()
}

func (f *internalClockFakeS3) setOmitDate(omit bool) {
	f.mu.Lock()
	f.omitDate = omit
	f.mu.Unlock()
}

func (f *internalClockFakeS3) putObject(key string, data []byte) {
	f.mu.Lock()
	f.objects[key] = internalClockObject{data: append([]byte(nil), data...), etag: fmt.Sprintf(`"etag-%d"`, len(f.objects)+1)}
	f.mu.Unlock()
}

func (f *internalClockFakeS3) deleteObject(key string) {
	f.mu.Lock()
	delete(f.objects, key)
	f.mu.Unlock()
}

func (f *internalClockFakeS3) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	date := f.date
	omitDate := f.omitDate
	f.mu.Unlock()
	if omitDate {
		w.Header()["Date"] = nil
	} else {
		w.Header().Set("Date", date.UTC().Format(http.TimeFormat))
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/")
	if parts := strings.SplitN(key, "/", 2); len(parts) == 2 {
		key = parts[1]
	}
	switch r.Method {
	case http.MethodGet:
		f.mu.Lock()
		hook := f.beforeGet
		f.mu.Unlock()
		if hook != nil {
			hook(f, key)
		}
		f.mu.Lock()
		object, exists := f.objects[key]
		f.mu.Unlock()
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<Error><Code>NoSuchKey</Code></Error>"))
			return
		}
		w.Header().Set("ETag", object.etag)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(object.data)
	case http.MethodPut:
		data, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		f.mu.Lock()
		hook := f.beforePut
		f.mu.Unlock()
		if hook != nil {
			hook(f, key)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("If-None-Match") == "*" {
			if _, exists := f.objects[key]; exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		if match := strings.Trim(r.Header.Get("If-Match"), `"`); match != "" {
			object, exists := f.objects[key]
			if !exists || strings.Trim(object.etag, `"`) != match {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		etag := fmt.Sprintf(`"etag-%d"`, len(f.objects)+1)
		f.objects[key] = internalClockObject{data: data, etag: etag}
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func newInternalClockStore(t *testing.T, endpoint string) *Store {
	t.Helper()
	store, err := NewStore(context.Background(), endpoint, "bucket", "p/e",
		Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestStoreNowUsesWallClockAndRefreshesAnchor(t *testing.T) {
	fake, server := newInternalClockFakeS3(t)
	store := newInternalClockStore(t, server.URL)
	ctx := context.Background()
	firstDate := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now, err := store.Now(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !now.Equal(firstDate) {
		t.Fatalf("initial Now = %v, want %v", now, firstDate)
	}
	store.clockMu.Lock()
	localAnchor := store.localAnchor
	store.clockMu.Unlock()
	if localAnchor.Location() != time.UTC || localAnchor != localAnchor.Round(0) {
		t.Fatalf("local anchor retains monotonic clock or non-UTC location: %v", localAnchor)
	}
	fake.setDate(firstDate.Add(time.Hour))
	store.clockMu.Lock()
	store.localAnchor = time.Now().UTC().Round(0).Add(-14 * time.Minute)
	store.clockMu.Unlock()
	now, err = store.Now(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if now.Before(firstDate.Add(13*time.Minute)) || now.After(firstDate.Add(15*time.Minute)) {
		t.Fatalf("within-threshold Now = %v, want anchored time near %v", now, firstDate.Add(14*time.Minute))
	}
	store.clockMu.Lock()
	store.localAnchor = time.Now().UTC().Round(0).Add(-16 * time.Minute)
	store.clockMu.Unlock()
	now, err = store.Now(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !now.Equal(firstDate.Add(time.Hour)) {
		t.Fatalf("stale-anchor Now = %v, want refreshed %v", now, firstDate.Add(time.Hour))
	}
	store.clockMu.Lock()
	store.localAnchor = time.Now().UTC().Round(0).Add(10 * time.Minute)
	store.clockMu.Unlock()
	fake.setDate(firstDate.Add(2 * time.Hour))
	now, err = store.Now(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !now.Equal(firstDate.Add(2 * time.Hour)) {
		t.Fatalf("backward-wall-jump Now = %v, want refreshed %v", now, firstDate.Add(2*time.Hour))
	}
}

func TestStoreNowFailsClosedWhenRefreshFails(t *testing.T) {
	fake, server := newInternalClockFakeS3(t)
	store := newInternalClockStore(t, server.URL)
	ctx := context.Background()
	if _, err := store.Now(ctx); err != nil {
		t.Fatal(err)
	}
	fake.setOmitDate(true)
	store.clockMu.Lock()
	store.localAnchor = time.Now().UTC().Round(0).Add(-16 * time.Minute)
	store.clockMu.Unlock()
	if now, err := store.Now(ctx); err == nil {
		t.Fatalf("Now returned %v without refreshing after anchor expiry", now)
	}
}

const internalLeasePath = "p/e/locks/lease.json"

func seedExpiredLease(t *testing.T, fake *internalClockFakeS3) LeaseInfo {
	t.Helper()
	expiredAt := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	seed := LeaseInfo{
		Schema: 1, Project: "p", Env: "e", Owner: "old-owner", RunID: "old-run",
		Operation: "backup", Generation: 1,
		AcquiredAt: formatLeaseTime(expiredAt.Add(-time.Hour)), HeartbeatAt: formatLeaseTime(expiredAt.Add(-time.Hour)),
		ExpiresAt: formatLeaseTime(expiredAt), TTLSeconds: 900,
	}
	data, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	fake.putObject(internalLeasePath, data)
	return seed
}

func TestTakeOverExpiredLeaseRetryUsesFreshNowAndExpiry(t *testing.T) {
	fake, server := newInternalClockFakeS3(t)
	store := newInternalClockStore(t, server.URL)
	ctx := context.Background()
	seed := seedExpiredLease(t, fake)
	seedData, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	var getCalls, putCalls int
	fake.mu.Lock()
	fake.beforeGet = func(f *internalClockFakeS3, key string) {
		if key != internalLeasePath {
			return
		}
		getCalls++
		if getCalls == 1 {
			f.deleteObject(key)
		}
	}
	fake.beforePut = func(f *internalClockFakeS3, key string) {
		if key != internalLeasePath {
			return
		}
		putCalls++
		if putCalls == 2 {
			time.Sleep(40 * time.Millisecond)
			f.putObject(key, seedData)
		}
	}
	fake.mu.Unlock()
	ttl := 5 * time.Minute
	lease, err := AcquireLease(ctx, store, "p", "e", "new-owner", "new-run", "backup", ttl)
	if err != nil {
		t.Fatalf("takeover after delayed retry: %v", err)
	}
	if lease.Generation() != 2 {
		t.Fatalf("takeover generation = %d, want 2", lease.Generation())
	}
	info, _, err := LoadLease(ctx, store)
	if err != nil || info == nil {
		t.Fatalf("load taken-over lease = %+v err=%v", info, err)
	}
	persistedExpires, err := time.Parse(time.RFC3339Nano, info.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if !persistedExpires.Equal(lease.expiresAt) {
		t.Fatalf("returned handle expiry %v != persisted %v", lease.expiresAt, persistedExpires)
	}
	anchor := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if !persistedExpires.After(anchor.Add(ttl + 20*time.Millisecond)) {
		t.Fatalf("persisted expiry %v did not use fresh retry time after %v", persistedExpires, anchor.Add(ttl))
	}
	acquiredAt, err := time.Parse(time.RFC3339Nano, info.AcquiredAt)
	if err != nil {
		t.Fatal(err)
	}
	if !acquiredAt.After(anchor.Add(20 * time.Millisecond)) {
		t.Fatalf("acquired_at %v did not use fresh retry time", acquiredAt)
	}
}

func TestDisappearanceCreateUsesFreshNowAndExpiry(t *testing.T) {
	fake, server := newInternalClockFakeS3(t)
	store := newInternalClockStore(t, server.URL)
	ctx := context.Background()
	seedExpiredLease(t, fake)
	getCalls := 0
	fake.mu.Lock()
	fake.beforeGet = func(f *internalClockFakeS3, key string) {
		if key != internalLeasePath {
			return
		}
		getCalls++
		if getCalls != 1 {
			return
		}
		time.Sleep(30 * time.Millisecond)
		f.deleteObject(key)
	}
	fake.mu.Unlock()
	ttl := 5 * time.Minute
	lease, err := AcquireLease(ctx, store, "p", "e", "new-owner", "new-run", "backup", ttl)
	if err != nil {
		t.Fatalf("disappearance create: %v", err)
	}
	if lease.Generation() != 1 {
		t.Fatalf("disappearance create generation = %d, want 1", lease.Generation())
	}
	info, _, err := LoadLease(ctx, store)
	if err != nil || info == nil {
		t.Fatalf("load created lease = %+v err=%v", info, err)
	}
	persistedExpires, err := time.Parse(time.RFC3339Nano, info.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if !persistedExpires.Equal(lease.expiresAt) {
		t.Fatalf("returned handle expiry %v != persisted %v", lease.expiresAt, persistedExpires)
	}
	anchor := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if !persistedExpires.After(anchor.Add(ttl + 10*time.Millisecond)) {
		t.Fatalf("created expiry %v did not use fresh time after %v", persistedExpires, anchor.Add(ttl))
	}
}

func TestSaveQuiesceStateRefreshesTimestampOnPhaseTransition(t *testing.T) {
	_, server := newInternalClockFakeS3(t)
	store := newInternalClockStore(t, server.URL)
	ctx := context.Background()
	state := QuiesceState{
		Project: "p", Env: "e", RunID: "run-1", Operation: OperationRestore, OperationID: "op-1",
		TargetContext: "ctx", Services: []string{"web"}, Phase: PhaseStopping, Owner: "owner",
		Coordinator: "coord", Timestamp: "2020-01-01T00:00:00Z",
	}
	if err := SaveQuiesceState(ctx, store, &state); err != nil {
		t.Fatal(err)
	}
	if state.Timestamp == "2020-01-01T00:00:00Z" {
		t.Fatal("SaveQuiesceState preserved stale timestamp")
	}
	firstTimestamp := state.Timestamp
	store.clockMu.Lock()
	store.serverAnchor = store.serverAnchor.Add(5 * time.Minute)
	store.clockMu.Unlock()
	state.Phase = PhaseStopped
	if err := SaveQuiesceState(ctx, store, &state); err != nil {
		t.Fatal(err)
	}
	if state.Timestamp == firstTimestamp {
		t.Fatalf("phase transition kept stale timestamp %s", state.Timestamp)
	}
	first, err := time.Parse(time.RFC3339, firstTimestamp)
	if err != nil {
		t.Fatal(err)
	}
	second, err := time.Parse(time.RFC3339, state.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	if second.Sub(first) < 4*time.Minute {
		t.Fatalf("phase transition timestamp delta = %v, want ~5m", second.Sub(first))
	}
	loaded, _, err := LoadQuiesceStateWithETag(ctx, store)
	if err != nil || loaded == nil || loaded.Phase != PhaseStopped || loaded.Timestamp != state.Timestamp {
		t.Fatalf("persisted state = %+v err=%v", loaded, err)
	}
}
