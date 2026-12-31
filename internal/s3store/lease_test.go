package s3store_test

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

type leaseFakeS3 struct {
	mu      sync.Mutex
	objects map[string]struct {
		data         []byte
		etag         string
		lastModified time.Time
	}
	beforePut               func(key string)
	beforeGet               func(fake *leaseFakeS3, key string)
	omitLastModified        bool
	failPut                 bool
	failDelete              bool
	rejectConditionalDelete bool
	dropNextPutResponse     bool
	dropNextDeleteResponse  bool
	blockPut                chan struct{}
	putBlocked              chan struct{}
	dateHeader              string
}

func newLeaseFakeS3(t *testing.T) (*leaseFakeS3, *httptest.Server) {
	t.Helper()
	fake := &leaseFakeS3{objects: map[string]struct {
		data         []byte
		etag         string
		lastModified time.Time
	}{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.mu.Lock()
		dateHeader := fake.dateHeader
		fake.mu.Unlock()
		if dateHeader != "" {
			w.Header().Set("Date", dateHeader)
		}
		fake.handle(w, r)
	}))
	t.Cleanup(server.Close)
	return fake, server
}

func (f *leaseFakeS3) handle(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	parts := strings.SplitN(path, "/", 2)
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		f.handlePut(w, r, key)
	case http.MethodGet, http.MethodHead:
		if key == "" && r.Method == http.MethodGet {
			f.handleList(w, r)
			return
		}
		f.handleGet(w, r, key)
	case http.MethodDelete:
		f.handleDelete(w, r, key)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *leaseFakeS3) handleList(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	keys := []string{}
	for key := range f.objects {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	type content struct {
		Key  string `xml:"Key"`
		Size int    `xml:"Size"`
	}
	type result struct {
		XMLName     xml.Name  `xml:"ListBucketResult"`
		Xmlns       string    `xml:"xmlns,attr"`
		Name        string    `xml:"Name"`
		Prefix      string    `xml:"Prefix"`
		KeyCount    int       `xml:"KeyCount"`
		MaxKeys     int       `xml:"MaxKeys"`
		IsTruncated bool      `xml:"IsTruncated"`
		Contents    []content `xml:"Contents"`
	}
	response := result{
		Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", Name: "bucket", Prefix: prefix,
		KeyCount: len(keys), MaxKeys: 1000,
	}
	for _, key := range keys {
		response.Contents = append(response.Contents, content{Key: key, Size: len(f.objects[key].data)})
	}
	data, _ := xml.Marshal(response)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(data)
}

func (f *leaseFakeS3) handlePut(w http.ResponseWriter, r *http.Request, key string) {
	data, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if f.blockPut != nil {
		blocked := f.putBlocked
		block := f.blockPut
		f.mu.Unlock()
		if blocked != nil {
			select {
			case blocked <- struct{}{}:
			default:
			}
		}
		<-block
		f.mu.Lock()
	}
	if f.beforePut != nil {
		f.beforePut(key)
	}
	if f.failPut {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("<Error><Code>InternalError</Code></Error>"))
		return
	}
	existing, exists := f.objects[key]
	if r.Header.Get("If-None-Match") == "*" && exists {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	if !matchETag(r.Header.Get("If-Match"), existing.etag, exists) {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	sum := md5.Sum(data)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	f.objects[key] = struct {
		data         []byte
		etag         string
		lastModified time.Time
	}{data: data, etag: etag, lastModified: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	if f.dropNextPutResponse {
		f.dropNextPutResponse = false
		if hijacker, ok := w.(http.Hijacker); ok {
			conn, _, err := hijacker.Hijack()
			if err == nil {
				_ = conn.Close()
				return
			}
		}
	}
	w.Header().Set("ETag", etag)
	w.WriteHeader(http.StatusOK)
}

func (f *leaseFakeS3) handleGet(w http.ResponseWriter, r *http.Request, key string) {
	if f.beforeGet != nil {
		f.beforeGet(f, key)
	}
	object, exists := f.objects[key]
	if !exists {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<Error><Code>NoSuchKey</Code></Error>"))
		return
	}
	w.Header().Set("ETag", object.etag)
	if !f.omitLastModified && w.Header().Get("Last-Modified") == "" {
		lastModified := object.lastModified
		if lastModified.IsZero() {
			lastModified = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		}
		w.Header().Set("Last-Modified", lastModified.Format(http.TimeFormat))
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(object.data)
	}
}

func (f *leaseFakeS3) handleDelete(w http.ResponseWriter, r *http.Request, key string) {
	if f.rejectConditionalDelete && r.Header.Get("If-Match") != "" {
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	if f.failDelete {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("<Error><Code>InternalError</Code></Error>"))
		return
	}
	existing, exists := f.objects[key]
	if !matchETag(r.Header.Get("If-Match"), existing.etag, exists) {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	delete(f.objects, key)
	if f.dropNextDeleteResponse {
		f.dropNextDeleteResponse = false
		if hijacker, ok := w.(http.Hijacker); ok {
			conn, _, err := hijacker.Hijack()
			if err == nil {
				_ = conn.Close()
				return
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (f *leaseFakeS3) dropPutResponse() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropNextPutResponse = true
}

func (f *leaseFakeS3) dropDeleteResponse() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropNextDeleteResponse = true
}

func matchETag(ifMatch, etag string, exists bool) bool {
	if ifMatch == "" {
		return true
	}
	return exists && strings.Trim(ifMatch, `"`) == strings.Trim(etag, `"`)
}

func TestMalformedLeaseFailsClosedOnLoadAndAcquire(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store, err := s3store.NewStore(ctx, server.URL, "bucket", "p/e", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	malformed := []byte(`{"schema":2,"owner":"","run_id":"","operation":"","expires_at":"2020-01-01T00:00:00Z"}`)
	if _, err := store.Put(ctx, s3store.LeaseKey, malformed, "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s3store.LoadLease(ctx, store); err == nil {
		t.Fatal("malformed lease accepted by LoadLease")
	}
	if _, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-b", "run-b", "backup", time.Minute); err == nil {
		t.Fatal("malformed lease taken over instead of failing closed")
	}
}

// Spec: SAF-002
func TestStoreUsesBoundedHTTPTransport(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newLeaseTestStore(t, context.Background(), server.URL)
	transport := s3store.HTTPTransportForTest(store)
	if transport == nil {
		t.Fatal("store HTTP transport unavailable")
	}
	if transport.ResponseHeaderTimeout != 30*time.Second || transport.TLSHandshakeTimeout != 10*time.Second {
		t.Fatalf("transport timeouts = response %s tls %s, want 30s/10s", transport.ResponseHeaderTimeout, transport.TLSHandshakeTimeout)
	}
}

// Spec: SAF-002
func TestStalledHeartbeatWatchdogCancelsBeforeLeaseExpiry(t *testing.T) {
	fake, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store := newLeaseTestStore(t, ctx, server.URL)
	ttl := 900 * time.Millisecond
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", ttl)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	block := make(chan struct{})
	blocked := make(chan struct{}, 1)
	fake.mu.Lock()
	fake.blockPut = block
	fake.putBlocked = blocked
	fake.mu.Unlock()
	var once sync.Once
	unblock := func() { once.Do(func() { close(block) }) }
	defer unblock()
	started := time.Now()
	operationCtx := lease.StartHeartbeatWithInterval(ctx, 20*time.Millisecond)
	defer lease.StopHeartbeat()
	select {
	case <-blocked:
	case <-time.After(time.Second):
		t.Fatal("heartbeat did not enter blocked S3 request")
	}
	select {
	case <-operationCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("operation context not canceled while S3 heartbeat stalled")
	}
	elapsed := time.Since(started)
	if elapsed >= ttl {
		t.Fatalf("watchdog canceled after %s, want before lease expiry %s", elapsed, ttl)
	}
	if err := lease.Err(); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("lease.Err() = %v, want ErrLeaseLost", err)
	}
	unblock()
}

func TestReleasedLeaseTimestampUsesServerTime(t *testing.T) {
	t.Parallel()
	fake, server := newLeaseFakeS3(t)
	fake.mu.Lock()
	fake.dateHeader = "Wed, 02 Jan 2030 03:04:05 GMT"
	fake.mu.Unlock()
	ctx := context.Background()
	store := newLeaseTestStore(t, ctx, server.URL)
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", time.Minute)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatalf("release: %v", err)
	}
	raw, ok := fake.objects["p/e/locks/lease.json"]
	if !ok {
		t.Fatal("released lease tombstone missing")
	}
	var tombstone s3store.LeaseInfo
	if err := json.Unmarshal(raw.data, &tombstone); err != nil {
		t.Fatalf("decode released tombstone: %v", err)
	}
	releasedAt, err := time.Parse(time.RFC3339Nano, tombstone.ReleasedAt)
	if err != nil {
		t.Fatalf("parse released_at %q: %v", tombstone.ReleasedAt, err)
	}
	serverTime := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	if releasedAt.Before(serverTime) || releasedAt.After(serverTime.Add(2*time.Second)) {
		t.Fatalf("released_at = %s, want anchored to server time %s", releasedAt, serverTime)
	}
}

func TestLeaseReleaseWritesReleasedTombstoneAndTakeover(t *testing.T) {
	t.Parallel()
	fake, server := newLeaseFakeS3(t)
	fake.failDelete = true
	ctx := context.Background()
	store, err := s3store.NewStore(ctx, server.URL, "bucket", "p/e", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", time.Minute)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if err := first.Release(ctx); err != nil {
		t.Fatalf("release without delete permission: %v", err)
	}
	raw, ok := fake.objects["p/e/locks/lease.json"]
	if !ok {
		t.Fatal("released lease tombstone missing")
	}
	var tombstone s3store.LeaseInfo
	if err := json.Unmarshal(raw.data, &tombstone); err != nil {
		t.Fatalf("decode released tombstone: %v", err)
	}
	if !tombstone.Released || tombstone.ReleasedAt == "" {
		t.Fatalf("released tombstone = %+v", tombstone)
	}
	if info, _, err := s3store.LoadLease(ctx, store); err != nil || info != nil {
		t.Fatalf("released lease visible as active: %+v err=%v", info, err)
	}
	second, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-b", "run-b", "backup", time.Minute)
	if err != nil {
		t.Fatalf("takeover after release: %v", err)
	}
	if second.Generation() != 2 {
		t.Fatalf("takeover generation = %d, want 2", second.Generation())
	}
	if info, _, err := s3store.LoadLease(ctx, store); err != nil || info == nil || info.Owner != "owner-b" || info.RunID != "run-b" {
		t.Fatalf("active lease after takeover = %+v err=%v", info, err)
	}
	if err := first.Release(ctx); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("stale handle release err = %v, want ErrLeaseLost", err)
	}
	if err := second.Release(ctx); err != nil {
		t.Fatalf("second release: %v", err)
	}
}

// Spec: SAF-001, SAF-002, TST-001, TST-007
func TestLeaseFencingAndOwnership(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store, err := s3store.NewStore(ctx, server.URL, "bucket", "p/e", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	ttl := 2 * time.Minute
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", ttl)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if _, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-b", "run-b", "backup", ttl); !errors.Is(err, s3store.ErrLeaseHeld) {
		t.Fatalf("second acquire err = %v, want ErrLeaseHeld", err)
	}
	if err := lease.Heartbeat(ctx); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	info, etag, err := s3store.LoadLease(ctx, store)
	if err != nil || info == nil || etag == "" {
		t.Fatalf("load lease: %v %+v %q", err, info, etag)
	}
	info.ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	data, _ := json.Marshal(info)
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, data, "application/json", "", etag); err != nil {
		t.Fatalf("expire lease: %v", err)
	}
	takeover, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-b", "run-b", "backup", ttl)
	if err != nil {
		t.Fatalf("takeover: %v", err)
	}
	if err := lease.Heartbeat(ctx); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("stale heartbeat err = %v, want ErrLeaseLost", err)
	}
	if err := lease.Release(ctx); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("stale release err = %v, want ErrLeaseLost", err)
	}
	if err := s3store.ReleaseLeaseByOwner(ctx, store, "wrong-owner", "run-b"); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("wrong owner release err = %v, want ErrLeaseLost", err)
	}
	if err := takeover.Release(ctx); err != nil {
		t.Fatalf("takeover release: %v", err)
	}
	if current, _, err := s3store.LoadLease(ctx, store); err != nil || current != nil {
		t.Fatalf("lease after release = %+v err=%v", current, err)
	}
}

func TestAdoptLeaseImmediateHeartbeatExtendsCleanupWindow(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store, err := s3store.NewStore(ctx, server.URL, "bucket", "p/e", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", 15*time.Minute); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	// Simulate the main operation cancelling at the TTL/3 boundary.
	info, etag, err := s3store.LoadLease(ctx, store)
	if err != nil || info == nil {
		t.Fatalf("load lease: %+v err=%v", info, err)
	}
	info.ExpiresAt = time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, append(data, '\n'), "application/json", "", etag); err != nil {
		t.Fatalf("rewrite near-expiry lease: %v", err)
	}
	adopted, err := s3store.AdoptLease(ctx, store, "owner-a", "run-a", 15*time.Minute)
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	loaded, _, err := s3store.LoadLease(ctx, store)
	if err != nil || loaded == nil {
		t.Fatalf("load adopted lease: %+v err=%v", loaded, err)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, loaded.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if expiresAt.Before(time.Now().UTC().Add(10 * time.Minute)) {
		t.Fatalf("adopted lease expiry = %v, want immediate heartbeat extension", expiresAt)
	}
	operationCtx := adopted.StartCleanupHeartbeat(ctx)
	defer adopted.StopHeartbeat()
	select {
	case <-operationCtx.Done():
		t.Fatalf("adopted cleanup heartbeat canceled immediately: %v", adopted.Err())
	case <-time.After(150 * time.Millisecond):
	}
	if err := adopted.Err(); err != nil {
		t.Fatalf("adopted cleanup heartbeat error = %v", err)
	}
}

func TestIsLeaseLostClassifiesOnlyVerifiedLeaseLoss(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "other", err: errors.New("server time unavailable"), want: false},
		{name: "lease lost", err: s3store.ErrLeaseLost, want: true},
		{name: "wrapped lease lost", err: fmt.Errorf("verify: %w", s3store.ErrLeaseLost), want: true},
		{name: "precondition", err: fmt.Errorf("save: %w", s3store.ErrPrecondition), want: true},
	}
	for _, tc := range cases {
		if got := s3store.IsLeaseLost(tc.err); got != tc.want {
			t.Fatalf("%s: IsLeaseLost(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

func newLeaseTestStore(t *testing.T, ctx context.Context, serverURL string) *s3store.Store {
	t.Helper()
	store, err := s3store.NewStore(ctx, serverURL, "bucket", "p/e", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func writeFarFutureLease(t *testing.T, ctx context.Context, store *s3store.Store, heartbeatAt time.Time) {
	t.Helper()
	info, etag, err := s3store.LoadLease(ctx, store)
	if err != nil || info == nil {
		t.Fatalf("load lease: %v %+v", err, info)
	}
	info.ExpiresAt = "2099-01-01T00:00:00Z"
	info.HeartbeatAt = heartbeatAt.UTC().Format(time.RFC3339Nano)
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, append(data, '\n'), "application/json", "", etag); err != nil {
		t.Fatalf("write far-future lease: %v", err)
	}
}

func assertLeaseExpiryCapped(t *testing.T, ctx context.Context, store *s3store.Store, max time.Time) time.Time {
	t.Helper()
	loaded, _, err := s3store.LoadLease(ctx, store)
	if err != nil || loaded == nil {
		t.Fatalf("load capped lease: %v %+v", err, loaded)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, loaded.ExpiresAt)
	if err != nil {
		t.Fatalf("capped expires_at = %q: %v", loaded.ExpiresAt, err)
	}
	if expiresAt.After(max) {
		t.Fatalf("expires_at %s exceeds cap %s", loaded.ExpiresAt, max.Format(time.RFC3339Nano))
	}
	return expiresAt
}

func TestLeaseExpiresAtCapClampsStaleHeartbeatFarFuture(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store := newLeaseTestStore(t, ctx, server.URL)
	if _, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", time.Minute); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	writeFarFutureLease(t, ctx, store, time.Now().UTC().Add(-48*time.Hour))
	expiresAt := assertLeaseExpiryCapped(t, ctx, store, time.Now().UTC().Add(24*time.Hour))
	if expiresAt.After(time.Now().UTC()) {
		t.Fatalf("expires_at with stale heartbeat should be expired, got %s", expiresAt)
	}
	if _, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-b", "run-b", "backup", time.Minute); err != nil {
		t.Fatalf("takeover after capped expiry: %v", err)
	}
}

func TestLeaseExpiresAtCapBoundsCurrentHeartbeatFarFuture(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store := newLeaseTestStore(t, ctx, server.URL)
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", time.Minute)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	writeFarFutureLease(t, ctx, store, time.Now().UTC())
	assertLeaseExpiryCapped(t, ctx, store, time.Now().UTC().Add(24*time.Hour+time.Minute))
	if _, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-c", "run-c", "backup", time.Minute); !errors.Is(err, s3store.ErrLeaseHeld) {
		t.Fatalf("capped active lease err = %v, want ErrLeaseHeld", err)
	}
	if err := lease.Release(ctx); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("release with stale cached ETag err = %v, want ErrLeaseLost", err)
	}
	if err := s3store.ReleaseLeaseByOwner(ctx, store, "owner-a", "run-a"); err != nil {
		t.Fatalf("fresh release lease: %v", err)
	}
}

func TestLeaseExpiresAtCapBoundsWrites(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store := newLeaseTestStore(t, ctx, server.URL)
	long, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-d", "run-d", "backup", 48*time.Hour)
	if err != nil {
		t.Fatalf("acquire long ttl: %v", err)
	}
	assertLeaseExpiryCapped(t, ctx, store, time.Now().UTC().Add(24*time.Hour+time.Minute))
	if err := long.Heartbeat(ctx); err != nil {
		t.Fatalf("long ttl heartbeat: %v", err)
	}
	assertLeaseExpiryCapped(t, ctx, store, time.Now().UTC().Add(24*time.Hour+time.Minute))
}

func TestLeaseExpiresAtCapPreservesNormalLease(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store, err := s3store.NewStore(ctx, server.URL, "bucket", "p/e", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", 15*time.Minute)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	info, _, err := s3store.LoadLease(ctx, store)
	if err != nil || info == nil {
		t.Fatalf("load lease: %v %+v", err, info)
	}
	expiresAt, parseErr := time.Parse(time.RFC3339Nano, info.ExpiresAt)
	if parseErr != nil || expiresAt.Before(time.Now().UTC().Add(14*time.Minute)) {
		t.Fatalf("normal lease expires_at = %q err=%v", info.ExpiresAt, parseErr)
	}
	if err := lease.Heartbeat(ctx); err != nil {
		t.Fatalf("normal heartbeat: %v", err)
	}
	if err := lease.Verify(ctx); err != nil {
		t.Fatalf("normal verify: %v", err)
	}
	if _, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-b", "run-b", "backup", 15*time.Minute); !errors.Is(err, s3store.ErrLeaseHeld) {
		t.Fatalf("normal active lease err = %v, want ErrLeaseHeld", err)
	}
}

func TestLeaseAmbiguousWriteRecovery(t *testing.T) {
	t.Parallel()
	fake, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store, err := s3store.NewStore(ctx, server.URL, "bucket", "p/e", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	ttl := 2 * time.Minute
	fake.dropPutResponse()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", ttl)
	if err != nil {
		t.Fatalf("ambiguous acquire should adopt committed lease: %v", err)
	}
	before, _, err := s3store.LoadLease(ctx, store)
	if err != nil || before == nil || before.Owner != "owner-a" {
		t.Fatalf("acquired lease missing: %+v err=%v", before, err)
	}
	fake.dropPutResponse()
	if err := lease.Heartbeat(ctx); err != nil {
		t.Fatalf("ambiguous heartbeat should adopt committed heartbeat: %v", err)
	}
	if err := lease.Verify(ctx); err != nil {
		t.Fatalf("lease verify after adopted heartbeat: %v", err)
	}
	fake.dropDeleteResponse()
	if err := lease.Release(ctx); err != nil {
		t.Fatalf("ambiguous release should confirm deletion: %v", err)
	}
	if current, _, err := s3store.LoadLease(ctx, store); err != nil || current != nil {
		t.Fatalf("lease after ambiguous release = %+v err=%v", current, err)
	}
}
