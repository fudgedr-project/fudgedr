package s3store_test

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

type probeTestS3 struct {
	mu            sync.Mutex
	objects       map[string][]byte
	firstPutCode  int
	firstPutDone  bool
	cancelOnFirst func()
}

func (f *probeTestS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		data, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		f.objects[key] = data
		sum := md5.Sum(data)
		etag := `"` + hex.EncodeToString(sum[:]) + `"`
		w.Header().Set("ETag", etag)
		if !f.firstPutDone && f.firstPutCode != 0 {
			f.firstPutDone = true
			w.WriteHeader(f.firstPutCode)
			_, _ = w.Write([]byte("<Error><Code>InternalError</Code><Message>ambiguous create</Message></Error>"))
			return
		}
		if !f.firstPutDone && f.cancelOnFirst != nil {
			f.firstPutDone = true
			f.cancelOnFirst()
		}
		w.WriteHeader(http.StatusOK)
	case http.MethodGet, http.MethodHead:
		data, ok := f.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<Error><Code>NoSuchKey</Code></Error>"))
			return
		}
		sum := md5.Sum(data)
		w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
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

func TestProbeCleanupUsesFreshContextAfterCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	fake := &probeTestS3{objects: map[string][]byte{}, cancelOnFirst: cancel}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	store := newTestStore(t, server.URL)
	if err := store.ProbeConditionalWrite(ctx, s3store.ProbeKey("canceled")); err == nil {
		t.Fatal("canceled probe succeeded")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.objects) != 0 {
		t.Fatalf("canceled probe left objects behind: %v", fake.objects)
	}
}

func TestProbeCleanupAfterAmbiguousCreateFailure(t *testing.T) {
	t.Parallel()
	fake := &probeTestS3{objects: map[string][]byte{}, firstPutCode: http.StatusInternalServerError}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	store := newTestStore(t, server.URL)
	if err := store.ProbeConditionalWrite(context.Background(), s3store.ProbeKey("ambiguous")); err == nil {
		t.Fatal("ambiguous create probe succeeded")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.objects) != 0 {
		t.Fatalf("ambiguous create probe left objects behind: %v", fake.objects)
	}
}

// Spec: SAF-002
func TestStopHeartbeatIsSafeForConcurrentCallers(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "run-a", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	lease.StartHeartbeatWithInterval(context.Background(), 20*time.Millisecond)
	done := make(chan struct{}, 2)
	for range 2 {
		go func() {
			lease.StopHeartbeat()
			done <- struct{}{}
		}()
	}
	for range 2 {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("StopHeartbeat did not return")
		}
	}
	lease.StopHeartbeat()
}

func TestProbeNamespaceIsOutsideProductionState(t *testing.T) {
	t.Parallel()
	key := s3store.ProbeKey("id")
	if !strings.HasPrefix(key, "probes/") || strings.HasPrefix(key, "state/") {
		t.Fatalf("probe key %q is not in the dedicated probe namespace", key)
	}
}

// Spec: OPS-016
func TestProbeDoesNotRequireConditionalDelete(t *testing.T) {
	t.Parallel()
	fake, server := newLeaseFakeS3(t)
	fake.rejectConditionalDelete = true
	store := newTestStore(t, server.URL)
	if err := store.ProbeConditionalWrite(context.Background(), s3store.ProbeKey("no-conditional-delete")); err != nil {
		t.Fatalf("probe rejected provider without conditional DeleteObject: %v", err)
	}
}
