package restore

import (
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

type revalidateFakeObject struct {
	body []byte
	etag string
}

type revalidateFakeS3 struct {
	mu      sync.Mutex
	objects map[string]revalidateFakeObject
}

func newRevalidateFakeStore(t *testing.T) *s3store.Store {
	t.Helper()
	fake := &revalidateFakeS3{objects: map[string]revalidateFakeObject{}}
	server := httptest.NewServer(http.HandlerFunc(fake.handle))
	t.Cleanup(server.Close)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func (f *revalidateFakeS3) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.TrimPrefix(r.URL.Path, "/b/")
	if r.Method == http.MethodHead && (r.URL.Path == "/" || r.URL.Path == "/b" || r.URL.Path == "/b/") {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>b</Name><IsTruncated>false</IsTruncated></ListBucketResult>`)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		object, ok := f.objects[key]
		if !ok {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code><Message>NoSuchKey</Message></Error>`)
			return
		}
		w.Header().Set("ETag", `"`+object.etag+`"`)
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write(object.body)
	case http.MethodPut:
		if r.Header.Get("If-None-Match") == "*" {
			if _, exists := f.objects[key]; exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		if match := strings.Trim(r.Header.Get("If-Match"), `"`); match != "" {
			object, exists := f.objects[key]
			if !exists || object.etag != match {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		body, _ := io.ReadAll(r.Body)
		sum := md5.Sum(body)
		etag := hex.EncodeToString(sum[:])
		f.objects[key] = revalidateFakeObject{body: body, etag: etag}
		w.Header().Set("ETag", `"`+etag+`"`)
		w.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func revalidateTestRuntime(t *testing.T) (*Runtime, *s3store.Store, *s3store.Lease) {
	t.Helper()
	store := newRevalidateFakeStore(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Config:        &config.Config{UncloudContext: "ctx"},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		RetrySleep:   func(context.Context, time.Duration) error { return nil },
		QuiesceStartRequired: func(context.Context, []string, time.Duration) error {
			return nil
		},
		ListServices: func(context.Context) ([]uncloudx.ServiceInfo, error) { return nil, nil },
	}
	return rt, store, lease
}

func countRevalidations(t *testing.T) *int {
	t.Helper()
	count := 0
	previous := revalidateTargetsHook
	revalidateTargetsHook = func() { count++ }
	t.Cleanup(func() { revalidateTargetsHook = previous })
	return &count
}

// Spec: RST-001
func TestRunRestoreUnderLeaseNonStaleRevalidatesOnce(t *testing.T) {
	count := countRevalidations(t)
	rt, _, lease := revalidateTestRuntime(t)
	state := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{},
		Owner: lease.Owner, Coordinator: "coord", Phase: s3store.PhasePrepared,
	}
	result := &RestoreResult{Profile: config.ProfileRestore}
	if _, err := RunRestoreUnderLease(context.Background(), rt, lease, RestoreOptions{Profile: config.ProfileRestore}, result, nil, state, "op-1"); err != nil {
		t.Fatalf("non-stale restore under lease failed: %v", err)
	}
	if *count != 1 {
		t.Fatalf("non-stale revalidation calls = %d, want 1", *count)
	}
}

// Spec: SAF-015
func TestRunRestoreUnderLeaseStaleCleanupRevalidatesTwice(t *testing.T) {
	count := countRevalidations(t)
	rt, store, lease := revalidateTestRuntime(t)
	stale := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "coord",
		Timestamp: "2026-04-01T12:00:00Z",
	}
	if err := s3store.SaveQuiesceStateSigned(context.Background(), store, rt.PrivateKey, &stale); err != nil {
		t.Fatal(err)
	}
	state := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{},
		Owner: lease.Owner, Coordinator: "coord", Phase: s3store.PhasePrepared,
	}
	result := &RestoreResult{Profile: config.ProfileRestore}
	if _, err := RunRestoreUnderLease(context.Background(), rt, lease, RestoreOptions{Profile: config.ProfileRestore}, result, nil, state, "op-1"); err != nil {
		t.Fatalf("stale-cleanup restore under lease failed: %v", err)
	}
	if *count != 2 {
		t.Fatalf("stale-cleanup revalidation calls = %d, want 2", *count)
	}
}
