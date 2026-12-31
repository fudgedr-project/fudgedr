package drill

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

type offlineTestObject struct {
	body []byte
	etag string
}

type offlineTestS3 struct {
	mu        sync.Mutex
	objects   map[string]offlineTestObject
	failList  bool
	listCalls int
}

func newOfflineTestStore(t *testing.T) (*offlineTestS3, *s3store.Store) {
	t.Helper()
	fake := &offlineTestS3{objects: map[string]offlineTestObject{}}
	server := httptest.NewServer(http.HandlerFunc(fake.handle))
	t.Cleanup(server.Close)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return fake, store
}

func (f *offlineTestS3) setFailList(fail bool) {
	f.mu.Lock()
	f.failList = fail
	f.mu.Unlock()
}

func (f *offlineTestS3) listCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listCalls
}

func (f *offlineTestS3) handle(writer http.ResponseWriter, request *http.Request) {
	key := strings.TrimPrefix(request.URL.Path, "/b/")
	f.mu.Lock()
	defer f.mu.Unlock()
	switch request.Method {
	case http.MethodGet:
		if request.URL.Query().Get("list-type") != "" {
			f.listCalls++
			if f.failList {
				writeOfflineTestError(writer, http.StatusForbidden, "AccessDenied")
				return
			}
			prefix := request.URL.Query().Get("prefix")
			body := `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>b</Name><IsTruncated>false</IsTruncated>`
			for name := range f.objects {
				if strings.HasPrefix(name, prefix) {
					body += "<Contents><Key>" + name + "</Key><Size>" + fmt.Sprintf("%d", len(f.objects[name].body)) + "</Size></Contents>"
				}
			}
			body += "</ListBucketResult>"
			writer.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(writer, body)
			return
		}
		object, ok := f.objects[key]
		if !ok {
			writeOfflineTestError(writer, http.StatusNotFound, "NoSuchKey")
			return
		}
		writer.Header().Set("ETag", `"`+object.etag+`"`)
		_, _ = writer.Write(object.body)
	case http.MethodPut:
		if request.Header.Get("If-None-Match") == "*" {
			if _, exists := f.objects[key]; exists {
				writeOfflineTestError(writer, http.StatusPreconditionFailed, "PreconditionFailed")
				return
			}
		}
		body, _ := io.ReadAll(request.Body)
		etag := fmt.Sprintf("%d", len(body))
		f.objects[key] = offlineTestObject{body: body, etag: etag}
		writer.Header().Set("ETag", `"`+etag+`"`)
		writer.WriteHeader(http.StatusOK)
	default:
		writeOfflineTestError(writer, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

func writeOfflineTestError(writer http.ResponseWriter, status int, code string) {
	writer.Header().Set("Content-Type", "application/xml")
	writer.WriteHeader(status)
	_, _ = io.WriteString(writer, `<Error><Code>`+code+`</Code><Message>`+code+`</Message></Error>`)
}

func offlineTestRecord(runID string) s3store.RunRecord {
	started := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return s3store.RunRecord{
		Schema: 1, RunID: runID, Project: "p", Env: "e", Status: s3store.RunStatusCommitted,
		StartedAt: started.Format(time.RFC3339), FinishedAt: started.Add(time.Minute).Format(time.RFC3339),
		ExpectedComponents: []string{"cfg"},
		Components: []s3store.ComponentRecord{{
			Name: "cfg", Host: "h", Type: "path", SnapshotID: "00000001", MediaKind: "path",
			Path: "/data", Manifest: &s3store.VerificationManifest{
				Version: 1, TreeHash: strings.Repeat("a", 64), FileCount: 1, TotalBytes: 1,
			},
		}},
		ResticCheck:  s3store.ResticCheck{Performed: true, OK: true},
		Verification: s3store.Verification{OK: true},
	}
}

func offlineTestRuntime(store *s3store.Store, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey) *Runtime {
	return &Runtime{
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{}, SourceProject: "p", SourceEnv: "e",
		Restic: &resticx.Client{},
		Docker: &dockerx.Client{
			Binary:  filepath.Join("/nonexistent", "docker"),
			RunFunc: func(context.Context, []string, io.Reader) (dockerx.Result, error) { return dockerx.Result{}, nil },
		},
	}
}

func TestRunOfflineDrillExplicitRunLoadsDirectlyWithoutListing(t *testing.T) {
	fake, store := newOfflineTestStore(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runID := "20260101T000000Z-aaaaaa"
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, offlineTestRecord(runID)); err != nil {
		t.Fatal(err)
	}
	fake.setFailList(true)
	rt := offlineTestRuntime(store, publicKey, privateKey)
	result, err := RunOfflineDrill(context.Background(), rt, OfflineDrillOptions{
		RunID: runID, DryRun: true, ScratchRoot: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("offline dry-run explicit run: %v", err)
	}
	if result.RunID != runID || !result.Success || !result.DryRun || result.Plan == nil {
		t.Fatalf("result = %+v", result)
	}
	if fake.listCount() != 0 {
		t.Fatalf("explicit run listed run records %d times", fake.listCount())
	}
	badID := "20260101T000000Z-bbbbbb"
	if _, err := RunOfflineDrill(context.Background(), rt, OfflineDrillOptions{
		RunID: badID, DryRun: true, ScratchRoot: t.TempDir(),
	}); err == nil || !strings.Contains(err.Error(), "load run record") || !strings.Contains(err.Error(), badID) {
		t.Fatalf("missing explicit run error = %v", err)
	}
	if fake.listCount() != 0 {
		t.Fatalf("missing explicit run listed run records %d times", fake.listCount())
	}
}

func TestCreateOfflineInvocationDirsPreservesExistingMarkerOnEEXIST(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	invocationID := "inv-1"
	invocationDir := filepath.Join(root, invocationID)
	cacheDir := filepath.Join(invocationDir, "cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteDrillOwnerMarker(invocationDir, invocationID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(invocationDir, ".fudge-drill-owner")
	before, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	created, err := createOfflineInvocationDirs(root, invocationDir, cacheDir, invocationID)
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("EEXIST error = %v", err)
	}
	if created {
		t.Fatal("pre-existing invocation directory reported as created")
	}
	after, err := os.ReadFile(markerPath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("ownership marker changed or removed: %q err=%v", after, err)
	}
	if info, err := os.Stat(cacheDir); err != nil || !info.IsDir() {
		t.Fatalf("pre-existing cache dir changed: %v", err)
	}

	unmarkedDir := filepath.Join(root, "inv-2")
	if err := os.Mkdir(unmarkedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	created, err = createOfflineInvocationDirs(root, unmarkedDir, filepath.Join(unmarkedDir, "cache"), "inv-2")
	if err == nil || created {
		t.Fatalf("unmarked EEXIST = created %v err %v", created, err)
	}
	if _, err := os.Stat(unmarkedDir); err != nil {
		t.Fatalf("pre-existing unmarked dir removed: %v", err)
	}
}

func TestCreateOfflineInvocationDirsCleansUpCreatedDirOnFailure(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	invocationID := "inv-1"
	invocationDir := filepath.Join(root, invocationID)
	created, err := createOfflineInvocationDirs(root, invocationDir, invocationDir, invocationID)
	if err == nil || created {
		t.Fatalf("cache collision = created %v err %v", created, err)
	}
	if _, err := os.Lstat(invocationDir); !os.IsNotExist(err) {
		t.Fatalf("newly created invocation directory leaked: %v", err)
	}
}

func TestRunOfflineDrillMarkerWriteFailureRemovesOnlyNewDir(t *testing.T) {
	_, store := newOfflineTestStore(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runID := "20260101T000000Z-aaaaaa"
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, offlineTestRecord(runID)); err != nil {
		t.Fatal(err)
	}
	scratchRoot := t.TempDir()
	keepDir := filepath.Join(scratchRoot, "keep")
	if err := os.Mkdir(keepDir, 0o700); err != nil {
		t.Fatal(err)
	}
	previousWriter := writeOfflineOwnerMarker
	capturedDir := ""
	writeOfflineOwnerMarker = func(invocationDir, _ string, _ time.Time) error {
		capturedDir = invocationDir
		return errors.New("marker write failed")
	}
	t.Cleanup(func() { writeOfflineOwnerMarker = previousWriter })
	rt := offlineTestRuntime(store, publicKey, privateKey)
	result, err := RunOfflineDrill(context.Background(), rt, OfflineDrillOptions{
		RunID: runID, ScratchRoot: scratchRoot,
	})
	if err == nil || !strings.Contains(err.Error(), "marker write failed") {
		t.Fatalf("marker write failure = result %+v err %v", result, err)
	}
	if capturedDir == "" {
		t.Fatal("marker writer was not called")
	}
	if _, err := os.Lstat(capturedDir); !os.IsNotExist(err) {
		t.Fatalf("created invocation dir leaked after marker failure: %v", err)
	}
	if _, err := os.Stat(keepDir); err != nil {
		t.Fatalf("unrelated scratch directory removed: %v", err)
	}
	entries, err := os.ReadDir(scratchRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "keep" {
		t.Fatalf("scratch root entries after marker failure = %v", entries)
	}
}
