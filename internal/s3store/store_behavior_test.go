package s3store_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func TestValidateComponentManifestRequiresHostAndPostgresGlobalsPolicy(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("ab", 32)
	base := s3store.ComponentRecord{
		Name: "db", Host: "host", Type: "postgres", SnapshotID: "00000003", MediaKind: s3store.MediaKindStream,
		DBEngine: "postgres", DBVersion: "16.1", Image: "postgres:16", Database: "app", GlobalsPolicy: "iac",
		Manifest: &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{s3store.PostgresTableKey("public", "users"): 1}, StreamSHA256: hash},
	}
	if err := s3store.ValidateComponentManifest(base); err != nil {
		t.Fatalf("valid postgres component rejected: %v", err)
	}
	tarComponent := base
	tarComponent.GlobalsPolicy = "tar"
	tarComponent.Manifest = &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{s3store.PostgresTableKey("public", "users"): 1}, StreamSHA256: hash, GlobalsSHA256: hash}
	if err := s3store.ValidateComponentManifest(tarComponent); err != nil {
		t.Fatalf("tar postgres component rejected: %v", err)
	}
	for name, mutate := range map[string]func(*s3store.ComponentRecord){
		"empty host":         func(c *s3store.ComponentRecord) { c.Host = "" },
		"whitespace host":    func(c *s3store.ComponentRecord) { c.Host = "   " },
		"empty globals":      func(c *s3store.ComponentRecord) { c.GlobalsPolicy = "" },
		"invalid globals":    func(c *s3store.ComponentRecord) { c.GlobalsPolicy = "none" },
		"uppercase globals":  func(c *s3store.ComponentRecord) { c.GlobalsPolicy = "TAR" },
		"whitespace globals": func(c *s3store.ComponentRecord) { c.GlobalsPolicy = " iac " },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			candidate := base
			mutate(&candidate)
			if err := s3store.ValidateComponentManifest(candidate); err == nil {
				t.Fatalf("invalid component accepted: %+v", candidate)
			}
		})
	}
}

// Spec: SAF-003
func TestLoadOwnedLeaseAllowsExpiredOwnAndRejectsMismatch(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	if _, _, err := s3store.LoadOwnedLease(ctx, store, "owner-a", "run-a"); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("absent lease err = %v, want ErrLeaseLost", err)
	}
	if _, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", time.Minute); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	for name, args := range map[string][2]string{
		"empty owner":      {"", "run-a"},
		"empty run":        {"owner-a", ""},
		"other owner":      {"owner-b", "run-a"},
		"other run":        {"owner-a", "run-b"},
		"whitespace owner": {"   ", "run-a"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := s3store.LoadOwnedLease(ctx, store, args[0], args[1]); !errors.Is(err, s3store.ErrLeaseLost) {
				t.Fatalf("mismatch err = %v, want ErrLeaseLost", err)
			}
		})
	}
	if _, _, err := s3store.LoadOwnedLease(ctx, nil, "owner-a", "run-a"); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("nil store err = %v, want ErrLeaseLost", err)
	}
	info, etag, err := s3store.LoadOwnedLease(ctx, store, "owner-a", "run-a")
	if err != nil || info == nil || etag == "" {
		t.Fatalf("owned lease = %+v etag=%q err=%v", info, etag, err)
	}
	expireLease(t, ctx, store, info, etag)
	expired, expiredETag, err := s3store.LoadOwnedLease(ctx, store, "owner-a", "run-a")
	if err != nil || expired == nil || expiredETag == "" {
		t.Fatalf("expired own lease = %+v etag=%q err=%v", expired, expiredETag, err)
	}
	if expiresAt, parseErr := time.Parse(time.RFC3339Nano, expired.ExpiresAt); parseErr != nil || !expiresAt.Before(time.Now().UTC()) {
		t.Fatalf("expected expired lease, expires_at=%q err=%v", expired.ExpiresAt, parseErr)
	}
	if err := s3store.ReleaseLeaseWithETag(ctx, store, "owner-a", "run-a"); err != nil {
		t.Fatalf("release expired own lease: %v", err)
	}
	if _, _, err := s3store.LoadOwnedLease(ctx, store, "owner-a", "run-a"); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("lease after release err = %v, want ErrLeaseLost", err)
	}
}

// Spec: SAF-003
func TestLeaseReleaseUsesFreshETagAfterLostHeartbeat(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", time.Minute)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	info, etag, err := s3store.LoadLease(ctx, store)
	if err != nil || info == nil {
		t.Fatalf("load lease: %v %+v", err, info)
	}
	info.HeartbeatAt = time.Now().UTC().Format(time.RFC3339Nano)
	info.ExpiresAt = time.Now().UTC().Add(2 * time.Minute).Format(time.RFC3339Nano)
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, data, "application/json", "", etag); err != nil {
		t.Fatalf("rewrite own lease: %v", err)
	}
	if lease.ETag() == "" {
		t.Fatal("lease lost cached ETag")
	}
	if err := lease.Release(ctx); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("release with stale cached ETag err = %v, want ErrLeaseLost", err)
	}
	if current, _, err := s3store.LoadLease(ctx, store); err != nil || current == nil {
		t.Fatalf("lease removed despite stale cached ETag: %+v err=%v", current, err)
	}
	if err := s3store.ReleaseLeaseWithETag(ctx, store, "owner-a", "run-a"); err != nil {
		t.Fatalf("fresh release after stale handle: %v", err)
	}
	if current, _, err := s3store.LoadLease(ctx, store); err != nil || current != nil {
		t.Fatalf("lease after release = %+v err=%v", current, err)
	}
}

func TestTakeOverExpiredLeaseRetriesWhenLeaseDisappears(t *testing.T) {
	t.Parallel()
	fake, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	if _, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", time.Minute); err != nil {
		t.Fatalf("initial acquire: %v", err)
	}
	info, etag, err := s3store.LoadLease(ctx, store)
	if err != nil || info == nil {
		t.Fatalf("load lease: %v %+v", err, info)
	}
	expireLease(t, ctx, store, info, etag)
	removed := false
	fake.beforeGet = func(fake *leaseFakeS3, key string) {
		if !removed && key == "p/e/"+s3store.LeaseKey {
			removed = true
			delete(fake.objects, key)
		}
	}
	defer func() { fake.beforeGet = nil }()
	takeover, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-b", "run-b", "backup", time.Minute)
	if err != nil {
		t.Fatalf("takeover after disappearance: %v", err)
	}
	if !removed {
		t.Fatal("test did not exercise the lease disappearance race")
	}
	if takeover.Owner != "owner-b" || takeover.RunID != "run-b" {
		t.Fatalf("takeover lease = %+v", takeover)
	}
	current, _, err := s3store.LoadLease(ctx, store)
	if err != nil || current == nil || current.Owner != "owner-b" || current.RunID != "run-b" {
		t.Fatalf("persisted lease = %+v err=%v", current, err)
	}
}

func TestValidateQuiesceStateRejectsMutatedCompleteServicesLeftStopped(t *testing.T) {
	t.Parallel()
	state := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-a", Operation: s3store.OperationRestore,
		OperationID: "op-a", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseComplete, Lifecycle: "services_left_stopped",
		Mutated: true, MutatedComponents: []string{"db"},
		Owner: "owner", Coordinator: "coord", Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	if err := s3store.ValidateQuiesceState(state); err == nil || !strings.Contains(err.Error(), "post-mutation failure lifecycle") {
		t.Fatalf("mutated complete services_left_stopped error = %v", err)
	}
	recoverState := *state
	recoverState.Operation = s3store.OperationRecover
	recoverState.Mutated = false
	recoverState.MutatedComponents = nil
	if err := s3store.ValidateQuiesceState(&recoverState); err != nil {
		t.Fatalf("recover complete services_left_stopped rejected: %v", err)
	}
}

func TestSaveQuiesceStateRejectsMutatedPreMutationPhase(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	state := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-a", Operation: s3store.OperationRestore,
		OperationID: "op-a", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStaging, Mutated: true, MutatedComponents: []string{"db"},
		Owner: "owner", Coordinator: "coord",
	}
	if err := s3store.SaveQuiesceState(context.Background(), store, state); err == nil || !strings.Contains(err.Error(), "must not be mutated") {
		t.Fatalf("inconsistent state save error = %v, want mutation invariant", err)
	}
	loaded, _, err := s3store.LoadQuiesceStateWithETag(context.Background(), store)
	if err != nil || loaded != nil {
		t.Fatalf("inconsistent state was persisted: %+v err=%v", loaded, err)
	}
}

// Spec: SAF-015
func TestStaleStateOwnerCheckedBeforeExpiry(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	invalidExpiryLease := &s3store.LeaseInfo{Schema: 1, RunID: "run-a", Owner: "owner-a", Operation: "backup", ExpiresAt: "not-a-time"}
	emptyOwnerState := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-a", Operation: s3store.OperationBackup,
		OperationID: "op-a", TargetContext: "ctx", Services: []string{"web"}, Phase: s3store.PhaseStopped,
		Owner: "", Coordinator: "host-a", Timestamp: now.Format(time.RFC3339),
	}
	if action, reason := s3store.ClassifyStaleStateFor(emptyOwnerState, "ctx", invalidExpiryLease, now); action != s3store.StaleFailClosed {
		t.Fatalf("empty owner with invalid expiry action = %s (%s), want fail closed", action, reason)
	}
	otherOwnerLease := &s3store.LeaseInfo{Schema: 1, RunID: "run-a", Owner: "owner-b", Operation: "backup", ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)}
	ownedState := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "run-a", Operation: s3store.OperationBackup,
		OperationID: "op-a", TargetContext: "ctx", Services: []string{"web"}, Phase: s3store.PhaseStopped,
		Owner: "owner-a", Coordinator: "host-a", Timestamp: now.Format(time.RFC3339),
	}
	if action, reason := s3store.ClassifyStaleStateFor(ownedState, "ctx", otherOwnerLease, now); action != s3store.StaleCleanupStart {
		t.Fatalf("differing owner action = %s (%s), want stale cleanup", action, reason)
	}
	if action, _ := s3store.ClassifyStaleStateFor(ownedState, "ctx", invalidExpiryLease, now); action != s3store.StaleFailClosed {
		t.Fatalf("matching owner with invalid expiry action = %s, want fail closed", action)
	}
	completeState := *ownedState
	completeState.Phase = s3store.PhaseComplete
	if action, reason := s3store.ClassifyStaleStateFor(&completeState, "ctx", invalidExpiryLease, now); action != s3store.StaleNone {
		t.Fatalf("complete state action = %s (%s), want none", action, reason)
	}
	activeLease := &s3store.LeaseInfo{Schema: 1, RunID: "run-a", Owner: "owner-a", Operation: "backup", ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)}
	if action, _ := s3store.ClassifyStaleStateFor(ownedState, "ctx", activeLease, now); action != s3store.StaleNone {
		t.Fatalf("active owned state action = %s, want none", action)
	}
}

// Spec: CFG-017
func TestEndpointValidationAndNewStoreEnforcement(t *testing.T) {
	t.Setenv("FUDGE_ALLOW_INSECURE_S3", "0")
	for _, endpoint := range []string{"https://s3.example.com", "http://127.0.0.1:9000", "http://localhost:9000", "http://[::1]:9000"} {
		if err := s3store.ValidateEndpointURL(endpoint); err != nil {
			t.Errorf("ValidateEndpointURL(%q) = %v, want nil", endpoint, err)
		}
	}
	for _, endpoint := range []string{"", "https://", "http://s3.example.com", "ftp://s3.example.com", "s3.example.com"} {
		if err := s3store.ValidateEndpointURL(endpoint); err == nil {
			t.Errorf("ValidateEndpointURL(%q) succeeded, want error", endpoint)
		}
	}
	if s3store.InsecureEndpointAllowed("http://s3.example.com") {
		t.Fatal("non-loopback http reported allowed without opt-in")
	}
	if !s3store.InsecureEndpointAllowed("http://127.0.0.1:9000") {
		t.Fatal("loopback http not reported allowed")
	}
	if s3store.InsecureEndpointAllowed("https://s3.example.com") {
		t.Fatal("https reported as insecure")
	}
	creds := s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"}
	if _, err := s3store.NewStore(context.Background(), "http://s3.example.com", "bucket", "p/e", creds); err == nil {
		t.Fatal("NewStore accepted non-loopback http endpoint")
	}
	if _, err := s3store.NewStore(context.Background(), "https://s3.example.com", "", "p/e", creds); err == nil {
		t.Fatal("NewStore accepted empty bucket")
	}
	if _, err := s3store.NewStore(context.Background(), "https://s3.example.com", "bucket", "p/e", creds); err != nil {
		t.Fatalf("NewStore rejected https endpoint: %v", err)
	}
	t.Setenv("FUDGE_ALLOW_INSECURE_S3", "1")
	if err := s3store.ValidateEndpointURL("http://s3.example.com"); err == nil {
		t.Fatal("opt-in without test mode accepted")
	}
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	if testmode.Enabled() {
		if err := s3store.ValidateEndpointURL("http://s3.example.com"); err != nil {
			t.Fatalf("opt-in http rejected: %v", err)
		}
		if !s3store.InsecureEndpointAllowed("http://s3.example.com") {
			t.Fatal("opt-in http not reported allowed")
		}
		if _, err := s3store.NewStore(context.Background(), "http://s3.example.com", "bucket", "p/e", creds); err != nil {
			t.Fatalf("NewStore rejected opt-in http endpoint: %v", err)
		}
	} else {
		if err := s3store.ValidateEndpointURL("http://s3.example.com"); err == nil {
			t.Fatal("production build accepted non-loopback http via FUDGE_E2E_TEST_MODE")
		}
		if s3store.InsecureEndpointAllowed("http://s3.example.com") {
			t.Fatal("production build reported non-loopback http allowed via FUDGE_E2E_TEST_MODE")
		}
		if _, err := s3store.NewStore(context.Background(), "http://s3.example.com", "bucket", "p/e", creds); err == nil {
			t.Fatal("production NewStore accepted non-loopback http via FUDGE_E2E_TEST_MODE")
		}
	}
}

func TestRawScopeProbeHelpers(t *testing.T) {
	t.Parallel()
	fake, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	ctx := context.Background()
	assertStoreIdentity(t, store, ctx, server.URL)
	assertScopedAndRawPut(t, store, fake, ctx)
	assertFullPrefixListAndRawDelete(t, store, fake, ctx)
	if err := store.PutFullKey(ctx, "", []byte("x"), "text/plain"); err == nil {
		t.Fatal("PutFullKey accepted empty key")
	}
	if err := store.DeleteFullKey(ctx, ""); err == nil {
		t.Fatal("DeleteFullKey accepted empty key")
	}
}

func assertStoreIdentity(t *testing.T, store *s3store.Store, ctx context.Context, endpoint string) {
	t.Helper()
	if store.Bucket() != "bucket" {
		t.Fatalf("Bucket() = %q", store.Bucket())
	}
	project, env, err := store.ProjectEnv()
	if err != nil || project != "p" || env != "e" {
		t.Fatalf("ProjectEnv() = %q/%q err=%v", project, env, err)
	}
	badStore, err := s3store.NewStore(ctx, endpoint, "bucket", "badprefix", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := badStore.ProjectEnv(); err == nil {
		t.Fatal("ProjectEnv accepted invalid prefix")
	}
}

func assertScopedAndRawPut(t *testing.T, store *s3store.Store, fake *leaseFakeS3, ctx context.Context) {
	t.Helper()
	if _, err := store.Put(ctx, "state/scoped", []byte("scoped"), "text/plain"); err != nil {
		t.Fatalf("scoped put: %v", err)
	}
	if _, ok := fake.objects["p/e/state/scoped"]; !ok {
		t.Fatalf("scoped put missing raw key: %v", fake.objects)
	}
	if err := store.PutFullKey(ctx, "p/e/state/raw", []byte("raw"), "text/plain"); err != nil {
		t.Fatalf("PutFullKey: %v", err)
	}
	if data, _, err := store.Get(ctx, "state/raw"); err != nil || string(data) != "raw" {
		t.Fatalf("store.Get raw helper object = %q err=%v", data, err)
	}
	if err := store.PutFullKey(ctx, "other/prod/state/raw", []byte("other"), "text/plain"); err != nil {
		t.Fatalf("PutFullKey other prefix: %v", err)
	}
	if _, ok := fake.objects["other/prod/state/raw"]; !ok {
		t.Fatalf("raw put did not use raw key: %v", fake.objects)
	}
}

func assertFullPrefixListAndRawDelete(t *testing.T, store *s3store.Store, fake *leaseFakeS3, ctx context.Context) {
	t.Helper()
	allKeys, err := store.ListFullPrefix(ctx, "")
	if err != nil {
		t.Fatalf("ListFullPrefix root: %v", err)
	}
	if len(allKeys) != 3 {
		t.Fatalf("ListFullPrefix root keys = %v, want 3", allKeys)
	}
	otherKeys, err := store.ListFullPrefix(ctx, "other/prod/")
	if err != nil || len(otherKeys) != 1 || otherKeys[0] != "other/prod/state/raw" {
		t.Fatalf("ListFullPrefix other = %v err=%v", otherKeys, err)
	}
	if err := store.DeleteFullKey(ctx, "other/prod/state/raw"); err != nil {
		t.Fatalf("DeleteFullKey: %v", err)
	}
	if _, ok := fake.objects["other/prod/state/raw"]; ok {
		t.Fatal("DeleteFullKey left raw object")
	}
}

func TestForbiddenErrorMapping(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	forbiddenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		if strings.Contains(r.URL.Path, "forbidden-code") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("<Error><Code>Forbidden</Code><Message>denied</Message></Error>"))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<Error><Code>AccessDenied</Code><Message>denied</Message></Error>"))
	}))
	t.Cleanup(forbiddenServer.Close)
	forbiddenStore, err := s3store.NewStore(ctx, forbiddenServer.URL, "bucket", "p/e", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forbiddenStore.ListFullPrefix(ctx, ""); !errors.Is(err, s3store.ErrForbidden) {
		t.Fatalf("AccessDenied list err = %v, want ErrForbidden", err)
	}
	if err := forbiddenStore.PutFullKey(ctx, "p/e/state/x", []byte("x"), "text/plain"); !errors.Is(err, s3store.ErrForbidden) {
		t.Fatalf("AccessDenied put err = %v, want ErrForbidden", err)
	}
	if err := forbiddenStore.DeleteFullKey(ctx, "p/e/state/x"); !errors.Is(err, s3store.ErrForbidden) {
		t.Fatalf("AccessDenied delete err = %v, want ErrForbidden", err)
	}
	if err := forbiddenStore.PutFullKey(ctx, "forbidden-code", []byte("x"), "text/plain"); !errors.Is(err, s3store.ErrForbidden) {
		t.Fatalf("Forbidden code put err = %v, want ErrForbidden", err)
	}
}
