package contract

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

func reviewStore(t *testing.T, endpoint, accessKey, secretKey string) *s3store.Store {
	t.Helper()
	store, err := s3store.NewStore(context.Background(), endpoint, "test-bucket", "ct/production",
		s3store.Credentials{AccessKey: accessKey, SecretKey: secretKey, Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func assertReviewStoreForbiddenRaw(t *testing.T, store *s3store.Store, ctx context.Context, keys []string) {
	t.Helper()
	for _, key := range keys {
		if err := store.PutFullKey(ctx, key, []byte("{}"), "application/json"); !errors.Is(err, s3store.ErrForbidden) {
			t.Fatalf("raw write %s err = %v, want ErrForbidden", key, err)
		}
		if err := store.DeleteFullKey(ctx, key); !errors.Is(err, s3store.ErrForbidden) {
			t.Fatalf("raw delete %s err = %v, want ErrForbidden", key, err)
		}
	}
}

func assertReviewStoreAllowedRaw(t *testing.T, store *s3store.Store, fake *fakeS3, ctx context.Context) {
	t.Helper()
	for _, key := range []string{
		"ct/production/live/staging/probes/sentinel.json",
		"ct/production/live/staging/state/pending-drill.json",
		"ct/production/live/staging/locks/lease.json",
	} {
		if err := store.PutFullKey(ctx, key, []byte("{}"), "application/json"); err != nil {
			t.Fatalf("raw write %s: %v", key, err)
		}
		if data, ok := fake.objectGet(key); !ok || string(data) != "{}" {
			t.Fatalf("raw object %s = %q ok=%v", key, data, ok)
		}
		if err := store.DeleteFullKey(ctx, key); err != nil {
			t.Fatalf("raw delete %s: %v", key, err)
		}
	}
}

func TestReviewStoreRawScopeProbeHelpers(t *testing.T) {
	t.Parallel()
	fake := newFakeS3()
	defer fake.close()
	fake.restrictedReadRules = map[string]bool{
		"runs/": true, "drills/": true, "restic/": true, "locks/lease.json": true, "live/staging/": true,
	}
	fake.objectPut("ct/production/runs/a.json", []byte("{}"))
	fake.objectPut("other/prod/runs/b.json", []byte("{}"))
	store := reviewStore(t, fake.URL(), "livekey123", "live-secret")
	ctx := context.Background()
	if store.Bucket() != "test-bucket" {
		t.Fatalf("Bucket() = %q", store.Bucket())
	}
	project, env, err := store.ProjectEnv()
	if err != nil || project != "ct" || env != "production" {
		t.Fatalf("ProjectEnv() = %q/%q err=%v", project, env, err)
	}
	for _, prefix := range []string{"", "other/prod/", "ct/production/state/"} {
		if _, err := store.ListFullPrefix(ctx, prefix); !errors.Is(err, s3store.ErrForbidden) {
			t.Fatalf("forbidden list %q err = %v, want ErrForbidden", prefix, err)
		}
	}
	keys, err := store.ListFullPrefix(ctx, "ct/production/runs/")
	if err != nil || len(keys) != 1 || keys[0] != "ct/production/runs/a.json" {
		t.Fatalf("own runs list = %v err=%v", keys, err)
	}
	assertReviewStoreForbiddenRaw(t, store, ctx, []string{
		"ct/production/runs/new.json",
		"ct/production/runs/a.json",
		"other/prod/runs/new.json",
		"ct/production/state/probe.json",
		"ct/production/locks/lease.json",
		"ct/production/locks/other.json",
		"ct/production/locks/.fudge-doctor-probes/sentinel.json",
		"ct/production/live/other/state/pending-drill.json",
	})
	assertReviewStoreAllowedRaw(t, store, fake, ctx)
}

func TestReviewStoreLeaseOwnershipAndFreshRelease(t *testing.T) {
	t.Parallel()
	fake := newFakeS3()
	defer fake.close()
	store := reviewStore(t, fake.URL(), "fake", "fake-secret")
	ctx := context.Background()
	if _, err := s3store.AcquireLease(ctx, store, "ct", "production", "owner-a", "run-a", "backup", time.Minute); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	assertLeaseOwnershipRejections(t, ctx, store)
	expireOwnLease(t, ctx, store)
	if err := s3store.ReleaseLeaseWithETag(ctx, store, "owner-a", "run-a"); err != nil {
		t.Fatalf("release expired own lease: %v", err)
	}
	lease, err := s3store.AcquireLease(ctx, store, "ct", "production", "owner-b", "run-b", "backup", time.Minute)
	if err != nil {
		t.Fatalf("reacquire: %v", err)
	}
	rewriteCurrentLease(t, ctx, store)
	if err := lease.Release(ctx); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("release with stale cached ETag err = %v, want ErrLeaseLost", err)
	}
	if remaining, _, err := s3store.LoadLease(ctx, store); err != nil || remaining == nil {
		t.Fatalf("lease removed despite stale cached ETag = %+v err=%v", remaining, err)
	}
	if err := s3store.ReleaseLeaseWithETag(ctx, store, "owner-b", "run-b"); err != nil {
		t.Fatalf("fresh release after stale handle: %v", err)
	}
	if remaining, _, err := s3store.LoadLease(ctx, store); err != nil || remaining != nil {
		t.Fatalf("lease after release = %+v err=%v", remaining, err)
	}
}

func assertLeaseOwnershipRejections(t *testing.T, ctx context.Context, store *s3store.Store) {
	t.Helper()
	if _, _, err := s3store.LoadOwnedLease(ctx, store, "owner-a", ""); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("empty run err = %v, want ErrLeaseLost", err)
	}
	if _, _, err := s3store.LoadOwnedLease(ctx, store, "owner-b", "run-a"); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("wrong owner err = %v, want ErrLeaseLost", err)
	}
}

func expireOwnLease(t *testing.T, ctx context.Context, store *s3store.Store) {
	t.Helper()
	info, etag, err := s3store.LoadOwnedLease(ctx, store, "owner-a", "run-a")
	if err != nil || info == nil || etag == "" {
		t.Fatalf("owned lease = %+v etag=%q err=%v", info, etag, err)
	}
	info.ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, data, "application/json", "", etag); err != nil {
		t.Fatalf("expire own lease: %v", err)
	}
	expiredInfo, expiredETag, err := s3store.LoadOwnedLease(ctx, store, "owner-a", "run-a")
	if err != nil || expiredInfo == nil || expiredETag == "" {
		t.Fatalf("expired owned lease = %+v etag=%q err=%v", expiredInfo, expiredETag, err)
	}
}

func rewriteCurrentLease(t *testing.T, ctx context.Context, store *s3store.Store) {
	t.Helper()
	currentInfo, currentETag, err := s3store.LoadLease(ctx, store)
	if err != nil || currentInfo == nil {
		t.Fatalf("load reacquired lease: %v %+v", err, currentInfo)
	}
	currentInfo.HeartbeatAt = time.Now().UTC().Format(time.RFC3339Nano)
	currentInfo.ExpiresAt = time.Now().UTC().Add(2 * time.Minute).Format(time.RFC3339Nano)
	rewritten, err := json.Marshal(currentInfo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, rewritten, "application/json", "", currentETag); err != nil {
		t.Fatalf("rewrite own lease: %v", err)
	}
}

// Spec: CFG-017
func TestReviewStoreManifestEndpointAndStaleClassification(t *testing.T) {
	t.Parallel()
	hash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	component := s3store.ComponentRecord{
		Name: "db", Host: "host-a", Type: "postgres", SnapshotID: "00000003", MediaKind: s3store.MediaKindStream,
		DBEngine: "postgres", DBVersion: "16.1", Image: "postgres:16", Database: "app", GlobalsPolicy: "iac",
		Manifest: &s3store.VerificationManifest{Version: 2, Tables: map[string]int64{s3store.PostgresTableKey("public", "users"): 1}, StreamSHA256: hash},
	}
	if err := s3store.ValidateComponentManifest(component); err != nil {
		t.Fatalf("valid component rejected: %v", err)
	}
	for name, mutate := range map[string]func(*s3store.ComponentRecord){
		"missing host":           func(c *s3store.ComponentRecord) { c.Host = "" },
		"missing globals policy": func(c *s3store.ComponentRecord) { c.GlobalsPolicy = "" },
		"invalid globals policy": func(c *s3store.ComponentRecord) { c.GlobalsPolicy = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			candidate := component
			mutate(&candidate)
			if err := s3store.ValidateComponentManifest(candidate); err == nil {
				t.Fatalf("invalid component accepted: %+v", candidate)
			}
		})
	}
	fake := newFakeS3()
	defer fake.close()
	reviewStore(t, fake.URL(), "fake", "fake-secret")
	if _, err := s3store.NewStore(context.Background(), "ftp://example.com", "test-bucket", "ct/production",
		s3store.Credentials{AccessKey: "fake", SecretKey: "fake-secret", Region: "us-east-1"}); err == nil {
		t.Fatal("NewStore accepted non-http(s) endpoint")
	}
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	state := &s3store.QuiesceState{
		Schema: 1, Project: "ct", Env: "production", RunID: "run-a", Operation: s3store.OperationBackup,
		OperationID: "run-a", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "", Coordinator: "host-a", Timestamp: "2026-04-01T12:00:00Z",
	}
	mismatchedLease := &s3store.LeaseInfo{RunID: "run-a", Owner: "owner-a", ExpiresAt: "not-a-time"}
	if action, reason := s3store.ClassifyStaleStateFor(state, "ctx", mismatchedLease, now); action != s3store.StaleFailClosed {
		t.Fatalf("empty-owner stale classification = %s (%s), want fail closed", action, reason)
	}
}
