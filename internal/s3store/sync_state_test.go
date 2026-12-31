package s3store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: PROV-009
func TestSyncStateSignedCASAndScope(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	state := &s3store.SyncState{
		Project: "p", Env: "e", Coordinator: "host-a", UncloudContext: "ctx",
		Hosts:          map[string]s3store.SyncHostState{"host-a": {Machine: "host-a", SSH: "root@host-a", Role: "coordinator"}},
		PendingCleanup: []s3store.SyncHostState{{Machine: "host-old", SSH: "root@host-old", Role: "peer"}},
	}
	if err := s3store.SaveSyncStateSigned(ctx, store, privateKey, state); err != nil {
		t.Fatal(err)
	}
	if state.Schema != 1 || state.UpdatedAt == "" || state.ETag == "" {
		t.Fatalf("saved state = %+v", state)
	}
	loaded, etag, err := s3store.LoadSyncStateSignedWithETag(ctx, store, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if loaded == nil || etag != state.ETag || loaded.ETag != etag || loaded.Coordinator != "host-a" || len(loaded.PendingCleanup) != 1 || loaded.PendingCleanup[0].Machine != "host-old" {
		t.Fatalf("loaded state = %+v etag=%s", loaded, etag)
	}
	stale := *state
	stale.Coordinator = "stale"
	state.Coordinator = "host-b"
	if err := s3store.SaveSyncStateSigned(ctx, store, privateKey, state); err != nil {
		t.Fatalf("CAS update: %v", err)
	}
	if err := s3store.SaveSyncStateSigned(ctx, store, privateKey, &stale); !errors.Is(err, s3store.ErrSyncStateConflict) {
		t.Fatalf("stale save err = %v, want ErrSyncStateConflict", err)
	}
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s3store.LoadSyncStateSignedWithETag(ctx, store, otherPublic); err == nil {
		t.Fatal("wrong verification key accepted sync state")
	}
	if _, err := s3store.LoadSyncStateSigned(ctx, store, publicKey); err != nil {
		t.Fatalf("current state load: %v", err)
	}
	liveStore, err := s3store.NewLiveControlStore(ctx, server.URL, "bucket", "p", "e", "stage", s3store.Credentials{AccessKey: "a", SecretKey: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s3store.SaveSyncStateSigned(ctx, liveStore, privateKey, &s3store.SyncState{Project: "p", Env: "e"}); err == nil || !strings.Contains(err.Error(), "production state scope") {
		t.Fatalf("live control sync state accepted: %v", err)
	}
	if err := s3store.SaveSyncStateSigned(ctx, store, privateKey, &s3store.SyncState{Project: "other", Env: "e"}); err == nil || !strings.Contains(err.Error(), "does not match store prefix") {
		t.Fatalf("mismatched scope accepted: %v", err)
	}
}
