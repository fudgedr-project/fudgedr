package s3store_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

func TestLeaseTakeoverIncrementsGeneration(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store := newLeaseTestStore(t, ctx, server.URL)
	first, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", time.Minute)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	info, etag, err := s3store.LoadLease(ctx, store)
	if err != nil || info == nil || info.EffectiveGeneration() != 1 || first.Generation() != 1 {
		t.Fatalf("first lease generation = %+v handle=%d err=%v", info, first.Generation(), err)
	}
	info.ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, data, "application/json", "", etag); err != nil {
		t.Fatalf("expire lease: %v", err)
	}
	second, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-b", "run-b", "backup", time.Minute)
	if err != nil {
		t.Fatalf("takeover: %v", err)
	}
	taken, _, err := s3store.LoadLease(ctx, store)
	if err != nil || taken == nil || taken.EffectiveGeneration() != 2 || second.Generation() != 2 {
		t.Fatalf("takeover generation = %+v handle=%d err=%v", taken, second.Generation(), err)
	}
	if err := first.Release(ctx); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("stale handle release err = %v, want ErrLeaseLost", err)
	}
	if err := second.Release(ctx); err != nil {
		t.Fatalf("takeover release: %v", err)
	}
}

func TestLeaseGenerationFencingRejectsMismatchAndAllowsLegacyZero(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store := newLeaseTestStore(t, ctx, server.URL)
	lease, err := s3store.AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", time.Minute)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if _, err := s3store.AdoptLease(ctx, store, "owner-a", "run-a", time.Minute, 2); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("AdoptLease mismatched generation = %v, want ErrLeaseLost", err)
	}
	adopted, err := s3store.AdoptLease(ctx, store, "owner-a", "run-a", time.Minute, 1)
	if err != nil || adopted.Generation() != 1 {
		t.Fatalf("AdoptLease matching generation = handle=%v err=%v", adopted, err)
	}
	legacyAdopted, err := s3store.AdoptLease(ctx, store, "owner-a", "run-a", time.Minute)
	if err != nil || legacyAdopted.Generation() != 1 {
		t.Fatalf("AdoptLease legacy zero generation = handle=%v err=%v", legacyAdopted, err)
	}
	if err := s3store.ReleaseLeaseWithETag(ctx, store, "owner-a", "run-a", 2); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("ReleaseLeaseWithETag mismatched generation = %v, want ErrLeaseLost", err)
	}
	if info, _, loadErr := s3store.LoadLease(ctx, store); loadErr != nil || info == nil || info.Owner != "owner-a" {
		t.Fatalf("mismatched generation release modified lease: %+v err=%v", info, loadErr)
	}
	if err := s3store.ReleaseLeaseWithETag(ctx, store, "owner-a", "run-a", 0); err != nil {
		t.Fatalf("ReleaseLeaseWithETag legacy zero generation: %v", err)
	}
	if err := lease.Release(ctx); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("stale handle release after tombstone = %v, want ErrLeaseLost", err)
	}
}

func TestReleasedLeaseTombstonePersistsEffectiveGeneration(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	ctx := context.Background()
	store := newLeaseTestStore(t, ctx, server.URL)
	expiresAt := time.Now().UTC().Add(time.Minute)
	legacy := s3store.LeaseInfo{
		Schema: 1, Project: "p", Env: "e", Owner: "legacy-owner", RunID: "legacy-run", Operation: "backup",
		AcquiredAt:  expiresAt.Add(-time.Minute).Format(time.RFC3339Nano),
		HeartbeatAt: expiresAt.Add(-time.Minute).Format(time.RFC3339Nano),
		ExpiresAt:   expiresAt.Format(time.RFC3339Nano), TTLSeconds: 60,
	}
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, data, "application/json", "*", ""); err != nil {
		t.Fatalf("seed legacy lease: %v", err)
	}
	if err := s3store.ReleaseLeaseWithETag(ctx, store, "legacy-owner", "legacy-run"); err != nil {
		t.Fatalf("release legacy lease: %v", err)
	}
	raw, _, err := store.Get(ctx, s3store.LeaseKey)
	if err != nil {
		t.Fatalf("read tombstone: %v", err)
	}
	var tombstone s3store.LeaseInfo
	if err := json.Unmarshal(raw, &tombstone); err != nil {
		t.Fatal(err)
	}
	if !tombstone.Released || tombstone.Generation != 1 || tombstone.EffectiveGeneration() != 1 {
		t.Fatalf("legacy tombstone = %+v, want released effective generation 1", tombstone)
	}
	next, err := s3store.AcquireLease(ctx, store, "p", "e", "next-owner", "next-run", "backup", time.Minute)
	if err != nil {
		t.Fatalf("acquire after legacy tombstone: %v", err)
	}
	if next.Generation() != 2 {
		t.Fatalf("generation after legacy tombstone = %d, want 2", next.Generation())
	}
}
