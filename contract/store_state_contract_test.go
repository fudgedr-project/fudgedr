package contract

import (
	"context"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

func TestReviewP0StoreServerDateProbeAndLivePrefix(t *testing.T) {
	t.Parallel()
	fake := newFakeS3()
	defer fake.close()
	ctx := context.Background()
	serverDate, err := s3store.ServerDate(ctx, fake.URL())
	if err != nil {
		t.Fatalf("ServerDate against fake S3: %v", err)
	}
	if delta := time.Since(serverDate); delta < -time.Minute || delta > time.Minute {
		t.Fatalf("ServerDate = %v, delta %s", serverDate, delta)
	}
	store := reviewStore(t, fake.URL(), "fake", "fake-secret")
	if err := store.ProbeConditionalWrite(ctx, s3store.ProbeKey("p0")); err != nil {
		t.Fatalf("probe conditional write with LIST visibility: %v", err)
	}
	if count := fake.objectCount("ct/production/probes/"); count != 0 {
		t.Fatalf("probe left %d objects behind", count)
	}
	liveStore, err := s3store.NewLiveControlStore(ctx, fake.URL(), "test-bucket", "ct", "production", "staging",
		s3store.Credentials{AccessKey: "fake", SecretKey: "fake-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	badState := &s3store.QuiesceState{
		Schema: 1, Project: "other", Env: "production", RunID: "live-run",
		Operation: s3store.OperationBackup, OperationID: "live-run",
		TargetContext: "staging-ctx", Services: []string{"web"}, Phase: s3store.PhasePrepared,
		Owner: "owner", Coordinator: "stage-a", Timestamp: "2026-04-01T12:00:00Z",
	}
	if err := s3store.SaveQuiesceState(ctx, liveStore, badState); err == nil {
		t.Fatal("live control state save accepted mismatched project")
	}
}
