package restore_test

import (
	"context"
	"errors"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"testing"
	"time"
)

func TestReviewRestoreStaleCleanupFailurePersistsFailed(t *testing.T) {
	t.Parallel()
	_, store := NewReviewFlowStore(t, nil)
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease := ReviewLease(t, store)
	stale := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "h",
		Timestamp:        "2026-04-01T12:00:00Z",
		ScratchResources: []string{"path:h:/tmp/.fudge-staging-op-1-db"},
	}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &stale); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config:    &config.Config{UncloudContext: "ctx"},
		Store:     store,
		PublicKey: publicKey, PrivateKey: privateKey,
		LocalMachine: &uncloudx.MachineInfo{Name: "h"},
		QuiesceStart: func(context.Context, []string, time.Duration) error { return nil },
	}
	state := &s3store.QuiesceState{Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore}
	err := restore.RecoverRestoreStaleQuiesce(context.Background(), rt, lease, state)
	var failure *core.StaleQuiesceFailure
	if !errors.As(err, &failure) || !failure.CleanupRequired {
		t.Fatalf("stale cleanup error = %v", err)
	}
	loaded, loadErr := LoadTestQuiesceState(context.Background(), store, publicKey)
	if loadErr != nil || loaded == nil {
		t.Fatalf("load stale state: %v %+v", loadErr, loaded)
	}
	if loaded.Phase != s3store.PhaseFailed || loaded.Lifecycle != "stale_quiesce_cleanup_failed" {
		t.Fatalf("stale cleanup failure state = %+v", loaded)
	}
	if len(loaded.ScratchResources) != 1 || loaded.ScratchResources[0] != "path:h:/tmp/.fudge-staging-op-1-db" {
		t.Fatalf("stale cleanup remaining resources = %+v", loaded.ScratchResources)
	}
}

func TestReviewRestoreStateCASConflictMapsToLeaseLost(t *testing.T) {
	t.Parallel()
	_, store := NewReviewFlowStore(t, nil)
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease := ReviewLease(t, store)
	state := &s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhasePrepared, Owner: "owner", Coordinator: "h",
	}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, state); err != nil {
		t.Fatal(err)
	}
	state.ETag = `"stale-etag"`
	rt := &Runtime{Store: store, PublicKey: publicKey, PrivateKey: privateKey}
	err := restore.PersistRestoreState(context.Background(), rt, lease, state, s3store.PhaseStopping)
	if !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("restore state CAS conflict err = %v, want ErrLeaseLost", err)
	}
}
