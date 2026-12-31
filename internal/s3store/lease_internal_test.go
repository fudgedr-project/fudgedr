package s3store

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestCleanupExpiryMarginExtendsUsableWindow(t *testing.T) {
	t.Parallel()
	lease := &Lease{TTL: 15 * time.Minute}
	remaining := 5 * time.Minute
	if delay := remaining - lease.expiryMargin(remaining); delay != 0 {
		t.Fatalf("normal margin delay = %v, want 0 at TTL/3 boundary", delay)
	}
	lease.cleanupMargin = true
	if delay := remaining - lease.expiryMargin(remaining); delay != 150*time.Second {
		t.Fatalf("cleanup margin delay = %v, want 2m30s at TTL/3 boundary", delay)
	}
	remaining = 2 * time.Minute
	if delay := remaining - lease.expiryMargin(remaining); delay != time.Minute {
		t.Fatalf("cleanup margin delay near expiry = %v, want remaining/2", delay)
	}
}

func TestHeartbeatSurvivesTransientServerTimeHeadFailure(t *testing.T) {
	fake, server := newInternalClockFakeS3(t)
	store := newInternalClockStore(t, server.URL)
	ctx := context.Background()
	lease, err := AcquireLease(ctx, store, "p", "e", "owner-a", "run-a", "backup", 30*time.Second)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	var putCount atomic.Int32
	fake.mu.Lock()
	fake.beforePut = func(_ *internalClockFakeS3, key string) {
		if key == internalLeasePath {
			putCount.Add(1)
		}
	}
	fake.mu.Unlock()
	fake.setOmitDate(true)
	store.clockMu.Lock()
	store.localAnchor = time.Now().UTC().Round(0).Add(-16 * time.Minute)
	store.clockMu.Unlock()
	operationCtx := lease.StartHeartbeatWithInterval(ctx, 20*time.Millisecond)
	defer lease.StopHeartbeat()
	select {
	case <-operationCtx.Done():
		t.Fatalf("heartbeat canceled on transient server-time failure: %v", lease.Err())
	case <-time.After(300 * time.Millisecond):
	}
	if err := lease.Err(); err != nil {
		t.Fatalf("heartbeat error during transient server-time failure = %v", err)
	}
	fake.setOmitDate(false)
	deadline := time.Now().Add(2 * time.Second)
	for putCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if putCount.Load() == 0 {
		t.Fatal("heartbeat did not renew lease after server-time recovery")
	}
	if operationCtx.Err() != nil {
		t.Fatalf("operation context canceled after recovery: %v", lease.Err())
	}
}
