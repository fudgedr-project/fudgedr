package core

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// PeerLease carries the coordinator lease snapshot to a peer request.
type PeerLease struct {
	Owner      string `json:"owner"`
	RunID      string `json:"run_id"`
	ETag       string `json:"etag"`
	Generation int64  `json:"generation,omitempty"`
	ExpiresAt  string `json:"expires_at"`
	Deadline   string `json:"deadline,omitempty"`
}

func PeerDeadline(ctx context.Context, rt *Runtime) (string, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return "", nil
	}
	remaining := time.Until(deadline)
	if remaining < 0 {
		remaining = 0
	}
	if rt == nil || rt.LeaseStore() == nil {
		return "", fmt.Errorf("peer deadline requires lease store")
	}
	now, err := rt.LeaseStore().Now(ctx)
	if err != nil {
		return "", fmt.Errorf("peer deadline server time: %w", err)
	}
	return now.Add(remaining).UTC().Format(time.RFC3339Nano), nil
}

func ContextWithPeerDeadline(ctx context.Context, deadline string, fallback time.Duration, stores ...*s3store.Store) (context.Context, context.CancelFunc, error) {
	if deadline != "" {
		parsed, err := time.Parse(time.RFC3339Nano, deadline)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid peer deadline %q: %w", deadline, err)
		}
		now := time.Now().UTC()
		if len(stores) > 0 {
			if stores[0] == nil {
				return nil, nil, fmt.Errorf("peer deadline requires lease store")
			}
			serverNow, nowErr := stores[0].Now(ctx)
			if nowErr != nil {
				return nil, nil, fmt.Errorf("peer deadline server time: %w", nowErr)
			}
			now = serverNow
		}
		if !parsed.After(now) {
			return nil, nil, fmt.Errorf("peer deadline %s already expired", deadline)
		}
		remaining := parsed.Sub(now)
		if existing, ok := ctx.Deadline(); ok {
			if localRemaining := time.Until(existing); localRemaining < remaining {
				remaining = localRemaining
			}
		}
		if remaining <= 0 {
			return nil, nil, fmt.Errorf("peer deadline %s already expired", deadline)
		}
		child, cancel := context.WithTimeout(ctx, remaining)
		return child, cancel, nil
	}
	child, cancel := context.WithTimeout(ctx, fallback)
	return child, cancel, nil
}

func PeerCommandTimeout(ctx context.Context, fallback time.Duration) time.Duration {
	timeout := fallback
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return time.Second
		}
		if remaining < timeout {
			timeout = remaining
		}
	}
	return timeout
}

func PeerLeaseSnapshot(ctx context.Context, rt *Runtime, lease *s3store.Lease) (PeerLease, error) {
	if lease == nil {
		return PeerLease{}, fmt.Errorf("lease handle is required")
	}
	if err := lease.Verify(ctx); err != nil {
		return PeerLease{}, err
	}
	info, etag, err := s3store.LoadLease(ctx, rt.LeaseStore())
	if err != nil {
		return PeerLease{}, fmt.Errorf("read lease: %w", err)
	}
	if info == nil || info.Owner != lease.Owner || info.RunID != lease.RunID {
		return PeerLease{}, s3store.ErrLeaseLost
	}
	deadline, err := PeerDeadline(ctx, rt)
	if err != nil {
		return PeerLease{}, err
	}
	return PeerLease{
		Owner: lease.Owner, RunID: lease.RunID, ETag: etag,
		Generation: info.EffectiveGeneration(), ExpiresAt: info.ExpiresAt, Deadline: deadline,
	}, nil
}

func VerifyPeerLeaseFresh(ctx context.Context, rt *Runtime, lease PeerLease) error {
	verifyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), FailureWriteTimeout)
	defer cancel()
	return VerifyPeerLease(verifyCtx, rt, lease)
}

// PeerLeaseWatchInterval returns how often a peer polls the coordinator lease.
func PeerLeaseWatchInterval(rt *Runtime) time.Duration {
	interval := peerLeaseTTL(rt) / 6
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	return interval
}

func peerLeaseTTL(rt *Runtime) time.Duration {
	if rt == nil || rt.Config == nil {
		return 15 * time.Minute
	}
	return LeaseTTL(rt.Config)
}

// WatchPeerLease returns an operation context that is canceled when the
// coordinator lease is lost, is within a third of its TTL of expiry, or the
// peer deadline passes. The returned stop function ends the watcher.
func WatchPeerLease(ctx context.Context, rt *Runtime, lease PeerLease) (context.Context, context.CancelFunc) {
	operationCtx, cancel := context.WithCancel(ctx)
	if rt == nil || rt.LeaseStore() == nil {
		return operationCtx, cancel
	}
	watcher := newPeerLeaseWatcher(rt, lease, cancel)
	go watcher.run(operationCtx)
	return operationCtx, cancel
}

type peerLeaseWatcher struct {
	rt            *Runtime
	lease         PeerLease
	cancel        context.CancelFunc
	ttl           time.Duration
	interval      time.Duration
	lastExpiresAt time.Time
	deadline      time.Time
	serverNow     time.Time
	serverNowAt   time.Time
}

func newPeerLeaseWatcher(rt *Runtime, lease PeerLease, cancel context.CancelFunc) *peerLeaseWatcher {
	ttl := peerLeaseTTL(rt)
	watcher := &peerLeaseWatcher{rt: rt, lease: lease, cancel: cancel, ttl: ttl, interval: PeerLeaseWatchInterval(rt)}
	if expires, err := time.Parse(time.RFC3339Nano, lease.ExpiresAt); err == nil {
		watcher.lastExpiresAt = expires
	}
	if deadline, err := time.Parse(time.RFC3339Nano, lease.Deadline); err == nil {
		watcher.deadline = deadline
	}
	return watcher
}

func (w *peerLeaseWatcher) run(ctx context.Context) {
	backoff := w.interval
	for ctx.Err() == nil {
		delay, stop := w.poll(ctx, &backoff)
		if stop {
			return
		}
		delay = w.clampWaitDelay(ctx, delay)
		if !waitPeerLeaseInterval(ctx, delay) {
			return
		}
	}
}

func (w *peerLeaseWatcher) clampWaitDelay(ctx context.Context, delay time.Duration) time.Duration {
	now, _ := w.currentServerNow(ctx)
	if !w.deadline.IsZero() {
		if remaining := w.deadline.Sub(now); remaining < delay {
			delay = remaining
		}
	}
	if !w.lastExpiresAt.IsZero() {
		if remaining := w.lastExpiresAt.Add(-w.ttl / 3).Sub(now); remaining < delay {
			delay = remaining
		}
	}
	if delay <= 0 {
		return min(w.interval, 100*time.Millisecond)
	}
	return delay
}

func (w *peerLeaseWatcher) poll(ctx context.Context, backoff *time.Duration) (time.Duration, bool) {
	now, _ := w.currentServerNow(ctx)
	if w.expiredOrNearExpiry(now) {
		w.cancel()
		return 0, true
	}
	info, etag, loadErr := s3store.LoadLease(ctx, w.rt.LeaseStore())
	if loadErr != nil {
		return w.handleLeaseLoadError(ctx, loadErr, backoff)
	}
	*backoff = w.interval
	if w.leaseLost(info, etag) || w.recordLeaseExpiry(info) {
		w.cancel()
		return 0, true
	}
	now, _ = w.currentServerNow(ctx)
	if w.expiredOrNearExpiry(now) {
		w.cancel()
		return 0, true
	}
	return w.interval, false
}

func (w *peerLeaseWatcher) handleLeaseLoadError(ctx context.Context, err error, backoff *time.Duration) (time.Duration, bool) {
	if ctx.Err() != nil {
		return 0, true
	}
	if errors.Is(err, s3store.ErrLeaseLost) || errors.Is(err, s3store.ErrPrecondition) {
		w.cancel()
		return 0, true
	}
	delay := *backoff
	*backoff = min(*backoff*2, w.interval*2)
	return delay, false
}

func (w *peerLeaseWatcher) currentServerNow(ctx context.Context) (time.Time, error) {
	now, err := w.rt.LeaseStore().Now(ctx)
	if err == nil {
		w.serverNow = now
		w.serverNowAt = time.Now()
		return now, nil
	}
	if w.serverNow.IsZero() {
		return time.Now().UTC(), err
	}
	return w.serverNow.Add(time.Since(w.serverNowAt)).UTC(), err
}

func (w *peerLeaseWatcher) leaseLost(info *s3store.LeaseInfo, etag string) bool {
	if info == nil || info.Owner != w.lease.Owner || info.RunID != w.lease.RunID {
		return true
	}
	if w.lease.Generation > 0 {
		return info.EffectiveGeneration() != w.lease.Generation
	}
	return w.lease.ETag != "" && etag != w.lease.ETag
}

func (w *peerLeaseWatcher) recordLeaseExpiry(info *s3store.LeaseInfo) bool {
	expires, err := time.Parse(time.RFC3339Nano, info.ExpiresAt)
	if err != nil {
		return true
	}
	w.lastExpiresAt = expires
	return false
}

func (w *peerLeaseWatcher) expiredOrNearExpiry(now time.Time) bool {
	if !w.deadline.IsZero() && !now.Before(w.deadline) {
		return true
	}
	if w.lastExpiresAt.IsZero() {
		return false
	}
	return !w.lastExpiresAt.After(now.Add(w.ttl / 3))
}

func waitPeerLeaseInterval(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func VerifyPeerLease(ctx context.Context, rt *Runtime, lease PeerLease) error {
	if lease.Owner == "" || lease.RunID == "" || lease.ETag == "" {
		return fmt.Errorf("peer request is missing lease ownership")
	}
	if rt.LeaseStore() == nil {
		return fmt.Errorf("peer S3 store unavailable for lease verification")
	}
	now, err := rt.LeaseStore().Now(ctx)
	if err != nil {
		return fmt.Errorf("peer lease server time: %w", err)
	}
	if lease.Deadline != "" {
		deadline, err := time.Parse(time.RFC3339Nano, lease.Deadline)
		if err != nil {
			return fmt.Errorf("invalid peer deadline: %w", err)
		}
		if !now.Before(deadline) {
			return fmt.Errorf("peer deadline exceeded: %w", s3store.ErrLeaseLost)
		}
	}
	info, etag, err := s3store.LoadLease(ctx, rt.LeaseStore())
	if err != nil {
		return fmt.Errorf("read lease: %w", err)
	}
	if info == nil || info.Owner != lease.Owner || info.RunID != lease.RunID {
		return s3store.ErrLeaseLost
	}
	expires, err := time.Parse(time.RFC3339Nano, info.ExpiresAt)
	if err != nil || !expires.After(now) {
		return s3store.ErrLeaseLost
	}
	if lease.Generation > 0 {
		if info.EffectiveGeneration() != lease.Generation {
			return fmt.Errorf("%w: lease generation changed", s3store.ErrLeaseLost)
		}
		return nil
	}
	if etag != lease.ETag {
		return fmt.Errorf("%w: lease ETag changed", s3store.ErrLeaseLost)
	}
	return nil
}
