package s3store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const LeaseKey = "locks/lease.json"

func formatLeaseTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseLeaseTime(value string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, value)
}

var (
	ErrLeaseHeld = errors.New("lease is held")
	ErrLeaseLost = errors.New("lease ownership lost")
)

const maxLeaseExpiryHorizon = 24 * time.Hour

// leaseExpiryLimit returns the latest accepted lease expiry:
// min(heartbeat_at + 24h, now + 24h).
func leaseExpiryLimit(heartbeatAt, now time.Time) time.Time {
	limit := now.Add(maxLeaseExpiryHorizon)
	if fromHeartbeat := heartbeatAt.Add(maxLeaseExpiryHorizon); fromHeartbeat.Before(limit) {
		limit = fromHeartbeat
	}
	return limit
}

// leaseExpiryFor returns the expiry to persist for a lease heartbeated at now
// with ttl, capped at the maximum accepted horizon.
func leaseExpiryFor(now time.Time, ttl time.Duration) time.Time {
	expiresAt := now.Add(ttl)
	if limit := leaseExpiryLimit(now, now); expiresAt.After(limit) {
		return limit
	}
	return expiresAt
}

// cappedLeaseExpiry parses expires_at and clamps far-future values to
// min(heartbeat_at + 24h, now + 24h). A missing or malformed heartbeat_at is
// treated as now so a corrupted field cannot block acquisition.
func cappedLeaseExpiry(info LeaseInfo, now time.Time) (time.Time, bool, error) {
	expiresAt, err := parseLeaseTime(info.ExpiresAt)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("invalid lease expires_at: %w", err)
	}
	heartbeatAt := now
	if info.HeartbeatAt != "" {
		if parsed, heartbeatErr := parseLeaseTime(info.HeartbeatAt); heartbeatErr == nil {
			heartbeatAt = parsed
		}
	}
	limit := leaseExpiryLimit(heartbeatAt, now)
	if expiresAt.After(limit) {
		return limit, true, nil
	}
	return expiresAt, false, nil
}

// LeaseInfo is the persisted lease object.
type LeaseInfo struct {
	Schema      int    `json:"schema"`
	Project     string `json:"project"`
	Env         string `json:"env"`
	Owner       string `json:"owner"`
	RunID       string `json:"run_id"`
	Operation   string `json:"operation"`
	Generation  int64  `json:"generation,omitempty"`
	AcquiredAt  string `json:"acquired_at"`
	HeartbeatAt string `json:"heartbeat_at"`
	ExpiresAt   string `json:"expires_at"`
	TTLSeconds  int    `json:"ttl_seconds"`
	Released    bool   `json:"released,omitempty"`
	ReleasedAt  string `json:"released_at,omitempty"`
}

// EffectiveGeneration returns the monotonic lease generation, treating legacy
// leases without a generation field as generation 1.
func (i LeaseInfo) EffectiveGeneration() int64 {
	if i.Generation <= 0 {
		return 1
	}
	return i.Generation
}

func validateActiveLeaseIdentity(info LeaseInfo) error {
	if info.Schema != 1 {
		return fmt.Errorf("malformed lease schema %d", info.Schema)
	}
	if strings.TrimSpace(info.Owner) == "" || strings.TrimSpace(info.RunID) == "" || strings.TrimSpace(info.Operation) == "" {
		return fmt.Errorf("malformed lease: owner, run_id, and operation are required")
	}
	return nil
}

// Lease holds a project-wide S3 lease with ETag fencing.
type Lease struct {
	store     *Store
	Project   string
	Env       string
	Owner     string
	RunID     string
	Operation string
	TTL       time.Duration

	stateMu         sync.Mutex
	opMu            sync.Mutex
	etag            string
	generation      int64
	parentCtx       context.Context
	cancel          context.CancelFunc
	operationCancel context.CancelFunc
	expiresAt       time.Time
	cleanupMargin   bool
	lastServerNow   time.Time
	lastServerNowAt time.Time
	done            chan struct{}
	hbErr           error
}

// IsLeaseLost reports whether err proves lease ownership was lost: sentinel
// lease loss, precondition failure, takeover/ETag change, or expiry.
func IsLeaseLost(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrLeaseLost) || errors.Is(err, ErrPrecondition)
}

// NewOwner returns a unique lease owner string.
func NewOwner(identity string) string {
	random := make([]byte, 4)
	if _, err := rand.Read(random); err != nil {
		return fmt.Sprintf("%s-%d", identity, time.Now().UnixNano())
	}
	return fmt.Sprintf("%s-%s", identity, hex.EncodeToString(random))
}

// AcquireLease acquires the project lease using If-None-Match:* or expired takeover via If-Match.
func AcquireLease(ctx context.Context, store *Store, project, env, owner, runID, operation string, ttl time.Duration) (*Lease, error) {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	now, err := store.Now(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire lease server time: %w", err)
	}
	data, expiresAt, err := newLeasePayload(project, env, owner, runID, operation, now, ttl, 1)
	if err != nil {
		return nil, err
	}

	etag, err := store.PutConditional(ctx, LeaseKey, data, "application/json", "*", "")
	if err == nil {
		return newLease(store, project, env, owner, runID, operation, ttl, etag, expiresAt, 1, now), nil
	}
	if !errors.Is(err, ErrPrecondition) {
		return adoptLeaseOrError(ctx, store, project, env, owner, runID, operation, ttl, fmt.Errorf("acquire lease: %w", err))
	}
	return takeOverExpiredLease(ctx, store, project, env, owner, runID, operation, ttl)
}

func newLeasePayload(project, env, owner, runID, operation string, now time.Time, ttl time.Duration, generation int64) ([]byte, time.Time, error) {
	expiresAt := leaseExpiryFor(now, ttl)
	info := LeaseInfo{
		Schema: 1, Project: project, Env: env, Owner: owner, RunID: runID, Operation: operation,
		Generation: generation,
		AcquiredAt: formatLeaseTime(now), HeartbeatAt: formatLeaseTime(now),
		ExpiresAt: formatLeaseTime(expiresAt), TTLSeconds: int(expiresAt.Sub(now).Seconds()),
	}
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return nil, time.Time{}, err
	}
	return append(data, '\n'), expiresAt, nil
}

func newLease(store *Store, project, env, owner, runID, operation string, ttl time.Duration, etag string, expiresAt time.Time, generation int64, now time.Time) *Lease {
	lease := &Lease{
		store: store, Project: project, Env: env, Owner: owner, RunID: runID,
		Operation: operation, TTL: ttl, etag: etag, expiresAt: expiresAt, generation: generation,
	}
	lease.seedClock(now)
	return lease
}

func (l *Lease) seedClock(now time.Time) {
	if now.IsZero() {
		return
	}
	l.stateMu.Lock()
	l.lastServerNow = now.UTC()
	l.lastServerNowAt = time.Now()
	l.stateMu.Unlock()
}

// leaseNow returns S3-anchored server time, falling back to the last successful
// anchor plus monotonic elapsed time during transient HEAD failures.
func (l *Lease) leaseNow(ctx context.Context) (time.Time, error) {
	now, err := l.store.Now(ctx)
	if err == nil {
		l.stateMu.Lock()
		l.lastServerNow = now
		l.lastServerNowAt = time.Now()
		l.stateMu.Unlock()
		return now, nil
	}
	l.stateMu.Lock()
	anchor := l.lastServerNow
	anchorAt := l.lastServerNowAt
	l.stateMu.Unlock()
	if anchor.IsZero() || anchorAt.IsZero() {
		return time.Time{}, err
	}
	return anchor.Add(time.Since(anchorAt)).UTC(), nil
}

func adoptLeaseOrError(ctx context.Context, store *Store, project, env, owner, runID, operation string, ttl time.Duration, originalErr error) (*Lease, error) {
	adopted, adoptErr := adoptOwnedLease(ctx, store, project, env, owner, runID, operation, ttl)
	if adopted != nil {
		return adopted, nil
	}
	if adoptErr != nil {
		return nil, adoptErr
	}
	return nil, originalErr
}

const leaseTakeoverAttempts = 3

func takeOverExpiredLease(ctx context.Context, store *Store, project, env, owner, runID, operation string, ttl time.Duration) (*Lease, error) {
	for range leaseTakeoverAttempts {
		lease, retry, err := attemptTakeOverExpiredLease(ctx, store, project, env, owner, runID, operation, ttl)
		if err != nil || !retry {
			return lease, err
		}
	}
	return nil, fmt.Errorf("acquire lease: contention retry needed")
}

func attemptTakeOverExpiredLease(ctx context.Context, store *Store, project, env, owner, runID, operation string, ttl time.Duration) (*Lease, bool, error) {
	now, nowErr := store.Now(ctx)
	if nowErr != nil {
		return nil, false, fmt.Errorf("acquire lease server time: %w", nowErr)
	}
	existingData, existingETag, getErr := store.Get(ctx, LeaseKey)
	if getErr != nil {
		if errors.Is(getErr, ErrNotFound) {
			return retryLeaseCreateAfterDisappearance(ctx, store, project, env, owner, runID, operation, ttl)
		}
		return nil, false, fmt.Errorf("read existing lease: %w", getErr)
	}
	var existing LeaseInfo
	if unmarshalErr := json.Unmarshal(existingData, &existing); unmarshalErr != nil {
		return nil, false, fmt.Errorf("decode existing lease: %w", unmarshalErr)
	}
	if !existing.Released {
		if identityErr := validateActiveLeaseIdentity(existing); identityErr != nil {
			return nil, false, identityErr
		}
	}
	expiresAt, _, parseErr := cappedLeaseExpiry(existing, now)
	if parseErr != nil {
		return nil, false, fmt.Errorf("existing lease has invalid expires_at: %w", parseErr)
	}
	if !existing.Released && expiresAt.After(now) {
		return nil, false, fmt.Errorf("%w by %q until %s", ErrLeaseHeld, existing.Owner, formatLeaseTime(expiresAt))
	}
	nextGeneration := existing.EffectiveGeneration() + 1
	proposedData, proposedExpiresAt, payloadErr := newLeasePayload(project, env, owner, runID, operation, now, ttl, nextGeneration)
	if payloadErr != nil {
		return nil, false, payloadErr
	}
	takeoverETag, takeoverErr := store.PutConditional(ctx, LeaseKey, proposedData, "application/json", "", existingETag)
	if takeoverErr != nil {
		if errors.Is(takeoverErr, ErrPrecondition) {
			return nil, false, fmt.Errorf("%w: lease changed during takeover", ErrLeaseHeld)
		}
		adopted, adoptErr := adoptLeaseOrError(ctx, store, project, env, owner, runID, operation, ttl, fmt.Errorf("take over expired lease: %w", takeoverErr))
		return adopted, false, adoptErr
	}
	return newLease(store, project, env, owner, runID, operation, ttl, takeoverETag, proposedExpiresAt, nextGeneration, now), false, nil
}

func retryLeaseCreateAfterDisappearance(ctx context.Context, store *Store, project, env, owner, runID, operation string, ttl time.Duration) (*Lease, bool, error) {
	now, nowErr := store.Now(ctx)
	if nowErr != nil {
		return nil, false, nowErr
	}
	data, expiresAt, payloadErr := newLeasePayload(project, env, owner, runID, operation, now, ttl, 1)
	if payloadErr != nil {
		return nil, false, payloadErr
	}
	createdETag, createErr := store.PutConditional(ctx, LeaseKey, data, "application/json", "*", "")
	if createErr == nil {
		return newLease(store, project, env, owner, runID, operation, ttl, createdETag, expiresAt, 1, now), false, nil
	}
	if errors.Is(createErr, ErrPrecondition) {
		return nil, true, nil
	}
	adopted, adoptErr := adoptLeaseOrError(ctx, store, project, env, owner, runID, operation, ttl, fmt.Errorf("acquire lease: %w", createErr))
	return adopted, false, adoptErr
}

func adoptOwnedLease(ctx context.Context, store *Store, project, env, owner, runID, operation string, ttl time.Duration) (*Lease, error) {
	info, etag, err := LoadLease(ctx, store)
	if err != nil {
		return nil, fmt.Errorf("read lease after ambiguous write: %w", err)
	}
	if info == nil || info.Owner != owner || info.RunID != runID || etag == "" {
		return nil, nil
	}
	now, nowErr := store.Now(ctx)
	if nowErr != nil {
		return nil, nil
	}
	expiresAt, _, parseErr := cappedLeaseExpiry(*info, now)
	if parseErr != nil || !expiresAt.After(now) {
		return nil, nil
	}
	return newLease(store, project, env, owner, runID, operation, ttl, etag, expiresAt, info.EffectiveGeneration(), now), nil
}

// LoadOwnedLease loads the lease only when it is owned by owner/runID. It
// returns ErrLeaseLost when the lease is absent or owned by another run, and
// returns an expired own lease so detached cleanup can fence state writes and release it.
func LoadOwnedLease(ctx context.Context, store *Store, owner, runID string) (*LeaseInfo, string, error) {
	if store == nil {
		return nil, "", fmt.Errorf("load owned lease: store is required: %w", ErrLeaseLost)
	}
	if strings.TrimSpace(owner) == "" || strings.TrimSpace(runID) == "" {
		return nil, "", fmt.Errorf("load owned lease: owner and run_id are required: %w", ErrLeaseLost)
	}
	info, etag, err := LoadLease(ctx, store)
	if err != nil {
		return nil, "", err
	}
	if info == nil || etag == "" || info.Owner != owner || info.RunID != runID {
		return nil, "", ErrLeaseLost
	}
	return info, etag, nil
}

// LoadLease reads the current active lease, returning nil when absent or when
// the object is a released:true tombstone awaiting If-Match takeover.
func LoadLease(ctx context.Context, store *Store) (*LeaseInfo, string, error) {
	data, etag, err := store.Get(ctx, LeaseKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, "", nil
		}
		return nil, "", err
	}
	var info LeaseInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, etag, fmt.Errorf("decode lease: %w", err)
	}
	if info.Released {
		return nil, "", nil
	}
	if identityErr := validateActiveLeaseIdentity(info); identityErr != nil {
		return nil, etag, identityErr
	}
	now, nowErr := store.Now(ctx)
	if nowErr != nil {
		return nil, etag, nowErr
	}
	expiresAt, capped, expiryErr := cappedLeaseExpiry(info, now)
	if expiryErr != nil {
		return nil, etag, expiryErr
	}
	if capped {
		info.ExpiresAt = formatLeaseTime(expiresAt)
	}
	return &info, etag, nil
}

// Heartbeat renews the lease with an If-Match on the current ETag.
func (l *Lease) Heartbeat(ctx context.Context) error {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	info, etag, err := l.verifyCurrent(ctx)
	if err != nil {
		return err
	}
	now, nowErr := l.store.Now(ctx)
	if nowErr != nil {
		return nowErr
	}
	expiresAt := leaseExpiryFor(now, l.TTL)
	info.Generation = info.EffectiveGeneration()
	info.HeartbeatAt = formatLeaseTime(now)
	info.ExpiresAt = formatLeaseTime(expiresAt)
	info.TTLSeconds = int(expiresAt.Sub(now).Seconds())
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	newETag, err := l.store.PutConditional(ctx, LeaseKey, data, "application/json", "", etag)
	if err != nil {
		adoptedETag, lost, adoptErr := l.adoptAfterAmbiguousWrite(ctx, info.HeartbeatAt, info.ExpiresAt)
		if adoptErr != nil {
			return fmt.Errorf("renew lease: %w", adoptErr)
		}
		if adoptedETag != "" {
			l.setETag(adoptedETag)
			l.setExpiresAt(expiresAt)
			return nil
		}
		if lost || errors.Is(err, ErrPrecondition) {
			return ErrLeaseLost
		}
		return fmt.Errorf("renew lease: %w", err)
	}
	l.setETag(newETag)
	l.setExpiresAt(expiresAt)
	return nil
}

func (l *Lease) snapshotETag() string {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	return l.etag
}

func (l *Lease) setETag(etag string) {
	l.stateMu.Lock()
	l.etag = etag
	l.stateMu.Unlock()
}

func (l *Lease) setExpiresAt(expiresAt time.Time) {
	l.stateMu.Lock()
	l.expiresAt = expiresAt
	l.stateMu.Unlock()
}

func (l *Lease) expiresAtSnapshot() time.Time {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	return l.expiresAt
}

func (l *Lease) adoptAfterAmbiguousWrite(ctx context.Context, heartbeatAt, expiresAt string) (string, bool, error) {
	info, etag, err := LoadLease(ctx, l.store)
	if err != nil {
		return "", false, err
	}
	if info == nil || info.Owner != l.Owner || info.RunID != l.RunID || etag == "" {
		return "", true, nil
	}
	now, nowErr := l.store.Now(ctx)
	if nowErr != nil {
		return "", false, nowErr
	}
	parsed, _, parseErr := cappedLeaseExpiry(*info, now)
	if parseErr != nil || !parsed.After(now) {
		return "", true, nil
	}
	if info.HeartbeatAt == heartbeatAt && info.ExpiresAt == expiresAt {
		return etag, false, nil
	}
	return "", false, nil
}

// Verify checks ownership, ETag, and expiry before a fenced action.
func (l *Lease) Verify(ctx context.Context) error {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	_, _, err := l.verifyCurrent(ctx)
	return err
}

func (l *Lease) verifyCurrent(ctx context.Context) (LeaseInfo, string, error) {
	expectedETag := l.snapshotETag()
	data, etag, err := l.store.Get(ctx, LeaseKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return LeaseInfo{}, "", ErrLeaseLost
		}
		return LeaseInfo{}, "", fmt.Errorf("read lease: %w", err)
	}
	if etag != expectedETag {
		return LeaseInfo{}, "", ErrLeaseLost
	}
	var info LeaseInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return LeaseInfo{}, "", fmt.Errorf("decode lease: %w", err)
	}
	if info.Released {
		return LeaseInfo{}, "", ErrLeaseLost
	}
	if identityErr := validateActiveLeaseIdentity(info); identityErr != nil {
		return LeaseInfo{}, "", fmt.Errorf("%w: %v", ErrLeaseLost, identityErr)
	}
	if info.Owner != l.Owner || info.RunID != l.RunID {
		return LeaseInfo{}, "", ErrLeaseLost
	}
	if l.generation > 0 && info.EffectiveGeneration() != l.generation {
		return LeaseInfo{}, "", fmt.Errorf("%w: lease generation changed", ErrLeaseLost)
	}
	now, nowErr := l.store.Now(ctx)
	if nowErr != nil {
		return LeaseInfo{}, "", nowErr
	}
	expiresAt, _, err := cappedLeaseExpiry(info, now)
	if err != nil {
		return LeaseInfo{}, "", fmt.Errorf("invalid lease expires_at: %w", err)
	}
	if !expiresAt.After(now) {
		return LeaseInfo{}, "", fmt.Errorf("%w: lease expired", ErrLeaseLost)
	}
	l.setExpiresAt(expiresAt)
	return info, etag, nil
}

// Release verifies ownership and writes a released:true lease tombstone with
// conditional PutObject If-Match.
func (l *Lease) Release(ctx context.Context) error {
	l.stopHeartbeat(false)
	l.opMu.Lock()
	defer l.opMu.Unlock()
	defer l.releaseOperationContext()
	expectedETag := l.snapshotETag()
	if expectedETag == "" {
		return ErrLeaseLost
	}
	info, currentETag, err := l.verifiedReleaseTarget(ctx, expectedETag)
	if err != nil {
		return err
	}
	releasedData, marshalErr := releasedLeaseData(ctx, l.store, info)
	if marshalErr != nil {
		return fmt.Errorf("release lease: %w", marshalErr)
	}
	if _, err = l.store.PutConditional(ctx, LeaseKey, releasedData, "application/json", "", currentETag); err != nil {
		return l.handleReleasePutError(ctx, err)
	}
	l.setETag("")
	return nil
}

func (l *Lease) verifiedReleaseTarget(ctx context.Context, expectedETag string) (LeaseInfo, string, error) {
	info, currentETag, err := LoadLease(ctx, l.store)
	if err != nil {
		return LeaseInfo{}, "", err
	}
	if info == nil || info.Owner != l.Owner || info.RunID != l.RunID {
		return LeaseInfo{}, "", ErrLeaseLost
	}
	if currentETag != expectedETag {
		return LeaseInfo{}, "", fmt.Errorf("%w: lease ETag changed", ErrLeaseLost)
	}
	if l.generation > 0 && info.EffectiveGeneration() != l.generation {
		return LeaseInfo{}, "", fmt.Errorf("%w: lease generation changed", ErrLeaseLost)
	}
	if currentETag == "" {
		return LeaseInfo{}, "", fmt.Errorf("release lease: missing current ETag")
	}
	return *info, currentETag, nil
}

func (l *Lease) handleReleasePutError(ctx context.Context, err error) error {
	if errors.Is(err, ErrPrecondition) || errors.Is(err, ErrNotFound) {
		return ErrLeaseLost
	}
	current, _, loadErr := LoadLease(ctx, l.store)
	if loadErr != nil {
		return fmt.Errorf("release lease: %w", err)
	}
	if current == nil {
		return nil
	}
	if current.Owner != l.Owner || current.RunID != l.RunID {
		return ErrLeaseLost
	}
	return fmt.Errorf("release lease: %w", err)
}

func releasedLeaseData(ctx context.Context, store *Store, info LeaseInfo) ([]byte, error) {
	now, err := store.Now(ctx)
	if err != nil {
		return nil, err
	}
	released := LeaseInfo{
		Schema:     info.Schema,
		Project:    info.Project,
		Env:        info.Env,
		Generation: info.EffectiveGeneration(),
		ExpiresAt:  info.ExpiresAt,
		Released:   true,
		ReleasedAt: formatLeaseTime(now),
	}
	data, err := json.MarshalIndent(released, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// StartHeartbeat launches background renewal at TTL/3 and returns a context canceled on renewal failure.
func (l *Lease) StartHeartbeat(parent context.Context) context.Context {
	interval := l.TTL / 3
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	return l.StartHeartbeatWithInterval(parent, interval)
}

// StartCleanupHeartbeat starts renewal for detached cleanup with a smaller
// expiry margin of min(TTL/6, remaining/2), so an adopted lease near the
// normal TTL/3 cancellation boundary still has a usable cleanup window.
func (l *Lease) StartCleanupHeartbeat(parent context.Context) context.Context {
	l.stateMu.Lock()
	l.cleanupMargin = true
	l.stateMu.Unlock()
	return l.StartHeartbeat(parent)
}

// StartHeartbeatWithInterval launches background renewal at the given interval.
func (l *Lease) StartHeartbeatWithInterval(parent context.Context, interval time.Duration) context.Context {
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	operationCtx, operationCancel := context.WithCancel(parent)
	heartbeatCtx, heartbeatCancel := context.WithCancel(parent)
	l.stateMu.Lock()
	l.parentCtx = parent
	l.cancel = heartbeatCancel
	l.operationCancel = operationCancel
	l.hbErr = nil
	l.done = make(chan struct{})
	done := l.done
	l.stateMu.Unlock()
	go l.runHeartbeat(heartbeatCtx, heartbeatCancel, operationCancel, interval, done)
	return operationCtx
}

// ParentContext returns the signal-bound context passed to StartHeartbeat,
// retained after StopHeartbeat so detached cleanup still observes cancellation.
func (l *Lease) ParentContext() context.Context {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	return l.parentCtx
}

type heartbeatTicker interface {
	C() <-chan time.Time
	Stop()
}

type realHeartbeatTicker struct {
	ticker *time.Ticker
}

func (t realHeartbeatTicker) C() <-chan time.Time { return t.ticker.C }
func (t realHeartbeatTicker) Stop()               { t.ticker.Stop() }

var newHeartbeatTicker = func(interval time.Duration) heartbeatTicker {
	return realHeartbeatTicker{ticker: time.NewTicker(interval)}
}

var heartbeatBackoff = sleepHeartbeatBackoff

func (l *Lease) runHeartbeat(ctx context.Context, heartbeatCancel, operationCancel context.CancelFunc, interval time.Duration, done chan struct{}) {
	defer close(done)
	ticker := newHeartbeatTicker(interval)
	defer ticker.Stop()
	for {
		stopWatchdog, err := l.startExpiryWatchdog(ctx, heartbeatCancel, operationCancel)
		if err != nil {
			l.failHeartbeat(operationCancel, err)
			return
		}
		select {
		case <-ctx.Done():
			stopWatchdog()
			return
		case <-ticker.C():
		}
		ok := l.heartbeatWithRetry(ctx, operationCancel, interval)
		stopWatchdog()
		if !ok {
			return
		}
	}
}

func (l *Lease) startExpiryWatchdog(ctx context.Context, heartbeatCancel, operationCancel context.CancelFunc) (func(), error) {
	delay, err := l.expiryWatchdogDelay(ctx)
	if err != nil {
		return nil, err
	}
	if delay < 0 {
		delay = 0
	}
	armedExpiresAt := l.expiresAtSnapshot()
	timer := time.NewTimer(delay)
	stopped := make(chan struct{})
	var once sync.Once
	go func() {
		defer timer.Stop()
		select {
		case <-timer.C:
			if current := l.expiresAtSnapshot(); current.IsZero() || current.Equal(armedExpiresAt) {
				l.failHeartbeat(operationCancel, ErrLeaseLost)
				heartbeatCancel()
			}
		case <-ctx.Done():
		case <-stopped:
		}
	}()
	return func() { once.Do(func() { close(stopped) }) }, nil
}

func (l *Lease) expiryWatchdogDelay(ctx context.Context) (time.Duration, error) {
	now, err := l.leaseNow(ctx)
	if err != nil {
		return 0, err
	}
	expiresAt := l.expiresAtSnapshot()
	if expiresAt.IsZero() {
		expiresAt = now.Add(l.TTL)
	}
	remaining := expiresAt.Sub(now)
	return remaining - l.expiryMargin(remaining), nil
}

func (l *Lease) expiryMargin(remaining time.Duration) time.Duration {
	l.stateMu.Lock()
	cleanup := l.cleanupMargin
	l.stateMu.Unlock()
	if !cleanup {
		return l.TTL / 3
	}
	margin := l.TTL / 6
	if half := remaining / 2; half < margin {
		margin = half
	}
	if margin < 0 {
		margin = 0
	}
	return margin
}

func (l *Lease) heartbeatWithRetry(ctx context.Context, operationCancel context.CancelFunc, interval time.Duration) bool {
	backoff := l.initialHeartbeatBackoff(interval)
	for {
		remaining, remainingErr := l.heartbeatRemaining(ctx)
		if remainingErr != nil {
			l.failHeartbeat(operationCancel, remainingErr)
			return false
		}
		if remaining <= 0 {
			l.failHeartbeat(operationCancel, ErrLeaseLost)
			return false
		}
		attemptCtx, attemptCancel := context.WithTimeout(ctx, l.heartbeatAttemptTimeout(remaining))
		err := l.Heartbeat(attemptCtx)
		attemptCancel()
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		if errors.Is(err, ErrLeaseLost) || errors.Is(err, ErrPrecondition) {
			l.failHeartbeat(operationCancel, err)
			return false
		}
		remaining, remainingErr = l.heartbeatRemaining(ctx)
		if remainingErr != nil {
			l.failHeartbeat(operationCancel, remainingErr)
			return false
		}
		if remaining <= 0 {
			l.failHeartbeat(operationCancel, err)
			return false
		}
		if !heartbeatBackoff(ctx, min(backoff, remaining)) {
			return false
		}
		backoff = min(backoff*2, l.maxHeartbeatBackoff())
	}
}

func (l *Lease) heartbeatRemaining(ctx context.Context) (time.Duration, error) {
	now, err := l.leaseNow(ctx)
	if err != nil {
		return 0, err
	}
	expiresAt := l.expiresAtSnapshot()
	if expiresAt.IsZero() {
		expiresAt = now.Add(l.TTL)
	}
	remaining := expiresAt.Sub(now)
	return remaining - l.expiryMargin(remaining), nil
}

func (l *Lease) heartbeatAttemptTimeout(remaining time.Duration) time.Duration {
	timeout := l.TTL / 6
	if remaining < timeout {
		timeout = remaining
	}
	if timeout < 5*time.Second {
		timeout = 5 * time.Second
	}
	return timeout
}

func (l *Lease) failHeartbeat(operationCancel context.CancelFunc, err error) {
	l.recordHeartbeatError(err)
	operationCancel()
}

func sleepHeartbeatBackoff(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (l *Lease) initialHeartbeatBackoff(interval time.Duration) time.Duration {
	backoff := interval
	if backoff > time.Second {
		backoff = time.Second
	}
	if backoff < 10*time.Millisecond {
		backoff = 10 * time.Millisecond
	}
	return backoff
}

func (l *Lease) maxHeartbeatBackoff() time.Duration {
	maxBackoff := l.TTL / 6
	if maxBackoff > 30*time.Second {
		maxBackoff = 30 * time.Second
	}
	if maxBackoff < 10*time.Millisecond {
		maxBackoff = 10 * time.Millisecond
	}
	return maxBackoff
}

func (l *Lease) releaseOperationContext() {
	l.stateMu.Lock()
	cancel := l.operationCancel
	l.operationCancel = nil
	l.stateMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (l *Lease) recordHeartbeatError(err error) {
	if !errors.Is(err, ErrLeaseLost) {
		err = fmt.Errorf("heartbeat: %w", err)
	}
	l.stateMu.Lock()
	if l.hbErr == nil {
		l.hbErr = err
	}
	l.stateMu.Unlock()
}

// Err returns the heartbeat error recorded by StartHeartbeat, if any.
func (l *Lease) Err() error {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	return l.hbErr
}

// StopHeartbeat stops background renewal and waits for it to exit.
func (l *Lease) StopHeartbeat() {
	l.stopHeartbeat(true)
}

func (l *Lease) stopHeartbeat(cancelOperation bool) {
	l.stateMu.Lock()
	cancel := l.cancel
	done := l.done
	l.cancel = nil
	var operationCancel context.CancelFunc
	if cancelOperation {
		operationCancel = l.operationCancel
		l.operationCancel = nil
	}
	l.stateMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
		l.stateMu.Lock()
		if l.done == done {
			l.done = nil
		}
		l.stateMu.Unlock()
	}
	if operationCancel != nil {
		operationCancel()
	}
}

func leaseGenerationMatches(info LeaseInfo, generation []int64) bool {
	return len(generation) == 0 || generation[0] <= 0 || info.EffectiveGeneration() == generation[0]
}

// ReleaseLeaseWithETag verifies owner/run ID and writes a released:true lease
// tombstone using the freshly re-read current ETag (allowing release of an
// expired own lease).
func ReleaseLeaseWithETag(ctx context.Context, store *Store, owner, runID string, generation ...int64) error {
	if store == nil || strings.TrimSpace(owner) == "" || strings.TrimSpace(runID) == "" {
		return fmt.Errorf("release lease: owner, run_id, and store are required: %w", ErrLeaseLost)
	}
	info, currentETag, err := LoadLease(ctx, store)
	if err != nil {
		return err
	}
	if info == nil {
		return nil
	}
	if err := verifyReleaseTarget(*info, currentETag, owner, runID, generation); err != nil {
		return err
	}
	releasedData, marshalErr := releasedLeaseData(ctx, store, *info)
	if marshalErr != nil {
		return marshalErr
	}
	if _, err := store.PutConditional(ctx, LeaseKey, releasedData, "application/json", "", currentETag); err != nil {
		return releasePutError(ctx, store, owner, runID, generation, err)
	}
	return nil
}

func verifyReleaseTarget(info LeaseInfo, currentETag, owner, runID string, generation []int64) error {
	if info.Owner != owner || info.RunID != runID {
		return ErrLeaseLost
	}
	if !leaseGenerationMatches(info, generation) {
		return fmt.Errorf("release lease: lease generation changed: %w", ErrLeaseLost)
	}
	if currentETag == "" {
		return fmt.Errorf("release lease: missing current ETag")
	}
	return nil
}

func releasePutError(ctx context.Context, store *Store, owner, runID string, generation []int64, err error) error {
	if errors.Is(err, ErrPrecondition) || errors.Is(err, ErrNotFound) {
		return ErrLeaseLost
	}
	current, _, loadErr := LoadLease(ctx, store)
	if loadErr != nil {
		return err
	}
	if current == nil {
		return nil
	}
	if current.Owner != owner || current.RunID != runID {
		return ErrLeaseLost
	}
	if !leaseGenerationMatches(*current, generation) {
		return fmt.Errorf("release lease: lease generation changed: %w", ErrLeaseLost)
	}
	return err
}

// AdoptLease adopts an existing unexpired lease owned by owner/runID for
// detached cleanup heartbeats, returning a Lease with the current ETag.
func AdoptLease(ctx context.Context, store *Store, owner, runID string, ttl time.Duration, generation ...int64) (*Lease, error) {
	info, etag, err := LoadOwnedLease(ctx, store, owner, runID)
	if err != nil {
		return nil, err
	}
	if !leaseGenerationMatches(*info, generation) {
		return nil, fmt.Errorf("adopt lease: lease generation changed: %w", ErrLeaseLost)
	}
	now, nowErr := store.Now(ctx)
	if nowErr != nil {
		return nil, nowErr
	}
	expiresAt, _, err := cappedLeaseExpiry(*info, now)
	if err != nil {
		return nil, fmt.Errorf("invalid lease expires_at: %w", err)
	}
	if !expiresAt.After(now) {
		return nil, ErrLeaseLost
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	lease := newLease(store, info.Project, info.Env, owner, runID, info.Operation, ttl, etag, expiresAt, info.EffectiveGeneration(), now)
	if err := lease.Heartbeat(ctx); err != nil {
		if IsLeaseLost(err) {
			return nil, fmt.Errorf("adopt lease heartbeat: %w", err)
		}
		// Keep the handle: detached cleanup can still retry renewal once S3 recovers.
	}
	return lease, nil
}

// ReleaseLeaseByOwner releases a lease when the stored owner and run ID match.
func ReleaseLeaseByOwner(ctx context.Context, store *Store, owner, runID string) error {
	info, _, err := LoadLease(ctx, store)
	if err != nil {
		return err
	}
	if info == nil {
		return nil
	}
	return ReleaseLeaseWithETag(ctx, store, owner, runID)
}

// ETag returns the current lease ETag.
func (l *Lease) ETag() string {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	return l.etag
}

// Generation returns the lease's monotonic generation token.
func (l *Lease) Generation() int64 {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	if l.generation <= 0 {
		return 1
	}
	return l.generation
}
