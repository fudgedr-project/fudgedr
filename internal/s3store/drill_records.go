package s3store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// DrillAttempt records one drill attempt.
type DrillAttempt struct {
	AttemptID    string       `json:"attempt_id,omitempty"`
	RunID        string       `json:"run_id"`
	Timestamp    string       `json:"timestamp"`
	Result       string       `json:"result"`
	TargetHost   string       `json:"target_host"`
	Verification Verification `json:"verification"`
	Error        string       `json:"error,omitempty"`
}

// DrillMarker is the signed marker at drills/<kind>/latest.json.
type DrillMarker struct {
	Schema       int           `json:"schema"`
	Kind         string        `json:"kind"`
	Project      string        `json:"project"`
	Env          string        `json:"env"`
	RunID        string        `json:"run_id"`
	Timestamp    string        `json:"timestamp"`
	Result       string        `json:"result"`
	TargetHost   string        `json:"target_host"`
	Verification Verification  `json:"verification"`
	Error        string        `json:"error,omitempty"`
	LastAttempt  DrillAttempt  `json:"last_attempt"`
	LastSuccess  *DrillAttempt `json:"last_success,omitempty"`
	Repaired     bool          `json:"-"`
}

// MarkerKey returns the marker object key for a drill kind.
func MarkerKey(kind string) string { return "drills/" + kind + "/latest.json" }

func validateMarkerKind(kind string) error {
	if !markerKindPattern.MatchString(kind) {
		return fmt.Errorf("invalid drill marker kind %q", kind)
	}
	return nil
}

func drillMarkerDomain(kind string) string { return "drill_marker:" + kind }

// LoadDrillMarker loads and verifies a marker bound to its kind, store prefix, and result fields.
func LoadDrillMarker(ctx context.Context, store *Store, publicKey ed25519.PublicKey, kind string, trusted ...ed25519.PublicKey) (*DrillMarker, string, error) {
	return loadDrillMarker(ctx, store, publicKey, trusted, nil, kind)
}

// LoadDrillMarkerWithHistorical loads a drill marker accepting active trusted
// keys and timestamp-bounded historical keys.
func LoadDrillMarkerWithHistorical(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted []ed25519.PublicKey, historical []HistoricalKey, kind string) (*DrillMarker, string, error) {
	return loadDrillMarker(ctx, store, publicKey, trusted, historical, kind)
}

func loadDrillMarker(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted []ed25519.PublicKey, historical []HistoricalKey, kind string) (*DrillMarker, string, error) {
	if err := validateMarkerKind(kind); err != nil {
		return nil, "", err
	}
	project, env, err := store.prefixParts()
	if err != nil {
		return nil, "", err
	}
	data, metadata, err := store.GetWithMetadata(ctx, MarkerKey(kind))
	if err != nil {
		return nil, "", err
	}
	etag := metadata.ETag
	raw, err := verifyEnvelopeWithHistorical(append([]ed25519.PublicKey{publicKey}, trusted...), historical, drillMarkerDomain(kind), MarkerKey(kind), data, metadata.LastModified)
	if err != nil {
		return nil, etag, fmt.Errorf("%w: verify drill marker: %w", ErrMarkerInvalid, err)
	}
	var marker DrillMarker
	if err := json.Unmarshal(raw, &marker); err != nil {
		return nil, etag, fmt.Errorf("%w: decode drill marker: %w", ErrMarkerInvalid, err)
	}
	if err := validateDrillMarker(marker, kind, project, env); err != nil {
		return nil, etag, fmt.Errorf("%w: %v", ErrMarkerInvalid, err)
	}
	return &marker, etag, nil
}

func validateDrillMarker(marker DrillMarker, kind, project, env string) error {
	if err := validateDrillMarkerIdentity(marker, kind, project, env); err != nil {
		return err
	}
	markerTime, err := parseHistoricalTimestamp(marker.Timestamp)
	if err != nil {
		return fmt.Errorf("drill marker timestamp: %w", err)
	}
	if err := validateDrillMarkerLastSuccess(marker, markerTime); err != nil {
		return err
	}
	if marker.Result == DrillResultSuccess {
		if !marker.Verification.OK {
			return fmt.Errorf("drill marker success requires verification.ok")
		}
		if marker.LastSuccess == nil || marker.LastSuccess.RunID != marker.RunID || marker.LastSuccess.Timestamp != marker.Timestamp {
			return fmt.Errorf("drill marker success is inconsistent with last_success")
		}
	}
	return nil
}

func validateDrillMarkerIdentity(marker DrillMarker, kind, project, env string) error {
	if marker.Schema != 1 {
		return fmt.Errorf("unsupported drill marker schema %d", marker.Schema)
	}
	if marker.Kind != kind {
		return fmt.Errorf("drill marker kind %q does not match key kind %q", marker.Kind, kind)
	}
	if marker.Project != project || marker.Env != env {
		return fmt.Errorf("drill marker project/env %q/%q does not match store prefix %q/%q", marker.Project, marker.Env, project, env)
	}
	if marker.Result != DrillResultSuccess && marker.Result != DrillResultFailure {
		return fmt.Errorf("unsupported drill marker result %q", marker.Result)
	}
	if marker.RunID != marker.LastAttempt.RunID || marker.Result != marker.LastAttempt.Result ||
		marker.Timestamp != marker.LastAttempt.Timestamp || marker.Timestamp == "" {
		return fmt.Errorf("drill marker run/result/timestamp inconsistent with last_attempt")
	}
	if marker.RunID == "" {
		return fmt.Errorf("drill marker run_id is required")
	}
	return nil
}

func validateDrillMarkerLastSuccess(marker DrillMarker, markerTime time.Time) error {
	if marker.LastSuccess == nil {
		return nil
	}
	if err := validateDrillSuccessAttempt(*marker.LastSuccess); err != nil {
		return err
	}
	lastSuccessTime, err := parseHistoricalTimestamp(marker.LastSuccess.Timestamp)
	if err != nil {
		return fmt.Errorf("drill marker last_success timestamp: %w", err)
	}
	if lastSuccessTime.After(markerTime) {
		return fmt.Errorf("drill marker last_success timestamp %s is after marker timestamp %s", lastSuccessTime.Format(time.RFC3339Nano), markerTime.Format(time.RFC3339Nano))
	}
	return nil
}

// SaveDrillMarker updates a drill marker with ETag CAS, preserving last_success.
// An existing malformed or signature-invalid marker fails closed unless the
// explicit repair variant is used.
func SaveDrillMarker(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, kind, project, env string, attempt DrillAttempt, trusted ...ed25519.PublicKey) (*DrillMarker, error) {
	return saveDrillMarker(ctx, store, privateKey, kind, project, env, attempt, trusted, nil, nil, false, false)
}

// SaveDrillMarkerWithRepair archives and replaces an invalid existing marker.
func SaveDrillMarkerWithRepair(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, kind, project, env string, attempt DrillAttempt, trusted ...ed25519.PublicKey) (*DrillMarker, error) {
	return saveDrillMarker(ctx, store, privateKey, kind, project, env, attempt, trusted, nil, nil, false, true)
}

// SaveDrillMarkerWithHistorical updates a drill marker accepting active
// trusted keys and timestamp-bounded historical keys when loading the prior marker.
func SaveDrillMarkerWithHistorical(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, kind, project, env string, attempt DrillAttempt, trusted []ed25519.PublicKey, historical []HistoricalKey) (*DrillMarker, error) {
	return saveDrillMarker(ctx, store, privateKey, kind, project, env, attempt, trusted, historical, nil, false, false)
}

// SaveDrillMarkerWithHistoricalRepair archives and replaces an invalid existing
// marker while accepting active trusted and historical keys.
func SaveDrillMarkerWithHistoricalRepair(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, kind, project, env string, attempt DrillAttempt, trusted []ed25519.PublicKey, historical []HistoricalKey) (*DrillMarker, error) {
	return saveDrillMarker(ctx, store, privateKey, kind, project, env, attempt, trusted, historical, nil, false, true)
}

// SaveDrillMarkerPreservingLastSuccess updates a drill marker and, when the new
// attempt fails, restores the supplied prior successful attempt instead of
// clearing last_success. It is used to undo a provisional success marker after
// a post-handshake live-drill failure without erasing historical drill proof.
func SaveDrillMarkerPreservingLastSuccess(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, kind, project, env string, attempt DrillAttempt, lastSuccess *DrillAttempt, trusted []ed25519.PublicKey, historical []HistoricalKey) (*DrillMarker, error) {
	if lastSuccess != nil {
		if err := validateDrillSuccessAttempt(*lastSuccess); err != nil {
			return nil, err
		}
	}
	return saveDrillMarker(ctx, store, privateKey, kind, project, env, attempt, trusted, historical, lastSuccess, true, false)
}

// SaveDrillMarkerPreservingLastSuccessRepair is the repair-enabled variant of
// SaveDrillMarkerPreservingLastSuccess.
func SaveDrillMarkerPreservingLastSuccessRepair(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, kind, project, env string, attempt DrillAttempt, lastSuccess *DrillAttempt, trusted []ed25519.PublicKey, historical []HistoricalKey) (*DrillMarker, error) {
	if lastSuccess != nil {
		if err := validateDrillSuccessAttempt(*lastSuccess); err != nil {
			return nil, err
		}
	}
	return saveDrillMarker(ctx, store, privateKey, kind, project, env, attempt, trusted, historical, lastSuccess, true, true)
}

func saveDrillMarker(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, kind, project, env string, attempt DrillAttempt, trusted []ed25519.PublicKey, historical []HistoricalKey, restoreSuccess *DrillAttempt, restore, allowRepair bool) (*DrillMarker, error) {
	if err := validateMarkerKind(kind); err != nil {
		return nil, err
	}
	prefixProject, prefixEnv, err := store.prefixParts()
	if err != nil {
		return nil, err
	}
	if project != prefixProject || env != prefixEnv {
		return nil, fmt.Errorf("drill marker project/env %q/%q does not match store prefix %q/%q", project, env, prefixProject, prefixEnv)
	}
	if err := validateDrillAttempt(attempt); err != nil {
		return nil, err
	}
	currentPublic := privateKey.Public().(ed25519.PublicKey)
	var lastErr error
	for range 6 {
		existing, etag, repaired, loadErr := loadMarkerForUpdate(ctx, store, currentPublic, kind, trusted, historical, allowRepair)
		if loadErr != nil {
			return nil, loadErr
		}
		marker := buildDrillMarker(existing, kind, project, env, attempt, restoreSuccess, restore)
		marker.Repaired = repaired
		data, err := sign.SignEnvelope(privateKey, drillMarkerDomain(kind), marker)
		if err != nil {
			return nil, err
		}
		err = putDrillMarker(ctx, store, kind, existing, etag, data)
		if err == nil {
			return &marker, nil
		}
		if !errors.Is(err, ErrPrecondition) {
			return nil, err
		}
		lastErr = err
	}
	return nil, fmt.Errorf("save drill marker CAS failed: %w", lastErr)
}

func loadMarkerForUpdate(ctx context.Context, store *Store, publicKey ed25519.PublicKey, kind string, trusted []ed25519.PublicKey, historical []HistoricalKey, allowRepair bool) (*DrillMarker, string, bool, error) {
	existing, etag, err := loadDrillMarker(ctx, store, publicKey, trusted, historical, kind)
	if err == nil || errors.Is(err, ErrNotFound) {
		return existing, etag, false, nil
	}
	if !errors.Is(err, ErrMarkerInvalid) {
		return nil, "", false, fmt.Errorf("load existing marker: %w", err)
	}
	if !allowRepair {
		return nil, "", false, fmt.Errorf("%w; rerun with --repair-marker to archive the invalid marker and replace it", err)
	}
	raw, currentETag, getErr := store.Get(ctx, MarkerKey(kind))
	if errors.Is(getErr, ErrNotFound) {
		return nil, "", false, nil
	}
	if getErr != nil {
		return nil, "", false, fmt.Errorf("read invalid marker for repair: %w", getErr)
	}
	archiveKey := "drills/" + kind + "/archive/" + NewRunID(time.Now().UTC()) + ".json"
	if _, archiveErr := store.PutConditional(ctx, archiveKey, raw, "application/json", "*", ""); archiveErr != nil && !errors.Is(archiveErr, ErrPrecondition) {
		return nil, "", false, fmt.Errorf("archive invalid drill marker: %w", archiveErr)
	}
	return nil, currentETag, true, nil
}

func validateDrillSuccessAttempt(attempt DrillAttempt) error {
	if attempt.Result != DrillResultSuccess || attempt.Timestamp == "" || attempt.RunID == "" || !attempt.Verification.OK {
		return fmt.Errorf("drill marker last_success is not a verified successful attempt")
	}
	return nil
}

func validateDrillAttempt(attempt DrillAttempt) error {
	if attempt.RunID == "" {
		return fmt.Errorf("drill attempt run_id is required")
	}
	if attempt.Timestamp == "" {
		return fmt.Errorf("drill attempt timestamp is required")
	}
	if attempt.Result != DrillResultSuccess && attempt.Result != DrillResultFailure {
		return fmt.Errorf("unsupported drill attempt result %q", attempt.Result)
	}
	if attempt.Result == DrillResultSuccess && !attempt.Verification.OK {
		return fmt.Errorf("successful drill attempt requires verification.ok")
	}
	return nil
}

func buildDrillMarker(existing *DrillMarker, kind, project, env string, attempt DrillAttempt, restoreSuccess *DrillAttempt, restore bool) DrillMarker {
	marker := DrillMarker{
		Schema: 1, Kind: kind, Project: project, Env: env,
		RunID: attempt.RunID, Timestamp: attempt.Timestamp, Result: attempt.Result,
		TargetHost: attempt.TargetHost, Verification: attempt.Verification,
		Error: attempt.Error, LastAttempt: attempt,
	}
	if existing != nil {
		if marker.Project == "" {
			marker.Project = existing.Project
		}
		if marker.Env == "" {
			marker.Env = existing.Env
		}
		marker.LastSuccess = existing.LastSuccess
	}
	if attempt.Result == DrillResultSuccess && attempt.RunID != "" && attempt.Verification.OK {
		success := attempt
		marker.LastSuccess = &success
	} else if restore {
		if restoreSuccess != nil {
			success := *restoreSuccess
			marker.LastSuccess = &success
		} else {
			marker.LastSuccess = nil
		}
	} else if attempt.AttemptID != "" && marker.LastSuccess != nil && marker.LastSuccess.AttemptID == attempt.AttemptID {
		marker.LastSuccess = nil
	}
	return marker
}

func putDrillMarker(ctx context.Context, store *Store, kind string, _ *DrillMarker, etag string, data []byte) error {
	if etag == "" {
		_, err := store.PutConditional(ctx, MarkerKey(kind), data, "application/json", "*", "")
		return err
	}
	_, err := store.PutConditional(ctx, MarkerKey(kind), data, "application/json", "", etag)
	return err
}

type PendingDrillResult struct {
	Schema          int            `json:"schema"`
	AttemptID       string         `json:"attempt_id"`
	RequestedRunID  string         `json:"requested_run_id,omitempty"`
	LiveContext     string         `json:"live_context"`
	LeaseOwner      string         `json:"lease_owner,omitempty"`
	LeaseRunID      string         `json:"lease_run_id,omitempty"`
	LeaseGeneration int64          `json:"lease_generation,omitempty"`
	Timestamp       string         `json:"timestamp"`
	ExpiresAt       string         `json:"expires_at"`
	Result          RestorePayload `json:"result"`
}

// RestorePayload is the JSON-safe restore/live-drill result persisted for handshake recovery.
type RestorePayload struct {
	DryRun                  bool          `json:"dry_run,omitempty"`
	Profile                 string        `json:"profile"`
	Success                 bool          `json:"success"`
	SourceRunID             string        `json:"source_run_id"`
	MutatedComponents       []string      `json:"mutated_components,omitempty"`
	SafetyCopies            []string      `json:"safety_copies,omitempty"`
	Lifecycle               string        `json:"lifecycle,omitempty"`
	Checks                  []CheckResult `json:"checks,omitempty"`
	Verification            Verification  `json:"verification"`
	VerificationCompletedAt string        `json:"verification_completed_at,omitempty"`
	Warnings                []string      `json:"warnings,omitempty"`
	Error                   string        `json:"error,omitempty"`
}

// SavePendingDrillResult persists the live-drill final result under state/ with ETag CAS.
// It requires an active lease, records lease ownership, and never overwrites another attempt's pending result.
func SavePendingDrillResult(ctx context.Context, store *Store, pending PendingDrillResult, lease *Lease) error {
	if _, _, err := store.stateScope(); err != nil {
		return fmt.Errorf("save pending drill result: %w", err)
	}
	now, err := store.Now(ctx)
	if err != nil {
		return fmt.Errorf("save pending drill result server time: %w", err)
	}
	prepared, err := preparePendingDrillResult(ctx, pending, lease, now)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(prepared, "", "  ")
	if err != nil {
		return err
	}
	return putPendingConditional(ctx, store, prepared, append(data, '\n'))
}

func preparePendingDrillResult(ctx context.Context, pending PendingDrillResult, lease *Lease, now time.Time) (PendingDrillResult, error) {
	if lease == nil {
		return PendingDrillResult{}, fmt.Errorf("pending drill result requires lease ownership: %w", ErrLeaseLost)
	}
	if err := lease.Verify(ctx); err != nil {
		return PendingDrillResult{}, fmt.Errorf("pending drill result lease verification: %w", err)
	}
	pending.Schema = 1
	pending.LeaseOwner = lease.Owner
	pending.LeaseRunID = lease.RunID
	pending.LeaseGeneration = lease.Generation()
	if pending.AttemptID == "" || pending.LiveContext == "" {
		return PendingDrillResult{}, fmt.Errorf("pending drill result requires attempt_id and live_context")
	}
	if pending.Timestamp == "" {
		pending.Timestamp = now.Format(time.RFC3339)
	}
	if pending.ExpiresAt == "" {
		pending.ExpiresAt = now.Add(10 * time.Minute).Format(time.RFC3339)
	}
	return pending, nil
}

func putPendingConditional(ctx context.Context, store *Store, pending PendingDrillResult, data []byte) error {
	var lastErr error
	for range 4 {
		err := putPendingOnce(ctx, store, pending, data)
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrPrecondition) {
			return err
		}
		lastErr = err
	}
	return fmt.Errorf("save state/pending-drill.json: concurrent update conflict: %w", lastErr)
}

var errPendingDrillCorrupt = errors.New("pending drill result is corrupt")

func putPendingOnce(ctx context.Context, store *Store, pending PendingDrillResult, data []byte) error {
	etag, err := store.Head(ctx, "state/pending-drill.json")
	if errors.Is(err, ErrNotFound) {
		_, err = store.PutConditional(ctx, "state/pending-drill.json", data, "application/json", "*", "")
		return err
	}
	if err != nil {
		return err
	}
	existing, _, loadErr := loadPendingRaw(ctx, store)
	if loadErr != nil && !errors.Is(loadErr, errPendingDrillCorrupt) {
		return loadErr
	}
	now, err := store.Now(ctx)
	if err != nil {
		return fmt.Errorf("pending drill result server time: %w", err)
	}
	if existing != nil && existing.AttemptID != pending.AttemptID && !pendingResultExpired(existing, now) {
		return fmt.Errorf("pending drill result belongs to another attempt %q", existing.AttemptID)
	}
	_, err = store.PutConditional(ctx, "state/pending-drill.json", data, "application/json", "", etag)
	return err
}

func loadPendingRaw(ctx context.Context, store *Store) (*PendingDrillResult, string, error) {
	if _, _, scopeErr := store.stateScope(); scopeErr != nil {
		return nil, "", fmt.Errorf("load pending drill result: %w", scopeErr)
	}
	data, etag, err := store.Get(ctx, "state/pending-drill.json")
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, "", nil
		}
		return nil, "", err
	}
	var pending PendingDrillResult
	if err := json.Unmarshal(data, &pending); err != nil {
		return nil, etag, fmt.Errorf("%w: %v", errPendingDrillCorrupt, err)
	}
	return &pending, etag, nil
}

func putStateConditional(ctx context.Context, store *Store, key string, data []byte) error {
	var lastErr error
	for range 4 {
		etag, err := store.Head(ctx, key)
		if errors.Is(err, ErrNotFound) {
			_, err = store.PutConditional(ctx, key, data, "application/json", "*", "")
		} else if err != nil {
			return err
		} else {
			_, err = store.PutConditional(ctx, key, data, "application/json", "", etag)
		}
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrPrecondition) {
			return err
		}
		lastErr = err
	}
	return fmt.Errorf("save %s: concurrent update conflict: %w", key, lastErr)
}

// LoadPendingDrillResult reads state/pending-drill.json, returning nil when absent.
func LoadPendingDrillResult(ctx context.Context, store *Store) (*PendingDrillResult, error) {
	if _, _, scopeErr := store.stateScope(); scopeErr != nil {
		return nil, fmt.Errorf("load pending drill result: %w", scopeErr)
	}
	data, _, err := store.Get(ctx, "state/pending-drill.json")
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	var pending PendingDrillResult
	if err := json.Unmarshal(data, &pending); err != nil {
		return nil, err
	}
	return &pending, nil
}

// pendingResultExpired reports whether a pending result's expiry is missing,
// malformed, or in the past. Expired pending results never block a new attempt.
func pendingResultExpired(pending *PendingDrillResult, now time.Time) bool {
	if pending == nil || pending.ExpiresAt == "" {
		return true
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, pending.ExpiresAt)
	if err != nil {
		return true
	}
	return !expiresAt.After(now)
}

// DeletePendingDrillResult removes state/pending-drill.json with ETag CAS only when the
// pending result belongs to expectedAttemptID (when set) and, when lease is supplied,
// to that lease's owner/run ID.
func DeletePendingDrillResult(ctx context.Context, store *Store, expectedAttemptID string, lease *Lease) error {
	pending, etag, err := loadPendingRaw(ctx, store)
	corrupt := errors.Is(err, errPendingDrillCorrupt)
	if err != nil && !corrupt {
		return err
	}
	if etag == "" {
		return nil
	}
	if !corrupt {
		if pending == nil {
			return nil
		}
		if expectedAttemptID != "" && pending.AttemptID != expectedAttemptID {
			return fmt.Errorf("refusing to delete pending drill result for attempt %q (expected %q)", pending.AttemptID, expectedAttemptID)
		}
	}
	if lease != nil {
		if err := lease.Verify(ctx); err != nil {
			return fmt.Errorf("pending drill result delete lease verification: %w", err)
		}
		if !corrupt && (pending.LeaseOwner != lease.Owner || pending.LeaseRunID != lease.RunID) {
			return fmt.Errorf("pending drill result lease ownership mismatch: %w", ErrLeaseLost)
		}
	}
	err = store.DeleteConditional(ctx, "state/pending-drill.json", etag)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if errors.Is(err, ErrPrecondition) {
		return fmt.Errorf("pending drill result changed concurrently: %w", ErrPrecondition)
	}
	return err
}

// DeletePendingDrillResultByLeaseInfo removes a pending result with ETag CAS only
// when it belongs to expectedAttemptID and the supplied current lease owner/run ID.
// It is used by the operator, which does not hold the production lease handle.
func DeletePendingDrillResultByLeaseInfo(ctx context.Context, store *Store, expectedAttemptID, leaseOwner, leaseRunID string) error {
	pending, etag, err := loadPendingRaw(ctx, store)
	corrupt := errors.Is(err, errPendingDrillCorrupt)
	if err != nil && !corrupt {
		return err
	}
	if etag == "" {
		return nil
	}
	activeLease := leaseOwner != "" || leaseRunID != ""
	if corrupt {
		if activeLease {
			return fmt.Errorf("pending drill result is corrupt while production lease is active: %w", ErrLeaseLost)
		}
	} else {
		if pending == nil {
			return nil
		}
		if expectedAttemptID != "" && pending.AttemptID != expectedAttemptID {
			return fmt.Errorf("refusing to delete pending drill result for attempt %q (expected %q)", pending.AttemptID, expectedAttemptID)
		}
		if activeLease && (leaseOwner == "" || leaseRunID == "" || pending.LeaseOwner != leaseOwner || pending.LeaseRunID != leaseRunID) {
			return fmt.Errorf("pending drill result lease ownership mismatch: %w", ErrLeaseLost)
		}
	}
	err = store.DeleteConditional(ctx, "state/pending-drill.json", etag)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if errors.Is(err, ErrPrecondition) {
		return fmt.Errorf("pending drill result changed concurrently: %w", ErrPrecondition)
	}
	return err
}
