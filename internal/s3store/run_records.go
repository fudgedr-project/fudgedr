package s3store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

var (
	runIDPattern          = regexp.MustCompile(`^\d{8}T\d{6}Z-[0-9a-f]{6}$`)
	markerKindPattern     = regexp.MustCompile(`^[a-z]+$`)
	imageReferencePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}$`)
	ErrRunRecordExists    = errors.New("run record already exists")
	ErrRunRecordConflict  = errors.New("run record conflict")
	ErrInvalidRecord      = errors.New("invalid record")
	ErrMarkerInvalid      = errors.New("invalid drill marker")
)

// HistoricalKey is a revoked verification key accepted only for records
// created or tombstoned at or before RevokedAt.
type HistoricalKey struct {
	PublicKey ed25519.PublicKey
	RevokedAt time.Time
}

// ParseHistoricalKey parses "<base64-ed25519-public-key>@<RFC3339-timestamp>".
func ParseHistoricalKey(encoded string) (HistoricalKey, error) {
	separator := strings.LastIndexByte(strings.TrimSpace(encoded), '@')
	if separator <= 0 || separator == len(strings.TrimSpace(encoded))-1 {
		return HistoricalKey{}, fmt.Errorf("historical key must be <public-key>@<revoked-at RFC3339>")
	}
	trimmed := strings.TrimSpace(encoded)
	publicKey, err := sign.ParsePublicKey(trimmed[:separator])
	if err != nil {
		return HistoricalKey{}, err
	}
	revokedAt, err := time.Parse(time.RFC3339Nano, trimmed[separator+1:])
	if err != nil {
		return HistoricalKey{}, fmt.Errorf("revoked_at: %w", err)
	}
	return HistoricalKey{PublicKey: publicKey, RevokedAt: revokedAt.UTC()}, nil
}

// verifyEnvelopeWithHistorical verifies an envelope against active keys first,
// then against revoked historical keys whose signed time fields fall at or
// before RevokedAt. Historical validation is domain-aware: run records require
// consistent run_id/started_at/finished_at bounds, tombstones require the
// target run_id timestamp to precede revocation, and drill markers bound every
// attempt timestamp and run_id time, preventing backdated forgeries.
//
// The object's Last-Modified time is also checked against RevokedAt and must
// be present; a provider that omits it fails closed for historical keys.
func verifyEnvelopeWithHistorical(active []ed25519.PublicKey, historical []HistoricalKey, domain, relative string, data []byte, lastModified time.Time) ([]byte, error) {
	raw, err := sign.VerifyEnvelopeWithKeys(active, domain, data)
	if err == nil {
		return raw, nil
	}
	for _, key := range historical {
		candidate, keyErr := sign.VerifyEnvelopeWithKeys([]ed25519.PublicKey{key.PublicKey}, domain, data)
		if keyErr != nil {
			continue
		}
		if validationErr := validateHistoricalEnvelope(domain, candidate, key.RevokedAt); validationErr != nil {
			return nil, validationErr
		}
		if modifiedErr := checkHistoricalLastModified(relative, lastModified, key.RevokedAt); modifiedErr != nil {
			return nil, modifiedErr
		}
		return candidate, nil
	}
	return nil, err
}

func checkHistoricalLastModified(relative string, lastModified, revokedAt time.Time) error {
	if lastModified.IsZero() {
		return fmt.Errorf("historical key object %s is missing Last-Modified metadata", relative)
	}
	if lastModified.After(revokedAt) {
		return fmt.Errorf("historical key object %s Last-Modified %s is after revocation %s", relative, lastModified.UTC().Format(time.RFC3339Nano), revokedAt.Format(time.RFC3339Nano))
	}
	return nil
}

func validateHistoricalEnvelope(domain string, raw []byte, revokedAt time.Time) error {
	switch domain {
	case runRecordDomain:
		return validateHistoricalRunRecord(raw, revokedAt)
	case runTombstoneDomain:
		return validateHistoricalTombstone(raw, revokedAt)
	case quiesceStateDomain, pruneStateDomain:
		return validateHistoricalJSONTimestamp(raw, "timestamp", revokedAt)
	case syncStateDomain:
		return validateHistoricalJSONTimestamp(raw, "updated_at", revokedAt)
	case pruneIntentDomain:
		return validateHistoricalJSONTimestamp(raw, "created_at", revokedAt)
	default:
		if strings.HasPrefix(domain, "drill_marker:") {
			return validateHistoricalDrillMarker(raw, revokedAt)
		}
		return fmt.Errorf("historical key verification is not supported for domain %q", domain)
	}
}

func validateHistoricalJSONTimestamp(raw []byte, field string, revokedAt time.Time) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return fmt.Errorf("historical key record decode: %w", err)
	}
	encoded, ok := fields[field]
	if !ok {
		return fmt.Errorf("historical key record has no verifiable %s", field)
	}
	var value string
	if err := json.Unmarshal(encoded, &value); err != nil {
		return fmt.Errorf("historical key record %s: %w", field, err)
	}
	parsed, err := parseHistoricalTimestamp(value)
	if err != nil {
		return fmt.Errorf("historical key record %s: %w", field, err)
	}
	if parsed.After(revokedAt) {
		return fmt.Errorf("historical key record %s %s is after revocation %s", field, parsed.Format(time.RFC3339Nano), revokedAt.Format(time.RFC3339Nano))
	}
	return nil
}

func validateHistoricalRunRecord(raw []byte, revokedAt time.Time) error {
	var fields struct {
		RunID        string `json:"run_id"`
		StartedAt    string `json:"started_at"`
		FinishedAt   string `json:"finished_at"`
		TombstonedAt string `json:"tombstoned_at"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return fmt.Errorf("historical key run record decode: %w", err)
	}
	runTime := parseRunIDTime(fields.RunID)
	if runTime.IsZero() {
		return fmt.Errorf("historical key run record has invalid run_id %q", fields.RunID)
	}
	startedAt, err := parseHistoricalTimestamp(fields.StartedAt)
	if err != nil {
		return fmt.Errorf("historical key run record started_at: %w", err)
	}
	finishedAt, err := parseHistoricalTimestamp(fields.FinishedAt)
	if err != nil {
		return fmt.Errorf("historical key run record finished_at: %w", err)
	}
	for _, check := range []struct {
		name  string
		value time.Time
	}{
		{"run_id", runTime},
		{"started_at", startedAt},
		{"finished_at", finishedAt},
	} {
		if check.value.After(revokedAt) {
			return fmt.Errorf("historical key run record %s %s is after revocation %s", check.name, check.value.Format(time.RFC3339Nano), revokedAt.Format(time.RFC3339Nano))
		}
	}
	if finishedAt.Before(startedAt) {
		return fmt.Errorf("historical key run record finished_at %s is before started_at %s", finishedAt.Format(time.RFC3339Nano), startedAt.Format(time.RFC3339Nano))
	}
	if runTime.After(startedAt) {
		return fmt.Errorf("historical key run record run_id time %s is after started_at %s", runTime.Format(time.RFC3339Nano), startedAt.Format(time.RFC3339Nano))
	}
	if fields.TombstonedAt != "" {
		tombstonedAt, tombstoneErr := parseHistoricalTimestamp(fields.TombstonedAt)
		if tombstoneErr != nil {
			return fmt.Errorf("historical key run record tombstoned_at: %w", tombstoneErr)
		}
		if tombstonedAt.After(revokedAt) {
			return fmt.Errorf("historical key run record tombstoned_at %s is after revocation %s", tombstonedAt.Format(time.RFC3339Nano), revokedAt.Format(time.RFC3339Nano))
		}
	}
	return nil
}

func validateHistoricalTombstone(raw []byte, revokedAt time.Time) error {
	var fields struct {
		RunID        string `json:"run_id"`
		TombstonedAt string `json:"tombstoned_at"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return fmt.Errorf("historical key tombstone decode: %w", err)
	}
	runTime := parseRunIDTime(fields.RunID)
	if runTime.IsZero() {
		return fmt.Errorf("historical key tombstone has invalid run_id %q", fields.RunID)
	}
	if runTime.After(revokedAt) {
		return fmt.Errorf("historical key tombstone target run_id time %s is after revocation %s", runTime.Format(time.RFC3339Nano), revokedAt.Format(time.RFC3339Nano))
	}
	tombstonedAt, err := parseHistoricalTimestamp(fields.TombstonedAt)
	if err != nil {
		return fmt.Errorf("historical key tombstone tombstoned_at: %w", err)
	}
	if tombstonedAt.After(revokedAt) {
		return fmt.Errorf("historical key tombstone timestamp %s is after revocation %s", tombstonedAt.Format(time.RFC3339Nano), revokedAt.Format(time.RFC3339Nano))
	}
	if tombstonedAt.Before(runTime) {
		return fmt.Errorf("historical key tombstone timestamp %s is before target run_id time %s", tombstonedAt.Format(time.RFC3339Nano), runTime.Format(time.RFC3339Nano))
	}
	return nil
}

func validateHistoricalDrillMarker(raw []byte, revokedAt time.Time) error {
	var marker DrillMarker
	if err := json.Unmarshal(raw, &marker); err != nil {
		return fmt.Errorf("historical key drill marker decode: %w", err)
	}
	timestamps := []struct {
		name  string
		value string
	}{
		{"timestamp", marker.Timestamp},
		{"last_attempt.timestamp", marker.LastAttempt.Timestamp},
	}
	runIDs := []struct {
		name  string
		value string
	}{
		{"run_id", marker.RunID},
		{"last_attempt.run_id", marker.LastAttempt.RunID},
	}
	if marker.LastSuccess != nil {
		timestamps = append(timestamps, struct {
			name  string
			value string
		}{"last_success.timestamp", marker.LastSuccess.Timestamp})
		runIDs = append(runIDs, struct {
			name  string
			value string
		}{"last_success.run_id", marker.LastSuccess.RunID})
	}
	for _, check := range timestamps {
		parsed, err := parseHistoricalTimestamp(check.value)
		if err != nil {
			return fmt.Errorf("historical key drill marker %s: %w", check.name, err)
		}
		if parsed.After(revokedAt) {
			return fmt.Errorf("historical key drill marker %s %s is after revocation %s", check.name, parsed.Format(time.RFC3339Nano), revokedAt.Format(time.RFC3339Nano))
		}
	}
	for _, check := range runIDs {
		runTime := parseRunIDTime(check.value)
		if !runTime.IsZero() && runTime.After(revokedAt) {
			return fmt.Errorf("historical key drill marker %s %s is after revocation %s", check.name, runTime.Format(time.RFC3339Nano), revokedAt.Format(time.RFC3339Nano))
		}
	}
	return nil
}

func parseHistoricalTimestamp(value string) (time.Time, error) {
	if strings.TrimSpace(value) == "" {
		return time.Time{}, fmt.Errorf("timestamp is required")
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse timestamp %q: %w", value, err)
	}
	return parsed.UTC(), nil
}

const (
	RunStatusCommitted = "committed"
	RunStatusFailed    = "failed"

	MediaKindStream = "stream"
	MediaKindVolume = "volume"
	MediaKindPath   = "path"

	PhasePrepared = "prepared"
	PhaseStopping = "stopping"
	PhaseStopped  = "stopped"
	PhaseStaged   = "staged"
	PhaseStaging  = "staging"
	PhaseMutating = "mutating"
	PhaseStarting = "starting"
	PhaseComplete = "complete"
	PhaseFailed   = "failed"

	OperationBackup    = "backup"
	OperationRestore   = "restore"
	OperationRecover   = "recover"
	OperationLiveDrill = "live_drill"

	DrillResultSuccess = "success"
	DrillResultFailure = "failure"
)

// RunRecord is the signed commit point for a backup run.
type RunRecord struct {
	Schema             int               `json:"schema"`
	RunID              string            `json:"run_id"`
	Project            string            `json:"project"`
	Env                string            `json:"env"`
	Status             string            `json:"status"`
	StartedAt          string            `json:"started_at"`
	FinishedAt         string            `json:"finished_at"`
	ConfigHash         string            `json:"config_hash"`
	ExpectedComponents []string          `json:"expected_components,omitempty"`
	Components         []ComponentRecord `json:"components"`
	ResticCheck        ResticCheck       `json:"restic_check"`
	Verification       Verification      `json:"verification"`
	ToolVersions       ToolVersions      `json:"tool_versions"`
	Error              string            `json:"error,omitempty"`
	Reason             string            `json:"reason,omitempty"`
	TombstonedAt       string            `json:"tombstoned_at,omitempty"`
	TombstonedBy       string            `json:"tombstoned_by,omitempty"`
}

// VerificationManifest describes the expected restored contents of a component.
type VerificationManifest struct {
	Version         int              `json:"version"`
	Empty           bool             `json:"empty"`
	Tables          map[string]int64 `json:"tables,omitempty"`
	Objects         []string         `json:"objects,omitempty"`
	StreamSHA256    string           `json:"stream_sha256,omitempty"`
	GlobalsSHA256   string           `json:"globals_sha256,omitempty"`
	FileCount       int64            `json:"file_count,omitempty"`
	TotalBytes      int64            `json:"total_bytes,omitempty"`
	TreeHash        string           `json:"tree_hash,omitempty"`
	TreeContentHash string           `json:"tree_content_hash,omitempty"`
	HardlinkGroups  [][]string       `json:"hardlink_groups,omitempty"`
}

type ComponentRecord struct {
	Name              string                    `json:"name"`
	Host              string                    `json:"host"`
	Type              string                    `json:"type"`
	SnapshotID        string                    `json:"snapshot_id"`
	MediaKind         string                    `json:"media_kind"`
	Service           string                    `json:"service,omitempty"`
	Database          string                    `json:"database,omitempty"`
	DBEngine          string                    `json:"db_engine,omitempty"`
	DBVersion         string                    `json:"db_version,omitempty"`
	Image             string                    `json:"image,omitempty"`
	Charset           string                    `json:"charset,omitempty"`
	Collation         string                    `json:"collation,omitempty"`
	GlobalsPolicy     string                    `json:"globals_policy,omitempty"`
	Volume            string                    `json:"volume,omitempty"`
	Path              string                    `json:"path,omitempty"`
	Primary           string                    `json:"primary,omitempty"`
	UncompressedBytes *int64                    `json:"uncompressed_bytes,omitempty"`
	PostgresDatabase  *PostgresDatabaseMetadata `json:"postgres_database,omitempty"`
	Manifest          *VerificationManifest     `json:"manifest,omitempty"`
}

// PostgresDatabaseMetadata captures database-level attributes omitted by
// pg_dump -Fc without --create.
type PostgresDatabaseMetadata struct {
	Encoding       string                `json:"encoding"`
	Collate        string                `json:"collate"`
	Ctype          string                `json:"ctype"`
	LocaleProvider string                `json:"locale_provider,omitempty"`
	Locale         string                `json:"locale,omitempty"`
	Owner          string                `json:"owner"`
	ACLSet         bool                  `json:"acl_set,omitempty"`
	ACL            []string              `json:"acl,omitempty"`
	RoleSettings   []PostgresRoleSetting `json:"role_settings,omitempty"`
}

// PostgresRoleSetting is one pg_db_role_setting row for the database; an
// empty Role means the database-wide (setrole = 0) setting.
type PostgresRoleSetting struct {
	Role   string   `json:"role,omitempty"`
	Config []string `json:"config"`
}

type ResticCheck struct {
	Performed      bool   `json:"performed"`
	ReadDataSubset string `json:"read_data_subset,omitempty"`
	OK             bool   `json:"ok"`
	Error          string `json:"error,omitempty"`
}

type Verification struct {
	OK     bool          `json:"ok"`
	Errors []string      `json:"errors,omitempty"`
	Checks []CheckResult `json:"checks,omitempty"`
}

type CheckResult struct {
	Component string `json:"component"`
	Driver    string `json:"driver"`
	OK        bool   `json:"ok"`
	Detail    string `json:"detail,omitempty"`
}

type ToolVersions struct {
	Fudge    string `json:"fudge,omitempty"`
	Restic   string `json:"restic,omitempty"`
	Uncloudd string `json:"uncloudd,omitempty"`
}

// RecordEntry is a loaded run record with signature validity.
type RecordEntry struct {
	RunID  string
	Record RunRecord
	Valid  bool
	Error  string
	ETag   string
}

// NewRunID returns a UTC time-sortable run ID with a random suffix.
func NewRunID(now time.Time) string {
	random := make([]byte, 3)
	if _, err := rand.Read(random); err != nil {
		panic("fudge: crypto/rand unavailable for run ID generation: " + err.Error())
	}
	return now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(random)
}

const runRecordDomain = "run_record"

func validateRunID(runID string) error {
	if !runIDPattern.MatchString(runID) {
		return fmt.Errorf("invalid run_id %q (want YYYYMMDDTHHMMSSZ-xxxxxx)", runID)
	}
	return nil
}

// SaveRunRecord signs and writes a new run record atomically, rejecting duplicates.
func SaveRunRecord(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, record RunRecord) (string, error) {
	record.Schema = 1
	if err := validateRunID(record.RunID); err != nil {
		return "", err
	}
	if err := validateRunRecordForWrite(record); err != nil {
		return "", err
	}
	project, env, err := store.prefixParts()
	if err != nil {
		return "", err
	}
	if record.Project != project || record.Env != env {
		return "", fmt.Errorf("run record project/env %q/%q does not match store prefix %q/%q", record.Project, record.Env, project, env)
	}
	data, err := sign.SignEnvelope(privateKey, runRecordDomain, record)
	if err != nil {
		return "", err
	}
	etag, err := store.PutConditional(ctx, RunKey(record.RunID), data, "application/json", "*", "")
	if errors.Is(err, ErrPrecondition) {
		return "", fmt.Errorf("%w: %s", ErrRunRecordExists, record.RunID)
	}
	if err != nil {
		return "", err
	}
	return etag, nil
}

// RunKey returns the run record key for a run ID.
func RunKey(runID string) string { return "runs/" + runID + ".json" }

// LoadRunRecord loads and verifies one run record bound to its object key.
func LoadRunRecord(ctx context.Context, store *Store, publicKey ed25519.PublicKey, runID string, trusted ...ed25519.PublicKey) (*RecordEntry, error) {
	return loadRunRecord(ctx, store, publicKey, trusted, nil, runID)
}

// LoadRunRecordWithHistorical loads one run record accepting active trusted
// keys and timestamp-bounded historical keys.
func LoadRunRecordWithHistorical(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted []ed25519.PublicKey, historical []HistoricalKey, runID string) (*RecordEntry, error) {
	return loadRunRecord(ctx, store, publicKey, trusted, historical, runID)
}

func loadRunRecord(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted []ed25519.PublicKey, historical []HistoricalKey, runID string) (*RecordEntry, error) {
	if err := validateRunID(runID); err != nil {
		return nil, err
	}
	project, env, err := store.prefixParts()
	if err != nil {
		return nil, err
	}
	data, metadata, err := store.GetWithMetadata(ctx, RunKey(runID))
	if err != nil {
		return nil, err
	}
	keys := append([]ed25519.PublicKey{publicKey}, trusted...)
	entry := parseRunRecord(ctx, store, data, metadata.LastModified, keys, historical, runID, project, env)
	entry.ETag = metadata.ETag
	if err := applyTombstone(ctx, store, entry, keys, historical, project, env); err != nil {
		return nil, err
	}
	return entry, nil
}

// ListRunRecordsOptions controls run record listing behavior.
type ListRunRecordsOptions struct {
	// SkipTombstonedBodies omits entries for runs that already have a tombstone
	// object (valid or invalid) without fetching their run record bodies.
	// Callers that only need eligible runs may set this to avoid extra GETs;
	// omitted entries are never eligible.
	SkipTombstonedBodies bool
}

// ListRunRecords loads all run records, flagging invalid entries and sorting newest first.
func ListRunRecords(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted ...ed25519.PublicKey) ([]RecordEntry, error) {
	return listRunRecords(ctx, store, publicKey, trusted, nil, ListRunRecordsOptions{})
}

// ListRunRecordsWithHistorical loads all run records accepting active trusted
// keys and timestamp-bounded historical keys.
func ListRunRecordsWithHistorical(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted []ed25519.PublicKey, historical []HistoricalKey) ([]RecordEntry, error) {
	return listRunRecords(ctx, store, publicKey, trusted, historical, ListRunRecordsOptions{})
}

// ListRunRecordsWithOptions loads run records accepting active trusted keys
// and timestamp-bounded historical keys with explicit listing options.
func ListRunRecordsWithOptions(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted []ed25519.PublicKey, historical []HistoricalKey, opts ListRunRecordsOptions) ([]RecordEntry, error) {
	return listRunRecords(ctx, store, publicKey, trusted, historical, opts)
}

const (
	runRecordFetchWorkers  = 16
	runRecordFetchAttempts = 3
	runRecordRetryBase     = 25 * time.Millisecond
)

type fetchedObject struct {
	data     []byte
	metadata ObjectMetadata
	err      error
}

func listRunRecords(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted []ed25519.PublicKey, historical []HistoricalKey, opts ListRunRecordsOptions) ([]RecordEntry, error) {
	project, env, err := store.prefixParts()
	if err != nil {
		return nil, err
	}
	keys, err := store.List(ctx, "runs/")
	if err != nil {
		return nil, err
	}
	keysList := append([]ed25519.PublicKey{publicKey}, trusted...)
	tombstones, invalidTombstones, err := loadTombstoneSet(ctx, store, keysList, historical, project, env)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fetchKeys := runRecordKeys(keys)
	if opts.SkipTombstonedBodies {
		fetchKeys = filterTombstonedRunKeys(fetchKeys, tombstones, invalidTombstones)
	}
	fetched := fetchObjectsParallel(ctx, store, fetchKeys)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries := make([]RecordEntry, 0, len(fetchKeys))
	for index, key := range fetchKeys {
		runID := runRecordID(key)
		result := fetched[index]
		entry := runRecordEntryFromFetched(ctx, store, key, runID, result, keysList, historical, project, env)
		applyTombstoneEntry(entry, tombstones, invalidTombstones)
		entries = append(entries, *entry)
	}
	sort.SliceStable(entries, func(i, j int) bool {
		return recordNewer(entries[i].Record, entries[j].Record)
	})
	return entries, nil
}

func runRecordKeys(keys []string) []string {
	filtered := make([]string, 0, len(keys))
	for _, key := range keys {
		if !strings.HasSuffix(key, ".json") {
			continue
		}
		if strings.Contains(runRecordID(key), "/") {
			continue
		}
		filtered = append(filtered, key)
	}
	sort.Strings(filtered)
	return filtered
}

func runRecordID(key string) string {
	return strings.TrimSuffix(strings.TrimPrefix(key, "runs/"), ".json")
}

func filterTombstonedRunKeys(keys []string, tombstones map[string]runTombstone, invalid map[string]error) []string {
	filtered := make([]string, 0, len(keys))
	for _, key := range keys {
		runID := runRecordID(key)
		if _, ok := tombstones[runID]; ok {
			continue
		}
		if _, ok := invalid[runID]; ok {
			continue
		}
		filtered = append(filtered, key)
	}
	return filtered
}

func runRecordEntryFromFetched(ctx context.Context, store *Store, key, runID string, result fetchedObject, publicKeys []ed25519.PublicKey, historical []HistoricalKey, project, env string) *RecordEntry {
	if result.err != nil {
		return &RecordEntry{
			RunID: runID, Valid: false,
			Error: fmt.Sprintf("read run record %s: %v", key, result.err),
		}
	}
	entry := parseRunRecord(ctx, store, result.data, result.metadata.LastModified, publicKeys, historical, runID, project, env)
	entry.ETag = result.metadata.ETag
	return entry
}

func applyTombstoneEntry(entry *RecordEntry, tombstones map[string]runTombstone, invalidTombstones map[string]error) {
	if tombstoneErr, ok := invalidTombstones[entry.RunID]; ok {
		entry.Valid = false
		if entry.Error == "" {
			entry.Error = "tombstone: " + tombstoneErr.Error()
		} else {
			entry.Error += "; tombstone: " + tombstoneErr.Error()
		}
		return
	}
	if tombstone, ok := tombstones[entry.RunID]; ok {
		entry.Record.TombstonedAt = tombstone.TombstonedAt
		entry.Record.TombstonedBy = tombstone.TombstonedBy
	}
}

func fetchObjectsParallel(ctx context.Context, store *Store, keys []string) []fetchedObject {
	results := make([]fetchedObject, len(keys))
	if len(keys) == 0 {
		return results
	}
	workers := min(runRecordFetchWorkers, len(keys))
	var next atomic.Int64
	var waitGroup sync.WaitGroup
	for range workers {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			for {
				index := int(next.Add(1)) - 1
				if index >= len(keys) {
					return
				}
				results[index] = fetchObjectWithRetry(ctx, store, keys[index])
			}
		}()
	}
	waitGroup.Wait()
	return results
}

func fetchObjectWithRetry(ctx context.Context, store *Store, key string) fetchedObject {
	var lastErr error
	for attempt := range runRecordFetchAttempts {
		if err := ctx.Err(); err != nil {
			return fetchedObject{err: err}
		}
		data, metadata, err := store.GetWithMetadata(ctx, key)
		if err == nil {
			return fetchedObject{data: data, metadata: metadata}
		}
		lastErr = err
		if !retryableRunRecordReadError(err) || attempt == runRecordFetchAttempts-1 {
			break
		}
		if waitErr := waitRunRecordRetry(ctx, runRecordRetryBase<<attempt); waitErr != nil {
			return fetchedObject{err: waitErr}
		}
	}
	return fetchedObject{err: lastErr}
}

func retryableRunRecordReadError(err error) bool {
	return !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrPrecondition)
}

func waitRunRecordRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func parseRunRecord(ctx context.Context, store *Store, data []byte, lastModified time.Time, publicKeys []ed25519.PublicKey, historical []HistoricalKey, expectedRunID, project, env string) *RecordEntry {
	raw, err := verifyEnvelopeWithHistorical(publicKeys, historical, runRecordDomain, RunKey(expectedRunID), data, lastModified)
	if err != nil {
		var envelope struct {
			Record json.RawMessage `json:"record"`
		}
		_ = json.Unmarshal(data, &envelope)
		var partial RunRecord
		_ = json.Unmarshal(envelope.Record, &partial)
		partial.RunID = expectedRunID
		return &RecordEntry{RunID: expectedRunID, Record: partial, Valid: false, Error: err.Error()}
	}
	var record RunRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return &RecordEntry{RunID: expectedRunID, Valid: false, Error: "decode record: " + err.Error()}
	}
	entry := &RecordEntry{RunID: expectedRunID, Record: record, Valid: true}
	switch {
	case record.Schema != 1:
		entry.Valid = false
		entry.Error = fmt.Sprintf("unsupported run record schema %d", record.Schema)
	case validateRunID(record.RunID) != nil:
		entry.Valid = false
		entry.Error = validateRunID(record.RunID).Error()
	case record.RunID != expectedRunID:
		entry.Valid = false
		entry.Error = fmt.Sprintf("run record run_id %q does not match object key %q", record.RunID, expectedRunID)
		record.RunID = expectedRunID
		entry.Record = record
	case record.Project != project || record.Env != env:
		entry.Valid = false
		entry.Error = fmt.Sprintf("run record project/env %q/%q does not match store prefix %q/%q", record.Project, record.Env, project, env)
	}
	if entry.Valid {
		for _, component := range record.Components {
			if err := validateUncompressedBytes(component); err != nil {
				entry.Valid = false
				entry.Error = err.Error()
				break
			}
		}
	}
	return entry
}

// Eligible reports whether a record may be selected for restore/drill/retention.
func (e RecordEntry) Eligible() bool {
	if !e.Valid || e.Record.Status != RunStatusCommitted || !e.Record.Verification.OK {
		return false
	}
	if e.Record.TombstonedAt != "" {
		return false
	}
	if !e.Record.ResticCheck.Performed || !e.Record.ResticCheck.OK {
		return false
	}
	return hasFullComponentSet(e.Record)
}

func hasFullComponentSet(record RunRecord) bool {
	if len(record.Components) == 0 || len(record.ExpectedComponents) == 0 {
		return false
	}
	expected, ok := expectedComponentSet(record.ExpectedComponents)
	if !ok {
		return false
	}
	seen := map[string]bool{}
	for _, component := range record.Components {
		if !componentRecordValid(component, expected) {
			return false
		}
		if seen[component.Name] {
			return false
		}
		seen[component.Name] = true
	}
	for name := range expected {
		if !seen[name] {
			return false
		}
	}
	return true
}

func expectedComponentSet(names []string) (map[string]bool, bool) {
	expected := map[string]bool{}
	for _, name := range names {
		if name == "" || expected[name] {
			return nil, false
		}
		expected[name] = true
	}
	return expected, true
}

func componentRecordValid(component ComponentRecord, expected map[string]bool) bool {
	if !expected[component.Name] {
		return false
	}
	return ValidateComponentManifest(component) == nil
}

func expectedMediaKind(driverType string) string {
	switch driverType {
	case "postgres", "mysql", "sqlite":
		return MediaKindStream
	case "volume":
		return MediaKindVolume
	case "path":
		return MediaKindPath
	default:
		return ""
	}
}

// TombstoneKey returns the immutable tombstone object key for a pruned run ID.
func TombstoneKey(runID string) string { return "runs/tombstones/" + runID + ".json" }

type runTombstone struct {
	Schema       int    `json:"schema"`
	RunID        string `json:"run_id"`
	Project      string `json:"project"`
	Env          string `json:"env"`
	TombstonedAt string `json:"tombstoned_at"`
	TombstonedBy string `json:"tombstoned_by"`
}

const runTombstoneDomain = "run_tombstone"

func loadTombstoneSet(ctx context.Context, store *Store, publicKeys []ed25519.PublicKey, historical []HistoricalKey, project, env string) (map[string]runTombstone, map[string]error, error) {
	keys, err := store.List(ctx, "runs/tombstones/")
	if err != nil {
		return nil, nil, err
	}
	tombstoneKeys := make([]string, 0, len(keys))
	for _, key := range keys {
		if !strings.HasSuffix(key, ".json") {
			continue
		}
		runID := strings.TrimSuffix(strings.TrimPrefix(key, "runs/tombstones/"), ".json")
		if runID == "" || strings.Contains(runID, "/") {
			continue
		}
		tombstoneKeys = append(tombstoneKeys, key)
	}
	sort.Strings(tombstoneKeys)
	fetched := fetchObjectsParallel(ctx, store, tombstoneKeys)
	tombstones := map[string]runTombstone{}
	invalid := map[string]error{}
	for index, key := range tombstoneKeys {
		runID := strings.TrimSuffix(strings.TrimPrefix(key, "runs/tombstones/"), ".json")
		result := fetched[index]
		if result.err != nil {
			invalid[runID] = fmt.Errorf("read tombstone %s: %w", key, result.err)
			continue
		}
		tombstone, err := parseTombstone(ctx, store, result.data, result.metadata.LastModified, publicKeys, historical, runID, project, env)
		if err != nil {
			invalid[runID] = fmt.Errorf("tombstone %s: %w", key, err)
			continue
		}
		tombstones[runID] = tombstone
	}
	return tombstones, invalid, nil
}

func parseTombstone(ctx context.Context, store *Store, data []byte, lastModified time.Time, publicKeys []ed25519.PublicKey, historical []HistoricalKey, expectedRunID, project, env string) (runTombstone, error) {
	raw, err := verifyEnvelopeWithHistorical(publicKeys, historical, runTombstoneDomain, TombstoneKey(expectedRunID), data, lastModified)
	if err != nil {
		return runTombstone{}, fmt.Errorf("%w: verify tombstone: %w", ErrInvalidRecord, err)
	}
	var tombstone runTombstone
	if err := json.Unmarshal(raw, &tombstone); err != nil {
		return runTombstone{}, fmt.Errorf("%w: decode tombstone: %v", ErrInvalidRecord, err)
	}
	if tombstone.Schema != 1 || tombstone.RunID != expectedRunID || tombstone.Project != project || tombstone.Env != env || tombstone.TombstonedAt == "" {
		return runTombstone{}, fmt.Errorf("%w: tombstone identity mismatch", ErrInvalidRecord)
	}
	return tombstone, nil
}

func applyTombstone(ctx context.Context, store *Store, entry *RecordEntry, publicKeys []ed25519.PublicKey, historical []HistoricalKey, project, env string) error {
	data, metadata, err := store.GetWithMetadata(ctx, TombstoneKey(entry.RunID))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	tombstone, err := parseTombstone(ctx, store, data, metadata.LastModified, publicKeys, historical, entry.RunID, project, env)
	if err != nil {
		return err
	}
	entry.Record.TombstonedAt = tombstone.TombstonedAt
	entry.Record.TombstonedBy = tombstone.TombstonedBy
	return nil
}

// TombstoneRunRecord marks a pruned run record without deleting it. It writes
// and verifies the immutable signed tombstone object first, then re-signs the
// run record with ETag CAS.
func TombstoneRunRecord(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, entry RecordEntry, actor string, now time.Time, trusted ...ed25519.PublicKey) error {
	return tombstoneRunRecord(ctx, store, privateKey, entry, actor, now, trusted, nil)
}

// TombstoneRunRecordWithHistorical tombstones a run record accepting active
// trusted keys and timestamp-bounded historical keys for existing tombstones.
func TombstoneRunRecordWithHistorical(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, entry RecordEntry, actor string, now time.Time, trusted []ed25519.PublicKey, historical []HistoricalKey) error {
	return tombstoneRunRecord(ctx, store, privateKey, entry, actor, now, trusted, historical)
}

func tombstoneRunRecord(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, entry RecordEntry, actor string, now time.Time, trusted []ed25519.PublicKey, historical []HistoricalKey) error {
	if !entry.Valid {
		return fmt.Errorf("cannot tombstone invalid run record %q", entry.RunID)
	}
	if entry.ETag == "" {
		return fmt.Errorf("cannot tombstone run record %q without ETag", entry.RunID)
	}
	if entry.Record.RunID != entry.RunID {
		return fmt.Errorf("tombstone entry run_id %q does not match record %q", entry.RunID, entry.Record.RunID)
	}
	project, env, err := store.prefixParts()
	if err != nil {
		return err
	}
	if entry.Record.Project != project || entry.Record.Env != env {
		return fmt.Errorf("run record project/env %q/%q does not match store prefix %q/%q", entry.Record.Project, entry.Record.Env, project, env)
	}
	desired := runTombstone{
		Schema: 1, RunID: entry.Record.RunID, Project: project, Env: env,
		TombstonedAt: now.UTC().Format(time.RFC3339), TombstonedBy: actor,
	}
	tombstone, reused, err := writeOrVerifyTombstone(ctx, store, privateKey, desired, trusted, historical)
	if err != nil {
		return err
	}
	if !reused && tombstone != desired {
		return fmt.Errorf("%w: tombstone object for run %s does not match signed data", ErrInvalidRecord, entry.Record.RunID)
	}
	if entry.Record.TombstonedAt != "" && (entry.Record.TombstonedAt != tombstone.TombstonedAt || entry.Record.TombstonedBy != tombstone.TombstonedBy) {
		return fmt.Errorf("%w: run record tombstone fields do not match tombstone object for %s", ErrInvalidRecord, entry.Record.RunID)
	}
	record := entry.Record
	record.Schema = 1
	record.TombstonedAt = tombstone.TombstonedAt
	record.TombstonedBy = tombstone.TombstonedBy
	data, err := sign.SignEnvelope(privateKey, runRecordDomain, record)
	if err != nil {
		return err
	}
	_, err = store.PutConditional(ctx, RunKey(record.RunID), data, "application/json", "", entry.ETag)
	if errors.Is(err, ErrPrecondition) {
		return fmt.Errorf("%w: run record %s changed", ErrRunRecordConflict, record.RunID)
	}
	if err != nil {
		return err
	}
	return nil
}

// EnsureTombstoneObject writes or verifies the signed tombstone object for an
// already tombstoned run record when a prior partial prune failed to write it.
func EnsureTombstoneObject(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, entry RecordEntry, trusted ...ed25519.PublicKey) error {
	return ensureTombstoneObject(ctx, store, privateKey, entry, trusted, nil)
}

// EnsureTombstoneObjectWithHistorical verifies or repairs a tombstone object
// accepting active trusted keys and timestamp-bounded historical keys.
func EnsureTombstoneObjectWithHistorical(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, entry RecordEntry, trusted []ed25519.PublicKey, historical []HistoricalKey) error {
	return ensureTombstoneObject(ctx, store, privateKey, entry, trusted, historical)
}

func ensureTombstoneObject(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, entry RecordEntry, trusted []ed25519.PublicKey, historical []HistoricalKey) error {
	if !entry.Valid || entry.Record.TombstonedAt == "" {
		return nil
	}
	if entry.Record.RunID != entry.RunID {
		return fmt.Errorf("tombstone entry run_id %q does not match record %q", entry.RunID, entry.Record.RunID)
	}
	project, env, err := store.prefixParts()
	if err != nil {
		return err
	}
	if entry.Record.Project != project || entry.Record.Env != env {
		return fmt.Errorf("run record project/env %q/%q does not match store prefix %q/%q", entry.Record.Project, entry.Record.Env, project, env)
	}
	desired := runTombstone{
		Schema: 1, RunID: entry.Record.RunID, Project: project, Env: env,
		TombstonedAt: entry.Record.TombstonedAt, TombstonedBy: entry.Record.TombstonedBy,
	}
	tombstone, reused, err := writeOrVerifyTombstone(ctx, store, privateKey, desired, trusted, historical)
	if err != nil {
		return err
	}
	if reused && tombstone != desired {
		return fmt.Errorf("%w: existing tombstone object for run %s does not match record tombstone fields", ErrInvalidRecord, entry.Record.RunID)
	}
	if !reused && tombstone != desired {
		return fmt.Errorf("%w: tombstone object for run %s does not match signed data", ErrInvalidRecord, entry.Record.RunID)
	}
	return nil
}

// RepairTombstoneObjects writes or verifies the signed tombstone object for
// every tombstoned record, repairing records left missing their object by a
// partial prune.
func RepairTombstoneObjects(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, entries []RecordEntry, trusted ...ed25519.PublicKey) error {
	return repairTombstoneObjects(ctx, store, privateKey, entries, trusted, nil)
}

// RepairTombstoneObjectsWithHistorical repairs tombstone objects accepting
// active trusted keys and timestamp-bounded historical keys.
func RepairTombstoneObjectsWithHistorical(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, entries []RecordEntry, trusted []ed25519.PublicKey, historical []HistoricalKey) error {
	return repairTombstoneObjects(ctx, store, privateKey, entries, trusted, historical)
}

func repairTombstoneObjects(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, entries []RecordEntry, trusted []ed25519.PublicKey, historical []HistoricalKey) error {
	for _, entry := range entries {
		if !entry.Valid || entry.Record.TombstonedAt == "" {
			continue
		}
		if err := ensureTombstoneObject(ctx, store, privateKey, entry, trusted, historical); err != nil {
			return err
		}
	}
	return nil
}

func writeOrVerifyTombstone(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, desired runTombstone, trusted []ed25519.PublicKey, historical []HistoricalKey) (runTombstone, bool, error) {
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return runTombstone{}, false, fmt.Errorf("tombstone requires ed25519 private key")
	}
	data, err := sign.SignEnvelope(privateKey, runTombstoneDomain, desired)
	if err != nil {
		return runTombstone{}, false, err
	}
	_, putErr := store.PutConditional(ctx, TombstoneKey(desired.RunID), data, "application/json", "*", "")
	if putErr != nil && !errors.Is(putErr, ErrPrecondition) {
		return runTombstone{}, false, fmt.Errorf("write tombstone for run %s: %w", desired.RunID, putErr)
	}
	reused := errors.Is(putErr, ErrPrecondition)
	existingData, existingMetadata, getErr := store.GetWithMetadata(ctx, TombstoneKey(desired.RunID))
	if getErr != nil {
		return runTombstone{}, reused, fmt.Errorf("verify tombstone for run %s: %w", desired.RunID, getErr)
	}
	verifyKeys := append([]ed25519.PublicKey{publicKey}, trusted...)
	tombstone, parseErr := parseTombstone(ctx, store, existingData, existingMetadata.LastModified, verifyKeys, historical, desired.RunID, desired.Project, desired.Env)
	if parseErr != nil {
		return runTombstone{}, reused, fmt.Errorf("verify tombstone for run %s: %w", desired.RunID, parseErr)
	}
	return tombstone, reused, nil
}

type SnapshotInfo struct {
	ID   string
	Tags []string
	Time time.Time
}

// RunIDFromTags extracts the run tag value from restic tags.
func RunIDFromTags(tags []string) string {
	for _, tag := range tags {
		if strings.HasPrefix(tag, "run=") {
			return strings.TrimPrefix(tag, "run=")
		}
	}
	return ""
}

// TagValue returns the value for key=<value> in restic tags.
func TagValue(tags []string, key string) string {
	prefix := key + "="
	for _, tag := range tags {
		if strings.HasPrefix(tag, prefix) {
			return strings.TrimPrefix(tag, prefix)
		}
	}
	return ""
}

// ComponentFromTags extracts the component tag value.
func ComponentFromTags(tags []string) string {
	for _, tag := range tags {
		if strings.HasPrefix(tag, "component=") {
			return strings.TrimPrefix(tag, "component=")
		}
	}
	return ""
}

// RetentionPlan describes what retention will keep, prune, and tombstone.
type RetentionPlan struct {
	KeepCommitted      []string
	PruneCommitted     []string
	PruneFailed        []string
	TombstoneOnly      []string
	RetainedIneligible []string
	SnapshotIDs        []string
	SnapshotRunIDs     map[string][]string
	OrphanSnapshots    []string
	CommittedCount     int
}

// ComputeRetention computes retention selection from verified records and snapshots.
func ComputeRetention(entries []RecordEntry, snapshots []SnapshotInfo, now time.Time, keepLast, keepFailedDays int) (RetentionPlan, error) {
	plan := RetentionPlan{SnapshotRunIDs: map[string][]string{}}
	committed, failed, ineligibleCommitted, committedCount := collectRetentionEntries(entries)
	plan.CommittedCount = committedCount
	if len(committed) == 0 {
		return plan, fmt.Errorf("refusing prune: no eligible committed run exists")
	}
	planCommittedRetention(&plan, committed, keepLast)
	planFailedRetention(&plan, failed, ineligibleCommitted, now, keepFailedDays)
	indexSnapshotRuns(&plan, snapshots)
	plan.OrphanSnapshots = FindOrphanSnapshots(snapshots, entries, plan)
	return plan, nil
}

func collectRetentionEntries(entries []RecordEntry) (committed, failed, ineligibleCommitted []RecordEntry, committedCount int) {
	for _, entry := range entries {
		if !entry.Valid || entry.Record.TombstonedAt != "" {
			continue
		}
		switch entry.Record.Status {
		case RunStatusCommitted:
			committedCount++
			if entry.Eligible() {
				committed = append(committed, entry)
			} else {
				ineligibleCommitted = append(ineligibleCommitted, entry)
				failed = append(failed, entry)
			}
		case RunStatusFailed:
			failed = append(failed, entry)
		}
	}
	return committed, failed, ineligibleCommitted, committedCount
}

func planCommittedRetention(plan *RetentionPlan, committed []RecordEntry, keepLast int) {
	sort.SliceStable(committed, func(i, j int) bool {
		return recordNewer(committed[i].Record, committed[j].Record)
	})
	if keepLast > len(committed) {
		keepLast = len(committed)
	}
	for index, entry := range committed {
		if index < keepLast {
			plan.KeepCommitted = append(plan.KeepCommitted, entry.Record.RunID)
			continue
		}
		plan.PruneCommitted = append(plan.PruneCommitted, entry.Record.RunID)
		appendComponentSnapshots(plan, entry.Record)
	}
}

func planFailedRetention(plan *RetentionPlan, failed, ineligibleCommitted []RecordEntry, now time.Time, keepFailedDays int) {
	cutoff := now.Add(-time.Duration(keepFailedDays) * 24 * time.Hour)
	ineligibleIDs := map[string]bool{}
	for _, entry := range ineligibleCommitted {
		ineligibleIDs[entry.Record.RunID] = true
	}
	for _, entry := range failed {
		if keepFailedRun(entry.Record, cutoff, keepFailedDays) {
			if ineligibleIDs[entry.Record.RunID] {
				plan.RetainedIneligible = append(plan.RetainedIneligible, entry.Record.RunID)
			}
			continue
		}
		if recordSnapshotIDs(entry.Record) != nil {
			plan.PruneFailed = append(plan.PruneFailed, entry.Record.RunID)
			appendComponentSnapshots(plan, entry.Record)
		} else {
			plan.TombstoneOnly = append(plan.TombstoneOnly, entry.Record.RunID)
		}
	}
}

func keepFailedRun(record RunRecord, cutoff time.Time, keepFailedDays int) bool {
	finished, err := parseRecordTime(record.FinishedAt)
	if err != nil {
		finished = parseRunIDTime(record.RunID)
	}
	if keepFailedDays <= 0 {
		return false
	}
	if finished.IsZero() {
		return true
	}
	return finished.After(cutoff)
}

func indexSnapshotRuns(plan *RetentionPlan, snapshots []SnapshotInfo) {
	for _, snapshot := range snapshots {
		runID := RunIDFromTags(snapshot.Tags)
		if runID != "" {
			plan.SnapshotRunIDs[runID] = append(plan.SnapshotRunIDs[runID], snapshot.ID)
		}
	}
}

func appendComponentSnapshots(plan *RetentionPlan, record RunRecord) {
	for _, component := range record.Components {
		if component.SnapshotID != "" {
			plan.SnapshotIDs = append(plan.SnapshotIDs, component.SnapshotID)
		}
	}
}

func recordSnapshotIDs(record RunRecord) []string {
	ids := []string{}
	for _, component := range record.Components {
		if component.SnapshotID != "" {
			ids = append(ids, component.SnapshotID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return ids
}

func recordNewer(first, second RunRecord) bool {
	firstTime := recordSortTime(first)
	secondTime := recordSortTime(second)
	if !firstTime.Equal(secondTime) {
		return firstTime.After(secondTime)
	}
	return first.RunID > second.RunID
}

func recordSortTime(record RunRecord) time.Time {
	if parsed, err := parseRecordTime(record.StartedAt); err == nil {
		return parsed
	}
	if parsed, err := parseRecordTime(record.FinishedAt); err == nil {
		return parsed
	}
	return parseRunIDTime(record.RunID)
}

func parseRecordTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, fmt.Errorf("empty time")
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

func parseRunIDTime(runID string) time.Time {
	if len(runID) < 16 {
		return time.Time{}
	}
	parsed, err := time.Parse("20060102T150405Z", runID[:16])
	if err != nil {
		return time.Time{}
	}
	return parsed.UTC()
}

// FindOrphanSnapshots reports snapshots whose run ID matches no retained non-tombstoned record.
func FindOrphanSnapshots(snapshots []SnapshotInfo, entries []RecordEntry, plan RetentionPlan) []string {
	retained := map[string]bool{}
	for _, entry := range entries {
		if entry.Valid && entry.Record.TombstonedAt == "" {
			retained[entry.Record.RunID] = true
		}
	}
	pruned := map[string]bool{}
	for _, id := range plan.PruneCommitted {
		pruned[id] = true
	}
	for _, id := range plan.PruneFailed {
		pruned[id] = true
	}
	for _, id := range plan.TombstoneOnly {
		pruned[id] = true
	}
	orphans := []string{}
	for _, snapshot := range snapshots {
		runID := RunIDFromTags(snapshot.Tags)
		if runID != "" && (retained[runID] || pruned[runID]) {
			continue
		}
		orphans = append(orphans, snapshot.ID)
	}
	sort.Strings(orphans)
	return orphans
}

// FindOrphanSnapshotsAfterPrune reports snapshots not belonging to retained non-tombstoned records.
func FindOrphanSnapshotsAfterPrune(snapshots []SnapshotInfo, entries []RecordEntry) []string {
	retained := map[string]bool{}
	for _, entry := range entries {
		if entry.Valid && entry.Record.TombstonedAt == "" {
			retained[entry.Record.RunID] = true
		}
	}
	orphans := []string{}
	for _, snapshot := range snapshots {
		runID := RunIDFromTags(snapshot.Tags)
		if runID == "" || !retained[runID] {
			orphans = append(orphans, snapshot.ID)
		}
	}
	sort.Strings(orphans)
	return orphans
}
