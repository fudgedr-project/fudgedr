package s3store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// SyncStateKey is the production state object holding operator sync state.
const SyncStateKey = "state/sync.json"

const syncStateDomain = "sync_state"

// ErrSyncStateConflict reports an If-Match/If-None-Match CAS conflict when
// persisting state/sync.json.
var ErrSyncStateConflict = errors.New("sync state conflict")

// SyncState is the signed operator reconciliation state persisted at
// state/sync.json. It replaces the legacy operator-local EnvState file.
type SyncState struct {
	Schema                  int                      `json:"schema,omitempty"`
	Project                 string                   `json:"project"`
	Env                     string                   `json:"env"`
	Coordinator             string                   `json:"coordinator"`
	CoordinatorRotationFrom string                   `json:"coordinator_rotation_from,omitempty"`
	UncloudContext          string                   `json:"uncloud_context"`
	LiveTarget              bool                     `json:"live_target"`
	Hosts                   map[string]SyncHostState `json:"hosts"`
	DrillHost               *SyncHostState           `json:"drill_host,omitempty"`
	PendingCleanup          []SyncHostState          `json:"pending_cleanup,omitempty"`
	UpdatedAt               string                   `json:"updated_at"`
	ETag                    string                   `json:"-"`
}

// SyncHostState records what was reconciled on one host.
type SyncHostState struct {
	Machine       string `json:"machine,omitempty"`
	SSH           string `json:"ssh"`
	Role          string `json:"role"`
	PeerIP        string `json:"peer_ip,omitempty"`
	Arch          string `json:"arch"`
	FudgeHash     string `json:"fudge_hash"`
	ResticHash    string `json:"restic_hash"`
	FudgeVersion  string `json:"fudge_version"`
	ResticVersion string `json:"restic_version"`
	ConfigHash    string `json:"config_hash"`
	EnvHash       string `json:"env_hash"`
	Timer         bool   `json:"timer"`
}

func syncStateScope(store *Store) (string, string, error) {
	if store == nil {
		return "", "", fmt.Errorf("sync state store is required")
	}
	if store.IsLiveControl() {
		return "", "", fmt.Errorf("sync state must use production state scope, not live control")
	}
	project, env, err := store.prefixParts()
	if err != nil {
		return "", "", err
	}
	return project, env, nil
}

func validateSyncState(state *SyncState) error {
	if state == nil {
		return fmt.Errorf("sync state is required")
	}
	if state.Schema != 1 {
		return fmt.Errorf("unsupported sync state schema %d", state.Schema)
	}
	if strings.TrimSpace(state.Project) == "" || strings.TrimSpace(state.Env) == "" {
		return fmt.Errorf("sync state project and env are required")
	}
	if state.Hosts == nil {
		state.Hosts = map[string]SyncHostState{}
	}
	if strings.TrimSpace(state.UpdatedAt) == "" {
		return fmt.Errorf("sync state updated_at is required")
	}
	if _, err := time.Parse(time.RFC3339, state.UpdatedAt); err != nil {
		return fmt.Errorf("sync state updated_at must be RFC3339: %w", err)
	}
	return nil
}

// SaveSyncStateSigned signs and persists state/sync.json using conditional
// create when state.ETag is empty or If-Match CAS when it is set.
func SaveSyncStateSigned(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, state *SyncState) error {
	if len(privateKey) == 0 {
		return fmt.Errorf("sync state signing key is required")
	}
	project, env, err := syncStateScope(store)
	if err != nil {
		return err
	}
	if state == nil {
		return fmt.Errorf("sync state is required")
	}
	if state.Project != project || state.Env != env {
		return fmt.Errorf("sync state project/env %q/%q does not match store prefix %q/%q", state.Project, state.Env, project, env)
	}
	state.Schema = 1
	if state.Hosts == nil {
		state.Hosts = map[string]SyncHostState{}
	}
	now, err := store.Now(ctx)
	if err != nil {
		return fmt.Errorf("save sync state server time: %w", err)
	}
	state.UpdatedAt = now.Format(time.RFC3339)
	if err := validateSyncState(state); err != nil {
		return fmt.Errorf("save sync state: %w", err)
	}
	data, err := sign.SignEnvelope(privateKey, syncStateDomain, *state)
	if err != nil {
		return fmt.Errorf("sign sync state: %w", err)
	}
	var etag string
	if state.ETag == "" {
		etag, err = store.PutConditional(ctx, SyncStateKey, data, "application/json", "*", "")
	} else {
		etag, err = store.PutConditional(ctx, SyncStateKey, data, "application/json", "", state.ETag)
	}
	if errors.Is(err, ErrPrecondition) {
		return fmt.Errorf("%w: sync state changed concurrently; re-run sync", ErrSyncStateConflict)
	}
	if err != nil {
		return fmt.Errorf("save sync state: %w", err)
	}
	state.ETag = etag
	return nil
}

// LoadSyncStateSignedWithETag verifies and loads signed state/sync.json.
func LoadSyncStateSignedWithETag(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted ...ed25519.PublicKey) (*SyncState, string, error) {
	return LoadSyncStateSignedWithHistoricalWithETag(ctx, store, publicKey, trusted, nil)
}

// LoadSyncStateSigned loads signed state/sync.json without returning the ETag.
func LoadSyncStateSigned(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted ...ed25519.PublicKey) (*SyncState, error) {
	state, _, err := LoadSyncStateSignedWithETag(ctx, store, publicKey, trusted...)
	return state, err
}

// LoadSyncStateSignedWithHistoricalWithETag verifies and loads signed
// state/sync.json accepting active trusted keys and timestamp-bounded
// historical keys. It returns nil state when the object is absent.
func LoadSyncStateSignedWithHistoricalWithETag(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted []ed25519.PublicKey, historical []HistoricalKey) (*SyncState, string, error) {
	project, env, err := syncStateScope(store)
	if err != nil {
		return nil, "", err
	}
	if len(publicKey) == 0 {
		return nil, "", fmt.Errorf("sync state verification key is required")
	}
	data, metadata, err := store.GetWithMetadata(ctx, SyncStateKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, "", nil
		}
		return nil, "", fmt.Errorf("load sync state: %w", err)
	}
	keys := append([]ed25519.PublicKey{publicKey}, trusted...)
	raw, err := verifyEnvelopeWithHistorical(keys, historical, syncStateDomain, SyncStateKey, data, metadata.LastModified)
	if err != nil {
		return nil, metadata.ETag, fmt.Errorf("verify sync state: %w", err)
	}
	var state SyncState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, metadata.ETag, fmt.Errorf("decode sync state: %w", err)
	}
	if state.Hosts == nil {
		state.Hosts = map[string]SyncHostState{}
	}
	if state.Project != project || state.Env != env {
		return nil, metadata.ETag, fmt.Errorf("sync state project/env %q/%q does not match store prefix %q/%q", state.Project, state.Env, project, env)
	}
	if err := validateSyncState(&state); err != nil {
		return nil, metadata.ETag, err
	}
	state.ETag = metadata.ETag
	return &state, metadata.ETag, nil
}
