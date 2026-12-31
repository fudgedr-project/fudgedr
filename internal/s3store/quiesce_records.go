package s3store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

const quiesceStateKey = "state/quiesce.json"
const quiesceStateDomain = "quiesce_state"

// QuiesceState is persisted at state/quiesce.json.
type QuiesceState struct {
	Schema                 int                 `json:"schema"`
	Project                string              `json:"project"`
	Env                    string              `json:"env"`
	RunID                  string              `json:"run_id"`
	Operation              string              `json:"operation"`
	OperationID            string              `json:"operation_id,omitempty"`
	TargetContext          string              `json:"target_context"`
	Services               []string            `json:"services"`
	PriorRunningServices   []string            `json:"prior_running_services,omitempty"`
	PriorRunningRecorded   bool                `json:"prior_running_recorded,omitempty"`
	PriorRunningContainers map[string][]string `json:"prior_running_containers,omitempty"`
	Phase                  string              `json:"phase"`
	Mutated                bool                `json:"mutated"`
	Owner                  string              `json:"owner"`
	Coordinator            string              `json:"coordinator"`
	LeaseGeneration        int64               `json:"lease_generation,omitempty"`
	Timestamp              string              `json:"timestamp"`
	MutatedComponents      []string            `json:"mutated_components,omitempty"`
	Lifecycle              string              `json:"lifecycle,omitempty"`
	ScratchResources       []string            `json:"scratch_resources,omitempty"`
	SafetyResources        []string            `json:"safety_resources,omitempty"`
	RetainedSafety         []string            `json:"retained_safety,omitempty"`
	Error                  string              `json:"error,omitempty"`
	ETag                   string              `json:"-"`
}

// SaveQuiesceState persists the current quiesce state using the caller's ETag:
// an empty state.ETag creates the object only when absent, and a non-empty
// state.ETag requires that exact version. On success state.ETag is updated.
func SaveQuiesceState(ctx context.Context, store *Store, state *QuiesceState) error {
	if err := prepareQuiesceStateForSave(ctx, store, state); err != nil {
		return err
	}
	data, err := json.MarshalIndent(*state, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return putQuiesceState(ctx, store, state, data)
}

// SaveQuiesceStateSigned persists state/quiesce.json signed with the
// coordinator signing key under the dedicated quiesce_state domain.
func SaveQuiesceStateSigned(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, state *QuiesceState) error {
	if privateKey == nil {
		return fmt.Errorf("quiesce state signing key is required")
	}
	if err := prepareQuiesceStateForSave(ctx, store, state); err != nil {
		return err
	}
	data, err := sign.SignEnvelope(privateKey, quiesceStateDomain, *state)
	if err != nil {
		return fmt.Errorf("sign quiesce state: %w", err)
	}
	return putQuiesceState(ctx, store, state, data)
}

func prepareQuiesceStateForSave(ctx context.Context, store *Store, state *QuiesceState) error {
	if state == nil {
		return fmt.Errorf("quiesce state is required")
	}
	project, env, err := store.stateScope()
	if err != nil {
		return fmt.Errorf("save quiesce state: %w", err)
	}
	if err := validateStateIdentity(store, project, env, state.Project, state.Env); err != nil {
		return err
	}
	state.Schema = 1
	now, nowErr := store.Now(ctx)
	if nowErr != nil {
		return fmt.Errorf("save quiesce state server time: %w", nowErr)
	}
	state.Timestamp = now.Format(time.RFC3339)
	if err := ValidateQuiesceState(state); err != nil {
		return fmt.Errorf("save quiesce state: %w", err)
	}
	return nil
}

func putQuiesceState(ctx context.Context, store *Store, state *QuiesceState, data []byte) error {
	var etag string
	var err error
	if state.ETag == "" {
		etag, err = store.PutConditional(ctx, quiesceStateKey, data, "application/json", "*", "")
	} else {
		etag, err = store.PutConditional(ctx, quiesceStateKey, data, "application/json", "", state.ETag)
	}
	if err != nil {
		return fmt.Errorf("save quiesce state: %w", err)
	}
	state.ETag = etag
	return nil
}

// LoadQuiesceStateWithETag loads the persisted quiesce state and its ETag, returning nil when absent.
func LoadQuiesceStateWithETag(ctx context.Context, store *Store) (*QuiesceState, string, error) {
	project, env, prefixErr := store.stateScope()
	if prefixErr != nil {
		return nil, "", fmt.Errorf("load quiesce state: %w", prefixErr)
	}
	data, etag, err := store.Get(ctx, quiesceStateKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, "", nil
		}
		return nil, "", err
	}
	var state QuiesceState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, etag, fmt.Errorf("decode quiesce state: %w", err)
	}
	if err := validateStateIdentity(store, project, env, state.Project, state.Env); err != nil {
		return nil, etag, err
	}
	state.ETag = etag
	return &state, etag, nil
}

func validateStateIdentity(store *Store, project, env, stateProject, stateEnv string) error {
	if store.isLiveControlPrefix() && (stateProject != project || stateEnv != env) {
		return fmt.Errorf("state project/env %q/%q does not match live control store prefix %q/%q", stateProject, stateEnv, project, env)
	}
	if (stateProject != "" || stateEnv != "") && (stateProject != project || stateEnv != env) {
		return fmt.Errorf("state project/env %q/%q does not match store prefix %q/%q", stateProject, stateEnv, project, env)
	}
	return nil
}

// LoadQuiesceStateSignedWithETag verifies and loads a signed state/quiesce.json.
func LoadQuiesceStateSignedWithETag(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted ...ed25519.PublicKey) (*QuiesceState, string, error) {
	return LoadQuiesceStateSignedWithHistoricalWithETag(ctx, store, publicKey, trusted, nil)
}

// LoadQuiesceStateSignedWithHistoricalWithETag verifies and loads a signed
// state/quiesce.json accepting active trusted keys and timestamp-bounded
// historical keys.
func LoadQuiesceStateSignedWithHistoricalWithETag(ctx context.Context, store *Store, publicKey ed25519.PublicKey, trusted []ed25519.PublicKey, historical []HistoricalKey) (*QuiesceState, string, error) {
	project, env, prefixErr := store.stateScope()
	if prefixErr != nil {
		return nil, "", fmt.Errorf("load quiesce state: %w", prefixErr)
	}
	data, metadata, err := store.GetWithMetadata(ctx, quiesceStateKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, "", nil
		}
		return nil, "", err
	}
	etag := metadata.ETag
	keys := append([]ed25519.PublicKey{publicKey}, trusted...)
	raw, err := verifyEnvelopeWithHistorical(keys, historical, quiesceStateDomain, quiesceStateKey, data, metadata.LastModified)
	if err != nil {
		return nil, etag, fmt.Errorf("verify quiesce state: %w", err)
	}
	var state QuiesceState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, etag, fmt.Errorf("decode quiesce state: %w", err)
	}
	if err := validateStateIdentity(store, project, env, state.Project, state.Env); err != nil {
		return nil, etag, err
	}
	state.ETag = etag
	return &state, etag, nil
}

// LoadQuiesceState loads the persisted quiesce state, returning nil when absent.
func LoadQuiesceState(ctx context.Context, store *Store) (*QuiesceState, error) {
	state, _, err := LoadQuiesceStateWithETag(ctx, store)
	return state, err
}

// StaleAction describes how a next run or doctor should handle stale quiesce state.
type StaleAction string

const (
	StaleNone         StaleAction = "none"
	StaleCleanupStart StaleAction = "cleanup_start"
	StaleFailClosed   StaleAction = "fail_closed"
)

// ValidateQuiesceState checks persisted state invariants before acting on it.
func ValidateQuiesceState(state *QuiesceState) error {
	if state == nil {
		return nil
	}
	if err := validateQuiesceRequiredFields(state); err != nil {
		return err
	}
	if err := validateQuiescePhaseAndMutation(state); err != nil {
		return err
	}
	return validateQuiesceResources(state)
}

func validateQuiesceRequiredFields(state *QuiesceState) error {
	if state.Schema != 0 && state.Schema != 1 {
		return fmt.Errorf("unsupported quiesce state schema %d", state.Schema)
	}
	required := []struct {
		name  string
		value string
	}{
		{"project", state.Project}, {"env", state.Env}, {"run_id", state.RunID},
		{"operation", state.Operation}, {"operation_id", state.OperationID},
		{"target_context", state.TargetContext}, {"owner", state.Owner},
		{"coordinator", state.Coordinator}, {"timestamp", state.Timestamp},
	}
	for _, field := range required {
		if strings.TrimSpace(field.value) == "" {
			return fmt.Errorf("quiesce state %s is required", field.name)
		}
	}
	if state.Services == nil {
		return fmt.Errorf("quiesce state services is required")
	}
	if !state.PriorRunningRecorded && len(state.PriorRunningServices) > 0 {
		return fmt.Errorf("quiesce state has prior_running_services while prior_running_recorded=false")
	}
	if !state.PriorRunningRecorded && state.PriorRunningContainers != nil {
		return fmt.Errorf("quiesce state has prior_running_containers while prior_running_recorded=false")
	}
	if state.PriorRunningRecorded {
		if err := validateQuiescePriorRunning(state.Services, state.PriorRunningServices); err != nil {
			return err
		}
		return ValidateRecordedPriorRunningContainers(state.Services, state.PriorRunningServices, state.PriorRunningContainers, "quiesce state")
	}
	return nil
}

// ValidatePriorRunningContainers validates recorded prior-running container IDs.
func ValidatePriorRunningContainers(services []string, prior map[string][]string, label string) error {
	if len(prior) == 0 {
		return nil
	}
	known := map[string]bool{}
	for _, service := range services {
		known[service] = true
	}
	seenIDs := map[string]bool{}
	for service, ids := range prior {
		if strings.TrimSpace(service) == "" || strings.TrimSpace(service) != service {
			return fmt.Errorf("%s prior_running_containers contains an empty or invalid service name", label)
		}
		if !known[service] {
			return fmt.Errorf("%s prior_running_containers contains unknown service %q", label, service)
		}
		if len(ids) == 0 {
			return fmt.Errorf("%s prior_running_containers for service %q contains no container IDs", label, service)
		}
		for _, id := range ids {
			if strings.TrimSpace(id) == "" || strings.TrimSpace(id) != id {
				return fmt.Errorf("%s prior_running_containers for service %q contains an empty container ID", label, service)
			}
			if seenIDs[id] {
				return fmt.Errorf("%s prior_running_containers contains duplicate container ID %q", label, id)
			}
			seenIDs[id] = true
		}
	}
	return nil
}

// ValidateRecordedPriorRunningContainers requires a non-nil recorded map to
// contain IDs for every prior_running_services entry and no extra services.
// A nil map remains valid for legacy state lacking prior_running_containers.
func ValidateRecordedPriorRunningContainers(services, priorServices []string, prior map[string][]string, label string) error {
	if prior == nil {
		return nil
	}
	if err := ValidatePriorRunningContainers(services, prior, label); err != nil {
		return err
	}
	knownPrior := map[string]bool{}
	for _, service := range priorServices {
		knownPrior[service] = true
		ids, ok := prior[service]
		if !ok || len(ids) == 0 {
			return fmt.Errorf("%s prior_running_containers is missing container IDs for prior_running_services service %q", label, service)
		}
	}
	for service := range prior {
		if !knownPrior[service] {
			return fmt.Errorf("%s prior_running_containers contains service %q not in prior_running_services", label, service)
		}
	}
	return nil
}

// ClonePriorRunningContainers deep-copies recorded prior-running container IDs.
func ClonePriorRunningContainers(prior map[string][]string) map[string][]string {
	if len(prior) == 0 {
		return nil
	}
	cloned := make(map[string][]string, len(prior))
	for service, ids := range prior {
		cloned[service] = append([]string{}, ids...)
	}
	return cloned
}

// RestartPriorRunningContainers returns recorded prior-running container IDs
// for quiesce start, or nil to fall back to all containers of restart services.
func (s QuiesceState) RestartPriorRunningContainers() map[string][]string {
	if len(s.PriorRunningContainers) == 0 {
		return nil
	}
	return ClonePriorRunningContainers(s.PriorRunningContainers)
}

func validateQuiescePriorRunning(services, prior []string) error {
	known := map[string]bool{}
	for _, service := range services {
		known[service] = true
	}
	seen := map[string]bool{}
	for _, service := range prior {
		if strings.TrimSpace(service) == "" {
			return fmt.Errorf("quiesce state prior_running_services contains an empty service name")
		}
		if !known[service] {
			return fmt.Errorf("quiesce state prior_running_services contains unknown service %q", service)
		}
		if seen[service] {
			return fmt.Errorf("quiesce state prior_running_services contains duplicate service %q", service)
		}
		seen[service] = true
	}
	return nil
}

// ServicesToRestart returns the services that were running before quiesce
// stop. Legacy states without prior_running_recorded restart all configured
// services; an explicitly recorded empty set restarts none.
func (s QuiesceState) ServicesToRestart() []string {
	if s.PriorRunningRecorded {
		return append([]string{}, s.PriorRunningServices...)
	}
	return append([]string{}, s.Services...)
}

// StateMayHaveStoppedServices reports whether a quiesce state may have stopped
// services. Prepared states never stop services, mutated states leave services
// for operator action, and recover states intentionally keep services stopped.
func StateMayHaveStoppedServices(state QuiesceState) bool {
	if state.Mutated || state.Operation == OperationRecover {
		return false
	}
	switch state.Phase {
	case PhaseStopping, PhaseStopped, PhaseStarting, PhaseFailed:
		return len(state.ServicesToRestart()) > 0
	default:
		return false
	}
}

func validateQuiescePhaseAndMutation(state *QuiesceState) error {
	switch state.Phase {
	case PhasePrepared, PhaseStopping, PhaseStopped, PhaseStaged, PhaseStaging, PhaseMutating, PhaseStarting, PhaseComplete, PhaseFailed:
	default:
		return fmt.Errorf("unsupported quiesce state phase %q", state.Phase)
	}
	switch state.Operation {
	case OperationBackup, OperationRestore, OperationRecover, OperationLiveDrill:
	default:
		return fmt.Errorf("unsupported quiesce state operation %q", state.Operation)
	}
	if err := validateQuiesceMutation(state); err != nil {
		return err
	}
	return validateQuiesceTerminalLifecycle(state)
}

func validateQuiesceMutation(state *QuiesceState) error {
	if !state.Mutated && len(state.MutatedComponents) > 0 {
		return fmt.Errorf("quiesce state has mutated_components while mutated=false")
	}
	if state.Mutated && len(state.MutatedComponents) == 0 {
		return fmt.Errorf("quiesce state has mutated=true without mutated_components")
	}
	if state.Operation == OperationBackup && state.Mutated {
		return fmt.Errorf("backup quiesce state must not be mutated")
	}
	switch state.Phase {
	case PhasePrepared, PhaseStopping, PhaseStopped, PhaseStaged, PhaseStaging:
		if state.Mutated || len(state.MutatedComponents) > 0 {
			return fmt.Errorf("quiesce state phase %s must not be mutated", state.Phase)
		}
	case PhaseMutating:
		if !state.Mutated {
			return fmt.Errorf("quiesce state phase mutating requires mutated=true")
		}
	}
	return nil
}

func validateQuiesceTerminalLifecycle(state *QuiesceState) error {
	if state.Phase == PhaseComplete {
		if len(state.ScratchResources) > 0 || len(state.SafetyResources) > 0 {
			return fmt.Errorf("quiesce state phase complete has pending scratch or safety resources")
		}
		if state.Mutated && state.Lifecycle == "services_left_stopped" {
			return fmt.Errorf("quiesce state phase complete has post-mutation failure lifecycle %q", state.Lifecycle)
		}
		switch state.Lifecycle {
		case "post_mutation_failure", "services_stop_failed", "services_starting_detached":
			return fmt.Errorf("quiesce state phase complete has failure lifecycle %q", state.Lifecycle)
		}
	}
	if state.Phase == PhaseFailed && state.Lifecycle == "services_restarted" {
		return fmt.Errorf("quiesce state phase failed cannot have lifecycle services_restarted")
	}
	return nil
}

func validateQuiesceResources(state *QuiesceState) error {
	for _, resource := range state.ScratchResources {
		if err := validateQuiesceScratchResource(resource); err != nil {
			return fmt.Errorf("quiesce state scratch resource %q: %w", resource, err)
		}
	}
	for _, resource := range state.SafetyResources {
		if err := validateQuiesceSafetyResource(resource); err != nil {
			return fmt.Errorf("quiesce state safety resource %q: %w", resource, err)
		}
	}
	for _, resource := range state.RetainedSafety {
		if err := validateQuiesceSafetyResource(resource); err != nil {
			return fmt.Errorf("quiesce state retained safety %q: %w", resource, err)
		}
	}
	return nil
}

var scratchDatabasePattern = regexp.MustCompile(`^fudge_(tmp|scratch)_[A-Za-z0-9_]+$`)

func validateQuiesceScratchResource(resource string) error {
	switch {
	case strings.HasPrefix(resource, "db:"):
		return validateQuiesceScratchDatabase(strings.Split(resource, ":"))
	case strings.HasPrefix(resource, "path:"):
		return validateQuiesceScratchPath(strings.SplitN(resource, ":", 3))
	default:
		return fmt.Errorf("unrecognized scratch resource format")
	}
}

func validateQuiesceScratchDatabase(parts []string) error {
	if len(parts) != 5 || (parts[1] != "postgres" && parts[1] != "mysql" && parts[1] != "sqlite") || parts[2] == "" || (parts[3] == "" && parts[1] != "sqlite") {
		return fmt.Errorf("invalid database scratch resource")
	}
	if !scratchDatabasePattern.MatchString(parts[4]) {
		return fmt.Errorf("invalid database scratch name %q", parts[4])
	}
	return nil
}

func validateQuiesceScratchPath(parts []string) error {
	if len(parts) != 3 || parts[1] == "" || parts[2] == "" {
		return fmt.Errorf("invalid path scratch resource")
	}
	scratchPath := parts[2]
	if !validScratchPathSyntax(scratchPath) {
		return fmt.Errorf("invalid path scratch resource %q", scratchPath)
	}
	base := filepath.Base(scratchPath)
	if strings.HasPrefix(scratchPath, "/var/lib/fudge/scratch/") {
		return nil
	}
	if !strings.HasPrefix(base, ".fudge-staging-") || len(base) <= len(".fudge-staging-") {
		return fmt.Errorf("invalid path scratch resource %q", scratchPath)
	}
	return nil
}

func validScratchPathSyntax(scratchPath string) bool {
	if !filepath.IsAbs(scratchPath) || filepath.Clean(scratchPath) != scratchPath {
		return false
	}
	if strings.ContainsRune(scratchPath, 0) || strings.ContainsAny(scratchPath, "\r\n") {
		return false
	}
	for _, segment := range strings.Split(scratchPath, "/") {
		if segment == ".." {
			return false
		}
	}
	return true
}

func validateQuiesceSafetyResource(resource string) error {
	if strings.HasPrefix(resource, "db:") {
		parts := strings.Split(resource, ":")
		if len(parts) != 5 || (parts[1] != "postgres" && parts[1] != "mysql" && parts[1] != "sqlite") || parts[2] == "" || (parts[3] == "" && parts[1] != "sqlite") || !validSafetyName(parts[4]) {
			return fmt.Errorf("invalid database safety resource")
		}
		return nil
	}
	if validSafetyName(resource) {
		return nil
	}
	if filepath.IsAbs(resource) && strings.Contains(filepath.Base(resource), ".fudge-safety-") {
		return nil
	}
	return fmt.Errorf("unrecognized safety resource format")
}

func validSafetyName(name string) bool {
	return strings.HasPrefix(name, "fudge_safety_") || strings.HasPrefix(name, "fudge_roles_") || strings.HasPrefix(name, "fudge_tmp_")
}

// ClassifyStaleStateFor applies SAF-015 to persisted quiesce state given the current lease.
func ClassifyStaleStateFor(state *QuiesceState, runnerContext string, lease *LeaseInfo, now time.Time) (StaleAction, string) {
	if state == nil {
		return StaleNone, ""
	}
	if err := ValidateQuiesceState(state); err != nil {
		return StaleFailClosed, "malformed quiesce state: " + err.Error()
	}
	if state.Phase == PhaseComplete {
		return StaleNone, ""
	}
	if reason := validateStaleLeaseInfo(lease); reason != "" {
		return StaleFailClosed, reason
	}
	active, invalidLease := activeLeaseForState(lease, state, now)
	if active {
		return StaleNone, ""
	}
	if invalidLease != "" {
		return StaleFailClosed, invalidLease
	}
	if state.TargetContext == "" {
		return StaleFailClosed, "stale quiesce state has empty target_context; operator action required"
	}
	if state.TargetContext != runnerContext {
		return StaleFailClosed, fmt.Sprintf("stale quiesce state targets context %q, runner is %q", state.TargetContext, runnerContext)
	}
	if state.Mutated {
		return StaleFailClosed, fmt.Sprintf("stale %s state after mutation (phase %s); services left stopped for operator action", state.Operation, state.Phase)
	}
	if state.Phase == PhasePrepared && len(state.ScratchResources) == 0 && len(state.SafetyResources) == 0 {
		return StaleNone, ""
	}
	switch state.Operation {
	case OperationBackup, OperationRestore, OperationLiveDrill:
		return StaleCleanupStart, fmt.Sprintf("stale pre-mutation %s state (phase %s)", state.Operation, state.Phase)
	case OperationRecover:
		return StaleFailClosed, fmt.Sprintf("stale recover state (phase %s); operator action required", state.Phase)
	default:
		return StaleFailClosed, fmt.Sprintf("stale state with unknown operation %q", state.Operation)
	}
}

func validateStaleLeaseInfo(lease *LeaseInfo) string {
	if lease == nil || lease.Released {
		return ""
	}
	if lease.Schema != 1 {
		return fmt.Sprintf("malformed lease schema %d", lease.Schema)
	}
	if strings.TrimSpace(lease.Owner) == "" || strings.TrimSpace(lease.RunID) == "" || strings.TrimSpace(lease.Operation) == "" {
		return "malformed lease: owner, run_id, and operation are required"
	}
	if _, err := parseLeaseTime(lease.ExpiresAt); err != nil {
		return fmt.Sprintf("malformed lease expires_at %q", lease.ExpiresAt)
	}
	return ""
}

func activeLeaseForState(lease *LeaseInfo, state *QuiesceState, now time.Time) (bool, string) {
	if lease == nil || lease.Released || state.Owner == "" || lease.Owner == "" || state.Owner != lease.Owner {
		return false, ""
	}
	if lease.RunID == "" || lease.RunID != state.RunID {
		return false, ""
	}
	if state.LeaseGeneration > 0 && lease.EffectiveGeneration() != state.LeaseGeneration {
		return false, ""
	}
	expiresAt, err := parseLeaseTime(lease.ExpiresAt)
	if err != nil {
		return false, fmt.Sprintf("active lease for run %q has invalid expires_at %q", lease.RunID, lease.ExpiresAt)
	}
	return expiresAt.After(now), ""
}

// ClassifyStaleState applies SAF-015 to persisted quiesce state without lease context.
func ClassifyStaleState(state *QuiesceState, runnerContext string) (StaleAction, string) {
	return ClassifyStaleStateFor(state, runnerContext, nil, time.Now())
}

// PendingDrillResult is written by the live-drill target coordinator before marker handshake.
const PruneStatusInProgress = "in_progress"

// PruneState is persisted at state/prune.json.
type PruneState struct {
	Schema          int      `json:"schema"`
	Project         string   `json:"project"`
	Env             string   `json:"env"`
	Timestamp       string   `json:"timestamp"`
	Status          string   `json:"status"`
	ExitCode        int      `json:"exit_code,omitempty"`
	Error           string   `json:"error,omitempty"`
	PrunedRuns      []string `json:"pruned_runs,omitempty"`
	OrphanSnapshots []string `json:"orphan_snapshots,omitempty"`
	TargetRuns      []string `json:"target_runs,omitempty"`
	TargetSnapshots []string `json:"target_snapshots,omitempty"`
}

const (
	pruneIntentKey    = "state/prune-intent.json"
	pruneIntentDomain = "fudge/prune-intent/v1"
)

// PruneIntent is the signed, lease-fenced prune intent persisted at
// state/prune-intent.json before snapshots are forgotten.
type PruneIntent struct {
	Schema          int      `json:"schema"`
	Project         string   `json:"project"`
	Env             string   `json:"env"`
	TargetRuns      []string `json:"target_runs"`
	TargetSnapshots []string `json:"target_snapshots"`
	CreatedAt       string   `json:"created_at"`
}

func validatePruneIntent(intent PruneIntent, project, env string) error {
	if intent.Schema != 1 {
		return fmt.Errorf("unsupported prune intent schema %d", intent.Schema)
	}
	if intent.Project != project || intent.Env != env {
		return fmt.Errorf("prune intent project/env %q/%q does not match store prefix %q/%q", intent.Project, intent.Env, project, env)
	}
	if _, err := time.Parse(time.RFC3339Nano, intent.CreatedAt); err != nil {
		return fmt.Errorf("prune intent created_at is invalid: %w", err)
	}
	seenRuns := map[string]bool{}
	for _, runID := range intent.TargetRuns {
		if err := validateRunID(runID); err != nil {
			return err
		}
		if seenRuns[runID] {
			return fmt.Errorf("prune intent duplicate target run %q", runID)
		}
		seenRuns[runID] = true
	}
	seenSnapshots := map[string]bool{}
	for _, snapshotID := range intent.TargetSnapshots {
		if strings.TrimSpace(snapshotID) == "" || strings.ContainsAny(snapshotID, "/\\") {
			return fmt.Errorf("invalid prune intent target snapshot %q", snapshotID)
		}
		if seenSnapshots[snapshotID] {
			return fmt.Errorf("prune intent duplicate target snapshot %q", snapshotID)
		}
		seenSnapshots[snapshotID] = true
	}
	return nil
}

// SavePruneIntent signs and persists the prune intent with lease verification
// and ETag CAS create-or-replace.
func SavePruneIntent(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, intent PruneIntent, lease *Lease) error {
	if lease == nil {
		return fmt.Errorf("prune intent requires lease ownership: %w", ErrLeaseLost)
	}
	project, env, err := store.stateScope()
	if err != nil {
		return fmt.Errorf("save prune intent: %w", err)
	}
	intent.Schema = 1
	if intent.Project == "" {
		intent.Project = project
	}
	if intent.Env == "" {
		intent.Env = env
	}
	if intent.CreatedAt == "" {
		now, nowErr := store.Now(ctx)
		if nowErr != nil {
			return fmt.Errorf("save prune intent server time: %w", nowErr)
		}
		intent.CreatedAt = now.Format(time.RFC3339)
	}
	if err := validatePruneIntent(intent, project, env); err != nil {
		return fmt.Errorf("save prune intent: %w", err)
	}
	data, err := sign.SignEnvelope(privateKey, pruneIntentDomain, intent)
	if err != nil {
		return err
	}
	var lastErr error
	for range 4 {
		if err := lease.Verify(ctx); err != nil {
			return fmt.Errorf("save prune intent lease verification: %w", err)
		}
		etag, headErr := store.Head(ctx, pruneIntentKey)
		var putErr error
		switch {
		case errors.Is(headErr, ErrNotFound):
			_, putErr = store.PutConditional(ctx, pruneIntentKey, data, "application/json", "*", "")
		case headErr != nil:
			return fmt.Errorf("read prune intent etag: %w", headErr)
		default:
			_, putErr = store.PutConditional(ctx, pruneIntentKey, data, "application/json", "", etag)
		}
		if putErr == nil {
			return nil
		}
		if !errors.Is(putErr, ErrPrecondition) {
			return fmt.Errorf("save prune intent: %w", putErr)
		}
		lastErr = putErr
	}
	return fmt.Errorf("save prune intent: concurrent update conflict: %w", lastErr)
}

// LoadPruneIntent loads and verifies state/prune-intent.json, returning nil when absent.
func LoadPruneIntent(ctx context.Context, store *Store, publicKeys ...ed25519.PublicKey) (*PruneIntent, error) {
	return LoadPruneIntentWithHistorical(ctx, store, publicKeys, nil)
}

// LoadPruneIntentWithHistorical loads a prune intent accepting active trusted
// keys and timestamp-bounded historical keys.
func LoadPruneIntentWithHistorical(ctx context.Context, store *Store, publicKeys []ed25519.PublicKey, historical []HistoricalKey) (*PruneIntent, error) {
	project, env, err := store.stateScope()
	if err != nil {
		return nil, fmt.Errorf("load prune intent: %w", err)
	}
	data, metadata, err := store.GetWithMetadata(ctx, pruneIntentKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	raw, err := verifyEnvelopeWithHistorical(publicKeys, historical, pruneIntentDomain, pruneIntentKey, data, metadata.LastModified)
	if err != nil {
		return nil, fmt.Errorf("%w: verify prune intent: %w", ErrInvalidRecord, err)
	}
	var intent PruneIntent
	if err := json.Unmarshal(raw, &intent); err != nil {
		return nil, fmt.Errorf("%w: decode prune intent: %w", ErrInvalidRecord, err)
	}
	if err := validatePruneIntent(intent, project, env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRecord, err)
	}
	return &intent, nil
}

// DeletePruneIntent removes state/prune-intent.json with lease verification
// and ETag CAS. Absent intent is treated as success.
func DeletePruneIntent(ctx context.Context, store *Store, lease *Lease) error {
	if lease == nil {
		return fmt.Errorf("prune intent requires lease ownership: %w", ErrLeaseLost)
	}
	if _, _, err := store.stateScope(); err != nil {
		return fmt.Errorf("delete prune intent: %w", err)
	}
	_, etag, err := store.Get(ctx, pruneIntentKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	if err := lease.Verify(ctx); err != nil {
		return fmt.Errorf("delete prune intent lease verification: %w", err)
	}
	err = store.DeleteConditional(ctx, pruneIntentKey, etag)
	if err == nil || errors.Is(err, ErrNotFound) {
		return nil
	}
	if errors.Is(err, ErrPrecondition) {
		return fmt.Errorf("prune intent changed concurrently: %w", ErrPrecondition)
	}
	return err
}

const (
	pruneStateKey    = "state/prune.json"
	pruneStateDomain = "fudge/prune-state/v1"
)

func validatePruneStateScope(state PruneState, project, env string) error {
	if strings.TrimSpace(state.Project) == "" || strings.TrimSpace(state.Env) == "" ||
		state.Project != project || state.Env != env {
		return fmt.Errorf("prune state project/env %q/%q does not match store prefix %q/%q", state.Project, state.Env, project, env)
	}
	return nil
}

func validatePruneStateContent(state PruneState, project, env string) error {
	if state.Schema != 1 {
		return fmt.Errorf("unsupported prune state schema %d", state.Schema)
	}
	if err := validatePruneStateScope(state, project, env); err != nil {
		return err
	}
	if _, err := time.Parse(time.RFC3339Nano, state.Timestamp); err != nil {
		return fmt.Errorf("prune state timestamp %q is invalid: %w", state.Timestamp, err)
	}
	switch state.Status {
	case PruneStatusInProgress, "success", "failed":
	default:
		return fmt.Errorf("unsupported prune state status %q", state.Status)
	}
	if state.ExitCode < 0 {
		return fmt.Errorf("prune state exit_code must be non-negative")
	}
	return nil
}

func preparePruneStateForScope(ctx context.Context, store *Store, state PruneState, project, env string) (PruneState, error) {
	if state.Schema != 0 && state.Schema != 1 {
		return state, fmt.Errorf("unsupported prune state schema %d", state.Schema)
	}
	state.Schema = 1
	if state.Project == "" {
		state.Project = project
	}
	if state.Env == "" {
		state.Env = env
	}
	if state.Timestamp == "" {
		now, nowErr := store.Now(ctx)
		if nowErr != nil {
			return state, fmt.Errorf("save prune state server time: %w", nowErr)
		}
		state.Timestamp = now.Format(time.RFC3339)
	}
	if err := validatePruneStateContent(state, project, env); err != nil {
		return state, err
	}
	return state, nil
}

// SavePruneStateSigned signs and persists the last prune result under lease
// fencing with ETag CAS.
func SavePruneStateSigned(ctx context.Context, store *Store, privateKey ed25519.PrivateKey, state PruneState, lease *Lease) error {
	if privateKey == nil {
		return fmt.Errorf("prune state signing key is required")
	}
	if lease == nil {
		return fmt.Errorf("prune state requires lease ownership: %w", ErrLeaseLost)
	}
	project, env, err := store.stateScope()
	if err != nil {
		return fmt.Errorf("save prune state: %w", err)
	}
	state, err = preparePruneStateForScope(ctx, store, state, project, env)
	if err != nil {
		return fmt.Errorf("save prune state: %w", err)
	}
	data, err := sign.SignEnvelope(privateKey, pruneStateDomain, state)
	if err != nil {
		return fmt.Errorf("sign prune state: %w", err)
	}
	var lastErr error
	for range 4 {
		if err := lease.Verify(ctx); err != nil {
			return fmt.Errorf("save prune state lease verification: %w", err)
		}
		etag, headErr := store.Head(ctx, pruneStateKey)
		var putErr error
		switch {
		case errors.Is(headErr, ErrNotFound):
			_, putErr = store.PutConditional(ctx, pruneStateKey, data, "application/json", "*", "")
		case headErr != nil:
			return fmt.Errorf("save prune state: %w", headErr)
		default:
			_, putErr = store.PutConditional(ctx, pruneStateKey, data, "application/json", "", etag)
		}
		if putErr == nil {
			return nil
		}
		if !errors.Is(putErr, ErrPrecondition) {
			return fmt.Errorf("save prune state: %w", putErr)
		}
		lastErr = putErr
	}
	return fmt.Errorf("save prune state: concurrent update conflict: %w", lastErr)
}

// LoadPruneStateSigned loads and verifies the signed state/prune.json.
func LoadPruneStateSigned(ctx context.Context, store *Store, publicKeys ...ed25519.PublicKey) (*PruneState, error) {
	return LoadPruneStateSignedWithHistorical(ctx, store, publicKeys, nil)
}

// LoadPruneStateSignedWithHistorical loads a signed prune state accepting active
// trusted keys and timestamp-bounded historical keys.
func LoadPruneStateSignedWithHistorical(ctx context.Context, store *Store, publicKeys []ed25519.PublicKey, historical []HistoricalKey) (*PruneState, error) {
	project, env, scopeErr := store.stateScope()
	if scopeErr != nil {
		return nil, fmt.Errorf("load prune state: %w", scopeErr)
	}
	if len(publicKeys) == 0 {
		return nil, fmt.Errorf("load prune state: verification key is required")
	}
	data, metadata, err := store.GetWithMetadata(ctx, pruneStateKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	raw, err := verifyEnvelopeWithHistorical(publicKeys, historical, pruneStateDomain, pruneStateKey, data, metadata.LastModified)
	if err != nil {
		return nil, fmt.Errorf("verify prune state: %w", err)
	}
	var state PruneState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("decode prune state: %w", err)
	}
	if err := validatePruneStateContent(state, project, env); err != nil {
		return nil, fmt.Errorf("verify prune state: %w", err)
	}
	return &state, nil
}

// SavePruneState persists the last prune result with ETag CAS.
func SavePruneState(ctx context.Context, store *Store, state PruneState) error {
	project, env, err := store.stateScope()
	if err != nil {
		return fmt.Errorf("save prune state: %w", err)
	}
	state, err = preparePruneStateForScope(ctx, store, state, project, env)
	if err != nil {
		return fmt.Errorf("save prune state: %w", err)
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return putStateConditional(ctx, store, "state/prune.json", append(data, '\n'))
}

// LoadPruneState loads state/prune.json, returning nil when absent.
func LoadPruneState(ctx context.Context, store *Store) (*PruneState, error) {
	project, env, scopeErr := store.stateScope()
	if scopeErr != nil {
		return nil, fmt.Errorf("load prune state: %w", scopeErr)
	}
	data, _, err := store.Get(ctx, "state/prune.json")
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	var state PruneState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("decode prune state: %w", err)
	}
	if err := validatePruneStateContent(state, project, env); err != nil {
		return nil, fmt.Errorf("verify prune state: %w", err)
	}
	return &state, nil
}

// SnapshotInfo is the subset of restic snapshot metadata used by retention/orphans.
