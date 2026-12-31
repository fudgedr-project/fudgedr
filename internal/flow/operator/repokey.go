package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// RepoKeyAddOptions controls adding a per-role restic repository key.
type RepoKeyAddOptions struct {
	Role     string `json:"role"`
	Password string `json:"-"`
	DryRun   bool   `json:"dry_run,omitempty"`
}

// RepoKeyAddResult reports the role key add outcome.
type RepoKeyAddResult struct {
	Role           string   `json:"role"`
	KeyID          string   `json:"key_id"`
	Added          bool     `json:"added"`
	PreviousKeyIDs []string `json:"previous_key_ids"`
}

// RepoKeyRemoveOptions controls removing prior role-tagged restic keys.
type RepoKeyRemoveOptions struct {
	Role   string   `json:"role"`
	KeyIDs []string `json:"key_ids"`
}

// RepoKeyRemoveResult reports which requested key IDs were removed or skipped.
type RepoKeyRemoveResult struct {
	Role          string   `json:"role"`
	RemovedKeyIDs []string `json:"removed_key_ids"`
	SkippedKeyIDs []string `json:"skipped_key_ids"`
}

// RepoRotateKeyOptions controls a full per-role restic key rotation.
type RepoRotateKeyOptions struct {
	Role   string `json:"role"`
	DryRun bool   `json:"dry_run,omitempty"`
}

// RepoRotateKeyResult reports the full rotation outcome.
type RepoRotateKeyResult struct {
	Role           string                     `json:"role"`
	KeyID          string                     `json:"key_id"`
	Added          bool                       `json:"added"`
	PreviousKeyIDs []string                   `json:"previous_key_ids"`
	RemovedKeyIDs  []string                   `json:"removed_key_ids"`
	Sync           *provision.ReconcileResult `json:"sync,omitempty"`
}

type repoKeyRole struct {
	CLI    string
	Tag    string
	EnvKey string
}

var repoKeyRoles = map[string]repoKeyRole{
	"peer":        {CLI: "peer", Tag: "peer", EnvKey: "RESTIC_PASSWORD_PEER"},
	"drill":       {CLI: "drill", Tag: "drill", EnvKey: "RESTIC_PASSWORD_DRILL"},
	"live-target": {CLI: "live-target", Tag: "live-target", EnvKey: "RESTIC_PASSWORD_LIVE_TARGET"},
	"coordinator": {CLI: "coordinator", Tag: "coordinator", EnvKey: "RESTIC_PASSWORD_COORDINATOR"},
}

const repoKeyLeaseOperation = "repo_key"

var repoKeyIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8,64}$`)

func validateRepoKeyIDs(ids []string) error {
	for _, id := range ids {
		if !repoKeyIDPattern.MatchString(id) {
			return fmt.Errorf("%w: malformed restic key ID %q", config.ErrUsage, id)
		}
	}
	return nil
}

func parseRepoKeyRole(role string) (repoKeyRole, error) {
	spec, ok := repoKeyRoles[role]
	if !ok {
		return repoKeyRole{}, fmt.Errorf("%w: --role must be peer, drill, live-target, or coordinator", config.ErrUsage)
	}
	return spec, nil
}

func repoKeyTag(rt *Runtime, spec repoKeyRole) string {
	return fmt.Sprintf("fudge:%s:%s:%s", rt.SourceProject, rt.SourceEnv, spec.Tag)
}

func previousRepoKeyIDs(role string, keys []resticx.Key, tag string) []string {
	ids := taggedKeyIDs(keys, tag, false)
	if role == "coordinator" {
		if current, ok := currentKey(keys); ok {
			for _, id := range ids {
				if id == current.ID {
					return ids
				}
			}
			ids = append(ids, current.ID)
		}
	}
	return ids
}

func taggedKeyIDs(keys []resticx.Key, tag string, includeCurrent bool) []string {
	ids := []string{}
	for _, key := range keys {
		if key.Current && !includeCurrent {
			continue
		}
		if key.UserName == tag {
			ids = append(ids, key.ID)
		}
	}
	return ids
}

func validateRepoKeyAdd(rt *Runtime, opts RepoKeyAddOptions) (repoKeyRole, error) {
	spec, err := parseRepoKeyRole(opts.Role)
	if err != nil {
		return repoKeyRole{}, err
	}
	if opts.Password == "" {
		return repoKeyRole{}, fmt.Errorf("%w: role restic password is required", config.ErrUsage)
	}
	if err := validateRepoKeyPassword(opts.Password); err != nil {
		return repoKeyRole{}, err
	}
	if err := core.RequireRestic(rt); err != nil {
		return repoKeyRole{}, err
	}
	if err := core.VerifyCoordinator(rt); err != nil {
		return repoKeyRole{}, err
	}
	coordinatorPassword, ok := rt.Secrets.Get("RESTIC_PASSWORD")
	if !ok {
		return repoKeyRole{}, fmt.Errorf("%w: RESTIC_PASSWORD is required", config.ErrUsage)
	}
	if opts.Password == coordinatorPassword && spec.CLI != "coordinator" {
		return repoKeyRole{}, fmt.Errorf("%w: role restic password must differ from coordinator RESTIC_PASSWORD", config.ErrUsage)
	}
	return spec, nil
}

func validateRepoKeyPassword(password string) error {
	if password == "" {
		return fmt.Errorf("%w: role restic password is required", config.ErrUsage)
	}
	if err := config.ValidateSecretValue("RESTIC_PASSWORD", password); err != nil {
		return fmt.Errorf("%w: role restic password: %v", config.ErrUsage, err)
	}
	if strings.TrimSpace(password) != password {
		return fmt.Errorf("%w: role restic password must not have leading or trailing whitespace", config.ErrUsage)
	}
	for _, char := range password {
		if char < 0x20 || char == 0x7f {
			return fmt.Errorf("%w: role restic password must not contain control characters", config.ErrUsage)
		}
	}
	return nil
}

func probeRepoKeyPassword(ctx context.Context, rt *Runtime, password string) ([]resticx.Key, bool, error) {
	keys, err := rt.Restic.ListKeysWithPassword(ctx, password)
	if err == nil {
		return keys, true, nil
	}
	var commandErr *resticx.CommandError
	if errors.As(err, &commandErr) && commandErr.ExitCode == 12 {
		return nil, false, nil
	}
	return nil, false, err
}

func existingRepoKeyResult(role string, probeKeys, allKeys []resticx.Key, tag string) (*RepoKeyAddResult, error) {
	current, ok := currentKey(probeKeys)
	if !ok {
		return nil, fmt.Errorf("role restic password authenticated but no current key was found")
	}
	if current.UserName != tag {
		return nil, fmt.Errorf("role restic password authenticated as untagged or other-role key %s (userName %q, expected %q)", current.ID, current.UserName, tag)
	}
	previous := []string{}
	seen := map[string]bool{}
	untagged := []string{}
	for _, key := range allKeys {
		if key.ID == current.ID || seen[key.ID] {
			continue
		}
		if key.UserName == tag {
			previous = append(previous, key.ID)
			seen[key.ID] = true
			continue
		}
		if role == "coordinator" && key.UserName == "" {
			untagged = append(untagged, key.ID)
		}
	}
	if len(untagged) > 1 {
		return nil, fmt.Errorf("multiple untagged restic keys present; cannot identify previous coordinator key")
	}
	for _, id := range untagged {
		previous = append(previous, id)
	}
	return &RepoKeyAddResult{
		Role:           role,
		KeyID:          current.ID,
		Added:          false,
		PreviousKeyIDs: previous,
	}, nil
}

func currentKey(keys []resticx.Key) (resticx.Key, bool) {
	for _, key := range keys {
		if key.Current {
			return key, true
		}
	}
	return resticx.Key{}, false
}

func acquireRepoKeyLease(ctx context.Context, rt *Runtime) (*s3store.Lease, error) {
	owner := s3store.NewOwner("fudge-" + rt.LocalMachine.Name)
	runID := s3store.NewRunID(time.Now().UTC())
	return core.AcquireLeaseWithExclusion(ctx, rt, rt.LeaseStore(), owner, runID, repoKeyLeaseOperation, core.LeaseTTL(rt.Config))
}

// RunRepoKeyAdd adds a tagged per-role restic repository key on the coordinator.
func RunRepoKeyAdd(ctx context.Context, rt *Runtime, opts RepoKeyAddOptions) (*RepoKeyAddResult, error) {
	spec, err := validateRepoKeyAdd(rt, opts)
	if err != nil {
		return nil, err
	}
	tag := repoKeyTag(rt, spec)
	ctx, cancel := context.WithTimeout(ctx, rt.PruneDeadline())
	defer cancel()
	allKeys, err := rt.Restic.ListKeys(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("list restic keys with coordinator password: %w", err)
	}
	probeKeys, authenticated, err := probeRepoKeyPassword(ctx, rt, opts.Password)
	if err != nil {
		return nil, fmt.Errorf("probe role restic key: %w", err)
	}
	if authenticated {
		return existingRepoKeyResult(opts.Role, probeKeys, allKeys, tag)
	}
	result := &RepoKeyAddResult{
		Role:           opts.Role,
		Added:          true,
		PreviousKeyIDs: previousRepoKeyIDs(opts.Role, allKeys, tag),
	}
	if opts.DryRun {
		return result, nil
	}
	return addRepoKeyUnderLease(ctx, rt, opts, tag)
}

func addRepoKeyUnderLease(ctx context.Context, rt *Runtime, opts RepoKeyAddOptions, tag string) (*RepoKeyAddResult, error) {
	lease, err := acquireRepoKeyLease(ctx, rt)
	if err != nil {
		return nil, err
	}
	ctx = lease.StartHeartbeat(ctx)
	defer lease.StopHeartbeat()
	result, opErr := performAddRepoKey(ctx, rt, lease, opts, tag)
	if releaseErr := core.ReleaseLeaseFresh(ctx, rt, lease); releaseErr != nil && opErr == nil {
		opErr = fmt.Errorf("release repo key lease: %w", releaseErr)
	}
	if opErr != nil {
		return result, opErr
	}
	return result, nil
}

func performAddRepoKey(ctx context.Context, rt *Runtime, lease *s3store.Lease, opts RepoKeyAddOptions, tag string) (*RepoKeyAddResult, error) {
	before, err := rt.Restic.ListKeys(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("list restic keys before add: %w", err)
	}
	if err := lease.Verify(ctx); err != nil {
		return nil, fmt.Errorf("lease fencing before adding restic key: %w", err)
	}
	newID, err := rt.Restic.AddKey(ctx, tag, "fudgedr", opts.Password)
	if err != nil {
		return nil, fmt.Errorf("add restic role key: %w", err)
	}
	after, err := rt.Restic.ListKeys(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("list restic keys after add: %w", err)
	}
	resolved, err := resolveNewKeyID(newID, before, after, tag)
	if err != nil {
		return nil, err
	}
	return &RepoKeyAddResult{
		Role:           opts.Role,
		KeyID:          resolved,
		Added:          true,
		PreviousKeyIDs: previousRepoKeyIDs(opts.Role, before, tag),
	}, nil
}

func resolveNewKeyID(parsed string, before, after []resticx.Key, tag string) (string, error) {
	afterByID := map[string]resticx.Key{}
	for _, key := range after {
		afterByID[key.ID] = key
	}
	beforeIDs := map[string]bool{}
	for _, key := range before {
		beforeIDs[key.ID] = true
	}
	if parsed != "" && !beforeIDs[parsed] {
		if key, ok := afterByID[parsed]; ok && !key.Current && key.UserName == tag {
			return parsed, nil
		}
	}
	candidates := []string{}
	for _, key := range after {
		if key.Current || key.UserName != tag || beforeIDs[key.ID] {
			continue
		}
		candidates = append(candidates, key.ID)
	}
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("restic key add succeeded but new key ID was not found")
	}
	return "", fmt.Errorf("restic key add produced multiple candidate new keys: %s", strings.Join(candidates, ", "))
}

// RunRepoKeyRemove removes prior role-tagged restic keys on the coordinator.
func RunRepoKeyRemove(ctx context.Context, rt *Runtime, opts RepoKeyRemoveOptions) (*RepoKeyRemoveResult, error) {
	spec, err := parseRepoKeyRole(opts.Role)
	if err != nil {
		return nil, err
	}
	if err := core.RequireRestic(rt); err != nil {
		return nil, err
	}
	if err := core.VerifyCoordinator(rt); err != nil {
		return nil, err
	}
	if err := validateRepoKeyIDs(opts.KeyIDs); err != nil {
		return nil, err
	}
	result := &RepoKeyRemoveResult{Role: opts.Role, RemovedKeyIDs: []string{}, SkippedKeyIDs: []string{}}
	if len(opts.KeyIDs) == 0 {
		return result, nil
	}
	ctx, cancel := context.WithTimeout(ctx, rt.PruneDeadline())
	defer cancel()
	tag := repoKeyTag(rt, spec)
	lease, err := acquireRepoKeyLease(ctx, rt)
	if err != nil {
		return nil, err
	}
	ctx = lease.StartHeartbeat(ctx)
	defer lease.StopHeartbeat()
	opErr := removeRepoKeysUnderLease(ctx, rt, lease, opts.KeyIDs, tag, result)
	if releaseErr := core.ReleaseLeaseFresh(ctx, rt, lease); releaseErr != nil && opErr == nil {
		opErr = fmt.Errorf("release repo key lease: %w", releaseErr)
	}
	if opErr != nil {
		return result, opErr
	}
	return result, nil
}

func removeRepoKeysUnderLease(ctx context.Context, rt *Runtime, lease *s3store.Lease, keyIDs []string, tag string, result *RepoKeyRemoveResult) error {
	keys, err := rt.Restic.ListKeys(ctx, true)
	if err != nil {
		return fmt.Errorf("list restic keys: %w", err)
	}
	byID := map[string]resticx.Key{}
	activeTagged := false
	untaggedCount := 0
	for _, key := range keys {
		byID[key.ID] = key
		if key.UserName == tag && key.Current {
			activeTagged = true
		}
		if key.UserName == "" && !key.Current {
			untaggedCount++
		}
	}
	allowUntagged := tag == repoKeyCoordinatorTag(rt) && untaggedCount <= 1
	for _, id := range keyIDs {
		if err := removeOneRepoKey(ctx, rt, lease, byID, id, tag, allowUntagged && activeTagged, result); err != nil {
			return err
		}
	}
	return nil
}

func repoKeyCoordinatorTag(rt *Runtime) string {
	return fmt.Sprintf("fudge:%s:%s:coordinator", rt.SourceProject, rt.SourceEnv)
}

func removeOneRepoKey(ctx context.Context, rt *Runtime, lease *s3store.Lease, byID map[string]resticx.Key, id, tag string, allowUntagged bool, result *RepoKeyRemoveResult) error {
	key, ok := byID[id]
	if !ok {
		result.SkippedKeyIDs = append(result.SkippedKeyIDs, id)
		return nil
	}
	if key.Current {
		return fmt.Errorf("refusing to remove current restic key %s", id)
	}
	if key.UserName != tag && !(allowUntagged && key.UserName == "") {
		return fmt.Errorf("refusing to remove restic key %s with unexpected userName %q", id, key.UserName)
	}
	if err := lease.Verify(ctx); err != nil {
		return fmt.Errorf("lease fencing before removing restic key %s: %w", id, err)
	}
	if err := rt.Restic.RemoveKey(ctx, id); err != nil {
		return fmt.Errorf("remove restic key %s: %w", id, err)
	}
	delete(byID, id)
	result.RemovedKeyIDs = append(result.RemovedKeyIDs, id)
	return nil
}

var repoKeySync = provision.RunReconcile

// RunRepoRotateKeyOperator rotates a per-role restic key across the coordinator and hosts.
func RunRepoRotateKeyOperator(ctx context.Context, rt *Runtime, opts RepoRotateKeyOptions) (*RepoRotateKeyResult, error) {
	if rt != nil && rt.IsLiveTarget() {
		return nil, fmt.Errorf("%w: repo rotate-key is not permitted on a live-target operator environment", config.ErrUsage)
	}
	spec, err := parseRepoKeyRole(opts.Role)
	if err != nil {
		return nil, err
	}
	rolePassword, ok := rt.Secrets.Get(spec.EnvKey)
	if !ok {
		return nil, fmt.Errorf("%w: %s is required for repo rotate-key --role %s", config.ErrUsage, spec.EnvKey, spec.CLI)
	}
	coordinatorPassword, ok := rt.Secrets.Get("RESTIC_PASSWORD")
	if !ok {
		return nil, fmt.Errorf("%w: RESTIC_PASSWORD is required", config.ErrUsage)
	}
	if err := validateRepoKeyPassword(rolePassword); err != nil {
		return nil, err
	}
	if rolePassword == coordinatorPassword {
		return nil, fmt.Errorf("%w: %s must differ from coordinator RESTIC_PASSWORD", config.ErrUsage, spec.EnvKey)
	}
	syncTarget, err := resolveRepoRotateSyncTarget(ctx, rt, spec.CLI, rolePassword)
	if err != nil {
		return nil, err
	}
	addResult, err := runCoordinatorRepoKeyAdd(ctx, rt, spec.CLI, rolePassword, opts.DryRun)
	if err != nil {
		return nil, err
	}
	result := &RepoRotateKeyResult{
		Role:           spec.CLI,
		KeyID:          addResult.KeyID,
		Added:          addResult.Added,
		PreviousKeyIDs: addResult.PreviousKeyIDs,
		RemovedKeyIDs:  []string{},
	}
	if opts.DryRun {
		return result, nil
	}
	syncResult, err := repoKeySync(ctx, provision.ReconcileOptions{
		Mode: "sync", ConfigPath: rt.ConfigPath, ConfigDir: rt.ConfigDir, EnvName: syncTarget.envName,
		Config: syncTarget.cfg, Secrets: syncTarget.secrets, LiveTargetLoadOptions: rt.LiveTargetLoadOptions(),
		Canonical: syncTarget.canonical, Runner: rt.SSH,
		Store: rt.Store, PrivateKey: rt.PrivateKey, PublicKey: rt.PublicKey,
		TrustedPublicKeys: rt.TrustedPublicKeys, HistoricalKeys: rt.HistoricalKeys,
	})
	if err != nil {
		return result, fmt.Errorf("sync failed after adding restic key %q; prior role keys retained: %w", result.KeyID, err)
	}
	result.Sync = syncResult
	if len(result.PreviousKeyIDs) == 0 {
		return result, nil
	}
	removed, err := runCoordinatorRepoKeyRemove(ctx, rt, spec.CLI, result.PreviousKeyIDs)
	if removed != nil && removed.RemovedKeyIDs != nil {
		result.RemovedKeyIDs = removed.RemovedKeyIDs
	}
	if err != nil {
		return result, fmt.Errorf("remove prior restic role keys after sync: %w", err)
	}
	return result, nil
}

type repoRotateSyncTarget struct {
	envName   string
	cfg       *config.Config
	secrets   *config.Secrets
	canonical []byte
}

func resolveRepoRotateSyncTarget(ctx context.Context, rt *Runtime, role, rolePassword string) (*repoRotateSyncTarget, error) {
	if role == "coordinator" {
		values := map[string]string{}
		for key, value := range rt.Secrets.Values {
			values[key] = value
		}
		values["RESTIC_PASSWORD"] = rolePassword
		return &repoRotateSyncTarget{envName: rt.EnvName, cfg: rt.Config, secrets: &config.Secrets{Values: values}, canonical: rt.Canonical}, nil
	}
	if role != "live-target" {
		return &repoRotateSyncTarget{envName: rt.EnvName, cfg: rt.Config, secrets: rt.Secrets, canonical: rt.Canonical}, nil
	}
	if strings.TrimSpace(rt.Config.Drill.LiveContext) == "" {
		return nil, fmt.Errorf("%w: repo rotate-key --role live-target requires [drill].live_context", config.ErrUsage)
	}
	liveEnv, liveCfg, err := config.FindLiveTargetEnvWithOptions(rt.ConfigPath, rt.Config.Drill.LiveContext, rt.LiveTargetLoadOptions())
	if err != nil {
		return nil, fmt.Errorf("%w: resolve live-target environment: %v", config.ErrUsage, err)
	}
	_, canonical, err := config.LoadEnvironmentWithOptions(rt.ConfigPath, liveEnv, rt.LiveTargetLoadOptions())
	if err != nil {
		return nil, fmt.Errorf("%w: load live-target environment: %v", config.ErrUsage, err)
	}
	liveEnvPath := filepath.Join(filepath.Dir(rt.ConfigPath), "env."+liveEnv+".sh")
	liveSecrets, err := config.ResolveEnvFileContext(ctx, liveEnvPath)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve live-target env file %s: %v", config.ErrUsage, liveEnvPath, err)
	}
	values := map[string]string{}
	for key, value := range liveSecrets.Values {
		values[key] = value
	}
	values["RESTIC_PASSWORD_LIVE_TARGET"] = rolePassword
	return &repoRotateSyncTarget{envName: liveEnv, cfg: liveCfg, secrets: &config.Secrets{Values: values}, canonical: []byte(canonical)}, nil
}

func runCoordinatorRepoKeyAdd(ctx context.Context, rt *Runtime, cliRole, password string, dryRun bool) (*RepoKeyAddResult, error) {
	stdin, err := json.Marshal(struct {
		Password string `json:"password"`
	}{Password: password})
	if err != nil {
		return nil, fmt.Errorf("encode repo-key-add request: %w", err)
	}
	args := []string{"--role", cliRole}
	if dryRun {
		args = append(args, "--dry-run")
	}
	stdout, stderr, exitCode, err := RunCoordinatorFudgeInput(ctx, rt, "repo-key-add", args, stdin)
	if err != nil {
		return nil, fmt.Errorf("%s", sign.RedactDefault(err.Error()))
	}
	var result RepoKeyAddResult
	if unmarshalErr := json.Unmarshal([]byte(stdout), &result); unmarshalErr != nil {
		return nil, fmt.Errorf("repo-key-add failed (exit %d): %s", exitCode, sign.RedactDefault(strings.TrimSpace(stderr)))
	}
	if exitCode != 0 {
		return &result, fmt.Errorf("repo-key-add failed: %s", sign.RedactDefault(coordinatorErrorMessage(stderr, exitCode)))
	}
	if result.PreviousKeyIDs == nil {
		result.PreviousKeyIDs = []string{}
	}
	return &result, nil
}

func runCoordinatorRepoKeyRemove(ctx context.Context, rt *Runtime, cliRole string, keyIDs []string) (*RepoKeyRemoveResult, error) {
	args := []string{"--role", cliRole}
	for _, id := range keyIDs {
		args = append(args, "--key-id", id)
	}
	stdout, stderr, exitCode, err := RunCoordinatorFudgeInput(ctx, rt, "repo-key-remove", args, nil)
	if err != nil {
		return nil, fmt.Errorf("%s", sign.RedactDefault(err.Error()))
	}
	var result RepoKeyRemoveResult
	if unmarshalErr := json.Unmarshal([]byte(stdout), &result); unmarshalErr != nil {
		return nil, fmt.Errorf("repo-key-remove failed (exit %d): %s", exitCode, sign.RedactDefault(strings.TrimSpace(stderr)))
	}
	if exitCode != 0 {
		return &result, fmt.Errorf("repo-key-remove failed: %s", sign.RedactDefault(coordinatorErrorMessage(stderr, exitCode)))
	}
	return &result, nil
}

func coordinatorErrorMessage(stderr string, exitCode int) string {
	message := strings.TrimSpace(stderr)
	if message != "" {
		return message
	}
	return fmt.Sprintf("exit %d", exitCode)
}
