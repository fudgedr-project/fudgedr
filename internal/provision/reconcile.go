package provision

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/healthchecks"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

// ReconcileOptions configures init/sync.
type ReconcileOptions struct {
	Mode                   string
	ConfigPath             string
	ConfigDir              string
	EnvName                string
	Config                 *config.Config
	Secrets                *config.Secrets
	LiveTargetLoadOptions  config.LoadOptions
	Canonical              []byte
	Runner                 *sshx.Runner
	TempDir                string
	Store                  *s3store.Store
	PrivateKey             ed25519.PrivateKey
	PublicKey              ed25519.PublicKey
	TrustedPublicKeys      []ed25519.PublicKey
	HistoricalKeys         []s3store.HistoricalKey
	RepinHostKeys          bool
	AllowTOFU              bool
	AllowUnpinnedBinary    bool
	ForgetUnreachableHosts []string
	DryRun                 bool
}

// ReconcileResult is the operator-facing result.
type ReconcileResult struct {
	Mode                    string          `json:"mode"`
	Project                 string          `json:"project"`
	Env                     string          `json:"env"`
	Coordinator             string          `json:"coordinator"`
	Hosts                   []HostResult    `json:"hosts"`
	RepoInitialized         bool            `json:"repo_initialized"`
	Checks                  []string        `json:"healthchecks,omitempty"`
	Warnings                []string        `json:"warnings,omitempty"`
	ForgottenHosts          []ForgottenHost `json:"forgotten_hosts,omitempty"`
	SecretRotationChecklist []string        `json:"secret_rotation_checklist,omitempty"`
}

// ForgottenHost records an audited --forget-unreachable-host removal from PendingCleanup.
type ForgottenHost struct {
	Machine   string `json:"machine"`
	SSH       string `json:"ssh"`
	Role      string `json:"role,omitempty"`
	ForgotAt  string `json:"forgot_at"`
	AuditNote string `json:"audit_note"`
}

// ForgetSecretRotationChecklist returns the mandatory credential-rotation steps
// printed whenever --forget-unreachable-host is used.
func ForgetSecretRotationChecklist() []string {
	return []string{
		"rotate S3 access keys rendered to the forgotten host (coordinator, peer, drill, and live-target credentials as applicable)",
		"rotate restic repository keys rendered to the forgotten host (`fudgectl repo rotate-key --role <peer|drill|live-target|coordinator>`; update env.<env>.sh/env.<live-env>.sh and sync)",
		"rotate the signing key (`FUDGE_SIGNING_PRIVATE_KEY`) and trust config per spec/runbooks/key-loss.md if the forgotten host was the coordinator",
		"rotate the Healthchecks ping key/URLs in the Healthchecks UI and update env.<env>.sh; run sync",
		"rotate the coordinator-to-peer SSH key and remove the forgotten host's authorized_keys/known_hosts entries if it was a coordinator or peer",
	}
}

// HostResult reports what changed on one host.
type HostResult struct {
	Machine       string `json:"machine"`
	SSH           string `json:"ssh"`
	Role          string `json:"role"`
	Arch          string `json:"arch"`
	FudgeChanged  bool   `json:"fudge_changed"`
	ResticChanged bool   `json:"restic_changed"`
	ConfigChanged bool   `json:"config_changed"`
	EnvChanged    bool   `json:"env_changed"`
	Timer         bool   `json:"timer"`
	TimerChanged  bool   `json:"timer_changed"`
}

type reconcileHost struct {
	Machine        string
	SSH            string
	Role           config.Role
	PeerIP         string
	Preflight      *HostPreflight
	FudgeArtifact  *BinaryArtifact
	ResticArtifact *BinaryArtifact
}

func validateReconcileConfig(cfg *config.Config, env, configDir string, secrets *config.Secrets) error {
	if err := config.ValidateName(cfg.Project.Name); err != nil {
		return fmt.Errorf("%w: project name: %v", config.ErrUsage, err)
	}
	if err := config.ValidateName(env); err != nil {
		return fmt.Errorf("%w: environment name: %v", config.ErrUsage, err)
	}
	var composeVariables map[string]string
	if secrets != nil {
		composeVariables = secrets.Values
	}
	if err := config.ValidateComposeWithVariables(cfg, configDir, composeVariables); err != nil {
		return fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	return nil
}

// RunReconcile implements fudgectl init and sync.
func RunReconcile(ctx context.Context, opts ReconcileOptions) (*ReconcileResult, error) {
	cfg := opts.Config
	result := &ReconcileResult{Mode: opts.Mode}
	if cfg != nil {
		result.Project = cfg.Project.Name
		result.Env = opts.EnvName
		result.Coordinator = cfg.Project.Coordinator
	}
	if cfg == nil {
		return result, fmt.Errorf("config is required")
	}
	if err := validateReconcileConfig(cfg, opts.EnvName, opts.ConfigDir, opts.Secrets); err != nil {
		return result, err
	}
	if opts.DryRun && len(opts.ForgetUnreachableHosts) > 0 {
		return result, fmt.Errorf("%w: --forget-unreachable-host cannot be combined with --dry-run", config.ErrUsage)
	}
	if err := validateInitTOFU(cfg, opts.Mode == "init", opts.AllowTOFU); err != nil {
		return result, err
	}
	previous, forgetSet, err := loadReconcileStateAndForget(ctx, cfg, opts)
	if err != nil {
		return result, err
	}
	if len(forgetSet) > 0 {
		result.SecretRotationChecklist = ForgetSecretRotationChecklist()
	}
	sshTempDir, err := os.MkdirTemp("", "fudge-ssh-*")
	if err != nil {
		return result, fmt.Errorf("create ssh temp dir: %w", err)
	}
	defer os.RemoveAll(sshTempDir)
	opts.TempDir = sshTempDir
	hosts, machines, accessPlan, err := prepareReconcile(ctx, opts, cfg, previous)
	if err != nil {
		return result, err
	}
	appendBinaryPinWarnings(result, hosts)
	result.Warnings = append(result.Warnings, roleKeyFallbackWarnings(cfg, opts.Secrets)...)
	if opts.DryRun {
		return reconcileDryRun(result, hosts), nil
	}
	newState := newReconcileState(cfg, opts, previous)
	currentState := newReconcileState(cfg, opts, nil)
	newState.PendingCleanup = collectPendingCleanup(previous, configuredHostTargets(cfg), machines)
	persist := func() error { return persistReconcileState(ctx, cfg, opts, newState) }
	persistPartial := func(cause error) (*ReconcileResult, error) {
		if saveErr := persistReconcileState(ctx, cfg, opts, newState); saveErr != nil {
			return result, fmt.Errorf("%w (persist partial state: %v)", cause, saveErr)
		}
		return result, cause
	}
	if err := persist(); err != nil {
		return result, err
	}
	if err := reconcileAllHosts(ctx, opts, hosts, result, newState, currentState, persist); err != nil {
		return persistPartial(err)
	}
	if err := completeCoordinatorRotation(ctx, opts, cfg, hosts, result, accessPlan, newState, currentState, persist); err != nil {
		return persistPartial(err)
	}
	appendPreflightWarnings(result, hosts)
	result.Warnings = append(result.Warnings,
		"manual prerequisite: host firewall must allow tcp/22 on the uncloud interface for coordinator->peer SSH",
		"manual prerequisite: operator SSH host keys and host firewall policy are not managed by fudgedr",
	)
	if !cfg.Drill.LiveTarget && len(cfg.PeerHosts()) > 0 && opts.Secrets != nil && opts.Secrets.PeerCredentialsFallback() {
		result.Warnings = append(result.Warnings, "peer S3 credentials fall back to FUDGE_S3_WRITE_*; configure FUDGE_S3_PEER_ACCESS_KEY_ID/FUDGE_S3_PEER_SECRET_ACCESS_KEY so peers cannot write run records or state")
	}
	newState.Hosts = currentState.Hosts
	newState.DrillHost = currentState.DrillHost
	if err := cleanupAndFinalizeReconcile(ctx, opts, cfg, hosts, newState, currentState, persist, forgetSet, result); err != nil {
		return persistPartial(err)
	}
	if err := persist(); err != nil {
		return result, err
	}
	return result, nil
}

func cleanupAndFinalizeReconcile(ctx context.Context, opts ReconcileOptions, cfg *config.Config, hosts []reconcileHost, state, current *EnvState, persist func() error, forget map[string]bool, result *ReconcileResult) error {
	cleanupErr := cleanupPendingHostsWithForget(ctx, opts, state, current, persist, forget, result)
	finalizeErr := finalizeReconcile(ctx, opts, cfg, hosts, state, result)
	return errors.Join(cleanupErr, finalizeErr)
}

func loadReconcileStateAndForget(ctx context.Context, cfg *config.Config, opts ReconcileOptions) (*EnvState, map[string]bool, error) {
	previous, err := loadReconcileState(ctx, cfg, opts)
	if err != nil {
		return nil, nil, err
	}
	forgetSet, err := validateForgetRequest(cfg, previous, opts)
	if err != nil {
		return nil, nil, err
	}
	return previous, forgetSet, nil
}

func syncStateStoreEnabled(cfg *config.Config, opts ReconcileOptions) bool {
	return opts.Store != nil && cfg != nil && !cfg.Drill.LiveTarget
}

func loadReconcileState(ctx context.Context, cfg *config.Config, opts ReconcileOptions) (*EnvState, error) {
	project, env := cfg.Project.Name, opts.EnvName
	if !syncStateStoreEnabled(cfg, opts) {
		return LoadState(opts.ConfigDir, project, env)
	}
	state, _, err := s3store.LoadSyncStateSignedWithHistoricalWithETag(ctx, opts.Store, opts.PublicKey, opts.TrustedPublicKeys, opts.HistoricalKeys)
	if err != nil {
		return nil, fmt.Errorf("load sync state: %w", err)
	}
	if state != nil {
		return state, nil
	}
	localPath := StatePath(opts.ConfigDir, project, env)
	if _, statErr := os.Stat(localPath); statErr != nil {
		if os.IsNotExist(statErr) {
			return &EnvState{Project: project, Env: env, Hosts: map[string]HostState{}}, nil
		}
		return nil, statErr
	}
	local, err := LoadState(opts.ConfigDir, project, env)
	if err != nil {
		return nil, err
	}
	if local.Project == "" {
		local.Project = project
	}
	if local.Env == "" {
		local.Env = env
	}
	local.Schema = 1
	if opts.DryRun {
		return local, nil
	}
	if err := s3store.SaveSyncStateSigned(ctx, opts.Store, opts.PrivateKey, local); err != nil {
		if errors.Is(err, s3store.ErrSyncStateConflict) {
			return nil, fmt.Errorf("migrate local sync state: %w; local state preserved and no concurrent state was overwritten", err)
		}
		return nil, fmt.Errorf("migrate local sync state: %w", err)
	}
	if err := writeLocalState(opts.ConfigDir, local); err != nil {
		return nil, err
	}
	return local, nil
}

func persistReconcileState(ctx context.Context, cfg *config.Config, opts ReconcileOptions, state *EnvState) error {
	if syncStateStoreEnabled(cfg, opts) {
		if err := s3store.SaveSyncStateSigned(ctx, opts.Store, opts.PrivateKey, state); err != nil {
			return err
		}
	} else {
		state.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	return writeLocalState(opts.ConfigDir, state)
}

func validateForgetRequest(cfg *config.Config, previous *EnvState, opts ReconcileOptions) (map[string]bool, error) {
	if len(opts.ForgetUnreachableHosts) == 0 {
		return nil, nil
	}
	pending := collectPendingCleanup(previous, configuredHostTargets(cfg), nil)
	return validateForgetUnreachableHosts(cfg, pending, opts.ForgetUnreachableHosts, opts.Mode)
}

func prepareReconcile(ctx context.Context, opts ReconcileOptions, cfg *config.Config, previous *EnvState) ([]reconcileHost, map[string]UCMachine, *coordinatorAccessPlan, error) {
	if err := config.ValidateLiveTargetIsolationWithOptions(opts.ConfigPath, cfg, opts.LiveTargetLoadOptions); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	machines, err := ValidateMachineNames(ctx, cfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	if err := validateCoordinationPreflight(cfg, machines); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	hosts, err := buildReconcileHosts(ctx, opts, machines)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := checkDrillAgainstLiveTarget(ctx, opts, hosts); err != nil {
		return nil, nil, nil, err
	}
	accessPlan, err := planCoordinatorPeerAccessForReconcile(ctx, opts, hosts, machines, previous)
	if err != nil {
		return nil, nil, nil, err
	}
	return hosts, machines, accessPlan, nil
}

func completeCoordinatorRotation(ctx context.Context, opts ReconcileOptions, cfg *config.Config, hosts []reconcileHost, result *ReconcileResult, accessPlan *coordinatorAccessPlan, newState, currentState *EnvState, persist func() error) error {
	if err := executeCoordinatorPeerAccess(ctx, opts.Runner, cfg, opts.EnvName, accessPlan, persist); err != nil {
		return err
	}
	if strings.TrimSpace(newState.CoordinatorRotationFrom) != "" {
		if err := installDeferredCoordinatorTimer(ctx, opts, hosts, result, newState, currentState, persist); err != nil {
			return err
		}
	}
	newState.Coordinator = cfg.Project.Coordinator
	newState.CoordinatorRotationFrom = ""
	return persist()
}

func reconcileDryRun(result *ReconcileResult, hosts []reconcileHost) *ReconcileResult {
	for _, host := range hosts {
		result.Hosts = append(result.Hosts, HostResult{
			Machine: host.Machine, SSH: host.SSH, Role: string(host.Role), Arch: host.Preflight.Arch,
		})
	}
	appendPreflightWarnings(result, hosts)
	result.Warnings = append(result.Warnings, "dry-run: no hosts, repository, state, or healthchecks were modified")
	return result
}

func validateInitTOFU(cfg *config.Config, initMode, allowTOFU bool) error {
	if !initMode || allowTOFU {
		return nil
	}
	unpinned := []string{}
	for _, name := range sortedHostNames(cfg.Hosts) {
		if strings.TrimSpace(cfg.Hosts[name].HostKey) == "" {
			unpinned = append(unpinned, name)
		}
	}
	if !cfg.Drill.LiveTarget && strings.TrimSpace(cfg.Drill.Host) != "" && strings.TrimSpace(cfg.Drill.HostKey) == "" {
		unpinned = append(unpinned, "drill")
	}
	if len(unpinned) == 0 {
		return nil
	}
	return fmt.Errorf("%w: init requires --allow-tofu because [hosts.*].host_key or [drill].host_key is unset for: %s", config.ErrUsage, strings.Join(unpinned, ", "))
}

func sortedHostNames(hosts map[string]config.HostConfig) []string {
	names := make([]string, 0, len(hosts))
	for name := range hosts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func roleKeyFallbackWarnings(cfg *config.Config, secrets *config.Secrets) []string {
	if cfg == nil || secrets == nil {
		return nil
	}
	if cfg.Drill.LiveTarget {
		return liveTargetRoleKeyWarnings(secrets)
	}
	warnings := []string{}
	if liveTargetRoleKeyEqualsCoordinator(secrets) {
		warnings = append(warnings, "live-target restic key equals RESTIC_PASSWORD; use distinct values")
	}
	return append(warnings, peerDrillRoleKeyWarnings(cfg, secrets)...)
}

func liveTargetRoleKeyWarnings(secrets *config.Secrets) []string {
	if _, hasLive := secrets.Get("RESTIC_PASSWORD_LIVE_TARGET"); !hasLive {
		return []string{"live-target restic key uses this env source's RESTIC_PASSWORD; ensure it differs from the coordinator RESTIC_PASSWORD"}
	}
	if liveTargetRoleKeyEqualsCoordinator(secrets) {
		return []string{"live-target restic key equals RESTIC_PASSWORD; use distinct values"}
	}
	return nil
}

func liveTargetRoleKeyEqualsCoordinator(secrets *config.Secrets) bool {
	if secrets.SharedResticKeysAllowed() {
		return false
	}
	livePassword, hasLive := secrets.Get("RESTIC_PASSWORD_LIVE_TARGET")
	coordinatorPassword, hasCoordinator := secrets.Get("RESTIC_PASSWORD")
	return hasLive && hasCoordinator && livePassword == coordinatorPassword
}

func peerDrillRoleKeyWarnings(cfg *config.Config, secrets *config.Secrets) []string {
	coordinatorPassword, hasCoordinator := secrets.Get("RESTIC_PASSWORD")
	peerConfigured := len(cfg.PeerHosts()) > 0
	drillConfigured := cfg.Drill.OfflineEvery != "off" || strings.TrimSpace(cfg.Drill.Host) != ""
	warnings := []string{}
	check := func(role, key string) {
		password, ok := secrets.Get(key)
		if ok && (!hasCoordinator || password != coordinatorPassword) {
			return
		}
		reason := key + " is unset"
		if ok {
			reason = key + " equals RESTIC_PASSWORD"
		}
		warnings = append(warnings, fmt.Sprintf("%s restic key falls back to RESTIC_PASSWORD because %s", role, reason))
	}
	if peerConfigured {
		check("peer", "RESTIC_PASSWORD_PEER")
	}
	if drillConfigured {
		check("drill", "RESTIC_PASSWORD_DRILL")
	}
	if peerConfigured && drillConfigured && !secrets.SharedResticKeysAllowed() {
		peerPassword, peerOK := secrets.Get("RESTIC_PASSWORD_PEER")
		drillPassword, drillOK := secrets.Get("RESTIC_PASSWORD_DRILL")
		if peerOK && drillOK && peerPassword == drillPassword {
			warnings = append(warnings, "peer and drill restic keys are equal; use distinct values")
		}
	}
	return warnings
}

func appendBinaryPinWarnings(result *ReconcileResult, hosts []reconcileHost) {
	seen := map[string]bool{}
	for _, warning := range result.Warnings {
		seen[warning] = true
	}
	for _, host := range hosts {
		for _, artifact := range []*BinaryArtifact{host.FudgeArtifact, host.ResticArtifact} {
			if artifact == nil || artifact.Warning == "" || seen[artifact.Warning] {
				continue
			}
			seen[artifact.Warning] = true
			result.Warnings = append(result.Warnings, artifact.Warning)
		}
	}
}

func appendPreflightWarnings(result *ReconcileResult, hosts []reconcileHost) {
	for _, host := range hosts {
		if host.Preflight == nil {
			continue
		}
		for _, warning := range host.Preflight.Warnings {
			result.Warnings = append(result.Warnings, host.Machine+": "+warning)
		}
	}
}

func newReconcileState(cfg *config.Config, opts ReconcileOptions, previous *EnvState) *EnvState {
	state := &EnvState{
		Project: cfg.Project.Name, Env: opts.EnvName, Coordinator: cfg.Project.Coordinator,
		UncloudContext: cfg.UncloudContext, LiveTarget: cfg.Drill.LiveTarget, Hosts: map[string]HostState{},
	}
	if previous == nil {
		return state
	}
	state.ETag = previous.ETag
	if previous.Coordinator != "" && previous.Coordinator != cfg.Project.Coordinator {
		state.Coordinator = previous.Coordinator
		state.CoordinatorRotationFrom = previous.Coordinator
	} else if strings.TrimSpace(previous.CoordinatorRotationFrom) != "" {
		state.Coordinator = previous.Coordinator
		state.CoordinatorRotationFrom = previous.CoordinatorRotationFrom
	}
	for machine, hostState := range previous.Hosts {
		state.Hosts[machine] = hostState
	}
	if previous.DrillHost != nil {
		drillCopy := *previous.DrillHost
		state.DrillHost = &drillCopy
	}
	if len(previous.PendingCleanup) > 0 {
		state.PendingCleanup = append([]HostState{}, previous.PendingCleanup...)
	}
	return state
}

func reconcileAllHosts(ctx context.Context, opts ReconcileOptions, hosts []reconcileHost, result *ReconcileResult, newState, currentState *EnvState, persist func() error) error {
	for _, host := range hosts {
		hostResult, hostState, reconcileErr := reconcileOneHost(ctx, opts, host, newState, persist)
		if reconcileErr != nil {
			return reconcileErr
		}
		result.Hosts = append(result.Hosts, hostResult)
		if host.Role == config.RoleDrill {
			stateCopy := hostState
			newState.DrillHost = &stateCopy
			currentState.DrillHost = &stateCopy
		} else {
			newState.Hosts[host.Machine] = hostState
			currentState.Hosts[host.Machine] = hostState
		}
		if err := callPersist(persist); err != nil {
			return err
		}
	}
	return nil
}

func finalizeReconcile(ctx context.Context, opts ReconcileOptions, cfg *config.Config, hosts []reconcileHost, state *EnvState, result *ReconcileResult) error {
	if !cfg.Drill.LiveTarget {
		coordinator := findHost(hosts, config.RoleCoordinator)
		if coordinator == nil {
			return fmt.Errorf("coordinator host %q not found", cfg.Project.Coordinator)
		}
		if err := ProbeAndInitRepo(ctx, opts.Runner, coordinator.Preflight, cfg, opts.EnvName); err != nil {
			return err
		}
		result.RepoInitialized = true
	}
	checks, warnings, err := reconcileHealthchecks(ctx, opts, state)
	result.Checks = checks
	result.Warnings = append(result.Warnings, warnings...)
	return err
}

func buildReconcileHosts(ctx context.Context, opts ReconcileOptions, machines map[string]UCMachine) ([]reconcileHost, error) {
	cfg := opts.Config
	hosts := []reconcileHost{}
	for _, machine := range cfg.HostList() {
		role := RoleForHost(cfg, machine)
		hosts = append(hosts, reconcileHost{Machine: machine, SSH: cfg.Hosts[machine].SSH, Role: role})
	}
	if !cfg.Drill.LiveTarget && strings.TrimSpace(cfg.Drill.Host) != "" {
		hosts = append(hosts, reconcileHost{Machine: "drill", SSH: cfg.Drill.Host, Role: config.RoleDrill})
	}
	for index := range hosts {
		host := &hosts[index]
		if host.Role == config.RolePeer {
			machine, ok := machines[host.Machine]
			if !ok {
				return nil, fmt.Errorf("peer machine %q missing from Uncloud machines", host.Machine)
			}
			ip, err := machine.MachineIPv4()
			if err != nil {
				return nil, fmt.Errorf("peer %q IPv4 unavailable: %w", host.Machine, err)
			}
			host.PeerIP = ip.String()
		}
		if _, err := config.RenderHostEnv(host.Role, cfg, opts.Secrets); err != nil {
			return nil, fmt.Errorf("%w: role %s credentials: %v", config.ErrUsage, host.Role, err)
		}
		preflight, err := PreflightHost(ctx, opts.Runner, cfg, host.Machine, host.SSH, string(host.Role), opts.TempDir)
		if err != nil {
			return nil, err
		}
		host.Preflight = preflight
		host.FudgeArtifact, err = ResolveFudgeBinaryWithOptions(preflight.Arch, BinaryResolveOptions{AllowUnpinned: opts.AllowUnpinnedBinary})
		if err != nil {
			return nil, err
		}
		host.ResticArtifact, err = ResolveResticBinary(preflight.Arch)
		if err != nil {
			return nil, err
		}
	}
	_ = machines
	return hosts, nil
}

func checkDrillAgainstLiveTarget(ctx context.Context, opts ReconcileOptions, hosts []reconcileHost) error {
	cfg := opts.Config
	if cfg.Drill.LiveTarget {
		return nil
	}
	if strings.TrimSpace(cfg.Drill.LiveContext) == "" {
		if cfg.Drill.LiveEvery == "off" {
			return nil
		}
		return fmt.Errorf("%w: [drill].live_context is required unless [drill].live_every = \"off\"", config.ErrUsage)
	}
	liveEnvName, liveConfig, err := config.FindLiveTargetEnvWithOptions(opts.ConfigPath, cfg.Drill.LiveContext, opts.LiveTargetLoadOptions)
	if err != nil {
		return fmt.Errorf("%w: resolve live target env for [drill].live_context %q: %v", config.ErrUsage, cfg.Drill.LiveContext, err)
	}
	liveHosts := liveConfig.HostList()
	if len(liveHosts) != 1 {
		return fmt.Errorf("%w: live-target env %s requires a single host, found %d", config.ErrUsage, liveEnvName, len(liveHosts))
	}
	liveMachine := liveHosts[0]
	liveSSH := liveConfig.Hosts[liveMachine].SSH
	liveTargetSSHs := []string{liveSSH}
	livePreflight, err := PreflightHost(ctx, opts.Runner, liveConfig, liveMachine, liveSSH, string(config.RoleLiveTarget), opts.TempDir)
	if err != nil {
		return fmt.Errorf("live-target host preflight (%s): %w", liveEnvName, err)
	}
	isolationOptions := LiveTargetIsolationOptions{AllowMissingMachineIdentity: opts.Mode == "init"}
	if err := CheckLiveTargetIsolationWithOptions(ctx, opts.Runner, cfg, liveConfig, livePreflight.Target, liveMachine, isolationOptions); err != nil {
		return err
	}
	drillHost := findHost(hosts, config.RoleDrill)
	if drillHost == nil || drillHost.Preflight == nil {
		if strings.TrimSpace(cfg.Drill.Host) == "" && cfg.Drill.OfflineEvery == "off" {
			return nil
		}
		return fmt.Errorf("drill host preflight missing for live target isolation check (live env %s)", liveEnvName)
	}
	return CheckDrillIsolation(ctx, opts.Runner, cfg, drillHost.Preflight.Target, drillHost.Machine, liveTargetSSHs)
}

func planCoordinatorPeerAccessForReconcile(ctx context.Context, opts ReconcileOptions, hosts []reconcileHost, machines map[string]UCMachine, previous *EnvState) (*coordinatorAccessPlan, error) {
	if opts.Config.Drill.LiveTarget {
		return &coordinatorAccessPlan{}, nil
	}
	preflights := map[string]*HostPreflight{}
	for _, host := range hosts {
		preflights[host.Machine] = host.Preflight
	}
	coordinatorChanged := previous != nil && ((strings.TrimSpace(previous.Coordinator) != "" && previous.Coordinator != opts.Config.Project.Coordinator) || strings.TrimSpace(previous.CoordinatorRotationFrom) != "")
	return planCoordinatorPeerAccess(ctx, opts.Runner, opts.Config, opts.EnvName, preflights, machines, opts.Mode == "init" || coordinatorChanged, opts.RepinHostKeys, opts.AllowTOFU, !opts.DryRun, coordinatorChanged)
}

func recordHostState(state *EnvState, host reconcileHost, hostState HostState, persist func() error) error {
	if host.Role == config.RoleDrill {
		stateCopy := hostState
		state.DrillHost = &stateCopy
	} else {
		state.Hosts[host.Machine] = hostState
	}
	return callPersist(persist)
}

func reconcileHostTimer(ctx context.Context, opts ReconcileOptions, host reconcileHost, target sshx.Target, dir string) (bool, bool, error) {
	if !opts.Config.Drill.LiveTarget && host.Role == config.RoleCoordinator {
		changed, err := reconcileTimer(ctx, opts, target, dir)
		return changed, true, err
	}
	if err := removeTimer(ctx, opts, target); err != nil {
		return false, false, err
	}
	return false, false, nil
}

func reconcileOneHost(ctx context.Context, opts ReconcileOptions, host reconcileHost, state *EnvState, persist func() error) (HostResult, HostState, error) {
	cfg := opts.Config
	dir := HostDir(cfg.Project.Name, opts.EnvName)
	target := host.Preflight.Target
	result := HostResult{Machine: host.Machine, SSH: host.SSH, Role: string(host.Role), Arch: host.Preflight.Arch}
	hostState := HostState{
		Machine: host.Machine, SSH: host.SSH, Role: string(host.Role), PeerIP: host.PeerIP, Arch: host.Preflight.Arch,
	}
	fail := func(err error) (HostResult, HostState, error) {
		return result, HostState{}, err
	}
	if err := EnsureDirectory(ctx, opts.Runner, target, dir, "0700"); err != nil {
		return fail(err)
	}
	if err := recordHostState(state, host, hostState, persist); err != nil {
		return fail(err)
	}
	if err := ensureSharedDirectory(ctx, opts.Runner, target, "/usr/local/bin"); err != nil {
		return fail(err)
	}
	fudgePath := FudgeBinaryPath()
	fudgeChanged, err := UploadBinary(ctx, opts.Runner, target, fudgePath, host.FudgeArtifact)
	if err != nil {
		return fail(err)
	}
	hostState.FudgeHash = host.FudgeArtifact.SHA256
	hostState.FudgeVersion = host.FudgeArtifact.Version
	if err := recordHostState(state, host, hostState, persist); err != nil {
		return fail(err)
	}
	if err := verifyRemoteBinaryVersion(ctx, opts.Runner, target, fudgePath, "fudge", host.FudgeArtifact.Version); err != nil {
		return fail(err)
	}
	resticChanged, err := UploadBinary(ctx, opts.Runner, target, "/usr/local/bin/restic", host.ResticArtifact)
	if err != nil {
		return fail(err)
	}
	hostState.ResticHash = host.ResticArtifact.SHA256
	hostState.ResticVersion = host.ResticArtifact.Version
	if err := recordHostState(state, host, hostState, persist); err != nil {
		return fail(err)
	}
	if err := verifyRemoteBinaryVersion(ctx, opts.Runner, target, "/usr/local/bin/restic", "restic", host.ResticArtifact.Version); err != nil {
		return fail(err)
	}
	hostCanonical, err := config.RenderHostShippedTOML(opts.Canonical)
	if err != nil {
		return fail(err)
	}
	configChanged, err := UploadIfChanged(ctx, opts.Runner, target, filepath.Join(dir, "fudge.toml"), hostCanonical, "0600", config.ConfigHash(hostCanonical))
	if err != nil {
		return fail(err)
	}
	hostState.ConfigHash = config.ConfigHash(hostCanonical)
	if err := recordHostState(state, host, hostState, persist); err != nil {
		return fail(err)
	}
	envBytes, err := config.RenderHostEnv(host.Role, cfg, opts.Secrets)
	if err != nil {
		return fail(err)
	}
	envHash := sha256Hex(envBytes)
	envChanged, err := UploadIfChanged(ctx, opts.Runner, target, filepath.Join(dir, "fudge.env"), envBytes, "0600", envHash)
	if err != nil {
		return fail(err)
	}
	hostState.EnvHash = envHash
	if err := recordHostState(state, host, hostState, persist); err != nil {
		return fail(err)
	}
	timerChanged, timerInstalled := false, false
	if !coordinatorTimerDeferred(opts, host, state) {
		timerChanged, timerInstalled, err = reconcileHostTimer(ctx, opts, host, target, dir)
		if err != nil {
			return fail(err)
		}
	}
	hostState.Timer = timerInstalled
	if err := recordHostState(state, host, hostState, persist); err != nil {
		return fail(err)
	}
	result.FudgeChanged = fudgeChanged
	result.ResticChanged = resticChanged
	result.ConfigChanged = configChanged
	result.EnvChanged = envChanged
	result.Timer = timerInstalled
	result.TimerChanged = timerChanged
	return result, hostState, nil
}

type timerUnitStatus struct {
	enabled           string
	active            string
	needReload        string
	serviceNeedReload string
	enabledOK         bool
	activeOK          bool
	reloadOK          bool
	serviceReloadOK   bool
}

func coordinatorTimerDeferred(opts ReconcileOptions, host reconcileHost, state *EnvState) bool {
	return !opts.Config.Drill.LiveTarget && host.Role == config.RoleCoordinator &&
		state != nil && strings.TrimSpace(state.CoordinatorRotationFrom) != ""
}

func installDeferredCoordinatorTimer(ctx context.Context, opts ReconcileOptions, hosts []reconcileHost, result *ReconcileResult, newState, currentState *EnvState, persist func() error) error {
	for _, host := range hosts {
		if !coordinatorTimerDeferred(opts, host, newState) {
			continue
		}
		changed, installed, err := reconcileHostTimer(ctx, opts, host, host.Preflight.Target, HostDir(opts.Config.Project.Name, opts.EnvName))
		if err != nil {
			return err
		}
		hostState := newState.Hosts[host.Machine]
		hostState.Timer = installed
		newState.Hosts[host.Machine] = hostState
		currentState.Hosts[host.Machine] = hostState
		for index := range result.Hosts {
			if result.Hosts[index].Machine == host.Machine {
				result.Hosts[index].Timer = installed
				result.Hosts[index].TimerChanged = changed
			}
		}
		if err := callPersist(persist); err != nil {
			return err
		}
	}
	return nil
}

func (s timerUnitStatus) healthy() bool {
	return s.enabledOK && s.activeOK && s.reloadOK && s.serviceReloadOK
}

func (s timerUnitStatus) String() string {
	return fmt.Sprintf("enabled=%q active=%q need_daemon_reload=%q service_need_daemon_reload=%q", s.enabled, s.active, s.needReload, s.serviceNeedReload)
}

func runSystemctlStatus(ctx context.Context, runner *sshx.Runner, target sshx.Target, command string) (string, int, error) {
	result, err := runner.Run(ctx, target, command, nil)
	if err != nil {
		return "", result.ExitCode, err
	}
	if result.ExitCode == 255 {
		return "", result.ExitCode, fmt.Errorf("ssh %s failed (exit 255): %s", target.SSH, strings.TrimSpace(result.Stderr))
	}
	return strings.TrimSpace(result.Stdout), result.ExitCode, nil
}

func queryTimerStatus(ctx context.Context, opts ReconcileOptions, target sshx.Target) (timerUnitStatus, error) {
	serviceName, timerName := UnitNames(opts.Config.Project.Name, opts.EnvName)
	quotedTimer := sshx.ShellQuote(timerName)
	quotedService := sshx.ShellQuote(serviceName)
	status := timerUnitStatus{}
	output, code, err := runSystemctlStatus(ctx, opts.Runner, target, "systemctl is-enabled "+quotedTimer)
	if err != nil {
		return status, err
	}
	status.enabled = output
	status.enabledOK = code == 0 && output == "enabled"
	output, code, err = runSystemctlStatus(ctx, opts.Runner, target, "systemctl is-active "+quotedTimer)
	if err != nil {
		return status, err
	}
	status.active = output
	status.activeOK = code == 0 && output == "active"
	output, code, err = runSystemctlStatus(ctx, opts.Runner, target, "systemctl show -p NeedDaemonReload --value "+quotedTimer)
	if err != nil {
		return status, err
	}
	status.needReload = output
	status.reloadOK = code == 0 && (output == "no" || output == "NeedDaemonReload=no")
	output, code, err = runSystemctlStatus(ctx, opts.Runner, target, "systemctl show -p NeedDaemonReload --value "+quotedService)
	if err != nil {
		return status, err
	}
	status.serviceNeedReload = output
	status.serviceReloadOK = code == 0 && (output == "no" || output == "NeedDaemonReload=no")
	return status, nil
}

func reconcileTimer(ctx context.Context, opts ReconcileOptions, target sshx.Target, dir string) (bool, error) {
	serviceName, timerName := UnitNames(opts.Config.Project.Name, opts.EnvName)
	serviceUnit, err := RenderServiceUnit(opts.Config, opts.EnvName)
	if err != nil {
		return false, err
	}
	timerUnit, err := RenderTimerUnit(opts.Config, opts.EnvName)
	if err != nil {
		return false, err
	}
	unitDir := UnitDir()
	if err := ensureSharedDirectory(ctx, opts.Runner, target, unitDir); err != nil {
		return false, err
	}
	servicePath := filepath.Join(unitDir, serviceName)
	timerPath := filepath.Join(unitDir, timerName)
	serviceChanged, err := uploadIfContentChanged(ctx, opts.Runner, target, servicePath, []byte(serviceUnit), "0644")
	if err != nil {
		return false, err
	}
	timerChanged, err := uploadIfContentChanged(ctx, opts.Runner, target, timerPath, []byte(timerUnit), "0644")
	if err != nil {
		return serviceChanged, err
	}
	contentChanged := serviceChanged || timerChanged
	status, err := queryTimerStatus(ctx, opts, target)
	if err != nil {
		return contentChanged, err
	}
	changed := contentChanged
	if contentChanged || !status.healthy() {
		if _, err := opts.Runner.MustRun(ctx, target, TimerReloadCommand(opts.Config.Project.Name, opts.EnvName), nil); err != nil {
			return contentChanged, fmt.Errorf("reload/enable timer on %s: %w", target.SSH, err)
		}
		changed = true
		status, err = queryTimerStatus(ctx, opts, target)
		if err != nil {
			return changed, err
		}
		if !status.healthy() {
			return changed, fmt.Errorf("timer on %s is not healthy after reload: %s", target.SSH, status)
		}
	}
	removedLegacy, err := removeLegacyUnitsIfOwned(ctx, opts.Runner, target, opts.Config.Project.Name, opts.EnvName)
	if err != nil {
		return changed, err
	}
	if removedLegacy {
		changed = true
	}
	return changed, nil
}

func unitIsPresent(ctx context.Context, opts ReconcileOptions, target sshx.Target, unitName string, filePaths ...string) (bool, error) {
	for _, path := range filePaths {
		exists, err := RemoteFileExists(ctx, opts.Runner, target, path)
		if err != nil {
			return false, err
		}
		if exists {
			return true, nil
		}
	}
	output, code, err := runSystemctlStatus(ctx, opts.Runner, target, "systemctl show -p LoadState --value "+sshx.ShellQuote(unitName))
	if err != nil {
		return false, err
	}
	if code == 0 && (output == "loaded" || output == "masked" || output == "error" || output == "bad-setting") {
		return true, nil
	}
	output, code, err = runSystemctlStatus(ctx, opts.Runner, target, "systemctl is-active "+sshx.ShellQuote(unitName))
	if err != nil {
		return false, err
	}
	if code == 0 && output == "active" {
		return true, nil
	}
	output, code, err = runSystemctlStatus(ctx, opts.Runner, target, "systemctl is-enabled "+sshx.ShellQuote(unitName))
	if err != nil {
		return false, err
	}
	return code == 0 && output == "enabled", nil
}

func removeTimer(ctx context.Context, opts ReconcileOptions, target sshx.Target) error {
	serviceName, timerName := UnitNames(opts.Config.Project.Name, opts.EnvName)
	unitDir := UnitDir()
	present, err := unitIsPresent(ctx, opts, target, timerName, filepath.Join(unitDir, serviceName), filepath.Join(unitDir, timerName))
	if err != nil {
		return err
	}
	if present {
		if _, err := opts.Runner.MustRun(ctx, target, TimerRemoveCommand(opts.Config.Project.Name, opts.EnvName), nil); err != nil {
			return fmt.Errorf("remove timer on %s: %w", target.SSH, err)
		}
	}
	_, err = removeLegacyUnitsIfOwned(ctx, opts.Runner, target, opts.Config.Project.Name, opts.EnvName)
	return err
}

func serviceUnitReferencesHostDir(content, hostDir string) bool {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "EnvironmentFile=") && !strings.HasPrefix(trimmed, "ExecStart=") {
			continue
		}
		if strings.Contains(trimmed, hostDir) {
			return true
		}
	}
	return false
}

func legacyUnitsOwned(ctx context.Context, runner *sshx.Runner, target sshx.Target, project, env string) (bool, error) {
	serviceName, timerName := LegacyUnitNames(project, env)
	unitDir := UnitDir()
	servicePath := filepath.Join(unitDir, serviceName)
	timerPath := filepath.Join(unitDir, timerName)
	serviceExists, err := RemoteFileExists(ctx, runner, target, servicePath)
	if err != nil {
		return false, err
	}
	if !serviceExists {
		return false, nil
	}
	serviceContent, err := runner.ReadFile(ctx, target, servicePath)
	if err != nil {
		return false, err
	}
	if !serviceUnitReferencesHostDir(string(serviceContent), HostDir(project, env)) {
		return false, nil
	}
	timerExists, err := RemoteFileExists(ctx, runner, target, timerPath)
	if err != nil {
		return false, err
	}
	if timerExists {
		timerContent, err := runner.ReadFile(ctx, target, timerPath)
		if err != nil {
			return false, err
		}
		if !strings.Contains(string(timerContent), "Unit="+serviceName) {
			return false, nil
		}
	}
	return true, nil
}

func removeLegacyUnitsIfOwned(ctx context.Context, runner *sshx.Runner, target sshx.Target, project, env string) (bool, error) {
	owned, err := legacyUnitsOwned(ctx, runner, target, project, env)
	if err != nil {
		return false, err
	}
	if !owned {
		return false, nil
	}
	if _, err := runner.MustRun(ctx, target, LegacyTimerRemoveCommand(project, env), nil); err != nil {
		return false, fmt.Errorf("remove legacy timer on %s: %w", target.SSH, err)
	}
	return true, nil
}

func uploadIfContentChanged(ctx context.Context, runner *sshx.Runner, target sshx.Target, path string, content []byte, mode string) (bool, error) {
	exists, err := RemoteFileExists(ctx, runner, target, path)
	if err != nil {
		return false, err
	}
	if exists {
		existing, readErr := runner.ReadFile(ctx, target, path)
		if readErr != nil {
			return false, readErr
		}
		if string(existing) == string(content) {
			if err := ensureRemoteMetadata(ctx, runner, target, path, mode, "root:root"); err != nil {
				return false, err
			}
			return false, nil
		}
	}
	if err := runner.WriteFile(ctx, target, path, content, mode, "root:root"); err != nil {
		return false, err
	}
	if err := ensureRemoteMetadata(ctx, runner, target, path, mode, "root:root"); err != nil {
		return true, err
	}
	return true, nil
}

func isPeerRole(role string) bool {
	return role == string(config.RolePeer) || role == ""
}

func configuredHostTargets(cfg *config.Config) map[string]bool {
	targets := map[string]bool{}
	for _, machine := range cfg.HostList() {
		if sshTarget := cfg.Hosts[machine].SSH; sshTarget != "" {
			targets[sshTarget] = true
		}
	}
	if !cfg.Drill.LiveTarget && cfg.Drill.Host != "" {
		targets[cfg.Drill.Host] = true
	}
	return targets
}

func collectPendingCleanup(previous *EnvState, currentTargets map[string]bool, machines map[string]UCMachine) []HostState {
	if previous == nil {
		return nil
	}
	pending := []HostState{}
	seen := map[string]bool{}
	add := func(hostState HostState) {
		if hostState.SSH == "" || currentTargets[hostState.SSH] || seen[hostState.SSH] {
			return
		}
		if hostState.PeerIP == "" && machines != nil && isPeerRole(hostState.Role) {
			if machine, ok := machines[hostState.Machine]; ok {
				if ip, err := machine.MachineIPv4(); err == nil {
					hostState.PeerIP = ip.String()
				}
			}
		}
		seen[hostState.SSH] = true
		pending = append(pending, hostState)
	}
	for _, hostState := range previous.PendingCleanup {
		add(hostState)
	}
	machinesSorted := make([]string, 0, len(previous.Hosts))
	for machine := range previous.Hosts {
		machinesSorted = append(machinesSorted, machine)
	}
	sort.Strings(machinesSorted)
	for _, machine := range machinesSorted {
		add(previous.Hosts[machine])
	}
	if previous.DrillHost != nil {
		add(*previous.DrillHost)
	}
	sort.Slice(pending, func(first, second int) bool { return pending[first].SSH < pending[second].SSH })
	return pending
}

func cleanupRemovedHosts(ctx context.Context, opts ReconcileOptions, previous, current *EnvState) error {
	pending := collectPendingCleanup(previous, currentHostTargets(current), nil)
	state := &EnvState{PendingCleanup: pending}
	return cleanupPendingHosts(ctx, opts, state, current, nil)
}

func currentHostTargets(current *EnvState) map[string]bool {
	targets := map[string]bool{}
	for _, hostState := range current.Hosts {
		if hostState.SSH != "" {
			targets[hostState.SSH] = true
		}
	}
	if current.DrillHost != nil && current.DrillHost.SSH != "" {
		targets[current.DrillHost.SSH] = true
	}
	return targets
}

func validateForgetUnreachableHosts(cfg *config.Config, pending []HostState, requested []string, mode string) (map[string]bool, error) {
	if len(requested) == 0 {
		return nil, nil
	}
	if mode != "sync" {
		return nil, fmt.Errorf("%w: --forget-unreachable-host is only valid with sync", config.ErrUsage)
	}
	pendingMachines := map[string]bool{}
	for _, hostState := range pending {
		if hostState.Machine != "" {
			pendingMachines[hostState.Machine] = true
		}
	}
	declared := map[string]bool{}
	for machine := range cfg.Hosts {
		declared[machine] = true
	}
	if !cfg.Drill.LiveTarget && strings.TrimSpace(cfg.Drill.Host) != "" {
		declared["drill"] = true
	}
	forget := map[string]bool{}
	for _, raw := range requested {
		machine := strings.TrimSpace(raw)
		if machine == "" || strings.ContainsAny(machine, " \t\r\n") {
			return nil, fmt.Errorf("%w: --forget-unreachable-host requires a non-empty machine name", config.ErrUsage)
		}
		if forget[machine] {
			return nil, fmt.Errorf("%w: duplicate --forget-unreachable-host %q", config.ErrUsage, machine)
		}
		if declared[machine] {
			return nil, fmt.Errorf("%w: host %q is still declared in config; remove it from [hosts] or [drill] before forgetting", config.ErrUsage, machine)
		}
		if !pendingMachines[machine] {
			return nil, fmt.Errorf("%w: host %q is not in PendingCleanup", config.ErrUsage, machine)
		}
		forget[machine] = true
	}
	return forget, nil
}

func cleanupPendingHosts(ctx context.Context, opts ReconcileOptions, state, current *EnvState, persist func() error) error {
	return cleanupPendingHostsWithForget(ctx, opts, state, current, persist, nil, nil)
}

func cleanupTargetSets(current *EnvState) (map[string]bool, map[string]bool) {
	currentTargets := currentHostTargets(current)
	currentPeerIPs := map[string]bool{}
	for _, hostState := range current.Hosts {
		if hostState.PeerIP != "" {
			currentPeerIPs[hostState.PeerIP] = true
		}
	}
	if current.DrillHost != nil && current.DrillHost.PeerIP != "" {
		currentPeerIPs[current.DrillHost.PeerIP] = true
	}
	return currentTargets, currentPeerIPs
}

func removePendingHostAt(state *EnvState, index int, persist func() error) error {
	original := state.PendingCleanup
	state.PendingCleanup = append(append([]HostState{}, original[:index]...), original[index+1:]...)
	if err := callPersist(persist); err != nil {
		state.PendingCleanup = original
		return err
	}
	return nil
}

func forgottenHostRecord(hostState HostState) ForgottenHost {
	return ForgottenHost{
		Machine:   hostState.Machine,
		SSH:       hostState.SSH,
		Role:      hostState.Role,
		ForgotAt:  time.Now().UTC().Format(time.RFC3339),
		AuditNote: "operator confirmed host permanently unreachable; removed from PendingCleanup after SSH transport failure; mandatory credential rotation checklist emitted",
	}
}

type pendingCleanupOutcome struct {
	remove    bool
	forgotten *ForgottenHost
	warning   string
}

func cleanupPendingHostsWithForget(ctx context.Context, opts ReconcileOptions, state, current *EnvState, persist func() error, forget map[string]bool, result *ReconcileResult) error {
	if len(state.PendingCleanup) == 0 {
		return nil
	}
	currentTargets, currentPeerIPs := cleanupTargetSets(current)
	var errs []error
	for index := 0; index < len(state.PendingCleanup); {
		pending := state.PendingCleanup[index]
		outcome, err := cleanupOnePendingHost(ctx, opts, pending, currentTargets, currentPeerIPs, forget)
		if err != nil {
			errs = append(errs, err)
			index++
			continue
		}
		if !outcome.remove {
			index++
			continue
		}
		if err := removePendingHostAt(state, index, persist); err != nil {
			return errors.Join(append(errs, err)...)
		}
		if result != nil {
			if outcome.warning != "" {
				result.Warnings = append(result.Warnings, outcome.warning)
			}
			if outcome.forgotten != nil {
				result.ForgottenHosts = append(result.ForgottenHosts, *outcome.forgotten)
			}
		}
	}
	return errors.Join(errs...)
}

func cleanupOnePendingHost(ctx context.Context, opts ReconcileOptions, pending HostState, currentTargets, currentPeerIPs, forget map[string]bool) (pendingCleanupOutcome, error) {
	if pending.SSH == "" || currentTargets[pending.SSH] {
		return pendingCleanupOutcome{remove: true}, nil
	}
	cleanupErr := cleanupRemovedHostTarget(ctx, opts, pending, currentPeerIPs)
	if cleanupErr == nil {
		outcome := pendingCleanupOutcome{remove: true}
		if forget[pending.Machine] {
			outcome.warning = fmt.Sprintf("host %s cleanup succeeded; removed normally and not recorded as forgotten", pending.Machine)
		}
		return outcome, nil
	}
	if forget[pending.Machine] {
		if cleanupHostUnreachable(ctx, opts, pending) {
			record := forgottenHostRecord(pending)
			return pendingCleanupOutcome{remove: true, forgotten: &record}, nil
		}
		return pendingCleanupOutcome{}, fmt.Errorf("%w (refusing --forget-unreachable-host %s: host is reachable or cleanup failed for a non-transport reason)", cleanupErr, pending.Machine)
	}
	return pendingCleanupOutcome{}, cleanupErr
}

func cleanupHostUnreachable(ctx context.Context, opts ReconcileOptions, hostState HostState) bool {
	if hostState.SSH == "" || opts.Config == nil {
		return false
	}
	hostKey := ""
	if host, ok := opts.Config.Hosts[hostState.Machine]; ok {
		hostKey = host.HostKey
	}
	target, cleanup, err := resolveSSHTarget(ctx, opts.Runner, hostState.Machine, hostState.SSH, hostKey, opts.TempDir)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return isSSHTransportError(err)
	}
	result, err := opts.Runner.Run(ctx, target, "true", nil)
	if err != nil {
		return isSSHUnreachableError(err)
	}
	if result.ExitCode == 255 {
		return isSSHUnreachableStderr(result.Stderr)
	}
	return false
}

func cleanupRemovedHostTarget(ctx context.Context, opts ReconcileOptions, hostState HostState, currentPeerIPs map[string]bool) error {
	sshTarget := hostState.SSH
	if sshTarget == "" {
		return nil
	}
	machine := hostState.Machine
	dir := HostDir(opts.Config.Project.Name, opts.EnvName)
	hostKey := ""
	if host, ok := opts.Config.Hosts[machine]; ok {
		hostKey = host.HostKey
	}
	target, cleanup, err := resolveSSHTarget(ctx, opts.Runner, machine, sshTarget, hostKey, opts.TempDir)
	if err != nil {
		return fmt.Errorf("cleanup removed host %s (%s): %w", machine, sshTarget, err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	command := TimerRemoveCommand(opts.Config.Project.Name, opts.EnvName) + " && rm -rf " + sshx.ShellQuote(dir)
	if _, err := opts.Runner.MustRun(ctx, target, command, nil); err != nil {
		return fmt.Errorf("cleanup removed host %s (%s): %w", machine, sshTarget, err)
	}
	if _, err := removeLegacyUnitsIfOwned(ctx, opts.Runner, target, opts.Config.Project.Name, opts.EnvName); err != nil {
		return fmt.Errorf("cleanup removed host %s (%s): %w", machine, sshTarget, err)
	}
	if isPeerRole(hostState.Role) {
		keyBlob, blobErr := coordinatorKeyBlobForCleanup(ctx, opts)
		if blobErr != nil {
			return fmt.Errorf("cleanup removed host %s (%s): %w", machine, sshTarget, blobErr)
		}
		if err := removeAuthorizedKeyEntries(ctx, opts.Runner, target, machine, opts.Config.Project.Name, opts.EnvName, keyBlob); err != nil {
			return fmt.Errorf("cleanup removed host %s (%s): %w", machine, sshTarget, err)
		}
		if hostState.PeerIP != "" && !currentPeerIPs[hostState.PeerIP] {
			if err := removeCoordinatorKnownHostsIP(ctx, opts, hostState.PeerIP); err != nil {
				return fmt.Errorf("cleanup removed host %s (%s): %w", machine, sshTarget, err)
			}
		}
	}
	return nil
}

func coordinatorKeyBlobForCleanup(ctx context.Context, opts ReconcileOptions) (string, error) {
	cfg := opts.Config
	if cfg == nil {
		return "", nil
	}
	hostConfig, ok := cfg.Hosts[cfg.Project.Coordinator]
	if !ok || hostConfig.SSH == "" {
		return "", nil
	}
	target, cleanup, err := resolveSSHTarget(ctx, opts.Runner, cfg.Project.Coordinator, hostConfig.SSH, hostConfig.HostKey, opts.TempDir)
	if err != nil {
		return "", nil
	}
	if cleanup != nil {
		defer cleanup()
	}
	keyPath := PeerKeyPath(cfg.Project.Name, opts.EnvName) + ".pub"
	result, err := opts.Runner.Run(ctx, target, "cat "+sshx.ShellQuote(keyPath), nil)
	if err != nil || result.ExitCode != 0 {
		return "", nil
	}
	fields := strings.Fields(result.Stdout)
	if len(fields) < 2 {
		return "", nil
	}
	return fields[1], nil
}

func removeCoordinatorKnownHostsIP(ctx context.Context, opts ReconcileOptions, peerIP string) error {
	cfg := opts.Config
	hostConfig, ok := cfg.Hosts[cfg.Project.Coordinator]
	if !ok || hostConfig.SSH == "" {
		return fmt.Errorf("coordinator host %q missing for known_hosts cleanup", cfg.Project.Coordinator)
	}
	target, cleanup, err := resolveSSHTarget(ctx, opts.Runner, cfg.Project.Coordinator, hostConfig.SSH, hostConfig.HostKey, opts.TempDir)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}
	knownHostsPath := PeerKnownHostsPath(cfg.Project.Name, opts.EnvName)
	return removeKnownHostsIP(ctx, opts.Runner, target, knownHostsPath, peerIP)
}

func reconcileHealthchecks(ctx context.Context, opts ReconcileOptions, state *EnvState) ([]string, []string, error) {
	apiKey, _ := opts.Secrets.Get("HEALTHCHECKS_API_KEY")
	if apiKey == "" {
		return nil, []string{"healthchecks disabled: HEALTHCHECKS_API_KEY not set"}, nil
	}
	return reconcileHealthchecksWithClient(ctx, opts, state, healthchecks.New(apiKey, ""))
}

func reconcileHealthchecksWithClient(ctx context.Context, opts ReconcileOptions, state *EnvState, client *healthchecks.Client) ([]string, []string, error) {
	warnings := []string{}
	if !opts.Config.Drill.LiveTarget {
		var err error
		warnings, err = EnsureChecksWithClient(ctx, client, opts.Config, opts.EnvName)
		if err != nil {
			return nil, warnings, err
		}
	}
	if err := cleanupRemovedEnvChecks(ctx, opts, client); err != nil {
		return nil, warnings, err
	}
	if opts.Config.Drill.LiveTarget {
		return nil, warnings, nil
	}
	return []string{"healthchecks checks ensured"}, warnings, nil
}

func cleanupRemovedEnvChecks(ctx context.Context, opts ReconcileOptions, client *healthchecks.Client) error {
	paths, err := ListStateFiles(opts.ConfigDir)
	if err != nil {
		return fmt.Errorf("list env state files: %w", err)
	}
	for _, path := range paths {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return fmt.Errorf("read env state %s: %w", path, readErr)
		}
		var state EnvState
		if err := json.Unmarshal(data, &state); err != nil {
			return fmt.Errorf("parse env state %s: %w", path, err)
		}
		if state.Project == opts.Config.Project.Name && state.Env == opts.EnvName {
			continue
		}
		overlay := filepath.Join(opts.ConfigDir, "fudge."+state.Env+".toml")
		if _, statErr := os.Stat(overlay); statErr == nil {
			continue
		} else if !os.IsNotExist(statErr) {
			return fmt.Errorf("stat overlay %s: %w", overlay, statErr)
		}
		if err := CleanupChecksWithClient(ctx, client, state.Project, state.Env); err != nil {
			return fmt.Errorf("cleanup healthchecks for %s/%s: %w", state.Project, state.Env, err)
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove env state %s: %w", path, err)
		}
	}
	return nil
}

func findHost(hosts []reconcileHost, role config.Role) *reconcileHost {
	for index := range hosts {
		if hosts[index].Role == role {
			return &hosts[index]
		}
	}
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// HostInventorySSH returns all SSH targets declared for an env including drill host.
func HostInventorySSH(cfg *config.Config) []string {
	targets := []string{}
	for _, machine := range cfg.HostList() {
		targets = append(targets, cfg.Hosts[machine].SSH)
	}
	if !cfg.Drill.LiveTarget && cfg.Drill.Host != "" {
		targets = append(targets, cfg.Drill.Host)
	}
	sort.Strings(targets)
	return targets
}
