package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/healthchecks"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

const Version = buildinfo.Version

// Runtime bundles configuration, clients, and secrets for one process.
type Runtime struct {
	Config          *config.Config
	ConfigPath      string
	ConfigDir       string
	EnvName         string
	EnvFile         string
	EnvFileExplicit bool
	EnvFromProcess  bool
	ScratchDir      string
	SourceProject   string
	SourceEnv       string
	ConfigHash      string
	Canonical       []byte

	Store  *s3store.Store
	Restic *resticx.Client
	UC     *uncloudx.Client
	Docker *dockerx.Client
	SSH    *sshx.Runner

	PublicKey         ed25519.PublicKey
	TrustedPublicKeys []ed25519.PublicKey
	HistoricalKeys    []s3store.HistoricalKey
	PrivateKey        ed25519.PrivateKey
	Secrets           *config.Secrets
	Health            *healthchecks.Client
	PingURLs          map[string]string
	ControlStore      *s3store.Store

	LocalMachine                  *uncloudx.MachineInfo
	ResticReadOnly                bool
	ReadOnly                      bool
	LiveTarget                    bool
	RepairDrillMarker             bool
	RetrySleep                    func(context.Context, time.Duration) error
	QuiesceStart                  func(context.Context, []string, time.Duration) error
	QuiesceStartRequired          func(context.Context, []string, time.Duration) error
	QuiesceStartWithPrior         func(context.Context, []string, map[string][]string, time.Duration) error
	QuiesceStartRequiredWithPrior func(context.Context, []string, map[string][]string, time.Duration) error
	QuiesceStop                   func(context.Context, []string, bool, time.Duration) error
	QuiesceStopPartial            func(context.Context, []string, bool, time.Duration) error
	ListServices                  func(context.Context) ([]uncloudx.ServiceInfo, error)
	mu                            sync.Mutex
	leaseMu                       sync.Mutex
	activeLease                   *s3store.Lease
	tempKnownHosts                []string
}

// IsLiveTarget reports whether the runtime targets a live-target environment.
func (r *Runtime) IsLiveTarget() bool {
	if r == nil {
		return false
	}
	if r.LiveTarget {
		return true
	}
	return r.Config != nil && r.Config.Drill.LiveTarget && r.SourceEnv != "" && r.SourceEnv != r.EnvName
}

func (r *Runtime) StateStore() *s3store.Store {
	if r != nil && r.ControlStore != nil {
		return r.ControlStore
	}
	if r == nil {
		return nil
	}
	return r.Store
}

// leaseStore returns the store that owns this runtime's operation lease:
// live-control stores use <project>/<env>/live/<target>/locks/lease.json while
// production stores use <project>/<env>/locks/lease.json.
func (r *Runtime) LeaseStore() *s3store.Store {
	if r == nil {
		return nil
	}
	if r.ControlStore != nil {
		return r.ControlStore
	}
	return r.Store
}

// resolvedLiveTargetEnv returns the live-target env name for a production
// runtime. Hosts use the value persisted by sync; operator runtimes fall back
// to sibling overlay resolution. A configured live_context that cannot be
// resolved fails closed.
func (r *Runtime) resolvedLiveTargetEnv() (string, error) {
	if r == nil || r.Config == nil {
		return "", nil
	}
	if r.Config.Drill.LiveTarget {
		return "", nil
	}
	liveContext := strings.TrimSpace(r.Config.Drill.LiveContext)
	if liveContext == "" {
		return "", nil
	}
	if targetEnv := strings.TrimSpace(r.Config.Drill.LiveTargetEnv); targetEnv != "" {
		return targetEnv, nil
	}
	if strings.TrimSpace(r.ConfigPath) == "" {
		return "", fmt.Errorf("[drill].live_context %q is configured but [drill].live_target_env is unresolved", liveContext)
	}
	targetEnv, _, err := config.FindLiveTargetEnvWithOptions(r.ConfigPath, liveContext, r.LiveTargetLoadOptions())
	if err != nil {
		if strings.TrimSpace(r.Config.Drill.LiveEvery) == "off" {
			return "", nil
		}
		return "", fmt.Errorf("resolve live target env for [drill].live_context %q: %w", liveContext, err)
	}
	return targetEnv, nil
}

func peerLeaseStore(ctx context.Context, rt *Runtime, ownStore *s3store.Store) (*s3store.Store, error) {
	if rt == nil || rt.Config == nil {
		return nil, nil
	}
	if rt.ControlStore != nil && ownStore == rt.ControlStore {
		if rt.Store == nil {
			return nil, fmt.Errorf("production lease store unavailable for live drill exclusion")
		}
		return rt.Store, nil
	}
	targetEnv, err := rt.resolvedLiveTargetEnv()
	if err != nil {
		return nil, err
	}
	if targetEnv == "" {
		return nil, nil
	}
	liveStore, err := rt.OpenLiveControlStore(ctx, targetEnv)
	if err != nil {
		return nil, fmt.Errorf("open live control store for lease exclusion: %w", err)
	}
	return liveStore, nil
}

// ensureLeaseExclusion keeps production and live-drill leases mutually
// exclusive while living in separate namespaces. Production operations refuse
// to start while a live control lease is active; a live target refuses to
// start while the production lease is active.
func ensureLeaseExclusion(ctx context.Context, rt *Runtime, ownStore, peerStore *s3store.Store) error {
	if rt == nil || rt.Config == nil || ownStore == nil || peerStore == nil {
		return nil
	}
	info, _, err := s3store.LoadLease(ctx, peerStore)
	if err != nil {
		return fmt.Errorf("check peer lease before acquiring lease: %w", err)
	}
	active, err := leaseActiveForStore(ctx, peerStore, info)
	if err != nil {
		return err
	}
	if active {
		label := "live drill"
		if rt.ControlStore != nil && ownStore == rt.ControlStore {
			label = "production"
		}
		return fmt.Errorf("%s lease held by %q (run %s): %w", label, info.Owner, info.RunID, s3store.ErrLeaseHeld)
	}
	return nil
}

const (
	leaseExclusionPollWindow   = 5 * time.Second
	leaseExclusionPollInterval = 100 * time.Millisecond
)

// acquireLeaseWithExclusion acquires the caller's lease, then re-reads the
// peer namespace lease and releases its own lease if the peer is active and
// wins the deterministic tie-break. After winning, it re-verifies its own
// lease so an expired or taken-over lease can never proceed.
func AcquireLeaseWithExclusion(ctx context.Context, rt *Runtime, store *s3store.Store, owner, runID, operation string, ttl time.Duration) (*s3store.Lease, error) {
	if store == nil {
		return nil, fmt.Errorf("lease store unavailable")
	}
	ownStore := rt.LeaseStore()
	peerStore, err := peerLeaseStore(ctx, rt, store)
	if err != nil {
		return nil, err
	}
	if err := ensureLeaseExclusion(ctx, rt, ownStore, peerStore); err != nil {
		return nil, err
	}
	lease, err := s3store.AcquireLease(ctx, store, rt.SourceProject, rt.SourceEnv, owner, runID, operation, ttl)
	if err != nil {
		return nil, err
	}
	if err := verifyLeaseExclusionAfterAcquire(ctx, rt, store, lease, peerStore); err != nil {
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), FailureWriteTimeout)
		if releaseErr := lease.Release(releaseCtx); releaseErr != nil && rt != nil {
			rt.Logf("warning: release own lease after exclusion failure: %v", releaseErr)
		}
		cancel()
		return nil, err
	}
	return lease, nil
}

func VerifyLeaseExclusionAfterAcquire(ctx context.Context, rt *Runtime, store *s3store.Store, lease *s3store.Lease) error {
	peerStore, err := peerLeaseStore(ctx, rt, store)
	if err != nil {
		return err
	}
	return verifyLeaseExclusionAfterAcquire(ctx, rt, store, lease, peerStore)
}

func verifyLeaseExclusionAfterAcquire(ctx context.Context, rt *Runtime, store *s3store.Store, lease *s3store.Lease, peerStore *s3store.Store) error {
	if peerStore == nil {
		return lease.Verify(ctx)
	}
	active, peerInfo, err := loadActivePeerLease(ctx, peerStore)
	if err != nil {
		return err
	}
	if !active {
		return lease.Verify(ctx)
	}
	liveOwn := rt != nil && rt.ControlStore != nil && store == rt.ControlStore
	if liveOwn {
		return fmt.Errorf("peer lease held by %q (run %s): %w", peerInfo.Owner, peerInfo.RunID, s3store.ErrLeaseHeld)
	}
	pollCtx, cancel := context.WithTimeout(ctx, leaseExclusionPollWindow)
	defer cancel()
	ticker := time.NewTicker(leaseExclusionPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-pollCtx.Done():
			if ctx.Err() != nil {
				return fmt.Errorf("check peer lease after acquiring own lease: %w", ctx.Err())
			}
			return fmt.Errorf("peer lease held by %q (run %s): %w", peerInfo.Owner, peerInfo.RunID, s3store.ErrLeaseHeld)
		case <-ticker.C:
		}
		active, peerInfo, err = loadActivePeerLease(pollCtx, peerStore)
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("check peer lease after acquiring own lease: %w", ctx.Err())
			}
			return err
		}
		if !active {
			return lease.Verify(ctx)
		}
	}
}

func loadActivePeerLease(ctx context.Context, peerStore *s3store.Store) (bool, *s3store.LeaseInfo, error) {
	peerInfo, _, err := s3store.LoadLease(ctx, peerStore)
	if err != nil {
		return false, nil, fmt.Errorf("check peer lease after acquiring own lease: %w", err)
	}
	active, err := leaseActiveForStore(ctx, peerStore, peerInfo)
	if err != nil {
		return false, peerInfo, err
	}
	return active, peerInfo, nil
}

func leaseActiveForStore(ctx context.Context, store *s3store.Store, info *s3store.LeaseInfo) (bool, error) {
	if info == nil || info.Released {
		return false, nil
	}
	now, err := store.Now(ctx)
	if err != nil {
		return false, fmt.Errorf("lease server time: %w", err)
	}
	expires, err := time.Parse(time.RFC3339Nano, info.ExpiresAt)
	if err != nil {
		return true, nil
	}
	return expires.After(now), nil
}

func (r *Runtime) SaveQuiesceState(ctx context.Context, store *s3store.Store, state *s3store.QuiesceState) error {
	if store == nil {
		return fmt.Errorf("save quiesce state: store unavailable")
	}
	if store.IsLiveControl() {
		return s3store.SaveQuiesceState(ctx, store, state)
	}
	if r == nil || r.PrivateKey == nil {
		return fmt.Errorf("quiesce state signing key is required for production store")
	}
	return s3store.SaveQuiesceStateSigned(ctx, store, r.PrivateKey, state)
}

func (r *Runtime) LoadQuiesceStateWithETag(ctx context.Context, store *s3store.Store) (*s3store.QuiesceState, string, error) {
	if store == nil {
		return nil, "", fmt.Errorf("load quiesce state: store unavailable")
	}
	if store.IsLiveControl() {
		return s3store.LoadQuiesceStateWithETag(ctx, store)
	}
	if r == nil || len(r.PublicKey) == 0 {
		return nil, "", fmt.Errorf("quiesce state verification public key is required for production store")
	}
	return s3store.LoadQuiesceStateSignedWithHistoricalWithETag(ctx, store, r.PublicKey, r.TrustedPublicKeys, r.HistoricalKeys)
}

func (r *Runtime) LoadQuiesceState(ctx context.Context, store *s3store.Store) (*s3store.QuiesceState, error) {
	state, _, err := r.LoadQuiesceStateWithETag(ctx, store)
	return state, err
}

func (r *Runtime) SetActiveLease(lease *s3store.Lease) {
	if r == nil {
		return
	}
	r.leaseMu.Lock()
	r.activeLease = lease
	r.leaseMu.Unlock()
}

func (r *Runtime) GetActiveLease() *s3store.Lease {
	if r == nil {
		return nil
	}
	r.leaseMu.Lock()
	defer r.leaseMu.Unlock()
	return r.activeLease
}

func (r *Runtime) OpenLiveControlStore(ctx context.Context, targetEnv string) (*s3store.Store, error) {
	if r == nil || r.Config == nil {
		return nil, fmt.Errorf("runtime config unavailable")
	}
	accessKey, secretKey, err := OperatorCredentialsForMode(r.Secrets, r.ReadOnly)
	if err != nil {
		accessKey = os.Getenv("AWS_ACCESS_KEY_ID")
		secretKey = os.Getenv("AWS_SECRET_ACCESS_KEY")
	}
	if accessKey == "" || secretKey == "" {
		return nil, fmt.Errorf("S3 credentials are not available for live control store")
	}
	region := os.Getenv("AWS_DEFAULT_REGION")
	if region == "" && r.Secrets != nil {
		region, _ = r.Secrets.Get("AWS_DEFAULT_REGION")
	}
	return s3store.NewLiveControlStoreWithOptions(ctx, r.Config.S3.Endpoint, r.Config.S3.Bucket,
		r.SourceProject, r.SourceEnv, targetEnv,
		s3store.Credentials{AccessKey: accessKey, SecretKey: secretKey, Region: region},
		s3store.StoreOptions{AllowInsecureS3: SecretsAllowInsecureS3(r.Secrets)})
}

// liveStateStore returns the live-drill control store when a live context is
// configured, or nil when no live namespace applies.
func (r *Runtime) LiveStateStore(ctx context.Context) (*s3store.Store, error) {
	if r == nil || r.Config == nil {
		return nil, nil
	}
	if r.Config.Drill.LiveTarget {
		return r.StateStore(), nil
	}
	targetEnv, err := r.resolvedLiveTargetEnv()
	if err != nil {
		return nil, err
	}
	if targetEnv == "" {
		return nil, nil
	}
	return r.OpenLiveControlStore(ctx, targetEnv)
}

// LiveTargetLoadOptions returns overlay discovery options matching this
// runtime's selected secret source.
func (r *Runtime) LiveTargetLoadOptions() config.LoadOptions {
	if r == nil {
		return config.LoadOptions{}
	}
	options := config.LoadOptions{
		AllowInsecureS3:    SecretsAllowInsecureS3(r.Secrets),
		IgnoreEnvFileOptIn: r.EnvFromProcess || r.EnvFileExplicit,
	}
	if r.Secrets != nil {
		options.ComposeVariables = r.Secrets.Values
	}
	return options
}

func SecretsAllowInsecureS3(secrets *config.Secrets) *bool {
	if secrets == nil {
		return nil
	}
	value, ok := secrets.Get("FUDGE_ALLOW_INSECURE_S3")
	if !ok {
		return nil
	}
	allow := value == "1" && SecretsTestMode(secrets)
	return &allow
}

func SecretsTestMode(secrets *config.Secrets) bool {
	if secrets != nil {
		if value, ok := secrets.Get("FUDGE_E2E_TEST_MODE"); ok {
			return testmode.EnabledBySecret(value)
		}
	}
	return testmode.Enabled()
}

func (rt *Runtime) RetrySleepDelay(ctx context.Context, delay time.Duration) error {
	if rt.RetrySleep != nil {
		return rt.RetrySleep(ctx, delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (rt *Runtime) QuiesceStartRequiredServices(ctx context.Context, services []string, timeout time.Duration) error {
	return rt.QuiesceStartRequiredServicesWithPrior(ctx, services, nil, timeout)
}

func (rt *Runtime) QuiesceStartRequiredServicesWithPrior(ctx context.Context, services []string, priorRunningContainers map[string][]string, timeout time.Duration) error {
	if rt.QuiesceStartRequiredWithPrior != nil {
		return rt.QuiesceStartRequiredWithPrior(ctx, services, priorRunningContainers, timeout)
	}
	if rt.QuiesceStartRequired != nil {
		return rt.QuiesceStartRequired(ctx, services, timeout)
	}
	if rt.QuiesceStartWithPrior != nil {
		return rt.QuiesceStartWithPrior(ctx, services, priorRunningContainers, timeout)
	}
	if rt.QuiesceStart != nil {
		return rt.QuiesceStart(ctx, services, timeout)
	}
	if rt.UC == nil {
		return rt.quiesceStartWithPrior(ctx, services, priorRunningContainers, timeout)
	}
	return rt.UC.QuiesceStartRequiredWithPrior(ctx, services, priorRunningContainers, timeout)
}

func (rt *Runtime) quiesceStart(ctx context.Context, services []string, timeout time.Duration) error {
	return rt.quiesceStartWithPrior(ctx, services, nil, timeout)
}

func (rt *Runtime) quiesceStartWithPrior(ctx context.Context, services []string, priorRunningContainers map[string][]string, timeout time.Duration) error {
	if rt.QuiesceStartWithPrior != nil {
		return rt.QuiesceStartWithPrior(ctx, services, priorRunningContainers, timeout)
	}
	if rt.QuiesceStart != nil {
		return rt.QuiesceStart(ctx, services, timeout)
	}
	if rt.UC == nil {
		return fmt.Errorf("uncloud client is required for quiesce start")
	}
	return rt.UC.QuiesceStartWithPrior(ctx, services, priorRunningContainers, timeout)
}

func CapturePriorRunningServices(ctx context.Context, rt *Runtime, services []string) ([]string, error) {
	running, _, err := CapturePriorRunningServicesAndContainers(ctx, rt, services)
	return running, err
}

// CapturePriorRunningServicesAndContainers captures both the running services
// and their active container IDs before quiesce stop.
func CapturePriorRunningServicesAndContainers(ctx context.Context, rt *Runtime, services []string) ([]string, map[string][]string, error) {
	all, err := rt.ListQuiesceServices(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("list services before quiesce: %w", err)
	}
	running := []string{}
	for _, name := range services {
		if isRunning, exists := UncloudServiceRunning(all, name); exists && isRunning {
			running = append(running, name)
		}
	}
	return running, uncloudx.CapturePriorRunningContainers(all, running), nil
}

func VerifyQuiescedServicesStopped(ctx context.Context, rt *Runtime, services []string) error {
	if len(services) == 0 {
		return nil
	}
	all, err := rt.ListQuiesceServices(ctx)
	if err != nil {
		return fmt.Errorf("verify services stopped: %w", err)
	}
	running := []string{}
	for _, name := range services {
		if isRunning, exists := UncloudServiceRunning(all, name); exists && isRunning {
			running = append(running, name)
		}
	}
	if len(running) > 0 {
		return fmt.Errorf("services still running after quiesce stop: %s", strings.Join(running, ", "))
	}
	return nil
}

func (rt *Runtime) QuiesceStopServices(ctx context.Context, services []string, requirePresent bool, timeout time.Duration) error {
	if rt.QuiesceStop != nil {
		return rt.QuiesceStop(ctx, services, requirePresent, timeout)
	}
	if rt.UC == nil {
		return fmt.Errorf("uncloud client is required for quiesce stop")
	}
	return rt.UC.QuiesceStop(ctx, services, requirePresent, timeout)
}

func (rt *Runtime) QuiesceStopServicesPartial(ctx context.Context, services []string, requirePresent bool, timeout time.Duration) error {
	if rt.QuiesceStopPartial != nil {
		return rt.QuiesceStopPartial(ctx, services, requirePresent, timeout)
	}
	if rt.QuiesceStop != nil {
		return rt.QuiesceStop(ctx, services, requirePresent, timeout)
	}
	if rt.UC == nil {
		return fmt.Errorf("uncloud client is required for quiesce stop")
	}
	return rt.UC.QuiesceStopPartial(ctx, services, requirePresent, timeout)
}

func (rt *Runtime) ListQuiesceServices(ctx context.Context) ([]uncloudx.ServiceInfo, error) {
	if rt.ListServices != nil {
		return rt.ListServices(ctx)
	}
	if rt.UC == nil {
		return nil, fmt.Errorf("uncloud client is required to list services")
	}
	return rt.UC.ListServices(ctx)
}

func (rt *Runtime) quiesceStartWithRetry(ctx context.Context, services []string, timeout time.Duration) error {
	var lastErr error
	for attempt := range 3 {
		startCtx, cancel := context.WithTimeout(ctx, timeout)
		lastErr = rt.quiesceStart(startCtx, services, timeout)
		cancel()
		if lastErr == nil {
			return nil
		}
		if attempt < 2 {
			if err := rt.RetrySleepDelay(ctx, time.Duration(attempt+1)*500*time.Millisecond); err != nil {
				return err
			}
		}
	}
	return lastErr
}

// HostRuntimeOptions configures a host binary runtime.
type HostRuntimeOptions struct {
	ConfigPath     string
	EnvName        string
	EnvFile        string
	SourceProject  string
	SourceEnv      string
	ResticReadOnly bool
	NoUncloud      bool
	StrictSource   bool
}

// NewHostRuntime builds a runtime from merged host config and process env.
func NewHostRuntime(ctx context.Context, opts HostRuntimeOptions) (*Runtime, error) {
	if opts.EnvFile != "" {
		if err := config.ApplyEnvFile(opts.EnvFile); err != nil {
			return nil, fmt.Errorf("load env file: %w", err)
		}
	}
	cfg, canonical, err := config.LoadMergedFile(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	if opts.EnvName != "" {
		if err := config.ValidateName(opts.EnvName); err != nil {
			return nil, fmt.Errorf("%w: env: %v", config.ErrUsage, err)
		}
	}
	secrets := config.SecretsFromEnvironment()
	RegisterRuntimeSecrets(secrets)
	runtime := &Runtime{
		Config: cfg, ConfigPath: opts.ConfigPath, ConfigDir: filepath.Dir(opts.ConfigPath),
		EnvName: opts.EnvName, EnvFile: opts.EnvFile, ConfigHash: config.ConfigHash(canonical), Canonical: canonical,
		Secrets: secrets, Docker: dockerx.New(), SSH: sshx.NewRunner(),
		PingURLs: map[string]string{}, ResticReadOnly: opts.ResticReadOnly,
	}
	sourceProject, sourceEnv, err := resolveHostSources(opts, cfg)
	if err != nil {
		return nil, err
	}
	runtime.SourceProject = sourceProject
	runtime.SourceEnv = sourceEnv
	if err := runtime.InitCrypto(); err != nil {
		return nil, fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	if err := runtime.InitS3AndRestic(ctx, false); err != nil {
		return nil, err
	}
	if !opts.NoUncloud {
		if err := runtime.InitLocalUncloud(ctx); err != nil {
			return nil, err
		}
	}
	runtime.initHealthchecks()
	return runtime, nil
}

func resolveHostSources(opts HostRuntimeOptions, cfg *config.Config) (string, string, error) {
	if opts.StrictSource {
		if strings.TrimSpace(opts.SourceProject) == "" || strings.TrimSpace(opts.SourceEnv) == "" {
			return "", "", fmt.Errorf("%w: explicit source project and source env are required", config.ErrUsage)
		}
		if err := config.ValidateName(opts.SourceProject); err != nil {
			return "", "", fmt.Errorf("%w: source project: %v", config.ErrUsage, err)
		}
		if err := config.ValidateName(opts.SourceEnv); err != nil {
			return "", "", fmt.Errorf("%w: source env: %v", config.ErrUsage, err)
		}
		return opts.SourceProject, opts.SourceEnv, nil
	}
	sourceProject := opts.SourceProject
	if sourceProject == "" {
		sourceProject = cfg.Project.Name
	}
	sourceEnv := opts.SourceEnv
	if sourceEnv == "" {
		sourceEnv = opts.EnvName
	}
	return sourceProject, sourceEnv, nil
}

func (r *Runtime) InitLocalUncloud(ctx context.Context) error {
	uc, err := uncloudx.New(ctx)
	if err != nil {
		return err
	}
	uc.StopGrace = r.Config.StopGraceDuration()
	r.UC = uc
	machine, err := uc.LocalMachine(ctx)
	if err != nil {
		return err
	}
	r.LocalMachine = machine
	return nil
}

// RuntimeOptions configures operator runtime behavior.
type RuntimeOptions struct {
	ReadOnly       bool
	EnvFile        string
	EnvFromProcess bool
}

// NewOperatorRuntime builds a runtime from base + overlay config and env.<env>.sh.
func NewOperatorRuntime(ctx context.Context, configPath, envName string) (*Runtime, error) {
	return NewOperatorRuntimeWithOptions(ctx, configPath, envName, RuntimeOptions{})
}

// NewOperatorRuntimeWithOptions builds an operator runtime with explicit options.
func NewOperatorRuntimeWithOptions(ctx context.Context, configPath, envName string, opts RuntimeOptions) (*Runtime, error) {
	if configPath == "" {
		configPath = "fudge.toml"
	}
	dir := filepath.Dir(configPath)
	defaultEnvPath := filepath.Join(dir, "env."+envName+".sh")
	secrets, envSource, err := config.ResolveOperatorSecrets(ctx, defaultEnvPath, opts.EnvFile, opts.EnvFromProcess)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	envFile := envSource
	if envSource == "process-environment" {
		envFile = ""
	}
	loadOpts := config.LoadOptions{
		AllowInsecureS3:    SecretsAllowInsecureS3(secrets),
		ComposeVariables:   secrets.Values,
		IgnoreEnvFileOptIn: opts.EnvFromProcess || opts.EnvFile != "",
	}
	cfg, canonical, err := config.LoadEnvironmentWithOptions(configPath, envName, loadOpts)
	if err != nil {
		return nil, err
	}
	RegisterRuntimeSecrets(secrets)
	canonicalBytes := []byte(canonical)
	sourceEnv := envName
	liveTarget := false
	if cfg.Drill.LiveTarget {
		resolvedSourceEnv, resolveErr := config.ResolveLiveTargetSourceEnvWithOptions(configPath, cfg, loadOpts)
		if resolveErr != nil {
			return nil, fmt.Errorf("%w: resolve live target source env: %v", config.ErrUsage, resolveErr)
		}
		sourceEnv = resolvedSourceEnv
		liveTarget = true
	}
	runtime := &Runtime{
		Config: cfg, ConfigPath: configPath, ConfigDir: dir, EnvName: envName, EnvFile: envFile,
		EnvFileExplicit: opts.EnvFile != "",
		EnvFromProcess:  opts.EnvFromProcess,
		SourceProject:   cfg.Project.Name, SourceEnv: sourceEnv,
		ConfigHash: config.ConfigHash(canonicalBytes), Canonical: canonicalBytes,
		Secrets: secrets, Docker: dockerx.New(), SSH: sshx.NewRunner(),
		PingURLs: map[string]string{}, ReadOnly: opts.ReadOnly, ResticReadOnly: opts.ReadOnly, LiveTarget: liveTarget,
	}
	if err := runtime.InitCrypto(); err != nil {
		return nil, fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	if err := runtime.InitS3AndRestic(ctx, true); err != nil {
		return nil, err
	}
	runtime.initHealthchecks()
	return runtime, nil
}

func RegisterRuntimeSecrets(secrets *config.Secrets) {
	sign.RegisterSecrets(secrets.RedactionValues())
	sign.RegisterSecrets(sign.RedactionValuesFromEnv())
}

func (r *Runtime) InitCrypto() error {
	publicKey, err := sign.ParsePublicKey(r.Config.Signing.PublicKey)
	if err != nil {
		return fmt.Errorf("signing.public_key: %w", err)
	}
	r.PublicKey = publicKey
	r.TrustedPublicKeys = nil
	r.HistoricalKeys = nil
	for index, encoded := range r.Config.Signing.TrustedPublicKeys {
		trustedKey, parseErr := sign.ParsePublicKey(encoded)
		if parseErr != nil {
			return fmt.Errorf("signing.trusted_public_keys[%d]: %w", index, parseErr)
		}
		if bytes.Equal(trustedKey, publicKey) {
			return fmt.Errorf("signing.trusted_public_keys[%d] duplicates signing.public_key", index)
		}
		r.TrustedPublicKeys = append(r.TrustedPublicKeys, trustedKey)
	}
	for index, encoded := range r.Config.Signing.HistoricalPublicKeys {
		historicalKey, parseErr := s3store.ParseHistoricalKey(encoded)
		if parseErr != nil {
			return fmt.Errorf("signing.historical_public_keys[%d]: %w", index, parseErr)
		}
		if bytes.Equal(historicalKey.PublicKey, publicKey) {
			return fmt.Errorf("signing.historical_public_keys[%d] duplicates signing.public_key", index)
		}
		r.HistoricalKeys = append(r.HistoricalKeys, historicalKey)
	}
	if value, ok := r.Secrets.Get("FUDGE_SIGNING_PRIVATE_KEY"); ok {
		privateKey, err := sign.ParsePrivateKey(value)
		if err != nil {
			return fmt.Errorf("FUDGE_SIGNING_PRIVATE_KEY: %w", err)
		}
		derivedPublic, ok := privateKey.Public().(ed25519.PublicKey)
		if !ok || !bytes.Equal(derivedPublic, publicKey) {
			return fmt.Errorf("FUDGE_SIGNING_PRIVATE_KEY does not match signing.public_key")
		}
		r.PrivateKey = privateKey
	}
	return nil
}

func (r *Runtime) InitS3AndRestic(ctx context.Context, operator bool) error {
	accessKey, secretKey, region, err := r.resolveS3Credentials(operator)
	if err != nil {
		return err
	}
	sign.RegisterSecrets([]string{accessKey, secretKey})
	creds := s3store.Credentials{AccessKey: accessKey, SecretKey: secretKey, Region: region}
	storeOptions := s3store.StoreOptions{AllowInsecureS3: SecretsAllowInsecureS3(r.Secrets)}
	store, err := s3store.NewStoreWithOptions(ctx, r.Config.S3.Endpoint, r.Config.S3.Bucket,
		r.SourceProject+"/"+r.SourceEnv, creds, storeOptions)
	if err != nil {
		return err
	}
	r.Store = store
	if err := r.initLiveControlStore(ctx, creds, storeOptions); err != nil {
		return err
	}
	password, err := r.resolveResticPassword(operator)
	if err != nil {
		return err
	}
	if password != "" {
		sign.RegisterSecrets([]string{password})
	}
	return r.initResticClient(operator, accessKey, secretKey, region, password)
}

func (r *Runtime) resolveS3Credentials(operator bool) (string, string, string, error) {
	var accessKey, secretKey string
	if operator {
		if r.Config != nil && r.Config.Drill.LiveTarget {
			var err error
			accessKey, secretKey, err = r.Secrets.S3Credentials(config.RoleLiveTarget)
			if err != nil {
				return "", "", "", err
			}
		} else {
			accessKey, secretKey, _ = OperatorCredentialsForMode(r.Secrets, r.ReadOnly)
		}
	} else {
		accessKey = os.Getenv("AWS_ACCESS_KEY_ID")
		secretKey = os.Getenv("AWS_SECRET_ACCESS_KEY")
	}
	region := os.Getenv("AWS_DEFAULT_REGION")
	if region == "" {
		if value, ok := r.Secrets.Get("AWS_DEFAULT_REGION"); ok {
			region = value
		}
	}
	if accessKey == "" || secretKey == "" {
		return "", "", "", fmt.Errorf("S3 credentials are not available")
	}
	return accessKey, secretKey, region, nil
}

func (r *Runtime) initLiveControlStore(ctx context.Context, creds s3store.Credentials, storeOptions s3store.StoreOptions) error {
	if !r.Config.Drill.LiveTarget {
		return nil
	}
	controlStore, err := s3store.NewLiveControlStoreWithOptions(ctx, r.Config.S3.Endpoint, r.Config.S3.Bucket,
		r.SourceProject, r.SourceEnv, r.EnvName, creds, storeOptions)
	if err != nil {
		return fmt.Errorf("live control store: %w", err)
	}
	r.ControlStore = controlStore
	return nil
}

func (r *Runtime) resolveResticPassword(operator bool) (string, error) {
	password, _ := r.Secrets.Get("RESTIC_PASSWORD")
	if password == "" {
		password = os.Getenv("RESTIC_PASSWORD")
	}
	if !operator && password == "" {
		return "", fmt.Errorf("RESTIC_PASSWORD is required for host runtime")
	}
	return password, nil
}

func (r *Runtime) initResticClient(operator bool, accessKey, secretKey, region, password string) error {
	if password == "" {
		return nil
	}
	cacheDir := os.Getenv("FUDGE_RESTIC_CACHE_DIR")
	if !operator {
		if cacheDir == "" {
			cacheDir = "/var/lib/fudge/cache"
		}
		if err := os.MkdirAll(cacheDir, 0o700); err != nil {
			return fmt.Errorf("create restic cache directory: %w", err)
		}
	}
	r.Restic = resticx.New(resticx.Repo{
		Endpoint: r.Config.S3.Endpoint, Bucket: r.Config.S3.Bucket,
		Project: r.SourceProject, Env: r.SourceEnv,
		AccessKey: accessKey, SecretKey: secretKey, Region: region,
		Password: password, ReadOnly: r.ResticReadOnly, CacheDir: cacheDir,
		LimitUpload: r.Config.Restic.LimitUpload, LimitDownload: r.Config.Restic.LimitDownload,
	})
	return nil
}

func operatorCredentials(secrets *config.Secrets) (string, string, error) {
	return OperatorCredentialsForMode(secrets, false)
}

func OperatorCredentialsForMode(secrets *config.Secrets, readOnly bool) (string, string, error) {
	if readOnly {
		if accessKey, ok := secrets.Get("FUDGE_S3_READONLY_ACCESS_KEY_ID"); ok {
			secret, _ := secrets.Get("FUDGE_S3_READONLY_SECRET_ACCESS_KEY")
			if secret != "" {
				return accessKey, secret, nil
			}
		}
	}
	if accessKey, ok := secrets.Get("FUDGE_S3_WRITE_ACCESS_KEY_ID"); ok {
		secret, _ := secrets.Get("FUDGE_S3_WRITE_SECRET_ACCESS_KEY")
		return accessKey, secret, nil
	}
	if accessKey, ok := secrets.Get("FUDGE_S3_ACCESS_KEY_ID"); ok {
		secret, _ := secrets.Get("FUDGE_S3_SECRET_ACCESS_KEY")
		return accessKey, secret, nil
	}
	if accessKey, ok := secrets.Get("FUDGE_S3_READONLY_ACCESS_KEY_ID"); ok {
		secret, _ := secrets.Get("FUDGE_S3_READONLY_SECRET_ACCESS_KEY")
		return accessKey, secret, nil
	}
	return "", "", fmt.Errorf("no S3 credentials found in env file")
}

func (r *Runtime) initHealthchecks() {
	apiKey, _ := r.Secrets.Get("HEALTHCHECKS_API_KEY")
	pingKey, _ := r.Secrets.Get("HEALTHCHECKS_PING_KEY")
	if apiKey == "" {
		apiKey = os.Getenv("HEALTHCHECKS_API_KEY")
	}
	if pingKey == "" {
		pingKey = os.Getenv("HEALTHCHECKS_PING_KEY")
	}
	sign.RegisterSecrets([]string{apiKey, pingKey})
	r.Health = healthchecks.New(apiKey, pingKey)
	for _, kind := range []string{"backup", "offline-drill", "live-drill"} {
		envKey := "HEALTHCHECKS_PING_URL_" + strings.ToUpper(strings.ReplaceAll(kind, "-", "_"))
		if value, ok := r.Secrets.Get(envKey); ok {
			r.PingURLs[kind] = value
			sign.RegisterSecrets([]string{value})
		} else if value := os.Getenv(envKey); value != "" {
			r.PingURLs[kind] = value
			sign.RegisterSecrets([]string{value})
		}
	}
}

// Close closes host API connections and removes temporary pinned known_hosts files.
func (r *Runtime) Close() {
	if r == nil {
		return
	}
	if r.UC != nil {
		_ = r.UC.Close()
	}
	r.mu.Lock()
	files := r.tempKnownHosts
	r.tempKnownHosts = nil
	r.mu.Unlock()
	for _, path := range files {
		_ = os.Remove(path)
	}
}

func (r *Runtime) trackTempKnownHosts(path string) {
	if r == nil || path == "" {
		return
	}
	r.mu.Lock()
	r.tempKnownHosts = append(r.tempKnownHosts, path)
	r.mu.Unlock()
}

// Logf writes a redacted log line to stderr.
func (r *Runtime) Logf(format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	message = sign.Redact(message, r.Secrets.RedactionValues())
	r.mu.Lock()
	defer r.mu.Unlock()
	fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().UTC().Format(time.RFC3339), message)
}

// CheckSlug returns the sanitized Healthchecks slug.
func CheckSlug(project, env, kind string) string {
	raw := strings.ToLower(config.EnvKey(project, env) + "-" + kind)
	var builder strings.Builder
	lastDash := false
	for _, ch := range raw {
		valid := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
		if valid {
			builder.WriteRune(ch)
			lastDash = false
		} else if !lastDash {
			builder.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(builder.String(), "-")
}

// Ping sends a best-effort Healthchecks ping with redacted bounded body.
func (r *Runtime) Ping(ctx context.Context, kind, pingKind, body string) {
	if r.Health == nil {
		return
	}
	slug := CheckSlug(r.SourceProject, r.SourceEnv, kind)
	baseURL := r.Health.PingURL(r.PingURLs[kind], slug)
	if baseURL == "" {
		return
	}
	redacted := sign.BoundedRedact(body, r.Secrets.RedactionValues(), 4096)
	if err := r.Health.Ping(ctx, baseURL, pingKind, redacted); err != nil {
		r.Logf("warning: healthchecks ping (%s/%s) failed: %v", kind, pingKind, err)
	}
}

func (r *Runtime) ResolveOperatorTarget(ctx context.Context, sshTarget, hostKey string) (sshx.Target, error) {
	target := sshx.Target{SSH: sshTarget, StrictHostKeys: true}
	cleanup := func() {}
	if strings.TrimSpace(hostKey) != "" {
		path, remove, err := sshx.WritePinnedKnownHosts(hostKey, sshTarget)
		if err != nil {
			return target, fmt.Errorf("pinned host_key for %s: %w", sshTarget, err)
		}
		target.KnownHostsFile = path
		target.StrictHostKeys = true
		cleanup = remove
	}
	if err := r.applySudo(ctx, &target); err != nil {
		cleanup()
		return target, err
	}
	if target.KnownHostsFile != "" {
		r.trackTempKnownHosts(target.KnownHostsFile)
	}
	return target, nil
}

func (r *Runtime) applySudo(ctx context.Context, target *sshx.Target) error {
	probe := *target
	probe.Sudo = false
	result, err := r.SSH.Run(ctx, probe, "id -u", nil)
	if err != nil {
		return fmt.Errorf("probe ssh user on %s: %w", target.SSH, err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("probe ssh user on %s failed: %s", target.SSH, strings.TrimSpace(result.Stderr))
	}
	if strings.TrimSpace(result.Stdout) == "0" {
		target.Sudo = false
		return nil
	}
	check, err := r.SSH.Run(ctx, probe, "sudo -n true", nil)
	if err != nil {
		return fmt.Errorf("probe passwordless sudo on %s: %w", target.SSH, err)
	}
	if check.ExitCode != 0 {
		return fmt.Errorf("host %s requires root or passwordless sudo", target.SSH)
	}
	target.Sudo = true
	return nil
}

// PeerSSHTarget resolves a peer machine name to the coordinator->peer SSH target.
func (r *Runtime) PeerSSHTarget(ctx context.Context, peer string) (sshx.Target, error) {
	ip, err := r.UC.ResolvePeerIP(ctx, peer)
	if err != nil {
		return sshx.Target{}, err
	}
	keyPath := provision.PeerKeyPath(r.Config.Project.Name, r.EnvName)
	knownHosts := provision.PeerKnownHostsPath(r.Config.Project.Name, r.EnvName)
	return sshx.Target{
		SSH: "root@" + ip.String(), IdentityFile: keyPath, KnownHostsFile: knownHosts,
		StrictHostKeys: true,
	}, nil
}

// RemoteHostPaths returns config/env/binary paths on hosts.
func RemoteHostPaths(project, env string) (configPath, envPath, binaryPath string) {
	baseDir := provision.HostDir(project, env)
	configPath = filepath.Join(baseDir, "fudge.toml")
	envPath = filepath.Join(baseDir, "fudge.env")
	binaryPath = provision.FudgeBinaryPath()
	return configPath, envPath, binaryPath
}

// PeerCommand builds the remote fudge command for a peer invocation.
func (r *Runtime) PeerCommand(subcommand string, args []string) string {
	configPath, envPath, binaryPath := RemoteHostPaths(r.Config.Project.Name, r.EnvName)
	parts := []string{
		sshx.ShellQuote(binaryPath),
		"--config", sshx.ShellQuote(configPath),
		"--env", sshx.ShellQuote(r.EnvName),
		"--env-file", sshx.ShellQuote(envPath),
		"--json",
	}
	if subcommand == "preflight-peer" || subcommand == "restore-peer" || subcommand == "cleanup-safety-peer" || (r.ResticReadOnly && subcommand != "backup-peer") {
		parts = append(parts, "--read-only")
	}
	parts = append(parts, subcommand, "--protocol-version", fmt.Sprintf("%d", buildinfo.ProtocolVersion))
	for _, arg := range args {
		parts = append(parts, sshx.ShellQuote(arg))
	}
	return strings.Join(parts, " ")
}
