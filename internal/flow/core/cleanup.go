package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

// CleanupWaitContext returns the signal-bound parent context recorded on the
// lease, falling back to ctx (never replacing a live context with Background).
func CleanupWaitContext(lease *s3store.Lease, ctx context.Context) context.Context {
	if lease != nil {
		if parent := lease.ParentContext(); parent != nil {
			return parent
		}
	}
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

var cleanupWaitTimeout atomic.Int64

func init() {
	cleanupWaitTimeout.Store(int64(CleanupUnitTimeout + 30*time.Second))
}

func CleanupWaitTimeoutDuration() time.Duration {
	return time.Duration(cleanupWaitTimeout.Load())
}

func SetCleanupWaitTimeout(timeout time.Duration) {
	cleanupWaitTimeout.Store(int64(timeout))
}

// CleanupPendingError reports that detached cleanup is still running; the lease
// must be left to that detached process's ownership-checked release path.
type CleanupPendingError struct {
	Cause error
}

func (e *CleanupPendingError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("cleanup still running detached; services may still be starting: %v", e.Cause)
	}
	return "cleanup still running detached; services may still be starting"
}

func (e *CleanupPendingError) Unwrap() error { return e.Cause }

// CleanupRequest is passed to the detached cleanup-quiesce subcommand.
type CleanupRequest struct {
	ProtocolVersion        int                 `json:"protocol_version,omitempty"`
	ConfigPath             string              `json:"config_path"`
	EnvName                string              `json:"env_name"`
	EnvFile                string              `json:"env_file"`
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
	Owner                  string              `json:"owner"`
	Coordinator            string              `json:"coordinator,omitempty"`
	LeaseOwner             string              `json:"lease_owner"`
	LeaseRunID             string              `json:"lease_run_id"`
	LeaseGeneration        int64               `json:"lease_generation,omitempty"`
	LeaseETag              string              `json:"lease_etag,omitempty"`
	LeaseExpiresAt         string              `json:"lease_expires_at,omitempty"`
	Deadline               string              `json:"deadline,omitempty"`
	Reason                 string              `json:"reason"`
	Mutated                bool                `json:"mutated"`
	MutatedComponents      []string            `json:"mutated_components,omitempty"`
	SafetyResources        []string            `json:"safety_resources,omitempty"`
	ScratchResources       []string            `json:"scratch_resources,omitempty"`
	RemainingScratch       []string            `json:"remaining_scratch,omitempty"`
	ScratchCleaned         bool                `json:"scratch_cleaned,omitempty"`
	RemainingSafety        []string            `json:"remaining_safety,omitempty"`
	SafetyCleaned          bool                `json:"safety_cleaned,omitempty"`
	Lifecycle              string              `json:"lifecycle,omitempty"`
	Error                  string              `json:"error,omitempty"`
	ScratchOnly            bool                `json:"scratch_only,omitempty"`
	OwnershipLost          bool                `json:"ownership_lost,omitempty"`
	ServicesStopped        bool                `json:"services_stopped,omitempty"`
	ControlPrefix          string              `json:"control_prefix,omitempty"`
	StopGrace              string              `json:"stop_grace,omitempty"`
	EnvFromProcess         bool                `json:"env_from_process,omitempty"`
	TempEnvFile            bool                `json:"temp_env_file,omitempty"`
	ProcessSecrets         *config.Secrets     `json:"-"`
}

// CleanupPolicy is the single derived policy for a cleanup request.
type CleanupPolicy struct {
	StartServices bool
	StopServices  bool
	CleanSafety   bool
	TerminalPhase string
	Lifecycle     string
}

func CleanupPolicyFor(req CleanupRequest) (CleanupPolicy, error) {
	switch req.Operation {
	case s3store.OperationBackup, s3store.OperationRestore, s3store.OperationRecover, s3store.OperationLiveDrill:
	default:
		return CleanupPolicy{}, fmt.Errorf("cleanup request has unsupported operation %q", req.Operation)
	}
	if req.Mutated {
		lifecycle := req.Lifecycle
		switch lifecycle {
		case "services_left_stopped", "services_stop_failed", "post_mutation_failure":
		default:
			lifecycle = "post_mutation_failure"
		}
		return CleanupPolicy{StartServices: false, CleanSafety: false, TerminalPhase: s3store.PhaseFailed, Lifecycle: lifecycle}, nil
	}
	if req.Operation == s3store.OperationRecover {
		return CleanupPolicy{StartServices: false, StopServices: true, CleanSafety: true, TerminalPhase: s3store.PhaseComplete, Lifecycle: "services_left_stopped"}, nil
	}
	if req.Lifecycle == "post_mutation_failure" || req.Lifecycle == "services_restarted" {
		return CleanupPolicy{}, fmt.Errorf("cleanup request lifecycle %q is inconsistent with mutated=false", req.Lifecycle)
	}
	lifecycle := req.Lifecycle
	if lifecycle == "" {
		if req.ServicesStopped {
			lifecycle = "quiesce_started"
		} else {
			lifecycle = "pre_mutation_cleanup"
		}
	}
	return CleanupPolicy{StartServices: req.ServicesStopped, CleanSafety: true, TerminalPhase: s3store.PhaseComplete, Lifecycle: lifecycle}, nil
}

func CleanupSubprocessEnvironment() []string {
	names := []string{
		"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "GORACE",
		"FUDGE_ALLOW_INSECURE_S3", "FUDGE_UNCLOUD_SOCKET", "FUDGE_RESTIC_CACHE_DIR",
		"FUDGE_SSH_IDENTITY", "FUDGE_SSH_KNOWN_HOSTS", "FUDGE_SSH_STRICT", "FUDGE_SCRATCH_ROOT",
	}
	var prefixes []string
	if testmode.Enabled() {
		names = append(names,
			"FUDGE_E2E_TEST_MODE",
			"FUDGE_DOCKER_BIN", "FUDGE_RESTIC_BIN", "FUDGE_SSH_BIN",
			"FUDGE_PEER_KEY", "FUDGE_PEER_KNOWN_HOSTS", "FUDGE_REMOTE_CONFIG_DIR",
			"FUDGE_REMOTE_FUDGE_BIN", "FUDGE_UC_BIN",
		)
		prefixes = []string{"FAKE_", "FUDGE_TEST_"}
	}
	return sign.SubprocessEnvironment(names, prefixes)
}

func underSystemd() bool {
	if os.Getenv("INVOCATION_ID") != "" {
		return true
	}
	_, err := os.Stat("/run/systemd/system")
	return err == nil
}

// RunCleanupDetached spawns the cleanup-quiesce helper in a separate cgroup under systemd,
// or detached via setsid outside systemd.
func RunCleanupDetached(parentCtx context.Context, req CleanupRequest, wait bool) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	if req.EnvFromProcess && req.EnvFile == "" {
		envPath, envErr := createCleanupProcessEnvFile(req.ProcessSecrets)
		if envErr != nil {
			return envErr
		}
		req.EnvFile = envPath
		req.TempEnvFile = true
	}
	payload, err := json.Marshal(req)
	if err != nil {
		removeTempCleanupEnvFile(req)
		return err
	}
	var runErr error
	if underSystemd() {
		runErr = runSystemdCleanup(parentCtx, executable, payload, wait, req)
	} else {
		runErr = runSetsidCleanup(parentCtx, executable, payload, wait, cleanupWaitTimeoutFor(req))
	}
	if runErr != nil {
		var pending *CleanupPendingError
		if !errors.As(runErr, &pending) {
			removeTempCleanupEnvFile(req)
		}
	}
	return runErr
}

func removeTempCleanupEnvFile(req CleanupRequest) {
	if req.TempEnvFile && req.EnvFile != "" {
		_ = os.Remove(req.EnvFile)
	}
}

var cleanupProcessEnvExtraKeys = []string{
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "FUDGE_SIGNING_PUBLIC_KEY",
}

func cleanupProcessEnvAllowedKeys() map[string]bool {
	allowed := make(map[string]bool, len(config.KnownEnvKeys)+len(cleanupProcessEnvExtraKeys))
	for _, key := range config.KnownEnvKeys {
		allowed[key] = true
	}
	for _, key := range cleanupProcessEnvExtraKeys {
		allowed[key] = true
	}
	return allowed
}

func cleanupProcessEnvValues(secrets *config.Secrets) map[string]string {
	allowed := cleanupProcessEnvAllowedKeys()
	values := map[string]string{}
	if secrets != nil {
		for key, value := range secrets.Values {
			if allowed[key] && value != "" {
				values[key] = value
			}
		}
	}
	for key := range allowed {
		if _, ok := values[key]; ok {
			continue
		}
		if value := os.Getenv(key); value != "" {
			values[key] = value
		}
	}
	return values
}

func encodeCleanupProcessEnv(values map[string]string) ([]byte, error) {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var builder strings.Builder
	for _, key := range keys {
		value := values[key]
		if strings.ContainsAny(value, "\x00\n\r") {
			return nil, fmt.Errorf("cleanup env %s contains unsupported control characters", key)
		}
		escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value)
		builder.WriteString(key)
		builder.WriteString(`="`)
		builder.WriteString(escaped)
		builder.WriteString("\"\n")
	}
	return []byte(builder.String()), nil
}

func createCleanupProcessEnvFile(secrets *config.Secrets) (string, error) {
	payload, err := encodeCleanupProcessEnv(cleanupProcessEnvValues(secrets))
	if err != nil {
		return "", err
	}
	envFile, err := os.CreateTemp("/run", "fudge-cleanup-env-*.env")
	if err != nil {
		envFile, err = os.CreateTemp("", "fudge-cleanup-env-*.env")
		if err != nil {
			return "", fmt.Errorf("create cleanup env file: %w", err)
		}
	}
	path := envFile.Name()
	if err := envFile.Chmod(0o600); err != nil {
		_ = envFile.Close()
		_ = os.Remove(path)
		return "", err
	}
	if _, err := envFile.Write(payload); err != nil {
		_ = envFile.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := envFile.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	if err := os.Chown(path, 0, 0); err != nil && os.Geteuid() == 0 {
		_ = os.Remove(path)
		return "", fmt.Errorf("set cleanup env file owner: %w", err)
	}
	return path, nil
}

func createSystemdCleanupRequestFile(payload []byte) (string, error) {
	requestFile, err := os.CreateTemp("/run", "fudge-cleanup-*.json")
	if err != nil {
		requestFile, err = os.CreateTemp("", "fudge-cleanup-*.json")
		if err != nil {
			return "", fmt.Errorf("create cleanup request file: %w", err)
		}
	}
	path := requestFile.Name()
	if err := requestFile.Chmod(0o600); err != nil {
		_ = requestFile.Close()
		return "", err
	}
	if _, err := requestFile.Write(payload); err != nil {
		_ = requestFile.Close()
		return "", err
	}
	_ = requestFile.Close()
	return path, nil
}

func createSystemdCleanupLogFile(requestPath string) (string, error) {
	logFile, err := os.CreateTemp(filepath.Dir(requestPath), "fudge-cleanup-*.log")
	if err != nil {
		_ = os.Remove(requestPath)
		return "", fmt.Errorf("create cleanup log file: %w", err)
	}
	logPath := logFile.Name()
	if err := logFile.Chmod(0o600); err != nil {
		_ = logFile.Close()
		_ = os.Remove(requestPath)
		_ = os.Remove(logPath)
		return "", err
	}
	_ = logFile.Close()
	return logPath, nil
}

func systemdCleanupArgs(unit, logPath, requestPath, executable string, wait bool, unitTimeout time.Duration) []string {
	args := []string{
		"--unit=" + unit, "--collect",
		"--property=Type=oneshot",
		"--property=TimeoutStartSec=" + systemdTimeoutValue(unitTimeout),
		"--property=KillMode=control-group",
	}
	if wait {
		args = append(args,
			"--property=StandardOutput=append:"+logPath,
			"--property=StandardError=append:"+logPath,
			"--wait",
		)
	}
	return append(args, executable, "cleanup-quiesce", "--request-file", requestPath)
}

func removeSystemdCleanupArtifacts(requestPath, logPath string) {
	_ = os.Remove(requestPath)
	if logPath != "" {
		_ = os.Remove(logPath)
	}
}

func systemdTimeoutValue(timeout time.Duration) string {
	if timeout == CleanupUnitTimeout {
		return "6min"
	}
	seconds := int((timeout + time.Second - 1) / time.Second)
	return fmt.Sprintf("%ds", seconds)
}

func runSystemdCleanup(parentCtx context.Context, executable string, payload []byte, wait bool, req CleanupRequest) error {
	path, err := createSystemdCleanupRequestFile(payload)
	if err != nil {
		return err
	}
	logPath := ""
	if wait {
		logPath, err = createSystemdCleanupLogFile(path)
		if err != nil {
			return err
		}
	}
	args := systemdCleanupArgs(CleanupUnitName(req), logPath, path, executable, wait, cleanupUnitTimeoutFor(req))
	var cmd *exec.Cmd
	if wait {
		cmd = exec.Command("systemd-run", args...)
	} else {
		cmd = exec.CommandContext(context.Background(), "systemd-run", args...)
	}
	cmd.Env = CleanupSubprocessEnvironment()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		removeSystemdCleanupArtifacts(path, logPath)
		return fmt.Errorf("start systemd cleanup unit: %w", err)
	}
	if !wait {
		_ = cmd.Process.Release()
		return nil
	}
	return waitForSystemdCleanup(parentCtx, cmd, &stderr, path, logPath, cleanupWaitTimeoutFor(req))
}

const systemdCleanupArtifactCleanupGrace = 5 * time.Second

func scheduleSystemdCleanupArtifactRemoval(done <-chan error, requestPath, logPath string) {
	go func() {
		timer := time.NewTimer(systemdCleanupArtifactCleanupGrace)
		defer timer.Stop()
		select {
		case <-done:
			removeSystemdCleanupArtifacts(requestPath, logPath)
		case <-timer.C:
		}
	}()
}

func waitForSystemdCleanup(parentCtx context.Context, cmd *exec.Cmd, stderr *bytes.Buffer, path, logPath string, waitTimeout time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()
	finish := func(err error) error {
		var output string
		if err != nil {
			output = readCleanupOutput(logPath)
			if output == "" {
				output = strings.TrimSpace(stderr.String())
			}
		}
		removeSystemdCleanupArtifacts(path, logPath)
		if err == nil {
			return nil
		}
		return cleanupChildError("systemd cleanup unit", err, output)
	}
	select {
	case err := <-done:
		return finish(err)
	case <-timer.C:
		select {
		case err := <-done:
			return finish(err)
		default:
		}
		scheduleSystemdCleanupArtifactRemoval(done, path, logPath)
		return &CleanupPendingError{Cause: fmt.Errorf("systemd cleanup unit timed out")}
	case <-parentCtx.Done():
		select {
		case err := <-done:
			return finish(err)
		default:
		}
		scheduleSystemdCleanupArtifactRemoval(done, path, logPath)
		return &CleanupPendingError{Cause: fmt.Errorf("cleanup continues in detached systemd unit")}
	}
}

func RunSetsidCleanup(parentCtx context.Context, executable string, payload []byte, wait bool) error {
	return runSetsidCleanup(parentCtx, executable, payload, wait, CleanupWaitTimeoutDuration())
}

func runSetsidCleanup(parentCtx context.Context, executable string, payload []byte, wait bool, waitTimeout time.Duration) error {
	cmd := exec.Command(executable, "cleanup-quiesce")
	cmd.Stdin = bytes.NewReader(payload)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	var output *boundedTailBuffer
	if wait {
		output = newBoundedTailBuffer(1 << 20)
		cmd.Stderr = io.MultiWriter(os.Stderr, output)
	}
	cmd.Env = CleanupSubprocessEnvironment()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start detached cleanup: %w", err)
	}
	if !wait {
		_ = cmd.Process.Release()
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()
	finish := func(err error) error {
		if err == nil {
			return nil
		}
		return cleanupChildError("detached cleanup", err, output.String())
	}
	select {
	case err := <-done:
		return finish(err)
	case <-timer.C:
		select {
		case err := <-done:
			return finish(err)
		default:
		}
		return &CleanupPendingError{Cause: fmt.Errorf("detached cleanup timed out")}
	case <-parentCtx.Done():
		select {
		case err := <-done:
			return finish(err)
		default:
		}
		return &CleanupPendingError{Cause: fmt.Errorf("cleanup detached after context cancellation")}
	}
}

type boundedTailBuffer struct {
	mu    sync.Mutex
	data  []byte
	limit int
}

func newBoundedTailBuffer(limit int) *boundedTailBuffer {
	return &boundedTailBuffer{limit: limit}
}

func (b *boundedTailBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = append(b.data, data...)
	if len(b.data) > b.limit {
		b.data = append([]byte{}, b.data[len(b.data)-b.limit:]...)
	}
	return len(data), nil
}

func (b *boundedTailBuffer) String() string {
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.data)
}

func readCleanupOutput(path string) string {
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(data) > 1<<20 {
		data = data[len(data)-(1<<20):]
	}
	return string(data)
}

func cleanupChildError(prefix string, err error, output string) error {
	trimmed := strings.TrimSpace(sign.RedactDefault(output))
	if trimmed == "" {
		return fmt.Errorf("%s failed: %v", prefix, err)
	}
	return fmt.Errorf("%s failed: %v: %s", prefix, err, trimmed)
}

func CleanupUnitName(req CleanupRequest) string {
	project := sanitizeUnitSegment(req.Project)
	env := sanitizeUnitSegment(req.Env)
	runID := sanitizeUnitSegment(s3store.NewRunID(time.Now().UTC()))
	return "fudge-cleanup-" + project + "-" + env + "-" + runID
}

func sanitizeUnitSegment(value string) string {
	var builder strings.Builder
	lastDash := false
	for _, ch := range strings.ToLower(strings.TrimSpace(value)) {
		valid := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
		if valid {
			builder.WriteRune(ch)
			lastDash = false
			continue
		}
		if !lastDash {
			builder.WriteByte('-')
			lastDash = true
		}
	}
	sanitized := strings.Trim(builder.String(), "-")
	if sanitized == "" {
		return "unknown"
	}
	return sanitized
}

// CleanupQuiesceInProcess restarts quiesced services with bounded retries, then updates state
// and releases the lease only while the recorded lease owner is still current.
func CleanupQuiesceInProcess(ctx context.Context, rt *Runtime, req CleanupRequest) error {
	if err := validateCleanupRequest(req); err != nil {
		return err
	}
	if req.ScratchOnly {
		return CleanupScratchOnlyInProcess(ctx, rt, req)
	}
	policy, err := CleanupPolicyFor(req)
	if err != nil {
		return err
	}
	if !req.OwnershipLost {
		if err := requireCleanupLeaseHandle(rt, req); err != nil {
			return err
		}
	}
	if policy.StartServices && rt.UC == nil {
		return fmt.Errorf("uncloud client unavailable for cleanup")
	}
	cleanupTimeout := CleanupTimeoutFor(rt, req.Operation)
	workCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if req.OwnershipLost {
		return cleanupOwnershipLost(workCtx, rt, req, policy)
	}
	lease, initialLeaseErr := adoptCleanupLease(workCtx, rt, req)
	operationCtx := workCtx
	if lease != nil {
		heartbeatCtx, heartbeatCancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer heartbeatCancel()
		operationCtx = lease.StartCleanupHeartbeat(heartbeatCtx)
	}
	host, hostErr := CleanupHost(rt, req)
	if hostErr != nil {
		if lease != nil {
			lease.StopHeartbeat()
		}
		return hostErr
	}
	stopErr := cleanupStopServicesWithLeaseGate(operationCtx, rt, lease, initialLeaseErr, req, policy)
	startErr := cleanupStartServices(operationCtx, rt, req, policy, false, lease)
	updatedReq, scratchErr := cleanupResourcesWithLeaseGate(operationCtx, rt, lease, host, req, policy)
	if scratchErr == nil && lease != nil {
		cleanupStaleSpoolDirs(operationCtx, rt, updatedReq, true)
	}
	if lease != nil {
		lease.StopHeartbeat()
	}
	leaseOwned, leaseErr := updateCleanupLeaseState(workCtx, rt, updatedReq, req, stopErr, startErr, scratchErr, policy)
	if !leaseOwned && leaseErr == nil {
		leaseErr = initialLeaseErr
	}
	return cleanupOutcomeError(stopErr, startErr, scratchErr, leaseOwned, leaseErr, policy)
}

func cleanupOwnershipLost(ctx context.Context, rt *Runtime, req CleanupRequest, policy CleanupPolicy) error {
	if _, hostErr := CleanupHost(rt, req); hostErr != nil {
		return fmt.Errorf("cleanup host: %w: %w", hostErr, s3store.ErrLeaseLost)
	}
	var stopErr error
	startErr := cleanupStartServices(ctx, rt, req, policy, true, nil)
	if cleanupResourcesPending(req, policy) {
		rt.Logf("warning: ownership-lost cleanup preserved %d scratch and %d safety resources without deleting", len(req.ScratchResources), len(req.SafetyResources))
	}
	cleanupStaleSpoolDirs(ctx, rt, req, false)
	return cleanupOutcomeError(stopErr, startErr, nil, false, s3store.ErrLeaseLost, policy)
}

func cleanupStaleSpoolDirs(ctx context.Context, rt *Runtime, req CleanupRequest, allowLocal bool) {
	if strings.TrimSpace(req.RunID) == "" {
		return
	}
	if allowLocal {
		if err := drivers.CleanupSpoolDirFor(DriverRuntime(rt), req.RunID); err != nil {
			rt.Logf("warning: cleanup stale spool directory: %v", err)
		}
	}
	if err := CleanupPeerSpoolDirs(ctx, rt, req, req.RunID); err != nil {
		rt.Logf("warning: cleanup stale peer spool directories: %v", err)
	}
}

func preserveCleanupResources(req CleanupRequest) CleanupRequest {
	updated := req
	updated.RemainingScratch = append([]string{}, req.ScratchResources...)
	updated.RemainingSafety = append([]string{}, req.SafetyResources...)
	updated.ScratchCleaned = false
	updated.SafetyCleaned = false
	return updated
}

func cleanupResourcesPending(req CleanupRequest, policy CleanupPolicy) bool {
	return len(req.ScratchResources) > 0 || (policy.CleanSafety && len(req.SafetyResources) > 0)
}

func cleanupResourcesWithLeaseGate(ctx context.Context, rt *Runtime, lease *s3store.Lease, host string, req CleanupRequest, policy CleanupPolicy) (CleanupRequest, error) {
	if activeErr := verifyCleanupLeaseActive(ctx, rt, lease, req); activeErr != nil {
		updated := preserveCleanupResources(req)
		if cleanupResourcesPending(req, policy) {
			return updated, activeErr
		}
		return updated, nil
	}
	remainingScratch, remainingSafety, resourceErr := CleanupRequestResources(ctx, rt, host, req, policy.CleanSafety)
	updated := req
	updated.RemainingScratch = remainingScratch
	updated.ScratchCleaned = true
	if policy.CleanSafety {
		updated.RemainingSafety = remainingSafety
		updated.SafetyCleaned = true
	} else {
		updated.RemainingSafety = append([]string{}, req.SafetyResources...)
		updated.SafetyCleaned = false
	}
	return updated, resourceErr
}

func cleanupStopServicesWithLeaseGate(ctx context.Context, rt *Runtime, lease *s3store.Lease, adoptErr error, req CleanupRequest, policy CleanupPolicy) error {
	if !policy.StopServices {
		return nil
	}
	if lease == nil || adoptErr != nil {
		cause := adoptErr
		if cause == nil {
			cause = s3store.ErrLeaseLost
		}
		if !errors.Is(cause, s3store.ErrLeaseLost) {
			cause = fmt.Errorf("%w: %w", s3store.ErrLeaseLost, cause)
		}
		return fmt.Errorf("cannot stop services without active lease: %w", cause)
	}
	if err := verifyCleanupLeaseActive(ctx, rt, lease, req); err != nil {
		return fmt.Errorf("cannot stop services without active lease: %w", err)
	}
	return cleanupStopServicesForPolicy(ctx, rt, req, policy)
}

func verifyCleanupLeaseActive(ctx context.Context, rt *Runtime, lease *s3store.Lease, req CleanupRequest) error {
	if lease == nil {
		return fmt.Errorf("cleanup lease handle unavailable: %w", s3store.ErrLeaseLost)
	}
	if err := lease.Verify(ctx); err != nil {
		return wrapCleanupLeaseLost("cleanup lease verification", err)
	}
	return verifyCleanupLeaseInfoActive(ctx, rt, req)
}

func verifyCleanupLeaseInfoActive(ctx context.Context, rt *Runtime, req CleanupRequest) error {
	info, _, err := cleanupLeaseInfo(ctx, rt, req)
	if err != nil {
		return err
	}
	store := rt.LeaseStore()
	now, nowErr := store.Now(ctx)
	if nowErr != nil {
		return wrapCleanupLeaseLost("cleanup lease time", nowErr)
	}
	expiresAt, parseErr := time.Parse(time.RFC3339Nano, info.ExpiresAt)
	if parseErr != nil {
		return wrapCleanupLeaseLost("cleanup lease expiry", parseErr)
	}
	if !expiresAt.After(now) {
		return fmt.Errorf("cleanup lease expired: %w", s3store.ErrLeaseLost)
	}
	return nil
}

func wrapCleanupLeaseLost(prefix string, err error) error {
	if errors.Is(err, s3store.ErrLeaseLost) {
		return fmt.Errorf("%s: %w", prefix, err)
	}
	return fmt.Errorf("%s: %w: %w", prefix, s3store.ErrLeaseLost, err)
}

func cleanupStopServicesForPolicy(ctx context.Context, rt *Runtime, req CleanupRequest, policy CleanupPolicy) error {
	if !policy.StopServices {
		return nil
	}
	services := append([]string{}, req.Services...)
	if rt != nil && rt.Config != nil {
		for _, name := range rt.Config.Quiesce.Services {
			services = AppendUnique(services, name)
		}
	}
	if len(services) == 0 {
		return nil
	}
	if err := rt.QuiesceStopServicesPartial(ctx, services, false, config.QuiesceStopBudget); err != nil {
		return fmt.Errorf("stop services: %w", err)
	}
	all, machineErrs := listCleanupServicesPartial(ctx, rt)
	if len(machineErrs) > 0 {
		return fmt.Errorf("verify services stopped: unreachable machine(s): %w", errors.Join(machineErrs...))
	}
	running := []string{}
	for _, serviceName := range services {
		if isRunning, exists := UncloudServiceRunning(all, serviceName); exists && isRunning {
			running = append(running, serviceName)
		}
	}
	if len(running) > 0 {
		return fmt.Errorf("services still running after stop: %s", strings.Join(running, ", "))
	}
	return nil
}

func listCleanupServicesPartial(ctx context.Context, rt *Runtime) ([]uncloudx.ServiceInfo, []error) {
	if rt != nil && rt.ListServices != nil {
		services, err := rt.ListServices(ctx)
		if err != nil {
			return nil, []error{err}
		}
		return services, nil
	}
	if rt == nil || rt.UC == nil {
		return nil, []error{fmt.Errorf("uncloud client unavailable for service listing")}
	}
	return rt.UC.ListServicesPartial(ctx)
}

func cleanupStartServices(ctx context.Context, rt *Runtime, req CleanupRequest, policy CleanupPolicy, ownershipLost bool, lease *s3store.Lease) error {
	if !policy.StartServices {
		return nil
	}
	if !req.ServicesStopped || len(req.Services) == 0 {
		return nil
	}
	servicesToStart := req.ServicesToRestart()
	if len(servicesToStart) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("services left stopped: %w", err)
	}
	if lease != nil {
		if err := lease.Verify(ctx); err != nil {
			return fmt.Errorf("services left stopped: %w", err)
		}
	}
	allowed, reason := cleanupMayStartServices(ctx, rt, req, ownershipLost)
	if !allowed {
		if reason == nil {
			reason = s3store.ErrLeaseLost
		}
		return fmt.Errorf("services left stopped: %w", reason)
	}
	return RestartQuiescedServicesWithPrior(ctx, rt, servicesToStart, req.PriorContainersToRestart())
}

func (r CleanupRequest) ServicesToRestart() []string {
	if r.PriorRunningRecorded {
		return append([]string{}, r.PriorRunningServices...)
	}
	return append([]string{}, r.Services...)
}

// PriorContainersToRestart returns recorded prior-running container IDs, or
// nil to fall back to all containers of the restart services.
func (r CleanupRequest) PriorContainersToRestart() map[string][]string {
	if len(r.PriorRunningContainers) == 0 {
		return nil
	}
	return s3store.ClonePriorRunningContainers(r.PriorRunningContainers)
}

func cleanupMayStartServices(ctx context.Context, rt *Runtime, req CleanupRequest, ownershipLost bool) (bool, error) {
	if ownershipLost {
		return false, fmt.Errorf("lease ownership lost; refusing unleased quiesce start: %w", s3store.ErrLeaseLost)
	}
	if rt.LeaseStore() == nil {
		return false, fmt.Errorf("verify lease before quiesce start: store unavailable: %w", s3store.ErrLeaseLost)
	}
	info, _, err := s3store.LoadLease(ctx, rt.LeaseStore())
	if err != nil {
		return false, fmt.Errorf("verify lease before quiesce start: %w", err)
	}
	if info == nil {
		return false, fmt.Errorf("lease is absent; refusing unleased quiesce start: %w", s3store.ErrLeaseLost)
	}
	now, nowErr := rt.LeaseStore().Now(ctx)
	if nowErr != nil {
		return false, fmt.Errorf("verify lease time before quiesce start: %w", nowErr)
	}
	expiresAt, parseErr := time.Parse(time.RFC3339Nano, info.ExpiresAt)
	if parseErr != nil {
		return false, fmt.Errorf("verify lease expiry before quiesce start: %w", parseErr)
	}
	if info.Owner != req.LeaseOwner || info.RunID != req.LeaseRunID {
		return false, fmt.Errorf("lease is held by %s (run %s); refusing quiesce start: %w", info.Owner, info.RunID, s3store.ErrLeaseLost)
	}
	if req.LeaseGeneration > 0 && info.EffectiveGeneration() != req.LeaseGeneration {
		return false, fmt.Errorf("lease generation changed; refusing quiesce start: %w", s3store.ErrLeaseLost)
	}
	if !expiresAt.After(now) {
		return false, fmt.Errorf("lease is expired; refusing quiesce start: %w", s3store.ErrLeaseLost)
	}
	return true, nil
}

func validateCleanupRequest(req CleanupRequest) error {
	if err := validateCleanupRequiredFields(req); err != nil {
		return err
	}
	if req.Mutated && len(req.MutatedComponents) == 0 {
		return fmt.Errorf("cleanup request mutated=true requires mutated_components")
	}
	if !req.Mutated && len(req.MutatedComponents) > 0 {
		return fmt.Errorf("cleanup request mutated=false has mutated_components")
	}
	if req.ServicesStopped && len(req.Services) == 0 {
		return fmt.Errorf("cleanup request services_stopped=true requires services")
	}
	if !req.PriorRunningRecorded && len(req.PriorRunningServices) > 0 {
		return fmt.Errorf("cleanup request has prior_running_services while prior_running_recorded=false")
	}
	if !req.PriorRunningRecorded && len(req.PriorRunningContainers) > 0 {
		return fmt.Errorf("cleanup request has prior_running_containers while prior_running_recorded=false")
	}
	if req.PriorRunningRecorded {
		if err := validateCleanupPriorRunning(req.Services, req.PriorRunningServices); err != nil {
			return err
		}
	}
	return s3store.ValidatePriorRunningContainers(req.Services, req.PriorRunningContainers, "cleanup request")
}

func validateCleanupRequiredFields(req CleanupRequest) error {
	required := []struct {
		name  string
		value string
	}{
		{"project", req.Project}, {"env", req.Env}, {"run_id", req.RunID},
		{"operation", req.Operation}, {"coordinator", req.Coordinator},
	}
	if !req.ScratchOnly {
		required = append(required,
			struct{ name, value string }{"operation_id", req.OperationID},
			struct{ name, value string }{"target_context", req.TargetContext},
			struct{ name, value string }{"owner", req.Owner},
		)
	}
	for _, field := range required {
		if strings.TrimSpace(field.value) == "" {
			return fmt.Errorf("cleanup request %s is required", field.name)
		}
	}
	return nil
}

func validateCleanupPriorRunning(services, prior []string) error {
	known := map[string]bool{}
	for _, service := range services {
		known[service] = true
	}
	seen := map[string]bool{}
	for _, service := range prior {
		if strings.TrimSpace(service) == "" || !known[service] {
			return fmt.Errorf("cleanup request prior_running_services contains unknown service %q", service)
		}
		if seen[service] {
			return fmt.Errorf("cleanup request prior_running_services contains duplicate service %q", service)
		}
		seen[service] = true
	}
	return nil
}

func requireCleanupLeaseHandle(rt *Runtime, req CleanupRequest) error {
	if rt.LeaseStore() == nil {
		return fmt.Errorf("cleanup S3 store unavailable: %w", s3store.ErrLeaseLost)
	}
	if strings.TrimSpace(req.LeaseOwner) == "" || strings.TrimSpace(req.LeaseRunID) == "" {
		return fmt.Errorf("cleanup missing lease ownership: %w", s3store.ErrLeaseLost)
	}
	return nil
}

func CleanupHost(rt *Runtime, req CleanupRequest) (string, error) {
	host := strings.TrimSpace(req.Coordinator)
	if host == "" && rt != nil && rt.LocalMachine != nil {
		host = strings.TrimSpace(rt.LocalMachine.Name)
	}
	if host == "" {
		return "", fmt.Errorf("cleanup host is required")
	}
	return host, nil
}

func adoptCleanupLease(ctx context.Context, rt *Runtime, req CleanupRequest) (*s3store.Lease, error) {
	info, _, err := cleanupLeaseInfo(ctx, rt, req)
	if err != nil {
		return nil, err
	}
	now, nowErr := rt.LeaseStore().Now(ctx)
	if nowErr != nil {
		return nil, fmt.Errorf("cleanup lease time: %w", nowErr)
	}
	if cleanupLeaseExpired(info, now) {
		return nil, nil
	}
	ttl := 15 * time.Minute
	if rt.Config != nil {
		ttl = LeaseTTL(rt.Config)
	}
	lease, err := s3store.AdoptLease(ctx, rt.LeaseStore(), req.LeaseOwner, req.LeaseRunID, ttl, req.LeaseGeneration)
	if err != nil {
		return nil, fmt.Errorf("adopt cleanup lease: %w", err)
	}
	return lease, nil
}

func cleanupLeaseExpired(info *s3store.LeaseInfo, now time.Time) bool {
	if info == nil || info.Released {
		return true
	}
	expires, err := time.Parse(time.RFC3339Nano, info.ExpiresAt)
	if err != nil {
		return true
	}
	return !expires.After(now)
}

func CleanupScratchOnlyInProcess(ctx context.Context, rt *Runtime, req CleanupRequest) error {
	if req.OwnershipLost {
		return fmt.Errorf("scratch cleanup lease ownership lost: %w", s3store.ErrLeaseLost)
	}
	if err := requireCleanupLeaseHandle(rt, req); err != nil {
		return fmt.Errorf("scratch cleanup lease ownership: %w", err)
	}
	if err := verifyCleanupLeaseInfoActive(ctx, rt, req); err != nil {
		return fmt.Errorf("scratch cleanup lease verification: %w", err)
	}
	host, hostErr := CleanupHost(rt, req)
	if hostErr != nil {
		return fmt.Errorf("scratch cleanup: %w", hostErr)
	}
	runtime := DriverRuntime(rt)
	remaining := []string{}
	errorsList := []string{}
	for _, resource := range req.ScratchResources {
		if err := drivers.CleanupScratchResourcesForOperation(ctx, runtime, host, req.OperationID, []string{resource}); err != nil {
			remaining = append(remaining, resource)
			errorsList = append(errorsList, err.Error())
		}
	}
	if len(errorsList) > 0 {
		return fmt.Errorf("cleanup scratch: %s (remaining: %s)", strings.Join(errorsList, "; "), strings.Join(remaining, ","))
	}
	return nil
}

func updateCleanupLeaseState(ctx context.Context, rt *Runtime, updatedReq, req CleanupRequest, stopErr, startErr, scratchErr error, policy CleanupPolicy) (bool, error) {
	if err := requireCleanupLeaseHandle(rt, req); err != nil {
		return false, err
	}
	leaseOwned, _, leaseErr := CleanupLeaseState(ctx, rt, updatedReq)
	if !leaseOwned {
		if leaseErr == nil {
			leaseErr = s3store.ErrLeaseLost
		}
		return false, leaseErr
	}
	owned, saveErr := saveCleanupStateIfLeaseOwned(ctx, rt, updatedReq, policy, stopErr, startErr, scratchErr)
	if !owned {
		if saveErr == nil {
			saveErr = s3store.ErrLeaseLost
		}
		return false, saveErr
	}
	releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), FailureWriteTimeout)
	releaseErr := ReleaseCleanupLease(releaseCtx, rt, req)
	cancel()
	return true, joinLeaseStateErrors(saveErr, releaseErr)
}

func joinLeaseStateErrors(saveErr, releaseErr error) error {
	if saveErr == nil {
		return releaseErr
	}
	if releaseErr == nil {
		return saveErr
	}
	return fmt.Errorf("%w; lease release: %v", saveErr, releaseErr)
}

func saveCleanupStateIfLeaseOwned(ctx context.Context, rt *Runtime, updatedReq CleanupRequest, policy CleanupPolicy, stopErr, startErr, scratchErr error) (bool, error) {
	owned, _, recheckErr := CleanupLeaseState(ctx, rt, updatedReq)
	if !owned {
		return false, recheckErr
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), FailureWriteTimeout)
	err := saveCleanupStateWithStop(saveCtx, rt, updatedReq, policy, stopErr, startErr, scratchErr)
	cancel()
	if err != nil {
		rt.Logf("warning: cleanup state update failed: %v", err)
		if errors.Is(err, s3store.ErrLeaseLost) {
			return false, err
		}
	}
	return true, err
}

func ReleaseLeaseFresh(ctx context.Context, rt *Runtime, lease *s3store.Lease) error {
	if lease == nil {
		return nil
	}
	lease.StopHeartbeat()
	if rt.LeaseStore() == nil {
		return fmt.Errorf("S3 store unavailable for lease release")
	}
	freshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), FailureWriteTimeout)
	defer cancel()
	return s3store.ReleaseLeaseWithETag(freshCtx, rt.LeaseStore(), lease.Owner, lease.RunID, lease.Generation())
}

func ReleaseCleanupLease(ctx context.Context, rt *Runtime, req CleanupRequest) error {
	if err := requireCleanupLeaseHandle(rt, req); err != nil {
		return err
	}
	if _, _, err := cleanupLeaseInfo(ctx, rt, req); err != nil {
		return err
	}
	return s3store.ReleaseLeaseWithETag(ctx, rt.LeaseStore(), req.LeaseOwner, req.LeaseRunID, req.LeaseGeneration)
}

func cleanupOutcomeError(stopErr, startErr, scratchErr error, leaseOwned bool, leaseErr error, policy CleanupPolicy) error {
	if stopErr != nil {
		if leaseErr != nil {
			return fmt.Errorf("%w; lease: %w", stopErr, leaseErr)
		}
		return stopErr
	}
	if startErr != nil {
		if leaseErr != nil {
			return fmt.Errorf("%w; lease: %w", startErr, leaseErr)
		}
		return startErr
	}
	if !leaseOwned {
		message := "lease ownership lost; state and lease update skipped"
		if policy.StartServices {
			message = "services restarted but lease ownership lost; state and lease update skipped"
		}
		if leaseErr != nil {
			return fmt.Errorf("%s: %w", message, leaseErr)
		}
		return fmt.Errorf("%s", message)
	}
	if scratchErr != nil {
		if leaseErr != nil {
			return fmt.Errorf("%w; %w", scratchErr, leaseErr)
		}
		return scratchErr
	}
	return leaseErr
}

func cleanupRequestScratch(ctx context.Context, rt *Runtime, host string, req CleanupRequest) ([]string, error) {
	remainingScratch, _, err := CleanupRequestResources(ctx, rt, host, req, !req.Mutated)
	return remainingScratch, err
}

func CleanupRequestResources(ctx context.Context, rt *Runtime, host string, req CleanupRequest, cleanSafety bool) ([]string, []string, error) {
	remainingScratch, scratchErrors := cleanupResourceGroup(ctx, rt, host, req, req.ScratchResources)
	if err := ctx.Err(); err != nil {
		scratchErrors = append(scratchErrors, err.Error())
		if cleanSafety && len(req.SafetyResources) > 0 {
			return remainingScratch, append([]string{}, req.SafetyResources...), formatCleanupErrors(scratchErrors, nil)
		}
		return remainingScratch, nil, formatCleanupErrors(scratchErrors, nil)
	}
	if !cleanSafety || len(req.SafetyResources) == 0 {
		return remainingScratch, nil, formatCleanupErrors(scratchErrors, nil)
	}
	remainingSafety, safetyErrors := cleanupResourceGroup(ctx, rt, host, req, req.SafetyResources)
	return remainingScratch, remainingSafety, formatCleanupErrors(scratchErrors, safetyErrors)
}

func cleanupResourceGroup(ctx context.Context, rt *Runtime, host string, req CleanupRequest, resources []string) ([]string, []string) {
	runtime := DriverRuntime(rt)
	remaining := []string{}
	errorsList := []string{}
	peerResources := map[string][]string{}
	peerOrder := []string{}
	for index, resource := range resources {
		if err := ctx.Err(); err != nil {
			remaining = append(remaining, resources[index:]...)
			errorsList = append(errorsList, err.Error())
			break
		}
		if isPathSafetyResource(resource) {
			continue
		}
		resourceHost := CleanupResourceHost(resource, host)
		if resourceHost == "" {
			remaining = append(remaining, resource)
			errorsList = append(errorsList, fmt.Sprintf("unrecognized cleanup resource %q", resource))
			continue
		}
		if resourceHost != host {
			if _, seen := peerResources[resourceHost]; !seen {
				peerOrder = append(peerOrder, resourceHost)
			}
			peerResources[resourceHost] = append(peerResources[resourceHost], resource)
			continue
		}
		if err := drivers.CleanupScratchResourcesForOperation(ctx, runtime, host, req.OperationID, []string{resource}); err != nil {
			remaining = append(remaining, resource)
			errorsList = append(errorsList, err.Error())
		}
	}
	for peerIndex, peer := range peerOrder {
		if err := ctx.Err(); err != nil {
			remaining = appendRemainingPeerResources(remaining, peerOrder[peerIndex:], peerResources)
			errorsList = append(errorsList, err.Error())
			break
		}
		peerGroup := peerResources[peer]
		if err := CleanupPeerScratch(ctx, rt, peer, req, peerGroup); err != nil {
			remaining = append(remaining, peerGroup...)
			errorsList = append(errorsList, err.Error())
		}
	}
	return remaining, errorsList
}

func appendRemainingPeerResources(remaining, remainingPeers []string, peerResources map[string][]string) []string {
	for _, peer := range remainingPeers {
		remaining = append(remaining, peerResources[peer]...)
	}
	return remaining
}

func CleanupResourceHost(resource, host string) string {
	if resourceHost := scratchResourceHost(resource); resourceHost != "" {
		return resourceHost
	}
	if strings.HasPrefix(resource, "fudge_safety_") {
		return host
	}
	return ""
}

func isPathSafetyResource(resource string) bool {
	if !filepath.IsAbs(resource) {
		return false
	}
	return strings.Contains(filepath.Base(resource), ".fudge-safety-")
}

func formatCleanupErrors(scratchErrors, safetyErrors []string) error {
	parts := []string{}
	if len(scratchErrors) > 0 {
		parts = append(parts, "cleanup scratch: "+strings.Join(scratchErrors, "; "))
	}
	if len(safetyErrors) > 0 {
		parts = append(parts, "cleanup safety: "+strings.Join(safetyErrors, "; "))
	}
	if len(parts) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(parts, "; "))
}

func CleanupPeerScratch(ctx context.Context, rt *Runtime, peer string, req CleanupRequest, resources []string) error {
	configPath, envPath, _ := RemoteHostPaths(rt.SourceProject, rt.SourceEnv)
	scratchReq := CleanupRequest{
		ProtocolVersion: buildinfo.ProtocolVersion,
		ConfigPath:      configPath, EnvName: rt.SourceEnv, EnvFile: envPath,
		Project: rt.SourceProject, Env: rt.SourceEnv, RunID: req.RunID,
		Operation: req.Operation, OperationID: req.OperationID,
		Coordinator: peer, Owner: req.Owner, OwnershipLost: req.OwnershipLost,
		LeaseOwner: req.LeaseOwner, LeaseRunID: req.LeaseRunID, LeaseGeneration: req.LeaseGeneration,
		ScratchResources: append([]string{}, resources...), ScratchOnly: true,
	}
	if err := populatePeerScratchLease(ctx, rt, req, &scratchReq); err != nil {
		return err
	}
	payload, err := json.Marshal(scratchReq)
	if err != nil {
		return err
	}
	target, err := rt.PeerSSHTarget(ctx, peer)
	if err != nil {
		return fmt.Errorf("resolve peer %s SSH target: %w", peer, err)
	}
	target.CommandTimeout = PeerCommandTimeout(ctx, CleanupTimeout)
	command := rt.PeerCommand("cleanup-scratch-peer", nil)
	result, err := rt.SSH.RunWithKeepalive(ctx, target, command, payload)
	if err != nil {
		return fmt.Errorf("dispatch scratch cleanup to peer %s: %w", peer, err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("peer %s scratch cleanup failed (exit %d): %s", peer, result.ExitCode, strings.TrimSpace(result.Stderr))
	}
	return nil
}

// CleanupPeerSpoolDirs dispatches validated stale spool cleanup to every
// configured peer host using the peer scratch-cleanup path and lease snapshot.
func CleanupPeerSpoolDirs(ctx context.Context, rt *Runtime, req CleanupRequest, runID string) error {
	if rt == nil || rt.Config == nil || strings.TrimSpace(runID) == "" {
		return nil
	}
	spoolReq := req
	spoolReq.RunID = runID
	if spoolReq.OperationID == "" {
		spoolReq.OperationID = runID
	}
	localHost := ""
	if rt.LocalMachine != nil {
		localHost = rt.LocalMachine.Name
	}
	errorsList := []string{}
	for _, peer := range rt.Config.PeerHosts() {
		if peer == localHost {
			continue
		}
		resource := "spool:" + peer + ":" + runID
		if err := CleanupPeerScratch(ctx, rt, peer, spoolReq, []string{resource}); err != nil {
			errorsList = append(errorsList, err.Error())
		}
	}
	if len(errorsList) > 0 {
		return fmt.Errorf("cleanup peer spool: %s", strings.Join(errorsList, "; "))
	}
	return nil
}

func populatePeerScratchLease(ctx context.Context, rt *Runtime, req CleanupRequest, scratchReq *CleanupRequest) error {
	if rt.LeaseStore() == nil {
		return nil
	}
	var snapshot PeerLease
	if active := rt.GetActiveLease(); active != nil {
		lease, err := PeerLeaseSnapshot(ctx, rt, active)
		if err != nil {
			return fmt.Errorf("resolve peer scratch lease snapshot: %w", err)
		}
		snapshot = lease
	} else {
		info, etag, err := s3store.LoadLease(ctx, rt.LeaseStore())
		if err != nil {
			return fmt.Errorf("load peer scratch lease: %w", err)
		}
		if info == nil || info.Owner != req.LeaseOwner || info.RunID != req.LeaseRunID {
			return fmt.Errorf("peer scratch lease lost: %w", s3store.ErrLeaseLost)
		}
		if req.LeaseGeneration > 0 && info.EffectiveGeneration() != req.LeaseGeneration {
			return fmt.Errorf("peer scratch lease generation changed: %w", s3store.ErrLeaseLost)
		}
		deadline, deadlineErr := PeerDeadline(ctx, rt)
		if deadlineErr != nil {
			return deadlineErr
		}
		snapshot = PeerLease{
			Owner: info.Owner, RunID: info.RunID, ETag: etag,
			Generation: info.EffectiveGeneration(), ExpiresAt: info.ExpiresAt, Deadline: deadline,
		}
	}
	if req.LeaseOwner != "" && (snapshot.Owner != req.LeaseOwner || snapshot.RunID != req.LeaseRunID) {
		return fmt.Errorf("peer scratch lease owner changed: %w", s3store.ErrLeaseLost)
	}
	if req.LeaseGeneration > 0 && snapshot.Generation != req.LeaseGeneration {
		return fmt.Errorf("peer scratch lease generation changed: %w", s3store.ErrLeaseLost)
	}
	scratchReq.LeaseOwner = snapshot.Owner
	scratchReq.LeaseRunID = snapshot.RunID
	scratchReq.LeaseGeneration = snapshot.Generation
	scratchReq.LeaseETag = snapshot.ETag
	scratchReq.LeaseExpiresAt = snapshot.ExpiresAt
	scratchReq.Deadline = snapshot.Deadline
	return nil
}

func scratchResourceHost(resource string) string {
	parts := strings.Split(resource, ":")
	switch {
	case len(parts) >= 3 && parts[0] == "path":
		return parts[1]
	case len(parts) == 5 && parts[0] == "db":
		return parts[2]
	case len(parts) >= 3 && parts[0] == "spool":
		return parts[1]
	default:
		return ""
	}
}

func RestartQuiescedServices(ctx context.Context, rt *Runtime, services []string) error {
	return RestartQuiescedServicesWithPrior(ctx, rt, services, nil)
}

// RestartQuiescedServicesWithPrior restarts recorded prior-running containers
// with bounded retries.
func RestartQuiescedServicesWithPrior(ctx context.Context, rt *Runtime, services []string, priorRunningContainers map[string][]string) error {
	return rt.QuiesceStartRequiredWithRetryAndPrior(ctx, services, priorRunningContainers, 90*time.Second)
}

func CleanupLeaseState(ctx context.Context, rt *Runtime, req CleanupRequest) (bool, string, error) {
	_, etag, err := cleanupLeaseInfo(ctx, rt, req)
	if err != nil {
		return false, "", err
	}
	return true, etag, nil
}

func cleanupLeaseInfo(ctx context.Context, rt *Runtime, req CleanupRequest) (*s3store.LeaseInfo, string, error) {
	if err := requireCleanupLeaseHandle(rt, req); err != nil {
		return nil, "", err
	}
	info, etag, err := s3store.LoadOwnedLease(ctx, rt.LeaseStore(), req.LeaseOwner, req.LeaseRunID)
	if err != nil {
		return nil, "", wrapCleanupLeaseLost("cleanup lease verification", err)
	}
	if req.LeaseGeneration > 0 && info.EffectiveGeneration() != req.LeaseGeneration {
		return nil, "", fmt.Errorf("cleanup lease generation changed: %w", s3store.ErrLeaseLost)
	}
	return info, etag, nil
}

func SaveCleanupState(ctx context.Context, rt *Runtime, req CleanupRequest, policy CleanupPolicy, startErr, scratchErr error) error {
	return saveCleanupStateWithStop(ctx, rt, req, policy, nil, startErr, scratchErr)
}

func saveCleanupStateWithStop(ctx context.Context, rt *Runtime, req CleanupRequest, policy CleanupPolicy, stopErr, startErr, scratchErr error) error {
	store := rt.StateStore()
	if store == nil {
		return fmt.Errorf("cleanup state store unavailable")
	}
	existing, etag, err := rt.LoadQuiesceStateWithETag(ctx, store)
	if err != nil {
		return err
	}
	state := buildCleanupStateWithStop(req, existing, policy, stopErr, startErr, scratchErr)
	RedactQuiesceState(rt, &state)
	state.ETag = etag
	if err := rt.SaveQuiesceState(ctx, store, &state); err != nil {
		if errors.Is(err, s3store.ErrPrecondition) {
			return fmt.Errorf("%w: cleanup state CAS conflict: %v", s3store.ErrLeaseLost, err)
		}
		return err
	}
	return nil
}

func BuildCleanupState(req CleanupRequest, existing *s3store.QuiesceState, policy CleanupPolicy, startErr, scratchErr error) s3store.QuiesceState {
	return buildCleanupStateWithStop(req, existing, policy, nil, startErr, scratchErr)
}

func buildCleanupStateWithStop(req CleanupRequest, existing *s3store.QuiesceState, policy CleanupPolicy, stopErr, startErr, scratchErr error) s3store.QuiesceState {
	state := initialCleanupState(req, existing)
	fillCleanupStateDefaults(&state, req)
	mergeCleanupStateResources(&state, req, policy)
	if state.Error == "" {
		state.Error = req.Error
	}
	return finalizeCleanupState(state, req, policy, stopErr, startErr, scratchErr)
}

func initialCleanupState(req CleanupRequest, existing *s3store.QuiesceState) s3store.QuiesceState {
	if existing != nil && existing.RunID == req.RunID {
		copied := *existing
		copied.PriorRunningContainers = s3store.ClonePriorRunningContainers(existing.PriorRunningContainers)
		return copied
	}
	return s3store.QuiesceState{
		Project: req.Project, Env: req.Env, RunID: req.RunID, Operation: req.Operation,
		OperationID: req.OperationID, TargetContext: req.TargetContext, Services: append([]string{}, req.Services...),
		PriorRunningServices:   append([]string{}, req.PriorRunningServices...),
		PriorRunningRecorded:   req.PriorRunningRecorded,
		PriorRunningContainers: s3store.ClonePriorRunningContainers(req.PriorRunningContainers),
		Owner:                  req.Owner, Coordinator: req.Coordinator, LeaseGeneration: req.LeaseGeneration, Mutated: req.Mutated,
		MutatedComponents: req.MutatedComponents, SafetyResources: req.SafetyResources,
		Lifecycle: req.Lifecycle, Error: req.Error,
	}
}

func fillCleanupStateDefaults(state *s3store.QuiesceState, req CleanupRequest) {
	defaults := []struct {
		target  *string
		request string
	}{
		{&state.Project, req.Project}, {&state.Env, req.Env}, {&state.Operation, req.Operation},
		{&state.OperationID, req.OperationID}, {&state.TargetContext, req.TargetContext},
		{&state.Owner, req.Owner}, {&state.Coordinator, req.Coordinator},
	}
	for _, item := range defaults {
		if *item.target == "" {
			*item.target = item.request
		}
	}
	if len(state.Services) == 0 {
		state.Services = append([]string{}, req.Services...)
	}
	if req.PriorRunningRecorded && !state.PriorRunningRecorded {
		state.PriorRunningRecorded = true
		state.PriorRunningServices = append([]string{}, req.PriorRunningServices...)
	}
	if state.PriorRunningRecorded {
		mergePriorRunningContainers(state, req.PriorRunningContainers)
	}
}

func mergePriorRunningContainers(state *s3store.QuiesceState, incoming map[string][]string) {
	if len(incoming) == 0 {
		return
	}
	if state.PriorRunningContainers == nil {
		state.PriorRunningContainers = map[string][]string{}
	}
	for service, ids := range incoming {
		existing := state.PriorRunningContainers[service]
		for _, id := range ids {
			existing = AppendUnique(existing, id)
		}
		state.PriorRunningContainers[service] = existing
	}
}

func mergeCleanupStateResources(state *s3store.QuiesceState, req CleanupRequest, policy CleanupPolicy) {
	state.Mutated = state.Mutated || req.Mutated
	for _, component := range req.MutatedComponents {
		state.MutatedComponents = AppendUnique(state.MutatedComponents, component)
	}
	if req.ScratchCleaned {
		state.ScratchResources = append([]string{}, req.RemainingScratch...)
	} else {
		for _, resource := range req.ScratchResources {
			state.ScratchResources = AppendUnique(state.ScratchResources, resource)
		}
	}
	if policy.CleanSafety && req.SafetyCleaned && !state.Mutated {
		state.SafetyResources = append([]string{}, req.RemainingSafety...)
		return
	}
	for _, resource := range req.SafetyResources {
		state.SafetyResources = AppendUnique(state.SafetyResources, resource)
	}
}

func finalizeCleanupState(state s3store.QuiesceState, req CleanupRequest, policy CleanupPolicy, stopErr, startErr, scratchErr error) s3store.QuiesceState {
	if stopErr != nil {
		state.Phase = s3store.PhaseFailed
		state.Lifecycle = "services_stop_failed"
		state.Error = stopErr.Error()
		return state
	}
	if startErr != nil {
		state.Phase = s3store.PhaseFailed
		state.Lifecycle = "services_left_stopped"
		state.Error = startErr.Error()
		return state
	}
	if scratchErr != nil {
		state.Phase = s3store.PhaseFailed
		if policy.TerminalPhase == s3store.PhaseFailed {
			state.Lifecycle = policy.Lifecycle
		} else {
			state.Lifecycle = "pre_mutation_cleanup_scratch_retained"
		}
		state.Error = scratchErr.Error()
		return state
	}
	state.Phase = policy.TerminalPhase
	state.Lifecycle = policy.Lifecycle
	return state
}

// RunCleanupCommand implements the cleanup-quiesce host subcommand.
func RunCleanupCommand(ctx context.Context, stdin []byte) error {
	var req CleanupRequest
	if err := json.Unmarshal(stdin, &req); err != nil {
		return fmt.Errorf("decode cleanup request: %w", err)
	}
	return runCleanupRequest(ctx, req)
}

// RunPeerScratchCleanup implements the peer-only cleanup-scratch-peer
// subcommand. It pins the request to the peer-dispatch allowed scope and forces
// scratch-only cleanup so a peer can never stop services or take ownership-lost
// paths.
func RunPeerScratchCleanup(ctx context.Context, stdin []byte, allowedDir, allowedEnv, configPath, envName, envFile string) error {
	if err := buildinfo.ValidatePeerPayloadProtocolVersion(stdin); err != nil {
		if errors.Is(err, buildinfo.ErrProtocolVersion) {
			return err
		}
		return fmt.Errorf("decode peer scratch cleanup request: %w", err)
	}
	if err := ValidatePeerScratchScope(allowedDir, allowedEnv, configPath, envName, envFile); err != nil {
		return err
	}
	var req CleanupRequest
	if err := json.Unmarshal(stdin, &req); err != nil {
		return fmt.Errorf("decode peer scratch cleanup request: %w", err)
	}
	var cfg config.Config
	if _, err := toml.DecodeFile(configPath, &cfg); err != nil {
		return fmt.Errorf("decode cleanup config: %w", err)
	}
	project := strings.TrimSpace(cfg.Project.Name)
	if project == "" {
		return fmt.Errorf("cleanup config requires project name")
	}
	if err := PreparePeerScratchRequest(&req, project, allowedDir, allowedEnv, configPath, envName, envFile); err != nil {
		return err
	}
	rt, err := NewCleanupRuntime(ctx, req)
	if err != nil {
		return err
	}
	defer rt.Close()
	if peerScratchLeasePresent(req) {
		opCtx, stopWatch := WatchPeerLease(ctx, rt, PeerLease{
			Owner: req.LeaseOwner, RunID: req.LeaseRunID, ETag: req.LeaseETag,
			Generation: req.LeaseGeneration, ExpiresAt: req.LeaseExpiresAt, Deadline: req.Deadline,
		})
		defer stopWatch()
		ctx = opCtx
	}
	return CleanupQuiesceInProcess(ctx, rt, req)
}

func peerScratchLeasePresent(req CleanupRequest) bool {
	return req.LeaseOwner != "" && req.LeaseRunID != "" && req.LeaseETag != "" && req.LeaseExpiresAt != ""
}

func runCleanupRequest(ctx context.Context, req CleanupRequest) error {
	rt, err := NewCleanupRuntime(ctx, req)
	if err != nil {
		return err
	}
	defer rt.Close()
	return CleanupQuiesceInProcess(ctx, rt, req)
}

func ValidatePeerScratchScope(allowedDir, allowedEnv, configPath, envName, envFile string) error {
	if strings.TrimSpace(allowedDir) == "" || !filepath.IsAbs(allowedDir) || filepath.Clean(allowedDir) != allowedDir || strings.ContainsAny(allowedDir, "\x00\r\n") {
		return fmt.Errorf("cleanup-scratch-peer requires a clean absolute allowed dir")
	}
	if strings.TrimSpace(allowedEnv) == "" || envName != allowedEnv {
		return fmt.Errorf("cleanup-scratch-peer env is outside allowed scope")
	}
	expectedConfig := filepath.Join(allowedDir, "fudge.toml")
	expectedEnv := filepath.Join(allowedDir, "fudge.env")
	if configPath != expectedConfig {
		return fmt.Errorf("cleanup-scratch-peer config path %q is outside allowed scope", configPath)
	}
	if envFile != expectedEnv {
		return fmt.Errorf("cleanup-scratch-peer env file %q is outside allowed scope", envFile)
	}
	return nil
}

func PreparePeerScratchRequest(req *CleanupRequest, project, allowedDir, allowedEnv, configPath, envName, envFile string) error {
	if err := ValidatePeerScratchScope(allowedDir, allowedEnv, configPath, envName, envFile); err != nil {
		return err
	}
	if req.ConfigPath != "" && req.ConfigPath != configPath {
		return fmt.Errorf("cleanup-scratch-peer request config path is outside allowed scope")
	}
	if req.EnvFile != "" && req.EnvFile != envFile {
		return fmt.Errorf("cleanup-scratch-peer request env file is outside allowed scope")
	}
	if req.EnvName != "" && req.EnvName != envName {
		return fmt.Errorf("cleanup-scratch-peer request env name is outside allowed scope")
	}
	if req.Env != "" && req.Env != allowedEnv {
		return fmt.Errorf("cleanup-scratch-peer request env is outside allowed scope")
	}
	if req.Project != "" && req.Project != project {
		return fmt.Errorf("cleanup-scratch-peer request project is outside allowed scope")
	}
	req.ConfigPath = configPath
	req.EnvFile = envFile
	req.EnvName = envName
	req.Env = allowedEnv
	req.Project = project
	req.ScratchOnly = true
	req.Services = nil
	req.ServicesStopped = false
	req.Mutated = false
	req.MutatedComponents = nil
	req.SafetyResources = nil
	return nil
}

func NewCleanupRuntime(ctx context.Context, req CleanupRequest) (*Runtime, error) {
	if strings.TrimSpace(req.ConfigPath) == "" {
		return nil, fmt.Errorf("cleanup config path is required")
	}
	if req.EnvFile != "" {
		applyErr := config.ApplyEnvFile(req.EnvFile)
		if req.TempEnvFile {
			_ = os.Remove(req.EnvFile)
		}
		if applyErr != nil {
			return nil, fmt.Errorf("load env file: %w", applyErr)
		}
	}
	var cfg config.Config
	if _, err := toml.DecodeFile(req.ConfigPath, &cfg); err != nil {
		return nil, fmt.Errorf("decode cleanup config: %w", err)
	}
	if err := validateCleanupConfig(&cfg, req); err != nil {
		return nil, err
	}
	secrets := config.SecretsFromEnvironment()
	RegisterRuntimeSecrets(secrets)
	runtime := &Runtime{
		Config: &cfg, ConfigPath: req.ConfigPath, ConfigDir: filepath.Dir(req.ConfigPath),
		EnvName: req.EnvName, EnvFile: req.EnvFile, Secrets: secrets,
		Docker: dockerx.New(), SSH: sshx.NewRunner(), PingURLs: map[string]string{},
	}
	runtime.SourceProject = req.Project
	if runtime.SourceProject == "" {
		runtime.SourceProject = cfg.Project.Name
	}
	runtime.SourceEnv = req.Env
	if runtime.SourceEnv == "" {
		runtime.SourceEnv = req.EnvName
	}
	if err := runtime.InitCrypto(); err != nil {
		return nil, fmt.Errorf("cleanup signing configuration: %w", err)
	}
	if err := runtime.initCleanupS3(ctx, req.ControlPrefix); err != nil {
		if !req.OwnershipLost {
			return nil, err
		}
		runtime.Logf("warning: S3 store unavailable during ownership-lost cleanup: %v", err)
	}
	if err := runtime.InitLocalUncloud(ctx); err != nil {
		return nil, err
	}
	return runtime, nil
}

func validateCleanupConfig(cfg *config.Config, req CleanupRequest) error {
	if strings.TrimSpace(cfg.S3.Endpoint) == "" || strings.TrimSpace(cfg.S3.Bucket) == "" {
		return fmt.Errorf("cleanup config requires [s3].endpoint and [s3].bucket")
	}
	if strings.TrimSpace(cfg.Project.Name) == "" && strings.TrimSpace(req.Project) == "" {
		return fmt.Errorf("cleanup config requires project name")
	}
	if strings.TrimSpace(cfg.Lease.TTL) == "" {
		cfg.Lease.TTL = "15m"
	}
	if _, err := config.ParseDuration(cfg.Lease.TTL); err != nil {
		cfg.Lease.TTL = "15m"
	}
	return nil
}

func (r *Runtime) initCleanupS3(ctx context.Context, controlPrefix string) error {
	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	if (accessKey == "" || secretKey == "") && r.Secrets != nil {
		if candidateAccess, candidateSecret, err := operatorCredentials(r.Secrets); err == nil {
			accessKey, secretKey = candidateAccess, candidateSecret
		}
	}
	if accessKey == "" || secretKey == "" {
		return fmt.Errorf("S3 credentials are not available")
	}
	region := os.Getenv("AWS_DEFAULT_REGION")
	if region == "" && r.Secrets != nil {
		region, _ = r.Secrets.Get("AWS_DEFAULT_REGION")
	}
	sign.RegisterSecrets([]string{accessKey, secretKey})
	options := s3store.StoreOptions{AllowInsecureS3: SecretsAllowInsecureS3(r.Secrets)}
	store, err := s3store.NewStoreWithOptions(ctx, r.Config.S3.Endpoint, r.Config.S3.Bucket,
		r.SourceProject+"/"+r.SourceEnv,
		s3store.Credentials{AccessKey: accessKey, SecretKey: secretKey, Region: region}, options)
	if err != nil {
		return err
	}
	r.Store = store
	if trimmedControl := strings.Trim(controlPrefix, "/"); trimmedControl != "" && trimmedControl != store.Prefix() {
		controlStore, controlErr := s3store.NewStoreWithOptions(ctx, r.Config.S3.Endpoint, r.Config.S3.Bucket,
			trimmedControl,
			s3store.Credentials{AccessKey: accessKey, SecretKey: secretKey, Region: region}, options)
		if controlErr != nil {
			return controlErr
		}
		r.ControlStore = controlStore
	}
	return nil
}

// BuildCleanupRequest constructs a cleanup request from runtime and state.
func BuildCleanupRequest(rt *Runtime, state s3store.QuiesceState, lease *s3store.Lease, reason string) CleanupRequest {
	req := CleanupRequest{
		ConfigPath: rt.ConfigPath, EnvName: rt.EnvName, Project: rt.SourceProject, Env: rt.SourceEnv,
		RunID: state.RunID, Operation: state.Operation, OperationID: state.OperationID,
		TargetContext: state.TargetContext, Services: state.Services, Owner: state.Owner,
		PriorRunningServices:   append([]string{}, state.PriorRunningServices...),
		PriorRunningRecorded:   state.PriorRunningRecorded,
		PriorRunningContainers: s3store.ClonePriorRunningContainers(state.PriorRunningContainers),
		Coordinator:            state.Coordinator, Reason: RedactText(rt, reason), Mutated: state.Mutated,
		ServicesStopped:   StateMayHaveStoppedServices(state),
		MutatedComponents: append([]string{}, state.MutatedComponents...),
		SafetyResources:   append([]string{}, state.SafetyResources...),
		ScratchResources:  append([]string{}, state.ScratchResources...),
		Lifecycle:         state.Lifecycle, Error: RedactText(rt, state.Error),
	}
	if lease != nil {
		req.LeaseOwner = lease.Owner
		req.LeaseRunID = lease.RunID
		req.LeaseGeneration = lease.Generation()
	}
	if rt != nil {
		productionPrefix := rt.SourceProject + "/" + rt.SourceEnv
		if rt.Store != nil {
			productionPrefix = rt.Store.Prefix()
		}
		if StateStore := rt.StateStore(); StateStore != nil && StateStore.Prefix() != "" && StateStore.Prefix() != productionPrefix {
			req.ControlPrefix = StateStore.Prefix()
		}
	}
	req.EnvFile = cleanupRequestEnvFile(rt)
	if rt != nil {
		req.EnvFromProcess = rt.EnvFromProcess
		req.ProcessSecrets = rt.Secrets
		if rt.Config != nil {
			req.StopGrace = rt.Config.Quiesce.StopGrace
		}
	}
	return req
}

func cleanupRequestEnvFile(rt *Runtime) string {
	if rt == nil || rt.EnvFromProcess {
		return ""
	}
	if rt.EnvFile != "" {
		if _, err := os.Stat(rt.EnvFile); err == nil {
			return rt.EnvFile
		}
	}
	if envPath := envFileFor(rt.ConfigDir, rt.EnvName); envPath != "" {
		if _, err := os.Stat(envPath); err == nil {
			return envPath
		}
	}
	return ""
}

func StateMayHaveStoppedServices(state s3store.QuiesceState) bool {
	return s3store.StateMayHaveStoppedServices(state)
}

func envFileFor(dir, env string) string {
	if dir == "" || env == "" {
		return ""
	}
	return filepath.Clean(dir) + "/env." + env + ".sh"
}
