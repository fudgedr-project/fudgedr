package doctor

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/healthchecks"
	"github.com/fudgedr-project/fudgedr/internal/metrics"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

var unclouddVersionPattern = regexp.MustCompile(`Version:\s*([0-9]+\.[0-9]+\.[0-9A-Za-z.-]+)`)

// DoctorCheck is one doctor check result.
type DoctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
}

// DoctorResult is the doctor command result.
type DoctorResult struct {
	OK     bool          `json:"ok"`
	Checks []DoctorCheck `json:"checks"`
}

type DoctorRunner struct {
	RT                 *Runtime
	Result             *DoctorResult
	conditionalWriteOK bool
	diskFreeFunc       func(string) (int64, error)
	leasePresent       bool
	leaseAge           time.Duration
	staleQuiesce       bool
	offlineDrillAge    *time.Duration
	liveDrillAge       *time.Duration
}

func (d *DoctorRunner) add(name, status, message string) {
	d.Result.Checks = append(d.Result.Checks, DoctorCheck{Name: name, Status: status, Message: message})
}

func (d *DoctorRunner) ok(name, message string)   { d.add(name, "ok", message) }
func (d *DoctorRunner) Info(name, message string) { d.add(name, "info", message) }
func (d *DoctorRunner) warn(name, message string) {
	d.Result.Checks = append(d.Result.Checks, DoctorCheck{Name: name, Status: "warning", Message: message, Remediation: doctorRemediation(name, d.RT)})
}
func (d *DoctorRunner) Fail(name, message string) {
	d.Result.Checks = append(d.Result.Checks, DoctorCheck{Name: name, Status: "failure", Message: message, Remediation: doctorRemediation(name, d.RT)})
}

func doctorEnvName(rt *Runtime) string {
	if rt != nil && strings.TrimSpace(rt.EnvName) != "" {
		return rt.EnvName
	}
	return "<env>"
}

func doctorEnvFlag(rt *Runtime) string {
	return "--env " + doctorEnvName(rt)
}

func doctorFudgectl(rt *Runtime, args string) string {
	command := "fudgectl"
	if rt != nil && strings.TrimSpace(rt.ConfigPath) != "" {
		command += " --config " + rt.ConfigPath
	}
	command += " " + doctorEnvFlag(rt)
	if args != "" {
		command += " " + args
	}
	return command
}

func drillMarkerRemediation(name string, rt *Runtime) string {
	drillCommand := "drill offline --repair-marker"
	if strings.Contains(name, "live") {
		drillCommand = "drill live --repair-marker"
	}
	if strings.HasSuffix(name, "-archive") {
		return "inspect malformed marker archives, then rerun: " + doctorFudgectl(rt, drillCommand)
	}
	return "rerun with --repair-marker to archive and replace the invalid marker: " + doctorFudgectl(rt, drillCommand)
}

func doctorRemediation(name string, rt *Runtime) string {
	switch {
	case name == "config-compose":
		return "fix config/compose errors, then run: " + doctorFudgectl(rt, "config validate")
	case name == "s3-endpoint":
		return "set [s3].endpoint to https:// (or explicit local test opt-in), then run: " + doctorFudgectl(rt, "sync")
	case name == "machine-names" || strings.HasPrefix(name, "ssh-") || name == "drill-isolation" || name == "live-target-isolation":
		return "fix host/SSH configuration, then run: " + doctorFudgectl(rt, "sync")
	case strings.HasPrefix(name, "docker-") || strings.HasPrefix(name, "uncloudd-"):
		return "install or upgrade the host binary via IaC/host install (sync does not install Docker or upgrade uncloudd), then re-run: " + doctorFudgectl(rt, "doctor")
	case strings.HasPrefix(name, "binaries-") || strings.HasPrefix(name, "config-hash-") || name == "restic-repo":
		return "run: " + doctorFudgectl(rt, "sync")
	case name == "s3-conditional-write":
		return "verify S3 credentials, bucket, endpoint, and conditional-write support, then run: " + doctorFudgectl(rt, "sync")
	case name == "restic-locks":
		return "verify no backup, restore, or prune is running for " + doctorEnvFlag(rt) + "; stale locks are cleared by restic unlock under the project lease during the next backup or prune"
	case name == "live-target-credentials":
		return "fix live-target credentials per: " + doctorFudgectl(rt, "iam policy --role live-target") + ", then run: " + doctorFudgectl(rt, "sync")
	case strings.HasPrefix(name, "drill-marker"):
		return drillMarkerRemediation(name, rt)
	case strings.HasPrefix(name, "run-records") || strings.HasPrefix(name, "prune-state"):
		return "inspect with: " + doctorFudgectl(rt, "status") + "; repair evidence with: " + doctorFudgectl(rt, "sync")
	case strings.HasPrefix(name, "clock-skew") || strings.HasPrefix(name, "ntp"):
		return "enable NTP or chrony on the host, then re-run: " + doctorFudgectl(rt, "doctor")
	case name == "single-copy":
		return "enable bucket versioning or evidence-prefix Object Lock where available for " + doctorEnvFlag(rt) + " (restic/ excluding restic/locks/*, runs/, drills/)"
	case name == "peer-credentials":
		return "configure FUDGE_S3_PEER_ACCESS_KEY_ID and FUDGE_S3_PEER_SECRET_ACCESS_KEY, then run: " + doctorFudgectl(rt, "sync")
	case name == "restic-role-keys":
		return "set RESTIC_PASSWORD_PEER/RESTIC_PASSWORD_DRILL to distinct values in env.<env>.sh, then run: " + doctorFudgectl(rt, "repo rotate-key --role peer|drill")
	case name == "weak-secrets":
		return "replace secret values shorter than 8 bytes in env.<env>.sh (values under 4 bytes are not redacted reliably), then run: " + doctorFudgectl(rt, "config validate")
	case strings.HasPrefix(name, "drill-sla-offline"):
		return "run: " + doctorFudgectl(rt, "drill offline")
	case strings.HasPrefix(name, "drill-sla-live"):
		return "run: " + doctorFudgectl(rt, "drill live")
	case strings.HasPrefix(name, "drill-sla"):
		return "configure the drill cadence/host or run the drill: " + doctorFudgectl(rt, "drill offline|live")
	case name == "backup-freshness":
		return "run: " + doctorFudgectl(rt, "backup run")
	case strings.HasPrefix(name, "healthcheck"):
		return "configure HEALTHCHECKS_* in env.<env>.sh, then run: " + doctorFudgectl(rt, "sync")
	case strings.HasPrefix(name, "disk-coordinator-cache"):
		return "free disk space on the coordinator or relocate the restic cache via FUDGE_RESTIC_CACHE_DIR, then re-run: " + doctorFudgectl(rt, "doctor")
	case strings.HasPrefix(name, "disk-peer-"):
		return "free scratch/spool disk space on the peer host (default /var/lib/fudge/scratch and /var/lib/fudge/spool), then re-run: " + doctorFudgectl(rt, "doctor")
	case name == "disk-drill":
		return "free scratch/spool disk space on the drill host (default /var/lib/fudge/scratch and /var/lib/fudge/spool), then re-run: " + doctorFudgectl(rt, "doctor")
	case name == "quiesce-state":
		return "inspect state with: " + doctorFudgectl(rt, "status") + "; for stale/mutated state or restore failures follow spec/runbooks/restore-failure.md"
	case name == "lease" || name == "pending-drill":
		return "inspect state with: " + doctorFudgectl(rt, "status")
	default:
		return "fix the reported issue, then run: " + doctorFudgectl(rt, "doctor")
	}
}

// RunDoctor executes all fudgectl doctor checks.
func RunDoctor(ctx context.Context, rt *Runtime) (*DoctorResult, error) {
	runner := &DoctorRunner{RT: rt, Result: &DoctorResult{OK: true}}
	runner.Info("single-copy", "single S3 bucket per environment with no replica; bucket loss is total backup loss")
	runner.Info("manual-ssh-firewall", manualSSHRiskMessage(rt.Config))
	runner.CheckS3Endpoint()
	runner.checkClock(ctx)
	runner.checkConfigCompose()
	runner.CheckWeakSecrets()
	runner.checkPeerCredentials()
	runner.checkResticRoleKeys()
	runner.checkLiveTargetIsolation(ctx)
	machines, machineErr := runner.checkMachines(ctx)
	runner.checkSSH(ctx, machines)
	runner.CheckDiskHeadroom(ctx)
	runner.checkBinaries(ctx)
	runner.checkRepo(ctx)
	runner.checkResticLocks(ctx)
	runner.CheckConditionalWrite(ctx)
	runner.CheckLiveTargetCredentials(ctx)
	runner.checkEvidence(ctx)
	runner.checkBackupFreshness(ctx)
	runner.checkState(ctx)
	runner.CheckHealthchecks(ctx)
	runner.CheckDrillSLA(ctx)
	runner.writeMetrics()
	_ = machineErr
	for _, check := range runner.Result.Checks {
		if check.Status == "failure" {
			runner.Result.OK = false
			break
		}
	}
	return runner.Result, nil
}

type doctorHostEntry struct {
	Machine string
	SSH     string
	Role    string
	HostKey string
}

func (d *DoctorRunner) checkClock(ctx context.Context) {
	for _, entry := range d.clockHostEntries() {
		target, err := d.RT.ResolveOperatorTarget(ctx, entry.SSH, entry.HostKey)
		if err != nil {
			d.Fail("clock-skew-"+entry.Machine, fmt.Sprintf("ssh target %s: %v", entry.SSH, err))
			continue
		}
		if err := provision.CheckHostClockSkewWithOption(ctx, d.RT.SSH, target, entry.Machine, d.RT.Config.S3.Endpoint, d.RT.Config.AllowInsecureS3()); err != nil {
			d.Fail("clock-skew-"+entry.Machine, err.Error())
		} else {
			d.ok("clock-skew-"+entry.Machine, "host clock within 30s of S3 Date")
		}
		if warning := provision.CheckHostNTP(ctx, d.RT.SSH, target, entry.Machine); warning != "" {
			d.warn("ntp-"+entry.Machine, warning)
		} else {
			d.ok("ntp-"+entry.Machine, "NTP enabled")
		}
	}
}

func (d *DoctorRunner) clockHostEntries() []doctorHostEntry {
	entries := d.hostEntries()
	if d.RT.Config.Drill.LiveTarget {
		return entries
	}
	_, liveCfg, err := config.FindLiveTargetEnvWithOptions(d.RT.ConfigPath, d.RT.Config.Drill.LiveContext, d.RT.LiveTargetLoadOptions())
	if err != nil {
		return entries
	}
	for _, machine := range liveCfg.HostList() {
		if sshTarget := strings.TrimSpace(liveCfg.Hosts[machine].SSH); sshTarget != "" {
			entries = append(entries, doctorHostEntry{"live-target-" + machine, sshTarget, string(config.RoleLiveTarget), liveCfg.Hosts[machine].HostKey})
		}
	}
	return entries
}

func (d *DoctorRunner) CheckS3Endpoint() {
	endpoint := d.RT.Config.S3.Endpoint
	optIn := os.Getenv("FUDGE_ALLOW_INSECURE_S3") == "1"
	if d.RT.Secrets != nil {
		if configured, ok := d.RT.Secrets.Get("FUDGE_ALLOW_INSECURE_S3"); ok {
			optIn = configured == "1"
		}
	}
	testMode := core.SecretsTestMode(d.RT.Secrets)
	if s3store.InsecureEndpointDoctorFailure(endpoint, optIn, testMode) {
		d.Fail("s3-endpoint", fmt.Sprintf("S3 endpoint %s uses plain http on a non-loopback host; FUDGE_ALLOW_INSECURE_S3=1 requires FUDGE_E2E_TEST_MODE=1 only for the e2e gateway", endpoint))
		return
	}
	allowed := s3store.InsecureEndpointAllowedWithOption(endpoint, optIn && testMode)
	if !allowed {
		return
	}
	d.warn("s3-endpoint", fmt.Sprintf("S3 endpoint %s uses plain http (permitted by loopback or FUDGE_ALLOW_INSECURE_S3=1 with FUDGE_E2E_TEST_MODE=1); acceptable only for local tests", endpoint))
}

func (d *DoctorRunner) checkPeerCredentials() {
	if d.RT == nil || d.RT.Config == nil || d.RT.Config.Drill.LiveTarget || len(d.RT.Config.PeerHosts()) == 0 {
		return
	}
	if d.RT.Secrets != nil && d.RT.Secrets.PeerCredentialsFallback() {
		d.warn("peer-credentials", "peer S3 credentials fall back to FUDGE_S3_WRITE_*; configure FUDGE_S3_PEER_ACCESS_KEY_ID/FUDGE_S3_PEER_SECRET_ACCESS_KEY so peers cannot write run records or state")
	}
}

func (d *DoctorRunner) checkResticRoleKeys() {
	if d.RT == nil || d.RT.Config == nil || d.RT.Config.Drill.LiveTarget {
		return
	}
	cfg := d.RT.Config
	peerConfigured := len(cfg.PeerHosts()) > 0
	drillConfigured := cfg.Drill.OfflineEvery != "off" || strings.TrimSpace(cfg.Drill.Host) != ""
	if !peerConfigured && !drillConfigured {
		return
	}
	var warnings []string
	if peerConfigured {
		if reason := resticRoleKeyFallbackReason(d.RT.Secrets, "peer", "RESTIC_PASSWORD_PEER"); reason != "" {
			warnings = append(warnings, reason)
		}
	}
	if drillConfigured {
		if reason := resticRoleKeyFallbackReason(d.RT.Secrets, "drill", "RESTIC_PASSWORD_DRILL"); reason != "" {
			warnings = append(warnings, reason)
		}
	}
	if peerConfigured && drillConfigured {
		peerPassword, peerOK := d.RT.Secrets.Get("RESTIC_PASSWORD_PEER")
		drillPassword, drillOK := d.RT.Secrets.Get("RESTIC_PASSWORD_DRILL")
		if peerOK && drillOK && peerPassword == drillPassword {
			warnings = append(warnings, "peer and drill restic keys are equal; use distinct values")
		}
	}
	if len(warnings) > 0 {
		d.warn("restic-role-keys", strings.Join(warnings, "; "))
		return
	}
	d.ok("restic-role-keys", "configured peer/drill restic role keys are distinct from RESTIC_PASSWORD")
}

func resticRoleKeyFallbackReason(secrets *config.Secrets, role, key string) string {
	if _, ok := secrets.Get(key); !ok {
		return fmt.Sprintf("%s restic key falls back to RESTIC_PASSWORD because %s is unset", role, key)
	}
	rolePassword, _ := secrets.Get(key)
	coordinatorPassword, _ := secrets.Get("RESTIC_PASSWORD")
	if coordinatorPassword != "" && rolePassword == coordinatorPassword {
		return fmt.Sprintf("%s restic key reuses RESTIC_PASSWORD because %s equals RESTIC_PASSWORD", role, key)
	}
	return ""
}

func (d *DoctorRunner) CheckWeakSecrets() {
	weak := sign.WeakSecrets()
	if len(weak) == 0 {
		d.ok("weak-secrets", "no short secrets registered")
		return
	}
	d.warn("weak-secrets", fmt.Sprintf("%d secret value(s) shorter than 8 bytes are weak secrets (values under 4 bytes are not redacted reliably); use longer secret values", len(weak)))
}

func (d *DoctorRunner) checkConfigCompose() {
	var variables map[string]string
	if d.RT.Secrets != nil {
		variables = d.RT.Secrets.Values
	}
	if err := config.ValidateComposeWithVariables(d.RT.Config, d.RT.ConfigDir, variables); err != nil {
		d.Fail("config-compose", err.Error())
		return
	}
	d.ok("config-compose", "config and compose validation passed")
}

func (d *DoctorRunner) checkLiveTargetIsolation(ctx context.Context) {
	if d.RT.Config.Drill.LiveTarget {
		return
	}
	if err := config.ValidateLiveTargetIsolationWithOptions(d.RT.ConfigPath, d.RT.Config, d.RT.LiveTargetLoadOptions()); err != nil {
		d.Fail("live-target-isolation", err.Error())
		return
	}
	if strings.TrimSpace(d.RT.Config.Drill.LiveContext) == "" {
		d.ok("live-target-isolation", "live drills disabled; no live target configured")
		return
	}
	envName, liveCfg, err := config.FindLiveTargetEnvWithOptions(d.RT.ConfigPath, d.RT.Config.Drill.LiveContext, d.RT.LiveTargetLoadOptions())
	if err != nil {
		d.Fail("live-target-isolation", err.Error())
		return
	}
	hosts := liveCfg.HostList()
	if len(hosts) != 1 {
		d.Fail("live-target-isolation", fmt.Sprintf("live-target env %s requires a single host, found %d", envName, len(hosts)))
		return
	}
	machine := hosts[0]
	sshTarget := liveCfg.Hosts[machine].SSH
	target, err := d.RT.ResolveOperatorTarget(ctx, sshTarget, liveCfg.Hosts[machine].HostKey)
	if err != nil {
		d.Fail("live-target-isolation", fmt.Sprintf("live-target host SSH target unavailable: %v", err))
		return
	}
	if err := provision.CheckLiveTargetIsolation(ctx, d.RT.SSH, d.RT.Config, liveCfg, target, machine); err != nil {
		d.Fail("live-target-isolation", err.Error())
		return
	}
	d.ok("live-target-isolation", fmt.Sprintf("live-target host %s (%s) is distinct from production and drill hosts", machine, sshTarget))
}

func (d *DoctorRunner) checkMachines(ctx context.Context) (map[string]provision.UCMachine, error) {
	machines, err := provision.ValidateMachineNames(ctx, d.RT.Config)
	if err != nil {
		d.Fail("machine-names", err.Error())
		return nil, err
	}
	d.ok("machine-names", fmt.Sprintf("%d configured hosts exist in context %s", len(d.RT.Config.Hosts), d.RT.Config.UncloudContext))
	return machines, nil
}

func manualSSHRiskMessage(cfg *config.Config) string {
	unpinnedPeers := []string{}
	for _, peer := range cfg.PeerHosts() {
		if strings.TrimSpace(cfg.Hosts[peer].HostKey) == "" {
			unpinnedPeers = append(unpinnedPeers, peer)
		}
	}
	drillConfigured := !cfg.Drill.LiveTarget && strings.TrimSpace(cfg.Drill.Host) != ""
	drillPinned := drillConfigured && strings.TrimSpace(cfg.Drill.HostKey) != ""
	if len(unpinnedPeers) == 0 && (!drillConfigured || drillPinned) {
		switch {
		case len(cfg.PeerHosts()) > 0 && drillPinned:
			return "manual firewall/key lifecycle: firewall drift is not enforced by fudgedr; all peers have pinned host_key and drill host has pinned host_key"
		case len(cfg.PeerHosts()) > 0:
			return "manual firewall/key lifecycle: firewall drift is not enforced by fudgedr; all peers have pinned host_key"
		case drillPinned:
			return "manual firewall/key lifecycle: firewall drift is not enforced by fudgedr; drill host has pinned host_key"
		default:
			return "system SSH defaults and manual firewall/key lifecycle: TOFU and firewall drift are not enforced by fudgedr"
		}
	}
	details := []string{}
	if len(unpinnedPeers) > 0 {
		details = append(details, "peers without pinned host_key: "+strings.Join(unpinnedPeers, ", "))
	}
	if drillConfigured && !drillPinned {
		details = append(details, "drill host without pinned host_key")
	} else if drillPinned {
		details = append(details, "drill host has pinned host_key")
	}
	return fmt.Sprintf("system SSH defaults and manual firewall/key lifecycle: TOFU and firewall drift are not enforced by fudgedr (%s)", strings.Join(details, "; "))
}

func (d *DoctorRunner) hostEntries() []doctorHostEntry {
	entries := []doctorHostEntry{}
	for _, machine := range d.RT.Config.HostList() {
		host := d.RT.Config.Hosts[machine]
		entries = append(entries, doctorHostEntry{machine, host.SSH, string(provision.RoleForHost(d.RT.Config, machine)), host.HostKey})
	}
	if !d.RT.Config.Drill.LiveTarget && strings.TrimSpace(d.RT.Config.Drill.Host) != "" {
		entries = append(entries, doctorHostEntry{"drill", d.RT.Config.Drill.Host, string(config.RoleDrill), d.RT.Config.Drill.HostKey})
	}
	return entries
}

func (d *DoctorRunner) checkSSH(ctx context.Context, machines map[string]provision.UCMachine) {
	for _, entry := range d.hostEntries() {
		d.checkOperatorHost(ctx, entry.Machine, entry.SSH, entry.HostKey)
	}
	if d.RT.Config.Drill.LiveTarget {
		return
	}
	d.checkDrillIsolation(ctx)
	coordinator := d.RT.Config.Hosts[d.RT.Config.Project.Coordinator]
	for _, peer := range d.RT.Config.PeerHosts() {
		d.checkPeerSSH(ctx, machines, coordinator, peer)
	}
}

func (d *DoctorRunner) checkDrillIsolation(ctx context.Context) {
	if strings.TrimSpace(d.RT.Config.Drill.Host) == "" {
		if d.RT.Config.Drill.OfflineEvery == "off" {
			d.warn("drill-isolation", "offline drills disabled; [drill].host not configured")
		} else {
			d.Fail("drill-isolation", "drill host is not configured")
		}
		return
	}
	target, err := d.RT.ResolveOperatorTarget(ctx, d.RT.Config.Drill.Host, d.RT.Config.Drill.HostKey)
	if err != nil {
		d.Fail("drill-isolation", fmt.Sprintf("drill host SSH target unavailable: %v", err))
		return
	}
	liveTargetSSHs, err := doctorLiveTargetSSHs(d.RT.ConfigPath, d.RT.Config.Drill.LiveContext, d.RT.LiveTargetLoadOptions())
	if err != nil {
		d.Fail("drill-isolation", err.Error())
		return
	}
	if err := provision.CheckDrillIsolation(ctx, d.RT.SSH, d.RT.Config, target, "drill", liveTargetSSHs); err != nil {
		d.Fail("drill-isolation", err.Error())
		return
	}
	d.ok("drill-isolation", "drill host is standalone and distinct from production and live-target hosts")
}

func doctorLiveTargetSSHs(configPath, liveContext string, loadOpts config.LoadOptions) ([]string, error) {
	if strings.TrimSpace(liveContext) == "" {
		return nil, nil
	}
	envName, cfg, err := config.FindLiveTargetEnvWithOptions(configPath, liveContext, loadOpts)
	if err != nil {
		return nil, fmt.Errorf("resolve live target env for context %q: %w", liveContext, err)
	}
	targets := []string{}
	for _, machine := range cfg.HostList() {
		if sshTarget := strings.TrimSpace(cfg.Hosts[machine].SSH); sshTarget != "" {
			targets = append(targets, sshTarget)
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("live target env %s has no host SSH targets", envName)
	}
	return targets, nil
}

func (d *DoctorRunner) checkOperatorHost(ctx context.Context, machine, sshTarget, hostKey string) {
	target, err := d.RT.ResolveOperatorTarget(ctx, sshTarget, hostKey)
	if err != nil {
		d.Fail("ssh-"+machine, fmt.Sprintf("operator SSH to %s failed: %v", sshTarget, err))
		return
	}
	result, err := d.RT.SSH.Run(ctx, target, "true", nil)
	if err != nil || result.ExitCode != 0 {
		d.Fail("ssh-"+machine, fmt.Sprintf("operator SSH to %s failed", sshTarget))
		return
	}
	if err := provision.CheckHostCapabilities(ctx, d.RT.SSH, target, machine); err != nil {
		d.Fail("ssh-"+machine, fmt.Sprintf("host %s is not Linux with operational systemd: %v", sshTarget, err))
		return
	}
	d.ok("ssh-"+machine, "operator SSH reachable with root/passwordless sudo on Linux with operational systemd")
}

func (d *DoctorRunner) checkPeerSSH(ctx context.Context, machines map[string]provision.UCMachine, coordinator config.HostConfig, peer string) {
	machine, ok := machines[peer]
	if !ok {
		d.Fail("peer-ssh-"+peer, "peer machine not found in context")
		return
	}
	ip, err := machine.MachineIPv4()
	if err != nil {
		d.Fail("peer-ssh-"+peer, err.Error())
		return
	}
	keyPath := provision.PeerKeyPath(d.RT.Config.Project.Name, d.RT.EnvName)
	knownHosts := provision.PeerKnownHostsPath(d.RT.Config.Project.Name, d.RT.EnvName)
	script := fmt.Sprintf("ssh -i %s -o IdentitiesOnly=yes -o UserKnownHostsFile=%s -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 root@%s true",
		sshx.ShellQuote(keyPath), sshx.ShellQuote(knownHosts), ip.String())
	coordinatorTarget, targetErr := d.RT.ResolveOperatorTarget(ctx, coordinator.SSH, coordinator.HostKey)
	if targetErr != nil {
		d.Fail("peer-ssh-"+peer, fmt.Sprintf("coordinator SSH target unavailable: %v", targetErr))
		return
	}
	result, err := d.RT.SSH.Run(ctx, coordinatorTarget, script, nil)
	if err != nil || result.ExitCode != 0 {
		d.Fail("peer-ssh-"+peer, fmt.Sprintf("coordinator->peer WireGuard SSH failed (check firewall tcp/22 on uncloud interface and pinned keys): %v", err))
		return
	}
	d.ok("peer-ssh-"+peer, fmt.Sprintf("coordinator->peer %s reachable at %s", peer, ip))
}

func (d *DoctorRunner) checkBinaries(ctx context.Context) {
	for _, entry := range d.hostEntries() {
		target, err := d.RT.ResolveOperatorTarget(ctx, entry.SSH, entry.HostKey)
		if err != nil {
			d.Fail("binaries-"+entry.Machine, fmt.Sprintf("ssh target %s: %v", entry.SSH, err))
			continue
		}
		arch, ok := d.resolveHostArch(ctx, target, entry.Machine)
		if !ok {
			continue
		}
		if entry.Role != string(config.RoleDrill) && !d.checkUnclouddVersion(ctx, target, entry.Machine) {
			continue
		}
		d.compareHostBinaries(ctx, target, entry.Machine, arch)
	}
}

func (d *DoctorRunner) resolveHostArch(ctx context.Context, target sshx.Target, machine string) (string, bool) {
	archResult, err := d.RT.SSH.Run(ctx, target, "uname -m", nil)
	if err != nil || archResult.ExitCode != 0 {
		d.Fail("binaries-"+machine, "cannot determine host architecture")
		return "", false
	}
	arch := strings.TrimSpace(archResult.Stdout)
	switch arch {
	case "x86_64":
		return "amd64", true
	case "aarch64":
		return "arm64", true
	default:
		return arch, true
	}
}

func (d *DoctorRunner) checkUnclouddVersion(ctx context.Context, target sshx.Target, machine string) bool {
	versionResult, versionErr := d.RT.SSH.Run(ctx, target, "uncloudd version 2>/dev/null || /usr/local/bin/uncloudd version", nil)
	match := unclouddVersionPattern.FindStringSubmatch(versionResult.Stdout)
	if versionErr != nil || versionResult.ExitCode != 0 || match == nil || !strings.HasPrefix(match[1], provision.PinnedUncloudMajorMinor+".") {
		d.Fail("uncloudd-"+machine, "uncloudd version missing or incompatible with pinned "+provision.PinnedUncloudMajorMinor+".x")
		return false
	}
	return true
}

func (d *DoctorRunner) compareHostBinaries(ctx context.Context, target sshx.Target, machine, arch string) {
	fudgeArtifact, err := provision.ResolveFudgeBinaryWithOptions(arch, provision.BinaryResolveOptions{})
	if err != nil {
		d.Fail("binaries-"+machine, err.Error())
		return
	}
	resticArtifact, err := provision.ResolveResticBinary(arch)
	if err != nil {
		d.Fail("binaries-"+machine, err.Error())
		return
	}
	for _, artifact := range []*provision.BinaryArtifact{fudgeArtifact, resticArtifact} {
		if err := artifact.Verify(); err != nil {
			d.Fail("binaries-"+machine, err.Error())
			return
		}
	}
	warnings := []string{}
	for _, warning := range []string{fudgeArtifact.Warning, resticArtifact.Warning} {
		if warning != "" {
			warnings = append(warnings, warning)
		}
	}
	fudgeBinary := provision.FudgeBinaryPath()
	resticBinary := "/usr/local/bin/restic"
	remoteFudge, _ := provision.RemoteSHA256(ctx, d.RT.SSH, target, fudgeBinary)
	remoteRestic, _ := provision.RemoteSHA256(ctx, d.RT.SSH, target, resticBinary)
	dir := provision.HostDir(d.RT.Config.Project.Name, d.RT.EnvName)
	remoteConfig, _ := provision.RemoteSHA256(ctx, d.RT.SSH, target, dir+"/fudge.toml")
	expectedConfigHash := d.RT.ConfigHash
	if hostCanonical, err := config.RenderHostShippedTOML(d.RT.Canonical); err == nil {
		expectedConfigHash = config.ConfigHash(hostCanonical)
	}
	switch {
	case remoteFudge != fudgeArtifact.SHA256:
		d.Fail("binaries-"+machine, "fudge binary hash mismatch or missing")
		return
	case remoteRestic != resticArtifact.SHA256:
		d.Fail("binaries-"+machine, "restic binary hash mismatch or missing")
		return
	case remoteConfig != expectedConfigHash:
		d.Fail("config-hash-"+machine, "merged config hash mismatch or missing")
		return
	}
	fudgeVersionResult, _ := d.RT.SSH.Run(ctx, target, sshx.ShellQuote(fudgeBinary)+" --version", nil)
	expectedFudgeVersion := provision.NormalizeBinaryVersion("fudge", fudgeArtifact.Version)
	actualFudgeVersion := provision.NormalizeBinaryVersion("fudge", fudgeVersionResult.Stdout)
	if fudgeVersionResult.ExitCode != 0 || expectedFudgeVersion == "" || actualFudgeVersion == "" || actualFudgeVersion != expectedFudgeVersion {
		d.Fail("binaries-"+machine, fmt.Sprintf("fudge version mismatch: got %q, want %q", strings.TrimSpace(fudgeVersionResult.Stdout), expectedFudgeVersion))
		return
	}
	if resticArtifact.Version != "" {
		resticVersionResult, _ := d.RT.SSH.Run(ctx, target, sshx.ShellQuote(resticBinary)+" version", nil)
		expectedResticVersion := provision.NormalizeBinaryVersion("restic", resticArtifact.Version)
		actualResticVersion := provision.NormalizeBinaryVersion("restic", resticVersionResult.Stdout)
		if resticVersionResult.ExitCode != 0 || expectedResticVersion == "" || actualResticVersion == "" || actualResticVersion != expectedResticVersion {
			d.Fail("binaries-"+machine, fmt.Sprintf("restic version mismatch: got %q, want %s", strings.TrimSpace(resticVersionResult.Stdout), expectedResticVersion))
			return
		}
	}
	if len(warnings) > 0 {
		message := "fudge/restic binaries, versions, and config hash match; " + strings.Join(warnings, "; ")
		d.warn("binaries-"+machine, message)
		d.RT.Logf("warning: binaries-%s: %s", machine, message)
		return
	}
	d.ok("binaries-"+machine, "fudge/restic binaries, versions, and config hash match")
}

func (d *DoctorRunner) checkRepo(ctx context.Context) {
	coordinator := d.RT.Config.Hosts[d.RT.Config.Project.Coordinator]
	target, targetErr := d.RT.ResolveOperatorTarget(ctx, coordinator.SSH, coordinator.HostKey)
	if targetErr != nil {
		d.Fail("restic-repo", fmt.Sprintf("coordinator SSH target unavailable: %v", targetErr))
		return
	}
	dir := provision.HostDir(d.RT.Config.Project.Name, d.RT.EnvName)
	command := fmt.Sprintf("%s --config %s --env %s --env-file %s --json --read-only repo-probe",
		sshx.ShellQuote(provision.FudgeBinaryPath()), sshx.ShellQuote(dir+"/fudge.toml"), sshx.ShellQuote(d.RT.EnvName), sshx.ShellQuote(dir+"/fudge.env"))
	if d.RT.IsLiveTarget() {
		command += fmt.Sprintf(" --source-project %s --source-env %s",
			sshx.ShellQuote(d.RT.SourceProject), sshx.ShellQuote(d.RT.SourceEnv))
	}
	result, err := d.RT.SSH.Run(ctx, target, command, nil)
	if err != nil || result.ExitCode != 0 {
		d.Fail("restic-repo", "restic repository missing or inaccessible")
	} else {
		d.ok("restic-repo", "restic repository accessible")
	}
}

func (d *DoctorRunner) checkResticLocks(ctx context.Context) {
	store := d.RT.Store
	if store == nil {
		d.warn("restic-locks", "S3 state store unavailable; cannot inspect restic locks")
		return
	}
	keys, err := store.List(ctx, "restic/locks/")
	if err != nil {
		d.Fail("restic-locks", fmt.Sprintf("list restic locks: %v", err))
		return
	}
	count := 0
	for _, key := range keys {
		if strings.HasPrefix(key, "restic/locks/") && !strings.HasSuffix(key, "/") {
			count++
		}
	}
	if count == 0 {
		d.ok("restic-locks", "no stale restic locks present")
		return
	}
	d.warn("restic-locks", fmt.Sprintf("%d restic lock object(s) present under restic/locks/; if no operation is active, clear them with the next leased backup or prune (restic unlock)", count))
}

func (d *DoctorRunner) CheckConditionalWrite(ctx context.Context) {
	probeStore := d.RT.StateStore()
	if probeStore == nil {
		d.conditionalWriteOK = false
		d.Fail("s3-conditional-write", "S3 store unavailable")
		return
	}
	probeID := s3store.NewRunID(time.Now().UTC()) + "-" + fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	if err := probeStore.ProbeConditionalWrite(ctx, s3store.ProbeKey(probeID)); err != nil {
		d.conditionalWriteOK = false
		d.Fail("s3-conditional-write", err.Error())
		return
	}
	d.conditionalWriteOK = true
	d.ok("s3-conditional-write", "S3 conditional writes supported")
}

func (d *DoctorRunner) checkEvidence(ctx context.Context) {
	d.CheckRunRecords(ctx)
	d.CheckDrillMarkers(ctx)
	d.CheckPruneState(ctx)
	d.checkPendingDrill(ctx)
}

func (d *DoctorRunner) CheckRunRecords(ctx context.Context) {
	entries, err := s3store.ListRunRecordsWithHistorical(ctx, d.RT.Store, d.RT.PublicKey, d.RT.TrustedPublicKeys, d.RT.HistoricalKeys)
	if err != nil {
		d.Fail("run-records", err.Error())
		return
	}
	invalid := 0
	for _, entry := range entries {
		if !entry.Valid {
			invalid++
		}
	}
	if invalid > 0 {
		d.Fail("run-records", fmt.Sprintf("%d invalid run record(s)", invalid))
		return
	}
	latestCommittedIndex := -1
	for index, entry := range entries {
		if entry.Valid && entry.Record.Status == s3store.RunStatusCommitted {
			latestCommittedIndex = index
			break
		}
	}
	d.ok("run-records", fmt.Sprintf("%d signed run record(s) valid", len(entries)))
	for index, entry := range entries {
		if latestCommittedIndex >= 0 && index >= latestCommittedIndex {
			break
		}
		if entry.Valid && entry.Record.Status == s3store.RunStatusFailed {
			d.warn("run-records-newer", fmt.Sprintf("newer failed run record %s: %s", entry.RunID, entry.Record.Error))
		}
	}
}

func (d *DoctorRunner) checkBackupFreshness(ctx context.Context) {
	if d.RT.IsLiveTarget() {
		return
	}
	entries, err := s3store.ListRunRecordsWithHistorical(ctx, d.RT.Store, d.RT.PublicKey, d.RT.TrustedPublicKeys, d.RT.HistoricalKeys)
	if err != nil {
		d.Fail("backup-freshness", err.Error())
		return
	}
	latest := core.LatestValidCommittedRun(entries)
	if latest == nil {
		d.Fail("backup-freshness", "no committed backup run found")
		return
	}
	lastBackup, parseErr := backupRecordTime(latest.Record)
	if parseErr != nil {
		d.Fail("backup-freshness", fmt.Sprintf("latest committed run %s has no parseable timestamp: %v", latest.Record.RunID, parseErr))
		return
	}
	interval := 24 * time.Hour
	if schedule, scheduleErr := config.ParseSchedule(d.RT.Config.Project.Schedule); scheduleErr == nil {
		interval = schedule.Interval
	}
	deadline := interval + time.Hour
	age := time.Since(lastBackup)
	if age > deadline {
		d.Fail("backup-freshness", fmt.Sprintf("latest committed backup %s at %s is older than schedule %s + 1h grace", latest.Record.RunID, latest.Record.StartedAt, d.RT.Config.Project.Schedule))
		return
	}
	d.ok("backup-freshness", fmt.Sprintf("latest committed backup %s is fresh (%s old)", latest.Record.RunID, age.Round(time.Second)))
}

func backupRecordTime(record s3store.RunRecord) (time.Time, error) {
	for _, value := range []string{record.StartedAt, record.FinishedAt} {
		if strings.TrimSpace(value) == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return time.Time{}, err
		}
		return parsed.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("missing started_at/finished_at")
}

func (d *DoctorRunner) CheckDrillMarkers(ctx context.Context) {
	for _, kind := range []string{"offline", "live"} {
		if _, _, err := s3store.LoadDrillMarkerWithHistorical(ctx, d.RT.Store, d.RT.PublicKey, d.RT.TrustedPublicKeys, d.RT.HistoricalKeys, kind); err != nil && !core.IsNotFound(err) {
			d.Fail("drill-marker-"+kind, err.Error())
		}
		archives, err := d.RT.Store.List(ctx, "drills/"+kind+"/archive/")
		if err != nil {
			d.Fail("drill-marker-"+kind+"-archive", err.Error())
			continue
		}
		if len(archives) > 0 {
			d.warn("drill-marker-"+kind+"-archive", fmt.Sprintf("%d malformed/invalid %s drill marker archive(s) present", len(archives), kind))
		}
	}
}

func (d *DoctorRunner) CheckPruneState(ctx context.Context) {
	if d.RT.IsLiveTarget() {
		d.Info("prune-state", "skipped for live-target runtime: production state/ is not readable by live-target credentials")
		return
	}
	keys := append([]ed25519.PublicKey{d.RT.PublicKey}, d.RT.TrustedPublicKeys...)
	pruneState, err := s3store.LoadPruneStateSignedWithHistorical(ctx, d.RT.Store, keys, d.RT.HistoricalKeys)
	if err != nil {
		d.Fail("prune-state", err.Error())
		return
	}
	if pruneState == nil {
		return
	}
	if pruneState.Status == "failed" {
		message := "last prune failed: " + pruneState.Error
		if pruneState.ExitCode != 0 {
			message = fmt.Sprintf("last prune failed (exit %d): %s", pruneState.ExitCode, pruneState.Error)
		}
		d.Fail("prune-state", message)
		return
	}
	if len(pruneState.OrphanSnapshots) > 0 {
		d.warn("prune-state", fmt.Sprintf("%d orphan snapshot(s) reported", len(pruneState.OrphanSnapshots)))
	}
}

func (d *DoctorRunner) checkPendingDrill(ctx context.Context) {
	pendingStore := d.RT.StateStore()
	liveStore, liveErr := d.RT.LiveStateStore(ctx)
	if liveErr != nil {
		d.Fail("pending-drill", "live control store: "+liveErr.Error())
		return
	}
	if liveStore != nil {
		pendingStore = liveStore
	}
	pending, err := s3store.LoadPendingDrillResult(ctx, pendingStore)
	if err != nil {
		d.Fail("pending-drill", err.Error())
		return
	}
	if pending != nil {
		d.warn("pending-drill", fmt.Sprintf("live drill result is pending marker reconciliation (attempt=%s run=%s context=%s expires=%s)", pending.AttemptID, pending.RequestedRunID, pending.LiveContext, pending.ExpiresAt))
	}
}

func (d *DoctorRunner) checkState(ctx context.Context) {
	lease, leaseNow := d.loadAndReportLease(ctx)
	StateStore := d.RT.StateStore()
	state, err := d.RT.LoadQuiesceState(ctx, StateStore)
	if err != nil {
		d.Fail("quiesce-state", err.Error())
		return
	}
	status, message := classifyDoctorQuiesceState(state, d.RT.Config.UncloudContext, lease, leaseNow)
	status, message, ok := d.combineLiveQuiesceState(ctx, StateStore, status, message)
	if !ok {
		return
	}
	d.staleQuiesce = status == "failure" || status == "warning"
	d.reportQuiesceStatus(status, message)
}

func (d *DoctorRunner) loadAndReportLease(ctx context.Context) (*s3store.LeaseInfo, time.Time) {
	LeaseStore := d.RT.LeaseStore()
	if LeaseStore == nil {
		return nil, time.Time{}
	}
	lease, _, err := s3store.LoadLease(ctx, LeaseStore)
	if err != nil {
		d.Fail("lease", err.Error())
		return nil, time.Time{}
	}
	now, err := LeaseStore.Now(ctx)
	if err != nil {
		d.Fail("lease", "server time: "+err.Error())
		d.reportLeaseState(lease, time.Time{})
		return lease, time.Time{}
	}
	if lease != nil {
		d.leasePresent = true
		if age, ok := leaseRecordAge(lease, now); ok {
			d.leaseAge = age
		}
	}
	d.reportLeaseState(lease, now)
	return lease, now
}

func leaseRecordAge(lease *s3store.LeaseInfo, now time.Time) (time.Duration, bool) {
	if lease == nil {
		return 0, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for _, value := range []string{lease.AcquiredAt, lease.HeartbeatAt} {
		if strings.TrimSpace(value) == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			continue
		}
		age := now.Sub(parsed)
		if age < 0 {
			age = 0
		}
		return age, true
	}
	return 0, true
}

func (d *DoctorRunner) reportLeaseState(lease *s3store.LeaseInfo, now time.Time) {
	if lease == nil {
		return
	}
	expires, parseErr := time.Parse(time.RFC3339Nano, lease.ExpiresAt)
	switch {
	case parseErr != nil:
		d.Fail("lease", fmt.Sprintf("lease expires_at %q is invalid: %v", lease.ExpiresAt, parseErr))
	case !now.IsZero() && !expires.After(now):
		d.warn("lease", fmt.Sprintf("stale expired lease held by %s (run %s)", lease.Owner, lease.RunID))
	default:
		d.Info("lease", fmt.Sprintf("active lease held by %s (run %s) until %s", lease.Owner, lease.RunID, lease.ExpiresAt))
	}
}

func (d *DoctorRunner) combineLiveQuiesceState(ctx context.Context, StateStore *s3store.Store, status, message string) (string, string, bool) {
	liveStore, err := d.RT.LiveStateStore(ctx)
	if err != nil {
		d.Fail("quiesce-state", "live control store: "+err.Error())
		return status, message, false
	}
	if liveStore == nil || liveStore == StateStore {
		return status, message, true
	}
	liveState, err := d.RT.LoadQuiesceState(ctx, liveStore)
	if err != nil {
		d.Fail("quiesce-state", "live quiesce state: "+err.Error())
		return status, message, false
	}
	liveLease, _, err := s3store.LoadLease(ctx, liveStore)
	if err != nil {
		d.Fail("quiesce-state", "live lease: "+err.Error())
		return status, message, false
	}
	liveNow, err := liveStore.Now(ctx)
	if err != nil {
		d.Fail("quiesce-state", "live server time: "+err.Error())
		return status, message, false
	}
	liveStatus, liveMessage := classifyDoctorQuiesceState(liveState, d.liveQuiesceContext(), liveLease, liveNow)
	if liveStatus == "failure" || (liveStatus == "ok" && status == "ok" && liveState != nil && liveState.Phase != s3store.PhaseComplete) {
		return liveStatus, "live " + liveMessage, true
	}
	return status, message, true
}

func (d *DoctorRunner) reportQuiesceStatus(status, message string) {
	switch status {
	case "failure":
		d.Fail("quiesce-state", message)
	case "ok":
		d.ok("quiesce-state", message)
	default:
		d.warn("quiesce-state", message)
	}
}

func (d *DoctorRunner) liveQuiesceContext() string {
	liveContext := d.RT.Config.Drill.LiveContext
	if liveContext == "" {
		return d.RT.Config.UncloudContext
	}
	if _, liveCfg, err := config.FindLiveTargetEnvWithOptions(d.RT.ConfigPath, liveContext, d.RT.LiveTargetLoadOptions()); err == nil && liveCfg.UncloudContext != "" {
		return liveCfg.UncloudContext
	}
	return liveContext
}

func classifyDoctorQuiesceState(state *s3store.QuiesceState, runnerContext string, lease *s3store.LeaseInfo, now time.Time) (string, string) {
	action, reason := s3store.ClassifyStaleStateFor(state, runnerContext, lease, now)
	switch action {
	case s3store.StaleNone:
		if state != nil && state.Phase != s3store.PhaseComplete {
			return "ok", fmt.Sprintf("active %s operation (run %s, phase %s) owned by %s", state.Operation, state.RunID, state.Phase, state.Owner)
		}
		return "ok", "no stale quiesce state"
	case s3store.StaleCleanupStart:
		return "failure", "stale quiesce state requires next-run cleanup: " + reason
	case s3store.StaleFailClosed:
		return "failure", "stale quiesce state requires operator action: " + reason
	default:
		return "ok", "no stale quiesce state"
	}
}

func (d *DoctorRunner) CheckHealthchecks(ctx context.Context) {
	if d.RT.IsLiveTarget() {
		d.Info("healthchecks", "skipped for live-target runtime: production healthchecks are managed from the source environment")
		return
	}
	apiKey := ""
	if d.RT.Secrets != nil {
		apiKey, _ = d.RT.Secrets.Get("HEALTHCHECKS_API_KEY")
	}
	if apiKey == "" {
		apiKey = os.Getenv("HEALTHCHECKS_API_KEY")
	}
	if apiKey == "" {
		d.Info("healthchecks", "Healthchecks disabled: HEALTHCHECKS_API_KEY not set")
		return
	}
	if !HealthchecksPingConfigured(d.RT) {
		d.warn("healthchecks", "HEALTHCHECKS_API_KEY is set but no ping key or ping URLs are configured; pings will no-op")
	}
	if d.RT.Health == nil {
		d.warn("healthchecks", "healthchecks client unavailable")
		return
	}
	specs, err := provision.DeriveChecks(d.RT.Config, d.RT.EnvName)
	if err != nil {
		d.Fail("healthchecks", err.Error())
		return
	}
	checks, err := d.RT.Health.ListChecks(ctx)
	if err != nil {
		d.Fail("healthchecks", err.Error())
		return
	}
	bySlug := map[string]int{}
	for index, check := range checks {
		bySlug[check.Slug] = index
	}
	for _, spec := range specs {
		d.checkHealthcheckSpec(spec, checks, bySlug, healthcheckCadenceDisabled(d.RT.Config, spec.Kind))
	}
}

func healthcheckCadenceDisabled(cfg *config.Config, kind string) bool {
	if cfg == nil {
		return false
	}
	switch kind {
	case "offline-drill":
		return cfg.Drill.OfflineEvery == "off"
	case "live-drill":
		return cfg.Drill.LiveEvery == "off"
	default:
		return false
	}
}

func (d *DoctorRunner) checkHealthcheckSpec(spec provision.CheckSpec, checks []healthchecks.Check, bySlug map[string]int, disabled bool) {
	index, ok := bySlug[spec.Slug]
	if !ok {
		d.Fail("healthcheck-"+spec.Kind, "check missing: "+spec.Slug)
		return
	}
	check := checks[index]
	if check.Timeout != int(spec.Period.Seconds()) || check.Grace != int(spec.Grace.Seconds()) {
		d.Fail("healthcheck-"+spec.Kind, fmt.Sprintf("check %s timeout/grace mismatch", spec.Slug))
		return
	}
	if check.Status == "down" || check.LastPing == "" {
		if disabled {
			d.Info("healthcheck-"+spec.Kind, fmt.Sprintf("check %s cadence disabled (365-day sentinel never pinged); last_ping=%q", spec.Slug, check.LastPing))
			return
		}
		d.warn("healthcheck-"+spec.Kind, fmt.Sprintf("check %s status=%s last_ping=%s", spec.Slug, check.Status, check.LastPing))
		return
	}
	lastPing, parseErr := parseHealthchecksTime(check.LastPing)
	if parseErr != nil {
		d.warn("healthcheck-"+spec.Kind, fmt.Sprintf("check %s last_ping %q is unparseable", spec.Slug, check.LastPing))
		return
	}
	age := time.Since(lastPing)
	if age > spec.Period+spec.Grace {
		d.warn("healthcheck-"+spec.Kind, fmt.Sprintf("check %s last_ping is stale (%s old); last_ping=%s", spec.Slug, age.Round(time.Second), check.LastPing))
		return
	}
	d.ok("healthcheck-"+spec.Kind, fmt.Sprintf("check %s matches schedule; fresh last_ping=%s (%s old)", spec.Slug, check.LastPing, age.Round(time.Second)))
}

func HealthchecksPingConfigured(rt *Runtime) bool {
	if rt == nil {
		return false
	}
	pingKey := ""
	if rt.Secrets != nil {
		pingKey, _ = rt.Secrets.Get("HEALTHCHECKS_PING_KEY")
	}
	if pingKey == "" {
		pingKey = os.Getenv("HEALTHCHECKS_PING_KEY")
	}
	if pingKey != "" {
		return true
	}
	for _, url := range rt.PingURLs {
		if strings.TrimSpace(url) != "" {
			return true
		}
	}
	return false
}

func parseHealthchecksTime(value string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02T15:04:05+00:00"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported healthchecks timestamp %q", value)
}

func (d *DoctorRunner) CheckDrillSLA(ctx context.Context) {
	if d.RT.IsLiveTarget() {
		d.Info("drill-sla", "skipped for live-target runtime: production drill markers are checked from the source environment")
		return
	}
	now := time.Now().UTC()
	grace, err := config.ParseDuration(d.RT.Config.Drill.Grace)
	if err != nil {
		grace = 24 * time.Hour
	}
	cases := []struct {
		kind       string
		cadence    string
		markerKind string
	}{
		{"offline", d.RT.Config.Drill.OfflineEvery, "offline"},
		{"live", d.RT.Config.Drill.LiveEvery, "live"},
	}
	for _, item := range cases {
		d.evaluateDrillSLA(ctx, item.kind, item.cadence, item.markerKind, now, grace)
	}
}

func (d *DoctorRunner) evaluateDrillSLA(ctx context.Context, kind, cadence, markerKind string, now time.Time, grace time.Duration) {
	period, enabled, parseErr := config.ParseCadence(cadence)
	if parseErr != nil {
		d.Fail("drill-sla-"+kind, parseErr.Error())
		return
	}
	if !enabled {
		d.Info("drill-sla-"+kind, "drill cadence disabled")
		if d.metricsEnabled() {
			d.recordDrillMarkerAge(ctx, kind, now)
		}
		return
	}
	marker, _, markerErr := s3store.LoadDrillMarkerWithHistorical(ctx, d.RT.Store, d.RT.PublicKey, d.RT.TrustedPublicKeys, d.RT.HistoricalKeys, markerKind)
	if markerErr != nil {
		if core.IsNotFound(markerErr) {
			d.Fail("drill-sla-"+kind, "no drill marker found")
		} else {
			d.Fail("drill-sla-"+kind, markerErr.Error())
		}
		return
	}
	if marker.LastSuccess == nil {
		d.Fail("drill-sla-"+kind, "no successful drill recorded")
		return
	}
	lastSuccess, parseTimeErr := time.Parse(time.RFC3339, marker.LastSuccess.Timestamp)
	if parseTimeErr != nil {
		d.Fail("drill-sla-"+kind, "invalid last_success timestamp")
		return
	}
	d.setDrillAge(kind, now.Sub(lastSuccess))
	if now.After(lastSuccess.Add(period + grace)) {
		d.Fail("drill-sla-"+kind, fmt.Sprintf("%s drill overdue (last success %s)", kind, marker.LastSuccess.Timestamp))
	} else {
		d.ok("drill-sla-"+kind, fmt.Sprintf("%s drill within SLA (last success %s)", kind, marker.LastSuccess.Timestamp))
	}
}

func (d *DoctorRunner) metricsEnabled() bool {
	return d.RT != nil && d.RT.Config != nil && strings.TrimSpace(d.RT.Config.Metrics.Textfile) != ""
}

func (d *DoctorRunner) recordDrillMarkerAge(ctx context.Context, kind string, now time.Time) {
	marker, _, err := s3store.LoadDrillMarkerWithHistorical(ctx, d.RT.Store, d.RT.PublicKey, d.RT.TrustedPublicKeys, d.RT.HistoricalKeys, kind)
	if err != nil || marker == nil || marker.LastSuccess == nil {
		return
	}
	lastSuccess, err := time.Parse(time.RFC3339, marker.LastSuccess.Timestamp)
	if err != nil {
		return
	}
	d.setDrillAge(kind, now.Sub(lastSuccess))
}

func (d *DoctorRunner) setDrillAge(kind string, age time.Duration) {
	if age < 0 {
		age = 0
	}
	value := age
	switch kind {
	case "offline":
		d.offlineDrillAge = &value
	case "live":
		d.liveDrillAge = &value
	}
}

func (d *DoctorRunner) writeMetrics() {
	if !d.metricsEnabled() {
		return
	}
	sample := metrics.StateSample{
		LeasePresent:    d.leasePresent,
		LeaseAge:        d.leaseAge,
		StaleQuiesce:    d.staleQuiesce,
		OfflineDrillAge: d.offlineDrillAge,
		LiveDrillAge:    d.liveDrillAge,
	}
	if err := metrics.WriteStateTextfile(d.RT.Config.Metrics.Textfile, sample); err != nil {
		d.RT.Logf("warning: write metrics textfile %s: %v", d.RT.Config.Metrics.Textfile, err)
	}
}
