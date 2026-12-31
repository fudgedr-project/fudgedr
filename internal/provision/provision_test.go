package provision

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/healthchecks"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
	"golang.org/x/crypto/ssh"
)

func testCoordinatorPublicKey(t *testing.T, comment string) string {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := ssh.NewPublicKey(privateKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(publicKey)))
	if comment != "" {
		line += " " + comment
	}
	return line
}

func baseConfig() *config.Config {
	return &config.Config{
		Schema:  1,
		Project: config.ProjectConfig{Name: "nextcloud", Coordinator: "host-a", Schedule: "daily 02:00"},
		Drill: config.DrillConfig{
			Host: "root@drill", LiveContext: "staging", OfflineEvery: "30d", LiveEvery: "90d", Grace: "24h",
		},
		Healthchecks: config.HealthchecksConfig{},
		Hosts: map[string]config.HostConfig{
			"host-a": {SSH: "root@a"}, "host-b": {SSH: "root@b"},
		},
	}
}

// Spec: PROV-017
func TestSystemdTemplates(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	envKey := config.EnvKey("nextcloud", "production")
	service, err := RenderServiceUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Type=oneshot", "TimeoutStartSec=65min", "KillMode=control-group",
		"UMask=0077", "NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectHome=read-only", "CapabilityBoundingSet=",
		`EnvironmentFile="/etc/fudge/` + envKey + `/fudge.env"`,
		"ExecStartPre=",
		`ExecStart="/usr/local/bin/fudge" --config "/etc/fudge/` + envKey + `/fudge.toml" --env "production" --env-file "/etc/fudge/` + envKey + `/fudge.env" backup`,
	} {
		if !strings.Contains(service, want) {
			t.Errorf("service unit missing %q:\n%s", want, service)
		}
	}
	if strings.Contains(service, "ExecCondition") {
		t.Error("service unit must not use ExecCondition readiness gate")
	}
	serviceName, timerName := UnitNames("nextcloud", "production")
	timer, err := RenderTimerUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"OnCalendar=*-*-* 02:00:00", "Persistent=true", "RandomizedDelaySec=5m",
		"Unit=" + serviceName,
	} {
		if !strings.Contains(timer, want) {
			t.Errorf("timer unit missing %q:\n%s", want, timer)
		}
	}
	if !strings.Contains(TimerReloadCommand("nextcloud", "production"), "daemon-reload") {
		t.Error("timer reload command missing daemon-reload")
	}
	if timerName != strings.TrimSuffix(serviceName, ".service")+".timer" {
		t.Fatalf("timer name %q does not match service name %q", timerName, serviceName)
	}
}

func TestUnitNamesCollisionFreeAndLegacy(t *testing.T) {
	t.Parallel()
	firstService, firstTimer := UnitNames("a-b", "c")
	secondService, secondTimer := UnitNames("a", "b-c")
	if firstService == secondService || firstTimer == secondTimer {
		t.Fatalf("scoped unit names collide: %q/%q vs %q/%q", firstService, firstTimer, secondService, secondTimer)
	}
	sum := sha256.Sum256([]byte("nextcloud\x00production"))
	expected := "fudge-" + hex.EncodeToString(sum[:8])
	if service, timer := UnitNames("nextcloud", "production"); service != expected+".service" || timer != expected+".timer" {
		t.Fatalf("UnitNames = %q, %q; want %s.service/.timer", service, timer, expected)
	}
	if service, timer := LegacyUnitNames("a-b", "c"); service != "fudge-a-b-c.service" || timer != "fudge-a-b-c.timer" {
		t.Fatalf("LegacyUnitNames = %q, %q", service, timer)
	}
	if service, _ := UnitNames("a-b", "c"); service == "fudge-a-b-c.service" {
		t.Fatalf("scoped unit name must not equal legacy name %q", service)
	}
}

// Spec: PROV-012
func TestSystemdQuotingAndNameValidation(t *testing.T) {
	t.Parallel()
	if got := systemdQuote(`/etc/a%b"c\d`); got != `"/etc/a%%b\"c\\d"` {
		t.Fatalf("systemdQuote = %q", got)
	}
	_, timerName := UnitNames("nextcloud", "production")
	reload := TimerReloadCommand("nextcloud", "production")
	for _, want := range []string{
		"systemctl enable '" + timerName + "'",
		"systemctl restart '" + timerName + "'",
		"systemctl start '" + timerName + "'",
		"systemctl is-enabled '" + timerName + "'",
		"systemctl is-active '" + timerName + "'",
	} {
		if !strings.Contains(reload, want) {
			t.Errorf("reload command missing %q: %s", want, reload)
		}
	}
	serviceName, timerName := UnitNames("nextcloud", "production")
	remove := TimerRemoveCommand("nextcloud", "production")
	for _, want := range []string{
		"systemctl disable --now '" + timerName + "'",
		"rm -f '/etc/systemd/system/" + timerName + "' '/etc/systemd/system/" + serviceName + "'",
	} {
		if !strings.Contains(remove, want) {
			t.Errorf("remove command missing %q: %s", want, remove)
		}
	}
	if strings.Contains(remove, "|| true") {
		t.Errorf("remove command must not mask systemctl disable errors: %s", remove)
	}
	cfg := baseConfig()
	cfg.Project.Name = "bad name"
	if _, err := RenderServiceUnit(cfg, "production"); err == nil {
		t.Fatal("expected invalid project name rejection")
	}
	cfg = baseConfig()
	if _, err := RenderServiceUnit(cfg, "../prod"); err == nil {
		t.Fatal("expected invalid env name rejection")
	}
}

// Spec: COORD-006, COORD-008
func TestMachineIPv4DerivesFirstHostOfAnyIPv4Slash24(t *testing.T) {
	t.Parallel()
	machine := UCMachine{Name: "m"}
	for subnet, want := range map[string]string{
		"10.210.7.0/24":    "10.210.7.1",
		"192.168.42.99/24": "192.168.42.1",
		"172.16.0.0/24":    "172.16.0.1",
	} {
		machine.Network.Subnet = subnet
		addr, err := machine.MachineIPv4()
		if err != nil || addr.String() != want {
			t.Errorf("MachineIPv4(%q) = %v, %v; want %s", subnet, addr, err, want)
		}
	}
	for _, subnet := range []string{"10.210.7.0/16", "10.210.7.0/25", "192.168.42.0/23", "fd00::/64", "::ffff:10.210.7.0/120", "", "bad", "192.168.42.0/33"} {
		machine.Network.Subnet = subnet
		if _, err := machine.MachineIPv4(); err == nil {
			t.Errorf("subnet %q expected rejection", subnet)
		}
	}
}

// Spec: PROV-001, PROV-005, PROV-007
func TestCheckHostCapabilitiesRequiresLinuxAndOperationalSystemd(t *testing.T) {
	t.Parallel()
	target := sshx.Target{SSH: "root@host"}
	okRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `case "$last" in
  "uname -s") echo Linux ;;
  "test -d /run/systemd/system && command -v systemctl >/dev/null 2>&1") exit 0 ;;
  *) echo "unexpected: $last" >&2; exit 99 ;;
esac`)
	if err := CheckHostCapabilities(context.Background(), okRunner, target, "host-a"); err != nil {
		t.Fatalf("Linux+systemd rejected: %v", err)
	}
	nonLinux := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `case "$last" in
  "uname -s") echo Darwin ;;
  *) echo "unexpected: $last" >&2; exit 99 ;;
esac`)
	if err := CheckHostCapabilities(context.Background(), nonLinux, target, "host-a"); err == nil || !strings.Contains(err.Error(), "want Linux") {
		t.Fatalf("non-Linux kernel accepted: %v", err)
	}
	noSystemd := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `case "$last" in
  "uname -s") echo Linux ;;
  "test -d /run/systemd/system && command -v systemctl >/dev/null 2>&1") exit 1 ;;
  *) echo "unexpected: $last" >&2; exit 99 ;;
esac`)
	if err := CheckHostCapabilities(context.Background(), noSystemd, target, "host-a"); err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Fatalf("missing systemd accepted: %v", err)
	}
	unameFailed := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo "uname failed" >&2; exit 1`)
	if err := CheckHostCapabilities(context.Background(), unameFailed, target, "host-a"); err == nil || !strings.Contains(err.Error(), "kernel probe failed") {
		t.Fatalf("uname failure accepted: %v", err)
	}
}

// Spec: PROV-001
func TestPreflightHostRejectsMissingCapabilities(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	nonLinux := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `case "$last" in
  "id -u") echo 0 ;;
  "uname -s") echo Darwin ;;
  *) echo "unexpected: $last" >&2; exit 99 ;;
esac`)
	if _, err := PreflightHost(context.Background(), nonLinux, cfg, "host-a", "root@a", "coordinator"); err == nil || !strings.Contains(err.Error(), "want Linux") {
		t.Fatalf("preflight accepted non-Linux host: %v", err)
	}
	noSystemd := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `case "$last" in
  "id -u") echo 0 ;;
  "uname -s") echo Linux ;;
  "test -d /run/systemd/system && command -v systemctl >/dev/null 2>&1") exit 1 ;;
  *) echo "unexpected: $last" >&2; exit 99 ;;
esac`)
	if _, err := PreflightHost(context.Background(), noSystemd, cfg, "host-a", "root@a", "coordinator"); err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Fatalf("preflight accepted host without systemd: %v", err)
	}
}

func TestVerifyRemoteBinaryVersion(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `case "$last" in
  *"--version"*) echo "fudge 1.2.3" ;;
  *" version"*) echo "restic 0.17.3 compiled with go1.23" ;;
  *) echo "unexpected: $last" >&2; exit 9 ;;
esac`)
	target := sshx.Target{SSH: "root@host"}
	if err := verifyRemoteBinaryVersion(context.Background(), runner, target, "/usr/local/bin/fudge", "fudge", "v1.2.3"); err != nil {
		t.Fatalf("fudge version match failed: %v", err)
	}
	if err := verifyRemoteBinaryVersion(context.Background(), runner, target, "/usr/local/bin/restic", "restic", "0.17.3"); err != nil {
		t.Fatalf("restic version match failed: %v", err)
	}
	if err := verifyRemoteBinaryVersion(context.Background(), runner, target, "/usr/local/bin/fudge", "fudge", "9.9.9"); err == nil || !strings.Contains(err.Error(), "version mismatch") {
		t.Fatalf("expected version mismatch, got %v", err)
	}
	if err := verifyRemoteBinaryVersion(context.Background(), runner, target, "/usr/local/bin/fudge", "fudge", ""); err == nil {
		t.Fatal("empty configured version must fail closed")
	}
}

func TestEnsureSharedDirectoryDoesNotChmod(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `echo "755 root:root"`)
	if err := ensureSharedDirectory(context.Background(), runner, sshx.Target{SSH: "root@host"}, "/usr/local/bin"); err != nil {
		t.Fatal(err)
	}
	log := readLog(t, logPath)
	if !strings.Contains(log, "mkdir -p") || !strings.Contains(log, "/usr/local/bin") {
		t.Fatalf("expected mkdir -p command, got %s", log)
	}
	if strings.Contains(log, "chmod") || strings.Contains(log, "install -d") {
		t.Fatalf("shared directory command must not change mode: %s", log)
	}
}

func TestEnsureSharedDirectoryRejectsUntrustedDirectories(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		output string
		want   string
	}{
		{name: "non-root owner", output: "755 user:user", want: "owned by root:root"},
		{name: "group writable", output: "775 root:root", want: "group- or world-writable"},
		{name: "world writable", output: "777 root:root", want: "group- or world-writable"},
		{name: "missing stat output", output: "", want: "unexpected stat output"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), "printf '%s\\n' "+sshx.ShellQuote(tc.output))
			err := ensureSharedDirectory(context.Background(), runner, sshx.Target{SSH: "root@host"}, "/etc/systemd/system")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ensureSharedDirectory error = %v, want %q", err, tc.want)
			}
		})
	}
	symlinkRunner := fakeSSH(t, filepath.Join(t.TempDir(), "symlink.log"), `echo "shared directory must not be a symlink" >&2; exit 44`)
	if err := ensureSharedDirectory(context.Background(), symlinkRunner, sshx.Target{SSH: "root@host"}, "/usr/local/bin"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink shared directory accepted: %v", err)
	}
}

func TestRemoteSHA256AndMetadataRejectSymlinks(t *testing.T) {
	t.Parallel()
	shaLog := filepath.Join(t.TempDir(), "sha.log")
	shaRunner := fakeSSH(t, shaLog, `echo "refusing symlink" >&2; exit 44`)
	if _, err := RemoteSHA256(context.Background(), shaRunner, sshx.Target{SSH: "root@host"}, "/etc/fudge/p-e/fudge.env"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("RemoteSHA256 accepted symlink: %v", err)
	}
	if log := readLog(t, shaLog); !strings.Contains(log, "[ -L ") {
		t.Fatalf("RemoteSHA256 script missing symlink guard:\n%s", log)
	}
	metaLog := filepath.Join(t.TempDir(), "meta.log")
	metaRunner := fakeSSH(t, metaLog, `echo "refusing symlink" >&2; exit 44`)
	if err := ensureRemoteMetadata(context.Background(), metaRunner, sshx.Target{SSH: "root@host"}, "/etc/fudge/p-e/fudge.env", "0600", "root:root"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("ensureRemoteMetadata accepted symlink: %v", err)
	}
	if log := readLog(t, metaLog); !strings.Contains(log, "[ -L ") {
		t.Fatalf("ensureRemoteMetadata script missing symlink guard:\n%s", log)
	}
}

func TestRoleKeyFallbackWarningsCoverLiveTarget(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.Drill.LiveTarget = true
	warnings := strings.Join(roleKeyFallbackWarnings(cfg, &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "coord"}}), "\n")
	if !strings.Contains(warnings, "live-target restic key") || !strings.Contains(warnings, "differs from the coordinator RESTIC_PASSWORD") {
		t.Fatalf("live-target fallback warning missing: %q", warnings)
	}
	equal := roleKeyFallbackWarnings(cfg, &config.Secrets{Values: map[string]string{
		"RESTIC_PASSWORD":             "coord",
		"RESTIC_PASSWORD_LIVE_TARGET": "coord",
	}})
	if len(equal) == 0 || !strings.Contains(strings.Join(equal, "\n"), "equals RESTIC_PASSWORD") {
		t.Fatalf("live-target equal password warning missing: %v", equal)
	}
}

// Spec: OPS-008
func TestCleanupRemovedEnvChecksSurfacesErrorsAndKeepsStateOnFailure(t *testing.T) {
	t.Parallel()
	var fail atomic.Bool
	var deletes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		stagingSlug := config.EnvKey("nextcloud", "staging") + "-backup"
		stagingTag := HealthcheckTag("nextcloud", "staging")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/checks/":
			fmt.Fprintf(w, `{"checks":[{"slug":%q,"uuid":"uuid-1","tags":%q}]}`, stagingSlug, stagingTag)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v3/checks/uuid-1":
			deletes.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "unexpected", http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := healthchecks.New("api-key", "")
	client.APIBaseURL = server.URL
	client.HTTPClient = server.Client()
	dir := t.TempDir()
	if err := SaveState(dir, &EnvState{Project: "nextcloud", Env: "staging", Hosts: map[string]HostState{}}); err != nil {
		t.Fatal(err)
	}
	statePath := StatePath(dir, "nextcloud", "staging")
	opts := ReconcileOptions{ConfigDir: dir, Config: baseConfig(), EnvName: "production"}
	fail.Store(true)
	if err := cleanupRemovedEnvChecks(context.Background(), opts, client); err == nil {
		t.Fatal("expected cleanup error to surface")
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state file should remain after failed cleanup: %v", err)
	}
	fail.Store(false)
	if err := cleanupRemovedEnvChecks(context.Background(), opts, client); err != nil {
		t.Fatalf("cleanup failed: %v", err)
	}
	if deletes.Load() != 1 {
		t.Fatalf("expected one delete call, got %d", deletes.Load())
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state file should be removed after successful cleanup: %v", err)
	}
}

// Spec: OPS-008
func TestLiveTargetReconcileStillCleansRemovedEnvChecks(t *testing.T) {
	t.Parallel()
	stagingSlug := config.EnvKey("nextcloud", "staging") + "-backup"
	stagingTag := HealthcheckTag("nextcloud", "staging")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/checks/":
			fmt.Fprintf(w, `{"checks":[{"slug":%q,"uuid":"uuid-1","tags":%q}]}`, stagingSlug, stagingTag)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v3/checks/uuid-1":
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "unexpected", http.StatusInternalServerError)
		}
	}))
	defer server.Close()
	client := healthchecks.New("api-key", "")
	client.APIBaseURL = server.URL
	client.HTTPClient = server.Client()
	dir := t.TempDir()
	if err := SaveState(dir, &EnvState{Project: "nextcloud", Env: "staging", Hosts: map[string]HostState{}}); err != nil {
		t.Fatal(err)
	}
	cfg := baseConfig()
	cfg.Drill.LiveTarget = true
	opts := ReconcileOptions{
		ConfigDir: dir, Config: cfg, EnvName: "production",
		Secrets: &config.Secrets{Values: map[string]string{"HEALTHCHECKS_API_KEY": "api-key"}},
	}
	if _, _, err := reconcileHealthchecksWithClient(context.Background(), opts, &EnvState{}, client); err != nil {
		t.Fatalf("live target cleanup failed: %v", err)
	}
	if _, err := os.Stat(StatePath(dir, "nextcloud", "staging")); !os.IsNotExist(err) {
		t.Fatalf("state file should be removed for live target cleanup: %v", err)
	}
}

func TestDeriveChecks(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	specs, err := DeriveChecks(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 3 {
		t.Fatalf("expected 3 specs, got %d", len(specs))
	}
	envKey := config.EnvKey("nextcloud", "production")
	if specs[0].Slug != envKey+"-backup" || specs[0].Period != 24*time.Hour || specs[0].Grace != time.Hour {
		t.Fatalf("backup spec wrong: %+v", specs[0])
	}
	if specs[1].Slug != envKey+"-offline-drill" || specs[1].Period != 30*24*time.Hour || specs[1].Grace != 24*time.Hour {
		t.Fatalf("offline spec wrong: %+v", specs[1])
	}
	if specs[2].Slug != envKey+"-live-drill" || specs[2].Period != 90*24*time.Hour || specs[2].Grace != 24*time.Hour {
		t.Fatalf("live spec wrong: %+v", specs[2])
	}
}

// Spec: CFG-022, OPS-003, OPS-004
func TestDeriveChecksHealthchecksOverrideBackupOnly(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.Healthchecks = config.HealthchecksConfig{Period: "2h", Grace: "15m"}
	cfg.Drill.Grace = "12h"
	specs, err := DeriveChecks(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	if specs[0].Period != 2*time.Hour || specs[0].Grace != 15*time.Minute {
		t.Fatalf("backup override not applied: %+v", specs[0])
	}
	if specs[1].Period != 30*24*time.Hour || specs[1].Grace != 12*time.Hour {
		t.Fatalf("offline drill must derive from drill config: %+v", specs[1])
	}
	if specs[2].Period != 90*24*time.Hour || specs[2].Grace != 12*time.Hour {
		t.Fatalf("live drill must derive from drill config: %+v", specs[2])
	}
	cfg.Drill.OfflineEvery = "off"
	cfg.Drill.LiveEvery = "off"
	specs, err = DeriveChecks(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	if specs[1].Period != 365*24*time.Hour || specs[2].Period != 365*24*time.Hour {
		t.Fatalf("disabled drill sentinel wrong: %+v", specs)
	}
}

func TestStateRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := &EnvState{
		Project: "p", Env: "e", Coordinator: "a",
		Hosts: map[string]HostState{"a": {SSH: "root@a", Role: "coordinator"}},
	}
	if err := SaveState(dir, state); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadState(dir, "p", "e")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Hosts["a"].SSH != "root@a" {
		t.Fatalf("state round trip failed: %+v", loaded)
	}
}

// Spec: PROV-010
func TestWriteLocalStateUsesAtomicTempWithModeAndCleanup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := &EnvState{Project: "p", Env: "e", Hosts: map[string]HostState{"a": {SSH: "root@a"}}}
	if err := writeLocalState(dir, state); err != nil {
		t.Fatalf("writeLocalState: %v", err)
	}
	path := StatePath(dir, "p", "e")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode = %04o, want 0600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("state dir has unexpected entries after write: %v", entries)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeLocalState(dir, state); err == nil {
		t.Fatal("writeLocalState over directory succeeded")
	}
	entries, err = os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("failed write left temp file behind: %v", entries)
	}
}

// fakeSSH writes a fake ssh binary that passes the final argument (the remote
// command) to body, and captures the command plus any stdin in logPath.
func fakeSSH(t *testing.T, logPath, body string) *sshx.Runner {
	t.Helper()
	scriptPath := filepath.Join(t.TempDir(), "fake-ssh")
	script := fmt.Sprintf(`#!/bin/sh
for last; do :; done
raw=$last
case "$last" in
  "sudo -n sh -c "*)
    eval "last=${last#sudo -n sh -c }"
    ;;
esac
case "$last" in
  "timeout --signal=TERM --kill-after=10s "*)
    last=${last#* sh -c }
    eval "last=$last"
    ;;
esac
printf 'RAW: %%s\n' "$raw" >> %s
printf 'CMD: %%s\n' "$last" >> %s
cat >> %s
%s
`, sshx.ShellQuote(logPath), sshx.ShellQuote(logPath), sshx.ShellQuote(logPath), body)
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	hook := func(ctx context.Context, target sshx.Target, command string, stdin []byte, stdoutWriter, stderrWriter io.Writer) (sshx.Result, error) {
		raw := "timeout --signal=TERM --kill-after=10s 1800s sh -c " + sshx.ShellQuote(command)
		if target.Sudo {
			raw = "sudo -n sh -c " + sshx.ShellQuote(raw)
		}
		logFile, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return sshx.Result{}, err
		}
		_, writeErr := fmt.Fprintf(logFile, "RAW: %s\nCMD: %s\n", raw, command)
		if writeErr == nil && len(stdin) > 0 {
			_, writeErr = logFile.Write(stdin)
		}
		closeErr := logFile.Close()
		if writeErr != nil {
			return sshx.Result{}, writeErr
		}
		if closeErr != nil {
			return sshx.Result{}, closeErr
		}
		cmd := exec.CommandContext(ctx, "sh", "-c", body)
		cmd.Env = append(os.Environ(), "last="+command, "raw="+raw)
		if stdin != nil {
			cmd.Stdin = strings.NewReader(string(stdin))
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		result := sshx.Result{RawStdout: stdout.String(), RawStderr: stderr.String()}
		if stdoutWriter != nil {
			_, _ = io.WriteString(stdoutWriter, result.RawStdout)
		}
		if stderrWriter != nil {
			_, _ = io.WriteString(stderrWriter, result.RawStderr)
		}
		if runErr == nil {
			return result, nil
		}
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
			return result, nil
		}
		return result, runErr
	}
	return &sshx.Runner{SSHBinary: scriptPath, RunFunc: hook}
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPreflightHostVerifiesUncloudMachineName(t *testing.T) {
	t.Parallel()
	identityPath := filepath.Join(t.TempDir(), "machine.json")
	if err := os.WriteFile(identityPath, []byte(`{"Name":"host-b"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	body := fmt.Sprintf(`case "$last" in
  "id -u") echo 0 ;;
  "uname -s") echo Linux ;;
  *"/run/systemd/system"*) exit 0 ;;
  *"uname -m"*) echo x86_64 ;;
  *"uncloudd version"*) echo "Version: 0.22.1" ;;
  *"docker version --format"*) echo "29.10.1" ;;
  *"test -S /run/uncloud/api/uncloud.sock"*) exit 0 ;;
  *"machine.json"*) cat %s ;;
  *) echo "unexpected command: $last" >&2; exit 99 ;;
esac`, sshx.ShellQuote(identityPath))
	runner := fakeSSH(t, logPath, body)
	cfg := baseConfig()
	if _, err := PreflightHost(context.Background(), runner, cfg, "host-a", "root@a", "coordinator"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected machine name mismatch error, got %v", err)
	}
	if err := os.WriteFile(identityPath, []byte(`{"Name":"host-a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PreflightHost(context.Background(), runner, cfg, "host-a", "root@a", "coordinator"); err != nil {
		t.Fatalf("matching machine name should pass preflight: %v", err)
	}
	if err := os.Remove(identityPath); err != nil {
		t.Fatal(err)
	}
	if _, err := PreflightHost(context.Background(), runner, cfg, "host-a", "root@a", "coordinator"); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Fatalf("expected missing machine identity error, got %v", err)
	}
}

// Spec: PROV-010
func TestResolveFudgeBinaryRequiresPinUnlessE2E(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "fudge-linux-amd64")
	if err := os.WriteFile(binaryPath, []byte("unpinned-fudge-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	saved := pinnedFudgeSHA256["amd64"]
	pinnedFudgeSHA256["amd64"] = ""
	defer func() { pinnedFudgeSHA256["amd64"] = saved }()
	t.Setenv("FUDGE_FUDGE_BINARY_AMD64", binaryPath)
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", "")
	t.Setenv("FUDGE_VERSION", "1.2.3")
	if testmode.Compiled() {
		if _, err := ResolveFudgeBinary("amd64"); err != nil {
			t.Fatalf("e2e build should allow unpinned fudge binary: %v", err)
		}
	} else if _, err := ResolveFudgeBinary("amd64"); err == nil || !strings.Contains(err.Error(), "not set") {
		t.Fatalf("production build accepted unpinned fudge binary: %v", err)
	}
	if _, err := ResolveFudgeBinaryWithOptions("amd64", BinaryResolveOptions{AllowUnpinned: true}); err != nil {
		t.Fatalf("--allow-unpinned-binary equivalent rejected: %v", err)
	}
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", strings.Repeat("0", 64))
	if _, err := ResolveFudgeBinaryWithOptions("amd64", BinaryResolveOptions{AllowUnpinned: true}); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("--allow-unpinned-binary bypassed explicit pin mismatch: %v", err)
	}
}

func TestResolveBinaryPinnedSHA256(t *testing.T) {
	savedPinned := pinnedFudgeSHA256["amd64"]
	defer func() { pinnedFudgeSHA256["amd64"] = savedPinned }()
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "fudge-linux-amd64")
	data := []byte("fake-fudge-binary")
	if err := os.WriteFile(binaryPath, data, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	t.Setenv("FUDGE_FUDGE_BINARY_AMD64", binaryPath)
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", hexSum)
	t.Setenv("FUDGE_VERSION", "1.2.3")
	artifact, err := ResolveFudgeBinary("amd64")
	if err != nil {
		t.Fatal(err)
	}
	if artifact.SHA256 != hexSum {
		t.Fatalf("artifact hash %s, want %s", artifact.SHA256, hexSum)
	}
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", strings.Repeat("0", 64))
	if _, err := ResolveFudgeBinary("amd64"); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected pinned checksum mismatch, got %v", err)
	}
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", "")
	if testmode.Compiled() {
		artifact, err = ResolveFudgeBinary("amd64")
		if err != nil {
			t.Fatalf("e2e build rejected unpinned fudge binary: %v", err)
		}
		if artifact.SHA256 != hexSum {
			t.Fatalf("e2e default fudge hash %s, want local %s", artifact.SHA256, hexSum)
		}
	} else if _, err := ResolveFudgeBinary("amd64"); err == nil || !strings.Contains(err.Error(), "not set") {
		t.Fatalf("unpinned fudge binary accepted without pin: %v", err)
	}
	artifact, err = ResolveFudgeBinaryWithOptions("amd64", BinaryResolveOptions{AllowUnpinned: true})
	if err != nil {
		t.Fatalf("allow-unpinned fudge binary rejected: %v", err)
	}
	if artifact.SHA256 != hexSum {
		t.Fatalf("allow-unpinned fudge hash %s, want local %s", artifact.SHA256, hexSum)
	}
	pinnedFudgeSHA256["amd64"] = hexSum
	artifact, err = ResolveFudgeBinary("amd64")
	if err != nil || artifact.SHA256 != hexSum {
		t.Fatalf("compiled-in fudge pin rejected: artifact=%+v err=%v", artifact, err)
	}
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", strings.Repeat("0", 64))
	if _, err := ResolveFudgeBinary("amd64"); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("env pin did not override compiled-in pin: %v", err)
	}
	pinnedFudgeSHA256["amd64"] = ""
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", "")
	t.Setenv("FUDGE_VERSION", "")
	artifact, err = ResolveFudgeBinaryWithOptions("amd64", BinaryResolveOptions{AllowUnpinned: true})
	if err != nil {
		t.Fatalf("unset fudge version should default: %v", err)
	}
	if artifact.Version != buildinfo.Version {
		t.Fatalf("default fudge version %q, want %q", artifact.Version, buildinfo.Version)
	}
	pinnedFudgeSHA256["amd64"] = strings.Repeat("a", 64)
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", hexSum)
	warnArtifact, err := ResolveFudgeBinary("amd64")
	if err != nil {
		t.Fatalf("env override with embedded pin rejected: %v", err)
	}
	if warnArtifact.Warning == "" || !strings.Contains(warnArtifact.Warning, "FUDGE_FUDGE_SHA256_AMD64") || !strings.Contains(warnArtifact.Warning, "overrides") {
		t.Fatalf("env override warning = %q, want override warning", warnArtifact.Warning)
	}
	pinnedFudgeSHA256["amd64"] = hexSum
	matchedArtifact, err := ResolveFudgeBinary("amd64")
	if err != nil {
		t.Fatalf("matching env pin rejected: %v", err)
	}
	if matchedArtifact.Warning != "" {
		t.Fatalf("matching env pin produced warning: %q", matchedArtifact.Warning)
	}
	t.Setenv("FUDGE_VERSION", "1.2.3")
	resticPath := filepath.Join(dir, "restic-linux-arm64")
	resticData := []byte("fake-restic-binary")
	if err := os.WriteFile(resticPath, resticData, 0o755); err != nil {
		t.Fatal(err)
	}
	resticSum := sha256.Sum256(resticData)
	resticHex := hex.EncodeToString(resticSum[:])
	t.Setenv("FUDGE_RESTIC_BINARY_ARM64", resticPath)
	t.Setenv("FUDGE_RESTIC_SHA256_ARM64", resticHex)
	t.Setenv("FUDGE_RESTIC_VERSION", "0.17.3")
	if _, err := ResolveResticBinary("arm64"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FUDGE_RESTIC_SHA256_ARM64", "")
	if _, err := ResolveResticBinary("arm64"); err == nil || !strings.Contains(err.Error(), "checksum mismatch") || !strings.Contains(err.Error(), pinnedResticSHA256["arm64"]) {
		t.Fatalf("expected embedded restic checksum mismatch, got %v", err)
	}
	t.Setenv("FUDGE_RESTIC_SHA256_ARM64", resticHex)
	t.Setenv("FUDGE_RESTIC_VERSION", "")
	resticArtifact, err := ResolveResticBinary("arm64")
	if err != nil {
		t.Fatalf("unset restic version should default: %v", err)
	}
	if resticArtifact.Version != PinnedResticVersion {
		t.Fatalf("default restic version %q, want %q", resticArtifact.Version, PinnedResticVersion)
	}
	t.Setenv("FUDGE_RESTIC_VERSION", "0.17.3")
	t.Setenv("FUDGE_RESTIC_SHA256_ARM64", strings.Repeat("1", 64))
	if _, err := ResolveResticBinary("arm64"); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected restic pinned checksum mismatch, got %v", err)
	}
}

// Spec: PROV-006
func TestInstallDockerDeprecated(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.Drill.InstallDocker = true
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "install_docker is deprecated") {
		t.Fatalf("install_docker = true accepted: %v", err)
	}
}

// Spec: PROV-010
func TestAppendBinaryPinWarningsDeduplicates(t *testing.T) {
	t.Parallel()
	result := &ReconcileResult{}
	warning := "FUDGE_FUDGE_SHA256_AMD64 overrides the compiled-in release SHA-256 pin"
	hosts := []reconcileHost{
		{Machine: "a", FudgeArtifact: &BinaryArtifact{Warning: warning}},
		{Machine: "b", FudgeArtifact: &BinaryArtifact{Warning: warning}},
	}
	appendBinaryPinWarnings(result, hosts)
	if len(result.Warnings) != 1 || result.Warnings[0] != warning {
		t.Fatalf("binary warnings = %v, want one deduped warning", result.Warnings)
	}
	appendBinaryPinWarnings(result, hosts)
	if len(result.Warnings) != 1 {
		t.Fatalf("binary warnings duplicated on second append: %v", result.Warnings)
	}
}

// Spec: COORD-007, DRL-001
func TestInitRequiresAllowTOFUWithDrillHostKey(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.Hosts["host-a"] = config.HostConfig{SSH: "root@a", HostKey: "10.210.5.1 ssh-ed25519 AAAA"}
	cfg.Hosts["host-b"] = config.HostConfig{SSH: "root@b", HostKey: "10.210.6.1 ssh-ed25519 AAAA"}
	if err := validateInitTOFU(cfg, true, false); err == nil || !strings.Contains(err.Error(), "drill") || !strings.Contains(err.Error(), "--allow-tofu") {
		t.Fatalf("unpinned drill host_key error = %v", err)
	}
	cfg.Drill.HostKey = "10.210.7.1 ssh-ed25519 AAAA"
	if err := validateInitTOFU(cfg, true, false); err != nil {
		t.Fatalf("pinned drill host_key rejected: %v", err)
	}
	cfg.Drill.HostKey = ""
	cfg.Drill.LiveTarget = true
	if err := validateInitTOFU(cfg, true, false); err != nil {
		t.Fatalf("live-target overlay drill host_key check = %v", err)
	}
}

// Spec: COORD-007
func TestInitRequiresAllowTOFUWhenHostKeysUnset(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	result, err := RunReconcile(context.Background(), ReconcileOptions{
		Mode: "init", Config: cfg, EnvName: "production", ConfigDir: t.TempDir(),
		Secrets: &config.Secrets{Values: map[string]string{}},
	})
	if err == nil || !strings.Contains(err.Error(), "--allow-tofu") || !strings.Contains(err.Error(), "host-a") {
		t.Fatalf("init without --allow-tofu result=%+v err=%v", result, err)
	}
}

// Spec: STO-020
func TestRoleKeyFallbackWarnings(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	warnings := strings.Join(roleKeyFallbackWarnings(cfg, &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "coord"}}), "\n")
	for _, want := range []string{"peer restic key falls back", "RESTIC_PASSWORD_PEER is unset", "drill restic key falls back", "RESTIC_PASSWORD_DRILL is unset"} {
		if !strings.Contains(warnings, want) {
			t.Fatalf("fallback warnings missing %q: %s", want, warnings)
		}
	}
	distinct := &config.Secrets{Values: map[string]string{
		"RESTIC_PASSWORD": "coord", "RESTIC_PASSWORD_PEER": "peer", "RESTIC_PASSWORD_DRILL": "drill",
	}}
	if warnings := roleKeyFallbackWarnings(cfg, distinct); len(warnings) != 0 {
		t.Fatalf("distinct role keys produced warnings: %v", warnings)
	}
}

func TestDockerVersionCompatibilityFloor(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"29.10.1", "29.10.2", "v29.10.9"} {
		if err := checkPinnedDockerVersion("host", version); err != nil {
			t.Fatalf("compatible Docker version %s rejected: %v", version, err)
		}
	}
	for _, version := range []string{"29.11.0", "28.10.1", "29.9.5", "29.10"} {
		if err := checkPinnedDockerVersion("host", version); err == nil || !strings.Contains(err.Error(), "does not match pinned") {
			t.Fatalf("incompatible Docker version %s accepted: %v", version, err)
		}
	}
}

// Spec: PROV-006, PROV-007
func TestCheckDrillDockerRejectsEmptyVersionAndTransportErrors(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	preflight := &HostPreflight{Machine: "drill", Target: sshx.Target{SSH: "root@drill"}}
	emptyRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `exit 0`)
	if err := checkDrillDocker(context.Background(), emptyRunner, cfg, preflight.Target, "drill", preflight); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty docker version accepted: %v", err)
	}
	transportRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo "ssh: connect failed" >&2; exit 255`)
	if err := checkDrillDocker(context.Background(), transportRunner, cfg, preflight.Target, "drill", preflight); err == nil || !strings.Contains(err.Error(), "ssh failed") {
		t.Fatalf("docker ssh transport error accepted: %v", err)
	}
	daemonRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo "Cannot connect to the Docker daemon" >&2; exit 1`)
	if err := checkDrillDocker(context.Background(), daemonRunner, cfg, preflight.Target, "drill", preflight); err == nil || !strings.Contains(err.Error(), "daemon unavailable") {
		t.Fatalf("docker daemon failure accepted: %v", err)
	}
	wrongRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo "27.5.1"`)
	if err := checkDrillDocker(context.Background(), wrongRunner, cfg, preflight.Target, "drill", preflight); err == nil || !strings.Contains(err.Error(), "does not match pinned") {
		t.Fatalf("wrong docker version accepted: %v", err)
	}
	missingRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo "docker: command not found" >&2; exit 127`)
	if err := checkDrillDocker(context.Background(), missingRunner, cfg, preflight.Target, "drill", preflight); err == nil || !strings.Contains(err.Error(), "provision Docker via IaC") {
		t.Fatalf("missing docker accepted: %v", err)
	}
}

func TestProductionDockerRequiresPinnedVersionAndDistinguishesMissingBinary(t *testing.T) {
	t.Parallel()
	target := sshx.Target{SSH: "root@host"}
	pinnedRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo "29.10.1"`)
	if err := checkProductionDocker(context.Background(), pinnedRunner, target, "host"); err != nil {
		t.Fatalf("pinned docker rejected: %v", err)
	}
	newerPatchRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo "29.10.2"`)
	if err := checkProductionDocker(context.Background(), newerPatchRunner, target, "host"); err != nil {
		t.Fatalf("same major.minor production docker rejected: %v", err)
	}
	wrongRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo "27.5.1"`)
	if err := checkProductionDocker(context.Background(), wrongRunner, target, "host"); err == nil || !strings.Contains(err.Error(), "does not match pinned") {
		t.Fatalf("wrong production docker version accepted: %v", err)
	}
	missingRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo "docker: not found" >&2; exit 127`)
	if err := checkProductionDocker(context.Background(), missingRunner, target, "host"); err == nil || !strings.Contains(err.Error(), "missing a running Docker daemon") {
		t.Fatalf("missing production docker accepted: %v", err)
	}
	daemonRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo "Cannot connect to the Docker daemon" >&2; exit 1`)
	if err := checkProductionDocker(context.Background(), daemonRunner, target, "host"); err == nil || !strings.Contains(err.Error(), "daemon unavailable") {
		t.Fatalf("production daemon failure accepted: %v", err)
	}
}

func TestFailedDockerInstallWrongVersionFailsClosedOnRetry(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `case "$last" in
  *"docker version --format"*) echo "27.5.1" ;;
  *) exit 0 ;;
esac`)
	cfg := baseConfig()
	retryPreflight := &HostPreflight{Machine: "drill", Target: sshx.Target{SSH: "root@drill"}}
	if err := checkDrillDocker(context.Background(), runner, cfg, retryPreflight.Target, "drill", retryPreflight); err == nil || !strings.Contains(err.Error(), "does not match pinned") {
		t.Fatalf("wrong version accepted on retry preflight: %v", err)
	}
}

func TestUploadIfChangedRepairsMetadataWhenHashMatches(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	data := []byte("secret")
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	body := fmt.Sprintf(`case "$last" in
  *sha256sum*) printf '%%s\n' %s ;;
  *"stat -c"*) echo "600 root:root" ;;
  *) ;;
esac`, sshx.ShellQuote(hash))
	runner := fakeSSH(t, logPath, body)
	target := sshx.Target{SSH: "root@host"}
	changed, err := UploadIfChanged(context.Background(), runner, target, "/etc/fudge/p-e/fudge.env", data, "0600", hash)
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("unchanged hash should report changed=false")
	}
	log := readLog(t, logPath)
	for _, want := range []string{"chmod", "0600", "chown", "root:root", "stat -c"} {
		if !strings.Contains(log, want) {
			t.Errorf("metadata enforcement missing %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "fudge.tmp") {
		t.Errorf("unchanged file should not be rewritten:\n%s", log)
	}
}

func TestEnsureRemoteMetadataVerifiesResult(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `echo "644 root:root"`)
	err := ensureRemoteMetadata(context.Background(), runner, sshx.Target{SSH: "root@host"}, "/etc/fudge/x", "0600", "root:root")
	if err == nil || !strings.Contains(err.Error(), "verify mode/owner") {
		t.Fatalf("expected metadata verification error, got %v", err)
	}
}

func TestUploadIfContentChangedRepairsMetadataWhenContentMatches(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "unit.service")
	content := []byte("[Unit]\nDescription=test\n")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	body := fmt.Sprintf(`case "$last" in
  "test -f "*%s*) exit 0 ;;
  "cat "*%s*) cat %s ;;
  *"stat -c"*) echo "644 root:root" ;;
  *) ;;
esac`, sshx.ShellQuote(path), sshx.ShellQuote(path), sshx.ShellQuote(path))
	runner := fakeSSH(t, logPath, body)
	changed, err := uploadIfContentChanged(context.Background(), runner, sshx.Target{SSH: "root@host"}, path, content, "0644")
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("unchanged content should report changed=false")
	}
	log := readLog(t, logPath)
	for _, want := range []string{"chmod", "0644", "chown", "root:root", "stat -c"} {
		if !strings.Contains(log, want) {
			t.Errorf("metadata enforcement missing %q:\n%s", want, log)
		}
	}
}

// Spec: PROV-009, PROV-011
func TestUploadIfContentChangedDistinguishesMissingFromTransportErrors(t *testing.T) {
	t.Parallel()
	content := []byte("unit-content")
	missingLog := filepath.Join(t.TempDir(), "missing.log")
	missingRunner := fakeSSH(t, missingLog, `case "$last" in
  "test -f '/etc/systemd/system/new.service'") exit 1 ;;
  *"stat -c"*) echo "644 root:root" ;;
  *) exit 0 ;;
esac`)
	changed, err := uploadIfContentChanged(context.Background(), missingRunner, sshx.Target{SSH: "root@host"}, "/etc/systemd/system/new.service", content, "0644")
	if err != nil || !changed {
		t.Fatalf("missing file should be written: changed=%v err=%v", changed, err)
	}
	missingCommandLog := readLog(t, missingLog)
	if !strings.Contains(missingCommandLog, "fudge.tmp") {
		t.Fatalf("missing file was not written:\n%s", missingCommandLog)
	}
	transportLog := filepath.Join(t.TempDir(), "transport.log")
	transportRunner := fakeSSH(t, transportLog, `case "$last" in
  "test -f '/etc/systemd/system/broken.service'") echo "ssh: connect failed" >&2; exit 255 ;;
  *) exit 0 ;;
esac`)
	changed, err = uploadIfContentChanged(context.Background(), transportRunner, sshx.Target{SSH: "root@host"}, "/etc/systemd/system/broken.service", content, "0644")
	if err == nil || changed {
		t.Fatalf("transport failure treated as missing: changed=%v err=%v", changed, err)
	}
	if strings.Contains(readLog(t, transportLog), "fudge.tmp") {
		t.Fatalf("transport failure must not write:\n%s", readLog(t, transportLog))
	}
	readLogPath := filepath.Join(t.TempDir(), "read.log")
	readRunner := fakeSSH(t, readLogPath, `case "$last" in
  "test -f '/etc/systemd/system/unreadable.service'") exit 0 ;;
  "cat '/etc/systemd/system/unreadable.service'") echo "ssh: connection reset" >&2; exit 255 ;;
  *) exit 0 ;;
esac`)
	changed, err = uploadIfContentChanged(context.Background(), readRunner, sshx.Target{SSH: "root@host"}, "/etc/systemd/system/unreadable.service", content, "0644")
	if err == nil || changed {
		t.Fatalf("read transport failure treated as missing: changed=%v err=%v", changed, err)
	}
	if strings.Contains(readLog(t, readLogPath), "fudge.tmp") {
		t.Fatalf("read failure must not write:\n%s", readLog(t, readLogPath))
	}
}

func TestEnsureDirectoryValidatesAndQuotesMode(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `exit 0`)
	if err := EnsureDirectory(context.Background(), runner, sshx.Target{SSH: "root@host"}, "/etc/fudge/x", "0700; rm -rf /"); err == nil {
		t.Fatal("unsafe directory mode accepted")
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatal("runner invoked for invalid mode")
	}
	if err := EnsureDirectory(context.Background(), runner, sshx.Target{SSH: "root@host"}, "/etc/fudge/x", "0700"); err != nil {
		t.Fatal(err)
	}
	log := readLog(t, logPath)
	if !strings.Contains(log, "install -d -m '0700' -o root -g root '/etc/fudge/x'") {
		t.Fatalf("directory mode not quoted: %s", log)
	}
}

func TestMergeKnownHostsReplacesStaleEntriesForSameHost(t *testing.T) {
	t.Parallel()
	existing := "10.210.5.1 ssh-ed25519 OLDKEY\n10.210.6.1 ssh-ed25519 OTHERKEY\n10.210.7.1,10.210.8.1 ssh-rsa SHAREDKEY\n"
	merged := mergeKnownHosts(existing, []string{"10.210.5.1 ssh-ed25519 NEWKEY", "10.210.7.1 ssh-rsa NEWSHARED"})
	for _, stale := range []string{"OLDKEY", "SHAREDKEY"} {
		if strings.Contains(merged, stale) {
			t.Errorf("stale host key %q retained:\n%s", stale, merged)
		}
	}
	for _, want := range []string{"NEWKEY", "OTHERKEY", "NEWSHARED"} {
		if !strings.Contains(merged, want) {
			t.Errorf("merged known_hosts missing %q:\n%s", want, merged)
		}
	}
}

func TestResolveSSHTargetPinsConfiguredHostKey(t *testing.T) {
	t.Setenv("FUDGE_SSH_KNOWN_HOSTS", "")
	t.Setenv("FUDGE_SSH_STRICT", "")
	dir := t.TempDir()
	logPath := filepath.Join(dir, "ssh.log")
	scriptPath := filepath.Join(dir, "ssh")
	script := fmt.Sprintf("#!/bin/sh\nfor arg in \"$@\"; do printf '%%s\\n' \"$arg\"; done >> %s\nprintf '0\\n'\n", logPath)
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &sshx.Runner{SSHBinary: scriptPath}
	tempDir := t.TempDir()
	target, cleanup, err := resolveSSHTarget(context.Background(), runner, "host-b", "root@host-b", "10.210.6.1 ssh-ed25519 AAAA", tempDir)
	if err != nil {
		t.Fatalf("resolve pinned target: %v", err)
	}
	if cleanup != nil {
		t.Fatal("pinned target in shared temp dir must not return standalone cleanup")
	}
	if !target.StrictHostKeys || target.KnownHostsFile == "" {
		t.Fatalf("target not pinned strict: %+v", target)
	}
	if !strings.HasPrefix(target.KnownHostsFile, tempDir+string(os.PathSeparator)) {
		t.Fatalf("pinned known hosts %q not inside reconcile temp dir %q", target.KnownHostsFile, tempDir)
	}
	info, err := os.Stat(target.KnownHostsFile)
	if err != nil {
		t.Fatalf("stat pinned known hosts: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("pinned known hosts mode = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(target.KnownHostsFile)
	if err != nil || !strings.Contains(string(data), "10.210.6.1 ssh-ed25519 AAAA") || !strings.Contains(string(data), "host-b ssh-ed25519 AAAA") {
		t.Fatalf("pinned known hosts content = %q err=%v", data, err)
	}
	if _, err := runner.Run(context.Background(), target, "true", nil); err != nil {
		t.Fatalf("run pinned target: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"StrictHostKeyChecking=yes", "UserKnownHostsFile=" + target.KnownHostsFile} {
		if !strings.Contains(string(logged), want) {
			t.Fatalf("ssh args missing %q:\n%s", want, logged)
		}
	}
}

// Spec: CFG-010, COORD-007
func TestResolveSSHTargetPinsCustomPortAndWireGuardFallback(t *testing.T) {
	t.Setenv("FUDGE_SSH_KNOWN_HOSTS", "")
	t.Setenv("FUDGE_SSH_STRICT", "")
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `case "$last" in
  "id -u") echo 0 ;;
  *) exit 0 ;;
esac`)
	tempDir := t.TempDir()
	target, cleanup, err := resolveSSHTarget(context.Background(), runner, "host-b", "root@203.0.113.5:2222", "10.210.6.1 ssh-ed25519 AAAA", tempDir)
	if err != nil {
		t.Fatalf("resolve pinned target: %v", err)
	}
	if cleanup != nil {
		t.Fatal("pinned target in shared temp dir returned cleanup")
	}
	data, err := os.ReadFile(target.KnownHostsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10.210.6.1 ssh-ed25519 AAAA\n", "[203.0.113.5]:2222 ssh-ed25519 AAAA\n"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("pinned known hosts missing %q:\n%s", want, data)
		}
	}
}

func TestResolveSSHTargetDefaultsAndRejectsMalformedHostKey(t *testing.T) {
	t.Setenv("FUDGE_SSH_KNOWN_HOSTS", "")
	t.Setenv("FUDGE_SSH_STRICT", "")
	dir := t.TempDir()
	logPath := filepath.Join(dir, "ssh.log")
	scriptPath := filepath.Join(dir, "ssh")
	script := fmt.Sprintf("#!/bin/sh\nfor arg in \"$@\"; do printf '%%s\\n' \"$arg\"; done >> %s\nprintf '0\\n'\n", logPath)
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &sshx.Runner{SSHBinary: scriptPath}
	tempDir := t.TempDir()
	plain, plainCleanup, err := resolveSSHTarget(context.Background(), runner, "host-a", "root@host-a", "", tempDir)
	if err != nil {
		t.Fatalf("resolve default target: %v", err)
	}
	if plainCleanup != nil || !plain.StrictHostKeys || plain.KnownHostsFile != "" {
		t.Fatalf("default target = %+v cleanup=%v", plain, plainCleanup != nil)
	}
	standalone, standaloneCleanup, err := resolveSSHTarget(context.Background(), runner, "host-b", "root@host-b", "10.210.6.1 ssh-ed25519 AAAA", "")
	if err != nil {
		t.Fatalf("resolve standalone target: %v", err)
	}
	if standaloneCleanup == nil {
		t.Fatal("standalone pinned target must return cleanup")
	}
	standaloneCleanup()
	if _, err := os.Stat(standalone.KnownHostsFile); !os.IsNotExist(err) {
		t.Fatalf("cleanup left standalone known hosts file: %v", err)
	}
	badLog := filepath.Join(dir, "bad.log")
	badScript := filepath.Join(dir, "bad-ssh")
	badBody := fmt.Sprintf("#!/bin/sh\nprintf 'called\\n' >> %s\nexit 0\n", badLog)
	if err := os.WriteFile(badScript, []byte(badBody), 0o755); err != nil {
		t.Fatal(err)
	}
	badRunner := &sshx.Runner{SSHBinary: badScript}
	if _, _, err := resolveSSHTarget(context.Background(), badRunner, "host-b", "root@host-b", "not-a-key", tempDir); err == nil || !strings.Contains(err.Error(), "host_key") {
		t.Fatalf("malformed host_key error = %v", err)
	}
	if _, err := os.Stat(badLog); !os.IsNotExist(err) {
		t.Fatalf("ssh ran before malformed host_key rejection: %v", err)
	}
}

func TestPinnedHostKeyLines(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("10.210.5.1")
	cases := []struct {
		name   string
		input  string
		want   string
		hasErr bool
	}{
		{name: "keytype only", input: "ssh-ed25519 AAAAC3Nza", want: "10.210.5.1 ssh-ed25519 AAAAC3Nza"},
		{name: "ip keytype key", input: "10.210.5.1 ssh-ed25519 AAAAC3Nza", want: "10.210.5.1 ssh-ed25519 AAAAC3Nza"},
		{name: "wrong ip", input: "10.210.9.9 ssh-ed25519 AAAAC3Nza", hasErr: true},
		{name: "hostname token", input: "host-b ssh-ed25519 AAAAC3Nza", hasErr: true},
		{name: "wildcard host token", input: "* ssh-ed25519 AAAAC3Nza", hasErr: true},
		{name: "unsupported key type", input: "10.210.5.1 rsa-sha2-256 AAAAC3Nza", hasErr: true},
		{name: "empty", input: "  \n", hasErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lines, err := pinnedHostKeyLines(tc.input, ip)
			if tc.hasErr {
				if err == nil {
					t.Fatalf("expected error, got lines %v", lines)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(lines) != 1 || lines[0] != tc.want {
				t.Fatalf("got %v, want [%q]", lines, tc.want)
			}
		})
	}
}

func TestPeerDispatchForcedCommandUsesConfiguredBinaryPath(t *testing.T) {
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	t.Setenv("FUDGE_REMOTE_FUDGE_BIN", "/opt/fudge/bin/fudge")
	command, err := peerDispatchForcedCommand("proj", "prod")
	if err != nil {
		t.Fatal(err)
	}
	if testmode.Enabled() {
		if !strings.HasPrefix(command, "/opt/fudge/bin/fudge peer-dispatch --allowed-dir ") {
			t.Fatalf("forced command = %q", command)
		}
		t.Setenv("FUDGE_REMOTE_FUDGE_BIN", "/opt/fudge bin/fudge")
		if _, err := peerDispatchForcedCommand("proj", "prod"); err == nil {
			t.Fatal("unsafe configured binary path accepted")
		}
	} else if !strings.HasPrefix(command, "/usr/local/bin/fudge peer-dispatch --allowed-dir ") {
		t.Fatalf("production build honored FUDGE_REMOTE_FUDGE_BIN = %q", command)
	}
}

// Spec: COORD-007
func TestAuthorizeCoordinatorKeyRestrictsSourceAndPrunesOldKeys(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `exit 0`)
	publicKey := testCoordinatorPublicKey(t, "fudge-proj-prod")
	parsed, err := parseCoordinatorPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	err = authorizeCoordinatorKey(context.Background(), runner, sshx.Target{SSH: "root@peer"}, "peer", "proj", "prod", publicKey, netip.MustParseAddr("10.210.5.1"))
	if err != nil {
		t.Fatal(err)
	}
	log := readLog(t, logPath)
	hostDir := HostDir("proj", "prod")
	for _, want := range []string{
		`restrict,from="10.210.5.1",command="/usr/local/bin/fudge peer-dispatch --allowed-dir`,
		"--allowed-env",
		hostDir,
		"ssh-ed25519 " + parsed.blob + " " + PeerKeyComment("proj", "prod"),
		"grep -Fxq", "/root/.ssh/authorized_keys",
		`[ -L "$auth" ]`, "stat -c '%a %U:%G'", "mktemp", `mv -f "$tmp" "$auth"`,
		"install -d -m 0700 -o root -g root /root/.ssh",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("authorize script missing %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, `command="/usr/local/bin/fudge peer-dispatch"`) {
		t.Errorf("authorize script still uses unscoped forced command:\n%s", log)
	}
	if strings.Contains(log, "mkdir -p /root/.ssh") {
		t.Errorf("authorize script must create /root/.ssh with mode 0700:\n%s", log)
	}
	pruneLog := filepath.Join(t.TempDir(), "prune.log")
	pruneRunner := fakeSSH(t, pruneLog, `exit 0`)
	if err := pruneStaleCoordinatorKeys(context.Background(), pruneRunner, sshx.Target{SSH: "root@peer"}, "peer", "proj", "prod", publicKey, netip.MustParseAddr("10.210.5.1")); err != nil {
		t.Fatal(err)
	}
	pruneScriptLog := readLog(t, pruneLog)
	for _, want := range []string{"awk", parsed.blob, PeerKeyComment("proj", "prod"), `mv -f "$tmp" "$auth"`, `restrict,from="10.210.5.1"`} {
		if !strings.Contains(pruneScriptLog, want) {
			t.Errorf("prune script missing %q:\n%s", want, pruneScriptLog)
		}
	}
	if err := authorizeCoordinatorKey(context.Background(), runner, sshx.Target{SSH: "root@peer"}, "peer", "proj", "prod", publicKey, netip.Addr{}); err == nil {
		t.Fatal("expected fail closed without coordinator IPv4")
	}
	refusedRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo "authorized_keys is not owned by root: user:user" >&2; exit 45`)
	if err := authorizeCoordinatorKey(context.Background(), refusedRunner, sshx.Target{SSH: "root@peer"}, "peer", "proj", "prod", publicKey, netip.MustParseAddr("10.210.5.1")); err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Fatalf("non-root-owned authorized_keys accepted: %v", err)
	}
	if err := verifyOrAuthorizeCoordinatorKey(context.Background(), refusedRunner, sshx.Target{SSH: "root@peer"}, "peer", "proj", "prod", publicKey, netip.MustParseAddr("10.210.5.1")); err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Fatalf("verify path accepted non-root-owned authorized_keys: %v", err)
	}
}

func TestAuthorizedKeysGuardRejectsWrongMode(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `echo "authorized_keys must have mode 0600 (got 644)" >&2; exit 46`)
	publicKey := testCoordinatorPublicKey(t, "fudge-proj-prod")
	if err := authorizeCoordinatorKey(context.Background(), runner, sshx.Target{SSH: "root@peer"}, "peer", "proj", "prod", publicKey, netip.MustParseAddr("10.210.5.1")); err == nil || !strings.Contains(err.Error(), "mode 0600") || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("authorized_keys wrong mode accepted: %v", err)
	}
	log := readLog(t, logPath)
	for _, want := range []string{"case \"$mode\" in 600|0600)", "authorized_keys must have mode 0600", "stat -c '%a %U:%G'"} {
		if !strings.Contains(log, want) {
			t.Errorf("authorized_keys guard missing %q:\n%s", want, log)
		}
	}
}

func TestInspectCoordinatorPeerKeyRejectsSymlinkOwnerAndMode(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `case "$last" in
  *'[ ! -e "$key" ]'*) echo "coordinator peer key must have mode 0600 (got 644)" >&2; exit 45 ;;
  *) exit 0 ;;
esac`)
	if _, _, err := inspectCoordinatorPeerKey(context.Background(), runner, sshx.Target{SSH: "root@coord"}, PeerKeyPath("proj", "prod")); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("coordinator key with wrong mode accepted: %v", err)
	}
	log := readLog(t, logPath)
	for _, want := range []string{`[ -L "$key" ]`, `stat -c '%a %U:%G' "$key"`, `case "$mode" in 600|0600)`, "coordinator peer key must be owned by root:root"} {
		if !strings.Contains(log, want) {
			t.Errorf("coordinator key inspection script missing %q:\n%s", want, log)
		}
	}
}

func TestVerifyOrAuthorizeCoordinatorKeyRejectsSymlinkAndIsAtomic(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `exit 0`)
	publicKey := testCoordinatorPublicKey(t, "fudge-proj-prod")
	if err := verifyOrAuthorizeCoordinatorKey(context.Background(), runner, sshx.Target{SSH: "root@peer"}, "peer", "proj", "prod", publicKey, netip.MustParseAddr("10.210.5.1")); err != nil {
		t.Fatal(err)
	}
	log := readLog(t, logPath)
	for _, want := range []string{`[ -L "$auth" ]`, "stat -c '%a %U:%G'", "mktemp", `mv -f "$tmp" "$auth"`, "restrict,from=", "install -d -m 0700 -o root -g root /root/.ssh", "--allowed-dir", "--allowed-env"} {
		if !strings.Contains(log, want) {
			t.Errorf("verify/authorize script missing %q:\n%s", want, log)
		}
	}
}

func TestCoordinatorPublicKeyRejectsMultilineAndMalformed(t *testing.T) {
	t.Parallel()
	publicKey := testCoordinatorPublicKey(t, "fudge-proj-prod")
	otherKey := testCoordinatorPublicKey(t, "attacker")
	multiline := publicKey + "\n" + otherKey
	for _, bad := range []string{
		multiline,
		publicKey + "\r" + otherKey,
		publicKey + "\x00",
		"ssh-rsa AAAAB3NzaC1yc2E",
		"not-a-key",
		"ssh-ed25519 AAAA fudge-proj-prod",
	} {
		if err := validateCoordinatorPublicKey(bad, PeerKeyPath("proj", "prod"), "root@peer"); err == nil {
			t.Fatalf("validateCoordinatorPublicKey accepted %q", bad)
		}
		if _, err := parseCoordinatorPublicKey(bad); err == nil {
			t.Fatalf("parseCoordinatorPublicKey accepted %q", bad)
		}
	}
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `exit 0`)
	if err := authorizeCoordinatorKey(context.Background(), runner, sshx.Target{SSH: "root@peer"}, "peer", "proj", "prod", multiline, netip.MustParseAddr("10.210.5.1")); err == nil {
		t.Fatal("authorizeCoordinatorKey accepted multiline key")
	}
	if err := verifyOrAuthorizeCoordinatorKey(context.Background(), runner, sshx.Target{SSH: "root@peer"}, "peer", "proj", "prod", multiline, netip.MustParseAddr("10.210.5.1")); err == nil {
		t.Fatal("verifyOrAuthorizeCoordinatorKey accepted multiline key")
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("multiline key reached peer SSH: %s", readLog(t, logPath))
	}
	inspectRunner := fakeSSH(t, filepath.Join(t.TempDir(), "inspect.log"), fmt.Sprintf(`case "$last" in
  *'[ ! -e "$key" ]'*) printf '%%s\n' %s ;;
  *) exit 0 ;;
esac`, sshx.ShellQuote(multiline)))
	if _, _, err := inspectCoordinatorPeerKey(context.Background(), inspectRunner, sshx.Target{SSH: "root@peer"}, PeerKeyPath("proj", "prod")); err == nil {
		t.Fatal("inspectCoordinatorPeerKey accepted multiline pub file")
	}
	ensureRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ensure.log"), fmt.Sprintf(`case "$last" in
  *"ssh-keygen"*) printf '%%s\n' %s ;;
  *) exit 0 ;;
esac`, sshx.ShellQuote(multiline)))
	if _, err := ensureCoordinatorPeerKey(context.Background(), ensureRunner, sshx.Target{SSH: "root@peer"}, "proj", "prod", PeerKeyPath("proj", "prod")); err == nil {
		t.Fatal("ensureCoordinatorPeerKey accepted multiline pub file")
	}
	verifyRunner := fakeSSH(t, filepath.Join(t.TempDir(), "verify.log"), fmt.Sprintf(`case "$last" in
  *"ssh-keygen -y"*) printf '%%s\n' %s ;;
  *) exit 99 ;;
esac`, sshx.ShellQuote(multiline)))
	if err := verifyCoordinatorKeyPair(context.Background(), verifyRunner, sshx.Target{SSH: "root@peer"}, PeerKeyPath("proj", "prod"), publicKey); err == nil {
		t.Fatal("verifyCoordinatorKeyPair accepted multiline ssh-keygen output")
	}
}

func TestAuthorizeCoordinatorKeyReconstructsCanonicalLine(t *testing.T) {
	t.Parallel()
	publicKey := testCoordinatorPublicKey(t, "fudge-proj-prod")
	parsed, err := parseCoordinatorPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw := "ssh-ed25519\t\t" + parsed.blob + "   fudge-proj-prod"
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `exit 0`)
	if err := authorizeCoordinatorKey(context.Background(), runner, sshx.Target{SSH: "root@peer"}, "peer", "proj", "prod", raw, netip.MustParseAddr("10.210.5.1")); err != nil {
		t.Fatal(err)
	}
	log := readLog(t, logPath)
	if !strings.Contains(log, "ssh-ed25519 "+parsed.blob+" "+PeerKeyComment("proj", "prod")) || !strings.Contains(log, "--allowed-dir") || !strings.Contains(log, "--allowed-env") {
		t.Fatalf("authorized_keys line was not reconstructed canonically:\n%s", log)
	}
	if strings.Contains(log, "\t") || strings.Contains(log, parsed.blob+"   ") {
		t.Fatalf("raw public key whitespace reached authorized_keys:\n%s", log)
	}
}

// Spec: COORD-007
func TestEnsureCoordinatorPeerAccessUsesPinnedHostKey(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	publicKey := testCoordinatorPublicKey(t, "fudge-proj-prod")
	body := fmt.Sprintf(`case "$last" in
  *'[ ! -e "$key" ]'*) printf '%%s\n' %s ;;
  *"ssh-keygen"*) printf '%%s\n' %s ;;
  *"ssh-keyscan"*) echo "10.210.6.1 ssh-ed25519 SCANNEDKEY" ;;
  *) ;;
esac`, sshx.ShellQuote(publicKey), sshx.ShellQuote(publicKey))
	runner := fakeSSH(t, logPath, body)
	cfg := &config.Config{
		Project: config.ProjectConfig{Name: "proj", Coordinator: "host-a"},
		Hosts: map[string]config.HostConfig{
			"host-a": {SSH: "root@a"},
			"host-b": {SSH: "root@b", HostKey: "10.210.6.1 ssh-ed25519 PINNEDKEY"},
		},
	}
	preflights := map[string]*HostPreflight{
		"host-a": {Machine: "host-a", Target: sshx.Target{SSH: "root@a"}},
		"host-b": {Machine: "host-b", Target: sshx.Target{SSH: "root@b"}},
	}
	machines := map[string]UCMachine{
		"host-a": {Name: "host-a", Network: struct {
			Subnet       string
			ManagementIP string
		}{Subnet: "10.210.5.0/24"}},
		"host-b": {Name: "host-b", Network: struct {
			Subnet       string
			ManagementIP string
		}{Subnet: "10.210.6.0/24"}},
	}
	if err := EnsureCoordinatorPeerAccess(context.Background(), runner, cfg, "prod", preflights, machines); err != nil {
		t.Fatal(err)
	}
	log := readLog(t, logPath)
	if strings.Contains(log, "ssh-keyscan") {
		t.Errorf("configured host_key must bypass ssh-keyscan:\n%s", log)
	}
	if !strings.Contains(log, `restrict,from="10.210.5.1"`) {
		t.Errorf("coordinator key not restricted to coordinator IPv4:\n%s", log)
	}
	if !strings.Contains(log, "10.210.6.1 ssh-ed25519 PINNEDKEY") {
		t.Errorf("pinned host key not written to known_hosts:\n%s", log)
	}
	if !strings.Contains(log, "install -d -m 0700 -o root -g root") || strings.Contains(log, "mkdir -p /root/.ssh") {
		t.Errorf("/root/.ssh must be created with mode 0700 root:root:\n%s", log)
	}
	if strings.Contains(log, "ssh-keygen -t") {
		t.Errorf("existing coordinator key must not be regenerated:\n%s", log)
	}
	knownHostsIndex := strings.Index(log, "PINNEDKEY")
	authorizedIndex := strings.Index(log, `restrict,from="10.210.5.1"`)
	if knownHostsIndex < 0 || authorizedIndex < 0 || knownHostsIndex > authorizedIndex {
		t.Errorf("host key must be pinned before authorized_keys is written (known_hosts=%d authorized=%d):\n%s", knownHostsIndex, authorizedIndex, log)
	}
	if !strings.Contains(log, "awk -v keep=") {
		t.Errorf("ordinary sync must prune stale fudge-owned authorized_keys entries:\n%s", log)
	}
}

// Spec: COORD-007
func TestResolvePeerHostKeyLinesFailsClosedWithoutPin(t *testing.T) {
	t.Parallel()
	peer := coordinatorPeerPlan{peerName: "host-b", ip: netip.MustParseAddr("10.210.6.1")}
	noCallLog := filepath.Join(t.TempDir(), "no-call.log")
	noCallRunner := fakeSSH(t, noCallLog, `exit 0`)
	if _, err := resolvePeerHostKeyLines(context.Background(), noCallRunner, sshx.Target{SSH: "root@coord"}, peer, "", false, false); err == nil || !strings.Contains(err.Error(), "no pinned host key") || !strings.Contains(err.Error(), "--allow-tofu") {
		t.Fatalf("missing peer pin accepted without flags: %v", err)
	}
	if _, err := os.Stat(noCallLog); !os.IsNotExist(err) {
		t.Fatalf("ssh-keyscan ran without --allow-tofu/--repin-host-keys: %s", readLog(t, noCallLog))
	}
	if lines, err := resolvePeerHostKeyLines(context.Background(), noCallRunner, sshx.Target{SSH: "root@coord"}, peer, "10.210.6.1 ssh-ed25519 EXISTING", false, false); err != nil || len(lines) != 0 {
		t.Fatalf("existing pin should be reused: lines=%v err=%v", lines, err)
	}
	keyLine := testCoordinatorPublicKey(t, "")
	scanned := "10.210.6.1 " + keyLine
	scanLog := filepath.Join(t.TempDir(), "scan.log")
	scanRunner := fakeSSH(t, scanLog, fmt.Sprintf(`case "$last" in
  *"ssh-keyscan"*) printf '%%s\n' %s ;;
  *) exit 0 ;;
esac`, sshx.ShellQuote(scanned)))
	lines, err := resolvePeerHostKeyLines(context.Background(), scanRunner, sshx.Target{SSH: "root@coord"}, peer, "", false, true)
	if err != nil {
		t.Fatalf("--allow-tofu scan failed: %v", err)
	}
	if len(lines) != 1 || lines[0] != scanned {
		t.Fatalf("scanned host key lines = %v, want %q", lines, scanned)
	}
	repinLines, err := resolvePeerHostKeyLines(context.Background(), scanRunner, sshx.Target{SSH: "root@coord"}, peer, "10.210.6.1 ssh-ed25519 EXISTING", true, false)
	if err != nil || len(repinLines) != 1 || repinLines[0] != scanned {
		t.Fatalf("--repin-host-keys scan = %v err=%v", repinLines, err)
	}
}

func TestHostKeyFingerprintsDisplaySHA256(t *testing.T) {
	t.Parallel()
	keyLine := "10.210.6.1 " + testCoordinatorPublicKey(t, "")
	fingerprints := hostKeyFingerprints([]string{keyLine})
	if len(fingerprints) != 1 || !strings.HasPrefix(fingerprints[0], "SHA256:") {
		t.Fatalf("host key fingerprints = %v, want one SHA256 fingerprint", fingerprints)
	}
}

// Spec: COORD-007
func TestValidateScannedHostKeyLinesRejectsWeakTypes(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("10.210.6.1")
	keyFields := strings.Fields(testCoordinatorPublicKey(t, ""))
	for _, keyType := range []string{"ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp384", "sk-ssh-ed25519@openssh.com"} {
		line := "10.210.6.1 " + keyType + " " + keyFields[1]
		if _, err := validateScannedHostKeyLines([]string{line}, ip); err == nil {
			t.Fatalf("scanned host key type %s accepted", keyType)
		}
	}
}

// Spec: COORD-007
func TestValidateScannedHostKeyLinesSkipsUnsupportedTypes(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("10.210.6.1")
	edLine := "10.210.6.1 " + testCoordinatorPublicKey(t, "")
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := ssh.NewPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaLine := "10.210.6.1 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaKey)))
	lines, err := validateScannedHostKeyLines([]string{rsaLine, edLine}, ip)
	if err != nil {
		t.Fatalf("mixed scanned host keys rejected: %v", err)
	}
	if len(lines) != 1 || lines[0] != edLine {
		t.Fatalf("validated scanned host keys = %v, want %q", lines, edLine)
	}
}

func TestEnsureCoordinatorPeerAccessValidatesBeforeKeyGeneration(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	publicKey := testCoordinatorPublicKey(t, "fudge-proj-prod")
	runner := fakeSSH(t, logPath, fmt.Sprintf(`case "$last" in
  *"ssh-keygen"*) printf '%%s\n' %s ;;
  *) exit 0 ;;
esac`, sshx.ShellQuote(publicKey)))
	cfg := &config.Config{
		Project: config.ProjectConfig{Name: "proj", Coordinator: "host-a"},
		Hosts: map[string]config.HostConfig{
			"host-a": {SSH: "root@a"},
			"host-b": {SSH: "root@b", HostKey: "10.210.9.9 ssh-ed25519 PINNEDKEY"},
		},
	}
	preflights := map[string]*HostPreflight{
		"host-a": {Machine: "host-a", Target: sshx.Target{SSH: "root@a"}},
		"host-b": {Machine: "host-b", Target: sshx.Target{SSH: "root@b"}},
	}
	machines := map[string]UCMachine{
		"host-a": {Name: "host-a", Network: struct {
			Subnet       string
			ManagementIP string
		}{Subnet: "10.210.5.0/24"}},
		"host-b": {Name: "host-b", Network: struct {
			Subnet       string
			ManagementIP string
		}{Subnet: "10.210.6.0/24"}},
	}
	if err := ensureCoordinatorPeerAccessMode(context.Background(), runner, cfg, "prod", preflights, machines, true); err == nil || !strings.Contains(err.Error(), "does not match peer IP") {
		t.Fatalf("invalid host_key accepted: %v", err)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("no host command may run when configured host_key validation fails:\n%s", readLog(t, logPath))
	}
	cfg.Hosts["host-b"] = config.HostConfig{SSH: "root@b", HostKey: "10.210.6.1 ssh-ed25519 PINNEDKEY"}
	if err := validateCoordinationPreflight(cfg, machines); err != nil {
		t.Fatalf("valid coordination preflight rejected: %v", err)
	}
	badMachines := map[string]UCMachine{
		"host-a": machines["host-a"],
		"host-b": {Name: "host-b", Network: struct {
			Subnet       string
			ManagementIP string
		}{Subnet: "10.0.6.0/16"}},
	}
	if err := validateCoordinationPreflight(cfg, badMachines); err == nil || !strings.Contains(err.Error(), "subnet") {
		t.Fatalf("invalid peer subnet accepted: %v", err)
	}
	badCoordinator := map[string]UCMachine{
		"host-a": {Name: "host-a"},
		"host-b": machines["host-b"],
	}
	if err := validateCoordinationPreflight(cfg, badCoordinator); err == nil || !strings.Contains(err.Error(), "subnet") {
		t.Fatalf("invalid coordinator subnet accepted: %v", err)
	}
	generateLog := filepath.Join(t.TempDir(), "generate.log")
	generateRunner := fakeSSH(t, generateLog, fmt.Sprintf(`case "$last" in
  *'[ ! -e "$key" ]'*) exit 42 ;;
  *"ssh-keygen"*) printf '%%s\n' %s ;;
  *) exit 0 ;;
esac`, sshx.ShellQuote(publicKey)))
	if err := ensureCoordinatorPeerAccessMode(context.Background(), generateRunner, cfg, "prod", preflights, machines, true); err != nil {
		t.Fatalf("init with missing key failed: %v", err)
	}
	if !strings.Contains(readLog(t, generateLog), `ssh-keygen -t ed25519 -N "" -C '`+PeerKeyComment("proj", "prod")+`'`) {
		t.Fatalf("init did not generate coordinator key:\n%s", readLog(t, generateLog))
	}
	if err := ensureCoordinatorPeerAccessMode(context.Background(), generateRunner, cfg, "prod", preflights, machines, false); err == nil || !strings.Contains(err.Error(), "no coordinator change") {
		t.Fatalf("sync with missing key accepted: %v", err)
	}
}

// Spec: PROV-009
func TestRemoteFileExistsDistinguishesSSHFailure(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `case "$last" in
  "test -f '/present'") exit 0 ;;
  "test -f '/missing'") exit 1 ;;
  "test -f '/broken'") echo "ssh: connect failed" >&2; exit 255 ;;
  *) exit 99 ;;
esac`)
	target := sshx.Target{SSH: "root@host"}
	if exists, err := RemoteFileExists(context.Background(), runner, target, "/present"); err != nil || !exists {
		t.Fatalf("present: exists=%v err=%v", exists, err)
	}
	if exists, err := RemoteFileExists(context.Background(), runner, target, "/missing"); err != nil || exists {
		t.Fatalf("missing: exists=%v err=%v", exists, err)
	}
	if exists, err := RemoteFileExists(context.Background(), runner, target, "/broken"); err == nil || exists {
		t.Fatalf("ssh exit 255 must error, got exists=%v err=%v", exists, err)
	}
}

func TestCleanupRemovedHostsCleansChangedAndReplacedTargetsWithSudo(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `case "$last" in
  "id -u") echo 1000 ;;
  "sudo -n true") exit 0 ;;
  *) exit 0 ;;
esac`)
	cfg := baseConfig()
	opts := ReconcileOptions{Config: cfg, EnvName: "production", Runner: runner}
	previous := &EnvState{
		Hosts: map[string]HostState{
			"host-a":  {Machine: "host-a", SSH: "root@a-old"},
			"removed": {Machine: "removed", SSH: "root@removed"},
		},
		DrillHost: &HostState{Machine: "drill", SSH: "root@old-drill"},
	}
	current := &EnvState{
		Hosts:     map[string]HostState{"host-a": {Machine: "host-a", SSH: "root@a-new"}},
		DrillHost: &HostState{Machine: "drill", SSH: "root@new-drill"},
	}
	if err := cleanupRemovedHosts(context.Background(), opts, previous, current); err != nil {
		t.Fatal(err)
	}
	log := readLog(t, logPath)
	_, timerName := UnitNames("nextcloud", "production")
	removeCount := strings.Count(log, "systemctl disable --now '"+timerName+"'")
	if removeCount != 3 {
		t.Fatalf("expected 3 cleanup targets (changed host, removed host, replaced drill), got %d:\n%s", removeCount, log)
	}
	expectedDir := HostDir("nextcloud", "production")
	if !strings.Contains(log, "rm -rf '"+expectedDir+"'") {
		t.Fatalf("cleanup must remove project dir %s:\n%s", expectedDir, log)
	}
	if strings.Contains(log, "rm -rf '/usr/local/bin'") || strings.Contains(log, "/usr/local/bin/fudge") {
		t.Fatalf("cleanup must preserve shared binaries:\n%s", log)
	}
	if !strings.Contains(log, "RAW: sudo -n sh -c") {
		t.Fatalf("cleanup must use resolved sudo target:\n%s", log)
	}
	if strings.Contains(log, "root@a-new") || strings.Contains(log, "root@new-drill") {
		t.Fatalf("cleanup must not touch current targets:\n%s", log)
	}
}

func TestReconcileTimerRepairsStaleStateWithoutContentChange(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := baseConfig()
	serviceUnit, err := RenderServiceUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	timerUnit, err := RenderTimerUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	serviceFile := filepath.Join(dir, "service")
	timerFile := filepath.Join(dir, "timer")
	if err := os.WriteFile(serviceFile, []byte(serviceUnit), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(timerFile, []byte(timerUnit), 0o600); err != nil {
		t.Fatal(err)
	}
	serviceName, timerName := UnitNames("nextcloud", "production")
	marker := filepath.Join(dir, "reloaded")
	logPath := filepath.Join(dir, "ssh.log")
	body := fmt.Sprintf(`case "$last" in
  *"test -f"*%s*) exit 0 ;;
  *"test -f"*%s*) exit 0 ;;
  *"test -f"*fudge-nextcloud-production*) exit 1 ;;
  "cat '/etc/systemd/system/%s'") cat %s ;;
  "cat '/etc/systemd/system/%s'") cat %s ;;
  *"stat -c"*) echo "644 root:root" ;;
  *"mkdir -p"*) exit 0 ;;
  "systemctl daemon-reload"*) : > %s ;;
  "systemctl is-enabled '%s'") if [ -f %s ]; then echo enabled; else echo disabled; exit 1; fi ;;
  "systemctl is-active '%s'") if [ -f %s ]; then echo active; else echo inactive; exit 3; fi ;;
  "systemctl show -p NeedDaemonReload --value '%s'") if [ -f %s ]; then echo no; else echo yes; fi ;;
  "systemctl show -p NeedDaemonReload --value '%s'") if [ -f %s ]; then echo no; else echo yes; fi ;;
  *) echo "unexpected: $last" >&2; exit 99 ;;
esac`, serviceName, timerName, serviceName, sshx.ShellQuote(serviceFile), timerName, sshx.ShellQuote(timerFile), sshx.ShellQuote(marker), timerName, sshx.ShellQuote(marker), timerName, sshx.ShellQuote(marker), timerName, sshx.ShellQuote(marker), serviceName, sshx.ShellQuote(marker))
	runner := fakeSSH(t, logPath, body)
	opts := ReconcileOptions{Config: cfg, EnvName: "production", Runner: runner}
	changed, err := reconcileTimer(context.Background(), opts, sshx.Target{SSH: "root@host"}, "/etc/fudge/nextcloud-production")
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("stale timer repair must report changed=true")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("expected daemon-reload action: %v", err)
	}
	changed, err = reconcileTimer(context.Background(), opts, sshx.Target{SSH: "root@host"}, "/etc/fudge/nextcloud-production")
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("healthy unchanged timer must report changed=false")
	}
}

// Spec: PROV-014
func TestReconcileTimerReloadsWhenOnlyServiceUnitIsStale(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := baseConfig()
	serviceUnit, err := RenderServiceUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	timerUnit, err := RenderTimerUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	serviceFile := filepath.Join(dir, "service")
	timerFile := filepath.Join(dir, "timer")
	if err := os.WriteFile(serviceFile, []byte(serviceUnit), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(timerFile, []byte(timerUnit), 0o600); err != nil {
		t.Fatal(err)
	}
	serviceName, timerName := UnitNames("nextcloud", "production")
	marker := filepath.Join(dir, "reloaded")
	logPath := filepath.Join(dir, "ssh.log")
	body := fmt.Sprintf(`case "$last" in
  *"test -f"*%s*) exit 0 ;;
  *"test -f"*%s*) exit 0 ;;
  *"test -f"*fudge-nextcloud-production*) exit 1 ;;
  "cat '/etc/systemd/system/%s'") cat %s ;;
  "cat '/etc/systemd/system/%s'") cat %s ;;
  *"stat -c"*) echo "644 root:root" ;;
  *"mkdir -p"*) exit 0 ;;
  "systemctl daemon-reload"*) : > %s ;;
  "systemctl is-enabled '%s'") echo enabled ;;
  "systemctl is-active '%s'") echo active ;;
  "systemctl show -p NeedDaemonReload --value '%s'") echo no ;;
  "systemctl show -p NeedDaemonReload --value '%s'") if [ -f %s ]; then echo no; else echo yes; fi ;;
  *) echo "unexpected: $last" >&2; exit 99 ;;
esac`, serviceName, timerName, serviceName, sshx.ShellQuote(serviceFile), timerName, sshx.ShellQuote(timerFile), sshx.ShellQuote(marker), timerName, timerName, timerName, serviceName, sshx.ShellQuote(marker))
	runner := fakeSSH(t, logPath, body)
	opts := ReconcileOptions{Config: cfg, EnvName: "production", Runner: runner}
	changed, err := reconcileTimer(context.Background(), opts, sshx.Target{SSH: "root@host"}, "/etc/fudge/nextcloud-production")
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("stale service unit must trigger daemon-reload")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("expected daemon-reload for stale service unit: %v", err)
	}
}

// Spec: COORD-007, COORD-014
func TestSyncCoordinatorPeerKeyRequiresExistingKey(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{
		Project: config.ProjectConfig{Name: "proj", Coordinator: "host-a"},
		Hosts: map[string]config.HostConfig{
			"host-a": {SSH: "root@a"},
			"host-b": {SSH: "root@b", HostKey: "10.210.6.1 ssh-ed25519 PINNEDKEY"},
		},
	}
	preflights := map[string]*HostPreflight{
		"host-a": {Machine: "host-a", Target: sshx.Target{SSH: "root@a"}},
		"host-b": {Machine: "host-b", Target: sshx.Target{SSH: "root@b"}},
	}
	machines := map[string]UCMachine{
		"host-a": {Name: "host-a", Network: struct {
			Subnet       string
			ManagementIP string
		}{Subnet: "10.210.5.0/24"}},
		"host-b": {Name: "host-b", Network: struct {
			Subnet       string
			ManagementIP string
		}{Subnet: "10.210.6.0/24"}},
	}
	missingLog := filepath.Join(t.TempDir(), "missing.log")
	missingRunner := fakeSSH(t, missingLog, `case "$last" in
  *'[ ! -e "$key" ]'*) exit 42 ;;
  *) exit 0 ;;
esac`)
	if err := ensureCoordinatorPeerAccessMode(context.Background(), missingRunner, cfg, "prod", preflights, machines, false); err == nil || !strings.Contains(err.Error(), "no coordinator change") {
		t.Fatalf("sync missing key accepted: %v", err)
	}
	if strings.Contains(readLog(t, missingLog), "ssh-keygen") {
		t.Fatalf("sync generated a coordinator key:\n%s", readLog(t, missingLog))
	}
	publicKey := testCoordinatorPublicKey(t, "fudge-proj-prod")
	existingLog := filepath.Join(t.TempDir(), "existing.log")
	existingRunner := fakeSSH(t, existingLog, fmt.Sprintf(`case "$last" in
  *'[ ! -e "$key" ]'*) printf '%%s\n' %s ;;
  *"ssh-keygen -y"*) printf '%%s\n' %s ;;
  *"ssh-keygen"*) exit 99 ;;
  *) exit 0 ;;
esac`, sshx.ShellQuote(publicKey), sshx.ShellQuote(publicKey)))
	if err := ensureCoordinatorPeerAccessMode(context.Background(), existingRunner, cfg, "prod", preflights, machines, false); err != nil {
		t.Fatalf("sync with existing key failed: %v", err)
	}
	existingCommandLog := readLog(t, existingLog)
	if strings.Contains(existingCommandLog, "ssh-keygen -t") {
		t.Fatalf("sync generated a coordinator key:\n%s", existingCommandLog)
	}
	if !strings.Contains(existingCommandLog, "restrict,from=") || !strings.Contains(existingCommandLog, "--allowed-dir") {
		t.Fatalf("sync did not verify/authorize existing key:\n%s", existingCommandLog)
	}
	mismatchRunner := fakeSSH(t, filepath.Join(t.TempDir(), "mismatch.log"), fmt.Sprintf(`case "$last" in
  *'[ ! -e "$key" ]'*) printf '%%s\n' %s ;;
  *"authorized_keys"*) echo "conflict" >&2; exit 43 ;;
  *) exit 0 ;;
esac`, sshx.ShellQuote(publicKey)))
	if err := ensureCoordinatorPeerAccessMode(context.Background(), mismatchRunner, cfg, "prod", preflights, machines, false); err == nil || !strings.Contains(err.Error(), "manual rotation") {
		t.Fatalf("sync key mismatch accepted: %v", err)
	}
}

func TestVerifyCoordinatorKeyPairRejectsMismatch(t *testing.T) {
	t.Parallel()
	publicKey := testCoordinatorPublicKey(t, "fudge-proj-prod")
	parsed, err := parseCoordinatorPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	matchingKey := parsed.keyType + " " + parsed.blob
	matching := fakeSSH(t, filepath.Join(t.TempDir(), "match.log"), fmt.Sprintf(`case "$last" in
  *"ssh-keygen -y"*) printf '%%s\n' %s ;;
  *) exit 99 ;;
esac`, sshx.ShellQuote(matchingKey)))
	if err := verifyCoordinatorKeyPair(context.Background(), matching, sshx.Target{SSH: "root@a"}, PeerKeyPath("proj", "prod"), publicKey); err != nil {
		t.Fatalf("matching key pair rejected: %v", err)
	}
	otherKey := testCoordinatorPublicKey(t, "fudge-proj-prod")
	mismatch := fakeSSH(t, filepath.Join(t.TempDir(), "mismatch.log"), fmt.Sprintf(`case "$last" in
  *"ssh-keygen -y"*) printf '%%s\n' %s ;;
  *) exit 99 ;;
esac`, sshx.ShellQuote(otherKey)))
	if err := verifyCoordinatorKeyPair(context.Background(), mismatch, sshx.Target{SSH: "root@a"}, PeerKeyPath("proj", "prod"), publicKey); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("mismatched key pair accepted: %v", err)
	}
}

// Spec: DRL-001
func TestCheckDrillIsolationEnforcesLiveTargetSeparation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "ssh.log")
	runner := fakeSSH(t, logPath, `case "$last" in
  "test -S /run/uncloud/api/uncloud.sock") exit 1 ;;
  *"machine.json"*) exit 42 ;;
  *) echo "unexpected: $last" >&2; exit 99 ;;
esac`)
	cfg := baseConfig()
	target := sshx.Target{SSH: "root@drill"}
	if err := CheckDrillIsolation(context.Background(), runner, cfg, target, "drill", nil); err != nil {
		t.Fatalf("standalone drill host rejected: %v", err)
	}
	if err := CheckDrillIsolation(context.Background(), runner, cfg, target, "drill", []string{"root@staging"}); err != nil {
		t.Fatalf("distinct live target rejected: %v", err)
	}
	if err := CheckDrillIsolation(context.Background(), runner, cfg, target, "drill", []string{"root@drill"}); err == nil || !strings.Contains(err.Error(), "live-target") {
		t.Fatalf("drill host overlapping live target accepted: %v", err)
	}
	productionTarget := sshx.Target{SSH: "root@a"}
	if err := CheckDrillIsolation(context.Background(), runner, cfg, productionTarget, "drill", nil); err == nil || !strings.Contains(err.Error(), "production host") {
		t.Fatalf("drill host overlapping production accepted: %v", err)
	}
	socketRunner := fakeSSH(t, filepath.Join(dir, "socket.log"), `case "$last" in
  "test -S /run/uncloud/api/uncloud.sock") exit 0 ;;
  *) exit 1 ;;
esac`)
	if err := CheckDrillIsolation(context.Background(), socketRunner, cfg, target, "drill", nil); err == nil || !strings.Contains(err.Error(), "standalone") {
		t.Fatalf("drill host with uncloud socket accepted: %v", err)
	}
	transportRunner := fakeSSH(t, filepath.Join(dir, "transport.log"), `echo "ssh: connect failed" >&2; exit 255`)
	if err := CheckDrillIsolation(context.Background(), transportRunner, cfg, target, "drill", nil); err == nil {
		t.Fatal("drill isolation ssh failure accepted")
	}
}

// Spec: DRL-001
func TestPreflightDrillHostIsolation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "ssh.log")
	identityFile := filepath.Join(dir, "machine.json")
	socketPresent := filepath.Join(dir, "socket-present")
	identityAbsent := filepath.Join(dir, "identity-absent")
	if err := os.WriteFile(identityFile, []byte(`{"Name":"host-a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`case "$last" in
  "id -u") echo 0 ;;
  "uname -s") echo Linux ;;
  *"/run/systemd/system"*) exit 0 ;;
  *"uname -m"*) echo x86_64 ;;
  *"test -S /run/uncloud/api/uncloud.sock"*) if [ -f %s ]; then exit 0; fi; exit 1 ;;
  *"machine.json"*) if [ -f %s ]; then exit 42; fi; cat %s ;;
  *"docker version --format"*) echo "29.10.1" ;;
  *) echo "unexpected: $last" >&2; exit 99 ;;
esac`, sshx.ShellQuote(socketPresent), sshx.ShellQuote(identityAbsent), sshx.ShellQuote(identityFile))
	runner := fakeSSH(t, logPath, body)
	cfg := baseConfig()
	cfg.Drill.Host = "root@drill"
	if _, err := PreflightHost(context.Background(), runner, cfg, "drill", "root@drill", "drill"); err == nil || !strings.Contains(err.Error(), "production uncloud machine identity") {
		t.Fatalf("expected production identity rejection, got %v", err)
	}
	if err := os.WriteFile(identityAbsent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PreflightHost(context.Background(), runner, cfg, "drill", "root@drill", "drill"); err != nil {
		t.Fatalf("standalone drill host should pass: %v", err)
	}
	if err := os.Remove(identityAbsent); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identityFile, []byte(`{"Name":"other"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socketPresent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PreflightHost(context.Background(), runner, cfg, "drill", "root@drill", "drill"); err == nil || !strings.Contains(err.Error(), "standalone") {
		t.Fatalf("expected uncloud socket rejection, got %v", err)
	}
}

// Spec: DRL-001
func TestPreflightDrillUsesDrillHostKey(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.Drill.HostKey = "not-a-key"
	runner := &sshx.Runner{SSHBinary: "/bin/false"}
	if _, err := PreflightHost(context.Background(), runner, cfg, "drill", "root@drill", "drill"); err == nil || !strings.Contains(err.Error(), "configured host_key") {
		t.Fatalf("malformed [drill].host_key error = %v", err)
	}
}

func TestMapArchRejectsUnsupported(t *testing.T) {
	t.Parallel()
	if arch, err := mapArch("x86_64"); err != nil || arch != "amd64" {
		t.Fatalf("mapArch x86_64 = %q, %v", arch, err)
	}
	if arch, err := mapArch("aarch64"); err != nil || arch != "arm64" {
		t.Fatalf("mapArch aarch64 = %q, %v", arch, err)
	}
	if _, err := mapArch("riscv64"); err == nil {
		t.Fatal("expected unsupported arch rejection")
	}
}

// Spec: OPS-008
func TestCleanupRemovedEnvChecksFailsOnNonNotExistStatError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".fudgectl-state"), 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, ".fudgectl-state", "nextcloud-bad.json")
	if err := os.WriteFile(statePath, []byte(`{"project":"nextcloud","env":"bad\u0000env","hosts":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := ReconcileOptions{ConfigDir: dir, Config: baseConfig(), EnvName: "production"}
	if err := cleanupRemovedEnvChecks(context.Background(), opts, healthchecks.New("api-key", "")); err == nil || !strings.Contains(err.Error(), "stat overlay") {
		t.Fatalf("expected stat error to fail cleanup, got %v", err)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state file must remain after stat failure: %v", err)
	}
}

func TestEnsureCoordinatorPeerAccessFailsWithoutCoordinatorIPv4(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `exit 0`)
	cfg := &config.Config{
		Project: config.ProjectConfig{Name: "proj", Coordinator: "host-a"},
		Hosts: map[string]config.HostConfig{
			"host-a": {SSH: "root@a"},
			"host-b": {SSH: "root@b"},
		},
	}
	preflights := map[string]*HostPreflight{
		"host-a": {Machine: "host-a", Target: sshx.Target{SSH: "root@a"}},
		"host-b": {Machine: "host-b", Target: sshx.Target{SSH: "root@b"}},
	}
	machines := map[string]UCMachine{
		"host-a": {Name: "host-a"},
		"host-b": {Name: "host-b", Network: struct {
			Subnet       string
			ManagementIP string
		}{Subnet: "10.210.6.0/24"}},
	}
	if err := EnsureCoordinatorPeerAccess(context.Background(), runner, cfg, "prod", preflights, machines); err == nil || !strings.Contains(err.Error(), "IPv4 unavailable") {
		t.Fatalf("expected fail closed without coordinator IPv4, got %v", err)
	}
}

func TestRemoveTimerQueriesLoadedStateWithoutUnitFiles(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	serviceName, timerName := UnitNames("nextcloud", "production")
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	body := fmt.Sprintf(`case "$last" in
  "test -f '/etc/systemd/system/%s'") exit 1 ;;
  "test -f '/etc/systemd/system/%s'") exit 1 ;;
  "systemctl show -p LoadState --value '%s'") echo loaded ;;
  *"test -f"*fudge-nextcloud-production*) exit 1 ;;
  *) exit 0 ;;
esac`, serviceName, timerName, timerName)
	runner := fakeSSH(t, logPath, body)
	opts := ReconcileOptions{Config: cfg, EnvName: "production", Runner: runner}
	if err := removeTimer(context.Background(), opts, sshx.Target{SSH: "root@peer"}); err != nil {
		t.Fatal(err)
	}
	log := readLog(t, logPath)
	if !strings.Contains(log, "systemctl disable --now '"+timerName+"'") {
		t.Fatalf("loaded timer without unit files was not disabled:\n%s", log)
	}
}

func TestRemoveTimerFailsOnDisableError(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	_, timerName := UnitNames("nextcloud", "production")
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, fmt.Sprintf(`case "$last" in
  "test -f '/etc/systemd/system/%s'") exit 0 ;;
  *"systemctl disable --now"*) echo "disable failed" >&2; exit 1 ;;
  *"test -f"*fudge-nextcloud-production*) exit 1 ;;
  *) exit 0 ;;
esac`, timerName))
	opts := ReconcileOptions{Config: cfg, EnvName: "production", Runner: runner}
	if err := removeTimer(context.Background(), opts, sshx.Target{SSH: "root@peer"}); err == nil || !strings.Contains(err.Error(), "remove timer") {
		t.Fatalf("systemctl disable error masked: %v", err)
	}
}

func TestRemoveLegacyUnitsOnlyWhenOwnedByHostDir(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	legacyService, legacyTimer := LegacyUnitNames("nextcloud", "production")
	servicePath := filepath.Join(UnitDir(), legacyService)
	timerPath := filepath.Join(UnitDir(), legacyTimer)
	rendered, err := RenderServiceUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	ownedFile := filepath.Join(t.TempDir(), "owned.service")
	if err := os.WriteFile(ownedFile, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	otherConfig := baseConfig()
	otherConfig.Project.Name = "other"
	otherRendered, err := RenderServiceUnit(otherConfig, "production")
	if err != nil {
		t.Fatal(err)
	}
	otherFile := filepath.Join(t.TempDir(), "other.service")
	if err := os.WriteFile(otherFile, []byte(otherRendered), 0o600); err != nil {
		t.Fatal(err)
	}
	bodyFor := func(contentFile string) string {
		return fmt.Sprintf(`case "$last" in
  "test -f '%s'") exit 0 ;;
  "cat '%s'") cat %s ;;
  *"test -f"*%s*) exit 1 ;;
  *) exit 0 ;;
esac`, servicePath, servicePath, sshx.ShellQuote(contentFile), legacyTimer)
	}
	ownedLog := filepath.Join(t.TempDir(), "owned.log")
	ownedRunner := fakeSSH(t, ownedLog, bodyFor(ownedFile))
	if _, err := removeLegacyUnitsIfOwned(context.Background(), ownedRunner, sshx.Target{SSH: "root@host"}, "nextcloud", "production"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readLog(t, ownedLog), "rm -f '"+timerPath+"' '"+servicePath+"'") {
		t.Fatalf("owned legacy unit was not removed:\n%s", readLog(t, ownedLog))
	}
	otherLog := filepath.Join(t.TempDir(), "other.log")
	otherRunner := fakeSSH(t, otherLog, bodyFor(otherFile))
	if _, err := removeLegacyUnitsIfOwned(context.Background(), otherRunner, sshx.Target{SSH: "root@host"}, "nextcloud", "production"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readLog(t, otherLog), "rm -f '"+timerPath+"'") || strings.Contains(readLog(t, otherLog), "systemctl disable") {
		t.Fatalf("legacy unit belonging to another host dir was removed:\n%s", readLog(t, otherLog))
	}
}

func TestServiceUnitReferencesHostDir(t *testing.T) {
	t.Parallel()
	dir := HostDir("proj", "prod")
	if !serviceUnitReferencesHostDir("EnvironmentFile=\""+dir+"/fudge.env\"\n", dir) {
		t.Fatal("EnvironmentFile reference not detected")
	}
	if !serviceUnitReferencesHostDir("ExecStart=/usr/local/bin/fudge --config \""+dir+"/fudge.toml\"\n", dir) {
		t.Fatal("ExecStart reference not detected")
	}
	if serviceUnitReferencesHostDir("# "+dir+"\nDescription="+dir+"\n", dir) {
		t.Fatal("comment/description reference must not count as ownership")
	}
}

func TestCleanupRemovedPeerRemovesAuthorizedKeysAndKnownHosts(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	knownHostsPath := PeerKnownHostsPath("nextcloud", "production")
	coordinatorKeyPath := PeerKeyPath("nextcloud", "production") + ".pub"
	body := fmt.Sprintf(`case "$last" in
  "id -u") echo 0 ;;
  "cat '%s'") printf '%%s\n' "ssh-ed25519 AAAACOORD `+PeerKeyComment("nextcloud", "production")+`" ;;
  "test -f '%s'") exit 0 ;;
  "cat '%s'") printf '10.210.6.1 ssh-ed25519 PEERKEY\n10.210.7.1 ssh-ed25519 OTHERKEY\n' ;;
  *"test -f"*fudge_nextcloud-production-69ec7b5c*) exit 1 ;;
  *) exit 0 ;;
esac`, coordinatorKeyPath, knownHostsPath, knownHostsPath)
	runner := fakeSSH(t, logPath, body)
	opts := ReconcileOptions{Config: cfg, EnvName: "production", Runner: runner}
	previous := &EnvState{Hosts: map[string]HostState{
		"host-b": {Machine: "host-b", SSH: "root@b", Role: "peer", PeerIP: "10.210.6.1"},
	}}
	current := &EnvState{Hosts: map[string]HostState{
		"host-a": {Machine: "host-a", SSH: "root@a", Role: "coordinator"},
	}}
	if err := cleanupRemovedHosts(context.Background(), opts, previous, current); err != nil {
		t.Fatal(err)
	}
	log := readLog(t, logPath)
	if !strings.Contains(log, "-v comment='"+PeerKeyComment("nextcloud", "production")+"'") || !strings.Contains(log, "-v blob='AAAACOORD'") {
		t.Fatalf("authorized_keys cleanup did not filter by comment and coordinator key blob:\n%s", log)
	}
	if !strings.Contains(log, "10.210.7.1 ssh-ed25519 OTHERKEY") {
		t.Fatalf("unrelated known_hosts entry was not preserved:\n%s", log)
	}
	if strings.Contains(log, "PEERKEY") {
		t.Fatalf("removed peer known_hosts entry was not deleted:\n%s", log)
	}
}

func TestPendingCleanupPersistsUntilCleanupConfirmed(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	opts := ReconcileOptions{Config: cfg, EnvName: "production"}
	previous := &EnvState{Hosts: map[string]HostState{
		"host-a":  {Machine: "host-a", SSH: "root@a-old", Role: "peer", PeerIP: "10.210.5.1"},
		"removed": {Machine: "removed", SSH: "root@removed", Role: "peer", PeerIP: "10.210.6.1"},
	}}
	pending := collectPendingCleanup(previous, map[string]bool{"root@a-new": true}, nil)
	if len(pending) != 2 || pending[0].SSH != "root@a-old" || pending[1].SSH != "root@removed" {
		t.Fatalf("pending cleanup = %+v, want old retargeted target and removed host", pending)
	}
	state := &EnvState{PendingCleanup: pending}
	failLog := filepath.Join(t.TempDir(), "fail.log")
	failRunner := fakeSSH(t, failLog, `case "$last" in
  "id -u") echo 0 ;;
  *"rm -rf"*) echo "cleanup failed" >&2; exit 1 ;;
  *) exit 0 ;;
esac`)
	opts.Runner = failRunner
	persistCalls := 0
	persist := func() error { persistCalls++; return nil }
	if err := cleanupPendingHosts(context.Background(), opts, state, &EnvState{Hosts: map[string]HostState{}}, persist); err == nil {
		t.Fatal("expected cleanup failure")
	}
	if len(state.PendingCleanup) != 2 || persistCalls != 0 {
		t.Fatalf("failed cleanup lost pending targets or persisted removal: pending=%+v persistCalls=%d", state.PendingCleanup, persistCalls)
	}
	successRunner := fakeSSH(t, filepath.Join(t.TempDir(), "success.log"), `case "$last" in
  "id -u") echo 0 ;;
  *) exit 0 ;;
esac`)
	opts.Runner = successRunner
	if err := cleanupPendingHosts(context.Background(), opts, state, &EnvState{Hosts: map[string]HostState{}}, persist); err != nil {
		t.Fatal(err)
	}
	if len(state.PendingCleanup) != 0 || persistCalls != 2 {
		t.Fatalf("confirmed cleanup did not clear pending targets: pending=%+v persistCalls=%d", state.PendingCleanup, persistCalls)
	}
}

// Spec: PROV-015
func TestForgetUnreachableHostValidation(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	pending := []HostState{{Machine: "host-old", SSH: "root@old", Role: "peer"}}
	cases := []struct {
		name      string
		requested []string
		mode      string
		wantErr   string
	}{
		{name: "valid removed pending", requested: []string{"host-old"}, mode: "sync"},
		{name: "declared host", requested: []string{"host-a"}, mode: "sync", wantErr: "still declared"},
		{name: "declared drill", requested: []string{"drill"}, mode: "sync", wantErr: "still declared"},
		{name: "not pending", requested: []string{"host-gone"}, mode: "sync", wantErr: "not in PendingCleanup"},
		{name: "duplicate", requested: []string{"host-old", "host-old"}, mode: "sync", wantErr: "duplicate"},
		{name: "empty", requested: []string{" "}, mode: "sync", wantErr: "non-empty"},
		{name: "init mode", requested: []string{"host-old"}, mode: "init", wantErr: "only valid with sync"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := validateForgetUnreachableHosts(cfg, pending, tc.requested, tc.mode)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validateForgetUnreachableHosts: %v", err)
				}
				if !got["host-old"] {
					t.Fatalf("valid forget host missing from set: %v", got)
				}
				return
			}
			if err == nil || !errors.Is(err, config.ErrUsage) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want usage error containing %q", err, tc.wantErr)
			}
		})
	}
}

// Spec: PROV-015
func TestCleanupPendingHostsRefusesForgetOnCanceledProbe(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	for _, tc := range []struct {
		name   string
		failID bool
	}{
		{name: "connect canceled", failID: true},
		{name: "probe canceled", failID: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hookPath := filepath.Join(t.TempDir(), "cancel-ssh")
			runner := &sshx.Runner{SSHBinary: hookPath, RunFunc: func(ctx context.Context, target sshx.Target, command string, stdin []byte, stdout, stderr io.Writer) (sshx.Result, error) {
				if command == "id -u" && !tc.failID {
					return sshx.Result{Stdout: "0"}, nil
				}
				return sshx.Result{}, context.Canceled
			}}
			opts := ReconcileOptions{Config: cfg, EnvName: "production", Runner: runner}
			state := &EnvState{PendingCleanup: []HostState{{Machine: "host-old", SSH: "root@old", Role: "peer"}}}
			result := &ReconcileResult{}
			err := cleanupPendingHostsWithForget(context.Background(), opts, state, &EnvState{Hosts: map[string]HostState{}}, func() error { return nil }, map[string]bool{"host-old": true}, result)
			if err == nil || !strings.Contains(err.Error(), "refusing --forget-unreachable-host host-old") {
				t.Fatalf("canceled probe error = %v", err)
			}
			if len(state.PendingCleanup) != 1 || len(result.ForgottenHosts) != 0 {
				t.Fatalf("canceled probe forgot host: pending=%+v forgotten=%+v", state.PendingCleanup, result.ForgottenHosts)
			}
		})
	}
}

// Spec: PROV-015
func TestCleanupPendingHostsRestoresPendingWhenPersistFails(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	runner := fakeSSH(t, filepath.Join(t.TempDir(), "unreachable.log"), `case "$last" in
  "id -u") echo "connection refused" >&2; exit 255 ;;
  *) exit 0 ;;
esac`)
	opts := ReconcileOptions{Config: cfg, EnvName: "production", Runner: runner}
	state := &EnvState{PendingCleanup: []HostState{{Machine: "host-old", SSH: "root@old", Role: "peer"}}}
	result := &ReconcileResult{}
	persistErr := errors.New("disk full")
	err := cleanupPendingHostsWithForget(context.Background(), opts, state, &EnvState{Hosts: map[string]HostState{}}, func() error { return persistErr }, map[string]bool{"host-old": true}, result)
	if !errors.Is(err, persistErr) {
		t.Fatalf("persist failure error = %v", err)
	}
	if len(state.PendingCleanup) != 1 || state.PendingCleanup[0].Machine != "host-old" {
		t.Fatalf("pending cleanup not restored after persist failure: %+v", state.PendingCleanup)
	}
	if len(result.ForgottenHosts) != 0 {
		t.Fatalf("audit recorded without durable removal: %+v", result.ForgottenHosts)
	}
}

// Spec: PROV-015
func TestCleanupPendingHostsForgetsOnlyUnreachableHosts(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	current := &EnvState{Hosts: map[string]HostState{}}
	pendingHost := HostState{Machine: "host-old", SSH: "root@old", Role: "peer"}

	unreachable := fakeSSH(t, filepath.Join(t.TempDir(), "unreachable.log"), `case "$last" in
  "id -u") echo "connection refused" >&2; exit 255 ;;
  *) exit 0 ;;
esac`)
	opts := ReconcileOptions{Config: cfg, EnvName: "production", Runner: unreachable}
	state := &EnvState{PendingCleanup: []HostState{pendingHost}}
	result := &ReconcileResult{}
	persistCalls := 0
	if err := cleanupPendingHostsWithForget(context.Background(), opts, state, current, func() error {
		persistCalls++
		return nil
	}, map[string]bool{"host-old": true}, result); err != nil {
		t.Fatalf("unreachable forget failed: %v", err)
	}
	if len(state.PendingCleanup) != 0 || persistCalls != 1 {
		t.Fatalf("unreachable host not removed/persisted: pending=%+v persist=%d", state.PendingCleanup, persistCalls)
	}
	if len(result.ForgottenHosts) != 1 || result.ForgottenHosts[0].Machine != "host-old" || result.ForgottenHosts[0].AuditNote == "" {
		t.Fatalf("forget audit = %+v", result.ForgottenHosts)
	}

	reachableFailure := fakeSSH(t, filepath.Join(t.TempDir(), "reachable-failure.log"), `case "$last" in
  "id -u") echo 0 ;;
  *"rm -rf"*) echo "cleanup failed" >&2; exit 1 ;;
  *) exit 0 ;;
esac`)
	opts.Runner = reachableFailure
	state = &EnvState{PendingCleanup: []HostState{pendingHost}}
	result = &ReconcileResult{}
	err := cleanupPendingHostsWithForget(context.Background(), opts, state, current, func() error { return nil }, map[string]bool{"host-old": true}, result)
	if err == nil || !strings.Contains(err.Error(), "refusing --forget-unreachable-host host-old") {
		t.Fatalf("reachable cleanup failure error = %v", err)
	}
	if len(state.PendingCleanup) != 1 || len(result.ForgottenHosts) != 0 {
		t.Fatalf("reachable host was forgotten: pending=%+v forgotten=%+v", state.PendingCleanup, result.ForgottenHosts)
	}

	reachable := fakeSSH(t, filepath.Join(t.TempDir(), "reachable.log"), `case "$last" in
  "id -u") echo 0 ;;
  *) exit 0 ;;
esac`)
	opts.Runner = reachable
	state = &EnvState{PendingCleanup: []HostState{pendingHost}}
	result = &ReconcileResult{}
	if err := cleanupPendingHostsWithForget(context.Background(), opts, state, current, func() error { return nil }, map[string]bool{"host-old": true}, result); err != nil {
		t.Fatalf("reachable cleanup failed: %v", err)
	}
	if len(state.PendingCleanup) != 0 || len(result.ForgottenHosts) != 0 {
		t.Fatalf("reachable host recorded as forgotten: pending=%+v forgotten=%+v", state.PendingCleanup, result.ForgottenHosts)
	}
	if len(result.Warnings) == 0 || !strings.Contains(strings.Join(result.Warnings, "\n"), "not recorded as forgotten") {
		t.Fatalf("reachable cleanup warning missing: %v", result.Warnings)
	}
}

// Spec: PROV-015
func TestForgetUnreachableHostClassifiesOnlyTransportErrors(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	for _, tc := range []struct {
		name      string
		stderr    string
		forgotten bool
	}{
		{name: "connection refused", stderr: "ssh: connect to host old port 22: Connection refused", forgotten: true},
		{name: "dns failure", stderr: "ssh: Could not resolve hostname old: Name or service not known", forgotten: true},
		{name: "connection timeout", stderr: "ssh: connect to host old port 22: Connection timed out", forgotten: true},
		{name: "host key verification", stderr: "Host key verification failed.", forgotten: false},
		{name: "authentication failure", stderr: "Permission denied (publickey).", forgotten: false},
		{name: "too many auth failures", stderr: "Received disconnect from old: Too many authentication failures", forgotten: false},
		{name: "empty stderr", stderr: "", forgotten: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := `exit 255`
			if tc.stderr != "" {
				body = fmt.Sprintf("printf '%%s\\n' %s >&2; exit 255", sshx.ShellQuote(tc.stderr))
			}
			runner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), body)
			opts := ReconcileOptions{Config: cfg, EnvName: "production", Runner: runner}
			state := &EnvState{PendingCleanup: []HostState{{Machine: "host-old", SSH: "root@old", Role: "peer"}}}
			result := &ReconcileResult{}
			err := cleanupPendingHostsWithForget(context.Background(), opts, state, &EnvState{Hosts: map[string]HostState{}}, func() error { return nil }, map[string]bool{"host-old": true}, result)
			if tc.forgotten {
				if err != nil {
					t.Fatalf("transport failure was not forgotten: %v", err)
				}
				if len(state.PendingCleanup) != 0 || len(result.ForgottenHosts) != 1 {
					t.Fatalf("transport failure forget state = %+v forgotten=%+v", state.PendingCleanup, result.ForgottenHosts)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "refusing --forget-unreachable-host host-old") {
				t.Fatalf("non-transport failure error = %v", err)
			}
			if len(state.PendingCleanup) != 1 || len(result.ForgottenHosts) != 0 {
				t.Fatalf("non-transport failure forgot host: pending=%+v forgotten=%+v", state.PendingCleanup, result.ForgottenHosts)
			}
		})
	}
}

func TestUploadBinaryRejectsChangedFileBeforeUpload(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "fudge")
	if err := os.WriteFile(path, []byte("changed-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `exit 0`)
	_, err := UploadBinary(context.Background(), runner, sshx.Target{SSH: "root@host"}, "/usr/local/bin/fudge", &BinaryArtifact{
		Path: path, SHA256: strings.Repeat("0", 64), Version: "0.1.0",
	})
	if err == nil || !strings.Contains(err.Error(), "changed after verification") {
		t.Fatalf("changed binary upload error = %v", err)
	}
	if data, readErr := os.ReadFile(logPath); readErr == nil && strings.TrimSpace(string(data)) != "" {
		t.Fatal("ssh commands ran for changed binary")
	}
}

func TestRenderServiceUnitRejectsUnsafePathOverrides(t *testing.T) {
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	t.Setenv("FUDGE_REMOTE_FUDGE_BIN", "/usr/local/bin/fudge\nExecStart=/bin/sh")
	if testmode.Enabled() {
		if _, err := RenderServiceUnit(baseConfig(), "production"); err == nil || !strings.Contains(err.Error(), "control characters") {
			t.Fatalf("newline binary path accepted: %v", err)
		}
		t.Setenv("FUDGE_REMOTE_FUDGE_BIN", "")
		t.Setenv("FUDGE_REMOTE_CONFIG_DIR", "relative/path")
		if _, err := RenderServiceUnit(baseConfig(), "production"); err == nil || !strings.Contains(err.Error(), "absolute") {
			t.Fatalf("relative config dir accepted: %v", err)
		}
		return
	}
	unit, err := RenderServiceUnit(baseConfig(), "production")
	if err != nil {
		t.Fatalf("production build rejected ignored test override: %v", err)
	}
	if !strings.Contains(unit, `ExecStart="/usr/local/bin/fudge"`) || strings.Contains(unit, "ExecStart=/bin/sh") {
		t.Fatalf("production service unit honored test override:\n%s", unit)
	}
}

// Spec: CFG-025
func TestSystemdTimeoutDerivedFromDeadlines(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.Deadlines = config.DeadlinesConfig{
		Backup: "2h", Prune: "1h", Restore: "3h", OfflineDrill: "4h", LiveDrill: "5h",
	}
	service, err := RenderServiceUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(service, "TimeoutStartSec=185min") {
		t.Fatalf("service unit did not derive timeout from deadlines:\n%s", service)
	}
	cfg.Deadlines.Backup = "1m30s"
	cfg.Deadlines.Prune = "1m"
	service, err = RenderServiceUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(service, "TimeoutStartSec=450s") {
		t.Fatalf("service unit did not render second-granularity timeout:\n%s", service)
	}
}

func liveIsolationConfigs() (*config.Config, *config.Config) {
	production := baseConfig()
	production.Project.Coordinator = "host-a"
	live := &config.Config{
		Schema:         1,
		UncloudContext: "staging",
		Project:        config.ProjectConfig{Name: "nextcloud", Coordinator: "stage"},
		Hosts:          map[string]config.HostConfig{"stage": {SSH: "root@stage"}},
		Drill:          config.DrillConfig{LiveTarget: true},
	}
	return production, live
}

func liveIsolationRunner(identities, machineIDs map[string]string, unreachable map[string]bool) *sshx.Runner {
	return &sshx.Runner{RunFunc: func(_ context.Context, target sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		if unreachable[target.SSH] {
			return sshx.Result{}, fmt.Errorf("injected unreachable host %s", target.SSH)
		}
		switch {
		case strings.Contains(command, "id -u"):
			return sshx.Result{ExitCode: 0, Stdout: "0\n"}, nil
		case strings.Contains(command, "/var/lib/uncloud/machine.json"):
			if value, ok := identities[target.SSH]; ok {
				return sshx.Result{ExitCode: 0, Stdout: value}, nil
			}
			return sshx.Result{ExitCode: 42}, nil
		case strings.Contains(command, "/etc/machine-id"):
			if value, ok := machineIDs[target.SSH]; ok {
				return sshx.Result{ExitCode: 0, Stdout: value + "\n"}, nil
			}
			return sshx.Result{ExitCode: 0, Stdout: "machine-id-" + target.SSH + "\n"}, nil
		}
		return sshx.Result{ExitCode: 0}, nil
	}}
}

// Spec: CFG-014, CFG-024, DRL-001
func TestCheckLiveTargetIsolationRejectsResolvedAddressOverlap(t *testing.T) {
	t.Parallel()
	production, live := liveIsolationConfigs()
	production.Hosts = map[string]config.HostConfig{"host-a": {SSH: "root@127.0.0.1"}}
	live.Hosts = map[string]config.HostConfig{"stage": {SSH: "root@localhost"}}
	runner := liveIsolationRunner(nil, nil, nil)
	err := CheckLiveTargetIsolation(context.Background(), runner, production, live, sshx.Target{SSH: "root@localhost"}, "stage")
	if err == nil || !strings.Contains(err.Error(), "resolves to production host") {
		t.Fatalf("DNS alias overlap error = %v, want resolves to production host", err)
	}
}

// Spec: CFG-014, CFG-024, DRL-001
func TestCheckLiveTargetIsolationStrictMachineIdentityAndMachineID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("missing machine identity fails closed unless allowed", func(t *testing.T) {
		t.Parallel()
		production, live := liveIsolationConfigs()
		runner := liveIsolationRunner(nil, nil, nil)
		target := sshx.Target{SSH: "root@stage"}
		if err := CheckLiveTargetIsolation(ctx, runner, production, live, target, "stage"); err == nil || !strings.Contains(err.Error(), "machine.json is missing") {
			t.Fatalf("missing machine identity error = %v, want machine.json is missing", err)
		}
		opts := LiveTargetIsolationOptions{AllowMissingMachineIdentity: true}
		if err := CheckLiveTargetIsolationWithOptions(ctx, runner, production, live, target, "stage", opts); err != nil {
			t.Fatalf("allowed missing machine identity rejected: %v", err)
		}
	})
	t.Run("whitespace machine name fails closed", func(t *testing.T) {
		t.Parallel()
		production, live := liveIsolationConfigs()
		runner := liveIsolationRunner(map[string]string{"root@stage": `{"Name":"   "}`}, nil, nil)
		target := sshx.Target{SSH: "root@stage"}
		if err := CheckLiveTargetIsolation(ctx, runner, production, live, target, "stage"); err == nil || !strings.Contains(err.Error(), "does not contain a machine name") {
			t.Fatalf("empty machine name error = %v, want does not contain a machine name", err)
		}
		opts := LiveTargetIsolationOptions{AllowMissingMachineIdentity: true}
		if err := CheckLiveTargetIsolationWithOptions(ctx, runner, production, live, target, "stage", opts); err != nil {
			t.Fatalf("allowed empty machine name rejected: %v", err)
		}
	})
	t.Run("shared machine-id with production host fails", func(t *testing.T) {
		t.Parallel()
		production, live := liveIsolationConfigs()
		runner := liveIsolationRunner(
			map[string]string{"root@stage": `{"Name":"stage"}`},
			map[string]string{"root@stage": "shared-machine-id", "root@a": "shared-machine-id"},
			nil,
		)
		err := CheckLiveTargetIsolation(ctx, runner, production, live, sshx.Target{SSH: "root@stage"}, "stage")
		if err == nil || !strings.Contains(err.Error(), "machine-id") || !strings.Contains(err.Error(), "host-a") {
			t.Fatalf("shared machine-id error = %v, want machine-id host-a", err)
		}
	})
	t.Run("drill machine identity is forbidden", func(t *testing.T) {
		t.Parallel()
		production, live := liveIsolationConfigs()
		runner := liveIsolationRunner(
			map[string]string{"root@stage": `{"Name":"drillbox"}`, "root@drill": `{"Name":"drillbox"}`},
			nil,
			nil,
		)
		err := CheckLiveTargetIsolation(ctx, runner, production, live, sshx.Target{SSH: "root@stage"}, "stage")
		if err == nil || !strings.Contains(err.Error(), "production uncloud machine identity") || !strings.Contains(err.Error(), "drillbox") {
			t.Fatalf("drill identity error = %v, want production uncloud machine identity drillbox", err)
		}
	})
	t.Run("unreachable production and drill hosts are best-effort", func(t *testing.T) {
		t.Parallel()
		production, live := liveIsolationConfigs()
		runner := liveIsolationRunner(
			map[string]string{"root@stage": `{"Name":"stage"}`},
			nil,
			map[string]bool{"root@a": true, "root@b": true, "root@drill": true},
		)
		if err := CheckLiveTargetIsolation(ctx, runner, production, live, sshx.Target{SSH: "root@stage"}, "stage"); err != nil {
			t.Fatalf("unreachable production/drill hosts rejected live target: %v", err)
		}
	})
}
