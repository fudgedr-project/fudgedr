package provision

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func TestSliceFHostPathOverrides(t *testing.T) {
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	t.Setenv("FUDGE_REMOTE_CONFIG_DIR", "/srv/custom/fudge")
	t.Setenv("FUDGE_REMOTE_FUDGE_BIN", "/opt/fudge/bin/fudge")
	t.Setenv("FUDGE_PEER_KEY", "/srv/keys/peer_ed25519")
	t.Setenv("FUDGE_PEER_KNOWN_HOSTS", "/srv/keys/known_hosts")
	if testmode.Enabled() {
		if got := HostDir("nextcloud", "production"); got != "/srv/custom/fudge" {
			t.Fatalf("HostDir override = %q", got)
		}
		if got := FudgeBinaryPath(); got != "/opt/fudge/bin/fudge" {
			t.Fatalf("FudgeBinaryPath override = %q", got)
		}
		if got := PeerKeyPath("nextcloud", "production"); got != "/srv/keys/peer_ed25519" {
			t.Fatalf("PeerKeyPath override = %q", got)
		}
		if got := PeerKnownHostsPath("nextcloud", "production"); got != "/srv/keys/known_hosts" {
			t.Fatalf("PeerKnownHostsPath override = %q", got)
		}
		unit, err := RenderServiceUnit(baseConfig(), "production")
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			`EnvironmentFile="/srv/custom/fudge/fudge.env"`,
			`ExecStart="/opt/fudge/bin/fudge" --config "/srv/custom/fudge/fudge.toml"`,
		} {
			if !strings.Contains(unit, want) {
				t.Fatalf("service unit missing override path %q:\n%s", want, unit)
			}
		}
	} else {
		if got := HostDir("nextcloud", "production"); got != "/etc/fudge/"+config.EnvKey("nextcloud", "production") {
			t.Fatalf("production HostDir honored override = %q", got)
		}
		if got := FudgeBinaryPath(); got != "/usr/local/bin/fudge" {
			t.Fatalf("production FudgeBinaryPath honored override = %q", got)
		}
		if got := PeerKeyPath("nextcloud", "production"); got != "/root/.ssh/fudge_"+config.EnvKey("nextcloud", "production")+"_ed25519" {
			t.Fatalf("production PeerKeyPath honored override = %q", got)
		}
		if got := PeerKnownHostsPath("nextcloud", "production"); got != "/root/.ssh/fudge_"+config.EnvKey("nextcloud", "production")+"_known_hosts" {
			t.Fatalf("production PeerKnownHostsPath honored override = %q", got)
		}
	}
	t.Setenv("FUDGE_REMOTE_CONFIG_DIR", "")
	t.Setenv("FUDGE_REMOTE_FUDGE_BIN", "")
	t.Setenv("FUDGE_PEER_KEY", "")
	t.Setenv("FUDGE_PEER_KNOWN_HOSTS", "")
	if got := HostDir("nextcloud", "production"); got != "/etc/fudge/"+config.EnvKey("nextcloud", "production") {
		t.Fatalf("default HostDir = %q", got)
	}
	if got := FudgeBinaryPath(); got != "/usr/local/bin/fudge" {
		t.Fatalf("default FudgeBinaryPath = %q", got)
	}
}

func TestHostPathOverridesRequireTestMode(t *testing.T) {
	t.Setenv("FUDGE_E2E_TEST_MODE", "")
	t.Setenv("FUDGE_REMOTE_CONFIG_DIR", "/srv/custom/fudge")
	t.Setenv("FUDGE_REMOTE_FUDGE_BIN", "/opt/fudge/bin/fudge")
	t.Setenv("FUDGE_PEER_KEY", "/srv/keys/peer_ed25519")
	t.Setenv("FUDGE_PEER_KNOWN_HOSTS", "/srv/keys/known_hosts")
	if got := HostDir("nextcloud", "production"); got != "/etc/fudge/"+config.EnvKey("nextcloud", "production") {
		t.Fatalf("HostDir override without test mode = %q", got)
	}
	if got := FudgeBinaryPath(); got != "/usr/local/bin/fudge" {
		t.Fatalf("FudgeBinaryPath override without test mode = %q", got)
	}
	if got := PeerKeyPath("nextcloud", "production"); got != "/root/.ssh/fudge_"+config.EnvKey("nextcloud", "production")+"_ed25519" {
		t.Fatalf("PeerKeyPath override without test mode = %q", got)
	}
	if got := PeerKnownHostsPath("nextcloud", "production"); got != "/root/.ssh/fudge_"+config.EnvKey("nextcloud", "production")+"_known_hosts" {
		t.Fatalf("PeerKnownHostsPath override without test mode = %q", got)
	}
}

func TestSliceFClockSkewAndNTPChecks(t *testing.T) {
	serverNow := time.Now().UTC().Truncate(time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("method = %s, want HEAD", r.Method)
		}
		w.Header().Set("Date", serverNow.Format(http.TimeFormat))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	epoch := strconv.FormatInt(serverNow.Add(31*time.Second).Unix(), 10)
	runner := fakeSSH(t, logPath, fmt.Sprintf(`case "$last" in
  "date -u +%%s") echo %s ;;
  *"timedatectl"*) echo no ;;
  *) exit 99 ;;
esac`, epoch))
	target := sshx.Target{SSH: "root@a"}
	err := CheckHostClockSkew(context.Background(), runner, target, "host-a", server.URL)
	if err == nil || !strings.Contains(err.Error(), "exceeds tolerance") {
		t.Fatalf("expected clock skew failure, got %v", err)
	}
	okEpoch := strconv.FormatInt(serverNow.Add(29*time.Second).Unix(), 10)
	okRunner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), fmt.Sprintf(`case "$last" in
  "date -u +%%s") echo %s ;;
  *) exit 99 ;;
esac`, okEpoch))
	if err := CheckHostClockSkew(context.Background(), okRunner, target, "host-a", server.URL); err != nil {
		t.Fatalf("29s skew rejected: %v", err)
	}
	if warning := CheckHostNTP(context.Background(), runner, target, "host-a"); !strings.Contains(warning, "NTP is not enabled") {
		t.Fatalf("NTP no warning = %q", warning)
	}
	unavailable := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `exit 42`)
	if warning := CheckHostNTP(context.Background(), unavailable, target, "host-a"); !strings.Contains(warning, "unavailable") {
		t.Fatalf("NTP unavailable warning = %q", warning)
	}
	enabled := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), `echo yes`)
	if warning := CheckHostNTP(context.Background(), enabled, target, "host-a"); warning != "" {
		t.Fatalf("NTP yes warning = %q", warning)
	}
}

func TestSliceFPreflightClockSkewFailsAndNTPWarns(t *testing.T) {
	serverNow := time.Now().UTC().Truncate(time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", serverNow.Format(http.TimeFormat))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	cfg := baseConfig()
	cfg.S3.Endpoint = server.URL
	identityPath := filepath.Join(t.TempDir(), "machine.json")
	if err := os.WriteFile(identityPath, []byte(`{"Name":"host-a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`case "$last" in
  "id -u") echo 0 ;;
  "uname -s") echo Linux ;;
  *"/run/systemd/system"*) exit 0 ;;
  *"uname -m"*) echo x86_64 ;;
  *"uncloudd version"*) echo "Version: 0.22.1" ;;
  *"docker version --format"*) echo "29.10.1" ;;
  *"test -S /run/uncloud/api/uncloud.sock"*) exit 0 ;;
  *"machine.json"*) if [ ! -e %s ]; then exit 42; fi; cat %s ;;
  "date -u +%%s") echo %s ;;
  *"timedatectl"*) echo no ;;
  *) echo "unexpected command: $last" >&2; exit 99 ;;
esac`, sshx.ShellQuote(identityPath), sshx.ShellQuote(identityPath), strconv.FormatInt(serverNow.Add(time.Hour).Unix(), 10))
	runner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), body)
	if _, err := PreflightHost(context.Background(), runner, cfg, "host-a", "root@a", "coordinator"); err == nil || !strings.Contains(err.Error(), "clock skew") {
		t.Fatalf("preflight accepted skewed host clock: %v", err)
	}
	freshBody := strings.Replace(body, strconv.FormatInt(serverNow.Add(time.Hour).Unix(), 10), strconv.FormatInt(serverNow.Unix(), 10), 1)
	runner = fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), freshBody)
	preflight, err := PreflightHost(context.Background(), runner, cfg, "host-a", "root@a", "coordinator")
	if err != nil {
		t.Fatalf("preflight rejected fresh host: %v", err)
	}
	if len(preflight.Warnings) == 0 || !strings.Contains(strings.Join(preflight.Warnings, ";"), "NTP") {
		t.Fatalf("preflight missing NTP warning: %v", preflight.Warnings)
	}
}

func TestSliceFMachineIdentityUninitializedAllowedOnlyForLiveTarget(t *testing.T) {
	t.Parallel()
	identityPath := filepath.Join(t.TempDir(), "machine.json")
	runner := fakeSSH(t, filepath.Join(t.TempDir(), "ssh.log"), fmt.Sprintf(`if [ ! -e %s ]; then exit 42; fi; cat %s`, sshx.ShellQuote(identityPath), sshx.ShellQuote(identityPath)))
	target := sshx.Target{SSH: "root@stage"}
	if err := checkUncloudMachineNameForRole(context.Background(), runner, target, "stage-a", false); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Fatalf("missing identity error = %v", err)
	}
	if err := checkUncloudMachineNameForRole(context.Background(), runner, target, "stage-a", true); err != nil {
		t.Fatalf("live-target absent identity rejected: %v", err)
	}
	if err := os.WriteFile(identityPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkUncloudMachineNameForRole(context.Background(), runner, target, "stage-a", true); err != nil {
		t.Fatalf("live-target empty identity rejected: %v", err)
	}
	if err := checkUncloudMachineNameForRole(context.Background(), runner, target, "stage-a", false); err == nil {
		t.Fatal("empty identity accepted for non-live-target role")
	}
	if err := os.WriteFile(identityPath, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkUncloudMachineNameForRole(context.Background(), runner, target, "stage-a", true); err == nil || !strings.Contains(err.Error(), "parse") {
		t.Fatalf("malformed identity error = %v", err)
	}
}

func TestSliceFResolveBinaryErrorsAreUsage(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "fudge-linux-amd64")
	if err := os.WriteFile(binaryPath, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FUDGE_FUDGE_BINARY_AMD64", binaryPath)
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", strings.Repeat("0", 64))
	t.Setenv("FUDGE_VERSION", "1.2.3")
	_, err := ResolveFudgeBinary("amd64")
	if err == nil || !errors.Is(err, config.ErrUsage) {
		t.Fatalf("mismatched pin error = %v, want ErrUsage", err)
	}
	t.Setenv("FUDGE_FUDGE_BINARY_AMD64", "")
	t.Setenv("FUDGE_FUDGE_BINARY", "")
	_, err = ResolveFudgeBinary("amd64")
	if err == nil || !errors.Is(err, config.ErrUsage) {
		t.Fatalf("missing fudge binary error = %v, want ErrUsage", err)
	}
	t.Setenv("FUDGE_RESTIC_BINARY_ARM64", "")
	t.Setenv("FUDGE_RESTIC_BINARY", "")
	_, err = ResolveResticBinary("arm64")
	if err == nil || !errors.Is(err, config.ErrUsage) {
		t.Fatalf("missing restic error = %v, want ErrUsage", err)
	}
}
