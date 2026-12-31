package doctor_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/doctor"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/healthchecks"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func TestDoctorWarnsOnWeakSecrets(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})
	sign.RegisterSecrets([]string{"ab"})
	runner := &doctor.DoctorRunner{RT: &Runtime{}, Result: &DoctorResult{OK: true}}
	runner.CheckWeakSecrets()
	status, message := DoctorCheckStatus(runner.Result, "weak-secrets")
	if status != "warning" || !strings.Contains(message, "shorter than 8 bytes") {
		t.Fatalf("weak-secrets check = %q %q", status, message)
	}
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})
	runner = &doctor.DoctorRunner{RT: &Runtime{}, Result: &DoctorResult{OK: true}}
	runner.CheckWeakSecrets()
	status, _ = DoctorCheckStatus(runner.Result, "weak-secrets")
	if status != "ok" {
		t.Fatalf("weak-secrets empty status = %q", status)
	}
}

func TestDoctorFailuresIncludeRemediation(t *testing.T) {
	t.Parallel()
	runner := &doctor.DoctorRunner{RT: &Runtime{}, Result: &DoctorResult{OK: true}}
	runner.Fail("restic-repo", "repository missing")
	status, _ := DoctorCheckStatus(runner.Result, "restic-repo")
	if status != "failure" {
		t.Fatalf("restic-repo status = %q", status)
	}
	if len(runner.Result.Checks) != 1 || runner.Result.Checks[0].Remediation == "" {
		t.Fatalf("failure remediation missing: %+v", runner.Result.Checks)
	}
	runner.Info("single-copy", "no replica")
	status, _ = DoctorCheckStatus(runner.Result, "single-copy")
	if status != "info" {
		t.Fatalf("single-copy status = %q, want info", status)
	}
}

func TestDoctorS3EndpointWarningUsesEnvFileOptIn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		endpoint    string
		secrets     map[string]string
		wantStatus  string
		wantMessage string
	}{
		{name: "no opt-in", endpoint: "http://s3.example.com", secrets: map[string]string{"FUDGE_E2E_TEST_MODE": "0"}},
		{name: "env opt-in non-loopback", endpoint: "http://s3.example.com", secrets: map[string]string{"FUDGE_ALLOW_INSECURE_S3": "1", "FUDGE_E2E_TEST_MODE": "0"}, wantStatus: "failure", wantMessage: "non-loopback"},
		{name: "env opt-in non-loopback test mode", endpoint: "http://s3.example.com", secrets: map[string]string{"FUDGE_ALLOW_INSECURE_S3": "1", "FUDGE_E2E_TEST_MODE": "1"}, wantStatus: "warning", wantMessage: "plain http"},
		{name: "loopback opt-in", endpoint: "http://127.0.0.1:9000", secrets: map[string]string{"FUDGE_ALLOW_INSECURE_S3": "1"}, wantStatus: "warning", wantMessage: "plain http"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt := &Runtime{
				Config:  &config.Config{S3: config.S3Config{Endpoint: tc.endpoint}},
				Secrets: &config.Secrets{Values: tc.secrets},
			}
			runner := &doctor.DoctorRunner{RT: rt, Result: &DoctorResult{OK: true}}
			runner.CheckS3Endpoint()
			status, message := DoctorCheckStatus(runner.Result, "s3-endpoint")
			wantStatus, wantMessage := tc.wantStatus, tc.wantMessage
			if tc.name == "env opt-in non-loopback test mode" && !testmode.EnabledBySecret("1") {
				wantStatus, wantMessage = "failure", "non-loopback"
			}
			if status != wantStatus {
				t.Fatalf("s3 endpoint check status = %q %q, want %q", status, message, wantStatus)
			}
			if wantMessage != "" && !strings.Contains(message, wantMessage) {
				t.Fatalf("s3 endpoint check message = %q, want substring %q", message, wantMessage)
			}
		})
	}
}

func TestDoctorReportsNewerFailedRunAndMarkerArchives(t *testing.T) {
	t.Parallel()
	_, store := NewReviewFlowStore(t, nil)
	ctx := context.Background()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	older := FlowRecord(s3store.NewRunID(now.Add(-2*time.Hour)), "aa110004", now.Add(-2*time.Hour))
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, older); err != nil {
		t.Fatal(err)
	}
	newer := FlowRecord(s3store.NewRunID(now), "aa110005", now)
	newer.Status = s3store.RunStatusFailed
	newer.Error = "newer failure"
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, newer); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, "drills/live/archive/20260101T000000Z-abcdef.json", []byte("{}"), "application/json"); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Store: store, PublicKey: publicKey, PrivateKey: privateKey}
	runner := &doctor.DoctorRunner{RT: rt, Result: &DoctorResult{OK: true}}
	runner.CheckRunRecords(ctx)
	status, message := DoctorCheckStatus(runner.Result, "run-records-newer")
	if status != "warning" || !strings.Contains(message, newer.RunID) {
		t.Fatalf("run-records-newer = %q %q", status, message)
	}
	runner.CheckDrillMarkers(ctx)
	status, message = DoctorCheckStatus(runner.Result, "drill-marker-live-archive")
	if status != "warning" || !strings.Contains(message, "archive") {
		t.Fatalf("drill-marker-live-archive = %q %q", status, message)
	}
}

func TestDoctorScaffoldedClusterHealthyWithDrillHostKey(t *testing.T) {
	ctx := context.Background()
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})

	publicKeyText, privateKeyText, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := sign.ParsePublicKey(publicKeyText)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := sign.ParsePrivateKey(privateKeyText)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeDoctorFixture := func(name, content string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	writeDoctorFixture("fudge.toml", fmt.Sprintf(`schema = 1

[project]
name = "app"
schedule = "daily 02:00"
compose = ["compose.yaml"]

[retention]
keep_last = 7
keep_failed_days = 7

[signing]
public_key = %q
`, publicKeyText), 0o644)
	writeDoctorFixture("fudge.production.toml", `uncloud_context = "prod-ctx"

[project]
coordinator = "app-production-1"

[s3]
endpoint = "https://s3.example.com"
bucket = "app-production"

[hosts.app-production-1]
ssh = "root@203.0.113.10"

[drill]
host = "root@203.0.113.20:2222"
host_key = "10.210.5.2 ssh-ed25519 AAAA"
live_every = "off"

[quiesce]
services = ["app"]

[drivers.app_data]
type = "volume"
host = "app-production-1"
service = "app"
volume = "app_data"
`, 0o644)
	writeDoctorFixture("compose.yaml", `services:
  app:
    image: alpine:3.20
    command: ["sleep", "infinity"]
    volumes:
      - app_data:/data

volumes:
  app_data:
`, 0o644)
	envPath := writeDoctorFixture("env.production.sh", `RESTIC_PASSWORD="coordinator-secret"
RESTIC_PASSWORD_DRILL="drill-secret"
HEALTHCHECKS_API_KEY="hc-api-key"
HEALTHCHECKS_PING_KEY="ping-key"
`, 0o600)
	secrets, err := config.ResolveEnvFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "fudge.toml")
	cfg, canonical, err := config.LoadEnvironmentWithOptions(configPath, "production", config.LoadOptions{ComposeVariables: secrets.Values})
	if err != nil {
		t.Fatal(err)
	}
	// Keep the offline clock-skew probe deterministic; endpoint policy is
	// covered by dedicated S3 endpoint tests.
	cfg.S3.Endpoint = ""
	metricsPath := filepath.Join(dir, "fudge.prom")
	cfg.Metrics.Textfile = metricsPath
	canonicalBytes := []byte(canonical)
	hostCanonical, err := config.RenderHostShippedTOML(canonicalBytes)
	if err != nil {
		t.Fatal(err)
	}
	expectedConfigHash := config.ConfigHash(hostCanonical)

	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ucScript := `#!/bin/sh
cat <<'EOF'
[{"Name":"app-production-1","ID":"m-1","State":"up","Hostname":"app-production-1","Arch":"amd64","DaemonVersion":"0.22.1","Network":{"Subnet":"10.210.0.0/24","ManagementIP":"fdcc::1"}}]
EOF
`
	if err := os.WriteFile(filepath.Join(binDir, "uc"), []byte(ucScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	fudgeBytes := []byte("fudge-linux-binary")
	resticBytes := []byte("restic-linux-binary")
	fudgePath := filepath.Join(dir, "fudge-linux-arm64")
	resticPath := filepath.Join(dir, "restic-linux-arm64")
	if err := os.WriteFile(fudgePath, fudgeBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resticPath, resticBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	fudgeSum := sha256.Sum256(fudgeBytes)
	resticSum := sha256.Sum256(resticBytes)
	fudgeHash := hex.EncodeToString(fudgeSum[:])
	resticHash := hex.EncodeToString(resticSum[:])
	t.Setenv("FUDGE_FUDGE_BINARY_ARM64", fudgePath)
	t.Setenv("FUDGE_FUDGE_SHA256_ARM64", fudgeHash)
	t.Setenv("FUDGE_VERSION", "1.0.0")
	t.Setenv("FUDGE_RESTIC_BINARY_ARM64", resticPath)
	t.Setenv("FUDGE_RESTIC_SHA256_ARM64", resticHash)
	t.Setenv("FUDGE_RESTIC_VERSION", "0.20.0")

	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(ctx, server.URL, "app-production", "app/production",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	lease, err := s3store.AcquireLease(ctx, store, "app", "production", "owner", "run-1", "backup", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	record := s3store.RunRecord{
		Schema: 1, RunID: s3store.NewRunID(now), Project: "app", Env: "production",
		Status: s3store.RunStatusCommitted, StartedAt: now.Format(time.RFC3339),
		FinishedAt: now.Add(time.Minute).Format(time.RFC3339),
	}
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, record); err != nil {
		t.Fatal(err)
	}
	attempt := s3store.DrillAttempt{
		AttemptID: "offline-attempt", RunID: record.RunID, Timestamp: now.Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "root@203.0.113.20",
		Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(ctx, store, privateKey, "offline", "app", "production", attempt); err != nil {
		t.Fatal(err)
	}
	specs, err := provision.DeriveChecks(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	checks := make([]healthchecks.Check, 0, len(specs))
	for _, spec := range specs {
		check := healthchecks.Check{
			Name: spec.Name, Slug: spec.Slug, UUID: spec.Slug,
			Timeout: int(spec.Period.Seconds()), Grace: int(spec.Grace.Seconds()),
			Status: "new",
		}
		if spec.Kind != "live-drill" {
			check.Status = "up"
			check.LastPing = now.Add(-time.Minute).Format(time.RFC3339)
		}
		checks = append(checks, check)
	}
	healthServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"checks": checks})
	}))
	defer healthServer.Close()
	var drillKnownHosts []string
	var drillKnownHostsMu sync.Mutex
	rt := &Runtime{
		Config: cfg, ConfigPath: configPath, ConfigDir: dir, EnvName: "production",
		Canonical: canonicalBytes, ConfigHash: config.ConfigHash(canonicalBytes),
		Store: store, PublicKey: publicKey, PrivateKey: privateKey, Secrets: secrets,
		Health: &healthchecks.Client{APIKey: "hc-key", APIBaseURL: healthServer.URL, HTTPClient: healthServer.Client()},
		SSH: &sshx.Runner{RunFunc: func(_ context.Context, target sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
			switch {
			case strings.Contains(command, "df -Pk"):
				return sshx.Result{ExitCode: 0, Stdout: "10485760\n"}, nil
			case strings.Contains(command, "id -u"):
				if target.SSH == "root@203.0.113.20:2222" && target.KnownHostsFile != "" {
					data, err := os.ReadFile(target.KnownHostsFile)
					if err != nil {
						return sshx.Result{}, err
					}
					drillKnownHostsMu.Lock()
					drillKnownHosts = append(drillKnownHosts, string(data))
					drillKnownHostsMu.Unlock()
				}
				return sshx.Result{ExitCode: 0, Stdout: "0"}, nil
			case strings.Contains(command, "timedatectl"):
				return sshx.Result{ExitCode: 0, Stdout: "yes"}, nil
			case strings.Contains(command, "uname -s"):
				return sshx.Result{ExitCode: 0, Stdout: "Linux"}, nil
			case strings.Contains(command, "uname -m"):
				return sshx.Result{ExitCode: 0, Stdout: "aarch64"}, nil
			case strings.Contains(command, "uncloudd version"):
				return sshx.Result{ExitCode: 0, Stdout: "Version: 0.22.1"}, nil
			case strings.Contains(command, "sha256sum"):
				switch {
				case strings.Contains(command, provision.FudgeBinaryPath()):
					return sshx.Result{ExitCode: 0, Stdout: fudgeHash}, nil
				case strings.Contains(command, "/usr/local/bin/restic"):
					return sshx.Result{ExitCode: 0, Stdout: resticHash}, nil
				case strings.Contains(command, "fudge.toml"):
					return sshx.Result{ExitCode: 0, Stdout: expectedConfigHash}, nil
				}
				return sshx.Result{ExitCode: 0}, nil
			case strings.Contains(command, "--version"):
				return sshx.Result{ExitCode: 0, Stdout: "fudge 1.0.0"}, nil
			case strings.Contains(command, "restic") && strings.Contains(command, "version"):
				return sshx.Result{ExitCode: 0, Stdout: "restic 0.20.0"}, nil
			case strings.Contains(command, "test -S /run/uncloud/api/uncloud.sock"):
				return sshx.Result{ExitCode: 1}, nil
			case strings.Contains(command, "machine.json"):
				return sshx.Result{ExitCode: 42}, nil
			default:
				return sshx.Result{ExitCode: 0}, nil
			}
		}},
	}
	result, err := doctor.RunDoctor(ctx, rt)
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK {
		t.Fatalf("healthy scaffolded cluster doctor failed: %+v", result.Checks)
	}
	metricsData, metricsErr := os.ReadFile(metricsPath)
	if metricsErr != nil {
		t.Fatalf("read doctor metrics textfile: %v", metricsErr)
	}
	metricsContent := string(metricsData)
	for _, want := range []string{
		"fudge_lease_age_seconds ",
		"fudge_quiesce_stale_state 0\n",
		`fudge_drill_last_success_age_seconds{kind="offline"} `,
		"fudge_drill_last_success_age_seconds{kind=\"live\"} -1\n",
	} {
		if !strings.Contains(metricsContent, want) {
			t.Fatalf("doctor metrics missing %q: %s", want, metricsContent)
		}
	}
	for _, check := range result.Checks {
		if check.Status == "failure" {
			t.Fatalf("healthy scaffolded cluster emitted failure: %+v", check)
		}
		if check.Status == "warning" && (!strings.HasPrefix(check.Name, "binaries-") || !strings.Contains(check.Message, "overrides the compiled-in release SHA-256 pin")) {
			t.Fatalf("healthy scaffolded cluster emitted unexpected warning: %+v", check)
		}
	}
	status, message := DoctorCheckStatus(result, "manual-ssh-firewall")
	if status != "info" || !strings.Contains(message, "drill host has pinned host_key") {
		t.Fatalf("manual-ssh-firewall = %q %q, want drill host pin reported", status, message)
	}
	drillKnownHostsMu.Lock()
	knownHosts := strings.Join(drillKnownHosts, "\n")
	drillKnownHostsMu.Unlock()
	for _, want := range []string{"10.210.5.2 ssh-ed25519 AAAA", "[203.0.113.20]:2222 ssh-ed25519 AAAA"} {
		if !strings.Contains(knownHosts, want) {
			t.Fatalf("drill pinned known_hosts missing %q:\n%s", want, knownHosts)
		}
	}
	status, message = DoctorCheckStatus(result, "live-target-credentials")
	if status != "info" {
		t.Fatalf("live-target-credentials = %q %q, want info", status, message)
	}
	status, message = DoctorCheckStatus(result, "lease")
	if status != "info" || !strings.Contains(message, "active lease") {
		t.Fatalf("lease = %q %q, want info active lease", status, message)
	}
	status, message = DoctorCheckStatus(result, "healthcheck-live-drill")
	if status != "info" {
		t.Fatalf("healthcheck-live-drill = %q %q, want info", status, message)
	}
	status, message = DoctorCheckStatus(result, "healthcheck-offline-drill")
	if status != "ok" {
		t.Fatalf("healthcheck-offline-drill = %q %q, want ok", status, message)
	}
}

func TestRuntimeLiveTargetLoadOptionsCarriesComposeVariables(t *testing.T) {
	rt := &Runtime{Secrets: &config.Secrets{Values: map[string]string{"DB_PASSWORD": "secret"}}}
	options := rt.LiveTargetLoadOptions()
	if options.ComposeVariables["DB_PASSWORD"] != "secret" {
		t.Fatalf("LiveTargetLoadOptions ComposeVariables = %v", options.ComposeVariables)
	}
}

func TestDoctorFailureRemediationsIncludeEnvAndActualFixes(t *testing.T) {
	rt := &Runtime{EnvName: "production", ConfigPath: "/etc/fudge/fudge.toml"}
	runner := &doctor.DoctorRunner{RT: rt, Result: &DoctorResult{OK: true}}
	for _, name := range []string{
		"config-compose", "s3-endpoint", "machine-names", "ssh-host-a", "drill-isolation",
		"live-target-isolation", "binaries-host-a", "uncloudd-host-a", "docker-host-a",
		"restic-repo", "s3-conditional-write", "restic-locks", "live-target-credentials",
		"run-records", "prune-state", "drill-marker-offline", "drill-marker-live",
		"drill-marker-offline-archive", "clock-skew-host-a", "ntp-host-a", "single-copy",
		"peer-credentials", "restic-role-keys", "weak-secrets", "drill-sla-offline",
		"drill-sla-live", "backup-freshness", "healthchecks", "healthcheck-backup",
		"lease", "quiesce-state", "pending-drill", "unknown-check",
	} {
		runner.Fail(name, "boom")
	}
	byName := map[string]string{}
	for _, check := range runner.Result.Checks {
		byName[check.Name] = check.Remediation
		if !strings.Contains(check.Remediation, "--env production") {
			t.Fatalf("%s remediation missing --env: %q", check.Name, check.Remediation)
		}
		if strings.Contains(check.Remediation, "fudgectl") && !strings.Contains(check.Remediation, "--config /etc/fudge/fudge.toml") {
			t.Fatalf("%s remediation missing --config: %q", check.Name, check.Remediation)
		}
	}
	for _, name := range []string{"docker-host-a", "uncloudd-host-a"} {
		remediation := byName[name]
		if !strings.Contains(remediation, "IaC/host install") || strings.Contains(remediation, "then run: fudgectl --config /etc/fudge/fudge.toml --env production sync") {
			t.Fatalf("%s remediation = %q, want IaC/host install guidance", name, remediation)
		}
	}
	if !strings.Contains(byName["drill-marker-offline"], "drill offline --repair-marker") ||
		strings.Contains(byName["drill-marker-offline"], "doctor --repair-marker") {
		t.Fatalf("drill-marker-offline remediation = %q", byName["drill-marker-offline"])
	}
	if !strings.Contains(byName["drill-marker-live"], "drill live --repair-marker") {
		t.Fatalf("drill-marker-live remediation = %q", byName["drill-marker-live"])
	}
	if !strings.Contains(byName["quiesce-state"], "spec/runbooks/restore-failure.md") ||
		!strings.Contains(byName["quiesce-state"], "status") {
		t.Fatalf("quiesce-state remediation = %q", byName["quiesce-state"])
	}
}
