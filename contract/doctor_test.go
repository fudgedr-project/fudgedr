package contract

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/doctor"
	"github.com/fudgedr-project/fudgedr/internal/healthchecks"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

func noopSSHRunner() *sshx.Runner {
	return &sshx.Runner{
		RunFunc: func(context.Context, sshx.Target, string, []byte, io.Writer, io.Writer) (sshx.Result, error) {
			return sshx.Result{}, nil
		},
	}
}

type doctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message"`
}

type doctorEnvelope struct {
	Schema string `json:"schema"`
	OK     bool   `json:"ok"`
	Data   struct {
		OK     bool          `json:"ok"`
		Checks []doctorCheck `json:"checks"`
	} `json:"data"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (h *testHarness) ensureRepoExists() {
	path := filepath.Join(h.stateDir, "restic_state.json")
	var state map[string]any
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &state)
	}
	if state == nil {
		state = map[string]any{"snapshots": []any{}}
	}
	state["repo_exists"] = true
	if _, ok := state["snapshots"]; !ok {
		state["snapshots"] = []any{}
	}
	writeJSON(h.t, path, state)
}

func (h *testHarness) doctor(extraEnv ...string) (runResult, doctorEnvelope) {
	h.t.Helper()
	result := h.runFudgectl([]string{"doctor"}, extraEnv...)
	var envelope doctorEnvelope
	_ = json.Unmarshal([]byte(result.stdout), &envelope)
	return result, envelope
}

func (h *testHarness) doctorFast(extraEnv ...string) (runResult, doctorEnvelope) {
	h.t.Helper()
	env := append([]string{"FUDGE_SSH_BIN=/usr/bin/true"}, extraEnv...)
	return h.doctor(env...)
}

func findDoctorCheck(checks []doctorCheck, name string) (doctorCheck, bool) {
	for _, check := range checks {
		if check.Name == name {
			return check, true
		}
	}
	return doctorCheck{}, false
}

func requireDoctorCheck(t *testing.T, envelope doctorEnvelope, name, status, contains string) {
	t.Helper()
	check, ok := findDoctorCheck(envelope.Data.Checks, name)
	if !ok {
		t.Fatalf("doctor check %q missing; checks=%+v", name, envelope.Data.Checks)
	}
	if status != "" && check.Status != status {
		t.Fatalf("doctor check %q status = %q, want %q (%s)", name, check.Status, status, check.Message)
	}
	if contains != "" && !strings.Contains(check.Message, contains) {
		t.Fatalf("doctor check %q message = %q, want substring %q", name, check.Message, contains)
	}
}

func (h *testHarness) rewriteProduction(t harnessTB, transform func(string) string) {
	t.Helper()
	overlayPath := filepath.Join(h.repoDir, "fudge.production.toml")
	data, err := os.ReadFile(overlayPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := transform(string(data))
	if updated == string(data) {
		t.Fatal("production overlay transform did not change content")
	}
	if err := os.WriteFile(overlayPath, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
	_, canonical, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("reload production config: %v", err)
	}
	hostCanonical, err := config.RenderHostShippedTOML([]byte(canonical))
	if err != nil {
		t.Fatalf("render production host config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.hostDir, "fudge.toml"), []byte(hostCanonical), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *testHarness) rewriteBase(t harnessTB, transform func(string) string) {
	t.Helper()
	basePath := filepath.Join(h.repoDir, "fudge.toml")
	data, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	updated := transform(string(data))
	if updated == string(data) {
		t.Fatal("base config transform did not change content")
	}
	if err := os.WriteFile(basePath, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
	_, canonical, err := config.LoadEnvironment(basePath, "production")
	if err != nil {
		t.Fatalf("reload production config: %v", err)
	}
	hostCanonical, err := config.RenderHostShippedTOML([]byte(canonical))
	if err != nil {
		t.Fatalf("render production host config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.hostDir, "fudge.toml"), []byte(hostCanonical), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeUCState(t *testing.T, h *testHarness, state map[string]any) {
	t.Helper()
	writeJSON(t, filepath.Join(h.stateDir, "uc_state.json"), state)
}

// Spec: SAF-004
func TestDoctorWarnsOnResticLocks(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	if _, err := h.store.Put(context.Background(), "restic/locks/lock-stale-1", []byte("{}"), "application/json"); err != nil {
		t.Fatal(err)
	}
	_, envelope := h.doctorFast()
	requireDoctorCheck(t, envelope, "restic-locks", "warning", "restic lock")
}

// Spec: OPS-010, OPS-018
func TestDoctorExitAndAdvisorySemantics(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	record := s3store.RunRecord{
		Schema: 1, RunID: "20260101T000000Z-abcdef", Project: "ct", Env: "production",
		Status: s3store.RunStatusCommitted, StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if _, err := s3store.SaveRunRecord(context.Background(), h.store, h.privateKey, record); err != nil {
		t.Fatal(err)
	}
	attempt := s3store.DrillAttempt{
		AttemptID: "valid-marker", RunID: record.RunID, Timestamp: time.Now().UTC().Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "root@drill", Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(context.Background(), h.store, h.privateKey, "offline", "ct", "production", attempt); err != nil {
		t.Fatal(err)
	}
	if err := h.savePruneState(s3store.PruneState{Status: "success", OrphanSnapshots: []string{"11111105"}}); err != nil {
		t.Fatal(err)
	}
	result, envelope := h.doctor()
	if result.exitCode != 0 || !envelope.OK || !envelope.Data.OK {
		t.Fatalf("healthy doctor failed: exit=%d envelope=%+v stderr=%s", result.exitCode, envelope, result.stderr)
	}
	requireDoctorCheck(t, envelope, "single-copy", "info", "single S3 bucket")
	requireDoctorCheck(t, envelope, "manual-ssh-firewall", "info", "host-b")
	requireDoctorCheck(t, envelope, "ssh-host-a", "ok", "")
	requireDoctorCheck(t, envelope, "ssh-host-b", "ok", "")
	requireDoctorCheck(t, envelope, "ssh-drill", "ok", "")
	requireDoctorCheck(t, envelope, "peer-ssh-host-b", "ok", "")
	requireDoctorCheck(t, envelope, "binaries-host-a", "warning", "overrides")
	requireDoctorCheck(t, envelope, "restic-repo", "ok", "")
	requireDoctorCheck(t, envelope, "s3-conditional-write", "ok", "")
	requireDoctorCheck(t, envelope, "live-target-credentials", "ok", "")
	requireDoctorCheck(t, envelope, "run-records", "ok", "")
	requireDoctorCheck(t, envelope, "prune-state", "warning", "orphan")
	requireDoctorCheck(t, envelope, "healthchecks", "info", "disabled")
	requireDoctorCheck(t, envelope, "drill-sla-offline", "info", "disabled")
	for _, check := range envelope.Data.Checks {
		if check.Status == "failure" {
			t.Fatalf("healthy doctor reported failure: %+v", check)
		}
	}
	text := h.exec([]string{
		fudgectlBinary, "--config", filepath.Join(h.repoDir, "fudge.toml"), "--env", "production", "doctor",
	}, nil, "FUDGE_SSH_BIN=/usr/bin/true")
	if text.exitCode == 0 || !strings.Contains(text.stdout, "[info] single-copy") || !strings.Contains(text.stdout, "[failure]") {
		t.Fatalf("text doctor failure output = exit=%d stdout=%s stderr=%s", text.exitCode, text.stdout, text.stderr)
	}
	h.s3.mu.Lock()
	h.s3.ignorePreconditions = true
	h.s3.mu.Unlock()
	failed, failedEnvelope := h.doctorFast()
	if failed.exitCode == 0 || failedEnvelope.OK || failedEnvelope.Data.OK {
		t.Fatalf("doctor with broken preconditions succeeded: %+v", failedEnvelope)
	}
	requireDoctorCheck(t, failedEnvelope, "s3-conditional-write", "failure", "")
	if failedEnvelope.Error == nil || failedEnvelope.Error.Message == "" {
		t.Fatalf("failure envelope missing error: %+v", failedEnvelope)
	}
}

// Spec: CFG-013, DRV-021, OPS-011
func TestDoctorConfigComposeValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		mutate    func(t *testing.T, h *testHarness)
		wantError string
		loadError string
	}{
		{
			name: "missing compose",
			mutate: func(t *testing.T, h *testHarness) {
				if err := os.Remove(filepath.Join(h.repoDir, "compose.yaml")); err != nil {
					t.Fatal(err)
				}
			},
			loadError: "read compose file",
		},
		{
			name: "undeclared bind",
			mutate: func(t *testing.T, h *testHarness) {
				path := filepath.Join(h.repoDir, "compose.yaml")
				data, _ := os.ReadFile(path)
				updated := strings.Replace(string(data), "      - "+h.prodPath+":/srv/config", "      - "+h.prodPath+":/srv/config\n      - /tmp/undeclared:/undeclared", 1)
				if updated == string(data) {
					t.Fatal("compose bind not found")
				}
				_ = os.WriteFile(path, []byte(updated), 0o644)
			},
			wantError: "undeclared bind",
		},
		{
			name: "unknown service",
			mutate: func(t *testing.T, h *testHarness) {
				h.rewriteProduction(t, func(text string) string {
					return strings.Replace(text, "service = \"web\"", "service = \"ghost\"", 1)
				})
			},
			wantError: "unknown compose service",
		},
		{
			name: "unknown quiesce service",
			mutate: func(t *testing.T, h *testHarness) {
				h.rewriteProduction(t, func(text string) string {
					return text + "\n[quiesce]\nservices = [\"web\", \"files\", \"ghost\"]\n"
				})
			},
			wantError: "unknown compose service",
		},
		{
			name: "bad host config",
			mutate: func(t *testing.T, h *testHarness) {
				overlayPath := filepath.Join(h.repoDir, "fudge.production.toml")
				data, _ := os.ReadFile(overlayPath)
				updated := strings.Replace(string(data), "ssh = \"root@host-a\"", "ssh = \"not-an-ssh-target\"", 1)
				if updated == string(data) {
					t.Fatal("host ssh not found")
				}
				_ = os.WriteFile(overlayPath, []byte(updated), 0o644)
			},
			wantError: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newTestHarness(t)
			h.ensureRepoExists()
			tc.mutate(t, h)
			if tc.loadError != "" {
				_, _, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "production")
				if err == nil || !strings.Contains(err.Error(), tc.loadError) {
					t.Fatalf("load error = %v, want containing %q", err, tc.loadError)
				}
				return
			}
			if tc.wantError == "" {
				_, _, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "production")
				if err == nil || !strings.Contains(strings.ToLower(err.Error()), "ssh") {
					t.Fatalf("bad host config error not surfaced: %v", err)
				}
				return
			}
			result := runMinimalDoctor(t, h)
			requireFlowDoctorCheck(t, result, "config-compose", "failure", tc.wantError)
			if result.OK {
				t.Fatalf("doctor accepted invalid config")
			}
		})
	}
}

// Spec: DRL-001, OPS-012
func TestDoctorMachineNamesAndDrillIsolation(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	writeUCState(t, h, map[string]any{
		"prod-ctx": []map[string]any{{
			"Name": "host-a", "ID": "m-a", "State": "up", "Hostname": "host-a", "Arch": "amd64", "DaemonVersion": "0.22.1",
			"Network": map[string]any{"Subnet": "10.210.0.0/24", "ManagementIP": "fdcc::1"},
		}},
	})
	result, envelope := h.doctorFast()
	if result.exitCode == 0 {
		t.Fatalf("doctor with missing machine succeeded: %s", result.stdout)
	}
	requireDoctorCheck(t, envelope, "machine-names", "failure", "host-b")
	// Drill host overlapping a production SSH target is rejected fail-closed at config validation.
	h2 := newTestHarness(t)
	h2.ensureRepoExists()
	overlayPath := filepath.Join(h2.repoDir, "fudge.production.toml")
	overlayData, _ := os.ReadFile(overlayPath)
	_ = os.WriteFile(overlayPath, []byte(strings.Replace(string(overlayData), "host = \"root@drill\"", "host = \"root@host-a\"", 1)), 0o644)
	overlap := h2.runFudgectl([]string{"doctor"})
	if overlap.exitCode == 0 || !strings.Contains(overlap.stdout+overlap.stderr, "production host") {
		t.Fatalf("drill/production overlap accepted: exit=%d stdout=%s stderr=%s", overlap.exitCode, overlap.stdout, overlap.stderr)
	}
}

// Spec: OPS-013
func TestDoctorSSHReachability(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	failed, failedEnvelope := h.doctor("FAKE_FAIL_SSH_HOSTS=host-b,drill")
	if failed.exitCode == 0 {
		t.Fatalf("doctor with unreachable hosts succeeded: %s", failed.stdout)
	}
	requireDoctorCheck(t, failedEnvelope, "ssh-host-b", "failure", "")
	requireDoctorCheck(t, failedEnvelope, "peer-ssh-host-b", "failure", "")
	requireDoctorCheck(t, failedEnvelope, "ssh-drill", "failure", "")
	requireDoctorCheck(t, failedEnvelope, "manual-ssh-firewall", "info", "firewall")
}

// Spec: OPS-014
func TestDoctorBinaryVersionsAndConfigHashes(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	failed, envelope := h.doctor(
		"FAKE_REMOTE_FUDGE_HASH_HOST_B="+strings.Repeat("0", 64),
		"FAKE_RESTIC_VERSION_DRILL=restic 9.9.9",
		"FAKE_REMOTE_CONFIG_HASH_HOST_A="+strings.Repeat("1", 64),
	)
	if failed.exitCode == 0 {
		t.Fatalf("doctor with version/hash mismatches succeeded: %s", failed.stdout)
	}
	requireDoctorCheck(t, envelope, "binaries-host-b", "failure", "hash mismatch")
	requireDoctorCheck(t, envelope, "binaries-drill", "failure", "restic version mismatch")
	requireDoctorCheck(t, envelope, "config-hash-host-a", "failure", "config hash mismatch")
}

// Spec: OPS-015
func TestDoctorResticRepoAccess(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	missing, missingEnvelope := h.doctor("FUDGE_SSH_BIN=" + filepath.Join(h.stubsDir, "ssh-repo-fail"))
	if missing.exitCode == 0 {
		t.Fatalf("doctor with inaccessible repo succeeded: %s", missing.stdout)
	}
	requireDoctorCheck(t, missingEnvelope, "restic-repo", "failure", "")
}

// Spec: OPS-016
func TestDoctorConditionalWriteProbe(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	h.s3.mu.Lock()
	h.s3.ignorePreconditions = true
	h.s3.mu.Unlock()
	result := runMinimalDoctor(t, h)
	requireFlowDoctorCheck(t, result, "s3-conditional-write", "failure", "")
	if result.OK {
		t.Fatalf("doctor accepted provider ignoring preconditions")
	}
}

// Spec: OPS-017
func TestDoctorSignedRunRecordsAndMarkers(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	record := s3store.RunRecord{
		Schema: 1, RunID: "20260101T000000Z-abcdef", Project: "ct", Env: "production",
		Status: s3store.RunStatusCommitted, StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if _, err := s3store.SaveRunRecord(context.Background(), h.store, h.privateKey, record); err != nil {
		t.Fatal(err)
	}
	attempt := s3store.DrillAttempt{
		AttemptID: "offline-attempt", RunID: record.RunID, Timestamp: time.Now().UTC().Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "root@drill",
		Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(context.Background(), h.store, h.privateKey, "offline", "ct", "production", attempt); err != nil {
		t.Fatal(err)
	}
	runKey := "ct/production/runs/" + record.RunID + ".json"
	data, exists := h.s3.objectGet(runKey)
	if !exists {
		t.Fatalf("run record object %s missing", runKey)
	}
	h.s3.objectPut(runKey, tamperEnvelopeSignature(t, data))
	markerKey := "ct/production/" + s3store.MarkerKey("offline")
	markerData, _ := h.s3.objectGet(markerKey)
	h.s3.objectPut(markerKey, tamperEnvelopeSignature(t, markerData))
	result := runMinimalDoctor(t, h)
	requireFlowDoctorCheck(t, result, "run-records", "failure", "")
	requireFlowDoctorCheck(t, result, "drill-marker-offline", "failure", "")
	if result.OK {
		t.Fatalf("doctor accepted tampered evidence")
	}
}

// Spec: OPS-018
func TestDoctorSurfacesPruneFailures(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	if err := h.savePruneState(s3store.PruneState{Status: "failed", Error: "forget exploded"}); err != nil {
		t.Fatal(err)
	}
	result := runMinimalDoctor(t, h)
	requireFlowDoctorCheck(t, result, "prune-state", "failure", "forget exploded")
	if result.OK {
		t.Fatalf("doctor accepted failed prune state")
	}
}

func buildHealthcheckFixture(now time.Time, mode string, specs []provision.CheckSpec) []healthchecks.Check {
	checks := make([]healthchecks.Check, 0, len(specs))
	for index, spec := range specs {
		if mode == "missing" && index == 0 {
			continue
		}
		check := healthchecks.Check{
			Name: spec.Name, Slug: spec.Slug, UUID: fmt.Sprintf("uuid-%d", index),
			Timeout: int(spec.Period.Seconds()), Grace: int(spec.Grace.Seconds()),
			Status: "up", LastPing: now.Add(-time.Minute).UTC().Format(time.RFC3339),
		}
		applyHealthcheckMode(&check, index, mode, now)
		checks = append(checks, check)
	}
	return checks
}

func applyHealthcheckMode(check *healthchecks.Check, index int, mode string, now time.Time) {
	if mode == "mismatch" && index == 0 {
		check.Timeout = 999
	}
	if mode != "downstale" {
		return
	}
	if index == 0 {
		check.Status = "down"
		check.LastPing = ""
	}
	if index == 1 {
		check.LastPing = now.Add(-900 * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
}

func requireHealthcheckStatus(t *testing.T, result *doctor.DoctorResult, name, status string) {
	t.Helper()
	got, message := flowDoctorCheck(result, name)
	if got != status {
		t.Fatalf("healthcheck %s status = %q message = %q, want %q (%+v)", name, got, message, status, result.Checks)
	}
}

// Spec: OPS-001, OPS-019
func TestDoctorHealthchecksExistenceFreshness(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newTestHarness(t)
	h.ensureRepoExists()
	rt, err := core.NewOperatorRuntime(ctx, filepath.Join(h.repoDir, "fudge.toml"), "production")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	specs, err := provision.DeriveChecks(rt.Config, "production")
	if err != nil {
		t.Fatal(err)
	}
	mode := "fresh"
	now := time.Now().UTC()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"checks": buildHealthcheckFixture(now, mode, specs)})
	}))
	defer server.Close()
	rt.Health = &healthchecks.Client{APIKey: "hc-key", APIBaseURL: server.URL, HTTPClient: server.Client()}
	rt.SSH = noopSSHRunner()
	rt.Config.Hosts = map[string]config.HostConfig{}
	rt.Config.Drill.Host = ""
	rt.Config.Drill.LiveTarget = true
	if rt.Secrets == nil {
		rt.Secrets = &config.Secrets{Values: map[string]string{}}
	}
	if rt.Secrets.Values == nil {
		rt.Secrets.Values = map[string]string{}
	}
	rt.Secrets.Values["HEALTHCHECKS_API_KEY"] = "hc-key"
	run := func(currentMode string) *doctor.DoctorResult {
		mode = currentMode
		result, err := doctor.RunDoctor(ctx, rt)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	rt.PingURLs = nil
	fresh := run("fresh")
	requireHealthcheckStatus(t, fresh, "healthcheck-backup", "ok")
	requireHealthcheckStatus(t, fresh, "healthcheck-offline-drill", "ok")
	requireHealthcheckStatus(t, fresh, "healthchecks", "warning")
	requireHealthcheckStatus(t, run("missing"), "healthcheck-backup", "failure")
	requireHealthcheckStatus(t, run("mismatch"), "healthcheck-backup", "failure")
	downstale := run("downstale")
	requireHealthcheckStatus(t, downstale, "healthcheck-backup", "warning")
	requireHealthcheckStatus(t, downstale, "healthcheck-offline-drill", "warning")
}

// Spec: DRV-021, OPS-020
func TestDoctorUndeclaredStorageAndMissingDrivers(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	path := filepath.Join(h.repoDir, "compose.yaml")
	data, _ := os.ReadFile(path)
	updated := strings.Replace(string(data), "      - "+h.prodPath+":/srv/config", "      - "+h.prodPath+":/srv/config\n      - undeclared:/var/tmp/undeclared", 1)
	if updated == string(data) {
		t.Fatal("compose bind not found")
	}
	if err := os.WriteFile(path, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
	result := runMinimalDoctor(t, h)
	requireFlowDoctorCheck(t, result, "config-compose", "failure", "undeclared")
	if result.OK {
		t.Fatalf("doctor accepted undeclared volume")
	}
	h2 := newTestHarness(t)
	h2.ensureRepoExists()
	h2.rewriteProduction(t, func(text string) string {
		text = strings.Replace(text, "type = \"postgres\"", "type = \"mysql\"", 1)
		return strings.Replace(text, "globals = \"iac\"", "", 1)
	})
	composePath := filepath.Join(h2.repoDir, "compose.yaml")
	composeData, _ := os.ReadFile(composePath)
	_ = os.WriteFile(composePath, []byte(strings.Replace(string(composeData), "pgdata:/var/lib/postgresql/data", "pgdata:/var/lib/mysql", 1)), 0o644)
	missing := runMinimalDoctor(t, h2)
	requireFlowDoctorCheck(t, missing, "config-compose", "failure", "has no postgres driver")
	if missing.OK {
		t.Fatalf("doctor accepted missing postgres driver")
	}
}

// Spec: OPS-021, STO-012
func TestDoctorSingleCopyRiskWarning(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	result := runMinimalDoctor(t, h)
	requireFlowDoctorCheck(t, result, "single-copy", "info", "bucket loss is total backup loss")
}

// Spec: COORD-009, OPS-022
func TestDoctorManualSSHFirewallRisk(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	h.rewriteProduction(t, func(text string) string {
		text = strings.Replace(text, "ssh = \"root@host-b\"", "ssh = \"root@host-b\"\nhost_key = \"10.210.1.1 ssh-ed25519 AAAA\"", 1)
		return strings.Replace(text, "[drill]\nhost = \"root@drill\"", "[drill]\nhost = \"root@drill\"\nhost_key = \"10.210.2.2 ssh-ed25519 AAAA\"", 1)
	})
	_, pinned := h.doctorFast()
	requireDoctorCheck(t, pinned, "manual-ssh-firewall", "info", "all peers have pinned host_key")
	requireDoctorCheck(t, pinned, "manual-ssh-firewall", "info", "drill host has pinned host_key")
	h2 := newTestHarness(t)
	h2.ensureRepoExists()
	h2.rewriteProduction(t, func(text string) string {
		return strings.Replace(text, "ssh = \"root@host-b\"", "ssh = \"root@host-b\"\nhost_key = \"10.210.1.1 ssh-ed25519 AAAA\"", 1)
	})
	_, unpinnedDrill := h2.doctorFast()
	requireDoctorCheck(t, unpinnedDrill, "manual-ssh-firewall", "info", "drill host without pinned host_key")
}

// Spec: DRL-012
func TestDoctorDrillSLA(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	h.rewriteBase(t, func(text string) string {
		return strings.Replace(text, "offline_every = \"off\"", "offline_every = \"24h\"", 1)
	})
	failed := runMinimalDoctor(t, h)
	requireFlowDoctorCheck(t, failed, "drill-sla-offline", "failure", "no drill marker")
	success := s3store.DrillAttempt{
		AttemptID: "fresh", RunID: "20260101T000000Z-abcdef", Timestamp: time.Now().UTC().Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "root@drill", Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(context.Background(), h.store, h.privateKey, "offline", "ct", "production", success); err != nil {
		t.Fatal(err)
	}
	okResult := runMinimalDoctor(t, h)
	requireFlowDoctorCheck(t, okResult, "drill-sla-offline", "ok", "")
	stale := success
	stale.AttemptID = "stale"
	stale.Timestamp = time.Now().UTC().Add(-72 * time.Hour).Format(time.RFC3339)
	if _, err := s3store.SaveDrillMarker(context.Background(), h.store, h.privateKey, "offline", "ct", "production", stale); err != nil {
		t.Fatal(err)
	}
	overdue := runMinimalDoctor(t, h)
	requireFlowDoctorCheck(t, overdue, "drill-sla-offline", "failure", "overdue")
}

func runLiveScopeDoctor(t *testing.T, h *testHarness) *doctor.DoctorResult {
	t.Helper()
	cfg, _, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "production")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Hosts = map[string]config.HostConfig{}
	cfg.Drill.Host = "root@drill"
	cfg.Drill.LiveTarget = false
	rt := &core.Runtime{
		Config: cfg, ConfigPath: filepath.Join(h.repoDir, "fudge.toml"), ConfigDir: h.repoDir,
		EnvName: "production", SourceProject: "ct", SourceEnv: "production",
		Store: h.store, PublicKey: h.publicKey, PrivateKey: h.privateKey,
		SSH: noopSSHRunner(), PingURLs: map[string]string{},
	}
	result, err := doctor.RunDoctor(context.Background(), rt)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func flowDoctorCheck(result *doctor.DoctorResult, name string) (string, string) {
	for _, check := range result.Checks {
		if check.Name == name {
			return check.Status, check.Message
		}
	}
	return "", ""
}

func runMinimalDoctor(t *testing.T, h *testHarness) *doctor.DoctorResult {
	t.Helper()
	cfg, _, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "production")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Hosts = map[string]config.HostConfig{}
	cfg.Drill.Host = ""
	cfg.Drill.LiveTarget = true
	rt := &core.Runtime{
		Config: cfg, ConfigPath: filepath.Join(h.repoDir, "fudge.toml"), ConfigDir: h.repoDir,
		EnvName: "production", SourceProject: "ct", SourceEnv: "production",
		Store: h.store, PublicKey: h.publicKey, PrivateKey: h.privateKey,
		SSH: noopSSHRunner(), PingURLs: map[string]string{},
	}
	result, err := doctor.RunDoctor(context.Background(), rt)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func requireFlowDoctorCheck(t *testing.T, result *doctor.DoctorResult, name, status, contains string) {
	t.Helper()
	gotStatus, message := flowDoctorCheck(result, name)
	if gotStatus != status || (contains != "" && !strings.Contains(message, contains)) {
		t.Fatalf("doctor check %q = status %q message %q, want %q containing %q", name, gotStatus, message, status, contains)
	}
}

func newReadyLiveScopeHarness(t *testing.T) *testHarness {
	t.Helper()
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	return h
}

func requireLiveScopeFailure(t *testing.T, result *doctor.DoctorResult, contains string) {
	t.Helper()
	status, message := flowDoctorCheck(result, "live-target-credentials")
	if status != "failure" || !strings.Contains(message, contains) || result.OK {
		t.Fatalf("live credential check = status %q message %q ok=%v (want failure containing %q)", status, message, result.OK, contains)
	}
}

func mutateLiveScopeRules(h *testHarness, fn func(*fakeS3)) {
	h.s3.mu.Lock()
	fn(h.s3)
	h.s3.mu.Unlock()
}

type liveScopeTamper struct {
	name    string
	mutate  func(*fakeS3)
	message string
}

func runLiveScopeTamperTable(t *testing.T) {
	t.Helper()
	tampers := []liveScopeTamper{}
	for _, prefix := range []string{"runs/", "drills/", "restic/"} {
		prefix := prefix
		tampers = append(tampers,
			liveScopeTamper{"write allowed " + prefix, func(s *fakeS3) { s.restrictedWriteRules[prefix] = true }, "can write " + prefix},
			liveScopeTamper{"delete allowed " + prefix, func(s *fakeS3) { s.restrictedDeleteRules[prefix] = true }, "can delete in " + prefix},
			liveScopeTamper{"read denied " + prefix, func(s *fakeS3) { delete(s.restrictedReadRules, prefix) }, "read " + prefix},
		)
	}
	tampers = append(tampers,
		liveScopeTamper{"production state write tamper", func(s *fakeS3) { s.restrictedWriteRules["state/"] = true }, "can write state/"},
		liveScopeTamper{"live control read denied", func(s *fakeS3) { delete(s.restrictedReadRules, "live/staging/") }, "read live control namespace"},
		liveScopeTamper{"live control write denied", func(s *fakeS3) { delete(s.restrictedWriteRules, "live/staging/") }, "cannot write live control namespace"},
		liveScopeTamper{"live control delete denied", func(s *fakeS3) { delete(s.restrictedDeleteRules, "live/staging/") }, "cannot delete probe in live control namespace"},
		liveScopeTamper{"lease head denied", func(s *fakeS3) { delete(s.restrictedReadRules, "locks/lease.json") }, "read production locks/lease.json denied"},
		liveScopeTamper{"production lease write allowed", func(s *fakeS3) { s.restrictedWriteRules["locks/lease.json"] = true }, "can write production locks/lease.json"},
		liveScopeTamper{"production lease delete allowed", func(s *fakeS3) { s.restrictedDeleteRules["locks/lease.json"] = true }, "can delete production locks/lease.json"},
		liveScopeTamper{"removed doctor probe write allowed", func(s *fakeS3) { s.restrictedWriteRules["locks/.fudge-doctor-probes/"] = true }, "can write other locks/ key"},
		liveScopeTamper{"removed doctor probe delete allowed", func(s *fakeS3) { s.restrictedDeleteRules["locks/.fudge-doctor-probes/"] = true }, "can delete other locks/ key"},
		liveScopeTamper{"forbidden production state list tamper", func(s *fakeS3) { s.restrictedReadRules["state/"] = true }, "can list bucket prefix"},
		liveScopeTamper{"forbidden production locks list tamper", func(s *fakeS3) { s.restrictedReadRules["locks/"] = true }, "can list bucket prefix"},
		liveScopeTamper{"forbidden production probes list tamper", func(s *fakeS3) { s.restrictedReadRules["probes/"] = true }, "can list bucket prefix"},
		liveScopeTamper{"forbidden locks write tamper", func(s *fakeS3) { s.restrictedWriteRules["locks/.fudge-doctor-forbidden/"] = true }, "can write other locks/ key"},
		liveScopeTamper{"forbidden locks delete tamper", func(s *fakeS3) { s.restrictedDeleteRules["locks/.fudge-doctor-forbidden/"] = true }, "can delete other locks/ key"},
		liveScopeTamper{"cross live namespace list tamper", func(s *fakeS3) { s.restrictedReadRules["live/"] = true }, "can list bucket prefix"},
		liveScopeTamper{"cross live namespace write tamper", func(s *fakeS3) { s.restrictedWriteRules["live/"] = true }, "can write cross-scope key"},
	)
	for _, tc := range tampers {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			h := newReadyLiveScopeHarness(t)
			mutateLiveScopeRules(h, tc.mutate)
			requireLiveScopeFailure(t, runLiveScopeDoctor(t, h), tc.message)
		})
	}
}

func runLiveScopeLeaseStateTests(t *testing.T) {
	t.Helper()
	t.Run("active lease read-only", func(t *testing.T) {
		h := newReadyLiveScopeHarness(t)
		leaseBody := []byte(`{"schema":1,"project":"ct","env":"production","owner":"active","run_id":"active-run","expires_at":"2099-01-01T00:00:00Z"}`)
		h.s3.objectPut("ct/production/locks/lease.json", leaseBody)
		result := runLiveScopeDoctor(t, h)
		requireFlowDoctorCheck(t, result, "live-target-credentials", "ok", "")
		for _, request := range h.s3.requestsSnapshot() {
			if request.AccessKey != "livekey123" || request.Key != "ct/production/locks/lease.json" {
				continue
			}
			if request.Method == http.MethodHead || request.Method == http.MethodGet {
				continue
			}
			if (request.Method != http.MethodPut && request.Method != http.MethodDelete) || request.IfMatch == "" {
				t.Fatalf("live credential probe issued unsafe production lease request: %s %s If-Match=%q", request.Method, request.Key, request.IfMatch)
			}
		}
		after, ok := h.s3.objectGet("ct/production/locks/lease.json")
		if !ok || string(after) != string(leaseBody) {
			t.Fatalf("active lease mutated: %q ok=%v", after, ok)
		}
	})
	t.Run("active lease untouched", func(t *testing.T) {
		h := newReadyLiveScopeHarness(t)
		leaseBody := []byte(`{"schema":1,"project":"ct","env":"production","owner":"active","run_id":"active-run"}`)
		h.s3.objectPut("ct/production/locks/lease.json", leaseBody)
		result := runLiveScopeDoctor(t, h)
		requireFlowDoctorCheck(t, result, "live-target-credentials", "ok", "")
		after, ok := h.s3.objectGet("ct/production/locks/lease.json")
		if !ok || string(after) != string(leaseBody) {
			t.Fatalf("active lease mutated: %q ok=%v", after, ok)
		}
	})
	t.Run("absent lease stays absent", func(t *testing.T) {
		h := newReadyLiveScopeHarness(t)
		result := runLiveScopeDoctor(t, h)
		requireFlowDoctorCheck(t, result, "live-target-credentials", "ok", "")
		if _, ok := h.s3.objectGet("ct/production/locks/lease.json"); ok {
			t.Fatal("doctor probe created production lease")
		}
	})
	t.Run("absent lease with ignored preconditions stays absent", func(t *testing.T) {
		h := newReadyLiveScopeHarness(t)
		h.s3.mu.Lock()
		h.s3.ignorePreconditions = true
		h.s3.mu.Unlock()
		result := runLiveScopeDoctor(t, h)
		if result.OK {
			t.Fatalf("doctor accepted provider ignoring preconditions: %+v", result)
		}
		if _, ok := h.s3.objectGet("ct/production/locks/lease.json"); ok {
			t.Fatal("doctor probe created production lease")
		}
		if count := h.s3.objectCount("ct/production/live/staging/probes/"); count != 0 {
			t.Fatalf("doctor probe left %d live probe objects behind", count)
		}
		if count := h.s3.objectCount("ct/production/locks/.fudge-doctor-probes/"); count != 0 {
			t.Fatalf("doctor probe left %d removed sentinel objects behind", count)
		}
	})
}

func runLiveScopeConfigErrorTests(t *testing.T) {
	t.Helper()
	t.Run("conditional write probe failure skips lease probe", func(t *testing.T) {
		h := newReadyLiveScopeHarness(t)
		h.s3.mu.Lock()
		h.s3.ignorePreconditions = true
		h.s3.mu.Unlock()
		result := runLiveScopeDoctor(t, h)
		requireLiveScopeFailure(t, result, "conditional-write support unavailable; refusing production locks/lease.json permission probe")
		for _, request := range h.s3.requestsSnapshot() {
			if request.AccessKey == "livekey123" {
				t.Fatalf("live credential probe issued request without conditional-write support: %s %s", request.Method, request.Key)
			}
		}
	})
	t.Run("missing env file", func(t *testing.T) {
		h := newReadyLiveScopeHarness(t)
		if err := os.Remove(filepath.Join(h.repoDir, "env.staging.sh")); err != nil {
			t.Fatal(err)
		}
		requireLiveScopeFailure(t, runLiveScopeDoctor(t, h), "env file")
	})
	t.Run("missing live context overlay", func(t *testing.T) {
		h := newReadyLiveScopeHarness(t)
		if err := os.Rename(filepath.Join(h.repoDir, "fudge.staging.toml"), filepath.Join(h.repoDir, "fudge.staging.toml.bak")); err != nil {
			t.Fatal(err)
		}
		requireLiveScopeFailure(t, runLiveScopeDoctor(t, h), "live_target")
	})
}

// Spec: OPS-026, STO-017, TST-013
func TestDoctorLiveTargetCredentialScope(t *testing.T) {
	t.Parallel()
	runLiveScopeTamperTable(t)
	runLiveScopeLeaseStateTests(t)
	runLiveScopeConfigErrorTests(t)
}

func seedStatusOperationalState(t *testing.T, h *testHarness, record s3store.RunRecord) *s3store.Lease {
	t.Helper()
	ctx := context.Background()
	if _, err := s3store.SaveRunRecord(ctx, h.store, h.privateKey, record); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	attempt := s3store.DrillAttempt{
		AttemptID: "status-attempt", RunID: record.RunID, Timestamp: now.Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "root@drill", Verification: s3store.Verification{OK: true},
	}
	for _, kind := range []string{"offline", "live"} {
		if _, err := s3store.SaveDrillMarker(ctx, h.store, h.privateKey, kind, "ct", "production", attempt); err != nil {
			t.Fatal(err)
		}
	}
	lease, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "status-owner", "status-run", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	liveStore, err := s3store.NewLiveControlStore(ctx, h.s3.URL(), "test-bucket", "ct", "production", "staging",
		s3store.Credentials{AccessKey: "fake", SecretKey: "fake-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	pending := s3store.PendingDrillResult{
		Schema: 1, AttemptID: "pending-attempt", RequestedRunID: record.RunID, LiveContext: "staging-ctx",
		Timestamp: now.Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
		Result: s3store.RestorePayload{Success: true, SourceRunID: record.RunID, Profile: "restore", Verification: s3store.Verification{OK: true}},
	}
	if err := s3store.SavePendingDrillResult(ctx, liveStore, pending, lease); err != nil {
		t.Fatal(err)
	}
	if productionPending, err := s3store.LoadPendingDrillResult(ctx, h.store); err != nil || productionPending != nil {
		t.Fatalf("pending drill result written to production state: %+v err=%v", productionPending, err)
	}
	state, etag, err := loadContractQuiesceStateWithETag(h, h.store)
	if err != nil {
		t.Fatal(err)
	}
	if state == nil {
		state = &s3store.QuiesceState{
			Schema: 1, Project: "ct", Env: "production", RunID: record.RunID, Operation: s3store.OperationBackup,
			OperationID: record.RunID, TargetContext: "prod-ctx", Services: []string{"web", "files"},
			Phase: s3store.PhaseComplete, Owner: "owner", Coordinator: "host-a", Timestamp: "2026-04-01T12:00:00Z",
		}
	}
	state.ETag = etag
	if err := saveContractQuiesceState(t, h, h.store, state); err != nil {
		t.Fatal(err)
	}
	return lease
}

// Spec: OPS-023
func TestStatusReportsOperationalState(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	record := s3store.RunRecord{
		Schema: 1, RunID: "20260101T000000Z-abcdef", Project: "ct", Env: "production",
		Status: s3store.RunStatusCommitted, StartedAt: time.Now().UTC().Format(time.RFC3339),
		ExpectedComponents: []string{"cfg"},
		Components: []s3store.ComponentRecord{{
			Name: "cfg", Host: "host-a", Type: "path", SnapshotID: "00000001", MediaKind: s3store.MediaKindPath,
			Manifest: &s3store.VerificationManifest{Version: 2, Empty: true, TreeHash: strings.Repeat("a", 64)},
		}},
		ResticCheck:  s3store.ResticCheck{Performed: true, OK: true},
		Verification: s3store.Verification{OK: true},
	}
	lease := seedStatusOperationalState(t, h, record)
	defer lease.Release(context.Background())
	result := h.runFudgectl([]string{"status"})
	if result.exitCode != 0 {
		t.Fatalf("status failed: %s %s", result.stdout, result.stderr)
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			LatestCommitted *s3store.RunRecord          `json:"latest_committed"`
			OfflineDrill    *s3store.DrillMarker        `json:"offline_drill"`
			LiveDrill       *s3store.DrillMarker        `json:"live_drill"`
			PendingDrill    *s3store.PendingDrillResult `json:"pending_drill"`
			Lease           *s3store.LeaseInfo          `json:"lease"`
			QuiesceState    *s3store.QuiesceState       `json:"quiesce_state"`
			Warnings        []string                    `json:"warnings"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &envelope); err != nil {
		t.Fatalf("parse status: %v\n%s", err, result.stdout)
	}
	data := envelope.Data
	if !envelope.OK || data.LatestCommitted == nil || data.LatestCommitted.RunID != record.RunID ||
		data.OfflineDrill == nil || data.LiveDrill == nil || data.PendingDrill == nil ||
		data.Lease == nil || data.QuiesceState == nil {
		t.Fatalf("status missing operational fields: %+v", data)
	}
	text := h.exec([]string{
		fudgectlBinary, "--config", filepath.Join(h.repoDir, "fudge.toml"), "--env", "production", "status",
	}, nil)
	for _, want := range []string{"latest committed run:", "offline drill:", "live drill:", "pending drill:", "lease:", "quiesce state:"} {
		if !strings.Contains(text.stdout, want) {
			t.Fatalf("status text missing %q:\n%s", want, text.stdout)
		}
	}
	h.s3.objectPut("ct/production/"+s3store.MarkerKey("live"), []byte("tampered-marker"))
	warned := h.runFudgectl([]string{"status"})
	var warnedEnvelope struct {
		Data struct {
			Warnings []string `json:"warnings"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(warned.stdout), &warnedEnvelope); err != nil {
		t.Fatalf("parse warned status: %v", err)
	}
	if len(warnedEnvelope.Data.Warnings) == 0 || !strings.Contains(strings.Join(warnedEnvelope.Data.Warnings, ";"), "live drill marker invalid") {
		t.Fatalf("status did not report invalid marker warning: %+v", warnedEnvelope.Data.Warnings)
	}
}

// Spec: OPS-024
func TestVerifyRecordsRepoAndSnapshots(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	ok := h.runFudgectl([]string{"verify"})
	if ok.exitCode != 0 {
		t.Fatalf("verify failed: %s %s", ok.stdout, ok.stderr)
	}
	var okEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			RecordsOK    bool `json:"records_ok"`
			RepositoryOK bool `json:"repository_ok"`
			SnapshotsOK  bool `json:"snapshots_ok"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(ok.stdout), &okEnvelope); err != nil || !okEnvelope.OK ||
		!okEnvelope.Data.RecordsOK || !okEnvelope.Data.RepositoryOK || !okEnvelope.Data.SnapshotsOK {
		t.Fatalf("verify envelope = %+v err=%v", okEnvelope, err)
	}
	runKey := "ct/production/runs/" + record.RunID + ".json"
	data, _ := h.s3.objectGet(runKey)
	original := append([]byte{}, data...)
	h.s3.objectPut(runKey, []byte(strings.Replace(string(data), "committed", "committed ", 1)))
	repoFail := h.runFudgectl([]string{"verify"}, "FAKE_FAIL_RESTIC_CHECK=1")
	if repoFail.exitCode == 0 {
		t.Fatalf("verify with failing restic check succeeded: %s", repoFail.stdout)
	}
	var repoEnvelope struct {
		Data struct {
			RepositoryOK bool `json:"repository_ok"`
			RecordsOK    bool `json:"records_ok"`
		} `json:"data"`
	}
	_ = json.Unmarshal([]byte(repoFail.stdout), &repoEnvelope)
	if repoEnvelope.Data.RepositoryOK {
		t.Fatalf("repository_ok true despite restic check failure: %s", repoFail.stdout)
	}
	if repoEnvelope.Data.RecordsOK {
		t.Fatalf("records_ok true despite tampered record: %s", repoFail.stdout)
	}
	h.s3.objectPut(runKey, original)
	statePath := filepath.Join(h.stateDir, "restic_state.json")
	stateData, _ := os.ReadFile(statePath)
	var resticState struct {
		RepoExists bool  `json:"repo_exists"`
		Snapshots  []any `json:"snapshots"`
	}
	_ = json.Unmarshal(stateData, &resticState)
	resticState.Snapshots = []any{}
	writeJSON(t, statePath, resticState)
	snapshotFail := h.runFudgectl([]string{"verify"})
	if snapshotFail.exitCode == 0 {
		t.Fatalf("verify with missing snapshots succeeded: %s", snapshotFail.stdout)
	}
	var snapshotEnvelope struct {
		Data struct {
			SnapshotsOK bool `json:"snapshots_ok"`
		} `json:"data"`
	}
	_ = json.Unmarshal([]byte(snapshotFail.stdout), &snapshotEnvelope)
	if snapshotEnvelope.Data.SnapshotsOK {
		t.Fatalf("snapshots_ok true despite missing snapshots: %s", snapshotFail.stdout)
	}
}

func tamperEnvelopeSignature(t *testing.T, data []byte) []byte {
	t.Helper()
	var envelope map[string]any
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatalf("parse envelope: %v", err)
	}
	signature, _ := envelope["signature"].(string)
	if signature == "" {
		t.Fatal("envelope missing signature")
	}
	if signature[0] == 'A' {
		signature = "B" + signature[1:]
	} else {
		signature = "A" + signature[1:]
	}
	envelope["signature"] = signature
	updated, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return append(updated, '\n')
}

// Spec: DRL-011, STO-007
func TestSignatureTamperContract(t *testing.T) {
	t.Parallel()
	h := newFakeS3Harness(t)
	h.ensureRepoExists()
	record := s3store.RunRecord{
		Schema: 1, RunID: "20260101T000000Z-abcdef", Project: "ct", Env: "production",
		Status: s3store.RunStatusCommitted, StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if _, err := s3store.SaveRunRecord(context.Background(), h.store, h.privateKey, record); err != nil {
		t.Fatal(err)
	}
	runKey := "ct/production/runs/" + record.RunID + ".json"
	data, _ := h.s3.objectGet(runKey)
	tampered := tamperEnvelopeSignature(t, data)
	h.s3.objectPut(runKey, tampered)
	entries := h.records()
	if len(entries) != 1 || entries[0].Valid {
		t.Fatalf("tampered run record was accepted: %+v", entries)
	}
	if _, err := s3store.SelectRun(entries, record.RunID); err == nil {
		t.Fatal("tampered run record was selectable")
	}
	otherPublic, otherPrivate, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _ := sign.ParsePublicKey(otherPublic)
	otherPriv, _ := sign.ParsePrivateKey(otherPrivate)
	attempt := s3store.DrillAttempt{
		AttemptID: "wrong-key", RunID: record.RunID, Timestamp: time.Now().UTC().Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "root@drill", Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(context.Background(), h.store, otherPriv, "offline", "ct", "production", attempt); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s3store.LoadDrillMarker(context.Background(), h.store, otherPub, "offline"); err != nil {
		t.Fatalf("marker signed by wrong key did not verify with wrong key: %v", err)
	}
	if _, _, err := s3store.LoadDrillMarker(context.Background(), h.store, h.publicKey, "offline"); err == nil {
		t.Fatal("marker signed by wrong key verified with configured public key")
	}
}
