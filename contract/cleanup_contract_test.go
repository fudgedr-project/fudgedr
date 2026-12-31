package contract

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

func TestReviewCleanupMinimalRuntimeWithoutResticOrSigningKey(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.prodUC.setRunning("web", false)
	h.prodUC.setRunning("files", false)
	ctx := context.Background()
	if _, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "cleanup-owner", "cleanup-run", "restore", time.Minute); err != nil {
		t.Fatal(err)
	}
	state := s3store.QuiesceState{
		Schema: 1, Project: "ct", Env: "production", RunID: "cleanup-run",
		Operation: s3store.OperationRestore, OperationID: "cleanup-op",
		TargetContext: "prod-ctx", Services: []string{"web", "files"},
		Phase: s3store.PhaseFailed, Owner: "host-a", Coordinator: "host-a",
		Timestamp: "2026-04-01T12:00:00Z",
	}
	if err := s3store.SaveQuiesceState(ctx, h.store, &state); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(h.hostDir, "fudge.toml")
	envPath := filepath.Join(h.hostDir, "fudge.env")
	corruptCleanupHostFiles(t, configPath, envPath)
	request := core.CleanupRequest{
		ConfigPath: configPath, EnvName: "production", EnvFile: envPath,
		Project: "ct", Env: "production", RunID: "cleanup-run",
		Operation: s3store.OperationRestore, OperationID: "cleanup-op",
		TargetContext: "prod-ctx", Services: []string{"web", "files"},
		Owner: "host-a", Coordinator: "host-a", ServicesStopped: true,
		LeaseOwner: "cleanup-owner", LeaseRunID: "cleanup-run",
	}
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	result := h.exec([]string{fudgeBinary, "cleanup-quiesce"}, payload,
		"FAKE_MACHINE_NAME=host-a", "FUDGE_UNCLOUD_SOCKET="+h.prodUC.socketPath)
	if result.exitCode == 0 {
		t.Fatalf("cleanup-quiesce succeeded with corrupt signing config: stdout=%s stderr=%s", result.stdout, result.stderr)
	}
	if h.prodUC.containerRunning("web") || h.prodUC.containerRunning("files") {
		t.Fatal("cleanup restarted services despite corrupt signing config")
	}
	if lease, _, err := s3store.LoadLease(ctx, h.store); err != nil || lease == nil {
		t.Fatalf("lease released despite fail-closed cleanup: %+v err=%v", lease, err)
	}
	loaded, err := s3store.LoadQuiesceState(ctx, h.store)
	if err != nil || loaded == nil || loaded.Phase != s3store.PhaseFailed {
		t.Fatalf("cleanup state = %+v err=%v", loaded, err)
	}
}

func corruptCleanupHostFiles(t *testing.T, configPath, envPath string) {
	t.Helper()
	replaceFileLine(t, configPath, "public_key =", `public_key = "not-a-valid-public-key"`)
	envData, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	envLines := []string{}
	for _, line := range strings.Split(string(envData), "\n") {
		switch {
		case strings.HasPrefix(line, "RESTIC_PASSWORD="):
		case strings.HasPrefix(line, "FUDGE_SIGNING_PRIVATE_KEY="):
			envLines = append(envLines, `FUDGE_SIGNING_PRIVATE_KEY="not-a-valid-private-key"`)
		default:
			envLines = append(envLines, line)
		}
	}
	if err := os.WriteFile(envPath, []byte(strings.Join(envLines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func replaceFileLine(t *testing.T, path, prefix, replacement string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	for index, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			lines[index] = replacement
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Spec: DRL-001
func TestReviewCleanupDoctorDrillIsolation(t *testing.T) {
	t.Parallel()
	t.Run("socket present", func(t *testing.T) {
		t.Parallel()
		h := newTestHarness(t)
		h.ensureRepoExists()
		wrapper := filepath.Join(t.TempDir(), "ssh-socket")
		body := fmt.Sprintf("#!/bin/sh\ncase \"$*\" in\n  *\"root@drill\"*\"test -S /run/uncloud/api/uncloud.sock\"*) exit 0 ;;\nesac\nexec %s \"$@\"\n",
			filepath.Join(h.stubsDir, "ssh"))
		if err := os.WriteFile(wrapper, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		result, envelope := h.doctor("FUDGE_SSH_BIN=" + wrapper)
		if result.exitCode == 0 {
			t.Fatalf("doctor accepted drill host with uncloud socket: %s", result.stdout)
		}
		requireDoctorCheck(t, envelope, "drill-isolation", "failure", "standalone")
	})
	t.Run("production identity", func(t *testing.T) {
		t.Parallel()
		h := newTestHarness(t)
		h.ensureRepoExists()
		result, envelope := h.doctor("FAKE_MACHINE_IDENTITY_DRILL=host-a")
		if result.exitCode == 0 {
			t.Fatalf("doctor accepted drill production identity: %s", result.stdout)
		}
		requireDoctorCheck(t, envelope, "drill-isolation", "failure", "production uncloud machine identity")
	})
	t.Run("live target overlap", func(t *testing.T) {
		t.Parallel()
		h := newTestHarness(t)
		h.ensureRepoExists()
		overlayPath := filepath.Join(h.repoDir, "fudge.staging.toml")
		data, err := os.ReadFile(overlayPath)
		if err != nil {
			t.Fatal(err)
		}
		updated := strings.Replace(string(data), `ssh = "root@staging"`, `ssh = "root@drill"`, 1)
		if updated == string(data) {
			t.Fatal("staging ssh target not found")
		}
		if err := os.WriteFile(overlayPath, []byte(updated), 0o644); err != nil {
			t.Fatal(err)
		}
		result, envelope := h.doctor()
		if result.exitCode == 0 {
			t.Fatalf("doctor accepted drill/live-target overlap: %s", result.stdout)
		}
		requireDoctorCheck(t, envelope, "drill-isolation", "failure", "live-target")
	})
}

// Spec: OPS-026
func TestReviewCleanupDoctorLiveTargetCrossScopeProbe(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.ensureRepoExists()
	h.s3.mu.Lock()
	h.s3.restrictedReadRules = map[string]bool{"": true}
	h.s3.mu.Unlock()
	result, envelope := h.doctorFast()
	if result.exitCode == 0 {
		t.Fatalf("doctor accepted bucket-wide live-target listing: %s", result.stdout)
	}
	requireDoctorCheck(t, envelope, "live-target-credentials", "failure", "can list bucket prefix")
}

func TestReviewCleanupDoctorActiveStateAndLeaseParse(t *testing.T) {
	t.Parallel()
	t.Run("active quiesce state", func(t *testing.T) {
		t.Parallel()
		h := newTestHarness(t)
		h.ensureRepoExists()
		ctx := context.Background()
		lease, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "status-owner", "status-run", "backup", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.Release(ctx)
		state := s3store.QuiesceState{
			Schema: 1, Project: "ct", Env: "production", RunID: "status-run",
			Operation: s3store.OperationBackup, OperationID: "status-run",
			TargetContext: "prod-ctx", Services: []string{"web"},
			Phase: s3store.PhaseStopped, Owner: "status-owner", Coordinator: "host-a",
			Timestamp: "2026-04-01T12:00:00Z",
		}
		if err := saveContractQuiesceState(t, h, h.store, &state); err != nil {
			t.Fatal(err)
		}
		_, envelope := h.doctorFast()
		requireDoctorCheck(t, envelope, "quiesce-state", "ok", "active backup operation")
		requireDoctorCheck(t, envelope, "s3-endpoint", "warning", "FUDGE_ALLOW_INSECURE_S3")
	})
	t.Run("stale pre-mutation live state uses live context", func(t *testing.T) {
		t.Parallel()
		h := newTestHarness(t)
		h.ensureRepoExists()
		ctx := context.Background()
		liveStore, err := s3store.NewLiveControlStore(ctx, h.s3.URL(), "test-bucket", "ct", "production", "staging",
			s3store.Credentials{AccessKey: "fake", SecretKey: "fake-secret", Region: "us-east-1"})
		if err != nil {
			t.Fatal(err)
		}
		state := s3store.QuiesceState{
			Schema: 1, Project: "ct", Env: "production", RunID: "live-stale-run",
			Operation: s3store.OperationBackup, OperationID: "live-stale-op",
			TargetContext: "staging-ctx", Services: []string{"web"},
			Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "stage-a",
			Timestamp: "2026-04-01T12:00:00Z",
		}
		if err := saveContractQuiesceState(t, h, liveStore, &state); err != nil {
			t.Fatal(err)
		}
		result, envelope := h.doctorFast()
		if result.exitCode == 0 {
			t.Fatalf("doctor accepted stale live state: %s", result.stdout)
		}
		check, ok := findDoctorCheck(envelope.Data.Checks, "quiesce-state")
		if !ok || check.Status != "failure" || !strings.Contains(check.Message, "next-run cleanup") || strings.Contains(check.Message, "cross-context") {
			t.Fatalf("live stale quiesce check = %+v ok=%v", check, ok)
		}
	})
	t.Run("invalid lease expiry", func(t *testing.T) {
		t.Parallel()
		h := newTestHarness(t)
		h.ensureRepoExists()
		ctx := context.Background()
		lease := s3store.LeaseInfo{
			Schema: 1, Project: "ct", Env: "production", Owner: "status-owner", RunID: "status-run",
			Operation: "backup", AcquiredAt: time.Now().UTC().Format(time.RFC3339),
			HeartbeatAt: time.Now().UTC().Format(time.RFC3339), ExpiresAt: "not-a-time", TTLSeconds: 60,
		}
		data, err := json.MarshalIndent(lease, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.store.PutConditional(ctx, s3store.LeaseKey, append(data, '\n'), "application/json", "*", ""); err != nil {
			t.Fatal(err)
		}
		result, envelope := h.doctorFast()
		if result.exitCode == 0 {
			t.Fatalf("doctor accepted invalid lease expiry: %s", result.stdout)
		}
		requireDoctorCheck(t, envelope, "lease", "failure", "invalid")
	})
}
