package core_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Spec: STO-008
func TestFailBackupValidationUsesFreshContext(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op", "backup", 15*time.Minute)
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Config:        &config.Config{Project: config.ProjectConfig{Name: "p"}},
		ConfigHash:    "hash",
		Store:         store,
		SourceProject: "p",
		SourceEnv:     "e",
		PublicKey:     publicKey,
		PrivateKey:    privateKey,
	}
	state := s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "run-1", Operation: s3store.OperationBackup,
		OperationID: "run-1", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Lifecycle: "quiesced", Owner: "owner", Coordinator: "coord",
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	result := &BackupResult{}
	runID := s3store.NewRunID(time.Now().UTC())
	_, failErr := backup.FailBackupValidation(canceled, rt, lease, state, result, runID, time.Now().UTC(), nil, s3store.ResticCheck{}, s3store.Verification{OK: false}, errors.New("validation boom"))
	if failErr == nil || !strings.Contains(failErr.Error(), "validation boom") {
		t.Fatalf("unexpected error: %v", failErr)
	}
	entry, err := s3store.LoadRunRecord(context.Background(), store, publicKey, runID)
	if err != nil || entry.Record.Status != s3store.RunStatusFailed {
		t.Fatalf("failed record not persisted with fresh context: %+v err=%v", entry, err)
	}
	loadedState, _, err := s3store.LoadQuiesceStateSignedWithETag(context.Background(), store, publicKey)
	if err != nil || loadedState == nil || loadedState.Phase != s3store.PhaseComplete {
		t.Fatalf("quiesce state not persisted with fresh context: state=%+v err=%v", loadedState, err)
	}
	if leaseInfo, _, err := s3store.LoadLease(context.Background(), store); err != nil || leaseInfo != nil {
		t.Fatalf("lease should be released, got %+v err=%v", leaseInfo, err)
	}
}

func TestCleanupTimeoutReturnsPendingError(t *testing.T) {
	previous := core.CleanupWaitTimeoutDuration()
	core.SetCleanupWaitTimeout(50 * time.Millisecond)
	defer core.SetCleanupWaitTimeout(previous)
	script := filepath.Join(t.TempDir(), "cleanup.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec /bin/sleep 0.2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err := core.RunSetsidCleanup(context.Background(), script, nil, true)
	var pending *CleanupPendingError
	if !errors.As(err, &pending) {
		t.Fatalf("expected CleanupPendingError, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("timeout took too long: %s", elapsed)
	}
}

func TestPendingAttemptBinding(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	valid := s3store.PendingDrillResult{
		Schema: 1, AttemptID: "attempt-1", LiveContext: "drill", RequestedRunID: "run-1",
		Timestamp: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339),
		Result: s3store.RestorePayload{
			SourceRunID: "run-1", Profile: config.ProfileRestore, Success: true,
			Verification: s3store.Verification{OK: true},
		},
	}
	if !drill.PendingMatchesAttempt(&valid, "attempt-1", "drill", "run-1", "run-1") {
		t.Fatal("matching pending result rejected")
	}
	for name, mutate := range map[string]func(*s3store.PendingDrillResult){
		"attempt": func(p *s3store.PendingDrillResult) { p.AttemptID = "attempt-2" },
		"context": func(p *s3store.PendingDrillResult) { p.LiveContext = "other" },
		"run":     func(p *s3store.PendingDrillResult) { p.RequestedRunID = "run-2" },
		"expired": func(p *s3store.PendingDrillResult) {
			p.ExpiresAt = now.Add(-time.Minute).Format(time.RFC3339)
		},
		"schema": func(p *s3store.PendingDrillResult) { p.Schema = 2 },
		"bad":    func(p *s3store.PendingDrillResult) { p.ExpiresAt = "not-a-time" },
		"source_run": func(p *s3store.PendingDrillResult) {
			p.Result.SourceRunID = "run-2"
		},
		"dry_run": func(p *s3store.PendingDrillResult) { p.Result.DryRun = true },
		"profile": func(p *s3store.PendingDrillResult) { p.Result.Profile = "recover" },
		"success_verification_mismatch": func(p *s3store.PendingDrillResult) {
			p.Result.Verification.OK = false
		},
	} {
		candidate := valid
		mutate(&candidate)
		if drill.PendingMatchesAttempt(&candidate, "attempt-1", "drill", "run-1", "run-1") {
			t.Fatalf("%s mismatch accepted", name)
		}
	}
	if !drill.PendingMatchesAttempt(&valid, "attempt-1", "drill", "run-1", "") {
		t.Fatal("empty resolved run ID should match as wildcard")
	}
	if !drill.PendingMatchesAttempt(&valid, "attempt-1", "drill", "run-1", drill.DrillUnknownRunID) {
		t.Fatal("unknown resolved run ID should match as wildcard")
	}
}

// Spec: SAF-013
func TestPeerDeadlinePropagation(t *testing.T) {
	t.Parallel()
	past := time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
	if _, cancel, err := core.ContextWithPeerDeadline(context.Background(), past, time.Minute); err == nil {
		cancel()
		t.Fatal("expired peer deadline accepted")
	}
	earlier := time.Now().UTC().Add(5 * time.Second).Format(time.RFC3339Nano)
	ctx, cancel, err := core.ContextWithPeerDeadline(context.Background(), earlier, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > 10*time.Second {
		t.Fatalf("earlier peer deadline not applied: %v ok=%v", deadline, ok)
	}
	ctx2, cancel2, err := core.ContextWithPeerDeadline(context.Background(), "", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel2()
	deadline2, _ := ctx2.Deadline()
	if time.Until(deadline2) > 5*time.Second {
		t.Fatalf("fallback peer deadline not applied: %v", deadline2)
	}
}
