package restore_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: RST-009, SAF-017
func TestFinishRestoreCompleteStateFailureSkipsSafetyCleanup(t *testing.T) {
	t.Parallel()
	failure := &ReviewStoreFailure{FailPut: func(key string, body []byte) bool {
		return strings.Contains(key, "state/quiesce.json") && bytes.Contains(body, []byte(`"phase":"complete"`))
	}}
	f := newRestoreFinishFixture(t, failure)
	f.state.Lifecycle = "services_restarted"
	safety := "/tmp/data.fudge-safety-op-1"
	f.state.SafetyResources = []string{safety}
	f.state.RetainedSafety = []string{safety}
	result := &RestoreResult{Profile: config.ProfileRestore, Success: true, SafetyCopies: []string{safety}}
	cleanupCalled := false
	_, err := restore.FinishRestore(context.Background(), f.rt, f.lease, f.state, result, RestoreOptions{Profile: config.ProfileRestore}, nil, nil, false, func(context.Context) error {
		cleanupCalled = true
		return nil
	})
	if err == nil {
		t.Fatal("complete state persist failure was not surfaced")
	}
	if cleanupCalled {
		t.Fatal("safety cleanup ran before durable completion state was persisted")
	}
	if f.stopCalls != 1 {
		t.Fatalf("stop calls = %d, want 1 after completion persist failure", f.stopCalls)
	}
	if result.Success {
		t.Fatalf("completion persist failure result = %+v", result)
	}
	loaded, loadErr := LoadTestQuiesceState(context.Background(), f.store, f.rt.PublicKey)
	if loadErr != nil || loaded == nil || loaded.Phase != s3store.PhaseFailed {
		t.Fatalf("failed state = %+v err=%v", loaded, loadErr)
	}
	if !slices.Contains(loaded.RetainedSafety, safety) || !slices.Contains(result.SafetyCopies, safety) {
		t.Fatalf("safety copy lost after completion failure: state=%v result=%v", loaded.RetainedSafety, result.SafetyCopies)
	}
}

// Spec: RST-009, SAF-017
func TestFinishRestoreSafetyCleanupFailureKeepsServicesAndWarning(t *testing.T) {
	t.Parallel()
	f := newRestoreFinishFixture(t, nil)
	f.state.Lifecycle = "services_restarted"
	safety := "/tmp/data.fudge-safety-op-1"
	f.state.SafetyResources = []string{safety}
	f.state.RetainedSafety = []string{safety}
	result := &RestoreResult{Profile: config.ProfileRestore, Success: true, SafetyCopies: []string{safety}}
	completedBeforeCleanup := false
	_, err := restore.FinishRestore(context.Background(), f.rt, f.lease, f.state, result, RestoreOptions{Profile: config.ProfileRestore}, nil, nil, false, func(ctx context.Context) error {
		loaded, loadErr := LoadTestQuiesceState(ctx, f.store, f.rt.PublicKey)
		if loadErr == nil && loaded != nil && loaded.Phase == s3store.PhaseComplete &&
			len(loaded.SafetyResources) == 0 && slices.Contains(loaded.RetainedSafety, safety) {
			completedBeforeCleanup = true
		}
		return errors.New("safety delete failed")
	})
	if err != nil {
		t.Fatalf("post-completion safety cleanup failure surfaced: %v", err)
	}
	if !completedBeforeCleanup {
		t.Fatal("PhaseComplete with retained safety copy was not durable before safety cleanup")
	}
	if f.stopCalls != 0 {
		t.Fatalf("stop calls = %d, want 0 after durable completion", f.stopCalls)
	}
	if !result.Success || result.Error != "" {
		t.Fatalf("safety cleanup failure result = %+v", result)
	}
	if len(result.Warnings) == 0 || !strings.Contains(strings.Join(result.Warnings, "; "), "safety delete failed") {
		t.Fatalf("safety cleanup warning missing: %v", result.Warnings)
	}
	if !slices.Contains(result.SafetyCopies, safety) {
		t.Fatalf("failed safety copy dropped from result: %v", result.SafetyCopies)
	}
	loaded, loadErr := LoadTestQuiesceState(context.Background(), f.store, f.rt.PublicKey)
	if loadErr != nil || loaded == nil || loaded.Phase != s3store.PhaseComplete || !slices.Contains(loaded.RetainedSafety, safety) {
		t.Fatalf("post-cleanup state = %+v err=%v", loaded, loadErr)
	}
}
