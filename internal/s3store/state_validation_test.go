package s3store_test

import (
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: SAF-009, SAF-015
func TestValidateQuiesceStateRejectsMalformedInvariants(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*s3store.QuiesceState)
	}{
		{name: "missing owner", mutate: func(s *s3store.QuiesceState) { s.Owner = "" }},
		{name: "missing target context", mutate: func(s *s3store.QuiesceState) { s.TargetContext = "" }},
		{name: "missing services", mutate: func(s *s3store.QuiesceState) { s.Services = nil }},
		{name: "missing timestamp", mutate: func(s *s3store.QuiesceState) { s.Timestamp = "" }},
		{name: "mutating without mutated", mutate: func(s *s3store.QuiesceState) { s.Phase = s3store.PhaseMutating; s.Mutated = false }},
		{name: "mutated without components", mutate: func(s *s3store.QuiesceState) { s.Phase = s3store.PhaseMutating; s.Mutated = true }},
		{name: "backup mutated", mutate: func(s *s3store.QuiesceState) {
			s.Operation = s3store.OperationBackup
			s.Phase = s3store.PhaseMutating
			s.Mutated = true
			s.MutatedComponents = []string{"db"}
		}},
		{name: "complete with scratch", mutate: func(s *s3store.QuiesceState) {
			s.Phase = s3store.PhaseComplete
			s.ScratchResources = []string{"path:host-a:/tmp/staging"}
		}},
		{name: "complete with safety", mutate: func(s *s3store.QuiesceState) {
			s.Phase = s3store.PhaseComplete
			s.SafetyResources = []string{"/data.fudge-safety-op"}
		}},
		{name: "complete with failure lifecycle", mutate: func(s *s3store.QuiesceState) {
			s.Phase = s3store.PhaseComplete
			s.Lifecycle = "post_mutation_failure"
		}},
		{name: "invalid scratch format", mutate: func(s *s3store.QuiesceState) { s.ScratchResources = []string{"bad-resource"} }},
		{name: "invalid safety format", mutate: func(s *s3store.QuiesceState) { s.SafetyResources = []string{"bad-safety"} }},
		{name: "failed with services restarted", mutate: func(s *s3store.QuiesceState) {
			s.Phase = s3store.PhaseFailed
			s.Lifecycle = "services_restarted"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			state := staleStateFixture(s3store.OperationRestore, s3store.PhaseStopped)
			tc.mutate(state)
			if err := s3store.ValidateQuiesceState(state); err == nil {
				t.Fatalf("malformed state accepted: %+v", state)
			}
			action, reason := s3store.ClassifyStaleStateFor(state, "ctx", nil, time.Now().UTC())
			if action != s3store.StaleFailClosed || reason == "" {
				t.Fatalf("malformed state classified as %s (%s), want fail closed", action, reason)
			}
		})
	}
	valid := staleStateFixture(s3store.OperationRestore, s3store.PhaseComplete)
	if err := s3store.ValidateQuiesceState(valid); err != nil {
		t.Fatalf("valid state rejected: %v", err)
	}
}

// Spec: SAF-015
func TestClassifyStalePreparedStateRequiresCleanupOnlyWithResources(t *testing.T) {
	t.Parallel()
	prepared := staleStateFixture(s3store.OperationBackup, s3store.PhasePrepared)
	if action, reason := s3store.ClassifyStaleStateFor(prepared, "ctx", nil, time.Now().UTC()); action != s3store.StaleNone {
		t.Fatalf("prepared without resources action = %s (%s), want none", action, reason)
	}
	withScratch := *prepared
	withScratch.ScratchResources = []string{"path:host-a:/tmp/.fudge-staging-op"}
	if action, reason := s3store.ClassifyStaleStateFor(&withScratch, "ctx", nil, time.Now().UTC()); action != s3store.StaleCleanupStart {
		t.Fatalf("prepared with scratch action = %s (%s), want cleanup_start", action, reason)
	}
	withSafety := *prepared
	withSafety.SafetyResources = []string{"db:postgres:host-a:cid:fudge_safety_db"}
	if action, reason := s3store.ClassifyStaleStateFor(&withSafety, "ctx", nil, time.Now().UTC()); action != s3store.StaleCleanupStart {
		t.Fatalf("prepared with safety action = %s (%s), want cleanup_start", action, reason)
	}
	recoverPrepared := staleStateFixture(s3store.OperationRecover, s3store.PhasePrepared)
	if action, reason := s3store.ClassifyStaleStateFor(recoverPrepared, "ctx", nil, time.Now().UTC()); action != s3store.StaleNone {
		t.Fatalf("recover prepared without resources action = %s (%s), want none", action, reason)
	}
}

// Spec: SAF-008, SAF-015
func TestStateMayHaveStoppedServicesClassification(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		state s3store.QuiesceState
		want  bool
	}{
		{name: "prepared", state: *staleStateFixture(s3store.OperationBackup, s3store.PhasePrepared), want: false},
		{name: "staged", state: *staleStateFixture(s3store.OperationRestore, s3store.PhaseStaged), want: false},
		{name: "stopping", state: *staleStateFixture(s3store.OperationBackup, s3store.PhaseStopping), want: true},
		{name: "stopped", state: *staleStateFixture(s3store.OperationRestore, s3store.PhaseStopped), want: true},
		{name: "starting", state: *staleStateFixture(s3store.OperationBackup, s3store.PhaseStarting), want: true},
		{name: "failed", state: *staleStateFixture(s3store.OperationBackup, s3store.PhaseFailed), want: true},
		{name: "recover stopped", state: *staleStateFixture(s3store.OperationRecover, s3store.PhaseStopped), want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := s3store.StateMayHaveStoppedServices(tc.state); got != tc.want {
				t.Fatalf("StateMayHaveStoppedServices = %v, want %v", got, tc.want)
			}
		})
	}
	recordedEmpty := *staleStateFixture(s3store.OperationBackup, s3store.PhaseStopped)
	recordedEmpty.PriorRunningRecorded = true
	recordedEmpty.PriorRunningServices = []string{}
	if s3store.StateMayHaveStoppedServices(recordedEmpty) {
		t.Fatal("recorded empty restart set should not be classified as stopped services")
	}
	mutated := *staleStateFixture(s3store.OperationRestore, s3store.PhaseFailed)
	mutated.Mutated = true
	mutated.MutatedComponents = []string{"db"}
	if s3store.StateMayHaveStoppedServices(mutated) {
		t.Fatal("mutated state should not be classified as stopped services")
	}
}
