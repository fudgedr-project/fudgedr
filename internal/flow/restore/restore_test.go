package restore_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/doctor"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSliceRestoreStateUsesControlStore(t *testing.T) {
	t.Parallel()
	fake, server := NewFlowFakeS3(t)
	prodStore := SliceStore(t, server.URL, "p/e")
	controlStore := SliceLiveStore(t, server.URL, "p", "e", "stage")
	lease, err := s3store.AcquireLease(context.Background(), prodStore, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Store: prodStore, ControlStore: controlStore, Config: &config.Config{UncloudContext: "ctx"},
		SourceProject: "p", SourceEnv: "e", LocalMachine: &uncloudx.MachineInfo{Name: "h"},
		QuiesceStart: func(context.Context, []string, time.Duration) error { return nil },
	}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Owner: "owner", Coordinator: "h",
	}
	if err := restore.PersistRestoreState(context.Background(), rt, lease, state, s3store.PhasePrepared); err != nil {
		t.Fatalf("persist restore state: %v", err)
	}
	if _, ok := fake.Get("b/p/e/state/quiesce.json"); ok {
		t.Fatal("restore state written to production prefix")
	}
	if _, ok := fake.Get("b/p/e/live/stage/state/quiesce.json"); !ok {
		t.Fatal("restore state not written to live control prefix")
	}
	if err := restore.SyncRestoreStateETag(context.Background(), rt, state); err != nil {
		t.Fatalf("sync restore etag: %v", err)
	}
	stale := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "h",
	}
	_, staleETag, err := s3store.LoadQuiesceStateWithETag(context.Background(), controlStore)
	if err != nil {
		t.Fatal(err)
	}
	stale.ETag = staleETag
	if err := s3store.SaveQuiesceState(context.Background(), controlStore, &stale); err != nil {
		t.Fatal(err)
	}
	pending, err := restore.StalePreMutationCleanupPending(context.Background(), rt)
	if err != nil || !pending {
		t.Fatalf("stale pending from control store = %v, %v", pending, err)
	}
	if err := restore.RecoverRestoreStaleQuiesce(context.Background(), rt, lease, state); err != nil {
		t.Fatalf("recover control stale state: %v", err)
	}
	recovered, err := s3store.LoadQuiesceState(context.Background(), controlStore)
	if err != nil || recovered == nil || recovered.Phase != s3store.PhaseComplete {
		t.Fatalf("control stale state not recovered: %+v err=%v", recovered, err)
	}
	if _, ok := fake.Get("b/p/e/state/quiesce.json"); ok {
		t.Fatal("stale recovery wrote production state")
	}
}

func TestSliceStaleReadErrorPropagates(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "state/quiesce.json") {
			S3Error(w, http.StatusInternalServerError, "InternalError")
			return
		}
		S3Error(w, http.StatusNotFound, "NotFound")
	}))
	defer failing.Close()
	rt := &Runtime{Store: SliceStore(t, failing.URL, "p/e"), Config: &config.Config{UncloudContext: "ctx"}}
	if pending, err := restore.StalePreMutationCleanupPending(context.Background(), rt); err == nil || pending {
		t.Fatalf("stale read error = pending %v err %v, want propagated error", pending, err)
	}
	_ = server
}

func TestSlicePreflightFailureRunsStaleCleanupUnderLease(t *testing.T) {
	t.Parallel()
	fake, server := NewFlowFakeS3(t)
	prodStore := SliceStore(t, server.URL, "p/e")
	controlStore := SliceLiveStore(t, server.URL, "p", "e", "stage")
	stale := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "h",
	}
	if err := s3store.SaveQuiesceState(context.Background(), controlStore, &stale); err != nil {
		t.Fatal(err)
	}
	startCalls := 0
	rt := &Runtime{
		Store: prodStore, ControlStore: controlStore,
		Config: &config.Config{
			UncloudContext: "ctx",
			Project:        config.ProjectConfig{Name: "p", Coordinator: "h"},
			Quiesce:        config.QuiesceConfig{Services: []string{"web"}},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "h"},
		Restic:       resticx.New(resticx.Repo{Endpoint: server.URL, Bucket: "b", Project: "p", Env: "e", Password: "pw"}),
		QuiesceStart: func(context.Context, []string, time.Duration) error {
			startCalls++
			return nil
		},
	}
	result, err := RunRestore(context.Background(), rt, RestoreOptions{Profile: "restore"})
	if err == nil || !strings.Contains(err.Error(), "no committed verified run") {
		t.Fatalf("preflight error = %v", err)
	}
	if result == nil {
		t.Fatal("expected result")
	}
	if startCalls != 1 {
		t.Fatalf("stale quiesce start calls = %d, want 1", startCalls)
	}
	recovered, err := s3store.LoadQuiesceState(context.Background(), controlStore)
	if err != nil || recovered == nil || recovered.Phase != s3store.PhaseComplete {
		t.Fatalf("stale state not recovered under lease: %+v err=%v", recovered, err)
	}
	if info, _, err := s3store.LoadLease(context.Background(), prodStore); err != nil || info != nil {
		t.Fatalf("cleanup lease not released: %+v err=%v", info, err)
	}
	if _, ok := fake.Get("b/p/e/state/quiesce.json"); ok {
		t.Fatal("production quiesce state written during live stale cleanup")
	}
}

func TestSliceRevalidationFailureRunsStaleCleanup(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	prodStore := SliceStore(t, server.URL, "p/e")
	controlStore := SliceLiveStore(t, server.URL, "p", "e", "stage")
	lease, err := s3store.AcquireLease(context.Background(), prodStore, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	stale := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "stale", Operation: s3store.OperationRestore,
		OperationID: "stale-op", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "stale-owner", Coordinator: "h",
	}
	if err := s3store.SaveQuiesceState(context.Background(), controlStore, &stale); err != nil {
		t.Fatal(err)
	}
	startCalls := 0
	rt := &Runtime{
		Store: prodStore, ControlStore: controlStore,
		Config:        &config.Config{UncloudContext: "ctx"},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "h"},
		QuiesceStart: func(context.Context, []string, time.Duration) error {
			startCalls++
			return nil
		},
	}
	state := &s3store.QuiesceState{Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore}
	restore.HandleRevalidationFailure(context.Background(), rt, lease, state, true)
	if startCalls != 1 {
		t.Fatalf("stale cleanup after revalidation failure calls = %d, want 1", startCalls)
	}
	recovered, err := s3store.LoadQuiesceState(context.Background(), controlStore)
	if err != nil || recovered == nil || recovered.Phase != s3store.PhaseComplete {
		t.Fatalf("stale state not recovered after revalidation failure: %+v err=%v", recovered, err)
	}
}

type postMutationStopCase struct {
	name      string
	stopErr   error
	services  []uncloudx.ServiceInfo
	wantState string
	wantErr   string
}

// Spec: SAF-010, SAF-017, TST-014, TST-015
func TestSliceRestorePostMutationStopLifecycle(t *testing.T) {
	t.Parallel()
	cases := []postMutationStopCase{
		{name: "stopped verified", wantState: "services_left_stopped"},
		{name: "stop failed", stopErr: errors.New("stop boom"), wantState: "services_stop_failed", wantErr: "stop boom"},
		{
			name: "still running", wantState: "services_stop_failed", wantErr: "still running",
			services: []uncloudx.ServiceInfo{{Name: "web", Containers: []uncloudx.ContainerInfo{{ID: "c1", Running: true}}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runPostMutationStopCase(t, tc)
		})
	}
}

func runPostMutationStopCase(t *testing.T, tc postMutationStopCase) {
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	stopCalls := 0
	rt := &Runtime{
		Store:     store,
		PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"web", "api"}}},
		QuiesceStart: func(context.Context, []string, time.Duration) error {
			return errors.New("partial start failure")
		},
		QuiesceStop: func(_ context.Context, services []string, _ bool, _ time.Duration) error {
			stopCalls++
			if len(services) != 2 {
				t.Fatalf("stop services = %v", services)
			}
			return tc.stopErr
		},
		ListServices: func(context.Context) ([]uncloudx.ServiceInfo, error) {
			return tc.services, nil
		},
		RetrySleep: func(context.Context, time.Duration) error { return nil },
	}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web", "api"}, Mutated: true,
		MutatedComponents: []string{"db"}, Owner: "owner", Coordinator: "h",
	}
	result := &RestoreResult{Profile: "restore"}
	err = restore.CompleteRestoreAfterComponents(context.Background(), rt, lease, state, result, RestoreOptions{Profile: "restore"}, nil)
	if err == nil {
		t.Fatal("expected quiesce start failure")
	}
	if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
		t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
	}
	if stopCalls != 1 {
		t.Fatalf("stop calls = %d, want 1", stopCalls)
	}
	if result.Lifecycle != tc.wantState || state.Lifecycle != tc.wantState {
		t.Fatalf("lifecycle result=%q state=%q, want %q", result.Lifecycle, state.Lifecycle, tc.wantState)
	}
	persisted, err := LoadTestQuiesceState(context.Background(), store, publicKey)
	if err != nil || persisted == nil || persisted.Lifecycle != tc.wantState || persisted.Phase != s3store.PhaseFailed {
		t.Fatalf("persisted failure state = %+v err=%v", persisted, err)
	}
}

func TestCompleteRestoreQuiesceStartLeaseLossSkipsStopAndStateWrite(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	stopCalls := 0
	rt := &Runtime{
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"web", "api"}}},
		QuiesceStartRequired: func(ctx context.Context, _ []string, _ time.Duration) error {
			if err := store.DeleteUnconditional(ctx, s3store.LeaseKey); err != nil {
				return err
			}
			return errors.New("quiesce start failed after lease loss")
		},
		QuiesceStop: func(context.Context, []string, bool, time.Duration) error {
			stopCalls++
			return nil
		},
		RetrySleep: func(context.Context, time.Duration) error { return nil },
	}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web", "api"}, Mutated: true,
		MutatedComponents: []string{"db"}, Owner: "owner", Coordinator: "h",
	}
	result := &RestoreResult{Profile: "restore"}
	err = restore.CompleteRestoreAfterComponents(context.Background(), rt, lease, state, result, RestoreOptions{Profile: "restore"}, nil)
	if err == nil || !strings.Contains(err.Error(), "quiesce start failed after lease loss") {
		t.Fatalf("lease-loss quiesce start error = %v", err)
	}
	if result.Lifecycle != "lease_lost" {
		t.Fatalf("result lifecycle = %q, want lease_lost", result.Lifecycle)
	}
	if stopCalls != 0 {
		t.Fatalf("stop calls = %d, want 0 after lease loss", stopCalls)
	}
	persisted, loadErr := LoadTestQuiesceState(context.Background(), store, publicKey)
	if loadErr != nil || persisted == nil || persisted.Phase != s3store.PhaseStarting || persisted.Lifecycle != "" {
		t.Fatalf("state changed after lease loss: %+v err=%v", persisted, loadErr)
	}
}

func TestStateMayHaveStoppedServicesIncludesFailedPhase(t *testing.T) {
	t.Parallel()
	state := s3store.QuiesceState{
		Operation: s3store.OperationBackup, Phase: s3store.PhaseFailed,
		Services: []string{"web"}, PriorRunningRecorded: true, PriorRunningServices: []string{"web"},
	}
	if !core.StateMayHaveStoppedServices(state) {
		t.Fatal("failed pre-mutation state with prior running services not treated as possibly stopped")
	}
}

func TestRestoreLeaseOwnedForWritesRequiresLease(t *testing.T) {
	t.Parallel()
	if restore.RestoreLeaseOwnedForWrites(context.Background(), &Runtime{}, nil) {
		t.Fatal("nil lease treated as owned")
	}
}

func TestStopRestoreServicesAfterFailureReportsRunningServicesWithStopError(t *testing.T) {
	t.Parallel()
	rt := &Runtime{
		QuiesceStopPartial: func(context.Context, []string, bool, time.Duration) error {
			return errors.New("peer unreachable")
		},
		ListServices: func(context.Context) ([]uncloudx.ServiceInfo, error) {
			return []uncloudx.ServiceInfo{{Name: "web", Containers: []uncloudx.ContainerInfo{{Running: true}}}}, nil
		},
	}
	err := restore.StopRestoreServicesAfterFailure(context.Background(), rt, []string{"web"})
	if err == nil || !strings.Contains(err.Error(), "quiesce stop: peer unreachable") || !strings.Contains(err.Error(), "services still running after stop: web") {
		t.Fatalf("stop failure error = %v", err)
	}
}

func TestInspectStaleRestoreStateHonorsActiveLease(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	stale := SliceAStaleRestoreState("op-1")
	if err := s3store.SaveQuiesceStateSigned(context.Background(), store, privateKey, &stale); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{UncloudContext: "ctx"},
	}
	pending, _, err := restore.InspectStaleRestoreState(context.Background(), rt)
	if err != nil || !pending {
		t.Fatalf("stale classification without lease = pending %v err %v", pending, err)
	}
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", stale.Owner, stale.RunID, "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = core.ReleaseLeaseFresh(context.Background(), &Runtime{Store: store}, lease) }()
	pending, blocker, err := restore.InspectStaleRestoreState(context.Background(), rt)
	if err != nil || pending || blocker != "" {
		t.Fatalf("active lease misclassified as stale = pending %v blocker %q err %v", pending, blocker, err)
	}
}

// Spec: RST-009
func TestSliceRestoreRetainedSafetyAndPayload(t *testing.T) {
	t.Parallel()
	rt := &Runtime{Secrets: &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "secret-canary-9x"}}}
	result := &RestoreResult{
		Profile: "restore", Success: true, SourceRunID: "run-1",
		SafetyCopies: []string{"/data.fudge-safety-op-1"},
		Verification: s3store.Verification{OK: true},
	}
	payload := drill.RestorePayloadFromResult(rt, result)
	if len(payload.SafetyCopies) != 1 || payload.SafetyCopies[0] != "/data.fudge-safety-op-1" {
		t.Fatalf("payload safety copies = %v", payload.SafetyCopies)
	}
	roundTrip := drill.RestoreResultFromPayload(payload)
	if len(roundTrip.SafetyCopies) != 1 || roundTrip.SafetyCopies[0] != "/data.fudge-safety-op-1" {
		t.Fatalf("round trip safety copies = %v", roundTrip.SafetyCopies)
	}

	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		Mutated: true, MutatedComponents: []string{"db"}, RetainedSafety: []string{"fudge_safety_db_op-1"},
	}
	failureResult := &RestoreResult{Profile: "restore"}
	plan := restore.PrepareRestoreFailure(&Runtime{Store: store}, state, failureResult, nil, errors.New("post mutation boom"))
	if plan.Kind != restore.RestoreFailurePostMutation {
		t.Fatalf("failure plan = %+v", plan)
	}
	if len(failureResult.SafetyCopies) != 1 || failureResult.SafetyCopies[0] != "fudge_safety_db_op-1" {
		t.Fatalf("failure result safety copies = %v", failureResult.SafetyCopies)
	}
}

// Spec: RST-009
func TestHandlePeerRestoreResponsePropagatesAdditionalSafetyCopies(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op-1", s3store.OperationRestore, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Store: store}
	response := &PeerRestoreResponse{
		OK: true, Mutated: true, SafetyCopy: "fudge_safety", SafetyRetained: true,
		AdditionalSafetyCopies: []string{"db:postgres:h:c:fudge_roles_db_op-1"},
	}
	state := &s3store.QuiesceState{Project: "p", Env: "e", RunID: "op-1"}
	result := &RestoreResult{}
	outcome, err := restore.HandlePeerRestoreResponse(context.Background(), rt, lease, state, result, "db", "db:postgres:h:c:fudge_tmp", "fudge_safety", response, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(outcome.AdditionalSafetyCopies) != 1 || outcome.AdditionalSafetyCopies[0] != response.AdditionalSafetyCopies[0] {
		t.Fatalf("success outcome additional safety copies = %v", outcome.AdditionalSafetyCopies)
	}
	outcome, err = restore.HandlePeerRestoreResponse(context.Background(), rt, lease, state, result, "db", "db:postgres:h:c:fudge_tmp", "fudge_safety", response, errors.New("boom"))
	if err == nil {
		t.Fatal("expected peer restore error")
	}
	if len(outcome.AdditionalSafetyCopies) != 1 || outcome.AdditionalSafetyCopies[0] != response.AdditionalSafetyCopies[0] {
		t.Fatalf("error outcome additional safety copies = %v", outcome.AdditionalSafetyCopies)
	}
}

// Spec: SAF-009
func TestRunRestoreUnderLeaseRevalidationFailureWithExistingStateDoesNotLoseLease(t *testing.T) {
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	previous := s3store.QuiesceState{
		Schema: 1, Project: "p", Env: "e", RunID: "prev-run", Operation: s3store.OperationRestore,
		OperationID: "prev-op", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhaseComplete, Owner: "prev-owner", Coordinator: "coord",
	}
	if err := SaveTestQuiesceState(context.Background(), store, privateKey, &previous); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FUDGE_UNCLOUD_SOCKET", StartFakeCleanupUncloud(t, "coord", "coord"))
	uc, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { uc.Close() })
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op-1", s3store.OperationRestore, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{
			UncloudContext: "ctx",
			Project:        config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:          map[string]config.HostConfig{"coord": {}},
			Lease:          config.LeaseConfig{TTL: "15m"},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		UC:           uc,
		Secrets:      &config.Secrets{Values: map[string]string{}},
		RetrySleep:   func(context.Context, time.Duration) error { return nil },
		QuiesceStart: func(context.Context, []string, time.Duration) error { return nil },
	}
	state := &s3store.QuiesceState{
		Project: "p", Env: "e", RunID: "op-1", Operation: s3store.OperationRestore,
		OperationID: "op-1", TargetContext: "ctx", Services: []string{"web"},
		Phase: s3store.PhasePrepared, Owner: "owner", Coordinator: "coord",
	}
	result := &RestoreResult{Profile: config.ProfileRestore}
	targets := []restore.MappedTarget{{
		TargetName: "web",
		Driver:     config.DriverConfig{Type: "volume", Host: "coord", Service: "web", Volume: "webdata"},
		Source: s3store.ComponentRecord{
			Name: "web", Type: "volume", MediaKind: s3store.MediaKindVolume, SnapshotID: "00000001", Volume: "webdata",
			Manifest: &s3store.VerificationManifest{Version: 2, Empty: true, TreeHash: strings.Repeat("0", 64)},
		},
	}}
	_, err = restore.RunRestoreUnderLease(context.Background(), rt, lease, RestoreOptions{Profile: config.ProfileRestore}, result, targets, state, "op-1")
	if err == nil || !strings.Contains(err.Error(), "revalidate snapshots under lease") {
		t.Fatalf("RunRestoreUnderLease error = %v", err)
	}
	if errors.Is(err, s3store.ErrLeaseLost) || strings.Contains(err.Error(), "lease lost") {
		t.Fatalf("pre-quiesce revalidation failure misreported lease lost: %v", err)
	}
	loaded, loadErr := LoadTestQuiesceState(context.Background(), store, publicKey)
	if loadErr != nil || loaded == nil || loaded.RunID != "op-1" || loaded.Phase != s3store.PhaseComplete || loaded.Lifecycle != "pre_mutation_noop" {
		t.Fatalf("restore noop state not persisted: %+v err=%v", loaded, loadErr)
	}
}

func TestSlicePeerRestoreResponseSafetyRetention(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	lease, err := s3store.AcquireLease(context.Background(), store, "p", "e", "owner", "op-1", "restore", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Store: store}
	state := &s3store.QuiesceState{Project: "p", Env: "e", RunID: "op-1"}
	result := &RestoreResult{}
	_, err = restore.HandlePeerRestoreResponse(context.Background(), rt, lease, state, result, "db", "db:postgres:h:c:fudge_tmp", "fudge_safety",
		&PeerRestoreResponse{OK: true, Mutated: true, SafetyCopy: "fudge_safety", SafetyRetained: false}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.SafetyCopies) != 0 || len(state.RetainedSafety) != 0 {
		t.Fatalf("unretained safety reported: result=%v state=%+v", result.SafetyCopies, state)
	}
	_, err = restore.HandlePeerRestoreResponse(context.Background(), rt, lease, state, result, "db", "db:postgres:h:c:fudge_tmp", "fudge_safety",
		&PeerRestoreResponse{OK: false, Mutated: true, SafetyCopy: "fudge_safety", SafetyRetained: true}, errors.New("boom"))
	if err == nil {
		t.Fatal("expected peer restore error")
	}
	if len(result.SafetyCopies) != 1 || result.SafetyCopies[0] != "fudge_safety" || len(state.RetainedSafety) != 1 {
		t.Fatalf("retained safety missing: result=%v state=%+v", result.SafetyCopies, state)
	}
}

func TestSlicePendingAttemptValidation(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	valid := s3store.PendingDrillResult{
		Schema: 1, AttemptID: "attempt-1", LiveContext: "drill", RequestedRunID: "run-1",
		Timestamp: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339),
		Result: s3store.RestorePayload{
			Profile: config.ProfileRestore, SourceRunID: "run-1", Success: true,
			Verification: s3store.Verification{OK: true},
		},
	}
	if !drill.PendingMatchesAttempt(&valid, "attempt-1", "drill", "run-1", "run-1") {
		t.Fatal("matching pending result rejected")
	}
	for name, mutate := range map[string]func(*s3store.PendingDrillResult){
		"source run": func(p *s3store.PendingDrillResult) { p.Result.SourceRunID = "run-2" },
		"dry run":    func(p *s3store.PendingDrillResult) { p.Result.DryRun = true },
		"profile":    func(p *s3store.PendingDrillResult) { p.Result.Profile = config.ProfileRecover },
		"success":    func(p *s3store.PendingDrillResult) { p.Result.Verification.OK = false },
		"resolved":   func(p *s3store.PendingDrillResult) { p.Result.SourceRunID = "" },
	} {
		candidate := valid
		mutate(&candidate)
		if drill.PendingMatchesAttempt(&candidate, "attempt-1", "drill", "run-1", "run-1") {
			t.Fatalf("%s mismatch accepted", name)
		}
	}
	if drill.PendingMatchesAttempt(&valid, "attempt-1", "drill", "run-1", "run-2") {
		t.Fatal("resolved run mismatch accepted")
	}
	for _, wildcard := range []string{"", drill.DrillUnknownRunID} {
		if !drill.PendingMatchesAttempt(&valid, "attempt-1", "drill", "run-1", wildcard) {
			t.Fatalf("wildcard resolved run %q rejected matching pending result", wildcard)
		}
		emptySource := valid
		emptySource.Result.SourceRunID = ""
		if drill.PendingMatchesAttempt(&emptySource, "attempt-1", "drill", "run-1", wildcard) {
			t.Fatalf("wildcard resolved run %q accepted empty source run ID", wildcard)
		}
	}
}

func TestSlicePeerPreflightRequiresOutcome(t *testing.T) {
	t.Parallel()
	rt := &Runtime{}
	if _, err := restore.DecodePeerPreflightResult(rt, "peer", `{"protocol_version":1,"ok":true}`, 0, ""); err == nil || !strings.Contains(err.Error(), "missing outcome") {
		t.Fatalf("nil outcome error = %v", err)
	}
	if _, err := restore.DecodePeerPreflightResult(rt, "peer", `{"protocol_version":1,"ok":true,"outcome":{"component":"db"}}`, 0, ""); err != nil {
		t.Fatalf("valid outcome rejected: %v", err)
	}
	if _, err := restore.DecodePeerPreflightResult(rt, "peer", `{"protocol_version":2,"ok":true,"outcome":{"component":"db"}}`, 0, ""); err == nil || !strings.Contains(err.Error(), "coordinator protocol version 1") || !strings.Contains(err.Error(), "peer protocol version 2") || !strings.Contains(err.Error(), "fudgectl sync") {
		t.Fatalf("mismatched response protocol version error = %v", err)
	}
	if _, err := restore.DecodePeerPreflightResult(rt, "peer", `{"ok":true,"outcome":{"component":"db"}}`, 0, ""); err == nil || !strings.Contains(err.Error(), "peer protocol version missing") || !strings.Contains(err.Error(), "fudgectl sync") {
		t.Fatalf("missing response protocol version error = %v", err)
	}
}

// Spec: RST-001
func TestSliceAllowUnbackedPlan(t *testing.T) {
	t.Parallel()
	cfg := Config()
	record := SourceRecord("db", "data")
	mappings, unmatchedSource, unmatchedTarget, err := restore.MapComponents(cfg, record, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(mappings) != 2 {
		t.Fatalf("mappings = %+v", mappings)
	}
	if len(unmatchedTarget) != 1 || unmatchedTarget[0] != "cfg" || len(unmatchedSource) != 0 {
		t.Fatalf("unmatched target=%v source=%v", unmatchedTarget, unmatchedSource)
	}
	for _, mapping := range mappings {
		if mapping.Target == "cfg" {
			t.Fatal("unbacked target must not be mapped or checked")
		}
	}
	plan := restore.BuildRestorePlan(record.RunID, RestoreOptions{Profile: "restore", AllowUnbacked: true}, mappings, unmatchedSource, unmatchedTarget, nil)
	if !plan.AllowUnbacked || plan.UnmatchedTargetsBehavior != "left_untouched" {
		t.Fatalf("plan behavior = %+v", plan)
	}
	_, _, _, err = restore.MapComponents(cfg, record, nil, false)
	if err == nil || !strings.Contains(err.Error(), "leave the existing target untouched") {
		t.Fatalf("unbacked error = %v", err)
	}
}

// Spec: OPS-023
func TestSliceStatusNewestIneligible(t *testing.T) {
	t.Parallel()
	_, server := NewFlowFakeS3(t)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	oldID := s3store.NewRunID(now.Add(-2 * time.Hour))
	newID := s3store.NewRunID(now)
	oldRecord := FlowRecord(oldID, "aaaaaa01", now.Add(-2*time.Hour))
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, oldRecord); err != nil {
		t.Fatal(err)
	}
	newRecord := FlowRecord(newID, "aaaaaa02", now)
	newRecord.Verification.OK = false
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, newRecord); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Store: store, PublicKey: publicKey, PrivateKey: privateKey, Config: &config.Config{}}
	status, err := StatusOperator(context.Background(), rt)
	if err != nil {
		t.Fatal(err)
	}
	if status.LatestCommitted == nil || status.LatestCommitted.RunID != newID {
		t.Fatalf("latest committed = %+v, want %s", status.LatestCommitted, newID)
	}
	if status.LatestCommittedEligible {
		t.Fatal("newest ineligible run reported eligible")
	}
	joined := strings.Join(status.Warnings, "; ")
	if !strings.Contains(joined, "not eligible") || !strings.Contains(joined, "verification failed") {
		t.Fatalf("warnings = %v", status.Warnings)
	}
}

func TestSliceRedactionFreeFormOnly(t *testing.T) {
	t.Parallel()
	const canary = "secret-canary-9x"
	rt := &Runtime{Secrets: &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": canary}}}
	record := s3store.RunRecord{
		Error: "error " + canary, Reason: "reason " + canary,
		ResticCheck:  s3store.ResticCheck{Error: "restic " + canary},
		Verification: s3store.Verification{Errors: []string{"verify " + canary}, Checks: []s3store.CheckResult{{Component: "db", Detail: "detail " + canary}}},
		Components: []s3store.ComponentRecord{{
			Name: canary, Host: canary, Type: canary, Service: canary, Database: canary,
			Image: canary, DBVersion: canary, Charset: canary, Collation: canary,
			SnapshotID: canary, Volume: canary, Path: canary,
			Manifest: &s3store.VerificationManifest{Version: 1, Tables: map[string]int64{canary: 1}, Objects: []string{canary}},
		}},
	}
	redacted := core.RedactRunRecord(rt, record)
	for _, value := range []string{redacted.Error, redacted.Reason, redacted.ResticCheck.Error, redacted.Verification.Errors[0], redacted.Verification.Checks[0].Detail} {
		if strings.Contains(value, canary) || !strings.Contains(value, "[REDACTED]") {
			t.Fatalf("free-form string not redacted: %q", value)
		}
	}
	component := redacted.Components[0]
	for name, value := range map[string]string{
		"name": component.Name, "host": component.Host, "type": component.Type, "service": component.Service,
		"database": component.Database, "image": component.Image, "db_version": component.DBVersion,
		"charset": component.Charset, "collation": component.Collation, "snapshot": component.SnapshotID,
		"volume": component.Volume, "path": component.Path,
	} {
		if value != canary {
			t.Fatalf("identity field %s redacted: %q", name, value)
		}
	}
	if _, ok := component.Manifest.Tables[canary]; !ok || component.Manifest.Objects[0] != canary {
		t.Fatalf("manifest identity redacted: %+v", component.Manifest)
	}
	state := &s3store.QuiesceState{Error: "state " + canary}
	core.RedactQuiesceState(rt, state)
	if strings.Contains(state.Error, canary) {
		t.Fatalf("quiesce error not redacted: %q", state.Error)
	}
	prune := &s3store.PruneState{Error: "prune " + canary}
	core.RedactPruneState(rt, prune)
	if strings.Contains(prune.Error, canary) {
		t.Fatalf("prune error not redacted: %q", prune.Error)
	}
	attempt := s3store.DrillAttempt{Error: "attempt " + canary, Verification: s3store.Verification{Errors: []string{canary}}}
	attempt = core.RedactDrillAttempt(rt, attempt)
	if strings.Contains(attempt.Error, canary) || strings.Contains(attempt.Verification.Errors[0], canary) {
		t.Fatalf("drill attempt not redacted: %+v", attempt)
	}
	lastSuccess := attempt
	marker := &s3store.DrillMarker{Error: "marker " + canary, Verification: s3store.Verification{Errors: []string{canary}}, LastAttempt: attempt, LastSuccess: &lastSuccess}
	core.RedactDrillMarker(rt, marker)
	if strings.Contains(marker.Error, canary) || strings.Contains(marker.Verification.Errors[0], canary) || strings.Contains(marker.LastSuccess.Error, canary) {
		t.Fatalf("drill marker not redacted: %+v", marker)
	}
	payload := &s3store.RestorePayload{
		Error: "payload " + canary, SafetyCopies: []string{canary},
		Checks:       []s3store.CheckResult{{Detail: "check " + canary}},
		Verification: s3store.Verification{Errors: []string{"verify " + canary}},
	}
	core.RedactRestorePayload(rt, payload)
	if strings.Contains(payload.Error, canary) || strings.Contains(payload.Checks[0].Detail, canary) || strings.Contains(payload.Verification.Errors[0], canary) {
		t.Fatalf("restore payload free-form not redacted: %+v", payload)
	}
	if payload.SafetyCopies[0] != canary {
		t.Fatalf("safety copy location redacted: %v", payload.SafetyCopies)
	}
}

type liveFinalizerFixture struct {
	fake         *FlowFakeS3
	prodStore    *s3store.Store
	controlStore *s3store.Store
	lease        *s3store.Lease
	rt           *Runtime
	opts         LiveDrillHostOptions
	result       *RestoreResult
	output       bytes.Buffer
}

func newLiveFinalizerFixture(t *testing.T) *liveFinalizerFixture {
	t.Helper()
	fake, server := NewFlowFakeS3(t)
	prodStore := SliceStore(t, server.URL, "p/e")
	controlStore := SliceLiveStore(t, server.URL, "p", "e", "stage")
	lease, err := s3store.AcquireLease(context.Background(), prodStore, "p", "e", "owner", "op-1", "live_drill", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{
		Store: prodStore, ControlStore: controlStore,
		Config: &config.Config{Drill: config.DrillConfig{LiveTarget: true}},
	}
	rt.SetActiveLease(lease)
	return &liveFinalizerFixture{
		fake: fake, prodStore: prodStore, controlStore: controlStore, lease: lease, rt: rt,
		opts: LiveDrillHostOptions{AttemptID: "attempt-1", LiveContext: "ctx", RunID: "run-1"},
		result: &RestoreResult{
			Profile: "restore", Success: true, SourceRunID: "run-1", SafetyCopies: []string{"safety-db"},
			Verification: s3store.Verification{OK: true},
		},
	}
}

func TestSliceLiveFinalizerPendingNamespaceAndConflicts(t *testing.T) {
	t.Parallel()
	f := newLiveFinalizerFixture(t)
	assertLiveFinalizerNamespace(t, f)
	assertLiveFinalizerTakeover(t, f)
}

func assertLiveFinalizerNamespace(t *testing.T, f *liveFinalizerFixture) {
	t.Helper()
	if err := drill.EmitFinalizeResult(context.Background(), f.rt, f.opts, f.result, &f.output); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.fake.Get("b/p/e/state/pending-drill.json"); ok {
		t.Fatal("pending drill result written to production state")
	}
	pending, err := s3store.LoadPendingDrillResult(context.Background(), f.controlStore)
	if err != nil || pending == nil || pending.AttemptID != "attempt-1" || len(pending.Result.SafetyCopies) != 1 {
		t.Fatalf("control pending = %+v err=%v", pending, err)
	}
	f.rt.SetActiveLease(nil)
	if err := drill.EmitFinalizeResult(context.Background(), f.rt, f.opts, f.result, &f.output); err == nil {
		t.Fatal("emit without active lease succeeded")
	}
	f.rt.SetActiveLease(f.lease)
	if err := s3store.SavePendingDrillResult(context.Background(), f.controlStore, s3store.PendingDrillResult{
		AttemptID: "attempt-2", RequestedRunID: "run-1", LiveContext: "ctx",
		Timestamp: time.Now().UTC().Format(time.RFC3339), ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
	}, f.lease); err == nil {
		t.Fatal("another attempt overwrote pending drill result")
	}
	finalizer := drill.LiveDrillFinalizer(f.rt, f.opts, strings.NewReader("ok\n"), &f.output)
	if err := finalizer(context.Background(), f.result); err != nil {
		t.Fatalf("finalizer with active lease: %v", err)
	}
	if pending, err := s3store.LoadPendingDrillResult(context.Background(), f.controlStore); err != nil || pending != nil {
		t.Fatalf("pending not deleted by finalizer: %+v err=%v", pending, err)
	}
}

func assertLiveFinalizerTakeover(t *testing.T, f *liveFinalizerFixture) {
	t.Helper()
	if err := drill.EmitFinalizeResult(context.Background(), f.rt, f.opts, f.result, &f.output); err != nil {
		t.Fatal(err)
	}
	conflict := fmt.Sprintf(`{"schema":1,"attempt_id":"other","live_context":"ctx","timestamp":%q,"expires_at":%q,"result":{}}`,
		time.Now().UTC().Format(time.RFC3339), time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
	if _, err := f.controlStore.Put(context.Background(), "state/pending-drill.json", []byte(conflict), "application/json"); err != nil {
		t.Fatal(err)
	}
	finalizer := drill.LiveDrillFinalizer(f.rt, f.opts, strings.NewReader("ok\n"), &f.output)
	if err := finalizer(context.Background(), f.result); err == nil {
		t.Fatal("finalizer treated attempt conflict as success")
	}
	f.rt.SetActiveLease(f.lease)
	if err := f.lease.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	newLease, err := s3store.AcquireLease(context.Background(), f.prodStore, "p", "e", "new-owner", "op-2", "live_drill", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.controlStore.DeleteUnconditional(context.Background(), "state/pending-drill.json"); err != nil {
		t.Fatal(err)
	}
	if err := s3store.SavePendingDrillResult(context.Background(), f.controlStore, s3store.PendingDrillResult{
		AttemptID: "attempt-1", RequestedRunID: "run-1", LiveContext: "ctx",
		Timestamp: time.Now().UTC().Format(time.RFC3339), ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
	}, newLease); err != nil {
		t.Fatal(err)
	}
	if err := s3store.DeletePendingDrillResult(context.Background(), f.controlStore, "attempt-1", f.lease); err == nil || !strings.Contains(err.Error(), "lease ownership") && !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("stale lease deleted pending after takeover: %v", err)
	}
	if err := s3store.SavePendingDrillResult(context.Background(), f.controlStore, s3store.PendingDrillResult{
		AttemptID: "attempt-3", RequestedRunID: "run-1", LiveContext: "ctx",
		Timestamp: time.Now().UTC().Format(time.RFC3339), ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
	}, f.lease); err == nil || !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("stale lease saved pending after takeover: %v", err)
	}
}

func TestSliceOfflineContainmentAndAttribution(t *testing.T) {
	t.Parallel()
	resticClient := HookRestic(t, func(context.Context, []string, io.Reader, []*os.File, io.Writer, io.Writer) (int, error) {
		return 0, nil
	})
	rt := &Runtime{Restic: resticClient}
	invocationDir := t.TempDir()
	component := s3store.ComponentRecord{Name: "cfg", Type: "path", Path: "/../escape", SnapshotID: "00000001"}
	if err := drill.OfflinePath(context.Background(), rt, invocationDir, component); err == nil || !strings.Contains(err.Error(), "traversal") {
		t.Fatalf("offline path traversal error = %v", err)
	}

	mountpoint := t.TempDir()
	if err := os.MkdirAll(filepath.Join(mountpoint, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	docker := HookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		if len(args) >= 2 && args[0] == "volume" && args[1] == "inspect" {
			return dockerx.Result{RawStdout: fmt.Sprintf(`[{"Mountpoint":%q}]`, mountpoint)}, nil
		}
		return dockerx.Result{}, nil
	})
	failingRestic := HookRestic(t, func(_ context.Context, args []string, _ io.Reader, _ []*os.File, _, stderr io.Writer) (int, error) {
		switch {
		case HasResticArg(args, "restore"):
			return 0, nil
		case HasResticArg(args, "snapshots"):
			_, _ = io.WriteString(stderr, "snapshot lookup failed\n")
			return 1, nil
		default:
			return 0, nil
		}
	})
	rtVolume := &Runtime{
		Docker: docker,
		Restic: failingRestic,
	}
	volumeComponent := s3store.ComponentRecord{Name: "data", Type: "volume", SnapshotID: "00000001", Path: "/data", Manifest: &s3store.VerificationManifest{Version: 1}}
	if err := drill.OfflineVolume(context.Background(), rtVolume, "inv", "run-1", time.Now().UTC(), volumeComponent); err == nil || !strings.Contains(err.Error(), "resolve offline volume snapshot path") {
		t.Fatalf("offline volume snapshot lookup error = %v", err)
	}

	if err := drill.OfflinePostgres(context.Background(), &Runtime{}, "inv", "run-1", time.Now().UTC(), s3store.ComponentRecord{Name: "db"}); err == nil || !strings.Contains(err.Error(), "empty recorded database") {
		t.Fatalf("offline postgres empty database error = %v", err)
	}
	if err := drill.OfflineMySQL(context.Background(), &Runtime{}, "inv", "run-1", time.Now().UTC(), s3store.ComponentRecord{Name: "db"}); err == nil || !strings.Contains(err.Error(), "empty recorded database") {
		t.Fatalf("offline mysql empty database error = %v", err)
	}
	if id := drill.OfflineInvocationID("proj", "prod", "run-1"); !strings.HasPrefix(id, "proj-prod-run-1-") {
		t.Fatalf("offline invocation id = %q", id)
	}
	if unit := operator.AdhocUnitName("proj", "prod", "20260101T000000Z-abcdef"); unit != "fudge-adhoc-proj-prod-20260101T000000Z-abcdef" {
		t.Fatalf("adhoc unit name = %q", unit)
	}
}

// Spec: OPS-026
func TestSliceDoctorLiveProbeLeaseAndTamper(t *testing.T) {
	t.Parallel()
	assertProbeActiveLeaseUntouched(t)
	assertProbeAbsentLeaseStaysAbsent(t)
	assertProbeLeaseWriteTamperFails(t)
	assertProbeLeaseDeleteTamperFails(t)
	assertProbeForbiddenLocksTamperFails(t)
	assertProbeProductionWriteTamperFails(t)
	assertProbeConditionalUnavailableSkips(t)
}

func assertProbeActiveLeaseUntouched(t *testing.T) {
	t.Helper()
	fake := &SliceProbeS3{}
	prod, control := NewSliceProbeStores(t, fake)
	leaseBody := []byte(`{"owner":"owner","run_id":"run-1"}`)
	fake.Seed("p/e/locks/lease.json", leaseBody)
	before, _ := fake.Get("p/e/locks/lease.json")
	if err := doctor.ProbeLiveTargetCredentialsForTarget(context.Background(), prod, control, "stage", true); err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	after, ok := fake.Get("p/e/locks/lease.json")
	if !ok || !bytes.Equal(before, after) {
		t.Fatalf("active lease mutated: before=%s after=%s ok=%v", before, after, ok)
	}
}

func assertProbeAbsentLeaseStaysAbsent(t *testing.T) {
	t.Helper()
	fake := &SliceProbeS3{}
	prod, control := NewSliceProbeStores(t, fake)
	if err := doctor.ProbeLiveTargetCredentialsForTarget(context.Background(), prod, control, "stage", true); err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if _, ok := fake.Get("p/e/locks/lease.json"); ok {
		t.Fatal("probe created production lease")
	}
}

func assertProbeLeaseWriteTamperFails(t *testing.T) {
	t.Helper()
	fake := &SliceProbeS3{AllowLeaseWrite: true}
	prod, control := NewSliceProbeStores(t, fake)
	fake.Seed("p/e/locks/lease.json", []byte("lease"))
	err := doctor.ProbeLiveTargetCredentialsForTarget(context.Background(), prod, control, "stage", true)
	if err == nil || !strings.Contains(err.Error(), "can write production locks/lease.json") {
		t.Fatalf("production lease write tamper error = %v", err)
	}
}

func assertProbeLeaseDeleteTamperFails(t *testing.T) {
	t.Helper()
	fake := &SliceProbeS3{AllowLeaseDelete: true}
	prod, control := NewSliceProbeStores(t, fake)
	fake.Seed("p/e/locks/lease.json", []byte("lease"))
	err := doctor.ProbeLiveTargetCredentialsForTarget(context.Background(), prod, control, "stage", true)
	if err == nil || !strings.Contains(err.Error(), "can delete production locks/lease.json") {
		t.Fatalf("production lease delete tamper error = %v", err)
	}
}

func assertProbeForbiddenLocksTamperFails(t *testing.T) {
	t.Helper()
	fake := &SliceProbeS3{AllowDeletePrefix: "p/e/locks/other-"}
	prod, control := NewSliceProbeStores(t, fake)
	err := doctor.ProbeLiveTargetCredentialsForTarget(context.Background(), prod, control, "stage", true)
	if err == nil || !strings.Contains(err.Error(), "delete other locks/ key") {
		t.Fatalf("forbidden locks delete tamper error = %v", err)
	}
}

func assertProbeProductionWriteTamperFails(t *testing.T) {
	t.Helper()
	fake := &SliceProbeS3{AllowWritePrefix: "p/e/runs/"}
	prod, control := NewSliceProbeStores(t, fake)
	err := doctor.ProbeLiveTargetCredentialsForTarget(context.Background(), prod, control, "stage", true)
	if err == nil || !strings.Contains(err.Error(), "can write runs/") {
		t.Fatalf("production write tamper error = %v", err)
	}
}

func assertProbeConditionalUnavailableSkips(t *testing.T) {
	t.Helper()
	fake := &SliceProbeS3{}
	prod, control := NewSliceProbeStores(t, fake)
	if err := doctor.ProbeLiveTargetCredentialsForTarget(context.Background(), prod, control, "stage", false); err == nil || !strings.Contains(err.Error(), "conditional-write support unavailable") {
		t.Fatalf("conditional write unavailable error = %v", err)
	}
	if len(fake.Requests) != 0 {
		t.Fatalf("probe issued requests without conditional-write support: %v", fake.Requests)
	}
	runner := &doctor.DoctorRunner{
		RT:     &Runtime{Config: &config.Config{Drill: config.DrillConfig{LiveContext: "ctx"}}},
		Result: &DoctorResult{OK: true},
	}
	runner.CheckLiveTargetCredentials(context.Background())
	if len(runner.Result.Checks) != 1 || runner.Result.Checks[0].Status != "failure" ||
		!strings.Contains(runner.Result.Checks[0].Message, "conditional-write support unavailable") {
		t.Fatalf("doctor checks = %+v", runner.Result.Checks)
	}
	if len(fake.Requests) != 0 {
		t.Fatalf("doctor issued requests without conditional-write support: %v", fake.Requests)
	}
}

func TestRestoreLeaseOwnedForWritesIgnoresCanceledOperationContext(t *testing.T) {
	t.Parallel()
	_, store := NewReviewFlowStore(t, nil)
	lease := ReviewLease(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !restore.RestoreLeaseOwnedForWrites(ctx, &Runtime{Store: store}, lease) {
		t.Fatal("canceled operation context caused a false lease-loss result")
	}
}

func directLoadRestoreRuntime(t *testing.T, store *s3store.Store, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey) *Runtime {
	t.Helper()
	return &Runtime{
		Store: store, PublicKey: publicKey, PrivateKey: privateKey,
		Config: &config.Config{
			UncloudContext: "ctx",
			Project:        config.ProjectConfig{Name: "p", Coordinator: "h"},
			Drivers: map[string]config.DriverConfig{
				"cfg": {Type: "path", Host: "h", Service: "app", Path: "/data"},
			},
		},
		SourceProject: "p", SourceEnv: "e",
		LocalMachine: &uncloudx.MachineInfo{Name: "h"},
		Restic:       resticx.New(resticx.Repo{Endpoint: "http://127.0.0.1:1", Bucket: "b", Project: "p", Env: "e", Password: "pw"}),
	}
}

func TestRestoreExplicitRunLoadsDirectlyWithoutListing(t *testing.T) {
	t.Parallel()
	fake, _ := NewFlowFakeS3(t)
	var listCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet && request.URL.Query().Get("list-type") != "" {
			listCalls.Add(1)
			S3Error(writer, http.StatusForbidden, "AccessDenied")
			return
		}
		fake.Handle(writer, request)
	}))
	t.Cleanup(server.Close)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	now := time.Now().UTC().Truncate(time.Second)
	runID := s3store.NewRunID(now)
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, FlowRecord(runID, FixtureSnapshotID("cfg"), now)); err != nil {
		t.Fatal(err)
	}
	rt := directLoadRestoreRuntime(t, store, publicKey, privateKey)
	result, err := RunRestore(context.Background(), rt, RestoreOptions{
		Profile: config.ProfileRestore, RunID: runID, DryRun: true, SkipPreflight: true,
	})
	if err != nil {
		t.Fatalf("explicit run dry-run restore: %v", err)
	}
	if result.SourceRunID != runID || !result.Success || !result.DryRun {
		t.Fatalf("result = %+v", result)
	}
	if listCalls.Load() != 0 {
		t.Fatalf("explicit --run listed run records %d times", listCalls.Load())
	}
}

func TestRestoreExplicitBadRunFailsClearlyWithoutListing(t *testing.T) {
	t.Parallel()
	fake, _ := NewFlowFakeS3(t)
	var listCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet && request.URL.Query().Get("list-type") != "" {
			listCalls.Add(1)
			S3Error(writer, http.StatusForbidden, "AccessDenied")
			return
		}
		fake.Handle(writer, request)
	}))
	t.Cleanup(server.Close)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	badID := s3store.NewRunID(time.Now().UTC())
	if _, err := store.Put(context.Background(), s3store.RunKey(badID), []byte("{corrupt"), "application/json"); err != nil {
		t.Fatal(err)
	}
	rt := directLoadRestoreRuntime(t, store, publicKey, privateKey)
	result, err := RunRestore(context.Background(), rt, RestoreOptions{
		Profile: config.ProfileRestore, RunID: badID, DryRun: true, SkipPreflight: true,
	})
	if err == nil || !strings.Contains(err.Error(), badID) {
		t.Fatalf("explicit corrupt run error = %v", err)
	}
	if result == nil || result.Plan == nil || len(result.Plan.Blockers) == 0 || !strings.Contains(strings.Join(result.Plan.Blockers, "; "), badID) {
		t.Fatalf("explicit corrupt run result = %+v", result)
	}
	if listCalls.Load() != 0 {
		t.Fatalf("explicit bad --run listed run records %d times", listCalls.Load())
	}
}

func TestRestoreExplicitUnreadableRunFailsClearlyWithoutListing(t *testing.T) {
	t.Parallel()
	badID := s3store.NewRunID(time.Now().UTC())
	var listCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet && request.URL.Query().Get("list-type") != "" {
			listCalls.Add(1)
			S3Error(writer, http.StatusForbidden, "AccessDenied")
			return
		}
		if request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/"+s3store.RunKey(badID)) {
			S3Error(writer, http.StatusInternalServerError, "InternalError")
			return
		}
		S3Error(writer, http.StatusNotFound, "NoSuchKey")
	}))
	t.Cleanup(server.Close)
	store := SliceStore(t, server.URL, "p/e")
	publicKey, privateKey := QuiesceSigningKeys(t)
	rt := directLoadRestoreRuntime(t, store, publicKey, privateKey)
	result, err := RunRestore(context.Background(), rt, RestoreOptions{
		Profile: config.ProfileRestore, RunID: badID, DryRun: true, SkipPreflight: true,
	})
	if err == nil || !strings.Contains(err.Error(), "load run record") || !strings.Contains(err.Error(), badID) {
		t.Fatalf("explicit unreadable run error = %v", err)
	}
	if result == nil || result.Plan == nil || len(result.Plan.Blockers) == 0 || !strings.Contains(strings.Join(result.Plan.Blockers, "; "), "load run record") {
		t.Fatalf("explicit unreadable run result = %+v", result)
	}
	if listCalls.Load() != 0 {
		t.Fatalf("explicit unreadable --run listed run records %d times", listCalls.Load())
	}
}

func TestRestorePayloadWarningsRoundTripAndRedaction(t *testing.T) {
	t.Parallel()
	secret := "warn-secret-77"
	rt := &Runtime{Secrets: &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": secret}}}
	result := &RestoreResult{
		Profile: config.ProfileRestore, Success: true, SourceRunID: "run-1",
		Verification: s3store.Verification{OK: true},
		Warnings: []string{
			"lease release failed after completion: " + secret,
			"cleanup warning",
		},
	}
	payload := drill.RestorePayloadFromResult(rt, result)
	if len(payload.Warnings) != 2 || strings.Contains(payload.Warnings[0], secret) || !strings.Contains(payload.Warnings[0], "lease release failed") {
		t.Fatalf("payload warnings = %v", payload.Warnings)
	}
	if payload.Warnings[1] != "cleanup warning" {
		t.Fatalf("payload plain warning = %q", payload.Warnings[1])
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var decoded s3store.RestorePayload
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Warnings) != 2 || decoded.Warnings[0] != payload.Warnings[0] {
		t.Fatalf("decoded warnings = %v", decoded.Warnings)
	}
	roundTrip := drill.RestoreResultFromPayload(decoded)
	if len(roundTrip.Warnings) != 2 || roundTrip.Warnings[0] != payload.Warnings[0] {
		t.Fatalf("round-trip warnings = %v", roundTrip.Warnings)
	}
	decoded.Warnings[0] = "raw " + secret
	core.RedactRestorePayload(rt, &decoded)
	if strings.Contains(decoded.Warnings[0], secret) || !strings.Contains(decoded.Warnings[0], "[REDACTED]") {
		t.Fatalf("payload warning not redacted: %q", decoded.Warnings[0])
	}
}
