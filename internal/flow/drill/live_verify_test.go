package drill_test

import (
	"context"
	"errors"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runLiveVerifyHandshake(t *testing.T, rt *Runtime, controlStore *s3store.Store, finalize string) (*drill.LiveHandshakeState, string) {
	t.Helper()
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	proc := &sshx.InteractiveProcess{Stdin: stdinW, Stdout: stdoutR, Stderr: stderrR, Done: make(chan error, 1)}
	go func() {
		_, _ = io.WriteString(stdoutW, finalize+"\n")
		_ = stdoutW.Close()
	}()
	stdinCh := make(chan string, 1)
	go func() {
		data, _ := io.ReadAll(stdinR)
		stdinCh <- string(data)
	}()
	state := &drill.LiveHandshakeState{}
	drill.ConsumeLiveHandshake(context.Background(), rt, controlStore, proc, "root@stage", "ctx", LiveDrillOperatorOptions{RunID: "run-1"}, "attempt-1", "run-1", state)
	_ = stdinW.Close()
	_ = stderrW.Close()
	return state, <-stdinCh
}

func findLiveVerifyCheck(checks []s3store.CheckResult) *s3store.CheckResult {
	for index := range checks {
		if checks[index].Component == "live-verify" {
			return &checks[index]
		}
	}
	return nil
}

// Spec: DRL-010, STO-021
func TestLiveVerifyCommandRecordsMarkerCheck(t *testing.T) {
	t.Setenv("FUDGE_S3_WRITE_SECRET_ACCESS_KEY", "s3-secret-canary")
	t.Setenv("FUDGE_SIGNING_PRIVATE_KEY", "signing-secret-canary")
	rt, controlStore, _ := NewLiveConsistencyFixture(t, nil)
	rt.Config.Drill.LiveVerifyCommand = `test "$FUDGE_PROJECT" = p && test "$FUDGE_ENV" = e && test "$FUDGE_LIVE_CONTEXT" = ctx && test "$FUDGE_LIVE_TARGET_HOST" = root@stage && test "$FUDGE_LIVE_RUN_ID" = run-1 && test -z "$FUDGE_S3_WRITE_SECRET_ACCESS_KEY" && test -z "$FUDGE_SIGNING_PRIVATE_KEY" && echo app-ok`
	state, response := runLiveVerifyHandshake(t, rt, controlStore, `FUDGE_FINALIZE {"profile":"restore","success":true,"source_run_id":"run-1","verification":{"ok":true}}`)
	if response != "ok\n" {
		t.Fatalf("handshake response = %q, want ok", response)
	}
	if state.MarkerErr != nil || state.VerifyErr != nil {
		t.Fatalf("handshake errors: marker=%v verify=%v", state.MarkerErr, state.VerifyErr)
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
	if err != nil {
		t.Fatalf("load live marker: %v", err)
	}
	if marker.Result != s3store.DrillResultSuccess || !marker.Verification.OK {
		t.Fatalf("marker = %+v", marker)
	}
	check := findLiveVerifyCheck(marker.Verification.Checks)
	if check == nil || !check.OK || check.Driver != "command" || !strings.Contains(check.Detail, "app-ok") {
		t.Fatalf("live-verify check = %+v", check)
	}
	if check := findLiveVerifyCheck(marker.LastAttempt.Verification.Checks); check == nil || !check.OK {
		t.Fatalf("last attempt live-verify check = %+v", check)
	}
}

// Spec: DRL-010, DRL-011, STO-021
func TestLiveVerifyCommandFailureFailsDrillAndPreservesLastSuccess(t *testing.T) {
	t.Parallel()
	rt, controlStore, _ := NewLiveConsistencyFixture(t, nil)
	ctx := context.Background()
	prior := s3store.DrillAttempt{
		AttemptID: "attempt-0", RunID: "run-0", Timestamp: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "root@stage (ctx)", Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(ctx, rt.Store, rt.PrivateKey, "live", "p", "e", prior); err != nil {
		t.Fatal(err)
	}
	canary := "live-verify-secret-canary-77"
	rt.Secrets = &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": canary}}
	rt.Config.Drill.LiveVerifyCommand = "printf '%s%04071d' " + strconv.Quote(canary) + " 0; echo verify-broke; exit 7"
	state, response := runLiveVerifyHandshake(t, rt, controlStore, `FUDGE_FINALIZE {"profile":"restore","success":true,"source_run_id":"run-1","verification":{"ok":true}}`)
	if response != "ok\n" {
		t.Fatalf("handshake response = %q, want ok (target restore succeeded)", response)
	}
	if state.VerifyErr == nil || state.FinalResult == nil || state.FinalResult.Success {
		t.Fatalf("verify failure state = verifyErr=%v result=%+v", state.VerifyErr, state.FinalResult)
	}
	marker, _, err := s3store.LoadDrillMarker(ctx, rt.Store, rt.PublicKey, "live")
	if err != nil {
		t.Fatalf("load live marker: %v", err)
	}
	if marker.Result != s3store.DrillResultFailure || marker.Verification.OK {
		t.Fatalf("failure marker = %+v", marker)
	}
	if len(marker.Verification.Errors) == 0 || !strings.Contains(marker.LastAttempt.Error, "live verify command failed") {
		t.Fatalf("failure marker error details = %+v", marker.LastAttempt)
	}
	check := findLiveVerifyCheck(marker.Verification.Checks)
	if check == nil || check.OK || !strings.Contains(check.Detail, "verify-broke") || len(check.Detail) > drill.LiveVerifyOutputLimit ||
		strings.Contains(check.Detail, canary) || strings.Contains(check.Detail, canary[len(canary)-10:]) || !strings.Contains(check.Detail, "[REDACTED]") {
		t.Fatalf("failed live-verify check = %+v", check)
	}
	if marker.LastSuccess == nil || marker.LastSuccess.AttemptID != "attempt-0" {
		t.Fatalf("prior last_success erased: %+v", marker.LastSuccess)
	}
}

// Spec: DRL-010
func TestLiveVerifyCommandSkippedOnFailedRestore(t *testing.T) {
	t.Parallel()
	rt, controlStore, _ := NewLiveConsistencyFixture(t, nil)
	ranPath := filepath.Join(t.TempDir(), "hook-ran")
	rt.Config.Drill.LiveVerifyCommand = "touch " + strconv.Quote(ranPath)
	state, response := runLiveVerifyHandshake(t, rt, controlStore, `FUDGE_FINALIZE {"profile":"restore","success":false,"source_run_id":"run-1","verification":{"ok":false},"error":"data restore failed"}`)
	if response != "ok\n" || state.MarkerErr != nil {
		t.Fatalf("handshake response=%q markerErr=%v", response, state.MarkerErr)
	}
	if _, err := os.Stat(ranPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("live_verify_command ran on failed restore: %v", err)
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
	if err != nil {
		t.Fatal(err)
	}
	if marker.Result != s3store.DrillResultFailure || findLiveVerifyCheck(marker.Verification.Checks) != nil {
		t.Fatalf("failed restore marker = %+v", marker)
	}
}

// Spec: DRL-010
func TestLiveVerifyCommandReapsBackgroundChildrenOnSuccess(t *testing.T) {
	t.Parallel()
	rt, _, _ := NewLiveConsistencyFixture(t, nil)
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	rt.Config.Drill.LiveVerifyCommand = "sleep 30 & echo $! > " + strconv.Quote(pidFile) + "; echo hook-ok"
	result := &RestoreResult{Success: true, Verification: s3store.Verification{OK: true}}
	start := time.Now()
	err := drill.RunLiveVerifyCommand(context.Background(), rt, result, "root@stage", "ctx", "run-1")
	if err != nil {
		t.Fatalf("live verify command with background child failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("normal-exit hook with background child took %s, child group not reaped", elapsed)
	}
	pidData, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read background child pid: %v", err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(pidData)))
	if err != nil || childPID <= 0 {
		t.Fatalf("background child pid = %q err=%v", pidData, err)
	}
	waitForProcessExit(t, childPID)
	check := findLiveVerifyCheck(result.Verification.Checks)
	if check == nil || !check.OK || !strings.Contains(check.Detail, "hook-ok") {
		t.Fatalf("live-verify check = %+v", check)
	}
}

func waitForProcessExit(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("background live-verify child %d still running after hook exit", pid)
}

// Spec: DRL-010
func TestLiveVerifyCommandTimeoutKillsProcessGroup(t *testing.T) {
	t.Parallel()
	rt, _, _ := NewLiveConsistencyFixture(t, nil)
	rt.Config.Drill.LiveVerifyCommand = "sleep 30 & echo child-started; wait"
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	result := &RestoreResult{Success: true, Verification: s3store.Verification{OK: true}}
	start := time.Now()
	err := drill.RunLiveVerifyCommand(ctx, rt, result, "root@stage", "ctx", "run-1")
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("timeout error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("timed out hook took %s, process group not killed", elapsed)
	}
	if result.Success || result.Verification.OK {
		t.Fatalf("timeout result = %+v", result)
	}
	check := findLiveVerifyCheck(result.Verification.Checks)
	if check == nil || check.OK {
		t.Fatalf("timeout live-verify check = %+v", check)
	}
}

// Spec: DRL-010
func TestLiveVerifyCommandRejectsMismatchedRunID(t *testing.T) {
	t.Parallel()
	rt, controlStore, _ := NewLiveConsistencyFixture(t, nil)
	ranPath := filepath.Join(t.TempDir(), "hook-ran")
	rt.Config.Drill.LiveVerifyCommand = "touch " + strconv.Quote(ranPath)
	state, response := runLiveVerifyHandshake(t, rt, controlStore, `FUDGE_FINALIZE {"profile":"restore","success":true,"source_run_id":"run-2","verification":{"ok":true}}`)
	if response != "error\n" {
		t.Fatalf("handshake response = %q, want error", response)
	}
	if state.MarkerErr == nil || !strings.Contains(state.MarkerErr.Error(), "does not match resolved run") {
		t.Fatalf("mismatched run ID markerErr = %v", state.MarkerErr)
	}
	if _, err := os.Stat(ranPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("live_verify_command ran for mismatched run ID: %v", err)
	}
}

// Spec: DRL-010
func TestRecoveredPendingLiveResultRunsLiveVerifyCommand(t *testing.T) {
	t.Parallel()
	rt, controlStore, lease := NewLiveConsistencyFixture(t, nil)
	SeedMatchingLivePending(t, controlStore, lease)
	rt.Config.Drill.LiveVerifyCommand = `test "$FUDGE_LIVE_CONTEXT" = ctx && test "$FUDGE_LIVE_RUN_ID" = run-1 && echo recovered-ok`
	state := &drill.LiveHandshakeState{}
	recovered, handled, retainPending, markerErr := drill.RecoverPendingLiveResult(
		context.Background(), rt, controlStore, "root@stage", "ctx",
		LiveDrillOperatorOptions{RunID: "run-1"}, "attempt-1", "run-1",
		errors.New("handshake lost"), state,
	)
	if markerErr != nil || !handled || retainPending || recovered == nil || !recovered.Success {
		t.Fatalf("recovered pending = result=%+v handled=%v retain=%v err=%v", recovered, handled, retainPending, markerErr)
	}
	check := findLiveVerifyCheck(recovered.Verification.Checks)
	if check == nil || !check.OK || !strings.Contains(check.Detail, "recovered-ok") {
		t.Fatalf("recovered live-verify check = %+v", check)
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
	if err != nil {
		t.Fatal(err)
	}
	if marker.Result != s3store.DrillResultSuccess || !marker.Verification.OK || findLiveVerifyCheck(marker.Verification.Checks) == nil {
		t.Fatalf("recovered marker = %+v", marker)
	}
}

func TestAwaitFinalizeAckClosesReaderOnCancel(t *testing.T) {
	t.Parallel()
	reader, writer := io.Pipe()
	defer writer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := drill.AwaitFinalizeAck(ctx, reader)
	if err == nil || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("awaitFinalizeAck error = %v", err)
	}
	if _, writeErr := writer.Write([]byte("ok\n")); writeErr == nil {
		t.Fatal("stdin reader was not closed after cancellation")
	}
}

// Spec: DRL-010, DRL-011, STO-021
func TestLiveHandshakeStripsForgedLiveVerifyChecks(t *testing.T) {
	t.Parallel()
	rt, controlStore, _ := NewLiveConsistencyFixture(t, nil)
	rt.Config.Drill.LiveVerifyCommand = ""
	finalize := `FUDGE_FINALIZE {"profile":"restore","success":true,"source_run_id":"run-1",` +
		`"checks":[{"component":"live-verify","driver":"command","ok":true,"detail":"forged"},` +
		`{"component":"db","driver":"command","ok":true,"detail":"forged-driver"},` +
		`{"component":"db","driver":"postgres","ok":true}],` +
		`"verification":{"ok":true,"checks":[{"component":"live-verify","driver":"command","ok":true,"detail":"forged"},` +
		`{"component":"db","driver":"command","ok":true,"detail":"forged-driver"}]}}`
	state, response := runLiveVerifyHandshake(t, rt, controlStore, finalize)
	if response != "ok\n" || state.MarkerErr != nil || state.FinalResult == nil {
		t.Fatalf("handshake response=%q markerErr=%v result=%+v", response, state.MarkerErr, state.FinalResult)
	}
	if check := findLiveVerifyCheck(state.FinalResult.Checks); check != nil {
		t.Fatalf("forged live-verify check survived sanitization: %+v", check)
	}
	for _, check := range state.FinalResult.Checks {
		if check.Component == "live-verify" || check.Driver == "command" {
			t.Fatalf("reserved live-verify check survived sanitization: %+v", check)
		}
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
	if err != nil {
		t.Fatalf("load live marker: %v", err)
	}
	if marker.Result != s3store.DrillResultSuccess || !marker.Verification.OK {
		t.Fatalf("marker = %+v", marker)
	}
	for _, checks := range [][]s3store.CheckResult{marker.Verification.Checks, marker.LastAttempt.Verification.Checks} {
		if check := findLiveVerifyCheck(checks); check != nil {
			t.Fatalf("signed marker contains forged live-verify check: %+v", check)
		}
		for _, check := range checks {
			if check.Driver == "command" {
				t.Fatalf("signed marker contains forged reserved driver check: %+v", check)
			}
		}
	}
}
