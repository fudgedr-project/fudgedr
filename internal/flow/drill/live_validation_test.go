package drill_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

func validLiveHostFixture() (*Runtime, LiveDrillHostOptions) {
	rt := &Runtime{
		EnvName: "staging",
		Config: &config.Config{
			Project:        config.ProjectConfig{Name: "p", Coordinator: "stage-a"},
			UncloudContext: "staging-ctx",
			S3:             config.S3Config{Endpoint: "https://s3.example.com", Bucket: "bucket"},
			Signing:        config.SigningConfig{PublicKey: "production-public-key"},
			Drill:          config.DrillConfig{LiveTarget: true, LiveContext: "staging-ctx"},
		},
		LocalMachine: &uncloudx.MachineInfo{Name: "stage-a"},
	}
	opts := LiveDrillHostOptions{
		SourceProject: "p", SourceEnv: "production",
		ProductionContext: "prod-ctx", LiveContext: "staging-ctx",
		ProductionS3Endpoint:       "https://s3.example.com",
		ProductionS3Bucket:         "bucket",
		ProductionSigningPublicKey: "production-public-key",
		ProductionMachines:         []string{"prod-a", "prod-b"},
	}
	return rt, opts
}

func TestValidateLiveDrillHostVerifiesProductionIdentity(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		mutate  func(*LiveDrillHostOptions)
		wantErr string
	}{
		{name: "valid", mutate: func(*LiveDrillHostOptions) {}},
		{name: "missing identity fields", mutate: func(opts *LiveDrillHostOptions) { opts.ProductionSigningPublicKey = "" }, wantErr: "identity fields"},
		{name: "s3 endpoint mismatch", mutate: func(opts *LiveDrillHostOptions) { opts.ProductionS3Endpoint = "https://other.example.com" }, wantErr: "S3 endpoint/bucket"},
		{name: "s3 bucket mismatch", mutate: func(opts *LiveDrillHostOptions) { opts.ProductionS3Bucket = "other-bucket" }, wantErr: "S3 endpoint/bucket"},
		{name: "signing key mismatch", mutate: func(opts *LiveDrillHostOptions) { opts.ProductionSigningPublicKey = "other-key" }, wantErr: "signing public key"},
		{name: "target coordinator is production machine", mutate: func(opts *LiveDrillHostOptions) {
			opts.ProductionMachines = []string{"prod-a", "stage-a"}
		}, wantErr: "production machine"},
		{name: "production machine list required", mutate: func(opts *LiveDrillHostOptions) { opts.ProductionMachines = nil }, wantErr: "production machine identity list"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt, opts := validLiveHostFixture()
			tc.mutate(&opts)
			err := drill.ValidateLiveDrillHost(rt, opts)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("valid live drill host rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("validateLiveDrillHost error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestLiveDrillHostCommandPassesProductionIdentity(t *testing.T) {
	t.Parallel()
	prod := &Runtime{
		SourceProject: "p", SourceEnv: "production",
		Config: &config.Config{
			Project:        config.ProjectConfig{Name: "p", Coordinator: "prod-a"},
			UncloudContext: "prod-ctx",
			S3:             config.S3Config{Endpoint: "https://s3.example.com", Bucket: "bucket"},
			Signing:        config.SigningConfig{PublicKey: "production-public-key"},
			Hosts: map[string]config.HostConfig{
				"prod-a": {SSH: "root@prod-a"},
				"prod-b": {SSH: "root@prod-b"},
			},
		},
	}
	command := drill.LiveDrillHostCommand(prod, "staging", "staging-ctx", LiveDrillOperatorOptions{}, "attempt-1")
	for _, want := range []string{
		"--production-s3-endpoint", "https://s3.example.com",
		"--production-s3-bucket", "bucket",
		"--production-signing-public-key", "production-public-key",
		"--production-machines", "prod-a,prod-b",
		"--attempt-id", "attempt-1",
	} {
		if !strings.Contains(command, want) {
			t.Fatalf("live drill command missing %q: %s", want, command)
		}
	}
}

func TestLiveDrillOperatorPinsResolvedRunForTarget(t *testing.T) {
	t.Parallel()
	resolved := "20260101T000000Z-aaaaaa"
	if opts := drill.LiveDrillOperatorRunOptions(LiveDrillOperatorOptions{}, resolved); opts.RunID != resolved {
		t.Fatalf("resolved run not pinned into options: %+v", opts)
	}
	if opts := drill.LiveDrillOperatorRunOptions(LiveDrillOperatorOptions{RunID: "run-explicit"}, resolved); opts.RunID != "run-explicit" {
		t.Fatalf("explicit run overwritten: %+v", opts)
	}
	if opts := drill.LiveDrillOperatorRunOptions(LiveDrillOperatorOptions{}, drill.DrillUnknownRunID); opts.RunID != "" {
		t.Fatalf("unknown run pinned into options: %+v", opts)
	}
	prod := &Runtime{
		SourceProject: "p", SourceEnv: "production",
		Config: &config.Config{
			Project:        config.ProjectConfig{Name: "p", Coordinator: "prod-a"},
			UncloudContext: "prod-ctx",
			S3:             config.S3Config{Endpoint: "https://s3.example.com", Bucket: "bucket"},
			Signing:        config.SigningConfig{PublicKey: "production-public-key"},
			Hosts: map[string]config.HostConfig{
				"prod-a": {SSH: "root@prod-a"},
				"prod-b": {SSH: "root@prod-b"},
			},
		},
	}
	opts := drill.LiveDrillOperatorRunOptions(LiveDrillOperatorOptions{}, resolved)
	command := drill.LiveDrillHostCommand(prod, "staging", "staging-ctx", opts, "attempt-1")
	if !strings.Contains(command, "--run '"+resolved+"'") {
		t.Fatalf("live drill command missing resolved --run %s: %s", resolved, command)
	}
}

func runLiveHandshakeWithRunID(t *testing.T, rt *Runtime, controlStore *s3store.Store, finalize, runID string) (*drill.LiveHandshakeState, string) {
	t.Helper()
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	proc := &sshx.InteractiveProcess{Stdin: stdinW, Stdout: stdoutR, Stderr: stderrR, Done: make(chan error, 1)}
	go func() {
		_, _ = io.WriteString(stdoutW, finalize+"\n")
		_ = stdoutW.Close()
	}()
	responseCh := make(chan string, 1)
	go func() {
		data, _ := io.ReadAll(stdinR)
		responseCh <- string(data)
	}()
	state := &drill.LiveHandshakeState{}
	drill.ConsumeLiveHandshake(context.Background(), rt, controlStore, proc, "root@stage", "ctx", LiveDrillOperatorOptions{RunID: runID}, "attempt-1", runID, state)
	_ = stdinW.Close()
	_ = stderrW.Close()
	return state, <-responseCh
}

func oversizedUntrustedChecks() []s3store.CheckResult {
	checks := make([]s3store.CheckResult, 80)
	for index := range checks {
		checks[index] = s3store.CheckResult{
			Component: strings.Repeat("c", 400), Driver: strings.Repeat("d", 400), OK: true, Detail: strings.Repeat("x", 3000),
		}
	}
	return checks
}

func oversizedStringList(prefix string) []string {
	values := make([]string, 80)
	for index := range values {
		values[index] = strings.Repeat(prefix, 1000)
	}
	return values
}

func assertBoundedCheckList(t *testing.T, label string, checks []s3store.CheckResult, maxEntries, maxDetail int) {
	t.Helper()
	if len(checks) > maxEntries {
		t.Fatalf("%s checks = %d, want <= %d", label, len(checks), maxEntries)
	}
	for _, check := range checks {
		if len(check.Component) > 256 || len(check.Driver) > 256 {
			t.Fatalf("%s check component/driver too long: %+v", label, check)
		}
		if len(check.Detail) > maxDetail {
			t.Fatalf("%s check detail = %d bytes, want <= %d", label, len(check.Detail), maxDetail)
		}
	}
}

// Spec: DRL-010, DRL-011
func TestLiveHandshakeBoundsUntrustedRestoreResult(t *testing.T) {
	t.Parallel()
	rt, controlStore, _ := NewLiveConsistencyFixture(t, nil)
	checks := oversizedUntrustedChecks()
	payload := s3store.RestorePayload{
		Profile: strings.Repeat("p", 400), Success: true, SourceRunID: "run-1",
		MutatedComponents: oversizedStringList("m"), SafetyCopies: oversizedStringList("s"),
		Lifecycle: strings.Repeat("l", 400), Checks: checks,
		Verification:            s3store.Verification{OK: true, Checks: checks, Errors: oversizedStringList("e")},
		VerificationCompletedAt: strings.Repeat("t", 400), Warnings: oversizedStringList("w"), Error: strings.Repeat("E", 3000),
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	state, response := runLiveHandshakeWithRunID(t, rt, controlStore, "FUDGE_FINALIZE "+string(data), "run-1")
	if response != "ok\n" || state.MarkerErr != nil || state.FinalResult == nil {
		t.Fatalf("handshake response=%q markerErr=%v result=%+v", response, state.MarkerErr, state.FinalResult)
	}
	result := state.FinalResult
	if len(result.Profile) > 256 || len(result.Lifecycle) > 256 || len(result.VerificationCompletedAt) > 256 || len(result.Error) > 1024 {
		t.Fatalf("result fields not bounded: profile=%d lifecycle=%d completed=%d error=%d", len(result.Profile), len(result.Lifecycle), len(result.VerificationCompletedAt), len(result.Error))
	}
	if len(result.MutatedComponents) > 64 || len(result.SafetyCopies) > 64 || len(result.Warnings) > 64 {
		t.Fatalf("result lists not bounded: mutated=%d safety=%d warnings=%d", len(result.MutatedComponents), len(result.SafetyCopies), len(result.Warnings))
	}
	for _, entry := range result.Warnings {
		if len(entry) > 512 {
			t.Fatalf("result warning = %d bytes, want <= 512", len(entry))
		}
	}
	for _, entry := range append(append([]string{}, result.MutatedComponents...), result.SafetyCopies...) {
		if len(entry) > 512 {
			t.Fatalf("result list entry = %d bytes, want <= 512", len(entry))
		}
	}
	assertBoundedCheckList(t, "result checks", result.Checks, 32, 1024)
	assertBoundedCheckList(t, "result verification checks", result.Verification.Checks, 32, 1024)
	if len(result.Verification.Errors) > 32 {
		t.Fatalf("result verification errors = %d, want <= 32", len(result.Verification.Errors))
	}
	for _, entry := range result.Verification.Errors {
		if len(entry) > 1024 {
			t.Fatalf("result verification error = %d bytes, want <= 1024", len(entry))
		}
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
	if err != nil {
		t.Fatalf("load live marker: %v", err)
	}
	if marker.Result != s3store.DrillResultSuccess || !marker.Verification.OK {
		t.Fatalf("bounded live marker = %+v", marker)
	}
	assertBoundedCheckList(t, "marker verification checks", marker.Verification.Checks, 32, 1024)
	if len(marker.Verification.Errors) > 32 || len(marker.Error) > 1024 {
		t.Fatalf("marker errors not bounded: errors=%d error=%d", len(marker.Verification.Errors), len(marker.Error))
	}
	serialized, err := json.Marshal(drill.RestorePayloadFromResult(rt, result))
	if err != nil {
		t.Fatal(err)
	}
	if len(serialized) > 32*1024 {
		t.Fatalf("untrusted payload = %d bytes, want <= %d", len(serialized), 32*1024)
	}
}

// Spec: DRL-010, DRL-011
func TestLiveHandshakeInvalidResultWritesBoundedFailureMarker(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		runID string
	}{
		{name: "whitespace", runID: "run 1"},
		{name: "control character", runID: "run\x01"},
		{name: "oversized", runID: strings.Repeat("a", 129)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt, controlStore, _ := NewLiveConsistencyFixture(t, nil)
			payload, err := json.Marshal(s3store.RestorePayload{
				Profile: "restore", Success: true, SourceRunID: tc.runID,
				Verification: s3store.Verification{OK: true},
			})
			if err != nil {
				t.Fatal(err)
			}
			state, response := runLiveHandshakeWithRunID(t, rt, controlStore, "FUDGE_FINALIZE "+string(payload), tc.runID)
			if response != "error\n" || state.MarkerErr == nil {
				t.Fatalf("invalid result response=%q markerErr=%v", response, state.MarkerErr)
			}
			if _, err := drill.LiveDrillMarkerFailure(context.Background(), rt, controlStore, "root@stage", "ctx", "attempt-1", tc.runID, state); err == nil {
				t.Fatal("invalid live result did not fail marker write")
			}
			marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
			if err != nil {
				t.Fatalf("load failure marker: %v", err)
			}
			if marker.Result != s3store.DrillResultFailure || marker.Verification.OK {
				t.Fatalf("failure marker = %+v", marker)
			}
			if len(marker.RunID) > 128 || len(marker.Error) > 1024 || len(marker.Verification.Errors) == 0 || len(marker.Verification.Errors[0]) > 1024 {
				t.Fatalf("failure marker not bounded: run=%d error=%d errors=%v", len(marker.RunID), len(marker.Error), marker.Verification.Errors)
			}
		})
	}
}

func TestRecoverPendingLiveResultWildcardUnknownRunID(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		resolvedRunID  string
		requestedRunID string
	}{
		{name: "unknown", resolvedRunID: drill.DrillUnknownRunID, requestedRunID: ""},
		{name: "empty", resolvedRunID: "", requestedRunID: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt, controlStore, lease := NewLiveConsistencyFixture(t, nil)
			now := time.Now().UTC()
			pending := s3store.PendingDrillResult{
				Schema: 1, AttemptID: "attempt-1", RequestedRunID: tc.requestedRunID, LiveContext: "ctx",
				Timestamp: now.Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
				Result: s3store.RestorePayload{
					Profile: "restore", Success: true, SourceRunID: "run-1",
					Verification: s3store.Verification{OK: true},
				},
			}
			if err := s3store.SavePendingDrillResult(context.Background(), controlStore, pending, lease); err != nil {
				t.Fatal(err)
			}
			state := &drill.LiveHandshakeState{}
			recovered, handled, retainPending, markerErr := drill.RecoverPendingLiveResult(
				context.Background(), rt, controlStore, "root@stage", "ctx",
				LiveDrillOperatorOptions{RunID: tc.requestedRunID}, "attempt-1", tc.resolvedRunID,
				errors.New("handshake lost"), state,
			)
			if markerErr != nil || !handled || retainPending || recovered == nil || !recovered.Success {
				t.Fatalf("recovered pending = result=%+v handled=%v retain=%v err=%v", recovered, handled, retainPending, markerErr)
			}
			marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
			if err != nil {
				t.Fatalf("load live marker: %v", err)
			}
			if marker.Result != s3store.DrillResultSuccess || marker.RunID != "run-1" || !marker.Verification.OK {
				t.Fatalf("recovered marker = %+v", marker)
			}
			if pending, err := s3store.LoadPendingDrillResult(context.Background(), controlStore); err != nil || pending != nil {
				t.Fatalf("recovered pending result not deleted: %+v err=%v", pending, err)
			}
		})
	}
}

func TestDrillAttemptCarriesDriverVerificationChecks(t *testing.T) {
	t.Parallel()
	result := &RestoreResult{
		Profile: "restore", Success: true, SourceRunID: "run-1",
		Checks: []s3store.CheckResult{{Component: "db", Driver: "postgres", OK: true, Detail: "rows=2"}},
		Verification: s3store.Verification{
			OK: true, Checks: []s3store.CheckResult{{Component: "db", Driver: "postgres", OK: true, Detail: "rows=2"}},
		},
	}
	attempt := drill.DrillAttemptFromRestore(result, "root@stage", "ctx", "run-1", "attempt-1")
	if attempt.Result != s3store.DrillResultSuccess || len(attempt.Verification.Checks) != 1 {
		t.Fatalf("attempt = %+v", attempt)
	}
	check := attempt.Verification.Checks[0]
	if check.Component != "db" || check.Driver != "postgres" || !check.OK || check.Detail != "rows=2" {
		t.Fatalf("attempt check = %+v", check)
	}
}

// Spec: DRL-010, DRL-011
func TestRecoverPendingLiveResultBoundsUntrustedResult(t *testing.T) {
	t.Parallel()
	rt, controlStore, lease := NewLiveConsistencyFixture(t, nil)
	now := time.Now().UTC()
	checks := oversizedUntrustedChecks()
	pending := s3store.PendingDrillResult{
		Schema: 1, AttemptID: "attempt-1", RequestedRunID: "run-1", LiveContext: "ctx",
		Timestamp: now.Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
		Result: s3store.RestorePayload{
			Profile: "restore", Success: true, SourceRunID: "run-1",
			MutatedComponents: oversizedStringList("m"), SafetyCopies: oversizedStringList("s"),
			Lifecycle: strings.Repeat("l", 400), Checks: checks,
			Verification:            s3store.Verification{OK: true, Checks: checks, Errors: oversizedStringList("e")},
			VerificationCompletedAt: strings.Repeat("t", 400), Warnings: oversizedStringList("w"), Error: strings.Repeat("E", 3000),
		},
	}
	if err := s3store.SavePendingDrillResult(context.Background(), controlStore, pending, lease); err != nil {
		t.Fatal(err)
	}
	rt.Config.Drill.LiveVerifyCommand = "printf '%05000d' 0 | tr '0' 'x'"
	state := &drill.LiveHandshakeState{}
	recovered, handled, retainPending, markerErr := drill.RecoverPendingLiveResult(
		context.Background(), rt, controlStore, "root@stage", "ctx",
		LiveDrillOperatorOptions{RunID: "run-1"}, "attempt-1", "run-1", errors.New("handshake lost"), state,
	)
	if markerErr != nil || !handled || retainPending || recovered == nil || !recovered.Success {
		t.Fatalf("recovered pending = result=%+v handled=%v retain=%v err=%v", recovered, handled, retainPending, markerErr)
	}
	if len(recovered.MutatedComponents) > 64 || len(recovered.SafetyCopies) > 64 || len(recovered.Warnings) > 64 {
		t.Fatalf("recovered lists not bounded: mutated=%d safety=%d warnings=%d", len(recovered.MutatedComponents), len(recovered.SafetyCopies), len(recovered.Warnings))
	}
	if len(recovered.Verification.Checks) > 32 {
		t.Fatalf("recovered verification checks = %d, want <= 32", len(recovered.Verification.Checks))
	}
	trustedFound := false
	for _, check := range recovered.Verification.Checks {
		if check.Component == "live-verify" && check.Driver == "command" {
			trustedFound = true
			if !check.OK || len(check.Detail) != drill.LiveVerifyOutputLimit || strings.Trim(check.Detail, "x") != "" {
				t.Fatalf("trusted live-verify check = %+v", check)
			}
			continue
		}
		if len(check.Detail) > 1024 || len(check.Component) > 256 || len(check.Driver) > 256 {
			t.Fatalf("untrusted check not bounded: %+v", check)
		}
	}
	if !trustedFound {
		t.Fatal("trusted live-verify check missing after pending recovery")
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
	if err != nil {
		t.Fatalf("load recovered live marker: %v", err)
	}
	if marker.Result != s3store.DrillResultSuccess || !marker.Verification.OK {
		t.Fatalf("recovered marker = %+v", marker)
	}
	if len(marker.Verification.Checks) > 32 || len(marker.Verification.Errors) > 32 || len(marker.Error) > 1024 {
		t.Fatalf("recovered marker not bounded: checks=%d errors=%d error=%d", len(marker.Verification.Checks), len(marker.Verification.Errors), len(marker.Error))
	}
}

// Spec: DRL-011
func TestRecoverPendingInvalidResultWritesBoundedFailureMarker(t *testing.T) {
	t.Parallel()
	rt, controlStore, lease := NewLiveConsistencyFixture(t, nil)
	badRun := strings.Repeat("b", 129)
	now := time.Now().UTC()
	pending := s3store.PendingDrillResult{
		Schema: 1, AttemptID: "attempt-1", RequestedRunID: badRun, LiveContext: "ctx",
		Timestamp: now.Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
		Result: s3store.RestorePayload{
			Profile: "restore", Success: true, SourceRunID: badRun,
			Verification: s3store.Verification{OK: true},
		},
	}
	if err := s3store.SavePendingDrillResult(context.Background(), controlStore, pending, lease); err != nil {
		t.Fatal(err)
	}
	state := &drill.LiveHandshakeState{}
	recovered, handled, retainPending, markerErr := drill.RecoverPendingLiveResult(
		context.Background(), rt, controlStore, "root@stage", "ctx",
		LiveDrillOperatorOptions{RunID: badRun}, "attempt-1", badRun, errors.New("handshake lost"), state,
	)
	if markerErr == nil || handled || !retainPending || recovered != nil {
		t.Fatalf("invalid pending = result=%+v handled=%v retain=%v err=%v", recovered, handled, retainPending, markerErr)
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
	if err != nil {
		t.Fatalf("load invalid-pending failure marker: %v", err)
	}
	if marker.Result != s3store.DrillResultFailure || len(marker.RunID) > 128 || len(marker.Error) > 1024 || len(marker.Verification.Errors) == 0 || len(marker.Verification.Errors[0]) > 1024 {
		t.Fatalf("invalid-pending failure marker not bounded: %+v", marker)
	}
}

// Spec: DRL-010, DRL-011
func TestDrillAttemptPreservesTrailingTrustedLiveVerifyCheck(t *testing.T) {
	t.Parallel()
	checks := make([]s3store.CheckResult, 32)
	for index := range checks {
		checks[index] = s3store.CheckResult{
			Component: "live-verify", Driver: "command", OK: true, Detail: strings.Repeat("f", 1000),
		}
	}
	trustedDetail := strings.Repeat("t", drill.LiveVerifyOutputLimit)
	checks = append(checks, s3store.CheckResult{Component: "live-verify", Driver: "command", OK: true, Detail: trustedDetail})
	result := &RestoreResult{
		Profile: "restore", Success: true, SourceRunID: "run-1", Checks: checks,
		Verification: s3store.Verification{OK: true, Checks: checks},
	}
	attempt := drill.DrillAttemptFromRestore(result, "root@stage", "ctx", "run-1", "attempt-1")
	if len(attempt.Verification.Checks) != 32 {
		t.Fatalf("attempt checks = %d, want 32", len(attempt.Verification.Checks))
	}
	last := attempt.Verification.Checks[len(attempt.Verification.Checks)-1]
	if last.Detail != trustedDetail {
		t.Fatalf("trailing trusted live-verify check dropped or truncated: detail=%d want=%d", len(last.Detail), len(trustedDetail))
	}
}

// Spec: DRL-011
func TestOldDrillMarkerLoadsWithoutNewCaps(t *testing.T) {
	t.Parallel()
	rt, _, _ := NewLiveConsistencyFixture(t, nil)
	checks := make([]s3store.CheckResult, 40)
	for index := range checks {
		checks[index] = s3store.CheckResult{
			Component: strings.Repeat("c", 300), Driver: strings.Repeat("d", 300), OK: true, Detail: strings.Repeat("x", 2000),
		}
	}
	errorsList := make([]string, 40)
	for index := range errorsList {
		errorsList[index] = strings.Repeat("e", 2000)
	}
	attempt := s3store.DrillAttempt{
		AttemptID: "old-attempt", RunID: "old-run-1", Timestamp: time.Now().UTC().Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "root@drill",
		Verification: s3store.Verification{OK: true, Checks: checks, Errors: errorsList},
		Error:        strings.Repeat("E", 5000),
	}
	if _, err := s3store.SaveDrillMarker(context.Background(), rt.Store, rt.PrivateKey, "live", "p", "e", attempt); err != nil {
		t.Fatal(err)
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
	if err != nil {
		t.Fatalf("old marker failed to load: %v", err)
	}
	if len(marker.Verification.Checks) != 40 || len(marker.Verification.Errors) != 40 || len(marker.Error) != 5000 {
		t.Fatalf("old marker fields capped on load: checks=%d errors=%d error=%d", len(marker.Verification.Checks), len(marker.Verification.Errors), len(marker.Error))
	}
}

func newSkewedClockLiveFixture(t *testing.T, serverNow time.Time) (*Runtime, *s3store.Store, *s3store.Lease) {
	t.Helper()
	fake := &FlowFakeS3{Objects: map[string]FlowFakeObject{}}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Date", serverNow.Format(http.TimeFormat))
		fake.Handle(writer, request)
	}))
	t.Cleanup(server.Close)
	prodStore := NewReviewStore(t, server, "p/e")
	controlStore := SliceLiveStore(t, server.URL, "p", "e", "stage")
	publicKey, privateKey := QuiesceSigningKeys(t)
	rt := &Runtime{
		Store: prodStore, ControlStore: controlStore,
		PublicKey: publicKey, PrivateKey: privateKey,
		SourceProject: "p", SourceEnv: "e",
		Config: &config.Config{Drill: config.DrillConfig{LiveTarget: true}},
	}
	lease, err := s3store.AcquireLease(context.Background(), prodStore, "p", "e", "owner", "run-1", "live_drill", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rt.SetActiveLease(lease)
	return rt, controlStore, lease
}

// Spec: DRL-011, SAF-013
func TestRecoverPendingLiveResultUsesServerClock(t *testing.T) {
	t.Parallel()
	serverNow := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	rt, controlStore, lease := newSkewedClockLiveFixture(t, serverNow)
	pending := s3store.PendingDrillResult{
		Schema: 1, AttemptID: "attempt-1", RequestedRunID: "run-1", LiveContext: "ctx",
		Timestamp: serverNow.Format(time.RFC3339), ExpiresAt: serverNow.Add(10 * time.Minute).Format(time.RFC3339),
		Result: s3store.RestorePayload{
			Profile: "restore", Success: true, SourceRunID: "run-1",
			Verification: s3store.Verification{OK: true},
		},
	}
	if err := s3store.SavePendingDrillResult(context.Background(), controlStore, pending, lease); err != nil {
		t.Fatal(err)
	}
	state := &drill.LiveHandshakeState{}
	recovered, handled, retainPending, markerErr := drill.RecoverPendingLiveResult(
		context.Background(), rt, controlStore, "root@stage", "ctx",
		LiveDrillOperatorOptions{RunID: "run-1"}, "attempt-1", "run-1",
		errors.New("handshake lost"), state,
	)
	if markerErr != nil || !handled || retainPending || recovered == nil || !recovered.Success {
		t.Fatalf("skewed server clock recovery = result=%+v handled=%v retain=%v err=%v", recovered, handled, retainPending, markerErr)
	}
	if pending, err := s3store.LoadPendingDrillResult(context.Background(), controlStore); err != nil || pending != nil {
		t.Fatalf("recovered pending result not deleted: %+v err=%v", pending, err)
	}
}

// Spec: DRL-011, SAF-013
func TestRecoverPendingLiveResultRejectsExpiredServerClockPending(t *testing.T) {
	t.Parallel()
	serverNow := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	rt, controlStore, lease := newSkewedClockLiveFixture(t, serverNow)
	pending := s3store.PendingDrillResult{
		Schema: 1, AttemptID: "attempt-1", RequestedRunID: "run-1", LiveContext: "ctx",
		Timestamp: serverNow.Add(-20 * time.Minute).Format(time.RFC3339),
		ExpiresAt: serverNow.Add(-10 * time.Minute).Format(time.RFC3339),
		Result: s3store.RestorePayload{
			Profile: "restore", Success: true, SourceRunID: "run-1",
			Verification: s3store.Verification{OK: true},
		},
	}
	if err := s3store.SavePendingDrillResult(context.Background(), controlStore, pending, lease); err != nil {
		t.Fatal(err)
	}
	state := &drill.LiveHandshakeState{}
	recovered, handled, retainPending, markerErr := drill.RecoverPendingLiveResult(
		context.Background(), rt, controlStore, "root@stage", "ctx",
		LiveDrillOperatorOptions{RunID: "run-1"}, "attempt-1", "run-1",
		errors.New("handshake lost"), state,
	)
	if markerErr != nil || handled || !retainPending || recovered != nil {
		t.Fatalf("expired pending = result=%+v handled=%v retain=%v err=%v", recovered, handled, retainPending, markerErr)
	}
	if pending, err := s3store.LoadPendingDrillResult(context.Background(), controlStore); err != nil || pending == nil {
		t.Fatalf("expired pending result not retained: %+v err=%v", pending, err)
	}
	marker, _, err := s3store.LoadDrillMarker(context.Background(), rt.Store, rt.PublicKey, "live")
	if err != nil || marker.Result != s3store.DrillResultFailure {
		t.Fatalf("expired pending failure marker = %+v err=%v", marker, err)
	}
}

// Spec: DRL-001, DRL-010
func TestOfflineDrillOperatorDryRunUsesDrillHostKey(t *testing.T) {
	t.Parallel()
	var knownHosts string
	rt := &Runtime{
		SourceProject: "p", SourceEnv: "production",
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "prod-a"},
			Drill: config.DrillConfig{
				Host: "root@drill.example:2222", HostKey: "10.210.5.2 ssh-ed25519 AAAA",
			},
		},
		SSH: &sshx.Runner{RunFunc: func(_ context.Context, target sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
			if strings.Contains(command, "id -u") {
				if target.SSH == "root@drill.example:2222" {
					if target.KnownHostsFile == "" {
						return sshx.Result{}, errors.New("drill host target not pinned")
					}
					data, err := os.ReadFile(target.KnownHostsFile)
					if err != nil {
						return sshx.Result{}, err
					}
					knownHosts = string(data)
				}
				return sshx.Result{ExitCode: 0, Stdout: "0"}, nil
			}
			return sshx.Result{ExitCode: 0, RawStdout: `{"run_id":"run-1","success":true,"dry_run":true,"verification":{"ok":true}}`}, nil
		}},
	}
	result, err := drill.RunOfflineDrillOperator(context.Background(), rt, drill.OfflineDrillOperatorOptions{DryRun: true})
	if err != nil || result == nil || !result.Success {
		t.Fatalf("offline drill dry-run = result=%+v err=%v", result, err)
	}
	for _, want := range []string{"10.210.5.2 ssh-ed25519 AAAA", "[drill.example]:2222 ssh-ed25519 AAAA"} {
		if !strings.Contains(knownHosts, want) {
			t.Fatalf("offline drill pinned known_hosts missing %q:\n%s", want, knownHosts)
		}
	}
	rt.Close()
}
