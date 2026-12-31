package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/doctor"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func captureMain(t *testing.T, args []string) (int, string, string) {
	t.Helper()
	oldStdout, oldStderr := os.Stdout, os.Stderr
	stdoutReader, stdoutWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderrReader, stderrWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = stdoutWriter, stderrWriter
	code := Main(args)
	_ = stdoutWriter.Close()
	_ = stderrWriter.Close()
	os.Stdout, os.Stderr = oldStdout, oldStderr
	stdoutData, _ := io.ReadAll(stdoutReader)
	stderrData, _ := io.ReadAll(stderrReader)
	return code, string(stdoutData), string(stderrData)
}

// Spec: CLI-005
func TestBackupRunFlagParsing(t *testing.T) {
	t.Parallel()
	options, err := parseBackupRunOptions([]string{"--dry-run"})
	if err != nil || !options.DryRun {
		t.Fatalf("--dry-run parse = %+v, %v", options, err)
	}
	options, err = parseBackupRunOptions([]string{"--dry-run=false"})
	if err != nil || options.DryRun {
		t.Fatalf("--dry-run=false parse = %+v, %v", options, err)
	}
	options, err = parseBackupRunOptions(nil)
	if err != nil || options.DryRun {
		t.Fatalf("default parse = %+v, %v", options, err)
	}
	for _, args := range [][]string{{"--bogus"}, {"--dry-run", "extra"}, {"--dry-run", "--unknown"}} {
		if _, err := parseBackupRunOptions(args); err == nil {
			t.Fatalf("args %v accepted", args)
		}
	}
}

// Spec: CLI-007, CLI-008
func TestRestoreAndRecoverFlagParsing(t *testing.T) {
	t.Parallel()
	args := []string{"--run", "run-1", "--map", "old=db", "--map", "a=b=c", "--allow-unbacked", "--allow-major-version-upgrade", "--dry-run"}
	for _, command := range []string{"restore", "recover"} {
		parsed, rest, err := parseCommand([]string{command, "--run", "run-1"})
		if err != nil || parsed != command || len(rest) != 2 || rest[0] != "--run" || rest[1] != "run-1" {
			t.Fatalf("parseCommand(%s) = %q %v %v", command, parsed, rest, err)
		}
		options, _, err := parseRestoreInvocation(command, args)
		if err != nil {
			t.Fatalf("%s flags: %v", command, err)
		}
		if options.RunID != "run-1" || !options.AllowUnbacked || !options.AllowMajorVersionUpgrade || !options.DryRun || len(options.Map) != 2 ||
			options.Map["old"] != "db" || options.Map["a"] != "b=c" {
			t.Fatalf("%s options = %+v", command, options)
		}
		defaults, _, err := parseRestoreInvocation(command, []string{"--run", "run-1"})
		if err != nil || defaults.AllowMajorVersionUpgrade {
			t.Fatalf("%s default allow-major-version-upgrade = %+v, %v", command, defaults, err)
		}
	}
	for _, bad := range [][]string{
		{"--run"}, {"--map"}, {"--map", "bad"}, {"--map", "=db"}, {"--map", "old="}, {"--unknown"}, {"positional"}, {"--allow-major-version-upgrade=maybe"},
	} {
		if _, err := parseRestoreOptions(bad); err == nil {
			t.Fatalf("restore args %v accepted", bad)
		}
	}
}

// Spec: CLI-009
func TestOfflineDrillFlagParsing(t *testing.T) {
	t.Parallel()
	parsed, rest, err := parseCommand([]string{"drill", "offline", "--run", "run-1"})
	if err != nil || parsed != "drill offline" || len(rest) != 2 {
		t.Fatalf("parseCommand drill offline = %q %v %v", parsed, rest, err)
	}
	options, err := parseOfflineDrillOptions([]string{"--run", "run-1", "--dry-run", "--repair-marker"})
	if err != nil || options.RunID != "run-1" || !options.DryRun || !options.RepairMarker {
		t.Fatalf("offline options = %+v, %v", options, err)
	}
	options, err = parseOfflineDrillOptions([]string{"--dry-run=false"})
	if err != nil || options.RunID != "" || options.DryRun {
		t.Fatalf("offline default options = %+v, %v", options, err)
	}
	for _, bad := range [][]string{{"--run"}, {"--map", "old=new"}, {"--allow-unbacked"}, {"--bogus"}} {
		if _, err := parseOfflineDrillOptions(bad); err == nil {
			t.Fatalf("offline args %v accepted", bad)
		}
	}
}

// Spec: CLI-010
func TestLiveDrillFlagParsing(t *testing.T) {
	t.Parallel()
	parsed, rest, err := parseCommand([]string{"drill", "live", "--run", "run-1"})
	if err != nil || parsed != "drill live" || len(rest) != 2 {
		t.Fatalf("parseCommand drill live = %q %v %v", parsed, rest, err)
	}
	options, err := parseLiveDrillOptions([]string{"--run", "run-1", "--map", "old=new", "--allow-unbacked", "--dry-run", "--repair-marker"})
	if err != nil || options.RunID != "run-1" || options.Map["old"] != "new" || !options.AllowUnbacked || !options.DryRun || !options.RepairMarker {
		t.Fatalf("live options = %+v, %v", options, err)
	}
	for _, bad := range [][]string{{"--run"}, {"--map", "bad"}, {"--unknown"}} {
		if _, err := parseLiveDrillOptions(bad); err == nil {
			t.Fatalf("live args %v accepted", bad)
		}
	}
}

// Spec: CLI-012
func TestPruneFlagParsing(t *testing.T) {
	t.Parallel()
	options, err := parsePruneOptions([]string{"--dry-run"})
	if err != nil || !options.DryRun {
		t.Fatalf("prune --dry-run = %+v, %v", options, err)
	}
	options, err = parsePruneOptions([]string{"--dry-run=false"})
	if err != nil || options.DryRun {
		t.Fatalf("prune --dry-run=false = %+v, %v", options, err)
	}
	for _, bad := range [][]string{{"--run", "run-1"}, {"--bogus"}, {"extra"}} {
		if _, err := parsePruneOptions(bad); err == nil {
			t.Fatalf("prune args %v accepted", bad)
		}
	}
}

// Spec: CLI-002
func TestGlobalJSONAndValueFlagParsing(t *testing.T) {
	t.Parallel()
	globals, remaining, err := extractGlobals([]string{"--json", "--env", "production", "--config=/tmp/fudge.toml", "backup", "run", "--dry-run"})
	if err != nil {
		t.Fatal(err)
	}
	if !globals.JSON || globals.EnvName != "production" || globals.ConfigPath != "/tmp/fudge.toml" {
		t.Fatalf("globals = %+v", globals)
	}
	if strings.Join(remaining, " ") != "backup run --dry-run" {
		t.Fatalf("remaining = %v", remaining)
	}
	globals, remaining, err = extractGlobals([]string{"--json=false", "status"})
	if err != nil || globals.JSON || strings.Join(remaining, " ") != "status" {
		t.Fatalf("--json=false globals=%+v remaining=%v err=%v", globals, remaining, err)
	}
	if _, _, err := extractGlobals([]string{"--env"}); err == nil {
		t.Fatal("missing --env value accepted")
	}
}

// Spec: CLI-013
func TestJSONMetaArgsEmitEnvelopes(t *testing.T) {
	versionCode, versionStdout, _ := captureMain(t, []string{"--json", "--version"})
	if versionCode != 0 {
		t.Fatalf("json --version exit = %d", versionCode)
	}
	versionPayload := decodeEnvelope(t, versionStdout)
	if versionPayload["schema"] != "fudge/v1" || versionPayload["ok"] != true || versionPayload["command"] != "version" {
		t.Fatalf("json --version envelope = %s", versionStdout)
	}
	data, _ := versionPayload["data"].(map[string]any)
	if data["version"] != core.Version {
		t.Fatalf("json --version data = %v", versionPayload["data"])
	}
	helpCode, helpStdout, _ := captureMain(t, []string{"--json", "--help"})
	if helpCode != 0 {
		t.Fatalf("json --help exit = %d", helpCode)
	}
	helpPayload := decodeEnvelope(t, helpStdout)
	if helpPayload["schema"] != "fudge/v1" || helpPayload["ok"] != true || helpPayload["command"] != "help" {
		t.Fatalf("json --help envelope = %s", helpStdout)
	}
	helpData, _ := helpPayload["data"].(map[string]any)
	usage, ok := helpData["usage"].(string)
	if helpData["command"] != "" || !ok || !strings.Contains(usage, "backup run|list") || !strings.Contains(usage, "drill offline|live") {
		t.Fatalf("json --help data = %v", helpPayload["data"])
	}
}

// Spec: RST-016
func TestRestoreTextIncludesPlanMappingUnmatchedAndPreflight(t *testing.T) {
	oldStdout := os.Stdout
	stdoutReader, stdoutWriter, _ := os.Pipe()
	os.Stdout = stdoutWriter
	printRestoreText(&restore.RestoreResult{
		DryRun: true, Profile: "restore", SourceRunID: "run-1", Success: true,
		Plan: &restore.RestorePlan{
			SourceRunID: "run-1", Profile: "restore",
			Mapping:         []restore.ComponentMapping{{Source: "db", Target: "db", Host: "host-a", Type: "postgres", SnapshotID: "00000001", MediaKind: "s3"}},
			UnmatchedSource: []string{"old_vol"},
			UnmatchedTarget: []string{"new_path"},
			Preflight:       []restore.PreflightSummary{{Component: "db", Host: "host-a", Type: "postgres", OK: true, Detail: "ready"}},
		},
	})
	_ = stdoutWriter.Close()
	os.Stdout = oldStdout
	data, _ := io.ReadAll(stdoutReader)
	output := string(data)
	for _, want := range []string{"mapping: db -> db", "unmatched_source: old_vol", "unmatched_target: new_path", "preflight: component=db", "ok=true", "detail=ready"} {
		if !strings.Contains(output, want) {
			t.Fatalf("restore text missing %q:\n%s", want, output)
		}
	}
}

// Spec: CLI-001, CLI-002
func TestVersionAndHelpOnlyInGlobalPosition(t *testing.T) {
	code, stdout, _ := captureMain(t, []string{"--version"})
	if code != 0 || !strings.Contains(stdout, "fudgectl "+core.Version) {
		t.Fatalf("--version: code=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = captureMain(t, []string{"--help"})
	if code != 0 || !strings.Contains(stdout, "usage: fudgectl") {
		t.Fatalf("--help: code=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = captureMain(t, []string{"--env", "prod", "--run", "version"})
	if code != 2 {
		t.Fatalf("--run version exit code = %d", code)
	}
	if strings.Contains(stdout, "fudgectl "+core.Version) {
		t.Fatalf("value argument triggered version output: %q", stdout)
	}
	code, stdout, _ = captureMain(t, []string{"--env", "prod", "status", "--help"})
	if code != 0 || !strings.Contains(stdout, "usage: fudgectl") || !strings.Contains(stdout, "status") {
		t.Fatalf("status --help: code=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = captureMain(t, []string{"--env", "prod", "restore", "--help"})
	if code != 0 || !strings.Contains(stdout, "--dry-run") {
		t.Fatalf("restore --help: code=%d stdout=%q", code, stdout)
	}
}

func TestErrorOutputRedacted(t *testing.T) {
	canary := "cli-error-secret-canary-88dd"
	sign.RegisterSecrets([]string{canary})
	oldStdout, oldStderr := os.Stdout, os.Stderr
	stdoutReader, stdoutWriter, _ := os.Pipe()
	stderrReader, stderrWriter, _ := os.Pipe()
	os.Stdout, os.Stderr = stdoutWriter, stderrWriter
	code := emitError("status", globalOptions{JSON: true}, "operation_failed", fmt.Errorf("failed with %s", canary), 1)
	_ = stdoutWriter.Close()
	_ = stderrWriter.Close()
	os.Stdout, os.Stderr = oldStdout, oldStderr
	stdoutData, _ := io.ReadAll(stdoutReader)
	stderrData, _ := io.ReadAll(stderrReader)
	if code != 1 {
		t.Fatalf("exit code = %d", code)
	}
	combined := string(stdoutData) + string(stderrData)
	if strings.Contains(combined, canary) || !strings.Contains(combined, "[REDACTED]") {
		t.Fatalf("error output not redacted: %q", combined)
	}
}

func TestStatusTextIncludesDrillMarkersAndWarnings(t *testing.T) {
	oldStdout := os.Stdout
	stdoutReader, stdoutWriter, _ := os.Pipe()
	os.Stdout = stdoutWriter
	printStatusText(&operator.StatusResult{
		OfflineDrill: &s3store.DrillMarker{
			RunID: "run-offline-1", Result: "success", Timestamp: "2026-01-01T00:00:00Z",
			LastSuccess: &s3store.DrillAttempt{RunID: "run-offline-1", Timestamp: "2026-01-01T00:00:00Z"},
		},
		LiveDrill: &s3store.DrillMarker{
			RunID: "run-live-1", Result: "failed", Timestamp: "2026-01-02T00:00:00Z", Error: "boom",
		},
		PendingDrill: &s3store.PendingDrillResult{
			LiveContext: "live-ctx", Timestamp: "2026-01-03T00:00:00Z",
			Result: s3store.RestorePayload{Success: true},
		},
		Warnings: []string{"marker warning canary"},
	})
	_ = stdoutWriter.Close()
	os.Stdout = oldStdout
	data, _ := io.ReadAll(stdoutReader)
	output := string(data)
	for _, want := range []string{
		"offline drill:", "run-offline-1", "live drill:", "run-live-1",
		"pending drill:", "live-ctx", "warning: marker warning canary",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("status output missing %q:\n%s", want, output)
		}
	}
}

func TestStatusTextPrintsLatestEligibilityAndWarnings(t *testing.T) {
	oldStdout := os.Stdout
	stdoutReader, stdoutWriter, _ := os.Pipe()
	os.Stdout = stdoutWriter
	printStatusText(&operator.StatusResult{
		LatestCommitted:         &s3store.RunRecord{RunID: "run-new", Status: s3store.RunStatusCommitted},
		LatestCommittedEligible: false,
		LiveQuiesceState:        &s3store.QuiesceState{Phase: s3store.PhaseStopped, Operation: s3store.OperationLiveDrill},
		Warnings:                []string{"latest committed run run-new is not eligible for restore: verification failed"},
	})
	_ = stdoutWriter.Close()
	os.Stdout = oldStdout
	data, _ := io.ReadAll(stdoutReader)
	output := string(data)
	for _, want := range []string{
		"latest committed run: run-new eligible=false",
		"live quiesce state: phase=stopped",
		"warning: latest committed run run-new is not eligible for restore: verification failed",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("status output missing %q:\n%s", want, output)
		}
	}
}

func TestRestoreTextPrintsUnbackedBehavior(t *testing.T) {
	oldStdout := os.Stdout
	stdoutReader, stdoutWriter, _ := os.Pipe()
	os.Stdout = stdoutWriter
	printRestoreText(&restore.RestoreResult{
		Profile: "restore", SourceRunID: "run-1", Success: true,
		Plan: &restore.RestorePlan{
			SourceRunID: "run-1", Profile: "restore", AllowUnbacked: true,
			UnmatchedTargetsBehavior: "left_untouched",
			UnmatchedTarget:          []string{"cfg"},
		},
	})
	_ = stdoutWriter.Close()
	os.Stdout = oldStdout
	data, _ := io.ReadAll(stdoutReader)
	output := string(data)
	for _, want := range []string{"unmatched_target: cfg", "unmatched_targets_behavior: left_untouched"} {
		if !strings.Contains(output, want) {
			t.Fatalf("restore output missing %q:\n%s", want, output)
		}
	}
}

func TestDoctorTextPrintsSummaryFooter(t *testing.T) {
	output := captureStdout(t, func() {
		printDoctorText(&doctor.DoctorResult{
			OK: false,
			Checks: []doctor.DoctorCheck{
				{Name: "s3", Status: "ok", Message: "reachable"},
				{Name: "single-copy", Status: "warning", Message: "no replica"},
				{Name: "repo", Status: "failure", Message: "missing"},
			},
		})
	})
	for _, want := range []string{
		"[ok] s3: reachable",
		"[warning] single-copy: no replica",
		"[failure] repo: missing",
		"summary: ok=1 info=0 warning=1 failure=1 result=failed",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("doctor text missing %q:\n%s", want, output)
		}
	}
	okOutput := captureStdout(t, func() {
		printDoctorText(&doctor.DoctorResult{OK: true, Checks: []doctor.DoctorCheck{{Name: "s3", Status: "ok", Message: "reachable"}}})
	})
	if !strings.Contains(okOutput, "summary: ok=1 info=0 warning=0 failure=0 result=ok") {
		t.Fatalf("doctor ok footer missing:\n%s", okOutput)
	}
}

func TestStatusTextOmitsEmptyFields(t *testing.T) {
	output := captureStdout(t, func() {
		printStatusText(&operator.StatusResult{
			LiveDrill: &s3store.DrillMarker{
				RunID: "run-live-1", Result: "success", Timestamp: "2026-01-02T00:00:00Z",
			},
			Prune: &s3store.PruneState{Status: "completed", ExitCode: 0},
		})
	})
	for _, forbidden := range []string{"last_success=", "error="} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("status output contains empty field %q:\n%s", forbidden, output)
		}
	}
	for _, want := range []string{"live drill: result=success run=run-live-1", "prune: status=completed exit_code=0"} {
		if !strings.Contains(output, want) {
			t.Fatalf("status output missing %q:\n%s", want, output)
		}
	}
}

func TestRestoreTextFormatsPreflightSizeAndOmitsEmptyFields(t *testing.T) {
	output := captureStdout(t, func() {
		printRestoreText(&restore.RestoreResult{
			Profile: "restore", SourceRunID: "run-1", Success: true,
			Plan: &restore.RestorePlan{
				SourceRunID: "run-1", Profile: "restore",
				Preflight: []restore.PreflightSummary{
					{Component: "db", Host: "host-a", Type: "postgres", OK: true, SnapshotSize: 104857600, Detail: "ready"},
					{Component: "data", Host: "host-a", Type: "volume", OK: false, SnapshotSize: 1073741824},
				},
			},
		})
	})
	for _, want := range []string{
		"size=100.0MiB", "size=1.0GiB", "detail=ready",
		"preflight: component=data host=host-a type=volume ok=false size=1.0GiB",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("restore output missing %q:\n%s", want, output)
		}
	}
	for _, forbidden := range []string{"detail= ", "detail=\n", "error=", "lifecycle="} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("restore output contains empty field %q:\n%s", forbidden, output)
		}
	}
}

// Spec: CLI-003
func TestWrapReconcileError(t *testing.T) {
	t.Parallel()
	machineErr := wrapReconcileError(errors.New(`host machine "m1" is not present in Uncloud context "ctx"`))
	if !errors.Is(machineErr, config.ErrUsage) {
		t.Fatalf("machine name error should wrap ErrUsage: %v", machineErr)
	}
	networkErr := wrapReconcileError(errors.New("dial tcp: connection refused"))
	if errors.Is(networkErr, config.ErrUsage) {
		t.Fatalf("runtime error should not wrap ErrUsage: %v", networkErr)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	oldStdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	fn()
	_ = writer.Close()
	os.Stdout = oldStdout
	data, _ := io.ReadAll(reader)
	return string(data)
}

func decodeEnvelope(t *testing.T, raw string) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("parse envelope %q: %v", raw, err)
	}
	return payload
}

// Spec: CLI-013
func TestJSONEnvelopeAlwaysHasDataAndErrorKeys(t *testing.T) {
	success := captureStdout(t, func() {
		if code := emitSuccess("status", globalOptions{JSON: true}, map[string]string{"k": "v"}, 0); code != 0 {
			t.Fatalf("emitSuccess code = %d", code)
		}
	})
	successPayload := decodeEnvelope(t, success)
	if value, ok := successPayload["error"]; !ok || value != nil {
		t.Fatalf("success envelope missing null error: %s", success)
	}
	if _, ok := successPayload["data"]; !ok {
		t.Fatalf("success envelope missing data: %s", success)
	}
	failure := captureStdout(t, func() {
		if code := emitError("status", globalOptions{JSON: true}, "operation_failed", errors.New("boom"), 1); code != 1 {
			t.Fatalf("emitError code = %d", code)
		}
	})
	failurePayload := decodeEnvelope(t, failure)
	if value, ok := failurePayload["data"]; !ok || value != nil {
		t.Fatalf("failure envelope missing null data: %s", failure)
	}
	if failurePayload["error"] == nil {
		t.Fatalf("failure envelope missing error: %s", failure)
	}
}

// Spec: CLI-013
func TestErrorWithDataPrintsTextResult(t *testing.T) {
	cases := []struct {
		name string
		data any
		want []string
	}{
		{
			name: "doctor",
			data: &doctor.DoctorResult{Checks: []doctor.DoctorCheck{{Name: "repo", Status: "failure", Message: "doctor-detail-canary"}}},
			want: []string{"[failure] repo: doctor-detail-canary"},
		},
		{
			name: "verify",
			data: &backup.VerifyResult{RecordsOK: false, Errors: []string{"verify-error-canary"}},
			want: []string{"verify: records=false", "verify-error-canary"},
		},
		{
			name: "restore",
			data: &restore.RestoreResult{Profile: "restore", SourceRunID: "run-1", Success: false, Lifecycle: "failed", Error: "restore-error-canary"},
			want: []string{"restore run=run-1 success=false lifecycle=failed", "restore-error-canary"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldStdout, oldStderr := os.Stdout, os.Stderr
			stdoutReader, stdoutWriter, _ := os.Pipe()
			stderrReader, stderrWriter, _ := os.Pipe()
			os.Stdout, os.Stderr = stdoutWriter, stderrWriter
			code := emitErrorWithData("doctor", globalOptions{}, "operation_failed", errors.New("failed"), tc.data, 1)
			_ = stdoutWriter.Close()
			_ = stderrWriter.Close()
			os.Stdout, os.Stderr = oldStdout, oldStderr
			stdoutData, _ := io.ReadAll(stdoutReader)
			stderrData, _ := io.ReadAll(stderrReader)
			if code != 1 {
				t.Fatalf("exit code = %d", code)
			}
			for _, want := range tc.want {
				if !strings.Contains(string(stdoutData), want) {
					t.Fatalf("stdout missing %q: %q", want, stdoutData)
				}
			}
			if !strings.Contains(string(stderrData), "fudgectl: failed") {
				t.Fatalf("stderr = %q", stderrData)
			}
		})
	}
}

func TestJSONRedactionOnlyTouchesStringValues(t *testing.T) {
	secret := "987654321"
	sign.RegisterSecrets([]string{secret})
	output := captureStdout(t, func() {
		printJSON(map[string]any{
			secret:    "key literal must survive",
			"count":   987654321,
			"ok":      true,
			"message": "contains " + secret,
		})
	})
	var payload map[string]any
	if err := json.Unmarshal([]byte(output), &payload); err != nil {
		t.Fatalf("invalid JSON after redaction: %v\n%s", err, output)
	}
	if _, ok := payload[secret]; !ok {
		t.Fatalf("object key was redacted: %s", output)
	}
	if payload["count"] != float64(987654321) {
		t.Fatalf("number literal was modified: %s", output)
	}
	if payload["ok"] != true {
		t.Fatalf("boolean literal was modified: %s", output)
	}
	if payload["message"] != "contains [REDACTED]" {
		t.Fatalf("string value was not redacted: %s", output)
	}
}

// Spec: CLI-003
func TestRuntimeInitConfigFailureExitsTwo(t *testing.T) {
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, otherPrivateKey, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := fmt.Sprintf(`schema = 1
uncloud_context = "ctx"

[project]
name = "p"
coordinator = "a"
schedule = "hourly"
compose = ["compose.yaml"]

[retention]
keep_last = 1
keep_failed_days = 1

[s3]
endpoint = "https://s3"
bucket = "bucket"

[signing]
public_key = %q

[drill]
host = "root@drill"
live_context = "other"
offline_every = "off"
live_every = "off"
grace = "24h"

[hosts.a]
ssh = "root@a"

[drivers.db]
type = "postgres"
host = "a"
service = "db"
database = "db"
`, publicKey)
	if err := os.WriteFile(filepath.Join(dir, "fudge.toml"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fudge.production.toml"), []byte("[project]\ncoordinator = \"a\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envFile := fmt.Sprintf("export FUDGE_S3_WRITE_ACCESS_KEY_ID='id'\nexport FUDGE_S3_WRITE_SECRET_ACCESS_KEY='secret'\nexport RESTIC_PASSWORD='repo-password'\nexport FUDGE_SIGNING_PRIVATE_KEY='%s'\n", otherPrivateKey)
	if err := os.WriteFile(filepath.Join(dir, "env.production.sh"), []byte(envFile), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := captureMain(t, []string{"--json", "--env", "production", "--config", filepath.Join(dir, "fudge.toml"), "status"})
	if code != 2 {
		t.Fatalf("config failure exit code = %d, want 2; stdout=%s", code, stdout)
	}
	payload := decodeEnvelope(t, stdout)
	if value, ok := payload["data"]; !ok || value != nil {
		t.Fatalf("failure envelope missing null data: %s", stdout)
	}
	if payload["error"] == nil {
		t.Fatalf("failure envelope missing error: %s", stdout)
	}
}
