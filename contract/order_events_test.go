package contract

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tracePath(h *testHarness) string {
	return filepath.Join(h.stateDir, "events.log")
}

func resetTrace(t *testing.T, h *testHarness) {
	t.Helper()
	if err := os.WriteFile(tracePath(h), nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTrace(t *testing.T, h *testHarness) []string {
	t.Helper()
	data, err := os.ReadFile(tracePath(h))
	if err != nil {
		t.Fatalf("read event trace: %v", err)
	}
	lines := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func isQuiesceStop(line string) bool  { return strings.HasPrefix(line, "quiesce_stop:") }
func isQuiesceStart(line string) bool { return strings.HasPrefix(line, "quiesce_start:") }

func hasArg(line, prefix, arg string) bool {
	if !strings.HasPrefix(line, prefix+" ") {
		return false
	}
	for _, field := range strings.Fields(line[len(prefix)+1:]) {
		if field == arg {
			return true
		}
	}
	return false
}

func isBackupDumpEvent(line string) bool {
	if strings.HasPrefix(line, "docker ") {
		return strings.Contains(line, "pg_dump ") || strings.Contains(line, "mysqldump")
	}
	return hasArg(line, "restic", "backup")
}

func isSafetyCleanupEvent(line string) bool {
	return strings.Contains(line, "DROP DATABASE IF EXISTS") &&
		(strings.Contains(line, "fudge_safety_") || strings.Contains(line, "fudge_roles_"))
}

func isRestoreEvent(line string) bool {
	if isSafetyCleanupEvent(line) {
		return false
	}
	if strings.HasPrefix(line, "restic ") {
		return hasArg(line, "restic", "dump") || hasArg(line, "restic", "restore")
	}
	if strings.HasPrefix(line, "docker ") {
		return strings.Contains(line, "pg_restore") || strings.Contains(line, "pg_dumpall") ||
			strings.Contains(line, "psql") || strings.Contains(line, "mysql")
	}
	return false
}

func isVerifyEvent(line string) bool {
	if !strings.HasPrefix(line, "docker ") || isSafetyCleanupEvent(line) {
		return false
	}
	return strings.Contains(line, "psql") || strings.Contains(line, "mysql") || strings.Contains(line, "pg_isready")
}

func quiesceWindow(t *testing.T, events []string) (int, int) {
	t.Helper()
	stop := -1
	for index, line := range events {
		if isQuiesceStop(line) {
			stop = index
		}
	}
	if stop < 0 {
		t.Fatalf("event trace missing quiesce stop: %v", events)
	}
	start := -1
	for index := stop + 1; index < len(events); index++ {
		if isQuiesceStart(events[index]) {
			start = index
			break
		}
	}
	if start < 0 {
		t.Fatalf("event trace missing quiesce start after stop: %v", events)
	}
	return stop, start
}

func assertEventsBeforeStart(t *testing.T, events []string, stop, start int, matcher func(string) bool, label string) int {
	t.Helper()
	count := 0
	for index := stop + 1; index < start; index++ {
		if matcher(events[index]) {
			count++
		}
	}
	if count == 0 {
		t.Fatalf("no %s events between quiesce stop and start: %v", label, events)
	}
	for index := start + 1; index < len(events); index++ {
		if matcher(events[index]) {
			t.Fatalf("%s event occurred after quiesce start: %q\nfull trace: %v", label, events[index], events)
		}
	}
	return count
}

// Spec: BKP-005, DRV-012, DRV-013
func TestBackupDumpEventsPrecedeQuiesceStart(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	resetTrace(t, h)
	h.mustBackup()
	events := readTrace(t, h)
	stop, start := quiesceWindow(t, events)
	if assertEventsBeforeStart(t, events, stop, start, isBackupDumpEvent, "backup dump") == 0 {
		t.Fatal("backup dump events not observed")
	}
}

func TestRestoreVerifyEventsPrecedeQuiesceStart(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	resetTrace(t, h)
	result := h.runFudge("restore", nil, nil)
	if result.exitCode != 0 {
		t.Fatalf("restore failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	var payload struct {
		Success                 bool   `json:"success"`
		VerificationCompletedAt string `json:"verification_completed_at"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil {
		t.Fatalf("parse restore output: %v\n%s", err, result.stdout)
	}
	if !payload.Success {
		t.Fatalf("restore did not succeed: %s", result.stdout)
	}
	if payload.VerificationCompletedAt == "" {
		t.Fatalf("restore result missing verification_completed_at: %s", result.stdout)
	}
	if _, err := time.Parse(time.RFC3339Nano, payload.VerificationCompletedAt); err != nil {
		t.Fatalf("verification_completed_at is not RFC3339Nano: %q: %v", payload.VerificationCompletedAt, err)
	}
	events := readTrace(t, h)
	stop, start := quiesceWindow(t, events)
	assertEventsBeforeStart(t, events, stop, start, isRestoreEvent, "restore")
	assertEventsBeforeStart(t, events, stop, start, isVerifyEvent, "verify")
}

func TestLiveDrillRestoreEventsPrecedeStagingQuiesceStart(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	restrictLiveTargetCredentials(t, h)
	liveScratch := filepath.Join(h.dir, "live-trace-scratch")
	if err := os.MkdirAll(liveScratch, 0o755); err != nil {
		t.Fatal(err)
	}
	resetTrace(t, h)
	real := h.runFudgectl([]string{"drill", "live", "--yes"}, "FUDGE_SCRATCH_ROOT="+liveScratch)
	if real.exitCode != 0 {
		t.Fatalf("live drill failed: exit=%d stdout=%s stderr=%s", real.exitCode, real.stdout, real.stderr)
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Success                 bool   `json:"success"`
			VerificationCompletedAt string `json:"verification_completed_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(real.stdout), &envelope); err != nil {
		t.Fatalf("parse live drill: %v\n%s", err, real.stdout)
	}
	if !envelope.OK || !envelope.Data.Success || envelope.Data.VerificationCompletedAt == "" {
		t.Fatalf("live drill result missing success/verification_completed_at: %s", real.stdout)
	}
	if _, err := time.Parse(time.RFC3339Nano, envelope.Data.VerificationCompletedAt); err != nil {
		t.Fatalf("live verification_completed_at is not RFC3339Nano: %q: %v", envelope.Data.VerificationCompletedAt, err)
	}
	events := readTrace(t, h)
	stop, start := quiesceWindow(t, events)
	assertEventsBeforeStart(t, events, stop, start, isRestoreEvent, "restore")
	assertEventsBeforeStart(t, events, stop, start, isVerifyEvent, "verify")
}
