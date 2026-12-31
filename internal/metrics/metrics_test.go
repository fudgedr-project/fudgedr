package metrics_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/metrics"
)

// Spec: OPS-027
func TestWriteBackupTextfileWritesPrometheusGauges(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "fudge.prom")
	sample := metrics.BackupSample{
		Timestamp: time.Unix(1700000000, 500000000).UTC(),
		Success:   true,
		Duration:  1500 * time.Millisecond,
		RunBytes:  4096,
	}
	if err := metrics.WriteBackupTextfile(path, sample); err != nil {
		t.Fatalf("WriteBackupTextfile failed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read textfile: %v", err)
	}
	content := string(data)
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(content), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("malformed metric line %q", line)
		}
		values[fields[0]] = fields[1]
	}
	want := map[string]string{
		"fudge_backup_last_attempt_timestamp_seconds": "1700000000.5",
		"fudge_backup_last_attempt_success":           "1",
		"fudge_backup_last_attempt_duration_seconds":  "1.5",
		"fudge_backup_last_run_bytes":                 "4096",
	}
	for name, expected := range want {
		if values[name] != expected {
			t.Fatalf("%s = %q, want %q (content=%q)", name, values[name], expected, content)
		}
		if !strings.Contains(content, "# HELP "+name+" ") {
			t.Fatalf("missing HELP line for %s: %q", name, content)
		}
		if !strings.Contains(content, "# TYPE "+name+" gauge\n") {
			t.Fatalf("missing TYPE line for %s: %q", name, content)
		}
	}
	if _, err := strconv.ParseFloat(values["fudge_backup_last_attempt_timestamp_seconds"], 64); err != nil {
		t.Fatalf("timestamp not numeric: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat textfile: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("textfile mode = %o, want 644", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "fudge.prom" {
		t.Fatalf("unexpected files after atomic write: %v", entries)
	}
}

// Spec: OPS-027
func TestWriteBackupTextfileFailureSampleAndCleanup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "fudge.prom")
	sample := metrics.BackupSample{
		Timestamp: time.Unix(1700000001, 0).UTC(),
		Success:   false,
		Duration:  250 * time.Millisecond,
		RunBytes:  0,
	}
	if err := metrics.WriteBackupTextfile(path, sample); err != nil {
		t.Fatalf("WriteBackupTextfile failed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read textfile: %v", err)
	}
	content := string(data)
	for _, want := range []string{
		"fudge_backup_last_attempt_timestamp_seconds 1700000001\n",
		"fudge_backup_last_attempt_success 0\n",
		"fudge_backup_last_attempt_duration_seconds 0.25\n",
		"fudge_backup_last_run_bytes 0\n",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("content missing %q: %q", want, content)
		}
	}

	targetDir := filepath.Join(dir, "blocked.prom")
	if err := os.Mkdir(targetDir, 0o755); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	if err := metrics.WriteBackupTextfile(targetDir, sample); err == nil {
		t.Fatal("WriteBackupTextfile succeeded with directory target")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".fudge-metrics-") {
			t.Fatalf("temp file left behind: %s", entry.Name())
		}
	}
	if err := metrics.WriteBackupTextfile("", sample); err == nil {
		t.Fatal("WriteBackupTextfile accepted empty path")
	}
}

// Spec: OPS-027
func TestWriteOperationTextfileMergesPreservingUnrelatedAndOtherOperations(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "fudge.prom")
	if err := os.WriteFile(path, []byte("# HELP custom_gauge Custom gauge.\n# TYPE custom_gauge gauge\ncustom_gauge 7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := metrics.WriteBackupTextfile(path, metrics.BackupSample{
		Timestamp: time.Unix(1700000000, 0).UTC(), Success: true, Duration: time.Second, RunBytes: 10,
	}); err != nil {
		t.Fatal(err)
	}
	if err := metrics.WriteOperationTextfile(path, metrics.OperationSample{
		Operation: "restore", Timestamp: time.Unix(1700000100, 0).UTC(), Success: true, Duration: 2 * time.Second,
	}); err != nil {
		t.Fatal(err)
	}
	if err := metrics.WriteOperationTextfile(path, metrics.OperationSample{
		Operation: "prune", Timestamp: time.Unix(1700000200, 0).UTC(), Success: false, Duration: 500 * time.Millisecond,
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	values := parseMetricValues(t, content)
	want := map[string]string{
		"custom_gauge":                      "7",
		"fudge_backup_last_attempt_success": "1",
		`fudge_operation_last_attempt_success{operation="restore"}`:          "1",
		`fudge_operation_last_attempt_duration_seconds{operation="restore"}`: "2",
		`fudge_operation_last_attempt_success{operation="prune"}`:            "0",
		`fudge_operation_last_attempt_timestamp_seconds{operation="prune"}`:  "1700000200",
	}
	for name, expected := range want {
		if values[name] != expected {
			t.Fatalf("%s = %q, want %q (content=%q)", name, values[name], expected, content)
		}
	}
	if strings.Count(content, "# HELP fudge_operation_last_attempt_success ") != 1 {
		t.Fatalf("duplicate operation HELP lines: %q", content)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "fudge.prom" {
		t.Fatalf("unexpected files after merged writes: %v", entries)
	}
}

// Spec: OPS-027
func TestWriteStateTextfileWritesGaugesAndNeverSemantics(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "fudge.prom")
	offline := 30 * time.Second
	if err := metrics.WriteStateTextfile(path, metrics.StateSample{
		LeasePresent: true, LeaseAge: 90 * time.Second, StaleQuiesce: true, OfflineDrillAge: &offline,
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values := parseMetricValues(t, string(data))
	want := map[string]string{
		"fudge_lease_age_seconds":                              "90",
		"fudge_quiesce_stale_state":                            "1",
		`fudge_drill_last_success_age_seconds{kind="offline"}`: "30",
		`fudge_drill_last_success_age_seconds{kind="live"}`:    "-1",
	}
	for name, expected := range want {
		if values[name] != expected {
			t.Fatalf("%s = %q, want %q", name, values[name], expected)
		}
	}
	if err := metrics.WriteStateTextfile(path, metrics.StateSample{}); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values = parseMetricValues(t, string(data))
	for name, expected := range map[string]string{
		"fudge_lease_age_seconds":                              "-1",
		"fudge_quiesce_stale_state":                            "0",
		`fudge_drill_last_success_age_seconds{kind="offline"}`: "-1",
		`fudge_drill_last_success_age_seconds{kind="live"}`:    "-1",
	} {
		if values[name] != expected {
			t.Fatalf("absent %s = %q, want %q", name, values[name], expected)
		}
	}
}

// Spec: OPS-027
func TestWriteOperationTextfileRejectsEmptyLabelAndCleansTemp(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "fudge.prom")
	if err := metrics.WriteOperationTextfile(path, metrics.OperationSample{}); err == nil {
		t.Fatal("WriteOperationTextfile accepted empty operation")
	}
	blocked := filepath.Join(dir, "blocked.prom")
	if err := os.Mkdir(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := metrics.WriteOperationTextfile(blocked, metrics.OperationSample{Operation: "restore", Timestamp: time.Unix(1700000000, 0).UTC()}); err == nil {
		t.Fatal("WriteOperationTextfile succeeded with directory target")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".fudge-metrics-") {
			t.Fatalf("temp file left behind: %s", entry.Name())
		}
	}
}

func parseMetricValues(t *testing.T, content string) map[string]string {
	t.Helper()
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(content), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("malformed metric line %q", line)
		}
		values[fields[0]] = fields[1]
	}
	return values
}
