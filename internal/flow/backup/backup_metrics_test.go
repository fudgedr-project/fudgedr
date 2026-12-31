package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/metrics"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: OPS-027
func TestBackupAttemptSampleAggregatesCommittedRunBytes(t *testing.T) {
	t.Parallel()
	startedAt := time.Unix(1700000000, 0).UTC()
	finishedAt := time.Unix(1700000010, 0).UTC()
	record := &s3store.RunRecord{
		Status: s3store.RunStatusCommitted,
		Components: []s3store.ComponentRecord{
			{Name: "db", UncompressedBytes: new(int64(1000))},
			{Name: "db-zero", UncompressedBytes: new(int64(0)), Manifest: &s3store.VerificationManifest{TotalBytes: 250}},
			{Name: "volume", Manifest: &s3store.VerificationManifest{TotalBytes: 300}},
			{Name: "nil-bytes", UncompressedBytes: new(int64(-5)), Manifest: &s3store.VerificationManifest{TotalBytes: 40}},
			{Name: "empty"},
			{Name: "negative-manifest", Manifest: &s3store.VerificationManifest{TotalBytes: -10}},
		},
	}
	sample := backupAttemptSample(startedAt, finishedAt, &BackupResult{Status: s3store.RunStatusCommitted, Record: record}, nil)
	if !sample.Success {
		t.Fatal("success = false, want true")
	}
	if !sample.Timestamp.Equal(finishedAt) {
		t.Fatalf("timestamp = %v, want %v", sample.Timestamp, finishedAt)
	}
	if sample.Duration != 10*time.Second {
		t.Fatalf("duration = %v, want 10s", sample.Duration)
	}
	if sample.RunBytes != 1590 {
		t.Fatalf("run bytes = %d, want 1590", sample.RunBytes)
	}
}

// Spec: OPS-027
func TestBackupAttemptSampleFailureAndNoRecord(t *testing.T) {
	t.Parallel()
	startedAt := time.Unix(1700000000, 0).UTC()
	finishedAt := time.Unix(1700000002, 500000000).UTC()
	failedRecord := &s3store.RunRecord{
		Status:     s3store.RunStatusFailed,
		Components: []s3store.ComponentRecord{{Name: "db", UncompressedBytes: new(int64(999))}},
	}
	cases := []struct {
		name    string
		result  *BackupResult
		retErr  error
		success bool
		bytes   int64
	}{
		{name: "nil result", result: nil, retErr: errors.New("boom")},
		{name: "failed result", result: &BackupResult{Status: s3store.RunStatusFailed}, retErr: errors.New("boom")},
		{name: "failed record", result: &BackupResult{Status: s3store.RunStatusFailed, Record: failedRecord}, retErr: errors.New("boom")},
		{name: "committed status with error", result: &BackupResult{Status: s3store.RunStatusCommitted}, retErr: errors.New("finalize failed")},
		{name: "committed without record", result: &BackupResult{Status: s3store.RunStatusCommitted}, retErr: nil, success: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sample := backupAttemptSample(startedAt, finishedAt, tc.result, tc.retErr)
			if sample.Success != tc.success {
				t.Fatalf("success = %v, want %v", sample.Success, tc.success)
			}
			if sample.RunBytes != tc.bytes {
				t.Fatalf("run bytes = %d, want %d", sample.RunBytes, tc.bytes)
			}
			if sample.Duration != 2500*time.Millisecond {
				t.Fatalf("duration = %v, want 2.5s", sample.Duration)
			}
		})
	}
}

// Spec: OPS-027
func TestRunBackupWritesMetricsOnFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "fudge.prom")
	rt := &Runtime{
		Config: &config.Config{Metrics: config.MetricsConfig{Textfile: path}},
		Restic: &resticx.Client{},
	}
	result, err := RunBackup(context.Background(), rt, BackupOptions{RunID: "run-metrics"})
	if err == nil {
		t.Fatal("RunBackup succeeded without coordinator identity")
	}
	if result != nil {
		t.Fatalf("result = %+v, want nil", result)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read metrics textfile: %v", readErr)
	}
	content := string(data)
	for _, want := range []string{
		"fudge_backup_last_attempt_success 0\n",
		"fudge_backup_last_run_bytes 0\n",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("metrics content missing %q: %q", want, content)
		}
	}

	blocked := filepath.Join(dir, "blocked.prom")
	if mkdirErr := os.Mkdir(blocked, 0o755); mkdirErr != nil {
		t.Fatalf("mkdir blocked target: %v", mkdirErr)
	}
	rt.Config.Metrics.Textfile = blocked
	if _, err := RunBackup(context.Background(), rt, BackupOptions{RunID: "run-metrics"}); err == nil {
		t.Fatal("RunBackup succeeded without coordinator identity")
	}
	entries, readDirErr := os.ReadDir(dir)
	if readDirErr != nil {
		t.Fatalf("read dir: %v", readDirErr)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".fudge-metrics-") {
			t.Fatalf("temp file left behind after metrics failure: %s", entry.Name())
		}
	}
}

// Spec: OPS-027
func TestWriteBackupAttemptMetricsWarningDoesNotChangeOutcome(t *testing.T) {
	t.Parallel()
	rt := &Runtime{Config: &config.Config{Metrics: config.MetricsConfig{Textfile: "/tmp/fudge-test.prom"}}}
	startedAt := time.Now().UTC().Add(-time.Second)
	result := &BackupResult{RunID: "run-1", Status: s3store.RunStatusCommitted}
	retErr := errors.New("backup failed")
	writeErr := errors.New("disk full")
	var logged []string
	writeBackupAttemptMetrics(rt, startedAt, result, retErr,
		func(string, metrics.BackupSample) error { return writeErr },
		func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
	if len(logged) != 1 {
		t.Fatalf("log lines = %d, want 1: %v", len(logged), logged)
	}
	want := "warning: write metrics textfile /tmp/fudge-test.prom: disk full"
	if logged[0] != want {
		t.Fatalf("warning = %q, want %q", logged[0], want)
	}
	if result.Status != s3store.RunStatusCommitted || result.Warning != "" {
		t.Fatalf("result mutated on metrics failure: %+v", result)
	}
	if retErr != writeErr && retErr.Error() != "backup failed" {
		t.Fatalf("error mutated on metrics failure: %v", retErr)
	}
}

// Spec: OPS-027
func TestWriteBackupAttemptMetricsPassesSampleAndHonorsEmptyPath(t *testing.T) {
	t.Parallel()
	var gotPath string
	var gotSample metrics.BackupSample
	logged := false
	rt := &Runtime{Config: &config.Config{Metrics: config.MetricsConfig{Textfile: "/tmp/fudge-ok.prom"}}}
	record := &s3store.RunRecord{
		Status:     s3store.RunStatusCommitted,
		Components: []s3store.ComponentRecord{{Name: "db", UncompressedBytes: new(int64(77))}},
	}
	writeBackupAttemptMetrics(rt, time.Now().UTC().Add(-time.Second),
		&BackupResult{Status: s3store.RunStatusCommitted, Record: record}, nil,
		func(path string, sample metrics.BackupSample) error { gotPath, gotSample = path, sample; return nil },
		func(string, ...any) { logged = true })
	if gotPath != "/tmp/fudge-ok.prom" {
		t.Fatalf("path = %q", gotPath)
	}
	if !gotSample.Success || gotSample.RunBytes != 77 {
		t.Fatalf("sample = %+v", gotSample)
	}
	if logged {
		t.Fatal("unexpected warning on successful metrics write")
	}

	called := false
	rt.Config.Metrics.Textfile = ""
	writeBackupAttemptMetrics(rt, time.Now().UTC(), &BackupResult{}, nil,
		func(string, metrics.BackupSample) error { called = true; return nil },
		func(format string, args ...any) { t.Fatalf("unexpected log: "+format, args...) })
	if called {
		t.Fatal("writer called with empty textfile path")
	}
}
