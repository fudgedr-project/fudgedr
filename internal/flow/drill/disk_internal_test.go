package drill

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

// Spec: OPS-028
func TestRunOfflineDrillFailsClosedOnLowDiskBeforeMutation(t *testing.T) {
	fake, store := newOfflineTestStore(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runID := "20260101T000000Z-aaaaaa"
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, offlineTestRecord(runID)); err != nil {
		t.Fatal(err)
	}
	scratchRoot := t.TempDir()
	original := diskFreeBytesFunc
	t.Cleanup(func() { diskFreeBytesFunc = original })
	diskFreeBytesFunc = func(path string) (int64, error) {
		if path == scratchRoot {
			return drillDiskHeadroomFailBytes - 1, nil
		}
		return drillDiskHeadroomFailBytes * 4, nil
	}
	rt := offlineTestRuntime(store, publicKey, privateKey)
	_, err = RunOfflineDrill(context.Background(), rt, OfflineDrillOptions{RunID: runID, ScratchRoot: scratchRoot})
	if err == nil || !strings.Contains(err.Error(), "insufficient disk headroom") {
		t.Fatalf("low disk offline drill error = %v", err)
	}
	entries, readErr := os.ReadDir(scratchRoot)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("low disk drill mutated scratch root: %v", entries)
	}
	_ = fake
}

// Spec: OPS-028
func TestOfflineDrillDryRunSkipsDiskPreflight(t *testing.T) {
	_, store := newOfflineTestStore(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runID := "20260101T000000Z-bbbbbb"
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, offlineTestRecord(runID)); err != nil {
		t.Fatal(err)
	}
	original := diskFreeBytesFunc
	t.Cleanup(func() { diskFreeBytesFunc = original })
	probed := false
	diskFreeBytesFunc = func(string) (int64, error) {
		probed = true
		return 0, errors.New("statfs unavailable")
	}
	rt := offlineTestRuntime(store, publicKey, privateKey)
	result, err := RunOfflineDrill(context.Background(), rt, OfflineDrillOptions{RunID: runID, DryRun: true, ScratchRoot: t.TempDir()})
	if err != nil || result == nil || !result.Success {
		t.Fatalf("dry-run = result %+v err %v", result, err)
	}
	if probed {
		t.Fatal("dry-run performed disk preflight probe")
	}
}

// Spec: OPS-028
func TestCheckDrillDiskHeadroomProbeFailuresAndCache(t *testing.T) {
	original := diskFreeBytesFunc
	t.Cleanup(func() { diskFreeBytesFunc = original })
	diskFreeBytesFunc = func(path string) (int64, error) {
		return 0, errors.New("statfs denied")
	}
	if err := checkDrillDiskHeadroom(context.Background(), nil, "/tmp/scratch", false, false); err == nil || !strings.Contains(err.Error(), "probe") {
		t.Fatalf("probe failure error = %v", err)
	}
	t.Setenv("FUDGE_RESTIC_CACHE_DIR", "/custom/cache")
	diskFreeBytesFunc = func(path string) (int64, error) {
		if path == "/custom/cache" {
			return drillDiskHeadroomFailBytes - 1, nil
		}
		return drillDiskHeadroomFailBytes * 4, nil
	}
	err := checkDrillDiskHeadroom(context.Background(), nil, "/tmp/scratch", true, false)
	if err == nil || !strings.Contains(err.Error(), "/custom/cache") {
		t.Fatalf("cache low disk error = %v", err)
	}
}

// Spec: OPS-028
func TestRemoteDiskFreeBytesParsesAndFails(t *testing.T) {
	rt := &Runtime{SSH: &sshx.Runner{RunFunc: func(_ context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
		if !strings.Contains(command, "df -Pk") {
			t.Fatalf("unexpected remote command %q", command)
		}
		return sshx.Result{ExitCode: 0, Stdout: "2048\n"}, nil
	}}}
	free, err := remoteDiskFreeBytes(context.Background(), rt, sshx.Target{}, "/var/lib/fudge/scratch")
	if err != nil || free != 2048*1024 {
		t.Fatalf("remote free = %d err=%v", free, err)
	}
	failing := &Runtime{SSH: &sshx.Runner{RunFunc: func(context.Context, sshx.Target, string, []byte, io.Writer, io.Writer) (sshx.Result, error) {
		return sshx.Result{ExitCode: 1, Stderr: "df failed"}, nil
	}}}
	if _, err := remoteDiskFreeBytes(context.Background(), failing, sshx.Target{}, "/var/lib/fudge/scratch"); err == nil || !strings.Contains(err.Error(), "df failed") {
		t.Fatalf("remote df failure error = %v", err)
	}
	empty := &Runtime{SSH: &sshx.Runner{RunFunc: func(context.Context, sshx.Target, string, []byte, io.Writer, io.Writer) (sshx.Result, error) {
		return sshx.Result{ExitCode: 0, Stdout: ""}, nil
	}}}
	if _, err := remoteDiskFreeBytes(context.Background(), empty, sshx.Target{}, "/var/lib/fudge/scratch"); err == nil || !strings.Contains(err.Error(), "empty df") {
		t.Fatalf("remote empty df error = %v", err)
	}
}
