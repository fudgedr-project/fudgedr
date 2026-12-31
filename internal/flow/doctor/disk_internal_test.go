package doctor

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

// Spec: OPS-028
func TestCheckDiskHeadroomCoordinatorThresholdsAndProbeFailure(t *testing.T) {
	cases := []struct {
		name       string
		free       int64
		probeErr   error
		wantStatus string
	}{
		{name: "ok", free: DiskHeadroomWarnBytes, wantStatus: "ok"},
		{name: "warning", free: DiskHeadroomFailBytes, wantStatus: "warning"},
		{name: "failure", free: DiskHeadroomFailBytes - 1, wantStatus: "failure"},
		{name: "probe error", probeErr: errors.New("statfs denied"), wantStatus: "failure"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &Runtime{Config: &config.Config{Drill: config.DrillConfig{LiveTarget: true}}}
			runner := &DoctorRunner{
				RT:     rt,
				Result: &DoctorResult{OK: true},
				diskFreeFunc: func(string) (int64, error) {
					return tc.free, tc.probeErr
				},
			}
			runner.CheckDiskHeadroom(context.Background())
			status, message := doctorCheckStatus(runner.Result, "disk-coordinator-cache")
			if status != tc.wantStatus {
				t.Fatalf("status = %q %q, want %q", status, message, tc.wantStatus)
			}
			if tc.wantStatus != "ok" && len(runner.Result.Checks) == 0 || tc.wantStatus != "ok" && runner.Result.Checks[0].Remediation == "" {
				t.Fatalf("missing disk remediation: %+v", runner.Result.Checks)
			}
		})
	}
}

// Spec: OPS-028
func TestCheckDiskHeadroomDrillHostLowSpaceAndProbeFailure(t *testing.T) {
	rt := &Runtime{
		Config: &config.Config{Drill: config.DrillConfig{Host: "root@drill"}},
		SSH: &sshx.Runner{RunFunc: func(_ context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
			if strings.Contains(command, "id -u") {
				return sshx.Result{ExitCode: 0, Stdout: "0"}, nil
			}
			if strings.Contains(command, "df -Pk") {
				return sshx.Result{ExitCode: 0, Stdout: "1024\n"}, nil
			}
			return sshx.Result{ExitCode: 0}, nil
		}},
	}
	runner := &DoctorRunner{
		RT:           rt,
		Result:       &DoctorResult{OK: true},
		diskFreeFunc: func(string) (int64, error) { return DiskHeadroomWarnBytes, nil },
	}
	runner.CheckDiskHeadroom(context.Background())
	status, message := doctorCheckStatus(runner.Result, "disk-drill")
	if status != "failure" || !strings.Contains(message, "insufficient") && !strings.Contains(message, "0.00 GiB") {
		t.Fatalf("disk-drill low space = %q %q", status, message)
	}

	failingRT := &Runtime{
		Config: &config.Config{Drill: config.DrillConfig{Host: "root@drill"}},
		SSH: &sshx.Runner{RunFunc: func(_ context.Context, _ sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
			if strings.Contains(command, "id -u") {
				return sshx.Result{ExitCode: 0, Stdout: "0"}, nil
			}
			if strings.Contains(command, "df -Pk") {
				return sshx.Result{ExitCode: 1, Stderr: "df failed"}, nil
			}
			return sshx.Result{ExitCode: 0}, nil
		}},
	}
	failing := &DoctorRunner{
		RT:           failingRT,
		Result:       &DoctorResult{OK: true},
		diskFreeFunc: func(string) (int64, error) { return DiskHeadroomWarnBytes, nil },
	}
	failing.CheckDiskHeadroom(context.Background())
	status, message = doctorCheckStatus(failing.Result, "disk-drill")
	if status != "failure" || !strings.Contains(message, "disk headroom check failed") {
		t.Fatalf("disk-drill probe failure = %q %q", status, message)
	}
}

// Spec: OPS-027
func TestDoctorWriteMetricsFailureDoesNotChangeResult(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "blocked.prom")
	if err := os.Mkdir(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &DoctorRunner{
		RT:     &Runtime{Config: &config.Config{Metrics: config.MetricsConfig{Textfile: blocked}}},
		Result: &DoctorResult{OK: true},
	}
	runner.writeMetrics()
	if !runner.Result.OK {
		t.Fatal("doctor result changed on metrics write failure")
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

// Spec: OPS-028
func TestCheckDiskHeadroomPeerUsesOperatorSSHProbe(t *testing.T) {
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Coordinator: "coord"},
			Hosts: map[string]config.HostConfig{
				"coord": {SSH: "root@coord"},
				"peer":  {SSH: "root@peer"},
			},
			Drill: config.DrillConfig{OfflineEvery: "off"},
		},
		SSH: &sshx.Runner{RunFunc: func(_ context.Context, target sshx.Target, command string, _ []byte, _, _ io.Writer) (sshx.Result, error) {
			if target.SSH != "root@peer" {
				t.Fatalf("disk-peer probe used unexpected SSH target %q for command %q", target.SSH, command)
			}
			if strings.Contains(command, "id -u") {
				return sshx.Result{ExitCode: 0, Stdout: "0"}, nil
			}
			if strings.Contains(command, "df -Pk") {
				return sshx.Result{ExitCode: 0, Stdout: "1024\n"}, nil
			}
			t.Fatalf("unexpected peer probe command %q", command)
			return sshx.Result{}, nil
		}},
	}
	runner := &DoctorRunner{
		RT:           rt,
		Result:       &DoctorResult{OK: true},
		diskFreeFunc: func(string) (int64, error) { return DiskHeadroomWarnBytes, nil },
	}
	runner.CheckDiskHeadroom(context.Background())
	status, message := doctorCheckStatus(runner.Result, "disk-peer-peer")
	if status != "failure" || !strings.Contains(message, "/var/lib/fudge/scratch") || !strings.Contains(message, "0.00 GiB") {
		t.Fatalf("disk-peer-peer = %q %q", status, message)
	}
}

func doctorCheckStatus(result *DoctorResult, name string) (string, string) {
	for _, check := range result.Checks {
		if check.Name == name {
			return check.Status, check.Message
		}
	}
	return "", ""
}
