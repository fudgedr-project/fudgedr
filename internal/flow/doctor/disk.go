package doctor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

const (
	// DefaultCoordinatorCacheDir is the default coordinator restic cache path.
	DefaultCoordinatorCacheDir = "/var/lib/fudge/cache"
	// DefaultScratchRoot is the default scratch root on coordinator, peers, and drill hosts.
	DefaultScratchRoot = "/var/lib/fudge/scratch"
	// DefaultSpoolDir is the default driver spool root on hosts.
	DefaultSpoolDir = "/var/lib/fudge/spool"
	// DiskHeadroomWarnBytes is the doctor warning threshold for free disk space.
	DiskHeadroomWarnBytes int64 = 2 << 30
	// DiskHeadroomFailBytes is the doctor failure and preflight hard threshold for free disk space.
	DiskHeadroomFailBytes int64 = 1 << 30
)

func localDiskFreeBytes(path string) (int64, error) {
	probe := filepath.Clean(path)
	for {
		var stat syscall.Statfs_t
		err := syscall.Statfs(probe, &stat)
		if err == nil {
			return int64(stat.Bavail) * int64(stat.Bsize), nil
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return 0, fmt.Errorf("statfs %s: %w", path, err)
		}
		if os.IsNotExist(err) {
			probe = parent
			continue
		}
		return 0, fmt.Errorf("statfs %s: %w", probe, err)
	}
}

func (d *DoctorRunner) diskFree(path string) (int64, error) {
	if d.diskFreeFunc != nil {
		return d.diskFreeFunc(path)
	}
	return localDiskFreeBytes(path)
}

func diskFreeCommand(path string) string {
	return fmt.Sprintf(`p=%s; while [ ! -e "$p" ] && [ "$p" != "/" ]; do p=$(dirname "$p"); done; df -Pk -- "$p" | awk 'NR==2 {print $4}'`, sshx.ShellQuote(path))
}

func parseDiskFreeKiB(stdout string) (int64, error) {
	fields := strings.Fields(stdout)
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty df output")
	}
	kib, err := strconv.ParseInt(fields[len(fields)-1], 10, 64)
	if err != nil || kib < 0 {
		return 0, fmt.Errorf("invalid df available KiB %q", fields[len(fields)-1])
	}
	return kib * 1024, nil
}

func (d *DoctorRunner) probeRemoteDiskFree(ctx context.Context, target sshx.Target, path string) (int64, error) {
	result, err := d.RT.SSH.Run(ctx, target, diskFreeCommand(path), nil)
	if err != nil {
		return 0, fmt.Errorf("probe %s: %w", path, err)
	}
	if result.ExitCode != 0 {
		return 0, fmt.Errorf("probe %s failed (exit %d): %s", path, result.ExitCode, strings.TrimSpace(result.Stderr))
	}
	free, err := parseDiskFreeKiB(result.Stdout)
	if err != nil {
		return 0, fmt.Errorf("probe %s: %w", path, err)
	}
	return free, nil
}

func (d *DoctorRunner) reportDiskResult(name, description string, free int64, probeErr error) {
	if probeErr != nil {
		d.Fail(name, fmt.Sprintf("%s disk headroom check failed: %v", description, probeErr))
		return
	}
	message := fmt.Sprintf("%s has %.2f GiB free (warning below %.0f GiB, failure below %.0f GiB)",
		description, float64(free)/(1<<30), float64(DiskHeadroomWarnBytes)/(1<<30), float64(DiskHeadroomFailBytes)/(1<<30))
	switch {
	case free < DiskHeadroomFailBytes:
		d.Fail(name, message)
	case free < DiskHeadroomWarnBytes:
		d.warn(name, message)
	default:
		d.ok(name, message)
	}
}

// CheckDiskHeadroom verifies free disk headroom for coordinator cache, peer
// scratch/spool roots, and the drill host scratch/spool roots without mutating hosts.
func (d *DoctorRunner) CheckDiskHeadroom(ctx context.Context) {
	if d.RT == nil || d.RT.Config == nil {
		return
	}
	d.checkCoordinatorCacheDisk()
	d.checkDrillHostDisk(ctx)
	if d.RT.Config.Drill.LiveTarget {
		return
	}
	d.checkPeerDisks(ctx)
}

func (d *DoctorRunner) checkCoordinatorCacheDisk() {
	cacheDir := strings.TrimSpace(os.Getenv("FUDGE_RESTIC_CACHE_DIR"))
	if cacheDir == "" {
		cacheDir = DefaultCoordinatorCacheDir
	}
	free, err := d.diskFree(cacheDir)
	d.reportDiskResult("disk-coordinator-cache", "coordinator restic cache "+cacheDir, free, err)
}

func (d *DoctorRunner) checkDrillHostDisk(ctx context.Context) {
	if d.RT.Config.Drill.LiveTarget {
		d.Info("disk-drill", "skipped for live-target runtime: drill host is managed from the source environment")
		return
	}
	if strings.TrimSpace(d.RT.Config.Drill.Host) == "" {
		if d.RT.Config.Drill.OfflineEvery == "off" {
			d.Info("disk-drill", "offline drills disabled; [drill].host not configured")
		} else {
			d.Fail("disk-drill", "[drill].host is not configured")
		}
		return
	}
	d.checkRemoteHostDisk(ctx, "disk-drill", "drill host", d.RT.Config.Drill.Host, d.RT.Config.Drill.HostKey, []string{DefaultScratchRoot, DefaultSpoolDir})
}

func (d *DoctorRunner) checkPeerDisks(ctx context.Context) {
	for _, peer := range d.RT.Config.PeerHosts() {
		host := d.RT.Config.Hosts[peer]
		if strings.TrimSpace(host.SSH) == "" {
			d.Fail("disk-peer-"+peer, fmt.Sprintf("peer %s SSH target is not configured", peer))
			continue
		}
		d.checkRemoteHostDisk(ctx, "disk-peer-"+peer, "peer "+peer, host.SSH, host.HostKey, []string{DefaultScratchRoot, DefaultSpoolDir})
	}
}

func (d *DoctorRunner) checkRemoteHostDisk(ctx context.Context, name, description, sshTarget, hostKey string, paths []string) {
	target, err := d.RT.ResolveOperatorTarget(ctx, sshTarget, hostKey)
	if err != nil {
		d.Fail(name, fmt.Sprintf("%s SSH target unavailable: %v", description, err))
		return
	}
	d.checkRemotePaths(name, description, paths, func(path string) (int64, error) {
		return d.probeRemoteDiskFree(ctx, target, path)
	})
}

func (d *DoctorRunner) checkRemotePaths(name, description string, paths []string, probe func(string) (int64, error)) {
	worstStatus := "ok"
	messages := []string{}
	for _, path := range paths {
		free, err := probe(path)
		if err != nil {
			d.Fail(name, fmt.Sprintf("%s %s disk headroom check failed: %v", description, path, err))
			return
		}
		messages = append(messages, fmt.Sprintf("%s has %.2f GiB free", path, float64(free)/(1<<30)))
		switch {
		case free < DiskHeadroomFailBytes:
			worstStatus = "failure"
		case free < DiskHeadroomWarnBytes && worstStatus == "ok":
			worstStatus = "warning"
		}
	}
	message := fmt.Sprintf("%s: %s (warning below %.0f GiB, failure below %.0f GiB)",
		description, strings.Join(messages, "; "), float64(DiskHeadroomWarnBytes)/(1<<30), float64(DiskHeadroomFailBytes)/(1<<30))
	switch worstStatus {
	case "failure":
		d.Fail(name, message)
	case "warning":
		d.warn(name, message)
	default:
		d.ok(name, message)
	}
}
