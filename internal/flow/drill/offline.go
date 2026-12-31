package drill

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"golang.org/x/sys/unix"
)

// OfflineDrillOptions controls offline drill mode on the drill host.
type OfflineDrillOptions struct {
	RunID       string
	DryRun      bool
	ScratchRoot string
}

// OfflineDrillPlan is the read-only drill plan.
type OfflineDrillPlan struct {
	RunID      string                 `json:"run_id"`
	Components []OfflineDrillPlanItem `json:"components"`
}

type OfflineDrillPlanItem struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	SnapshotID string `json:"snapshot_id"`
	Scratch    string `json:"scratch"`
	Check      string `json:"check"`
}

// OfflineDrillResult is the offline drill result.
type OfflineDrillResult struct {
	RunID        string                `json:"run_id"`
	Success      bool                  `json:"success"`
	DryRun       bool                  `json:"dry_run,omitempty"`
	Plan         *OfflineDrillPlan     `json:"plan,omitempty"`
	Checks       []s3store.CheckResult `json:"checks,omitempty"`
	Verification s3store.Verification  `json:"verification"`
	Error        string                `json:"error,omitempty"`
}

const staleDrillAge = 24 * time.Hour

func offlineScratchRoot(configured string) string {
	if configured == "" {
		configured = drillDefaultScratchRoot
	}
	return filepath.Clean(configured)
}

const (
	drillDiskHeadroomFailBytes int64 = 1 << 30
	drillDefaultScratchRoot          = "/var/lib/fudge/scratch"
	drillDefaultSpoolDir             = "/var/lib/fudge/spool"
	drillDefaultCacheDir             = "/var/lib/fudge/cache"
)

var diskFreeBytesFunc = localDiskFreeBytes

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

func checkDrillDiskHeadroom(ctx context.Context, rt *Runtime, scratchRoot string, includeCoordinatorCache, includePeers bool) error {
	paths := []string{scratchRoot, drillSpoolRoot(rt)}
	if includeCoordinatorCache {
		paths = append([]string{drillCacheDir()}, paths...)
	}
	for _, path := range paths {
		free, err := diskFreeBytesFunc(path)
		if err != nil {
			return fmt.Errorf("drill disk preflight failed: probe %s: %w", path, err)
		}
		if free < drillDiskHeadroomFailBytes {
			return fmt.Errorf("drill disk preflight failed: insufficient disk headroom on %s: %.2f GiB free, required %.2f GiB; free disk space and retry",
				path, float64(free)/(1<<30), float64(drillDiskHeadroomFailBytes)/(1<<30))
		}
	}
	if !includePeers || rt == nil || rt.Config == nil || rt.UC == nil {
		return nil
	}
	for _, peer := range rt.Config.PeerHosts() {
		target, err := rt.PeerSSHTarget(ctx, peer)
		if err != nil {
			return fmt.Errorf("drill disk preflight failed: peer %s SSH target: %w", peer, err)
		}
		for _, path := range []string{drillDefaultScratchRoot, drillDefaultSpoolDir} {
			free, err := remoteDiskFreeBytes(ctx, rt, target, path)
			if err != nil {
				return fmt.Errorf("drill disk preflight failed: peer %s %s: %w", peer, path, err)
			}
			if free < drillDiskHeadroomFailBytes {
				return fmt.Errorf("drill disk preflight failed: insufficient disk headroom on peer %s %s: %.2f GiB free, required %.2f GiB; free disk space and retry",
					peer, path, float64(free)/(1<<30), float64(drillDiskHeadroomFailBytes)/(1<<30))
			}
		}
	}
	return nil
}

func drillSpoolRoot(rt *Runtime) string {
	if root := strings.TrimSpace(os.Getenv("FUDGE_SPOOL_DIR")); root != "" {
		return root
	}
	if rt != nil && strings.TrimSpace(rt.ScratchDir) != "" {
		return rt.ScratchDir
	}
	return drillDefaultSpoolDir
}

func drillCacheDir() string {
	if dir := strings.TrimSpace(os.Getenv("FUDGE_RESTIC_CACHE_DIR")); dir != "" {
		return dir
	}
	return drillDefaultCacheDir
}

func drillScratchRootFromEnv() string {
	if root := strings.TrimSpace(os.Getenv("FUDGE_SCRATCH_ROOT")); root != "" {
		return root
	}
	return drillDefaultScratchRoot
}

func remoteDiskFreeBytes(ctx context.Context, rt *Runtime, target sshx.Target, path string) (int64, error) {
	command := fmt.Sprintf(`p=%s; while [ ! -e "$p" ] && [ "$p" != "/" ]; do p=$(dirname "$p"); done; df -Pk -- "$p" | awk 'NR==2 {print $4}'`, sshx.ShellQuote(path))
	result, err := rt.SSH.Run(ctx, target, command, nil)
	if err != nil {
		return 0, err
	}
	if result.ExitCode != 0 {
		return 0, fmt.Errorf("df failed (exit %d): %s", result.ExitCode, strings.TrimSpace(result.Stderr))
	}
	fields := strings.Fields(result.Stdout)
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty df output")
	}
	kib, err := strconv.ParseInt(fields[len(fields)-1], 10, 64)
	if err != nil || kib < 0 {
		return 0, fmt.Errorf("invalid df available KiB %q", fields[len(fields)-1])
	}
	return kib * 1024, nil
}

type DrillOwnerMarker struct {
	Owner      string `json:"owner"`
	Invocation string `json:"invocation"`
	Created    string `json:"created"`
}

// RunOfflineDrill restores a committed run into scratch resources on the drill host.
func RunOfflineDrill(ctx context.Context, rt *Runtime, opts OfflineDrillOptions) (result *OfflineDrillResult, retErr error) {
	if err := core.RequireRestic(rt); err != nil {
		return nil, err
	}

	if rt.UC != nil {
		return nil, fmt.Errorf("offline drill must not call the uncloud API")
	}
	if rt.Config.Drill.LiveTarget {
		return nil, fmt.Errorf("offline drill cannot run in a live-target environment")
	}
	result = &OfflineDrillResult{Verification: s3store.Verification{OK: false}}
	ctx, cancel := context.WithTimeout(ctx, rt.OfflineDrillDeadline())
	defer cancel()
	entries, err := offlineDrillRunEntries(ctx, rt, opts.RunID)
	if err != nil {
		return nil, err
	}
	selected, err := s3store.SelectRun(entries, opts.RunID)
	if err != nil {
		return nil, err
	}
	result.RunID = selected.Record.RunID
	scratchRoot := offlineScratchRoot(opts.ScratchRoot)
	plan := buildOfflinePlan(selected.Record, scratchRoot)
	result.Plan = plan
	if opts.DryRun {
		result.Success = true
		result.DryRun = true
		result.Verification.OK = true
		return result, nil
	}
	if err := checkDrillDiskHeadroom(ctx, rt, scratchRoot, false, false); err != nil {
		return nil, err
	}
	invocationID := OfflineInvocationID(rt.SourceProject, rt.SourceEnv, selected.Record.RunID)
	invocationDir := filepath.Join(scratchRoot, invocationID)
	if err := ValidateInvocationDir(scratchRoot, invocationDir, invocationID); err != nil {
		return nil, err
	}
	cacheDir := filepath.Join(invocationDir, "cache")
	if rt.Restic != nil {
		rt.Restic.Repo.CacheDir = cacheDir
		rt.Restic.Repo.ReadOnly = true
	}
	if err := CleanupStaleDrillResources(ctx, rt, scratchRoot, time.Now().UTC().Add(-staleDrillAge)); err != nil {
		return nil, fmt.Errorf("stale offline drill cleanup: %w", err)
	}
	createdInvocationDir, err := createOfflineInvocationDirs(scratchRoot, invocationDir, cacheDir, invocationID)
	if err != nil {
		return nil, err
	}
	created := time.Now().UTC()
	markerWritten := false
	defer func() {
		if !markerWritten {
			if createdInvocationDir {
				_ = removeInvocationDirNoFollow(invocationDir)
			}
			return
		}
		cleanupOfflineDrill(rt, result, invocationID, invocationDir, scratchRoot, &retErr)
	}()
	if err := writeOfflineOwnerMarker(invocationDir, invocationID, created); err != nil {
		return nil, err
	}
	markerWritten = true
	checks := []s3store.CheckResult{}
	for _, component := range selected.Record.Components {
		check, err := runOfflineComponent(ctx, rt, invocationID, invocationDir, selected.Record.RunID, created, component)
		if err != nil {
			result.Error = err.Error()
			result.Verification.Errors = []string{err.Error()}
			result.Verification.Checks = checks
			result.Checks = checks
			return result, err
		}
		checks = append(checks, check)
	}
	result.Checks = checks
	result.Verification = s3store.Verification{OK: true, Checks: checks}
	result.Success = true
	return result, nil
}

func offlineDrillRunEntries(ctx context.Context, rt *Runtime, runID string) ([]s3store.RecordEntry, error) {
	if runID != "" {
		entry, err := s3store.LoadRunRecordWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys, runID)
		if err != nil {
			return nil, fmt.Errorf("load run record %q: %w", runID, err)
		}
		return []s3store.RecordEntry{*entry}, nil
	}
	return s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
}

func buildOfflinePlan(record s3store.RunRecord, scratchRoot string) *OfflineDrillPlan {
	plan := &OfflineDrillPlan{RunID: record.RunID}
	for _, component := range record.Components {
		item := OfflineDrillPlanItem{Name: component.Name, Type: component.Type, SnapshotID: component.SnapshotID}
		switch component.Type {
		case "postgres", "mysql":
			item.Scratch = "throwaway DB container labeled fudge.drill.invocation=<invocation>"
			item.Check = "query, table, row-count, and manifest check in throwaway container"
		case "sqlite":
			item.Scratch = "throwaway helper container from pinned sqlite3 helper image"
			item.Check = "sqlite integrity, table/object manifest, and SELECT 1 check in throwaway helper container"
		case "volume":
			item.Scratch = filepath.Join(scratchRoot, "<invocation>", component.Name) + " (labeled Docker volume)"
			item.Check = "restored volume tree manifest check"
		case "path":
			item.Scratch = filepath.Join(scratchRoot, "<invocation>", component.Name)
			item.Check = "restored path tree manifest check"
		}
		plan.Components = append(plan.Components, item)
	}
	return plan
}

func ValidateInvocationDir(scratchRoot, invocationDir, invocationID string) error {
	cleanRoot := filepath.Clean(scratchRoot)
	cleanDir := filepath.Clean(invocationDir)
	if filepath.Dir(cleanDir) != cleanRoot || filepath.Base(cleanDir) != invocationID {
		return fmt.Errorf("refusing scratch directory outside scratch root: %s", cleanDir)
	}
	rootInfo, rootExists, err := lstatNoFollow(cleanRoot, "scratch root")
	if err != nil {
		return err
	}
	if rootExists && !rootInfo.IsDir() {
		return fmt.Errorf("refusing scratch root %s: not a directory", cleanRoot)
	}
	if !rootExists {
		return nil
	}
	dirInfo, dirExists, err := lstatNoFollow(cleanDir, "invocation directory")
	if err != nil {
		return err
	}
	if !dirExists {
		return nil
	}
	if !dirInfo.IsDir() {
		return fmt.Errorf("refusing invocation directory %s: not a directory", cleanDir)
	}
	return validateDrillMarkerNoFollow(cleanDir)
}

func lstatNoFollow(path, label string) (os.FileInfo, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("lstat %s %s: %w", label, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, true, fmt.Errorf("refusing %s %s: symlink", label, path)
	}
	return info, true, nil
}

func validateDrillMarkerNoFollow(invocationDir string) error {
	markerPath := filepath.Join(invocationDir, ".fudge-drill-owner")
	info, err := os.Lstat(markerPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("lstat drill marker %s: %w", markerPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing drill marker %s: symlink", markerPath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing drill marker %s: not a regular file", markerPath)
	}
	return nil
}

func createOfflineInvocationDirs(scratchRoot, invocationDir, cacheDir, invocationID string) (bool, error) {
	cleanRoot := filepath.Clean(scratchRoot)
	cleanDir := filepath.Clean(invocationDir)
	if err := os.MkdirAll(cleanRoot, 0o700); err != nil {
		return false, err
	}
	if err := ValidateInvocationDir(cleanRoot, cleanDir, invocationID); err != nil {
		return false, err
	}
	if err := os.Mkdir(cleanDir, 0o700); err != nil {
		if os.IsExist(err) {
			return false, fmt.Errorf("offline drill invocation directory %s already exists", cleanDir)
		}
		return false, err
	}
	removeCreated := func(cause error) (bool, error) {
		if removeErr := removeInvocationDirNoFollow(cleanDir); removeErr != nil {
			return false, fmt.Errorf("%w; remove created invocation directory: %v", cause, removeErr)
		}
		return false, cause
	}
	if err := ValidateInvocationDir(cleanRoot, cleanDir, invocationID); err != nil {
		return removeCreated(err)
	}
	if err := os.Mkdir(filepath.Clean(cacheDir), 0o700); err != nil {
		if os.IsExist(err) {
			return removeCreated(fmt.Errorf("offline drill cache directory %s already exists", cacheDir))
		}
		return removeCreated(err)
	}
	cacheInfo, exists, err := lstatNoFollow(filepath.Clean(cacheDir), "cache directory")
	if err != nil {
		return removeCreated(err)
	}
	if !exists || !cacheInfo.IsDir() {
		return removeCreated(fmt.Errorf("refusing cache directory %s: not a directory", cacheDir))
	}
	return true, nil
}

var writeOfflineOwnerMarker = WriteDrillOwnerMarker

func WriteDrillOwnerMarker(invocationDir, invocationID string, created time.Time) error {
	marker := DrillOwnerMarker{Owner: "fudgedr", Invocation: invocationID, Created: created.Format(time.RFC3339)}
	data, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	markerPath := filepath.Join(invocationDir, ".fudge-drill-owner")
	file, err := os.OpenFile(markerPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(append(data, '\n')); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func readDrillOwnerMarkerNoFollow(invocationDir string) (DrillOwnerMarker, error) {
	markerPath := filepath.Join(invocationDir, ".fudge-drill-owner")
	info, err := os.Lstat(markerPath)
	if err != nil {
		return DrillOwnerMarker{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return DrillOwnerMarker{}, fmt.Errorf("refusing drill marker %s: not a regular file", markerPath)
	}
	file, err := os.OpenFile(markerPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return DrillOwnerMarker{}, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return DrillOwnerMarker{}, err
	}
	if !stat.Mode().IsRegular() {
		return DrillOwnerMarker{}, fmt.Errorf("refusing drill marker %s: not a regular file", markerPath)
	}
	data, err := io.ReadAll(io.LimitReader(file, 64*1024))
	if err != nil {
		return DrillOwnerMarker{}, err
	}
	var marker DrillOwnerMarker
	if err := json.Unmarshal(data, &marker); err != nil {
		return DrillOwnerMarker{}, err
	}
	return marker, nil
}

func removeInvocationDirNoFollow(invocationDir string) error {
	info, exists, err := lstatNoFollow(filepath.Clean(invocationDir), "invocation directory")
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if !info.IsDir() {
		return fmt.Errorf("refusing to remove %s: not a directory", invocationDir)
	}
	return os.RemoveAll(invocationDir)
}

func drillLabels(invocationID, runID, component string, created time.Time) []string {
	return []string{
		"fudge.drill=" + invocationID,
		"fudge.drill.owner=fudgedr",
		"fudge.drill.invocation=" + invocationID,
		"fudge.drill.created=" + created.UTC().Format(time.RFC3339),
		"fudge.run=" + runID,
		"fudge.component=" + component,
	}
}

func CleanupCurrentDrillResources(ctx context.Context, rt *Runtime, invocationID, invocationDir, scratchRoot string) error {
	label := "fudge.drill.invocation=" + invocationID
	errorsList := removeLabeledContainers(ctx, rt, label)
	errorsList = append(errorsList, removeLabeledVolumes(ctx, rt, label)...)
	if len(errorsList) > 0 {
		// Keep the invocation directory (and its ownership marker) until labeled
		// resources are actually gone so stale cleanup can retry safely.
		return fmt.Errorf("drill cleanup: %s", strings.Join(errorsList, "; "))
	}
	if err := ValidateInvocationDir(scratchRoot, invocationDir, invocationID); err != nil {
		return fmt.Errorf("drill cleanup: %w", err)
	}
	marker, err := readDrillOwnerMarkerNoFollow(invocationDir)
	if err != nil {
		return fmt.Errorf("drill cleanup: verify ownership marker: %w", err)
	}
	if marker.Owner != "fudgedr" || marker.Invocation != invocationID {
		return fmt.Errorf("drill cleanup: ownership marker mismatch for %s", invocationID)
	}
	if err := removeInvocationDirNoFollow(invocationDir); err != nil {
		return fmt.Errorf("drill cleanup: %w", err)
	}
	if _, err := os.Lstat(invocationDir); !os.IsNotExist(err) {
		return fmt.Errorf("drill cleanup: invocation directory %s still exists", invocationDir)
	}
	return nil
}

func CleanupStaleDrillResources(ctx context.Context, rt *Runtime, scratchRoot string, cutoff time.Time) error {
	blocked := map[string]bool{}
	containerErrors, containersListed := cleanupStaleDrillContainers(ctx, rt, scratchRoot, cutoff, blocked)
	volumeErrors, volumesListed := cleanupStaleDrillVolumes(ctx, rt, scratchRoot, cutoff, blocked)
	errorsList := append(containerErrors, volumeErrors...)
	errorsList = append(errorsList, CleanupStaleDrillDirs(scratchRoot, cutoff, blocked, containersListed && volumesListed)...)
	if len(errorsList) > 0 {
		return fmt.Errorf("stale drill cleanup: %s", strings.Join(errorsList, "; "))
	}
	return nil
}

func cleanupStaleDrillContainers(ctx context.Context, rt *Runtime, scratchRoot string, cutoff time.Time, blocked map[string]bool) ([]string, bool) {
	errorsList := []string{}
	containers, err := rt.Docker.ListContainersByLabel(ctx, "fudge.drill.owner=fudgedr")
	if err != nil {
		return []string{err.Error()}, false
	}
	for _, id := range containers {
		inspect, err := rt.Docker.InspectContainer(ctx, id)
		if err != nil {
			errorsList = append(errorsList, err.Error())
			return errorsList, false
		}
		if staleDrillResource(inspect.Config.Labels, scratchRoot, cutoff) {
			if err := rt.Docker.RemoveContainer(ctx, id); err != nil {
				blocked[inspect.Config.Labels["fudge.drill.invocation"]] = true
				errorsList = append(errorsList, err.Error())
			}
		}
	}
	return errorsList, true
}

func cleanupStaleDrillVolumes(ctx context.Context, rt *Runtime, scratchRoot string, cutoff time.Time, blocked map[string]bool) ([]string, bool) {
	errorsList := []string{}
	volumes, err := rt.Docker.ListVolumesByLabel(ctx, "fudge.drill.owner=fudgedr")
	if err != nil {
		return []string{err.Error()}, false
	}
	for _, name := range volumes {
		inspect, err := rt.Docker.InspectVolume(ctx, name)
		if err != nil {
			errorsList = append(errorsList, err.Error())
			return errorsList, false
		}
		if staleDrillResource(inspect.Labels, scratchRoot, cutoff) {
			if err := rt.Docker.RemoveVolume(ctx, name); err != nil {
				blocked[inspect.Labels["fudge.drill.invocation"]] = true
				errorsList = append(errorsList, err.Error())
			}
		}
	}
	return errorsList, true
}

func CleanupStaleDrillDirs(scratchRoot string, cutoff time.Time, blocked map[string]bool, dockerOK bool) []string {
	if !dockerOK {
		return nil
	}
	errorsList := []string{}
	entries, err := os.ReadDir(scratchRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return []string{err.Error()}
	}
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() || blocked[entry.Name()] {
			continue
		}
		dir := filepath.Join(scratchRoot, entry.Name())
		info, exists, err := lstatNoFollow(dir, "invocation directory")
		if err != nil || !exists || !info.IsDir() {
			continue
		}
		if !staleOwnedDrillDir(dir, entry.Name(), cutoff) {
			continue
		}
		if err := removeInvocationDirNoFollow(dir); err != nil {
			errorsList = append(errorsList, err.Error())
		}
	}
	return errorsList
}

func staleOwnedDrillDir(dir, name string, cutoff time.Time) bool {
	info, exists, err := lstatNoFollow(filepath.Clean(dir), "invocation directory")
	if err != nil || !exists || !info.IsDir() {
		return false
	}
	marker, err := readDrillOwnerMarkerNoFollow(dir)
	if err != nil || marker.Owner != "fudgedr" || marker.Invocation != name {
		return false
	}
	created, err := time.Parse(time.RFC3339, marker.Created)
	return err == nil && created.Before(cutoff)
}

func staleDrillResource(labels map[string]string, scratchRoot string, cutoff time.Time) bool {
	if labels["fudge.drill.owner"] != "fudgedr" || labels["fudge.drill.invocation"] == "" {
		return false
	}
	created, err := time.Parse(time.RFC3339, labels["fudge.drill.created"])
	if err != nil || !created.Before(cutoff) {
		return false
	}
	invocation := labels["fudge.drill.invocation"]
	dir := filepath.Join(scratchRoot, invocation)
	if filepath.Dir(dir) != filepath.Clean(scratchRoot) {
		return false
	}
	return staleOwnedDrillDir(dir, invocation, cutoff)
}

func removeLabeledContainers(ctx context.Context, rt *Runtime, label string) []string {
	var errorsList []string
	containers, err := rt.Docker.ListContainersByLabel(ctx, label)
	if err != nil {
		errorsList = append(errorsList, err.Error())
	}
	for _, id := range containers {
		if err := rt.Docker.RemoveContainer(ctx, id); err != nil {
			errorsList = append(errorsList, err.Error())
		}
	}
	return errorsList
}

func removeLabeledVolumes(ctx context.Context, rt *Runtime, label string) []string {
	var errorsList []string
	volumes, err := rt.Docker.ListVolumesByLabel(ctx, label)
	if err != nil {
		errorsList = append(errorsList, err.Error())
	}
	for _, name := range volumes {
		if err := rt.Docker.RemoveVolume(ctx, name); err != nil {
			errorsList = append(errorsList, err.Error())
		}
	}
	return errorsList
}

func cleanupOfflineDrill(rt *Runtime, result *OfflineDrillResult, invocationID, invocationDir, scratchRoot string, retErr *error) {
	cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), core.CleanupTimeout)
	defer cancelCleanup()
	cleanupErr := CleanupCurrentDrillResources(cleanupCtx, rt, invocationID, invocationDir, scratchRoot)
	if cleanupErr == nil {
		return
	}
	rt.Logf("warning: offline drill cleanup failed: %v", cleanupErr)
	if result != nil {
		result.Success = false
		message := "offline drill cleanup failed: " + cleanupErr.Error()
		if result.Error != "" {
			result.Error += "; " + message
		} else {
			result.Error = message
		}
	}
	if *retErr == nil {
		*retErr = fmt.Errorf("offline drill cleanup failed: %w", cleanupErr)
	}
}

func runOfflineComponent(ctx context.Context, rt *Runtime, invocationID, invocationDir, runID string, created time.Time, component s3store.ComponentRecord) (s3store.CheckResult, error) {
	check := s3store.CheckResult{Component: component.Name, Driver: component.Type}
	if component.Manifest == nil || component.Manifest.Version == 0 {
		return check, fmt.Errorf("component %q snapshot lacks a verification manifest", component.Name)
	}
	switch component.Type {
	case "postgres":
		if err := OfflinePostgres(ctx, rt, invocationID, runID, created, component); err != nil {
			return check, err
		}
		check.OK = true
		check.Detail = "throwaway postgres restore query, table, row-count, and manifest check passed"
	case "mysql":
		if err := OfflineMySQL(ctx, rt, invocationID, runID, created, component); err != nil {
			return check, err
		}
		check.OK = true
		check.Detail = "throwaway mysql restore query, table, row-count, and manifest check passed"
	case "sqlite":
		if err := OfflineSQLite(ctx, rt, invocationID, invocationDir, runID, created, component); err != nil {
			return check, err
		}
		check.OK = true
		check.Detail = "throwaway sqlite helper restore integrity, table/object manifest, and SELECT 1 check passed"
	case "volume":
		if err := OfflineVolume(ctx, rt, invocationID, runID, created, component); err != nil {
			return check, err
		}
		check.OK = true
		check.Detail = "scratch volume restore tree manifest check passed"
	case "path":
		if err := OfflinePath(ctx, rt, invocationDir, component); err != nil {
			return check, err
		}
		check.OK = true
		check.Detail = "scratch path restore tree manifest check passed"
	default:
		return check, fmt.Errorf("unsupported component type %q", component.Type)
	}
	return check, nil
}

func OfflinePostgres(ctx context.Context, rt *Runtime, invocationID, runID string, created time.Time, component s3store.ComponentRecord) error {
	database := component.Database
	if strings.TrimSpace(database) == "" {
		return fmt.Errorf("component %q has empty recorded database", component.Name)
	}
	if err := drivers.ValidatePostgresTargetDatabase(database); err != nil {
		return fmt.Errorf("component %q: %w", component.Name, err)
	}
	image := offlineImage(component, "postgres", "16")
	if err := s3store.ValidateImageReference(image); err != nil {
		return fmt.Errorf("component %q offline image: %w", component.Name, err)
	}
	if err := ensureImage(ctx, rt, image); err != nil {
		return err
	}
	name := "fudge-drill-" + safeName(invocationID) + "-" + safeName(component.Name)
	user := database
	if component.GlobalsPolicy == "tar" {
		user = "postgres"
	}
	args := []string{
		"--name", name,
		"-e", "POSTGRES_HOST_AUTH_METHOD=trust",
		"-e", "POSTGRES_USER=" + user,
		"-e", "POSTGRES_DB=postgres",
	}
	for _, label := range drillLabels(invocationID, runID, component.Name, created) {
		args = append(args, "--label", label)
	}
	args = append(args, "--", image)
	containerID, err := rt.Docker.ContainerRun(ctx, args)
	if err != nil {
		return err
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), core.CleanupTimeout)
		defer cancel()
		_ = rt.Docker.RemoveContainer(cleanupCtx, containerID)
	}()
	if err := waitContainer(ctx, rt, containerID, []string{"pg_isready", "-U", user}, 90*time.Second); err != nil {
		return err
	}
	actualVersion, err := offlinePostgresVersion(ctx, rt, containerID, user)
	if err != nil {
		return err
	}
	if err := drivers.CheckVersionCompatibility(component.DBVersion, actualVersion, "postgres"); err != nil {
		return err
	}
	if database != "postgres" {
		createSQL, err := drivers.PostgresCreateDatabaseSQL(database, component.PostgresDatabase)
		if err != nil {
			return fmt.Errorf("build offline postgres database statement: %w", err)
		}
		if _, err := rt.Docker.ExecMust(ctx, containerID, []string{"psql", "-X", "-U", user, "-d", "postgres", "-c", createSQL}, nil); err != nil {
			return fmt.Errorf("create offline postgres database: %w", err)
		}
	}
	runtime := drivers.Runtime{Cfg: rt.Config, Docker: rt.Docker, Restic: rt.Restic, ReadOnly: true, ScratchDir: rt.ScratchDir, Warn: rt.Logf}
	return drivers.RestorePostgresDumpOffline(ctx, runtime, containerID, user, database, component, component.GlobalsPolicy)
}

func offlinePostgresVersion(ctx context.Context, rt *Runtime, containerID, user string) (string, error) {
	result, err := rt.Docker.Exec(ctx, containerID, []string{"psql", "-X", "-At", "-U", user, "-d", "postgres", "-c", "SHOW server_version"}, nil)
	if err != nil {
		return "", err
	}
	if result.ExitCode != 0 {
		return "", fmt.Errorf("offline postgres version query failed: %s", strings.TrimSpace(result.Stderr))
	}
	return strings.TrimSpace(result.Stdout), nil
}

func OfflineMySQL(ctx context.Context, rt *Runtime, invocationID, runID string, created time.Time, component s3store.ComponentRecord) error {
	database := component.Database
	if strings.TrimSpace(database) == "" {
		return fmt.Errorf("component %q has empty recorded database", component.Name)
	}
	if err := drivers.ValidateMySQLTargetDatabase(database); err != nil {
		return fmt.Errorf("component %q: %w", component.Name, err)
	}
	image := offlineImage(component, "mysql", "8")
	if err := s3store.ValidateImageReference(image); err != nil {
		return fmt.Errorf("component %q offline image: %w", component.Name, err)
	}
	if err := ensureImage(ctx, rt, image); err != nil {
		return err
	}
	name := "fudge-drill-" + safeName(invocationID) + "-" + safeName(component.Name)
	args := []string{
		"--name", name,
		"-e", "MYSQL_ALLOW_EMPTY_PASSWORD=yes",
	}
	for _, label := range drillLabels(invocationID, runID, component.Name, created) {
		args = append(args, "--label", label)
	}
	args = append(args, "--", image)
	containerID, err := rt.Docker.ContainerRun(ctx, args)
	if err != nil {
		return err
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), core.CleanupTimeout)
		defer cancel()
		_ = rt.Docker.RemoveContainer(cleanupCtx, containerID)
	}()
	if err := waitContainer(ctx, rt, containerID, []string{"mysqladmin", "ping", "-h", "127.0.0.1", "-uroot", "--silent"}, 120*time.Second); err != nil {
		return err
	}
	versionOutput, err := offlineMySQLQuery(ctx, rt, containerID, "SELECT VERSION()")
	if err != nil {
		return err
	}
	if err := drivers.CheckVersionCompatibility(component.DBVersion, versionOutput, "mysql"); err != nil {
		return err
	}
	if err := drivers.ValidateMySQLCharsetCollation(component.Charset, component.Collation); err != nil {
		return fmt.Errorf("offline mysql charset/collation: %w", err)
	}
	createSQL := "CREATE DATABASE " + quoteMySQLName(database)
	if component.Charset != "" {
		createSQL += " CHARACTER SET " + component.Charset
		if component.Collation != "" {
			createSQL += " COLLATE " + component.Collation
		}
	}
	if _, err := offlineMySQLQuery(ctx, rt, containerID, createSQL); err != nil {
		return fmt.Errorf("create offline mysql database: %w", err)
	}
	runtime := drivers.Runtime{Cfg: rt.Config, Docker: rt.Docker, Restic: rt.Restic, ReadOnly: true, ScratchDir: rt.ScratchDir, Warn: rt.Logf}
	return drivers.RestoreMySQLDump(ctx, runtime, containerID, database, component.Charset, component)
}

func OfflineSQLite(ctx context.Context, rt *Runtime, invocationID, invocationDir, runID string, created time.Time, component s3store.ComponentRecord) error {
	if strings.TrimSpace(component.Database) == "" {
		return fmt.Errorf("component %q has empty recorded database", component.Name)
	}
	image := offlineSQLiteHelperImage(rt, component.Name)
	if err := s3store.ValidateImageReference(image); err != nil {
		return fmt.Errorf("component %q offline helper image: %w", component.Name, err)
	}
	if err := ensureImage(ctx, rt, image); err != nil {
		return err
	}
	scratchDir := filepath.Join(invocationDir, "sqlite-"+safeName(component.Name))
	if err := os.MkdirAll(scratchDir, 0o700); err != nil {
		return fmt.Errorf("create offline sqlite scratch dir: %w", err)
	}
	info, err := os.Lstat(scratchDir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("offline sqlite scratch dir %s must be a non-symlink directory", scratchDir)
	}
	const containerParent = "/fudge-drill"
	targetPath := containerParent + "/" + safeName(component.Name) + ".sqlite"
	name := "fudge-drill-" + safeName(invocationID) + "-" + safeName(component.Name)
	args := []string{"--name", name, "--user", "0:0", "--entrypoint", "sh", "-v", scratchDir + ":" + containerParent}
	for _, label := range drillLabels(invocationID, runID, component.Name, created) {
		args = append(args, "--label", label)
	}
	args = append(args, "--", image, "-c", fmt.Sprintf("sleep %d", offlineSQLiteHelperSleepSeconds(ctx)))
	containerID, err := rt.Docker.ContainerRun(ctx, args)
	if err != nil {
		return err
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), core.CleanupTimeout)
		defer cancel()
		_ = rt.Docker.RemoveContainer(cleanupCtx, containerID)
	}()
	if err := waitContainer(ctx, rt, containerID, []string{"sqlite3", "--version"}, 90*time.Second); err != nil {
		return err
	}
	if _, err := rt.Docker.ExecMust(ctx, containerID, []string{"stat", "-c", "%a", containerParent}, nil); err != nil {
		return fmt.Errorf("offline sqlite scratch mount check: %w", err)
	}
	versionOutput, err := rt.Docker.Exec(ctx, containerID, []string{"sqlite3", "--version"}, nil)
	if err != nil {
		return err
	}
	if versionOutput.ExitCode != 0 {
		return fmt.Errorf("offline sqlite version query failed: %s", strings.TrimSpace(versionOutput.Stderr))
	}
	version := strings.Fields(strings.TrimSpace(versionOutput.Stdout))
	if len(version) == 0 {
		return fmt.Errorf("offline sqlite version query returned no version")
	}
	if err := drivers.CheckVersionCompatibility(component.DBVersion, version[0], "sqlite"); err != nil {
		return err
	}
	runtime := drivers.Runtime{Cfg: rt.Config, Docker: rt.Docker, Restic: rt.Restic, ReadOnly: true, ScratchDir: rt.ScratchDir, Warn: rt.Logf}
	return drivers.RestoreSQLiteOffline(ctx, runtime, containerID, targetPath, component)
}

func offlineSQLiteHelperImage(rt *Runtime, componentName string) string {
	if rt != nil && rt.Config != nil {
		if driver, ok := rt.Config.Drivers[componentName]; ok && strings.TrimSpace(driver.HelperImage) != "" {
			return driver.HelperImage
		}
	}
	return config.DefaultSQLiteHelperImage
}

func offlineSQLiteHelperSleepSeconds(ctx context.Context) int64 {
	const maxLifetime = 24*time.Hour + 5*time.Minute
	lifetime := maxLifetime
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline) + 5*time.Minute
		if remaining < lifetime {
			lifetime = remaining
		}
	}
	if lifetime < time.Minute {
		lifetime = time.Minute
	}
	return int64(lifetime / time.Second)
}

func offlineMySQLQuery(ctx context.Context, rt *Runtime, containerID, query string) (string, error) {
	script := fmt.Sprintf("mysql -u root -N -B -e %s", shellQuoteSQL(query))
	result, err := rt.Docker.ExecShell(ctx, containerID, script, nil)
	if err != nil {
		return "", err
	}
	if result.ExitCode != 0 {
		return "", fmt.Errorf("offline mysql query failed (exit %d): %s", result.ExitCode, strings.TrimSpace(result.Stderr))
	}
	return strings.TrimSpace(result.Stdout), nil
}

func offlineImage(component s3store.ComponentRecord, engine, fallbackMajor string) string {
	if component.Image != "" {
		return component.Image
	}
	if major := majorVersionString(component.DBVersion); major != "" {
		return engine + ":" + major
	}
	return engine + ":" + fallbackMajor
}

func majorVersionString(version string) string {
	trimmed := strings.TrimSpace(version)
	if trimmed == "" {
		return ""
	}
	parts := strings.FieldsFunc(trimmed, func(r rune) bool { return r == '.' || r == ' ' || r == '-' })
	if len(parts) == 0 {
		return ""
	}
	if _, err := strconv.Atoi(parts[0]); err != nil {
		return ""
	}
	return parts[0]
}

func quoteMySQLName(value string) string {
	return "`" + strings.ReplaceAll(value, "`", "``") + "`"
}

func shellQuoteSQL(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

const offlineRestoreSubdir = ".fudge-restore-root"

func restoreSnapshotIntoSubdir(ctx context.Context, rt *Runtime, snapshotID, directory string) (string, func(), error) {
	info, err := os.Lstat(directory)
	if err != nil {
		return "", nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", nil, fmt.Errorf("restore target %s must be a non-symlink directory", directory)
	}
	fd, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", nil, fmt.Errorf("open restore target %s: %w", directory, err)
	}
	dirFile := os.NewFile(uintptr(fd), directory)
	if err := rt.Restic.RestoreToDirSubdir(ctx, snapshotID, dirFile, offlineRestoreSubdir, true); err != nil {
		_ = dirFile.Close()
		return "", nil, err
	}
	base := filepath.Join(directory, offlineRestoreSubdir)
	if goruntime.GOOS == "linux" {
		base = filepath.Join(fmt.Sprintf("/proc/self/fd/%d", dirFile.Fd()), offlineRestoreSubdir)
	}
	return base, func() { _ = dirFile.Close() }, nil
}

func OfflineVolume(ctx context.Context, rt *Runtime, invocationID, runID string, created time.Time, component s3store.ComponentRecord) error {
	volumeName := "fudge-drill-" + safeName(invocationID) + "-" + safeName(component.Name)
	if err := rt.Docker.VolumeCreate(ctx, volumeName, drillLabels(invocationID, runID, component.Name, created)); err != nil {
		return err
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), core.CleanupTimeout)
		defer cancel()
		_ = rt.Docker.RemoveVolume(cleanupCtx, volumeName)
	}()
	volume, err := rt.Docker.InspectVolume(ctx, volumeName)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(volume.Mountpoint, 0o700); err != nil {
		return err
	}
	restoreBase, cleanupRestore, err := restoreSnapshotIntoSubdir(ctx, rt, component.SnapshotID, volume.Mountpoint)
	if err != nil {
		return fmt.Errorf("offline volume restore: %w", err)
	}
	defer cleanupRestore()
	snapshotPaths, err := rt.Restic.SnapshotPaths(ctx, component.SnapshotID, true)
	if err != nil {
		return fmt.Errorf("resolve offline volume snapshot path: %w", err)
	}
	if len(snapshotPaths) == 0 {
		return fmt.Errorf("volume snapshot %s has no recorded path", component.SnapshotID)
	}
	restored, err := drivers.StagedPath(restoreBase, snapshotPaths[0])
	if err != nil {
		return fmt.Errorf("offline volume snapshot path: %w", err)
	}
	if err := drivers.VerifyTreeManifest(restored, component.Manifest); err != nil {
		return fmt.Errorf("offline volume verification: %w", err)
	}
	return nil
}

func OfflinePath(ctx context.Context, rt *Runtime, invocationDir string, component s3store.ComponentRecord) error {
	restoreTarget := filepath.Join(invocationDir, "path-"+safeName(component.Name))
	if err := os.MkdirAll(restoreTarget, 0o700); err != nil {
		return err
	}
	restoreBase, cleanupRestore, err := restoreSnapshotIntoSubdir(ctx, rt, component.SnapshotID, restoreTarget)
	if err != nil {
		return fmt.Errorf("offline path restore: %w", err)
	}
	defer cleanupRestore()
	sourcePath := component.Path
	if sourcePath == "" {
		sourcePaths, pathsErr := rt.Restic.SnapshotPaths(ctx, component.SnapshotID, true)
		if pathsErr != nil {
			return fmt.Errorf("resolve offline path snapshot path: %w", pathsErr)
		}
		if len(sourcePaths) == 0 {
			return fmt.Errorf("path snapshot %s has no recorded path", component.SnapshotID)
		}
		sourcePath = sourcePaths[0]
	}
	restored, err := drivers.StagedPath(restoreBase, sourcePath)
	if err != nil {
		return fmt.Errorf("offline path containment: %w", err)
	}
	if err := drivers.VerifyTreeManifest(restored, component.Manifest); err != nil {
		return fmt.Errorf("offline path verification: %w", err)
	}
	return nil
}

func ensureImage(ctx context.Context, rt *Runtime, image string) error {
	exists, err := rt.Docker.ImageExists(ctx, image)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	return rt.Docker.PullImage(ctx, image)
}

func waitContainer(ctx context.Context, rt *Runtime, containerID string, argv []string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		result, err := rt.Docker.Exec(ctx, containerID, argv, nil)
		if err == nil && result.ExitCode == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("container %s did not become ready", containerID)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1 * time.Second):
		}
	}
}

func OfflineInvocationID(project, env, runID string) string {
	return safeName(project) + "-" + safeName(env) + "-" + runID + "-" + randomToken()
}

func randomToken() string {
	return s3store.NewRunID(time.Now().UTC())[16:]
}

func safeName(value string) string {
	var builder strings.Builder
	for _, ch := range value {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			builder.WriteRune(ch)
		} else {
			builder.WriteByte('_')
		}
	}
	if builder.Len() > 40 {
		return builder.String()[:40]
	}
	return builder.String()
}

// sortedChecks returns checks sorted by component for deterministic output.
func sortedChecks(checks []s3store.CheckResult) []s3store.CheckResult {
	sorted := append([]s3store.CheckResult{}, checks...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Component < sorted[j].Component })
	return sorted
}
