package drivers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"golang.org/x/sys/unix"
)

func restoreVolume(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, opts RestoreOptions, result RestoreOutcome) (RestoreOutcome, error) {
	if err := s3store.ValidateVerificationManifest("volume", source.Manifest); err != nil {
		return result, fmt.Errorf("component %q snapshot manifest invalid: %w", componentName, err)
	}
	mountpoint := outcome.Mountpoint
	if mountpoint == "" {
		return result, fmt.Errorf("volume target mountpoint is unknown")
	}
	return restoreStagedTarget(ctx, runtime, componentName, driver, source, outcome, opts, result, mountpoint, "volume", outcome.VolumeName)
}

func restorePath(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, opts RestoreOptions, result RestoreOutcome) (RestoreOutcome, error) {
	if err := s3store.ValidateVerificationManifest("path", source.Manifest); err != nil {
		return result, fmt.Errorf("component %q snapshot manifest invalid: %w", componentName, err)
	}
	target := outcome.Path
	if target == "" {
		return result, fmt.Errorf("path target is unknown")
	}
	return restoreStagedTarget(ctx, runtime, componentName, driver, source, outcome, opts, result, target, "path", target)
}

type stagedRestore struct {
	parentPath   string
	parentFD     int
	parentStat   unix.Stat_t
	stagingPath  string
	stagingName  string
	stagingFile  *os.File
	stagingStat  unix.Stat_t
	targetPath   string
	targetName   string
	targetStat   unix.Stat_t
	targetExists bool
	safetyPath   string
	safetyName   string
	restoredRel  string
	restoredStat unix.Stat_t
}

func restoreStagedTarget(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, opts RestoreOptions, result RestoreOutcome, target, kind, detailName string) (RestoreOutcome, error) {
	staging, safety := restorePaths(target, opts.OperationID, componentName)
	staged, err := openStagedRestore(target, staging, safety)
	if err != nil {
		return result, err
	}
	defer staged.close()
	if err := staged.restoreAndVerify(ctx, runtime, source, kind); err != nil {
		staged.removeStagingWithWarning(runtime)
		return result, err
	}
	if driver.Type == "path" {
		if err := VerifyPathRestoredRootMetadata(filepath.Join(staged.stagingBasePath(), staged.restoredRel), driver); err != nil {
			staged.removeStagingWithWarning(runtime)
			return result, err
		}
	}
	if err := recordSafety(opts, &result, safety); err != nil {
		staged.removeStagingWithWarning(runtime)
		return result, err
	}
	if err := staged.verifyBeforeSwap(); err != nil {
		staged.removeStagingWithWarning(runtime)
		return result, err
	}
	if err := beginMutation(opts, &result); err != nil {
		staged.removeStagingWithWarning(runtime)
		return result, err
	}
	if err := staged.verifyBeforeSwap(); err != nil {
		staged.removeStagingWithWarning(runtime)
		return result, err
	}
	if err := revalidateStagedTargetIdentity(ctx, runtime, componentName, driver, outcome, target); err != nil {
		staged.removeStagingWithWarning(runtime)
		return result, err
	}
	if err := staged.swap(); err != nil {
		result.SafetyRetained = safetyPathExists(safety)
		staged.removeStagingWithWarning(runtime)
		return result, err
	}
	return staged.verifyAfterSwap(ctx, runtime, componentName, driver, source, outcome, result, kind, detailName, opts.RetainSafety)
}

func openStagedRestore(target, staging, safety string) (*stagedRestore, error) {
	parent, err := validateStagingPaths(target, staging, safety)
	if err != nil {
		return nil, err
	}
	parentFD, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open staging parent %s: %w", parent, err)
	}
	staged := &stagedRestore{
		parentPath: parent, parentFD: parentFD,
		stagingPath: staging, stagingName: filepath.Base(staging),
		targetPath: target, targetName: filepath.Base(target),
		safetyPath: safety, safetyName: filepath.Base(safety),
	}
	if err := staged.validateTargetAndAbsence(); err != nil {
		staged.close()
		return nil, err
	}
	if err := staged.createStaging(); err != nil {
		staged.close()
		return nil, err
	}
	return staged, nil
}

func (s *stagedRestore) validateTargetAndAbsence() error {
	if err := unix.Fstat(s.parentFD, &s.parentStat); err != nil {
		return fmt.Errorf("inspect staging parent %s: %w", s.parentPath, err)
	}
	if s.parentStat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("staging parent %s must be a directory", s.parentPath)
	}
	var targetStat unix.Stat_t
	err := unix.Fstatat(s.parentFD, s.targetName, &targetStat, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("inspect target %s: %w", s.targetPath, err)
	}
	if err == nil {
		if err := validateStagedTargetStat(s.targetPath, s.parentPath, targetStat, s.parentStat); err != nil {
			return err
		}
		s.targetStat = targetStat
		s.targetExists = true
	}
	if err := requireAbsentAt(s.parentFD, s.parentPath, s.stagingName, "staging"); err != nil {
		return err
	}
	return requireAbsentAt(s.parentFD, s.parentPath, s.safetyName, "safety")
}

func validateStagedTargetStat(target, parent string, targetStat, parentStat unix.Stat_t) error {
	mode := targetStat.Mode & unix.S_IFMT
	if mode == unix.S_IFLNK {
		return fmt.Errorf("target %s must not be a symlink", target)
	}
	if mode != unix.S_IFDIR && mode != unix.S_IFREG {
		return fmt.Errorf("target %s has unsupported file type", target)
	}
	if targetStat.Dev != parentStat.Dev {
		return fmt.Errorf("target %s is a mountpoint or on a different filesystem than staging parent %s", target, parent)
	}
	return nil
}

func requireAbsentAt(parentFD int, parentPath, name, label string) error {
	var stat unix.Stat_t
	err := unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return fmt.Errorf("%w: %s path %s already exists; inspect and remove it before retrying", ErrScratchCollision, label, filepath.Join(parentPath, name))
	}
	if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("inspect %s path %s: %w", label, filepath.Join(parentPath, name), err)
	}
	return nil
}

func (s *stagedRestore) createStaging() error {
	if err := unix.Mkdirat(s.parentFD, s.stagingName, 0o700); err != nil {
		return fmt.Errorf("create staging %s: %w", s.stagingPath, err)
	}
	fd, err := unix.Openat(s.parentFD, s.stagingName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open staging %s: %w", s.stagingPath, err)
	}
	file := os.NewFile(uintptr(fd), s.stagingPath)
	if err := unix.Fstat(fd, &s.stagingStat); err != nil {
		_ = file.Close()
		return fmt.Errorf("inspect staging %s: %w", s.stagingPath, err)
	}
	if s.stagingStat.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = file.Close()
		return fmt.Errorf("staging path %s is not a directory", s.stagingPath)
	}
	if s.stagingStat.Dev != s.parentStat.Dev {
		_ = file.Close()
		return fmt.Errorf("staging path %s is on a different filesystem than staging parent %s", s.stagingPath, s.parentPath)
	}
	s.stagingFile = file
	return nil
}

func (s *stagedRestore) close() {
	if s.stagingFile != nil {
		_ = s.stagingFile.Close()
		s.stagingFile = nil
	}
	if s.parentFD >= 0 {
		_ = unix.Close(s.parentFD)
		s.parentFD = -1
	}
}

const stagedRestoreRoot = ".fudge-restore-root"

func (s *stagedRestore) stagingBasePath() string {
	if goruntime.GOOS == "linux" {
		return fmt.Sprintf("/proc/self/fd/%d", s.stagingFile.Fd())
	}
	return s.stagingPath
}

func (s *stagedRestore) restoreBasePath() string {
	return filepath.Join(s.stagingBasePath(), stagedRestoreRoot)
}

func (s *stagedRestore) restoreAndVerify(ctx context.Context, runtime Runtime, source s3store.ComponentRecord, kind string) error {
	if err := unix.Mkdirat(int(s.stagingFile.Fd()), stagedRestoreRoot, 0o700); err != nil {
		return fmt.Errorf("create staged restore root: %w", err)
	}
	if err := runtime.Restic.RestoreToDirSubdir(ctx, source.SnapshotID, s.stagingFile, stagedRestoreRoot, true); err != nil {
		return fmt.Errorf("restore %s snapshot: %w", kind, err)
	}
	if err := s.verifyStagingIdentity(); err != nil {
		return err
	}
	if err := s.resolveRestoredPath(ctx, runtime, source, kind == "volume"); err != nil {
		return err
	}
	if err := s.captureRestoredIdentity(); err != nil {
		return err
	}
	restoredDisplay := filepath.Join(s.stagingBasePath(), s.restoredRel)
	if err := VerifyTreeManifest(restoredDisplay, source.Manifest); err != nil {
		return fmt.Errorf("staged %s verification: %w", kind, err)
	}
	if err := s.verifyRestoredIdentity(); err != nil {
		return err
	}
	return s.verifyStagingIdentity()
}

func (s *stagedRestore) resolveRestoredPath(ctx context.Context, runtime Runtime, source s3store.ComponentRecord, volume bool) error {
	stagingBase := s.stagingBasePath()
	base := s.restoreBasePath()
	var restored string
	var err error
	if volume {
		restored, err = restoredSnapshotPath(ctx, runtime, source, base)
	} else {
		restored, err = restoredPathSnapshot(ctx, runtime, source, base)
	}
	if err != nil {
		return err
	}
	relative, relErr := filepath.Rel(stagingBase, restored)
	if relErr != nil || relative == "" || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return fmt.Errorf("restored path %s escapes staging %s", restored, stagingBase)
	}
	s.restoredRel = relative
	return nil
}

func (s *stagedRestore) verifyStagingIdentity() error {
	var stat unix.Stat_t
	if err := unix.Fstatat(s.parentFD, s.stagingName, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("inspect staging %s: %w", s.stagingPath, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Dev != s.stagingStat.Dev || stat.Ino != s.stagingStat.Ino {
		return fmt.Errorf("staging path %s no longer matches created staging directory", s.stagingPath)
	}
	return nil
}

func (s *stagedRestore) captureRestoredIdentity() error {
	stat, err := statWithinDir(int(s.stagingFile.Fd()), s.restoredRel)
	if err != nil {
		return fmt.Errorf("restored path %s: %w", filepath.Join(s.stagingPath, s.restoredRel), err)
	}
	mode := stat.Mode & unix.S_IFMT
	if mode != unix.S_IFDIR && mode != unix.S_IFREG {
		return fmt.Errorf("restored path %s has unsupported file type", filepath.Join(s.stagingPath, s.restoredRel))
	}
	s.restoredStat = stat
	return nil
}

func (s *stagedRestore) verifyRestoredIdentity() error {
	stat, err := statWithinDir(int(s.stagingFile.Fd()), s.restoredRel)
	if err != nil {
		return fmt.Errorf("restored path %s changed before swap: %w", filepath.Join(s.stagingPath, s.restoredRel), err)
	}
	if stat.Dev != s.restoredStat.Dev || stat.Ino != s.restoredStat.Ino || stat.Mode&unix.S_IFMT != s.restoredStat.Mode&unix.S_IFMT {
		return fmt.Errorf("restored path %s changed before swap", filepath.Join(s.stagingPath, s.restoredRel))
	}
	return nil
}

func statWithinDir(rootFD int, relative string) (unix.Stat_t, error) {
	var rootStat unix.Stat_t
	if relative == "." || relative == "" {
		if err := unix.Fstat(rootFD, &rootStat); err != nil {
			return rootStat, err
		}
		return rootStat, nil
	}
	segments := strings.Split(relative, string(filepath.Separator))
	currentFD := -1
	defer func() {
		if currentFD >= 0 {
			_ = unix.Close(currentFD)
		}
	}()
	parentFD := rootFD
	for index, segment := range segments {
		stat, nextFD, err := statWithinSegment(parentFD, segment, index == len(segments)-1)
		if err != nil {
			return unix.Stat_t{}, err
		}
		if index == len(segments)-1 {
			return stat, nil
		}
		if currentFD >= 0 {
			_ = unix.Close(currentFD)
		}
		currentFD = nextFD
		parentFD = currentFD
	}
	return unix.Stat_t{}, fmt.Errorf("empty relative path")
}

func statWithinSegment(parentFD int, segment string, last bool) (unix.Stat_t, int, error) {
	if segment == "" || segment == "." || segment == ".." {
		return unix.Stat_t{}, -1, fmt.Errorf("invalid path segment %q", segment)
	}
	var stat unix.Stat_t
	if err := unix.Fstatat(parentFD, segment, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return stat, -1, err
	}
	if stat.Mode&unix.S_IFMT == unix.S_IFLNK {
		return stat, -1, fmt.Errorf("path contains symlink %q", segment)
	}
	if last {
		return stat, -1, nil
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return stat, -1, fmt.Errorf("path component %q is not a directory", segment)
	}
	nextFD, err := unix.Openat(parentFD, segment, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return stat, -1, err
	}
	return stat, nextFD, nil
}

func (s *stagedRestore) verifyTargetIdentity() error {
	var stat unix.Stat_t
	err := unix.Fstatat(s.parentFD, s.targetName, &stat, unix.AT_SYMLINK_NOFOLLOW)
	if !s.targetExists {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect target %s before swap: %w", s.targetPath, err)
		}
		return fmt.Errorf("target %s appeared before swap", s.targetPath)
	}
	if err != nil {
		return fmt.Errorf("target %s changed before swap: %w", s.targetPath, err)
	}
	if stat.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("target %s must not be a symlink", s.targetPath)
	}
	if stat.Dev != s.targetStat.Dev || stat.Ino != s.targetStat.Ino {
		return fmt.Errorf("target %s changed before swap", s.targetPath)
	}
	return nil
}

func (s *stagedRestore) verifyBeforeSwap() error {
	if err := s.verifyStagingIdentity(); err != nil {
		return err
	}
	if err := requireAbsentAt(s.parentFD, s.parentPath, s.safetyName, "safety"); err != nil {
		return err
	}
	if err := s.verifyTargetIdentity(); err != nil {
		return err
	}
	return s.verifyRestoredIdentity()
}

func (s *stagedRestore) swap() error {
	if s.targetExists {
		if err := unix.Renameat(s.parentFD, s.targetName, s.parentFD, s.safetyName); err != nil {
			return fmt.Errorf("move live target to safety: %w", err)
		}
	}
	oldFD, oldName := s.parentFD, s.stagingName
	if s.restoredRel != "." {
		oldFD, oldName = int(s.stagingFile.Fd()), s.restoredRel
	}
	if err := unix.Renameat(oldFD, oldName, s.parentFD, s.targetName); err != nil {
		if !s.targetExists {
			return fmt.Errorf("swap staged data into place: %w", err)
		}
		rollbackErr := unix.Renameat(s.parentFD, s.safetyName, s.parentFD, s.targetName)
		if rollbackErr != nil {
			return fmt.Errorf("swap staged data into place: %w (rollback failed: %v; safety at %s retained)", err, rollbackErr, s.safetyPath)
		}
		return fmt.Errorf("swap staged data into place: %w", err)
	}
	return nil
}

func (s *stagedRestore) verifyTargetAfterSwap() error {
	var stat unix.Stat_t
	if err := unix.Fstatat(s.parentFD, s.targetName, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("inspect restored target %s: %w", s.targetPath, err)
	}
	if stat.Dev != s.restoredStat.Dev || stat.Ino != s.restoredStat.Ino || stat.Mode&unix.S_IFMT != s.restoredStat.Mode&unix.S_IFMT {
		return fmt.Errorf("restored target %s identity changed after swap", s.targetPath)
	}
	return nil
}

func (s *stagedRestore) verifyAfterSwap(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, result RestoreOutcome, kind, detailName string, retainSafety bool) (RestoreOutcome, error) {
	safety := s.safetyPath
	if err := s.verifyTargetAfterSwap(); err != nil {
		result.SafetyRetained = safetyPathExists(safety)
		return result, err
	}
	if driver.Type == "path" {
		if err := VerifyPathRestoredRootMetadata(s.targetPath, driver); err != nil {
			result.SafetyRetained = safetyPathExists(safety)
			return result, err
		}
	}
	if s.targetExists {
		if err := verifySafetyCopyIdentity(safety, s.targetStat, true); err != nil {
			result.SafetyRetained = safetyPathExists(safety)
			return result, fmt.Errorf("verify %s safety copy %s: %w", kind, safety, err)
		}
	}
	result.SafetyRetained = s.targetExists
	check, err := RunComponentCheck(ctx, runtime, componentName, driver, outcome)
	if err != nil {
		result.SafetyRetained = safetyPathExists(safety)
		return result, fmt.Errorf("%w (safety at %s retained)", err, safety)
	}
	result.Checks = append(result.Checks, check)
	s.removeStagingWithWarning(runtime)
	if retainSafety {
		result.SafetyRetained = s.targetExists
		if s.targetExists {
			result.Detail = fmt.Sprintf("restored %s %s (safety %s retained until all components verify)", kind, detailName, safety)
		} else {
			result.Detail = fmt.Sprintf("restored %s %s", kind, detailName)
		}
		return result, nil
	}
	if s.targetExists {
		if err := removeSafetyPath(safety); err != nil {
			result.SafetyRetained = safetyPathExists(safety)
			return result, fmt.Errorf("remove safety copy %s: %w", safety, err)
		}
	}
	result.SafetyRetained = false
	result.Detail = fmt.Sprintf("restored %s %s (safety %s removed after checks)", kind, detailName, safety)
	return result, nil
}

func (s *stagedRestore) removeStagingWithWarning(runtime Runtime) {
	if err := s.removeStaging(); err != nil && runtime.Warn != nil {
		runtime.Warn("warning: remove restore staging: %v", err)
	}
}

func (s *stagedRestore) removeStaging() error {
	if s.stagingFile == nil {
		return nil
	}
	var stat unix.Stat_t
	err := unix.Fstatat(s.parentFD, s.stagingName, &stat, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect staging %s for cleanup: %w", s.stagingPath, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Dev != s.stagingStat.Dev || stat.Ino != s.stagingStat.Ino {
		return fmt.Errorf("refusing to remove staging %s: directory identity changed", s.stagingPath)
	}
	dirFD, err := unix.Openat(s.parentFD, s.stagingName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open staging %s for cleanup: %w", s.stagingPath, err)
	}
	removeErr := removeTreeNoFollow(dirFD)
	_ = unix.Close(dirFD)
	if removeErr != nil {
		return fmt.Errorf("remove staging %s: %w", s.stagingPath, removeErr)
	}
	if err := unix.Unlinkat(s.parentFD, s.stagingName, unix.AT_REMOVEDIR); err != nil {
		return fmt.Errorf("remove staging %s: %w", s.stagingPath, err)
	}
	return nil
}

func removeTreeNoFollow(dirFD int) error {
	dupFD, err := unix.Dup(dirFD)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(dupFD), "")
	names, err := dir.Readdirnames(-1)
	_ = dir.Close()
	if err != nil {
		return err
	}
	for _, name := range names {
		var stat unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if stat.Mode&unix.S_IFMT == unix.S_IFDIR {
			childFD, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			removeErr := removeTreeNoFollow(childFD)
			_ = unix.Close(childFD)
			if removeErr != nil {
				return removeErr
			}
			if err := unix.Unlinkat(dirFD, name, unix.AT_REMOVEDIR); err != nil {
				return err
			}
			continue
		}
		if err := unix.Unlinkat(dirFD, name, 0); err != nil {
			return err
		}
	}
	return nil
}

func restorePaths(target, operationID, componentName string) (string, string) {
	target = filepath.Clean(target)
	parent := filepath.Dir(target)
	staging := filepath.Join(parent, ".fudge-staging-"+safeIdentifier(operationID)+"-"+safeIdentifier(componentName))
	safety := target + ".fudge-safety-" + safeIdentifier(operationID)
	return staging, safety
}

func revalidateStagedTargetIdentity(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, outcome *PreflightOutcome, target string) error {
	if runtime.VerifyLease != nil {
		if err := runtime.VerifyLease(ctx); err != nil {
			return fmt.Errorf("lease verification before %s target revalidation: %w", driver.Type, err)
		}
	}
	switch driver.Type {
	case "volume":
		return revalidateVolumeTarget(ctx, runtime, componentName, driver, outcome, target)
	case "path":
		return revalidatePathTarget(ctx, runtime, componentName, driver, outcome)
	default:
		return nil
	}
}

func revalidateServiceContainer(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, outcome *PreflightOutcome) (uncloudx.ContainerInfo, error) {
	if outcome.ServiceExists {
		if runtime.UC == nil {
			return uncloudx.ContainerInfo{}, fmt.Errorf("component %q: uncloud client unavailable to revalidate service %q before swap", componentName, driver.Service)
		}
		services, err := runtime.UC.ListServices(ctx)
		if err != nil {
			return uncloudx.ContainerInfo{}, fmt.Errorf("component %q: list services before swap: %w", componentName, err)
		}
		container, err := uncloudx.ResolveContainerAnyState(services, driver.Service, driver.Host, driver.Primary)
		if err != nil {
			return uncloudx.ContainerInfo{}, fmt.Errorf("component %q: re-resolve service %q container before swap: %w", componentName, driver.Service, err)
		}
		if container.ID != outcome.ContainerID {
			return uncloudx.ContainerInfo{}, fmt.Errorf("component %q: service %q container changed before swap: preflight %q, current %q", componentName, driver.Service, outcome.ContainerID, container.ID)
		}
		return container, nil
	}
	if driver.Service == "" {
		return uncloudx.ContainerInfo{}, nil
	}
	if runtime.UC == nil {
		return uncloudx.ContainerInfo{}, fmt.Errorf("component %q: uncloud client unavailable to revalidate service %q before swap", componentName, driver.Service)
	}
	services, err := runtime.UC.ListServices(ctx)
	if err != nil {
		return uncloudx.ContainerInfo{}, fmt.Errorf("component %q: list services before swap: %w", componentName, err)
	}
	container, err := uncloudx.ResolveContainerAnyState(services, driver.Service, driver.Host, driver.Primary)
	if err == nil {
		return uncloudx.ContainerInfo{}, fmt.Errorf("component %q: service %q container %q appeared before swap (preflight target was absent)", componentName, driver.Service, container.ID)
	}
	if !errors.Is(err, uncloudx.ErrNotFound) {
		return uncloudx.ContainerInfo{}, fmt.Errorf("component %q: re-resolve service %q before swap: %w", componentName, driver.Service, err)
	}
	return uncloudx.ContainerInfo{}, nil
}

func revalidateVolumeTarget(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, outcome *PreflightOutcome, target string) error {
	container, err := revalidateServiceContainer(ctx, runtime, componentName, driver, outcome)
	if err != nil {
		return err
	}
	if outcome.VolumeName == "" || outcome.Mountpoint == "" {
		return fmt.Errorf("component %q: volume target identity is incomplete", componentName)
	}
	volumeName, err := revalidateVolumeName(ctx, runtime, componentName, driver, outcome, container)
	if err != nil {
		return err
	}
	return verifyVolumeMountpoint(ctx, runtime, componentName, volumeName, outcome, target)
}

func revalidateVolumeName(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, outcome *PreflightOutcome, container uncloudx.ContainerInfo) (string, error) {
	if outcome.ServiceExists {
		if runtime.Docker == nil {
			return "", fmt.Errorf("component %q: docker client unavailable to revalidate volume %q before swap", componentName, outcome.VolumeName)
		}
		inspect, err := runtime.Docker.InspectContainer(ctx, outcome.ContainerID)
		if err != nil {
			return "", fmt.Errorf("component %q: inspect container %s before swap: %w", componentName, outcome.ContainerID, err)
		}
		resolved, err := resolveVolumeName(container, inspect, driver.Volume)
		if err != nil {
			return "", fmt.Errorf("component %q: re-resolve volume for service %q before swap: %w", componentName, driver.Service, err)
		}
		if resolved != outcome.VolumeName {
			return "", fmt.Errorf("component %q: service %q volume changed before swap: preflight %q, current %q", componentName, driver.Service, outcome.VolumeName, resolved)
		}
		return resolved, nil
	}
	if driver.Service == "" {
		return outcome.VolumeName, nil
	}
	resolved, err := resolveAbsentServiceVolume(ctx, runtime, driver.Volume)
	if err != nil {
		return "", fmt.Errorf("component %q: re-resolve declared volume before swap: %w", componentName, err)
	}
	if resolved != outcome.VolumeName {
		return "", fmt.Errorf("component %q: declared volume changed before swap: preflight %q, current %q", componentName, outcome.VolumeName, resolved)
	}
	return resolved, nil
}

func verifyVolumeMountpoint(ctx context.Context, runtime Runtime, componentName, volumeName string, outcome *PreflightOutcome, target string) error {
	if runtime.Docker == nil {
		return fmt.Errorf("component %q: docker client unavailable to revalidate volume %q before swap", componentName, volumeName)
	}
	volume, err := runtime.Docker.InspectVolume(ctx, volumeName)
	if err != nil {
		return fmt.Errorf("component %q: re-inspect volume %q before swap: %w", componentName, volumeName, err)
	}
	if volume.Mountpoint == "" || volume.Mountpoint != outcome.Mountpoint || volume.Mountpoint != target {
		return fmt.Errorf("component %q: volume %q mountpoint changed before swap: preflight %q, current %q", componentName, volumeName, outcome.Mountpoint, volume.Mountpoint)
	}
	info, err := os.Lstat(volume.Mountpoint)
	if err != nil {
		return fmt.Errorf("component %q: inspect volume %q mountpoint before swap: %w", componentName, volumeName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("component %q: volume %q mountpoint %s must be a non-symlink directory", componentName, volumeName, volume.Mountpoint)
	}
	return nil
}

func revalidatePathTarget(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, outcome *PreflightOutcome) error {
	if _, err := revalidateServiceContainer(ctx, runtime, componentName, driver, outcome); err != nil {
		return err
	}
	cleaned := filepath.Clean(driver.Path)
	if !filepath.IsAbs(cleaned) {
		return fmt.Errorf("component %q: target path %s must be absolute", componentName, driver.Path)
	}
	if outcome.Path != "" && cleaned != outcome.Path {
		return fmt.Errorf("component %q: target path changed before swap: preflight %q, current %q", componentName, outcome.Path, cleaned)
	}
	return nil
}

func validateStagingPaths(target, staging, safety string) (string, error) {
	if !filepath.IsAbs(target) || !filepath.IsAbs(staging) || !filepath.IsAbs(safety) {
		return "", fmt.Errorf("staging target, staging, and safety paths must be absolute")
	}
	if filepath.Clean(target) != target || filepath.Clean(staging) != staging || filepath.Clean(safety) != safety {
		return "", fmt.Errorf("staging paths must be clean (target=%q staging=%q safety=%q)", target, staging, safety)
	}
	parent := filepath.Dir(target)
	if filepath.Dir(staging) != parent {
		return "", fmt.Errorf("staging path %s is not in target parent %s", staging, parent)
	}
	return parent, nil
}

func ensureWithinStaging(staging, restored string) error {
	relative, err := filepath.Rel(staging, restored)
	if err != nil || filepath.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return fmt.Errorf("restored path %s escapes staging %s", restored, staging)
	}
	if relative == "." {
		return nil
	}
	current := staging
	for _, segment := range strings.Split(relative, string(filepath.Separator)) {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("restored path %s contains invalid segment %q", restored, segment)
		}
		current = filepath.Join(current, segment)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("restored path %s contains symlink %s", restored, current)
		}
	}
	return nil
}

// StagedPath resolves sourcePath inside staging and rejects traversal or symlink escapes.
func StagedPath(staging, sourcePath string) (string, error) {
	if !filepath.IsAbs(sourcePath) {
		return "", fmt.Errorf("snapshot source path %q must be absolute", sourcePath)
	}
	for _, segment := range strings.Split(sourcePath, "/") {
		if segment == ".." {
			return "", fmt.Errorf("snapshot source path %q contains traversal", sourcePath)
		}
	}
	cleaned := filepath.Clean(sourcePath)
	relative := strings.TrimPrefix(cleaned, "/")
	restored := filepath.Join(staging, relative)
	if err := ensureWithinStaging(staging, restored); err != nil {
		return "", err
	}
	return restored, nil
}

func stagedPath(staging, sourcePath string) (string, error) {
	return StagedPath(staging, sourcePath)
}

func restoredSnapshotPath(ctx context.Context, runtime Runtime, source s3store.ComponentRecord, staging string) (string, error) {
	sourcePaths, err := runtime.Restic.SnapshotPaths(ctx, source.SnapshotID, true)
	if err != nil {
		return "", fmt.Errorf("resolve volume snapshot source path: %w", err)
	}
	if len(sourcePaths) == 0 {
		return "", fmt.Errorf("volume snapshot %s has no recorded path", source.SnapshotID)
	}
	restored, err := stagedPath(staging, sourcePaths[0])
	if err != nil {
		return "", fmt.Errorf("staged volume data: %w", err)
	}
	if _, err := os.Lstat(restored); err != nil {
		return "", fmt.Errorf("staged volume data missing: %w", err)
	}
	return restored, nil
}

func restoredPathSnapshot(ctx context.Context, runtime Runtime, source s3store.ComponentRecord, staging string) (string, error) {
	sourcePath := source.Path
	if sourcePath == "" {
		sourcePaths, err := runtime.Restic.SnapshotPaths(ctx, source.SnapshotID, true)
		if err != nil {
			return "", fmt.Errorf("resolve path snapshot source path: %w", err)
		}
		if len(sourcePaths) == 0 {
			return "", fmt.Errorf("path snapshot %s has no recorded path", source.SnapshotID)
		}
		sourcePath = sourcePaths[0]
	}
	restored, err := stagedPath(staging, sourcePath)
	if err != nil {
		return "", fmt.Errorf("staged path data: %w", err)
	}
	if _, err := os.Lstat(restored); err != nil {
		return "", fmt.Errorf("staged path data missing: %w", err)
	}
	return restored, nil
}

func verifySafetyCopyIdentity(safety string, targetStat unix.Stat_t, targetExists bool) error {
	var stat unix.Stat_t
	if err := unix.Lstat(safety, &stat); err != nil {
		return fmt.Errorf("safety copy missing: %w", err)
	}
	if stat.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("safety copy is a symlink")
	}
	if !targetExists {
		return fmt.Errorf("safety copy exists but target was absent before swap")
	}
	if stat.Dev != targetStat.Dev || stat.Ino != targetStat.Ino || stat.Mode&unix.S_IFMT != targetStat.Mode&unix.S_IFMT {
		return fmt.Errorf("safety copy identity does not match pre-swap target")
	}
	return nil
}

func safetyPathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
