package drivers

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

const defaultSpoolDir = "/var/lib/fudge/spool"

// allowUntrustedExplicitSpoolDirForTests is set only by TestMain in package
// drivers; production binaries always enforce root ownership on FUDGE_SPOOL_DIR.
var allowUntrustedExplicitSpoolDirForTests bool

// SpoolRootDir returns the configured disk-backed spool directory. Both the
// default and explicit FUDGE_SPOOL_DIR must be a root-owned 0700 non-symlink
// directory; unprivileged fallback to the system temp directory is allowed only
// for an e2e build (-tags e2e) or the package test binary.
func SpoolRootDir() (string, error) {
	if dir := strings.TrimSpace(os.Getenv("FUDGE_SPOOL_DIR")); dir != "" {
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
			return "", fmt.Errorf("spool dir %q must be a clean absolute path", dir)
		}
		if err := ensureRootSpoolDir(dir); err != nil {
			if testmode.Enabled() || allowUntrustedExplicitSpoolDirForTests {
				return dir, nil
			}
			return "", fmt.Errorf("spool dir %s unavailable: %w (must be a root-owned 0700 non-symlink directory)", dir, err)
		}
		return dir, nil
	}
	return spoolRootDirFor(defaultSpoolDir)
}

func spoolRootDirFor(defaultDir string) (string, error) {
	err := ensureRootSpoolDir(defaultDir)
	if err == nil {
		return defaultDir, nil
	}
	if testmode.Enabled() {
		return os.TempDir(), nil
	}
	return "", fmt.Errorf("spool root %s unavailable: %w (set FUDGE_SPOOL_DIR or build with -tags e2e for tests)", defaultDir, err)
}

func ensureRootSpoolDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("must not be a symlink")
	}
	if !info.IsDir() {
		return fmt.Errorf("must be a directory")
	}
	if info.Mode().Perm() != 0o700 {
		return fmt.Errorf("must be a root-owned 0700 directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return fmt.Errorf("must be owned by root")
	}
	return nil
}

// spoolOperationDirName maps an operation ID to a filesystem-safe directory
// name. Long IDs keep a 31-character readable prefix plus a SHA-256 suffix so
// distinct operation IDs sharing a long prefix cannot collide.
func spoolOperationDirName(operationID string) string {
	sanitized := identifierPattern.ReplaceAllString(operationID, "_")
	if sanitized == "" {
		sanitized = "x"
	}
	if len(sanitized) <= 48 {
		return sanitized
	}
	hash := sha256.Sum256([]byte(operationID))
	suffix := "_" + hex.EncodeToString(hash[:8])
	return sanitized[:48-len(suffix)] + suffix
}

// SpoolDirFor creates a unique invocation spool directory for runtime. The
// unique leaf prevents concurrent invocations that share an operation ID (or
// tests) from deleting each other's spool files; stale recovery removes the
// parent operation directory.
func SpoolDirFor(runtime Runtime, operationID string) (string, error) {
	root := strings.TrimSpace(runtime.ScratchDir)
	if root == "" {
		var err error
		root, err = SpoolRootDir()
		if err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	parent := root
	if strings.TrimSpace(operationID) != "" {
		parent = filepath.Join(root, spoolOperationDirName(operationID))
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return "", err
		}
	}
	dir, err := os.MkdirTemp(parent, "spool-")
	if err != nil {
		return "", err
	}
	return dir, nil
}

// RemoveSpoolDir removes an invocation spool directory and optionally its
// now-empty operation parent directory.
func RemoveSpoolDir(spoolDir string, removeParent bool) {
	if spoolDir == "" {
		return
	}
	_ = os.RemoveAll(spoolDir)
	if removeParent {
		_ = os.Remove(filepath.Dir(spoolDir))
	}
}

// CleanupSpoolDirFor removes a stale operation-scoped spool directory using
// runtime.ScratchDir when configured.
func CleanupSpoolDirFor(runtime Runtime, operationID string) error {
	if strings.TrimSpace(operationID) == "" {
		return nil
	}
	root := strings.TrimSpace(runtime.ScratchDir)
	if root == "" {
		var err error
		root, err = SpoolRootDir()
		if err != nil {
			return err
		}
	}
	return os.RemoveAll(filepath.Join(root, spoolOperationDirName(operationID)))
}

// CleanupSpoolDir removes a stale operation-scoped spool directory.
func CleanupSpoolDir(operationID string) error {
	return CleanupSpoolDirFor(Runtime{}, operationID)
}
