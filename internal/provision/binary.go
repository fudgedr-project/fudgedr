package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

const (
	PinnedUncloudMajorMinor = "0.22"
	PinnedDockerVersion     = "29.10.1"
	PinnedResticVersion     = "0.20.0"
)

// pinnedResticSHA256 maps Linux architectures to the release-pinned restic
// 0.20.0 binary SHA-256 checksums.
var pinnedResticSHA256 = map[string]string{
	"amd64": "c109579d3a1a4d26094bef5400ac5645fceb1043414c05f51b8fb48272001c72",
	"arm64": "763416877dfa22cd26ac032b9cf45ea3f3363c6dad1070fa97044e4b7cf90e7b",
}

// pinnedFudgeSHA256 maps Linux architectures to release-pinned fudge binary
// checksums. Release builds inject the architecture digests via -ldflags -X.
var (
	pinnedFudgeSHA256AMD64 string
	pinnedFudgeSHA256ARM64 string
	pinnedFudgeSHA256      = map[string]string{}
)

func init() {
	pinnedFudgeSHA256["amd64"] = strings.ToLower(strings.TrimSpace(pinnedFudgeSHA256AMD64))
	pinnedFudgeSHA256["arm64"] = strings.ToLower(strings.TrimSpace(pinnedFudgeSHA256ARM64))
}

// BinaryResolveOptions controls explicit binary pinning relaxations.
type BinaryResolveOptions struct {
	AllowUnpinned bool
}

// BinaryArtifact describes a host binary to ship.
type BinaryArtifact struct {
	Path    string
	SHA256  string
	Version string
	Warning string
	label   string
	read    func() ([]byte, error)
}

func (a *BinaryArtifact) displayName() string {
	if a.label != "" {
		return a.label
	}
	return a.Path
}

func (a *BinaryArtifact) readBytes() ([]byte, error) {
	if a.read != nil {
		return a.read()
	}
	data, err := os.ReadFile(a.Path)
	if err != nil {
		return nil, fmt.Errorf("read binary %s: %w", a.displayName(), err)
	}
	return data, nil
}

// Verify reads the artifact bytes and verifies the pinned SHA-256.
func (a *BinaryArtifact) Verify() error {
	data, err := a.readBytes()
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	want := strings.ToLower(strings.TrimSpace(a.SHA256))
	if got != want {
		return fmt.Errorf("binary %s checksum mismatch: got %s, want %s", a.displayName(), got, a.SHA256)
	}
	return nil
}

type hostBinarySpec struct {
	tool           string
	arch           string
	binaryEnvBase  string
	hashEnvBase    string
	versionEnvKey  string
	defaultVersion string
	embeddedHash   string
	allowUnpinned  bool
}

var executablePath = os.Executable

// ResolveFudgeBinary returns the fudge binary for a Linux architecture.
func ResolveFudgeBinary(arch string) (*BinaryArtifact, error) {
	return ResolveFudgeBinaryWithOptions(arch, BinaryResolveOptions{})
}

// ResolveFudgeBinaryWithOptions returns the fudge binary for a Linux architecture.
func ResolveFudgeBinaryWithOptions(arch string, opts BinaryResolveOptions) (*BinaryArtifact, error) {
	return resolveHostBinary(hostBinarySpec{
		tool:           "fudge",
		arch:           arch,
		binaryEnvBase:  "FUDGE_FUDGE_BINARY",
		hashEnvBase:    "FUDGE_FUDGE_SHA256_",
		versionEnvKey:  "FUDGE_VERSION",
		defaultVersion: buildinfo.Version,
		embeddedHash:   pinnedFudgeSHA256[arch],
		allowUnpinned:  opts.AllowUnpinned || testmode.Compiled(),
	})
}

// ResolveResticBinary returns the restic binary for a Linux architecture.
func ResolveResticBinary(arch string) (*BinaryArtifact, error) {
	return resolveHostBinary(hostBinarySpec{
		tool:           "restic",
		arch:           arch,
		binaryEnvBase:  "FUDGE_RESTIC_BINARY",
		hashEnvBase:    "FUDGE_RESTIC_SHA256_",
		versionEnvKey:  "FUDGE_RESTIC_VERSION",
		defaultVersion: PinnedResticVersion,
		embeddedHash:   pinnedResticSHA256[arch],
		allowUnpinned:  false,
	})
}

func resolveHostBinary(spec hostBinarySpec) (*BinaryArtifact, error) {
	versionEnv := strings.TrimSpace(os.Getenv(spec.versionEnvKey))
	version := versionEnv
	if version == "" {
		version = spec.defaultVersion
	}
	if normalizeBinaryVersion(spec.tool, version) == "" {
		return nil, fmt.Errorf("%w: %s version %q is empty after normalization", config.ErrUsage, spec.tool, version)
	}
	upperArch := strings.ToUpper(spec.arch)
	envKey := spec.binaryEnvBase + "_" + upperArch
	hashEnvKey := spec.hashEnvBase + upperArch
	path := os.Getenv(envKey)
	if path == "" {
		path = os.Getenv(spec.binaryEnvBase)
	}
	if path != "" {
		artifact, err := resolvePinnedBinary(path, version, hashEnvKey, spec.embeddedHash, spec.allowUnpinned)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", config.ErrUsage, err)
		}
		return artifact, nil
	}
	if embeddedBinaries.Has(spec.tool, spec.arch) {
		artifact, err := resolveEmbeddedBinary(spec, versionEnv)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", config.ErrUsage, err)
		}
		return artifact, nil
	}
	executable, err := executablePath()
	if err == nil {
		dir := filepath.Dir(executable)
		candidate := filepath.Join(dir, spec.tool+"-linux-"+spec.arch)
		if _, statErr := os.Stat(candidate); statErr == nil {
			artifact, resolveErr := resolvePinnedBinary(candidate, version, hashEnvKey, spec.embeddedHash, spec.allowUnpinned)
			if resolveErr != nil {
				return nil, fmt.Errorf("%w: %v", config.ErrUsage, resolveErr)
			}
			return artifact, nil
		}
	}
	return nil, fmt.Errorf("%w: %s binary for linux/%s is not configured (set %s or %s)", config.ErrUsage, spec.tool, spec.arch, envKey, spec.binaryEnvBase)
}

func resolveEmbeddedBinary(spec hostBinarySpec, versionOverride string) (*BinaryArtifact, error) {
	pin := strings.ToLower(strings.TrimSpace(spec.embeddedHash))
	if pin == "" {
		return nil, fmt.Errorf("refusing embedded %s binary for linux/%s: compiled-in SHA-256 pin is missing", spec.tool, spec.arch)
	}
	if decoded, err := hex.DecodeString(pin); err != nil || len(decoded) != sha256.Size {
		return nil, fmt.Errorf("refusing embedded %s binary for linux/%s: compiled-in SHA-256 pin is not a SHA-256 hex digest", spec.tool, spec.arch)
	}
	upperArch := strings.ToUpper(spec.arch)
	hashEnvKey := spec.hashEnvBase + upperArch
	binaryEnvKey := spec.binaryEnvBase + "_" + upperArch
	if override := strings.ToLower(strings.TrimSpace(os.Getenv(hashEnvKey))); override != "" && override != pin {
		return nil, fmt.Errorf("%s=%s conflicts with the embedded %s linux/%s SHA-256 pin %s; set %s to supply a matching binary or unset %s", hashEnvKey, override, spec.tool, spec.arch, pin, binaryEnvKey, hashEnvKey)
	}
	if versionOverride != "" && normalizeBinaryVersion(spec.tool, versionOverride) != normalizeBinaryVersion(spec.tool, spec.defaultVersion) {
		return nil, fmt.Errorf("%s=%s conflicts with the embedded %s linux/%s version %s; set %s to supply a matching binary or unset %s", spec.versionEnvKey, versionOverride, spec.tool, spec.arch, spec.defaultVersion, binaryEnvKey, spec.versionEnvKey)
	}
	return &BinaryArtifact{
		SHA256:  pin,
		Version: spec.defaultVersion,
		label:   "embedded " + spec.tool + " linux/" + spec.arch,
		read: func() ([]byte, error) {
			return readEmbeddedBinary(spec.tool, spec.arch)
		},
	}, nil
}

func resolvePinnedBinary(path, version, hashEnvKey, embeddedHash string, trustLocalHash bool) (*BinaryArtifact, error) {
	version = strings.TrimSpace(version)
	if version == "" {
		return nil, fmt.Errorf("binary %s version is not configured (set FUDGE_VERSION or FUDGE_RESTIC_VERSION)", path)
	}
	expectedHash := strings.ToLower(strings.TrimSpace(os.Getenv(hashEnvKey)))
	if expectedHash == "" {
		switch {
		case embeddedHash != "":
			expectedHash = embeddedHash
		case trustLocalHash:
			// The local artifact hash is the expected hash for uploads and
			// remote verification when no explicit override is configured.
			artifact, err := artifactFromPath(path, version)
			if err != nil {
				return nil, err
			}
			return artifact, nil
		default:
			return nil, fmt.Errorf("refusing unverified binary %s: %s is not set", path, hashEnvKey)
		}
	}
	if decoded, err := hex.DecodeString(expectedHash); err != nil || len(decoded) != sha256.Size {
		return nil, fmt.Errorf("refusing unverified binary %s: %s is not a SHA-256 hex digest", path, hashEnvKey)
	}
	artifact, err := artifactFromPath(path, version)
	if err != nil {
		return nil, err
	}
	if artifact.SHA256 != expectedHash {
		return nil, fmt.Errorf("binary %s checksum mismatch: got %s, want %s (%s)", path, artifact.SHA256, expectedHash, hashEnvKey)
	}
	if embeddedHash != "" && !strings.EqualFold(expectedHash, embeddedHash) {
		artifact.Warning = fmt.Sprintf("%s overrides the compiled-in release SHA-256 pin for %s", hashEnvKey, path)
	}
	return artifact, nil
}

func artifactFromPath(path, version string) (*BinaryArtifact, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read binary %s: %w", path, err)
	}
	sum := sha256.Sum256(data)
	return &BinaryArtifact{Path: path, SHA256: hex.EncodeToString(sum[:]), Version: version}, nil
}

// EnvState is the reconciliation state persisted in S3 and mirrored locally
// for legacy readers.
type EnvState = s3store.SyncState

// HostState records what was reconciled on a host.
type HostState = s3store.SyncHostState

// StatePath returns the local state file path for a project/env.
func StatePath(configDir, project, env string) string {
	return filepath.Join(configDir, ".fudgectl-state", config.EnvKey(project, env)+".json")
}

// LoadState loads reconciliation state, returning an empty state when absent.
func LoadState(configDir, project, env string) (*EnvState, error) {
	path := StatePath(configDir, project, env)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &EnvState{Project: project, Env: env, Hosts: map[string]HostState{}}, nil
		}
		return nil, err
	}
	var state EnvState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("parse state %s: %w", path, err)
	}
	if state.Hosts == nil {
		state.Hosts = map[string]HostState{}
	}
	return &state, nil
}

// SaveState writes reconciliation state atomically and updates UpdatedAt.
func SaveState(configDir string, state *EnvState) error {
	state.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return writeLocalState(configDir, state)
}

func writeLocalState(configDir string, state *EnvState) error {
	path := StatePath(configDir, state.Project, state.Env)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempPath)
	}
	if err := temp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := temp.Write(append(data, '\n')); err != nil {
		cleanup()
		return err
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return nil
}

// ListStateFiles returns all env state files in the config directory.
func ListStateFiles(configDir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(configDir, ".fudgectl-state"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	paths := []string{}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			paths = append(paths, filepath.Join(configDir, ".fudgectl-state", entry.Name()))
		}
	}
	return paths, nil
}
