//go:build release

package provision

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
)

// Spec: PROV-010
func TestEmbeddedReleaseArtifacts(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		clearBinaryEnv(t, arch)
		fudgeArtifact, err := ResolveFudgeBinary(arch)
		if err != nil {
			t.Fatalf("resolve embedded fudge linux/%s: %v", arch, err)
		}
		if fudgeArtifact.Path != "" {
			t.Fatalf("fudge linux/%s did not resolve from embedded payload: %+v", arch, fudgeArtifact)
		}
		if fudgeArtifact.SHA256 != pinnedFudgeSHA256[arch] {
			t.Fatalf("fudge linux/%s pin = %s, want compiled-in %s", arch, fudgeArtifact.SHA256, pinnedFudgeSHA256[arch])
		}
		if fudgeArtifact.Version != buildinfo.Version {
			t.Fatalf("fudge linux/%s version = %q, want %q", arch, fudgeArtifact.Version, buildinfo.Version)
		}
		if err := fudgeArtifact.Verify(); err != nil {
			t.Fatalf("verify embedded fudge linux/%s: %v", arch, err)
		}
		verifyEmbeddedBinaryExecution(t, "fudge", arch, fudgeArtifact, buildinfo.Version, "--version")

		resticArtifact, err := ResolveResticBinary(arch)
		if err != nil {
			t.Fatalf("resolve embedded restic linux/%s: %v", arch, err)
		}
		if resticArtifact.Path != "" {
			t.Fatalf("restic linux/%s did not resolve from embedded payload: %+v", arch, resticArtifact)
		}
		if resticArtifact.SHA256 != pinnedResticSHA256[arch] {
			t.Fatalf("restic linux/%s pin = %s, want compiled-in %s", arch, resticArtifact.SHA256, pinnedResticSHA256[arch])
		}
		if resticArtifact.Version != PinnedResticVersion {
			t.Fatalf("restic linux/%s version = %q, want %q", arch, resticArtifact.Version, PinnedResticVersion)
		}
		if err := resticArtifact.Verify(); err != nil {
			t.Fatalf("verify embedded restic linux/%s: %v", arch, err)
		}
		verifyEmbeddedBinaryExecution(t, "restic", arch, resticArtifact, PinnedResticVersion, "version")
	}

	clearBinaryEnv(t, "amd64")
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", strings.Repeat("0", 64))
	if _, err := ResolveFudgeBinary("amd64"); err == nil || !errors.Is(err, config.ErrUsage) ||
		!strings.Contains(err.Error(), "conflicts with the embedded") {
		t.Fatalf("release build accepted conflicting embedded hash override: %v", err)
	}
}

func verifyEmbeddedBinaryExecution(t *testing.T, tool, arch string, artifact *BinaryArtifact, wantVersion, versionArg string) {
	t.Helper()
	if runtime.GOOS != "linux" || runtime.GOARCH != arch {
		return
	}
	data, err := artifact.readBytes()
	if err != nil {
		t.Fatalf("read embedded %s linux/%s: %v", tool, arch, err)
	}
	path := filepath.Join(t.TempDir(), tool)
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatalf("write embedded %s linux/%s: %v", tool, arch, err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatalf("chmod embedded %s linux/%s: %v", tool, arch, err)
	}
	output, err := exec.Command(path, versionArg).CombinedOutput()
	if err != nil {
		t.Fatalf("run embedded %s linux/%s %s: %v\n%s", tool, arch, versionArg, err, output)
	}
	got := normalizeBinaryVersion(tool, string(output))
	if got != wantVersion {
		t.Fatalf("embedded %s linux/%s version = %q, want %q (output %q)", tool, arch, got, wantVersion, output)
	}
}
