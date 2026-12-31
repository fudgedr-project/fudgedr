//go:build release

package provision

import (
	"errors"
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
	}

	clearBinaryEnv(t, "amd64")
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", strings.Repeat("0", 64))
	if _, err := ResolveFudgeBinary("amd64"); err == nil || !errors.Is(err, config.ErrUsage) ||
		!strings.Contains(err.Error(), "conflicts with the embedded") {
		t.Fatalf("release build accepted conflicting embedded hash override: %v", err)
	}
}
