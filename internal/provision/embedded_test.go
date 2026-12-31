package provision

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

type fakeEmbeddedSource struct {
	entries map[string][]byte
}

func (f fakeEmbeddedSource) Has(tool, arch string) bool {
	_, ok := f.entries[tool+"/"+arch]
	return ok
}

func (f fakeEmbeddedSource) Open(tool, arch string) (io.ReadCloser, error) {
	data, ok := f.entries[tool+"/"+arch]
	if !ok {
		return nil, fmt.Errorf("missing embedded %s linux/%s", tool, arch)
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func useFakeEmbedded(t *testing.T, entries map[string][]byte) {
	t.Helper()
	previous := embeddedBinaries
	embeddedBinaries = fakeEmbeddedSource{entries: entries}
	t.Cleanup(func() { embeddedBinaries = previous })
}

func gzipPayload(t *testing.T, data []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func clearBinaryEnv(t *testing.T, arch string) {
	t.Helper()
	upper := strings.ToUpper(arch)
	for _, key := range []string{
		"FUDGE_FUDGE_BINARY", "FUDGE_FUDGE_BINARY_" + upper,
		"FUDGE_RESTIC_BINARY", "FUDGE_RESTIC_BINARY_" + upper,
		"FUDGE_FUDGE_SHA256_" + upper, "FUDGE_RESTIC_SHA256_" + upper,
		"FUDGE_VERSION", "FUDGE_RESTIC_VERSION",
	} {
		t.Setenv(key, "")
	}
}

func setEmbeddedPin(t *testing.T, tool, arch, hash string) {
	t.Helper()
	var pins map[string]string
	if tool == "fudge" {
		pins = pinnedFudgeSHA256
	} else {
		pins = pinnedResticSHA256
	}
	saved, had := pins[arch]
	pins[arch] = hash
	t.Cleanup(func() {
		if had {
			pins[arch] = saved
		} else {
			delete(pins, arch)
		}
	})
}

func embeddedFixture(t *testing.T, arch string) (fudgePayload, resticPayload []byte) {
	t.Helper()
	fudgePayload = []byte("embedded-fudge-" + arch)
	resticPayload = []byte("embedded-restic-" + arch)
	useFakeEmbedded(t, map[string][]byte{
		"fudge/" + arch:  gzipPayload(t, fudgePayload),
		"restic/" + arch: gzipPayload(t, resticPayload),
	})
	setEmbeddedPin(t, "fudge", arch, sha256Hex(fudgePayload))
	setEmbeddedPin(t, "restic", arch, sha256Hex(resticPayload))
	return fudgePayload, resticPayload
}

// Spec: PROV-010
func TestEmbeddedBinaryResolutionAndPrecedence(t *testing.T) {
	arch := "amd64"
	clearBinaryEnv(t, arch)
	fudgePayload, resticPayload := embeddedFixture(t, arch)

	fudgeArtifact, err := ResolveFudgeBinary(arch)
	if err != nil {
		t.Fatalf("resolve embedded fudge: %v", err)
	}
	if fudgeArtifact.Path != "" || fudgeArtifact.Version != buildinfo.Version {
		t.Fatalf("embedded fudge artifact = %+v", fudgeArtifact)
	}
	if err := fudgeArtifact.Verify(); err != nil {
		t.Fatalf("verify embedded fudge: %v", err)
	}
	if data, err := fudgeArtifact.readBytes(); err != nil || !bytes.Equal(data, fudgePayload) {
		t.Fatalf("embedded fudge bytes = %q, err=%v", data, err)
	}

	resticArtifact, err := ResolveResticBinary(arch)
	if err != nil {
		t.Fatalf("resolve embedded restic: %v", err)
	}
	if resticArtifact.Path != "" || resticArtifact.Version != PinnedResticVersion {
		t.Fatalf("embedded restic artifact = %+v", resticArtifact)
	}
	if err := resticArtifact.Verify(); err != nil {
		t.Fatalf("verify embedded restic: %v", err)
	}
	if data, err := resticArtifact.readBytes(); err != nil || !bytes.Equal(data, resticPayload) {
		t.Fatalf("embedded restic bytes = %q, err=%v", data, err)
	}

	externalPath := filepath.Join(t.TempDir(), "fudge-linux-amd64")
	externalData := []byte("external-fudge")
	if err := os.WriteFile(externalPath, externalData, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FUDGE_FUDGE_BINARY_AMD64", externalPath)
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", sha256Hex(externalData))
	externalArtifact, err := ResolveFudgeBinary(arch)
	if err != nil {
		t.Fatalf("resolve explicit external fudge: %v", err)
	}
	if externalArtifact.Path != externalPath || externalArtifact.SHA256 != sha256Hex(externalData) {
		t.Fatalf("explicit path did not override embedded payload: %+v", externalArtifact)
	}
	if err := externalArtifact.Verify(); err != nil {
		t.Fatalf("verify explicit external fudge: %v", err)
	}
}

// Spec: PROV-010
func TestEmbeddedBinaryRejectsConflictingOverrides(t *testing.T) {
	arch := "amd64"
	clearBinaryEnv(t, arch)
	embeddedFixture(t, arch)

	conflictingHash := strings.Repeat("0", 64)
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", conflictingHash)
	if _, err := ResolveFudgeBinary(arch); err == nil || !errors.Is(err, config.ErrUsage) ||
		!strings.Contains(err.Error(), "FUDGE_FUDGE_SHA256_AMD64") ||
		!strings.Contains(err.Error(), "conflicts with the embedded") ||
		!strings.Contains(err.Error(), "FUDGE_FUDGE_BINARY_AMD64") {
		t.Fatalf("conflicting embedded fudge hash error = %v", err)
	}
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", sha256Hex([]byte("embedded-fudge-"+arch)))
	if artifact, err := ResolveFudgeBinary(arch); err != nil || artifact.Warning != "" {
		t.Fatalf("matching embedded fudge hash rejected or warned: artifact=%+v err=%v", artifact, err)
	}
	t.Setenv("FUDGE_FUDGE_SHA256_AMD64", "")
	t.Setenv("FUDGE_VERSION", "9.9.9")
	if _, err := ResolveFudgeBinary(arch); err == nil || !errors.Is(err, config.ErrUsage) ||
		!strings.Contains(err.Error(), "FUDGE_VERSION") ||
		!strings.Contains(err.Error(), "conflicts with the embedded") {
		t.Fatalf("conflicting embedded fudge version error = %v", err)
	}
	t.Setenv("FUDGE_VERSION", buildinfo.Version)
	if _, err := ResolveFudgeBinary(arch); err != nil {
		t.Fatalf("matching embedded fudge version rejected: %v", err)
	}
	t.Setenv("FUDGE_VERSION", "")
	t.Setenv("FUDGE_RESTIC_SHA256_AMD64", conflictingHash)
	if _, err := ResolveResticBinary(arch); err == nil || !errors.Is(err, config.ErrUsage) ||
		!strings.Contains(err.Error(), "FUDGE_RESTIC_SHA256_AMD64") ||
		!strings.Contains(err.Error(), "conflicts with the embedded") {
		t.Fatalf("conflicting embedded restic hash error = %v", err)
	}
	t.Setenv("FUDGE_RESTIC_SHA256_AMD64", sha256Hex([]byte("embedded-restic-"+arch)))
	t.Setenv("FUDGE_RESTIC_VERSION", "0.99.0")
	if _, err := ResolveResticBinary(arch); err == nil || !errors.Is(err, config.ErrUsage) ||
		!strings.Contains(err.Error(), "FUDGE_RESTIC_VERSION") ||
		!strings.Contains(err.Error(), "conflicts with the embedded") {
		t.Fatalf("conflicting embedded restic version error = %v", err)
	}
	t.Setenv("FUDGE_RESTIC_VERSION", PinnedResticVersion)
	if _, err := ResolveResticBinary(arch); err != nil {
		t.Fatalf("matching embedded restic version rejected: %v", err)
	}
}

// Spec: PROV-010
func TestResolveBinaryRejectsEmptyNormalizedVersion(t *testing.T) {
	arch := "amd64"
	clearBinaryEnv(t, arch)
	t.Setenv("FUDGE_VERSION", "v")
	if _, err := ResolveFudgeBinary(arch); err == nil || !errors.Is(err, config.ErrUsage) ||
		!strings.Contains(err.Error(), "empty after normalization") {
		t.Fatalf("empty normalized fudge version error = %v", err)
	}
	t.Setenv("FUDGE_VERSION", "")
	t.Setenv("FUDGE_RESTIC_VERSION", "v")
	if _, err := ResolveResticBinary(arch); err == nil || !errors.Is(err, config.ErrUsage) ||
		!strings.Contains(err.Error(), "empty after normalization") {
		t.Fatalf("empty normalized restic version error = %v", err)
	}
}

// Spec: PROV-010
func TestEmbeddedBinaryMissingPinFailsClosed(t *testing.T) {
	arch := "amd64"
	clearBinaryEnv(t, arch)
	embeddedFixture(t, arch)
	setEmbeddedPin(t, "fudge", arch, "")
	setEmbeddedPin(t, "restic", arch, "")

	if _, err := ResolveFudgeBinaryWithOptions(arch, BinaryResolveOptions{AllowUnpinned: true}); err == nil ||
		!errors.Is(err, config.ErrUsage) || !strings.Contains(err.Error(), "compiled-in SHA-256 pin is missing") {
		t.Fatalf("missing embedded fudge pin error = %v", err)
	}
	if _, err := ResolveResticBinary(arch); err == nil || !errors.Is(err, config.ErrUsage) ||
		!strings.Contains(err.Error(), "compiled-in SHA-256 pin is missing") {
		t.Fatalf("missing embedded restic pin error = %v", err)
	}
}

// Spec: PROV-010
func TestEmbeddedBinaryCorruptPayloadFailsBeforeUpload(t *testing.T) {
	arch := "amd64"
	clearBinaryEnv(t, arch)
	useFakeEmbedded(t, map[string][]byte{
		"fudge/" + arch: []byte("not-gzip"),
	})
	setEmbeddedPin(t, "fudge", arch, strings.Repeat("a", 64))
	artifact, err := ResolveFudgeBinary(arch)
	if err != nil {
		t.Fatalf("resolve corrupt embedded payload: %v", err)
	}
	if err := artifact.Verify(); err == nil || !strings.Contains(err.Error(), "decompress embedded fudge linux/amd64 binary") {
		t.Fatalf("corrupt embedded payload verification error = %v", err)
	}
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	runner := fakeSSH(t, logPath, `exit 0`)
	if _, err := UploadBinary(context.Background(), runner, sshx.Target{SSH: "root@host"}, "/usr/local/bin/fudge", artifact); err == nil ||
		!strings.Contains(err.Error(), "decompress embedded") {
		t.Fatalf("corrupt embedded upload error = %v", err)
	}
	if data, readErr := os.ReadFile(logPath); readErr == nil && strings.TrimSpace(string(data)) != "" {
		t.Fatal("ssh commands ran for corrupt embedded payload")
	}

	payload := []byte("actual-embedded-payload")
	useFakeEmbedded(t, map[string][]byte{
		"fudge/" + arch: gzipPayload(t, payload),
	})
	setEmbeddedPin(t, "fudge", arch, sha256Hex([]byte("different-payload")))
	mismatchArtifact, err := ResolveFudgeBinary(arch)
	if err != nil {
		t.Fatalf("resolve mismatched embedded payload: %v", err)
	}
	if err := mismatchArtifact.Verify(); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("mismatched embedded payload verification error = %v", err)
	}
	logPath = filepath.Join(t.TempDir(), "ssh-mismatch.log")
	runner = fakeSSH(t, logPath, `exit 0`)
	if _, err := UploadBinary(context.Background(), runner, sshx.Target{SSH: "root@host"}, "/usr/local/bin/fudge", mismatchArtifact); err == nil ||
		!strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("mismatched embedded upload error = %v", err)
	}
	if data, readErr := os.ReadFile(logPath); readErr == nil && strings.TrimSpace(string(data)) != "" {
		t.Fatal("ssh commands ran for mismatched embedded payload")
	}
}

// Spec: PROV-010
func TestBinaryResolutionSiblingFallbackAndEmbeddedPrecedence(t *testing.T) {
	arch := "amd64"
	clearBinaryEnv(t, arch)
	directory := t.TempDir()
	sibling := filepath.Join(directory, "fudge-linux-"+arch)
	siblingData := []byte("sibling-fudge")
	if err := os.WriteFile(sibling, siblingData, 0o755); err != nil {
		t.Fatal(err)
	}
	previousExecutable := executablePath
	executablePath = func() (string, error) {
		return filepath.Join(directory, "fudgectl"), nil
	}
	t.Cleanup(func() { executablePath = previousExecutable })
	setEmbeddedPin(t, "fudge", arch, sha256Hex(siblingData))

	useFakeEmbedded(t, map[string][]byte{})
	siblingArtifact, err := ResolveFudgeBinary(arch)
	if err != nil {
		t.Fatalf("resolve sibling fudge without embedded payload: %v", err)
	}
	if siblingArtifact.Path != sibling {
		t.Fatalf("sibling fallback resolved %q, want %q", siblingArtifact.Path, sibling)
	}

	embeddedPayload := []byte("embedded-fudge-precedence")
	useFakeEmbedded(t, map[string][]byte{
		"fudge/" + arch: gzipPayload(t, embeddedPayload),
	})
	setEmbeddedPin(t, "fudge", arch, sha256Hex(embeddedPayload))
	embeddedArtifact, err := ResolveFudgeBinary(arch)
	if err != nil {
		t.Fatalf("resolve embedded fudge with sibling present: %v", err)
	}
	if embeddedArtifact.Path != "" {
		t.Fatalf("sibling shadowed embedded payload: %+v", embeddedArtifact)
	}
	if data, err := embeddedArtifact.readBytes(); err != nil || !bytes.Equal(data, embeddedPayload) {
		t.Fatalf("embedded precedence bytes = %q, err=%v", data, err)
	}
}

// Spec: PROV-010
func TestEmbeddedBinaryUploadUsesDecompressedBytes(t *testing.T) {
	arch := "amd64"
	clearBinaryEnv(t, arch)
	payload, _ := embeddedFixture(t, arch)
	artifact, err := ResolveFudgeBinary(arch)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256Hex(payload)
	marker := filepath.Join(t.TempDir(), "uploaded")
	logPath := filepath.Join(t.TempDir(), "ssh.log")
	body := fmt.Sprintf(`marker=%s
case "$last" in
  *mktemp*) : > "$marker" ;;
  *sha256sum*) if [ -f "$marker" ]; then printf '%%s\n' %s; fi ;;
  *"stat -c"*) echo "755 root:root" ;;
esac`, sshx.ShellQuote(marker), sshx.ShellQuote(hash))
	runner := fakeSSH(t, logPath, body)
	changed, err := UploadBinary(context.Background(), runner, sshx.Target{SSH: "root@host"}, "/usr/local/bin/fudge", artifact)
	if err != nil {
		t.Fatalf("upload embedded binary: %v", err)
	}
	if !changed {
		t.Fatal("embedded binary upload reported unchanged")
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(logged, payload) {
		t.Fatalf("upload did not send decompressed embedded bytes: %s", logged)
	}
}
