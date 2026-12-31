package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

// Spec: DRV-022
func TestResolveComponentContainerAllowsStoppedAndAbsentSQLiteService(t *testing.T) {
	t.Parallel()
	driver := config.DriverConfig{Type: "sqlite", Host: "host-a", Service: "app"}
	services := []uncloudx.ServiceInfo{{
		Name: "app",
		Containers: []uncloudx.ContainerInfo{{
			ID: "ctr-stopped", Name: "app-1", MachineName: "host-a", Running: false,
		}},
	}}
	containerID, err := resolveComponentContainer(services, "db", driver)
	if err != nil {
		t.Fatalf("stopped sqlite container rejected: %v", err)
	}
	if containerID != "ctr-stopped" {
		t.Fatalf("container id = %q", containerID)
	}
	containerID, err = resolveComponentContainer(nil, "db", driver)
	if err != nil {
		t.Fatalf("absent sqlite service rejected: %v", err)
	}
	if containerID != "" {
		t.Fatalf("absent sqlite container id = %q", containerID)
	}
}

func sqliteDumpRestic(t *testing.T, payload string) *resticx.Client {
	t.Helper()
	client := resticx.New(resticx.Repo{Binary: filepath.Join(t.TempDir(), "restic")})
	client.RunFunc = func(_ context.Context, _ []string, _ io.Reader, _ []*os.File, stdout, _ io.Writer) (int, error) {
		_, err := io.WriteString(stdout, payload)
		return 0, err
	}
	return client
}

// Spec: DRV-022, DRV-020
func TestValidateDumpsSQLiteValidatesImageAndStreamHash(t *testing.T) {
	t.Parallel()
	payload := []byte("sqlite-dump-payload")
	sum := sha256.Sum256(payload)
	rt := &Runtime{Config: &config.Config{
		Validation: config.ValidationConfig{DumpParse: true},
		Drivers:    map[string]config.DriverConfig{"db": {Type: "sqlite", Image: "sqlite:3"}},
	}, Restic: sqliteDumpRestic(t, string(payload))}
	component := s3store.ComponentRecord{
		Name: "db", Type: "sqlite", Image: "sqlite:3", SnapshotID: "00000001",
		Manifest: &s3store.VerificationManifest{Version: 2, StreamSHA256: hex.EncodeToString(sum[:])},
	}
	if err := ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err != nil {
		t.Fatalf("sqlite dump validation: %v", err)
	}
	component.Image = "other/sqlite:3"
	if err := ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("sqlite image mismatch error = %v", err)
	}
	component.Image = "sqlite:3"
	component.Manifest.StreamSHA256 = strings.Repeat("0", 64)
	if err := ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("sqlite stream hash mismatch error = %v", err)
	}
	rt.Restic = sqliteDumpRestic(t, "")
	emptySum := sha256.Sum256(nil)
	component.Manifest.StreamSHA256 = hex.EncodeToString(emptySum[:])
	if err := ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err == nil || !strings.Contains(err.Error(), "empty dump") {
		t.Fatalf("empty sqlite dump error = %v", err)
	}
	rt.Restic = sqliteDumpRestic(t, string(payload))
	component.Manifest = nil
	if err := ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err == nil || !strings.Contains(err.Error(), "missing dump stream hash") {
		t.Fatalf("missing sqlite manifest error = %v", err)
	}
	rt.Config.Validation.DumpParse = false
	rt.Restic = nil
	component.Manifest = &s3store.VerificationManifest{Version: 2, StreamSHA256: hex.EncodeToString(sum[:])}
	if err := ValidateDumps(context.Background(), rt, []s3store.ComponentRecord{component}); err != nil {
		t.Fatalf("dump_parse=false sqlite validation: %v", err)
	}
}
