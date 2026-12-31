package contract

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
)

func replaceContractDriverBlock(t *testing.T, overlay, name, replacement string) string {
	t.Helper()
	startMarker := "[drivers." + name + "]"
	start := strings.Index(overlay, startMarker)
	if start < 0 {
		t.Fatalf("driver block %q missing from overlay", name)
	}
	rest := overlay[start+len(startMarker):]
	next := strings.Index(rest, "\n[drivers.")
	end := len(overlay)
	if next >= 0 {
		end = start + len(startMarker) + next + 1
	}
	return overlay[:start] + replacement + overlay[end:]
}

func configureSQLiteOverlay(t *testing.T, h *testHarness, path string) {
	t.Helper()
	composePath := filepath.Join(h.repoDir, "compose.yaml")
	compose, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(compose), "image: postgres:16") {
		updatedCompose := strings.Replace(string(compose), "image: postgres:16", "image: sqlite:3", 1)
		if err := os.WriteFile(composePath, []byte(updatedCompose), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	overlayPath := filepath.Join(h.repoDir, "fudge.production.toml")
	overlay, err := os.ReadFile(overlayPath)
	if err != nil {
		t.Fatal(err)
	}
	replacement := `[drivers.db]
type = "sqlite"
host = "host-a"
service = "db"
path = "` + path + `"
`
	updated := replaceContractDriverBlock(t, string(overlay), "db", replacement)
	if err := os.WriteFile(overlayPath, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
}

func configureSQLiteContractHarness(t *testing.T, h *testHarness, path string) {
	t.Helper()
	configureSQLiteOverlay(t, h, path)
	_, canonical, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "production")
	if err != nil {
		t.Fatalf("load production config: %v", err)
	}
	hostCanonical, err := config.RenderHostShippedTOML([]byte(canonical))
	if err != nil {
		t.Fatalf("render production host config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.hostDir, "fudge.toml"), []byte(hostCanonical), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Spec: DRV-022, DRV-023, DRV-019, STO-006, RST-001
func TestSQLiteDriverContract(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	configureSQLiteContractHarness(t, h, "/var/lib/postgresql/data/app.sqlite")

	validated := h.runFudgectl([]string{"config", "validate"})
	if validated.exitCode != 0 {
		t.Fatalf("sqlite config validate failed: exit=%d stdout=%s stderr=%s", validated.exitCode, validated.stdout, validated.stderr)
	}
	var validationPayload struct {
		OK   bool `json:"ok"`
		Data struct {
			Valid bool `json:"valid"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(validated.stdout), &validationPayload); err != nil {
		t.Fatalf("parse config validate payload: %v\n%s", err, validated.stdout)
	}
	if !validationPayload.OK || !validationPayload.Data.Valid {
		t.Fatalf("sqlite config validation payload = %+v", validationPayload)
	}

	dryRun := h.runFudge("backup", []string{"--dry-run"}, nil)
	if dryRun.exitCode != 0 {
		t.Fatalf("sqlite backup dry-run failed: exit=%d stdout=%s stderr=%s", dryRun.exitCode, dryRun.stdout, dryRun.stderr)
	}
	var planPayload struct {
		Status string `json:"status"`
		Plan   struct {
			Components []struct {
				Name   string `json:"name"`
				Type   string `json:"type"`
				Action string `json:"action"`
			} `json:"components"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(dryRun.stdout), &planPayload); err != nil {
		t.Fatalf("parse backup dry-run payload: %v\n%s", err, dryRun.stdout)
	}
	found := false
	for _, component := range planPayload.Plan.Components {
		if component.Name == "db" {
			if component.Type != "sqlite" || component.Action != "dump-stream" {
				t.Fatalf("sqlite backup plan component = %+v", component)
			}
			found = true
		}
	}
	if !found || planPayload.Status != "dry_run" {
		t.Fatalf("sqlite backup dry-run payload = %+v", planPayload)
	}

	configureSQLiteOverlay(t, h, "relative/app.sqlite")
	invalid := h.runFudgectl([]string{"config", "validate"})
	if invalid.exitCode != 2 {
		t.Fatalf("relative sqlite path accepted: exit=%d stdout=%s stderr=%s", invalid.exitCode, invalid.stdout, invalid.stderr)
	}
}
