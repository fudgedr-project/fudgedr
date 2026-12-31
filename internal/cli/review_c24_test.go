package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func TestPrintReconcileTextShowsRepoAndChecks(t *testing.T) {
	output := captureStdout(t, func() {
		printReconcileText(&provision.ReconcileResult{
			Mode: "sync", Project: "app", Env: "production",
			RepoInitialized: true,
			Checks:          []string{"healthchecks: provisioned backup"},
			Hosts:           []provision.HostResult{{Machine: "host-a", Role: "coordinator", Arch: "amd64"}},
		})
	})
	for _, want := range []string{"repo_initialized=true", "check: healthchecks: provisioned backup", "host-a"} {
		if !strings.Contains(output, want) {
			t.Fatalf("reconcile text missing %q:\n%s", want, output)
		}
	}
}

func TestBackupListFilterByLimitStatusSince(t *testing.T) {
	t.Parallel()
	runs := []operator.BackupListEntry{
		{RunID: "r1", Status: "committed", StartedAt: "2026-01-01T00:00:00Z"},
		{RunID: "r2", Status: "failed", StartedAt: "2026-01-02T00:00:00Z"},
		{RunID: "r3", Status: "committed", StartedAt: "2026-01-03T00:00:00Z"},
	}
	since := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	if got := filterBackupListRuns(runs, 0, "committed", since); len(got) != 1 || got[0].RunID != "r3" {
		t.Fatalf("filtered committed/since = %+v", got)
	}
	if got := filterBackupListRuns(runs, 1, "", time.Time{}); len(got) != 1 || got[0].RunID != "r1" {
		t.Fatalf("filtered limit = %+v", got)
	}
}

func TestStatusSummaryHeader(t *testing.T) {
	output := captureStdout(t, func() {
		printStatusText(&operator.StatusResult{
			LatestCommitted: &s3store.RunRecord{RunID: "run-1", StartedAt: "2026-01-01T00:00:00Z"},
			LatestRunAge:    "2h0m0s",
			NextTimer:       "2026-01-02T02:00:00Z",
			DrillOverdue:    []string{"offline"},
		})
	})
	if !strings.Contains(output, "summary: latest_run=run-1 age=2h0m0s next_timer=2026-01-02T02:00:00Z drill_overdue=offline") {
		t.Fatalf("status summary missing:\n%s", output)
	}
}

// Spec: CLI-008
func TestRecoverPlanJSONFromConfig(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	publicKey, privateKey, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "fudge.toml")
	base := fmt.Sprintf(`schema = 1
uncloud_context = "prod-ctx"
[project]
name = "app"
schedule = "hourly"
compose = ["compose.yaml"]
[retention]
keep_last = 2
[s3]
endpoint = "https://s3.example.com"
bucket = "bucket"
[signing]
public_key = %q
[quiesce]
services = ["app"]
[hosts.host-a]
ssh = "root@10.0.0.10:2222"
[drivers.db]
type = "postgres"
host = "host-a"
service = "db"
database = "app"
image = "postgres:16"
[drivers.data]
type = "volume"
host = "host-a"
service = "app"
volume = "app_data"
[drivers.cfg]
type = "path"
host = "host-a"
service = "app"
path = "/srv/app/config"
owner = "1000:1000"
mode = "0770"
`, publicKey)
	overlay := `[project]
coordinator = "host-a"
[drill]
host = "root@10.0.0.20"
offline_every = "off"
live_every = "off"
`
	compose := `services:
  db:
    image: postgres:16
  app:
    image: alpine
    volumes:
      - app_data:/data
      - /srv/app/config:/srv/app/config
volumes:
  app_data:
    name: app_data_effective
`
	for path, content := range map[string]string{
		configPath: base,
		filepath.Join(dir, "fudge.production.toml"): overlay,
		filepath.Join(dir, "compose.yaml"):          compose,
		filepath.Join(dir, "env.production.sh"):     fmt.Sprintf("FUDGE_SIGNING_PRIVATE_KEY=%q\n", privateKey),
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "recover", "--plan"})
	if code != 0 {
		t.Fatalf("recover --plan exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	var payload struct {
		Data struct {
			Phase1Services []string `json:"phase1_services"`
			Volumes        []struct {
				Name    string `json:"name"`
				Machine string `json:"machine"`
			} `json:"volumes"`
			PathDirs []struct {
				Machine string `json:"machine"`
				SSH     string `json:"ssh"`
				Path    string `json:"path"`
				Owner   string `json:"owner"`
				Mode    string `json:"mode"`
			} `json:"path_dirs"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("parse recover plan: %v\n%s", err, stdout)
	}
	if len(payload.Data.Phase1Services) != 1 || payload.Data.Phase1Services[0] != "db" {
		t.Fatalf("phase1 services = %+v", payload.Data.Phase1Services)
	}
	if len(payload.Data.Volumes) != 1 || payload.Data.Volumes[0].Name != "app_data_effective" || payload.Data.Volumes[0].Machine != "host-a" {
		t.Fatalf("volumes = %+v", payload.Data.Volumes)
	}
	if len(payload.Data.PathDirs) != 1 || payload.Data.PathDirs[0].SSH != "root@10.0.0.10:2222" || payload.Data.PathDirs[0].Path != "/srv/app/config" || payload.Data.PathDirs[0].Owner != "1000:1000" || payload.Data.PathDirs[0].Mode != "0770" {
		t.Fatalf("path dirs = %+v", payload.Data.PathDirs)
	}
}

// Spec: CLI-017
func TestScaffoldOmitsRedundantDefaults(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app"})
	if code != 0 {
		t.Fatalf("scaffold exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	base := readTestFile(t, filepath.Join(dir, "fudge.toml"))
	for _, unwanted := range []string{"[lease]", "[validation]", "[healthchecks]", "offline_every =", "live_every =", "grace ="} {
		if strings.Contains(base, unwanted) {
			t.Fatalf("scaffold base retained redundant default %q:\n%s", unwanted, base)
		}
	}
}

// Spec: CLI-019
func TestMutationSummaryWithExplicitRunSkipsS3Lookup(t *testing.T) {
	t.Parallel()
	rt := &core.Runtime{}
	summary := newMutationSummaryWithoutRunLookup("restore", globalOptions{}, rt, "run-1")
	if summary.RunID != "run-1" || len(summary.Notes) != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	resolved := newMutationSummary("restore", globalOptions{}, rt, "run-1")
	if resolved.RunID != "run-1" || len(resolved.Notes) == 0 {
		t.Fatalf("expected store lookup failure note for control: %+v", resolved)
	}
}
