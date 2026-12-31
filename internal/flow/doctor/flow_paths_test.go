package doctor_test

import (
	"context"
	"fmt"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/doctor"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSliceFOperatorCredentialsReadOnlyPreference(t *testing.T) {
	t.Parallel()
	secrets := &config.Secrets{Values: map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":        "write-key",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY":    "write-secret",
		"FUDGE_S3_ACCESS_KEY_ID":              "access-key",
		"FUDGE_S3_SECRET_ACCESS_KEY":          "access-secret",
		"FUDGE_S3_READONLY_ACCESS_KEY_ID":     "read-key",
		"FUDGE_S3_READONLY_SECRET_ACCESS_KEY": "read-secret",
	}}
	writeKey, writeSecret, err := core.OperatorCredentialsForMode(secrets, false)
	if err != nil || writeKey != "write-key" || writeSecret != "write-secret" {
		t.Fatalf("write creds = %q/%q err=%v", writeKey, writeSecret, err)
	}
	readKey, readSecret, err := core.OperatorCredentialsForMode(secrets, true)
	if err != nil || readKey != "read-key" || readSecret != "read-secret" {
		t.Fatalf("read-only creds = %q/%q err=%v", readKey, readSecret, err)
	}
	delete(secrets.Values, "FUDGE_S3_READONLY_ACCESS_KEY_ID")
	fallbackKey, fallbackSecret, err := core.OperatorCredentialsForMode(secrets, true)
	if err != nil || fallbackKey != "write-key" || fallbackSecret != "write-secret" {
		t.Fatalf("read-only fallback = %q/%q err=%v", fallbackKey, fallbackSecret, err)
	}
	delete(secrets.Values, "FUDGE_S3_WRITE_ACCESS_KEY_ID")
	accessKey, accessSecret, err := core.OperatorCredentialsForMode(secrets, true)
	if err != nil || accessKey != "access-key" || accessSecret != "access-secret" {
		t.Fatalf("access fallback = %q/%q err=%v", accessKey, accessSecret, err)
	}
}

func TestSliceFQuiesceStartRequiredFallback(t *testing.T) {
	t.Parallel()
	calls := []string{}
	rt := &Runtime{QuiesceStart: func(context.Context, []string, time.Duration) error {
		calls = append(calls, "tolerant")
		return nil
	}}
	if err := rt.QuiesceStartRequiredServices(context.Background(), []string{"web"}, time.Second); err != nil {
		t.Fatal(err)
	}
	rt.QuiesceStartRequired = func(context.Context, []string, time.Duration) error {
		calls = append(calls, "required")
		return nil
	}
	if err := rt.QuiesceStartRequiredServices(context.Background(), []string{"web"}, time.Second); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ",") != "tolerant,required" {
		t.Fatalf("quiesce start calls = %v", calls)
	}
}

func TestSliceFIsLiveTargetSemantics(t *testing.T) {
	t.Parallel()
	live := &Runtime{
		Config:        &config.Config{Drill: config.DrillConfig{LiveTarget: true}},
		EnvName:       "staging",
		SourceProject: "ct",
		SourceEnv:     "production",
	}
	if !live.IsLiveTarget() {
		t.Fatal("live-target runtime not detected")
	}
	production := &Runtime{
		Config:    &config.Config{},
		EnvName:   "production",
		SourceEnv: "production",
	}
	if production.IsLiveTarget() {
		t.Fatal("production runtime detected as live target")
	}
	hack := &Runtime{
		Config:    &config.Config{Drill: config.DrillConfig{LiveTarget: true}},
		EnvName:   "production",
		SourceEnv: "production",
	}
	if hack.IsLiveTarget() {
		t.Fatal("config-only live_target hack should not mark runtime live target")
	}
}

func writeSliceFConfig(t *testing.T, publicKey string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	server := httptest.NewServer(nil)
	defer server.Close()
	base := fmt.Sprintf(`schema = 1
uncloud_context = "prod-ctx"

[project]
name = "ct"
schedule = "hourly"
compose = ["compose.yaml"]

[retention]
keep_last = 1
keep_failed_days = 7

[s3]
endpoint = %q
bucket = "test-bucket"

[signing]
public_key = %q

[lease]
ttl = "15m"

[drill]
live_context = "staging-ctx"
offline_every = "off"
live_every = "off"
grace = "24h"

[quiesce]
services = ["web"]

[drivers.cfg]
type = "path"
host = "host-a"
service = "web"
path = "/srv/config"
`, server.URL, publicKey)
	production := `uncloud_context = "prod-ctx"

[project]
coordinator = "host-a"

[hosts.host-a]
ssh = "root@host-a"

[drill]
host = "root@drill"
`
	staging := `uncloud_context = "staging-ctx"

[project]
coordinator = "stage-a"

[hosts.stage-a]
ssh = "root@staging"

[drill]
live_target = true

[drivers.cfg]
type = "path"
host = "stage-a"
service = "web"
path = "/srv/config"
`
	configPath := filepath.Join(dir, "fudge.toml")
	for path, content := range map[string]string{
		configPath: base,
		filepath.Join(dir, "fudge.production.toml"): production,
		filepath.Join(dir, "fudge.staging.toml"):    staging,
		filepath.Join(dir, "compose.yaml"):          "services:\n  web:\n    image: alpine:3.20\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	envFile := filepath.Join(dir, "env.staging.sh")
	envContent := `FUDGE_S3_READONLY_ACCESS_KEY_ID="read-key"
FUDGE_S3_READONLY_SECRET_ACCESS_KEY="read-secret"
FUDGE_S3_WRITE_ACCESS_KEY_ID="write-key"
FUDGE_S3_WRITE_SECRET_ACCESS_KEY="write-secret"
FUDGE_S3_ACCESS_KEY_ID="live-key"
FUDGE_S3_SECRET_ACCESS_KEY="live-secret"
RESTIC_PASSWORD="repo-pass"
`
	if err := os.WriteFile(envFile, []byte(envContent), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, configPath
}

func TestSliceFNewOperatorRuntimeLiveTargetSourceAndReadOnly(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, configPath := writeSliceFConfig(t, publicKey)
	rt, err := NewOperatorRuntimeWithOptions(context.Background(), configPath, "staging", RuntimeOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("build live-target runtime: %v", err)
	}
	defer rt.Close()
	if rt.EnvName != "staging" {
		t.Fatalf("EnvName = %q, want staging", rt.EnvName)
	}
	if rt.SourceProject != "ct" || rt.SourceEnv != "production" {
		t.Fatalf("source = %s/%s, want ct/production", rt.SourceProject, rt.SourceEnv)
	}
	if !rt.IsLiveTarget() {
		t.Fatal("live-target runtime not marked live target")
	}
	if !rt.ReadOnly {
		t.Fatal("read-only runtime option not stored")
	}
	if rt.Store == nil || rt.ControlStore == nil {
		t.Fatalf("stores missing: store=%v control=%v", rt.Store, rt.ControlStore)
	}
	project, env, err := rt.Store.ProjectEnv()
	if err != nil || project != "ct" || env != "production" {
		t.Fatalf("production store prefix = %s/%s err=%v", project, env, err)
	}
}

func TestSliceFDoctorLiveTargetMatrixSkipsProductionOnlyChecks(t *testing.T) {
	t.Parallel()
	rt := &Runtime{
		Config:        &config.Config{Drill: config.DrillConfig{LiveTarget: true}},
		EnvName:       "staging",
		SourceProject: "ct",
		SourceEnv:     "production",
		LiveTarget:    true,
		Secrets:       &config.Secrets{Values: map[string]string{}},
	}
	runner := &doctor.DoctorRunner{RT: rt, Result: &DoctorResult{OK: true}}
	runner.CheckPruneState(context.Background())
	runner.CheckHealthchecks(context.Background())
	runner.CheckDrillSLA(context.Background())
	for _, name := range []string{"prune-state", "healthchecks", "drill-sla"} {
		status, message := DoctorCheckStatus(runner.Result, name)
		if status != "info" || !strings.Contains(message, "skipped for live-target runtime") {
			t.Fatalf("%s = %q %q", name, status, message)
		}
	}
	runner.CheckLiveTargetCredentials(context.Background())
	status, message := DoctorCheckStatus(runner.Result, "live-target-credentials")
	if status != "failure" || !strings.Contains(message, "conditional-write support unavailable") {
		t.Fatalf("live-target credentials without conditional write = %q %q", status, message)
	}
}

func TestSliceFDoctorLiveTargetConditionalWriteUsesControlStore(t *testing.T) {
	t.Parallel()
	fake := &SliceProbeS3{}
	productionStore, controlStore := NewSliceProbeStores(t, fake)
	rt := &Runtime{
		Config:        &config.Config{Drill: config.DrillConfig{LiveTarget: true}},
		EnvName:       "stage",
		SourceProject: "p",
		SourceEnv:     "e",
		LiveTarget:    true,
		Store:         productionStore,
		ControlStore:  controlStore,
	}
	runner := &doctor.DoctorRunner{RT: rt, Result: &DoctorResult{OK: true}}
	runner.CheckConditionalWrite(context.Background())
	status, message := DoctorCheckStatus(runner.Result, "s3-conditional-write")
	if status != "ok" {
		t.Fatalf("live-target conditional write check = %q %q", status, message)
	}
	for _, request := range fake.Requests {
		if strings.Contains(request, "p/e/probes/") || strings.Contains(request, "p/e/runs/") {
			t.Fatalf("live-target conditional write probe used production namespace: %s", request)
		}
	}
}
