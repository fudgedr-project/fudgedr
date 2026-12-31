package contract

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/healthchecks"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/s3gw"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

type fakeHealthchecksAPI struct {
	mu      sync.Mutex
	checks  map[string]healthchecks.Check
	next    int
	creates int
	updates int
	deletes int
}

func newFakeHealthchecksAPI() *fakeHealthchecksAPI {
	return &fakeHealthchecksAPI{checks: map[string]healthchecks.Check{}}
}

func (f *fakeHealthchecksAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Api-Key") != "hc-key" {
		http.Error(w, "bad key", http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v3/checks/")
	switch r.Method {
	case http.MethodGet:
		f.list(w)
	case http.MethodPost:
		f.write(w, r, path)
	case http.MethodDelete:
		f.mu.Lock()
		delete(f.checks, path)
		f.deletes++
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	default:
		http.Error(w, "method", http.StatusMethodNotAllowed)
	}
}

func (f *fakeHealthchecksAPI) list(w http.ResponseWriter) {
	f.mu.Lock()
	list := make([]healthchecks.Check, 0, len(f.checks))
	for _, check := range f.checks {
		list = append(list, check)
	}
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"checks": list})
}

func (f *fakeHealthchecksAPI) write(w http.ResponseWriter, r *http.Request, uuid string) {
	var payload struct {
		Name    string `json:"name"`
		Slug    string `json:"slug"`
		Timeout int    `json:"timeout"`
		Grace   int    `json:"grace"`
		Tags    string `json:"tags"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	if uuid == "" {
		f.next++
		uuid = fmt.Sprintf("uuid-%d", f.next)
		f.creates++
	} else {
		f.updates++
	}
	check := healthchecks.Check{
		UUID: uuid, Name: payload.Name, Slug: payload.Slug, Timeout: payload.Timeout,
		Grace: payload.Grace, Tags: payload.Tags, Status: "up",
	}
	f.checks[uuid] = check
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(check)
}

func (f *fakeHealthchecksAPI) snapshot() ([]healthchecks.Check, int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	checks := make([]healthchecks.Check, 0, len(f.checks))
	for _, check := range f.checks {
		checks = append(checks, check)
	}
	return checks, f.creates, f.updates, f.deletes
}

func assertFakeChecksMatchSpecs(t *testing.T, checks []healthchecks.Check, specs []provision.CheckSpec) {
	t.Helper()
	bySlug := map[string]healthchecks.Check{}
	for _, check := range checks {
		bySlug[check.Slug] = check
	}
	for _, spec := range specs {
		check, ok := bySlug[spec.Slug]
		if !ok {
			t.Fatalf("check %s missing from %+v", spec.Slug, checks)
		}
		if check.Timeout != int(spec.Period.Seconds()) || check.Grace != int(spec.Grace.Seconds()) {
			t.Fatalf("check %s timeout/grace = %d/%d, want %d/%d", spec.Slug, check.Timeout, check.Grace, int(spec.Period.Seconds()), int(spec.Grace.Seconds()))
		}
	}
}

func mustEnsureChecks(t *testing.T, client *healthchecks.Client, cfg *config.Config, env string) {
	t.Helper()
	if _, err := provision.EnsureChecksWithClient(context.Background(), client, cfg, env); err != nil {
		t.Fatal(err)
	}
}

func mustCleanupChecks(t *testing.T, client *healthchecks.Client, project, env string) {
	t.Helper()
	if err := provision.CleanupChecksWithClient(context.Background(), client, project, env); err != nil {
		t.Fatal(err)
	}
}

func assertFakeCheckCounts(t *testing.T, api *fakeHealthchecksAPI, wantChecks, wantCreates, wantUpdates, wantDeletes int) []healthchecks.Check {
	t.Helper()
	checks, creates, updates, deletes := api.snapshot()
	if len(checks) != wantChecks || creates != wantCreates || updates != wantUpdates || deletes != wantDeletes {
		t.Fatalf("healthchecks state = checks=%d creates=%d updates=%d deletes=%d, want %d/%d/%d/%d",
			len(checks), creates, updates, deletes, wantChecks, wantCreates, wantUpdates, wantDeletes)
	}
	return checks
}

func assertBackupTimeout(t *testing.T, checks []healthchecks.Check, want int) {
	t.Helper()
	for _, check := range checks {
		if check.Slug == "ct-production-4c5a31a2-backup" && check.Timeout != want {
			t.Fatalf("backup timeout = %d, want %d", check.Timeout, want)
		}
	}
}

func assertOnlyProductionChecks(t *testing.T, checks []healthchecks.Check) {
	t.Helper()
	for _, check := range checks {
		if !strings.HasPrefix(check.Slug, "ct-production-4c5a31a2-") {
			t.Fatalf("staging cleanup removed/kept wrong check %s", check.Slug)
		}
	}
}

// Spec: OPS-001, OPS-002, OPS-003, OPS-004, OPS-008
func TestHealthchecksSyncProvisionAndCleanup(t *testing.T) {
	t.Parallel()
	api := newFakeHealthchecksAPI()
	server := httptest.NewServer(api)
	defer server.Close()
	client := &healthchecks.Client{APIKey: "hc-key", APIBaseURL: server.URL, HTTPClient: server.Client()}
	h := newTestHarness(t)
	cfg, _, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "production")
	if err != nil {
		t.Fatal(err)
	}
	specs, err := provision.DeriveChecks(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	mustEnsureChecks(t, client, cfg, "production")
	checks := assertFakeCheckCounts(t, api, 3, 3, 0, 0)
	assertFakeChecksMatchSpecs(t, checks, specs)
	wantTag := provision.HealthcheckTag("ct", "production")
	for _, check := range checks {
		if check.Tags != wantTag {
			t.Fatalf("check %s tag = %q, want %q", check.Slug, check.Tags, wantTag)
		}
	}
	mustEnsureChecks(t, client, cfg, "production")
	assertFakeCheckCounts(t, api, 3, 3, 0, 0)
	cfg.Healthchecks.Period = "2h"
	mustEnsureChecks(t, client, cfg, "production")
	checks = assertFakeCheckCounts(t, api, 3, 3, 1, 0)
	assertBackupTimeout(t, checks, 7200)
	mustEnsureChecks(t, client, cfg, "staging")
	mustCleanupChecks(t, client, "ct", "staging")
	assertOnlyProductionChecks(t, assertFakeCheckCounts(t, api, 3, 6, 1, 3))
	mustCleanupChecks(t, client, "ct", "production")
	assertFakeCheckCounts(t, api, 0, 6, 1, 6)
}

// Spec: OPS-005
func TestPingLifecycleBoundedRedactedBody(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	paths := []string{}
	bodies := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		paths = append(paths, r.URL.Path)
		bodies = append(bodies, string(data))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	rt := &core.Runtime{
		SourceProject: "ct", SourceEnv: "production",
		Secrets:  &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "super-secret-password"}},
		Health:   &healthchecks.Client{PingBaseURL: server.URL, HTTPClient: server.Client()},
		PingURLs: map[string]string{"backup": server.URL},
	}
	ctx := context.Background()
	rt.Ping(ctx, "backup", "start", "prefix super-secret-password "+strings.Repeat("x", 10000))
	rt.Ping(ctx, "backup", "success", "ok")
	rt.Ping(ctx, "backup", "fail", "failed super-secret-password")
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 3 || paths[0] != "/start" || paths[1] != "/" || paths[2] != "/fail" {
		t.Fatalf("ping paths = %v", paths)
	}
	truncated := bodies[0]
	if len(truncated) > 4096+len("\n...[truncated]") || !strings.Contains(truncated, "...[truncated]") {
		t.Fatalf("ping body not bounded: len=%d", len(truncated))
	}
	for _, body := range bodies {
		if strings.Contains(body, "super-secret-password") {
			t.Fatalf("ping body leaked secret: %q", body)
		}
	}
	if bodies[1] != "ok" || !strings.Contains(bodies[2], "failed") {
		t.Fatalf("ping success/fail bodies = %q / %q", bodies[1], bodies[2])
	}
}

// Spec: SAF-011
func TestQuiesceStartFailurePingBoundedRedactedAndOrdered(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	paths := []string{}
	bodies := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		paths = append(paths, r.URL.Path)
		bodies = append(bodies, string(data))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	rt := &core.Runtime{
		SourceProject: "ct", SourceEnv: "production",
		Secrets:  &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "super-secret-value"}},
		Health:   &healthchecks.Client{PingBaseURL: server.URL, HTTPClient: server.Client()},
		PingURLs: map[string]string{"backup": server.URL},
	}
	startErr := &uncloudx.QuiesceStartError{
		LeftStopped:        []string{"files"},
		RestartedVerified:  []string{"web"},
		UnknownUnreachable: []string{"peer"},
		Errors:             []error{errors.New("start failed for super-secret-value " + strings.Repeat("x", 10000))},
	}
	rt.Ping(context.Background(), "backup", "fail", "backup failed: "+startErr.Error())
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 1 || paths[0] != "/fail" {
		t.Fatalf("ping paths = %v, want [/fail]", paths)
	}
	body := bodies[0]
	if len(body) > 4096 || !strings.Contains(body, "...[truncated]") {
		t.Fatalf("fail ping body not bounded to 4KiB: len=%d", len(body))
	}
	for _, want := range []string{"left_stopped=[files]", "restarted_verified=[web]", "unknown_unreachable=[peer]"} {
		if !strings.Contains(body, want) {
			t.Fatalf("fail ping body missing %q: %q", want, body)
		}
	}
	if strings.Contains(body, "super-secret-value") || !strings.Contains(body, "[REDACTED]") {
		t.Fatalf("fail ping body not redacted: %q", body)
	}
	if strings.Index(body, "left_stopped=") > strings.Index(body, "restarted_verified=") {
		t.Fatalf("fail ping body does not put left_stopped first: %q", body)
	}
}

// Spec: SAF-011
func TestBackupQuiesceStartFailurePingReportsSummary(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	paths := []string{}
	bodies := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		paths = append(paths, r.URL.Path)
		bodies = append(bodies, string(data))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	h := newTestHarness(t)
	h.prodUC.setStartFailService("files")
	result := h.runFudge("backup", nil, nil, "HEALTHCHECKS_PING_URL_BACKUP="+server.URL)
	if result.exitCode == 0 {
		t.Fatalf("backup with failed quiesce start succeeded: %s", result.stdout)
	}
	mu.Lock()
	defer mu.Unlock()
	failBody := ""
	for index, path := range paths {
		if path == "/fail" {
			failBody = bodies[index]
		}
	}
	if failBody == "" {
		t.Fatalf("backup did not send fail ping: paths=%v", paths)
	}
	if len(failBody) > 4096 {
		t.Fatalf("fail ping body len = %d, want <= 4096", len(failBody))
	}
	for _, want := range []string{"left_stopped=[files]", "restarted_verified=[web]", "quiesce start failed"} {
		if !strings.Contains(failBody, want) {
			t.Fatalf("fail ping body missing %q: %s", want, failBody)
		}
	}
}

// Spec: OPS-006, OPS-007
func TestPingOwnershipAllAttemptPaths(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	paths := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	rt := &core.Runtime{
		SourceProject: "ct", SourceEnv: "production", Secrets: &config.Secrets{},
		Health: &healthchecks.Client{PingBaseURL: server.URL, PingKey: "pingkey", HTTPClient: server.Client()},
	}
	ctx := context.Background()
	want := []string{}
	for _, kind := range []string{"backup", "offline-drill", "live-drill"} {
		slug := "ct-production-4c5a31a2-" + kind
		for _, pingKind := range []string{"start", "success", "fail"} {
			rt.Ping(ctx, kind, pingKind, "body")
			suffix := "/" + pingKind
			if pingKind == "success" {
				suffix = ""
			}
			want = append(want, "/pingkey/"+slug+suffix)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Fatalf("ping paths = %v, want %v", paths, want)
	}
}

// Spec: OPS-009
func TestNoBuiltinNotificationHooks(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	basePath := filepath.Join(h.repoDir, "fudge.toml")
	data, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(basePath, append(data, []byte("\n[notifications]\nwebhook = \"https://example.invalid\"\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.LoadEnvironment(basePath, "production"); err == nil || !strings.Contains(err.Error(), "notifications") {
		t.Fatalf("notification hook config not rejected: %v", err)
	}
	for _, key := range config.KnownEnvKeys {
		upper := strings.ToUpper(key)
		for _, forbidden := range []string{"NOTIF", "WEBHOOK", "SMTP", "EMAIL"} {
			if strings.Contains(upper, forbidden) {
				t.Fatalf("built-in notification env key present: %s", key)
			}
		}
	}
	typeOfConfig := reflect.TypeOf(config.Config{})
	for index := 0; index < typeOfConfig.NumField(); index++ {
		lower := strings.ToLower(typeOfConfig.Field(index).Name)
		for _, forbidden := range []string{"notif", "hook", "webhook", "smtp", "email"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("built-in notification config field present: %s", typeOfConfig.Field(index).Name)
			}
		}
	}
}

// Spec: STO-003, STO-016
func TestGatewayWrongSecretAndTamperedRequests(t *testing.T) {
	t.Parallel()
	h := newFakeS3Harness(t)
	gateway, err := s3gw.New(context.Background(), s3gw.Config{
		ListenAddr:       "127.0.0.1:0",
		AdminListenAddr:  "127.0.0.1:0",
		AdminToken:       "admin-token",
		UpstreamEndpoint: h.s3.URL(), UpstreamBucket: "test-bucket",
		UpstreamAccessKey: "fake", UpstreamSecretKey: "fake-secret", UpstreamRegion: "us-east-1",
		Prefix: "ct/production", LogicalBucket: "logical",
		Credentials: map[string]s3gw.Credential{
			"write": {Secret: "write-secret", Rules: []s3gw.Rule{{Prefix: "", Read: true, Write: true}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s3Server := httptest.NewServer(gateway.S3Handler())
	defer s3Server.Close()
	ctx := context.Background()
	good, err := s3store.NewStore(ctx, s3Server.URL, "logical", "", s3store.Credentials{AccessKey: "write", SecretKey: "write-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := good.Put(ctx, "runs/ok.json", []byte("{}"), "application/json"); err != nil {
		t.Fatalf("good write: %v", err)
	}
	wrong, err := s3store.NewStore(ctx, s3Server.URL, "logical", "", s3store.Credentials{AccessKey: "write", SecretKey: "wrong-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Put(ctx, "runs/bad.json", []byte("{}"), "application/json"); err == nil {
		t.Fatal("wrong-secret write accepted")
	}
	if _, _, err := wrong.Get(ctx, "runs/ok.json"); err == nil {
		t.Fatal("wrong-secret read accepted")
	}
	for _, auth := range []string{"", "AWS4-HMAC-SHA256 Credential=write/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"} {
		req, _ := http.NewRequest(http.MethodPut, s3Server.URL+"/logical/runs/tampered.json", strings.NewReader("{}"))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := s3Server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("tampered/unsigned request status = %d, want 403", resp.StatusCode)
		}
	}
}

// Spec: TST-007
func TestStateCASConflictContract(t *testing.T) {
	t.Parallel()
	h := newFakeS3Harness(t)
	ctx := context.Background()
	initial := s3store.QuiesceState{
		Schema: 1, Project: "ct", Env: "production", RunID: "run-a", Operation: s3store.OperationBackup,
		OperationID: "run-a", TargetContext: "prod-ctx", Services: []string{"web"},
		Phase: s3store.PhaseStopped, Owner: "owner", Coordinator: "host-a", Timestamp: "2026-04-01T12:00:00Z",
	}
	if err := s3store.SaveQuiesceState(ctx, h.store, &initial); err != nil {
		t.Fatal(err)
	}
	loaded, etag, err := s3store.LoadQuiesceStateWithETag(ctx, h.store)
	if err != nil || loaded == nil || etag == "" {
		t.Fatalf("load state: err=%v state=%+v etag=%q", err, loaded, etag)
	}
	updated := *loaded
	updated.Phase = s3store.PhaseComplete
	if err := s3store.SaveQuiesceState(ctx, h.store, &updated); err != nil {
		t.Fatal(err)
	}
	stale := *loaded
	stale.Phase = s3store.PhaseStopped
	stale.ETag = etag
	if err := s3store.SaveQuiesceState(ctx, h.store, &stale); !errors.Is(err, s3store.ErrPrecondition) {
		t.Fatalf("stale state save err = %v, want ErrPrecondition", err)
	}
	persisted, _, err := s3store.LoadQuiesceStateWithETag(ctx, h.store)
	if err != nil || persisted == nil || persisted.Phase != s3store.PhaseComplete {
		t.Fatalf("persisted state = %+v err=%v", persisted, err)
	}
}

// Spec: SAF-002
func TestHeartbeatCancellationContract(t *testing.T) {
	t.Parallel()
	h := newFakeS3Harness(t)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "owner-a", "run-a", "backup", 1500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	info, etag, err := s3store.LoadLease(ctx, h.store)
	if err != nil || info == nil || etag == "" {
		t.Fatalf("load lease: err=%v info=%+v etag=%q", err, info, etag)
	}
	info.Owner = "owner-b"
	info.RunID = "run-b"
	data, _ := json.Marshal(info)
	if _, err := h.store.PutConditional(ctx, s3store.LeaseKey, data, "application/json", "", etag); err != nil {
		t.Fatalf("takeover write: %v", err)
	}
	heartbeatCtx := lease.StartHeartbeat(ctx)
	defer lease.StopHeartbeat()
	select {
	case <-heartbeatCtx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("heartbeat context was not canceled after lease loss")
	}
	if err := lease.Err(); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("lease.Err() = %v, want ErrLeaseLost", err)
	}
}
