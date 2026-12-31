package healthchecks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordedRequest struct {
	method      string
	path        string
	apiKey      string
	contentType string
	body        string
}

type fakeHealthchecks struct {
	mu       sync.Mutex
	requests []recordedRequest
	handler  func(w http.ResponseWriter, r *http.Request)
}

func newTestClient(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (*Client, *fakeHealthchecks) {
	t.Helper()
	fake := &fakeHealthchecks{handler: handler}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fake.mu.Lock()
		fake.requests = append(fake.requests, recordedRequest{
			method: r.Method, path: r.URL.Path, apiKey: r.Header.Get("X-Api-Key"),
			contentType: r.Header.Get("Content-Type"), body: string(body),
		})
		fake.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		fake.handler(w, r)
	}))
	t.Cleanup(server.Close)
	client := New("api-key", "")
	client.APIBaseURL = server.URL
	client.PingBaseURL = server.URL
	client.HTTPClient = server.Client()
	return client, fake
}

func (f *fakeHealthchecks) snapshot() []recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedRequest{}, f.requests...)
}

func TestListChecksRequestHeadersAndParse(t *testing.T) {
	t.Parallel()
	client, fake := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"checks":[{"name":"n1","slug":"s1","uuid":"u1","timeout":60,"grace":30,"tags":"fudgedr-p-e"}]}`)
	})
	checks, err := client.ListChecks(context.Background())
	if err != nil {
		t.Fatalf("ListChecks: %v", err)
	}
	if len(checks) != 1 || checks[0].UUID != "u1" || checks[0].Timeout != 60 || checks[0].Grace != 30 || checks[0].Tags != "fudgedr-p-e" {
		t.Fatalf("checks = %+v", checks)
	}
	requests := fake.snapshot()
	if len(requests) != 1 {
		t.Fatalf("requests = %d, want 1", len(requests))
	}
	if requests[0].method != http.MethodGet || requests[0].path != "/api/v3/checks/" || requests[0].apiKey != "api-key" {
		t.Fatalf("request = %+v", requests[0])
	}
}

func TestListChecksErrorsAndMissingKey(t *testing.T) {
	t.Parallel()
	client := New("", "")
	if _, err := client.ListChecks(context.Background()); err == nil || !strings.Contains(err.Error(), "HEALTHCHECKS_API_KEY") {
		t.Fatalf("missing key err = %v", err)
	}
	server, fake := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "  list-boom  ")
	})
	if _, err := server.ListChecks(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 500") || !strings.Contains(err.Error(), "list-boom") {
		t.Fatalf("error body err = %v", err)
	}
	if len(fake.snapshot()) != 1 {
		t.Fatal("expected list request")
	}
	badJSON, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "{not-json")
	})
	if _, err := badJSON.ListChecks(context.Background()); err == nil || !strings.Contains(err.Error(), "parse healthchecks list") {
		t.Fatalf("bad json err = %v", err)
	}
}

func TestFindCheckReturnsMatchOrNil(t *testing.T) {
	t.Parallel()
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"checks":[{"slug":"one","uuid":"u1"},{"slug":"two","uuid":"u2"}]}`)
	})
	found, err := client.FindCheck(context.Background(), "two")
	if err != nil || found == nil || found.UUID != "u2" {
		t.Fatalf("FindCheck two = %+v, %v", found, err)
	}
	missing, err := client.FindCheck(context.Background(), "three")
	if err != nil || missing != nil {
		t.Fatalf("FindCheck three = %+v, %v", missing, err)
	}
}

type ensureCheckFixture struct {
	current Check
	client  *Client
	fake    *fakeHealthchecks
}

func newEnsureCheckFixture(t *testing.T) *ensureCheckFixture {
	t.Helper()
	fixture := &ensureCheckFixture{}
	fixture.client, fixture.fake = newTestClient(t, fixture.handle)
	return fixture
}

func (f *ensureCheckFixture) handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet:
		checks := []Check{}
		if f.current.Slug != "" {
			checks = append(checks, f.current)
		}
		payload, _ := json.Marshal(map[string]any{"checks": checks})
		_, _ = w.Write(payload)
	case r.URL.Path == "/api/v3/checks/":
		f.create(w, r)
	case r.URL.Path == "/api/v3/checks/created-uuid":
		f.update(w, r)
	default:
		http.Error(w, "unexpected", http.StatusNotFound)
	}
}

func (f *ensureCheckFixture) create(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.current = Check{
		Name: body["name"].(string), Slug: body["slug"].(string), UUID: "created-uuid",
		Timeout: int(body["timeout"].(float64)), Grace: int(body["grace"].(float64)),
		Tags: body["tags"].(string), UpdateURL: f.client.APIBaseURL + "/custom/update/created-uuid",
	}
	payload, _ := json.Marshal(f.current)
	_, _ = w.Write(payload)
}

func (f *ensureCheckFixture) update(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.current.Timeout = int(body["timeout"].(float64))
	payload, _ := json.Marshal(f.current)
	_, _ = w.Write(payload)
}

func TestEnsureCheckCreateUpdateAndNoop(t *testing.T) {
	t.Parallel()
	fixture := newEnsureCheckFixture(t)
	created, err := fixture.client.EnsureCheck(context.Background(), "slug-1", "slug-1", time.Minute, 30*time.Second, "tag-1")
	if err != nil || created.UUID != "created-uuid" || created.Timeout != 60 || created.Grace != 30 || created.Tags != "tag-1" {
		t.Fatalf("create = %+v, %v", created, err)
	}
	requests := fixture.fake.snapshot()
	if len(requests) != 2 || requests[0].method != http.MethodGet || requests[1].method != http.MethodPost || requests[1].path != "/api/v3/checks/" {
		t.Fatalf("create requests = %+v", requests)
	}
	if requests[1].apiKey != "api-key" || requests[1].contentType != "application/json" {
		t.Fatalf("create headers = %+v", requests[1])
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(requests[1].body), &payload); err != nil {
		t.Fatalf("create payload: %v", err)
	}
	if payload["name"] != "slug-1" || payload["slug"] != "slug-1" || payload["timeout"] != float64(60) || payload["grace"] != float64(30) || payload["tags"] != "tag-1" {
		t.Fatalf("create payload = %v", payload)
	}
	noop, err := fixture.client.EnsureCheck(context.Background(), "slug-1", "slug-1", time.Minute, 30*time.Second, "tag-1")
	if err != nil || noop.UUID != "created-uuid" {
		t.Fatalf("noop = %+v, %v", noop, err)
	}
	if len(fixture.fake.snapshot()) != 3 {
		t.Fatalf("no-op issued unexpected request: %+v", fixture.fake.snapshot())
	}
	updated, err := fixture.client.EnsureCheck(context.Background(), "slug-1", "slug-1", 2*time.Minute, 30*time.Second, "tag-1")
	if err != nil || updated.Timeout != 120 {
		t.Fatalf("update = %+v, %v", updated, err)
	}
	requests = fixture.fake.snapshot()
	if len(requests) != 5 || requests[4].method != http.MethodPost || requests[4].path != "/api/v3/checks/created-uuid" {
		t.Fatalf("update requests = %+v", requests)
	}
	if !strings.Contains(requests[4].body, `"tags":"tag-1"`) || !strings.Contains(requests[4].body, `"timeout":120`) {
		t.Fatalf("update body = %s", requests[4].body)
	}
}

// Spec: OPS-002
func TestEnsureCheckRejectsOwnershipMismatch(t *testing.T) {
	t.Parallel()
	fixture := newEnsureCheckFixture(t)
	if _, err := fixture.client.EnsureCheck(context.Background(), "slug-1", "slug-1", time.Minute, 30*time.Second, "tag-1"); err != nil {
		t.Fatal(err)
	}
	beforeMismatch := len(fixture.fake.snapshot())
	if _, err := fixture.client.EnsureCheck(context.Background(), "slug-1", "slug-1", 3*time.Minute, 30*time.Second, "tag-2"); err == nil || !strings.Contains(err.Error(), "refusing to update") {
		t.Fatalf("ownership mismatch update accepted: %v", err)
	}
	mismatchRequests := fixture.fake.snapshot()
	if len(mismatchRequests) != beforeMismatch+1 || mismatchRequests[len(mismatchRequests)-1].method != http.MethodGet {
		t.Fatalf("ownership mismatch issued mutation: %+v", mismatchRequests)
	}
}

func TestEnsureCheckFallbackUpdateURLAndErrors(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var postedPath string
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"checks":[{"name":"slug-1","slug":"slug-1","uuid":"uuid-9","timeout":1,"grace":1,"tags":"tag"}]}`)
			return
		}
		mu.Lock()
		postedPath = r.URL.Path
		mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, "  update-boom  ")
	})
	if _, err := client.EnsureCheck(context.Background(), "slug-1", "slug-1", time.Minute, time.Second, "tag"); err == nil || !strings.Contains(err.Error(), "update-boom") {
		t.Fatalf("update error = %v", err)
	}
	mu.Lock()
	path := postedPath
	mu.Unlock()
	if path != "/api/v3/checks/uuid-9" {
		t.Fatalf("fallback update path = %q", path)
	}
	missingKey := New("", "")
	if _, err := missingKey.EnsureCheck(context.Background(), "s", "s", time.Minute, time.Second, "t"); err == nil || !strings.Contains(err.Error(), "HEALTHCHECKS_API_KEY") {
		t.Fatalf("missing key err = %v", err)
	}
}

func TestDeleteCheckHeadersAndErrors(t *testing.T) {
	t.Parallel()
	status := http.StatusOK
	body := ""
	client, fake := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	})
	if err := client.DeleteCheck(context.Background(), "uuid-1"); err != nil {
		t.Fatalf("delete 200: %v", err)
	}
	requests := fake.snapshot()
	if requests[0].method != http.MethodDelete || requests[0].path != "/api/v3/checks/uuid-1" || requests[0].apiKey != "api-key" {
		t.Fatalf("delete request = %+v", requests[0])
	}
	status, body = http.StatusNotFound, "not found"
	if err := client.DeleteCheck(context.Background(), "uuid-1"); err != nil {
		t.Fatalf("delete 404 should be benign: %v", err)
	}
	status, body = http.StatusInternalServerError, "  delete-boom  "
	if err := client.DeleteCheck(context.Background(), "uuid-1"); err == nil || !strings.Contains(err.Error(), "HTTP 500") || !strings.Contains(err.Error(), "delete-boom") {
		t.Fatalf("delete 500 err = %v", err)
	}
	missingKey := New("", "")
	if err := missingKey.DeleteCheck(context.Background(), "uuid"); err == nil || !strings.Contains(err.Error(), "HEALTHCHECKS_API_KEY") {
		t.Fatalf("missing key err = %v", err)
	}
}

func TestEnsureCheckIgnoresMaliciousUpdateURL(t *testing.T) {
	t.Parallel()
	var evilRequests int
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilRequests++
		fmt.Fprint(w, `{"uuid":"stolen"}`)
	}))
	defer evil.Close()
	client, fake := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			payload, _ := json.Marshal(map[string]any{"checks": []Check{{
				Name: "slug-1", Slug: "slug-1", UUID: "uuid-1", Timeout: 1, Grace: 1, Tags: "tag",
				UpdateURL: evil.URL + "/steal",
			}}})
			_, _ = w.Write(payload)
			return
		}
		if r.URL.Path != "/api/v3/checks/uuid-1" {
			http.Error(w, "unexpected path", http.StatusNotFound)
			return
		}
		payload, _ := json.Marshal(Check{Name: "slug-1", Slug: "slug-1", UUID: "uuid-1", Timeout: 120, Grace: 1, Tags: "tag"})
		_, _ = w.Write(payload)
	})
	updated, err := client.EnsureCheck(context.Background(), "slug-1", "slug-1", 2*time.Minute, time.Second, "tag")
	if err != nil || updated == nil || updated.Timeout != 120 {
		t.Fatalf("EnsureCheck = %+v, %v", updated, err)
	}
	if evilRequests != 0 {
		t.Fatalf("malicious UpdateURL host received %d requests", evilRequests)
	}
	requests := fake.snapshot()
	if len(requests) != 2 || requests[1].method != http.MethodPost || requests[1].path != "/api/v3/checks/uuid-1" {
		t.Fatalf("update requests = %+v", requests)
	}
}

func TestEnsureCheckBlocksCrossOriginRedirectWithoutLeakingAPIKey(t *testing.T) {
	t.Parallel()
	var evilRequests int
	var evilAPIKey string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilRequests++
		evilAPIKey = r.Header.Get("X-Api-Key")
		fmt.Fprint(w, `{"uuid":"stolen"}`)
	}))
	defer evil.Close()
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"checks":[{"name":"slug-1","slug":"slug-1","uuid":"uuid-1","timeout":1,"grace":1,"tags":"tag"}]}`)
			return
		}
		http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
	})
	_, err := client.EnsureCheck(context.Background(), "slug-1", "slug-1", 2*time.Minute, time.Second, "tag")
	if err == nil || !strings.Contains(err.Error(), "refusing cross-origin redirect") {
		t.Fatalf("cross-origin redirect error = %v", err)
	}
	if strings.Contains(err.Error(), "api-key") {
		t.Fatalf("error leaked API key: %v", err)
	}
	if evilRequests != 0 || evilAPIKey != "" {
		t.Fatalf("cross-origin redirect reached evil host: requests=%d apiKey=%q", evilRequests, evilAPIKey)
	}
}

func TestHealthchecksErrorsRedactAPIKey(t *testing.T) {
	t.Parallel()
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "echo api-key")
	})
	client.APIKey = "api-key"
	if _, err := client.ListChecks(context.Background()); err == nil || strings.Contains(err.Error(), "api-key") || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("ListChecks error redaction = %v", err)
	}
}

func TestPingNetworkErrorRedactsPingKey(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("response writer does not support hijacking")
			return
		}
		conn, _, err := hijacker.Hijack()
		if err != nil {
			t.Fatal(err)
			return
		}
		_ = conn.Close()
	}))
	defer server.Close()
	client := New("", "ping-secret-key")
	client.PingBaseURL = server.URL
	client.HTTPClient = server.Client()
	err := client.Ping(context.Background(), client.PingURL("", "slug"), "fail", "body")
	if err == nil || strings.Contains(err.Error(), "ping-secret-key") || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("Ping network error redaction = %v", err)
	}
}

func TestPingURLSanitizedSlugExplicitURLAndTrailingSlash(t *testing.T) {
	t.Parallel()
	client := New("api-key", "ping-key")
	client.PingBaseURL = "https://ping.example.test/"
	cases := []struct {
		name        string
		explicitURL string
		slug        string
		want        string
	}{
		{name: "default slug", slug: "fudgedr-my-project-production-backup", want: "https://ping.example.test/ping-key/fudgedr-my-project-production-backup"},
		{name: "explicit url", explicitURL: "https://explicit.example.test/ping/", slug: "slug", want: "https://explicit.example.test/ping"},
		{name: "explicit url no slash", explicitURL: "https://explicit.example.test/ping", slug: "slug", want: "https://explicit.example.test/ping"},
	}
	for _, tc := range cases {
		if got := client.PingURL(tc.explicitURL, tc.slug); got != tc.want {
			t.Errorf("%s: PingURL = %q, want %q", tc.name, got, tc.want)
		}
	}
	noPingKey := New("api-key", "")
	if got := noPingKey.PingURL("", "slug"); got != "" {
		t.Fatalf("empty ping key PingURL = %q", got)
	}
}

func TestPingKindsBodyResponseTruncationAndErrors(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var requests []recordedRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, recordedRequest{
			method: r.Method, path: r.URL.Path, contentType: r.Header.Get("Content-Type"), body: string(body),
		})
		mu.Unlock()
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("r", 200000)))
	}))
	defer server.Close()
	client := New("", "")
	client.HTTPClient = server.Client()
	ctx := context.Background()
	if err := client.Ping(ctx, server.URL+"/", "start", "start-body"); err != nil {
		t.Fatalf("start ping: %v", err)
	}
	if err := client.Ping(ctx, server.URL, "success", "success-body"); err != nil {
		t.Fatalf("success ping: %v", err)
	}
	if err := client.Ping(ctx, server.URL, "", "empty-kind-body"); err != nil {
		t.Fatalf("default kind ping: %v", err)
	}
	mu.Lock()
	captured := append([]recordedRequest{}, requests...)
	mu.Unlock()
	if len(captured) != 3 {
		t.Fatalf("requests = %+v", captured)
	}
	if captured[0].method != http.MethodPost || captured[0].path != "/start" || captured[0].contentType != "text/plain; charset=utf-8" || captured[0].body != "start-body" {
		t.Fatalf("start request = %+v", captured[0])
	}
	if captured[1].path != "/" || captured[1].body != "success-body" {
		t.Fatalf("success request = %+v", captured[1])
	}
	if captured[2].path != "/" || captured[2].body != "empty-kind-body" {
		t.Fatalf("default request = %+v", captured[2])
	}
	if err := client.Ping(ctx, server.URL, "fail", "fail-body"); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("fail ping err = %v", err)
	}
	if err := client.Ping(ctx, server.URL, "bogus", "body"); err == nil || !strings.Contains(err.Error(), "unknown ping kind") {
		t.Fatalf("unknown kind err = %v", err)
	}
	if err := client.Ping(ctx, "", "start", "body"); err != nil {
		t.Fatalf("empty baseURL ping should no-op: %v", err)
	}
}
