package provision

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/healthchecks"
)

func TestHealthcheckTagSanitizesAndPrefixes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		project string
		env     string
		want    string
	}{
		{project: "nextcloud", env: "production", want: "fudgedr-" + config.EnvKey("nextcloud", "production")},
		{project: "My_Project", env: "Prod Env", want: sanitizeCheckSlug("fudgedr-" + config.EnvKey("My_Project", "Prod Env"))},
		{project: "a--b", env: "e", want: sanitizeCheckSlug("fudgedr-" + config.EnvKey("a--b", "e"))},
	}
	for _, tc := range cases {
		if got := HealthcheckTag(tc.project, tc.env); got != tc.want {
			t.Errorf("HealthcheckTag(%q, %q) = %q, want %q", tc.project, tc.env, got, tc.want)
		}
	}
	if HealthcheckTag("a-b", "c") == HealthcheckTag("a", "b-c") {
		t.Fatal("HealthcheckTag collision across project/env separators")
	}
}

func TestEnsureChecksWithClientAppliesHealthcheckTag(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	posted := []map[string]any{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"checks":[]}`)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/v3/checks/" {
			var payload map[string]any
			_ = json.NewDecoder(r.Body).Decode(&payload)
			mu.Lock()
			posted = append(posted, payload)
			mu.Unlock()
			payload["uuid"] = "uuid-" + fmt.Sprint(len(posted))
			payload["update_url"] = "/update"
			encoded, _ := json.Marshal(payload)
			_, _ = w.Write(encoded)
			return
		}
		http.Error(w, "unexpected", http.StatusNotFound)
	}))
	defer server.Close()
	client := healthchecks.New("api-key", "")
	client.APIBaseURL = server.URL
	client.HTTPClient = server.Client()
	warnings, err := EnsureChecksWithClient(context.Background(), client, baseConfig(), "production")
	if err != nil {
		t.Fatalf("EnsureChecksWithClient: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v", warnings)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(posted) != 3 {
		t.Fatalf("posted = %d, want 3", len(posted))
	}
	envKey := config.EnvKey("nextcloud", "production")
	wantSlugs := []string{envKey + "-backup", envKey + "-offline-drill", envKey + "-live-drill"}
	wantTag := "fudgedr-" + envKey
	for index, payload := range posted {
		if payload["slug"] != wantSlugs[index] {
			t.Errorf("payload %d slug = %v, want %s", index, payload["slug"], wantSlugs[index])
		}
		if payload["tags"] != wantTag {
			t.Errorf("payload %d tags = %v, want %s", index, payload["tags"], wantTag)
		}
	}
}

func TestEnsureChecksWithClientFailsClosedWithoutClient(t *testing.T) {
	t.Parallel()
	if _, err := EnsureChecksWithClient(context.Background(), nil, baseConfig(), "production"); err == nil {
		t.Fatal("nil client accepted by EnsureChecksWithClient")
	}
	if err := CleanupChecksWithClient(context.Background(), nil, "nextcloud", "production"); err == nil {
		t.Fatal("nil client accepted by CleanupChecksWithClient")
	}
}
