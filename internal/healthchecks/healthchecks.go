package healthchecks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

const (
	DefaultAPIBase  = "https://healthchecks.io"
	DefaultPingBase = "https://hc-ping.com"
)

// Client talks to the Healthchecks Management API and ping endpoints.
type Client struct {
	APIKey      string
	PingKey     string
	APIBaseURL  string
	PingBaseURL string
	HTTPClient  *http.Client
}

// New returns a Healthchecks client.
func New(apiKey, pingKey string) *Client {
	return &Client{
		APIKey:      apiKey,
		PingKey:     pingKey,
		APIBaseURL:  strings.TrimRight(DefaultAPIBase, "/"),
		PingBaseURL: strings.TrimRight(DefaultPingBase, "/"),
		HTTPClient:  &http.Client{Timeout: 15 * time.Second, CheckRedirect: sameOriginRedirect},
	}
}

func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) >= 10 {
		return fmt.Errorf("stopped after 10 redirects")
	}
	origin := via[0].URL
	if !strings.EqualFold(req.URL.Scheme, origin.Scheme) || !strings.EqualFold(req.URL.Host, origin.Host) {
		return fmt.Errorf("refusing cross-origin redirect from %s://%s to %s://%s", origin.Scheme, origin.Host, req.URL.Scheme, req.URL.Host)
	}
	return nil
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient == nil {
		return &http.Client{Timeout: 15 * time.Second, CheckRedirect: sameOriginRedirect}
	}
	client := *c.HTTPClient
	existing := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := sameOriginRedirect(req, via); err != nil {
			return err
		}
		if existing != nil {
			return existing(req, via)
		}
		return nil
	}
	return &client
}

func (c *Client) redactError(err error) error {
	if err == nil {
		return nil
	}
	message := sign.RedactDefault(err.Error())
	for _, secret := range []string{c.PingKey, c.APIKey} {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[REDACTED]")
		}
	}
	return fmt.Errorf("%s", message)
}

// Check is a Healthchecks check object.
type Check struct {
	Name      string `json:"name"`
	Slug      string `json:"slug"`
	UUID      string `json:"uuid"`
	PingURL   string `json:"ping_url"`
	UpdateURL string `json:"update_url"`
	Timeout   int    `json:"timeout"`
	Grace     int    `json:"grace"`
	Status    string `json:"status"`
	LastPing  string `json:"last_ping"`
	NextPing  string `json:"next_ping"`
	Tags      string `json:"tags"`
}

// ListChecks returns all checks for the API key.
func (c *Client) ListChecks(ctx context.Context) ([]Check, error) {
	if c.APIKey == "" {
		return nil, fmt.Errorf("HEALTHCHECKS_API_KEY is not configured")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.APIBaseURL+"/api/v3/checks/", nil)
	if err != nil {
		return nil, c.redactError(err)
	}
	request.Header.Set("X-Api-Key", c.APIKey)
	response, err := c.httpClient().Do(request)
	if err != nil {
		return nil, c.redactError(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, c.redactError(fmt.Errorf("healthchecks list failed: HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body))))
	}
	var payload struct {
		Checks []Check `json:"checks"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, c.redactError(fmt.Errorf("parse healthchecks list: %w", err))
	}
	return payload.Checks, nil
}

// FindCheck returns the check with the given slug, or nil.
func (c *Client) FindCheck(ctx context.Context, slug string) (*Check, error) {
	checks, err := c.ListChecks(ctx)
	if err != nil {
		return nil, err
	}
	for index := range checks {
		if checks[index].Slug == slug {
			return &checks[index], nil
		}
	}
	return nil, nil
}

// EnsureCheck creates or updates a check with the desired timeout/grace.
func (c *Client) EnsureCheck(ctx context.Context, slug, name string, period, grace time.Duration, tags string) (*Check, error) {
	if c.APIKey == "" {
		return nil, fmt.Errorf("HEALTHCHECKS_API_KEY is not configured")
	}
	timeoutSeconds := int(period.Seconds())
	graceSeconds := int(grace.Seconds())
	existing, err := c.FindCheck(ctx, slug)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"name": name, "slug": slug, "timeout": timeoutSeconds, "grace": graceSeconds, "tags": tags,
	}
	data, _ := json.Marshal(payload)
	if existing != nil {
		if existing.Tags != tags {
			return nil, fmt.Errorf("refusing to update healthchecks check %s owned by tag %q (want %q)", slug, existing.Tags, tags)
		}
		if existing.Timeout == timeoutSeconds && existing.Grace == graceSeconds && existing.Name == name && existing.Tags == tags {
			return existing, nil
		}
		updateURL := c.APIBaseURL + "/api/v3/checks/" + url.PathEscape(existing.UUID)
		updated, err := c.requestCheck(ctx, http.MethodPost, updateURL, data)
		if err != nil {
			return nil, err
		}
		return updated, nil
	}
	return c.requestCheck(ctx, http.MethodPost, c.APIBaseURL+"/api/v3/checks/", data)
}

func (c *Client) requestCheck(ctx context.Context, method, url string, body []byte) (*Check, error) {
	request, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, c.redactError(err)
	}
	request.Header.Set("X-Api-Key", c.APIKey)
	request.Header.Set("Content-Type", "application/json")
	response, err := c.httpClient().Do(request)
	if err != nil {
		return nil, c.redactError(err)
	}
	defer response.Body.Close()
	responseBody, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, c.redactError(fmt.Errorf("healthchecks request failed: HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(responseBody))))
	}
	var check Check
	if err := json.Unmarshal(responseBody, &check); err != nil {
		return nil, c.redactError(fmt.Errorf("parse healthchecks check: %w", err))
	}
	return &check, nil
}

// DeleteCheck deletes a check by UUID.
func (c *Client) DeleteCheck(ctx context.Context, uuid string) error {
	if c.APIKey == "" {
		return fmt.Errorf("HEALTHCHECKS_API_KEY is not configured")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.APIBaseURL+"/api/v3/checks/"+url.PathEscape(uuid), nil)
	if err != nil {
		return c.redactError(err)
	}
	request.Header.Set("X-Api-Key", c.APIKey)
	response, err := c.httpClient().Do(request)
	if err != nil {
		return c.redactError(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode == http.StatusNotFound {
		return nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return c.redactError(fmt.Errorf("healthchecks delete failed: HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body))))
	}
	return nil
}

// PingURL resolves the base ping URL for a slug.
func (c *Client) PingURL(explicitURL, slug string) string {
	if explicitURL != "" {
		return strings.TrimRight(explicitURL, "/")
	}
	if c.PingKey == "" {
		return ""
	}
	return strings.TrimRight(c.PingBaseURL, "/") + "/" + c.PingKey + "/" + slug
}

// Ping sends a start/success/fail ping. Body must already be redacted and bounded.
func (c *Client) Ping(ctx context.Context, baseURL, kind, body string) error {
	if baseURL == "" {
		return nil
	}
	target := strings.TrimRight(baseURL, "/")
	switch kind {
	case "start":
		target += "/start"
	case "fail":
		target += "/fail"
	case "success", "":
	default:
		return fmt.Errorf("unknown ping kind %q", kind)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		return c.redactError(err)
	}
	request.Header.Set("Content-Type", "text/plain; charset=utf-8")
	response, err := c.httpClient().Do(request)
	if err != nil {
		return c.redactError(err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<16))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return c.redactError(fmt.Errorf("healthchecks ping failed: HTTP %d", response.StatusCode))
	}
	return nil
}
