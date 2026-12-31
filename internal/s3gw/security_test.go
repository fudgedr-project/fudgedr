package s3gw

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func signGatewayRequestWithHeaders(req *http.Request, now time.Time, payloadHash string, signedHeaderNames []string) {
	amzDate := now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	scope := date + "/" + testRegion + "/" + testService + "/aws4_request"
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	names := make([]string, 0, len(signedHeaderNames))
	for _, name := range signedHeaderNames {
		names = append(names, strings.ToLower(name))
	}
	sort.Strings(names)
	canonicalHeaders := strings.Builder{}
	for _, name := range names {
		value := ""
		if name == "host" {
			value = req.URL.Host
		} else {
			values := req.Header.Values(name)
			for index := range values {
				values[index] = collapseSpaces(values[index])
			}
			value = strings.Join(values, ",")
		}
		canonicalHeaders.WriteString(name)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(value)
		canonicalHeaders.WriteByte('\n')
	}
	uri := req.URL.EscapedPath()
	if uri == "" {
		uri = "/"
	}
	signedHeaders := strings.Join(names, ";")
	canonical := strings.Join([]string{
		req.Method, uri, canonicalQuery(req.URL.RawQuery), canonicalHeaders.String(), signedHeaders, payloadHash,
	}, "\n")
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	key := deriveSigningKey(testSecret, date, testRegion, testService)
	signature := hex.EncodeToString(hmacSHA256(key, []byte(stringToSign)))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+testAccessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
}

func TestSignatureRequiresSecurityHeadersInSignedHeaders(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	now := time.Now()
	body := []byte("payload")
	payloadHash := sha256Hex(body)
	standardHeaders := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	cases := []struct {
		name          string
		signedHeaders []string
		requestHeader map[string]string
	}{
		{name: "host unsigned", signedHeaders: []string{"x-amz-content-sha256", "x-amz-date"}},
		{name: "date unsigned", signedHeaders: []string{"host", "x-amz-content-sha256"}},
		{name: "payload hash unsigned", signedHeaders: []string{"host", "x-amz-date"}},
		{name: "if-match unsigned", signedHeaders: standardHeaders, requestHeader: map[string]string{"If-Match": `"etag"`}},
		{name: "if-none-match unsigned", signedHeaders: standardHeaders, requestHeader: map[string]string{"If-None-Match": "*"}},
		{name: "content-encoding unsigned", signedHeaders: standardHeaders, requestHeader: map[string]string{"Content-Encoding": "identity"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPut, server.URL+"/"+testLogical+"/runs/"+strings.ReplaceAll(tc.name, " ", "-")+".json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			for name, value := range tc.requestHeader {
				req.Header.Set(name, value)
			}
			signGatewayRequestWithHeaders(req, now, payloadHash, tc.signedHeaders)
			status, responseBody := doRequest(t, req)
			if status != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (body=%s)", status, responseBody)
			}
			if !strings.Contains(string(responseBody), "SignedHeaders") {
				t.Fatalf("response body missing SignedHeaders rejection: %s", responseBody)
			}
		})
	}
}

func TestUpstreamErrorsRedactRegisteredSecrets(t *testing.T) {
	canary := "s3gw-canary-secret-9f3a2b7c"
	sign.RegisterSecrets([]string{canary})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>InternalError</Code><Message>upstream failed with %s</Message><RequestId>req</RequestId></Error>`, canary)
	}))
	t.Cleanup(upstream.Close)
	gateway, err := New(context.Background(), Config{
		UpstreamEndpoint: upstream.URL, UpstreamBucket: testBucket,
		UpstreamAccessKey: "upstream", UpstreamSecretKey: "upstream-secret", UpstreamRegion: testRegion,
		Prefix: "proj", LogicalBucket: testLogical, ListenAddr: "127.0.0.1:0", AdminListenAddr: "127.0.0.1:0", AdminToken: "admin-token",
		Credentials: map[string]Credential{
			testAccessKey: {Secret: testSecret, Rules: []Rule{{Prefix: "", Read: true, Write: true}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := gateway.AdminHandler()
	for _, path := range []string{"/cleanup", "/count"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("X-Admin-Token", "admin-token")
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("%s status = %d body=%s", path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if strings.Contains(body, canary) || !strings.Contains(body, "[REDACTED]") {
			t.Fatalf("%s body leaked canary or lacked redaction: %s", path, body)
		}
	}
	server := httptest.NewServer(gateway.S3Handler())
	t.Cleanup(server.Close)
	deleteBody := []byte(`<Delete><Object><Key>runs/a.json</Key></Object></Delete>`)
	req := signedRequest(t, http.MethodPost, server.URL+"/"+testLogical+"?delete", deleteBody, time.Now())
	status, body := doRequest(t, req)
	if status != http.StatusOK {
		t.Fatalf("multi-delete status = %d body=%s", status, body)
	}
	if strings.Contains(string(body), canary) || !strings.Contains(string(body), "[REDACTED]") {
		t.Fatalf("multi-delete body leaked canary or lacked redaction: %s", body)
	}
}

func boolPointer(value bool) *bool {
	return &value
}

func signedCredentialRequest(t *testing.T, method, url string, body []byte, now time.Time, accessKey, secret string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	signRequestWith(req, now, sha256Hex(body), accessKey, secret)
	return req
}

func TestMissingKeyRequiresListPermission(t *testing.T) {
	t.Parallel()
	listDisabled := false
	listEnabled := true
	credentials := map[string]Credential{
		"nolist": {Secret: "nolist-secret", Rules: []Rule{{Prefix: "runs/", Read: true, Write: true, List: &listDisabled}}},
		"list":   {Secret: "list-secret", Rules: []Rule{{Prefix: "runs/", Read: true, Write: true, List: &listEnabled}}},
		"legacy": {Secret: "legacy-secret", Rules: []Rule{{Prefix: "runs/", Read: true, Write: true}}},
	}
	_, server, stub := newTestGatewayWithCredentials(t, credentials)
	stub.mu.Lock()
	stub.objects["proj/runs/existing.json"] = []byte("existing")
	stub.mu.Unlock()
	now := time.Now()
	cases := []struct {
		name       string
		accessKey  string
		secret     string
		missingGet int
		missingHed int
		missingErr string
	}{
		{"list disabled", "nolist", "nolist-secret", http.StatusForbidden, http.StatusForbidden, "<Code>AccessDenied</Code>"},
		{"list enabled", "list", "list-secret", http.StatusNotFound, http.StatusNotFound, "<Code>NoSuchKey</Code>"},
		{"list legacy nil", "legacy", "legacy-secret", http.StatusNotFound, http.StatusNotFound, "<Code>NoSuchKey</Code>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			getReq := signedCredentialRequest(t, http.MethodGet, server.URL+"/"+testLogical+"/runs/missing.json", nil, now, tc.accessKey, tc.secret)
			status, body := doRequest(t, getReq)
			if status != tc.missingGet || !strings.Contains(string(body), tc.missingErr) {
				t.Fatalf("missing GET status=%d body=%s, want %d %s", status, body, tc.missingGet, tc.missingErr)
			}
			headReq := signedCredentialRequest(t, http.MethodHead, server.URL+"/"+testLogical+"/runs/missing.json", nil, now, tc.accessKey, tc.secret)
			status, body = doRequest(t, headReq)
			if status != tc.missingHed {
				t.Fatalf("missing HEAD status=%d body=%s, want %d", status, body, tc.missingHed)
			}
			existingGet := signedCredentialRequest(t, http.MethodGet, server.URL+"/"+testLogical+"/runs/existing.json", nil, now, tc.accessKey, tc.secret)
			status, body = doRequest(t, existingGet)
			if status != http.StatusOK || string(body) != "existing" {
				t.Fatalf("existing GET status=%d body=%q, want 200 existing", status, body)
			}
			existingHead := signedCredentialRequest(t, http.MethodHead, server.URL+"/"+testLogical+"/runs/existing.json", nil, now, tc.accessKey, tc.secret)
			status, body = doRequest(t, existingHead)
			if status != http.StatusOK {
				t.Fatalf("existing HEAD status=%d body=%s, want 200", status, body)
			}
		})
	}
}

type iamTemplateStatement struct {
	Effect    string          `json:"Effect"`
	Action    []string        `json:"Action"`
	Resource  json.RawMessage `json:"Resource"`
	Condition struct {
		StringLike struct {
			Prefix []string `json:"s3:prefix"`
		} `json:"StringLike"`
	} `json:"Condition"`
}

type iamTemplatePolicy struct {
	Statement []iamTemplateStatement `json:"Statement"`
}

func translateIAMTemplate(t *testing.T, fileName string) []Rule {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "internal", "cli", "iamtemplates", fileName))
	if err != nil {
		t.Fatal(err)
	}
	rendered := strings.NewReplacer(
		"<bucket>", "bucket", "<project>", "app", "<env>", "production", "<target-env>", "staging",
	).Replace(string(data))
	var policy iamTemplatePolicy
	if err := json.Unmarshal([]byte(rendered), &policy); err != nil {
		t.Fatal(err)
	}
	const resourcePrefix = "arn:aws:s3:::bucket/app/production/"
	rulesByKey := map[string]*Rule{}
	addRule := func(prefix string, exact bool, update func(*Rule)) {
		key := prefix + "|" + fmt.Sprintf("%t", exact)
		rule := rulesByKey[key]
		if rule == nil {
			rule = &Rule{Prefix: prefix, Exact: exact, List: boolPointer(false)}
			rulesByKey[key] = rule
		}
		update(rule)
	}
	for _, statement := range policy.Statement {
		if statement.Effect != "Allow" {
			continue
		}
		var canRead, canWrite, canDelete, canList bool
		for _, action := range statement.Action {
			switch action {
			case "s3:GetObject":
				canRead = true
			case "s3:PutObject", "s3:AbortMultipartUpload":
				canWrite = true
			case "s3:DeleteObject":
				canDelete = true
			case "s3:ListBucket":
				canList = true
			}
		}
		if canList {
			for _, pattern := range statement.Condition.StringLike.Prefix {
				logical, ok := strings.CutPrefix(pattern, "app/production/")
				if !ok {
					t.Fatalf("unexpected list prefix %q", pattern)
				}
				if strings.HasSuffix(logical, "/*") {
					addRule(strings.TrimSuffix(logical, "*"), false, func(rule *Rule) { rule.List = boolPointer(true) })
				} else {
					addRule(logical, true, func(rule *Rule) { rule.List = boolPointer(true) })
				}
			}
			continue
		}
		var resources []string
		if err := json.Unmarshal(statement.Resource, &resources); err != nil {
			var single string
			if err := json.Unmarshal(statement.Resource, &single); err != nil {
				t.Fatal(err)
			}
			resources = []string{single}
		}
		for _, resource := range resources {
			logical, ok := strings.CutPrefix(resource, resourcePrefix)
			if !ok {
				t.Fatalf("unexpected resource %q", resource)
			}
			update := func(rule *Rule) {
				if canRead {
					rule.Read = true
				}
				if canWrite {
					rule.Write = true
				}
				if canDelete {
					rule.Delete = boolPointer(true)
				}
			}
			if strings.HasSuffix(logical, "/*") {
				addRule(strings.TrimSuffix(logical, "*"), false, update)
			} else {
				addRule(logical, true, update)
			}
		}
	}
	keys := make([]string, 0, len(rulesByKey))
	for key := range rulesByKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	rules := make([]Rule, 0, len(keys))
	for _, key := range keys {
		rules = append(rules, *rulesByKey[key])
	}
	return rules
}

func TestTemplateDerivedCredentialLeaseFidelity(t *testing.T) {
	t.Parallel()
	credentials := map[string]Credential{}
	for _, name := range []string{"peer", "drill", "live-target"} {
		credentials[name] = Credential{Secret: name + "-secret", Rules: translateIAMTemplate(t, name+".json")}
	}
	_, server, _ := newTestGatewayWithCredentials(t, credentials)
	now := time.Now()
	for _, name := range []string{"peer", "drill", "live-target"} {
		t.Run(name, func(t *testing.T) {
			missingLease := signedCredentialRequest(t, http.MethodGet, server.URL+"/"+testLogical+"/locks/lease.json", nil, now, name, name+"-secret")
			status, body := doRequest(t, missingLease)
			if status != http.StatusNotFound || !strings.Contains(string(body), "<Code>NoSuchKey</Code>") {
				t.Fatalf("missing lease GET status=%d body=%s, want 404 NoSuchKey", status, body)
			}
			listParent := signedCredentialRequest(t, http.MethodGet, server.URL+"/"+testLogical+"?prefix=locks/", nil, now, name, name+"-secret")
			status, body = doRequest(t, listParent)
			if status != http.StatusForbidden || !strings.Contains(string(body), "<Code>AccessDenied</Code>") {
				t.Fatalf("list locks/ status=%d body=%s, want 403 AccessDenied", status, body)
			}
			listLease := signedCredentialRequest(t, http.MethodGet, server.URL+"/"+testLogical+"?prefix=locks/lease.json", nil, now, name, name+"-secret")
			status, body = doRequest(t, listLease)
			if status != http.StatusOK {
				t.Fatalf("list exact lease status=%d body=%s, want 200", status, body)
			}
			if name == "peer" {
				missingTombstone := signedCredentialRequest(t, http.MethodGet, server.URL+"/"+testLogical+"/runs/tombstones/missing.json", nil, now, name, name+"-secret")
				status, body = doRequest(t, missingTombstone)
				if status != http.StatusNotFound || !strings.Contains(string(body), "<Code>NoSuchKey</Code>") {
					t.Fatalf("peer missing tombstone GET status=%d body=%s, want 404 NoSuchKey", status, body)
				}
			}
		})
	}
}

func TestSignedConditionalHeaderAccepted(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	now := time.Now()
	body := []byte("conditional-payload")
	req, err := http.NewRequest(http.MethodPut, server.URL+"/"+testLogical+"/runs/conditional.json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("If-None-Match", "*")
	signGatewayRequestWithHeaders(req, now, sha256Hex(body), []string{"host", "if-none-match", "x-amz-content-sha256", "x-amz-date"})
	status, responseBody := doRequest(t, req)
	if status != http.StatusOK {
		t.Fatalf("signed conditional request status = %d body=%s", status, responseBody)
	}
}

func TestListenAddrMustBeLoopbackUnlessOptIn(t *testing.T) {
	t.Parallel()
	base := func(listen string) Config {
		return Config{
			ListenAddr: listen, AdminListenAddr: "127.0.0.1:0",
			UpstreamEndpoint: "http://127.0.0.1:1", UpstreamBucket: testBucket,
			UpstreamAccessKey: "upstream", UpstreamSecretKey: "upstream-secret", UpstreamRegion: testRegion,
			Prefix: "proj", LogicalBucket: testLogical,
		}
	}
	for _, addr := range []string{"", "0.0.0.0:0", ":0", "192.0.2.10:9000", "not-an-address"} {
		if _, err := New(context.Background(), base(addr)); err == nil {
			t.Fatalf("ListenAddr %q accepted", addr)
		}
	}
	if _, err := New(context.Background(), base("127.0.0.1:0")); err != nil {
		t.Fatalf("loopback ListenAddr rejected: %v", err)
	}
	if _, err := New(context.Background(), base("localhost:0")); err != nil {
		t.Fatalf("localhost ListenAddr rejected: %v", err)
	}
	optIn := base("0.0.0.0:0")
	optIn.AllowNonLoopbackListen = true
	if _, err := New(context.Background(), optIn); err != nil {
		t.Fatalf("explicit non-loopback ListenAddr rejected: %v", err)
	}
	malformedOptIn := base("not-an-address")
	malformedOptIn.AllowNonLoopbackListen = true
	if _, err := New(context.Background(), malformedOptIn); err == nil {
		t.Fatal("malformed non-loopback ListenAddr accepted with opt-in")
	}
}

func TestSigV4RegionMustMatchUpstreamRegion(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	now := time.Now()
	mismatch, err := http.NewRequest(http.MethodGet, server.URL+"/"+testLogical+"/runs/a.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	signRequestWithRegion(mismatch, now, sha256Hex(nil), testAccessKey, testSecret, "eu-west-1")
	status, body := doRequest(t, mismatch)
	if status != http.StatusForbidden || !strings.Contains(string(body), "region") {
		t.Fatalf("mismatched region status=%d body=%s, want 403 region error", status, body)
	}
	matching, err := http.NewRequest(http.MethodGet, server.URL+"/"+testLogical+"/runs/a.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	signRequestWithRegion(matching, now, sha256Hex(nil), testAccessKey, testSecret, testRegion)
	status, body = doRequest(t, matching)
	if status == http.StatusForbidden {
		t.Fatalf("matching region rejected: status=%d body=%s", status, body)
	}
}

func TestMultiDeleteValidatesAndAuthorizesAllKeysBeforeDeleting(t *testing.T) {
	t.Parallel()
	t.Run("invalid later key deletes nothing", func(t *testing.T) {
		t.Parallel()
		_, server, stub := newTestGateway(t)
		stub.mu.Lock()
		stub.objects["proj/runs/first.json"] = []byte("first")
		stub.mu.Unlock()
		body := []byte(`<Delete><Object><Key>runs/first.json</Key></Object><Object><Key>runs/../evil</Key></Object></Delete>`)
		req := signedRequest(t, http.MethodPost, server.URL+"/"+testLogical+"?delete", body, time.Now())
		status, responseBody := doRequest(t, req)
		if status != http.StatusBadRequest {
			t.Fatalf("multi-delete status = %d body=%s, want 400", status, responseBody)
		}
		stub.mu.Lock()
		defer stub.mu.Unlock()
		if _, ok := stub.objects["proj/runs/first.json"]; !ok {
			t.Fatal("multi-delete deleted earlier valid key before rejecting later invalid key")
		}
	})
	t.Run("unauthorized later key deletes nothing", func(t *testing.T) {
		t.Parallel()
		credentials := map[string]Credential{
			testAccessKey: {Secret: testSecret, Rules: []Rule{{Prefix: "runs/allowed.json", Exact: true, Read: true, Write: true}}},
		}
		_, server, stub := newTestGatewayWithCredentials(t, credentials)
		stub.mu.Lock()
		stub.objects["proj/runs/allowed.json"] = []byte("allowed")
		stub.mu.Unlock()
		body := []byte(`<Delete><Object><Key>runs/allowed.json</Key></Object><Object><Key>runs/denied.json</Key></Object></Delete>`)
		req := signedRequest(t, http.MethodPost, server.URL+"/"+testLogical+"?delete", body, time.Now())
		status, responseBody := doRequest(t, req)
		if status != http.StatusForbidden {
			t.Fatalf("multi-delete status = %d body=%s, want 403", status, responseBody)
		}
		stub.mu.Lock()
		defer stub.mu.Unlock()
		if _, ok := stub.objects["proj/runs/allowed.json"]; !ok {
			t.Fatal("multi-delete deleted authorized key before rejecting unauthorized key")
		}
	})
}

func TestCleanupRefusesEmptyPrefixUnlessOptIn(t *testing.T) {
	t.Parallel()
	stub := &upstreamStub{objects: map[string][]byte{"runs/a.json": []byte("a")}}
	upstream := httptest.NewServer(stub)
	t.Cleanup(upstream.Close)
	newGateway := func(allow bool) *Gateway {
		gateway, err := New(context.Background(), Config{
			ListenAddr: "127.0.0.1:0", AdminListenAddr: "127.0.0.1:0", AdminToken: "admin-token",
			UpstreamEndpoint: upstream.URL, UpstreamBucket: testBucket,
			UpstreamAccessKey: "upstream", UpstreamSecretKey: "upstream-secret", UpstreamRegion: testRegion,
			Prefix: "", LogicalBucket: testLogical, AllowEmptyPrefixCleanup: allow,
			Credentials: map[string]Credential{
				testAccessKey: {Secret: testSecret, Rules: []Rule{{Prefix: "", Read: true, Write: true}}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return gateway
	}
	gateway := newGateway(false)
	req := httptest.NewRequest(http.MethodPost, "/cleanup", nil)
	req.Header.Set("X-Admin-Token", "admin-token")
	rec := httptest.NewRecorder()
	gateway.AdminHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "empty upstream prefix") {
		t.Fatalf("empty-prefix cleanup status=%d body=%s, want 400 refusal", rec.Code, rec.Body.String())
	}
	stub.mu.Lock()
	if _, ok := stub.objects["runs/a.json"]; !ok {
		stub.mu.Unlock()
		t.Fatal("refused cleanup deleted upstream object")
	}
	stub.mu.Unlock()
	optIn := newGateway(true)
	if err := optIn.validateCleanupAllowed(); err != nil {
		t.Fatalf("explicit empty-prefix cleanup opt-in rejected: %v", err)
	}
}

func TestUpstreamNormalRequestsAreRetried(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, method, target string
		body                 []byte
	}{
		{"unconditional put", http.MethodPut, "/" + testLogical + "/runs/retry-put", []byte("payload")},
		{"normal get", http.MethodGet, "/" + testLogical + "/runs/retry-get", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server, requests := newCountingUpstreamGateway(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `<Error><Code>InternalError</Code><Message>upstream failure</Message></Error>`)
			})
			req, err := http.NewRequest(tc.method, server.URL+tc.target, bytes.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			signRequest(req, time.Now(), sha256Hex(tc.body))
			status, body := doRequest(t, req)
			if status != http.StatusInternalServerError {
				t.Fatalf("status = %d body=%s, want 500", status, body)
			}
			if got := requests.Load(); got < 2 {
				t.Fatalf("upstream received %d requests, want retries for normal %s", got, tc.method)
			}
		})
	}
}
