package s3gw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

func TestExactKeyRuleMatchesOnlyThatKey(t *testing.T) {
	t.Parallel()
	credential := Credential{Rules: []Rule{
		{Prefix: "locks/lease.json", Exact: true, Read: true, Write: true},
		{Prefix: "runs/", Read: true},
	}}
	cases := []struct {
		key         string
		read, write bool
	}{
		{"locks/lease.json", true, true},
		{"locks/lease.json/child", false, false},
		{"locks/lease.json.bak", false, false},
		{"locks/", false, false},
		{"locks/other.json", false, false},
		{"runs/a.json", true, false},
	}
	for _, tc := range cases {
		if got := checkRead(credential, tc.key); got != tc.read {
			t.Fatalf("checkRead(%q) = %v, want %v", tc.key, got, tc.read)
		}
		if got := checkWrite(credential, tc.key); got != tc.write {
			t.Fatalf("checkWrite(%q) = %v, want %v", tc.key, got, tc.write)
		}
	}
	if hasReadRule(Credential{Rules: []Rule{{Prefix: "", Exact: true, Read: true}}}) {
		t.Fatal("exact empty-prefix read rule must not count as a valid read rule")
	}
}

func TestExactKeyRuleHTTP(t *testing.T) {
	t.Parallel()
	credentials := map[string]Credential{
		"exact": {Secret: "exact-secret", Rules: []Rule{
			{Prefix: "locks/lease.json", Exact: true, Read: true, Write: true},
		}},
	}
	_, server, stub := newTestGatewayWithCredentials(t, credentials)
	stub.mu.Lock()
	stub.objects["proj/locks/lease.json"] = []byte("lease")
	stub.objects["proj/locks/other.json"] = []byte("other")
	stub.mu.Unlock()
	now := time.Now()
	request := func(method, target string, body []byte) (int, []byte) {
		req, err := http.NewRequest(method, server.URL+target, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		signRequestWith(req, now, sha256Hex(body), "exact", "exact-secret")
		return doRequest(t, req)
	}
	if status, body := request(http.MethodPut, "/"+testLogical+"/locks/lease.json", []byte("new-lease")); status != http.StatusOK {
		t.Fatalf("put exact key status = %d body=%s", status, body)
	}
	if status, body := request(http.MethodPut, "/"+testLogical+"/locks/other.json", []byte("evil")); status != http.StatusForbidden {
		t.Fatalf("put sibling key status = %d body=%s", status, body)
	}
	if status, body := request(http.MethodGet, "/"+testLogical+"/locks/lease.json", nil); status != http.StatusOK || string(body) != "new-lease" {
		t.Fatalf("get exact key status = %d body=%q", status, body)
	}
	if status, body := request(http.MethodGet, "/"+testLogical+"/locks/other.json", nil); status != http.StatusForbidden {
		t.Fatalf("get sibling key status = %d body=%s", status, body)
	}
	if status, body := request(http.MethodGet, "/"+testLogical+"?prefix=locks/", nil); status != http.StatusForbidden {
		t.Fatalf("list parent prefix status = %d body=%s", status, body)
	}
	status, body := request(http.MethodGet, "/"+testLogical+"?prefix=locks/lease.json", nil)
	if status != http.StatusOK {
		t.Fatalf("list exact prefix status = %d body=%s", status, body)
	}
	if !strings.Contains(string(body), "locks/lease.json") || strings.Contains(string(body), "locks/other.json") {
		t.Fatalf("list exact prefix leaked or omitted keys: %s", body)
	}
}

func TestMultipartAndMultiDeleteRejectConditionalHeaders(t *testing.T) {
	t.Parallel()
	completeBody := []byte(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"etag"</ETag></Part></CompleteMultipartUpload>`)
	deleteBody := []byte(`<Delete><Object><Key>locks/lease.json</Key></Object></Delete>`)
	cases := []struct {
		name, method, target string
		body                 []byte
		header, value        string
	}{
		{"create if-match", http.MethodPost, "/" + testLogical + "/locks/lease.json?uploads", nil, "If-Match", `"etag"`},
		{"create if-none-match", http.MethodPost, "/" + testLogical + "/locks/lease.json?uploads", nil, "If-None-Match", "*"},
		{"upload part if-match", http.MethodPut, "/" + testLogical + "/locks/lease.json?uploadId=u1&partNumber=1", []byte("part"), "If-Match", `"etag"`},
		{"upload part if-none-match", http.MethodPut, "/" + testLogical + "/locks/lease.json?uploadId=u1&partNumber=1", []byte("part"), "If-None-Match", "*"},
		{"complete if-match", http.MethodPost, "/" + testLogical + "/locks/lease.json?uploadId=u1", completeBody, "If-Match", `"etag"`},
		{"complete if-none-match", http.MethodPost, "/" + testLogical + "/locks/lease.json?uploadId=u1", completeBody, "If-None-Match", "*"},
		{"multi-delete if-match", http.MethodPost, "/" + testLogical + "?delete", deleteBody, "If-Match", `"etag"`},
		{"multi-delete if-none-match", http.MethodPost, "/" + testLogical + "?delete", deleteBody, "If-None-Match", "*"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, server, stub := newTestGateway(t)
			req, err := http.NewRequest(tc.method, server.URL+tc.target, bytes.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(tc.header, tc.value)
			signGatewayRequestWithHeaders(req, time.Now(), sha256Hex(tc.body), []string{
				"host", strings.ToLower(tc.header), "x-amz-content-sha256", "x-amz-date",
			})
			status, body := doRequest(t, req)
			if status != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s, want 400", status, body)
			}
			if !strings.Contains(string(body), "conditional headers are not supported") {
				t.Fatalf("response missing conditional rejection: %s", body)
			}
			stub.mu.Lock()
			defer stub.mu.Unlock()
			if len(stub.objects) != 0 {
				t.Fatalf("rejected request mutated upstream: %v", stub.objects)
			}
		})
	}
}

func newCountingUpstreamGateway(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		handler(w, r)
	}))
	t.Cleanup(upstream.Close)
	gateway, err := New(context.Background(), Config{
		UpstreamEndpoint: upstream.URL, UpstreamBucket: testBucket,
		UpstreamAccessKey: "upstream", UpstreamSecretKey: "upstream-secret", UpstreamRegion: testRegion,
		Prefix: "proj", LogicalBucket: testLogical, ListenAddr: "127.0.0.1:0", AdminListenAddr: "127.0.0.1:0",
		Credentials: map[string]Credential{
			testAccessKey: {Secret: testSecret, Rules: []Rule{{Prefix: "", Read: true, Write: true}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(gateway.S3Handler())
	t.Cleanup(server.Close)
	return server, &requests
}

func TestUpstreamConditionalAndMultipartRequestsAreNotRetried(t *testing.T) {
	t.Parallel()
	completeBody := []byte(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"etag"</ETag></Part></CompleteMultipartUpload>`)
	cases := []struct {
		name, method, target string
		body                 []byte
		headers              map[string]string
	}{
		{"conditional put", http.MethodPut, "/" + testLogical + "/locks/lease.json", []byte("lease"), map[string]string{"If-Match": `"etag"`}},
		{"conditional delete", http.MethodDelete, "/" + testLogical + "/locks/lease.json", nil, map[string]string{"If-Match": `"etag"`}},
		{"multipart create", http.MethodPost, "/" + testLogical + "/locks/lease.json?uploads", nil, nil},
		{"multipart upload part", http.MethodPut, "/" + testLogical + "/locks/lease.json?uploadId=u1&partNumber=1", []byte("part"), nil},
		{"multipart complete", http.MethodPost, "/" + testLogical + "/locks/lease.json?uploadId=u1", completeBody, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, requests := newCountingUpstreamGateway(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `<Error><Code>InternalError</Code><Message>upstream failure</Message></Error>`)
			})
			req, err := http.NewRequest(tc.method, server.URL+tc.target, bytes.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if len(tc.headers) > 0 {
				signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
				for name, value := range tc.headers {
					req.Header.Set(name, value)
					signed = append(signed, strings.ToLower(name))
				}
				signGatewayRequestWithHeaders(req, time.Now(), sha256Hex(tc.body), signed)
			} else {
				signRequest(req, time.Now(), sha256Hex(tc.body))
			}
			status, body := doRequest(t, req)
			if status != http.StatusInternalServerError {
				t.Fatalf("status = %d body=%s, want 500", status, body)
			}
			if got := requests.Load(); got != 1 {
				t.Fatalf("upstream received %d requests, want 1", got)
			}
		})
	}
}

func TestUpstreamPreconditionFailedMapsTo412(t *testing.T) {
	t.Parallel()
	server, requests := newCountingUpstreamGateway(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusPreconditionFailed)
		_, _ = io.WriteString(w, `<Error><Code>PreconditionFailed</Code><Message>At least one of the pre-conditions you specified did not hold</Message></Error>`)
	})
	body := []byte("lease")
	req, err := http.NewRequest(http.MethodPut, server.URL+"/"+testLogical+"/locks/lease.json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("If-None-Match", "*")
	signGatewayRequestWithHeaders(req, time.Now(), sha256Hex(body), []string{"host", "if-none-match", "x-amz-content-sha256", "x-amz-date"})
	status, responseBody := doRequest(t, req)
	if status != http.StatusPreconditionFailed {
		t.Fatalf("status = %d body=%s, want 412", status, responseBody)
	}
	if !strings.Contains(string(responseBody), "<Code>PreconditionFailed</Code>") {
		t.Fatalf("response missing PreconditionFailed code: %s", responseBody)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("upstream received %d requests, want 1", got)
	}
}

func TestWriteS3ErrorMapping(t *testing.T) {
	t.Parallel()
	httpStatusErr := func(status int) error {
		return &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &http.Response{StatusCode: status}},
			Err:      errors.New("http failure"),
		}
	}
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"api precondition", &smithy.GenericAPIError{Code: "PreconditionFailed", Message: "pre"}, http.StatusPreconditionFailed, "PreconditionFailed"},
		{"api no such key", &smithy.GenericAPIError{Code: "NoSuchKey", Message: "missing"}, http.StatusNotFound, "NoSuchKey"},
		{"api not found", &smithy.GenericAPIError{Code: "NotFound", Message: "missing"}, http.StatusNotFound, "NotFound"},
		{"api access denied", &smithy.GenericAPIError{Code: "AccessDenied", Message: "denied"}, http.StatusForbidden, "AccessDenied"},
		{"api invalid argument", &smithy.GenericAPIError{Code: "InvalidArgument", Message: "bad"}, http.StatusBadRequest, "InvalidArgument"},
		{"wrapped api", fmt.Errorf("operation: %w", &smithy.GenericAPIError{Code: "PreconditionFailed", Message: "pre"}), http.StatusPreconditionFailed, "PreconditionFailed"},
		{"http 412", httpStatusErr(http.StatusPreconditionFailed), http.StatusPreconditionFailed, "PreconditionFailed"},
		{"http 404", httpStatusErr(http.StatusNotFound), http.StatusNotFound, "NoSuchKey"},
		{"http 403", httpStatusErr(http.StatusForbidden), http.StatusForbidden, "AccessDenied"},
		{"http 400", httpStatusErr(http.StatusBadRequest), http.StatusBadRequest, "InvalidArgument"},
		{"unmapped api", &smithy.GenericAPIError{Code: "SlowDown", Message: "slow"}, http.StatusInternalServerError, "InternalError"},
		{"fallback", errors.New("unknown failure"), http.StatusInternalServerError, "InternalError"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeS3Error(rec, tc.err)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "<Code>"+tc.wantCode+"</Code>") {
				t.Fatalf("body missing code %s: %s", tc.wantCode, rec.Body.String())
			}
		})
	}
}
