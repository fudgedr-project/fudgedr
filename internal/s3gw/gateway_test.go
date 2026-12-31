package s3gw

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAccessKey = "test-access"
	testSecret    = "test-secret"
	testRegion    = "us-east-1"
	testService   = "s3"
	testBucket    = "test-bucket"
	testLogical   = "logical"
)

type upstreamStub struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (u *upstreamStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/"+testBucket && r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.URL.Path == "/"+testBucket && r.Method == http.MethodGet {
		u.handleList(w, r)
		return
	}
	u.handleObject(w, r, strings.TrimPrefix(r.URL.Path, "/"+testBucket+"/"))
}

func (u *upstreamStub) handleList(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	prefix := query.Get("prefix")
	delimiter := query.Get("delimiter")
	u.mu.Lock()
	keys := make([]string, 0, len(u.objects))
	for key := range u.objects {
		keys = append(keys, key)
	}
	u.mu.Unlock()
	sort.Strings(keys)
	type listContent struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
		Size         int64  `xml:"Size"`
		StorageClass string `xml:"StorageClass"`
	}
	type listCommon struct {
		Prefix string `xml:"Prefix"`
	}
	type listResult struct {
		XMLName        xml.Name      `xml:"ListBucketResult"`
		Xmlns          string        `xml:"xmlns,attr"`
		Name           string        `xml:"Name"`
		Prefix         string        `xml:"Prefix"`
		KeyCount       int           `xml:"KeyCount"`
		MaxKeys        int           `xml:"MaxKeys"`
		IsTruncated    bool          `xml:"IsTruncated"`
		Contents       []listContent `xml:"Contents"`
		CommonPrefixes []listCommon  `xml:"CommonPrefixes"`
	}
	result := listResult{
		Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", Name: testBucket, Prefix: prefix, MaxKeys: 1000,
	}
	commonSeen := map[string]bool{}
	for _, key := range keys {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		rest := strings.TrimPrefix(key, prefix)
		if delimiter != "" {
			if index := strings.Index(rest, delimiter); index >= 0 {
				commonSeen[prefix+rest[:index+len(delimiter)]] = true
				continue
			}
		}
		u.mu.Lock()
		data := append([]byte(nil), u.objects[key]...)
		u.mu.Unlock()
		sum := md5.Sum(data)
		result.Contents = append(result.Contents, listContent{
			Key: key, LastModified: time.Now().UTC().Format(time.RFC3339),
			ETag: `"` + hex.EncodeToString(sum[:]) + `"`, Size: int64(len(data)), StorageClass: "STANDARD",
		})
	}
	for common := range commonSeen {
		result.CommonPrefixes = append(result.CommonPrefixes, listCommon{Prefix: common})
	}
	sort.Slice(result.CommonPrefixes, func(i, j int) bool {
		return result.CommonPrefixes[i].Prefix < result.CommonPrefixes[j].Prefix
	})
	result.KeyCount = len(result.Contents)
	data, err := xml.Marshal(result)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(data)
}

func (u *upstreamStub) handleObject(w http.ResponseWriter, r *http.Request, key string) {
	switch r.Method {
	case http.MethodPut:
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		u.mu.Lock()
		u.objects[key] = data
		u.mu.Unlock()
		sum := md5.Sum(data)
		w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
		w.WriteHeader(http.StatusOK)
	case http.MethodGet, http.MethodHead:
		u.mu.Lock()
		data, ok := u.objects[key]
		u.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		sum := md5.Sum(data)
		w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		w.Header().Set("Accept-Ranges", "bytes")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

func newTestGatewayWithCredentials(t *testing.T, credentials map[string]Credential) (*Gateway, *httptest.Server, *upstreamStub) {
	t.Helper()
	stub := &upstreamStub{objects: map[string][]byte{}}
	upstream := httptest.NewServer(stub)
	t.Cleanup(upstream.Close)
	gateway, err := New(context.Background(), Config{
		UpstreamEndpoint: upstream.URL, UpstreamBucket: testBucket,
		UpstreamAccessKey: "upstream", UpstreamSecretKey: "upstream-secret", UpstreamRegion: testRegion,
		Prefix: "proj", LogicalBucket: testLogical, ListenAddr: "127.0.0.1:0", AdminListenAddr: "127.0.0.1:0",
		Credentials: credentials,
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(gateway.S3Handler())
	t.Cleanup(server.Close)
	return gateway, server, stub
}

func newTestGateway(t *testing.T) (*Gateway, *httptest.Server, *upstreamStub) {
	t.Helper()
	return newTestGatewayWithCredentials(t, map[string]Credential{
		testAccessKey: {Secret: testSecret, Rules: []Rule{{Prefix: "", Read: true, Write: true}}},
	})
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func signRequest(req *http.Request, now time.Time, payloadHash string) string {
	return signRequestWith(req, now, payloadHash, testAccessKey, testSecret)
}

func signRequestWith(req *http.Request, now time.Time, payloadHash, accessKey, secret string) string {
	return signRequestWithRegion(req, now, payloadHash, accessKey, secret, testRegion)
}

func signRequestWithRegion(req *http.Request, now time.Time, payloadHash, accessKey, secret, region string) string {
	amzDate := now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	scope := date + "/" + region + "/" + testService + "/aws4_request"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	uri := req.URL.EscapedPath()
	if uri == "" {
		uri = "/"
	}
	canonicalHeaders := "host:" + req.URL.Host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n"
	canonical := strings.Join([]string{
		req.Method, uri, canonicalQuery(req.URL.RawQuery), canonicalHeaders, signedHeaders, payloadHash,
	}, "\n")
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	key := deriveSigningKey(secret, date, region, testService)
	signature := hex.EncodeToString(hmacSHA256(key, []byte(stringToSign)))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
	return signature
}

func signedRequest(t *testing.T, method, url string, body []byte, now time.Time) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	signRequest(req, now, sha256Hex(body))
	return req
}

func doRequest(t *testing.T, req *http.Request) (int, []byte) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, data
}

func chunkStringToSign(amzDate, scope, previous, chunkHash string) string {
	return "AWS4-HMAC-SHA256-PAYLOAD\n" + amzDate + "\n" + scope + "\n" + previous + "\n" + emptySHA256Hex() + "\n" + chunkHash
}

func buildStreamingBody(key []byte, amzDate, scope, seed string, chunks [][]byte, trailer map[string]string, corruptTrailerSig bool) ([]byte, string) {
	var out bytes.Buffer
	previous := seed
	for _, chunk := range chunks {
		signature := hex.EncodeToString(hmacSHA256(key, []byte(chunkStringToSign(amzDate, scope, previous, sha256Hex(chunk)))))
		out.WriteString(strconv.FormatInt(int64(len(chunk)), 16) + ";chunk-signature=" + signature + "\r\n")
		out.Write(chunk)
		out.WriteString("\r\n")
		previous = signature
	}
	zeroSig := hex.EncodeToString(hmacSHA256(key, []byte(chunkStringToSign(amzDate, scope, previous, sha256Hex(nil)))))
	out.WriteString("0;chunk-signature=" + zeroSig + "\r\n")
	previous = zeroSig
	if trailer == nil {
		out.WriteString("\r\n")
		return out.Bytes(), previous
	}
	names := make([]string, 0, len(trailer))
	for name := range trailer {
		names = append(names, name)
	}
	canonical := strings.Builder{}
	for _, name := range sortedStrings(names) {
		canonical.WriteString(name + ":" + trailer[name] + "\n")
	}
	digest := sha256Hex([]byte(canonical.String()))
	stringToSign := "AWS4-HMAC-SHA256-TRAILER\n" + amzDate + "\n" + scope + "\n" + previous + "\n" + digest
	trailerSig := hex.EncodeToString(hmacSHA256(key, []byte(stringToSign)))
	if corruptTrailerSig {
		trailerSig = strings.Repeat("0", 64)
	}
	for _, name := range sortedStrings(names) {
		out.WriteString(name + ":" + trailer[name] + "\r\n")
	}
	out.WriteString("x-amz-trailer-signature:" + trailerSig + "\r\n\r\n")
	return out.Bytes(), previous
}

func sortedStrings(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

func streamingRequest(t *testing.T, url string, now time.Time, chunks [][]byte, trailer map[string]string, corruptTrailerSig bool, mutate func([]byte) []byte) *http.Request {
	t.Helper()
	mode := "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	if trailer != nil {
		mode = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	}
	amzDate := now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	scope := date + "/" + testRegion + "/" + testService + "/aws4_request"
	req, err := http.NewRequest(http.MethodPut, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	seed := signRequest(req, now, mode)
	key := deriveSigningKey(testSecret, date, testRegion, testService)
	body, _ := buildStreamingBody(key, amzDate, scope, seed, chunks, trailer, corruptTrailerSig)
	if mutate != nil {
		body = mutate(body)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	return req
}

func TestAuthenticatedPutGetRoundtrip(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	now := time.Now()
	payload := []byte("hello gateway")
	put := signedRequest(t, http.MethodPut, server.URL+"/"+testLogical+"/runs/a.json", payload, now)
	if status, body := doRequest(t, put); status != http.StatusOK {
		t.Fatalf("put status = %d body=%s", status, body)
	}
	get := signedRequest(t, http.MethodGet, server.URL+"/"+testLogical+"/runs/a.json", nil, now)
	status, body := doRequest(t, get)
	if status != http.StatusOK || !bytes.Equal(body, payload) {
		t.Fatalf("get status = %d body=%q", status, body)
	}
}

func TestLargeAuthenticatedRoundtrip(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	now := time.Now()
	payload := bytes.Repeat([]byte("large-payload-"), 100_000)
	put := signedRequest(t, http.MethodPut, server.URL+"/"+testLogical+"/runs/large.bin", payload, now)
	if status, body := doRequest(t, put); status != http.StatusOK {
		t.Fatalf("large put status = %d body=%s", status, body)
	}
	get := signedRequest(t, http.MethodGet, server.URL+"/"+testLogical+"/runs/large.bin", nil, now)
	status, body := doRequest(t, get)
	if status != http.StatusOK || !bytes.Equal(body, payload) {
		t.Fatalf("large get status = %d len=%d", status, len(body))
	}
}

func TestStaleDateRejected(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	req := signedRequest(t, http.MethodPut, server.URL+"/"+testLogical+"/runs/stale.json", []byte("x"), time.Now().Add(-30*time.Minute))
	status, body := doRequest(t, req)
	if status != http.StatusForbidden || !strings.Contains(string(body), "clock skew") {
		t.Fatalf("stale request status = %d body=%s", status, body)
	}
}

func TestScopeDateMismatchRejected(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	if err := validateAmzDate(amzDate, "19990101"); err == nil {
		t.Fatal("scope date mismatch accepted")
	}
}

func TestUnsignedChunkRejected(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	req := streamingRequest(t, server.URL+"/"+testLogical+"/runs/unsigned.json", time.Now(),
		[][]byte{[]byte("hello")}, nil, false, func(body []byte) []byte {
			return bytes.Replace(body, []byte(";chunk-signature="), []byte(";ignored="), 1)
		})
	status, body := doRequest(t, req)
	if status != http.StatusForbidden {
		t.Fatalf("unsigned chunk status = %d body=%s", status, body)
	}
}

func TestStreamingTrailerRejectedWhenMalformed(t *testing.T) {
	t.Parallel()
	_, server, stub := newTestGateway(t)
	url := server.URL + "/" + testLogical + "/runs/trailer.json"
	chunks := [][]byte{[]byte("hello "), []byte("trailer")}
	trailer := map[string]string{"x-amz-checksum-crc32": "abcd"}

	t.Run("missing trailer signature", func(t *testing.T) {
		req := streamingRequest(t, url, time.Now(), chunks, trailer, false, func(body []byte) []byte {
			return bytes.Replace(body, []byte("x-amz-trailer-signature:"), []byte("x-amz-other-signature:"), 1)
		})
		if status, body := doRequest(t, req); status != http.StatusForbidden {
			t.Fatalf("status = %d body=%s", status, body)
		}
	})
	t.Run("bad trailer signature", func(t *testing.T) {
		req := streamingRequest(t, url, time.Now(), chunks, trailer, true, nil)
		if status, body := doRequest(t, req); status != http.StatusForbidden {
			t.Fatalf("status = %d body=%s", status, body)
		}
	})
	t.Run("valid trailer accepted", func(t *testing.T) {
		req := streamingRequest(t, url, time.Now(), chunks, trailer, false, nil)
		if status, body := doRequest(t, req); status != http.StatusOK {
			t.Fatalf("status = %d body=%s", status, body)
		}
		stub.mu.Lock()
		stored := append([]byte(nil), stub.objects["proj/runs/trailer.json"]...)
		stub.mu.Unlock()
		if string(stored) != "hello trailer" {
			t.Fatalf("stored body = %q", stored)
		}
	})
}

func TestMalformedStreamingHeaderRejected(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	url := server.URL + "/" + testLogical + "/runs/malformed.json"
	cases := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{name: "bad size", mutate: func(body []byte) []byte {
			return bytes.Replace(body, []byte("5;chunk-signature="), []byte("zz;chunk-signature="), 1)
		}},
		{name: "unknown extension", mutate: func(body []byte) []byte {
			return bytes.Replace(body, []byte(";chunk-signature="), []byte(";chunk-foo="), 1)
		}},
		{name: "missing final blank line", mutate: func(body []byte) []byte {
			return bytes.TrimSuffix(body, []byte("\r\n"))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := streamingRequest(t, url, time.Now(), [][]byte{[]byte("hello")}, nil, false, tc.mutate)
			if status, body := doRequest(t, req); status != http.StatusForbidden {
				t.Fatalf("status = %d body=%s", status, body)
			}
		})
	}
}

func TestLargeBodySpoolCleanup(t *testing.T) {
	t.Parallel()
	large := bytes.Repeat([]byte("a"), spoolMemoryLimit+1024)
	spool, err := writeSpool(bytes.NewReader(large))
	if err != nil {
		t.Fatal(err)
	}
	if spool.path == "" {
		t.Fatal("large body was not spilled to a temp file")
	}
	if _, err := os.Stat(spool.path); err != nil {
		t.Fatalf("temp spool missing: %v", err)
	}
	data, err := spool.Bytes()
	if err != nil || !bytes.Equal(data, large) {
		t.Fatalf("spooled bytes mismatch err=%v", err)
	}
	path := spool.path
	if err := spool.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("temp spool not removed: %v", err)
	}
}

func TestNormalizeKeyRejectsTraversalAndNonCleanPaths(t *testing.T) {
	t.Parallel()
	valid := map[string]string{
		"":           "",
		"runs/a":     "runs/a",
		"runs/":      "runs/",
		"/runs/a":    "runs/a",
		"a/b/c.json": "a/b/c.json",
	}
	for input, want := range valid {
		got, err := normalizeKey(input)
		if err != nil || got != want {
			t.Fatalf("normalizeKey(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	invalid := []string{
		"..", "../evil", "runs/../evil", "runs/..", "runs/./a",
		"a//b", "runs\\evil", "runs\x00evil", ".", "runs//",
	}
	for _, input := range invalid {
		if _, err := normalizeKey(input); err == nil {
			t.Fatalf("normalizeKey(%q) accepted invalid key", input)
		}
	}
}

func TestPrefixRulesMatchOnSegmentBoundaries(t *testing.T) {
	t.Parallel()
	credential := Credential{Rules: []Rule{
		{Prefix: "runs/", Read: true},
		{Prefix: "other", Write: true},
		{Prefix: "../bad", Read: true, Write: true},
	}}
	cases := []struct {
		key         string
		read, write bool
	}{
		{"runs/a.json", true, false},
		{"runs/", true, false},
		{"runs-evil/a.json", false, false},
		{"other", false, true},
		{"other/a", false, true},
		{"otherwise/a", false, false},
		{"../bad/x", false, false},
	}
	for _, tc := range cases {
		if got := checkRead(credential, tc.key); got != tc.read {
			t.Fatalf("checkRead(%q) = %v, want %v", tc.key, got, tc.read)
		}
		if got := checkWrite(credential, tc.key); got != tc.write {
			t.Fatalf("checkWrite(%q) = %v, want %v", tc.key, got, tc.write)
		}
	}
	all := Credential{Rules: []Rule{{Prefix: "", Read: true, Write: true}}}
	if !checkRead(all, "anything") || !checkWrite(all, "anything") {
		t.Fatal("empty rule prefix must match all keys")
	}
	if checkRead(all, "../escape") || checkWrite(all, "runs/../escape") {
		t.Fatal("invalid key matched empty rule prefix")
	}
}

func TestTraversalKeysRejectedOverHTTP(t *testing.T) {
	t.Parallel()
	_, server, stub := newTestGateway(t)
	now := time.Now()
	for _, target := range []string{
		"/" + testLogical + "/runs/../evil",
		"/" + testLogical + "/runs/..%2fevil",
		"/" + testLogical + "/runs\\evil",
	} {
		req := signedRequest(t, http.MethodPut, server.URL+target, []byte("evil"), now)
		status, body := doRequest(t, req)
		if status != http.StatusBadRequest {
			t.Fatalf("PUT %s status = %d body=%s", target, status, body)
		}
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.objects) != 0 {
		t.Fatalf("traversal request mutated upstream: %v", stub.objects)
	}
}

func TestInvalidListPrefixRejected(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	req := signedRequest(t, http.MethodGet, server.URL+"/"+testLogical+"?prefix=runs/../", nil, time.Now())
	status, body := doRequest(t, req)
	if status != http.StatusBadRequest {
		t.Fatalf("list status = %d body=%s", status, body)
	}
}

func TestMultiDeleteInvalidKeyRejected(t *testing.T) {
	t.Parallel()
	_, server, stub := newTestGateway(t)
	xmlBody := []byte(`<Delete><Object><Key>runs/../evil</Key></Object></Delete>`)
	req := signedRequest(t, http.MethodPost, server.URL+"/"+testLogical+"?delete", xmlBody, time.Now())
	status, body := doRequest(t, req)
	if status != http.StatusBadRequest {
		t.Fatalf("multi-delete status = %d body=%s", status, body)
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.objects) != 0 {
		t.Fatalf("multi-delete mutated upstream: %v", stub.objects)
	}
}

func TestListMaxKeysCappedAtThousand(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	req := signedRequest(t, http.MethodGet, server.URL+"/"+testLogical+"?max-keys=5000", nil, time.Now())
	status, body := doRequest(t, req)
	if status != http.StatusOK {
		t.Fatalf("list status = %d body=%s", status, body)
	}
	if !strings.Contains(string(body), "<MaxKeys>1000</MaxKeys>") {
		t.Fatalf("max-keys not capped: %s", body)
	}
}

func TestMultiDeleteRejectsMoreThanThousandObjects(t *testing.T) {
	t.Parallel()
	_, server, stub := newTestGateway(t)
	var builder strings.Builder
	builder.WriteString("<Delete>")
	for index := range maxMultiDeleteObjects + 1 {
		builder.WriteString("<Object><Key>runs/object-")
		builder.WriteString(strconv.Itoa(index))
		builder.WriteString("</Key></Object>")
	}
	builder.WriteString("</Delete>")
	req := signedRequest(t, http.MethodPost, server.URL+"/"+testLogical+"?delete", []byte(builder.String()), time.Now())
	status, body := doRequest(t, req)
	if status != http.StatusBadRequest {
		t.Fatalf("multi-delete status = %d body=%s", status, body)
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.objects) != 0 {
		t.Fatalf("oversized multi-delete mutated upstream: %v", stub.objects)
	}
}

func TestMultiDeleteRejectsOversizedBody(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	padding := strings.Repeat(" ", maxMultiDeleteBytes+1)
	body := []byte("<Delete><Object><Key>runs/a.json</Key></Object></Delete>" + padding)
	req := signedRequest(t, http.MethodPost, server.URL+"/"+testLogical+"?delete", body, time.Now())
	status, responseBody := doRequest(t, req)
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized multi-delete status = %d body=%s", status, responseBody)
	}
}

func TestBucketLevelOperationsRequireReadRule(t *testing.T) {
	t.Parallel()
	credentials := map[string]Credential{
		"read-only":  {Secret: "read-secret", Rules: []Rule{{Prefix: "runs/", Read: true}}},
		"write-only": {Secret: "write-secret", Rules: []Rule{{Prefix: "", Write: true}}},
		"no-rules":   {Secret: "no-secret"},
	}
	_, server, _ := newTestGatewayWithCredentials(t, credentials)
	now := time.Now()
	type route struct {
		method, path string
	}
	routes := []route{
		{http.MethodHead, "/" + testLogical},
		{http.MethodGet, "/" + testLogical + "?location"},
		{http.MethodGet, "/"},
		{http.MethodGet, "/" + testLogical + "?prefix=runs/"},
	}
	for _, cred := range []struct{ key, secret string }{
		{"write-only", "write-secret"},
		{"no-rules", "no-secret"},
	} {
		for _, rt := range routes {
			req, err := http.NewRequest(rt.method, server.URL+rt.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			signRequestWith(req, now, sha256Hex(nil), cred.key, cred.secret)
			if status, body := doRequest(t, req); status != http.StatusForbidden {
				t.Fatalf("%s %s with %s status = %d body=%s", rt.method, rt.path, cred.key, status, body)
			}
		}
	}
	for _, rt := range routes {
		req, err := http.NewRequest(rt.method, server.URL+rt.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		signRequestWith(req, now, sha256Hex(nil), "read-only", "read-secret")
		if status, body := doRequest(t, req); status != http.StatusOK {
			t.Fatalf("%s %s with read-only status = %d body=%s", rt.method, rt.path, status, body)
		}
	}
}

func TestListFiltersUnauthorizedContentsAndCommonPrefixes(t *testing.T) {
	t.Parallel()
	for _, rulePrefix := range []string{"runs", "runs/"} {
		t.Run("rule "+rulePrefix, func(t *testing.T) {
			runListFilterCase(t, rulePrefix)
		})
	}
}

func runListFilterCase(t *testing.T, rulePrefix string) {
	credentials := map[string]Credential{
		"scoped": {Secret: "scoped-secret", Rules: []Rule{{Prefix: rulePrefix, Read: true}}},
	}
	_, server, stub := newTestGatewayWithCredentials(t, credentials)
	stub.mu.Lock()
	stub.objects["proj/runs/a.json"] = []byte("a")
	stub.objects["proj/runs-evil/secret.json"] = []byte("secret")
	stub.objects["proj/other.txt"] = []byte("other")
	stub.mu.Unlock()
	now := time.Now()
	signedGet := func(target string) *http.Request {
		req, err := http.NewRequest(http.MethodGet, server.URL+target, nil)
		if err != nil {
			t.Fatal(err)
		}
		signRequestWith(req, now, sha256Hex(nil), "scoped", "scoped-secret")
		return req
	}
	status, body := doRequest(t, signedGet("/"+testLogical+"?prefix=runs"))
	if status != http.StatusOK {
		t.Fatalf("list status = %d body=%s", status, body)
	}
	text := string(body)
	if !strings.Contains(text, "runs/a.json") || strings.Contains(text, "runs-evil") || strings.Contains(text, "other.txt") {
		t.Fatalf("list leaked or omitted keys: %s", text)
	}
	status, body = doRequest(t, signedGet("/"+testLogical+"?delimiter=/"))
	if status != http.StatusForbidden {
		t.Fatalf("root list with scoped rule status = %d body=%s", status, body)
	}
	if status, body := doRequest(t, signedGet("/"+testLogical+"?prefix=runs-evil")); status != http.StatusForbidden {
		t.Fatalf("out-of-scope prefix status = %d body=%s", status, body)
	}
}

func TestRootListRequiresBucketWideReadRule(t *testing.T) {
	t.Parallel()
	credentials := map[string]Credential{
		"bucket": {Secret: "bucket-secret", Rules: []Rule{{Prefix: "", Read: true}}},
		"scoped": {Secret: "scoped-secret", Rules: []Rule{{Prefix: "runs/", Read: true}}},
	}
	_, server, _ := newTestGatewayWithCredentials(t, credentials)
	now := time.Now()
	for _, tc := range []struct {
		key    string
		secret string
		want   int
	}{
		{"bucket", "bucket-secret", http.StatusOK},
		{"scoped", "scoped-secret", http.StatusForbidden},
	} {
		req, err := http.NewRequest(http.MethodGet, server.URL+"/"+testLogical+"?delimiter=/", nil)
		if err != nil {
			t.Fatal(err)
		}
		signRequestWith(req, now, sha256Hex(nil), tc.key, tc.secret)
		if status, body := doRequest(t, req); status != tc.want {
			t.Fatalf("%s root list status = %d body=%s, want %d", tc.key, status, body, tc.want)
		}
	}
}

type trackingReader struct {
	data []byte
	read int
}

func (r *trackingReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	r.read += n
	return n, nil
}

func TestForgedHeaderRejectedBeforeBodyRead(t *testing.T) {
	t.Parallel()
	gateway, _, _ := newTestGateway(t)
	body := []byte("payload-body")
	now := time.Now()
	cases := []struct {
		name  string
		build func(req *http.Request)
	}{
		{
			name: "wrong secret signature",
			build: func(req *http.Request) {
				signRequestWith(req, now, sha256Hex(body), testAccessKey, "wrong-secret")
			},
		},
		{
			name: "missing payload hash header",
			build: func(req *http.Request) {
				signRequest(req, now, sha256Hex(body))
				req.Header.Del("X-Amz-Content-Sha256")
			},
		},
		{
			name: "unsupported payload hash header",
			build: func(req *http.Request) {
				signRequest(req, now, "garbage")
			},
		},
		{
			name: "invalid hex payload hash header",
			build: func(req *http.Request) {
				signRequest(req, now, "deadbeef")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := &trackingReader{data: append([]byte(nil), body...)}
			req := httptest.NewRequest(http.MethodPut, "http://example.com/"+testLogical+"/runs/x", reader)
			tc.build(req)
			rec := httptest.NewRecorder()
			gateway.S3Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			if reader.read != 0 {
				t.Fatalf("body was read (%d bytes) before signature rejection", reader.read)
			}
		})
	}
}

func TestUnsignedPayloadRejectedUnlessOptedIn(t *testing.T) {
	t.Parallel()
	_, server, _ := newTestGateway(t)
	payload := []byte("unsigned payload body")
	req, err := http.NewRequest(http.MethodPut, server.URL+"/"+testLogical+"/runs/unsigned-payload", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	signRequest(req, time.Now(), "UNSIGNED-PAYLOAD")
	if status, body := doRequest(t, req); status != http.StatusForbidden {
		t.Fatalf("unsigned payload status = %d body=%s, want forbidden", status, body)
	}
	optedIn, optedServer, stub := newTestGatewayAllowUnsigned(t)
	_ = optedIn
	req, err = http.NewRequest(http.MethodPut, optedServer.URL+"/"+testLogical+"/runs/unsigned-payload", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	signRequest(req, time.Now(), "UNSIGNED-PAYLOAD")
	if status, body := doRequest(t, req); status != http.StatusOK {
		t.Fatalf("opted-in unsigned payload status = %d body=%s", status, body)
	}
	stub.mu.Lock()
	stored := append([]byte(nil), stub.objects["proj/runs/unsigned-payload"]...)
	stub.mu.Unlock()
	if !bytes.Equal(stored, payload) {
		t.Fatalf("stored body = %q", stored)
	}
	forged, err := http.NewRequest(http.MethodPut, optedServer.URL+"/"+testLogical+"/runs/unsigned-payload", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	signRequestWith(forged, time.Now(), "UNSIGNED-PAYLOAD", testAccessKey, "wrong-secret")
	if status, body := doRequest(t, forged); status != http.StatusForbidden {
		t.Fatalf("forged unsigned payload status = %d body=%s", status, body)
	}
}

func newTestGatewayAllowUnsigned(t *testing.T) (*Gateway, *httptest.Server, *upstreamStub) {
	t.Helper()
	stub := &upstreamStub{objects: map[string][]byte{}}
	upstream := httptest.NewServer(stub)
	t.Cleanup(upstream.Close)
	gateway, err := New(context.Background(), Config{
		UpstreamEndpoint: upstream.URL, UpstreamBucket: testBucket,
		UpstreamAccessKey: "upstream", UpstreamSecretKey: "upstream-secret", UpstreamRegion: testRegion,
		Prefix: "proj", LogicalBucket: testLogical, ListenAddr: "127.0.0.1:0", AdminListenAddr: "127.0.0.1:0",
		AllowUnsignedPayload: true,
		Credentials: map[string]Credential{
			testAccessKey: {Secret: testSecret, Rules: []Rule{{Prefix: "", Read: true, Write: true}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(gateway.S3Handler())
	t.Cleanup(server.Close)
	return gateway, server, stub
}

func TestBodyHashMismatchRejected(t *testing.T) {
	t.Parallel()
	_, server, stub := newTestGateway(t)
	expected := []byte("expected-body")
	actual := []byte("tampered-body")
	req, err := http.NewRequest(http.MethodPut, server.URL+"/"+testLogical+"/runs/mismatch", bytes.NewReader(actual))
	if err != nil {
		t.Fatal(err)
	}
	signRequest(req, time.Now(), sha256Hex(expected))
	status, body := doRequest(t, req)
	if status != http.StatusForbidden || !strings.Contains(string(body), "payload hash mismatch") {
		t.Fatalf("status = %d body=%s", status, body)
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.objects) != 0 {
		t.Fatalf("mismatched body mutated upstream: %v", stub.objects)
	}
}

func TestLargeAuthenticatedPutSpoolsToDisk(t *testing.T) {
	t.Parallel()
	_, server, stub := newTestGateway(t)
	now := time.Now()
	payload := bytes.Repeat([]byte("large-authenticated-put-"), spoolMemoryLimit/24+2)
	if len(payload) <= spoolMemoryLimit {
		t.Fatalf("payload len %d does not exceed spool memory limit %d", len(payload), spoolMemoryLimit)
	}
	put := signedRequest(t, http.MethodPut, server.URL+"/"+testLogical+"/runs/large-put.bin", payload, now)
	if status, body := doRequest(t, put); status != http.StatusOK {
		t.Fatalf("large put status = %d body=%s", status, body)
	}
	stub.mu.Lock()
	stored := append([]byte(nil), stub.objects["proj/runs/large-put.bin"]...)
	stub.mu.Unlock()
	if !bytes.Equal(stored, payload) {
		t.Fatalf("stored large payload len = %d, want %d", len(stored), len(payload))
	}
}

func TestOversizedBodyRejected(t *testing.T) {
	t.Parallel()
	gateway, server, _ := newTestGateway(t)
	gateway.maxBodyBytes = 1024
	now := time.Now()
	payload := bytes.Repeat([]byte("x"), 2048)
	t.Run("known length", func(t *testing.T) {
		req := signedRequest(t, http.MethodPut, server.URL+"/"+testLogical+"/runs/big", payload, now)
		status, body := doRequest(t, req)
		if status != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d body=%s", status, body)
		}
	})
	t.Run("unknown length", func(t *testing.T) {
		req := signedRequest(t, http.MethodPut, server.URL+"/"+testLogical+"/runs/big", payload, now)
		req.ContentLength = -1
		status, body := doRequest(t, req)
		if status != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d body=%s", status, body)
		}
	})
}

func TestAuthFailuresHappenBeforeSpooling(t *testing.T) {
	t.Parallel()
	gateway, server, _ := newTestGateway(t)
	gateway.maxBodyBytes = 8
	now := time.Now()
	payload := bytes.Repeat([]byte("z"), 1024)
	t.Run("unauthenticated", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPut, server.URL+"/"+testLogical+"/runs/big", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		if status, body := doRequest(t, req); status != http.StatusForbidden {
			t.Fatalf("status = %d body=%s", status, body)
		}
	})
	t.Run("unknown access key", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPut, server.URL+"/"+testLogical+"/runs/big", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		signRequestWith(req, now, sha256Hex(payload), "unknown-key", "unknown-secret")
		if status, body := doRequest(t, req); status != http.StatusForbidden {
			t.Fatalf("status = %d body=%s", status, body)
		}
	})
	t.Run("stale date", func(t *testing.T) {
		req := signedRequest(t, http.MethodPut, server.URL+"/"+testLogical+"/runs/big", payload, now.Add(-time.Hour))
		if status, body := doRequest(t, req); status != http.StatusForbidden {
			t.Fatalf("status = %d body=%s", status, body)
		}
	})
}

func TestAdminTokenRejectsEmptyAndWrongTokens(t *testing.T) {
	t.Parallel()
	gateway, _, _ := newTestGateway(t)
	handler := gateway.AdminHandler()
	for _, token := range []string{"", "wrong"} {
		req := httptest.NewRequest(http.MethodPost, "/cleanup", nil)
		if token != "" {
			req.Header.Set("X-Admin-Token", token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("empty configured token, header %q: status = %d", token, rec.Code)
		}
	}
	gateway.cfg.AdminToken = "secret-token"
	for _, token := range []string{"", "wrong", "secret-token "} {
		req := httptest.NewRequest(http.MethodPost, "/cleanup", nil)
		if token != "" {
			req.Header.Set("X-Admin-Token", token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("header %q: status = %d", token, rec.Code)
		}
	}
}
