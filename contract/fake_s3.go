package contract

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type fakeObject struct {
	data         []byte
	etag         string
	lastModified time.Time
}

type s3Request struct {
	Method    string
	Key       string
	AccessKey string
	IfMatch   string
}

type fakeS3 struct {
	mu                    sync.Mutex
	objects               map[string]fakeObject
	server                *httptest.Server
	lifecycleCalls        int
	restrictedAccessKey   string
	restrictedReadRules   map[string]bool
	restrictedWriteRules  map[string]bool
	restrictedDeleteRules map[string]bool
	ignorePreconditions   bool
	allowLeaseDelete      bool
	allowLeasePut         bool
	afterPut              func(key string)
	maxKeys               int
	requests              []s3Request
}

func newFakeS3() *fakeS3 {
	f := &fakeS3{
		objects:             map[string]fakeObject{},
		restrictedAccessKey: "livekey123",
		restrictedReadRules: map[string]bool{
			"runs/": true, "drills/": true, "restic/": true, "locks/lease.json": true,
			"live/staging/": true,
		},
		restrictedWriteRules: map[string]bool{
			"live/staging/": true,
		},
		restrictedDeleteRules: map[string]bool{
			"live/staging/": true,
		},
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	return f
}

func requestAccessKey(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	index := strings.Index(auth, "Credential=")
	if index < 0 {
		return ""
	}
	rest := auth[index+len("Credential="):]
	for _, stop := range []string{"/", ",", " "} {
		if cut := strings.Index(rest, stop); cut >= 0 {
			rest = rest[:cut]
		}
	}
	return rest
}

func relativeObjectKey(key string) string {
	parts := strings.SplitN(key, "/", 3)
	if len(parts) == 3 {
		return parts[2]
	}
	return key
}

// matchesRules checks a relative object key against scoped rules. Rules ending
// with "/" are prefix rules; other rules match the exact key. An empty rule
// matches every key.
func matchesRules(rules map[string]bool, key string) bool {
	if rules == nil {
		return true
	}
	relative := relativeObjectKey(key)
	for rule := range rules {
		if rule == "" {
			return true
		}
		if strings.HasSuffix(rule, "/") {
			if strings.HasPrefix(relative, rule) || relative == strings.TrimSuffix(rule, "/") {
				return true
			}
			continue
		}
		if relative == rule {
			return true
		}
	}
	return false
}

func (f *fakeS3) authorize(w http.ResponseWriter, r *http.Request, key string) bool {
	if key == "" || f.restrictedAccessKey == "" || requestAccessKey(r) != f.restrictedAccessKey {
		return true
	}
	if !strings.HasPrefix(key, "ct/production/") {
		writeS3Err(w, http.StatusForbidden, "AccessDenied")
		return false
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !matchesRules(f.restrictedReadRules, key) {
			writeS3Err(w, http.StatusForbidden, "AccessDenied")
			return false
		}
	case http.MethodPut:
		if !matchesRules(f.restrictedWriteRules, key) {
			writeS3Err(w, http.StatusForbidden, "AccessDenied")
			return false
		}
	case http.MethodDelete:
		if !matchesRules(f.restrictedDeleteRules, key) {
			writeS3Err(w, http.StatusForbidden, "AccessDenied")
			return false
		}
	case http.MethodPost:
		if !matchesRules(f.restrictedDeleteRules, key) {
			writeS3Err(w, http.StatusForbidden, "AccessDenied")
			return false
		}
	}
	return true
}

func (f *fakeS3) close() { f.server.Close() }

func (f *fakeS3) URL() string { return f.server.URL }

func (f *fakeS3) setMaxKeys(maxKeys int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.maxKeys = maxKeys
}

func (f *fakeS3) requestsSnapshot() []s3Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]s3Request, len(f.requests))
	copy(out, f.requests)
	return out
}

func (f *fakeS3) objectPut(key string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sum := md5.Sum(data)
	f.objects[key] = fakeObject{data: append([]byte{}, data...), etag: `"` + hex.EncodeToString(sum[:]) + `"`, lastModified: time.Now().UTC()}
}

func (f *fakeS3) objectGet(key string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	object, ok := f.objects[key]
	if !ok {
		return nil, false
	}
	return append([]byte{}, object.data...), true
}

func (f *fakeS3) objectCount(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for key := range f.objects {
		if strings.HasPrefix(key, prefix) {
			count++
		}
	}
	return count
}

func (f *fakeS3) handle(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	parts := strings.SplitN(path, "/", 2)
	bucket := parts[0]
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}
	f.mu.Lock()
	f.requests = append(f.requests, s3Request{Method: r.Method, Key: key, AccessKey: requestAccessKey(r), IfMatch: r.Header.Get("If-Match")})
	f.mu.Unlock()
	if strings.Contains(strings.ToLower(r.URL.RawQuery), "lifecycle") {
		f.mu.Lock()
		f.lifecycleCalls++
		f.mu.Unlock()
		writeS3Err(w, http.StatusNotImplemented, "NotImplemented")
		return
	}
	if bucket != "test-bucket" {
		writeS3Err(w, http.StatusNotFound, "NoSuchBucket")
		return
	}
	if !f.authorize(w, r, key) {
		return
	}
	switch {
	case key == "" && r.Method == http.MethodGet:
		f.list(w, r)
	case key == "" && r.Method == http.MethodHead:
		w.WriteHeader(http.StatusOK)
	case key == "" && r.Method == http.MethodPut:
		w.WriteHeader(http.StatusOK)
	case key != "" && r.Method == http.MethodPut:
		f.put(w, r, key)
	case key != "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		f.get(w, r, key)
	case key != "" && r.Method == http.MethodDelete:
		f.delete(w, r, key)
	case key == "" && r.Method == http.MethodPost && r.URL.Query().Has("delete"):
		f.multiDelete(w, r)
	default:
		writeS3Err(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

func (f *fakeS3) put(w http.ResponseWriter, r *http.Request, key string) {
	data, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	f.mu.Lock()
	existing, exists := f.objects[key]
	ignorePreconditions := f.ignorePreconditions || (f.allowLeasePut && relativeObjectKey(key) == "locks/lease.json")
	if !ignorePreconditions {
		if r.Header.Get("If-None-Match") == "*" && exists {
			f.mu.Unlock()
			writeS3Err(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		if ifMatch := r.Header.Get("If-Match"); ifMatch != "" {
			if !exists || strings.Trim(ifMatch, `"`) != strings.Trim(existing.etag, `"`) {
				f.mu.Unlock()
				writeS3Err(w, http.StatusPreconditionFailed, "PreconditionFailed")
				return
			}
		}
	}
	sum := md5.Sum(data)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	f.objects[key] = fakeObject{data: append([]byte{}, data...), etag: etag, lastModified: time.Now().UTC()}
	hook := f.afterPut
	f.mu.Unlock()
	w.Header().Set("ETag", etag)
	w.WriteHeader(http.StatusOK)
	if hook != nil {
		hook(key)
	}
}

func (f *fakeS3) get(w http.ResponseWriter, r *http.Request, key string) {
	f.mu.Lock()
	object, exists := f.objects[key]
	f.mu.Unlock()
	if !exists {
		writeS3Err(w, http.StatusNotFound, "NoSuchKey")
		return
	}
	w.Header().Set("ETag", object.etag)
	w.Header().Set("Content-Length", strconv.Itoa(len(object.data)))
	w.Header().Set("Last-Modified", object.lastModified.Format(http.TimeFormat))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(object.data)
	}
}

func (f *fakeS3) delete(w http.ResponseWriter, r *http.Request, key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	existing, exists := f.objects[key]
	ignorePreconditions := f.ignorePreconditions || (f.allowLeaseDelete && relativeObjectKey(key) == "locks/lease.json")
	if !ignorePreconditions {
		if ifMatch := r.Header.Get("If-Match"); ifMatch != "" {
			if !exists || strings.Trim(ifMatch, `"`) != strings.Trim(existing.etag, `"`) {
				writeS3Err(w, http.StatusPreconditionFailed, "PreconditionFailed")
				return
			}
		}
	}
	delete(f.objects, key)
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeS3) multiDelete(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Objects []struct {
			Key string `xml:"Key"`
		} `xml:"Object"`
	}
	body, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if err := xml.Unmarshal(body, &request); err != nil {
		writeS3Err(w, http.StatusBadRequest, "MalformedXML")
		return
	}
	f.mu.Lock()
	for _, object := range request.Objects {
		delete(f.objects, object.Key)
	}
	f.mu.Unlock()
	response := struct {
		XMLName xml.Name `xml:"DeleteResult"`
		Xmlns   string   `xml:"xmlns,attr"`
	}{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/"}
	data, _ := xml.Marshal(response)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(data)
}

func parseListLimit(r *http.Request, configured int) (int, bool) {
	limit := 1000
	if configured > 0 {
		limit = configured
	}
	rawMax := r.URL.Query().Get("max-keys")
	if rawMax == "" {
		return limit, true
	}
	parsed, err := strconv.Atoi(rawMax)
	if err != nil || parsed < 0 {
		return 0, false
	}
	if parsed > 0 {
		limit = parsed
	}
	return limit, true
}

func parseListStartAfter(r *http.Request) (string, bool) {
	startAfter := r.URL.Query().Get("start-after")
	token := r.URL.Query().Get("continuation-token")
	if token == "" {
		return startAfter, true
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", false
	}
	return string(decoded), true
}

func paginateKeys(keys []string, startAfter string, limit int) ([]string, string, bool) {
	start := 0
	for start < len(keys) && startAfter != "" && keys[start] <= startAfter {
		start++
	}
	end := start + limit
	if end > len(keys) {
		end = len(keys)
	}
	page := keys[start:end]
	truncated := end < len(keys)
	nextToken := ""
	if truncated && len(page) > 0 {
		nextToken = base64.RawURLEncoding.EncodeToString([]byte(page[len(page)-1]))
	}
	return page, nextToken, truncated
}

func (f *fakeS3) list(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	f.mu.Lock()
	keys := []string{}
	for key := range f.objects {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	if f.restrictedAccessKey != "" && requestAccessKey(r) == f.restrictedAccessKey && !matchesRules(f.restrictedReadRules, prefix) {
		f.mu.Unlock()
		writeS3Err(w, http.StatusForbidden, "AccessDenied")
		return
	}
	sort.Strings(keys)
	limit, ok := parseListLimit(r, f.maxKeys)
	if !ok {
		f.mu.Unlock()
		writeS3Err(w, http.StatusBadRequest, "InvalidArgument")
		return
	}
	startAfter, ok := parseListStartAfter(r)
	if !ok {
		f.mu.Unlock()
		writeS3Err(w, http.StatusBadRequest, "InvalidArgument")
		return
	}
	pageKeys, nextToken, truncated := paginateKeys(keys, startAfter, limit)
	type content struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
		Size         int    `xml:"Size"`
		StorageClass string `xml:"StorageClass"`
	}
	type result struct {
		XMLName               xml.Name  `xml:"ListBucketResult"`
		Xmlns                 string    `xml:"xmlns,attr"`
		Name                  string    `xml:"Name"`
		Prefix                string    `xml:"Prefix"`
		KeyCount              int       `xml:"KeyCount"`
		MaxKeys               int       `xml:"MaxKeys"`
		IsTruncated           bool      `xml:"IsTruncated"`
		NextContinuationToken string    `xml:"NextContinuationToken,omitempty"`
		Contents              []content `xml:"Contents"`
	}
	response := result{
		Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", Name: "test-bucket", Prefix: prefix,
		KeyCount: len(pageKeys), MaxKeys: limit, IsTruncated: truncated, NextContinuationToken: nextToken,
	}
	for _, key := range pageKeys {
		object := f.objects[key]
		response.Contents = append(response.Contents, content{
			Key: key, LastModified: object.lastModified.Format(time.RFC3339),
			ETag: object.etag, Size: len(object.data), StorageClass: "STANDARD",
		})
	}
	f.mu.Unlock()
	data, _ := xml.Marshal(response)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(data)
}

func writeS3Err(w http.ResponseWriter, status int, code string) {
	type errBody struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}
	body, _ := xml.Marshal(errBody{Code: code, Message: fmt.Sprintf("fake S3 %s", code)})
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(body)
}
