// Package s3gw implements a scoped S3 gateway used only by tests and e2e
// harnesses. It is not a production S3 proxy: it does not implement full S3
// semantics, rate limiting, audit logging, or hardened multi-tenant isolation.
package s3gw

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// Config configures the gateway.
type Config struct {
	ListenAddr              string
	AdminListenAddr         string
	AdminToken              string
	UpstreamEndpoint        string
	UpstreamBucket          string
	UpstreamAccessKey       string
	UpstreamSecretKey       string
	UpstreamRegion          string
	Prefix                  string
	LogicalBucket           string
	Credentials             map[string]Credential
	AllowUnsignedPayload    bool
	AllowNonLoopbackListen  bool
	AllowEmptyPrefixCleanup bool
}

// Gateway serves a logical S3 bucket backed by an upstream prefix with scoped credentials.
type Gateway struct {
	cfg           Config
	client        *s3.Client
	noRetryClient *s3.Client
	mu            sync.RWMutex
	maxBodyBytes  int64
}

// New creates a gateway.
func New(ctx context.Context, cfg Config) (*Gateway, error) {
	if err := validateLoopbackListenAddr("admin listen address", cfg.AdminListenAddr); err != nil {
		return nil, err
	}
	if cfg.ListenAddr == "" {
		return nil, fmt.Errorf("s3 listen address is required")
	}
	if cfg.AllowNonLoopbackListen {
		if _, _, err := net.SplitHostPort(cfg.ListenAddr); err != nil {
			return nil, fmt.Errorf("s3 listen address %q: %w", cfg.ListenAddr, err)
		}
	} else if err := validateLoopbackListenAddr("s3 listen address", cfg.ListenAddr); err != nil {
		return nil, err
	}
	if cfg.UpstreamRegion == "" {
		cfg.UpstreamRegion = "us-east-1"
	}
	cfg.Prefix = strings.Trim(cfg.Prefix, "/")
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(cfg.UpstreamRegion),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(cfg.UpstreamAccessKey, cfg.UpstreamSecretKey, "")),
	)
	if err != nil {
		return nil, err
	}
	buildClient := func(noRetry bool) *s3.Client {
		return s3.NewFromConfig(awsCfg, func(options *s3.Options) {
			options.BaseEndpoint = aws.String(strings.TrimRight(cfg.UpstreamEndpoint, "/"))
			options.UsePathStyle = true
			options.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
			options.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
			if noRetry {
				// Conditional and multipart writes must not be retried after the
				// upstream may have committed them; retries turn a committed write
				// into a 412/404 or duplicate multipart side effects.
				options.Retryer = aws.NopRetryer{}
			}
		})
	}
	return &Gateway{
		cfg: cfg, client: buildClient(false), noRetryClient: buildClient(true),
		maxBodyBytes: maxRequestBodyBytes,
	}, nil
}

func (g *Gateway) writeClient(conditional bool) *s3.Client {
	if conditional && g.noRetryClient != nil {
		return g.noRetryClient
	}
	return g.client
}

// S3Handler returns the S3 HTTP handler.
func validateLoopbackListenAddr(label, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s %q: %w", label, addr, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s %q must bind to loopback", label, addr)
	}
	return nil
}

func (g *Gateway) S3Handler() http.Handler {
	return http.HandlerFunc(g.handleS3)
}

// AdminHandler returns the loopback-only admin handler.
func (g *Gateway) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/cleanup", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !g.adminAuthorized(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if err := g.validateCleanupAllowed(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		deleted, err := g.cleanup(r.Context())
		if err != nil {
			http.Error(w, sign.RedactDefault(err.Error()), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"deleted": deleted})
	})
	mux.HandleFunc("/count", func(w http.ResponseWriter, r *http.Request) {
		if !g.adminAuthorized(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		count, err := g.count(r.Context())
		if err != nil {
			http.Error(w, sign.RedactDefault(err.Error()), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"objects": count})
	})
	return mux
}

func (g *Gateway) adminAuthorized(r *http.Request) bool {
	if g.cfg.AdminToken == "" {
		return false
	}
	token := r.Header.Get("X-Admin-Token")
	if token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(g.cfg.AdminToken)) == 1
}

// normalizeKey validates and normalizes a logical object key or list prefix.
// It rejects traversal segments, backslashes, NUL bytes, and non-clean paths.
func normalizeKey(key string) (string, error) {
	key = strings.TrimPrefix(key, "/")
	if key == "" {
		return "", nil
	}
	if strings.ContainsAny(key, "\\\x00") {
		return "", fmt.Errorf("invalid key")
	}
	for _, segment := range strings.Split(key, "/") {
		if segment == ".." {
			return "", fmt.Errorf("invalid key: path traversal")
		}
	}
	if key == "." {
		return "", fmt.Errorf("invalid key")
	}
	cleaned := path.Clean(key)
	if strings.HasSuffix(key, "/") {
		cleaned += "/"
	}
	if cleaned != key {
		return "", fmt.Errorf("invalid key: non-clean path")
	}
	return key, nil
}
func (g *Gateway) upstreamKey(key string) string {
	key = strings.TrimPrefix(key, "/")
	if g.cfg.Prefix == "" {
		return key
	}
	if key == "" {
		return g.cfg.Prefix + "/"
	}
	return g.cfg.Prefix + "/" + key
}

func (g *Gateway) logicalKey(upstreamKey string) string {
	prefix := g.cfg.Prefix + "/"
	if g.cfg.Prefix == "" {
		return upstreamKey
	}
	return strings.TrimPrefix(upstreamKey, prefix)
}

func (g *Gateway) spoolRequest(r *http.Request) (*bodySpool, int, error) {
	limit := g.maxBodyBytes
	if limit <= 0 {
		limit = maxRequestBodyBytes
	}
	if r.ContentLength > limit {
		_ = r.Body.Close()
		return nil, http.StatusRequestEntityTooLarge, errBodyTooLarge
	}
	body, err := writeSpoolLimited(r.Body, limit)
	_ = r.Body.Close()
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			return nil, http.StatusRequestEntityTooLarge, err
		}
		return nil, http.StatusBadRequest, err
	}
	return body, 0, nil
}

func isObjectNotFoundError(err error) bool {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NoSuchKey", "NotFound":
			return true
		}
	}
	var httpErr interface{ HTTPStatusCode() int }
	if errors.As(err, &httpErr) {
		return httpErr.HTTPStatusCode() == http.StatusNotFound
	}
	return false
}

func writeGetObjectError(w http.ResponseWriter, err error, credential Credential, key string) {
	if !isObjectNotFoundError(err) {
		writeS3Error(w, err)
		return
	}
	if !checkList(credential, key) {
		writeError(w, http.StatusForbidden, "AccessDenied", "list not allowed for missing key")
		return
	}
	writeError(w, http.StatusNotFound, "NoSuchKey", s3ErrorMessage(err))
}

func rejectConditionalHeaders(w http.ResponseWriter, r *http.Request, operation string) bool {
	for _, name := range []string{"If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"} {
		if len(r.Header.Values(name)) > 0 {
			writeError(w, http.StatusBadRequest, "InvalidArgument", "conditional headers are not supported for "+operation)
			return true
		}
	}
	return false
}

func headerPtr(r *http.Request, name string) *string {
	value := r.Header.Get(name)
	if value == "" {
		return nil
	}
	return &value
}

func setObjectHeaders(w http.ResponseWriter, etag *string, length *int64, lastModified *time.Time, contentRange, acceptRanges *string) {
	if etag != nil {
		w.Header().Set("ETag", *etag)
	}
	if length != nil {
		w.Header().Set("Content-Length", strconv.FormatInt(*length, 10))
	}
	if lastModified != nil {
		w.Header().Set("Last-Modified", lastModified.UTC().Format(http.TimeFormat))
	}
	if contentRange != nil {
		w.Header().Set("Content-Range", *contentRange)
	}
	if acceptRanges != nil {
		w.Header().Set("Accept-Ranges", *acceptRanges)
	}
}

func writeXML(w http.ResponseWriter, status int, value any) {
	data, err := xml.Marshal(value)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(data)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	type errorBody struct {
		XMLName   xml.Name `xml:"Error"`
		Code      string   `xml:"Code"`
		Message   string   `xml:"Message"`
		Resource  string   `xml:"Resource,omitempty"`
		RequestID string   `xml:"RequestId"`
	}
	writeXML(w, status, errorBody{Code: code, Message: sign.RedactDefault(message), RequestID: fmt.Sprintf("%d", time.Now().UnixNano())})
}

func s3ErrorMessage(err error) string {
	message := err.Error()
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		if apiMessage := apiErr.ErrorMessage(); apiMessage != "" {
			message = apiMessage
		}
	}
	return message
}

func writeS3Error(w http.ResponseWriter, err error) {
	code := ""
	message := s3ErrorMessage(err)
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code = apiErr.ErrorCode()
	}
	if status, ok := s3ErrorCodeStatus(code); ok {
		writeError(w, status, code, message)
		return
	}
	var httpErr interface{ HTTPStatusCode() int }
	if errors.As(err, &httpErr) {
		if status, mappedCode, ok := s3HTTPStatusError(httpErr.HTTPStatusCode()); ok {
			if code == "" {
				code = mappedCode
			}
			writeError(w, status, code, message)
			return
		}
	}
	writeError(w, http.StatusInternalServerError, "InternalError", message)
}

func s3ErrorCodeStatus(code string) (int, bool) {
	switch code {
	case "PreconditionFailed":
		return http.StatusPreconditionFailed, true
	case "NoSuchKey", "NotFound":
		return http.StatusNotFound, true
	case "AccessDenied":
		return http.StatusForbidden, true
	case "InvalidArgument":
		return http.StatusBadRequest, true
	default:
		return 0, false
	}
}

func s3HTTPStatusError(status int) (int, string, bool) {
	switch status {
	case http.StatusPreconditionFailed:
		return status, "PreconditionFailed", true
	case http.StatusNotFound:
		return status, "NoSuchKey", true
	case http.StatusForbidden:
		return status, "AccessDenied", true
	case http.StatusBadRequest:
		return status, "InvalidArgument", true
	default:
		return 0, "", false
	}
}

const spoolMemoryLimit = 1 << 20

// maxRequestBodyBytes bounds request bodies accepted by the gateway.
const maxRequestBodyBytes = 128 << 20

var errBodyTooLarge = errors.New("request body exceeds maximum allowed size")

// bodySpool keeps small bodies in memory and spills larger ones to a temp file.
type bodySpool struct {
	data []byte
	path string
	size int64
}

type spoolWriter struct {
	buf   bytes.Buffer
	file  *os.File
	path  string
	size  int64
	limit int64
}

func (w *spoolWriter) Write(p []byte) (int, error) {
	if w.limit > 0 && w.size+int64(len(p)) > w.limit {
		return 0, errBodyTooLarge
	}
	var n int
	var err error
	if w.file == nil && w.buf.Len()+len(p) <= spoolMemoryLimit {
		n, err = w.buf.Write(p)
	} else {
		if w.file == nil {
			file, createErr := os.CreateTemp("", "fudge-s3gw-body-*")
			if createErr != nil {
				return 0, createErr
			}
			w.file, w.path = file, file.Name()
			if _, writeErr := file.Write(w.buf.Bytes()); writeErr != nil {
				w.abort()
				return 0, writeErr
			}
			w.buf.Reset()
		}
		n, err = w.file.Write(p)
	}
	w.size += int64(n)
	return n, err
}

func (w *spoolWriter) abort() {
	if w.file != nil {
		_ = w.file.Close()
	}
	if w.path != "" {
		_ = os.Remove(w.path)
	}
}

func (w *spoolWriter) finish() (*bodySpool, error) {
	if w.file == nil {
		return &bodySpool{data: w.buf.Bytes(), size: int64(w.buf.Len())}, nil
	}
	info, err := w.file.Stat()
	closeErr := w.file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(w.path)
		return nil, err
	}
	return &bodySpool{path: w.path, size: info.Size()}, nil
}

func writeSpool(r io.Reader) (*bodySpool, error) {
	return writeSpoolLimited(r, maxRequestBodyBytes)
}

func writeSpoolLimited(r io.Reader, limit int64) (*bodySpool, error) {
	w := &spoolWriter{limit: limit}
	if _, err := io.Copy(w, r); err != nil {
		w.abort()
		return nil, err
	}
	return w.finish()
}

func (s *bodySpool) Open() (io.ReadCloser, error) {
	if s.path == "" {
		return io.NopCloser(bytes.NewReader(s.data)), nil
	}
	return os.Open(s.path)
}

type nopReadSeekCloser struct{ *bytes.Reader }

func (nopReadSeekCloser) Close() error { return nil }

func (s *bodySpool) ReadSeeker() (io.ReadSeekCloser, error) {
	if s.path == "" {
		return nopReadSeekCloser{bytes.NewReader(s.data)}, nil
	}
	return os.Open(s.path)
}

func (s *bodySpool) Bytes() ([]byte, error) {
	if s.path == "" {
		return s.data, nil
	}
	reader, err := os.Open(s.path)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

func (s *bodySpool) SHA256() ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	reader, err := s.Open()
	if err != nil {
		return sum, err
	}
	defer reader.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, reader); err != nil {
		return sum, err
	}
	copy(sum[:], hash.Sum(nil))
	return sum, nil
}

func (s *bodySpool) Close() error {
	if s.path == "" {
		return nil
	}
	err := os.Remove(s.path)
	s.path = ""
	return err
}

func decodePayloadSpool(raw *bodySpool, payloadHash, contentEncoding string) (*bodySpool, error) {
	if !strings.HasPrefix(payloadHash, "STREAMING-") && !strings.Contains(contentEncoding, "aws-chunked") {
		return raw, nil
	}
	reader, err := raw.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	writer := &spoolWriter{limit: maxRequestBodyBytes}
	if err := decodeAWSChunkedReader(reader, writer); err != nil {
		writer.abort()
		return nil, err
	}
	return writer.finish()
}
