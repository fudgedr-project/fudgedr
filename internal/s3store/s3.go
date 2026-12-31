package s3store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/fudgedr-project/fudgedr/internal/endpoint"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

var (
	ErrNotFound     = errors.New("object not found")
	ErrPrecondition = errors.New("precondition failed")
	ErrForbidden    = errors.New("forbidden")
)

// Credentials are S3 access credentials.
type Credentials struct {
	AccessKey string
	SecretKey string
	Region    string
}

// StoreOptions carries explicit endpoint policy options.
type StoreOptions struct {
	AllowInsecureS3 *bool
	Retryer         aws.Retryer
}

// Store is a prefix-scoped S3 object store.
type Store struct {
	client        *s3.Client
	bucket        string
	prefix        string
	endpoint      string
	allowInsecure bool

	clockMu      sync.Mutex
	serverAnchor time.Time
	localAnchor  time.Time
}

const maxObjectBytes = 16 << 20

// NewStore creates a path-style S3 client for endpoint/bucket/prefix.
func NewStore(ctx context.Context, endpoint, bucket, prefix string, creds Credentials) (*Store, error) {
	return NewStoreWithOptions(ctx, endpoint, bucket, prefix, creds, StoreOptions{Retryer: aws.NopRetryer{}})
}

// NewStoreWithOptions creates a path-style S3 client with explicit endpoint policy options.
func NewStoreWithOptions(ctx context.Context, endpoint, bucket, prefix string, creds Credentials, opts StoreOptions) (*Store, error) {
	return newStoreWithPrefix(ctx, endpoint, bucket, prefix, creds, opts)
}

func newStoreWithPrefix(ctx context.Context, endpoint, bucket, prefix string, creds Credentials, opts StoreOptions) (*Store, error) {
	if strings.TrimSpace(bucket) == "" {
		return nil, fmt.Errorf("S3 bucket is required")
	}
	allowInsecure := false
	if opts.AllowInsecureS3 != nil {
		allowInsecure = *opts.AllowInsecureS3
	} else {
		allowInsecure = os.Getenv("FUDGE_ALLOW_INSECURE_S3") == "1" && testmode.Enabled()
	}
	if err := ValidateEndpointURLWithOption(endpoint, allowInsecure); err != nil {
		return nil, err
	}
	region := creds.Region
	if region == "" {
		region = "us-east-1"
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(region),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(creds.AccessKey, creds.SecretKey, "")),
	)
	if err != nil {
		return nil, fmt.Errorf("load AWS config: %w", err)
	}
	httpClient := &http.Client{Transport: boundedS3Transport()}
	client := s3.NewFromConfig(cfg, func(options *s3.Options) {
		options.BaseEndpoint = aws.String(strings.TrimRight(endpoint, "/"))
		options.UsePathStyle = true
		options.HTTPClient = httpClient
		options.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		options.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
		if opts.Retryer != nil {
			options.Retryer = opts.Retryer
		}
	})
	return &Store{
		client:        client,
		bucket:        bucket,
		prefix:        strings.Trim(prefix, "/"),
		endpoint:      strings.TrimRight(endpoint, "/"),
		allowInsecure: allowInsecure,
	}, nil
}

const clockAnchorMaxAge = 15 * time.Minute

// Now returns the current time anchored to the S3 endpoint's HTTP Date header.
// The anchor is refreshed after 15 minutes or when the wall clock moves
// backwards so lease acquisition, takeover, heartbeat, and verification do not
// depend on client clock drift.
func (s *Store) Now(ctx context.Context) (time.Time, error) {
	if s == nil || s.endpoint == "" {
		return time.Time{}, fmt.Errorf("store endpoint unavailable for server time")
	}
	if now, ok := s.anchoredNow(time.Now().UTC().Round(0)); ok {
		return now, nil
	}
	serverTime, err := ServerDateWithOption(ctx, s.endpoint, s.allowInsecure)
	if err != nil {
		return time.Time{}, fmt.Errorf("server time: %w", err)
	}
	localNow := time.Now().UTC().Round(0)
	s.clockMu.Lock()
	defer s.clockMu.Unlock()
	if !s.serverAnchor.IsZero() {
		if elapsed := localNow.Sub(s.localAnchor); elapsed >= 0 && elapsed <= clockAnchorMaxAge {
			return s.serverAnchor.Add(elapsed).UTC(), nil
		}
	}
	s.serverAnchor = serverTime.UTC()
	s.localAnchor = localNow
	return s.serverAnchor, nil
}

func (s *Store) anchoredNow(localNow time.Time) (time.Time, bool) {
	s.clockMu.Lock()
	defer s.clockMu.Unlock()
	if s.serverAnchor.IsZero() {
		return time.Time{}, false
	}
	elapsed := localNow.Sub(s.localAnchor)
	if elapsed < 0 || elapsed > clockAnchorMaxAge {
		return time.Time{}, false
	}
	return s.serverAnchor.Add(elapsed).UTC(), true
}

// Prefix returns the store's key prefix.
func (s *Store) Prefix() string { return s.prefix }

// LiveControlPrefix returns the dedicated control prefix for one live-drill target env.
func LiveControlPrefix(project, env, targetEnv string) (string, error) {
	for label, value := range map[string]string{"project": project, "env": env, "target env": targetEnv} {
		if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "/\\\x00") || value == "." || value == ".." {
			return "", fmt.Errorf("invalid %s %q for live control prefix", label, value)
		}
	}
	return project + "/" + env + "/live/" + targetEnv, nil
}

// NewLiveControlStore creates a store scoped to the live-drill control namespace
// <project>/<env>/live/<targetEnv> without reusing two-part run-record prefix parsing.
func NewLiveControlStore(ctx context.Context, endpoint, bucket, project, env, targetEnv string, creds Credentials) (*Store, error) {
	return NewLiveControlStoreWithOptions(ctx, endpoint, bucket, project, env, targetEnv, creds, StoreOptions{Retryer: aws.NopRetryer{}})
}

// NewLiveControlStoreWithOptions creates a live control store with explicit endpoint policy options.
func NewLiveControlStoreWithOptions(ctx context.Context, endpoint, bucket, project, env, targetEnv string, creds Credentials, opts StoreOptions) (*Store, error) {
	prefix, err := LiveControlPrefix(project, env, targetEnv)
	if err != nil {
		return nil, err
	}
	return newStoreWithPrefix(ctx, endpoint, bucket, prefix, creds, opts)
}

// Bucket returns the raw bucket name.
func (s *Store) Bucket() string { return s.bucket }

// ProjectEnv returns the project and env parsed from the store prefix.
func (s *Store) ProjectEnv() (string, string, error) { return s.prefixParts() }

func (s *Store) prefixParts() (string, string, error) {
	parts := strings.Split(s.prefix, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("store prefix %q must be <project>/<env>", s.prefix)
	}
	return parts[0], parts[1], nil
}

// stateScope returns the project and env for a state store prefix, accepting
// both <project>/<env> and live control <project>/<env>/live/<target>.
func (s *Store) stateScope() (string, string, error) {
	parts := strings.Split(s.prefix, "/")
	switch len(parts) {
	case 2:
		if parts[0] != "" && parts[1] != "" {
			return parts[0], parts[1], nil
		}
	case 4:
		if parts[0] != "" && parts[1] != "" && parts[2] == "live" && parts[3] != "" {
			return parts[0], parts[1], nil
		}
	}
	return "", "", fmt.Errorf("store prefix %q must be <project>/<env> or <project>/<env>/live/<target>", s.prefix)
}

// IsLiveControl reports whether the store is scoped to a live-drill control namespace.
func (s *Store) IsLiveControl() bool {
	return s.isLiveControlPrefix()
}

func (s *Store) isLiveControlPrefix() bool {
	parts := strings.Split(s.prefix, "/")
	return len(parts) == 4 && parts[0] != "" && parts[1] != "" && parts[2] == "live" && parts[3] != ""
}

// Key joins the store prefix with a relative key.
func (s *Store) Key(relative string) string {
	relative = strings.TrimPrefix(relative, "/")
	if s.prefix == "" {
		return relative
	}
	return s.prefix + "/" + relative
}

// Put writes an object unconditionally and returns its ETag.
func (s *Store) Put(ctx context.Context, relative string, data []byte, contentType string) (string, error) {
	return s.PutConditional(ctx, relative, data, contentType, "", "")
}

// PutConditional writes an object with optional If-None-Match / If-Match preconditions.
func (s *Store) PutConditional(ctx context.Context, relative string, data []byte, contentType, ifNoneMatch, ifMatch string) (string, error) {
	input := &s3.PutObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.Key(relative)),
		Body:   bytes.NewReader(data),
	}
	if contentType != "" {
		input.ContentType = aws.String(contentType)
	}
	if ifNoneMatch != "" {
		input.IfNoneMatch = aws.String(ifNoneMatch)
	}
	if ifMatch != "" {
		input.IfMatch = aws.String(ifMatch)
	}
	var options []func(*s3.Options)
	if ifNoneMatch != "" || ifMatch != "" {
		options = append(options, func(options *s3.Options) {
			options.Retryer = aws.NopRetryer{}
		})
	}
	output, err := s.client.PutObject(ctx, input, options...)
	if err != nil {
		return "", mapError(err)
	}
	etag := aws.ToString(output.ETag)
	if etag == "" {
		return "", fmt.Errorf("put object %s: provider returned empty ETag", relative)
	}
	return etag, nil
}

// ObjectMetadata carries response metadata returned with a GetObject call.
type ObjectMetadata struct {
	ETag         string
	LastModified time.Time
}

// Get reads an object and returns its bytes and ETag.
func (s *Store) Get(ctx context.Context, relative string) ([]byte, string, error) {
	data, metadata, err := s.GetWithMetadata(ctx, relative)
	return data, metadata.ETag, err
}

// GetWithMetadata reads an object and returns its bytes, ETag, and Last-Modified time.
func (s *Store) GetWithMetadata(ctx context.Context, relative string) ([]byte, ObjectMetadata, error) {
	output, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.Key(relative)),
	})
	if err != nil {
		return nil, ObjectMetadata{}, mapError(err)
	}
	defer output.Body.Close()
	data, err := io.ReadAll(io.LimitReader(output.Body, maxObjectBytes+1))
	if err != nil {
		return nil, ObjectMetadata{}, fmt.Errorf("read object %s: %w", relative, err)
	}
	if len(data) > maxObjectBytes {
		return nil, ObjectMetadata{}, fmt.Errorf("read object %s: object exceeds %d byte limit", relative, maxObjectBytes)
	}
	metadata := ObjectMetadata{ETag: aws.ToString(output.ETag)}
	if output.LastModified != nil {
		metadata.LastModified = output.LastModified.UTC()
	}
	if metadata.ETag == "" {
		return nil, ObjectMetadata{}, fmt.Errorf("get object %s: provider returned empty ETag", relative)
	}
	return data, metadata, nil
}

// Head returns an object's ETag.
func (s *Store) Head(ctx context.Context, relative string) (string, error) {
	output, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.Key(relative)),
	})
	if err != nil {
		return "", mapError(err)
	}
	etag := aws.ToString(output.ETag)
	if etag == "" {
		return "", fmt.Errorf("head object %s: provider returned empty ETag", relative)
	}
	return etag, nil
}

// DeleteConditional deletes an object only when ifMatch matches its ETag.
func (s *Store) DeleteConditional(ctx context.Context, relative, ifMatch string) error {
	if ifMatch == "" {
		return fmt.Errorf("delete object %s: ifMatch is required", relative)
	}
	input := &s3.DeleteObjectInput{
		Bucket:  aws.String(s.bucket),
		Key:     aws.String(s.Key(relative)),
		IfMatch: aws.String(ifMatch),
	}
	options := []func(*s3.Options){func(options *s3.Options) {
		options.Retryer = aws.NopRetryer{}
	}}
	_, err := s.client.DeleteObject(ctx, input, options...)
	if err != nil {
		return mapError(err)
	}
	return nil
}

// DeleteUnconditional deletes an object without an ETag precondition.
func (s *Store) DeleteUnconditional(ctx context.Context, relative string) error {
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.Key(relative)),
	})
	if err != nil {
		return mapError(err)
	}
	return nil
}

// List returns object keys (relative to the store prefix) under a relative prefix.
func (s *Store) List(ctx context.Context, relativePrefix string) ([]string, error) {
	fullPrefix := s.Key(relativePrefix)
	paginator := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{
		Bucket: aws.String(s.bucket),
		Prefix: aws.String(fullPrefix),
	})
	keys := []string{}
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, mapError(err)
		}
		for _, object := range page.Contents {
			key := aws.ToString(object.Key)
			if s.prefix != "" {
				key = strings.TrimPrefix(key, s.prefix+"/")
			}
			keys = append(keys, key)
		}
	}
	return keys, nil
}

// ListFullPrefix lists raw bucket keys under fullPrefix without applying the store prefix.
func (s *Store) ListFullPrefix(ctx context.Context, fullPrefix string) ([]string, error) {
	paginator := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{
		Bucket: aws.String(s.bucket),
		Prefix: aws.String(fullPrefix),
	})
	keys := []string{}
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, mapError(err)
		}
		for _, object := range page.Contents {
			keys = append(keys, aws.ToString(object.Key))
		}
	}
	return keys, nil
}

// PutFullKey writes a raw bucket key without applying the store prefix.
func (s *Store) PutFullKey(ctx context.Context, key string, data []byte, contentType string) error {
	if strings.TrimSpace(key) == "" {
		return fmt.Errorf("put full key: key is required")
	}
	input := &s3.PutObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(data),
	}
	if contentType != "" {
		input.ContentType = aws.String(contentType)
	}
	if _, err := s.client.PutObject(ctx, input); err != nil {
		return mapError(err)
	}
	return nil
}

// DeleteFullKey deletes a raw bucket key without applying the store prefix.
func (s *Store) DeleteFullKey(ctx context.Context, key string) error {
	if strings.TrimSpace(key) == "" {
		return fmt.Errorf("delete full key: key is required")
	}
	if _, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(key),
	}); err != nil {
		return mapError(err)
	}
	return nil
}

// ProbeNamespace is the dedicated non-state namespace for temporary
// conditional-write probe objects under an environment prefix.
const ProbeNamespace = "probes/"

// ProbeKey returns the unique probe key for id under ProbeNamespace.
func ProbeKey(id string) string { return ProbeNamespace + "doctor-probe-" + id }

// ProbeConditionalWrite verifies If-None-Match and If-Match enforcement with a temporary object.
// Cleanup always runs with a fresh bounded context and is verified with HEAD, GET, and LIST.
func (s *Store) ProbeConditionalWrite(ctx context.Context, relative string) error {
	return s.probeConditionalWrite(ctx, relative, true)
}

// ProbeConditionalWriteWithoutList verifies conditional writes and HEAD/GET
// visibility without requiring LIST permission.
func (s *Store) ProbeConditionalWriteWithoutList(ctx context.Context, relative string) error {
	return s.probeConditionalWrite(ctx, relative, false)
}

func (s *Store) probeConditionalWrite(ctx context.Context, relative string, requireList bool) (retErr error) {
	cleanup := true
	defer func() {
		if !cleanup {
			return
		}
		if cleanupErr := s.cleanupProbe(ctx, relative, requireList); cleanupErr != nil {
			if retErr == nil {
				retErr = cleanupErr
			} else {
				retErr = fmt.Errorf("%w; %v", retErr, cleanupErr)
			}
		}
	}()
	firstETag, err := s.PutConditional(ctx, relative, []byte("probe-create"), "text/plain", "*", "")
	if err != nil {
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrPrecondition) {
			cleanup = false
		}
		return fmt.Errorf("conditional-write probe create: %w", err)
	}
	if err := s.verifyProbeETag(ctx, relative, firstETag, []byte("probe-create"), requireList); err != nil {
		return err
	}
	if _, err := s.PutConditional(ctx, relative, []byte("probe-duplicate"), "text/plain", "*", ""); !errors.Is(err, ErrPrecondition) {
		return probePreconditionError("duplicate If-None-Match create", err)
	}
	secondETag, err := s.PutConditional(ctx, relative, []byte("probe-update"), "text/plain", "", firstETag)
	if err != nil {
		return fmt.Errorf("conditional-write probe update: %w", err)
	}
	if err := s.verifyProbeETag(ctx, relative, secondETag, []byte("probe-update"), requireList); err != nil {
		return err
	}
	if _, err := s.PutConditional(ctx, relative, []byte("probe-stale"), "text/plain", "", firstETag); !errors.Is(err, ErrPrecondition) {
		return probePreconditionError("stale If-Match update", err)
	}
	if err := s.DeleteUnconditional(ctx, relative); err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("conditional-write probe delete: %w", err)
	}
	if err := s.verifyProbeAbsent(ctx, relative, requireList); err != nil {
		return fmt.Errorf("conditional-write probe delete verification: %w", err)
	}
	cleanup = false
	return nil
}

func (s *Store) verifyProbeETag(ctx context.Context, relative, want string, wantData []byte, requireList bool) error {
	headETag, err := s.Head(ctx, relative)
	if err != nil {
		return fmt.Errorf("conditional-write probe HEAD: %w", err)
	}
	if headETag == "" || headETag != want {
		return fmt.Errorf("conditional-write probe HEAD returned ETag %q, want %q", headETag, want)
	}
	data, getETag, err := s.Get(ctx, relative)
	if err != nil {
		return fmt.Errorf("conditional-write probe GET: %w", err)
	}
	if getETag == "" || getETag != want {
		return fmt.Errorf("conditional-write probe GET returned ETag %q, want %q", getETag, want)
	}
	if string(data) != string(wantData) {
		return fmt.Errorf("conditional-write probe GET returned unexpected body")
	}
	if !requireList {
		return nil
	}
	return s.verifyProbeListed(ctx, relative, true)
}

func probeListPrefix(relative string) string {
	clean := strings.TrimPrefix(relative, "/")
	if index := strings.LastIndex(clean, "/"); index >= 0 {
		return clean[:index+1]
	}
	return ""
}

func (s *Store) verifyProbeListed(ctx context.Context, relative string, wantPresent bool) error {
	clean := strings.TrimPrefix(relative, "/")
	keys, err := s.List(ctx, probeListPrefix(relative))
	if err != nil {
		return fmt.Errorf("conditional-write probe LIST: %w", err)
	}
	present := false
	for _, key := range keys {
		if key == clean {
			present = true
			break
		}
	}
	if present == wantPresent {
		return nil
	}
	if wantPresent {
		return fmt.Errorf("conditional-write probe LIST did not show %q immediately after create", clean)
	}
	return fmt.Errorf("conditional-write probe LIST still shows %q after delete", clean)
}

func (s *Store) verifyProbeAbsent(ctx context.Context, relative string, requireList bool) error {
	if _, err := s.Head(ctx, relative); !errors.Is(err, ErrNotFound) {
		if err == nil {
			return fmt.Errorf("conditional-write probe HEAD still shows %q after delete", relative)
		}
		return fmt.Errorf("conditional-write probe HEAD after delete: %w", err)
	}
	if _, _, err := s.Get(ctx, relative); !errors.Is(err, ErrNotFound) {
		if err == nil {
			return fmt.Errorf("conditional-write probe GET still shows %q after delete", relative)
		}
		return fmt.Errorf("conditional-write probe GET after delete: %w", err)
	}
	if !requireList {
		return nil
	}
	return s.verifyProbeListed(ctx, relative, false)
}

func probePreconditionError(step string, err error) error {
	if err == nil {
		return fmt.Errorf("conditional-write probe: %s succeeded; provider ignores preconditions", step)
	}
	return fmt.Errorf("conditional-write probe: %s returned non-precondition error: %w", step, err)
}

func (s *Store) cleanupProbe(ctx context.Context, relative string, requireList bool) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := s.DeleteUnconditional(cleanupCtx, relative); err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("cleanup probe %s: %w", relative, err)
	}
	if err := s.verifyProbeAbsent(cleanupCtx, relative, requireList); err == nil {
		return nil
	}
	if retryErr := s.DeleteUnconditional(cleanupCtx, relative); retryErr != nil && !errors.Is(retryErr, ErrNotFound) {
		return fmt.Errorf("cleanup probe %s: %w", relative, retryErr)
	}
	if err := s.verifyProbeAbsent(cleanupCtx, relative, requireList); err != nil {
		return fmt.Errorf("verify probe cleanup %s: %w", relative, err)
	}
	return nil
}

// ServerDate returns the HTTP Date header from a HEAD request to endpoint.
// Only HTTPS, loopback, or explicitly opted-in local test endpoints are accepted.
func ServerDate(ctx context.Context, endpointURL string) (time.Time, error) {
	return ServerDateWithOption(ctx, endpointURL, endpoint.TestModeInsecureOptIn())
}

func boundedS3Transport() *http.Transport {
	transport := &http.Transport{}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	}
	transport.ResponseHeaderTimeout = 30 * time.Second
	transport.TLSHandshakeTimeout = 10 * time.Second
	return transport
}

// ServerDateWithOption is ServerDate with an explicit insecure-endpoint opt-in.
func ServerDateWithOption(ctx context.Context, endpoint string, allowInsecure bool) (time.Time, error) {
	if err := ValidateEndpointURLWithOption(endpoint, allowInsecure); err != nil {
		return time.Time{}, err
	}
	requestURL := strings.TrimRight(strings.TrimSpace(endpoint), "/") + "/"
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, requestURL, nil)
	if err != nil {
		return time.Time{}, fmt.Errorf("server date request: %w", err)
	}
	client := &http.Client{
		Transport: boundedS3Transport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return time.Time{}, fmt.Errorf("server date request: %w", err)
	}
	defer response.Body.Close()
	header := strings.TrimSpace(response.Header.Get("Date"))
	if header == "" {
		return time.Time{}, fmt.Errorf("server date response missing Date header (status %d)", response.StatusCode)
	}
	parsed, err := http.ParseTime(header)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse server Date header %q: %w", header, err)
	}
	return parsed.UTC(), nil
}

type redactedError struct {
	err     error
	message string
}

func (e redactedError) Error() string { return e.message }
func (e redactedError) Unwrap() error { return e.err }

func mapError(err error) error {
	redacted := sign.RedactDefault(err.Error())
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code := apiErr.ErrorCode()
		switch code {
		case "NoSuchKey", "NotFound", "NoSuchBucket":
			return fmt.Errorf("%w: %s", ErrNotFound, redacted)
		case "PreconditionFailed", "ConditionalRequestConflict":
			return fmt.Errorf("%w: %s", ErrPrecondition, redacted)
		case "AccessDenied", "Forbidden":
			return fmt.Errorf("%w: %s", ErrForbidden, redacted)
		}
	}
	var responseErr interface{ HTTPStatusCode() int }
	if errors.As(err, &responseErr) {
		switch responseErr.HTTPStatusCode() {
		case http.StatusNotFound:
			return fmt.Errorf("%w: %s", ErrNotFound, redacted)
		case http.StatusPreconditionFailed:
			return fmt.Errorf("%w: %s", ErrPrecondition, redacted)
		case http.StatusForbidden:
			return fmt.Errorf("%w: %s", ErrForbidden, redacted)
		}
	}
	return redactedError{err: err, message: redacted}
}
