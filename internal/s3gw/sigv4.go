package s3gw

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxClockSkew = 15 * time.Minute

type sigV4Auth struct {
	accessKey     string
	date          string
	region        string
	service       string
	scope         string
	signedHeaders string
	signature     string
}

func parseSigV4Auth(r *http.Request) (sigV4Auth, error) {
	auth := r.Header.Get("Authorization")
	const prefix = "AWS4-HMAC-SHA256 "
	if !strings.HasPrefix(auth, prefix) {
		return sigV4Auth{}, fmt.Errorf("missing or unsupported Authorization header")
	}
	fields := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(auth, prefix), ",") {
		part = strings.TrimSpace(part)
		equals := strings.IndexByte(part, '=')
		if equals <= 0 || equals == len(part)-1 {
			return sigV4Auth{}, fmt.Errorf("malformed Authorization header")
		}
		name := part[:equals]
		if _, exists := fields[name]; exists {
			return sigV4Auth{}, fmt.Errorf("duplicate Authorization field")
		}
		fields[name] = part[equals+1:]
	}
	credentialValue := fields["Credential"]
	signedHeaders := fields["SignedHeaders"]
	signature := fields["Signature"]
	if credentialValue == "" || signedHeaders == "" || signature == "" {
		return sigV4Auth{}, fmt.Errorf("incomplete Authorization header")
	}
	scopeParts := strings.Split(credentialValue, "/")
	if len(scopeParts) != 5 || scopeParts[0] == "" || len(scopeParts[1]) != 8 ||
		scopeParts[2] == "" || scopeParts[3] == "" || scopeParts[4] != "aws4_request" {
		return sigV4Auth{}, fmt.Errorf("invalid credential scope")
	}
	if len(signature) != sha256.Size*2 {
		return sigV4Auth{}, fmt.Errorf("invalid signature format")
	}
	if _, err := hex.DecodeString(signature); err != nil {
		return sigV4Auth{}, fmt.Errorf("invalid signature format")
	}
	return sigV4Auth{
		accessKey: scopeParts[0], date: scopeParts[1], region: scopeParts[2], service: scopeParts[3],
		scope: strings.Join(scopeParts[1:], "/"), signedHeaders: signedHeaders, signature: signature,
	}, nil
}

func validateSignedHeaders(r *http.Request, signedHeaders string) error {
	signed := map[string]struct{}{}
	for _, name := range strings.Split(signedHeaders, ";") {
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "" {
			return fmt.Errorf("invalid SignedHeaders")
		}
		signed[lower] = struct{}{}
	}
	required := []string{"host", "x-amz-date", "x-amz-content-sha256"}
	for _, header := range []string{"if-match", "if-none-match", "content-encoding"} {
		if len(r.Header.Values(header)) > 0 {
			required = append(required, header)
		}
	}
	for _, name := range required {
		if _, ok := signed[name]; !ok {
			return fmt.Errorf("SignedHeaders missing required header %s", name)
		}
	}
	for name := range r.Header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "if-") {
			if _, ok := signed[lower]; !ok {
				return fmt.Errorf("SignedHeaders missing conditional header %s", lower)
			}
		}
	}
	return nil
}

func validateAmzDate(amzDate, scopeDate string) error {
	if amzDate == "" {
		return fmt.Errorf("missing X-Amz-Date")
	}
	parsed, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return fmt.Errorf("invalid X-Amz-Date")
	}
	if scopeDate != amzDate[:8] {
		return fmt.Errorf("credential scope date does not match X-Amz-Date")
	}
	skew := time.Since(parsed)
	if skew < 0 {
		skew = -skew
	}
	if skew > maxClockSkew {
		return fmt.Errorf("X-Amz-Date outside allowed clock skew")
	}
	return nil
}

func streamingTrailer(payloadHash string) (bool, error) {
	switch payloadHash {
	case "STREAMING-AWS4-HMAC-SHA256-PAYLOAD":
		return false, nil
	case "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER":
		return true, nil
	default:
		return false, fmt.Errorf("unsupported streaming payload mode")
	}
}

func validatePayloadHashHeader(header string) (string, bool, error) {
	if header == "" {
		return "", false, fmt.Errorf("missing X-Amz-Content-Sha256")
	}
	if strings.HasPrefix(header, "STREAMING-") {
		trailer, err := streamingTrailer(header)
		if err != nil {
			return "", false, err
		}
		return header, trailer, nil
	}
	if header == "UNSIGNED-PAYLOAD" {
		return header, false, nil
	}
	if len(header) != sha256.Size*2 || !isHexString(header) {
		return "", false, fmt.Errorf("invalid payload hash header")
	}
	return strings.ToLower(header), false, nil
}

type verifiedSignature struct {
	auth        sigV4Auth
	credential  Credential
	signingKey  []byte
	amzDate     string
	payloadHash string
	trailer     bool
}

// verifySigV4Header validates the SigV4 header signature before the body is read.
func (g *Gateway) verifySigV4Header(r *http.Request) (verifiedSignature, error) {
	auth, err := parseSigV4Auth(r)
	if err != nil {
		return verifiedSignature{}, err
	}
	if auth.service != "s3" {
		return verifiedSignature{}, fmt.Errorf("unsupported signing service")
	}
	if auth.region != g.cfg.UpstreamRegion {
		return verifiedSignature{}, fmt.Errorf("credential scope region %q does not match upstream region %q", auth.region, g.cfg.UpstreamRegion)
	}
	if err := validateSignedHeaders(r, auth.signedHeaders); err != nil {
		return verifiedSignature{}, err
	}
	credential, ok := g.cfg.Credentials[auth.accessKey]
	if !ok {
		return verifiedSignature{}, fmt.Errorf("unknown access key")
	}
	amzDate := r.Header.Get("X-Amz-Date")
	if err := validateAmzDate(amzDate, auth.date); err != nil {
		return verifiedSignature{}, err
	}
	payloadHash, trailer, err := validatePayloadHashHeader(r.Header.Get("X-Amz-Content-Sha256"))
	if err != nil {
		return verifiedSignature{}, err
	}
	if payloadHash == "UNSIGNED-PAYLOAD" && !g.cfg.AllowUnsignedPayload {
		return verifiedSignature{}, fmt.Errorf("UNSIGNED-PAYLOAD is not permitted")
	}
	canonical, err := canonicalRequest(r, auth.signedHeaders, payloadHash)
	if err != nil {
		return verifiedSignature{}, err
	}
	requestHash := sha256.Sum256([]byte(canonical))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + auth.scope + "\n" + hex.EncodeToString(requestHash[:])
	signingKey := deriveSigningKey(credential.Secret, auth.date, auth.region, auth.service)
	expected := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	if !hmac.Equal([]byte(strings.ToLower(auth.signature)), []byte(expected)) {
		return verifiedSignature{}, fmt.Errorf("signature mismatch")
	}
	return verifiedSignature{
		auth: auth, credential: credential, signingKey: signingKey,
		amzDate: amzDate, payloadHash: payloadHash, trailer: trailer,
	}, nil
}

func (v verifiedSignature) verifyBody(body *bodySpool) error {
	if strings.HasPrefix(v.payloadHash, "STREAMING-") {
		reader, err := body.Open()
		if err != nil {
			return err
		}
		defer reader.Close()
		return verifyStreamingChunksReader(reader, v.signingKey, v.amzDate, v.auth.scope, v.auth.signature, v.trailer)
	}
	if v.payloadHash == "UNSIGNED-PAYLOAD" {
		return nil
	}
	sum, err := body.SHA256()
	if err != nil {
		return err
	}
	if !strings.EqualFold(hex.EncodeToString(sum[:]), v.payloadHash) {
		return fmt.Errorf("payload hash mismatch")
	}
	return nil
}

// verifySigV4 validates an in-memory request body signature.
func (g *Gateway) verifySigV4(r *http.Request, body []byte) (string, error) {
	spool := &bodySpool{data: body, size: int64(len(body))}
	return g.verifySigV4Spool(r, spool)
}

// verifySigV4Spool validates the AWS Signature V4 header/streaming signature and returns the access key.
func (g *Gateway) verifySigV4Spool(r *http.Request, body *bodySpool) (string, error) {
	verified, err := g.verifySigV4Header(r)
	if err != nil {
		return "", err
	}
	if err := verified.verifyBody(body); err != nil {
		return "", err
	}
	return verified.auth.accessKey, nil
}

func canonicalRequest(r *http.Request, signedHeaders, payloadHash string) (string, error) {
	uri := r.URL.EscapedPath()
	if uri == "" {
		uri = "/"
	}
	query := canonicalQuery(r.URL.RawQuery)
	headerNames := strings.Split(signedHeaders, ";")
	headerLines := strings.Builder{}
	for _, name := range headerNames {
		lower := strings.ToLower(name)
		var value string
		if lower == "host" {
			value = r.Host
		} else {
			values := r.Header.Values(lower)
			for index := range values {
				values[index] = collapseSpaces(values[index])
			}
			value = strings.Join(values, ",")
		}
		headerLines.WriteString(lower)
		headerLines.WriteByte(':')
		headerLines.WriteString(value)
		headerLines.WriteByte('\n')
	}
	return strings.Join([]string{
		r.Method,
		uri,
		query,
		headerLines.String(),
		signedHeaders,
		payloadHash,
	}, "\n"), nil
}

func collapseSpaces(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func canonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	type pair struct{ key, value string }
	pairs := []pair{}
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		key := part
		value := ""
		if equals := strings.IndexByte(part, '='); equals >= 0 {
			key = part[:equals]
			value = part[equals+1:]
		}
		decodedKey, _ := url.QueryUnescape(key)
		decodedValue, _ := url.QueryUnescape(value)
		if decodedKey == "X-Amz-Signature" {
			continue
		}
		pairs = append(pairs, pair{awsEncode(decodedKey), awsEncode(decodedValue)})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key == pairs[j].key {
			return pairs[i].value < pairs[j].value
		}
		return pairs[i].key < pairs[j].key
	})
	parts := make([]string, len(pairs))
	for index, item := range pairs {
		parts[index] = item.key + "=" + item.value
	}
	return strings.Join(parts, "&")
}

func awsEncode(value string) string {
	escaped := url.QueryEscape(value)
	escaped = strings.ReplaceAll(escaped, "+", "%20")
	escaped = strings.ReplaceAll(escaped, "%7E", "~")
	return escaped
}

func deriveSigningKey(secret, date, region, service string) []byte {
	dateKey := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	regionKey := hmacSHA256(dateKey, []byte(region))
	serviceKey := hmacSHA256(regionKey, []byte(service))
	return hmacSHA256(serviceKey, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func isHexString(value string) bool {
	if value == "" {
		return false
	}
	for _, ch := range value {
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') {
			return false
		}
	}
	return true
}

func readCRLFLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadSlice('\n')
	if err != nil {
		if err == bufio.ErrBufferFull {
			return "", fmt.Errorf("streaming header too long")
		}
		return "", fmt.Errorf("malformed streaming header")
	}
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return "", fmt.Errorf("malformed streaming header")
	}
	return string(line[:len(line)-2]), nil
}

func readCRLF(br *bufio.Reader) error {
	buf := make([]byte, 2)
	if _, err := io.ReadFull(br, buf); err != nil {
		return fmt.Errorf("truncated streaming chunk")
	}
	if buf[0] != '\r' || buf[1] != '\n' {
		return fmt.Errorf("malformed streaming chunk terminator")
	}
	return nil
}

func parseStreamingChunkHeader(headerLine string) (int64, string, error) {
	if headerLine == "" {
		return 0, "", fmt.Errorf("malformed streaming chunk header")
	}
	parts := strings.Split(headerLine, ";")
	if !isHexString(parts[0]) {
		return 0, "", fmt.Errorf("invalid streaming chunk size")
	}
	size, err := strconv.ParseInt(parts[0], 16, 64)
	if err != nil || size < 0 {
		return 0, "", fmt.Errorf("invalid streaming chunk size")
	}
	signature := ""
	for _, extension := range parts[1:] {
		key, value, ok := strings.Cut(extension, "=")
		if !ok || key != "chunk-signature" || value == "" || signature != "" {
			return 0, "", fmt.Errorf("malformed streaming chunk extension")
		}
		if len(value) != sha256.Size*2 {
			return 0, "", fmt.Errorf("malformed chunk signature")
		}
		if _, err := hex.DecodeString(value); err != nil {
			return 0, "", fmt.Errorf("malformed chunk signature")
		}
		signature = value
	}
	if signature == "" {
		return 0, "", fmt.Errorf("missing chunk-signature")
	}
	return size, signature, nil
}

func emptySHA256Hex() string {
	sum := sha256.Sum256(nil)
	return hex.EncodeToString(sum[:])
}

func verifyStreamingChunkDigest(digest []byte, signingKey []byte, amzDate, scope, previous, signature string) error {
	stringToSign := "AWS4-HMAC-SHA256-PAYLOAD\n" + amzDate + "\n" + scope + "\n" + previous + "\n" + emptySHA256Hex() + "\n" + hex.EncodeToString(digest)
	expected := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	if !hmac.Equal([]byte(strings.ToLower(signature)), []byte(expected)) {
		return fmt.Errorf("chunk signature mismatch")
	}
	return nil
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, ch := range name {
		if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
			return false
		}
	}
	return true
}

func readTrailingHeaders(br *bufio.Reader) (map[string]string, error) {
	headers := map[string]string{}
	for {
		line, err := readCRLFLine(br)
		if err != nil {
			return nil, err
		}
		if line == "" {
			return headers, nil
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("malformed trailer header")
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if !validHeaderName(name) {
			return nil, fmt.Errorf("malformed trailer header")
		}
		if _, exists := headers[name]; exists {
			return nil, fmt.Errorf("duplicate trailer header")
		}
		headers[name] = strings.TrimSpace(value)
	}
}

func verifyTrailerSignature(trailers map[string]string, signingKey []byte, amzDate, scope, previous string) error {
	signature, ok := trailers["x-amz-trailer-signature"]
	if !ok || len(signature) != sha256.Size*2 || !isHexString(signature) {
		return fmt.Errorf("missing or malformed trailer signature")
	}
	names := make([]string, 0, len(trailers))
	for name := range trailers {
		if name != "x-amz-trailer-signature" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return fmt.Errorf("missing trailing headers")
	}
	sort.Strings(names)
	canonical := strings.Builder{}
	for _, name := range names {
		canonical.WriteString(name)
		canonical.WriteByte(':')
		canonical.WriteString(trailers[name])
		canonical.WriteByte('\n')
	}
	digest := sha256.Sum256([]byte(canonical.String()))
	stringToSign := "AWS4-HMAC-SHA256-TRAILER\n" + amzDate + "\n" + scope + "\n" + previous + "\n" + hex.EncodeToString(digest[:])
	expected := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	if !hmac.Equal([]byte(strings.ToLower(signature)), []byte(expected)) {
		return fmt.Errorf("trailer signature mismatch")
	}
	return nil
}

func verifyStreamingChunk(br *bufio.Reader, signingKey []byte, amzDate, scope, previous string) (int64, string, error) {
	headerLine, err := readCRLFLine(br)
	if err != nil {
		return 0, "", err
	}
	size, signature, err := parseStreamingChunkHeader(headerLine)
	if err != nil {
		return 0, "", err
	}
	hash := sha256.New()
	if size > 0 {
		if _, err := io.CopyN(hash, br, size); err != nil {
			return 0, "", fmt.Errorf("truncated streaming chunk")
		}
		if err := readCRLF(br); err != nil {
			return 0, "", err
		}
	}
	if err := verifyStreamingChunkDigest(hash.Sum(nil), signingKey, amzDate, scope, previous, signature); err != nil {
		return 0, "", err
	}
	return size, signature, nil
}

func verifyStreamingTerminator(br *bufio.Reader, trailer bool, signingKey []byte, amzDate, scope, previous string) error {
	if trailer {
		trailers, err := readTrailingHeaders(br)
		if err != nil {
			return err
		}
		return verifyTrailerSignature(trailers, signingKey, amzDate, scope, previous)
	}
	line, err := readCRLFLine(br)
	if err != nil {
		return err
	}
	if line != "" {
		return fmt.Errorf("unexpected data after final chunk")
	}
	if _, err := br.ReadByte(); err != io.EOF {
		return fmt.Errorf("unexpected data after final chunk")
	}
	return nil
}

func verifyStreamingChunksReader(r io.Reader, signingKey []byte, amzDate, scope, seedSignature string, trailer bool) error {
	br := bufio.NewReaderSize(r, 8192)
	previous := seedSignature
	for {
		size, signature, err := verifyStreamingChunk(br, signingKey, amzDate, scope, previous)
		if err != nil {
			return err
		}
		previous = signature
		if size == 0 {
			return verifyStreamingTerminator(br, trailer, signingKey, amzDate, scope, previous)
		}
	}
}

func verifyStreamingChunks(body []byte, signingKey []byte, amzDate, scope, seedSignature string, trailer bool) error {
	return verifyStreamingChunksReader(bytes.NewReader(body), signingKey, amzDate, scope, seedSignature, trailer)
}

func parseAWSChunkedSize(headerLine string) (int64, error) {
	sizePart, _, _ := strings.Cut(headerLine, ";")
	if !isHexString(sizePart) {
		return 0, fmt.Errorf("invalid aws-chunked size")
	}
	size, err := strconv.ParseInt(sizePart, 16, 64)
	if err != nil || size < 0 {
		return 0, fmt.Errorf("invalid aws-chunked size")
	}
	return size, nil
}

func consumeChunkedTrailer(br *bufio.Reader) error {
	for {
		line, err := readCRLFLine(br)
		if err != nil {
			return fmt.Errorf("malformed aws-chunked trailer")
		}
		if line == "" {
			if _, err := br.ReadByte(); err != io.EOF {
				return fmt.Errorf("unexpected data after aws-chunked body")
			}
			return nil
		}
		if _, _, ok := strings.Cut(line, ":"); !ok {
			return fmt.Errorf("malformed aws-chunked trailer")
		}
	}
}

func decodeAWSChunkedReader(r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 8192)
	for {
		headerLine, err := readCRLFLine(br)
		if err != nil {
			return fmt.Errorf("malformed aws-chunked body")
		}
		size, err := parseAWSChunkedSize(headerLine)
		if err != nil {
			return err
		}
		if size == 0 {
			return consumeChunkedTrailer(br)
		}
		if _, err := io.CopyN(w, br, size); err != nil {
			return fmt.Errorf("truncated aws-chunked chunk")
		}
		if err := readCRLF(br); err != nil {
			return err
		}
	}
}
