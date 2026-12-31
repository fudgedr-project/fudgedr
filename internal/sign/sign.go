package sign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
)

const EnvelopeSchema = "fudge/v1"

// Envelope wraps a signed JSON record. The signature covers the domain and exact record bytes.
type Envelope struct {
	Schema    string          `json:"schema"`
	Domain    string          `json:"domain"`
	Record    json.RawMessage `json:"record"`
	Signature string          `json:"signature"`
}

// ParsePublicKey parses a base64-encoded raw 32-byte Ed25519 public key.
func ParsePublicKey(encoded string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, fmt.Errorf("empty public key")
	}
	raw, err := decodeBase64(trimmed)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePrivateKey parses a base64 Ed25519 seed (32 bytes), private key (64 bytes), or PEM PKCS#8 key.
func ParsePrivateKey(encoded string) (ed25519.PrivateKey, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, fmt.Errorf("empty private key")
	}
	if strings.Contains(trimmed, "BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, fmt.Errorf("invalid PEM private key")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
		}
		key, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PEM key is not Ed25519")
		}
		return key, nil
	}
	raw, err := decodeBase64(trimmed)
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		derived := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
		if !bytes.Equal(raw[ed25519.SeedSize:], derived[ed25519.SeedSize:]) {
			return nil, fmt.Errorf("invalid Ed25519 private key: public half does not match seed")
		}
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("private key must be 32 or 64 bytes, got %d", len(raw))
	}
}

func decodeBase64(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	encodings := []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	}
	var lastErr error
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(value)
		if err == nil {
			return decoded, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// GenerateKeyPair returns base64 public key and base64 32-byte seed private key.
func GenerateKeyPair() (string, string, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", "", err
	}
	seed := privateKey.Seed()
	return base64.StdEncoding.EncodeToString(publicKey), base64.StdEncoding.EncodeToString(seed), nil
}

// PublicKeyBase64 returns the base64 raw public key for a private key.
func PublicKeyBase64(privateKey ed25519.PrivateKey) string {
	publicKey := privateKey.Public().(ed25519.PublicKey)
	return base64.StdEncoding.EncodeToString(publicKey)
}

// SignEnvelope marshals record, signs domain and exact record bytes, and returns envelope JSON.
func SignEnvelope(privateKey ed25519.PrivateKey, domain string, record any) ([]byte, error) {
	if err := validateDomain(domain); err != nil {
		return nil, err
	}
	recordBytes, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("marshal record: %w", err)
	}
	signature := ed25519.Sign(privateKey, signingPayload(domain, recordBytes))
	envelope := Envelope{
		Schema:    EnvelopeSchema,
		Domain:    domain,
		Record:    recordBytes,
		Signature: base64.StdEncoding.EncodeToString(signature),
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("marshal envelope: %w", err)
	}
	return append(data, '\n'), nil
}

func validateDomain(domain string) error {
	if strings.TrimSpace(domain) == "" {
		return fmt.Errorf("signature domain is required")
	}
	if strings.ContainsAny(domain, "\x00\r\n") {
		return fmt.Errorf("signature domain contains control characters")
	}
	return nil
}

func signingPayload(domain string, record []byte) []byte {
	payload := make([]byte, 0, len(domain)+1+len(record))
	payload = append(payload, domain...)
	payload = append(payload, 0)
	payload = append(payload, record...)
	return payload
}

// VerifyEnvelope checks the envelope schema, domain, and Ed25519 signature over domain and record bytes.
func VerifyEnvelope(publicKey ed25519.PublicKey, domain string, data []byte) (json.RawMessage, error) {
	return VerifyEnvelopeWithKeys([]ed25519.PublicKey{publicKey}, domain, data)
}

// VerifyEnvelopeWithKeys verifies the envelope against any of the trusted public keys.
// An empty key set fails closed. Malformed envelopes and signature failures are wrapped
// with ErrMalformedEnvelope and ErrSignatureVerification respectively.
func VerifyEnvelopeWithKeys(publicKeys []ed25519.PublicKey, domain string, data []byte) (json.RawMessage, error) {
	if err := validateDomain(domain); err != nil {
		return nil, err
	}
	keys := make([]ed25519.PublicKey, 0, len(publicKeys))
	for _, key := range publicKeys {
		if len(key) == ed25519.PublicKeySize {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no trusted public keys configured", ErrSignatureVerification)
	}
	var envelope Envelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return nil, fmt.Errorf("%w: parse envelope: %v", ErrMalformedEnvelope, err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("%w: trailing data after envelope", ErrMalformedEnvelope)
		}
		return nil, fmt.Errorf("%w: trailing data after envelope: %v", ErrMalformedEnvelope, err)
	}
	if envelope.Schema != EnvelopeSchema {
		return nil, fmt.Errorf("%w: unsupported envelope schema %q", ErrMalformedEnvelope, envelope.Schema)
	}
	if envelope.Domain != domain {
		return nil, fmt.Errorf("%w: envelope domain %q does not match expected %q", ErrMalformedEnvelope, envelope.Domain, domain)
	}
	if len(envelope.Record) == 0 {
		return nil, fmt.Errorf("%w: envelope has no record", ErrMalformedEnvelope)
	}
	signature, err := base64.StdEncoding.DecodeString(envelope.Signature)
	if err != nil {
		return nil, fmt.Errorf("%w: decode signature: %v", ErrMalformedEnvelope, err)
	}
	if len(signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: invalid signature length %d", ErrMalformedEnvelope, len(signature))
	}
	payload := signingPayload(domain, envelope.Record)
	for _, key := range keys {
		if ed25519.Verify(key, payload, signature) {
			return envelope.Record, nil
		}
	}
	return nil, ErrSignatureVerification
}

var (
	ErrSignatureVerification = errors.New("signature verification failed")
	ErrMalformedEnvelope     = errors.New("malformed envelope")
)

var (
	secretRegistryMu   sync.RWMutex
	secretRegistry     = map[string]struct{}{}
	weakSecretRegistry = map[string]struct{}{}
)

// SecretRegistrySnapshot is an immutable copy of the process-wide secret registries.
type SecretRegistrySnapshot struct {
	values map[string]struct{}
	weak   map[string]struct{}
}

// SnapshotSecretRegistry captures the secret registries for test isolation.
func SnapshotSecretRegistry() SecretRegistrySnapshot {
	secretRegistryMu.RLock()
	defer secretRegistryMu.RUnlock()
	return SecretRegistrySnapshot{
		values: cloneSecretSet(secretRegistry),
		weak:   cloneSecretSet(weakSecretRegistry),
	}
}

// RestoreSecretRegistry replaces the secret registries with a previous snapshot.
func RestoreSecretRegistry(snapshot SecretRegistrySnapshot) {
	secretRegistryMu.Lock()
	defer secretRegistryMu.Unlock()
	secretRegistry = cloneSecretSet(snapshot.values)
	weakSecretRegistry = cloneSecretSet(snapshot.weak)
}

func cloneSecretSet(source map[string]struct{}) map[string]struct{} {
	cloned := make(map[string]struct{}, len(source))
	for value := range source {
		cloned[value] = struct{}{}
	}
	return cloned
}

// RegisterSecrets adds secret values to the process-wide redaction registry.
// Values shorter than 4 bytes are recorded only as weak secrets and are not
// globally redacted; 4-7 byte values are redacted and also recorded as weak so
// doctor can warn about them.
func RegisterSecrets(values []string) {
	secretRegistryMu.Lock()
	defer secretRegistryMu.Unlock()
	for _, value := range values {
		if value == "" {
			continue
		}
		if len(value) < 4 {
			weakSecretRegistry[value] = struct{}{}
			continue
		}
		secretRegistry[value] = struct{}{}
		if len(value) < 8 {
			weakSecretRegistry[value] = struct{}{}
		}
	}
}

// WeakSecrets returns registered secret values shorter than 8 bytes.
func WeakSecrets() []string {
	secretRegistryMu.RLock()
	defer secretRegistryMu.RUnlock()
	values := make([]string, 0, len(weakSecretRegistry))
	for value := range weakSecretRegistry {
		values = append(values, value)
	}
	sort.Strings(values)
	return values
}

// RedactionValuesFromEnv returns secret-like values present in the process environment.
func RedactionValuesFromEnv() []string {
	values := []string{}
	for _, entry := range os.Environ() {
		index := strings.IndexByte(entry, '=')
		if index <= 0 {
			continue
		}
		name, value := entry[:index], entry[index+1:]
		if value == "" || !IsSecretEnvironmentName(name) {
			continue
		}
		values = append(values, value)
	}
	return values
}

// IsSecretEnvironmentName reports whether an environment variable name denotes a secret.
func IsSecretEnvironmentName(name string) bool {
	upper := strings.ToUpper(name)
	tokens := strings.FieldsFunc(upper, func(r rune) bool {
		return !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
	})
	if hasSecretWordToken(tokens) || hasSecretTokenCombination(tokens) {
		return true
	}
	return strings.HasPrefix(upper, "FUDGE_S3_") && (hasToken(tokens, "KEY") || hasToken(tokens, "SECRET"))
}

func hasSecretWordToken(tokens []string) bool {
	for _, token := range tokens {
		if token == "TOKEN" {
			return true
		}
		for _, suffix := range []string{"PASSWORD", "SECRET", "CREDENTIAL"} {
			if strings.HasSuffix(token, suffix) {
				return true
			}
		}
	}
	return false
}

func hasSecretTokenCombination(tokens []string) bool {
	if hasToken(tokens, "PRIVATE") && hasToken(tokens, "KEY") {
		return true
	}
	if hasToken(tokens, "API") && hasToken(tokens, "KEY") {
		return true
	}
	if hasToken(tokens, "ACCESS") && hasToken(tokens, "KEY") {
		return true
	}
	return hasToken(tokens, "PING") && (hasToken(tokens, "KEY") || hasToken(tokens, "URL"))
}

func hasToken(tokens []string, wanted string) bool {
	for _, token := range tokens {
		if token == wanted {
			return true
		}
	}
	return false
}

func redactionValues(explicit []string) []string {
	seen := map[string]struct{}{}
	values := []string{}
	add := func(value string) {
		for _, variant := range redactionVariants(value) {
			if _, ok := seen[variant]; ok {
				continue
			}
			seen[variant] = struct{}{}
			values = append(values, variant)
		}
	}
	secretRegistryMu.RLock()
	for value := range secretRegistry {
		add(value)
	}
	secretRegistryMu.RUnlock()
	for _, value := range explicit {
		add(value)
	}
	sort.Slice(values, func(i, j int) bool {
		if len(values[i]) != len(values[j]) {
			return len(values[i]) > len(values[j])
		}
		return values[i] < values[j]
	})
	return values
}

func redactionVariants(value string) []string {
	if len(value) < 4 {
		return nil
	}
	seen := map[string]struct{}{}
	variants := []string{}
	addVariant := func(candidate string) {
		if len(candidate) < 4 {
			return
		}
		if _, ok := seen[candidate]; ok {
			return
		}
		seen[candidate] = struct{}{}
		variants = append(variants, candidate)
	}
	addVariant(value)
	trimmed := strings.TrimSpace(value)
	addVariant(trimmed)
	if strings.ContainsAny(value, "\r\n") {
		for _, line := range strings.Split(value, "\n") {
			if isPEMDelimiterLine(line) {
				continue
			}
			addVariant(strings.TrimSpace(line))
		}
	}
	for _, encoded := range []string{url.QueryEscape(value), url.PathEscape(value)} {
		addVariant(encoded)
		addVariant(lowercasePercentEscapes(encoded))
		addVariant(strings.ToLower(encoded))
	}
	singleQuoted := "'" + value + "'"
	addVariant(singleQuoted)
	if strings.Contains(value, "'") {
		for _, escaped := range []string{strings.ReplaceAll(value, "'", `'"'"'`), strings.ReplaceAll(value, "'", `'\''`)} {
			addVariant(escaped)
			addVariant("'" + escaped + "'")
		}
	}
	for _, escapeHTML := range []bool{true, false} {
		var builder strings.Builder
		encoder := json.NewEncoder(&builder)
		encoder.SetEscapeHTML(escapeHTML)
		if err := encoder.Encode(value); err != nil {
			continue
		}
		encoded := strings.TrimSpace(builder.String())
		encoded = strings.TrimSuffix(strings.TrimPrefix(encoded, `"`), `"`)
		addVariant(encoded)
	}
	return variants
}

func isPEMDelimiterLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "-----BEGIN ") && !strings.HasPrefix(trimmed, "-----END ") {
		return false
	}
	return strings.HasSuffix(trimmed, "-----")
}

func lowercasePercentEscapes(encoded string) string {
	if !strings.Contains(encoded, "%") {
		return encoded
	}
	normalized := []byte(encoded)
	for index := 0; index+2 < len(normalized); index++ {
		if normalized[index] != '%' || !isHexDigit(normalized[index+1]) || !isHexDigit(normalized[index+2]) {
			continue
		}
		for offset := 1; offset <= 2; offset++ {
			if normalized[index+offset] >= 'A' && normalized[index+offset] <= 'F' {
				normalized[index+offset] += 'a' - 'A'
			}
		}
		index += 2
	}
	return string(normalized)
}

func isHexDigit(value byte) bool {
	return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f') || (value >= 'A' && value <= 'F')
}

// Redact replaces every secret value in input with [REDACTED].
func Redact(input string, secretValues []string) string {
	if input == "" {
		return input
	}
	output := input
	for _, secret := range redactionValues(secretValues) {
		output = strings.ReplaceAll(output, secret, "[REDACTED]")
	}
	return output
}

// RedactDefault replaces registered secret values in input with [REDACTED].
func RedactDefault(input string) string {
	return Redact(input, nil)
}

// MaxRedactingLineBytes bounds buffered partial lines in RedactingWriter.
const MaxRedactingLineBytes = 64 * 1024

const redactionTruncationSuffix = "...[truncated]"

// RedactingWriter buffers partial lines and redacts registered secrets before writing.
type RedactingWriter struct {
	mu         sync.Mutex
	writer     io.Writer
	pending    []byte
	discarding bool
}

// NewRedactingWriter wraps writer with line-buffered secret redaction.
func NewRedactingWriter(writer io.Writer) *RedactingWriter {
	return &RedactingWriter{writer: writer}
}

// Write buffers data until complete lines are available and writes them redacted.
// Lines exceeding MaxRedactingLineBytes are withheld and replaced by a truncation
// marker; the remainder of that line is discarded so memory stays bounded and a
// secret spanning the truncation boundary can never leak a partial prefix.
func (w *RedactingWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	total := len(data)
	limit := MaxRedactingLineBytes
	for len(data) > 0 {
		consumed, err := w.consumeLocked(data, limit)
		if err != nil {
			return 0, err
		}
		if consumed == 0 {
			return total, nil
		}
		data = data[consumed:]
	}
	return total, nil
}

func (w *RedactingWriter) consumeLocked(data []byte, limit int) (int, error) {
	if w.discarding {
		return w.skipDiscarded(data)
	}
	index := bytes.IndexByte(data, '\n')
	if index >= 0 && len(w.pending)+index+1 <= limit {
		w.pending = append(w.pending, data[:index+1]...)
		if err := w.emitPendingLocked(true); err != nil {
			return 0, err
		}
		return index + 1, nil
	}
	return w.consumePartialLocked(data, limit)
}

func (w *RedactingWriter) skipDiscarded(data []byte) (int, error) {
	index := bytes.IndexByte(data, '\n')
	if index < 0 {
		return 0, nil
	}
	w.discarding = false
	return index + 1, nil
}

func (w *RedactingWriter) consumePartialLocked(data []byte, limit int) (int, error) {
	room := limit + 1 - len(w.pending)
	if room > len(data) {
		room = len(data)
	}
	appendedNewline := room > 0 && data[room-1] == '\n'
	w.pending = append(w.pending, data[:room]...)
	if len(w.pending) <= limit {
		return room, nil
	}
	if err := w.emitTruncatedLocked(); err != nil {
		return 0, err
	}
	if !appendedNewline {
		w.discarding = true
	}
	return room, nil
}

func (w *RedactingWriter) emitPendingLocked(withNewline bool) error {
	if len(w.pending) == 0 {
		return nil
	}
	if len(w.pending) > MaxRedactingLineBytes {
		return w.emitTruncatedLocked()
	}
	line := RedactDefault(string(w.pending))
	w.pending = nil
	line = strings.TrimSuffix(line, "\n")
	line = truncateLine(line, withNewline)
	_, err := io.WriteString(w.writer, line)
	return err
}

func (w *RedactingWriter) emitTruncatedLocked() error {
	w.pending = nil
	_, err := io.WriteString(w.writer, redactionTruncationSuffix+"\n")
	return err
}

func truncateLine(line string, withNewline bool) string {
	limit := MaxRedactingLineBytes
	if withNewline {
		if len(line)+1 <= limit {
			return line + "\n"
		}
		suffix := "\n" + redactionTruncationSuffix + "\n"
		return truncateUTF8(line, limit-len(suffix)) + suffix
	}
	if len(line) <= limit {
		return line
	}
	return truncateUTF8(line, limit)
}

func truncateUTF8(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(value) <= limit {
		return value
	}
	cut := limit
	for cut > 0 && (value[cut]&0xC0) == 0x80 {
		cut--
	}
	return value[:cut]
}

// Flush writes any buffered partial line redacted.
func (w *RedactingWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.discarding = false
	if len(w.pending) == 0 {
		return nil
	}
	if len(w.pending) > MaxRedactingLineBytes {
		return w.emitTruncatedLocked()
	}
	return w.emitPendingLocked(false)
}

// BoundedRedact redacts and truncates input to at most limit bytes (preserving valid UTF-8 boundaries).
func BoundedRedact(input string, secretValues []string, limit int) string {
	redacted := Redact(input, secretValues)
	if limit <= 0 || len(redacted) <= limit {
		return redacted
	}
	suffix := "\n" + redactionTruncationSuffix
	if len(suffix) >= limit {
		return suffix[:limit]
	}
	return truncateUTF8(redacted, limit-len(suffix)) + suffix
}

// SubprocessEnvironment builds a minimal environment from explicit names and non-secret prefixes.
func SubprocessEnvironment(names, prefixes []string) []string {
	selected := map[string]string{}
	add := func(name string) {
		if _, ok := selected[name]; ok {
			return
		}
		if value, ok := os.LookupEnv(name); ok && value != "" {
			selected[name] = value
		}
	}
	for _, name := range names {
		add(name)
	}
	for _, entry := range os.Environ() {
		name := entry
		if index := strings.IndexByte(entry, '='); index >= 0 {
			name = entry[:index]
		}
		for _, prefix := range prefixes {
			if prefix != "" && strings.HasPrefix(name, prefix) {
				add(name)
				break
			}
		}
	}
	keys := make([]string, 0, len(selected))
	for name := range selected {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, name := range keys {
		env = append(env, name+"="+selected[name])
	}
	return env
}
