package sign_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// Spec: STO-007, TST-001
func TestSignVerifyAndTamper(t *testing.T) {
	t.Parallel()
	publicB64, privateB64, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := sign.ParsePublicKey(publicB64)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := sign.ParsePrivateKey(privateB64)
	if err != nil {
		t.Fatal(err)
	}
	record := map[string]any{"run_id": "20260101T000000Z-abcdef", "status": "committed"}
	envelope, err := sign.SignEnvelope(privateKey, "run_record", record)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sign.VerifyEnvelope(publicKey, "run_record", envelope)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !strings.Contains(string(raw), "committed") {
		t.Fatalf("unexpected record %s", raw)
	}
	if _, err := sign.VerifyEnvelope(publicKey, "drill_marker:offline", envelope); err == nil {
		t.Fatal("expected domain mismatch rejection")
	}
	tampered := strings.Replace(string(envelope), "committed", "failed", 1)
	if _, err := sign.VerifyEnvelope(publicKey, "run_record", []byte(tampered)); err == nil {
		t.Fatal("expected tamper verification failure")
	}
}

// Spec: CFG-018, STO-018
func TestParsePrivateKeyRejectsMismatched64ByteKey(t *testing.T) {
	t.Parallel()
	_, privateB64, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base64.StdEncoding.DecodeString(privateB64)
	if err != nil {
		t.Fatal(err)
	}
	key, err := sign.ParsePrivateKey(privateB64)
	if err != nil {
		t.Fatal(err)
	}
	raw := append(append([]byte{}, seed...), key[32:]...)
	if _, err := sign.ParsePrivateKey(base64.StdEncoding.EncodeToString(raw)); err != nil {
		t.Fatalf("valid 64-byte key rejected: %v", err)
	}
	raw[len(raw)-1] ^= 0xff
	if _, err := sign.ParsePrivateKey(base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("64-byte key with mismatched public half accepted")
	}
}

// Spec: STO-021
func TestRedactingWriterBoundsLongLinesAndRedacts(t *testing.T) {
	t.Parallel()
	canary := "bounded-writer-canary-55ee"
	sign.RegisterSecrets([]string{canary})
	var output bytes.Buffer
	writer := sign.NewRedactingWriter(&output)
	long := strings.Repeat("a", sign.MaxRedactingLineBytes+16384) + canary + strings.Repeat("b", 1024)
	if _, err := writer.Write([]byte(long)); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("\nnext " + canary + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	if strings.Contains(text, canary) {
		t.Fatalf("secret leaked from bounded writer")
	}
	if !strings.Contains(text, "...[truncated]") {
		t.Fatalf("long line was not truncated")
	}
	for _, line := range strings.Split(text, "\n") {
		if len(line) > sign.MaxRedactingLineBytes {
			t.Fatalf("bounded writer line too large: %d", len(line))
		}
	}
	if !strings.Contains(text, "next [REDACTED]") {
		t.Fatalf("line after truncated line lost or unredacted: %q", text[len(text)-100:])
	}
}

// Spec: STO-021
func TestRedactingWriterWithholdsSecretSpanningTruncationBoundary(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})
	secret := strings.Repeat("S3cr3t-", 2048)
	sign.RegisterSecrets([]string{secret})
	var output bytes.Buffer
	writer := sign.NewRedactingWriter(&output)
	line := strings.Repeat("a", sign.MaxRedactingLineBytes-128) + secret + strings.Repeat("b", 512)
	for offset := 0; offset < len(line); offset += 4096 {
		end := offset + 4096
		if end > len(line) {
			end = len(line)
		}
		if _, err := writer.Write([]byte(line[offset:end])); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := writer.Write([]byte("\nnext-line\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	if strings.Contains(text, "S3cr3t-") || strings.Contains(text, secret[:64]) {
		t.Fatalf("secret prefix leaked across truncation boundary")
	}
	if !strings.Contains(text, "...[truncated]") {
		t.Fatalf("overlong line missing truncation marker: %q", text)
	}
	if !strings.Contains(text, "next-line") {
		t.Fatalf("line after withheld line was lost: %q", text)
	}
	for _, emitted := range strings.Split(text, "\n") {
		if len(emitted) > sign.MaxRedactingLineBytes {
			t.Fatalf("bounded writer line too large: %d", len(emitted))
		}
	}
}

// Spec: STO-021
func TestRedactingWriterKeepsLineAfterExactBoundaryOverlongLine(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	writer := sign.NewRedactingWriter(&output)
	limit := sign.MaxRedactingLineBytes + 8192
	line := strings.Repeat("a", limit) + "\nnext-line\n"
	if _, err := writer.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	if !strings.Contains(text, "next-line") {
		t.Fatalf("line after exact boundary overlong line was lost: %q", text[len(text)-100:])
	}
	for _, emitted := range strings.Split(text, "\n") {
		if len(emitted) > sign.MaxRedactingLineBytes {
			t.Fatalf("bounded writer line too large: %d", len(emitted))
		}
	}
}

func TestRedactingWriterPreservesSingleNewline(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	writer := sign.NewRedactingWriter(&output)
	if _, err := writer.Write([]byte("line-one\nline-two\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := output.String(); got != "line-one\nline-two\n" {
		t.Fatalf("redacting writer output = %q, want single newlines", got)
	}
}

// Spec: STO-021, TST-013
func TestRedactionAndBounds(t *testing.T) {
	t.Parallel()
	redacted := sign.Redact("token=super-secret-value", []string{"super-secret-value"})
	if strings.Contains(redacted, "super-secret-value") || !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("redaction failed: %s", redacted)
	}
	bounded := sign.BoundedRedact(strings.Repeat("a", 10000), nil, 100)
	if len(bounded) > 100 {
		t.Fatalf("bounded output too long: %d", len(bounded))
	}
	if !strings.Contains(bounded, "...[truncated]") {
		t.Fatalf("bounded output missing truncation marker: %q", bounded)
	}
}

func TestRegisterSecretsLongestFirstAndURLForms(t *testing.T) {
	t.Parallel()
	short := "abc"
	sign.RegisterSecrets([]string{short})
	if got := sign.RedactDefault("abc"); got != "abc" {
		t.Fatalf("short value should not be registered: %q", got)
	}
	canary := "canary-sign-9f3a2b7c"
	sign.RegisterSecrets([]string{canary})
	if got := sign.RedactDefault("x " + canary + " y"); strings.Contains(got, canary) {
		t.Fatalf("canary not redacted: %q", got)
	}
	encoded := url.QueryEscape(canary + "+/=")
	sign.RegisterSecrets([]string{canary + "+/="})
	if got := sign.RedactDefault("q=" + encoded); strings.Contains(got, url.QueryEscape(canary)) {
		t.Fatalf("url-encoded form not redacted: %q", got)
	}
	longer := "longer-secret-value-123"
	shorter := "secret-value"
	sign.RegisterSecrets([]string{shorter, longer})
	got := sign.RedactDefault("value=" + longer)
	if strings.Contains(got, shorter) || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("longest-first redaction failed: %q", got)
	}
}

func TestRedactionConcurrentRegistry(t *testing.T) {
	t.Parallel()
	const workers = 16
	var waitGroup sync.WaitGroup
	errorsFound := make(chan error, workers)
	for index := range workers {
		waitGroup.Add(1)
		go func(worker int) {
			defer waitGroup.Done()
			canary := fmt.Sprintf("parallel-canary-%02d-9f3a2b7c", worker)
			sign.RegisterSecrets([]string{canary})
			for range 25 {
				redacted := sign.RedactDefault("log line with " + canary + " inside")
				if strings.Contains(redacted, canary) {
					errorsFound <- fmt.Errorf("canary leaked: %s", redacted)
					return
				}
			}
		}(index)
	}
	waitGroup.Wait()
	close(errorsFound)
	for err := range errorsFound {
		t.Fatal(err)
	}
}

func TestRedactionValuesFromEnv(t *testing.T) {
	canary := "env-secret-canary-77aa"
	t.Setenv("FUDGE_SIGNING_PRIVATE_KEY", canary)
	t.Setenv("HEALTHCHECKS_API_KEY", "health-canary-88bb")
	t.Setenv("HEALTHCHECKS_PING_URL_BACKUP", "https://hc-ping.com/ping-canary-99cc/backup")
	t.Setenv("ORDINARY_SETTING", "not-a-secret-value")
	t.Setenv("TOKENIZERS_PARALLELISM", "false")
	t.Setenv("AWS_DEFAULT_REGION", "us-east-1")
	values := sign.RedactionValuesFromEnv()
	joined := strings.Join(values, "\n")
	if !strings.Contains(joined, canary) || !strings.Contains(joined, "health-canary-88bb") || !strings.Contains(joined, "ping-canary-99cc") {
		t.Fatalf("secret env values missing: %v", values)
	}
	if strings.Contains(joined, "not-a-secret-value") || strings.Contains(joined, "us-east-1") || strings.Contains(joined, "false") {
		t.Fatalf("non-secret env value treated as secret: %v", values)
	}
}

// Spec: STO-021
func TestRedactingWriterRedactsMultilinePEMSecret(t *testing.T) {
	t.Parallel()
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	encodedPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	sign.RegisterSecrets([]string{encodedPEM})
	var output bytes.Buffer
	writer := sign.NewRedactingWriter(&output)
	stream := "connecting\n" + encodedPEM + "done\n"
	for offset := 0; offset < len(stream); offset += 11 {
		end := offset + 11
		if end > len(stream) {
			end = len(stream)
		}
		if _, err := writer.Write([]byte(stream[offset:end])); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	for _, line := range strings.Split(strings.TrimSpace(encodedPEM), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "-----BEGIN ") || strings.HasPrefix(trimmed, "-----END ") {
			continue
		}
		if strings.Contains(text, line) {
			t.Fatalf("PEM secret body line leaked: %q", line)
		}
	}
	beginDelimiter := "-----BEGIN " + "PRIVATE KEY-----"
	endDelimiter := "-----END " + "PRIVATE KEY-----"
	if !strings.Contains(text, beginDelimiter) || !strings.Contains(text, endDelimiter) {
		t.Fatalf("PEM delimiter lines should not be globally redacted:\n%s", text)
	}
	if strings.Count(text, "[REDACTED]") < 1 {
		t.Fatalf("PEM secret body was not redacted:\n%s", text)
	}
	if full := sign.RedactDefault(encodedPEM); full != "[REDACTED]" {
		t.Fatalf("full PEM value was not redacted: %q", full)
	}
	if header := sign.RedactDefault(beginDelimiter); header != beginDelimiter {
		t.Fatalf("generic PEM delimiter line was globally redacted: %q", header)
	}
	if !strings.Contains(text, "connecting") || !strings.Contains(text, "done") {
		t.Fatalf("non-secret lines lost:\n%s", text)
	}
}

// Spec: STO-007
func TestVerifyEnvelopeRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	t.Parallel()
	publicB64, privateB64, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := sign.ParsePublicKey(publicB64)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := sign.ParsePrivateKey(privateB64)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := sign.SignEnvelope(privateKey, "run_record", map[string]any{"run_id": "run-1"})
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(envelope, &parsed); err != nil {
		t.Fatal(err)
	}
	parsed["extra"] = true
	withUnknown, err := json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sign.VerifyEnvelope(publicKey, "run_record", withUnknown); err == nil {
		t.Fatal("envelope with unknown field accepted")
	}
	trailing := append(append([]byte{}, envelope...), []byte("{}")...)
	if _, err := sign.VerifyEnvelope(publicKey, "run_record", trailing); err == nil {
		t.Fatal("envelope with trailing data accepted")
	}
}

// Spec: STO-021
func TestRedactionShellQuotedVariants(t *testing.T) {
	t.Parallel()
	secret := "pa'ss-secret-canary"
	sign.RegisterSecrets([]string{secret})
	for _, variant := range []string{
		"pa'\"'\"'ss-secret-canary",
		"'pa'\"'\"'ss-secret-canary'",
		`pa'\''ss-secret-canary`,
		`'pa'\''ss-secret-canary'`,
	} {
		if redacted := sign.RedactDefault("value=" + variant); strings.Contains(redacted, variant) {
			t.Fatalf("shell-quoted secret variant %q not redacted: %q", variant, redacted)
		}
	}
	simple := "simple-secret-canary"
	sign.RegisterSecrets([]string{simple})
	if redacted := sign.RedactDefault("value='" + simple + "'"); strings.Contains(redacted, "'"+simple+"'") {
		t.Fatalf("single-quoted secret not redacted: %q", redacted)
	}
}

func TestRedactionLowercasePercentEncodedVariants(t *testing.T) {
	t.Parallel()
	secret := "MixedCase+Secret/Value=9f"
	sign.RegisterSecrets([]string{secret})
	queryEncoded := url.QueryEscape(secret)
	pathEncoded := url.PathEscape(secret)
	for _, encoded := range []string{queryEncoded, pathEncoded} {
		lowercaseEscapes := strings.ReplaceAll(encoded, "%2B", "%2b")
		lowercaseEscapes = strings.ReplaceAll(lowercaseEscapes, "%2F", "%2f")
		lowercaseEscapes = strings.ReplaceAll(lowercaseEscapes, "%3D", "%3d")
		redacted := sign.RedactDefault("value=" + lowercaseEscapes)
		if strings.Contains(redacted, lowercaseEscapes) || !strings.Contains(redacted, "[REDACTED]") {
			t.Fatalf("lowercase percent-encoded form not redacted: %q -> %q", encoded, redacted)
		}
	}
	var output bytes.Buffer
	writer := sign.NewRedactingWriter(&output)
	lowerQuery := strings.ToLower(queryEncoded)
	if _, err := writer.Write([]byte("query=" + lowerQuery + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), lowerQuery) {
		t.Fatalf("RedactingWriter leaked lowercase encoded secret: %q", output.String())
	}
}
