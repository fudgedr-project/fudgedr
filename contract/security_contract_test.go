package contract

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3gw"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

type reviewSecurityUpstream struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (u *reviewSecurityUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		u.objects[r.URL.Path] = data
		w.Header().Set("ETag", `"review-etag"`)
		w.WriteHeader(http.StatusOK)
	case http.MethodHead, http.MethodGet:
		data, ok := u.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("ETag", `"review-etag"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

func reviewSecurityWriteScript(t *testing.T, directory, name, body string) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func reviewSecuritySignRequest(req *http.Request, now time.Time, payloadHash, accessKey, secret string, signedHeaderNames []string) {
	amzDate := now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	scope := date + "/us-east-1/s3/aws4_request"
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
				values[index] = strings.Join(strings.Fields(values[index]), " ")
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
		req.Method, uri, req.URL.RawQuery, canonicalHeaders.String(), signedHeaders, payloadHash,
	}, "\n")
	requestHash := sha256.Sum256([]byte(canonical))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])
	signingKey := reviewSecuritySigningKey(secret, date)
	mac := hmac.New(sha256.New, signingKey)
	_, _ = mac.Write([]byte(stringToSign))
	signature := hex.EncodeToString(mac.Sum(nil))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
}

func reviewSecuritySigningKey(secret, date string) []byte {
	dateKey := hmacSHA256Bytes([]byte("AWS4"+secret), date)
	regionKey := hmacSHA256Bytes(dateKey, "us-east-1")
	serviceKey := hmacSHA256Bytes(regionKey, "s3")
	return hmacSHA256Bytes(serviceKey, "aws4_request")
}

func hmacSHA256Bytes(key []byte, value string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(value))
	return mac.Sum(nil)
}

func TestReviewSecurityGatewayRejectsUnsignedSecurityHeaders(t *testing.T) {
	t.Parallel()
	upstream := &reviewSecurityUpstream{objects: map[string][]byte{}}
	upstreamServer := httptest.NewServer(upstream)
	t.Cleanup(upstreamServer.Close)
	gateway, err := s3gw.New(context.Background(), s3gw.Config{
		ListenAddr:       "127.0.0.1:0",
		AdminListenAddr:  "127.0.0.1:0",
		UpstreamEndpoint: upstreamServer.URL, UpstreamBucket: "test-bucket",
		UpstreamAccessKey: "upstream", UpstreamSecretKey: "upstream-secret", UpstreamRegion: "us-east-1",
		Prefix: "ct/production", LogicalBucket: "logical",
		Credentials: map[string]s3gw.Credential{
			"write": {Secret: "write-secret", Rules: []s3gw.Rule{{Prefix: "", Read: true, Write: true}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer := httptest.NewServer(gateway.S3Handler())
	t.Cleanup(gatewayServer.Close)
	now := time.Now()
	body := []byte(`{"ok":true}`)
	bodyHash := func() string {
		sum := sha256.Sum256(body)
		return hex.EncodeToString(sum[:])
	}()
	standardHeaders := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	unsignedConditional, err := http.NewRequest(http.MethodPut, gatewayServer.URL+"/logical/runs/unsigned.json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	unsignedConditional.Header.Set("If-None-Match", "*")
	reviewSecuritySignRequest(unsignedConditional, now, bodyHash, "write", "write-secret", standardHeaders)
	response, err := gatewayServer.Client().Do(unsignedConditional)
	if err != nil {
		t.Fatal(err)
	}
	responseBody, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden || !strings.Contains(string(responseBody), "SignedHeaders") {
		t.Fatalf("unsigned conditional status=%d body=%s", response.StatusCode, responseBody)
	}
	unsignedHost, err := http.NewRequest(http.MethodPut, gatewayServer.URL+"/logical/runs/nohost.json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	reviewSecuritySignRequest(unsignedHost, now, bodyHash, "write", "write-secret", []string{"x-amz-content-sha256", "x-amz-date"})
	response, err = gatewayServer.Client().Do(unsignedHost)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("unsigned host status=%d, want 403", response.StatusCode)
	}
	signedConditional, err := http.NewRequest(http.MethodPut, gatewayServer.URL+"/logical/runs/signed.json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	signedConditional.Header.Set("If-None-Match", "*")
	reviewSecuritySignRequest(signedConditional, now, bodyHash, "write", "write-secret", []string{"host", "if-none-match", "x-amz-content-sha256", "x-amz-date"})
	response, err = gatewayServer.Client().Do(signedConditional)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("signed conditional status=%d, want 200", response.StatusCode)
	}
	store, err := s3store.NewStore(context.Background(), gatewayServer.URL, "logical", "", s3store.Credentials{
		AccessKey: "write", SecretKey: "write-secret", Region: "us-east-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutConditional(context.Background(), "runs/sdk-conditional.json", body, "application/json", "*", ""); err != nil {
		t.Fatalf("sdk signed conditional put failed: %v", err)
	}
}

// Spec: STO-021
func TestReviewSecurityDockerInteractiveExecRedactsBoundary(t *testing.T) {
	t.Parallel()
	canary := "contract-docker-interactive-secret-33ff"
	sign.RegisterSecrets([]string{canary})
	script := reviewSecurityWriteScript(t, t.TempDir(), "docker", fmt.Sprintf(`#!/bin/sh
printf 'stdout %s\nstdout %s\n' '%s' '%s'
printf 'stderr %s\n' '%s' >&2
exit 2
`, canary, canary, canary, canary, canary, canary))
	client := &dockerx.Client{Binary: script}
	exec, err := client.StartInteractiveExec(context.Background(), "container1", []string{"sh"})
	if err != nil {
		t.Fatalf("start interactive exec: %v", err)
	}
	line, err := exec.ReadLine()
	if err != nil {
		t.Fatalf("read line: %v", err)
	}
	if !strings.Contains(line, canary) || strings.Contains(line, "[REDACTED]") {
		t.Fatalf("ReadLine must return raw programmatic stdout, got %q", line)
	}
	redacted, err := exec.RedactedLine()
	if err != nil {
		t.Fatalf("read redacted line: %v", err)
	}
	if strings.Contains(redacted, canary) || !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("RedactedLine did not redact secret: %q", redacted)
	}
	closeErr := exec.Close()
	if closeErr == nil {
		t.Fatal("expected interactive close error")
	}
	stderr := exec.Stderr()
	for name, value := range map[string]string{"close": closeErr.Error(), "stderr": stderr} {
		if strings.Contains(value, canary) || !strings.Contains(value, "[REDACTED]") {
			t.Fatalf("interactive %s not redacted: %q", name, value)
		}
	}
}

// Spec: STO-021, TST-013
func TestReviewSecurityStreamedSSHLogsRedactPEMAndEncodedSecrets(t *testing.T) {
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
	secret := "Contract+Secret/Value=9f"
	lowerEncoded := strings.ToLower(url.QueryEscape(secret))
	sign.RegisterSecrets([]string{encodedPEM, secret})
	stream := encodedPEM + "encoded=" + lowerEncoded + "\n"
	script := reviewSecurityWriteScript(t, t.TempDir(), "ssh", fmt.Sprintf(`#!/bin/sh
cat <<'FUDGE_EOF'
%sFUDGE_EOF
cat <<'FUDGE_EOF' >&2
stderr=%s
FUDGE_EOF
`, stream, lowerEncoded))
	runner := &sshx.Runner{SSHBinary: script}
	var stdoutLog, stderrLog bytes.Buffer
	stdoutWriter := sign.NewRedactingWriter(&stdoutLog)
	stderrWriter := sign.NewRedactingWriter(&stderrLog)
	if _, err := runner.RunStreaming(context.Background(), sshx.Target{SSH: "root@host"}, "true", nil, stdoutWriter, stderrWriter); err != nil {
		t.Fatalf("run streaming: %v", err)
	}
	if err := stdoutWriter.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := stderrWriter.Flush(); err != nil {
		t.Fatal(err)
	}
	for name, output := range map[string]string{"stdout": stdoutLog.String(), "stderr": stderrLog.String()} {
		if strings.Contains(output, secret) || strings.Contains(output, lowerEncoded) {
			t.Fatalf("streamed %s leaked secret: %q", name, output)
		}
		for _, line := range strings.Split(strings.TrimSpace(encodedPEM), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "-----BEGIN ") || strings.HasPrefix(trimmed, "-----END ") {
				continue
			}
			if strings.Contains(output, line) {
				t.Fatalf("streamed %s leaked PEM line %q", name, line)
			}
		}
	}
	if !strings.Contains(stdoutLog.String(), "[REDACTED]") || !strings.Contains(stderrLog.String(), "[REDACTED]") {
		t.Fatalf("streamed logs missing redaction markers: stdout=%q stderr=%q", stdoutLog.String(), stderrLog.String())
	}
}

// Spec: STO-021
func TestReviewSecuritySubprocessOutputBoundsContract(t *testing.T) {
	t.Parallel()
	sshScript := reviewSecurityWriteScript(t, t.TempDir(), "ssh", `#!/bin/sh
head -c 4194320 /dev/zero | tr '\0' 'x'
`)
	sshRunner := &sshx.Runner{SSHBinary: sshScript}
	var stdout, stderr bytes.Buffer
	result, err := sshRunner.RunStreaming(context.Background(), sshx.Target{SSH: "root@host"}, "true", nil, &stdout, &stderr)
	if err != nil {
		t.Fatalf("streamed ssh failed on truncation: %v", err)
	}
	if stdout.Len() != 4194320 || len(result.Stdout) != 4<<20 {
		t.Fatalf("ssh streamed=%d captured=%d", stdout.Len(), len(result.Stdout))
	}
	resticScript := reviewSecurityWriteScript(t, t.TempDir(), "restic", `#!/bin/sh
cat >/dev/null
yes '{"message_type":"status","bytes_done":1}' | head -n 150000
printf '{"message_type":"summary","snapshot_id":"c0ffee01"}\n'
`)
	resticClient := resticx.New(resticx.Repo{
		Endpoint: "http://s3.example.test", Bucket: "bucket", Project: "proj", Env: "prod",
		AccessKey: "access", SecretKey: "secret", Region: "us-east-1",
		Password: "password", Binary: resticScript, CacheDir: t.TempDir(),
	})
	snapshotID, err := resticClient.BackupStdinReader(context.Background(), "/db.sql", strings.NewReader("dump"), []string{"run=contract"})
	if err != nil || snapshotID != "c0ffee01" {
		t.Fatalf("large restic backup snapshot=%q err=%v", snapshotID, err)
	}
	dockerScript := reviewSecurityWriteScript(t, t.TempDir(), "docker", "#!/bin/sh\nhead -c 5000000 /dev/zero | tr '\\0' 'x'\n")
	dockerClient := &dockerx.Client{Binary: dockerScript}
	dockerResult, dockerErr := dockerClient.RunWithInput(context.Background(), []string{"version"}, strings.NewReader(""))
	if dockerErr == nil || !strings.Contains(dockerErr.Error(), "truncated") {
		t.Fatalf("expected docker truncation error, result=%+v err=%v", dockerResult, dockerErr)
	}
	if len(dockerResult.Stdout) != 4<<20 {
		t.Fatalf("docker captured length = %d, want %d", len(dockerResult.Stdout), 4<<20)
	}
}
