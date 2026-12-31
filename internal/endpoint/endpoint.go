// Package endpoint owns strict S3 endpoint validation and the loopback/test
// opt-in policy shared by configuration and storage.
package endpoint

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

// ValidateEndpointURL enforces HTTPS for S3 endpoints. Plain HTTP is accepted
// only for loopback hosts or with the explicit test opt-in
// FUDGE_ALLOW_INSECURE_S3=1 plus FUDGE_E2E_TEST_MODE=1 in an e2e build (-tags e2e).
func ValidateEndpointURL(endpoint string) error {
	return ValidateEndpointURLWithOption(endpoint, TestModeInsecureOptIn())
}

// ValidateEndpointURLWithOption enforces HTTPS unless loopback or the explicit opt-in is set.
func ValidateEndpointURLWithOption(endpoint string, allowInsecure bool) error {
	parsed, err := parseEndpointURL(endpoint)
	if err != nil {
		return err
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return nil
	case "http":
		if allowInsecure || IsLoopbackHost(parsed.Hostname()) {
			return nil
		}
		return fmt.Errorf("S3 endpoint %q must use https (set FUDGE_ALLOW_INSECURE_S3=1 and FUDGE_E2E_TEST_MODE=1 in a -tags e2e build only for the e2e gateway)", endpoint)
	default:
		return fmt.Errorf("S3 endpoint %q must use https", endpoint)
	}
}

// parseEndpointURL enforces a strict endpoint grammar: absolute http(s) URL
// with a host and no userinfo, query, fragment, opaque part, or non-clean path.
func parseEndpointURL(endpoint string) (*url.URL, error) {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return nil, fmt.Errorf("S3 endpoint is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Opaque != "" || parsed.Host == "" || parsed.Hostname() == "" {
		return nil, fmt.Errorf("S3 endpoint %q is not a valid URL", endpoint)
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("S3 endpoint must not contain userinfo")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery {
		return nil, fmt.Errorf("S3 endpoint must not contain a query")
	}
	if parsed.Fragment != "" || parsed.RawFragment != "" {
		return nil, fmt.Errorf("S3 endpoint must not contain a fragment")
	}
	if !isCleanEndpointPath(parsed.Path) || parsed.RawPath != "" {
		return nil, fmt.Errorf("S3 endpoint path must be canonical")
	}
	return parsed, nil
}

func isCleanEndpointPath(value string) bool {
	if value == "" || value == "/" {
		return true
	}
	if !strings.HasPrefix(value, "/") || strings.Contains(value, "\\") {
		return false
	}
	return path.Clean(value) == value
}

// InsecureEndpointAllowed reports whether endpoint uses plain HTTP under the loopback or explicit test opt-in exception.
func InsecureEndpointAllowed(endpoint string) bool {
	return InsecureEndpointAllowedWithOption(endpoint, TestModeInsecureOptIn())
}

// InsecureEndpointAllowedWithOption reports whether endpoint uses plain HTTP under loopback or explicit opt-in.
func InsecureEndpointAllowedWithOption(endpoint string, allowInsecure bool) bool {
	parsed, err := parseEndpointURL(endpoint)
	if err != nil || !strings.EqualFold(parsed.Scheme, "http") || parsed.Hostname() == "" {
		return false
	}
	return allowInsecure || IsLoopbackHost(parsed.Hostname())
}

// InsecureEndpointDoctorFailure reports whether doctor must fail for a
// non-loopback plain-HTTP endpoint when the operator opted in without enabling
// explicit e2e test mode.
func InsecureEndpointDoctorFailure(endpoint string, allowInsecure, testMode bool) bool {
	if !allowInsecure || testMode {
		return false
	}
	parsed, err := parseEndpointURL(endpoint)
	if err != nil || !strings.EqualFold(parsed.Scheme, "http") {
		return false
	}
	return !IsLoopbackHost(parsed.Hostname())
}

// InsecureEndpointDoctorFailureFromEnv applies the doctor failure policy using
// the process FUDGE_ALLOW_INSECURE_S3 and FUDGE_E2E_TEST_MODE opt-ins.
func InsecureEndpointDoctorFailureFromEnv(endpoint string) bool {
	return InsecureEndpointDoctorFailure(endpoint,
		os.Getenv("FUDGE_ALLOW_INSECURE_S3") == "1",
		testmode.Enabled())
}

// TestModeInsecureOptIn reports whether both explicit test-mode opt-ins are set.
func TestModeInsecureOptIn() bool {
	return os.Getenv("FUDGE_ALLOW_INSECURE_S3") == "1" && testmode.Enabled()
}

// IsLoopbackHost reports whether host is localhost or a loopback IP.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
