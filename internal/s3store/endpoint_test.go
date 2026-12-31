package s3store_test

import (
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func TestValidateEndpointURLRejectsNonCanonicalGrammar(t *testing.T) {
	t.Setenv("FUDGE_ALLOW_INSECURE_S3", "0")
	cases := []string{
		"https://user:pass@s3.example.com",
		"https://user@s3.example.com",
		"https://s3.example.com?x=1",
		"https://s3.example.com/?",
		"https://s3.example.com#frag",
		"https:opaque",
		"https://s3.example.com/a/../b",
		"https://s3.example.com/a//b",
		"https://s3.example.com/a/./b",
		"https://s3.example.com/base/",
		"https://s3.example.com/a%2Fb",
	}
	for _, endpoint := range cases {
		if err := s3store.ValidateEndpointURL(endpoint); err == nil {
			t.Errorf("ValidateEndpointURL(%q) succeeded, want error", endpoint)
		}
		if s3store.InsecureEndpointAllowedWithOption(endpoint, true) {
			t.Errorf("InsecureEndpointAllowedWithOption(%q) = true, want false", endpoint)
		}
	}
	for _, endpoint := range []string{
		"https://s3.example.com",
		"https://s3.example.com/",
		"https://s3.example.com/base/path",
		"http://127.0.0.1:9000",
	} {
		if err := s3store.ValidateEndpointURL(endpoint); err != nil {
			t.Errorf("ValidateEndpointURL(%q) = %v, want nil", endpoint, err)
		}
	}
}

func TestInsecureEndpointDoctorFailurePolicy(t *testing.T) {
	t.Setenv("FUDGE_ALLOW_INSECURE_S3", "0")
	t.Setenv("FUDGE_E2E_TEST_MODE", "0")
	if s3store.InsecureEndpointDoctorFailure("http://s3.example.com", true, false) != true {
		t.Fatal("non-loopback opt-in HTTP should require doctor failure without test mode")
	}
	if s3store.InsecureEndpointDoctorFailure("http://s3.example.com", true, true) {
		t.Fatal("explicit test-mode HTTP should remain a warning")
	}
	if s3store.InsecureEndpointDoctorFailure("http://s3.example.com", false, false) {
		t.Fatal("non-opt-in HTTP should not be reported as opt-in failure")
	}
	if s3store.InsecureEndpointDoctorFailure("http://127.0.0.1:9000", true, false) {
		t.Fatal("loopback HTTP should remain a warning")
	}
	if s3store.InsecureEndpointDoctorFailure("https://s3.example.com", true, false) {
		t.Fatal("HTTPS should not require doctor failure")
	}
	if s3store.InsecureEndpointDoctorFailure("http://s3.example.com?x=1", true, false) {
		t.Fatal("invalid endpoint should not be classified as opt-in failure")
	}
	t.Setenv("FUDGE_ALLOW_INSECURE_S3", "1")
	if !s3store.InsecureEndpointDoctorFailureFromEnv("http://s3.example.com") {
		t.Fatal("env opt-in non-loopback HTTP should require doctor failure without test mode")
	}
	if err := s3store.ValidateEndpointURL("http://s3.example.com"); err == nil {
		t.Fatal("env opt-in without test mode should reject non-loopback HTTP")
	}
	if s3store.InsecureEndpointAllowed("http://s3.example.com") {
		t.Fatal("env opt-in without test mode should not report non-loopback HTTP allowed")
	}
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	if testmode.Enabled() {
		if s3store.InsecureEndpointDoctorFailureFromEnv("http://s3.example.com") {
			t.Fatal("test-mode opt-in non-loopback HTTP should remain a warning")
		}
		if s3store.InsecureEndpointDoctorFailureFromEnv("http://localhost:9000") {
			t.Fatal("env opt-in loopback HTTP should remain a warning")
		}
		if err := s3store.ValidateEndpointURL("http://s3.example.com"); err != nil {
			t.Fatalf("test-mode opt-in HTTP rejected: %v", err)
		}
		if !s3store.InsecureEndpointAllowed("http://s3.example.com") {
			t.Fatal("test-mode opt-in HTTP not reported allowed")
		}
	} else {
		if !s3store.InsecureEndpointDoctorFailureFromEnv("http://s3.example.com") {
			t.Fatal("production build ignored FUDGE_E2E_TEST_MODE opt-in")
		}
		if err := s3store.ValidateEndpointURL("http://s3.example.com"); err == nil {
			t.Fatal("production build accepted non-loopback HTTP via FUDGE_E2E_TEST_MODE")
		}
		if s3store.InsecureEndpointAllowed("http://s3.example.com") {
			t.Fatal("production build reported non-loopback HTTP allowed via FUDGE_E2E_TEST_MODE")
		}
	}
}

func TestEndpointErrorMessageDoesNotLeakUserinfo(t *testing.T) {
	t.Parallel()
	err := s3store.ValidateEndpointURL("https://user:secret-pass@s3.example.com")
	if err == nil {
		t.Fatal("expected userinfo rejection")
	}
	if strings.Contains(err.Error(), "secret-pass") {
		t.Fatalf("endpoint error leaked credentials: %v", err)
	}
}
