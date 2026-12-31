package s3store

import "github.com/fudgedr-project/fudgedr/internal/endpoint"

// ValidateEndpointURL enforces HTTPS for S3 endpoints. Plain HTTP is accepted
// only for loopback hosts or with the explicit test opt-in
// FUDGE_ALLOW_INSECURE_S3=1 plus FUDGE_E2E_TEST_MODE=1.
func ValidateEndpointURL(endpointURL string) error {
	return endpoint.ValidateEndpointURL(endpointURL)
}

// ValidateEndpointURLWithOption enforces HTTPS unless loopback or the explicit opt-in is set.
func ValidateEndpointURLWithOption(endpointURL string, allowInsecure bool) error {
	return endpoint.ValidateEndpointURLWithOption(endpointURL, allowInsecure)
}

// InsecureEndpointAllowed reports whether endpoint uses plain HTTP under the loopback or explicit test opt-in exception.
func InsecureEndpointAllowed(endpointURL string) bool {
	return endpoint.InsecureEndpointAllowed(endpointURL)
}

// InsecureEndpointAllowedWithOption reports whether endpoint uses plain HTTP under loopback or explicit opt-in.
func InsecureEndpointAllowedWithOption(endpointURL string, allowInsecure bool) bool {
	return endpoint.InsecureEndpointAllowedWithOption(endpointURL, allowInsecure)
}

// InsecureEndpointDoctorFailure reports whether doctor must fail for a
// non-loopback plain-HTTP endpoint when the operator opted in without enabling
// explicit e2e test mode.
func InsecureEndpointDoctorFailure(endpointURL string, allowInsecure, testMode bool) bool {
	return endpoint.InsecureEndpointDoctorFailure(endpointURL, allowInsecure, testMode)
}

// InsecureEndpointDoctorFailureFromEnv applies the doctor failure policy using
// the process FUDGE_ALLOW_INSECURE_S3 and FUDGE_E2E_TEST_MODE opt-ins.
func InsecureEndpointDoctorFailureFromEnv(endpointURL string) bool {
	return endpoint.InsecureEndpointDoctorFailureFromEnv(endpointURL)
}
