package config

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
