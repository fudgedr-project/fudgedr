//go:build !e2e

package testmode

// Compiled reports whether this binary was built with the e2e build tag.
func Compiled() bool { return false }

// Enabled always returns false in production builds; FUDGE_E2E_TEST_MODE is ignored.
func Enabled() bool { return false }

// EnabledBySecret always returns false in production builds.
func EnabledBySecret(string) bool { return false }
