//go:build e2e

package testmode

import "os"

// Compiled reports whether this binary was built with the e2e build tag.
func Compiled() bool { return true }

// Enabled reports whether e2e test hooks are active in this e2e build.
func Enabled() bool { return os.Getenv("FUDGE_E2E_TEST_MODE") == "1" }

// EnabledBySecret reports whether an env-file value enables e2e hooks in this build.
func EnabledBySecret(value string) bool { return value == "1" }
