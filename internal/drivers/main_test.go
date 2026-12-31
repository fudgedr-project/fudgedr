package drivers

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	spoolDir, err := os.MkdirTemp("", "fudge-drivers-spool-")
	if err == nil && os.Getenv("FUDGE_SPOOL_DIR") == "" {
		_ = os.Setenv("FUDGE_SPOOL_DIR", spoolDir)
		allowUntrustedExplicitSpoolDirForTests = true
	}
	code := m.Run()
	stopFakeSQLServer()
	if err == nil {
		_ = os.RemoveAll(spoolDir)
	}
	os.Exit(code)
}
