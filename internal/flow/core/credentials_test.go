package core

import (
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
)

// Spec: CFG-001, STO-014
func TestLiveTargetRuntimeUsesLiveTargetS3Credentials(t *testing.T) {
	t.Parallel()
	secrets := &config.Secrets{Values: map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "write-key",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "write-secret",
		"FUDGE_S3_ACCESS_KEY_ID":           "live-key",
		"FUDGE_S3_SECRET_ACCESS_KEY":       "live-secret",
	}}
	live := &Runtime{Config: &config.Config{Drill: config.DrillConfig{LiveTarget: true}}, Secrets: secrets}
	access, secret, _, err := live.resolveS3Credentials(true)
	if err != nil || access != "live-key" || secret != "live-secret" {
		t.Fatalf("live-target credentials = %q/%q err=%v", access, secret, err)
	}
	production := &Runtime{Config: &config.Config{}, Secrets: secrets}
	access, secret, _, err = production.resolveS3Credentials(true)
	if err != nil || access != "write-key" || secret != "write-secret" {
		t.Fatalf("production credentials = %q/%q err=%v", access, secret, err)
	}
	missingLive := &Runtime{
		Config: &config.Config{Drill: config.DrillConfig{LiveTarget: true}},
		Secrets: &config.Secrets{Values: map[string]string{
			"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "write-key",
			"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "write-secret",
		}},
	}
	if _, _, _, err := missingLive.resolveS3Credentials(true); err == nil || !strings.Contains(err.Error(), "FUDGE_S3_ACCESS_KEY_ID") {
		t.Fatalf("live-target fallback to write credentials accepted: %v", err)
	}
}
