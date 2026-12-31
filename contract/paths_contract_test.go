package contract

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func TestSliceFHostPathOverridesAgreeAcrossOperatorHostAndSystemd(t *testing.T) {
	t.Setenv("FUDGE_E2E_TEST_MODE", "1")
	configDir := "/srv/override/fudge"
	binaryPath := "/opt/fudge/bin/fudge"
	keyPath := "/srv/override/keys/peer_ed25519"
	knownHosts := "/srv/override/keys/known_hosts"
	t.Setenv("FUDGE_REMOTE_CONFIG_DIR", configDir)
	t.Setenv("FUDGE_REMOTE_FUDGE_BIN", binaryPath)
	t.Setenv("FUDGE_PEER_KEY", keyPath)
	t.Setenv("FUDGE_PEER_KNOWN_HOSTS", knownHosts)

	expectOverrides := testmode.Enabled()
	if !expectOverrides {
		configDir = provision.HostDir("ct", "production")
		binaryPath = provision.FudgeBinaryPath()
		keyPath = provision.PeerKeyPath("ct", "production")
		knownHosts = provision.PeerKnownHostsPath("ct", "production")
		if configDir != "/etc/fudge/"+config.EnvKey("ct", "production") || binaryPath != "/usr/local/bin/fudge" {
			t.Fatalf("production defaults changed: configDir=%q binary=%q", configDir, binaryPath)
		}
	}
	configPath, envPath, resolvedBinary := core.RemoteHostPaths("ct", "production")
	if configPath != filepath.Join(configDir, "fudge.toml") || envPath != filepath.Join(configDir, "fudge.env") || resolvedBinary != binaryPath {
		t.Fatalf("RemoteHostPaths = %q %q %q", configPath, envPath, resolvedBinary)
	}
	if provision.HostDir("ct", "production") != configDir || provision.FudgeBinaryPath() != binaryPath {
		t.Fatal("provision host paths disagree with flow RemoteHostPaths")
	}
	if provision.PeerKeyPath("ct", "production") != keyPath || provision.PeerKnownHostsPath("ct", "production") != knownHosts {
		t.Fatal("provision peer paths disagree with expected values")
	}
	publicKey, privateKey, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Project: config.ProjectConfig{Name: "ct", Schedule: "hourly"},
		Signing: config.SigningConfig{PublicKey: publicKey},
		Drill:   config.DrillConfig{OfflineEvery: "off", LiveEvery: "off", Grace: "24h"},
	}
	secrets := &config.Secrets{Values: map[string]string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID":     "write-key",
		"FUDGE_S3_WRITE_SECRET_ACCESS_KEY": "write-secret",
		"RESTIC_PASSWORD":                  "repo-pass",
		"FUDGE_SIGNING_PRIVATE_KEY":        privateKey,
		"FUDGE_REMOTE_CONFIG_DIR":          configDir,
		"FUDGE_REMOTE_FUDGE_BIN":           binaryPath,
		"FUDGE_PEER_KEY":                   keyPath,
		"FUDGE_PEER_KNOWN_HOSTS":           knownHosts,
	}}
	rendered, err := config.RenderHostEnv(config.RoleCoordinator, cfg, secrets)
	if err != nil {
		t.Fatal(err)
	}
	renderedText := string(rendered)
	if expectOverrides {
		for _, want := range []string{
			"FUDGE_REMOTE_CONFIG_DIR=" + `"` + configDir + `"`,
			"FUDGE_REMOTE_FUDGE_BIN=" + `"` + binaryPath + `"`,
			"FUDGE_PEER_KEY=" + `"` + keyPath + `"`,
			"FUDGE_PEER_KNOWN_HOSTS=" + `"` + knownHosts + `"`,
		} {
			if !strings.Contains(renderedText, want) {
				t.Fatalf("host fudge.env missing override %q:\n%s", want, renderedText)
			}
		}
	} else {
		for _, forbidden := range []string{"FUDGE_REMOTE_CONFIG_DIR=", "FUDGE_REMOTE_FUDGE_BIN=", "FUDGE_PEER_KEY=", "FUDGE_PEER_KNOWN_HOSTS="} {
			if strings.Contains(renderedText, forbidden) {
				t.Fatalf("production host fudge.env rendered test override %q:\n%s", forbidden, renderedText)
			}
		}
	}
	unit, err := provision.RenderServiceUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unit, `EnvironmentFile="`+envPath+`"`) || !strings.Contains(unit, `ExecStart="`+binaryPath+`" --config "`+configPath+`"`) {
		t.Fatalf("service unit disagrees with host paths:\n%s", unit)
	}
}
