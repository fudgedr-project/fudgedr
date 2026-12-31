package config_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

// Spec: CFG-014, CFG-024, DRL-001
func TestValidateLiveTargetIsolationRejectsHostOverlaps(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		ssh     string
		wantErr string
	}{
		{name: "production coordinator ssh", ssh: "root@a", wantErr: "production host"},
		{name: "another production host ssh", ssh: "root@b", wantErr: "production host"},
		{name: "drill host ssh", ssh: "root@drill", wantErr: "[drill].host"},
		{name: "distinct ssh", ssh: "root@s", wantErr: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			base := minimalBaseConfig(publicKey, "https://s3.example.com")
			production := minimalProductionOverlay() + "\n[hosts.b]\nssh = \"root@b\"\n"
			configPath := writeEnvironmentConfig(t, dir, base, production)
			staging := `uncloud_context = "staging-ctx"
[project]
coordinator = "s"
[hosts.s]
ssh = "` + tc.ssh + `"
[drill]
live_target = true
[drivers.db]
type = "postgres"
host = "s"
service = "db"
database = "db"
`
			writeFile(t, filepath.Join(dir, "fudge.staging.toml"), staging)
			prod, _, err := config.LoadEnvironment(configPath, "production")
			if err != nil {
				t.Fatalf("load production: %v", err)
			}
			err = config.ValidateLiveTargetIsolation(configPath, prod)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("distinct live target rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidateLiveTargetIsolation error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

// Spec: CFG-014, CFG-024, DRL-001
func TestValidateLiveTargetIsolationRejectsResolvedAddressOverlap(t *testing.T) {
	t.Parallel()
	publicKey, _, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		production string
		liveSSH    string
		wantErr    string
	}{
		{
			name:       "hostname alias resolves to production IP",
			production: minimalProductionOverlay() + "\n[hosts.b]\nssh = \"root@127.0.0.1\"\n",
			liveSSH:    "root@localhost",
			wantErr:    "resolves to production host",
		},
		{
			name:       "production hostname resolves to live IP",
			production: minimalProductionOverlay() + "\n[hosts.b]\nssh = \"root@localhost\"\n",
			liveSSH:    "root@127.0.0.1",
			wantErr:    "resolves to production host",
		},
		{
			name:       "hostname alias resolves to drill IP",
			production: strings.Replace(minimalProductionOverlay(), `host = "root@drill"`, `host = "root@localhost"`, 1),
			liveSSH:    "root@127.0.0.1",
			wantErr:    "[drill].host",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			base := minimalBaseConfig(publicKey, "https://s3.example.com")
			configPath := writeEnvironmentConfig(t, dir, base, tc.production)
			staging := `uncloud_context = "staging-ctx"
[project]
coordinator = "s"
[hosts.s]
ssh = "` + tc.liveSSH + `"
[drill]
live_target = true
[drivers.db]
type = "postgres"
host = "s"
service = "db"
database = "db"
`
			writeFile(t, filepath.Join(dir, "fudge.staging.toml"), staging)
			prod, _, err := config.LoadEnvironment(configPath, "production")
			if err != nil {
				t.Fatalf("load production: %v", err)
			}
			err = config.ValidateLiveTargetIsolation(configPath, prod)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidateLiveTargetIsolation error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}
