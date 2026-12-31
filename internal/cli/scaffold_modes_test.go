package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func scaffoldDataFromOutput(t *testing.T, stdout string) (map[string]any, []string) {
	t.Helper()
	payload := decodeEnvelope(t, stdout)
	data, _ := payload["data"].(map[string]any)
	files, _ := data["files"].([]any)
	paths := make([]string, 0, len(files))
	for _, entry := range files {
		if path, ok := entry.(string); ok {
			paths = append(paths, path)
		}
	}
	return data, paths
}

// Spec: CLI-017
func TestScaffoldSkipsExistingComposeAndGitignore(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	composePath := filepath.Join(dir, "compose.yaml")
	gitignorePath := filepath.Join(dir, ".gitignore")
	composeContent := "services:\n  existing:\n    image: nginx:latest\n"
	gitignoreContent := "# existing\n*.log\n"
	writeFile := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(composePath, composeContent)
	writeFile(gitignorePath, gitignoreContent)
	code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app"})
	if code != 0 || stderr != "" {
		t.Fatalf("scaffold with existing compose/gitignore exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	data, files := scaffoldDataFromOutput(t, stdout)
	if len(files) != 4 {
		t.Fatalf("created files = %v, want config/overlay/env/pub only", files)
	}
	for _, path := range []string{composePath, gitignorePath} {
		for _, created := range files {
			if created == path {
				t.Fatalf("existing %s reported as created: %v", path, files)
			}
		}
	}
	if got, _ := os.ReadFile(composePath); string(got) != composeContent {
		t.Fatalf("existing compose.yaml modified: %q", got)
	}
	if got, _ := os.ReadFile(gitignorePath); string(got) != gitignoreContent {
		t.Fatalf("existing .gitignore modified: %q", got)
	}
	warnings, _ := data["warnings"].([]any)
	if len(warnings) != 1 || !strings.Contains(warnings[0].(string), "does not ignore env.*.sh") {
		t.Fatalf("scaffold warnings = %v", data["warnings"])
	}
	overlay := readTestFile(t, filepath.Join(dir, "fudge.production.toml"))
	if strings.Contains(overlay, "compose =") {
		t.Fatalf("scaffold overlay duplicated base compose list:\n%s", overlay)
	}

	ignoredDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(ignoredDir, "compose.yaml"), []byte("services: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ignoredDir, ".gitignore"), []byte("env.*.sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", ignoredDir, "--project", "app"})
	if code != 0 || stderr != "" {
		t.Fatalf("scaffold with ignored env exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	data, _ = scaffoldDataFromOutput(t, stdout)
	if warnings, _ := data["warnings"].([]any); len(warnings) != 0 {
		t.Fatalf("scaffold warned despite env.*.sh ignore: %v", warnings)
	}

	negatedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(negatedDir, ".gitignore"), []byte("env.*.sh\n!env.production.sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", negatedDir, "--project", "app"})
	if code != 0 || stderr != "" {
		t.Fatalf("scaffold with negated ignore exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	data, _ = scaffoldDataFromOutput(t, stdout)
	warnings, _ = data["warnings"].([]any)
	if len(warnings) != 1 || !strings.Contains(warnings[0].(string), "does not ignore env.*.sh") {
		t.Fatalf("negated .gitignore warning = %v", data["warnings"])
	}

	liveIgnoreDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(liveIgnoreDir, ".gitignore"), []byte("env.*.sh\n!env.production-live.sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", liveIgnoreDir, "--project", "app", "--with-live-target"})
	if code != 0 || stderr != "" {
		t.Fatalf("scaffold with negated live ignore exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	data, _ = scaffoldDataFromOutput(t, stdout)
	warnings, _ = data["warnings"].([]any)
	if len(warnings) != 1 || !strings.Contains(warnings[0].(string), "does not ignore env.*.sh") {
		t.Fatalf("negated live .gitignore warning = %v", data["warnings"])
	}
}

// Spec: CLI-017
func TestScaffoldOnlyEnvAndOnlyLiveTargetModes(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")

	t.Run("only-env generates only env file", func(t *testing.T) {
		dir := t.TempDir()
		code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app", "--only-env"})
		if code != 0 || stderr != "" {
			t.Fatalf("only-env exit=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
		data, files := scaffoldDataFromOutput(t, stdout)
		if len(files) != 1 || files[0] != filepath.Join(dir, "env.production.sh") {
			t.Fatalf("only-env files = %v", files)
		}
		if _, err := os.Stat(filepath.Join(dir, "fudge.toml")); !os.IsNotExist(err) {
			t.Fatalf("only-env wrote fudge.toml: %v", err)
		}
		envContent := readTestFile(t, files[0])
		for _, want := range []string{`RESTIC_PASSWORD=""`, `RESTIC_PASSWORD_PEER=""`, `RESTIC_PASSWORD_DRILL=""`} {
			if !strings.Contains(envContent, want) {
				t.Fatalf("only-env env file missing %q:\n%s", want, envContent)
			}
		}
		if data["public_key"] == "" {
			t.Fatal("only-env without existing config did not generate public key")
		}
	})

	t.Run("only-env preserves existing config signing key", func(t *testing.T) {
		dir := t.TempDir()
		publicKey, _, err := sign.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(dir, "fudge.toml")
		existing := "[signing]\npublic_key = \"" + publicKey + "\"\n"
		if err := os.WriteFile(configPath, []byte(existing), 0o644); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app", "--only-env"})
		if code != 0 || stderr != "" {
			t.Fatalf("only-env existing config exit=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
		data, files := scaffoldDataFromOutput(t, stdout)
		if len(files) != 1 || data["public_key"] != publicKey {
			t.Fatalf("only-env existing config data=%v files=%v", data, files)
		}
		if got := readTestFile(t, configPath); got != existing {
			t.Fatalf("existing fudge.toml modified: %q", got)
		}
		envContent := readTestFile(t, files[0])
		if !strings.Contains(envContent, `FUDGE_SIGNING_PRIVATE_KEY=""`) {
			t.Fatalf("existing-config env file should leave signing key empty:\n%s", envContent)
		}
		steps, _ := data["next_steps"].([]any)
		joined := ""
		for _, step := range steps {
			joined += step.(string) + "\n"
		}
		if !strings.Contains(joined, "FUDGE_SIGNING_PRIVATE_KEY") {
			t.Fatalf("next steps do not tell operator to fill signing key: %q", joined)
		}
	})

	t.Run("only-env with live target generates both env files", func(t *testing.T) {
		dir := t.TempDir()
		code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app", "--only-env", "--with-live-target"})
		if code != 0 || stderr != "" {
			t.Fatalf("only-env live exit=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
		_, files := scaffoldDataFromOutput(t, stdout)
		if len(files) != 2 || files[0] != filepath.Join(dir, "env.production.sh") || files[1] != filepath.Join(dir, "env.production-live.sh") {
			t.Fatalf("only-env live files = %v", files)
		}
		if _, err := os.Stat(filepath.Join(dir, "fudge.production-live.toml")); !os.IsNotExist(err) {
			t.Fatalf("only-env wrote live overlay: %v", err)
		}
	})

	t.Run("only-live-target generates live files and updates production drill section", func(t *testing.T) {
		dir := t.TempDir()
		baseContent := "# existing base\n"
		overlayPath := filepath.Join(dir, "fudge.production.toml")
		overlayContent := `# production overlay comment
uncloud_context = "app-production"

[hosts.app-production-1]
ssh = "root@203.0.113.10"

[drill]
host = "root@203.0.113.20"
live_every = "off" # disabled until live target exists

[drivers.app_data]
type = "volume"
host = "app-production-1"
service = "app"
volume = "app_data"
`
		for path, content := range map[string]string{
			filepath.Join(dir, "fudge.toml"): baseContent,
			overlayPath:                      overlayContent,
		} {
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app", "--only-live-target"})
		if code != 0 || stderr != "" {
			t.Fatalf("only-live-target exit=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
		data, files := scaffoldDataFromOutput(t, stdout)
		wantLiveOverlay := filepath.Join(dir, "fudge.production-live.toml")
		wantLiveEnv := filepath.Join(dir, "env.production-live.sh")
		if len(files) != 2 || files[0] != wantLiveOverlay || files[1] != wantLiveEnv {
			t.Fatalf("only-live-target files = %v", files)
		}
		updated, _ := data["updated"].([]any)
		if len(updated) != 1 || updated[0] != overlayPath {
			t.Fatalf("only-live-target updated = %v", data["updated"])
		}
		if got := readTestFile(t, filepath.Join(dir, "fudge.toml")); got != baseContent {
			t.Fatalf("only-live-target modified existing fudge.toml: %q", got)
		}
		gotOverlay := readTestFile(t, overlayPath)
		for _, want := range []string{
			`# production overlay comment`,
			`# disabled until live target exists`,
			`live_context = "app-production-live"`,
			`live_every = "90d"`,
			`uncloud_context = "app-production"`,
		} {
			if !strings.Contains(gotOverlay, want) {
				t.Fatalf("updated production overlay missing %q:\n%s", want, gotOverlay)
			}
		}
		if strings.Contains(gotOverlay, `live_every = "off"`) {
			t.Fatalf("updated production overlay kept live_every off:\n%s", gotOverlay)
		}
		if _, err := os.Stat(filepath.Join(dir, "env.production.sh")); !os.IsNotExist(err) {
			t.Fatalf("only-live-target wrote base env file: %v", err)
		}
		info, err := os.Stat(wantLiveEnv)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("live env mode = %v err=%v", info, err)
		}
		steps, _ := data["next_steps"].([]any)
		joined := ""
		for _, step := range steps {
			joined += step.(string) + "\n"
		}
		for _, want := range []string{"iam policy --role live-target", "drill live"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("only-live-target next steps missing %q: %q", want, joined)
			}
		}
	})

	t.Run("only-live-target fails closed on missing or malformed production overlay", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "fudge.toml"), []byte("# base\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app", "--only-live-target"})
		if code != 2 || !strings.Contains(stdout, "production overlay") || !strings.Contains(stdout, "missing") {
			t.Fatalf("missing overlay exit=%d stdout=%s", code, stdout)
		}
		if _, err := os.Stat(filepath.Join(dir, "fudge.production-live.toml")); !os.IsNotExist(err) {
			t.Fatalf("only-live-target wrote live overlay despite missing production overlay: %v", err)
		}
		overlayPath := filepath.Join(dir, "fudge.production.toml")
		if err := os.WriteFile(overlayPath, []byte("[drill\nhost = \"bad\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ = captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app", "--only-live-target"})
		if code != 2 || !strings.Contains(stdout, "malformed TOML") {
			t.Fatalf("malformed overlay exit=%d stdout=%s", code, stdout)
		}
		if got := readTestFile(t, overlayPath); got != "[drill\nhost = \"bad\"\n" {
			t.Fatalf("malformed overlay was modified: %q", got)
		}
	})

	t.Run("only-live-target preserves fail-closed existing live targets", func(t *testing.T) {
		dir := t.TempDir()
		overlayPath := filepath.Join(dir, "fudge.production.toml")
		overlayContent := "[drill]\nhost = \"root@203.0.113.20\"\nlive_every = \"off\"\n"
		if err := os.WriteFile(overlayPath, []byte(overlayContent), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "fudge.production-live.toml"), []byte("existing\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", dir, "--project", "app", "--only-live-target"})
		if code != 2 || !strings.Contains(stdout, "already exists") {
			t.Fatalf("existing live target exit=%d stdout=%s", code, stdout)
		}
		if got := readTestFile(t, overlayPath); got != overlayContent {
			t.Fatalf("production overlay modified despite existing live target: %q", got)
		}
	})

	t.Run("only modes are mutually exclusive", func(t *testing.T) {
		code, stdout, _ := captureMain(t, []string{"--json", "--env", "production", "scaffold", "--dir", t.TempDir(), "--only-env", "--only-live-target"})
		if code != 2 {
			t.Fatalf("mutually exclusive only flags exit=%d stdout=%s", code, stdout)
		}
		payload := decodeEnvelope(t, stdout)
		errorPayload, _ := payload["error"].(map[string]any)
		if errorPayload["code"] != "usage_error" || !strings.Contains(errorPayload["message"].(string), "mutually exclusive") {
			t.Fatalf("mutually exclusive error = %s", stdout)
		}
	})
}
