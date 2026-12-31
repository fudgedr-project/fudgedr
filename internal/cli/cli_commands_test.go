package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func writeSliceIConfig(t *testing.T, dir string) string {
	t.Helper()
	publicKey, privateKey, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf(`schema = 1
uncloud_context = "prod-ctx"

[project]
name = "app"
schedule = "daily 02:00"
compose = ["compose.yaml"]

[retention]
keep_last = 2
keep_failed_days = 1

[s3]
endpoint = "https://s3.example.com"
bucket = "bucket"

[signing]
public_key = %q

[drill]
live_context = "staging-ctx"
offline_every = "off"
live_every = "off"
grace = "24h"
`, publicKey)
	overlay := `[project]
coordinator = "host-a"

[hosts.host-a]
ssh = "root@10.0.0.10"

[drill]
host = "root@drill.example.com"

[drivers.db]
type = "postgres"
host = "host-a"
service = "db"
database = "app"
`
	compose := `services:
  db:
    image: postgres:16
  web:
    image: nginx:latest
`
	staging := `uncloud_context = "staging-ctx"

[project]
name = "app"
coordinator = "staging-host"

[hosts.staging-host]
ssh = "root@10.0.0.20"

[drill]
live_target = true

[drivers.db]
type = "postgres"
host = "staging-host"
service = "db"
database = "app"
`
	envFile := fmt.Sprintf(`FUDGE_S3_WRITE_ACCESS_KEY_ID="write-key"
FUDGE_S3_WRITE_SECRET_ACCESS_KEY="write-secret"
FUDGE_S3_READONLY_ACCESS_KEY_ID="read-key"
FUDGE_S3_READONLY_SECRET_ACCESS_KEY="read-secret"
RESTIC_PASSWORD="restic-password"
RESTIC_PASSWORD_PEER="peer-repo-pass"
RESTIC_PASSWORD_DRILL="drill-repo-pass"
FUDGE_SIGNING_PRIVATE_KEY=%q
`, privateKey)
	liveEnvFile := `FUDGE_S3_ACCESS_KEY_ID="live-key"
FUDGE_S3_SECRET_ACCESS_KEY="live-secret"
RESTIC_PASSWORD="live-repo-pass"
`
	configPath := filepath.Join(dir, "fudge.toml")
	for path, content := range map[string]string{
		configPath: base,
		filepath.Join(dir, "fudge.production.toml"): overlay,
		filepath.Join(dir, "fudge.staging.toml"):    staging,
		filepath.Join(dir, "env.production.sh"):     envFile,
		filepath.Join(dir, "env.staging.sh"):        liveEnvFile,
		filepath.Join(dir, "compose.yaml"):          compose,
	} {
		mode := os.FileMode(0o600)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	return configPath
}

// Spec: CLI-014
func TestSliceIConfigValidateOffline(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "config", "validate"})
	if code != 0 {
		t.Fatalf("config validate exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	payload := decodeEnvelope(t, stdout)
	if payload["command"] != "config validate" || payload["ok"] != true {
		t.Fatalf("config validate envelope = %s", stdout)
	}
	data, _ := payload["data"].(map[string]any)
	if data["valid"] != true || data["project"] != "app" || data["env"] != "production" {
		t.Fatalf("config validate data = %v", payload["data"])
	}
}

func TestSliceIConfigValidateWarnsOnWeakSecrets(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})
	sign.RegisterSecrets([]string{"ab"})
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "config", "validate"})
	if code != 0 || !strings.Contains(stdout, "weak-secrets: warning") {
		t.Fatalf("config validate weak secrets exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}

// Spec: CLI-014
func TestSliceIConfigValidateRejectsInvalidComposeWithUsageError(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	compose := `services:
  web:
    image: nginx:latest
    volumes:
      - data:/data
`
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(compose), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "config", "validate"})
	if code != 2 {
		t.Fatalf("invalid compose exit=%d want 2; stdout=%s", code, stdout)
	}
	payload := decodeEnvelope(t, stdout)
	errorPayload, _ := payload["error"].(map[string]any)
	if errorPayload["code"] != "usage_error" {
		t.Fatalf("invalid compose error = %s", stdout)
	}
}

func TestSliceIConfigCommandsRequireEnvironment(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	for _, subcommand := range []string{"validate", "get"} {
		code, stdout, _ := captureMain(t, []string{"--json", "--config", configPath, "config", subcommand})
		if code != 2 {
			t.Fatalf("config %s without env exit=%d want 2; stdout=%s", subcommand, code, stdout)
		}
		payload := decodeEnvelope(t, stdout)
		errorPayload, _ := payload["error"].(map[string]any)
		if errorPayload["code"] != "usage_error" {
			t.Fatalf("config %s without env error = %s", subcommand, stdout)
		}
	}
}

// Spec: CLI-015
func TestSliceIConfigGetJSONEnvelope(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "config", "get"})
	if code != 0 {
		t.Fatalf("config get exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	payload := decodeEnvelope(t, stdout)
	if payload["command"] != "config get" || payload["ok"] != true {
		t.Fatalf("config get envelope = %s", stdout)
	}
	data, _ := payload["data"].(map[string]any)
	canonical, _ := data["canonical_toml"].(string)
	if !strings.Contains(canonical, "schema = 1") || !strings.Contains(canonical, `name = "app"`) {
		t.Fatalf("canonical_toml = %q", canonical)
	}
	merged, ok := data["config"].(map[string]any)
	if !ok {
		t.Fatalf("config data is not an object: %s", stdout)
	}
	if merged["schema"] != float64(1) || merged["uncloud_context"] != "prod-ctx" {
		t.Fatalf("merged config = %v", merged)
	}
	project, _ := merged["project"].(map[string]any)
	if project["name"] != "app" || project["coordinator"] != "host-a" {
		t.Fatalf("merged project = %v", project)
	}
	hosts, _ := merged["hosts"].(map[string]any)
	if _, ok := hosts["host-a"]; !ok {
		t.Fatalf("merged hosts missing overlay host: %v", hosts)
	}
	textCode, textOut, _ := captureMain(t, []string{"--env", "production", "--config", configPath, "config", "get"})
	if textCode != 0 || !strings.Contains(textOut, "schema = 1") || !strings.Contains(textOut, `name = "app"`) {
		t.Fatalf("config get text exit=%d output=%q", textCode, textOut)
	}
}

// Spec: CLI-016
func TestSliceIKeygen(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	code, stdout, stderr := captureMain(t, []string{"--json", "keygen", "--print-private-key"})
	if code != 0 {
		t.Fatalf("keygen exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	payload := decodeEnvelope(t, stdout)
	if payload["command"] != "keygen" || payload["ok"] != true {
		t.Fatalf("keygen envelope = %s", stdout)
	}
	data, _ := payload["data"].(map[string]any)
	publicKey, _ := data["public_key"].(string)
	privateKeyEncoded, _ := data["private_key"].(string)
	if publicKey == "" || privateKeyEncoded == "" {
		t.Fatalf("keygen data = %v", payload["data"])
	}
	privateKey, err := sign.ParsePrivateKey(privateKeyEncoded)
	if err != nil {
		t.Fatalf("parse generated private key: %v", err)
	}
	if _, err := sign.ParsePublicKey(publicKey); err != nil {
		t.Fatalf("parse generated public key: %v", err)
	}
	if sign.PublicKeyBase64(privateKey) != publicKey {
		t.Fatal("generated public key does not match private key")
	}
	textCode, textOut, _ := captureMain(t, []string{"keygen", "--print-private-key"})
	if textCode != 0 || !strings.Contains(textOut, "public_key: ") || !strings.Contains(textOut, "private_key: ") {
		t.Fatalf("keygen text exit=%d output=%q", textCode, textOut)
	}
	outPath := filepath.Join(t.TempDir(), "signing.key")
	fileCode, fileOut, _ := captureMain(t, []string{"--json", "keygen", "--out", outPath})
	if fileCode != 0 {
		t.Fatalf("keygen --out exit=%d output=%s", fileCode, fileOut)
	}
	info, statErr := os.Stat(outPath)
	if statErr != nil {
		t.Fatalf("keygen --out did not create file: %v", statErr)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("keygen --out mode = %04o, want 0600", info.Mode().Perm())
	}
	filePayload := decodeEnvelope(t, fileOut)
	fileData, _ := filePayload["data"].(map[string]any)
	if fileData["private_key"] != nil {
		t.Fatalf("keygen --out leaked private key in output: %v", fileData)
	}
	if fileData["private_key_file"] != outPath {
		t.Fatalf("keygen --out file path = %v", fileData["private_key_file"])
	}
	noFlagsCode, noFlagsOut, _ := captureMain(t, []string{"--json", "keygen"})
	if noFlagsCode != 2 || !strings.Contains(noFlagsOut, "--print-private-key") {
		t.Fatalf("keygen without output selection exit=%d output=%s", noFlagsCode, noFlagsOut)
	}
	badCode, badOut, _ := captureMain(t, []string{"--json", "keygen", "extra"})
	if badCode != 2 {
		t.Fatalf("keygen extra arg exit=%d want 2; stdout=%s", badCode, badOut)
	}
	badPayload := decodeEnvelope(t, badOut)
	badError, _ := badPayload["error"].(map[string]any)
	if badError["code"] != "usage_error" {
		t.Fatalf("keygen extra arg error = %s", badOut)
	}
}

func TestSliceIPostParseConfigErrorUsesUsageErrorCode(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	missingConfig := filepath.Join(t.TempDir(), "missing.toml")
	code, stdout, _ := captureMain(t, []string{"--json", "--env", "production", "--config", missingConfig, "status"})
	if code != 2 {
		t.Fatalf("status missing config exit=%d want 2; stdout=%s", code, stdout)
	}
	payload := decodeEnvelope(t, stdout)
	errorPayload, _ := payload["error"].(map[string]any)
	if errorPayload["code"] != "usage_error" {
		t.Fatalf("status missing config error = %s", stdout)
	}
}

func TestSliceIParseCommandNewCommands(t *testing.T) {
	t.Parallel()
	cases := []struct {
		args []string
		want string
		rest int
	}{
		{[]string{"config", "validate", "--x"}, "config validate", 1},
		{[]string{"config", "get"}, "config get", 0},
		{[]string{"keygen"}, "keygen", 0},
	}
	for _, tc := range cases {
		command, rest, err := parseCommand(tc.args)
		if err != nil || command != tc.want || len(rest) != tc.rest {
			t.Fatalf("parseCommand(%v) = %q %v %v", tc.args, command, rest, err)
		}
	}
	for _, args := range [][]string{{"config"}, {"config", "bogus"}} {
		if _, _, err := parseCommand(args); err == nil {
			t.Fatalf("parseCommand(%v) accepted", args)
		}
	}
}

func TestSliceIBackupDryRunTextPlan(t *testing.T) {
	output := captureStdout(t, func() {
		printText("backup run", &backup.BackupResult{
			RunID: "run-1", Status: "dry_run", DryRun: true,
			Plan: &backup.BackupPlan{
				RunID: "run-1", Coordinator: "host-a", QuiesceServices: []string{"app", "web"},
				Components: []backup.BackupPlanComponent{
					{Name: "db", Host: "host-a", Type: "postgres", Service: "db", Action: "dump-stream"},
				},
			},
		})
	})
	for _, want := range []string{
		"backup run-1: status=dry_run",
		"plan: run_id=run-1 coordinator=host-a",
		"quiesce_services: app, web",
		"component: name=db host=host-a type=postgres service=db action=dump-stream",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("backup dry-run text missing %q:\n%s", want, output)
		}
	}
}

func TestSliceIOfflineDrillDryRunTextPlan(t *testing.T) {
	output := captureStdout(t, func() {
		printText("drill offline", &drill.OfflineDrillResult{
			RunID: "run-1", Success: true, DryRun: true,
			Plan: &drill.OfflineDrillPlan{
				RunID: "run-1",
				Components: []drill.OfflineDrillPlanItem{
					{Name: "db", Type: "postgres", SnapshotID: "00000001", Scratch: "throwaway", Check: "query"},
				},
			},
		})
	})
	for _, want := range []string{
		"offline drill run=run-1 success=true",
		"plan: run_id=run-1",
		"component: name=db type=postgres snapshot=00000001 scratch=throwaway check=query",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("offline drill text missing %q:\n%s", want, output)
		}
	}
}

func TestSliceIBackupListTextTable(t *testing.T) {
	output := captureStdout(t, func() {
		printText("backup list", &backupListResult{Runs: []operator.BackupListEntry{
			{RunID: "run-1", Status: "committed", Valid: true, ComponentCount: 3, StartedAt: "t0", FinishedAt: "t1"},
			{RunID: "run-2", Status: "failed", Valid: false, Tombstoned: true, Reason: "bad", Error: "boom"},
		}})
	})
	for _, want := range []string{
		"RUN_ID", "STATUS", "VALID", "COMPONENTS",
		"run-1", "committed", "true", "3",
		"run-2", "failed", "tombstoned", "reason=bad", "error=boom",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("backup list text missing %q:\n%s", want, output)
		}
	}
	if strings.Contains(output, `"runs"`) {
		t.Fatalf("backup list text fell through to JSON:\n%s", output)
	}
}

func TestSliceIHelpListsNewCommands(t *testing.T) {
	code, stdout, _ := captureMain(t, []string{"--help"})
	if code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	for _, want := range []string{
		"config validate|get", "keygen", "backup run|list", "drill offline|live",
		"extract", "iam policy", "[--config <path>] [--env <env>]",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("help missing %q:\n%s", want, stdout)
		}
	}
	extractHelp := commandHelp("extract")
	for _, want := range []string{"db.dump", "db.sql", "db.sqlite", "Postgres", "MySQL", "SQLite", "[--config <path>] [--env <env>]"} {
		if !strings.Contains(extractHelp, want) {
			t.Fatalf("extract help missing %q:\n%s", want, extractHelp)
		}
	}
	iamHelp := commandHelp("iam policy")
	for _, want := range []string{"--role", "coordinator", "peer", "drill", "live-target", "operator-ro", "[--config <path>] [--env <env>]"} {
		if !strings.Contains(iamHelp, want) {
			t.Fatalf("iam policy help missing %q:\n%s", want, iamHelp)
		}
	}
	for _, spec := range commandSpecs {
		if !strings.Contains(commandHelp(spec.Name), "[--config <path>] [--env <env>]") {
			t.Fatalf("help for %q missing optional global flags:\n%s", spec.Name, commandHelp(spec.Name))
		}
	}
}

func TestSliceIConfigGetDotPath(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	code, stdout, stderr := captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "config", "get", "drivers.db.host",
	})
	if code != 0 {
		t.Fatalf("config get dot path exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	payload := decodeEnvelope(t, stdout)
	data, _ := payload["data"].(map[string]any)
	if data["path"] != "drivers.db.host" || data["value"] != "host-a" {
		t.Fatalf("config get dot path data = %v", payload["data"])
	}
	if _, ok := data["config"].(map[string]any); !ok {
		t.Fatalf("config get dot path omitted config map: %s", stdout)
	}
	textCode, textOut, _ := captureMain(t, []string{
		"--env", "production", "--config", configPath, "config", "get", "drivers.db.host",
	})
	if textCode != 0 || textOut != "host-a\n" {
		t.Fatalf("config get scalar text exit=%d output=%q", textCode, textOut)
	}
	mapCode, mapOut, _ := captureMain(t, []string{
		"--env", "production", "--config", configPath, "config", "get", "drivers.db",
	})
	if mapCode != 0 || !strings.Contains(mapOut, `"type": "postgres"`) || !strings.Contains(mapOut, `"service": "db"`) {
		t.Fatalf("config get map text exit=%d output=%q", mapCode, mapOut)
	}
	listCode, listOut, _ := captureMain(t, []string{
		"--env", "production", "--config", configPath, "config", "get", "project.compose",
	})
	if listCode != 0 || !strings.Contains(listOut, `"compose.yaml"`) {
		t.Fatalf("config get list text exit=%d output=%q", listCode, listOut)
	}
	missingCode, missingOut, _ := captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "config", "get", "drivers.db.missing",
	})
	if missingCode != 2 {
		t.Fatalf("config get missing path exit=%d stdout=%s", missingCode, missingOut)
	}
	missingPayload := decodeEnvelope(t, missingOut)
	missingErr, _ := missingPayload["error"].(map[string]any)
	if missingErr["code"] != "usage_error" || !strings.Contains(fmt.Sprint(missingErr["message"]), "not found") {
		t.Fatalf("config get missing path error = %s", missingOut)
	}
}

func TestSliceIConfigGetRawAndLines(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	rawCode, rawOut, rawErr := captureMain(t, []string{
		"--env", "production", "--config", configPath, "config", "get", "--raw",
	})
	if rawCode != 0 || rawErr != "" {
		t.Fatalf("config get --raw exit=%d stderr=%s", rawCode, rawErr)
	}
	var merged map[string]any
	if err := json.Unmarshal([]byte(rawOut), &merged); err != nil {
		t.Fatalf("config get --raw output is not JSON: %v\n%s", err, rawOut)
	}
	project, _ := merged["project"].(map[string]any)
	if project["name"] != "app" {
		t.Fatalf("config get --raw project = %v", merged["project"])
	}
	linesCode, linesOut, _ := captureMain(t, []string{
		"--env", "production", "--config", configPath, "config", "get", "--lines", "project.compose",
	})
	if linesCode != 0 || linesOut != "compose.yaml\n" {
		t.Fatalf("config get --lines exit=%d output=%q", linesCode, linesOut)
	}
	mapLinesCode, mapLinesOut, _ := captureMain(t, []string{
		"--env", "production", "--config", configPath, "config", "get", "--lines", "drivers",
	})
	if mapLinesCode != 0 || mapLinesOut != "db\n" {
		t.Fatalf("config get --lines map exit=%d output=%q", mapLinesCode, mapLinesOut)
	}
	rawPathCode, rawPathOut, _ := captureMain(t, []string{
		"--env", "production", "--config", configPath, "config", "get", "--raw", "drivers.db.host",
	})
	if rawPathCode != 0 || rawPathOut != "host-a\n" {
		t.Fatalf("config get --raw path exit=%d output=%q", rawPathCode, rawPathOut)
	}
	missingPathCode, _, _ := captureMain(t, []string{
		"--env", "production", "--config", configPath, "config", "get", "--lines",
	})
	if missingPathCode != 2 {
		t.Fatalf("config get --lines without path exit=%d", missingPathCode)
	}
}

func TestSliceIConfigGetHonorsInsecureS3EnvFile(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	basePath := filepath.Join(dir, "fudge.toml")
	base := strings.Replace(readTestFile(t, basePath), "https://s3.example.com", "http://127.0.0.1:9000", 1)
	if err := os.WriteFile(basePath, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(dir, "env.production.sh")
	envContent := readTestFile(t, envPath) + "FUDGE_ALLOW_INSECURE_S3=\"1\"\nFUDGE_E2E_TEST_MODE=\"1\"\n"
	if err := os.WriteFile(envPath, []byte(envContent), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "config", "get", "drivers.db.host",
	})
	if code != 0 {
		t.Fatalf("insecure config get exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	payload := decodeEnvelope(t, stdout)
	data, _ := payload["data"].(map[string]any)
	if data["value"] != "host-a" {
		t.Fatalf("insecure config get data = %v", payload["data"])
	}
}

// Spec: CLI-022
func TestSliceICoordinatorIAMPolicyRestrictsDeleteObject(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	code, stdout, stderr := captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "iam", "policy", "--role", "coordinator",
	})
	if code != 0 {
		t.Fatalf("iam policy coordinator exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	payload := decodeEnvelope(t, stdout)
	data, _ := payload["data"].(map[string]any)
	policy, ok := data["policy"].(map[string]any)
	if !ok {
		t.Fatalf("iam policy payload missing policy: %v", data)
	}
	statements, _ := policy["Statement"].([]any)
	allowed := func(action, key string) bool {
		arn := "arn:aws:s3:::bucket/" + key
		for _, rawStatement := range statements {
			statement, _ := rawStatement.(map[string]any)
			if statement["Effect"] != "Allow" {
				continue
			}
			if !stringListContains(statement["Action"], action) {
				continue
			}
			for _, resource := range stringList(statement["Resource"]) {
				if strings.HasSuffix(resource, "*") {
					if strings.HasPrefix(arn, strings.TrimSuffix(resource, "*")) {
						return true
					}
				} else if resource == arn {
					return true
				}
			}
		}
		return false
	}
	for _, key := range []string{"app/production/runs/run-1.json", "app/production/drills/offline/latest.json"} {
		if allowed("s3:DeleteObject", key) {
			t.Fatalf("coordinator policy allows DeleteObject on %s", key)
		}
		if !allowed("s3:PutObject", key) {
			t.Fatalf("coordinator policy denies PutObject on %s", key)
		}
	}
	for _, key := range []string{
		"app/production/restic/data/abc",
		"app/production/locks/lease.json",
		"app/production/state/quiesce.json",
		"app/production/probes/probe.json",
		"app/production/live/staging/state/quiesce.json",
	} {
		if !allowed("s3:DeleteObject", key) {
			t.Fatalf("coordinator policy denies DeleteObject on %s", key)
		}
	}
}

func stringList(value any) []string {
	if list, ok := value.([]any); ok {
		result := make([]string, 0, len(list))
		for _, item := range list {
			if text, ok := item.(string); ok {
				result = append(result, text)
			}
		}
		return result
	}
	if text, ok := value.(string); ok {
		return []string{text}
	}
	return nil
}

func stringListContains(value any, target string) bool {
	for _, item := range stringList(value) {
		if item == target {
			return true
		}
	}
	return false
}

// Spec: CLI-022
func TestSliceIIAMPolicyRejectsBucketMetacharacters(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	basePath := filepath.Join(dir, "fudge.toml")
	base := strings.Replace(readTestFile(t, basePath), `bucket = "bucket"`, `bucket = "*"`, 1)
	if err := os.WriteFile(basePath, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "iam", "policy", "--role", "coordinator",
	})
	if code != 2 {
		t.Fatalf("iam policy with wildcard bucket exit=%d want 2; stdout=%s", code, stdout)
	}
}

// Spec: CLI-022
func TestSliceIIAMPolicyMatchesReferenceFiles(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	cases := []struct {
		role     string
		fileName string
	}{
		{"coordinator", "coordinator.json"},
		{"peer", "peer.json"},
		{"drill", "drill.json"},
		{"live-target", "live-target.json"},
		{"operator-ro", "operator-read-only.json"},
	}
	for _, tc := range cases {
		reference := readTestFile(t, filepath.Join("..", "..", "e2e", "iac", "common", "iam", tc.fileName))
		expected := strings.NewReplacer(
			"<bucket>", "bucket", "<project>", "app", "<env>", "production", "<target-env>", "staging",
		).Replace(reference)
		code, stdout, stderr := captureMain(t, []string{
			"--env", "production", "--config", configPath, "iam", "policy", "--role", tc.role,
		})
		if code != 0 {
			t.Fatalf("iam policy %s exit=%d stdout=%s stderr=%s", tc.role, code, stdout, stderr)
		}
		if strings.TrimSpace(stdout) != strings.TrimSpace(expected) {
			t.Fatalf("iam policy %s mismatch:\n%s\nwant:\n%s", tc.role, stdout, expected)
		}
		jsonCode, jsonOut, _ := captureMain(t, []string{
			"--json", "--env", "production", "--config", configPath, "iam", "policy", "--role", tc.role,
		})
		if jsonCode != 0 {
			t.Fatalf("iam policy json %s exit=%d output=%s", tc.role, jsonCode, jsonOut)
		}
		payload := decodeEnvelope(t, jsonOut)
		data, _ := payload["data"].(map[string]any)
		if data["role"] != tc.role {
			t.Fatalf("iam policy json role = %v", data["role"])
		}
		policy, ok := data["policy"].(map[string]any)
		if !ok || policy["Version"] != "2012-10-17" {
			t.Fatalf("iam policy json policy = %v", data["policy"])
		}
	}
	renderPolicy := func(role string) map[string]any {
		code, stdout, stderr := captureMain(t, []string{
			"--json", "--env", "production", "--config", configPath, "iam", "policy", "--role", role,
		})
		if code != 0 {
			t.Fatalf("iam policy %s exit=%d stdout=%s stderr=%s", role, code, stdout, stderr)
		}
		payload := decodeEnvelope(t, stdout)
		data, _ := payload["data"].(map[string]any)
		policy, ok := data["policy"].(map[string]any)
		if !ok {
			t.Fatalf("iam policy %s payload missing policy: %v", role, data)
		}
		return policy
	}
	allows := func(statements []any, action, key string) bool {
		arn := "arn:aws:s3:::bucket/" + key
		for _, rawStatement := range statements {
			statement, _ := rawStatement.(map[string]any)
			if statement["Effect"] != "Allow" || !stringListContains(statement["Action"], action) {
				continue
			}
			for _, resource := range stringList(statement["Resource"]) {
				if strings.HasSuffix(resource, "*") {
					if strings.HasPrefix(arn, strings.TrimSuffix(resource, "*")) {
						return true
					}
				} else if resource == arn {
					return true
				}
			}
		}
		return false
	}
	listPrefixes := func(statements []any) []string {
		var prefixes []string
		for _, rawStatement := range statements {
			statement, _ := rawStatement.(map[string]any)
			if statement["Effect"] != "Allow" || !stringListContains(statement["Action"], "s3:ListBucket") {
				continue
			}
			condition, _ := statement["Condition"].(map[string]any)
			stringLike, _ := condition["StringLike"].(map[string]any)
			prefixes = append(prefixes, stringList(stringLike["s3:prefix"])...)
		}
		return prefixes
	}
	peerStatements, _ := renderPolicy("peer")["Statement"].([]any)
	for _, key := range []string{"app/production/restic/keys/x", "app/production/restic/config"} {
		for _, action := range []string{"s3:PutObject", "s3:AbortMultipartUpload"} {
			if allows(peerStatements, action, key) {
				t.Fatalf("peer policy allows %s on %s", action, key)
			}
		}
		if !allows(peerStatements, "s3:GetObject", key) {
			t.Fatalf("peer policy denies GetObject on %s", key)
		}
	}
	if !allows(peerStatements, "s3:GetObject", "app/production/runs/run-1.json") {
		t.Fatal("peer policy denies GetObject on signed run record")
	}
	for _, key := range []string{
		"app/production/restic/data/x",
		"app/production/restic/index/x",
		"app/production/restic/snapshots/x",
		"app/production/restic/locks/x",
	} {
		for _, action := range []string{"s3:PutObject", "s3:AbortMultipartUpload"} {
			if !allows(peerStatements, action, key) {
				t.Fatalf("peer policy denies %s on %s", action, key)
			}
		}
	}
	if !allows(peerStatements, "s3:DeleteObject", "app/production/restic/locks/x") {
		t.Fatal("peer policy denies DeleteObject on restic/locks/x")
	}
	for _, key := range []string{
		"app/production/restic/data/x",
		"app/production/restic/keys/x",
		"app/production/locks/lease.json",
	} {
		if allows(peerStatements, "s3:DeleteObject", key) {
			t.Fatalf("peer policy allows DeleteObject on %s", key)
		}
	}
	for _, role := range []string{"peer", "drill", "live-target"} {
		statements, _ := renderPolicy(role)["Statement"].([]any)
		prefixes := listPrefixes(statements)
		foundLease := false
		foundTombstones := false
		for _, prefix := range prefixes {
			if prefix == "app/production/locks/*" {
				t.Fatalf("%s policy lists locks/*: %v", role, prefixes)
			}
			if prefix == "app/production/locks/lease.json" {
				foundLease = true
			}
			if prefix == "app/production/runs/tombstones/*" {
				foundTombstones = true
			}
		}
		if !foundLease {
			t.Fatalf("%s policy missing exact lease ListBucket prefix: %v", role, prefixes)
		}
		if role == "peer" && !foundTombstones {
			t.Fatalf("peer policy missing runs/tombstones/* ListBucket prefix: %v", prefixes)
		}
	}
	for _, args := range [][]string{
		{"--json", "--env", "production", "--config", configPath, "iam", "policy"},
		{"--json", "--env", "production", "--config", configPath, "iam", "policy", "--role", "bogus"},
	} {
		code, stdout, _ := captureMain(t, args)
		if code != 2 {
			t.Fatalf("iam args %v exit=%d want 2; stdout=%s", args, code, stdout)
		}
		payload := decodeEnvelope(t, stdout)
		errorPayload, _ := payload["error"].(map[string]any)
		if errorPayload["code"] != "usage_error" {
			t.Fatalf("iam args %v error = %s", args, stdout)
		}
	}
	if _, _, err := parseCommand([]string{"iam"}); err == nil {
		t.Fatal("parseCommand(i am) accepted")
	}
	if _, _, err := parseCommand([]string{"iam", "bogus"}); err == nil {
		t.Fatal("parseCommand(i am bogus) accepted")
	}
}

func TestSliceIConfigValidateAccumulatesIssues(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	compose := `services:
  web:
    image: nginx:latest
    volumes:
      - data:/data
`
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(compose), 0o600); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(dir, "env.production.sh")
	envContent := readTestFile(t, envPath)
	kept := []string{}
	for _, line := range strings.Split(envContent, "\n") {
		if strings.HasPrefix(line, "FUDGE_S3_READONLY_") {
			continue
		}
		kept = append(kept, line)
	}
	if err := os.WriteFile(envPath, []byte(strings.Join(kept, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "config", "validate",
	})
	if code != 2 {
		t.Fatalf("invalid config validate exit=%d want 2; stdout=%s", code, stdout)
	}
	payload := decodeEnvelope(t, stdout)
	errorPayload, _ := payload["error"].(map[string]any)
	message, _ := errorPayload["message"].(string)
	if !strings.Contains(message, "compose:") || !strings.Contains(message, "secrets:drill:") {
		t.Fatalf("config validate did not accumulate issues: %q", message)
	}
	data, _ := payload["data"].(map[string]any)
	issues, _ := data["issues"].([]any)
	if len(issues) < 2 {
		t.Fatalf("config validate issues = %v", data["issues"])
	}
	textCode, textOut, textErr := captureMain(t, []string{
		"--env", "production", "--config", configPath, "config", "validate",
	})
	if textCode != 2 || !strings.Contains(textOut, "compose:") || !strings.Contains(textOut, "secrets:drill:") {
		t.Fatalf("config validate text exit=%d stdout=%q", textCode, textOut)
	}
	if strings.Contains(textErr, "compose:") || strings.Contains(textErr, "secrets:drill:") || !strings.Contains(textErr, "config validation failed") {
		t.Fatalf("config validate duplicated stderr: %q", textErr)
	}
}

// Spec: CLI-003
func TestRecoverPlanConfigAndComposeErrorsExitTwo(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services:\n  web:\n    image: nginx:latest\n    volumes:\n      - data:/data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := captureMain(t, []string{"--json", "--env", "production", "--config", configPath, "recover", "--plan"})
	if code != 2 {
		t.Fatalf("recover --plan compose error exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	payload := decodeEnvelope(t, stdout)
	errorPayload, _ := payload["error"].(map[string]any)
	if errorPayload["code"] != "usage_error" {
		t.Fatalf("recover --plan compose error = %s", stdout)
	}
}

type parsedScaffoldStep struct {
	command    string
	env        string
	configPath string
	allowTOFU  bool
}

func parseScaffoldNextStep(t *testing.T, step string) parsedScaffoldStep {
	t.Helper()
	if !strings.HasPrefix(step, "run: ") {
		t.Fatalf("unexpected scaffold next step %q", step)
	}
	fields := strings.Fields(strings.TrimPrefix(step, "run: "))
	if len(fields) < 2 || fields[0] != "fudgectl" {
		t.Fatalf("scaffold next step is not a fudgectl command: %q", step)
	}
	globals, remaining, err := extractGlobals(fields[1:])
	if err != nil {
		t.Fatalf("parse globals of %q: %v", step, err)
	}
	command, commandArgs, err := parseCommand(remaining)
	if err != nil {
		t.Fatalf("parse command of %q: %v", step, err)
	}
	set := flagSetFor(command)
	if err := parseUsageFlags(commandArgs, set); err != nil {
		t.Fatalf("parse flags of %q: %v", step, err)
	}
	return parsedScaffoldStep{command: command, env: globals.EnvName, configPath: globals.ConfigPath, allowTOFU: set.bool("allow-tofu")}
}

// Spec: CLI-017
func TestScaffoldNextStepsParseAndTargetEnvs(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	result, _ := newScaffoldResult(dir, "app", "production", "production-live", scaffoldMode{withLiveTarget: true})
	steps := scaffoldNextSteps(result, true, false, false)
	indexByCommandEnv := map[string]int{}
	allowTOFU := map[string]bool{}
	for index, step := range steps {
		if !strings.HasPrefix(step, "run: ") {
			continue
		}
		parsed := parseScaffoldNextStep(t, step)
		if parsed.configPath != result.ConfigPath {
			t.Fatalf("step %q config = %q, want %q", step, parsed.configPath, result.ConfigPath)
		}
		key := parsed.command + "|" + parsed.env
		indexByCommandEnv[key] = index
		if parsed.command == "init" {
			allowTOFU[parsed.env] = parsed.allowTOFU
		}
	}
	for _, want := range []string{
		"config validate|production", "iam policy|production", "init|production", "sync|production", "doctor|production",
		"backup run|production", "drill offline|production",
		"config validate|production-live", "iam policy|production-live", "init|production-live",
		"sync|production-live", "doctor|production-live",
		"drill live|production",
	} {
		if _, ok := indexByCommandEnv[want]; !ok {
			t.Fatalf("scaffold next steps missing %s: %v", want, steps)
		}
	}
	if _, ok := indexByCommandEnv["drill live|production-live"]; ok {
		t.Fatalf("scaffold next steps emitted drill live with live env: %v", steps)
	}
	for _, env := range []string{"production", "production-live"} {
		if !allowTOFU[env] {
			t.Fatalf("scaffold next steps init for %s missing --allow-tofu: %v", env, steps)
		}
		if indexByCommandEnv["init|"+env] >= indexByCommandEnv["sync|"+env] {
			t.Fatalf("scaffold next steps init for %s not before sync: %v", env, steps)
		}
	}
	if indexByCommandEnv["init|production-live"] >= indexByCommandEnv["drill live|production"] {
		t.Fatalf("scaffold next steps live init not before drill live: %v", steps)
	}
	onlyResult, _ := newScaffoldResult(dir, "app", "production", "production-live", scaffoldMode{onlyLive: true, withLiveTarget: true})
	onlySteps := scaffoldNextSteps(onlyResult, true, true, false)
	onlyEnvs := map[string]string{}
	onlyInitTOFU := false
	for _, step := range onlySteps {
		if !strings.HasPrefix(step, "run: ") {
			continue
		}
		parsed := parseScaffoldNextStep(t, step)
		onlyEnvs[parsed.command] = parsed.env
		if parsed.command == "init" {
			onlyInitTOFU = parsed.allowTOFU
		}
	}
	if onlyEnvs["init"] != "production-live" || onlyEnvs["drill live"] != "production" || !onlyInitTOFU {
		t.Fatalf("only-live next steps envs=%v initAllowTOFU=%v steps=%v", onlyEnvs, onlyInitTOFU, onlySteps)
	}
}

// Spec: CLI-018
func TestHelpJSONSchemaParity(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	cases := []struct {
		args        []string
		command     string
		wantCommand string
	}{
		{args: []string{"--json", "--help"}, command: "", wantCommand: "help"},
		{args: []string{"--json", "-h"}, command: "", wantCommand: "help"},
		{args: []string{"--json", "help"}, command: "", wantCommand: "help"},
		{args: []string{"--json", "restore", "--help"}, command: "restore", wantCommand: "help"},
		{args: []string{"--json", "help", "drill", "live"}, command: "drill live", wantCommand: "help"},
	}
	for _, tc := range cases {
		code, stdout, stderr := captureMain(t, tc.args)
		if code != 0 || stderr != "" {
			t.Fatalf("%v exit=%d stdout=%s stderr=%s", tc.args, code, stdout, stderr)
		}
		payload := decodeEnvelope(t, stdout)
		data, _ := payload["data"].(map[string]any)
		if payload["command"] != tc.wantCommand || data["command"] != tc.command {
			t.Fatalf("%v envelope command=%v data.command=%v", tc.args, payload["command"], data["command"])
		}
		usage, ok := data["usage"].(string)
		if !ok || usage != sign.RedactDefault(commandHelp(tc.command)) {
			t.Fatalf("%v usage schema/type mismatch: %T %q", tc.args, data["usage"], usage)
		}
	}
}

func TestSliceIBackupListLimitZeroReturnsNoRuns(t *testing.T) {
	t.Setenv("FUDGE_ENV", "")
	dir := t.TempDir()
	configPath := writeSliceIConfig(t, dir)
	code, stdout, stderr := captureMain(t, []string{
		"--json", "--env", "production", "--config", configPath, "backup", "list", "--limit", "0",
	})
	if code != 0 {
		t.Fatalf("backup list --limit 0 exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	payload := decodeEnvelope(t, stdout)
	data, _ := payload["data"].(map[string]any)
	runs, ok := data["runs"].([]any)
	if !ok || len(runs) != 0 {
		t.Fatalf("backup list --limit 0 runs = %v (ok=%v)", data["runs"], ok)
	}
}
