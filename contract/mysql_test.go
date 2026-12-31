package contract

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

func mysqlDockerScripts(t *testing.T, h *testHarness) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.stateDir, "docker.log"))
	if err != nil {
		t.Fatal(err)
	}
	scripts := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var entry struct {
			Argv []string `json:"argv"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("parse docker log: %v\n%s", err, line)
		}
		joined := strings.Join(entry.Argv, " ")
		if strings.Contains(joined, "mysql") {
			scripts = append(scripts, joined)
		}
	}
	return scripts
}

func mysqlDBComponent(t *testing.T, record s3store.RunRecord) s3store.ComponentRecord {
	t.Helper()
	for _, component := range record.Components {
		if component.Name == "db" {
			return component
		}
	}
	t.Fatalf("db component missing: %+v", record.Components)
	return s3store.ComponentRecord{}
}

func assertMySQLBackupMetadata(t *testing.T, component s3store.ComponentRecord, scripts []string) {
	t.Helper()
	if component.DBEngine != "mysql" || component.DBVersion != "8.0.36" || component.Database != "nextcloud" {
		t.Fatalf("mysql component metadata = %+v", component)
	}
	if component.Charset != "utf8mb4" || component.Collation != "utf8mb4_0900_ai_ci" {
		t.Fatalf("mysql charset/collation = %q/%q", component.Charset, component.Collation)
	}
	if component.Manifest == nil || component.Manifest.Version != 3 || component.Manifest.StreamSHA256 == "" {
		t.Fatalf("mysql manifest = %+v", component.Manifest)
	}
	if component.Manifest.Tables["`nextcloud`.`users`"] != 5 {
		t.Fatalf("mysql manifest tables = %+v", component.Manifest.Tables)
	}
	wantDump := `MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}" exec mysqldump -u root --single-transaction --routines --triggers --events --default-character-set=utf8mb4 --set-gtid-purged=OFF -- 'nextcloud'`
	found := false
	for _, script := range scripts {
		if strings.Contains(script, "mysqldump") {
			found = true
			if !strings.Contains(script, wantDump) {
				t.Fatalf("mysqldump script mismatch:\n%s", script)
			}
			if strings.Contains(script, "secret") || strings.Contains(script, "repo-pass") {
				t.Fatalf("secret literal in mysqldump argv: %s", script)
			}
		}
	}
	if !found {
		t.Fatalf("mysqldump invocation not logged")
	}
}

func assertMySQLRestoreLog(t *testing.T, scripts []string) {
	t.Helper()
	renames := 0
	hasCharset := false
	for _, script := range scripts {
		if strings.Contains(script, "CREATE DATABASE") && strings.Contains(script, "CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci") {
			hasCharset = true
		}
		if strings.Contains(script, "RENAME TABLE") {
			renames++
			if !strings.Contains(script, "`nextcloud`.`users` TO") || !strings.Contains(script, "TO `nextcloud`.`users`") {
				t.Fatalf("mysql rename not single atomic multi-table swap: %s", script)
			}
		}
	}
	if !hasCharset {
		t.Fatalf("restore did not create temp database with recorded charset/collation")
	}
	if renames != 1 {
		t.Fatalf("expected exactly one RENAME TABLE statement, got %d", renames)
	}
}

func assertMySQLPostMutationFailure(t *testing.T, h *testHarness, failed runResult) {
	t.Helper()
	var payload struct {
		Success      bool     `json:"success"`
		Lifecycle    string   `json:"lifecycle"`
		Error        string   `json:"error"`
		Mutated      []string `json:"mutated_components"`
		SafetyCopies []string `json:"safety_copies"`
	}
	if err := json.Unmarshal([]byte(failed.stdout), &payload); err != nil {
		t.Fatalf("parse failed mysql restore: %v\n%s", err, failed.stdout)
	}
	if payload.Success || payload.Lifecycle != "post_mutation_failure" {
		t.Fatalf("mysql failure payload = %+v", payload)
	}
	if len(payload.Mutated) == 0 || payload.Mutated[0] != "db" || len(payload.SafetyCopies) == 0 {
		t.Fatalf("mysql failure mutation/safety = %+v", payload)
	}
	if h.prodUC.containerRunning("web") || h.prodUC.containerRunning("files") {
		t.Fatal("mysql post-mutation failure started services")
	}
	state, err := loadContractQuiesceState(h, h.store)
	if err != nil || state == nil || len(state.SafetyResources) == 0 {
		t.Fatalf("mysql failure safety state = %+v err=%v", state, err)
	}
	if len(state.ScratchResources) != 0 {
		t.Fatalf("mysql post-mutation failure retained scratch state: %+v", state.ScratchResources)
	}
	data, err := os.ReadFile(filepath.Join(h.stateDir, "databases.json"))
	if err != nil {
		t.Fatalf("read mysql database state: %v", err)
	}
	var databases map[string]map[string]bool
	if err := json.Unmarshal(data, &databases); err != nil {
		t.Fatalf("parse mysql database state: %v\n%s", err, data)
	}
	for name := range databases["mysql"] {
		if strings.HasPrefix(name, "fudge_tmp_") {
			t.Fatalf("mysql post-mutation failure left temp database %q", name)
		}
	}
	safetyFound := false
	for _, safety := range state.SafetyResources {
		if strings.HasPrefix(safety, "db:mysql:") && strings.Contains(safety, "fudge_safety_") {
			safetyFound = true
		}
	}
	if !safetyFound {
		t.Fatalf("mysql failure state missing safety database resource: %+v", state.SafetyResources)
	}
}

// Spec: DRV-011, DRV-016, RST-009
func TestMySQLBackupRestoreContract(t *testing.T) {
	t.Parallel()
	h := newMySQLTestHarness(t)
	record := h.mustBackup()
	component := mysqlDBComponent(t, record)
	scripts := mysqlDockerScripts(t, h)
	assertMySQLBackupMetadata(t, component, scripts)
	restored := h.runFudge("restore", nil, nil)
	if restored.exitCode != 0 {
		t.Fatalf("mysql restore failed: exit=%d stdout=%s stderr=%s", restored.exitCode, restored.stdout, restored.stderr)
	}
	scripts = mysqlDockerScripts(t, h)
	assertMySQLRestoreLog(t, scripts)
	writeLiveCanaries(t, h)
	failed := h.runFudge("restore", nil, nil, "FAKE_FAIL_POST_SWAP_VERIFY=1")
	if failed.exitCode == 0 {
		t.Fatalf("mysql post-mutation failure restore succeeded: %s", failed.stdout)
	}
	assertMySQLPostMutationFailure(t, h, failed)
	invalid := newMySQLTestHarness(t)
	bad := invalid.runFudge("backup", nil, nil, "FAKE_MYSQL_CHARSET=utf8mb4;DROP")
	if bad.exitCode == 0 || !strings.Contains(bad.stdout+bad.stderr, "invalid mysql charset") {
		t.Fatalf("invalid mysql charset accepted: exit=%d stdout=%s stderr=%s", bad.exitCode, bad.stdout, bad.stderr)
	}
}
