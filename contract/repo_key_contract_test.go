package contract

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

type repoKeyContractResult struct {
	Role           string                     `json:"role"`
	KeyID          string                     `json:"key_id"`
	Added          bool                       `json:"added"`
	PreviousKeyIDs []string                   `json:"previous_key_ids"`
	RemovedKeyIDs  []string                   `json:"removed_key_ids"`
	Sync           *provision.ReconcileResult `json:"sync"`
}

type repoKeyEnvelope struct {
	OK    bool                  `json:"ok"`
	Data  repoKeyContractResult `json:"data"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func seedRepoKeyState(t *testing.T, stateDir string) {
	t.Helper()
	writeJSON(t, filepath.Join(stateDir, "restic_state.json"), map[string]any{
		"repo_exists": true,
		"snapshots":   []any{},
		"keys": []any{
			map[string]any{
				"id": "00000001", "userName": "", "hostName": "", "password": "repo-pass",
				"current": true, "created": "2026-01-01T00:00:00Z",
			},
			map[string]any{
				"id": "00000002", "userName": "fudge:ct:production:drill", "hostName": "fudgedr",
				"password": "old-drill-pass", "current": false, "created": "2026-01-02T00:00:00Z",
			},
		},
	})
}

func appendRoleEnvKey(t *testing.T, envPath, key, value string) {
	t.Helper()
	data, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := string(data)
	if !strings.HasSuffix(updated, "\n") {
		updated += "\n"
	}
	updated += key + "=\"" + value + "\"\n"
	if err := os.WriteFile(envPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
}

func removeRoleEnvKey(t *testing.T, envPath, key string) {
	t.Helper()
	data, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), key+"=") {
			continue
		}
		filtered = append(filtered, line)
	}
	if err := os.WriteFile(envPath, []byte(strings.Join(filtered, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readHostEnvValue(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read host env %s: %v", path, err)
	}
	values, err := config.ParseEnvFile(data)
	if err != nil {
		t.Fatalf("parse host env %s: %v", path, err)
	}
	return values
}

func resticStateKeys(t *testing.T, stateDir string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(stateDir, "restic_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	return state.Keys
}

func parseRepoKeyEnvelope(t *testing.T, result runResult) repoKeyEnvelope {
	t.Helper()
	var envelope repoKeyEnvelope
	if err := json.Unmarshal([]byte(result.stdout), &envelope); err != nil {
		t.Fatalf("parse repo key envelope: %v\nstdout=%s\nstderr=%s", err, result.stdout, result.stderr)
	}
	return envelope
}

func parseRepoKeyResult(t *testing.T, result runResult) repoKeyContractResult {
	t.Helper()
	var parsed repoKeyContractResult
	if err := json.Unmarshal([]byte(result.stdout), &parsed); err != nil {
		t.Fatalf("parse repo key result: %v\nstdout=%s\nstderr=%s", err, result.stdout, result.stderr)
	}
	return parsed
}

func findKeyByID(keys []map[string]any, id string) map[string]any {
	for _, key := range keys {
		if key["id"] == id {
			return key
		}
	}
	return nil
}

func assertRepoKeyLeaseReleased(t *testing.T, store *s3store.Store) {
	t.Helper()
	info, _, err := s3store.LoadLease(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if info != nil && !info.Released {
		t.Fatalf("repo key lease still active: %+v", info)
	}
}

// Spec: CLI-023, STO-016, STO-017, STO-020, STO-022
func TestRepoKeyRotateContract(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	seedRepoKeyState(t, h.stateDir)
	hostEnvPath := filepath.Join(h.hostDir, "fudge.env")
	if got := readHostEnvValue(t, hostEnvPath)["RESTIC_PASSWORD"]; got != "repo-pass" {
		t.Fatalf("initial host RESTIC_PASSWORD = %q, want repo-pass", got)
	}
	envPath := filepath.Join(h.repoDir, "env.production.sh")
	removeRoleEnvKey(t, envPath, "RESTIC_PASSWORD_DRILL")

	missing := h.runFudgectl([]string{"repo", "rotate-key", "--role", "drill", "--dry-run"})
	if missing.exitCode != 2 || !strings.Contains(missing.stdout, "RESTIC_PASSWORD_DRILL") {
		t.Fatalf("missing role password: exit=%d stdout=%s stderr=%s", missing.exitCode, missing.stdout, missing.stderr)
	}
	noYes := h.runFudgectl([]string{"repo", "rotate-key", "--role", "drill"})
	if noYes.exitCode != 2 || !strings.Contains(noYes.stdout, "--yes") {
		t.Fatalf("missing --yes: exit=%d stdout=%s stderr=%s", noYes.exitCode, noYes.stdout, noYes.stderr)
	}

	appendRoleEnvKey(t, envPath, "RESTIC_PASSWORD_DRILL", "drill-pass-new")

	resticLogPath := filepath.Join(h.stateDir, "restic.log")
	beforeLog, _ := os.ReadFile(resticLogPath)
	dry := h.runFudgectl([]string{"repo", "rotate-key", "--role", "drill", "--dry-run"})
	if dry.exitCode != 0 {
		t.Fatalf("dry-run rotate failed: exit=%d stdout=%s stderr=%s", dry.exitCode, dry.stdout, dry.stderr)
	}
	dryEnvelope := parseRepoKeyEnvelope(t, dry)
	if !dryEnvelope.OK || dryEnvelope.Data.Role != "drill" || !dryEnvelope.Data.Added || dryEnvelope.Data.KeyID != "" {
		t.Fatalf("dry-run data = %+v", dryEnvelope.Data)
	}
	if len(dryEnvelope.Data.PreviousKeyIDs) != 1 || dryEnvelope.Data.PreviousKeyIDs[0] != "00000002" {
		t.Fatalf("dry-run previous keys = %v", dryEnvelope.Data.PreviousKeyIDs)
	}
	if dryEnvelope.Data.Sync != nil {
		t.Fatalf("dry-run ran sync: %+v", dryEnvelope.Data.Sync)
	}
	if info, _, err := s3store.LoadLease(context.Background(), h.store); err != nil {
		t.Fatal(err)
	} else if info != nil {
		t.Fatalf("dry-run acquired lease: %+v", info)
	}
	if got := readHostEnvValue(t, hostEnvPath)["RESTIC_PASSWORD"]; got != "repo-pass" {
		t.Fatalf("dry-run changed host RESTIC_PASSWORD = %q", got)
	}
	afterLog, _ := os.ReadFile(resticLogPath)
	delta := strings.TrimPrefix(string(afterLog), string(beforeLog))
	for _, line := range strings.Split(strings.TrimSpace(delta), "\n") {
		if line == "" {
			continue
		}
		if !strings.Contains(line, `"key"`) || !strings.Contains(line, `"list"`) || !strings.Contains(line, `"--no-lock"`) {
			t.Fatalf("dry-run executed non-read-only restic command: %s", line)
		}
	}
	if len(resticStateKeys(t, h.stateDir)) != 2 {
		t.Fatalf("dry-run mutated restic keys: %v", resticStateKeys(t, h.stateDir))
	}

	add := h.runFudge("repo-key-add", []string{"--role", "drill"}, []byte(`{"password":"drill-pass-new"}`))
	if add.exitCode != 0 {
		t.Fatalf("repo-key-add failed: exit=%d stdout=%s stderr=%s", add.exitCode, add.stdout, add.stderr)
	}
	addResult := parseRepoKeyResult(t, add)
	if addResult.Role != "drill" || !addResult.Added || addResult.KeyID == "" || addResult.KeyID == "00000002" {
		t.Fatalf("repo-key-add result = %+v", addResult)
	}
	if len(addResult.PreviousKeyIDs) != 1 || addResult.PreviousKeyIDs[0] != "00000002" {
		t.Fatalf("repo-key-add previous keys = %v", addResult.PreviousKeyIDs)
	}
	assertRepoKeyLeaseReleased(t, h.store)
	keys := resticStateKeys(t, h.stateDir)
	if len(keys) != 3 || findKeyByID(keys, "00000001") == nil || findKeyByID(keys, "00000002") == nil {
		t.Fatalf("keys after add = %v", keys)
	}
	newKey := findKeyByID(keys, addResult.KeyID)
	if newKey == nil || newKey["userName"] != "fudge:ct:production:drill" || newKey["hostName"] != "fudgedr" || newKey["password"] != "drill-pass-new" {
		t.Fatalf("new key metadata wrong: %v", newKey)
	}

	remove := h.runFudge("repo-key-remove", []string{"--role", "drill", "--key-id", "00000002"}, nil)
	if remove.exitCode != 0 {
		t.Fatalf("repo-key-remove failed: exit=%d stdout=%s stderr=%s", remove.exitCode, remove.stdout, remove.stderr)
	}
	removeResult := parseRepoKeyResult(t, remove)
	if removeResult.Role != "drill" || len(removeResult.RemovedKeyIDs) != 1 || removeResult.RemovedKeyIDs[0] != "00000002" {
		t.Fatalf("repo-key-remove result = %+v", removeResult)
	}
	assertRepoKeyLeaseReleased(t, h.store)
	keys = resticStateKeys(t, h.stateDir)
	if len(keys) != 2 || findKeyByID(keys, "00000001") == nil || findKeyByID(keys, "00000002") != nil || findKeyByID(keys, addResult.KeyID) == nil {
		t.Fatalf("keys after remove = %v", keys)
	}

	malformed := h.runFudge("repo-key-remove", []string{"--role", "drill", "--key-id", "bad-id"}, nil)
	if malformed.exitCode == 0 {
		t.Fatalf("malformed key-id remove accepted: %s", malformed.stdout)
	}
	if keys := resticStateKeys(t, h.stateDir); len(keys) != 2 {
		t.Fatalf("malformed key-id remove mutated keys: %v", keys)
	}
	assertRepoKeyLeaseReleased(t, h.store)
}
