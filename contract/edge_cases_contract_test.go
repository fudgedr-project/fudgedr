package contract

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func reviewHarnessLog(t *testing.T, h *testHarness, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.stateDir, name))
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatal(err)
	}
	return string(data)
}

func clearReviewHarnessLog(t *testing.T, h *testHarness, name string) {
	t.Helper()
	if err := os.Remove(filepath.Join(h.stateDir, name)); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func setHarnessPostgresPassword(t *testing.T, h *testHarness, password string) {
	t.Helper()
	path := filepath.Join(h.stateDir, "docker_state.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	containers, _ := state["containers"].(map[string]any)
	db, _ := containers["db-a"].(map[string]any)
	env, _ := db["env"].([]any)
	replaced := false
	for index, raw := range env {
		entry, ok := raw.(string)
		if ok && strings.HasPrefix(entry, "POSTGRES_PASSWORD=") {
			env[index] = "POSTGRES_PASSWORD=" + password
			replaced = true
		}
	}
	if !replaced {
		env = append(env, "POSTGRES_PASSWORD="+password)
	}
	db["env"] = env
	writeJSON(t, path, state)
}

// Spec: DRV-010
func TestReviewGapH1CommonPasswordCollision(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	rewriteReviewProductionGlobalsTar(t, h)
	setHarnessPostgresPassword(t, h, "postgres")
	record := h.mustBackup()
	clearReviewHarnessLog(t, h, "psql-stdin.log")
	assertRestoreSucceeds(t, h, record.RunID)
	stdinLog := reviewHarnessLog(t, h, "psql-stdin.log")
	if strings.Contains(stdinLog, "CREATE ROLE postgres") {
		t.Fatalf("common password collision caused CREATE ROLE postgres to be applied:\n%s", stdinLog)
	}
	dockerLog := reviewHarnessLog(t, h, "docker.log")
	if !strings.Contains(dockerLog, "SELECT rolname FROM pg_roles") {
		t.Fatalf("role lookup not observed in docker log")
	}
}

func writeReviewGapProbe(t *testing.T, binDir, name, logPath, queryFlag, matchText string, tempCount, safetyCount string) {
	t.Helper()
	body := fmt.Sprintf(`#!/usr/bin/env -S python3 -S
import sys
log = %q
args = sys.argv[1:]
if %q in args:
    q = args[args.index(%q)+1]
    with open(log, "a") as handle:
        handle.write(q + "\n")
    if %q in q:
        if "fudge_safety" in q:
            sys.stdout.write(%q + "\n")
        elif "fudge_tmp" in q:
            sys.stdout.write(%q + "\n")
        else:
            sys.stdout.write("0\n")
    else:
        sys.stdout.write("0\n")
sys.exit(0)
`, logPath, queryFlag, queryFlag, matchText, safetyCount, tempCount)
	writeReviewTool(t, filepath.Join(binDir, name), body)
}

func writeReviewGapDocker(t *testing.T, inspectJSON string) (string, string) {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dockerPath := filepath.Join(root, "docker")
	writeReviewTool(t, dockerPath, fmt.Sprintf(`#!/bin/sh
if [ "$1" = "inspect" ]; then
  printf '%%s\n' %q
  exit 0
fi
if [ "$1" = "exec" ]; then
  shift
  if [ "$1" = "-i" ]; then shift; fi
  shift
  PATH=%q:"$PATH" exec "$@"
fi
exit 1
`, inspectJSON, binDir))
	return dockerPath, binDir
}

type reviewGapDBEngine struct {
	name, driverType, inspect, probe, flag string
}

func reviewGapDBEngines() []reviewGapDBEngine {
	return []reviewGapDBEngine{
		{
			name: "postgres", driverType: "postgres",
			inspect: `[{"Id":"cid","Config":{"Image":"postgres:16","Env":["POSTGRES_USER=postgres"]},"Mounts":[]}]`,
			probe:   "psql", flag: "-c",
		},
		{
			name: "mysql", driverType: "mysql",
			inspect: `[{"Id":"cid","Config":{"Image":"mysql:8.0","Env":["MYSQL_ROOT_PASSWORD=secret","MYSQL_DATABASE=app"]},"Mounts":[]}]`,
			probe:   "mysql", flag: "-e",
		},
	}
}

func reviewGapCollisionSource(engine reviewGapDBEngine, manifest *s3store.VerificationManifest) (s3store.ComponentRecord, *drivers.PreflightOutcome, config.DriverConfig) {
	source := s3store.ComponentRecord{
		Name: "db", Type: engine.driverType, MediaKind: s3store.MediaKindStream, SnapshotID: "00000001",
		Database: "app", DBVersion: "16.4", GlobalsPolicy: "iac", Manifest: manifest,
	}
	outcome := &drivers.PreflightOutcome{ContainerID: "cid", Host: "host-a", Database: "app", DBVersion: "16.4"}
	if engine.driverType == "mysql" {
		source.DBVersion = "8.0.36"
		source.Charset = "utf8mb4"
		source.Collation = "utf8mb4_0900_ai_ci"
		outcome.DBVersion = "8.0.36"
	}
	return source, outcome, config.DriverConfig{Type: engine.driverType, Database: "app"}
}

func reviewGapCollisionCounts(collision string) (string, string) {
	if collision == "temp" {
		return "1", "0"
	}
	return "0", "1"
}

func runReviewGapCollision(t *testing.T, engine reviewGapDBEngine, collision string) {
	t.Helper()
	ctx := context.Background()
	manifest := &s3store.VerificationManifest{Version: 2, Empty: true, StreamSHA256: strings.Repeat("a", 64)}
	dockerPath, binDir := writeReviewGapDocker(t, engine.inspect)
	logPath := filepath.Join(t.TempDir(), engine.probe+".log")
	tempCount, safetyCount := reviewGapCollisionCounts(collision)
	matchText := "information_schema.SCHEMATA WHERE SCHEMA_NAME"
	if engine.driverType == "postgres" {
		matchText = "FROM pg_database WHERE datname"
	}
	writeReviewGapProbe(t, binDir, engine.probe, logPath, engine.flag, matchText, tempCount, safetyCount)
	source, outcome, driver := reviewGapCollisionSource(engine, manifest)
	runtime := drivers.Runtime{
		Cfg:    &config.Config{Drivers: map[string]config.DriverConfig{"db": driver}},
		Docker: &dockerx.Client{Binary: dockerPath},
	}
	_, err := drivers.RestoreComponent(ctx, runtime, "db", driver, source, outcome,
		drivers.RestoreOptions{OperationID: "op-1", Profile: config.ProfileRestore})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("collision error = %v", err)
	}
	logged, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	text := strings.ToUpper(string(logged))
	if strings.Contains(text, "DROP DATABASE") || strings.Contains(text, "CREATE DATABASE") {
		t.Fatalf("collision cleanup mutated pre-existing databases:\n%s", logged)
	}
}

func TestReviewGapH2DatabaseCollisionNoDrop(t *testing.T) {
	t.Parallel()
	for _, engine := range reviewGapDBEngines() {
		engine := engine
		for _, collision := range []string{"temp", "safety"} {
			collision := collision
			t.Run(engine.name+" "+collision+" collision", func(t *testing.T) {
				t.Parallel()
				runReviewGapCollision(t, engine, collision)
			})
		}
	}
}

// Spec: OPS-026
func TestReviewGapH3LiveTargetCannotMutateProductionState(t *testing.T) {
	t.Parallel()
	fake := newFakeS3()
	defer fake.close()
	store, err := s3store.NewStore(context.Background(), fake.URL(), "test-bucket", "ct/production",
		s3store.Credentials{AccessKey: "livekey123", SecretKey: "live-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, key := range []string{
		"ct/production/state/quiesce.json",
		"ct/production/state/pending-drill.json",
		"ct/production/runs/r.json",
		"ct/production/drills/live/latest.json",
		"ct/production/restic/config",
		"ct/production/locks/lease.json",
		"ct/production/locks/other.json",
		"ct/production/live/other/state/quiesce.json",
	} {
		if err := store.PutFullKey(ctx, key, []byte("{}"), "application/json"); !errors.Is(err, s3store.ErrForbidden) {
			t.Fatalf("live target write %s err = %v, want ErrForbidden", key, err)
		}
		if err := store.DeleteFullKey(ctx, key); !errors.Is(err, s3store.ErrForbidden) {
			t.Fatalf("live target delete %s err = %v, want ErrForbidden", key, err)
		}
	}
	if err := store.PutFullKey(ctx, "ct/production/live/staging/state/quiesce.json", []byte("{}"), "application/json"); err != nil {
		t.Fatalf("live control write: %v", err)
	}
	if err := store.PutFullKey(ctx, "ct/production/live/staging/locks/lease.json", []byte("{}"), "application/json"); err != nil {
		t.Fatalf("live control lease write: %v", err)
	}
}

func reviewGapRecord(runID string) s3store.RunRecord {
	hash := strings.Repeat("a", 64)
	uncompressed := int64(1024)
	return s3store.RunRecord{
		Schema: 1, RunID: runID, Project: "ct", Env: "production",
		Status: s3store.RunStatusCommitted, StartedAt: time.Now().UTC().Format(time.RFC3339),
		ExpectedComponents: []string{"db"},
		Components: []s3store.ComponentRecord{{
			Name: "db", Host: "host-a", Type: "postgres", SnapshotID: "00000001",
			MediaKind: s3store.MediaKindStream, DBEngine: "postgres", DBVersion: "16.1",
			Image: "postgres:16", Database: "app", GlobalsPolicy: "iac",
			UncompressedBytes: &uncompressed,
			Manifest:          &s3store.VerificationManifest{Version: 2, Empty: true, StreamSHA256: hash},
		}},
		ResticCheck:  s3store.ResticCheck{Performed: true, OK: true},
		Verification: s3store.Verification{OK: true},
	}
}

func reviewGapKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	publicB64, privateB64, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := sign.ParsePublicKey(publicB64)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := sign.ParsePrivateKey(privateB64)
	if err != nil {
		t.Fatal(err)
	}
	return publicKey, privateKey
}

func reviewGapTrustedRecord(t *testing.T, store *s3store.Store, oldPriv ed25519.PrivateKey, newPub, oldPub ed25519.PublicKey, record s3store.RunRecord) {
	t.Helper()
	ctx := context.Background()
	if _, err := s3store.SaveRunRecord(ctx, store, oldPriv, record); err != nil {
		t.Fatal(err)
	}
	untrusted, err := s3store.LoadRunRecord(ctx, store, newPub, record.RunID)
	if err != nil || untrusted.Valid {
		t.Fatalf("old-key record without trusted key = %+v err=%v", untrusted, err)
	}
	trusted, err := s3store.LoadRunRecord(ctx, store, newPub, record.RunID, oldPub)
	if err != nil || !trusted.Valid || !trusted.Eligible() {
		t.Fatalf("old-key record with trusted old key = %+v err=%v", trusted, err)
	}
}

func reviewGapMarkerRotation(t *testing.T, store *s3store.Store, oldPriv, newPriv ed25519.PrivateKey, oldPub ed25519.PublicKey, record s3store.RunRecord) s3store.DrillAttempt {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	oldAttempt := s3store.DrillAttempt{
		AttemptID: "old-attempt", RunID: record.RunID, Timestamp: now.Format(time.RFC3339),
		Result: s3store.DrillResultSuccess, TargetHost: "drill", Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveDrillMarker(ctx, store, oldPriv, "offline", "ct", "production", oldAttempt); err != nil {
		t.Fatal(err)
	}
	failure := s3store.DrillAttempt{
		AttemptID: "new-attempt", RunID: record.RunID, Timestamp: now.Add(time.Second).Format(time.RFC3339),
		Result: s3store.DrillResultFailure, TargetHost: "drill", Error: "new failure",
	}
	marker, err := s3store.SaveDrillMarker(ctx, store, newPriv, "offline", "ct", "production", failure, oldPub)
	if err != nil {
		t.Fatal(err)
	}
	if marker.LastSuccess == nil || marker.LastSuccess.AttemptID != "old-attempt" {
		t.Fatalf("rotation lost old-key last_success: %+v", marker)
	}
	return failure
}

func reviewGapMarkerRepair(t *testing.T, store *s3store.Store, newPriv ed25519.PrivateKey, failure s3store.DrillAttempt) {
	t.Helper()
	ctx := context.Background()
	if _, err := store.Put(ctx, s3store.MarkerKey("live"), []byte("corrupt-marker"), "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.SaveDrillMarker(ctx, store, newPriv, "live", "ct", "production", failure); err == nil || !strings.Contains(err.Error(), "--repair-marker") {
		t.Fatalf("invalid marker without repair accepted: %v", err)
	}
	repaired, err := s3store.SaveDrillMarkerWithRepair(ctx, store, newPriv, "live", "ct", "production", failure)
	if err != nil || !repaired.Repaired {
		t.Fatalf("corrupt marker repair = %+v err=%v", repaired, err)
	}
	archiveKeys, err := store.List(ctx, "drills/live/archive/")
	if err != nil || len(archiveKeys) != 1 {
		t.Fatalf("archive keys = %v err=%v", archiveKeys, err)
	}
	archived, _, err := store.Get(ctx, archiveKeys[0])
	if err != nil || string(archived) != "corrupt-marker" {
		t.Fatalf("archived marker = %q err=%v", archived, err)
	}
	badSuccess := failure
	badSuccess.Result = s3store.DrillResultSuccess
	badSuccess.Verification = s3store.Verification{OK: false}
	if _, err := s3store.SaveDrillMarker(ctx, store, newPriv, "live", "ct", "production", badSuccess); err == nil {
		t.Fatal("success marker without verification.ok accepted")
	}
	emptyRun := failure
	emptyRun.Result = s3store.DrillResultSuccess
	emptyRun.RunID = ""
	emptyRun.Verification = s3store.Verification{OK: true}
	if _, err := s3store.SaveDrillMarker(ctx, store, newPriv, "live", "ct", "production", emptyRun); err == nil {
		t.Fatal("success marker without run ID accepted")
	}
}

func reviewGapTombstoneReplay(t *testing.T, store *s3store.Store, newPriv ed25519.PrivateKey, newPub ed25519.PublicKey) {
	t.Helper()
	ctx := context.Background()
	tombRecord := reviewGapRecord("20260101T000000Z-bbbbbb")
	if _, err := s3store.SaveRunRecord(ctx, store, newPriv, tombRecord); err != nil {
		t.Fatal(err)
	}
	oldData, oldETag, err := store.Get(ctx, s3store.RunKey(tombRecord.RunID))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := s3store.LoadRunRecord(ctx, store, newPub, tombRecord.RunID)
	if err != nil || entry.ETag != oldETag {
		t.Fatalf("load before tombstone = %+v err=%v", entry, err)
	}
	if err := s3store.TombstoneRunRecord(ctx, store, newPriv, *entry, "actor", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.RunKey(tombRecord.RunID), oldData, "application/json"); err != nil {
		t.Fatal(err)
	}
	replayed, err := s3store.LoadRunRecord(ctx, store, newPub, tombRecord.RunID)
	if err != nil || replayed.Record.TombstonedAt == "" || replayed.Eligible() {
		t.Fatalf("replayed record over tombstone = %+v err=%v", replayed, err)
	}
}

// Spec: BKP-015
func TestReviewGapH4TrustedKeysMarkerRepairAndTombstone(t *testing.T) {
	t.Parallel()
	fake := newFakeS3()
	defer fake.close()
	store, err := s3store.NewStore(context.Background(), fake.URL(), "test-bucket", "ct/production",
		s3store.Credentials{AccessKey: "fake", SecretKey: "fake-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	oldPub, oldPriv := reviewGapKeyPair(t)
	newPub, newPriv := reviewGapKeyPair(t)
	record := reviewGapRecord("20260101T000000Z-aaaaaa")
	reviewGapTrustedRecord(t, store, oldPriv, newPub, oldPub, record)
	failure := reviewGapMarkerRotation(t, store, oldPriv, newPriv, oldPub, record)
	reviewGapMarkerRepair(t, store, newPriv, failure)
	reviewGapTombstoneReplay(t, store, newPriv, newPub)
}

func TestReviewGapH6SafetyResourceAndPeerScratchCleanup(t *testing.T) {
	t.Parallel()
	outcome := &drivers.PreflightOutcome{Host: "host-b", ContainerID: "cid-db"}
	if got := drivers.SafetyResource("db", "postgres", outcome, "op-1"); got != "db:postgres:host-b:cid-db:fudge_safety_db_op_1" {
		t.Fatalf("postgres SafetyResource = %q", got)
	}
	if got := drivers.SafetyResource("db", "mysql", outcome, "op-1"); got != "db:mysql:host-b:cid-db:fudge_safety_db_op_1" {
		t.Fatalf("mysql SafetyResource = %q", got)
	}
	h := newTestHarness(t)
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "peer-owner", "peer-run", s3store.OperationRestore, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Release(ctx) }()
	parent := filepath.Dir(h.prodVol)
	staging := filepath.Join(parent, ".fudge-staging-op_1-data")
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	request := core.CleanupRequest{
		ConfigPath: filepath.Join(h.hostDir, "fudge.toml"), EnvName: "production",
		EnvFile: filepath.Join(h.hostDir, "fudge.env"),
		Project: "ct", Env: "production", RunID: "peer-run", Operation: s3store.OperationRestore,
		OperationID: "op-1", Coordinator: "host-b",
		LeaseOwner: lease.Owner, LeaseRunID: lease.RunID,
		ScratchResources: []string{"path:host-b:" + staging}, ScratchOnly: true,
	}
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	result := h.exec([]string{fudgeBinary, "cleanup-quiesce"}, payload,
		"FAKE_MACHINE_NAME=host-b", "FUDGE_UNCLOUD_SOCKET="+h.prodPeerUC.socketPath)
	if result.exitCode != 0 {
		t.Fatalf("peer scratch cleanup failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Fatalf("peer scratch path not removed: %v", err)
	}
}

func TestReviewGapH7PartialQuiesceStartStopsAll(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	writeLiveCanaries(t, h)
	h.prodUC.setStartFailService("files")
	failed := h.runFudge("restore", nil, nil)
	if failed.exitCode == 0 {
		t.Fatalf("restore with partial quiesce start succeeded: %s", failed.stdout)
	}
	var payload struct {
		Success   bool   `json:"success"`
		Lifecycle string `json:"lifecycle"`
	}
	if err := json.Unmarshal([]byte(failed.stdout), &payload); err != nil {
		t.Fatalf("parse failed restore: %v\n%s", err, failed.stdout)
	}
	if payload.Success || payload.Lifecycle != "services_left_stopped" {
		t.Fatalf("partial start payload = %+v", payload)
	}
	if h.prodUC.startCallsFor("web") == 0 {
		t.Fatal("test did not exercise a partial quiesce start")
	}
	if h.prodUC.containerRunning("web") || h.prodUC.containerRunning("files") {
		t.Fatal("partial quiesce start left services running")
	}
	state, err := loadContractQuiesceState(h, h.store)
	if err != nil || state == nil || state.Lifecycle != "services_left_stopped" {
		t.Fatalf("state after partial start = %+v err=%v", state, err)
	}
}

// Spec: STO-008
func TestReviewGapH8LeaseLossAfterCommitFailsWithFailPing(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	var mu sync.Mutex
	paths := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	fired := false
	h.s3.mu.Lock()
	h.s3.afterPut = func(key string) {
		if fired || !strings.HasPrefix(key, "ct/production/runs/") || strings.Contains(key, "tombstones") {
			return
		}
		fired = true
		data, ok := h.s3.objectGet("ct/production/locks/lease.json")
		if !ok {
			return
		}
		var lease s3store.LeaseInfo
		if err := json.Unmarshal(data, &lease); err != nil {
			return
		}
		lease.Owner = "intruder"
		lease.RunID = "intruder-run"
		updated, _ := json.Marshal(lease)
		h.s3.objectPut("ct/production/locks/lease.json", updated)
	}
	h.s3.mu.Unlock()
	result := h.runFudge("backup", nil, nil, "HEALTHCHECKS_PING_URL_BACKUP="+server.URL)
	if result.exitCode == 0 {
		t.Fatalf("backup succeeded despite lease loss after commit: %s", result.stdout)
	}
	mu.Lock()
	joined := strings.Join(paths, ",")
	mu.Unlock()
	if !strings.Contains(joined, "/start") || !strings.Contains(joined, "/fail") || strings.Contains(joined, "/success") {
		t.Fatalf("pings after lease loss = %v", paths)
	}
	lease, _, err := s3store.LoadLease(context.Background(), h.store)
	if err != nil || lease == nil || lease.Owner != "intruder" {
		t.Fatalf("lease after lease loss = %+v err=%v", lease, err)
	}
}

func runReviewGapRecordedDatabaseRestore(t *testing.T, mysql bool) {
	t.Helper()
	h := newMySQLTestHarness(t)
	if !mysql {
		h = newTestHarness(t)
	}
	record := h.mustBackup()
	h.rewriteProduction(t, func(text string) string {
		updated := strings.Replace(text, `database = "nextcloud"`, `database = "otherdb"`, 1)
		if updated == text {
			t.Fatal("production database setting not found")
		}
		return updated
	})
	clearReviewHarnessLog(t, h, "docker.log")
	restore := h.runFudge("restore", nil, nil, "FAKE_EXISTING_DATABASES=nextcloud,otherdb")
	if restore.exitCode != 0 {
		t.Fatalf("restore failed: exit=%d stdout=%s stderr=%s", restore.exitCode, restore.stdout, restore.stderr)
	}
	if !strings.Contains(restore.stdout, record.RunID) {
		t.Fatalf("restore did not use recorded run %s: %s", record.RunID, restore.stdout)
	}
	dockerLog := reviewHarnessLog(t, h, "docker.log")
	if strings.Contains(dockerLog, "otherdb") {
		t.Fatalf("restore targeted config database instead of recorded database:\n%s", dockerLog)
	}
	if !strings.Contains(dockerLog, "nextcloud") {
		t.Fatalf("restore did not target recorded database:\n%s", dockerLog)
	}
}

func TestReviewGapH10ConfigDatabaseDiffersFromRecorded(t *testing.T) {
	t.Parallel()
	t.Run("postgres", func(t *testing.T) {
		t.Parallel()
		runReviewGapRecordedDatabaseRestore(t, false)
	})
	t.Run("mysql", func(t *testing.T) {
		t.Parallel()
		runReviewGapRecordedDatabaseRestore(t, true)
	})
}

// Spec: OPS-023
func TestReviewGapM3StatusReportsNewestIneligibleCommitted(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	newer := record
	newer.RunID = "20990101T000000Z-cccccc"
	newer.StartedAt = time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	newer.Verification.OK = false
	newer.ResticCheck.OK = false
	if _, err := s3store.SaveRunRecord(context.Background(), h.store, h.privateKey, newer); err != nil {
		t.Fatal(err)
	}
	result := h.runFudgectl([]string{"status"})
	if result.exitCode != 0 {
		t.Fatalf("status failed: %s %s", result.stdout, result.stderr)
	}
	var envelope struct {
		Data struct {
			LatestCommitted         *s3store.RunRecord `json:"latest_committed"`
			LatestCommittedEligible bool               `json:"latest_committed_eligible"`
			Warnings                []string           `json:"warnings"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &envelope); err != nil {
		t.Fatalf("parse status: %v\n%s", err, result.stdout)
	}
	data := envelope.Data
	if data.LatestCommitted == nil || data.LatestCommitted.RunID != newer.RunID {
		t.Fatalf("status latest committed = %+v, want newest ineligible %s", data.LatestCommitted, newer.RunID)
	}
	if data.LatestCommittedEligible {
		t.Fatal("ineligible newest record reported eligible")
	}
	if !strings.Contains(strings.Join(data.Warnings, ";"), "not eligible") {
		t.Fatalf("status warnings missing ineligible reason: %v", data.Warnings)
	}
}

func TestReviewGapM5StateCASConflictMapsToLeaseLoss(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	fired := false
	h.s3.mu.Lock()
	h.s3.afterPut = func(key string) {
		if fired || key != "ct/production/state/quiesce.json" {
			return
		}
		fired = true
		data, ok := h.s3.objectGet(key)
		if !ok {
			return
		}
		h.s3.objectPut(key, append(append([]byte{}, data...), ' '))
	}
	h.s3.mu.Unlock()
	result := h.runFudge("backup", nil, nil)
	if result.exitCode == 0 {
		t.Fatalf("backup succeeded despite quiesce-state CAS conflict: %s", result.stdout)
	}
	if !strings.Contains(strings.ToLower(result.stdout+result.stderr), "lease") {
		t.Fatalf("CAS conflict did not surface as lease loss: %s %s", result.stdout, result.stderr)
	}
	for _, entry := range h.records() {
		if entry.Record.Status == s3store.RunStatusCommitted {
			t.Fatalf("backup committed run record after CAS lease loss: %+v", entry.Record)
		}
	}
}

func TestReviewGapM6PendingTakeoverAndAttemptBinding(t *testing.T) {
	t.Parallel()
	fake := newFakeS3()
	defer fake.close()
	store, err := s3store.NewStore(context.Background(), fake.URL(), "test-bucket", "ct/production",
		s3store.Credentials{AccessKey: "fake", SecretKey: "fake-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	pending := s3store.PendingDrillResult{
		AttemptID: "attempt-1", RequestedRunID: "run-1", LiveContext: "live-ctx",
		Timestamp: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339),
		Result: s3store.RestorePayload{Profile: "restore", Success: true, SourceRunID: "run-1", Verification: s3store.Verification{OK: true}},
	}
	if err := s3store.SavePendingDrillResult(ctx, store, pending, nil); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("pending without lease err = %v, want ErrLeaseLost", err)
	}
	lease, err := s3store.AcquireLease(ctx, store, "ct", "production", "owner-1", "run-1", s3store.OperationLiveDrill, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := s3store.SavePendingDrillResult(ctx, store, pending, lease); err != nil {
		t.Fatal(err)
	}
	other := pending
	other.AttemptID = "attempt-2"
	if err := s3store.SavePendingDrillResult(ctx, store, other, lease); err == nil || !strings.Contains(err.Error(), "another attempt") {
		t.Fatalf("concurrent attempt overwrite err = %v", err)
	}
	if err := s3store.DeletePendingDrillResult(ctx, store, "wrong-attempt", lease); err == nil {
		t.Fatal("wrong attempt deleted pending result")
	}
	info, etag, err := s3store.LoadLease(ctx, store)
	if err != nil || info == nil || etag == "" {
		t.Fatalf("load lease: %v %+v", info, err)
	}
	info.Owner = "owner-2"
	info.RunID = "run-2"
	expired := now.Add(-time.Minute).Format(time.RFC3339Nano)
	info.ExpiresAt = expired
	data, _ := json.Marshal(info)
	if _, err := store.PutConditional(ctx, s3store.LeaseKey, data, "application/json", "", etag); err != nil {
		t.Fatal(err)
	}
	takeover, err := s3store.AcquireLease(ctx, store, "ct", "production", "owner-2", "run-2", s3store.OperationLiveDrill, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := s3store.SavePendingDrillResult(ctx, store, pending, lease); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("old lease save err = %v, want ErrLeaseLost", err)
	}
	if err := s3store.DeletePendingDrillResult(ctx, store, "attempt-1", takeover); !errors.Is(err, s3store.ErrLeaseLost) {
		t.Fatalf("takeover delete err = %v, want ErrLeaseLost", err)
	}
	loaded, err := s3store.LoadPendingDrillResult(ctx, store)
	if err != nil || loaded == nil || loaded.AttemptID != "attempt-1" {
		t.Fatalf("pending after takeover = %+v err=%v", loaded, err)
	}
	if err := s3store.DeletePendingDrillResult(ctx, store, "attempt-1", nil); err != nil {
		t.Fatalf("operator attempt-bound delete: %v", err)
	}
}

func TestReviewGapM7TarValidatorEarlyExitHashesFullEntry(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	rewriteReviewProductionGlobalsTar(t, h)
	result := h.runFudge("backup", nil, nil, "FAKE_PG_RESTORE_LIST_EARLY=1")
	if result.exitCode != 0 {
		t.Fatalf("backup with early-exit tar validator failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	var payload struct {
		Record s3store.RunRecord `json:"record"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil {
		t.Fatalf("parse backup: %v\n%s", err, result.stdout)
	}
	expected := sha256.Sum256([]byte("PGDUMP-CANARY"))
	for _, component := range payload.Record.Components {
		if component.Name != "db" {
			continue
		}
		if component.Manifest == nil || component.Manifest.StreamSHA256 != hex.EncodeToString(expected[:]) {
			t.Fatalf("tar db.dump hash = %+v", component.Manifest)
		}
		return
	}
	t.Fatalf("db component missing from record: %+v", payload.Record.Components)
}

func TestReviewGapM15PeerNilOutcomeRejected(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.mustBackup()
	writeLiveCanaries(t, h)
	stopCallsBefore := h.prodUC.stopCalls()
	failed := h.runFudge("restore", nil, nil, "FAKE_SSH_NIL_PEER_OUTCOME=1")
	if failed.exitCode == 0 {
		t.Fatalf("restore with peer ok nil outcome succeeded: %s", failed.stdout)
	}
	if !strings.Contains(failed.stdout+failed.stderr, "missing outcome") {
		t.Fatalf("nil peer outcome not rejected clearly: %s %s", failed.stdout, failed.stderr)
	}
	if h.prodUC.stopCalls() != stopCallsBefore {
		t.Fatal("nil peer outcome failure stopped services")
	}
}

func TestReviewGapDockerPinPreflight(t *testing.T) {
	t.Parallel()
	t.Run("wrong docker version fails closed", func(t *testing.T) {
		t.Parallel()
		f := newProvisionFixture(t)
		result := f.init("FAKE_DOCKER_VERSION=27.5.1")
		if result.exitCode == 0 || !strings.Contains(result.stdout+result.stderr, "does not match pinned") {
			t.Fatalf("wrong docker version accepted: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
		}
	})
	t.Run("docker daemon failure fails closed", func(t *testing.T) {
		t.Parallel()
		f := newProvisionFixture(t)
		result := f.init("FAKE_DOCKER_DAEMON_FAIL=host-a")
		if result.exitCode == 0 || !strings.Contains(result.stdout+result.stderr, "daemon unavailable") {
			t.Fatalf("docker daemon failure accepted: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
		}
	})
}

func TestReviewGapConfigValidation(t *testing.T) {
	t.Parallel()
	t.Run("malformed lease type rejected", func(t *testing.T) {
		t.Parallel()
		h := newTestHarness(t)
		base, err := os.ReadFile(filepath.Join(h.repoDir, "fudge.toml"))
		if err != nil {
			t.Fatal(err)
		}
		updated := strings.Replace(string(base), "[lease]\nttl = \"15m\"\n", "lease = \"bad\"\n", 1)
		if updated == string(base) {
			t.Fatal("lease table not found in base config")
		}
		if err := os.WriteFile(filepath.Join(h.repoDir, "fudge.toml"), []byte(updated), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "production"); err == nil {
			t.Fatal("malformed lease type accepted")
		}
	})
	t.Run("trusted public key validation", func(t *testing.T) {
		t.Parallel()
		publicKey, _, err := sign.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		cfg := reviewDrillConfig(t)
		cfg.Signing = config.SigningConfig{PublicKey: publicKey, TrustedPublicKeys: []string{publicKey}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "trusted_public_keys") {
			t.Fatalf("duplicate trusted public key accepted: %v", err)
		}
		cfg.Signing = config.SigningConfig{PublicKey: publicKey, TrustedPublicKeys: []string{"not-a-key"}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "trusted_public_keys") {
			t.Fatalf("invalid trusted public key accepted: %v", err)
		}
	})
}

func runReviewGapFlowCollision(t *testing.T, mysql bool) {
	t.Helper()
	h := newMySQLTestHarness(t)
	if !mysql {
		h = newTestHarness(t)
	}
	h.mustBackup()
	clearReviewHarnessLog(t, h, "docker.log")
	failed := h.runFudge("restore", nil, nil, "FAKE_PREEXISTING_DB=1")
	if failed.exitCode == 0 {
		t.Fatalf("restore with pre-existing temp/safety database succeeded: %s", failed.stdout)
	}
	if !strings.Contains(failed.stdout+failed.stderr, "already exists") {
		t.Fatalf("collision error missing: %s %s", failed.stdout, failed.stderr)
	}
	dockerLog := reviewHarnessLog(t, h, "docker.log")
	if strings.Contains(strings.ToUpper(dockerLog), "DROP DATABASE") {
		t.Fatalf("flow collision cleanup dropped a pre-existing database:\n%s", dockerLog)
	}
}

func TestReviewGapH2FlowCollisionNoDrop(t *testing.T) {
	t.Parallel()
	t.Run("postgres", func(t *testing.T) {
		t.Parallel()
		runReviewGapFlowCollision(t, false)
	})
	t.Run("mysql", func(t *testing.T) {
		t.Parallel()
		runReviewGapFlowCollision(t, true)
	})
}
