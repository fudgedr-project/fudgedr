package s3store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: STO-006, DRV-022
func TestSQLiteManifestAndComponentValidation(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("ab", 32)
	if got := s3store.SQLiteTableKey(`a"b`); got != `"main"."a""b"` {
		t.Fatalf("SQLiteTableKey = %q", got)
	}
	validManifest := &s3store.VerificationManifest{
		Version:      2,
		Tables:       map[string]int64{s3store.SQLiteTableKey("users"): 3},
		Objects:      []string{`view:"active_users"`, `trigger:"users_audit"`},
		StreamSHA256: hash,
	}
	if err := s3store.ValidateVerificationManifest("sqlite", validManifest); err != nil {
		t.Fatalf("valid sqlite v2 manifest rejected: %v", err)
	}
	if err := s3store.ValidateVerificationManifest("sqlite", &s3store.VerificationManifest{
		Version: 2, Objects: []string{`view:"active_users"`, `trigger:"a""b"`}, StreamSHA256: hash,
	}); err != nil {
		t.Fatalf("view-only sqlite v2 manifest rejected: %v", err)
	}
	invalidManifests := map[string]*s3store.VerificationManifest{
		"v1 quoted":          {Version: 1, Tables: map[string]int64{s3store.SQLiteTableKey("users"): 1}, StreamSHA256: hash},
		"v1 bare":            {Version: 1, Tables: map[string]int64{"users": 1}, StreamSHA256: hash},
		"v1 empty":           {Version: 1, Empty: true, StreamSHA256: hash},
		"v1 objects only":    {Version: 1, Objects: []string{`view:"v1"`}, StreamSHA256: hash},
		"v2 bare":            {Version: 2, Tables: map[string]int64{"main.users": 1}, StreamSHA256: hash},
		"v2 single quoted":   {Version: 2, Tables: map[string]int64{"main.users": 1}, StreamSHA256: hash},
		"v2 other schema":    {Version: 2, Tables: map[string]int64{`"other"."users"`: 1}, StreamSHA256: hash},
		"v2 unquoted object": {Version: 2, Objects: []string{"view:active_users"}, StreamSHA256: hash},
		"v2 bad object kind": {Version: 2, Objects: []string{`routine:"fn"`}, StreamSHA256: hash},
		"v2 empty object":    {Version: 2, Objects: []string{"view:"}, StreamSHA256: hash},
		"v2 trailing object": {Version: 2, Objects: []string{`view:"v1"extra`}, StreamSHA256: hash},
	}
	for name, manifest := range invalidManifests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := s3store.ValidateVerificationManifest("sqlite", manifest); err == nil {
				t.Fatalf("invalid sqlite manifest accepted: %+v", manifest)
			}
		})
	}

	component := s3store.ComponentRecord{
		Name: "appdb", Host: "host", Type: "sqlite", SnapshotID: "00000003", MediaKind: s3store.MediaKindStream,
		DBEngine: "sqlite", DBVersion: "3.46.0", Image: "keinos/sqlite3:3.46", Database: "main",
		Manifest: validManifest,
	}
	if err := s3store.ValidateComponentManifest(component); err != nil {
		t.Fatalf("valid sqlite component rejected: %v", err)
	}
	mutations := map[string]func(*s3store.ComponentRecord){
		"wrong engine": func(c *s3store.ComponentRecord) { c.DBEngine = "postgres" },
		"no version":   func(c *s3store.ComponentRecord) { c.DBVersion = "" },
		"no image":     func(c *s3store.ComponentRecord) { c.Image = "" },
		"no database":  func(c *s3store.ComponentRecord) { c.Database = "" },
		"wrong media":  func(c *s3store.ComponentRecord) { c.MediaKind = s3store.MediaKindPath },
		"v1 manifest": func(c *s3store.ComponentRecord) {
			c.Manifest = &s3store.VerificationManifest{Version: 1, Tables: map[string]int64{"users": 1}, StreamSHA256: hash}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			candidate := component
			manifestCopy := *validManifest
			candidate.Manifest = &manifestCopy
			mutate(&candidate)
			if err := s3store.ValidateComponentManifest(candidate); err == nil {
				t.Fatalf("invalid sqlite component accepted: %+v", candidate)
			}
		})
	}
}

// Spec: STO-006
func TestSQLiteRunRecordRequiresUncompressedBytes(t *testing.T) {
	t.Parallel()
	_, server := newLeaseFakeS3(t)
	store := newTestStore(t, server.URL)
	_, privateKey := testKeys(t)
	rec := record("20260101T000000Z-aaaaaa", s3store.RunStatusCommitted, "appdb")
	rec.Components[0] = s3store.ComponentRecord{
		Name: "appdb", Host: "host", Type: "sqlite", SnapshotID: "0a0b0c0d", MediaKind: s3store.MediaKindStream,
		DBEngine: "sqlite", DBVersion: "3.46.0", Image: "keinos/sqlite3:3.46", Database: "main",
		Manifest: &s3store.VerificationManifest{
			Version: 2, Tables: map[string]int64{s3store.SQLiteTableKey("users"): 1}, StreamSHA256: strings.Repeat("ab", 32),
		},
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, rec); err == nil || !strings.Contains(err.Error(), "requires uncompressed_bytes") {
		t.Fatalf("sqlite run record without uncompressed_bytes = %v", err)
	}
	uncompressed := int64(4096)
	rec.Components[0].UncompressedBytes = &uncompressed
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, rec); err != nil {
		t.Fatalf("sqlite run record with uncompressed_bytes rejected: %v", err)
	}
}

// Spec: SAF-015, DRV-022, DRV-023
func TestSQLiteQuiesceResourcesAllowEmptyContainerID(t *testing.T) {
	t.Parallel()
	state := staleStateFixture(s3store.OperationRestore, s3store.PhaseStopped)
	state.ScratchResources = []string{"db:sqlite:host::fudge_tmp_appdb_op"}
	state.SafetyResources = []string{"db:sqlite:host::fudge_safety_appdb_op"}
	state.RetainedSafety = []string{"db:sqlite:host::fudge_safety_appdb_op"}
	if err := s3store.ValidateQuiesceState(state); err != nil {
		t.Fatalf("sqlite empty-container resources rejected: %v", err)
	}
	for _, engine := range []string{"postgres", "mysql"} {
		invalid := staleStateFixture(s3store.OperationRestore, s3store.PhaseStopped)
		invalid.ScratchResources = []string{"db:" + engine + ":host::fudge_tmp_appdb_op"}
		if err := s3store.ValidateQuiesceState(invalid); err == nil {
			t.Fatalf("%s empty-container scratch resource accepted", engine)
		}
		invalidSafety := staleStateFixture(s3store.OperationRestore, s3store.PhaseStopped)
		invalidSafety.SafetyResources = []string{"db:" + engine + ":host::fudge_safety_appdb_op"}
		if err := s3store.ValidateQuiesceState(invalidSafety); err == nil {
			t.Fatalf("%s empty-container safety resource accepted", engine)
		}
	}
}

// Spec: SAF-015, DRV-022, DRV-023
func TestSQLiteQuiesceResourcesValidation(t *testing.T) {
	t.Parallel()
	state := staleStateFixture(s3store.OperationRestore, s3store.PhaseStopped)
	state.ScratchResources = []string{"db:sqlite:host:cid:fudge_tmp_appdb_op"}
	state.SafetyResources = []string{"db:sqlite:host:cid:fudge_safety_appdb_op"}
	state.RetainedSafety = []string{"db:sqlite:host:cid:fudge_safety_appdb_op"}
	if err := s3store.ValidateQuiesceState(state); err != nil {
		t.Fatalf("sqlite quiesce resources rejected: %v", err)
	}
	invalidScratch := staleStateFixture(s3store.OperationRestore, s3store.PhaseStopped)
	invalidScratch.ScratchResources = []string{"db:sqlite:host:cid:prod_db"}
	if err := s3store.ValidateQuiesceState(invalidScratch); err == nil {
		t.Fatal("unsafe sqlite scratch resource accepted")
	}
	invalidSafety := staleStateFixture(s3store.OperationRestore, s3store.PhaseStopped)
	invalidSafety.SafetyResources = []string{"db:sqlite:host:cid:prod_db"}
	if err := s3store.ValidateQuiesceState(invalidSafety); err == nil {
		t.Fatal("unsafe sqlite safety resource accepted")
	}
}
