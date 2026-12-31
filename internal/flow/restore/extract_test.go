package restore_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type extractFixtureSpec struct {
	manifest           *s3store.VerificationManifest
	componentType      string
	globalsPolicy      string
	dumpData           []byte
	tarData            []byte
	treeManifestMutate func(*s3store.VerificationManifest)
}

func newExtractFixture(t *testing.T, dbManifest *s3store.VerificationManifest) (*Runtime, *s3store.Store, string) {
	t.Helper()
	return newExtractFixtureWith(t, extractFixtureSpec{manifest: dbManifest})
}

func newExtractFixtureWith(t *testing.T, spec extractFixtureSpec) (*Runtime, *s3store.Store, string) {
	t.Helper()
	_, server := NewFlowFakeS3(t)
	store, err := s3store.NewStore(context.Background(), server.URL, "b", "p/e", s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	treeRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(treeRoot, "file.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	treeManifest, err := drivers.TreeManifest(treeRoot)
	if err != nil {
		t.Fatal(err)
	}
	if spec.treeManifestMutate != nil {
		spec.treeManifestMutate(treeManifest)
	}
	componentType := spec.componentType
	if componentType == "" {
		componentType = "postgres"
	}
	dumpData := spec.dumpData
	if dumpData == nil {
		dumpData = []byte("DUMPDATA")
	}
	dbManifest := spec.manifest
	if dbManifest == nil {
		sum := sha256.Sum256(dumpData)
		tableKey := s3store.PostgresTableKey("public", "users")
		if componentType == "mysql" {
			tableKey = s3store.MySQLTableKey("app", "users")
		}
		if componentType == "sqlite" {
			tableKey = s3store.SQLiteTableKey("users")
		}
		dbManifest = &s3store.VerificationManifest{
			Version: 2, StreamSHA256: hex.EncodeToString(sum[:]), Tables: map[string]int64{tableKey: 1},
		}
		if componentType == "postgres" && spec.globalsPolicy == "tar" {
			globals := []byte{}
			if spec.tarData != nil {
				reader := tar.NewReader(bytes.NewReader(spec.tarData))
				for {
					header, nextErr := reader.Next()
					if nextErr != nil {
						break
					}
					if header.Name == "globals.sql" {
						globals, _ = io.ReadAll(reader)
						break
					}
				}
			}
			globalsSum := sha256.Sum256(globals)
			dbManifest.GlobalsSHA256 = hex.EncodeToString(globalsSum[:])
		}
	}
	uncompressed := int64(4096)
	component := s3store.ComponentRecord{
		Name: "db", Host: "h", Type: componentType, SnapshotID: "00000001", MediaKind: s3store.MediaKindStream,
		DBEngine: componentType, DBVersion: "16.4", Image: "postgres:16", Database: "app",
		UncompressedBytes: &uncompressed, Manifest: dbManifest,
	}
	if componentType == "postgres" {
		component.GlobalsPolicy = spec.globalsPolicy
		if component.GlobalsPolicy == "" {
			component.GlobalsPolicy = "iac"
		}
	} else if componentType == "mysql" {
		component.Charset = "utf8mb4"
		component.Collation = "utf8mb4_0900_ai_ci"
	} else if componentType == "sqlite" {
		component.Image = "sqlite:3"
		component.DBVersion = "3.45.0"
	}
	now := time.Now().UTC().Truncate(time.Second)
	record := s3store.RunRecord{
		Schema: 1, RunID: s3store.NewRunID(now), Project: "p", Env: "e", Status: s3store.RunStatusCommitted,
		StartedAt: now.Format(time.RFC3339), FinishedAt: now.Add(time.Minute).Format(time.RFC3339),
		ExpectedComponents: []string{"cfg", "db"},
		Components: []s3store.ComponentRecord{
			{Name: "cfg", Host: "h", Type: "path", SnapshotID: "00000002", MediaKind: s3store.MediaKindPath, Path: "/srv/app", Manifest: treeManifest},
			component,
		},
		ResticCheck:  s3store.ResticCheck{Performed: true, OK: true},
		Verification: s3store.Verification{OK: true},
	}
	if _, err := s3store.SaveRunRecord(context.Background(), store, privateKey, record); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "restic.log")
	resticClient := HookRestic(t, FakeResticHook(logPath, func(args []string) (string, string, int) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, "dump 00000001 /db.sql") || strings.Contains(command, "dump 00000001 /db.dump") || strings.Contains(command, "dump 00000001 /db.sqlite"):
			return string(dumpData), "", 0
		case spec.tarData != nil && strings.Contains(command, "dump 00000001 /component.tar"):
			return string(spec.tarData), "", 0
		case strings.Contains(command, "restore 00000002"):
			target := ""
			for index := 0; index+1 < len(args); index++ {
				if args[index] == "--target" {
					target = args[index+1]
				}
			}
			appDir := filepath.Join(target, "srv", "app")
			if err := os.MkdirAll(appDir, 0o755); err != nil {
				return "", err.Error(), 1
			}
			if err := os.WriteFile(filepath.Join(appDir, "file.txt"), []byte("hello"), 0o600); err != nil {
				return "", err.Error(), 1
			}
			return "", "", 0
		default:
			return "", "unexpected restic invocation: " + command + "\n", 9
		}
	}))
	resticClient.Repo.Endpoint = server.URL
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	resticClient.Repo.AccessKey = "k"
	resticClient.Repo.SecretKey = "s"
	resticClient.Repo.Password = "pw"
	resticClient.Repo.ReadOnly = true
	rt := &Runtime{
		Config: &config.Config{}, SourceProject: "p", SourceEnv: "e",
		Store: store, PublicKey: publicKey, ResticReadOnly: true,
		Restic: resticClient,
	}
	return rt, store, logPath
}

type extractTestTarEntry struct {
	Name     string
	Typeflag byte
	Body     []byte
	Size     int64
}

func buildExtractTar(t *testing.T, entries []extractTestTarEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, entry := range entries {
		typeflag := entry.Typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		header := &tar.Header{Name: entry.Name, Typeflag: typeflag, Mode: 0o600}
		writeBody := false
		if typeflag == tar.TypeReg {
			header.Size = int64(len(entry.Body))
			if entry.Size > 0 {
				header.Size = entry.Size
			}
			writeBody = header.Size == int64(len(entry.Body))
		}
		if typeflag == tar.TypeSymlink {
			header.Linkname = "/etc/passwd"
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatalf("write tar header %q: %v", entry.Name, err)
		}
		if writeBody {
			if _, err := writer.Write(entry.Body); err != nil {
				t.Fatalf("write tar body %q: %v", entry.Name, err)
			}
		}
	}
	_ = writer.Close()
	return buffer.Bytes()
}

// Spec: CLI-021, RST-017
func TestExtractComponentReadOnlyStreamAndTree(t *testing.T) {
	t.Parallel()
	rt, _, logPath := newExtractFixture(t, nil)
	ctx := context.Background()
	base := t.TempDir()
	treeOut := filepath.Join(base, "tree")
	result, err := RunExtractOperator(ctx, rt, ExtractOptions{Component: "cfg", ToDir: treeOut})
	if err != nil {
		t.Fatalf("extract path: %v", err)
	}
	if result.Type != "path" || result.Path != treeOut || !result.ManifestVerified || result.Bytes != 5 {
		t.Fatalf("tree result = %+v", result)
	}
	data, err := os.ReadFile(filepath.Join(treeOut, "file.txt"))
	if err != nil || string(data) != "hello" {
		t.Fatalf("extracted tree = %q err=%v", data, err)
	}
	dbOut := filepath.Join(base, "db")
	dbResult, err := RunExtractOperator(ctx, rt, ExtractOptions{Component: "db", ToDir: dbOut})
	if err != nil {
		t.Fatalf("extract database: %v", err)
	}
	if dbResult.Path != filepath.Join(dbOut, "db.dump") || dbResult.Bytes != 8 || !dbResult.ManifestVerified {
		t.Fatalf("db result = %+v", dbResult)
	}
	dump, err := os.ReadFile(dbResult.Path)
	if err != nil || string(dump) != "DUMPDATA" {
		t.Fatalf("extracted dump = %q err=%v", dump, err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "--no-lock") || !strings.Contains(string(logged), "dump 00000001 /db.dump") {
		t.Fatalf("postgres extraction log = %s", logged)
	}
	if strings.Contains(string(logged), "dump 00000001 /db.sql") {
		t.Fatalf("postgres extraction requested /db.sql: %s", logged)
	}
}

func TestExtractTreeV3VerifiesContentWhenOwnershipNotPreserved(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("running as root; restic restore preserves ownership")
	}
	rt, _, _ := newExtractFixtureWith(t, extractFixtureSpec{
		treeManifestMutate: func(manifest *s3store.VerificationManifest) {
			manifest.TreeHash = strings.Repeat("0", 64)
		},
	})
	out := filepath.Join(t.TempDir(), "tree")
	result, err := RunExtractOperator(context.Background(), rt, ExtractOptions{Component: "cfg", ToDir: out})
	if err != nil {
		t.Fatalf("extract tree with non-root ownership mismatch: %v", err)
	}
	if !result.ManifestVerified {
		t.Fatalf("extract result = %+v, want manifest verified", result)
	}
}

func TestExtractPostgresTarExtractsDumpAndGlobals(t *testing.T) {
	t.Parallel()
	globals := []byte("CREATE ROLE app LOGIN;\n")
	tarData := buildExtractTar(t, []extractTestTarEntry{
		{Name: "db.dump", Body: []byte("DUMPDATA")},
		{Name: "globals.sql", Body: globals},
	})
	rt, _, logPath := newExtractFixtureWith(t, extractFixtureSpec{globalsPolicy: "tar", tarData: tarData})
	base := t.TempDir()
	toDir := filepath.Join(base, "db")
	result, err := RunExtractOperator(context.Background(), rt, ExtractOptions{Component: "db", ToDir: toDir})
	if err != nil {
		t.Fatalf("extract tar database: %v", err)
	}
	if result.Path != filepath.Join(toDir, "db.dump") || result.Bytes != 8 || !result.ManifestVerified {
		t.Fatalf("tar db result = %+v", result)
	}
	dump, err := os.ReadFile(result.Path)
	if err != nil || string(dump) != "DUMPDATA" {
		t.Fatalf("extracted tar dump = %q err=%v", dump, err)
	}
	gotGlobals, err := os.ReadFile(filepath.Join(toDir, "globals.sql"))
	if err != nil || !bytes.Equal(gotGlobals, globals) {
		t.Fatalf("extracted globals = %q err=%v", gotGlobals, err)
	}
	for _, name := range []string{"db.dump", "globals.sql"} {
		info, err := os.Lstat(filepath.Join(toDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v", name, info.Mode())
		}
	}
	entries, err := os.ReadDir(toDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("extracted tar entries = %v", entries)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "dump 00000001 /component.tar") {
		t.Fatalf("tar extraction log = %s", logged)
	}
}

func TestExtractPostgresTarRejectsInvalidArchives(t *testing.T) {
	t.Parallel()
	globalsSum := sha256.Sum256([]byte("globals"))
	wrongHash := &s3store.VerificationManifest{
		Version: 2, StreamSHA256: strings.Repeat("0", 64), Tables: map[string]int64{s3store.PostgresTableKey("public", "users"): 1},
		GlobalsSHA256: hex.EncodeToString(globalsSum[:]),
	}
	validTar := buildExtractTar(t, []extractTestTarEntry{
		{Name: "db.dump", Body: []byte("DUMPDATA")},
		{Name: "globals.sql", Body: []byte("globals")},
	})
	cases := []struct {
		name     string
		manifest *s3store.VerificationManifest
		entries  []extractTestTarEntry
		wantErr  string
	}{
		{
			name:    "missing db.dump",
			entries: []extractTestTarEntry{{Name: "globals.sql", Body: []byte("globals")}},
			wantErr: "missing db.dump",
		},
		{
			name: "duplicate db.dump",
			entries: []extractTestTarEntry{
				{Name: "db.dump", Body: []byte("DUMPDATA")},
				{Name: "db.dump", Body: []byte("DUMPDATA")},
			},
			wantErr: "duplicate",
		},
		{
			name:    "symlink db.dump",
			entries: []extractTestTarEntry{{Name: "db.dump", Typeflag: tar.TypeSymlink}},
			wantErr: "regular file",
		},
		{
			name:    "traversal entry",
			entries: []extractTestTarEntry{{Name: "../db.dump", Body: []byte("DUMPDATA")}},
			wantErr: "unexpected",
		},
		{
			name:    "absolute entry",
			entries: []extractTestTarEntry{{Name: "/db.dump", Body: []byte("DUMPDATA")}},
			wantErr: "unexpected",
		},
		{
			name: "unexpected entry",
			entries: []extractTestTarEntry{
				{Name: "db.dump", Body: []byte("DUMPDATA")},
				{Name: "extra.txt", Body: []byte("extra")},
			},
			wantErr: "unexpected",
		},
		{
			name: "oversized globals",
			entries: []extractTestTarEntry{
				{Name: "db.dump", Body: []byte("DUMPDATA")},
				{Name: "globals.sql", Size: core.MaxExtractGlobalsBytes + 1},
			},
			wantErr: "exceeds",
		},
		{
			name:     "hash mismatch",
			manifest: wrongHash,
			entries: []extractTestTarEntry{
				{Name: "db.dump", Body: []byte("DUMPDATA")},
				{Name: "globals.sql", Body: []byte("globals")},
			},
			wantErr: "hash mismatch",
		},
	}
	_ = validTar
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tarData := validTar
			if tc.entries != nil {
				tarData = buildExtractTar(t, tc.entries)
			}
			rt, _, _ := newExtractFixtureWith(t, extractFixtureSpec{manifest: tc.manifest, globalsPolicy: "tar", tarData: tarData})
			toDir := filepath.Join(t.TempDir(), "db")
			_, err := RunExtractOperator(context.Background(), rt, ExtractOptions{Component: "db", ToDir: toDir})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("extraction error = %v, want %q", err, tc.wantErr)
			}
			if _, err := os.Stat(toDir); !os.IsNotExist(err) {
				t.Fatalf("failed tar extraction left target %s: %v", toDir, err)
			}
		})
	}
}

func TestExtractMySQLStreamsDBDump(t *testing.T) {
	t.Parallel()
	rt, _, logPath := newExtractFixtureWith(t, extractFixtureSpec{componentType: "mysql"})
	toDir := filepath.Join(t.TempDir(), "db")
	result, err := RunExtractOperator(context.Background(), rt, ExtractOptions{Component: "db", ToDir: toDir})
	if err != nil {
		t.Fatalf("extract mysql database: %v", err)
	}
	if result.Path != filepath.Join(toDir, "db.sql") || result.Bytes != 8 || !result.ManifestVerified {
		t.Fatalf("mysql db result = %+v", result)
	}
	dump, err := os.ReadFile(result.Path)
	if err != nil || string(dump) != "DUMPDATA" {
		t.Fatalf("extracted mysql dump = %q err=%v", dump, err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "dump 00000001 /db.sql") || strings.Contains(string(logged), "/db.dump") || strings.Contains(string(logged), "/component.tar") {
		t.Fatalf("mysql extraction log = %s", logged)
	}
}

// Spec: CLI-021, DRV-022
func TestExtractSQLiteStreamsDBSQLite(t *testing.T) {
	t.Parallel()
	rt, _, logPath := newExtractFixtureWith(t, extractFixtureSpec{componentType: "sqlite"})
	toDir := filepath.Join(t.TempDir(), "db")
	result, err := RunExtractOperator(context.Background(), rt, ExtractOptions{Component: "db", ToDir: toDir})
	if err != nil {
		t.Fatalf("extract sqlite database: %v", err)
	}
	if result.Type != "sqlite" || result.Path != filepath.Join(toDir, "db.sqlite") || result.Bytes != 8 || !result.ManifestVerified {
		t.Fatalf("sqlite db result = %+v", result)
	}
	dump, err := os.ReadFile(result.Path)
	if err != nil || string(dump) != "DUMPDATA" {
		t.Fatalf("extracted sqlite database = %q err=%v", dump, err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "dump 00000001 /db.sqlite") || strings.Contains(string(logged), "/db.sql ") || strings.Contains(string(logged), "/db.dump") {
		t.Fatalf("sqlite extraction log = %s", logged)
	}
}

// Spec: RST-017
func TestComponentScopedMappingAndQuiesceSelection(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{
		Quiesce: config.QuiesceConfig{Services: []string{"app", "worker"}},
		Drivers: map[string]config.DriverConfig{
			"db":   {Type: "postgres", Host: "h", Service: "db"},
			"data": {Type: "volume", Host: "h", Service: "app", Volume: "data"},
		},
	}
	record := s3store.RunRecord{
		RunID: "20260101T000000Z-abcdef",
		Components: []s3store.ComponentRecord{
			{Name: "db", Type: "postgres", MediaKind: s3store.MediaKindStream, SnapshotID: "00000001"},
			{Name: "data", Type: "volume", MediaKind: s3store.MediaKindVolume, SnapshotID: "00000003"},
		},
	}
	mappings, unmatchedSource, unmatchedTarget, err := restore.MapComponentsSelected(cfg, record, nil, false, []string{"data"})
	if err != nil {
		t.Fatalf("selected mapping: %v", err)
	}
	if len(mappings) != 1 || mappings[0].Target != "data" || len(unmatchedSource) != 0 || len(unmatchedTarget) != 0 {
		t.Fatalf("selected mapping = %+v source=%v target=%v", mappings, unmatchedSource, unmatchedTarget)
	}
	targets := restore.BuildMappedTargets(cfg, record, mappings)
	if services := restore.RestoreQuiesceServices(cfg, targets); len(services) != 2 || services[0] != "app" || services[1] != "worker" {
		t.Fatalf("volume quiesce services = %v, want full configured quiesce set", services)
	}
	dbMappings, _, _, err := restore.MapComponentsSelected(cfg, record, nil, false, []string{"db"})
	if err != nil {
		t.Fatal(err)
	}
	if services := restore.RestoreQuiesceServices(cfg, restore.BuildMappedTargets(cfg, record, dbMappings)); len(services) != 2 {
		t.Fatalf("database quiesce services = %v", services)
	}
	if _, _, _, err := restore.MapComponentsSelected(cfg, record, nil, false, []string{"missing"}); err == nil || !strings.Contains(err.Error(), "not a current component") {
		t.Fatalf("unknown selected component error = %v", err)
	}
}

// Spec: CLI-021
func TestExtractComponentRejectsManifestMismatchAndExistingTarget(t *testing.T) {
	t.Parallel()
	wrong := &s3store.VerificationManifest{
		Version: 2, StreamSHA256: strings.Repeat("0", 64), Tables: map[string]int64{s3store.PostgresTableKey("public", "users"): 1},
	}
	rt, _, _ := newExtractFixture(t, wrong)
	base := t.TempDir()
	toDir := filepath.Join(base, "db")
	if _, err := RunExtractOperator(context.Background(), rt, ExtractOptions{Component: "db", ToDir: toDir}); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("mismatched extraction error = %v", err)
	}
	if _, err := os.Stat(toDir); !os.IsNotExist(err) {
		t.Fatalf("failed extraction left target %s: %v", toDir, err)
	}
	existing := filepath.Join(base, "existing")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := RunExtractOperator(context.Background(), rt, ExtractOptions{Component: "cfg", ToDir: existing}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("existing target error = %v", err)
	}
}
