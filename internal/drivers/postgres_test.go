package drivers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: DRV-019, STO-006
func TestPostgresManifestV3UsesPartitionedAndExtensionAwareQueries(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "psql.log")
	writeFakePSQLWithLog(t, binDir, `
if "relkind IN ('r','p')" in q:
    return '{"schema":"public","table":"users"}\n{"schema":"public","table":"events_part"}\n'
if "COUNT(*)" in q:
    return '{"schema":"public","table":"users","count":3}\n{"schema":"public","table":"events_part","count":0}\n'
if "c.relkind = 'v'" in q:
    return '{"kind":"view","schema":"public","name":"v1"}\n'
if "FROM pg_proc p" in q:
    return '{"kind":"routine","routine_kind":"f","schema":"public","name":"fn"}\n'
if "FROM pg_trigger t" in q:
    return ''
if "c.relkind = 'm'" in q:
    return '{"kind":"matview","schema":"public","name":"mv1"}\n'
if "FROM pg_extension" in q:
    return '{"kind":"extension","schema":"public","name":"pgcrypto"}\n'
if "SELECT 1" in q:
    return "1\n"
return ""
`, logPath)
	manifest := &s3store.VerificationManifest{
		Version: 3,
		Tables: map[string]int64{
			s3store.PostgresTableKey("public", "users"):       3,
			s3store.PostgresTableKey("public", "events_part"): 0,
		},
		Objects: []string{
			`view:"public"."v1"`, `routine:f:"public"."fn"`,
			`matview:"public"."mv1"`, `extension:"public"."pgcrypto"`,
		},
		StreamSHA256: strings.Repeat("a", 64),
	}
	if err := VerifyPostgresDatabase(context.Background(), fakeDockerClient(binDir), "cid", "postgres", "db", manifest); err != nil {
		t.Fatalf("v3 postgres manifest verification failed: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(logged)
	for _, want := range []string{"relkind IN ('r','p')", "pg_depend", "deptype = 'e'", "pg_temp_%", "pg_toast%"} {
		if !strings.Contains(text, want) {
			t.Fatalf("v3 query log missing %q:\n%s", want, text)
		}
	}
	for _, unwanted := range []string{"FROM pg_tables", "FROM pg_views"} {
		if strings.Contains(text, unwanted) {
			t.Fatalf("v3 verification used legacy query %q:\n%s", unwanted, text)
		}
	}
}

// Spec: DRV-019
func TestPostgresLegacyManifestUsesLegacyQueries(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "psql.log")
	writeFakePSQLWithLog(t, binDir, `
if "FROM pg_tables" in q:
    return '{"schema":"public","table":"users"}\n'
if "COUNT(*)" in q:
    return '{"schema":"public","table":"users","count":2}\n'
if "FROM pg_views" in q:
    return '{"kind":"view","schema":"public","name":"v1"}\n'
if "FROM pg_proc" in q or "FROM pg_trigger" in q or "FROM pg_matviews" in q or "FROM pg_extension" in q:
    return ""
if "SELECT 1" in q:
    return "1\n"
return ""
`, logPath)
	manifest := &s3store.VerificationManifest{
		Version: 2,
		Tables:  map[string]int64{`"public"."users"`: 2},
		Objects: []string{`view:"public"."v1"`}, StreamSHA256: strings.Repeat("b", 64),
	}
	if err := VerifyPostgresDatabase(context.Background(), fakeDockerClient(binDir), "cid", "postgres", "db", manifest); err != nil {
		t.Fatalf("legacy v2 postgres manifest verification failed: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "FROM pg_tables") || strings.Contains(string(logged), "pg_depend") {
		t.Fatalf("legacy verification query log = %s", logged)
	}
}

// Spec: DRV-010
func TestUnquotePostgresRoleLowercasesUnquotedIdentifiers(t *testing.T) {
	t.Parallel()
	if got := unquotePostgresRole("MixedCase"); got != "mixedcase" {
		t.Fatalf("unquoted role = %q, want mixedcase", got)
	}
	if got := unquotePostgresRole(`"MixedCase"`); got != "MixedCase" {
		t.Fatalf("quoted role = %q, want MixedCase", got)
	}
	if role, ok := parseCreateRole(`CREATE ROLE "QuotedRole" LOGIN`); !ok || role != "QuotedRole" {
		t.Fatalf("quoted CREATE ROLE parse = %q %v", role, ok)
	}
	if role, ok := parseCreateRole("CREATE ROLE UnquotedRole LOGIN"); !ok || role != "unquotedrole" {
		t.Fatalf("unquoted CREATE ROLE parse = %q %v", role, ok)
	}
}
