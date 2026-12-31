package drivers

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// Spec: DRV-015, DRV-020
func TestPostgresCreateDatabaseSQLPreservesMetadata(t *testing.T) {
	t.Parallel()
	meta := &s3store.PostgresDatabaseMetadata{
		Encoding: "UTF8", Collate: "C.UTF-8", Ctype: "C.UTF-8", Owner: "app",
		LocaleProvider: "i", Locale: "en_US.UTF-8",
	}
	sql, err := PostgresCreateDatabaseSQL("app", meta)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`CREATE DATABASE "app" WITH TEMPLATE template0`,
		`ENCODING E'UTF8'`,
		`LC_COLLATE E'C.UTF-8'`,
		`LC_CTYPE E'C.UTF-8'`,
		`LOCALE_PROVIDER = 'icu'`,
		`ICU_LOCALE = E'en_US.UTF-8'`,
	} {
		if !strings.Contains(sql, want) {
			t.Fatalf("CREATE DATABASE SQL missing %q: %s", want, sql)
		}
	}
	legacy, err := PostgresCreateDatabaseSQL("app", nil)
	if err != nil || legacy != `CREATE DATABASE "app"` {
		t.Fatalf("legacy CREATE DATABASE = %q err=%v", legacy, err)
	}
	if _, err := PostgresCreateDatabaseSQL("app", &s3store.PostgresDatabaseMetadata{Encoding: "UTF8", Collate: "C", Ctype: "C", LocaleProvider: "x"}); err == nil {
		t.Fatal("unsupported locale provider accepted")
	}
	libcSQL, err := PostgresCreateDatabaseSQL("app", &s3store.PostgresDatabaseMetadata{Encoding: "UTF8", Collate: "C", Ctype: "C", LocaleProvider: "c"})
	if err != nil || !strings.Contains(libcSQL, "LOCALE_PROVIDER = 'libc'") {
		t.Fatalf("libc provider SQL = %q err=%v", libcSQL, err)
	}
	value, err := postgresGUCValueSQL("search_path", `"my schema", public`)
	if err != nil || value != `E'my schema', E'public'` {
		t.Fatalf("search_path SQL = %q err=%v", value, err)
	}
	if _, err := postgresGUCValueSQL("search_path", `"unterminated`); err == nil {
		t.Fatal("malformed list GUC accepted")
	}
}

// Spec: STO-006, DRV-015
func TestPostgresDatabaseMetadataCaptureAndApply(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "psql.log")
	writeFakeToolHandler(t, binDir, "psql", func(args []string, _ io.Reader) (string, string, int) {
		query := ""
		for i := range args {
			if args[i] == "-c" && i+1 < len(args) {
				query = args[i+1]
			}
		}
		if err := appendFakeLog(logPath, query+"\n"); err != nil {
			return "", err.Error(), 1
		}
		switch {
		case strings.Contains(query, "pg_encoding_to_char"):
			return `{"encoding":"UTF8","collate":"C.UTF-8","ctype":"C.UTF-8","locale_provider":"c","locale":"","owner":"appowner","acl_set":true,"acl":["=Tc/appowner","appowner=CTc/appowner","app=CTc/appowner"]}` + "\n", "", 0
		case strings.Contains(query, "FROM pg_db_role_setting"):
			return `{"role":"","config":["search_path=app, public"]}` + "\n" + `{"role":"app","config":["timezone=UTC"]}` + "\n", "", 0
		case strings.Contains(query, "SELECT 1 FROM pg_roles"):
			return "1\n", "", 0
		default:
			return "", "", 0
		}
	})
	docker := fakeDockerClient(binDir)
	metadata, err := postgresDatabaseMetadata(context.Background(), docker, "cid", "postgres", "app")
	if err != nil {
		t.Fatal(err)
	}
	if metadata == nil || metadata.Encoding != "UTF8" || metadata.Collate != "C.UTF-8" || metadata.Ctype != "C.UTF-8" || metadata.Owner != "appowner" || !metadata.ACLSet || len(metadata.ACL) != 3 || len(metadata.RoleSettings) != 2 {
		t.Fatalf("metadata = %+v", metadata)
	}
	if err := applyPostgresDatabaseMetadata(context.Background(), docker, "cid", "postgres", "app", metadata, false); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(logged)
	for _, want := range []string{
		`daticulocale`,
		`ALTER DATABASE "app" OWNER TO "appowner"`,
		`REVOKE ALL ON DATABASE "app" FROM PUBLIC`,
		`REVOKE ALL ON DATABASE "app" FROM "appowner"`,
		`GRANT TEMPORARY, CONNECT ON DATABASE "app" TO PUBLIC`,
		`GRANT CREATE, TEMPORARY, CONNECT ON DATABASE "app" TO "appowner"`,
		`GRANT CREATE, TEMPORARY, CONNECT ON DATABASE "app" TO "app"`,
		`ALTER DATABASE "app" SET search_path = E'app', E'public'`,
		`ALTER ROLE "app" IN DATABASE "app" SET timezone = E'UTC'`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("metadata SQL missing %q:\n%s", want, text)
		}
	}
}

// Spec: DRV-015
func TestParsePostgresACLItem(t *testing.T) {
	t.Parallel()
	grantee, privileges, err := parsePostgresACLItem("app=C*T/appowner")
	if err != nil || grantee != "app" || len(privileges) != 2 || privileges[0] != (postgresACLPrivilege{Name: "CREATE", GrantOption: true}) || privileges[1] != (postgresACLPrivilege{Name: "TEMPORARY", GrantOption: false}) {
		t.Fatalf("ACL parse = %q %v err=%v", grantee, privileges, err)
	}
	if _, _, err := parsePostgresACLItem("bad"); err == nil {
		t.Fatal("malformed ACL accepted")
	}
	if _, _, err := parsePostgresACLItem("app=z/appowner"); err == nil {
		t.Fatal("unsupported ACL privilege accepted")
	}
}

// Spec: DRV-015
func TestPostgresDatabaseACLOwnerRestrictionAndGrantOptions(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "psql.log")
	writeFakeToolHandler(t, binDir, "psql", func(args []string, _ io.Reader) (string, string, int) {
		query := ""
		for i := range args {
			if args[i] == "-c" && i+1 < len(args) {
				query = args[i+1]
			}
		}
		if err := appendFakeLog(logPath, query+"\n"); err != nil {
			return "", err.Error(), 1
		}
		return "", "", 0
	})
	docker := fakeDockerClient(binDir)
	ctx := context.Background()
	if err := applyPostgresDatabaseACL(ctx, docker, "cid", "postgres", "app", "app", []string{"app=c/app"}, true, false); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(logged)
	for _, want := range []string{
		`REVOKE ALL ON DATABASE "app" FROM PUBLIC`,
		`REVOKE ALL ON DATABASE "app" FROM "app"`,
		`GRANT CONNECT ON DATABASE "app" TO "app"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("restricted ACL SQL missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "CREATE") || strings.Contains(text, "TEMPORARY") {
		t.Fatalf("restricted ACL SQL over-granted:\n%s", text)
	}
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	if err := applyPostgresDatabaseACL(ctx, docker, "cid", "postgres", "app", "app", nil, true, false); err != nil {
		t.Fatal(err)
	}
	logged, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text = string(logged)
	if !strings.Contains(text, `REVOKE ALL ON DATABASE "app" FROM "app"`) || strings.Contains(text, "GRANT ") {
		t.Fatalf("empty explicit ACL did not revoke all entries:\n%s", text)
	}
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	if err := applyPostgresDatabaseACL(ctx, docker, "cid", "postgres", "app", "", []string{"app=C*T/appowner"}, true, false); err != nil {
		t.Fatal(err)
	}
	logged, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text = string(logged)
	if !strings.Contains(text, `GRANT TEMPORARY ON DATABASE "app" TO "app"`) ||
		!strings.Contains(text, `GRANT CREATE ON DATABASE "app" TO "app" WITH GRANT OPTION`) ||
		strings.Contains(text, "GRANT CREATE, TEMPORARY") {
		t.Fatalf("per-privilege grant option SQL incorrect:\n%s", text)
	}
}
