package drivers

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/dockerx"
)

func writeDriverScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPostgresTableCountsCapturesObjects(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	writeFakeTool(t, binDir, "psql", `#!/usr/bin/env -S python3 -S
import sys, json
args = sys.argv[1:]
def respond(q):
    if "FROM pg_tables" in q:
        return json.dumps({"schema":"public","table":"users"})+"\n"
    if "COUNT(*)" in q:
        return json.dumps({"schema":"public","table":"users","count":2})+"\n"
    if "FROM pg_views" in q:
        return json.dumps({"kind":"view","schema":"public","name":"v1"})+"\n"
    if "FROM pg_proc" in q:
        return json.dumps({"kind":"routine","routine_kind":"f","schema":"public","name":"fn"})+"\n"
    if "FROM pg_trigger" in q:
        return json.dumps({"kind":"trigger","schema":"public","table":"users","name":"trg"})+"\n"
    if "FROM pg_matviews" in q:
        return json.dumps({"kind":"matview","schema":"public","name":"mv1"})+"\n"
    if "FROM pg_extension" in q:
        return json.dumps({"kind":"extension","schema":"public","name":"pgcrypto"})+"\n"
    if "SHOW server_version" in q:
        return "16.4\n"
    if "SELECT 1" in q:
        return "1\n"
    if "pg_export_snapshot" in q:
        return "00000003-0000001B-1\n"
    return ""
if "-c" in args:
    q = args[args.index("-c")+1]
    sys.stdout.write(respond(q))
    sys.exit(0)
for line in sys.stdin:
    line=line.strip()
    if not line: continue
    if "FUDGE_SENTINEL_END" in line:
        sys.stdout.write("FUDGE_SENTINEL_END\n"); sys.stdout.flush(); continue
    sys.stdout.write(respond(line)); sys.stdout.flush()
`)
	ctx := context.Background()
	docker := fakeDockerClient(binDir)
	counts, objects, err := PostgresTableCounts(ctx, docker, "cid", "postgres", "db")
	if err != nil {
		t.Fatal(err)
	}
	if counts[`"public"."users"`] != 2 {
		t.Fatalf("counts = %+v", counts)
	}
	joined := strings.Join(objects, ",")
	for _, want := range []string{`view:"public"."v1"`, `routine:f:"public"."fn"`, `trigger:"public"."users":"trg"`, `matview:"public"."mv1"`, `extension:"public"."pgcrypto"`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("objects missing %s: %v", want, objects)
		}
	}
}

func TestMySQLRollbackUsesPersistedSafetyMetadata(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "stdin.log")
	persisted := "CREATE VIEW v1 AS SELECT 999"
	script := writeDriverScript(t, fmt.Sprintf(`#!/usr/bin/env -S python3 -S
import os, sys
args = sys.argv[1:]
if not args or args[0] != "exec":
    sys.exit(0)
script = args[-1]
stdin = sys.stdin.read() if not sys.stdin.isatty() else ""
if stdin:
    with open(%q, "a") as handle:
        handle.write(stdin + "\n")
if "@@GLOBAL.read_only" in script:
    sys.stdout.write("0\n")
    sys.exit(0)
if "HEX(" in script:
    import json
    sys.stdout.write(json.dumps({"source":"target","kind":"view","name":"7631","sql":%q,"sql_mode":"","character_set_client":"","collation_connection":"","time_zone":""}) + "\n")
    sys.exit(0)
if "information_schema" in script or "SHOW CREATE" in script:
    sys.exit(0)
if "SELECT 2" in stdin:
    sys.stderr.write("injected create failure\n")
    sys.exit(1)
sys.exit(0)
`, logPath, hex.EncodeToString([]byte(persisted))))
	runtime := Runtime{Docker: &dockerx.Client{Binary: script}}
	targetObjects := []mysqlObjectDefinition{{kind: "view", name: "v1", sql: "CREATE VIEW v1 AS SELECT 1"}}
	tempObjects := []mysqlObjectDefinition{{kind: "view", name: "v2", sql: "CREATE VIEW v2 AS SELECT 2"}}
	err := swapMySQLDatabase(context.Background(), runtime, "cid", "app", "app_tmp", "app_safety", nil, nil, targetObjects, tempObjects, "", "")
	if err == nil || !strings.Contains(err.Error(), "create restored mysql objects") {
		t.Fatalf("expected create failure, got %v", err)
	}
	if strings.Contains(err.Error(), "rollback failed") {
		t.Fatalf("rollback should succeed with persisted metadata: %v", err)
	}
	logged, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(logged), persisted) {
		t.Fatalf("rollback did not apply persisted safety metadata: %s", logged)
	}
}

func TestValidatePostgresTargetDatabaseRejectsReservedAndControlNames(t *testing.T) {
	t.Parallel()
	for _, invalid := range []string{"", "postgres", "bad\x00name", "bad\nname"} {
		if err := ValidatePostgresTargetDatabase(invalid); err == nil {
			t.Fatalf("accepted invalid postgres database %q", invalid)
		}
	}
	if err := ValidatePostgresTargetDatabase("app"); err != nil {
		t.Fatalf("valid postgres database rejected: %v", err)
	}
	for _, invalid := range []string{"", "-leading", "bad\nname"} {
		if err := ValidateMySQLTargetDatabase(invalid); err == nil {
			t.Fatalf("accepted invalid mysql database %q", invalid)
		}
	}
}
