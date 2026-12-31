package drivers

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/dockerx"
)

func dockerShellScript(args []string) (string, bool) {
	if len(args) < 6 || args[0] != "exec" || args[3] != "sh" || args[4] != "-c" {
		return "", false
	}
	return args[5], true
}

// Spec: DRV-019
func TestMySQLShowCreateCapturesSessionMetadata(t *testing.T) {
	t.Parallel()
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok || !strings.Contains(script, "SHOW CREATE EVENT") {
			return dockerx.Result{}, nil
		}
		return dockerx.Result{RawStdout: `<?xml version="1.0"?><resultset><row>` +
			`<field name="Event">ev</field>` +
			`<field name="sql_mode">STRICT_TRANS_TABLES,NO_ZERO_DATE</field>` +
			`<field name="time_zone">+00:00</field>` +
			`<field name="Create Event">CREATE EVENT ev ON SCHEDULE EVERY 1 DAY DO SELECT 1</field>` +
			`<field name="character_set_client">utf8mb4</field>` +
			`<field name="collation_connection">utf8mb4_bin</field>` +
			`</row></resultset>`}, nil
	})
	object, err := showCreateMySQLObject(context.Background(), Runtime{Docker: docker}, "cid", "app", "EVENT", "ev")
	if err != nil {
		t.Fatalf("showCreateMySQLObject: %v", err)
	}
	if object.sql != "CREATE EVENT ev ON SCHEDULE EVERY 1 DAY DO SELECT 1" ||
		object.sqlMode != "STRICT_TRANS_TABLES,NO_ZERO_DATE" || object.timeZone != "+00:00" ||
		object.characterSetClient != "utf8mb4" || object.collationConnection != "utf8mb4_bin" {
		t.Fatalf("captured mysql object metadata = %+v", object)
	}
	badDocker := hookDocker(t, func(_ context.Context, _ []string, _ io.Reader) (dockerx.Result, error) {
		return dockerx.Result{RawStdout: `<?xml version="1.0"?><resultset><row>` +
			`<field name="Create Event">CREATE EVENT ev DO SELECT 1</field>` +
			`<field name="character_set_client">utf8mb4; DROP</field>` +
			`</row></resultset>`}, nil
	})
	if _, err := showCreateMySQLObject(context.Background(), Runtime{Docker: badDocker}, "cid", "app", "EVENT", "ev"); err == nil {
		t.Fatal("invalid SHOW CREATE session metadata accepted")
	}
}

// Spec: DRV-019
func TestMySQLCreateObjectsReplaysSessionMetadataAndBoundedLockWait(t *testing.T) {
	t.Parallel()
	var scriptText, stdinText string
	docker := hookDocker(t, func(_ context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok {
			return dockerx.Result{}, nil
		}
		scriptText = script
		if stdin != nil {
			data, err := io.ReadAll(stdin)
			if err != nil {
				return dockerx.Result{}, err
			}
			stdinText = string(data)
		}
		return dockerx.Result{}, nil
	})
	objects := []mysqlObjectDefinition{{
		kind: "event", name: "ev", sql: "CREATE EVENT ev DO SELECT 1",
		sqlMode: "STRICT_TRANS_TABLES", characterSetClient: "utf8mb4",
		collationConnection: "utf8mb4_bin", timeZone: "+00:00",
	}}
	if err := createMySQLObjects(context.Background(), Runtime{Docker: docker}, "cid", "app", "app_tmp", objects); err != nil {
		t.Fatalf("createMySQLObjects: %v", err)
	}
	if !strings.Contains(scriptText, "lock_wait_timeout=30") {
		t.Fatalf("definition script missing bounded lock_wait_timeout: %s", scriptText)
	}
	for _, want := range []string{
		"SET SESSION character_set_client = 'utf8mb4';",
		"SET SESSION collation_connection = 'utf8mb4_bin';",
		"SET SESSION sql_mode = 'STRICT_TRANS_TABLES';",
		"SET SESSION time_zone = '+00:00';",
		"CREATE EVENT ev DO SELECT 1",
	} {
		if !strings.Contains(stdinText, want) {
			t.Fatalf("definition input missing %q:\n%s", want, stdinText)
		}
	}
	if strings.Index(stdinText, "SET SESSION sql_mode") > strings.Index(stdinText, "DELIMITER") {
		t.Fatalf("session metadata applied after definition delimiter:\n%s", stdinText)
	}
}

// Spec: DRV-019
func TestRewriteMySQLQualifierCaseInsensitive(t *testing.T) {
	t.Parallel()
	statement := "CREATE VIEW `SOURCE_DB`.`v` AS SELECT 'source_db' FROM source_db.users JOIN `source_db`.`other` ON 1=1"
	got := rewriteMySQLQualifier(statement, "source_db", "fudge_tmp")
	for _, want := range []string{"CREATE VIEW `fudge_tmp`.`v`", "FROM `fudge_tmp`.users", "JOIN `fudge_tmp`.`other`", "SELECT 'source_db'"} {
		if !strings.Contains(got, want) {
			t.Fatalf("rewritten qualifier missing %q: %s", want, got)
		}
	}
}

// Spec: DRV-019
func TestMySQLSafetyMetadataPersistsSessionColumns(t *testing.T) {
	t.Parallel()
	var stdinText string
	output := `{"source":"target","kind":"event","name":"6576","sql":"` + strings.Repeat("41", 4) +
		`","sql_mode":"STRICT_TRANS_TABLES","character_set_client":"utf8mb4","collation_connection":"utf8mb4_bin","time_zone":"+00:00"}` + "\n"
	docker := hookDocker(t, func(_ context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok {
			return dockerx.Result{}, nil
		}
		if strings.Contains(script, "SELECT JSON_OBJECT") && strings.Contains(script, "HEX(`name`)") {
			return dockerx.Result{RawStdout: output}, nil
		}
		if stdin != nil {
			data, err := io.ReadAll(stdin)
			if err != nil {
				return dockerx.Result{}, err
			}
			stdinText = string(data)
		}
		return dockerx.Result{}, nil
	})
	runtime := Runtime{Docker: docker}
	ctx := context.Background()
	objects := []mysqlObjectDefinition{{
		kind: "event", name: "ev", sql: "AAAA",
		sqlMode: "STRICT_TRANS_TABLES", characterSetClient: "utf8mb4",
		collationConnection: "utf8mb4_bin", timeZone: "+00:00",
	}}
	if err := persistMySQLSwapMetadata(ctx, runtime, "cid", "fudge_safety_db", objects, nil); err != nil {
		t.Fatalf("persist metadata: %v", err)
	}
	for _, want := range []string{"`sql_mode`", "`character_set_client`", "`collation_connection`", "`time_zone`", "STRICT_TRANS_TABLES", "+00:00"} {
		if !strings.Contains(stdinText, want) {
			t.Fatalf("persisted metadata SQL missing %q:\n%s", want, stdinText)
		}
	}
	loaded, _, err := loadMySQLSwapMetadata(ctx, runtime, "cid", "fudge_safety_db")
	if err != nil {
		t.Fatalf("load metadata: %v", err)
	}
	if len(loaded) != 1 || loaded[0].sqlMode != "STRICT_TRANS_TABLES" || loaded[0].characterSetClient != "utf8mb4" ||
		loaded[0].collationConnection != "utf8mb4_bin" || loaded[0].timeZone != "+00:00" {
		t.Fatalf("loaded metadata = %+v", loaded)
	}
}

// Spec: DRV-019, DRV-016
func TestTerminateMySQLSessionsScopedToTargetAndMetadataLocks(t *testing.T) {
	t.Parallel()
	var queries []string
	var killed []string
	mainCalls := 0
	alive := map[string]bool{"7": true, "8": true, "9": true}
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok {
			return dockerx.Result{}, nil
		}
		queries = append(queries, script)
		switch {
		case strings.Contains(script, "information_schema.PROCESSLIST"):
			mainCalls++
			if alive["7"] {
				return dockerx.Result{RawStdout: "7\n"}, nil
			}
			return dockerx.Result{}, nil
		case strings.Contains(script, "information_schema.innodb_trx"):
			if alive["9"] {
				return dockerx.Result{RawStdout: "9\n"}, nil
			}
			return dockerx.Result{}, nil
		case strings.Contains(script, "performance_schema.metadata_locks"):
			if alive["8"] {
				return dockerx.Result{RawStdout: "8\n"}, nil
			}
			return dockerx.Result{}, nil
		case strings.Contains(script, "KILL "):
			start := strings.Index(script, "KILL ")
			id := strings.Trim(strings.TrimSpace(script[start+len("KILL "):]), "'\"")
			killed = append(killed, id)
			delete(alive, id)
			return dockerx.Result{}, nil
		}
		return dockerx.Result{}, nil
	})
	if err := terminateMySQLDatabaseSessions(context.Background(), Runtime{Docker: docker}, "cid", "app"); err != nil {
		t.Fatalf("terminateMySQLDatabaseSessions: %v", err)
	}
	joined := strings.Join(queries, "\n")
	if strings.Contains(joined, "db IS NULL") {
		t.Fatalf("termination query still includes unrelated NULL-db sessions:\n%s", joined)
	}
	if !strings.Contains(joined, "WHERE db = ") || !strings.Contains(joined, "performance_schema.metadata_locks") ||
		!strings.Contains(joined, "OBJECT_SCHEMA = ") || !strings.Contains(joined, "information_schema.innodb_trx") || !strings.Contains(joined, "app") ||
		!strings.Contains(joined, "PROCESSLIST_USER NOT IN") ||
		!strings.Contains(joined, "PROCESSLIST_COMMAND <>") ||
		!strings.Contains(joined, "event_scheduler") || !strings.Contains(joined, "Daemon") {
		t.Fatalf("termination queries not scoped to target schema/metadata locks:\n%s", joined)
	}
	for _, want := range []string{"7", "8", "9"} {
		found := false
		for _, id := range killed {
			if id == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("session %s not terminated: %v", want, killed)
		}
	}
}

// Spec: DRV-019
func TestVerifyMySQLRestoredViewsSelectsLimitZero(t *testing.T) {
	t.Parallel()
	var selectQuery string
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok {
			return dockerx.Result{}, nil
		}
		if strings.Contains(script, "information_schema.views") {
			return dockerx.Result{RawStdout: "7631\n"}, nil
		}
		if strings.Contains(script, "SELECT 1 FROM") {
			selectQuery = script
			return dockerx.Result{}, nil
		}
		return dockerx.Result{}, nil
	})
	if err := verifyMySQLRestoredViews(context.Background(), docker, "cid", "app"); err != nil {
		t.Fatalf("verify views: %v", err)
	}
	if !strings.Contains(selectQuery, "SELECT 1 FROM `app`.`v1` LIMIT 0") {
		t.Fatalf("view verification query = %q", selectQuery)
	}
	failing := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok {
			return dockerx.Result{}, nil
		}
		if strings.Contains(script, "information_schema.views") {
			return dockerx.Result{RawStdout: "7631\n"}, nil
		}
		if strings.Contains(script, "SELECT 1 FROM") {
			return dockerx.Result{ExitCode: 1, RawStderr: "ERROR 1356: view references invalid table"}, nil
		}
		return dockerx.Result{}, nil
	})
	if err := verifyMySQLRestoredViews(context.Background(), failing, "cid", "app"); err == nil || !strings.Contains(err.Error(), "v1") {
		t.Fatalf("broken view verification error = %v", err)
	}
}

// Spec: DRV-016
func TestMySQLQuerySwapSetsBoundedLockWaitTimeout(t *testing.T) {
	t.Parallel()
	var queryText string
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok {
			return dockerx.Result{}, nil
		}
		queryText = script
		return dockerx.Result{}, nil
	})
	if _, err := mysqlQuerySwap(context.Background(), Runtime{Docker: docker}, "cid", "RENAME TABLE `a` TO `b`"); err != nil {
		t.Fatalf("mysqlQuerySwap: %v", err)
	}
	if !strings.Contains(queryText, "SET SESSION lock_wait_timeout = 30; RENAME TABLE") {
		t.Fatalf("swap query missing bounded lock_wait_timeout: %s", queryText)
	}
}

// Spec: DRV-019
func TestMySQLMetadataReplayRollbackUsesPersistedSessionSettings(t *testing.T) {
	t.Parallel()
	var scripts []string
	docker := hookDocker(t, func(_ context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok {
			return dockerx.Result{}, nil
		}
		if strings.Contains(script, "SELECT JSON_OBJECT") && strings.Contains(script, "HEX(`name`)") {
			return dockerx.Result{RawStdout: `{"source":"target","kind":"view","name":"7631","sql":"` + strings.Repeat("41", 4) +
				`","sql_mode":"STRICT_TRANS_TABLES","character_set_client":"utf8mb4","collation_connection":"utf8mb4_bin","time_zone":"+00:00"}` + "\n"}, nil
		}
		if stdin != nil {
			data, err := io.ReadAll(stdin)
			if err != nil {
				return dockerx.Result{}, err
			}
			scripts = append(scripts, string(data))
		}
		return dockerx.Result{}, nil
	})
	runtime := Runtime{Docker: docker}
	if err := rollbackMySQLSwap(context.Background(), runtime, "cid", "app", "app_tmp", "app_safety", nil, nil, nil, false); err != nil {
		t.Fatalf("rollbackMySQLSwap: %v", err)
	}
	joined := strings.Join(scripts, "\n")
	if !strings.Contains(joined, "SET SESSION sql_mode = 'STRICT_TRANS_TABLES';") {
		t.Fatalf("rollback did not replay persisted sql_mode:\n%s", joined)
	}
}

// Spec: DRV-019
func TestMySQLShowCreateEmptySQLModePresenceReplays(t *testing.T) {
	t.Parallel()
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok || !strings.Contains(script, "SHOW CREATE PROCEDURE") {
			return dockerx.Result{}, nil
		}
		return dockerx.Result{RawStdout: `<?xml version="1.0"?><resultset><row>` +
			`<field name="Procedure">p1</field>` +
			`<field name="sql_mode"></field>` +
			`<field name="Create Procedure">CREATE PROCEDURE p1() SELECT 1</field>` +
			`<field name="character_set_client">utf8mb4</field>` +
			`<field name="collation_connection">utf8mb4_bin</field>` +
			`</row></resultset>`}, nil
	})
	object, err := showCreateMySQLObject(context.Background(), Runtime{Docker: docker}, "cid", "app", "PROCEDURE", "p1")
	if err != nil {
		t.Fatalf("showCreateMySQLObject: %v", err)
	}
	if !object.sqlModeSet || object.sqlMode != "" {
		t.Fatalf("empty sql_mode presence not captured: %+v", object)
	}
	preamble, err := mysqlObjectSessionPreamble(object)
	if err != nil {
		t.Fatalf("session preamble: %v", err)
	}
	if !strings.Contains(preamble, "SET SESSION sql_mode = '';") {
		t.Fatalf("empty sql_mode was not replayed: %q", preamble)
	}
	view := mysqlObjectDefinition{kind: "view", name: "v1", sql: "CREATE VIEW v1 AS SELECT 1"}
	viewPreamble, err := mysqlObjectSessionPreamble(view)
	if err != nil || strings.Contains(viewPreamble, "sql_mode") {
		t.Fatalf("view preamble unexpectedly set sql_mode: %q err=%v", viewPreamble, err)
	}
}

// Spec: DRV-016
func TestMySQLTempDatabaseDropCheckedReturnsError(t *testing.T) {
	t.Parallel()
	docker := hookDocker(t, func(_ context.Context, _ []string, _ io.Reader) (dockerx.Result, error) {
		return dockerx.Result{ExitCode: 1, RawStderr: "drop failed"}, nil
	})
	if err := dropMySQLDatabaseFreshChecked(context.Background(), Runtime{Docker: docker}, "cid", "fudge_tmp_db"); err == nil || !strings.Contains(err.Error(), "drop failed") {
		t.Fatalf("checked temp drop error = %v", err)
	}
}

// Spec: DRV-016
func TestMySQLSwapGuardFailsClosedOnWriterReconnect(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	renamedPath := filepath.Join(root, "renamed")
	logPath := filepath.Join(root, "mysql.log")
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok {
			return dockerx.Result{}, fmt.Errorf("unexpected docker args: %v", args)
		}
		if err := appendFakeLog(logPath, script+"\n"); err != nil {
			return dockerx.Result{}, err
		}
		switch {
		case strings.Contains(script, "@@GLOBAL.read_only"):
			return dockerx.Result{RawStdout: "0\n"}, nil
		case strings.Contains(script, "SET GLOBAL read_only"):
			return dockerx.Result{}, nil
		case strings.Contains(script, "information_schema.PROCESSLIST"):
			if _, err := os.Stat(renamedPath); err == nil {
				return dockerx.Result{RawStdout: "99\n"}, nil
			}
			return dockerx.Result{}, nil
		case strings.Contains(script, "performance_schema.metadata_locks"), strings.Contains(script, "information_schema.innodb_trx"):
			return dockerx.Result{}, nil
		case strings.Contains(script, "RENAME TABLE"):
			if _, err := os.Stat(renamedPath); os.IsNotExist(err) {
				if err := os.WriteFile(renamedPath, []byte("1"), 0o600); err != nil {
					return dockerx.Result{}, err
				}
			}
			return dockerx.Result{}, nil
		default:
			return dockerx.Result{}, nil
		}
	})
	runtime := Runtime{Docker: docker}
	err := swapMySQLDatabase(context.Background(), runtime, "cid", "app", "app_tmp", "app_safety", []string{"users"}, []string{"users"}, nil, nil, "", "")
	if err == nil || !strings.Contains(err.Error(), "after mysql table rename") || !strings.Contains(err.Error(), "99") {
		t.Fatalf("swap error = %v, want post-rename writer rejection", err)
	}
	logged := readFileString(t, logPath)
	guardOn := strings.Index(logged, "SET GLOBAL read_only = ON")
	firstRename := strings.Index(logged, "RENAME TABLE")
	guardOff := strings.Index(logged, "SET GLOBAL read_only = OFF")
	if guardOn < 0 || firstRename < 0 || guardOn > firstRename {
		t.Fatalf("read_only guard not enabled before rename:\n%s", logged)
	}
	if guardOff < firstRename {
		t.Fatalf("read_only guard not released after rename:\n%s", logged)
	}
	if !strings.Contains(logged, "`app_safety`.`users` TO `app`.`users`") {
		t.Fatalf("rollback rename missing after post-rename writer failure:\n%s", logged)
	}
}

// Spec: DRV-016
func TestMySQLSwapGuardFailsClosedOnWriterBeforeRename(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "mysql.log")
	processlistCalls := 0
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok {
			return dockerx.Result{}, fmt.Errorf("unexpected docker args: %v", args)
		}
		if err := appendFakeLog(logPath, script+"\n"); err != nil {
			return dockerx.Result{}, err
		}
		switch {
		case strings.Contains(script, "@@GLOBAL.read_only"):
			return dockerx.Result{RawStdout: "0\n"}, nil
		case strings.Contains(script, "SET GLOBAL read_only"):
			return dockerx.Result{}, nil
		case strings.Contains(script, "information_schema.PROCESSLIST"):
			processlistCalls++
			if processlistCalls >= 2 {
				return dockerx.Result{RawStdout: "88\n"}, nil
			}
			return dockerx.Result{}, nil
		case strings.Contains(script, "performance_schema.metadata_locks"), strings.Contains(script, "information_schema.innodb_trx"):
			return dockerx.Result{}, nil
		default:
			return dockerx.Result{}, nil
		}
	})
	runtime := Runtime{Docker: docker}
	err := swapMySQLDatabase(context.Background(), runtime, "cid", "app", "app_tmp", "app_safety", []string{"users"}, []string{"users"}, nil, nil, "", "")
	if err == nil || !strings.Contains(err.Error(), "before mysql swap") || !strings.Contains(err.Error(), "88") {
		t.Fatalf("swap error = %v, want pre-swap writer rejection", err)
	}
	logged := readFileString(t, logPath)
	if strings.Contains(logged, "RENAME TABLE") {
		t.Fatalf("rename ran despite writer reconnect:\n%s", logged)
	}
	if !strings.Contains(logged, "SET GLOBAL read_only = OFF") {
		t.Fatalf("read_only guard not released after pre-swap failure:\n%s", logged)
	}
}

// Spec: DRV-016, DRV-019
func TestMySQLQueriesDisableNoBackslashEscapes(t *testing.T) {
	t.Parallel()
	var scripts []string
	docker := hookDocker(t, func(_ context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok {
			return dockerx.Result{}, nil
		}
		scripts = append(scripts, script)
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		return dockerx.Result{}, nil
	})
	ctx := context.Background()
	if _, err := mysqlQuery(ctx, docker, "cid", "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := mysqlQueryDB(ctx, docker, "cid", "app", "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if err := mysqlExecSQL(ctx, docker, "cid", "app", "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if err := mysqlApplyDefinitionScript(ctx, docker, "cid", "app", "CREATE VIEW v AS SELECT 1", "", 30); err != nil {
		t.Fatal(err)
	}
	for _, script := range scripts {
		if !strings.Contains(script, "NO_BACKSLASH_ESCAPES") || !strings.Contains(script, "--init-command=") {
			t.Fatalf("mysql script does not disable NO_BACKSLASH_ESCAPES: %s", script)
		}
	}
	if !strings.Contains(scripts[len(scripts)-1], "lock_wait_timeout=30") {
		t.Fatalf("definition script missing lock_wait_timeout: %s", scripts[len(scripts)-1])
	}

	binDir := writeFakeExecDocker(t)
	logPath := filepath.Join(t.TempDir(), "session.log")
	writeFakeMySQLWithLog(t, binDir, `return ""`, logPath)
	session, err := startMySQLSession(ctx, fakeDockerClient(binDir), "cid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.execSQL("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if err := session.commitAndClose(); err != nil {
		t.Fatal(err)
	}
	logged := readFileString(t, logPath)
	initIndex := strings.Index(logged, mysqlSessionSQLModeInit)
	selectIndex := strings.Index(logged, "SELECT 1")
	if initIndex < 0 || selectIndex < 0 || initIndex > selectIndex {
		t.Fatalf("interactive mysql session did not disable NO_BACKSLASH_ESCAPES first:\n%s", logged)
	}
}

// Spec: DRV-019
func TestMySQLObjectPreambleAppliesSQLModeLast(t *testing.T) {
	t.Parallel()
	preamble, err := mysqlObjectSessionPreamble(mysqlObjectDefinition{
		kind: "event", name: "ev", sqlMode: "NO_BACKSLASH_ESCAPES", sqlModeSet: true,
		characterSetClient: "utf8mb4", collationConnection: "utf8mb4_bin", timeZone: "+00:00",
	})
	if err != nil {
		t.Fatal(err)
	}
	timeZoneIndex := strings.Index(preamble, "SET SESSION time_zone")
	sqlModeIndex := strings.Index(preamble, "SET SESSION sql_mode")
	if timeZoneIndex < 0 || sqlModeIndex < 0 || timeZoneIndex > sqlModeIndex {
		t.Fatalf("sql_mode not applied last in preamble:\n%s", preamble)
	}
}

// Spec: DRV-016, DRV-019
func TestMySQLObjectQueriesDecodeHexAndJSONNames(t *testing.T) {
	t.Parallel()
	weirdTable := "weird\nname"
	weirdView := "v\n1"
	weirdRoutine := "p\n1"
	var queries []string
	docker := hookDocker(t, func(_ context.Context, args []string, _ io.Reader) (dockerx.Result, error) {
		script, ok := dockerShellScript(args)
		if !ok {
			return dockerx.Result{}, nil
		}
		queries = append(queries, script)
		switch {
		case strings.Contains(script, "SELECT HEX(table_name) FROM information_schema.tables"):
			return dockerx.Result{RawStdout: hex.EncodeToString([]byte(weirdTable)) + "\n"}, nil
		case strings.Contains(script, "SELECT HEX(table_name) FROM information_schema.views"):
			return dockerx.Result{RawStdout: hex.EncodeToString([]byte(weirdView)) + "\n"}, nil
		case strings.Contains(script, "information_schema.routines"):
			return dockerx.Result{RawStdout: `{"routine_kind":"PROCEDURE","name":"p\n1"}` + "\n"}, nil
		case strings.Contains(script, "SHOW CREATE PROCEDURE"):
			return dockerx.Result{RawStdout: `<?xml version="1.0"?><resultset><row><field name="Procedure">p</field><field name="Create Procedure">CREATE PROCEDURE p() SELECT 1</field></row></resultset>` + "\n"}, nil
		case strings.Contains(script, "SHOW CREATE VIEW"):
			return dockerx.Result{RawStdout: `<?xml version="1.0"?><resultset><row><field name="View">v</field><field name="Create View">CREATE VIEW v AS SELECT 1</field></row></resultset>` + "\n"}, nil
		case strings.Contains(script, "SELECT 1 FROM"):
			return dockerx.Result{}, nil
		default:
			return dockerx.Result{}, nil
		}
	})
	runtime := Runtime{Docker: docker}
	ctx := context.Background()
	tables, err := mysqlBaseTables(ctx, runtime, "cid", "app")
	if err != nil || len(tables) != 1 || tables[0] != weirdTable {
		t.Fatalf("mysqlBaseTables = %v err=%v", tables, err)
	}
	if err := verifyMySQLRestoredViews(ctx, docker, "cid", "app"); err != nil {
		t.Fatalf("verifyMySQLRestoredViews: %v", err)
	}
	foundViewCheck := false
	for _, query := range queries {
		if strings.Contains(query, "`app`.`"+weirdView+"`") {
			foundViewCheck = true
		}
	}
	if !foundViewCheck {
		t.Fatalf("view name with newline not preserved in check query: %v", queries)
	}
	objects, err := captureMySQLObjects(ctx, runtime, "cid", "app")
	if err != nil {
		t.Fatalf("captureMySQLObjects: %v", err)
	}
	foundView, foundRoutine := false, false
	for _, object := range objects {
		if object.kind == "view" && object.name == weirdView {
			foundView = true
		}
		if object.kind == "procedure" && object.name == weirdRoutine {
			foundRoutine = true
		}
	}
	if !foundView || !foundRoutine {
		t.Fatalf("captured objects = %+v", objects)
	}
	if _, err := decodeMySQLHexLines("zz", "table name"); err == nil {
		t.Fatal("invalid mysql hex name accepted")
	}
}

// Spec: DRV-019
func TestParseMySQLSafetyMetadataRowDecodesHexAndJSON(t *testing.T) {
	t.Parallel()
	name := "v\n1"
	sql := "CREATE VIEW `v\n1` AS SELECT 1"
	row := `{"source":"target","kind":"view","name":"` + hex.EncodeToString([]byte(name)) +
		`","sql":"` + hex.EncodeToString([]byte(sql)) +
		`","sql_mode":"NO_BACKSLASH_ESCAPES","character_set_client":"utf8mb4","collation_connection":"utf8mb4_bin","time_zone":"+00:00"}`
	object, source, err := parseMySQLSafetyMetadataRow(row)
	if err != nil {
		t.Fatal(err)
	}
	if source != "target" || object.kind != "view" || object.name != name || object.sql != sql ||
		object.sqlMode != "NO_BACKSLASH_ESCAPES" || object.characterSetClient != "utf8mb4" ||
		object.collationConnection != "utf8mb4_bin" || object.timeZone != "+00:00" {
		t.Fatalf("parsed object = %+v source=%q", object, source)
	}
}
