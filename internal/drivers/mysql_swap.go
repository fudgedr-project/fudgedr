package drivers

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type mysqlObjectDefinition struct {
	kind                string
	name                string
	sql                 string
	sqlMode             string
	sqlModeSet          bool
	characterSetClient  string
	collationConnection string
	timeZone            string
}

func mysqlObjectKindHasSQLMode(kind string) bool {
	return kind == "procedure" || kind == "function" || kind == "trigger" || kind == "event"
}

const mysqlSafetyMetadataTable = "_fudge_safety_objects"

func mysqlSafetyMetadataStatement() string {
	return fmt.Sprintf("CREATE TABLE %s (`source` VARCHAR(16) NOT NULL, `ordinal` INT NOT NULL, `kind` VARCHAR(32) NOT NULL, `name` VARCHAR(255) NOT NULL, `sql` LONGTEXT NOT NULL, `sql_mode` LONGTEXT NOT NULL, `character_set_client` VARCHAR(64) NOT NULL, `collation_connection` VARCHAR(64) NOT NULL, `time_zone` VARCHAR(64) NOT NULL, PRIMARY KEY (`source`, `ordinal`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;\n", mysqlIdentifier(mysqlSafetyMetadataTable))
}

func persistMySQLSwapMetadata(ctx context.Context, runtime Runtime, containerID, safetyDB string, targetObjects, tempObjects []mysqlObjectDefinition) error {
	var builder strings.Builder
	builder.WriteString(mysqlSafetyMetadataStatement())
	appendRows := func(source string, objects []mysqlObjectDefinition) {
		for index, object := range objects {
			fmt.Fprintf(&builder, "INSERT INTO %s (`source`, `ordinal`, `kind`, `name`, `sql`, `sql_mode`, `character_set_client`, `collation_connection`, `time_zone`) VALUES (%s, %d, %s, %s, X'%s', %s, %s, %s, %s);\n",
				mysqlIdentifier(mysqlSafetyMetadataTable), mysqlLiteral(source), index,
				mysqlLiteral(object.kind), mysqlLiteral(object.name),
				hex.EncodeToString([]byte(object.sql)),
				mysqlLiteral(object.sqlMode), mysqlLiteral(object.characterSetClient),
				mysqlLiteral(object.collationConnection), mysqlLiteral(object.timeZone))
		}
	}
	appendRows("target", targetObjects)
	appendRows("temp", tempObjects)
	return mysqlExecSQL(ctx, runtime.Docker, containerID, safetyDB, builder.String())
}

func loadMySQLSwapMetadata(ctx context.Context, runtime Runtime, containerID, safetyDB string) ([]mysqlObjectDefinition, []mysqlObjectDefinition, error) {
	query := fmt.Sprintf("SELECT JSON_OBJECT('source', `source`, 'kind', `kind`, 'name', HEX(`name`), 'sql', HEX(`sql`), 'sql_mode', `sql_mode`, 'character_set_client', `character_set_client`, 'collation_connection', `collation_connection`, 'time_zone', `time_zone`) FROM %s ORDER BY `source`, `ordinal`", mysqlIdentifier(mysqlSafetyMetadataTable))
	output, err := mysqlQueryDB(ctx, runtime.Docker, containerID, safetyDB, query)
	if err != nil {
		return nil, nil, err
	}
	targetObjects := []mysqlObjectDefinition{}
	tempObjects := []mysqlObjectDefinition{}
	for _, line := range nonEmptyLines(output) {
		object, source, decodeErr := parseMySQLSafetyMetadataRow(line)
		if decodeErr != nil {
			return nil, nil, decodeErr
		}
		switch source {
		case "target":
			targetObjects = append(targetObjects, object)
		case "temp":
			tempObjects = append(tempObjects, object)
		}
	}
	return targetObjects, tempObjects, nil
}

func parseMySQLSafetyMetadataRow(line string) (mysqlObjectDefinition, string, error) {
	var row struct {
		Source              string `json:"source"`
		Kind                string `json:"kind"`
		Name                string `json:"name"`
		SQL                 string `json:"sql"`
		SQLMode             string `json:"sql_mode"`
		CharacterSetClient  string `json:"character_set_client"`
		CollationConnection string `json:"collation_connection"`
		TimeZone            string `json:"time_zone"`
	}
	if err := json.Unmarshal([]byte(line), &row); err != nil {
		return mysqlObjectDefinition{}, "", fmt.Errorf("parse mysql safety metadata row %q: %w", line, err)
	}
	if row.Source != "target" && row.Source != "temp" {
		return mysqlObjectDefinition{}, "", fmt.Errorf("unexpected mysql safety metadata source %q", row.Source)
	}
	if row.Kind == "" {
		return mysqlObjectDefinition{}, "", fmt.Errorf("mysql safety metadata row is missing object kind")
	}
	name, err := hex.DecodeString(row.Name)
	if err != nil {
		return mysqlObjectDefinition{}, "", fmt.Errorf("decode mysql safety object name %q: %w", row.Name, err)
	}
	if len(name) == 0 {
		return mysqlObjectDefinition{}, "", fmt.Errorf("decode mysql safety object name %q: empty value", row.Name)
	}
	decodedSQL, err := hex.DecodeString(row.SQL)
	if err != nil {
		return mysqlObjectDefinition{}, "", fmt.Errorf("decode mysql safety definition for %s: %w", string(name), err)
	}
	object := mysqlObjectDefinition{kind: row.Kind, name: string(name), sql: string(decodedSQL)}
	object.sqlMode = row.SQLMode
	object.sqlModeSet = object.sqlMode != "" || mysqlObjectKindHasSQLMode(object.kind)
	object.characterSetClient = row.CharacterSetClient
	object.collationConnection = row.CollationConnection
	object.timeZone = row.TimeZone
	if err := validateMySQLSessionMetadata(object); err != nil {
		return mysqlObjectDefinition{}, "", err
	}
	return object, row.Source, nil
}

// mysqlSwapGuard blocks reconnecting non-SUPER application writers during the swap
// (root keeps SUPER so the swap DDL can proceed) while processlist checks fence reconnects.
type mysqlSwapGuard struct {
	runtime          Runtime
	containerID      string
	previousReadOnly string
}

func acquireMySQLSwapGuard(ctx context.Context, runtime Runtime, containerID string) (*mysqlSwapGuard, error) {
	output, err := mysqlQuery(ctx, runtime.Docker, containerID, "SELECT @@GLOBAL.read_only")
	if err != nil {
		return nil, fmt.Errorf("read mysql global read_only: %w", err)
	}
	previous := strings.TrimSpace(output)
	if previous != "0" && previous != "1" {
		return nil, fmt.Errorf("unexpected mysql global read_only value %q", previous)
	}
	if previous == "1" {
		return &mysqlSwapGuard{runtime: runtime, containerID: containerID, previousReadOnly: previous}, nil
	}
	if _, err := mysqlQuery(ctx, runtime.Docker, containerID, "SET GLOBAL read_only = ON"); err != nil {
		return nil, fmt.Errorf("enable mysql read_only swap guard: %w", err)
	}
	return &mysqlSwapGuard{runtime: runtime, containerID: containerID, previousReadOnly: previous}, nil
}

func (g *mysqlSwapGuard) release(ctx context.Context) error {
	if g == nil || g.previousReadOnly == "1" {
		return nil
	}
	if _, err := mysqlQuery(ctx, g.runtime.Docker, g.containerID, "SET GLOBAL read_only = OFF"); err != nil {
		return fmt.Errorf("disable mysql read_only swap guard: %w", err)
	}
	return nil
}

func requireZeroMySQLWriters(ctx context.Context, runtime Runtime, containerID, database, phase string) error {
	sessionIDs, err := mysqlTargetSessionIDs(ctx, runtime, containerID, database)
	if err != nil {
		return fmt.Errorf("%s: check mysql writers: %w", phase, err)
	}
	if len(sessionIDs) > 0 {
		return fmt.Errorf("%s: mysql database %q still has active session(s) %s; refusing swap to avoid lost writes", phase, database, strings.Join(sessionIDs, ", "))
	}
	return nil
}

func swapMySQLDatabase(ctx context.Context, runtime Runtime, containerID, database, tempDB, safetyDB string, targetTables, tempTables []string, targetObjects, tempObjects []mysqlObjectDefinition, charset, collation string) error {
	guard, err := acquireMySQLSwapGuard(ctx, runtime, containerID)
	if err != nil {
		return fmt.Errorf("acquire mysql swap guard: %w", err)
	}
	swapErr := swapMySQLDatabaseUnderGuard(ctx, runtime, containerID, database, tempDB, safetyDB, targetTables, tempTables, targetObjects, tempObjects, charset, collation)
	releaseCtx, cancel := freshCleanupContext(ctx)
	defer cancel()
	if releaseErr := guard.release(releaseCtx); releaseErr != nil {
		if swapErr == nil {
			return fmt.Errorf("release mysql swap guard: %w", releaseErr)
		}
		return fmt.Errorf("%w; release mysql swap guard: %v", swapErr, releaseErr)
	}
	return swapErr
}

func swapMySQLDatabaseUnderGuard(ctx context.Context, runtime Runtime, containerID, database, tempDB, safetyDB string, targetTables, tempTables []string, targetObjects, tempObjects []mysqlObjectDefinition, charset, collation string) error {
	rollback := func(cause error, tablesMoved bool) error {
		cleanupCtx, cancel := freshCleanupContext(ctx)
		defer cancel()
		rollbackErr := rollbackMySQLSwap(cleanupCtx, runtime, containerID, database, tempDB, safetyDB, targetTables, tempTables, targetObjects, tablesMoved)
		if rollbackErr != nil {
			return fmt.Errorf("%w (rollback failed: %v; safety database %s retained)", cause, rollbackErr, safetyDB)
		}
		return cause
	}
	if err := terminateMySQLDatabaseSessions(ctx, runtime, containerID, database); err != nil {
		return fmt.Errorf("terminate mysql sessions: %w", err)
	}
	if err := requireZeroMySQLWriters(ctx, runtime, containerID, database, "before mysql swap"); err != nil {
		return err
	}
	if err := dropMySQLObjects(ctx, runtime, containerID, database, targetObjects); err != nil {
		return rollback(fmt.Errorf("drop live mysql objects: %w", err), false)
	}
	if err := dropMySQLTriggersInTemp(ctx, runtime, containerID, tempDB, tempObjects); err != nil {
		return rollback(fmt.Errorf("drop temp mysql triggers: %w", err), false)
	}
	if err := requireZeroMySQLWriters(ctx, runtime, containerID, database, "before mysql table rename"); err != nil {
		return rollback(err, false)
	}
	if err := renameMySQLTables(ctx, runtime, containerID, database, tempDB, safetyDB, targetTables, tempTables); err != nil {
		return rollback(fmt.Errorf("swap mysql tables: %w", err), false)
	}
	if err := requireZeroMySQLWriters(ctx, runtime, containerID, database, "after mysql table rename"); err != nil {
		return rollback(err, true)
	}
	if err := createMySQLObjects(ctx, runtime, containerID, database, tempDB, tempObjects); err != nil {
		return rollback(fmt.Errorf("create restored mysql objects: %w", err), true)
	}
	if charset != "" && collation != "" {
		alignSQL := fmt.Sprintf("ALTER DATABASE %s CHARACTER SET %s COLLATE %s", mysqlIdentifier(database), charset, collation)
		if _, err := mysqlQuerySwap(ctx, runtime, containerID, alignSQL); err != nil {
			return rollback(fmt.Errorf("align mysql database charset: %w", err), true)
		}
	}
	if err := verifyMySQLRestoredViews(ctx, runtime.Docker, containerID, database); err != nil {
		return rollback(fmt.Errorf("verify restored mysql views: %w", err), true)
	}
	return nil
}

const mysqlSessionTerminationTimeout = 30 * time.Second

func terminateMySQLDatabaseSessions(ctx context.Context, runtime Runtime, containerID, database string) error {
	if err := validateMySQLTargetDatabase(database); err != nil {
		return err
	}
	deadline := time.Now().Add(mysqlSessionTerminationTimeout)
	for {
		sessionIDs, err := mysqlTargetSessionIDs(ctx, runtime, containerID, database)
		if err != nil {
			return err
		}
		if len(sessionIDs) == 0 {
			return nil
		}
		if err := terminateMySQLSessionIDs(ctx, runtime, containerID, sessionIDs); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("mysql database %q still has %d active session(s) after %s", database, len(sessionIDs), mysqlSessionTerminationTimeout)
		}
		if err := waitMySQLTerminationPoll(ctx); err != nil {
			return err
		}
	}
}

func mysqlTargetSessionIDs(ctx context.Context, runtime Runtime, containerID, database string) ([]string, error) {
	literal := mysqlLiteral(database)
	mainQuery := fmt.Sprintf("SELECT id FROM information_schema.PROCESSLIST WHERE db = %s AND id <> CONNECTION_ID() AND user NOT IN ('system user', 'event_scheduler') AND command <> 'Daemon'", literal)
	output, err := mysqlQuery(ctx, runtime.Docker, containerID, mainQuery)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	ids := []string{}
	add := func(lines []string) {
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || seen[trimmed] {
				continue
			}
			seen[trimmed] = true
			ids = append(ids, trimmed)
		}
	}
	add(nonEmptyLines(output))
	optionalQueries := []string{
		fmt.Sprintf("SELECT DISTINCT t.PROCESSLIST_ID FROM performance_schema.metadata_locks ml JOIN performance_schema.threads t ON t.THREAD_ID = ml.OWNER_THREAD_ID WHERE ml.OBJECT_SCHEMA = %s AND t.PROCESSLIST_ID IS NOT NULL AND t.PROCESSLIST_ID <> CONNECTION_ID() AND t.PROCESSLIST_USER NOT IN ('system user', 'event_scheduler') AND t.PROCESSLIST_COMMAND <> 'Daemon'", literal),
		fmt.Sprintf("SELECT DISTINCT trx.trx_mysql_thread_id FROM information_schema.innodb_trx trx LEFT JOIN performance_schema.threads t ON t.PROCESSLIST_ID = trx.trx_mysql_thread_id LEFT JOIN performance_schema.metadata_locks ml ON ml.OWNER_THREAD_ID = t.THREAD_ID WHERE (t.PROCESSLIST_DB = %s OR ml.OBJECT_SCHEMA = %s) AND trx.trx_mysql_thread_id <> CONNECTION_ID() AND t.PROCESSLIST_USER NOT IN ('system user', 'event_scheduler') AND t.PROCESSLIST_COMMAND <> 'Daemon'", literal, literal),
	}
	for _, query := range optionalQueries {
		lines, queryErr := mysqlQuery(ctx, runtime.Docker, containerID, query)
		if queryErr != nil {
			continue
		}
		add(nonEmptyLines(lines))
	}
	sort.Strings(ids)
	return ids, nil
}

func mysqlQuerySwap(ctx context.Context, runtime Runtime, containerID, query string) (string, error) {
	return mysqlQuery(ctx, runtime.Docker, containerID, "SET SESSION lock_wait_timeout = 30; "+query)
}

func terminateMySQLSessionIDs(ctx context.Context, runtime Runtime, containerID string, sessionIDs []string) error {
	for _, line := range sessionIDs {
		id, parseErr := strconv.Atoi(strings.TrimSpace(line))
		if parseErr != nil || id <= 0 {
			return fmt.Errorf("unexpected mysql session id %q", line)
		}
		if _, killErr := mysqlQuery(ctx, runtime.Docker, containerID, fmt.Sprintf("KILL %d", id)); killErr != nil && !isBenignMySQLUnknownThread(killErr) {
			return killErr
		}
	}
	return nil
}

func waitMySQLTerminationPoll(ctx context.Context) error {
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func isBenignMySQLUnknownThread(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	return strings.Contains(text, "ERROR 1094") || strings.Contains(strings.ToLower(text), "unknown thread id")
}

func rollbackMySQLSwap(ctx context.Context, runtime Runtime, containerID, database, tempDB, safetyDB string, targetTables, tempTables []string, targetObjects []mysqlObjectDefinition, tablesMoved bool) error {
	rollbackErrors := []string{}
	if persistedTarget, persistedTemp, loadErr := loadMySQLSwapMetadata(ctx, runtime, containerID, safetyDB); loadErr == nil {
		targetObjects = persistedTarget
		_ = persistedTemp
	} else {
		rollbackErrors = append(rollbackErrors, fmt.Sprintf("load mysql safety metadata: %v", loadErr))
	}
	currentObjects, captureErr := captureMySQLObjects(ctx, runtime, containerID, database)
	if captureErr == nil && len(currentObjects) > 0 {
		if err := dropMySQLObjects(ctx, runtime, containerID, database, currentObjects); err != nil {
			rollbackErrors = append(rollbackErrors, err.Error())
		}
	}
	if tablesMoved {
		if err := rollbackMySQLTables(ctx, runtime, containerID, database, tempDB, safetyDB, targetTables, tempTables); err != nil {
			rollbackErrors = append(rollbackErrors, err.Error())
		}
	}
	if len(targetObjects) > 0 {
		if err := createMySQLObjects(ctx, runtime, containerID, database, database, targetObjects); err != nil {
			rollbackErrors = append(rollbackErrors, err.Error())
		}
	}
	if len(rollbackErrors) > 0 {
		return fmt.Errorf("%s", strings.Join(rollbackErrors, "; "))
	}
	return nil
}

func mysqlBaseTables(ctx context.Context, runtime Runtime, containerID, database string) ([]string, error) {
	query := fmt.Sprintf(`SELECT HEX(table_name) FROM information_schema.tables WHERE table_schema = %s AND table_type = 'BASE TABLE' ORDER BY table_name`, mysqlLiteral(database))
	output, err := mysqlQuery(ctx, runtime.Docker, containerID, query)
	if err != nil {
		return nil, err
	}
	return decodeMySQLHexLines(output, "table name")
}

func decodeMySQLHexLines(output, label string) ([]string, error) {
	lines := nonEmptyLines(output)
	values := make([]string, 0, len(lines))
	for _, line := range lines {
		decoded, err := hex.DecodeString(line)
		if err != nil {
			return nil, fmt.Errorf("decode mysql %s %q: %w", label, line, err)
		}
		if len(decoded) == 0 {
			return nil, fmt.Errorf("decode mysql %s %q: empty value", label, line)
		}
		values = append(values, string(decoded))
	}
	return values, nil
}

func renameMySQLTables(ctx context.Context, runtime Runtime, containerID, database, tempDB, safetyDB string, targetTables, tempTables []string) error {
	clauses := []string{}
	for _, table := range targetTables {
		clauses = append(clauses, fmt.Sprintf("%s.%s TO %s.%s",
			mysqlIdentifier(database), mysqlIdentifier(table), mysqlIdentifier(safetyDB), mysqlIdentifier(table)))
	}
	for _, table := range tempTables {
		clauses = append(clauses, fmt.Sprintf("%s.%s TO %s.%s",
			mysqlIdentifier(tempDB), mysqlIdentifier(table), mysqlIdentifier(database), mysqlIdentifier(table)))
	}
	if len(clauses) == 0 {
		return nil
	}
	if _, err := mysqlQuerySwap(ctx, runtime, containerID, "SET SESSION FOREIGN_KEY_CHECKS=0; RENAME TABLE "+strings.Join(clauses, ", ")+"; SET SESSION FOREIGN_KEY_CHECKS=1"); err != nil {
		return err
	}
	return nil
}

func rollbackMySQLTables(ctx context.Context, runtime Runtime, containerID, database, tempDB, safetyDB string, targetTables, tempTables []string) error {
	clauses := []string{}
	for _, table := range tempTables {
		clauses = append(clauses, fmt.Sprintf("%s.%s TO %s.%s",
			mysqlIdentifier(database), mysqlIdentifier(table), mysqlIdentifier(tempDB), mysqlIdentifier(table)))
	}
	for _, table := range targetTables {
		clauses = append(clauses, fmt.Sprintf("%s.%s TO %s.%s",
			mysqlIdentifier(safetyDB), mysqlIdentifier(table), mysqlIdentifier(database), mysqlIdentifier(table)))
	}
	if len(clauses) == 0 {
		return nil
	}
	_, err := mysqlQuerySwap(ctx, runtime, containerID, "SET SESSION FOREIGN_KEY_CHECKS=0; RENAME TABLE "+strings.Join(clauses, ", ")+"; SET SESSION FOREIGN_KEY_CHECKS=1")
	return err
}
