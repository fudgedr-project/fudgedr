package drivers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"sort"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/dockerx"
)

func mysqlObjectRank(kind string) int {
	switch kind {
	case "procedure", "function":
		return 0
	case "view":
		return 1
	case "event":
		return 2
	case "trigger":
		return 3
	default:
		return 4
	}
}

type mysqlSQLToken struct {
	kind byte
	text string
}

const (
	mysqlTokenWord  byte = 'w'
	mysqlTokenDot   byte = '.'
	mysqlTokenComma byte = ','
	mysqlTokenOpen  byte = '('
	mysqlTokenClose byte = ')'
	mysqlTokenSemi  byte = ';'
)

func orderMySQLObjects(objects []mysqlObjectDefinition) []mysqlObjectDefinition {
	groups := map[int][]mysqlObjectDefinition{}
	for _, object := range objects {
		rank := mysqlObjectRank(object.kind)
		groups[rank] = append(groups[rank], object)
	}
	ordered := make([]mysqlObjectDefinition, 0, len(objects))
	for rank := range 5 {
		group := groups[rank]
		if len(group) == 0 {
			continue
		}
		if rank == mysqlObjectRank("view") {
			ordered = append(ordered, orderMySQLViews(group)...)
			continue
		}
		sort.SliceStable(group, func(i, j int) bool { return group[i].name < group[j].name })
		ordered = append(ordered, group...)
	}
	return ordered
}

func orderMySQLViews(views []mysqlObjectDefinition) []mysqlObjectDefinition {
	if len(views) <= 1 {
		return append([]mysqlObjectDefinition{}, views...)
	}
	knownViews := map[string]string{}
	byName := map[string]mysqlObjectDefinition{}
	for _, view := range views {
		knownViews[strings.ToLower(view.name)] = view.name
		byName[view.name] = view
	}
	indegree := map[string]int{}
	dependents := map[string][]string{}
	for _, view := range views {
		dependencies := mysqlViewDependencies(view.sql, view.name, knownViews)
		indegree[view.name] = len(dependencies)
		for _, dependency := range dependencies {
			dependents[dependency] = append(dependents[dependency], view.name)
		}
	}
	ready := []string{}
	for name, degree := range indegree {
		if degree == 0 {
			ready = append(ready, name)
		}
	}
	sort.Strings(ready)
	ordered := make([]mysqlObjectDefinition, 0, len(views))
	emitted := map[string]bool{}
	for len(ready) > 0 {
		name := ready[0]
		ready = ready[1:]
		if emitted[name] {
			continue
		}
		emitted[name] = true
		ordered = append(ordered, byName[name])
		for _, dependent := range dependents[name] {
			indegree[dependent]--
			if indegree[dependent] == 0 {
				ready = append(ready, dependent)
				sort.Strings(ready)
			}
		}
	}
	remaining := []string{}
	for name := range byName {
		if !emitted[name] {
			remaining = append(remaining, name)
		}
	}
	sort.Strings(remaining)
	for _, name := range remaining {
		ordered = append(ordered, byName[name])
	}
	return ordered
}

type mysqlViewParseState struct {
	knownViews      map[string]string
	self            string
	dependencies    map[string]bool
	expectTable     bool
	depth           int
	fromClauseDepth int
}

func (s *mysqlViewParseState) resetClause() {
	s.expectTable = false
	s.fromClauseDepth = -1
}

func (s *mysqlViewParseState) addDependency(tableName string) {
	canonical, ok := s.knownViews[strings.ToLower(tableName)]
	if ok && !strings.EqualFold(canonical, s.self) {
		s.dependencies[canonical] = true
	}
}

func mysqlViewDependencies(definition, self string, knownViews map[string]string) []string {
	tokens := tokenizeMySQLSQL(definition)
	state := mysqlViewParseState{knownViews: knownViews, self: self, dependencies: map[string]bool{}, fromClauseDepth: -1}
	for index := 0; index < len(tokens); index++ {
		index = consumeMySQLViewToken(tokens, index, &state)
	}
	result := make([]string, 0, len(state.dependencies))
	for name := range state.dependencies {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func consumeMySQLViewToken(tokens []mysqlSQLToken, index int, state *mysqlViewParseState) int {
	token := tokens[index]
	switch token.kind {
	case mysqlTokenOpen:
		state.expectTable = false
		state.depth++
	case mysqlTokenClose:
		if state.fromClauseDepth == state.depth {
			state.fromClauseDepth = -1
		}
		if state.depth > 0 {
			state.depth--
		}
	case mysqlTokenComma:
		if state.fromClauseDepth == state.depth {
			state.expectTable = true
		}
	case mysqlTokenSemi:
		state.resetClause()
	case mysqlTokenWord:
		return consumeMySQLViewWordToken(tokens, index, state)
	}
	return index
}

func consumeMySQLViewWordToken(tokens []mysqlSQLToken, index int, state *mysqlViewParseState) int {
	upper := strings.ToUpper(tokens[index].text)
	if upper == "FROM" || upper == "JOIN" {
		state.expectTable = true
		state.fromClauseDepth = state.depth
		return index
	}
	if isMySQLClauseTerminator(upper) && state.fromClauseDepth == state.depth {
		state.resetClause()
		return index
	}
	if !state.expectTable {
		return index
	}
	state.expectTable = false
	tableName := tokens[index].text
	if index+2 < len(tokens) && tokens[index+1].kind == mysqlTokenDot && tokens[index+2].kind == mysqlTokenWord {
		tableName = tokens[index+2].text
		index += 2
	}
	state.addDependency(tableName)
	return index
}

func isMySQLClauseTerminator(keyword string) bool {
	switch keyword {
	case "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "UNION", "ON", "USING", "WINDOW", "FOR", "LOCK", "INTO":
		return true
	default:
		return false
	}
}

func tokenizeMySQLSQL(sql string) []mysqlSQLToken {
	tokens := []mysqlSQLToken{}
	for index := 0; index < len(sql); {
		next, token, ok := nextMySQLSQLToken(sql, index)
		if ok {
			tokens = append(tokens, token)
		}
		index = next
	}
	return tokens
}

func nextMySQLSQLToken(sql string, index int) (int, mysqlSQLToken, bool) {
	ch := sql[index]
	switch {
	case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
		return index + 1, mysqlSQLToken{}, false
	case ch == '\'' || ch == '"':
		return skipMySQLQuoted(sql, index, ch), mysqlSQLToken{}, false
	case ch == '`':
		text, next := readMySQLBacktickIdentifier(sql, index)
		return next, mysqlSQLToken{kind: mysqlTokenWord, text: text}, true
	case ch == '#':
		return skipMySQLToLineEnd(sql, index+1), mysqlSQLToken{}, false
	case ch == '-' && index+1 < len(sql) && sql[index+1] == '-':
		return skipMySQLToLineEnd(sql, index+2), mysqlSQLToken{}, false
	case ch == '/' && index+1 < len(sql) && sql[index+1] == '*':
		return skipMySQLBlockComment(sql, index+2), mysqlSQLToken{}, false
	case isMySQLWordByte(ch):
		next := index + 1
		for next < len(sql) && isMySQLWordByte(sql[next]) {
			next++
		}
		return next, mysqlSQLToken{kind: mysqlTokenWord, text: sql[index:next]}, true
	case ch == '.' || ch == ',' || ch == '(' || ch == ')' || ch == ';':
		return index + 1, mysqlSQLToken{kind: ch}, true
	default:
		return index + 1, mysqlSQLToken{}, false
	}
}

func isMySQLWordByte(ch byte) bool {
	return ch == '_' || ch == '$' ||
		(ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
}

func skipMySQLQuoted(sql string, index int, quote byte) int {
	for index++; index < len(sql); index++ {
		if sql[index] == '\\' {
			index++
			continue
		}
		if sql[index] != quote {
			continue
		}
		if index+1 < len(sql) && sql[index+1] == quote {
			index++
			continue
		}
		return index + 1
	}
	return len(sql)
}

func readMySQLBacktickIdentifier(sql string, index int) (string, int) {
	var builder strings.Builder
	for index++; index < len(sql); index++ {
		if sql[index] != '`' {
			builder.WriteByte(sql[index])
			continue
		}
		if index+1 < len(sql) && sql[index+1] == '`' {
			builder.WriteByte('`')
			index++
			continue
		}
		return builder.String(), index + 1
	}
	return builder.String(), len(sql)
}

func skipMySQLToLineEnd(sql string, index int) int {
	if offset := strings.IndexByte(sql[index:], '\n'); offset >= 0 {
		return index + offset + 1
	}
	return len(sql)
}

func skipMySQLBlockComment(sql string, index int) int {
	if offset := strings.Index(sql[index:], "*/"); offset >= 0 {
		return index + offset + 2
	}
	return len(sql)
}

func captureMySQLObjects(ctx context.Context, runtime Runtime, containerID, database string) ([]mysqlObjectDefinition, error) {
	objects := []mysqlObjectDefinition{}
	viewNames, err := mysqlObjectNames(ctx, runtime, containerID, database, "views", "table_name", "table_schema")
	if err != nil {
		return nil, err
	}
	for _, name := range viewNames {
		object, err := showCreateMySQLObject(ctx, runtime, containerID, database, "VIEW", name)
		if err != nil {
			return nil, err
		}
		object.kind, object.name = "view", name
		objects = append(objects, object)
	}
	routines, err := mysqlRoutineDefinitions(ctx, runtime, containerID, database)
	if err != nil {
		return nil, err
	}
	objects = append(objects, routines...)
	eventNames, err := mysqlObjectNames(ctx, runtime, containerID, database, "events", "event_name", "event_schema")
	if err != nil {
		return nil, err
	}
	for _, name := range eventNames {
		object, err := showCreateMySQLObject(ctx, runtime, containerID, database, "EVENT", name)
		if err != nil {
			return nil, err
		}
		object.kind, object.name = "event", name
		objects = append(objects, object)
	}
	triggerNames, err := mysqlObjectNames(ctx, runtime, containerID, database, "triggers", "trigger_name", "trigger_schema")
	if err != nil {
		return nil, err
	}
	for _, name := range triggerNames {
		object, err := showCreateMySQLObject(ctx, runtime, containerID, database, "TRIGGER", name)
		if err != nil {
			return nil, err
		}
		object.kind, object.name = "trigger", name
		objects = append(objects, object)
	}
	return orderMySQLObjects(objects), nil
}

func mysqlRoutineDefinitions(ctx context.Context, runtime Runtime, containerID, database string) ([]mysqlObjectDefinition, error) {
	routineRows, err := mysqlQuery(ctx, runtime.Docker, containerID, fmt.Sprintf(
		"SELECT JSON_OBJECT('routine_kind', routine_type, 'name', routine_name) FROM information_schema.routines WHERE routine_schema = %s ORDER BY routine_type, routine_name",
		mysqlLiteral(database)))
	if err != nil {
		return nil, err
	}
	routines := []mysqlObjectDefinition{}
	for _, row := range nonEmptyLines(routineRows) {
		var entry struct {
			RoutineKind string `json:"routine_kind"`
			Name        string `json:"name"`
		}
		if err := json.Unmarshal([]byte(row), &entry); err != nil {
			return nil, fmt.Errorf("parse mysql routine entry %q: %w", row, err)
		}
		if entry.RoutineKind == "" || entry.Name == "" {
			return nil, fmt.Errorf("invalid mysql routine entry %q", row)
		}
		kind := strings.ToLower(entry.RoutineKind)
		object, err := showCreateMySQLObject(ctx, runtime, containerID, database, strings.ToUpper(kind), entry.Name)
		if err != nil {
			return nil, err
		}
		object.kind, object.name = kind, entry.Name
		routines = append(routines, object)
	}
	return routines, nil
}

func mysqlObjectNames(ctx context.Context, runtime Runtime, containerID, database, view, column, schemaColumn string) ([]string, error) {
	query := fmt.Sprintf("SELECT HEX(%s) FROM information_schema.%s WHERE %s = %s ORDER BY %s",
		column, view, schemaColumn, mysqlLiteral(database), column)
	output, err := mysqlQuery(ctx, runtime.Docker, containerID, query)
	if err != nil {
		return nil, err
	}
	return decodeMySQLHexLines(output, view+" name")
}

type mysqlShowCreateXML struct {
	Rows []struct {
		Fields []struct {
			Name  string `xml:"name,attr"`
			Value string `xml:",chardata"`
		} `xml:"field"`
	} `xml:"row"`
}

func showCreateMySQL(ctx context.Context, runtime Runtime, containerID, database, kind, name string) (string, error) {
	object, err := showCreateMySQLObject(ctx, runtime, containerID, database, kind, name)
	if err != nil {
		return "", err
	}
	return object.sql, nil
}

func showCreateMySQLObject(ctx context.Context, runtime Runtime, containerID, database, kind, name string) (mysqlObjectDefinition, error) {
	query := fmt.Sprintf("SHOW CREATE %s %s.%s", kind, mysqlIdentifier(database), mysqlIdentifier(name))
	script := fmt.Sprintf(`MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}" exec mysql -u root %s --xml --default-character-set=utf8mb4 -e %s`, mysqlInitCommand(), shellQuote(query))
	result, err := runtime.Docker.ExecShell(ctx, containerID, script, nil)
	if err != nil {
		return mysqlObjectDefinition{}, err
	}
	if result.ExitCode != 0 {
		return mysqlObjectDefinition{}, commandFailureError(fmt.Sprintf("mysql SHOW CREATE %s failed", kind), result.ExitCode, result.Stderr)
	}
	output := strings.TrimSpace(result.RawStdout)
	if output == "" {
		return mysqlObjectDefinition{}, fmt.Errorf("SHOW CREATE %s returned empty output", kind)
	}
	var parsed mysqlShowCreateXML
	if err := xml.Unmarshal([]byte(output), &parsed); err != nil {
		return mysqlObjectDefinition{}, fmt.Errorf("parse mysql SHOW CREATE XML: %w", err)
	}
	object := mysqlObjectDefinition{}
	foundDefinition := false
	for _, row := range parsed.Rows {
		for _, field := range row.Fields {
			if strings.HasPrefix(field.Name, "Create ") || field.Name == "SQL Original Statement" {
				if strings.TrimSpace(field.Value) != "" {
					object.sql = field.Value
					foundDefinition = true
				}
				continue
			}
			switch field.Name {
			case "sql_mode":
				object.sqlMode = field.Value
				object.sqlModeSet = true
			case "character_set_client":
				object.characterSetClient = field.Value
			case "collation_connection":
				object.collationConnection = field.Value
			case "time_zone":
				object.timeZone = field.Value
			}
		}
	}
	if !foundDefinition {
		return mysqlObjectDefinition{}, fmt.Errorf("SHOW CREATE %s output has no definition column", kind)
	}
	if err := validateMySQLSessionMetadata(object); err != nil {
		return mysqlObjectDefinition{}, err
	}
	return object, nil
}

func validateMySQLSessionMetadata(object mysqlObjectDefinition) error {
	if object.characterSetClient != "" {
		if err := validateMySQLIdentifier(object.characterSetClient, "character_set_client"); err != nil {
			return err
		}
	}
	if object.collationConnection != "" {
		if err := validateMySQLIdentifier(object.collationConnection, "collation_connection"); err != nil {
			return err
		}
	}
	if strings.IndexByte(object.sqlMode, 0) >= 0 || strings.IndexByte(object.timeZone, 0) >= 0 {
		return fmt.Errorf("mysql session metadata contains NUL byte")
	}
	if strings.IndexFunc(object.timeZone, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("mysql event time_zone contains control characters")
	}
	return nil
}

func mysqlObjectSessionPreamble(object mysqlObjectDefinition) (string, error) {
	if err := validateMySQLSessionMetadata(object); err != nil {
		return "", err
	}
	var builder strings.Builder
	if object.characterSetClient != "" {
		fmt.Fprintf(&builder, "SET SESSION character_set_client = %s;\n", mysqlLiteral(object.characterSetClient))
	}
	if object.collationConnection != "" {
		fmt.Fprintf(&builder, "SET SESSION collation_connection = %s;\n", mysqlLiteral(object.collationConnection))
	}
	if object.timeZone != "" {
		fmt.Fprintf(&builder, "SET SESSION time_zone = %s;\n", mysqlLiteral(object.timeZone))
	}
	// sql_mode is applied last so a captured NO_BACKSLASH_ESCAPES mode cannot
	// reinterpret the backslash-escaped literals above.
	if object.sqlModeSet || object.sqlMode != "" {
		fmt.Fprintf(&builder, "SET SESSION sql_mode = %s;\n", mysqlLiteral(object.sqlMode))
	}
	return builder.String(), nil
}

func verifyMySQLRestoredViews(ctx context.Context, docker *dockerx.Client, containerID, database string) error {
	query := fmt.Sprintf("SELECT HEX(table_name) FROM information_schema.views WHERE table_schema = %s ORDER BY table_name", mysqlLiteral(database))
	output, err := mysqlQueryDB(ctx, docker, containerID, database, query)
	if err != nil {
		return err
	}
	names, err := decodeMySQLHexLines(output, "view name")
	if err != nil {
		return err
	}
	for _, name := range names {
		check := fmt.Sprintf("SELECT 1 FROM %s.%s LIMIT 0", mysqlIdentifier(database), mysqlIdentifier(name))
		if _, err := mysqlQueryDB(ctx, docker, containerID, database, check); err != nil {
			return fmt.Errorf("view %s.%s is not selectable: %w", database, name, err)
		}
	}
	return nil
}

func dropMySQLObjects(ctx context.Context, runtime Runtime, containerID, database string, objects []mysqlObjectDefinition) error {
	ordered := orderMySQLObjects(objects)
	for index := len(ordered) - 1; index >= 0; index-- {
		object := ordered[index]
		var statement string
		switch object.kind {
		case "view":
			statement = fmt.Sprintf("DROP VIEW IF EXISTS %s.%s", mysqlIdentifier(database), mysqlIdentifier(object.name))
		case "procedure":
			statement = fmt.Sprintf("DROP PROCEDURE IF EXISTS %s.%s", mysqlIdentifier(database), mysqlIdentifier(object.name))
		case "function":
			statement = fmt.Sprintf("DROP FUNCTION IF EXISTS %s.%s", mysqlIdentifier(database), mysqlIdentifier(object.name))
		case "event":
			statement = fmt.Sprintf("DROP EVENT IF EXISTS %s.%s", mysqlIdentifier(database), mysqlIdentifier(object.name))
		case "trigger":
			statement = fmt.Sprintf("DROP TRIGGER IF EXISTS %s.%s", mysqlIdentifier(database), mysqlIdentifier(object.name))
		default:
			continue
		}
		if _, err := mysqlQuerySwap(ctx, runtime, containerID, statement); err != nil {
			return fmt.Errorf("drop %s %s: %w", object.kind, object.name, err)
		}
	}
	return nil
}

func dropMySQLTriggersInTemp(ctx context.Context, runtime Runtime, containerID, tempDB string, objects []mysqlObjectDefinition) error {
	for _, object := range objects {
		if object.kind != "trigger" {
			continue
		}
		statement := fmt.Sprintf("DROP TRIGGER IF EXISTS %s.%s", mysqlIdentifier(tempDB), mysqlIdentifier(object.name))
		if _, err := mysqlQuerySwap(ctx, runtime, containerID, statement); err != nil {
			return err
		}
	}
	return nil
}

func createMySQLObjects(ctx context.Context, runtime Runtime, containerID, database, sourceDB string, objects []mysqlObjectDefinition) error {
	for _, object := range orderMySQLObjects(objects) {
		statement := object.sql
		if sourceDB != "" && sourceDB != database {
			statement = rewriteMySQLQualifier(statement, sourceDB, database)
		}
		object.sql = statement
		if err := mysqlApplyObjectDefinition(ctx, runtime.Docker, containerID, database, object); err != nil {
			return fmt.Errorf("create %s %s: %w", object.kind, object.name, err)
		}
	}
	return nil
}

type mysqlRewriteState struct {
	sourceDB    string
	targetDB    string
	sourceIdent string
	targetIdent string
}

func rewriteMySQLQualifier(statement, sourceDB, targetDB string) string {
	if sourceDB == "" || sourceDB == targetDB {
		return statement
	}
	state := mysqlRewriteState{
		sourceDB: sourceDB, targetDB: targetDB,
		sourceIdent: mysqlIdentifier(sourceDB), targetIdent: mysqlIdentifier(targetDB),
	}
	var builder strings.Builder
	for index := 0; index < len(statement); {
		next, done := state.rewriteToken(&builder, statement, index)
		if done {
			return builder.String()
		}
		index = next
	}
	return builder.String()
}

func (s mysqlRewriteState) rewriteToken(builder *strings.Builder, statement string, index int) (int, bool) {
	ch := statement[index]
	if ch == '\'' || ch == '"' || ch == '`' {
		return s.rewriteQuoted(builder, statement, index, ch), false
	}
	if ch == '#' || isMySQLLineCommentStart(statement, index) {
		return s.rewriteLineComment(builder, statement, index)
	}
	if isMySQLBlockCommentStart(statement, index) {
		return s.rewriteBlockComment(builder, statement, index)
	}
	if isMySQLIdentifierStart(ch) {
		return s.rewriteIdentifier(builder, statement, index), false
	}
	builder.WriteByte(ch)
	return index + 1, false
}

func (s mysqlRewriteState) rewriteQuoted(builder *strings.Builder, statement string, index int, quote byte) int {
	end := skipMySQLQuoted(statement, index, quote)
	token := statement[index:end]
	if quote == '`' && strings.EqualFold(token, s.sourceIdent) && mysqlNextNonSpaceIsDot(statement, end) {
		builder.WriteString(s.targetIdent)
	} else {
		builder.WriteString(token)
	}
	return end
}

func isMySQLLineCommentStart(statement string, index int) bool {
	if index+1 >= len(statement) || statement[index] != '-' || statement[index+1] != '-' {
		return false
	}
	return index+2 == len(statement) || statement[index+2] == ' ' || statement[index+2] == '\t' || statement[index+2] == '\n' || statement[index+2] == '\r'
}

func (s mysqlRewriteState) rewriteLineComment(builder *strings.Builder, statement string, index int) (int, bool) {
	end := strings.IndexByte(statement[index:], '\n')
	if end < 0 {
		builder.WriteString(statement[index:])
		return len(statement), true
	}
	end += index
	builder.WriteString(statement[index : end+1])
	return end + 1, false
}

func isMySQLBlockCommentStart(statement string, index int) bool {
	if index+1 >= len(statement) || statement[index] != '/' || statement[index+1] != '*' {
		return false
	}
	return index+2 >= len(statement) || statement[index+2] != '!'
}

func (s mysqlRewriteState) rewriteBlockComment(builder *strings.Builder, statement string, index int) (int, bool) {
	end := strings.Index(statement[index+2:], "*/")
	if end < 0 {
		builder.WriteString(statement[index:])
		return len(statement), true
	}
	end += index + 4
	builder.WriteString(statement[index:end])
	return end, false
}

func (s mysqlRewriteState) rewriteIdentifier(builder *strings.Builder, statement string, index int) int {
	end := index + 1
	for end < len(statement) && isMySQLIdentifierPart(statement[end]) {
		end++
	}
	token := statement[index:end]
	if strings.EqualFold(token, s.sourceDB) && mysqlNextNonSpaceIsDot(statement, end) {
		builder.WriteString(s.targetIdent)
	} else {
		builder.WriteString(token)
	}
	return end
}

func mysqlNextNonSpaceIsDot(statement string, start int) bool {
	index := start
	for index < len(statement) && (statement[index] == ' ' || statement[index] == '\t' || statement[index] == '\n' || statement[index] == '\r') {
		index++
	}
	return index < len(statement) && statement[index] == '.'
}

func isMySQLIdentifierStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || ch == '$' || ch >= 0x80
}

func isMySQLIdentifierPart(ch byte) bool {
	return isMySQLIdentifierStart(ch) || (ch >= '0' && ch <= '9')
}

func verifyMySQLSafetyCopy(ctx context.Context, runtime Runtime, containerID, safetyDB string, expectedTables int) error {
	exists, err := mysqlDatabaseExists(ctx, runtime, containerID, safetyDB)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("safety database %s is missing", safetyDB)
	}
	if expectedTables > 0 {
		tables, err := mysqlBaseTables(ctx, runtime, containerID, safetyDB)
		if err != nil {
			return err
		}
		safetyTables := 0
		for _, table := range tables {
			if table == mysqlSafetyMetadataTable {
				continue
			}
			safetyTables++
		}
		if safetyTables < expectedTables {
			return fmt.Errorf("safety database %s has %d table(s), want at least %d", safetyDB, safetyTables, expectedTables)
		}
	}
	return nil
}

func mysqlApplyDefinition(ctx context.Context, docker *dockerx.Client, containerID, database, statement string) error {
	return mysqlApplyDefinitionScript(ctx, docker, containerID, database, statement, "", 0)
}

func mysqlApplyObjectDefinition(ctx context.Context, docker *dockerx.Client, containerID, database string, object mysqlObjectDefinition) error {
	preamble, err := mysqlObjectSessionPreamble(object)
	if err != nil {
		return err
	}
	return mysqlApplyDefinitionScript(ctx, docker, containerID, database, object.sql, preamble, 30)
}

func mysqlApplyDefinitionScript(ctx context.Context, docker *dockerx.Client, containerID, database, statement, preamble string, lockWaitSeconds int) error {
	delimiter, err := mysqlDefinitionDelimiter(statement)
	if err != nil {
		return err
	}
	initArgs := []string{}
	if lockWaitSeconds > 0 {
		initArgs = append(initArgs, fmt.Sprintf("lock_wait_timeout=%d", lockWaitSeconds))
	}
	script := fmt.Sprintf(`MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}" exec mysql -u root %s --default-character-set=utf8mb4 --database=%s`, mysqlInitCommand(initArgs...), shellQuote(database))
	input := preamble + "DELIMITER " + delimiter + "\n" + statement + "\n" + delimiter + "\nDELIMITER ;\n"
	result, err := docker.ExecShell(ctx, containerID, script, []byte(input))
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return commandFailureError("mysql definition failed", result.ExitCode, result.Stderr)
	}
	return nil
}

func mysqlDefinitionDelimiter(statement string) (string, error) {
	for range 16 {
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", fmt.Errorf("generate mysql definition delimiter: %w", err)
		}
		delimiter := "$$fudge_" + hex.EncodeToString(raw[:]) + "$$"
		if !strings.Contains(statement, delimiter) {
			return delimiter, nil
		}
	}
	return "", fmt.Errorf("generate mysql definition delimiter: statement collided with generated delimiters")
}
