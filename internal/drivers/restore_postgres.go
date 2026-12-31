package drivers

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

func validatePostgresGlobalsPolicy(policy string) error {
	if policy != "iac" && policy != "tar" {
		return fmt.Errorf("recorded postgres globals policy %q is invalid (must be \"iac\" or \"tar\")", policy)
	}
	return nil
}

type preparedPostgresSource struct {
	globalsPolicy string
	dumpPath      string
	globals       []byte
	cleanup       func()
}

func preparePostgresRestoreSource(ctx context.Context, runtime Runtime, source s3store.ComponentRecord, globalsPolicy, operationID string) (*preparedPostgresSource, error) {
	if err := s3store.ValidateVerificationManifest("postgres", source.Manifest); err != nil {
		return nil, fmt.Errorf("snapshot manifest invalid: %w", err)
	}
	if globalsPolicy != "tar" {
		return &preparedPostgresSource{globalsPolicy: globalsPolicy}, nil
	}
	spoolDir, err := SpoolDirFor(runtime, operationID)
	if err != nil {
		return nil, fmt.Errorf("create postgres restore spool directory: %w", err)
	}
	if source.Manifest.GlobalsSHA256 == "" {
		RemoveSpoolDir(spoolDir, operationID != "")
		return nil, fmt.Errorf("snapshot manifest is missing globals_sha256 for globals=tar")
	}
	dumpPath, dumpSHA, globals, cleanup, err := extractTarSnapshot(ctx, runtime.Restic, source.SnapshotID, "/component.tar", spoolDir)
	if err != nil {
		RemoveSpoolDir(spoolDir, operationID != "")
		return nil, err
	}
	if dumpSHA != source.Manifest.StreamSHA256 {
		cleanup()
		RemoveSpoolDir(spoolDir, operationID != "")
		return nil, fmt.Errorf("snapshot db.dump hash mismatch: got %s, want %s", dumpSHA, source.Manifest.StreamSHA256)
	}
	globalsSum := sha256.Sum256(globals)
	if actual := hex.EncodeToString(globalsSum[:]); actual != source.Manifest.GlobalsSHA256 {
		cleanup()
		RemoveSpoolDir(spoolDir, operationID != "")
		return nil, fmt.Errorf("snapshot globals.sql hash mismatch: got %s, want %s", actual, source.Manifest.GlobalsSHA256)
	}
	baseCleanup := cleanup
	cleanup = func() {
		baseCleanup()
		RemoveSpoolDir(spoolDir, operationID != "")
	}
	return &preparedPostgresSource{globalsPolicy: globalsPolicy, dumpPath: dumpPath, globals: globals, cleanup: cleanup}, nil
}

func postgresRestoreScript(globalsPolicy string, offline bool) string {
	flags := "--single-transaction --exit-on-error"
	if offline && globalsPolicy == "iac" {
		flags += " --no-owner --no-acl"
	}
	return `PGPASSWORD="${POSTGRES_PASSWORD:-}" exec pg_restore ` + flags + ` -U "$1" -d "$2"`
}

func applyPreparedPostgresSource(ctx context.Context, runtime Runtime, containerID, user, database string, source s3store.ComponentRecord, prepared *preparedPostgresSource, offline bool) error {
	restoreScript := postgresRestoreScript(prepared.globalsPolicy, offline)
	argv := []string{"sh", "-c", restoreScript, "_", user, database}
	if prepared.globalsPolicy == "tar" {
		if err := ApplyPostgresGlobals(ctx, runtime, containerID, user, prepared.globals); err != nil {
			return err
		}
		if err := requirePostgresMetadataRoles(ctx, runtime.Docker, containerID, user, source.PostgresDatabase); err != nil {
			return err
		}
		dumpFile, err := os.Open(prepared.dumpPath)
		if err != nil {
			return err
		}
		result, execErr := runtime.Docker.ExecWithInput(ctx, containerID, argv, dumpFile)
		_ = dumpFile.Close()
		if execErr != nil {
			return execErr
		}
		if result.ExitCode != 0 {
			return commandFailureError("pg_restore failed", result.ExitCode, result.Stderr)
		}
	} else {
		if err := requirePostgresMetadataRoles(ctx, runtime.Docker, containerID, user, source.PostgresDatabase); err != nil {
			return err
		}
		if err := streamSnapshotToDocker(ctx, runtime.Restic, source.SnapshotID, "/db.dump", runtime.Docker, containerID, argv, source.Manifest.StreamSHA256); err != nil {
			return err
		}
	}
	if err := VerifyPostgresDatabase(ctx, runtime.Docker, containerID, user, database, source.Manifest); err != nil {
		return fmt.Errorf("verify staged database: %w", err)
	}
	if err := applyPostgresDatabaseMetadata(ctx, runtime.Docker, containerID, user, database, source.PostgresDatabase, offline); err != nil {
		return fmt.Errorf("apply postgres database metadata: %w", err)
	}
	return nil
}

// PostgresCreateDatabaseSQL builds the CREATE DATABASE statement for a
// restore target using recorded PostgreSQL database metadata. Owner, ACL, and
// GUC metadata are applied separately after restore/globals so tar globals can
// create roles first.
func PostgresCreateDatabaseSQL(database string, metadata *s3store.PostgresDatabaseMetadata) (string, error) {
	if err := validatePostgresTargetDatabase(database); err != nil {
		return "", err
	}
	name := quotePostgresIdentifier(database)
	if metadata == nil {
		return "CREATE DATABASE " + name, nil
	}
	encoding, err := quotePostgresLiteralChecked(metadata.Encoding)
	if err != nil {
		return "", err
	}
	collate, err := quotePostgresLiteralChecked(metadata.Collate)
	if err != nil {
		return "", err
	}
	ctype, err := quotePostgresLiteralChecked(metadata.Ctype)
	if err != nil {
		return "", err
	}
	sql := fmt.Sprintf("CREATE DATABASE %s WITH TEMPLATE template0 ENCODING %s LC_COLLATE %s LC_CTYPE %s", name, encoding, collate, ctype)
	switch metadata.LocaleProvider {
	case "":
	case "c":
		sql += " LOCALE_PROVIDER = 'libc'"
	case "i":
		sql += " LOCALE_PROVIDER = 'icu'"
		if metadata.Locale != "" {
			locale, err := quotePostgresLiteralChecked(metadata.Locale)
			if err != nil {
				return "", err
			}
			sql += " ICU_LOCALE = " + locale
		}
	case "b":
		sql += " LOCALE_PROVIDER = 'builtin'"
		if metadata.Locale != "" {
			locale, err := quotePostgresLiteralChecked(metadata.Locale)
			if err != nil {
				return "", err
			}
			sql += " BUILTIN_LOCALE = " + locale
		}
	default:
		return "", fmt.Errorf("unsupported postgres locale provider %q", metadata.LocaleProvider)
	}
	return sql, nil
}

func applyPostgresDatabaseMetadata(ctx context.Context, docker *dockerx.Client, containerID, user, database string, metadata *s3store.PostgresDatabaseMetadata, offline bool) error {
	if metadata == nil {
		return nil
	}
	if err := applyPostgresDatabaseOwner(ctx, docker, containerID, user, database, metadata.Owner, offline); err != nil {
		return err
	}
	if err := applyPostgresDatabaseACL(ctx, docker, containerID, user, database, metadata.Owner, metadata.ACL, metadata.ACLSet, offline); err != nil {
		return err
	}
	return applyPostgresDatabaseRoleSettings(ctx, docker, containerID, user, database, metadata.RoleSettings, offline)
}

func postgresMetadataExec(ctx context.Context, docker *dockerx.Client, containerID, user, statement string) error {
	_, err := postgresQuery(ctx, docker, containerID, user, "postgres", statement)
	return err
}

func postgresRoleExists(ctx context.Context, docker *dockerx.Client, containerID, user, role string) (bool, error) {
	literal, err := quotePostgresLiteralChecked(role)
	if err != nil {
		return false, err
	}
	output, err := postgresQuery(ctx, docker, containerID, user, "postgres", "SELECT 1 FROM pg_roles WHERE rolname = "+literal)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(output) == "1", nil
}

func postgresMetadataRequiredRoles(metadata *s3store.PostgresDatabaseMetadata) ([]string, error) {
	if metadata == nil {
		return nil, nil
	}
	roles := map[string]bool{}
	if metadata.Owner != "" {
		roles[metadata.Owner] = true
	}
	for _, item := range metadata.ACL {
		grantee, _, err := parsePostgresACLItem(item)
		if err != nil {
			return nil, err
		}
		if grantee != "" && grantee != "PUBLIC" {
			roles[grantee] = true
		}
	}
	for _, setting := range metadata.RoleSettings {
		if setting.Role != "" {
			roles[setting.Role] = true
		}
	}
	ordered := make([]string, 0, len(roles))
	for role := range roles {
		ordered = append(ordered, role)
	}
	sort.Strings(ordered)
	return ordered, nil
}

func requirePostgresMetadataRoles(ctx context.Context, docker *dockerx.Client, containerID, user string, metadata *s3store.PostgresDatabaseMetadata) error {
	roles, err := postgresMetadataRequiredRoles(metadata)
	if err != nil {
		return fmt.Errorf("resolve required postgres roles: %w", err)
	}
	return requirePostgresRoleSet(ctx, docker, containerID, user, roles, "postgres database metadata")
}

func requirePostgresRoleSet(ctx context.Context, docker *dockerx.Client, containerID, user string, roles []string, source string) error {
	if len(roles) == 0 {
		return nil
	}
	existing, err := postgresGlobalNames(ctx, docker, containerID, user, "SELECT rolname FROM pg_roles", "list postgres roles")
	if err != nil {
		return fmt.Errorf("preflight postgres roles: %w", err)
	}
	missing := make([]string, 0)
	for _, role := range roles {
		if !existing[role] {
			missing = append(missing, role)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("postgres restore requires role(s) missing from target cluster (%s): %s", source, strings.Join(missing, ", "))
	}
	return nil
}

const maxPostgresTOCBytes = 4 << 20

type postgresTOCDescriptor struct {
	words []string
	owner bool
}

func postgresTOCDescriptorFor(description string, owner bool) postgresTOCDescriptor {
	return postgresTOCDescriptor{words: strings.Fields(description), owner: owner}
}

var postgresTOCDescriptors = []postgresTOCDescriptor{
	postgresTOCDescriptorFor("TABLE DATA", true),
	postgresTOCDescriptorFor("TABLE ATTACH", false),
	postgresTOCDescriptorFor("TABLE", true),
	postgresTOCDescriptorFor("MATERIALIZED VIEW DATA", true),
	postgresTOCDescriptorFor("MATERIALIZED VIEW", true),
	postgresTOCDescriptorFor("SEQUENCE OWNED BY", false),
	postgresTOCDescriptorFor("SEQUENCE SET", false),
	postgresTOCDescriptorFor("SEQUENCE", true),
	postgresTOCDescriptorFor("VIEW", true),
	postgresTOCDescriptorFor("FUNCTION", true),
	postgresTOCDescriptorFor("PROCEDURE", true),
	postgresTOCDescriptorFor("AGGREGATE", true),
	postgresTOCDescriptorFor("TYPE", true),
	postgresTOCDescriptorFor("DOMAIN", true),
	postgresTOCDescriptorFor("SCHEMA", true),
	postgresTOCDescriptorFor("DATABASE PROPERTIES", false),
	postgresTOCDescriptorFor("DATABASE", true),
	postgresTOCDescriptorFor("ACL", true),
	postgresTOCDescriptorFor("DEFAULT ACL", true),
	postgresTOCDescriptorFor("FOREIGN TABLE", true),
	postgresTOCDescriptorFor("FOREIGN DATA WRAPPER", true),
	postgresTOCDescriptorFor("FOREIGN SERVER", true),
	postgresTOCDescriptorFor("SERVER", true),
	postgresTOCDescriptorFor("EVENT TRIGGER", true),
	postgresTOCDescriptorFor("PUBLICATION", true),
	postgresTOCDescriptorFor("SUBSCRIPTION", true),
	postgresTOCDescriptorFor("EXTENSION", true),
}

// parsePostgresTOCRoles extracts object owners and ACL grantees from pg_restore --list output.
func parsePostgresTOCRoles(toc string) ([]string, error) {
	roles := map[string]bool{}
	for _, rawLine := range strings.Split(toc, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if err := collectPostgresTOCRoles(line, roles); err != nil {
			return nil, err
		}
	}
	ordered := make([]string, 0, len(roles))
	for role := range roles {
		ordered = append(ordered, role)
	}
	sort.Strings(ordered)
	return ordered, nil
}

func collectPostgresTOCRoles(line string, roles map[string]bool) error {
	fields := strings.Fields(line)
	if len(fields) < 4 || !strings.HasSuffix(fields[0], ";") {
		return fmt.Errorf("invalid postgres archive TOC line %q", line)
	}
	if _, err := strconv.Atoi(strings.TrimSuffix(fields[0], ";")); err != nil {
		return fmt.Errorf("invalid postgres archive TOC line %q", line)
	}
	rest := fields[3:]
	descriptor := matchPostgresTOCDescriptor(rest)
	if descriptor == nil || !descriptor.owner || len(rest) < len(descriptor.words)+3 {
		return nil
	}
	owner := rest[len(rest)-1]
	if owner == "" || owner == "-" || strings.EqualFold(owner, "PUBLIC") {
		return nil
	}
	roles[owner] = true
	return nil
}

func matchPostgresTOCDescriptor(fields []string) *postgresTOCDescriptor {
	var best *postgresTOCDescriptor
	for index := range postgresTOCDescriptors {
		descriptor := &postgresTOCDescriptors[index]
		if len(fields) < len(descriptor.words) {
			continue
		}
		if best != nil && len(descriptor.words) <= len(best.words) {
			continue
		}
		matched := true
		for wordIndex, word := range descriptor.words {
			if !strings.EqualFold(fields[wordIndex], word) {
				matched = false
				break
			}
		}
		if matched {
			best = descriptor
		}
	}
	return best
}

func streamPostgresArchiveTOC(ctx context.Context, runtime Runtime, containerID string, source s3store.ComponentRecord) (string, error) {
	if runtime.Restic == nil {
		return "", fmt.Errorf("restic client unavailable")
	}
	if source.Manifest == nil || source.Manifest.StreamSHA256 == "" {
		return "", fmt.Errorf("postgres snapshot manifest is missing stream hash")
	}
	reader, writer := io.Pipe()
	dumpErrCh := make(chan error, 1)
	go func() {
		err := runtime.Restic.DumpTo(ctx, source.SnapshotID, "/db.dump", true, writer)
		_ = writer.CloseWithError(err)
		dumpErrCh <- err
	}()
	result, dockerErr := runtime.Docker.ExecWithInput(ctx, containerID, []string{"sh", "-c", `exec pg_restore --list`}, reader)
	_ = reader.CloseWithError(errRestoreStreamFinished)
	dumpErr := <-dumpErrCh
	streamFinished := dumpErr != nil && strings.Contains(dumpErr.Error(), errRestoreStreamFinished.Error())
	if (dockerErr != nil || result.ExitCode != 0) && (dumpErr == nil || streamFinished) {
		if dockerErr != nil {
			return "", dockerErr
		}
		return "", commandFailureError("pg_restore --list failed", result.ExitCode, result.Stderr)
	}
	if dumpErr != nil {
		return "", fmt.Errorf("read snapshot dump: %w", dumpErr)
	}
	if dockerErr != nil {
		return "", dockerErr
	}
	if result.ExitCode != 0 {
		return "", commandFailureError("pg_restore --list failed", result.ExitCode, result.Stderr)
	}
	if len(result.RawStdout) > maxPostgresTOCBytes {
		return "", fmt.Errorf("pg_restore --list output exceeds %d bytes", maxPostgresTOCBytes)
	}
	return result.RawStdout, nil
}

func preflightPostgresArchiveRoles(ctx context.Context, runtime Runtime, componentName string, source s3store.ComponentRecord, outcome *PreflightOutcome) error {
	if source.GlobalsPolicy == "tar" {
		return nil
	}
	if outcome == nil || outcome.ContainerID == "" {
		return fmt.Errorf("component %q: postgres container identity missing for archive TOC preflight", componentName)
	}
	inspect, err := runtime.Docker.InspectContainer(ctx, outcome.ContainerID)
	if err != nil {
		return fmt.Errorf("component %q: inspect container %s: %w", componentName, outcome.ContainerID, err)
	}
	user := postgresSessionUser(inspect)
	toc, err := streamPostgresArchiveTOC(ctx, runtime, outcome.ContainerID, source)
	if err != nil {
		return fmt.Errorf("component %q: read postgres archive TOC: %w", componentName, err)
	}
	roles, err := parsePostgresTOCRoles(toc)
	if err != nil {
		return fmt.Errorf("component %q: %w", componentName, err)
	}
	if err := requirePostgresRoleSet(ctx, runtime.Docker, outcome.ContainerID, user, roles, "postgres archive TOC"); err != nil {
		return fmt.Errorf("component %q: %w", componentName, err)
	}
	return nil
}

func applyPostgresDatabaseOwner(ctx context.Context, docker *dockerx.Client, containerID, user, database, owner string, offline bool) error {
	if owner == "" {
		return nil
	}
	if offline {
		exists, err := postgresRoleExists(ctx, docker, containerID, user, owner)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
	}
	statement := "ALTER DATABASE " + quotePostgresIdentifier(database) + " OWNER TO " + quotePostgresIdentifier(owner)
	if err := postgresMetadataExec(ctx, docker, containerID, user, statement); err != nil {
		return fmt.Errorf("set database owner: %w", err)
	}
	return nil
}

func applyPostgresDatabaseACL(ctx context.Context, docker *dockerx.Client, containerID, user, database, owner string, acl []string, aclSet, offline bool) error {
	if len(acl) == 0 && !aclSet {
		return nil
	}
	name := quotePostgresIdentifier(database)
	if err := postgresMetadataExec(ctx, docker, containerID, user, "REVOKE ALL ON DATABASE "+name+" FROM PUBLIC"); err != nil {
		return fmt.Errorf("reset database ACL: %w", err)
	}
	if owner != "" {
		applyOwnerRevoke := true
		if offline {
			exists, err := postgresRoleExists(ctx, docker, containerID, user, owner)
			if err != nil {
				return err
			}
			applyOwnerRevoke = exists
		}
		if applyOwnerRevoke {
			if err := postgresMetadataExec(ctx, docker, containerID, user, "REVOKE ALL ON DATABASE "+name+" FROM "+quotePostgresIdentifier(owner)); err != nil {
				return fmt.Errorf("reset database owner ACL: %w", err)
			}
		}
	}
	for _, item := range acl {
		if err := applyPostgresDatabaseACLItem(ctx, docker, containerID, user, name, item, offline); err != nil {
			return err
		}
	}
	return nil
}

func applyPostgresDatabaseACLItem(ctx context.Context, docker *dockerx.Client, containerID, user, name, item string, offline bool) error {
	grantee, privileges, err := parsePostgresACLItem(item)
	if err != nil {
		return err
	}
	if grantee != "PUBLIC" && offline {
		exists, err := postgresRoleExists(ctx, docker, containerID, user, grantee)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
	}
	target := "PUBLIC"
	if grantee != "PUBLIC" {
		target = quotePostgresIdentifier(grantee)
	}
	withoutGrant, withGrant := []string{}, []string{}
	for _, privilege := range privileges {
		if privilege.GrantOption {
			withGrant = append(withGrant, privilege.Name)
		} else {
			withoutGrant = append(withoutGrant, privilege.Name)
		}
	}
	for _, group := range []struct {
		names       []string
		grantOption bool
	}{{withoutGrant, false}, {withGrant, true}} {
		if len(group.names) == 0 {
			continue
		}
		statement := "GRANT " + strings.Join(group.names, ", ") + " ON DATABASE " + name + " TO " + target
		if group.grantOption {
			statement += " WITH GRANT OPTION"
		}
		if err := postgresMetadataExec(ctx, docker, containerID, user, statement); err != nil {
			return fmt.Errorf("grant database ACL: %w", err)
		}
	}
	return nil
}

func applyPostgresDatabaseRoleSettings(ctx context.Context, docker *dockerx.Client, containerID, user, database string, settings []s3store.PostgresRoleSetting, offline bool) error {
	for _, setting := range settings {
		if err := applyPostgresRoleSetting(ctx, docker, containerID, user, database, setting, offline); err != nil {
			return err
		}
	}
	return nil
}

func applyPostgresRoleSetting(ctx context.Context, docker *dockerx.Client, containerID, user, database string, setting s3store.PostgresRoleSetting, offline bool) error {
	name := quotePostgresIdentifier(database)
	statement := "ALTER DATABASE " + name
	if setting.Role != "" {
		if offline {
			exists, err := postgresRoleExists(ctx, docker, containerID, user, setting.Role)
			if err != nil {
				return err
			}
			if !exists {
				return nil
			}
		}
		statement = "ALTER ROLE " + quotePostgresIdentifier(setting.Role) + " IN DATABASE " + name
	}
	for _, entry := range setting.Config {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || !postgresGUCNamePattern.MatchString(key) {
			return fmt.Errorf("invalid postgres role setting %q", entry)
		}
		valueSQL, err := postgresGUCValueSQL(key, value)
		if err != nil {
			return err
		}
		if err := postgresMetadataExec(ctx, docker, containerID, user, statement+" SET "+key+" = "+valueSQL); err != nil {
			return fmt.Errorf("apply postgres role setting %s: %w", key, err)
		}
	}
	return nil
}

// postgresGUCListQuote mirrors pg_dump's GUC_LIST_QUOTE handling: those
// variables store a flattened list whose elements must be re-emitted as
// comma-separated SQL string literals rather than one quoted string.
func postgresGUCListQuote(name string) bool {
	switch strings.ToLower(name) {
	case "local_preload_libraries", "output_plugin_libraries", "search_path",
		"session_preload_libraries", "shared_preload_libraries", "temp_tablespaces",
		"unix_socket_directories":
		return true
	default:
		return false
	}
}

func postgresGUCValueSQL(name, value string) (string, error) {
	if !postgresGUCListQuote(name) {
		return quotePostgresLiteralChecked(value)
	}
	items, err := splitPostgresGUCList(value)
	if err != nil {
		return "", fmt.Errorf("parse postgres list GUC %s: %w", name, err)
	}
	if len(items) == 0 {
		return "''", nil
	}
	literals := make([]string, 0, len(items))
	for _, item := range items {
		literal, err := quotePostgresLiteralChecked(item)
		if err != nil {
			return "", err
		}
		literals = append(literals, literal)
	}
	return strings.Join(literals, ", "), nil
}

func splitPostgresGUCList(raw string) ([]string, error) {
	items := []string{}
	index := 0
	for {
		index = skipPostgresGUCListWhitespace(raw, index)
		if index >= len(raw) {
			return items, nil
		}
		item, next, err := parsePostgresGUCListElement(raw, index)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
		index = skipPostgresGUCListWhitespace(raw, next)
		if index >= len(raw) {
			return items, nil
		}
		if raw[index] != ',' {
			return nil, fmt.Errorf("expected comma after list item")
		}
		index++
	}
}

func skipPostgresGUCListWhitespace(raw string, index int) int {
	for index < len(raw) && (raw[index] == ' ' || raw[index] == '\t') {
		index++
	}
	return index
}

func parsePostgresGUCListElement(raw string, index int) (string, int, error) {
	if raw[index] == '"' {
		return parseQuotedPostgresGUCListElement(raw, index)
	}
	var item strings.Builder
	for index < len(raw) && raw[index] != ',' {
		if raw[index] == '"' {
			return "", index, fmt.Errorf("unexpected quote in unquoted list item")
		}
		item.WriteByte(raw[index])
		index++
	}
	return strings.TrimSpace(item.String()), index, nil
}

func parseQuotedPostgresGUCListElement(raw string, index int) (string, int, error) {
	index++
	var item strings.Builder
	for index < len(raw) {
		if raw[index] != '"' {
			item.WriteByte(raw[index])
			index++
			continue
		}
		if index+1 < len(raw) && raw[index+1] == '"' {
			item.WriteByte('"')
			index += 2
			continue
		}
		return item.String(), index + 1, nil
	}
	return "", index, fmt.Errorf("unterminated quoted list item")
}

var postgresGUCNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)

type postgresACLPrivilege struct {
	Name        string
	GrantOption bool
}

func parsePostgresACLItem(item string) (string, []postgresACLPrivilege, error) {
	equal := strings.IndexByte(item, '=')
	if equal < 0 {
		return "", nil, fmt.Errorf("malformed postgres ACL entry %q", item)
	}
	grantee := item[:equal]
	if grantee == "" {
		grantee = "PUBLIC"
	} else {
		grantee = strings.Trim(grantee, `"`)
		grantee = strings.ReplaceAll(grantee, `""`, `"`)
	}
	privilegesPart := item[equal+1:]
	if slash := strings.LastIndexByte(privilegesPart, '/'); slash >= 0 {
		privilegesPart = privilegesPart[:slash]
	}
	privileges := []postgresACLPrivilege{}
	for index := 0; index < len(privilegesPart); {
		char := privilegesPart[index]
		index++
		grantOption := false
		if index < len(privilegesPart) && privilegesPart[index] == '*' {
			grantOption = true
			index++
		}
		name, ok := postgresDatabaseACLPrivilegeName(char)
		if !ok {
			return "", nil, fmt.Errorf("unsupported postgres database ACL privilege %q in %q", string(char), item)
		}
		privileges = append(privileges, postgresACLPrivilege{Name: name, GrantOption: grantOption})
	}
	if len(privileges) == 0 {
		return "", nil, fmt.Errorf("postgres database ACL entry %q has no privileges", item)
	}
	return grantee, privileges, nil
}

func postgresDatabaseACLPrivilegeName(char byte) (string, bool) {
	switch char {
	case 'C':
		return "CREATE", true
	case 'c':
		return "CONNECT", true
	case 'T':
		return "TEMPORARY", true
	default:
		return "", false
	}
}

type postgresGlobalsSafety struct {
	database        string
	resource        string
	created         bool
	mutationStarted bool
	retained        bool
	dumpSHA         string
}

func newPostgresGlobalsSafety(componentName string, outcome *PreflightOutcome, operationID string) *postgresGlobalsSafety {
	database := databaseObjectName("fudge_roles_", componentName, operationID)
	host, container := "", ""
	if outcome != nil {
		host = outcome.Host
		container = outcome.ContainerID
	}
	return &postgresGlobalsSafety{
		database: database,
		resource: postgresDatabaseResource(host, container, database),
	}
}

func postgresDatabaseResource(host, container, database string) string {
	return "db:postgres:" + host + ":" + container + ":" + database
}

func (g *postgresGlobalsSafety) retain(result *RestoreOutcome) {
	if g == nil || g.database == "" {
		return
	}
	g.retained = true
	result.AdditionalSafetyCopies = appendUniqueString(result.AdditionalSafetyCopies, g.resource)
}

func (g *postgresGlobalsSafety) retainTemp(result *RestoreOutcome, outcome *PreflightOutcome, tempDB string) {
	if g == nil || tempDB == "" {
		return
	}
	host, container := "", ""
	if outcome != nil {
		host = outcome.Host
		container = outcome.ContainerID
	}
	result.AdditionalSafetyCopies = appendUniqueString(result.AdditionalSafetyCopies, postgresDatabaseResource(host, container, tempDB))
}

func restorePostgres(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, outcome *PreflightOutcome, opts RestoreOptions, result RestoreOutcome) (RestoreOutcome, error) {
	if err := revalidateComponentContainer(ctx, runtime, componentName, driver, outcome); err != nil {
		return result, err
	}
	user, database, globalsPolicy, err := preparePostgresRestore(ctx, runtime, componentName, source, outcome, opts.AllowMajorVersionUpgrade)
	if err != nil {
		return result, err
	}
	tempDB := databaseObjectName("fudge_tmp_", componentName, opts.OperationID)
	safetyDB := databaseObjectName("fudge_safety_", componentName, opts.OperationID)
	safetyResource := SafetyResource(componentName, driver.Type, outcome, opts.OperationID)
	var globalsSafety *postgresGlobalsSafety
	if globalsPolicy == "tar" {
		globalsSafety = newPostgresGlobalsSafety(componentName, outcome, opts.OperationID)
	}
	prepared, err := preparePostgresRestoreSource(ctx, runtime, source, globalsPolicy, opts.OperationID)
	if err != nil {
		return result, err
	}
	if prepared.cleanup != nil {
		defer prepared.cleanup()
	}
	swapped, tempCreated, retainTemp := false, false, false
	defer func() {
		if !swapped && tempCreated && !retainTemp {
			dropPostgresTempDatabase(ctx, runtime, outcome.ContainerID, user, tempDB)
		}
		if !swapped && globalsSafety != nil && globalsSafety.created && !globalsSafety.retained {
			dropPostgresTempDatabase(ctx, runtime, outcome.ContainerID, user, globalsSafety.database)
		}
	}()
	if err := requirePostgresDatabaseAbsent(ctx, runtime, outcome.ContainerID, user, tempDB); err != nil {
		return result, err
	}
	if err := requirePostgresDatabaseAbsent(ctx, runtime, outcome.ContainerID, user, safetyDB); err != nil {
		return result, err
	}
	if globalsSafety != nil {
		if err := requirePostgresDatabaseAbsent(ctx, runtime, outcome.ContainerID, user, globalsSafety.database); err != nil {
			return result, err
		}
	}
	tempCreated, err = stagePostgresRestore(ctx, runtime, outcome, opts, &result, user, tempDB, safetyResource, source, prepared, globalsPolicy, globalsSafety)
	if err != nil {
		return handlePostgresStageFailure(outcome, globalsSafety, tempDB, result, err, &retainTemp)
	}
	if err := revalidateComponentContainer(ctx, runtime, componentName, driver, outcome); err != nil {
		return handlePostgresStageFailure(outcome, globalsSafety, tempDB, result, err, &retainTemp)
	}
	if err := swapPostgresDatabase(ctx, runtime, outcome.ContainerID, user, database, tempDB, safetyDB); err != nil {
		return handlePostgresSwapFailure(ctx, runtime, outcome, globalsSafety, user, tempDB, safetyDB, safetyResource, result, err, &retainTemp)
	}
	swapped = true
	result.SafetyCopy = safetyResource
	result.SafetyRetained = true
	return verifyPostgresSafety(ctx, runtime, componentName, driver, outcome, result, user, database, safetyDB, globalsSafety, opts.RetainSafety)
}

func validatePostgresArchive(ctx context.Context, runtime Runtime, containerID, dumpPath string) error {
	dumpFile, err := os.Open(dumpPath)
	if err != nil {
		return fmt.Errorf("open postgres dump for validation: %w", err)
	}
	defer dumpFile.Close()
	result, execErr := runtime.Docker.ExecWithInput(ctx, containerID, []string{"sh", "-c", `exec pg_restore --list`}, dumpFile)
	if execErr != nil {
		return fmt.Errorf("validate postgres archive: %w", execErr)
	}
	if result.ExitCode != 0 {
		return commandFailureError("pg_restore --list failed", result.ExitCode, result.Stderr)
	}
	return nil
}

func handlePostgresStageFailure(outcome *PreflightOutcome, globalsSafety *postgresGlobalsSafety, tempDB string, result RestoreOutcome, err error, retainTemp *bool) (RestoreOutcome, error) {
	if globalsSafety == nil || !globalsSafety.mutationStarted {
		return result, err
	}
	globalsSafety.retain(&result)
	globalsSafety.retainTemp(&result, outcome, tempDB)
	*retainTemp = true
	return result, fmt.Errorf("%w (roles safety database %s and staged temp database %s retained)", err, globalsSafety.database, tempDB)
}

func preparePostgresRestore(ctx context.Context, runtime Runtime, componentName string, source s3store.ComponentRecord, outcome *PreflightOutcome, allowMajorVersionUpgrade bool) (string, string, string, error) {
	if err := s3store.ValidateVerificationManifest("postgres", source.Manifest); err != nil {
		return "", "", "", fmt.Errorf("component %q snapshot manifest invalid: %w", componentName, err)
	}
	globalsPolicy := source.GlobalsPolicy
	if err := validatePostgresGlobalsPolicy(globalsPolicy); err != nil {
		return "", "", "", fmt.Errorf("component %q: %w", componentName, err)
	}
	inspect, err := runtime.Docker.InspectContainer(ctx, outcome.ContainerID)
	if err != nil {
		return "", "", "", err
	}
	registerContainerSecrets(inspect)
	user, database, err := postgresRestoreTarget(inspect, source)
	if err != nil {
		return "", "", "", err
	}
	versionUnverified := outcome.DBVersionUnverified || strings.TrimSpace(outcome.DBVersion) == ""
	if err := verifyPostgresRestoreVersion(ctx, runtime, source, outcome, user, allowMajorVersionUpgrade); err != nil {
		return "", "", "", err
	}
	if versionUnverified && globalsPolicy != "tar" {
		if err := preflightPostgresArchiveRoles(ctx, runtime, componentName, source, outcome); err != nil {
			return "", "", "", err
		}
	}
	return user, database, globalsPolicy, nil
}

func verifyPostgresRestoreVersion(ctx context.Context, runtime Runtime, source s3store.ComponentRecord, outcome *PreflightOutcome, user string, allowMajorVersionUpgrade bool) error {
	version := outcome.DBVersion
	if outcome.DBVersionUnverified || strings.TrimSpace(version) == "" {
		live, err := postgresVersion(ctx, runtime.Docker, outcome.ContainerID, user)
		if err != nil {
			return fmt.Errorf("revalidate unverified postgres target version: %w", err)
		}
		version = live
		outcome.DBVersion = live
		outcome.DBVersionUnverified = false
	}
	return checkVersionCompatibility(source.DBVersion, version, "postgres", allowMajorVersionUpgrade)
}

func handlePostgresSwapFailure(ctx context.Context, runtime Runtime, outcome *PreflightOutcome, globalsSafety *postgresGlobalsSafety, user, tempDB, safetyDB, safetyResource string, result RestoreOutcome, err error, retainTemp *bool) (RestoreOutcome, error) {
	mainRetained := postgresSafetyRetainedFresh(ctx, runtime, outcome.ContainerID, user, safetyDB)
	if mainRetained {
		result.SafetyCopy = safetyResource
		result.SafetyRetained = true
	}
	if globalsSafety != nil && globalsSafety.mutationStarted {
		globalsSafety.retain(&result)
		globalsSafety.retainTemp(&result, outcome, tempDB)
		*retainTemp = true
		if mainRetained {
			return result, fmt.Errorf("%w (safety database %s, roles safety database %s, and staged temp database %s retained)", err, safetyDB, globalsSafety.database, tempDB)
		}
		return result, fmt.Errorf("%w (roles safety database %s and staged temp database %s retained)", err, globalsSafety.database, tempDB)
	}
	if !mainRetained {
		return result, err
	}
	*retainTemp = true
	return result, fmt.Errorf("%w (safety database %s and staged temp database %s retained)", err, safetyDB, tempDB)
}

func verifyPostgresSafety(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, outcome *PreflightOutcome, result RestoreOutcome, user, database, safetyDB string, globalsSafety *postgresGlobalsSafety, retainSafety bool) (RestoreOutcome, error) {
	if err := verifyPostgresSafetyCopy(ctx, runtime, outcome.ContainerID, user, safetyDB); err != nil {
		result.SafetyRetained = postgresSafetyRetainedFresh(ctx, runtime, outcome.ContainerID, user, safetyDB)
		return postgresPostSwapFailure(result, globalsSafety, fmt.Errorf("verify safety database %s: %w (safety database %s retained)", safetyDB, err, safetyDB))
	}
	check, err := RunComponentCheck(ctx, runtime, componentName, driver, outcome)
	if err != nil {
		result.SafetyRetained = true
		return postgresPostSwapFailure(result, globalsSafety, fmt.Errorf("%w (safety database %s retained)", err, safetyDB))
	}
	result.Checks = append(result.Checks, check)
	if retainSafety {
		if globalsSafety != nil && globalsSafety.created {
			globalsSafety.retain(&result)
		}
		result.SafetyRetained = true
		result.Detail = fmt.Sprintf("restored postgres database %s (safety database %s retained until all components verify)", database, safetyDB)
		return result, nil
	}
	if globalsSafety != nil && globalsSafety.created {
		if _, err := postgresQuery(ctx, runtime.Docker, outcome.ContainerID, user, "postgres", fmt.Sprintf(`DROP DATABASE IF EXISTS %s`, quotePostgresIdentifier(globalsSafety.database))); err != nil {
			globalsSafety.retain(&result)
			result.SafetyRetained = postgresSafetyRetainedFresh(ctx, runtime, outcome.ContainerID, user, safetyDB)
			if !result.SafetyRetained {
				result.SafetyCopy = ""
			}
			return result, fmt.Errorf("drop roles safety database %s: %w (roles safety database %s retained)", globalsSafety.database, err, globalsSafety.database)
		}
		globalsSafety.created = false
		globalsSafety.retained = false
	}
	if _, err := postgresQuery(ctx, runtime.Docker, outcome.ContainerID, user, "postgres", fmt.Sprintf(`DROP DATABASE IF EXISTS %s`, quotePostgresIdentifier(safetyDB))); err != nil {
		result.SafetyRetained = postgresSafetyRetainedFresh(ctx, runtime, outcome.ContainerID, user, safetyDB)
		if !result.SafetyRetained {
			result.SafetyCopy = ""
		}
		return postgresPostSwapFailure(result, globalsSafety, fmt.Errorf("drop safety database %s: %w", safetyDB, err))
	}
	result.SafetyRetained = false
	result.Detail = fmt.Sprintf("restored postgres database %s (safety database %s removed after checks)", database, safetyDB)
	return result, nil
}

func postgresPostSwapFailure(result RestoreOutcome, globalsSafety *postgresGlobalsSafety, err error) (RestoreOutcome, error) {
	if globalsSafety != nil && globalsSafety.created {
		globalsSafety.retain(&result)
		return result, fmt.Errorf("%w (roles safety database %s retained)", err, globalsSafety.database)
	}
	return result, err
}

func postgresDatabaseExists(ctx context.Context, runtime Runtime, containerID, user, database string) (bool, error) {
	literal, err := quotePostgresLiteralChecked(database)
	if err != nil {
		return false, err
	}
	output, err := postgresQuery(ctx, runtime.Docker, containerID, user, "postgres",
		fmt.Sprintf("SELECT count(*) FROM pg_database WHERE datname = %s", literal))
	if err != nil {
		return false, err
	}
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return false, fmt.Errorf("empty postgres database existence result for %q", database)
	}
	return trimmed != "0", nil
}

func requirePostgresDatabaseAbsent(ctx context.Context, runtime Runtime, containerID, user, database string) error {
	exists, err := postgresDatabaseExists(ctx, runtime, containerID, user, database)
	if err != nil {
		return fmt.Errorf("check postgres database %s availability: %w", database, err)
	}
	if exists {
		return fmt.Errorf("%w: postgres database %q already exists; inspect and remove or rename it before retrying", ErrScratchCollision, database)
	}
	return nil
}

func dropPostgresTempDatabase(ctx context.Context, runtime Runtime, containerID, user, tempDB string) {
	cleanupCtx, cancel := freshCleanupContext(ctx)
	defer cancel()
	_, _ = postgresQuery(cleanupCtx, runtime.Docker, containerID, user, "postgres", fmt.Sprintf(`DROP DATABASE IF EXISTS %s`, quotePostgresIdentifier(tempDB)))
}

func verifyPostgresSafetyCopy(ctx context.Context, runtime Runtime, containerID, user, safetyDB string) error {
	exists, err := postgresDatabaseExists(ctx, runtime, containerID, user, safetyDB)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("safety database %s is missing", safetyDB)
	}
	if _, err := postgresQuery(ctx, runtime.Docker, containerID, user, safetyDB, "SELECT 1"); err != nil {
		return fmt.Errorf("safety database %s is not connectable: %w", safetyDB, err)
	}
	return nil
}

func postgresSafetyRetainedFresh(ctx context.Context, runtime Runtime, containerID, user, database string) bool {
	cleanupCtx, cancel := freshCleanupContext(ctx)
	defer cancel()
	literal, literalErr := quotePostgresLiteralChecked(database)
	if literalErr != nil {
		return true
	}
	output, err := postgresQuery(cleanupCtx, runtime.Docker, containerID, user, "postgres",
		fmt.Sprintf("SELECT count(*) FROM pg_database WHERE datname = %s", literal))
	if err != nil {
		return true
	}
	return strings.TrimSpace(output) != "0" && strings.TrimSpace(output) != ""
}

func stagePostgresRestore(ctx context.Context, runtime Runtime, outcome *PreflightOutcome, opts RestoreOptions, result *RestoreOutcome, user, tempDB, safetyResource string, source s3store.ComponentRecord, prepared *preparedPostgresSource, globalsPolicy string, globalsSafety *postgresGlobalsSafety) (bool, error) {
	if source.PostgresDatabase == nil && source.Database != "" {
		metadata, err := postgresDatabaseMetadata(ctx, runtime.Docker, outcome.ContainerID, user, source.Database)
		if err != nil {
			return false, fmt.Errorf("read live postgres database metadata: %w", err)
		}
		source.PostgresDatabase = metadata
	}
	if globalsPolicy != "tar" {
		if err := requirePostgresMetadataRoles(ctx, runtime.Docker, outcome.ContainerID, user, source.PostgresDatabase); err != nil {
			return false, err
		}
	}
	createSQL, err := PostgresCreateDatabaseSQL(tempDB, source.PostgresDatabase)
	if err != nil {
		return false, fmt.Errorf("build temp database statement: %w", err)
	}
	if _, err := postgresQuery(ctx, runtime.Docker, outcome.ContainerID, user, "postgres", createSQL); err != nil {
		return false, fmt.Errorf("create temp database: %w", err)
	}
	if err := recordSafetyWriteAhead(opts, safetyResource); err != nil {
		return true, err
	}
	if globalsPolicy == "tar" {
		if err := validatePostgresArchive(ctx, runtime, outcome.ContainerID, prepared.dumpPath); err != nil {
			return true, err
		}
		if err := preparePostgresGlobalsSafety(ctx, runtime, outcome, opts, user, globalsSafety); err != nil {
			return true, err
		}
		// Applying pg_dumpall globals changes live cluster roles; the mutation
		// boundary is recorded after archive validation and before globals.
		if err := beginMutation(opts, result); err != nil {
			return true, err
		}
		globalsSafety.mutationStarted = true
		if err := applyPreparedPostgresSource(ctx, runtime, outcome.ContainerID, user, tempDB, source, prepared, false); err != nil {
			return true, fmt.Errorf("restore postgres staging failed: %w", err)
		}
		return true, nil
	}
	if err := applyPreparedPostgresSource(ctx, runtime, outcome.ContainerID, user, tempDB, source, prepared, false); err != nil {
		return true, fmt.Errorf("restore postgres staging failed: %w", err)
	}
	return true, beginMutation(opts, result)
}

func preparePostgresGlobalsSafety(ctx context.Context, runtime Runtime, outcome *PreflightOutcome, opts RestoreOptions, user string, globalsSafety *postgresGlobalsSafety) error {
	dump, err := capturePostgresGlobals(ctx, runtime.Docker, outcome.ContainerID, user)
	if err != nil {
		return fmt.Errorf("capture postgres globals safety: %w", err)
	}
	if err := recordSafetyWriteAhead(opts, globalsSafety.resource); err != nil {
		return err
	}
	if _, err := postgresQuery(ctx, runtime.Docker, outcome.ContainerID, user, "postgres", fmt.Sprintf(`CREATE DATABASE %s`, quotePostgresIdentifier(globalsSafety.database))); err != nil {
		return fmt.Errorf("create roles safety database %s: %w", globalsSafety.database, err)
	}
	globalsSafety.created = true
	if err := storePostgresGlobalsDump(ctx, runtime.Docker, outcome.ContainerID, user, globalsSafety.database, dump); err != nil {
		return fmt.Errorf("store postgres globals safety database %s: %w", globalsSafety.database, err)
	}
	sum := sha256.Sum256(dump)
	globalsSafety.dumpSHA = hex.EncodeToString(sum[:])
	return nil
}

func capturePostgresGlobals(ctx context.Context, docker *dockerx.Client, containerID, user string) ([]byte, error) {
	argv := []string{
		"sh", "-c", `PGPASSWORD="${POSTGRES_PASSWORD:-}" exec pg_dumpall --globals-only -U "$1"`,
		"_", user,
	}
	result, err := docker.ExecCapture(ctx, containerID, argv, maxPostgresGlobals)
	if err != nil {
		return nil, err
	}
	if result.ExitCode != 0 {
		return nil, commandFailureError("pg_dumpall failed", result.ExitCode, result.Stderr)
	}
	return []byte(result.RawStdout), nil
}

const postgresGlobalsChunkSize = 1 << 20

func storePostgresGlobalsDump(ctx context.Context, docker *dockerx.Client, containerID, user, database string, dump []byte) error {
	var sql strings.Builder
	sql.WriteString("CREATE TABLE fudge_globals_dump(seq int, content text, sha256 text);\n")
	writeRow := func(seq int, raw []byte) error {
		sum := sha256.Sum256(raw)
		contentLiteral, err := quotePostgresLiteralChecked(base64.StdEncoding.EncodeToString(raw))
		if err != nil {
			return err
		}
		shaLiteral, err := quotePostgresLiteralChecked(hex.EncodeToString(sum[:]))
		if err != nil {
			return err
		}
		fmt.Fprintf(&sql, "INSERT INTO fudge_globals_dump(seq, content, sha256) VALUES (%d, %s, %s);\n", seq, contentLiteral, shaLiteral)
		return nil
	}
	if len(dump) == 0 {
		if err := writeRow(0, nil); err != nil {
			return err
		}
	} else {
		seq := 0
		for offset := 0; offset < len(dump); offset += postgresGlobalsChunkSize {
			end := offset + postgresGlobalsChunkSize
			if end > len(dump) {
				end = len(dump)
			}
			if err := writeRow(seq, dump[offset:end]); err != nil {
				return err
			}
			seq++
		}
	}
	script := `PGPASSWORD="${POSTGRES_PASSWORD:-}" exec psql -X -v ON_ERROR_STOP=1 -U "$1" -d "$2"`
	result, err := docker.ExecWithInput(ctx, containerID, []string{"sh", "-c", script, "_", user, database}, strings.NewReader(sql.String()))
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return commandFailureError("store postgres globals failed", result.ExitCode, result.Stderr)
	}
	return nil
}

func postgresRestoreTarget(inspect *dockerx.ContainerInspect, source s3store.ComponentRecord) (string, string, error) {
	user := inspect.EnvValue("POSTGRES_USER")
	if user == "" {
		user = "postgres"
	}
	database := source.Database
	if database == "" {
		return "", "", fmt.Errorf("postgres target database is unknown")
	}
	if err := validatePostgresTargetDatabase(database); err != nil {
		return "", "", err
	}
	return user, database, nil
}

// RestorePostgresDump streams a postgres snapshot into database, applies globals idempotently,
// verifies the dump hash, and checks the restored database against its manifest. It keeps
// globals-before-pg_restore ordering.
func RestorePostgresDump(ctx context.Context, runtime Runtime, containerID, user, database string, source s3store.ComponentRecord, globalsPolicy string) error {
	return restorePostgresDump(ctx, runtime, containerID, user, database, source, globalsPolicy, false)
}

// RestorePostgresDumpOffline streams a postgres snapshot into a throwaway drill container.
// Offline iac restores skip ownership and ACL statements because the throwaway container
// has no original roles; tar restores apply globals before pg_restore so original roles exist.
func RestorePostgresDumpOffline(ctx context.Context, runtime Runtime, containerID, user, database string, source s3store.ComponentRecord, globalsPolicy string) error {
	return restorePostgresDump(ctx, runtime, containerID, user, database, source, globalsPolicy, true)
}

func restorePostgresDump(ctx context.Context, runtime Runtime, containerID, user, database string, source s3store.ComponentRecord, globalsPolicy string, offline bool) error {
	if err := s3store.ValidateVerificationManifest("postgres", source.Manifest); err != nil {
		return fmt.Errorf("snapshot manifest invalid: %w", err)
	}
	if globalsPolicy == "" {
		globalsPolicy = source.GlobalsPolicy
	}
	if err := validatePostgresGlobalsPolicy(globalsPolicy); err != nil {
		return err
	}
	prepared, err := preparePostgresRestoreSource(ctx, runtime, source, globalsPolicy, "")
	if err != nil {
		return err
	}
	if prepared.cleanup != nil {
		defer prepared.cleanup()
	}
	return applyPreparedPostgresSource(ctx, runtime, containerID, user, database, source, prepared, offline)
}

func swapPostgresDatabase(ctx context.Context, runtime Runtime, containerID, user, database, tempDB, safetyDB string) error {
	reenable := func() error {
		return postgresSetAllowConnections(ctx, runtime, containerID, user, database, true)
	}
	if err := postgresSetAllowConnections(ctx, runtime, containerID, user, database, false); err != nil {
		return fmt.Errorf("disable live database connections: %w", err)
	}
	if err := postgresTerminateConnections(ctx, runtime, containerID, user, database); err != nil {
		if reenableErr := reenable(); reenableErr != nil {
			return fmt.Errorf("terminate live connections: %w; re-enable live database connections: %v", err, reenableErr)
		}
		return fmt.Errorf("terminate live connections: %w", err)
	}
	if err := waitPostgresConnectionsTerminated(ctx, runtime, containerID, user, database, postgresTerminationTimeout); err != nil {
		if reenableErr := reenable(); reenableErr != nil {
			return fmt.Errorf("wait for live connections to close: %w; re-enable live database connections: %v", err, reenableErr)
		}
		return fmt.Errorf("wait for live connections to close: %w", err)
	}
	if _, err := postgresQuery(ctx, runtime.Docker, containerID, user, "postgres", fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, quotePostgresIdentifier(database), quotePostgresIdentifier(safetyDB))); err != nil {
		if reenableErr := reenable(); reenableErr != nil {
			return fmt.Errorf("move live database to safety: %w; re-enable live database connections: %v", err, reenableErr)
		}
		return fmt.Errorf("move live database to safety: %w", err)
	}
	if err := postgresSetAllowConnections(ctx, runtime, containerID, user, safetyDB, true); err != nil {
		rollbackErr := rollbackPostgresRename(ctx, runtime, containerID, user, database, safetyDB)
		if rollbackErr != nil {
			return fmt.Errorf("enable safety database connections: %w (rollback failed: %v; safety database %s retained)", err, rollbackErr, safetyDB)
		}
		return fmt.Errorf("enable safety database connections: %w", err)
	}
	if _, err := postgresQuery(ctx, runtime.Docker, containerID, user, "postgres", fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, quotePostgresIdentifier(tempDB), quotePostgresIdentifier(database))); err != nil {
		rollbackErr := rollbackPostgresRename(ctx, runtime, containerID, user, database, safetyDB)
		if rollbackErr != nil {
			return fmt.Errorf("swap restored database into place: %w (rollback failed: %v; safety database %s retained)", err, rollbackErr, safetyDB)
		}
		return fmt.Errorf("swap restored database into place: %w", err)
	}
	return nil
}

func postgresSetAllowConnections(ctx context.Context, runtime Runtime, containerID, user, database string, allow bool) error {
	value := "false"
	if allow {
		value = "true"
	}
	_, err := postgresQuery(ctx, runtime.Docker, containerID, user, "postgres",
		fmt.Sprintf(`ALTER DATABASE %s WITH ALLOW_CONNECTIONS %s`, quotePostgresIdentifier(database), value))
	return err
}

const postgresTerminationTimeout = 30 * time.Second

func postgresTerminateConnections(ctx context.Context, runtime Runtime, containerID, user, database string) error {
	literal, err := quotePostgresLiteralChecked(database)
	if err != nil {
		return err
	}
	terminateSQL := fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()`, literal)
	_, err = postgresQuery(ctx, runtime.Docker, containerID, user, "postgres", terminateSQL)
	return err
}

func waitPostgresConnectionsTerminated(ctx context.Context, runtime Runtime, containerID, user, database string, timeout time.Duration) error {
	literal, err := quotePostgresLiteralChecked(database)
	if err != nil {
		return err
	}
	query := fmt.Sprintf(`SELECT count(*) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()`, literal)
	deadline := time.Now().Add(timeout)
	for {
		output, queryErr := postgresQuery(ctx, runtime.Docker, containerID, user, "postgres", query)
		if queryErr != nil {
			return queryErr
		}
		count := strings.TrimSpace(output)
		if count == "0" {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("postgres database %q still has %s active connection(s) after %s", database, count, timeout)
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func rollbackPostgresRename(ctx context.Context, runtime Runtime, containerID, user, database, safetyDB string) error {
	cleanupCtx, cancel := freshCleanupContext(ctx)
	defer cancel()
	_ = postgresSetAllowConnections(cleanupCtx, runtime, containerID, user, safetyDB, false)
	_ = postgresTerminateConnections(cleanupCtx, runtime, containerID, user, safetyDB)
	if err := waitPostgresConnectionsTerminated(cleanupCtx, runtime, containerID, user, safetyDB, postgresTerminationTimeout); err != nil {
		return err
	}
	if _, err := postgresQuery(cleanupCtx, runtime.Docker, containerID, user, "postgres", fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, quotePostgresIdentifier(safetyDB), quotePostgresIdentifier(database))); err != nil {
		return err
	}
	return postgresSetAllowConnections(cleanupCtx, runtime, containerID, user, database, true)
}
