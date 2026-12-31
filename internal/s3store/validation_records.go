package s3store

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/resticx"
)

var sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// PostgresTableKey formats a schema-qualified PostgreSQL table key.
func PostgresTableKey(schema, table string) string {
	return quoteIdentifier(schema, '"') + "." + quoteIdentifier(table, '"')
}

// MySQLTableKey formats a schema-qualified MySQL table key.
func MySQLTableKey(database, table string) string {
	return quoteIdentifier(database, '`') + "." + quoteIdentifier(table, '`')
}

// SQLiteTableKey formats a main-schema SQLite table key.
func SQLiteTableKey(table string) string {
	return quoteIdentifier("main", '"') + "." + quoteIdentifier(table, '"')
}

func quoteIdentifier(identifier string, quote byte) string {
	q := string(quote)
	return q + strings.ReplaceAll(identifier, q, q+q) + q
}

// ValidateVerificationManifest validates a component verification manifest.
func ValidateVerificationManifest(driverType string, manifest *VerificationManifest) error {
	if err := validateVerificationManifestBase(manifest); err != nil {
		return err
	}
	switch driverType {
	case "postgres", "mysql", "sqlite":
		return validateDatabaseVerificationManifest(driverType, manifest)
	case "volume", "path":
		return validateTreeVerificationManifest(manifest)
	default:
		return fmt.Errorf("unsupported component driver type %q", driverType)
	}
}

func validateVerificationManifestBase(manifest *VerificationManifest) error {
	if manifest == nil {
		return fmt.Errorf("verification manifest is required")
	}
	if manifest.Version < 1 || manifest.Version > 6 {
		return fmt.Errorf("unsupported verification manifest version %d", manifest.Version)
	}
	if manifest.FileCount < 0 {
		return fmt.Errorf("verification manifest file_count must be non-negative")
	}
	if manifest.TotalBytes < 0 {
		return fmt.Errorf("verification manifest total_bytes must be non-negative")
	}
	for table, count := range manifest.Tables {
		if count < 0 {
			return fmt.Errorf("verification manifest table %q count must be non-negative", table)
		}
	}
	if manifest.StreamSHA256 != "" && !sha256HexPattern.MatchString(manifest.StreamSHA256) {
		return fmt.Errorf("verification manifest stream_sha256 must be 64 lowercase hex characters")
	}
	if manifest.GlobalsSHA256 != "" && !sha256HexPattern.MatchString(manifest.GlobalsSHA256) {
		return fmt.Errorf("verification manifest globals_sha256 must be 64 lowercase hex characters")
	}
	if manifest.TreeHash != "" && !sha256HexPattern.MatchString(manifest.TreeHash) {
		return fmt.Errorf("verification manifest tree_hash must be 64 lowercase hex characters")
	}
	if manifest.TreeContentHash != "" && !sha256HexPattern.MatchString(manifest.TreeContentHash) {
		return fmt.Errorf("verification manifest tree_content_hash must be 64 lowercase hex characters")
	}
	return nil
}

func validateDatabaseVerificationManifest(driverType string, manifest *VerificationManifest) error {
	if driverType == "sqlite" {
		if manifest.Version != 2 {
			return fmt.Errorf("sqlite verification manifest must be version 2, got %d", manifest.Version)
		}
	} else if manifest.Version < 1 || manifest.Version > 3 {
		return fmt.Errorf("unsupported %s verification manifest version %d", driverType, manifest.Version)
	}
	if !sha256HexPattern.MatchString(manifest.StreamSHA256) {
		return fmt.Errorf("verification manifest stream_sha256 must be 64 lowercase hex characters")
	}
	if manifest.Empty {
		if len(manifest.Tables) != 0 || len(manifest.Objects) != 0 {
			return fmt.Errorf("empty database manifest must have no tables or objects")
		}
		return nil
	}
	if len(manifest.Tables)+len(manifest.Objects) == 0 {
		return fmt.Errorf("non-empty database manifest must have tables or objects")
	}
	for table := range manifest.Tables {
		if !validDatabaseTableKey(driverType, manifest.Version, table) {
			return fmt.Errorf("invalid %s table key %q for manifest version %d", driverType, table, manifest.Version)
		}
	}
	for _, object := range manifest.Objects {
		if object == "" {
			return fmt.Errorf("verification manifest object entry must be non-empty")
		}
		if driverType == "sqlite" && !validSQLiteObject(object) {
			return fmt.Errorf("invalid sqlite manifest object %q", object)
		}
	}
	return nil
}

func validateTreeVerificationManifest(manifest *VerificationManifest) error {
	if manifest.Version > 6 {
		return fmt.Errorf("unsupported tree verification manifest version %d", manifest.Version)
	}
	if !sha256HexPattern.MatchString(manifest.TreeHash) {
		return fmt.Errorf("verification manifest tree_hash must be 64 lowercase hex characters")
	}
	if manifest.Version >= 3 && !sha256HexPattern.MatchString(manifest.TreeContentHash) {
		return fmt.Errorf("version %d tree manifest requires tree_content_hash", manifest.Version)
	}
	if manifest.Version < 6 && len(manifest.HardlinkGroups) != 0 {
		return fmt.Errorf("hardlink_groups require tree verification manifest version 6")
	}
	if manifest.Version >= 6 {
		if err := validateTreeHardlinkGroups(manifest.HardlinkGroups, manifest.FileCount); err != nil {
			return err
		}
	}
	if manifest.Empty {
		if manifest.FileCount != 0 || manifest.TotalBytes != 0 {
			return fmt.Errorf("empty tree manifest must have zero files and bytes")
		}
		return nil
	}
	if manifest.FileCount == 0 && manifest.TotalBytes != 0 {
		return fmt.Errorf("directory-only tree manifest must have zero total_bytes")
	}
	return nil
}

func validateTreeHardlinkGroups(groups [][]string, fileCount int64) error {
	seen := map[string]bool{}
	previousFirst := ""
	pathCount := 0
	for groupIndex, group := range groups {
		if len(group) < 2 {
			return fmt.Errorf("tree hardlink group %d must contain at least two paths", groupIndex)
		}
		for pathIndex, path := range group {
			if err := validateTreeHardlinkPath(path); err != nil {
				return fmt.Errorf("tree hardlink group %d path %q: %w", groupIndex, path, err)
			}
			if seen[path] {
				return fmt.Errorf("tree hardlink path %q appears in multiple groups", path)
			}
			seen[path] = true
			if pathIndex > 0 && group[pathIndex-1] >= path {
				return fmt.Errorf("tree hardlink group %d paths must be strictly sorted", groupIndex)
			}
			pathCount++
		}
		if groupIndex > 0 && previousFirst >= group[0] {
			return fmt.Errorf("tree hardlink groups must be sorted by first path")
		}
		previousFirst = group[0]
	}
	if int64(pathCount) > fileCount {
		return fmt.Errorf("tree hardlink groups reference %d files but file_count is %d", pathCount, fileCount)
	}
	return nil
}

func validateTreeHardlinkPath(path string) error {
	if path == "" || path == "." || strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") || strings.ContainsRune(path, 0) {
		return fmt.Errorf("must be a clean relative slash path")
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("must be a clean relative slash path")
		}
	}
	return nil
}

func validDatabaseTableKey(driverType string, version int, key string) bool {
	if key == "" {
		return false
	}
	switch version {
	case 1:
		if driverType == "sqlite" {
			return false
		}
		if driverType == "mysql" {
			return true
		}
		parts := strings.Split(key, ".")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return false
		}
		return !strings.ContainsAny(key, "\"`")
	case 2, 3:
		if driverType == "postgres" {
			return validQuotedQualifiedKey(key, '"')
		}
		if driverType == "sqlite" {
			return validSQLiteTableKey(key)
		}
		if driverType == "mysql" {
			return validQuotedQualifiedKey(key, '`')
		}
		return false
	default:
		return false
	}
}

func validSQLiteTableKey(key string) bool {
	schema, rest, ok := parseQuotedIdentifier(key, '"')
	if !ok || schema != "main" || len(rest) < 2 || rest[0] != '.' {
		return false
	}
	table, rest, ok := parseQuotedIdentifier(rest[1:], '"')
	return ok && table != "" && rest == ""
}

func validSQLiteObject(object string) bool {
	remainder, ok := strings.CutPrefix(object, "view:")
	if !ok {
		remainder, ok = strings.CutPrefix(object, "trigger:")
	}
	if !ok || remainder == "" {
		return false
	}
	name, rest, ok := parseQuotedIdentifier(remainder, '"')
	return ok && name != "" && rest == ""
}

func validQuotedQualifiedKey(key string, quote byte) bool {
	first, rest, ok := parseQuotedIdentifier(key, quote)
	if !ok || first == "" || len(rest) < 2 || rest[0] != '.' {
		return false
	}
	second, rest, ok := parseQuotedIdentifier(rest[1:], quote)
	return ok && second != "" && rest == ""
}

func parseQuotedIdentifier(value string, quote byte) (string, string, bool) {
	if len(value) == 0 || value[0] != quote {
		return "", value, false
	}
	var decoded strings.Builder
	for index := 1; index < len(value); index++ {
		if value[index] != quote {
			decoded.WriteByte(value[index])
			continue
		}
		if index+1 < len(value) && value[index+1] == quote {
			decoded.WriteByte(quote)
			index++
			continue
		}
		return decoded.String(), value[index+1:], true
	}
	return "", value, false
}

// ValidateComponentManifest validates component metadata and its manifest.
func ValidateComponentManifest(component ComponentRecord) error {
	if err := validateComponentIdentity(component); err != nil {
		return err
	}
	if component.Type == "postgres" || component.Type == "mysql" || component.Type == "sqlite" {
		if err := validateDatabaseComponent(component); err != nil {
			return err
		}
	}
	return ValidateVerificationManifest(component.Type, component.Manifest)
}

func validateUncompressedBytes(component ComponentRecord) error {
	if component.UncompressedBytes != nil && *component.UncompressedBytes < 0 {
		return fmt.Errorf("component %q uncompressed_bytes must be non-negative", component.Name)
	}
	return nil
}

func validateRunRecordForWrite(record RunRecord) error {
	for _, component := range record.Components {
		if err := validateUncompressedBytes(component); err != nil {
			return err
		}
		if (component.Type == "postgres" || component.Type == "mysql" || component.Type == "sqlite") && component.UncompressedBytes == nil {
			return fmt.Errorf("component %q %s record requires uncompressed_bytes", component.Name, component.Type)
		}
	}
	return nil
}

func validateComponentIdentity(component ComponentRecord) error {
	if strings.TrimSpace(component.Name) == "" {
		return fmt.Errorf("component name is required")
	}
	if err := validateUncompressedBytes(component); err != nil {
		return err
	}
	if strings.TrimSpace(component.Host) == "" {
		return fmt.Errorf("component %q host is required", component.Name)
	}
	if err := resticx.ValidateHexID(component.SnapshotID); err != nil {
		return fmt.Errorf("component %q snapshot_id: %w", component.Name, err)
	}
	mediaKind := expectedMediaKind(component.Type)
	if mediaKind == "" {
		return fmt.Errorf("component %q has unsupported type %q", component.Name, component.Type)
	}
	if component.MediaKind == "" || component.MediaKind != mediaKind {
		return fmt.Errorf("component %q media_kind %q does not match type %q", component.Name, component.MediaKind, component.Type)
	}
	return nil
}

func validateDatabaseComponent(component ComponentRecord) error {
	if component.DBEngine != component.Type {
		return fmt.Errorf("component %q db_engine %q does not match type %q", component.Name, component.DBEngine, component.Type)
	}
	if component.DBVersion == "" {
		return fmt.Errorf("component %q db_version is required", component.Name)
	}
	if err := ValidateImageReference(component.Image); err != nil {
		return fmt.Errorf("component %q image: %w", component.Name, err)
	}
	if component.Database == "" {
		return fmt.Errorf("component %q database is required", component.Name)
	}
	if component.Type == "mysql" && (component.Charset == "" || component.Collation == "") {
		return fmt.Errorf("component %q mysql charset and collation are required", component.Name)
	}
	if component.Type == "postgres" {
		if err := validatePostgresComponentMetadata(component); err != nil {
			return err
		}
	}
	if component.PostgresDatabase != nil && component.Type != "postgres" {
		return fmt.Errorf("component %q postgres_database metadata is only valid for postgres", component.Name)
	}
	return nil
}

func validatePostgresComponentMetadata(component ComponentRecord) error {
	if !validPostgresGlobalsPolicy(component.GlobalsPolicy) {
		return fmt.Errorf("component %q postgres globals_policy %q must be \"iac\" or \"tar\"", component.Name, component.GlobalsPolicy)
	}
	if component.GlobalsPolicy == "tar" {
		if component.Manifest == nil || component.Manifest.GlobalsSHA256 == "" {
			return fmt.Errorf("component %q postgres globals=tar manifest requires globals_sha256", component.Name)
		}
		if !sha256HexPattern.MatchString(component.Manifest.GlobalsSHA256) {
			return fmt.Errorf("component %q globals_sha256 must be 64 lowercase hex characters", component.Name)
		}
	}
	if component.Database == "postgres" {
		return fmt.Errorf("component %q postgres database must not be \"postgres\"", component.Name)
	}
	if component.PostgresDatabase != nil {
		if err := validatePostgresDatabaseMetadata(*component.PostgresDatabase); err != nil {
			return fmt.Errorf("component %q postgres_database: %w", component.Name, err)
		}
	}
	return nil
}

func validatePostgresDatabaseMetadata(metadata PostgresDatabaseMetadata) error {
	if err := validatePostgresRequiredFields(metadata); err != nil {
		return err
	}
	if err := validatePostgresLocaleMetadata(metadata.LocaleProvider, metadata.Locale); err != nil {
		return err
	}
	for _, acl := range metadata.ACL {
		if strings.TrimSpace(acl) == "" || !strings.Contains(acl, "=") || strings.ContainsAny(acl, "\x00\r\n") {
			return fmt.Errorf("invalid ACL entry %q", acl)
		}
	}
	return validatePostgresRoleSettings(metadata.RoleSettings)
}

func validatePostgresRequiredFields(metadata PostgresDatabaseMetadata) error {
	for name, value := range map[string]string{
		"encoding": metadata.Encoding, "collate": metadata.Collate, "ctype": metadata.Ctype, "owner": metadata.Owner,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s is required", name)
		}
		if strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("%s contains control characters", name)
		}
	}
	return nil
}

func validatePostgresLocaleMetadata(provider, locale string) error {
	switch provider {
	case "", "c", "i", "b":
	default:
		return fmt.Errorf("unsupported locale_provider %q", provider)
	}
	if strings.ContainsAny(locale, "\x00\r\n") {
		return fmt.Errorf("locale contains control characters")
	}
	return nil
}

func validatePostgresRoleSettings(settings []PostgresRoleSetting) error {
	for _, setting := range settings {
		if strings.ContainsAny(setting.Role, "\x00\r\n") {
			return fmt.Errorf("role setting role contains control characters")
		}
		if len(setting.Config) == 0 {
			return fmt.Errorf("role setting config is empty")
		}
		for _, entry := range setting.Config {
			if strings.TrimSpace(entry) == "" || !strings.Contains(entry, "=") || strings.ContainsAny(entry, "\x00\r\n") {
				return fmt.Errorf("invalid role setting %q", entry)
			}
		}
	}
	return nil
}

func validPostgresGlobalsPolicy(policy string) bool {
	return policy == "iac" || policy == "tar"
}

// ValidateImageReference rejects empty, option-like, or malformed container
// image references before they reach docker argv.
func ValidateImageReference(image string) error {
	if strings.TrimSpace(image) == "" {
		return fmt.Errorf("image is required")
	}
	if strings.HasPrefix(image, "-") {
		return fmt.Errorf("image %q must not begin with '-'", image)
	}
	if strings.IndexFunc(image, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("image %q contains whitespace or control characters", image)
	}
	if !imageReferencePattern.MatchString(image) {
		return fmt.Errorf("image %q is not a valid container image reference", image)
	}
	return nil
}

// SelectRun selects the explicit or latest eligible committed verified run.
func SelectRun(entries []RecordEntry, explicitRunID string) (*RecordEntry, error) {
	if explicitRunID != "" {
		for index := range entries {
			if entries[index].RunID != explicitRunID {
				continue
			}
			if !entries[index].Eligible() {
				return nil, fmt.Errorf("run %q is not committed and verified", explicitRunID)
			}
			return &entries[index], nil
		}
		return nil, fmt.Errorf("run %q not found", explicitRunID)
	}
	var best *RecordEntry
	for index := range entries {
		if !entries[index].Eligible() {
			continue
		}
		if best == nil || recordNewer(entries[index].Record, best.Record) {
			candidate := &entries[index]
			best = candidate
		}
	}
	if best == nil {
		return nil, fmt.Errorf("no committed verified run found")
	}
	return best, nil
}
