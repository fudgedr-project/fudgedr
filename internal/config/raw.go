package config

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var layerSchema = map[string]map[string]bool{
	"": {
		"schema": true, "uncloud_context": true, "project": true, "retention": true,
		"s3": true, "signing": true, "lease": true, "validation": true,
		"deadlines": true, "healthchecks": true, "hosts": true, "drill": true,
		"quiesce": true, "drivers": true, "compose": true,
		"restic": true, "metrics": true,
		"replace_hosts": true, "replace_drivers": true,
	},
	"project":    {"name": true, "coordinator": true, "schedule": true, "compose": true},
	"retention":  {"keep_last": true, "keep_failed_days": true},
	"s3":         {"endpoint": true, "bucket": true},
	"signing":    {"public_key": true, "trusted_public_keys": true, "historical_public_keys": true},
	"lease":      {"ttl": true},
	"restic":     {"limit_upload": true, "limit_download": true},
	"metrics":    {"textfile": true},
	"validation": {"read_data_subset": true, "dump_parse": true},
	"deadlines": {
		"backup": true, "prune": true, "restore": true, "offline_drill": true, "live_drill": true,
	},
	"healthchecks": {"period": true, "grace": true},
	"drill": {
		"host": true, "host_key": true, "live_context": true, "install_docker": true,
		"offline_every": true, "live_every": true, "grace": true, "live_target": true,
		"live_target_env": true, "live_verify_command": true,
	},
	"quiesce": {"services": true, "stop_grace": true},
	"compose": {"ephemeral_services": true, "ignore_mounts": true},
	"hosts.*": {"ssh": true, "host_key": true},
	"drivers.*": {
		"type": true, "host": true, "service": true, "database": true, "globals": true,
		"primary": true, "volume": true, "path": true, "owner": true, "mode": true, "aliases": true, "data_dir": true, "image": true,
		"host_path": true, "helper_image": true,
	},
}

type valueKind int

const (
	kindString valueKind = iota
	kindInt
	kindBool
	kindStringList
)

var layerValueKinds = map[string]map[string]valueKind{
	"": {"replace_hosts": kindBool, "replace_drivers": kindBool},
	"project": {
		"name": kindString, "coordinator": kindString, "schedule": kindString, "compose": kindStringList,
	},
	"retention":  {"keep_last": kindInt, "keep_failed_days": kindInt},
	"s3":         {"endpoint": kindString, "bucket": kindString},
	"signing":    {"public_key": kindString, "trusted_public_keys": kindStringList, "historical_public_keys": kindStringList},
	"lease":      {"ttl": kindString},
	"restic":     {"limit_upload": kindInt, "limit_download": kindInt},
	"metrics":    {"textfile": kindString},
	"validation": {"read_data_subset": kindString, "dump_parse": kindBool},
	"deadlines": {
		"backup": kindString, "prune": kindString, "restore": kindString,
		"offline_drill": kindString, "live_drill": kindString,
	},
	"healthchecks": {"period": kindString, "grace": kindString},
	"drill": {
		"host": kindString, "host_key": kindString, "live_context": kindString, "install_docker": kindBool,
		"offline_every": kindString, "live_every": kindString, "grace": kindString, "live_target": kindBool,
		"live_target_env": kindString, "live_verify_command": kindString,
	},
	"quiesce": {"services": kindStringList, "stop_grace": kindString},
	"compose": {
		"ephemeral_services": kindStringList, "ignore_mounts": kindStringList,
	},
	"hosts.*": {"ssh": kindString, "host_key": kindString},
	"drivers.*": {
		"type": kindString, "host": kindString, "service": kindString, "database": kindString,
		"globals": kindString, "primary": kindString, "volume": kindString, "path": kindString,
		"owner": kindString, "mode": kindString, "host_path": kindString, "helper_image": kindString,
		"aliases": kindStringList, "data_dir": kindString, "image": kindString,
	},
}

func validateRawLayer(raw map[string]any) error {
	return validateRawLayerWithOptions(raw, false)
}

// validateOverlayRawLayer allows empty string scalars in an environment
// overlay; mergeRaw treats them as explicit unsets of inherited base values.
func validateOverlayRawLayer(raw map[string]any) error {
	return validateRawLayerWithOptions(raw, true)
}

func validateRawLayerWithOptions(raw map[string]any, allowEmptyStrings bool) error {
	var errs []error
	for _, key := range sortedMapKeys(raw) {
		if err := validateRawLayerKey(key, raw[key], allowEmptyStrings); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func sortedMapKeys(table map[string]any) []string {
	keys := make([]string, 0, len(table))
	for key := range table {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func validateRawLayerKey(key string, value any, allowEmptyStrings bool) error {
	if !layerSchema[""][key] {
		return fmt.Errorf("unknown key %q", key)
	}
	switch key {
	case "hosts", "drivers":
		return validateNamedTable(key, value, allowEmptyStrings)
	case "schema":
		return validateValueKind(key, value, kindInt, allowEmptyStrings)
	case "replace_hosts", "replace_drivers":
		return validateValueKind(key, value, kindBool, allowEmptyStrings)
	case "uncloud_context":
		return validateValueKind(key, value, kindString, allowEmptyStrings)
	default:
		table, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be a table, got %T", key, value)
		}
		return validateTableKeys(key, table, allowEmptyStrings)
	}
}

func validateNamedTable(key string, value any, allowEmptyStrings bool) error {
	table, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%s must be a table, got %T", key, value)
	}
	entrySchema := layerSchema[key+".*"]
	entryKinds := layerValueKinds[key+".*"]
	var errs []error
	for _, name := range sortedMapKeys(table) {
		entry := table[name]
		if strings.TrimSpace(name) == "" {
			errs = append(errs, fmt.Errorf("%s entry name must not be empty", key))
			continue
		}
		entryTable, ok := entry.(map[string]any)
		if !ok {
			errs = append(errs, fmt.Errorf("%s.%s must be a table, got %T", key, name, entry))
			continue
		}
		for _, entryKey := range sortedMapKeys(entryTable) {
			if !entrySchema[entryKey] {
				errs = append(errs, fmt.Errorf("unknown key %s.%s.%s", key, name, entryKey))
				continue
			}
			if err := validateValueKind(key+"."+name+"."+entryKey, entryTable[entryKey], entryKinds[entryKey], allowEmptyStrings); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func validateTableKeys(key string, table map[string]any, allowEmptyStrings bool) error {
	allowed := layerSchema[key]
	kinds := layerValueKinds[key]
	var errs []error
	for _, nestedKey := range sortedMapKeys(table) {
		if !allowed[nestedKey] {
			errs = append(errs, fmt.Errorf("unknown key %s.%s", key, nestedKey))
			continue
		}
		if err := validateValueKind(key+"."+nestedKey, table[nestedKey], kinds[nestedKey], allowEmptyStrings); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func validateValueKind(path string, value any, kind valueKind, allowEmptyStrings bool) error {
	switch kind {
	case kindString:
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("%s must be a string, got %T", path, value)
		}
		// CFG-027: an empty [metrics].textfile explicitly disables metrics.
		if strings.TrimSpace(text) == "" && !allowEmptyStrings && path != "metrics.textfile" {
			return fmt.Errorf("%s must not be empty", path)
		}
	case kindInt:
		switch value.(type) {
		case int, int64:
		default:
			return fmt.Errorf("%s must be an integer, got %T", path, value)
		}
	case kindBool:
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("%s must be a boolean, got %T", path, value)
		}
	case kindStringList:
		return validateStringList(path, value)
	default:
		return fmt.Errorf("internal error: unknown value kind for %s", path)
	}
	return nil
}

func validateStringList(path string, value any) error {
	switch list := value.(type) {
	case []string:
		for index, item := range list {
			if strings.TrimSpace(item) == "" {
				return fmt.Errorf("%s[%d] must not be empty", path, index)
			}
		}
	case []any:
		for index, item := range list {
			text, ok := item.(string)
			if !ok {
				return fmt.Errorf("%s[%d] must be a string, got %T", path, index, item)
			}
			if strings.TrimSpace(text) == "" {
				return fmt.Errorf("%s[%d] must not be empty", path, index)
			}
		}
	default:
		return fmt.Errorf("%s must be an array of strings, got %T", path, value)
	}
	return nil
}

func mergeRaw(base, overlay map[string]any) (map[string]any, error) {
	merged := cloneMap(base)
	replaceHosts, err := overlayReplaceFlag(overlay, "replace_hosts")
	if err != nil {
		return nil, err
	}
	replaceDrivers, err := overlayReplaceFlag(overlay, "replace_drivers")
	if err != nil {
		return nil, err
	}
	if replaceHosts {
		delete(merged, "hosts")
	}
	if replaceDrivers {
		delete(merged, "drivers")
	}
	for key, value := range overlay {
		if key == "replace_hosts" || key == "replace_drivers" {
			continue
		}
		if isEmptyOverlayString(value) {
			delete(merged, key)
			continue
		}
		if key == "hosts" || key == "drivers" {
			if err := mergeNamedTable(merged, key, value); err != nil {
				return nil, err
			}
			continue
		}
		mergedValue, err := mergeEntry(merged, key, value)
		if err != nil {
			return nil, err
		}
		merged[key] = mergedValue
	}
	return merged, nil
}

func overlayReplaceFlag(overlay map[string]any, key string) (bool, error) {
	value, ok := overlay[key]
	if !ok {
		return false, nil
	}
	flag, ok := value.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean, got %T", key, value)
	}
	return flag, nil
}

func mergeNamedTable(merged map[string]any, key string, value any) error {
	overlayMap, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("shape mismatch for %s: overlay must be a table, got %T", key, value)
	}
	if existing, exists := merged[key]; exists {
		if _, ok := existing.(map[string]any); !ok {
			return fmt.Errorf("shape mismatch for %s: base is %s, overlay is a table", key, describeValueShape(existing))
		}
	}
	baseMap, _ := merged[key].(map[string]any)
	if baseMap == nil {
		baseMap = map[string]any{}
	}
	for entryKey, entryValue := range overlayMap {
		if isEmptyOverlayString(entryValue) {
			delete(baseMap, entryKey)
			continue
		}
		if err := mergeNamedTableEntry(key, entryKey, baseMap, entryValue); err != nil {
			return err
		}
	}
	merged[key] = baseMap
	return nil
}

func mergeNamedTableEntry(tableKey, entryKey string, baseMap map[string]any, entryValue any) error {
	existingEntry, exists := baseMap[entryKey]
	if !exists {
		baseMap[entryKey] = cloneValue(entryValue)
		return nil
	}
	baseEntry, baseIsTable := existingEntry.(map[string]any)
	overlayEntry, overlayIsTable := entryValue.(map[string]any)
	if baseIsTable != overlayIsTable {
		return fmt.Errorf("shape mismatch for %s.%s: base is %s, overlay is %s",
			tableKey, entryKey, describeValueShape(existingEntry), describeValueShape(entryValue))
	}
	if (tableKey == "drivers" || tableKey == "hosts") && baseIsTable {
		mergedEntry, err := mergeTable(baseEntry, overlayEntry)
		if err != nil {
			return err
		}
		baseMap[entryKey] = mergedEntry
		return nil
	}
	baseMap[entryKey] = cloneValue(entryValue)
	return nil
}

func mergeEntry(base map[string]any, key string, value any) (any, error) {
	existing, exists := base[key]
	if !exists {
		return cloneValue(value), nil
	}
	baseTable, baseIsTable := existing.(map[string]any)
	overlayTable, overlayIsTable := value.(map[string]any)
	if baseIsTable != overlayIsTable {
		return nil, fmt.Errorf("shape mismatch for %s: base is %s, overlay is %s",
			key, describeValueShape(existing), describeValueShape(value))
	}
	if baseIsTable {
		return mergeTable(baseTable, overlayTable)
	}
	return cloneValue(value), nil
}

func mergeTable(base, overlay map[string]any) (map[string]any, error) {
	merged := cloneMap(base)
	for key, value := range overlay {
		if isEmptyOverlayString(value) {
			delete(merged, key)
			continue
		}
		mergedValue, err := mergeEntry(merged, key, value)
		if err != nil {
			return nil, err
		}
		merged[key] = mergedValue
	}
	return merged, nil
}

func isEmptyOverlayString(value any) bool {
	text, ok := value.(string)
	return ok && text == ""
}

func describeValueShape(value any) string {
	if _, ok := value.(map[string]any); ok {
		return "a table"
	}
	return fmt.Sprintf("%T", value)
}

func cloneMap(source map[string]any) map[string]any {
	copied := make(map[string]any, len(source))
	for key, value := range source {
		copied[key] = cloneValue(value)
	}
	return copied
}

func cloneValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneMap(typed)
	case []map[string]any:
		copied := make([]map[string]any, len(typed))
		for index, entry := range typed {
			copied[index] = cloneMap(entry)
		}
		return copied
	case []any:
		copied := make([]any, len(typed))
		for index, entry := range typed {
			copied[index] = cloneValue(entry)
		}
		return copied
	default:
		return value
	}
}

// RenderTOML encodes a raw configuration map deterministically.
func RenderTOML(raw map[string]any) ([]byte, error) {
	var builder strings.Builder
	if err := renderTable(&builder, nil, raw); err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(builder.String(), "\n") + "\n"), nil
}

func renderTable(builder *strings.Builder, path []string, table map[string]any) error {
	scalars, tables := collectTableKeys(table)
	if err := renderScalars(builder, path, table, scalars); err != nil {
		return err
	}
	if len(scalars) > 0 && len(tables) > 0 {
		builder.WriteString("\n")
	}
	return renderTables(builder, path, table, tables)
}

func collectTableKeys(table map[string]any) ([]string, []string) {
	scalars := make([]string, 0)
	tables := make([]string, 0)
	for key, value := range table {
		if _, isTable := value.(map[string]any); isTable {
			tables = append(tables, key)
		} else if _, isArrayTable := value.([]map[string]any); isArrayTable {
			tables = append(tables, key)
		} else {
			scalars = append(scalars, key)
		}
	}
	sort.Strings(scalars)
	sort.Strings(tables)
	return scalars, tables
}

var bareTOMLKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func renderTOMLKey(key string) (string, error) {
	if bareTOMLKeyPattern.MatchString(key) {
		return key, nil
	}
	return renderTOMLString(key)
}

func renderTOMLKeyPath(path []string) (string, error) {
	parts := make([]string, len(path))
	for index, key := range path {
		rendered, err := renderTOMLKey(key)
		if err != nil {
			return "", err
		}
		parts[index] = rendered
	}
	return strings.Join(parts, "."), nil
}

func renderTOMLString(value string) (string, error) {
	if !utf8.ValidString(value) {
		return "", fmt.Errorf("invalid UTF-8 in string value")
	}
	var builder strings.Builder
	builder.WriteByte('"')
	for _, runeValue := range value {
		switch runeValue {
		case '"':
			builder.WriteString(`\"`)
		case '\\':
			builder.WriteString(`\\`)
		case '\b':
			builder.WriteString(`\b`)
		case '\t':
			builder.WriteString(`\t`)
		case '\n':
			builder.WriteString(`\n`)
		case '\f':
			builder.WriteString(`\f`)
		case '\r':
			builder.WriteString(`\r`)
		default:
			if runeValue < 0x20 || runeValue == 0x7f || unicode.IsControl(runeValue) {
				fmt.Fprintf(&builder, `\u%04X`, runeValue)
				continue
			}
			builder.WriteRune(runeValue)
		}
	}
	builder.WriteByte('"')
	return builder.String(), nil
}

func renderScalars(builder *strings.Builder, path []string, table map[string]any, scalars []string) error {
	for _, key := range scalars {
		rendered, err := renderValue(table[key])
		if err != nil {
			return fmt.Errorf("%s: %w", strings.Join(append(path, key), "."), err)
		}
		renderedKey, err := renderTOMLKey(key)
		if err != nil {
			return fmt.Errorf("%s: %w", strings.Join(append(path, key), "."), err)
		}
		builder.WriteString(renderedKey)
		builder.WriteString(" = ")
		builder.WriteString(rendered)
		builder.WriteString("\n")
	}
	return nil
}

func renderTables(builder *strings.Builder, path []string, table map[string]any, tables []string) error {
	for index, key := range tables {
		childPath := append(append([]string{}, path...), key)
		switch child := table[key].(type) {
		case map[string]any:
			if len(child) == 0 {
				continue
			}
			renderedPath, err := renderTOMLKeyPath(childPath)
			if err != nil {
				return err
			}
			builder.WriteString("[")
			builder.WriteString(renderedPath)
			builder.WriteString("]\n")
			if err := renderTable(builder, childPath, child); err != nil {
				return err
			}
		case []map[string]any:
			if err := renderArrayTables(builder, childPath, child); err != nil {
				return err
			}
		}
		if index < len(tables)-1 {
			builder.WriteString("\n")
		}
	}
	return nil
}

func renderArrayTables(builder *strings.Builder, childPath []string, entries []map[string]any) error {
	renderedPath, err := renderTOMLKeyPath(childPath)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		builder.WriteString("[[")
		builder.WriteString(renderedPath)
		builder.WriteString("]]\n")
		if err := renderTable(builder, childPath, entry); err != nil {
			return err
		}
	}
	return nil
}

func renderValue(value any) (string, error) {
	switch typed := value.(type) {
	case string:
		return renderTOMLString(typed)
	case bool:
		if typed {
			return "true", nil
		}
		return "false", nil
	case int:
		return strconv.Itoa(typed), nil
	case int64:
		return strconv.FormatInt(typed, 10), nil
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64), nil
	case time.Time:
		return typed.Format(time.RFC3339), nil
	case []string:
		return renderStringList(typed)
	case []any:
		return renderAnyList(typed)
	case []map[string]any:
		return renderMapList(typed)
	case map[string]any:
		return renderInlineTable(typed)
	default:
		return "", fmt.Errorf("unsupported value type %T", value)
	}
}

func renderStringList(items []string) (string, error) {
	parts := make([]string, len(items))
	for index, item := range items {
		rendered, err := renderTOMLString(item)
		if err != nil {
			return "", err
		}
		parts[index] = rendered
	}
	return "[" + strings.Join(parts, ", ") + "]", nil
}

func renderAnyList(items []any) (string, error) {
	parts := make([]string, len(items))
	for index, item := range items {
		rendered, err := renderValue(item)
		if err != nil {
			return "", err
		}
		parts[index] = rendered
	}
	return "[" + strings.Join(parts, ", ") + "]", nil
}

func renderMapList(items []map[string]any) (string, error) {
	parts := make([]string, len(items))
	for index, item := range items {
		rendered, err := renderValue(item)
		if err != nil {
			return "", err
		}
		parts[index] = rendered
	}
	return "[" + strings.Join(parts, ", ") + "]", nil
}

func renderInlineTable(table map[string]any) (string, error) {
	keys := make([]string, 0, len(table))
	for key := range table {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		rendered, err := renderValue(table[key])
		if err != nil {
			return "", err
		}
		renderedKey, err := renderTOMLKey(key)
		if err != nil {
			return "", err
		}
		parts = append(parts, renderedKey+" = "+rendered)
	}
	return "{ " + strings.Join(parts, ", ") + " }", nil
}
