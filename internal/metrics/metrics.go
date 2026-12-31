// Package metrics writes coordinator Prometheus textfile gauges.
package metrics

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// BackupSample describes the outcome of one coordinator backup attempt.
type BackupSample struct {
	Timestamp time.Time
	Success   bool
	Duration  time.Duration
	RunBytes  int64
}

// OperationSample describes the outcome of one coordinator restore, recover, or prune attempt.
type OperationSample struct {
	Operation string
	Timestamp time.Time
	Success   bool
	Duration  time.Duration
}

// StateSample describes coordinator operational state gauges.
type StateSample struct {
	LeasePresent    bool
	LeaseAge        time.Duration
	StaleQuiesce    bool
	OfflineDrillAge *time.Duration
	LiveDrillAge    *time.Duration
}

// WriteBackupTextfile atomically writes the backup attempt gauges to path,
// preserving unrelated gauges already present in the textfile.
func WriteBackupTextfile(path string, sample BackupSample) error {
	if path == "" {
		return fmt.Errorf("metrics textfile path is empty")
	}
	success := 0
	if sample.Success {
		success = 1
	}
	updates := []metricUpdate{
		{
			name: "fudge_backup_last_attempt_timestamp_seconds",
			help: "Unix timestamp of the last backup attempt in seconds.",
			samples: []sampleLine{{
				identity: seriesIdentity("fudge_backup_last_attempt_timestamp_seconds", ""),
				line:     "fudge_backup_last_attempt_timestamp_seconds " + formatFloat(float64(sample.Timestamp.UnixNano())/1e9),
			}},
		},
		{
			name: "fudge_backup_last_attempt_success",
			help: "Whether the last backup attempt succeeded (1) or failed (0).",
			samples: []sampleLine{{
				identity: seriesIdentity("fudge_backup_last_attempt_success", ""),
				line:     "fudge_backup_last_attempt_success " + strconv.Itoa(success),
			}},
		},
		{
			name: "fudge_backup_last_attempt_duration_seconds",
			help: "Duration of the last backup attempt in seconds.",
			samples: []sampleLine{{
				identity: seriesIdentity("fudge_backup_last_attempt_duration_seconds", ""),
				line:     "fudge_backup_last_attempt_duration_seconds " + formatFloat(sample.Duration.Seconds()),
			}},
		},
		{
			name: "fudge_backup_last_run_bytes",
			help: "Total bytes recorded in the last committed backup run record.",
			samples: []sampleLine{{
				identity: seriesIdentity("fudge_backup_last_run_bytes", ""),
				line:     "fudge_backup_last_run_bytes " + strconv.FormatInt(sample.RunBytes, 10),
			}},
		},
	}
	return writeMergedTextfile(path, updates)
}

// WriteOperationTextfile atomically writes restore/recover/prune attempt gauges
// for one operation label, preserving unrelated gauges and other operations.
func WriteOperationTextfile(path string, sample OperationSample) error {
	if path == "" {
		return fmt.Errorf("metrics textfile path is empty")
	}
	operation := strings.TrimSpace(sample.Operation)
	if operation == "" {
		return fmt.Errorf("metrics operation label is empty")
	}
	success := 0
	if sample.Success {
		success = 1
	}
	labels := `operation="` + escapeLabelValue(operation) + `"`
	updates := []metricUpdate{
		{
			name: "fudge_operation_last_attempt_timestamp_seconds",
			help: "Unix timestamp of the last restore/recover/prune attempt in seconds, labeled by operation.",
			samples: []sampleLine{{
				identity: seriesIdentity("fudge_operation_last_attempt_timestamp_seconds", labels),
				line:     "fudge_operation_last_attempt_timestamp_seconds{" + labels + "} " + formatFloat(float64(sample.Timestamp.UnixNano())/1e9),
			}},
		},
		{
			name: "fudge_operation_last_attempt_success",
			help: "Whether the last restore/recover/prune attempt succeeded (1) or failed (0), labeled by operation.",
			samples: []sampleLine{{
				identity: seriesIdentity("fudge_operation_last_attempt_success", labels),
				line:     "fudge_operation_last_attempt_success{" + labels + "} " + strconv.Itoa(success),
			}},
		},
		{
			name: "fudge_operation_last_attempt_duration_seconds",
			help: "Duration of the last restore/recover/prune attempt in seconds, labeled by operation.",
			samples: []sampleLine{{
				identity: seriesIdentity("fudge_operation_last_attempt_duration_seconds", labels),
				line:     "fudge_operation_last_attempt_duration_seconds{" + labels + "} " + formatFloat(sample.Duration.Seconds()),
			}},
		},
	}
	return writeMergedTextfile(path, updates)
}

// WriteStateTextfile atomically writes coordinator lease, quiesce, and drill
// SLA state gauges, preserving unrelated gauges.
func WriteStateTextfile(path string, sample StateSample) error {
	if path == "" {
		return fmt.Errorf("metrics textfile path is empty")
	}
	leaseAge := "-1"
	if sample.LeasePresent {
		leaseAge = formatFloat(clampDurationSeconds(sample.LeaseAge))
	}
	stale := 0
	if sample.StaleQuiesce {
		stale = 1
	}
	offlineAge := "-1"
	if sample.OfflineDrillAge != nil {
		offlineAge = formatFloat(clampDurationSeconds(*sample.OfflineDrillAge))
	}
	liveAge := "-1"
	if sample.LiveDrillAge != nil {
		liveAge = formatFloat(clampDurationSeconds(*sample.LiveDrillAge))
	}
	updates := []metricUpdate{
		{
			name: "fudge_lease_age_seconds",
			help: "Age in seconds of the coordinator lease since acquired_at, or -1 when no lease exists.",
			samples: []sampleLine{{
				identity: seriesIdentity("fudge_lease_age_seconds", ""),
				line:     "fudge_lease_age_seconds " + leaseAge,
			}},
		},
		{
			name: "fudge_quiesce_stale_state",
			help: "Whether doctor classified stale quiesce state requiring cleanup or operator action (1) or not (0).",
			samples: []sampleLine{{
				identity: seriesIdentity("fudge_quiesce_stale_state", ""),
				line:     "fudge_quiesce_stale_state " + strconv.Itoa(stale),
			}},
		},
		{
			name: "fudge_drill_last_success_age_seconds",
			help: "Age in seconds since the last successful drill, labeled by kind, or -1 when absent or never successful.",
			samples: []sampleLine{
				{
					identity: seriesIdentity("fudge_drill_last_success_age_seconds", `kind="offline"`),
					line:     `fudge_drill_last_success_age_seconds{kind="offline"} ` + offlineAge,
				},
				{
					identity: seriesIdentity("fudge_drill_last_success_age_seconds", `kind="live"`),
					line:     `fudge_drill_last_success_age_seconds{kind="live"} ` + liveAge,
				},
			},
		},
	}
	return writeMergedTextfile(path, updates)
}

type sampleLine struct {
	identity string
	line     string
}

type metricUpdate struct {
	name    string
	help    string
	samples []sampleLine
}

type metricFamily struct {
	name    string
	help    string
	typ     string
	samples []string
}

func writeMergedTextfile(path string, updates []metricUpdate) error {
	existing, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read metrics textfile: %w", err)
	}
	families, order, raw := parseTextfile(string(existing))
	updateByName := make(map[string]metricUpdate, len(updates))
	for _, update := range updates {
		updateByName[update.name] = update
	}
	applyMetricUpdates(families, &order, updates)
	content := renderTextfile(families, order, raw, updateByName)
	return writeAtomicTextfile(path, content)
}

func applyMetricUpdates(families map[string]*metricFamily, order *[]string, updates []metricUpdate) {
	for _, update := range updates {
		family, ok := families[update.name]
		if !ok {
			family = &metricFamily{name: update.name}
			families[update.name] = family
			*order = append(*order, update.name)
		}
		family.help = update.help
		family.typ = "gauge"
		drop := make(map[string]bool, len(update.samples))
		for _, sample := range update.samples {
			drop[sample.identity] = true
		}
		kept := family.samples[:0]
		for _, line := range family.samples {
			name, labels := parseSampleIdentity(line)
			if name == update.name && drop[seriesIdentity(name, labels)] {
				continue
			}
			kept = append(kept, line)
		}
		family.samples = kept
		for _, sample := range update.samples {
			family.samples = append(family.samples, sample.line)
		}
	}
}

func renderTextfile(families map[string]*metricFamily, order, raw []string, updates map[string]metricUpdate) string {
	var builder strings.Builder
	for _, line := range raw {
		builder.WriteString(line)
		builder.WriteByte('\n')
	}
	for _, name := range order {
		family := families[name]
		if family == nil || len(family.samples) == 0 && !containsUpdate(updates, name) {
			continue
		}
		if family.help != "" {
			fmt.Fprintf(&builder, "# HELP %s %s\n", family.name, family.help)
		}
		if family.typ != "" {
			fmt.Fprintf(&builder, "# TYPE %s %s\n", family.name, family.typ)
		}
		for _, sample := range family.samples {
			builder.WriteString(sample)
			builder.WriteByte('\n')
		}
	}
	return builder.String()
}

func containsUpdate(updates map[string]metricUpdate, name string) bool {
	_, ok := updates[name]
	return ok
}

func parseTextfile(content string) (map[string]*metricFamily, []string, []string) {
	families := map[string]*metricFamily{}
	order := []string{}
	raw := []string{}
	for _, line := range strings.Split(content, "\n") {
		parseTextfileLine(strings.TrimSpace(line), families, &order, &raw)
	}
	return families, order, raw
}

func parseTextfileLine(trimmed string, families map[string]*metricFamily, order, raw *[]string) {
	if trimmed == "" {
		return
	}
	if strings.HasPrefix(trimmed, "# HELP ") {
		fields := strings.SplitN(strings.TrimPrefix(trimmed, "# HELP "), " ", 2)
		if len(fields) >= 1 && fields[0] != "" {
			family := familyFor(families, order, fields[0])
			if len(fields) == 2 {
				family.help = fields[1]
			}
		}
		return
	}
	if strings.HasPrefix(trimmed, "# TYPE ") {
		fields := strings.SplitN(strings.TrimPrefix(trimmed, "# TYPE "), " ", 2)
		if len(fields) == 2 && fields[0] != "" {
			familyFor(families, order, fields[0]).typ = fields[1]
		}
		return
	}
	if strings.HasPrefix(trimmed, "#") {
		*raw = append(*raw, trimmed)
		return
	}
	name, _ := parseSampleIdentity(trimmed)
	if name == "" {
		*raw = append(*raw, trimmed)
		return
	}
	familyFor(families, order, name).samples = append(familyFor(families, order, name).samples, trimmed)
}

func familyFor(families map[string]*metricFamily, order *[]string, name string) *metricFamily {
	family, ok := families[name]
	if !ok {
		family = &metricFamily{name: name}
		families[name] = family
		*order = append(*order, name)
	}
	return family
}

func parseSampleIdentity(line string) (string, string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", ""
	}
	brace := strings.IndexByte(line, '{')
	space := strings.IndexAny(line, " \t")
	nameEnd := len(line)
	if brace >= 0 && brace < nameEnd {
		nameEnd = brace
	}
	if space >= 0 && space < nameEnd {
		nameEnd = space
	}
	name := line[:nameEnd]
	if name == "" {
		return "", ""
	}
	if brace < 0 {
		return name, ""
	}
	close := strings.LastIndexByte(line, '}')
	if close <= brace {
		return name, ""
	}
	return name, canonicalLabels(line[brace+1 : close])
}

func seriesIdentity(name, labels string) string {
	return name + "\x00" + canonicalLabels(labels)
}

func canonicalLabels(labels string) string {
	labels = strings.TrimSpace(labels)
	if labels == "" {
		return ""
	}
	parts := splitLabels(labels)
	for index := range parts {
		parts[index] = strings.TrimSpace(parts[index])
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func splitLabels(labels string) []string {
	parts := []string{}
	start := 0
	inQuotes := false
	escaped := false
	for index := range len(labels) {
		char := labels[index]
		if escaped {
			escaped = false
			continue
		}
		switch char {
		case '\\':
			if inQuotes {
				escaped = true
			}
		case '"':
			inQuotes = !inQuotes
		case ',':
			if !inQuotes {
				parts = append(parts, labels[start:index])
				start = index + 1
			}
		}
	}
	parts = append(parts, labels[start:])
	return parts
}

func escapeLabelValue(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return strings.ReplaceAll(value, `"`, `\"`)
}

func clampDurationSeconds(value time.Duration) float64 {
	if value < 0 {
		return 0
	}
	return value.Seconds()
}

func writeAtomicTextfile(path, content string) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".fudge-metrics-*.tmp")
	if err != nil {
		return fmt.Errorf("create metrics temp file: %w", err)
	}
	tempPath := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempPath)
	}
	if _, err := temp.WriteString(content); err != nil {
		cleanup()
		return fmt.Errorf("write metrics temp file: %w", err)
	}
	if err := temp.Chmod(0o644); err != nil {
		cleanup()
		return fmt.Errorf("chmod metrics temp file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync metrics temp file: %w", err)
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("close metrics temp file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("rename metrics temp file: %w", err)
	}
	return nil
}

func formatFloat(value float64) string {
	return strconv.FormatFloat(value, 'f', -1, 64)
}
