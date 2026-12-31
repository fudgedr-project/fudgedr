package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/doctor"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

const envelopeSchema = "fudge/v1"

type envelopeError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type envelope struct {
	Schema  string         `json:"schema"`
	Command string         `json:"command"`
	OK      bool           `json:"ok"`
	Data    any            `json:"data"`
	Error   *envelopeError `json:"error"`
}

type configValidateResult struct {
	Valid      bool     `json:"valid"`
	Project    string   `json:"project"`
	Env        string   `json:"env"`
	ConfigPath string   `json:"config_path"`
	Checks     []string `json:"checks,omitempty"`
	Issues     []string `json:"issues,omitempty"`
}

type configGetResult struct {
	Config        map[string]any `json:"config"`
	CanonicalTOML string         `json:"canonical_toml"`
	Path          string         `json:"path,omitempty"`
	Value         *any           `json:"value,omitempty"`
	Raw           bool           `json:"-"`
	Lines         bool           `json:"-"`
}

type iamPolicyResult struct {
	Role   string          `json:"role"`
	Policy json.RawMessage `json:"policy"`
}

type keygenResult struct {
	PublicKey      string `json:"public_key"`
	PrivateKey     string `json:"private_key,omitempty"`
	PrivateKeyFile string `json:"private_key_file,omitempty"`
}

type backupListResult struct {
	Runs []operator.BackupListEntry `json:"runs"`
}

func emitSuccess(command string, globals globalOptions, data any, code int) int {
	if globals.JSON {
		payload := envelope{Schema: envelopeSchema, Command: command, OK: true, Data: data}
		printJSON(payload)
		return code
	}
	printText(command, data)
	return code
}

func emitError(command string, globals globalOptions, code string, err error, exitCode int) int {
	return emitErrorWithData(command, globals, code, err, nil, exitCode)
}

func emitErrorWithData(command string, globals globalOptions, code string, err error, data any, exitCode int) int {
	message := sign.RedactDefault(err.Error())
	if globals.JSON {
		payload := envelope{
			Schema: envelopeSchema, Command: command, OK: false, Data: data,
			Error: &envelopeError{Code: code, Message: message},
		}
		printJSON(payload)
		return exitCode
	}
	if data != nil {
		printText(command, data)
	}
	if command == "config validate" && data != nil {
		fmt.Fprintln(os.Stderr, "fudgectl: config validation failed")
		return exitCode
	}
	fmt.Fprintf(os.Stderr, "fudgectl: %s\n", message)
	return exitCode
}

func printJSON(value any) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal output: %v\n", err)
		return
	}
	fmt.Println(string(redactJSONStrings(data)))
}

// redactJSONStrings redacts registered secrets only inside JSON string values.
// Object keys and non-string literals are left byte-for-byte untouched.
func redactJSONStrings(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); {
		if data[i] != '"' {
			out = append(out, data[i])
			i++
			continue
		}
		end := scanJSONStringEnd(data, i)
		token := data[i:end]
		if !isJSONObjectKey(data, end) {
			token = redactJSONStringToken(token)
		}
		out = append(out, token...)
		i = end
	}
	return out
}

func scanJSONStringEnd(data []byte, start int) int {
	i := start + 1
	for i < len(data) {
		if data[i] == '\\' {
			i += 2
			continue
		}
		if data[i] == '"' {
			return i + 1
		}
		i++
	}
	return i
}

func isJSONObjectKey(data []byte, end int) bool {
	next := end
	for next < len(data) && (data[next] == ' ' || data[next] == '\t' || data[next] == '\n' || data[next] == '\r') {
		next++
	}
	return next < len(data) && data[next] == ':'
}

func redactJSONStringToken(token []byte) []byte {
	var value string
	if err := json.Unmarshal(token, &value); err != nil {
		return token
	}
	redacted := sign.RedactDefault(value)
	if redacted == value {
		return token
	}
	encoded, err := json.Marshal(redacted)
	if err != nil {
		return token
	}
	return encoded
}

func printReconcileText(typed *provision.ReconcileResult) {
	fmt.Printf("%s %s/%s: %d host(s) reconciled\n", typed.Mode, typed.Project, typed.Env, len(typed.Hosts))
	for _, host := range typed.Hosts {
		fmt.Printf("  %s (%s, %s): fudge=%v restic=%v config=%v env=%v timer=%v/%v\n",
			host.Machine, host.Role, host.Arch, host.FudgeChanged, host.ResticChanged,
			host.ConfigChanged, host.EnvChanged, host.Timer, host.TimerChanged)
	}
	fmt.Printf("  repo_initialized=%v\n", typed.RepoInitialized)
	for _, check := range typed.Checks {
		fmt.Printf("  check: %s\n", sign.RedactDefault(check))
	}
	for _, forgotten := range typed.ForgottenHosts {
		fmt.Printf("  forgotten: %s (%s) at %s: %s\n", forgotten.Machine, forgotten.SSH, forgotten.ForgotAt, sign.RedactDefault(forgotten.AuditNote))
	}
	if len(typed.SecretRotationChecklist) > 0 {
		fmt.Printf("  mandatory secret rotation checklist:\n")
		for _, item := range typed.SecretRotationChecklist {
			fmt.Printf("    - %s\n", sign.RedactDefault(item))
		}
	}
	for _, warning := range typed.Warnings {
		fmt.Printf("  warning: %s\n", sign.RedactDefault(warning))
	}
}

func printDoctorText(typed *doctor.DoctorResult) {
	okCount, infoCount, warningCount, failureCount := 0, 0, 0, 0
	for _, check := range typed.Checks {
		fmt.Printf("[%s] %s: %s\n", check.Status, check.Name, sign.RedactDefault(check.Message))
		if check.Remediation != "" {
			fmt.Printf("  remediation: %s\n", sign.RedactDefault(check.Remediation))
		}
		switch check.Status {
		case "ok":
			okCount++
		case "info":
			infoCount++
		case "warning":
			warningCount++
		case "failure":
			failureCount++
		}
	}
	result := "ok"
	if failureCount > 0 {
		result = "failed"
	}
	fmt.Printf("summary: ok=%d info=%d warning=%d failure=%d result=%s\n", okCount, infoCount, warningCount, failureCount, result)
}

func printBackupText(typed *backup.BackupResult) {
	fmt.Printf("backup %s: status=%s\n", typed.RunID, typed.Status)
	if typed.Warning != "" {
		fmt.Printf("warning: %s\n", sign.RedactDefault(typed.Warning))
	}
	if typed.Plan != nil {
		printBackupPlanText(typed.Plan)
	}
}

func printBackupPlanText(plan *backup.BackupPlan) {
	fmt.Printf("plan: run_id=%s coordinator=%s\n", plan.RunID, plan.Coordinator)
	if len(plan.QuiesceServices) == 0 {
		fmt.Println("  quiesce_services: none")
	} else {
		fmt.Printf("  quiesce_services: %s\n", strings.Join(plan.QuiesceServices, ", "))
	}
	for _, component := range plan.Components {
		fmt.Printf("  component: name=%s host=%s type=%s service=%s action=%s\n",
			component.Name, component.Host, component.Type, component.Service, component.Action)
	}
}

func printExtractText(typed *restore.ExtractResult) {
	fmt.Printf("extract %s from run %s: type=%s path=%s bytes=%d manifest_verified=%v\n",
		typed.Component, typed.RunID, typed.Type, typed.Path, typed.Bytes, typed.ManifestVerified)
}

func printRestoreText(typed *restore.RestoreResult) {
	header := []string{typed.Profile, "run=" + typed.SourceRunID, fmt.Sprintf("success=%v", typed.Success)}
	if typed.Lifecycle != "" {
		header = append(header, "lifecycle="+typed.Lifecycle)
	}
	fmt.Println(strings.Join(header, " "))
	for _, warning := range typed.Warnings {
		fmt.Printf("warning: %s\n", sign.RedactDefault(warning))
	}
	if typed.Plan != nil {
		printRestorePlanText(typed.Plan)
	}
	if typed.Error != "" {
		fmt.Printf("error: %s\n", sign.RedactDefault(typed.Error))
	}
}

func printRestorePlanText(plan *restore.RestorePlan) {
	fmt.Printf("plan: source_run_id=%s profile=%s\n", plan.SourceRunID, plan.Profile)
	for _, mapping := range plan.Mapping {
		fields := []string{"mapping: " + mapping.Source + " -> " + mapping.Target, "host=" + mapping.Host, "type=" + mapping.Type}
		if mapping.SnapshotID != "" {
			fields = append(fields, "snapshot="+mapping.SnapshotID)
		}
		if mapping.MediaKind != "" {
			fields = append(fields, "media="+mapping.MediaKind)
		}
		fmt.Printf("  %s\n", strings.Join(fields, " "))
	}
	if len(plan.UnmatchedSource) > 0 {
		fmt.Printf("  unmatched_source: %s\n", strings.Join(plan.UnmatchedSource, ", "))
	}
	if len(plan.UnmatchedTarget) > 0 {
		fmt.Printf("  unmatched_target: %s\n", strings.Join(plan.UnmatchedTarget, ", "))
	}
	if plan.UnmatchedTargetsBehavior != "" {
		fmt.Printf("  unmatched_targets_behavior: %s\n", plan.UnmatchedTargetsBehavior)
	}
	for _, preflight := range plan.Preflight {
		printRestorePreflightText(preflight)
	}
}

func printRestorePreflightText(preflight restore.PreflightSummary) {
	fields := []string{
		"component=" + preflight.Component, "host=" + preflight.Host,
		"type=" + preflight.Type, fmt.Sprintf("ok=%v", preflight.OK),
	}
	if preflight.SnapshotSize > 0 {
		fields = append(fields, "size="+formatBytes(preflight.SnapshotSize))
	}
	if preflight.Detail != "" {
		fields = append(fields, "detail="+sign.RedactDefault(preflight.Detail))
	}
	if preflight.Error != "" {
		fields = append(fields, "error="+sign.RedactDefault(preflight.Error))
	}
	fmt.Printf("  preflight: %s\n", strings.Join(fields, " "))
}

func formatBytes(size int64) string {
	const unit = 1024
	switch {
	case size >= unit*unit*unit:
		return fmt.Sprintf("%.1fGiB", float64(size)/(unit*unit*unit))
	case size >= unit*unit:
		return fmt.Sprintf("%.1fMiB", float64(size)/(unit*unit))
	case size >= unit:
		return fmt.Sprintf("%.1fKiB", float64(size)/unit)
	default:
		return fmt.Sprintf("%dB", size)
	}
}

func printOfflineDrillText(typed *drill.OfflineDrillResult) {
	fmt.Printf("offline drill run=%s success=%v\n", typed.RunID, typed.Success)
	if typed.Plan != nil {
		printOfflineDrillPlanText(typed.Plan)
	}
	if typed.Error != "" {
		fmt.Printf("error: %s\n", sign.RedactDefault(typed.Error))
	}
}

func printOfflineDrillPlanText(plan *drill.OfflineDrillPlan) {
	fmt.Printf("plan: run_id=%s\n", plan.RunID)
	for _, component := range plan.Components {
		fmt.Printf("  component: name=%s type=%s snapshot=%s scratch=%s check=%s\n",
			component.Name, component.Type, component.SnapshotID, component.Scratch, component.Check)
	}
}

func printConfigValidateText(typed *configValidateResult) {
	status := "config valid"
	if !typed.Valid {
		status = "config invalid"
	}
	fmt.Printf("%s: project=%s env=%s config=%s\n", status, typed.Project, typed.Env, typed.ConfigPath)
	for _, check := range typed.Checks {
		fmt.Printf("  check: %s\n", check)
	}
	for _, issue := range typed.Issues {
		fmt.Printf("  issue: %s\n", sign.RedactDefault(issue))
	}
}

func printConfigGetText(typed *configGetResult) {
	if typed.Path == "" {
		if typed.Raw {
			data, err := json.MarshalIndent(typed.Config, "", "  ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "marshal config: %v\n", err)
				return
			}
			fmt.Println(string(redactJSONStrings(data)))
			return
		}
		fmt.Print(typed.CanonicalTOML)
		return
	}
	var value any
	if typed.Value != nil {
		value = *typed.Value
	}
	if typed.Raw || typed.Lines {
		printConfigRawValue(value, typed.Lines)
		return
	}
	switch typedValue := value.(type) {
	case string:
		fmt.Println(typedValue)
	case bool, int, int64, float64:
		fmt.Println(typedValue)
	default:
		data, err := json.MarshalIndent(typedValue, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal config value: %v\n", err)
			return
		}
		fmt.Println(string(redactJSONStrings(data)))
	}
}

func printConfigRawValue(value any, lines bool) {
	switch typedValue := value.(type) {
	case nil:
		fmt.Println("")
	case string:
		fmt.Println(typedValue)
	case bool, int, int64, float64:
		fmt.Println(typedValue)
	case []any:
		printConfigListValue(typedValue)
	case map[string]any:
		if lines {
			printConfigMapKeys(typedValue)
			return
		}
		printConfigJSONValue(typedValue)
	default:
		printConfigJSONValue(typedValue)
	}
}

func printConfigListValue(items []any) {
	for _, item := range items {
		if text, ok := item.(string); ok {
			fmt.Println(text)
			continue
		}
		printConfigJSONValue(item)
	}
}

func printConfigMapKeys(values map[string]any) {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		fmt.Println(key)
	}
}

func printConfigJSONValue(value any) {
	data, err := json.Marshal(value)
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal config value: %v\n", err)
		return
	}
	fmt.Println(string(redactJSONStrings(data)))
}

func printKeygenText(typed *keygenResult) {
	fmt.Printf("public_key: %s\n", typed.PublicKey)
	if typed.PrivateKeyFile != "" {
		fmt.Printf("private_key_file: %s\n", typed.PrivateKeyFile)
	}
	if typed.PrivateKey != "" {
		fmt.Printf("private_key: %s\n", typed.PrivateKey)
	}
}

func printScaffoldText(typed *scaffoldResult) {
	fmt.Printf("scaffold: project=%s env=%s dir=%s\n", typed.Project, typed.Env, typed.Dir)
	for _, path := range typed.Files {
		fmt.Printf("  created: %s\n", path)
	}
	if typed.PublicKey != "" {
		fmt.Printf("public_key: %s\n", typed.PublicKey)
	}
	if typed.LiveTargetOverlayPath != "" {
		fmt.Printf("live_target_overlay: %s\n", typed.LiveTargetOverlayPath)
	}
	for _, warning := range typed.Warnings {
		fmt.Printf("warning: %s\n", warning)
	}
	fmt.Println("next steps:")
	for _, step := range typed.NextSteps {
		fmt.Printf("  - %s\n", step)
	}
}

func printBackupListText(typed *backupListResult) {
	writer := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "RUN_ID\tSTATUS\tVALID\tCOMPONENTS\tSTARTED\tFINISHED\tDETAIL")
	for _, run := range typed.Runs {
		fmt.Fprintf(writer, "%s\t%s\t%v\t%d\t%s\t%s\t%s\n",
			run.RunID, run.Status, run.Valid, run.ComponentCount, run.StartedAt, run.FinishedAt, backupListDetail(run))
	}
	_ = writer.Flush()
}

func backupListDetail(run operator.BackupListEntry) string {
	parts := []string{}
	if run.Tombstoned {
		parts = append(parts, "tombstoned")
	}
	if run.Reason != "" {
		parts = append(parts, "reason="+run.Reason)
	}
	if run.Error != "" {
		parts = append(parts, "error="+run.Error)
	}
	return sign.RedactDefault(strings.Join(parts, " "))
}

func printPruneText(typed *backup.PruneResult) {
	if typed.Plan != nil {
		fmt.Printf("prune plan: keep=%d prune_committed=%d prune_failed=%d retained_ineligible=%d orphans=%d\n",
			len(typed.Plan.KeepCommitted), len(typed.Plan.PruneCommitted), len(typed.Plan.PruneFailed), len(typed.Plan.RetainedIneligible), len(typed.Plan.OrphanSnapshots))
	}
	if typed.State != nil {
		fmt.Printf("prune state: status=%s\n", typed.State.Status)
	}
}

func printRepoRotateKeyText(typed *operator.RepoRotateKeyResult) {
	fmt.Printf("repo rotate-key %s: key_id=%s added=%v\n", typed.Role, valueOrNone(typed.KeyID), typed.Added)
	if len(typed.PreviousKeyIDs) > 0 {
		fmt.Printf("  previous_key_ids: %s\n", strings.Join(typed.PreviousKeyIDs, ", "))
	}
	if len(typed.RemovedKeyIDs) > 0 {
		fmt.Printf("  removed_key_ids: %s\n", strings.Join(typed.RemovedKeyIDs, ", "))
	}
	if typed.Sync != nil {
		fmt.Printf("  sync: %s %s/%s hosts=%d\n", typed.Sync.Mode, typed.Sync.Project, typed.Sync.Env, len(typed.Sync.Hosts))
	}
}

func printVerifyText(typed *backup.VerifyResult) {
	fmt.Printf("verify: records=%v repository=%v snapshots=%v checked_runs=%d checked_snapshots=%d\n",
		typed.RecordsOK, typed.RepositoryOK, typed.SnapshotsOK, typed.CheckedRuns, typed.CheckedSnapshots)
	for _, errText := range typed.Errors {
		fmt.Printf("  error: %s\n", sign.RedactDefault(errText))
	}
}

func valueOrNone(value string) string {
	if strings.TrimSpace(value) == "" {
		return "unknown"
	}
	return value
}

func printRecoveryPlanText(plan *config.RecoveryPlan) {
	fmt.Printf("compose_files: %s\n", strings.Join(plan.ComposeFiles, ", "))
	fmt.Printf("phase1_services: %s\n", strings.Join(plan.Phase1Services, ", "))
	for _, volume := range plan.Volumes {
		fmt.Printf("volume: name=%s machine=%s\n", volume.Name, volume.Machine)
	}
	for _, dir := range plan.PathDirs {
		line := fmt.Sprintf("path_dir: machine=%s ssh=%s path=%s", dir.Machine, dir.SSH, dir.Path)
		if dir.Owner != "" {
			line += " owner=" + dir.Owner
		}
		if dir.Mode != "" {
			line += " mode=" + dir.Mode
		}
		fmt.Println(line)
	}
}

func printStatusText(typed *operator.StatusResult) {
	latest := "none"
	if typed.LatestCommitted != nil {
		latest = typed.LatestCommitted.RunID
	}
	overdue := "none"
	if len(typed.DrillOverdue) > 0 {
		overdue = strings.Join(typed.DrillOverdue, ",")
	}
	fmt.Printf("summary: latest_run=%s age=%s next_timer=%s drill_overdue=%s\n",
		latest, valueOrNone(typed.LatestRunAge), valueOrNone(typed.NextTimer), overdue)
	if typed.LatestCommitted != nil {
		fmt.Printf("latest committed run: %s eligible=%v\n", typed.LatestCommitted.RunID, typed.LatestCommittedEligible)
	} else {
		fmt.Println("latest committed run: none")
	}
	printStatusDrill("offline drill", typed.OfflineDrill)
	printStatusDrill("live drill", typed.LiveDrill)
	if typed.PendingDrill != nil {
		fmt.Printf("pending drill: live_context=%s timestamp=%s success=%v\n",
			typed.PendingDrill.LiveContext, typed.PendingDrill.Timestamp, typed.PendingDrill.Result.Success)
	} else {
		fmt.Println("pending drill: none")
	}
	if typed.Lease != nil {
		fmt.Printf("lease: owner=%s run=%s expires=%s expired=%v\n", typed.Lease.Owner, typed.Lease.RunID, typed.Lease.ExpiresAt, typed.LeaseExpired)
	} else {
		fmt.Println("lease: none")
	}
	if typed.QuiesceState != nil {
		fields := []string{"phase=" + typed.QuiesceState.Phase, fmt.Sprintf("mutated=%v", typed.QuiesceState.Mutated)}
		if typed.QuiesceState.Operation != "" {
			fields = append(fields, "operation="+typed.QuiesceState.Operation)
		}
		fmt.Printf("quiesce state: %s\n", strings.Join(fields, " "))
	} else {
		fmt.Println("quiesce state: none")
	}
	if typed.Prune != nil {
		fields := []string{"status=" + typed.Prune.Status, fmt.Sprintf("exit_code=%d", typed.Prune.ExitCode)}
		if typed.Prune.Error != "" {
			fields = append(fields, "error="+sign.RedactDefault(typed.Prune.Error))
		}
		fmt.Printf("prune: %s\n", strings.Join(fields, " "))
	} else {
		fmt.Println("prune: none")
	}
	if typed.LiveQuiesceState != nil {
		fields := []string{"phase=" + string(typed.LiveQuiesceState.Phase), fmt.Sprintf("mutated=%v", typed.LiveQuiesceState.Mutated)}
		if typed.LiveQuiesceState.Operation != "" {
			fields = append(fields, "operation="+string(typed.LiveQuiesceState.Operation))
		}
		fmt.Printf("live quiesce state: %s\n", strings.Join(fields, " "))
	}
	for _, warning := range typed.Warnings {
		fmt.Printf("warning: %s\n", sign.RedactDefault(warning))
	}
}

func printStatusDrill(label string, marker *s3store.DrillMarker) {
	if marker == nil {
		fmt.Printf("%s: none\n", label)
		return
	}
	fields := []string{}
	if marker.Result != "" {
		fields = append(fields, "result="+marker.Result)
	}
	if marker.RunID != "" {
		fields = append(fields, "run="+marker.RunID)
	}
	if marker.Timestamp != "" {
		fields = append(fields, "timestamp="+marker.Timestamp)
	}
	if marker.LastSuccess != nil && marker.LastSuccess.Timestamp != "" {
		fields = append(fields, "last_success="+marker.LastSuccess.Timestamp)
	}
	if marker.Error != "" {
		fields = append(fields, "error="+sign.RedactDefault(marker.Error))
	}
	fmt.Printf("%s: %s\n", label, strings.Join(fields, " "))
}

func printText(command string, data any) {
	switch typed := data.(type) {
	case *provision.ReconcileResult:
		printReconcileText(typed)
	case *doctor.DoctorResult:
		printDoctorText(typed)
	case *backup.BackupResult:
		printBackupText(typed)
	case *restore.RestoreResult:
		printRestoreText(typed)
	case *restore.ExtractResult:
		printExtractText(typed)
	case *drill.OfflineDrillResult:
		printOfflineDrillText(typed)
	case *backup.PruneResult:
		printPruneText(typed)
	case *operator.RepoRotateKeyResult:
		printRepoRotateKeyText(typed)
	case *backup.VerifyResult:
		printVerifyText(typed)
	case *operator.StatusResult:
		printStatusText(typed)
	case *configValidateResult:
		printConfigValidateText(typed)
	case *configGetResult:
		printConfigGetText(typed)
	case *iamPolicyResult:
		fmt.Println(string(typed.Policy))
	case *keygenResult:
		printKeygenText(typed)
	case *scaffoldResult:
		printScaffoldText(typed)
	case *config.RecoveryPlan:
		printRecoveryPlanText(typed)
	case *backupListResult:
		printBackupListText(typed)
	default:
		printJSON(data)
	}
}
