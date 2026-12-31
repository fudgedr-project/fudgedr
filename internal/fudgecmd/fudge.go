package fudgecmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func splitFlag(arg string) (string, string, bool, error) {
	if !strings.HasPrefix(arg, "--") {
		return "", "", false, fmt.Errorf("unexpected argument %q", arg)
	}
	name := strings.TrimPrefix(arg, "--")
	if equals := strings.IndexByte(name, '='); equals >= 0 {
		return name[:equals], name[equals+1:], true, nil
	}
	return name, "", false, nil
}

func appendBoolFlag(values map[string][]string, name, value string, hasValue bool) error {
	if !hasValue {
		values[name] = append(values[name], "true")
		return nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fmt.Errorf("invalid boolean value %q for --%s", value, name)
	}
	if parsed {
		values[name] = append(values[name], "true")
	}
	return nil
}

// ParseFlags parses --flag value and --flag=value arguments, collecting repeated --map.
func ParseFlags(args []string, boolFlags map[string]bool, valueFlags map[string]bool) (map[string][]string, error) {
	values := map[string][]string{}
	for index := 0; index < len(args); index++ {
		name, value, hasValue, err := splitFlag(args[index])
		if err != nil {
			return nil, err
		}
		if boolFlags[name] {
			if err := appendBoolFlag(values, name, value, hasValue); err != nil {
				return nil, err
			}
			continue
		}
		if valueFlags[name] {
			if !hasValue {
				if index+1 >= len(args) {
					return nil, fmt.Errorf("missing value for --%s", name)
				}
				index++
				value = args[index]
			}
			values[name] = append(values[name], value)
			continue
		}
		return nil, fmt.Errorf("unknown flag --%s", name)
	}
	return values, nil
}

func firstValue(values map[string][]string, name string) string {
	if entries := values[name]; len(entries) > 0 {
		return entries[len(entries)-1]
	}
	return ""
}

func hasFlag(values map[string][]string, name string) bool {
	return len(values[name]) > 0
}

func parseMapFlags(values map[string][]string) (map[string]string, error) {
	result := map[string]string{}
	for _, entry := range values["map"] {
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return nil, fmt.Errorf("invalid --map %q (want old=new)", entry)
		}
		result[parts[0]] = parts[1]
	}
	return result, nil
}

func emitJSON(stdout io.Writer, value any) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal output: %v\n", err)
		return
	}
	fmt.Fprintln(stdout, string(redactJSONStrings(data)))
}

func writeResultFile(path string, value any) error {
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	temp := path + ".tmp"
	content := redactJSONStrings(data)
	if err := os.WriteFile(temp, append(append([]byte(nil), content...), '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(temp, path)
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

// Main runs the fudge host binary and returns the process exit code.
func Main(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fudge [--version] <subcommand> [flags]")
		return 2
	}
	if code, handled := handleFudgeMeta(args[0]); handled {
		return code
	}
	if args[0] == "peer-dispatch" {
		return peerDispatchMain(args)
	}
	globalValues, subcommand, subArgs, err := extractGlobals(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, sign.RedactDefault(err.Error()))
		return 2
	}
	if helpRequested(subArgs) {
		fmt.Print(fudgeHelp(subcommand))
		return 0
	}
	configPath := firstValue(globalValues, "config")
	envName := firstValue(globalValues, "env")
	envFile := firstValue(globalValues, "env-file")
	readOnly := hasFlag(globalValues, "read-only")
	if subcommand != "cleanup-quiesce" && subcommand != "version" && (configPath == "" || envName == "") {
		fmt.Fprintln(os.Stderr, "fudge requires --config and --env")
		return 2
	}
	ctx, cancel := signalContext()
	defer cancel()
	code, err := dispatch(ctx, subcommand, subArgs, configPath, envName, envFile, readOnly)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fudge %s: %s\n", subcommand, sign.RedactDefault(err.Error()))
		if code == 0 {
			code = 1
		}
	}
	return code
}

func handleFudgeMeta(arg string) (int, bool) {
	switch arg {
	case "--version", "version":
		fmt.Printf("fudge %s\n", core.Version)
		return 0, true
	case "--help", "-h", "help":
		fmt.Print(fudgeHelp(""))
		return 0, true
	default:
		return 0, false
	}
}

func peerDispatchMain(args []string) int {
	if len(args) < 1 || args[0] != "peer-dispatch" {
		fmt.Fprintln(os.Stderr, "fudge peer-dispatch requires --allowed-dir and --allowed-env")
		return 2
	}
	values, err := ParseFlags(args[1:], map[string]bool{}, map[string]bool{"allowed-dir": true, "allowed-env": true})
	if err != nil {
		fmt.Fprintf(os.Stderr, "fudge peer-dispatch: %s\n", sign.RedactDefault(err.Error()))
		return 2
	}
	if len(values["allowed-dir"]) != 1 || len(values["allowed-env"]) != 1 {
		fmt.Fprintln(os.Stderr, "fudge peer-dispatch requires exactly one --allowed-dir and --allowed-env")
		return 2
	}
	ctx, cancel := signalContext()
	defer cancel()
	code, err := runPeerDispatch(ctx, firstValue(values, "allowed-dir"), firstValue(values, "allowed-env"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "fudge peer-dispatch: %s\n", sign.RedactDefault(err.Error()))
		if code == 0 {
			code = 1
		}
	}
	return code
}

func helpRequested(args []string) bool {
	for _, arg := range args {
		if arg == "--help" || arg == "-h" {
			return true
		}
	}
	return false
}

func fudgeHelp(subcommand string) string {
	if text, ok := fudgeHelpText[subcommand]; ok {
		return text
	}
	return "usage: fudge [--version] [--help] [--config <path>] [--env <env>] [--env-file <path>] [--read-only] [--json] <subcommand> [flags]\n\n" +
		"subcommands:\n" +
		"  backup, backup-peer, preflight-peer, restore-peer, cleanup-quiesce,\n" +
		"  restore, recover, prune, verify-repo, repo-probe, ensure-repo,\n" +
		"  repo-key-add, repo-key-remove,\n" +
		"  offline-drill, live-drill, peer-dispatch\n\n" +
		"Run 'fudge <subcommand> --help' for subcommand usage.\n"
}

var fudgeHelpText = map[string]string{
	"backup":               "usage: fudge --config <path> --env <env> --env-file <path> backup [--dry-run] [--run-id <id>] [--result-file <path>] [--json]\n",
	"backup-peer":          "usage: fudge --config <path> --env <env> --env-file <path> --json backup-peer --protocol-version <n> --run-id <id> [--machine <name>] [--lease-owner <o> --lease-run-id <r> --lease-etag <etag> --lease-expires-at <t>] [--deadline <t>]\n",
	"preflight-peer":       "usage: fudge --config <path> --env <env> --env-file <path> --read-only --json preflight-peer [--protocol-version <n>] < request.json\n",
	"restore-peer":         "usage: fudge --config <path> --env <env> --env-file <path> --read-only --json restore-peer [--protocol-version <n>] < request.json\n",
	"cleanup-safety-peer":  "usage: fudge --config <path> --env <env> --env-file <path> --read-only --json cleanup-safety-peer [--protocol-version <n>] < request.json\n",
	"cleanup-scratch-peer": "usage: fudge --config <path> --env <env> --env-file <path> --json cleanup-scratch-peer [--protocol-version <n>] < request.json\n",
	"cleanup-quiesce":      "usage: fudge cleanup-quiesce [--request-file <path>] < request.json\n",
	"restore":              "usage: fudge --config <path> --env <env> --env-file <path> restore [--run <id>] [--map old=new] [--allow-unbacked] [--allow-major-version-upgrade] [--dry-run] [--json]\n",
	"recover":              "usage: fudge --config <path> --env <env> --env-file <path> recover [--run <id>] [--map old=new] [--allow-unbacked] [--allow-major-version-upgrade] [--dry-run] [--skip-preflight] [--json]\n",
	"prune":                "usage: fudge --config <path> --env <env> --env-file <path> prune [--dry-run] [--json]\n",
	"verify-repo":          "usage: fudge --config <path> --env <env> --env-file <path> verify-repo [--source-project <p>] [--source-env <e>] [--json]\n",
	"repo-probe":           "usage: fudge --config <path> --env <env> --env-file <path> repo-probe [--source-project <p>] [--source-env <e>] [--json]\n",
	"repo-key-add":         "usage: fudge --config <path> --env <env> --env-file <path> repo-key-add --role <peer|drill|live-target|coordinator> [--dry-run] [--json] < request.json\n",
	"repo-key-remove":      "usage: fudge --config <path> --env <env> --env-file <path> repo-key-remove --role <peer|drill|live-target|coordinator> [--key-id <id>]... [--json]\n",
	"ensure-repo":          "usage: fudge --config <path> --env <env> --env-file <path> ensure-repo [--source-project <p>] [--source-env <e>] [--json]\n",
	"offline-drill":        "usage: fudge --config <path> --env <env> --env-file <path> offline-drill [--run <id>] [--dry-run] [--json]\n",
	"live-drill":           "usage: fudge --config <path> --env <env> --env-file <path> --read-only --json live-drill [--source-project <p>] [--source-env <e>] [--production-context <ctx>] [--live-context <ctx>] [--run <id>] [--map old=new] [--allow-unbacked] [--dry-run]\n",
	"peer-dispatch":        "usage: fudge peer-dispatch --allowed-dir <path> --allowed-env <env>\n\nInvoked only by sshd via a forced command; dispatches the validated SSH_ORIGINAL_COMMAND peer subcommand within the allowed scope.\n",
}

func extractGlobals(args []string) (map[string][]string, string, []string, error) {
	globalValues := map[string][]string{}
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if !strings.HasPrefix(arg, "--") {
			return globalValues, arg, args[index+1:], nil
		}
		name, value, hasValue := splitFlagName(arg)
		nextIndex, err := handleGlobalFlag(args, index, name, value, hasValue, globalValues)
		if err != nil {
			return nil, "", nil, err
		}
		if nextIndex < 0 {
			return nil, "", nil, fmt.Errorf("unknown global flag --%s", name)
		}
		index = nextIndex
	}
	return globalValues, "", nil, nil
}

func splitFlagName(arg string) (string, string, bool) {
	name := strings.TrimPrefix(arg, "--")
	if equals := strings.IndexByte(name, '='); equals >= 0 {
		return name[:equals], name[equals+1:], true
	}
	return name, "", false
}

func handleGlobalFlag(args []string, index int, name, value string, hasValue bool, globalValues map[string][]string) (int, error) {
	switch name {
	case "config", "env", "env-file":
		if !hasValue {
			if index+1 >= len(args) {
				return index, fmt.Errorf("missing value for --%s", name)
			}
			index++
			value = args[index]
		}
		globalValues[name] = append(globalValues[name], value)
		return index, nil
	case "json", "read-only":
		parsed := true
		if hasValue {
			var err error
			parsed, err = strconv.ParseBool(value)
			if err != nil {
				return index, fmt.Errorf("invalid boolean value %q for --%s", value, name)
			}
		}
		if parsed {
			globalValues[name] = append(globalValues[name], "true")
		}
		return index, nil
	default:
		return -1, nil
	}
}

func dispatch(ctx context.Context, subcommand string, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	switch subcommand {
	case "version":
		fmt.Printf("fudge %s\n", core.Version)
		return 0, nil
	case "backup":
		return runBackup(ctx, args, configPath, envName, envFile, readOnly)
	case "backup-peer":
		return runBackupPeer(ctx, args, configPath, envName, envFile, readOnly)
	case "preflight-peer":
		return runPreflightPeer(ctx, args, configPath, envName, envFile, readOnly)
	case "restore-peer":
		return runRestorePeer(ctx, args, configPath, envName, envFile, readOnly)
	case "cleanup-safety-peer":
		return runCleanupSafetyPeer(ctx, args, configPath, envName, envFile, readOnly)
	case "restore":
		return runRestore(ctx, args, configPath, envName, envFile, config.ProfileRestore, readOnly)
	case "recover":
		return runRestore(ctx, args, configPath, envName, envFile, config.ProfileRecover, readOnly)
	case "prune":
		return runPrune(ctx, args, configPath, envName, envFile, readOnly)
	case "verify-repo":
		return runVerifyRepo(ctx, args, configPath, envName, envFile, readOnly)
	case "repo-probe":
		return runRepoProbe(ctx, args, configPath, envName, envFile, false, readOnly)
	case "repo-key-add":
		return runRepoKeyAdd(ctx, args, configPath, envName, envFile, readOnly)
	case "repo-key-remove":
		return runRepoKeyRemove(ctx, args, configPath, envName, envFile, readOnly)
	case "ensure-repo":
		return runRepoProbe(ctx, args, configPath, envName, envFile, true, readOnly)
	case "offline-drill":
		return runOfflineDrill(ctx, args, configPath, envName, envFile, readOnly)
	case "live-drill":
		return runLiveDrill(ctx, args, configPath, envName, envFile, readOnly)
	case "cleanup-quiesce":
		return runCleanup(ctx, args)
	case "cleanup-scratch-peer":
		return runCleanupScratchPeer(ctx, args, configPath, envName, envFile)
	default:
		return 2, fmt.Errorf("unknown subcommand %q", subcommand)
	}
}

func newRuntime(ctx context.Context, configPath, envName, envFile string, opts core.HostRuntimeOptions) (*core.Runtime, error) {
	opts.ConfigPath = configPath
	opts.EnvName = envName
	opts.EnvFile = envFile
	return core.NewHostRuntime(ctx, opts)
}

func runBackup(ctx context.Context, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	values, err := ParseFlags(args, map[string]bool{"dry-run": true}, map[string]bool{"run-id": true, "result-file": true})
	if err != nil {
		return 2, err
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{ResticReadOnly: readOnly})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	result, err := backup.RunBackup(ctx, rt, backup.BackupOptions{DryRun: hasFlag(values, "dry-run"), RunID: firstValue(values, "run-id")})
	if result != nil {
		emitJSON(os.Stdout, result)
		if writeErr := writeResultFile(firstValue(values, "result-file"), result); writeErr != nil && err == nil {
			err = writeErr
		}
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

func runBackupPeer(ctx context.Context, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	values, err := parsePeerHandlerFlags(args, map[string]bool{}, map[string]bool{
		"run-id": true, "machine": true, "lease-owner": true, "lease-run-id": true,
		"lease-etag": true, "lease-generation": true, "lease-expires-at": true, "deadline": true,
		"protocol-version": true,
	})
	if err != nil {
		return 2, err
	}
	if err := buildinfo.ValidateProtocolFlagValues(values["protocol-version"]); err != nil {
		return 2, err
	}
	runID := firstValue(values, "run-id")
	if runID == "" {
		return 2, fmt.Errorf("backup-peer requires --run-id")
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{ResticReadOnly: readOnly})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	generation, err := parseLeaseGeneration(firstValue(values, "lease-generation"))
	if err != nil {
		return 2, err
	}
	lease := core.PeerLease{
		Owner: firstValue(values, "lease-owner"), RunID: firstValue(values, "lease-run-id"),
		ETag: firstValue(values, "lease-etag"), Generation: generation,
		ExpiresAt: firstValue(values, "lease-expires-at"),
		Deadline:  firstValue(values, "deadline"),
	}
	response, runErr := backup.RunBackupPeer(ctx, rt, runID, firstValue(values, "machine"), lease)
	if response != nil {
		emitJSON(os.Stdout, response)
	}
	if runErr != nil {
		return 1, runErr
	}
	return 0, nil
}

func readStdin() ([]byte, error) {
	return io.ReadAll(os.Stdin)
}

func readJSONPayloadStdin() ([]byte, error) {
	return readSingleJSONPayload(os.Stdin)
}

func readSingleJSONPayload(reader io.Reader) ([]byte, error) {
	buffered := bufio.NewReader(reader)
	var payload json.RawMessage
	if err := json.NewDecoder(buffered).Decode(&payload); err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("JSON request is empty")
	}
	return []byte(payload), nil
}

func runPreflightPeer(ctx context.Context, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	values, err := parsePeerHandlerFlags(args, map[string]bool{}, map[string]bool{"protocol-version": true})
	if err != nil {
		return 2, err
	}
	if err := buildinfo.ValidateOptionalProtocolFlagValues(values["protocol-version"]); err != nil {
		return 2, err
	}
	stdin, err := readJSONPayloadStdin()
	if err != nil {
		return 1, err
	}
	return runPreflightPeerPayload(ctx, configPath, envName, envFile, readOnly, stdin)
}

func runPreflightPeerPayload(ctx context.Context, configPath, envName, envFile string, readOnly bool, payload []byte) (int, error) {
	if err := validatePeerJSONPayload(payload); err != nil {
		if errors.Is(err, buildinfo.ErrProtocolVersion) {
			emitJSON(os.Stdout, &restore.PeerPreflightResponse{ProtocolVersion: buildinfo.ProtocolVersion, Error: err.Error()})
			return 2, err
		}
		return 1, err
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{ResticReadOnly: readOnly})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	response, runErr := restore.RunPreflightPeer(ctx, rt, payload)
	if response != nil {
		emitJSON(os.Stdout, response)
	}
	if runErr != nil {
		if errors.Is(runErr, buildinfo.ErrProtocolVersion) {
			return 2, runErr
		}
		return 1, runErr
	}
	return 0, nil
}

func parseLeaseGeneration(value string) (int64, error) {
	if strings.TrimSpace(value) == "" {
		return 0, nil
	}
	generation, err := strconv.ParseInt(value, 10, 64)
	if err != nil || generation < 0 {
		return 0, fmt.Errorf("invalid --lease-generation %q", value)
	}
	return generation, nil
}

func runCleanupSafetyPeer(ctx context.Context, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	values, err := parsePeerHandlerFlags(args, map[string]bool{}, map[string]bool{"protocol-version": true})
	if err != nil {
		return 2, err
	}
	if err := buildinfo.ValidateOptionalProtocolFlagValues(values["protocol-version"]); err != nil {
		return 2, err
	}
	stdin, err := readJSONPayloadStdin()
	if err != nil {
		return 1, err
	}
	return runCleanupSafetyPeerPayload(ctx, configPath, envName, envFile, readOnly, stdin)
}

func runCleanupSafetyPeerPayload(ctx context.Context, configPath, envName, envFile string, readOnly bool, payload []byte) (int, error) {
	if err := validatePeerJSONPayload(payload); err != nil {
		if errors.Is(err, buildinfo.ErrProtocolVersion) {
			emitJSON(os.Stdout, &restore.PeerSafetyCleanupResponse{ProtocolVersion: buildinfo.ProtocolVersion, Error: err.Error()})
			return 2, err
		}
		return 1, err
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{ResticReadOnly: readOnly})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	response, runErr := restore.RunSafetyCleanupPeer(ctx, rt, payload)
	if response != nil {
		emitJSON(os.Stdout, response)
	}
	if runErr != nil {
		if errors.Is(runErr, buildinfo.ErrProtocolVersion) {
			return 2, runErr
		}
		return 1, runErr
	}
	return 0, nil
}

func runRestorePeer(ctx context.Context, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	values, err := parsePeerHandlerFlags(args, map[string]bool{}, map[string]bool{"protocol-version": true})
	if err != nil {
		return 2, err
	}
	if err := buildinfo.ValidateOptionalProtocolFlagValues(values["protocol-version"]); err != nil {
		return 2, err
	}
	stdin, err := readJSONPayloadStdin()
	if err != nil {
		return 1, err
	}
	return runRestorePeerPayload(ctx, configPath, envName, envFile, readOnly, stdin)
}

func runRestorePeerPayload(ctx context.Context, configPath, envName, envFile string, readOnly bool, payload []byte) (int, error) {
	if err := validatePeerJSONPayload(payload); err != nil {
		if errors.Is(err, buildinfo.ErrProtocolVersion) {
			emitJSON(os.Stdout, &restore.PeerRestoreResponse{ProtocolVersion: buildinfo.ProtocolVersion, Error: err.Error()})
			return 2, err
		}
		return 1, err
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{ResticReadOnly: readOnly})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	response, runErr := restore.RunRestorePeer(ctx, rt, payload)
	if response != nil {
		emitJSON(os.Stdout, response)
	}
	if runErr != nil {
		if errors.Is(runErr, buildinfo.ErrProtocolVersion) {
			return 2, runErr
		}
		return 1, runErr
	}
	return 0, nil
}

func parseRestoreCommand(args []string, profile string) (restore.RestoreOptions, error) {
	values, err := ParseFlags(args,
		map[string]bool{"dry-run": true, "allow-unbacked": true, "allow-major-version-upgrade": true, "skip-preflight": true},
		map[string]bool{"run": true, "map": true, "component": true})
	if err != nil {
		return restore.RestoreOptions{}, err
	}
	if hasFlag(values, "skip-preflight") && (profile != config.ProfileRecover || !hasFlag(values, "dry-run")) {
		return restore.RestoreOptions{}, fmt.Errorf("--skip-preflight is only valid with recover --dry-run")
	}
	mapping, err := parseMapFlags(values)
	if err != nil {
		return restore.RestoreOptions{}, err
	}
	components, err := parseComponentFlags(values["component"])
	if err != nil {
		return restore.RestoreOptions{}, err
	}
	return restore.RestoreOptions{
		RunID: firstValue(values, "run"), Map: mapping,
		AllowUnbacked:            hasFlag(values, "allow-unbacked"),
		AllowMajorVersionUpgrade: hasFlag(values, "allow-major-version-upgrade"),
		DryRun:                   hasFlag(values, "dry-run"),
		SkipPreflight:            hasFlag(values, "skip-preflight"),
		Components:               components, Profile: profile,
	}, nil
}

func runRestore(ctx context.Context, args []string, configPath, envName, envFile, profile string, readOnly bool) (int, error) {
	options, err := parseRestoreCommand(args, profile)
	if err != nil {
		return 2, err
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{ResticReadOnly: readOnly})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	result, runErr := restore.RunRestore(ctx, rt, options)
	if result != nil {
		emitJSON(os.Stdout, result)
	}
	if runErr != nil {
		return 1, runErr
	}
	return 0, nil
}

func runPrune(ctx context.Context, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	values, err := ParseFlags(args, map[string]bool{"dry-run": true}, map[string]bool{})
	if err != nil {
		return 2, err
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{ResticReadOnly: readOnly})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	result, runErr := backup.RunPrune(ctx, rt, backup.PruneOptions{DryRun: hasFlag(values, "dry-run")})
	if result != nil {
		emitJSON(os.Stdout, result)
	}
	if runErr != nil {
		return 1, runErr
	}
	return 0, nil
}

const repoKeyStdinLimit = 64 << 10

func readBoundedStdin(limit int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("stdin exceeds %d byte limit", limit)
	}
	return data, nil
}

func runRepoKeyAdd(ctx context.Context, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	values, err := ParseFlags(args, map[string]bool{"dry-run": true}, map[string]bool{"role": true})
	if err != nil {
		return 2, err
	}
	payload, err := readBoundedStdin(repoKeyStdinLimit)
	if err != nil {
		return 1, err
	}
	var request struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(payload, &request); err != nil {
		return 2, fmt.Errorf("decode repo-key-add request: %w", err)
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{ResticReadOnly: readOnly})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	result, runErr := operator.RunRepoKeyAdd(ctx, rt, operator.RepoKeyAddOptions{
		Role: firstValue(values, "role"), Password: request.Password, DryRun: hasFlag(values, "dry-run"),
	})
	if result != nil {
		emitJSON(os.Stdout, result)
	}
	if runErr != nil {
		return 1, runErr
	}
	return 0, nil
}

func runRepoKeyRemove(ctx context.Context, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	values, err := ParseFlags(args, map[string]bool{}, map[string]bool{"role": true, "key-id": true})
	if err != nil {
		return 2, err
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{ResticReadOnly: readOnly})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	result, runErr := operator.RunRepoKeyRemove(ctx, rt, operator.RepoKeyRemoveOptions{
		Role: firstValue(values, "role"), KeyIDs: values["key-id"],
	})
	if result != nil {
		emitJSON(os.Stdout, result)
	}
	if runErr != nil {
		return 1, runErr
	}
	return 0, nil
}

func runVerifyRepo(ctx context.Context, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	values, err := ParseFlags(args, map[string]bool{}, map[string]bool{"source-project": true, "source-env": true})
	if err != nil {
		return 2, err
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{
		ResticReadOnly: true,
		SourceProject:  firstValue(values, "source-project"),
		SourceEnv:      firstValue(values, "source-env"),
	})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	result, runErr := backup.RunVerifyRepo(ctx, rt)
	if result != nil {
		emitJSON(os.Stdout, result)
	}
	if runErr != nil {
		return 1, runErr
	}
	if result != nil && (!result.RecordsOK || !result.RepositoryOK || !result.SnapshotsOK) {
		return 1, fmt.Errorf("verification failed")
	}
	return 0, nil
}

func runRepoProbe(ctx context.Context, args []string, configPath, envName, envFile string, ensure bool, readOnly bool) (int, error) {
	values, err := ParseFlags(args, map[string]bool{}, map[string]bool{"source-project": true, "source-env": true})
	if err != nil {
		return 2, err
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{
		NoUncloud: true, ResticReadOnly: !ensure,
		SourceProject: firstValue(values, "source-project"),
		SourceEnv:     firstValue(values, "source-env"),
	})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	result, runErr := core.RunRepoProbe(ctx, rt, ensure)
	if result != nil {
		emitJSON(os.Stdout, result)
	}
	if runErr != nil {
		return 1, runErr
	}
	if !ensure && result != nil && !result.Exists {
		return 1, fmt.Errorf("restic repository does not exist")
	}
	return 0, nil
}

func runOfflineDrill(ctx context.Context, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	values, err := ParseFlags(args, map[string]bool{"dry-run": true}, map[string]bool{"run": true})
	if err != nil {
		return 2, err
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{ResticReadOnly: true, NoUncloud: true})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	result, runErr := drill.RunOfflineDrill(ctx, rt, drill.OfflineDrillOptions{
		RunID: firstValue(values, "run"), DryRun: hasFlag(values, "dry-run"),
		ScratchRoot: os.Getenv("FUDGE_SCRATCH_ROOT"),
	})
	if result != nil {
		emitJSON(os.Stdout, result)
	}
	if runErr != nil {
		return 1, runErr
	}
	return 0, nil
}

func runLiveDrill(ctx context.Context, args []string, configPath, envName, envFile string, readOnly bool) (int, error) {
	values, err := ParseFlags(args,
		map[string]bool{"dry-run": true, "allow-unbacked": true},
		map[string]bool{"run": true, "map": true, "source-project": true, "source-env": true, "production-context": true, "live-context": true, "attempt-id": true,
			"production-s3-endpoint": true, "production-s3-bucket": true, "production-signing-public-key": true, "production-machines": true})
	if err != nil {
		return 2, err
	}
	mapping, err := parseMapFlags(values)
	if err != nil {
		return 2, err
	}
	rt, err := newRuntime(ctx, configPath, envName, envFile, core.HostRuntimeOptions{
		SourceProject: firstValue(values, "source-project"), SourceEnv: firstValue(values, "source-env"),
		ResticReadOnly: true, StrictSource: true,
	})
	if err != nil {
		return 2, err
	}
	defer rt.Close()
	result, runErr := drill.RunLiveDrillHost(ctx, rt, drill.LiveDrillHostOptions{
		SourceProject: firstValue(values, "source-project"), SourceEnv: firstValue(values, "source-env"),
		ProductionContext: firstValue(values, "production-context"), LiveContext: firstValue(values, "live-context"),
		ProductionS3Endpoint:       firstValue(values, "production-s3-endpoint"),
		ProductionS3Bucket:         firstValue(values, "production-s3-bucket"),
		ProductionSigningPublicKey: firstValue(values, "production-signing-public-key"),
		ProductionMachines:         splitCommaList(firstValue(values, "production-machines")),
		RunID:                      firstValue(values, "run"), AttemptID: firstValue(values, "attempt-id"), Map: mapping,
		AllowUnbacked: hasFlag(values, "allow-unbacked"), DryRun: hasFlag(values, "dry-run"),
	}, os.Stdin, os.Stdout)
	if result != nil {
		emitJSON(os.Stdout, result)
	}
	if runErr != nil {
		return 1, runErr
	}
	return 0, nil
}

func parseComponentFlags(values []string) ([]string, error) {
	seen := map[string]bool{}
	components := []string{}
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			name := strings.TrimSpace(part)
			if name == "" {
				return nil, fmt.Errorf("--component requires a non-empty component name")
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			components = append(components, name)
		}
	}
	return components, nil
}

func splitCommaList(value string) []string {
	parts := []string{}
	for _, part := range strings.Split(value, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	return parts
}

func validatePeerJSONPayload(payload []byte) error {
	return buildinfo.ValidatePeerPayloadProtocolVersion(payload)
}

func runCleanupScratchPeer(ctx context.Context, args []string, configPath, envName, envFile string) (int, error) {
	values, err := parsePeerHandlerFlags(args, map[string]bool{}, map[string]bool{"protocol-version": true})
	if err != nil {
		return 2, err
	}
	if err := buildinfo.ValidateOptionalProtocolFlagValues(values["protocol-version"]); err != nil {
		return 2, err
	}
	if configPath == "" || envName == "" || envFile == "" {
		return 2, fmt.Errorf("cleanup-scratch-peer requires --config, --env, and --env-file")
	}
	payload, err := readJSONPayloadStdin()
	if err != nil {
		return 1, err
	}
	if err := validatePeerJSONPayload(payload); err != nil {
		if errors.Is(err, buildinfo.ErrProtocolVersion) {
			return 2, err
		}
		return 1, err
	}
	var req core.CleanupRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return 1, fmt.Errorf("decode peer scratch cleanup request: %w", err)
	}
	req.ConfigPath = configPath
	req.EnvFile = envFile
	req.EnvName = envName
	req.Env = envName
	req.Project = ""
	payload, err = json.Marshal(req)
	if err != nil {
		return 1, err
	}
	if err := core.RunPeerScratchCleanup(ctx, payload, filepath.Dir(configPath), envName, configPath, envName, envFile); err != nil {
		if errors.Is(err, buildinfo.ErrProtocolVersion) {
			return 2, err
		}
		return 1, err
	}
	return 0, nil
}

func runCleanup(ctx context.Context, args []string) (int, error) {
	values, err := ParseFlags(args, map[string]bool{}, map[string]bool{"request-file": true})
	if err != nil {
		return 2, err
	}
	var payload []byte
	if path := firstValue(values, "request-file"); path != "" {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return 1, readErr
		}
		_ = os.Remove(path)
		payload = data
	} else {
		data, readErr := readStdin()
		if readErr != nil {
			return 1, readErr
		}
		payload = data
	}
	if err := core.RunCleanupCommand(ctx, payload); err != nil {
		return 1, err
	}
	return 0, nil
}
