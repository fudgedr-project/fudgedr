package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/config"
)

type globalOptions struct {
	ConfigPath        string
	EnvName           string
	EnvFile           string
	EnvFileSet        bool
	EnvFileFromEnv    bool
	EnvFromProcess    bool
	EnvFromProcessSet bool
	JSON              bool
}

func normalizeGlobalDefaults(globals *globalOptions) {
	if globals.EnvName == "" {
		globals.EnvName = os.Getenv("FUDGE_ENV")
	}
	if globals.ConfigPath == "" {
		globals.ConfigPath = "fudge.toml"
	}
	if !globals.EnvFileSet && globals.EnvFile == "" {
		if value := os.Getenv("FUDGE_ENV_FILE"); value != "" {
			globals.EnvFile = value
			globals.EnvFileFromEnv = true
		}
	}
	if !globals.EnvFromProcessSet && os.Getenv("FUDGE_SECRETS_FROM_ENV") == "1" {
		globals.EnvFromProcess = true
	}
	if globals.EnvFileFromEnv && !globals.EnvFileSet && globals.EnvFromProcess {
		globals.EnvFile = ""
		globals.EnvFileFromEnv = false
	}
}

func validateGlobalSecretOptions(globals globalOptions) error {
	if globals.EnvFileSet && strings.TrimSpace(globals.EnvFile) == "" {
		return fmt.Errorf("%w: --env-file requires a non-empty path", config.ErrUsage)
	}
	if globals.EnvFile != "" && globals.EnvFromProcess {
		if globals.EnvFileSet {
			return fmt.Errorf("%w: --env-file (or FUDGE_ENV_FILE) and --env-from-process are mutually exclusive", config.ErrUsage)
		}
		return fmt.Errorf("%w: FUDGE_ENV_FILE and FUDGE_SECRETS_FROM_ENV=1 are mutually exclusive; unset FUDGE_ENV_FILE or pass --env-file", config.ErrUsage)
	}
	return nil
}

func applyCommandEnvDefault(command string, globals *globalOptions) {
	if command == "scaffold" && globals.EnvName == "" {
		globals.EnvName = "production"
	}
}

func validateCommandEnv(command string, globals globalOptions) error {
	if !commandRequiresEnv(command) {
		return nil
	}
	if globals.EnvName == "" {
		return fmt.Errorf("environment is required (--env or FUDGE_ENV)")
	}
	if err := config.ValidateName(globals.EnvName); err != nil {
		return fmt.Errorf("environment name: %w", err)
	}
	return nil
}

func commandRequiresEnv(command string) bool {
	spec, ok := commandSpecByName[command]
	return !ok || !spec.NoEnv
}

func parseBoolFlag(name, value string) (bool, error) {
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("invalid boolean value %q for --%s", value, name)
	}
	return parsed, nil
}

func scanMetaArgs(args []string) (string, bool, bool, error) {
	meta := ""
	jsonOutput := false
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			return metaArgsResult(meta, jsonOutput)
		}
		if nextMeta, ok := metaArgName(arg); ok {
			meta = nextMeta
			continue
		}
		name, value, hasValue := splitGlobalArg(arg)
		handled, advance, err := applyMetaGlobal(name, value, hasValue, &jsonOutput)
		if err != nil {
			return "", false, false, err
		}
		if !handled {
			if meta == "" {
				return "", false, false, nil
			}
			continue
		}
		if advance {
			if index+1 >= len(args) {
				return "", false, false, nil
			}
			index++
		}
	}
	return metaArgsResult(meta, jsonOutput)
}

func metaArgsResult(meta string, jsonOutput bool) (string, bool, bool, error) {
	if meta == "" {
		return "", false, false, nil
	}
	return meta, jsonOutput, true, nil
}

func metaArgName(arg string) (string, bool) {
	switch arg {
	case "--version", "version":
		return "version", true
	case "--help", "-h":
		return "help", true
	default:
		return "", false
	}
}

func applyMetaGlobal(name, value string, hasValue bool, jsonOutput *bool) (bool, bool, error) {
	switch name {
	case "--env", "--config", "--env-file":
		return true, !hasValue, nil
	case "--env-from-process":
		if hasValue {
			if _, err := parseBoolFlag(name, value); err != nil {
				return true, false, err
			}
		}
		return true, false, nil
	case "--json":
		if hasValue {
			parsed, err := parseBoolFlag(name, value)
			if err != nil {
				return true, false, err
			}
			*jsonOutput = parsed
			return true, false, nil
		}
		*jsonOutput = true
		return true, false, nil
	default:
		return false, false, nil
	}
}

func splitGlobalArg(arg string) (string, string, bool) {
	if !strings.HasPrefix(arg, "--") {
		return arg, "", false
	}
	trimmed := strings.TrimPrefix(arg, "--")
	if equals := strings.IndexByte(trimmed, '='); equals >= 0 {
		return "--" + trimmed[:equals], trimmed[equals+1:], true
	}
	return arg, "", false
}

func consumeGlobalValue(args []string, index int, name string) (string, int, error) {
	if index+1 >= len(args) {
		return "", index, fmt.Errorf("missing value for %s", name)
	}
	return args[index+1], index + 1, nil
}

func applyGlobalValue(options *globalOptions, name, value string) {
	switch name {
	case "--env":
		options.EnvName = value
	case "--env-file":
		options.EnvFile = value
	default:
		options.ConfigPath = value
	}
}

func globalValueArg(args []string, index int, name, value string, hasValue bool) (string, int, error) {
	if hasValue {
		return value, index, nil
	}
	return consumeGlobalValue(args, index, name)
}

func globalBoolValue(name, value string, hasValue bool) (bool, error) {
	if !hasValue {
		return true, nil
	}
	return parseBoolFlag(name, value)
}

func extractGlobals(args []string) (globalOptions, []string, error) {
	options := globalOptions{}
	remaining := []string{}
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			remaining = append(remaining, args[index:]...)
			break
		}
		name, value, hasValue := splitGlobalArg(arg)
		switch name {
		case "--env", "--config", "--env-file":
			var err error
			value, index, err = globalValueArg(args, index, name, value, hasValue)
			if err != nil {
				return options, nil, err
			}
			if name == "--env-file" {
				options.EnvFileSet = true
			}
			applyGlobalValue(&options, name, value)
		case "--env-from-process":
			parsed, err := globalBoolValue(name, value, hasValue)
			if err != nil {
				return options, nil, err
			}
			options.EnvFromProcessSet = true
			options.EnvFromProcess = parsed
		case "--json":
			parsed, err := globalBoolValue(name, value, hasValue)
			if err != nil {
				return options, nil, err
			}
			options.JSON = parsed
		default:
			remaining = append(remaining, arg)
		}
	}
	return options, remaining, nil
}

func parseCommand(args []string) (string, []string, error) {
	if len(args) == 0 {
		return "", nil, fmt.Errorf("command is required")
	}
	first := args[0]
	if spec, ok := commandSpecByName[first]; ok && !strings.Contains(spec.Name, " ") {
		return spec.Name, args[1:], nil
	}
	if subcommands := commandSubcommands[first]; len(subcommands) > 0 {
		if len(args) < 2 {
			return "", nil, fmt.Errorf("%s requires %s", first, strings.Join(subcommands, " or "))
		}
		candidate := first + " " + args[1]
		if _, ok := commandSpecByName[candidate]; ok {
			return candidate, args[2:], nil
		}
		return "", nil, fmt.Errorf("unknown %s subcommand %q", first, args[1])
	}
	return "", nil, fmt.Errorf("unknown command %q", first)
}

type flagSet struct {
	bools          map[string]bool
	values         map[string]bool
	parsed         map[string][]string
	positionals    []string
	maxPositionals int
}

func newFlagSet(bools, values []string) *flagSet {
	set := &flagSet{bools: map[string]bool{}, values: map[string]bool{}, parsed: map[string][]string{}}
	for _, name := range bools {
		set.bools[name] = true
	}
	for _, name := range values {
		set.values[name] = true
	}
	return set
}

func (f *flagSet) parse(args []string) error {
	terminated := false
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if terminated {
			if err := f.addPositionalArg(arg, true); err != nil {
				return err
			}
			continue
		}
		if arg == "--" {
			terminated = true
			continue
		}
		next, err := f.parseArg(args, index, arg)
		if err != nil {
			return err
		}
		index = next
	}
	return nil
}

func (f *flagSet) parseArg(args []string, index int, arg string) (int, error) {
	if !strings.HasPrefix(arg, "--") {
		return index, f.addPositional(arg)
	}
	name, value, hasValue := splitFlagAssignment(arg)
	if f.bools[name] {
		return index, f.applyBoolFlag(name, value, hasValue)
	}
	if !f.values[name] {
		return index, fmt.Errorf("unknown flag --%s", name)
	}
	if !hasValue {
		if index+1 >= len(args) {
			return index, fmt.Errorf("missing value for --%s", name)
		}
		index++
		value = args[index]
	}
	f.parsed[name] = append(f.parsed[name], value)
	return index, nil
}

func (f *flagSet) addPositional(arg string) error {
	return f.addPositionalArg(arg, false)
}

func (f *flagSet) addPositionalArg(arg string, allowDash bool) error {
	if !allowDash && strings.HasPrefix(arg, "-") {
		return fmt.Errorf("unknown flag %s", arg)
	}
	if len(f.positionals) >= f.maxPositionals {
		return fmt.Errorf("unexpected argument %q", arg)
	}
	f.positionals = append(f.positionals, arg)
	return nil
}

func splitFlagAssignment(arg string) (string, string, bool) {
	name := strings.TrimPrefix(arg, "--")
	if equals := strings.IndexByte(name, '='); equals >= 0 {
		return name[:equals], name[equals+1:], true
	}
	return name, "", false
}

func (f *flagSet) applyBoolFlag(name, value string, hasValue bool) error {
	if hasValue {
		parsed, err := parseBoolFlag(name, value)
		if err != nil {
			return err
		}
		if !parsed {
			return nil
		}
	}
	f.parsed[name] = append(f.parsed[name], "true")
	return nil
}

func (f *flagSet) bool(name string) bool { return len(f.parsed[name]) > 0 }

func (f *flagSet) value(name string) string {
	entries := f.parsed[name]
	if len(entries) == 0 {
		return ""
	}
	return entries[len(entries)-1]
}

func (f *flagSet) allValues(name string) []string {
	return append([]string{}, f.parsed[name]...)
}

func (f *flagSet) mapValues(name string) (map[string]string, error) {
	result := map[string]string{}
	for _, entry := range f.parsed[name] {
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return nil, fmt.Errorf("invalid --map %q (want old=new)", entry)
		}
		result[parts[0]] = parts[1]
	}
	return result, nil
}

func parseUsageFlags(args []string, set *flagSet) error {
	if err := set.parse(args); err != nil {
		return fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	return nil
}

func parseForgetUnreachableHosts(values []string) ([]string, error) {
	hosts := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, raw := range values {
		machine := strings.TrimSpace(raw)
		if machine == "" || strings.ContainsAny(machine, " \t\r\n") {
			return nil, fmt.Errorf("%w: --forget-unreachable-host requires a non-empty machine name", config.ErrUsage)
		}
		if seen[machine] {
			return nil, fmt.Errorf("%w: duplicate --forget-unreachable-host %q", config.ErrUsage, machine)
		}
		seen[machine] = true
		hosts = append(hosts, machine)
	}
	return hosts, nil
}
