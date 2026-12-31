package cli

import (
	"fmt"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
)

func handleHelpCommand(globals globalOptions, remaining []string) (bool, int) {
	if len(remaining) == 0 || remaining[0] != "help" {
		return false, 0
	}
	target := ""
	if len(remaining) > 1 {
		command, rest, err := parseCommand(remaining[1:])
		if err != nil {
			return true, emitError("help", globals, "usage_error", fmt.Errorf("%w: %v", config.ErrUsage, err), 2)
		}
		if len(rest) > 0 {
			return true, emitError("help", globals, "usage_error", fmt.Errorf("%w: unexpected argument %q for help %s", config.ErrUsage, rest[0], command), 2)
		}
		target = command
	}
	text := commandHelp(target)
	if globals.JSON {
		return true, emitSuccess("help", globals, map[string]any{"command": target, "usage": text}, 0)
	}
	fmt.Print(text)
	return true, 0
}

func handleCommandHelp(globals globalOptions, remaining []string) (bool, int) {
	helpCommand, requested, err := detectCommandHelp(remaining)
	if !requested {
		return false, 0
	}
	if err != nil {
		return true, emitError("help", globals, "usage_error", err, 2)
	}
	text := commandHelp(helpCommand)
	if globals.JSON {
		return true, emitSuccess("help", globals, map[string]any{"command": helpCommand, "usage": text}, 0)
	}
	fmt.Print(text)
	return true, 0
}

func detectCommandHelp(args []string) (string, bool, error) {
	if len(args) == 0 {
		return "", false, nil
	}
	command, rest, err := parseCommand(args)
	if err != nil {
		if rawHelpFlagPresent(args) {
			return "", true, fmt.Errorf("%w: %v", config.ErrUsage, err)
		}
		return "", false, nil
	}
	if !commandHelpFlagPresent(command, rest) {
		return "", false, nil
	}
	return command, true, nil
}

func rawHelpFlagPresent(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if arg == "--help" || arg == "-h" {
			return true
		}
	}
	return false
}

func commandHelpFlagPresent(command string, args []string) bool {
	spec, ok := commandSpecByName[command]
	if !ok {
		return false
	}
	valueFlags := map[string]bool{}
	for _, flag := range spec.Flags {
		if flag.Kind == valueFlag {
			valueFlags[flag.Name] = true
		}
	}
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			return false
		}
		if arg == "--help" || arg == "-h" {
			return true
		}
		if !strings.HasPrefix(arg, "--") {
			continue
		}
		name, _, hasValue := splitFlagAssignment(arg)
		if valueFlags[name] && !hasValue {
			index++
		}
	}
	return false
}

const cliUsagePrefix = "usage: fudgectl [--config <path>] [--env <env>] [--env-file <path>] [--env-from-process] "

func commandHelp(command string) string {
	if command == "" {
		return topLevelHelp()
	}
	if spec, ok := commandSpecByName[command]; ok {
		return renderCommandHelp(spec)
	}
	return cliUsagePrefix + "[--json] " + command + " [flags]\n\ncommands: " + commandListText() + "\n"
}

// handleMetaArgs recognizes version/help only in the leading global position.
func handleMetaArgs(args []string) (bool, int) {
	meta, jsonOutput, ok, err := scanMetaArgs(args)
	if err != nil {
		return true, emitError("", globalOptions{}, "usage_error", err, 2)
	}
	if !ok {
		return false, 0
	}
	globals := globalOptions{JSON: jsonOutput}
	if meta == "version" {
		if jsonOutput {
			return true, emitSuccess("version", globals, map[string]string{"version": core.Version}, 0)
		}
		fmt.Printf("fudgectl %s\n", core.Version)
		return true, 0
	}
	if jsonOutput {
		return true, emitSuccess("help", globals, map[string]any{"command": "", "usage": topLevelHelp()}, 0)
	}
	printUsage()
	return true, 0
}

func usageLines() []string {
	return strings.Split(strings.TrimSuffix(topLevelHelp(), "\n"), "\n")
}

func printUsage() {
	for _, line := range usageLines() {
		fmt.Println(line)
	}
}
