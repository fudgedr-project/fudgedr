package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
)

// Main runs fudgectl and returns the process exit code.
func Main(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}
	if handled, code := handleMetaArgs(args); handled {
		return code
	}
	globals, remaining, err := extractGlobals(args)
	if err != nil {
		return emitError("", globals, "usage_error", err, 2)
	}
	normalizeGlobalDefaults(&globals)
	if handled, code := handleCommandHelp(globals, remaining); handled {
		return code
	}
	if handled, code := handleHelpCommand(globals, remaining); handled {
		return code
	}
	if err := validateGlobalSecretOptions(globals); err != nil {
		return emitError("", globals, "usage_error", err, 2)
	}
	command, commandArgs, err := parseCommand(remaining)
	if err != nil {
		return emitError("", globals, "usage_error", err, 2)
	}
	applyCommandEnvDefault(command, &globals)
	if err := validateCommandEnv(command, globals); err != nil {
		return emitError(command, globals, "usage_error", err, 2)
	}
	return executeMain(command, commandArgs, globals)
}

func executeMain(command string, commandArgs []string, globals globalOptions) int {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	code, data, runErr := execute(ctx, command, commandArgs, globals)
	if runErr != nil {
		if errors.Is(runErr, config.ErrUsage) || code == 2 {
			return emitErrorWithData(command, globals, "usage_error", runErr, data, 2)
		}
		exitCode := code
		if exitCode == 0 {
			exitCode = 1
		}
		return emitErrorWithData(command, globals, "operation_failed", runErr, data, exitCode)
	}
	return emitSuccess(command, globals, data, code)
}

func loadRuntime(ctx context.Context, globals globalOptions) (*core.Runtime, error) {
	return loadRuntimeWithOptions(ctx, globals, core.RuntimeOptions{})
}

func loadRuntimeReadOnly(ctx context.Context, globals globalOptions) (*core.Runtime, error) {
	return loadRuntimeWithOptions(ctx, globals, core.RuntimeOptions{ReadOnly: true})
}

func loadRuntimeWithOptions(ctx context.Context, globals globalOptions, opts core.RuntimeOptions) (*core.Runtime, error) {
	opts.EnvFile = globals.EnvFile
	opts.EnvFromProcess = globals.EnvFromProcess
	rt, err := core.NewOperatorRuntimeWithOptions(ctx, globals.ConfigPath, globals.EnvName, opts)
	if err != nil {
		return nil, err
	}
	return rt, nil
}

func runtimeLoadErrorCode(err error) int {
	if errors.Is(err, config.ErrUsage) {
		return 2
	}
	return 1
}

func loadRuntimeForMode(ctx context.Context, globals globalOptions, readOnly bool) (*core.Runtime, error) {
	if readOnly {
		return loadRuntimeReadOnly(ctx, globals)
	}
	return loadRuntime(ctx, globals)
}

func runSimpleOperator(ctx context.Context, command string, args []string, globals globalOptions, run func(*core.Runtime) (any, error)) (int, any, error) {
	if err := parseUsageFlags(args, flagSetFor(command)); err != nil {
		return 2, nil, err
	}
	rt, err := loadRuntimeReadOnly(ctx, globals)
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	result, err := run(rt)
	if err != nil {
		return 1, result, err
	}
	return 0, result, nil
}

func execute(ctx context.Context, command string, args []string, globals globalOptions) (int, any, error) {
	switch command {
	case "init", "sync":
		return runReconcile(ctx, command, args, globals)
	case "doctor":
		return runDoctor(ctx, args, globals)
	case "backup run":
		return runBackupRun(ctx, args, globals)
	case "backup list":
		return runBackupList(ctx, args, globals)
	case "restore", "recover":
		return runRestore(ctx, command, args, globals)
	case "extract":
		return runExtract(ctx, args, globals)
	case "drill offline":
		return runOfflineDrill(ctx, args, globals)
	case "drill live":
		return runLiveDrill(ctx, args, globals)
	case "verify":
		return runVerify(ctx, args, globals)
	case "status":
		return runStatus(ctx, args, globals)
	case "prune":
		return runPrune(ctx, args, globals)
	case "repo rotate-key":
		return runRepoRotateKey(ctx, args, globals)
	case "config validate":
		return runConfigValidate(ctx, args, globals)
	case "config get":
		return runConfigGet(ctx, args, globals)
	case "iam policy":
		return runIAMPolicy(ctx, args, globals)
	case "keygen":
		return runKeygen(ctx, args, globals)
	case "scaffold":
		return runScaffold(ctx, args, globals)
	default:
		return 2, nil, fmt.Errorf("%w: unknown command %q", config.ErrUsage, command)
	}
}
