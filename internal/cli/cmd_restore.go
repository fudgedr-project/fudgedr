package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/drill"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
)

func runRecoverPlan(ctx context.Context, globals globalOptions) (int, any, error) {
	secrets, err := resolveOptionalConfigSecretsLazy(ctx, globals)
	if err != nil {
		return 2, nil, fmt.Errorf("%w: env-file: %v", config.ErrUsage, err)
	}
	var variables map[string]string
	if secrets != nil {
		variables = secrets.Values
	}
	cfg, _, err := config.LoadEnvironmentWithOptions(globals.ConfigPath, globals.EnvName, configLoadOptionsForGlobals(globals, secrets))
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	plan, err := config.BuildRecoveryPlan(cfg, filepath.Dir(globals.ConfigPath), variables)
	if err != nil {
		return 2, nil, fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	return 0, plan, nil
}

func parseRestoreInvocation(command string, args []string) (restore.RestoreOptions, bool, error) {
	set := flagSetFor(command)
	if err := parseUsageFlags(args, set); err != nil {
		return restore.RestoreOptions{}, false, err
	}
	mapping, err := set.mapValues("map")
	if err != nil {
		return restore.RestoreOptions{}, false, fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	components, err := parseComponentList(set.parsed["component"])
	if err != nil {
		return restore.RestoreOptions{}, false, fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	return restore.RestoreOptions{
		RunID: set.value("run"), Map: mapping, AllowUnbacked: set.bool("allow-unbacked"),
		AllowMajorVersionUpgrade: set.bool("allow-major-version-upgrade"),
		Components:               components, DryRun: set.bool("dry-run"), Plan: set.bool("plan"), SkipPreflight: set.bool("skip-preflight"),
	}, set.bool("yes"), nil
}

func parseComponentList(values []string) ([]string, error) {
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

func parseExtractOptions(args []string) (restore.ExtractOptions, error) {
	set := flagSetFor("extract")
	if err := parseUsageFlags(args, set); err != nil {
		return restore.ExtractOptions{}, err
	}
	options := restore.ExtractOptions{RunID: set.value("run"), Component: set.value("component"), ToDir: set.value("to-dir")}
	if options.Component == "" {
		return restore.ExtractOptions{}, fmt.Errorf("%w: extract requires --component <name>", config.ErrUsage)
	}
	if options.ToDir == "" {
		return restore.ExtractOptions{}, fmt.Errorf("%w: extract requires --to-dir <path>", config.ErrUsage)
	}
	absolute, err := filepath.Abs(options.ToDir)
	if err != nil {
		return restore.ExtractOptions{}, fmt.Errorf("%w: resolve --to-dir: %v", config.ErrUsage, err)
	}
	options.ToDir = absolute
	return options, nil
}

func parseRestoreOptions(args []string) (restore.RestoreOptions, error) {
	options, _, err := parseRestoreInvocation("restore", args)
	return options, err
}

func runRestore(ctx context.Context, command string, args []string, globals globalOptions) (int, any, error) {
	options, yes, err := parseRestoreInvocation(command, args)
	if err != nil {
		return 2, nil, err
	}
	if options.SkipPreflight && (command != "recover" || options.Plan || !options.DryRun) {
		return 2, nil, fmt.Errorf("%w: --skip-preflight is only valid with recover --dry-run", config.ErrUsage)
	}
	if options.Plan {
		if command != "recover" {
			return 2, nil, fmt.Errorf("%w: --plan is only valid with recover", config.ErrUsage)
		}
		return runRecoverPlan(ctx, globals)
	}
	if err := requireMutationConfirmation(command, options.DryRun, yes); err != nil {
		return 2, nil, err
	}
	rt, err := loadRuntimeForMode(ctx, globals, options.DryRun)
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	if err := confirmMutation(command, globals, options.DryRun, yes, rt, options.RunID, mutationDetails{
		Components: options.Components, Map: options.Map,
	}); err != nil {
		return 1, nil, err
	}
	emitProgress(command, globals, progressMessage(options.DryRun, "starting "+command))
	stopProgress := startProgressHeartbeat(ctx, command, globals)
	defer stopProgress()
	result, err := operator.RunRestoreOperator(ctx, rt, command, options)
	stopProgress()
	if err != nil {
		return 1, result, err
	}
	return 0, result, nil
}

func runExtract(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	options, err := parseExtractOptions(args)
	if err != nil {
		return 2, nil, err
	}
	rt, err := loadRuntimeWithOptions(ctx, globals, core.RuntimeOptions{ReadOnly: true})
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	result, err := restore.RunExtractOperator(ctx, rt, options)
	if err != nil {
		return 1, nil, err
	}
	return 0, result, nil
}

func parseOfflineDrillOptions(args []string) (drill.OfflineDrillOperatorOptions, error) {
	set := flagSetFor("drill offline")
	if err := parseUsageFlags(args, set); err != nil {
		return drill.OfflineDrillOperatorOptions{}, err
	}
	return drill.OfflineDrillOperatorOptions{RunID: set.value("run"), DryRun: set.bool("dry-run"), RepairMarker: set.bool("repair-marker")}, nil
}

func runOfflineDrill(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	options, err := parseOfflineDrillOptions(args)
	if err != nil {
		return 2, nil, err
	}
	rt, err := loadRuntimeForMode(ctx, globals, options.DryRun)
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	emitProgress("drill offline", globals, progressMessage(options.DryRun, "starting offline drill"))
	stopProgress := startProgressHeartbeat(ctx, "drill offline", globals)
	defer stopProgress()
	result, err := drill.RunOfflineDrillOperator(ctx, rt, options)
	stopProgress()
	if err != nil {
		return 1, result, err
	}
	return 0, result, nil
}

func parseLiveDrillInvocation(args []string) (drill.LiveDrillOperatorOptions, bool, error) {
	set := flagSetFor("drill live")
	if err := parseUsageFlags(args, set); err != nil {
		return drill.LiveDrillOperatorOptions{}, false, err
	}
	mapping, err := set.mapValues("map")
	if err != nil {
		return drill.LiveDrillOperatorOptions{}, false, fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	return drill.LiveDrillOperatorOptions{
		RunID: set.value("run"), Map: mapping, AllowUnbacked: set.bool("allow-unbacked"), DryRun: set.bool("dry-run"),
		RepairMarker: set.bool("repair-marker"),
	}, set.bool("yes"), nil
}

func parseLiveDrillOptions(args []string) (drill.LiveDrillOperatorOptions, error) {
	options, _, err := parseLiveDrillInvocation(args)
	return options, err
}

func runLiveDrill(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	options, yes, err := parseLiveDrillInvocation(args)
	if err != nil {
		return 2, nil, err
	}
	if err := requireMutationConfirmation("drill live", options.DryRun, yes); err != nil {
		return 2, nil, err
	}
	rt, err := loadRuntimeForMode(ctx, globals, options.DryRun)
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	if err := confirmMutation("drill live", globals, options.DryRun, yes, rt, options.RunID, mutationDetails{
		Map: options.Map, LiveDrill: true,
	}); err != nil {
		return 1, nil, err
	}
	emitProgress("drill live", globals, progressMessage(options.DryRun, "starting live drill"))
	stopProgress := startProgressHeartbeat(ctx, "drill live", globals)
	defer stopProgress()
	result, err := drill.RunLiveDrillOperator(ctx, rt, options)
	stopProgress()
	if err != nil {
		return 1, result, err
	}
	return 0, result, nil
}
