package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func configLoadOptionsFromSecrets(secrets *config.Secrets) config.LoadOptions {
	if secrets == nil {
		return config.LoadOptions{}
	}
	options := config.LoadOptions{ComposeVariables: secrets.Values}
	value, ok := secrets.Get("FUDGE_ALLOW_INSECURE_S3")
	if !ok {
		return options
	}
	allowed := value == "1"
	if allowed {
		testMode, ok := secrets.Get("FUDGE_E2E_TEST_MODE")
		allowed = ok && testmode.EnabledBySecret(testMode)
	}
	options.AllowInsecureS3 = &allowed
	return options
}

func configLoadOptionsForGlobals(globals globalOptions, secrets *config.Secrets) config.LoadOptions {
	options := configLoadOptionsFromSecrets(secrets)
	if globals.EnvFromProcess || globals.EnvFile != "" {
		options.IgnoreEnvFileOptIn = true
	}
	return options
}

func resolveOptionalConfigSecrets(ctx context.Context, globals globalOptions) (*config.Secrets, error) {
	defaultEnvPath := filepath.Join(filepath.Dir(globals.ConfigPath), "env."+globals.EnvName+".sh")
	secrets, _, err := config.ResolveOptionalOperatorSecrets(ctx, defaultEnvPath, globals.EnvFile, globals.EnvFromProcess)
	return secrets, err
}

func resolveOptionalConfigSecretsLazy(ctx context.Context, globals globalOptions) (*config.Secrets, error) {
	defaultEnvPath := filepath.Join(filepath.Dir(globals.ConfigPath), "env."+globals.EnvName+".sh")
	secrets, _, err := config.ResolveOptionalOperatorSecretsLazy(ctx, defaultEnvPath, globals.EnvFile, globals.EnvFromProcess)
	return secrets, err
}

func configIssueLines(prefix string, err error) []string {
	lines := []string{}
	for _, raw := range strings.Split(err.Error(), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if len(lines) == 0 && prefix != "" {
			lines = append(lines, prefix+line)
		} else {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		lines = append(lines, prefix+err.Error())
	}
	return lines
}

func validationFailure(issues []string, result *configValidateResult) (int, any, error) {
	if result != nil {
		result.Valid = false
		result.Issues = append([]string(nil), issues...)
	}
	return 2, result, fmt.Errorf("%w: %s", config.ErrUsage, strings.Join(issues, "\n"))
}

func configValidateRoles(cfg *config.Config, configPath string) []config.Role {
	return configValidateRolesWithOptions(cfg, configPath, config.LoadOptions{})
}

func configValidateRolesWithOptions(cfg *config.Config, configPath string, loadOpts config.LoadOptions) []config.Role {
	if cfg.Drill.LiveTarget {
		return []config.Role{config.RoleLiveTarget}
	}
	roles := []config.Role{config.RoleCoordinator}
	if cfg.Drill.OfflineEvery != "off" || strings.TrimSpace(cfg.Drill.Host) != "" {
		roles = append(roles, config.RoleDrill)
	}
	if len(cfg.PeerHosts()) > 0 {
		roles = append(roles, config.RolePeer)
	}
	if strings.TrimSpace(cfg.Drill.LiveContext) != "" {
		if _, liveCfg, liveErr := config.FindLiveTargetEnvWithOptions(configPath, cfg.Drill.LiveContext, loadOpts); liveErr == nil && len(liveCfg.HostList()) > 0 {
			roles = append(roles, config.RoleLiveTarget)
		}
	}
	return roles
}

func liveTargetRoleSecrets(ctx context.Context, cfg *config.Config, configPath string, loadOpts config.LoadOptions) (*config.Secrets, string) {
	liveEnv, _, err := config.FindLiveTargetEnvWithOptions(configPath, cfg.Drill.LiveContext, loadOpts)
	if err != nil {
		return nil, fmt.Sprintf("secrets:%s: %v", config.RoleLiveTarget, err)
	}
	liveEnvPath := filepath.Join(filepath.Dir(configPath), "env."+liveEnv+".sh")
	loaded, err := config.ResolveEnvFileContext(ctx, liveEnvPath)
	if err != nil {
		return nil, fmt.Sprintf("secrets:%s: %s: %v", config.RoleLiveTarget, liveEnvPath, err)
	}
	return loaded, ""
}

func validateConfigRoles(ctx context.Context, cfg *config.Config, secrets *config.Secrets, configPath string, globals globalOptions) ([]string, []string) {
	checks := []string{}
	issues := []string{}
	loadOpts := configLoadOptionsForGlobals(globals, secrets)
	for _, role := range configValidateRolesWithOptions(cfg, configPath, loadOpts) {
		roleChecks, roleIssues := validateConfigRole(ctx, cfg, role, secrets, configPath, loadOpts, globals)
		checks = append(checks, roleChecks...)
		issues = append(issues, roleIssues...)
	}
	return checks, issues
}

func validateConfigRole(ctx context.Context, cfg *config.Config, role config.Role, secrets *config.Secrets, configPath string, loadOpts config.LoadOptions, globals globalOptions) ([]string, []string) {
	roleSecrets, issue := roleSecretsForValidate(ctx, cfg, role, secrets, configPath, loadOpts, globals)
	if issue != "" {
		return nil, []string{issue}
	}
	if issue := validateRoleResticSecrets(role, roleSecrets, secrets); issue != "" {
		return nil, []string{issue}
	}
	if _, err := config.RenderHostEnv(role, cfg, roleSecrets); err != nil {
		return nil, []string{fmt.Sprintf("secrets:%s: %s", role, err)}
	}
	checks := []string{"secrets:" + string(role) + ": valid"}
	if warning := resticKeyFallbackWarning(role, roleSecrets); warning != "" {
		checks = append(checks, warning)
	}
	return checks, nil
}

func roleSecretsForValidate(ctx context.Context, cfg *config.Config, role config.Role, secrets *config.Secrets, configPath string, loadOpts config.LoadOptions, globals globalOptions) (*config.Secrets, string) {
	if role != config.RoleLiveTarget || cfg.Drill.LiveTarget || globals.EnvFromProcess {
		return secrets, ""
	}
	return liveTargetRoleSecrets(ctx, cfg, configPath, loadOpts)
}

func validateRoleResticSecrets(role config.Role, roleSecrets, coordinatorSecrets *config.Secrets) string {
	if role != config.RoleLiveTarget {
		return ""
	}
	coordinatorPassword := ""
	if coordinatorSecrets != nil {
		coordinatorPassword, _ = coordinatorSecrets.Get("RESTIC_PASSWORD")
	}
	if err := roleSecrets.ValidateLiveTargetResticPassword(coordinatorPassword); err != nil {
		return fmt.Sprintf("secrets:%s: %s", role, err)
	}
	return ""
}

var roleResticKeyNames = map[config.Role]string{
	config.RolePeer:  "RESTIC_PASSWORD_PEER",
	config.RoleDrill: "RESTIC_PASSWORD_DRILL",
}

func resticKeyFallbackWarning(role config.Role, secrets *config.Secrets) string {
	key, ok := roleResticKeyNames[role]
	if !ok {
		return ""
	}
	rolePassword, hasRole := secrets.Get(key)
	coordinatorPassword, hasCoordinator := secrets.Get("RESTIC_PASSWORD")
	if !hasRole || !hasCoordinator || rolePassword == coordinatorPassword {
		return fmt.Sprintf("warning:secrets:%s: %s is unset or equals RESTIC_PASSWORD; %s fall back to the coordinator restic key", role, key, roleNoun(role))
	}
	otherRole := config.RoleDrill
	otherKey := "RESTIC_PASSWORD_DRILL"
	if role == config.RoleDrill {
		otherRole = config.RolePeer
		otherKey = "RESTIC_PASSWORD_PEER"
	}
	otherPassword, hasOther := secrets.Get(otherKey)
	if hasOther && rolePassword == otherPassword {
		return fmt.Sprintf("warning:secrets:%s: %s equals %s; %s and %s share a restic key", role, key, otherKey, roleNoun(role), roleNoun(otherRole))
	}
	return ""
}

func roleNoun(role config.Role) string {
	if role == config.RoleDrill {
		return "drill hosts"
	}
	return "peers"
}

func runConfigValidate(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	if err := parseUsageFlags(args, flagSetFor("config validate")); err != nil {
		return 2, nil, err
	}
	dir := filepath.Dir(globals.ConfigPath)
	defaultEnvPath := filepath.Join(dir, "env."+globals.EnvName+".sh")
	issues := []string{}
	secrets, envSource, envErr := config.ResolveOperatorSecrets(ctx, defaultEnvPath, globals.EnvFile, globals.EnvFromProcess)
	if envErr != nil {
		issues = append(issues, configIssueLines("env-file: ", envErr)...)
	}
	loadOpts := configLoadOptionsForGlobals(globals, secrets)
	cfg, _, cfgErr := config.LoadEnvironmentWithOptions(globals.ConfigPath, globals.EnvName, loadOpts)
	if cfgErr != nil {
		issues = append(issues, configIssueLines("config: ", cfgErr)...)
		return validationFailure(issues, nil)
	}
	result := &configValidateResult{
		Project: cfg.Project.Name, Env: globals.EnvName, ConfigPath: globals.ConfigPath,
		Checks: []string{"config: valid"},
	}
	var variables map[string]string
	if secrets != nil {
		variables = secrets.Values
	}
	if err := config.ValidateComposeWithVariables(cfg, dir, variables); err != nil {
		issues = append(issues, configIssueLines("compose: ", err)...)
	} else {
		result.Checks = append(result.Checks, "compose: valid")
	}
	if envErr == nil {
		label := "env-file: valid"
		if envSource == "process-environment" {
			label = "env-file: process environment"
		}
		result.Checks = append(result.Checks, label)
		roleChecks, roleIssues := validateConfigRoles(ctx, cfg, secrets, globals.ConfigPath, globals)
		result.Checks = append(result.Checks, roleChecks...)
		issues = append(issues, roleIssues...)
		if weak := sign.WeakSecrets(); len(weak) > 0 {
			result.Checks = append(result.Checks, fmt.Sprintf("weak-secrets: warning: %d secret value(s) shorter than 8 bytes are weak (values shorter than 4 bytes cannot be redacted reliably)", len(weak)))
		}
	}
	if err := config.ValidateLiveTargetIsolationWithOptions(globals.ConfigPath, cfg, loadOpts); err != nil {
		issues = append(issues, configIssueLines("live-target-isolation: ", err)...)
	} else {
		result.Checks = append(result.Checks, "live-target-isolation: valid")
	}
	if len(issues) > 0 {
		return validationFailure(issues, result)
	}
	result.Valid = true
	return 0, result, nil
}

func parseConfigGetArgs(args []string) (string, bool, bool, error) {
	set := flagSetFor("config get")
	if err := parseUsageFlags(args, set); err != nil {
		return "", false, false, err
	}
	path := ""
	if len(set.positionals) > 0 {
		path = set.positionals[0]
		if strings.TrimSpace(path) == "" {
			return "", false, false, fmt.Errorf("%w: config get path is empty", config.ErrUsage)
		}
	}
	raw := set.bool("raw")
	lines := set.bool("lines")
	if raw && lines {
		return "", false, false, fmt.Errorf("%w: config get accepts either --raw or --lines", config.ErrUsage)
	}
	if lines && path == "" {
		return "", false, false, fmt.Errorf("%w: config get --lines requires a dot path", config.ErrUsage)
	}
	return path, raw, lines, nil
}

func resolveConfigPathValue(root map[string]any, path string) (any, error) {
	segments := strings.Split(path, ".")
	var current any = root
	for index := 0; index < len(segments); {
		switch typed := current.(type) {
		case map[string]any:
			matched := false
			for end := len(segments); end > index; end-- {
				key := strings.Join(segments[index:end], ".")
				if value, ok := typed[key]; ok {
					current = value
					index = end
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("%w: config path %q not found", config.ErrUsage, path)
			}
		case []any:
			position, err := strconv.Atoi(segments[index])
			if err != nil || position < 0 || position >= len(typed) {
				return nil, fmt.Errorf("%w: config path %q index %q is invalid", config.ErrUsage, path, segments[index])
			}
			current = typed[position]
			index++
		default:
			return nil, fmt.Errorf("%w: config path %q not found", config.ErrUsage, path)
		}
	}
	return current, nil
}

func runConfigGet(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	path, raw, lines, err := parseConfigGetArgs(args)
	if err != nil {
		return 2, nil, err
	}
	secrets, err := resolveOptionalConfigSecretsLazy(ctx, globals)
	if err != nil {
		return 2, nil, fmt.Errorf("%w: env-file: %v", config.ErrUsage, err)
	}
	cfg, canonical, err := config.LoadEnvironmentWithOptions(globals.ConfigPath, globals.EnvName, configLoadOptionsForGlobals(globals, secrets))
	if err != nil {
		return 2, nil, err
	}
	var variables map[string]string
	if secrets != nil {
		variables = secrets.Values
	}
	if err := config.ValidateComposeWithVariables(cfg, filepath.Dir(globals.ConfigPath), variables); err != nil {
		return 2, nil, fmt.Errorf("%w: compose: %v", config.ErrUsage, err)
	}
	merged := map[string]any{}
	if _, err := toml.Decode(canonical, &merged); err != nil {
		return 2, nil, fmt.Errorf("%w: parse canonical config: %v", config.ErrUsage, err)
	}
	result := &configGetResult{Config: merged, CanonicalTOML: canonical, Raw: raw, Lines: lines}
	if path != "" {
		value, err := resolveConfigPathValue(merged, path)
		if err != nil {
			return 2, nil, err
		}
		result.Path = path
		result.Value = &value
	}
	return 0, result, nil
}

func jsonPolicyValue(value string) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return value
	}
	return string(encoded[1 : len(encoded)-1])
}

func resolveIAMLiveTargetEnv(configPath string, cfg *config.Config, currentEnv string, loadOpts config.LoadOptions) (string, string, error) {
	if cfg.Drill.LiveTarget {
		sourceEnv, err := config.ResolveLiveTargetSourceEnvWithOptions(configPath, cfg, loadOpts)
		if err != nil {
			return "", "", err
		}
		return sourceEnv, currentEnv, nil
	}
	if strings.TrimSpace(cfg.Drill.LiveContext) == "" {
		return "", "", fmt.Errorf("[drill].live_context is unset")
	}
	targetEnv, _, err := config.FindLiveTargetEnvWithOptions(configPath, cfg.Drill.LiveContext, loadOpts)
	if err != nil {
		return "", "", err
	}
	return currentEnv, targetEnv, nil
}

func runIAMPolicy(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	set := flagSetFor("iam policy")
	if err := parseUsageFlags(args, set); err != nil {
		return 2, nil, err
	}
	role := strings.TrimSpace(set.value("role"))
	if role == "" {
		return 2, nil, fmt.Errorf("%w: iam policy requires --role <coordinator|peer|drill|live-target|operator-ro>", config.ErrUsage)
	}
	template, ok := iamPolicyTemplates[role]
	if !ok {
		return 2, nil, fmt.Errorf("%w: unknown iam role %q (want coordinator, peer, drill, live-target, or operator-ro)", config.ErrUsage, role)
	}
	secrets, err := resolveOptionalConfigSecrets(ctx, globals)
	if err != nil {
		return 2, nil, fmt.Errorf("%w: env-file: %v", config.ErrUsage, err)
	}
	cfg, _, err := config.LoadEnvironmentWithOptions(globals.ConfigPath, globals.EnvName, configLoadOptionsForGlobals(globals, secrets))
	if err != nil {
		return 2, nil, err
	}
	if err := config.ValidateBucketName(cfg.S3.Bucket); err != nil {
		return 2, nil, fmt.Errorf("%w: [s3].bucket: %v", config.ErrUsage, err)
	}
	project := cfg.Project.Name
	sourceEnv := globals.EnvName
	targetEnv := ""
	if role == "live-target" {
		sourceEnv, targetEnv, err = resolveIAMLiveTargetEnv(globals.ConfigPath, cfg, globals.EnvName, configLoadOptionsForGlobals(globals, secrets))
		if err != nil {
			return 2, nil, fmt.Errorf("%w: iam policy live-target: %v", config.ErrUsage, err)
		}
	}
	replacer := strings.NewReplacer(
		"<bucket>", jsonPolicyValue(cfg.S3.Bucket),
		"<project>", jsonPolicyValue(project),
		"<env>", jsonPolicyValue(sourceEnv),
		"<target-env>", jsonPolicyValue(targetEnv),
	)
	policy := replacer.Replace(template)
	if !json.Valid([]byte(policy)) {
		return 2, nil, fmt.Errorf("%w: generated IAM policy is not valid JSON", config.ErrUsage)
	}
	return 0, &iamPolicyResult{Role: role, Policy: json.RawMessage(policy)}, nil
}

func runKeygen(_ context.Context, args []string, _ globalOptions) (int, any, error) {
	set := flagSetFor("keygen")
	if err := parseUsageFlags(args, set); err != nil {
		return 2, nil, err
	}
	outPath := set.value("out")
	printPrivate := set.bool("print-private-key")
	if outPath == "" && !printPrivate {
		return 2, nil, fmt.Errorf("%w: keygen requires --out <path> or --print-private-key", config.ErrUsage)
	}
	publicKey, privateKey, err := sign.GenerateKeyPair()
	if err != nil {
		return 1, nil, err
	}
	result := &keygenResult{PublicKey: publicKey}
	if outPath != "" {
		file, openErr := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr != nil {
			return 1, nil, fmt.Errorf("create private key file %s: %w", outPath, openErr)
		}
		if _, writeErr := file.WriteString(privateKey + "\n"); writeErr != nil {
			_ = file.Close()
			return 1, nil, fmt.Errorf("write private key file %s: %w", outPath, writeErr)
		}
		if closeErr := file.Close(); closeErr != nil {
			return 1, nil, fmt.Errorf("close private key file %s: %w", outPath, closeErr)
		}
		if chmodErr := os.Chmod(outPath, 0o600); chmodErr != nil {
			return 1, nil, fmt.Errorf("chmod private key file %s: %w", outPath, chmodErr)
		}
		result.PrivateKeyFile = outPath
	}
	if printPrivate || outPath == "" {
		result.PrivateKey = privateKey
	}
	return 0, result, nil
}

func runReconcile(ctx context.Context, command string, args []string, globals globalOptions) (int, any, error) {
	set := flagSetFor(command)
	if err := parseUsageFlags(args, set); err != nil {
		return 2, nil, err
	}
	forgetHosts, err := parseForgetUnreachableHosts(set.allValues("forget-unreachable-host"))
	if err != nil {
		return 2, nil, err
	}
	yes := set.bool("yes")
	dryRun := set.bool("dry-run")
	if len(forgetHosts) > 0 {
		if command != "sync" {
			return 2, nil, fmt.Errorf("%w: --forget-unreachable-host is only valid with sync", config.ErrUsage)
		}
		if dryRun {
			return 2, nil, fmt.Errorf("%w: --forget-unreachable-host cannot be combined with --dry-run", config.ErrUsage)
		}
		if !yes && !terminalInteractive() {
			return 2, nil, fmt.Errorf("%w: sync --forget-unreachable-host requires --yes in non-interactive mode", config.ErrUsage)
		}
	}
	rt, err := loadRuntime(ctx, globals)
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	if len(forgetHosts) > 0 {
		notes := append([]string{"forget unreachable host(s): " + strings.Join(forgetHosts, ", ")}, provision.ForgetSecretRotationChecklist()...)
		if err := confirmMutation("sync --forget-unreachable-host", globals, false, yes, rt, "", mutationDetails{Notes: notes}); err != nil {
			return 1, nil, err
		}
	}
	if !dryRun {
		if probeErr := rt.StoreProbe(ctx); probeErr != nil {
			return 1, nil, fmt.Errorf("S3 conditional-write probe: %w", probeErr)
		}
	}
	stopProgress := startReconcileProgress(ctx, command, globals, dryRun)
	defer stopProgress()
	result, err := provision.RunReconcile(ctx, provision.ReconcileOptions{
		Mode: command, ConfigPath: globals.ConfigPath, ConfigDir: rt.ConfigDir,
		EnvName: globals.EnvName, Config: rt.Config, Secrets: rt.Secrets,
		LiveTargetLoadOptions: rt.LiveTargetLoadOptions(),
		Canonical:             rt.Canonical, Runner: rt.SSH,
		Store: rt.Store, PrivateKey: rt.PrivateKey, PublicKey: rt.PublicKey,
		TrustedPublicKeys: rt.TrustedPublicKeys, HistoricalKeys: rt.HistoricalKeys,
		RepinHostKeys:          set.bool("repin-host-keys"),
		AllowTOFU:              set.bool("allow-tofu"),
		AllowUnpinnedBinary:    set.bool("allow-unpinned-binary"),
		ForgetUnreachableHosts: forgetHosts,
		DryRun:                 dryRun,
	})
	if err != nil {
		err = wrapReconcileError(err)
		if errors.Is(err, config.ErrUsage) {
			return 2, result, err
		}
		return 1, result, err
	}
	return 0, result, nil
}

func startReconcileProgress(ctx context.Context, command string, globals globalOptions, dryRun bool) func() {
	emitProgress(command, globals, progressMessage(dryRun, "reconciling hosts and configuration"))
	if dryRun {
		return func() {}
	}
	return startProgressHeartbeat(ctx, command, globals)
}

func wrapReconcileError(err error) error {
	if errors.Is(err, config.ErrUsage) {
		return err
	}
	if strings.Contains(err.Error(), "is not present in Uncloud context") {
		return fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	return err
}

func parseRepoRotateKeyInvocation(args []string) (operator.RepoRotateKeyOptions, bool, error) {
	set := flagSetFor("repo rotate-key")
	if err := parseUsageFlags(args, set); err != nil {
		return operator.RepoRotateKeyOptions{}, false, err
	}
	role := set.value("role")
	switch role {
	case "peer", "drill", "live-target", "coordinator":
	case "":
		return operator.RepoRotateKeyOptions{}, false, fmt.Errorf("%w: repo rotate-key requires --role <peer|drill|live-target|coordinator>", config.ErrUsage)
	default:
		return operator.RepoRotateKeyOptions{}, false, fmt.Errorf("%w: invalid --role %q (must be peer, drill, live-target, or coordinator)", config.ErrUsage, role)
	}
	return operator.RepoRotateKeyOptions{Role: role, DryRun: set.bool("dry-run")}, set.bool("yes"), nil
}

func runRepoRotateKey(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	options, yes, err := parseRepoRotateKeyInvocation(args)
	if err != nil {
		return 2, nil, err
	}
	if err := requireMutationConfirmation("repo rotate-key", options.DryRun, yes); err != nil {
		return 2, nil, err
	}
	rt, err := loadRuntimeForMode(ctx, globals, options.DryRun)
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	if err := confirmMutation("repo rotate-key", globals, options.DryRun, yes, rt, ""); err != nil {
		return 1, nil, err
	}
	emitProgress("repo rotate-key", globals, progressMessage(options.DryRun, "starting restic key rotation"))
	stopProgress := startProgressHeartbeat(ctx, "repo rotate-key", globals)
	defer stopProgress()
	result, err := operator.RunRepoRotateKeyOperator(ctx, rt, options)
	stopProgress()
	if err != nil {
		return 1, result, err
	}
	return 0, result, nil
}
