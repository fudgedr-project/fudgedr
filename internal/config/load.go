package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func LoadEnvironment(configPath, envName string) (*Config, string, error) {
	return LoadEnvironmentWithOptions(configPath, envName, LoadOptions{})
}

// LoadEnvironmentWithOptions loads and validates configuration layers with explicit options.
func LoadEnvironmentWithOptions(configPath, envName string, opts LoadOptions) (*Config, string, error) {
	if strings.TrimSpace(envName) == "" {
		return nil, "", fmt.Errorf("%w: environment is required (--env or FUDGE_ENV)", ErrUsage)
	}
	if err := ValidateName(envName); err != nil {
		return nil, "", fmt.Errorf("%w: environment name: %v", ErrUsage, err)
	}
	if configPath == "" {
		configPath = "fudge.toml"
	}
	baseRaw, err := decodeRawFile(configPath)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if err := validateRawLayer(baseRaw); err != nil {
		return nil, "", fmt.Errorf("%w: %s: %v", ErrUsage, configPath, err)
	}
	if err := rejectUserLiveTargetEnv(baseRaw, configPath); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if err := validateBaseSchema(baseRaw); err != nil {
		return nil, "", fmt.Errorf("%w: %s: %v", ErrUsage, configPath, err)
	}
	dir := filepath.Dir(configPath)
	overlayPath := filepath.Join(dir, "fudge."+envName+".toml")
	overlayRaw, err := loadOverlayRaw(dir, envName)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if err := validateOverlayRawLayer(overlayRaw); err != nil {
		return nil, "", fmt.Errorf("%w: %s: %v", ErrUsage, overlayPath, err)
	}
	if err := rejectUserLiveTargetEnv(overlayRaw, overlayPath); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if _, ok := overlayRaw["schema"]; ok {
		return nil, "", fmt.Errorf("%w: %s: schema must only be declared in the base config", ErrUsage, overlayPath)
	}
	mergedRaw, err := mergeRaw(baseRaw, overlayRaw)
	if err != nil {
		return nil, "", fmt.Errorf("%w: merge configuration layers: %v", ErrUsage, err)
	}
	if err := validateLiveTargetOverlayLiveVerify(overlayRaw, mergedRaw); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUsage, err)
	}
	applyRawDefaults(mergedRaw)
	mergedCompose, err := loadAndInferCompose(mergedRaw, dir, opts.ComposeVariables)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if !opts.skipLiveTargetEnvResolution {
		if err := resolveLiveTargetEnvRaw(configPath, mergedRaw); err != nil {
			return nil, "", fmt.Errorf("%w: %v", ErrUsage, err)
		}
	}
	cfg, err := decodeMerged(mergedRaw, ValidateOptions{AllowInsecureS3: opts.AllowInsecureS3})
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUsage, err)
	}
	cfg.allowInsecureS3 = resolveAllowInsecureS3(ValidateOptions{AllowInsecureS3: opts.AllowInsecureS3})
	populateComposeDriverImagesFrom(mergedRaw, cfg, mergedCompose)
	if err := validateSiblingEnvKeys(configPath, cfg.Project.Name, envName); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUsage, err)
	}
	canonical, err := RenderTOML(mergedRaw)
	if err != nil {
		return nil, "", fmt.Errorf("%w: render merged config: %v", ErrUsage, err)
	}
	return cfg, string(canonical), nil
}

// LoadMergedFile loads a single merged config file as shipped to hosts.
func LoadMergedFile(path string) (*Config, []byte, error) {
	raw, err := decodeRawFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if err := validateRawLayer(raw); err != nil {
		return nil, nil, fmt.Errorf("%w: %s: %v", ErrUsage, path, err)
	}
	if err := validateBaseSchema(raw); err != nil {
		return nil, nil, fmt.Errorf("%w: %s: %v", ErrUsage, path, err)
	}
	applyRawDefaults(raw)
	cfg, err := decodeMerged(raw, ValidateOptions{AllowMissingCompose: true})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	cfg.allowInsecureS3 = resolveAllowInsecureS3(ValidateOptions{})
	canonical, err := RenderTOML(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: render config: %v", ErrUsage, err)
	}
	return cfg, canonical, nil
}

func rejectUserLiveTargetEnv(raw map[string]any, path string) error {
	drill, _ := raw["drill"].(map[string]any)
	if drill == nil {
		return nil
	}
	if _, ok := drill["live_target_env"]; ok {
		return fmt.Errorf("%s: [drill].live_target_env is derived from sibling overlays and must not be declared in input config", path)
	}
	return nil
}

// RenderHostShippedTOML removes operator-only fields from a canonical merged
// config before it is shipped to hosts.
func validateBaseSchema(raw map[string]any) error {
	for _, key := range []string{"replace_hosts", "replace_drivers"} {
		if _, ok := raw[key]; ok {
			return fmt.Errorf("%s may only be declared in an environment overlay", key)
		}
	}
	value, ok := raw["schema"]
	if !ok {
		return fmt.Errorf("base config must declare schema = %d", SchemaVersion)
	}
	switch typed := value.(type) {
	case int64:
		if typed != SchemaVersion {
			return fmt.Errorf("schema must be %d, got %d", SchemaVersion, typed)
		}
	case int:
		if typed != SchemaVersion {
			return fmt.Errorf("schema must be %d, got %d", SchemaVersion, typed)
		}
	default:
		return fmt.Errorf("schema must be integer %d, got %T", SchemaVersion, value)
	}
	return nil
}

func loadOverlayRaw(dir, envName string) (map[string]any, error) {
	raw, err := decodeRawFile(filepath.Join(dir, "fudge."+envName+".toml"))
	if err == nil {
		return raw, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, nil
	}
	return nil, err
}

func loadAndInferCompose(raw map[string]any, dir string, variables map[string]string) (*composeFile, error) {
	paths := rawComposePaths(raw)
	if len(paths) == 0 {
		return nil, nil
	}
	compose, err := loadComposePaths(paths, dir, variables)
	if err != nil {
		return nil, err
	}
	applyRawComposeHostInference(raw, compose)
	return compose, nil
}

func decodeRawFile(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var raw map[string]any
	if _, err := toml.Decode(string(data), &raw); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if raw == nil {
		raw = map[string]any{}
	}
	return raw, nil
}

func decodeMerged(raw map[string]any, opts ValidateOptions) (*Config, error) {
	rendered, err := RenderTOML(raw)
	if err != nil {
		return nil, err
	}
	var cfg Config
	metadata, err := toml.Decode(string(rendered), &cfg)
	if err != nil {
		return nil, fmt.Errorf("decode merged config: %w", err)
	}
	if undecoded := metadata.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, key := range undecoded {
			keys = append(keys, key.String())
		}
		sort.Strings(keys)
		return nil, fmt.Errorf("unknown configuration keys: %s", strings.Join(keys, ", "))
	}
	cfg.allowMissingCompose = opts.AllowMissingCompose
	if err := cfg.ValidateWithOptions(opts); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks schema and semantic constraints without compose files.
func validateSiblingEnvKeys(configPath, project, currentEnv string) error {
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(configPath), "fudge.*.toml"))
	if err != nil {
		return err
	}
	envNames := []string{currentEnv}
	for _, overlayPath := range matches {
		base := filepath.Base(overlayPath)
		if !strings.HasPrefix(base, "fudge.") || !strings.HasSuffix(base, ".toml") {
			continue
		}
		envName := strings.TrimSuffix(strings.TrimPrefix(base, "fudge."), ".toml")
		if err := ValidateName(envName); err != nil {
			// Ignore unrelated files such as fudge.draft.toml; the selected
			// overlay is still validated by its exact filename.
			continue
		}
		envNames = append(envNames, envName)
	}
	return ValidateEnvKeys(project, envNames)
}

func ResolveLiveTargetSourceEnv(configPath string, targetCfg *Config) (string, error) {
	return ResolveLiveTargetSourceEnvWithOptions(configPath, targetCfg, LoadOptions{})
}

// ResolveLiveTargetSourceEnvWithOptions is ResolveLiveTargetSourceEnv with
// explicit load options for sibling overlay discovery.
func ResolveLiveTargetSourceEnvWithOptions(configPath string, targetCfg *Config, base LoadOptions) (string, error) {
	if targetCfg == nil {
		return "", fmt.Errorf("live target config is required")
	}
	if strings.TrimSpace(targetCfg.Project.Name) == "" || strings.TrimSpace(targetCfg.UncloudContext) == "" {
		return "", fmt.Errorf("live target config requires project name and uncloud_context")
	}
	dir := filepath.Dir(configPath)
	envNames, err := discoverOverlayEnvNames(dir)
	if err != nil {
		return "", err
	}
	found := ""
	skipped := []string{}
	for _, envName := range envNames {
		loadOpts, err := overlayLoadOptions(dir, envName, base)
		if err != nil {
			skipped = append(skipped, envName+": "+err.Error())
			continue
		}
		loadOpts.skipLiveTargetEnvResolution = true
		cfg, _, err := LoadEnvironmentWithOptions(configPath, envName, loadOpts)
		if err != nil {
			// Unrelated draft or broken sibling overlays must not break
			// resolution for the live target; surface them if nothing matches.
			skipped = append(skipped, envName+": "+err.Error())
			continue
		}
		if cfg.Drill.LiveTarget || cfg.Project.Name != targetCfg.Project.Name {
			continue
		}
		if cfg.Drill.LiveContext != targetCfg.UncloudContext {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("multiple source overlays match live target context %q: %s, %s", targetCfg.UncloudContext, found, envName)
		}
		found = envName
	}
	if found == "" {
		message := fmt.Sprintf("no source overlay has [drill].live_context %q for project %q", targetCfg.UncloudContext, targetCfg.Project.Name)
		if len(skipped) > 0 {
			message += " (skipped overlays: " + strings.Join(skipped, "; ") + ")"
		}
		return "", fmt.Errorf("%s", message)
	}
	return found, nil
}

// FindLiveTargetEnv finds the unique env overlay whose uncloud_context equals liveContext and live_target=true.
func FindLiveTargetEnv(configPath, liveContext string) (string, *Config, error) {
	return FindLiveTargetEnvWithOptions(configPath, liveContext, LoadOptions{})
}

// FindLiveTargetEnvWithOptions is FindLiveTargetEnv with explicit load options
// for sibling overlay discovery.
func FindLiveTargetEnvWithOptions(configPath, liveContext string, base LoadOptions) (string, *Config, error) {
	if strings.TrimSpace(liveContext) == "" {
		return "", nil, fmt.Errorf("live_context is unset")
	}
	dir := filepath.Dir(configPath)
	overlayEnvNames, err := discoverOverlayEnvNames(dir)
	if err != nil {
		return "", nil, err
	}
	foundEnv := ""
	var foundCfg *Config
	skipped := []string{}
	for _, envName := range overlayEnvNames {
		loadOpts, err := overlayLoadOptions(dir, envName, base)
		if err != nil {
			skipped = append(skipped, envName+": "+err.Error())
			continue
		}
		loadOpts.skipLiveTargetEnvResolution = true
		cfg, _, err := LoadEnvironmentWithOptions(configPath, envName, loadOpts)
		if err != nil {
			// Skip unrelated draft or broken sibling overlays; the selected
			// overlay is still validated strictly when loaded directly.
			skipped = append(skipped, envName+": "+err.Error())
			continue
		}
		if err := ValidateEnvKeys(cfg.Project.Name, overlayEnvNames); err != nil {
			return "", nil, err
		}
		if cfg.UncloudContext != liveContext || !cfg.Drill.LiveTarget {
			continue
		}
		if foundEnv != "" {
			return "", nil, fmt.Errorf("multiple live target overlays match context %q: %s, %s", liveContext, foundEnv, envName)
		}
		foundEnv = envName
		foundCfg = cfg
	}
	if foundEnv == "" {
		message := fmt.Sprintf("no live_target overlay with uncloud_context %q found", liveContext)
		if len(skipped) > 0 {
			message += " (skipped overlays: " + strings.Join(skipped, "; ") + ")"
		}
		return "", nil, fmt.Errorf("%s", message)
	}
	return foundEnv, foundCfg, nil
}

func resolveLiveTargetEnvRaw(configPath string, raw map[string]any) error {
	drill, _ := raw["drill"].(map[string]any)
	if drill == nil {
		return nil
	}
	if liveTarget, _ := drill["live_target"].(bool); liveTarget {
		return nil
	}
	if liveEvery, _ := drill["live_every"].(string); strings.TrimSpace(liveEvery) == "off" {
		return nil
	}
	liveContext, _ := drill["live_context"].(string)
	liveContext = strings.TrimSpace(liveContext)
	if liveContext == "" {
		return nil
	}
	dir := filepath.Dir(configPath)
	envNames, err := discoverOverlayEnvNames(dir)
	if err != nil {
		return err
	}
	matches := []string{}
	for _, envName := range envNames {
		overlay, readErr := decodeRawFile(filepath.Join(dir, "fudge."+envName+".toml"))
		if readErr != nil {
			continue
		}
		overlayDrill, _ := overlay["drill"].(map[string]any)
		if overlayDrill == nil {
			continue
		}
		if liveTarget, _ := overlayDrill["live_target"].(bool); !liveTarget {
			continue
		}
		contextValue, _ := overlay["uncloud_context"].(string)
		if strings.TrimSpace(contextValue) != liveContext {
			continue
		}
		matches = append(matches, envName)
	}
	if len(matches) == 0 {
		return nil
	}
	if len(matches) > 1 {
		return fmt.Errorf("multiple live_target overlays match [drill].live_context %q: %s", liveContext, strings.Join(matches, ", "))
	}
	drill["live_target_env"] = matches[0]
	return nil
}

func discoverOverlayEnvNames(dir string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "fudge.*.toml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(matches)
	envNames := []string{}
	for _, overlayPath := range matches {
		base := filepath.Base(overlayPath)
		if !strings.HasPrefix(base, "fudge.") || !strings.HasSuffix(base, ".toml") {
			continue
		}
		envName := strings.TrimSuffix(strings.TrimPrefix(base, "fudge."), ".toml")
		if err := ValidateName(envName); err != nil {
			// Skip unrelated overlay filenames when resolving live targets.
			continue
		}
		envNames = append(envNames, envName)
	}
	return envNames, nil
}

// overlayLoadOptions resolves env.<env>.sh (when present) so an explicit
// FUDGE_ALLOW_INSECURE_S3 opt-in in the env file satisfies validation. When
// base selects an explicit secret source, sibling env files are ignored.
func overlayLoadOptions(dir, envName string, base LoadOptions) (LoadOptions, error) {
	loadOpts := LoadOptions{
		ComposeVariables:            cloneStringMap(base.ComposeVariables),
		IgnoreEnvFileOptIn:          base.IgnoreEnvFileOptIn,
		skipLiveTargetEnvResolution: true,
	}
	if base.IgnoreEnvFileOptIn {
		loadOpts.AllowInsecureS3 = base.AllowInsecureS3
		return loadOpts, nil
	}
	envPath := filepath.Join(dir, "env."+envName+".sh")
	secrets, ok, err := resolveOptionalEnvFile(envPath)
	if err != nil {
		return LoadOptions{}, err
	}
	if !ok {
		return loadOpts, nil
	}
	for key, value := range secrets.Values {
		if _, exists := loadOpts.ComposeVariables[key]; !exists {
			loadOpts.ComposeVariables[key] = value
		}
	}
	value, set := secrets.Get("FUDGE_ALLOW_INSECURE_S3")
	if !set {
		return loadOpts, nil
	}
	testMode := false
	if mode, ok := secrets.Get("FUDGE_E2E_TEST_MODE"); ok {
		testMode = testmode.EnabledBySecret(mode)
	}
	allowInsecure := value == "1" && testMode
	loadOpts.AllowInsecureS3 = &allowInsecure
	return loadOpts, nil
}

func cloneStringMap(values map[string]string) map[string]string {
	cloned := make(map[string]string, len(values))
	for key, value := range values {
		cloned[key] = value
	}
	return cloned
}
