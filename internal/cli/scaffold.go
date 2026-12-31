package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

type scaffoldResult struct {
	Dir                   string   `json:"dir"`
	Project               string   `json:"project"`
	Env                   string   `json:"env"`
	PublicKey             string   `json:"public_key,omitempty"`
	ConfigPath            string   `json:"config_path"`
	OverlayPath           string   `json:"overlay_path"`
	EnvFilePath           string   `json:"env_file_path"`
	PublicKeyPath         string   `json:"public_key_path"`
	ComposePath           string   `json:"compose_path"`
	GitignorePath         string   `json:"gitignore_path"`
	LiveTargetOverlayPath string   `json:"live_target_overlay_path,omitempty"`
	LiveTargetEnvFilePath string   `json:"live_target_env_file_path,omitempty"`
	Files                 []string `json:"files"`
	Updated               []string `json:"updated,omitempty"`
	Warnings              []string `json:"warnings,omitempty"`
	NextSteps             []string `json:"next_steps"`
}

type scaffoldFile struct {
	Path    string
	Content string
	Mode    os.FileMode
}

func runScaffold(_ context.Context, args []string, globals globalOptions) (int, any, error) {
	set := flagSetFor("scaffold")
	if err := parseUsageFlags(args, set); err != nil {
		return 2, nil, err
	}
	dir := set.value("dir")
	if dir == "" {
		dir = "."
	}
	project := set.value("project")
	if project == "" {
		project = "example"
	}
	if err := config.ValidateName(project); err != nil {
		return 2, nil, fmt.Errorf("%w: project name: %v", config.ErrUsage, err)
	}
	mode, err := scaffoldModeFromFlags(set, globals.EnvName)
	if err != nil {
		return 2, nil, err
	}
	liveEnv := globals.EnvName + "-live"
	result, liveContext := newScaffoldResult(dir, project, globals.EnvName, liveEnv, mode)
	publicKey, privateKey, signingKeyNeedsFill, err := scaffoldSigningKey(mode.onlyEnv, mode.onlyLive, result.ConfigPath)
	if err != nil {
		if errors.Is(err, config.ErrUsage) {
			return 2, nil, err
		}
		return 1, nil, err
	}
	result.PublicKey = publicKey
	var overlayUpdate *scaffoldOverlayUpdate
	if mode.onlyLive {
		overlayUpdate, err = productionOverlayUpdate(result.OverlayPath, liveContext)
		if err != nil {
			return 2, nil, fmt.Errorf("%w: %v", config.ErrUsage, err)
		}
	}
	files, err := scaffoldFiles(result, project, globals.EnvName, liveEnv, liveContext, privateKey, mode)
	if err != nil {
		return 2, nil, fmt.Errorf("%w: %v", config.ErrUsage, err)
	}
	for _, file := range files {
		result.Files = append(result.Files, file.Path)
	}
	result.NextSteps = scaffoldNextSteps(result, mode.withLiveTarget, mode.onlyLive, signingKeyNeedsFill)
	if err := writeScaffold(dir, files); err != nil {
		return 2, nil, err
	}
	if overlayUpdate != nil {
		if err := writeScaffoldOverlayUpdate(dir, *overlayUpdate); err != nil {
			for _, file := range files {
				_ = os.Remove(file.Path)
			}
			return 2, nil, fmt.Errorf("%w: update production overlay %s: %v", config.ErrUsage, overlayUpdate.Path, err)
		}
		result.Updated = append(result.Updated, overlayUpdate.Path)
	}
	return 0, result, nil
}

type scaffoldMode struct {
	onlyEnv        bool
	onlyLive       bool
	withLiveTarget bool
}

func scaffoldModeFromFlags(set *flagSet, envName string) (scaffoldMode, error) {
	mode := scaffoldMode{onlyEnv: set.bool("only-env"), onlyLive: set.bool("only-live-target")}
	if mode.onlyEnv && mode.onlyLive {
		return mode, fmt.Errorf("%w: --only-env and --only-live-target are mutually exclusive", config.ErrUsage)
	}
	mode.withLiveTarget = set.bool("with-live-target") || mode.onlyLive
	if mode.withLiveTarget {
		if err := config.ValidateName(envName + "-live"); err != nil {
			return mode, fmt.Errorf("%w: live target environment name: %v", config.ErrUsage, err)
		}
	}
	return mode, nil
}

func newScaffoldResult(dir, project, env, liveEnv string, mode scaffoldMode) (*scaffoldResult, string) {
	result := &scaffoldResult{
		Dir:           dir,
		Project:       project,
		Env:           env,
		ConfigPath:    filepath.Join(dir, "fudge.toml"),
		OverlayPath:   filepath.Join(dir, "fudge."+env+".toml"),
		EnvFilePath:   filepath.Join(dir, "env."+env+".sh"),
		PublicKeyPath: filepath.Join(dir, "fudge."+env+".signing.pub"),
		ComposePath:   filepath.Join(dir, "compose.yaml"),
		GitignorePath: filepath.Join(dir, ".gitignore"),
	}
	liveContext := ""
	if mode.withLiveTarget {
		liveContext = project + "-" + env + "-live"
		result.LiveTargetOverlayPath = filepath.Join(dir, "fudge."+liveEnv+".toml")
		result.LiveTargetEnvFilePath = filepath.Join(dir, "env."+liveEnv+".sh")
	}
	return result, liveContext
}

func scaffoldFiles(result *scaffoldResult, project, env, liveEnv, liveContext, privateKey string, mode scaffoldMode) ([]scaffoldFile, error) {
	files := []scaffoldFile{}
	if !mode.onlyEnv && !mode.onlyLive {
		baseFiles, err := baseScaffoldFiles(result, project, env, liveContext, privateKey)
		if err != nil {
			return nil, err
		}
		files = append(files, baseFiles...)
	}
	if mode.onlyEnv {
		files = append(files, scaffoldFile{Path: result.EnvFilePath, Content: scaffoldEnvFile(project, env, privateKey), Mode: 0o600})
	}
	if mode.onlyLive || (mode.withLiveTarget && !mode.onlyEnv) {
		files = append(files, scaffoldFile{
			Path:    result.LiveTargetOverlayPath,
			Content: scaffoldLiveTargetTOML(project, env, liveEnv, liveContext),
			Mode:    0o644,
		})
	}
	if mode.withLiveTarget {
		files = append(files, scaffoldFile{
			Path:    result.LiveTargetEnvFilePath,
			Content: scaffoldLiveTargetEnvFile(project, liveEnv),
			Mode:    0o600,
		})
	}
	return files, nil
}

func scaffoldSigningKey(onlyEnv, onlyLive bool, configPath string) (string, string, bool, error) {
	if onlyLive {
		return "", "", false, nil
	}
	if onlyEnv {
		existingKey, exists, err := existingSigningPublicKey(configPath)
		if err != nil {
			return "", "", false, fmt.Errorf("%w: read existing %s: %v", config.ErrUsage, configPath, err)
		}
		if exists {
			return existingKey, "", true, nil
		}
	}
	publicKey, privateKey, err := sign.GenerateKeyPair()
	if err != nil {
		return "", "", false, err
	}
	return publicKey, privateKey, false, nil
}

func baseScaffoldFiles(result *scaffoldResult, project, env, liveContext, privateKey string) ([]scaffoldFile, error) {
	files := []scaffoldFile{
		{Path: result.ConfigPath, Content: scaffoldBaseTOML(project, result.PublicKey), Mode: 0o644},
		{Path: result.OverlayPath, Content: scaffoldOverlayTOML(project, env, liveContext), Mode: 0o644},
		{Path: result.EnvFilePath, Content: scaffoldEnvFile(project, env, privateKey), Mode: 0o600},
		{Path: result.PublicKeyPath, Content: result.PublicKey + "\n", Mode: 0o644},
	}
	composeExists, err := pathExists(result.ComposePath)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", result.ComposePath, err)
	}
	if !composeExists {
		files = append(files, scaffoldFile{Path: result.ComposePath, Content: scaffoldComposeYAML(), Mode: 0o644})
	}
	gitignoreExists, err := pathExists(result.GitignorePath)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", result.GitignorePath, err)
	}
	if !gitignoreExists {
		files = append(files, scaffoldFile{Path: result.GitignorePath, Content: scaffoldGitignore(), Mode: 0o644})
	} else if !gitignoreIgnoresEnvSh(result.GitignorePath, env, result.LiveTargetEnvFilePath != "") {
		result.Warnings = append(result.Warnings, fmt.Sprintf("existing %s does not ignore env.*.sh; add it to keep operator secrets out of version control", result.GitignorePath))
	}
	return files, nil
}

func scaffoldNextSteps(result *scaffoldResult, withLiveTarget, onlyLive, signingKeyNeedsFill bool) []string {
	fields := []string{
		"FUDGE_S3_WRITE_ACCESS_KEY_ID", "FUDGE_S3_WRITE_SECRET_ACCESS_KEY",
		"FUDGE_S3_PEER_ACCESS_KEY_ID", "FUDGE_S3_PEER_SECRET_ACCESS_KEY",
		"FUDGE_S3_READONLY_ACCESS_KEY_ID", "FUDGE_S3_READONLY_SECRET_ACCESS_KEY",
		"RESTIC_PASSWORD", "RESTIC_PASSWORD_PEER", "RESTIC_PASSWORD_DRILL",
	}
	if signingKeyNeedsFill {
		fields = append(fields, "FUDGE_SIGNING_PRIVATE_KEY")
	}
	steps := []string{}
	if !onlyLive {
		steps = append(steps, "fill "+strings.Join(fields, ", ")+" in "+result.EnvFilePath)
	}
	if withLiveTarget {
		steps = append(steps, "fill FUDGE_S3_ACCESS_KEY_ID, FUDGE_S3_SECRET_ACCESS_KEY, RESTIC_PASSWORD in "+result.LiveTargetEnvFilePath)
	}
	if onlyLive {
		steps = append(steps, "review live-target host and drivers in "+result.LiveTargetOverlayPath)
	} else {
		steps = append(steps, "review host addresses, S3 endpoint/bucket, and drivers in "+result.OverlayPath+" and "+result.ComposePath)
	}
	if !withLiveTarget {
		steps = append(steps, fmt.Sprintf("to add live drills later, run: fudgectl --config %s --env %s scaffold --dir %s --project %s --only-live-target", result.ConfigPath, result.Env, result.Dir, result.Project))
	}
	if onlyLive {
		liveEnv := liveEnvNameFromPath(result.LiveTargetEnvFilePath)
		steps = append(steps,
			fmt.Sprintf("run: fudgectl --config %s --env %s config validate", result.ConfigPath, liveEnv),
			fmt.Sprintf("run: fudgectl --config %s --env %s iam policy --role live-target", result.ConfigPath, liveEnv),
			fmt.Sprintf("run: fudgectl --config %s --env %s init --allow-tofu", result.ConfigPath, liveEnv),
			fmt.Sprintf("run: fudgectl --config %s --env %s sync", result.ConfigPath, liveEnv),
			fmt.Sprintf("run: fudgectl --config %s --env %s doctor", result.ConfigPath, liveEnv),
			fmt.Sprintf("run: fudgectl --config %s --env %s drill live", result.ConfigPath, result.Env),
		)
		return steps
	}
	steps = append(steps,
		fmt.Sprintf("run: fudgectl --config %s --env %s config validate", result.ConfigPath, result.Env),
		fmt.Sprintf("run: fudgectl --config %s --env %s iam policy --role coordinator", result.ConfigPath, result.Env),
		fmt.Sprintf("run: fudgectl --config %s --env %s init --allow-tofu", result.ConfigPath, result.Env),
		fmt.Sprintf("run: fudgectl --config %s --env %s sync", result.ConfigPath, result.Env),
		fmt.Sprintf("run: fudgectl --config %s --env %s doctor", result.ConfigPath, result.Env),
		fmt.Sprintf("run: fudgectl --config %s --env %s backup run", result.ConfigPath, result.Env),
		fmt.Sprintf("run: fudgectl --config %s --env %s drill offline", result.ConfigPath, result.Env),
	)
	if withLiveTarget {
		liveEnv := liveEnvNameFromPath(result.LiveTargetEnvFilePath)
		steps = append(steps,
			fmt.Sprintf("run: fudgectl --config %s --env %s config validate", result.ConfigPath, liveEnv),
			fmt.Sprintf("run: fudgectl --config %s --env %s iam policy --role live-target", result.ConfigPath, liveEnv),
			fmt.Sprintf("run: fudgectl --config %s --env %s init --allow-tofu", result.ConfigPath, liveEnv),
			fmt.Sprintf("run: fudgectl --config %s --env %s sync", result.ConfigPath, liveEnv),
			fmt.Sprintf("run: fudgectl --config %s --env %s doctor", result.ConfigPath, liveEnv),
			fmt.Sprintf("run: fudgectl --config %s --env %s drill live", result.ConfigPath, result.Env),
		)
	}
	return steps
}

func existingSigningPublicKey(configPath string) (string, bool, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	var raw struct {
		Signing struct {
			PublicKey string `toml:"public_key"`
		} `toml:"signing"`
	}
	if _, err := toml.Decode(string(data), &raw); err != nil {
		return "", false, err
	}
	publicKey := strings.TrimSpace(raw.Signing.PublicKey)
	if publicKey == "" {
		return "", false, fmt.Errorf("[signing].public_key is required in existing config")
	}
	if _, err := sign.ParsePublicKey(publicKey); err != nil {
		return "", false, fmt.Errorf("[signing].public_key: %w", err)
	}
	return publicKey, true, nil
}

func pathExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func gitignoreIgnoresEnvSh(path, envName string, withLiveTarget bool) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	targets := []string{"env." + envName + ".sh"}
	if withLiveTarget {
		targets = append(targets, "env."+envName+"-live.sh")
	}
	lines := strings.Split(string(data), "\n")
	for _, target := range targets {
		ignored := false
		for _, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			negate := strings.HasPrefix(line, "!")
			if negate {
				line = strings.TrimPrefix(line, "!")
			}
			pattern := strings.TrimPrefix(line, "/")
			if matched, err := filepath.Match(pattern, target); err == nil && matched {
				ignored = !negate
			}
		}
		if !ignored {
			return false
		}
	}
	return true
}

func liveEnvNameFromPath(path string) string {
	base := filepath.Base(path)
	return strings.TrimSuffix(strings.TrimPrefix(base, "env."), ".sh")
}

func writeScaffold(dir string, files []scaffoldFile) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("%w: create scaffold directory %s: %v", config.ErrUsage, dir, err)
	}
	if err := ensureScaffoldTargetsAbsent(files); err != nil {
		return err
	}
	created := make([]string, 0, len(files))
	for _, file := range files {
		createdFile, err := writeScaffoldFile(file)
		if createdFile {
			created = append(created, file.Path)
		}
		if err != nil {
			for _, path := range created {
				_ = os.Remove(path)
			}
			return fmt.Errorf("write scaffold file %s: %w", file.Path, err)
		}
	}
	return nil
}

func ensureScaffoldTargetsAbsent(files []scaffoldFile) error {
	for _, file := range files {
		_, err := os.Lstat(file.Path)
		if err == nil {
			return fmt.Errorf("%w: scaffold target %s already exists; refusing to overwrite", config.ErrUsage, file.Path)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: inspect scaffold target %s: %v", config.ErrUsage, file.Path, err)
		}
	}
	return nil
}

func writeScaffoldFile(file scaffoldFile) (bool, error) {
	handle, err := os.OpenFile(file.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, file.Mode)
	if err != nil {
		return false, err
	}
	_, writeErr := handle.WriteString(file.Content)
	closeErr := handle.Close()
	if writeErr != nil {
		return true, writeErr
	}
	if closeErr != nil {
		return true, closeErr
	}
	return true, os.Chmod(file.Path, file.Mode)
}

type scaffoldOverlayUpdate struct {
	Path    string
	Content string
	Mode    os.FileMode
}

func productionOverlayUpdate(path, liveContext string) (*scaffoldOverlayUpdate, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("production overlay %s is missing; run scaffold without --only-live-target first or pass the matching --env/--dir", path)
		}
		return nil, fmt.Errorf("inspect production overlay %s: %v", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("production overlay %s must be a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read production overlay %s: %v", path, err)
	}
	raw := map[string]any{}
	if _, err := toml.Decode(string(data), &raw); err != nil {
		return nil, fmt.Errorf("production overlay %s is malformed TOML: %v; fix the file or regenerate it", path, err)
	}
	liveEvery, err := liveEveryFromOverlay(path, raw)
	if err != nil {
		return nil, err
	}
	updated, err := updateDrillSection(string(data), liveContext, liveEvery)
	if err != nil {
		return nil, fmt.Errorf("update production overlay %s: %v", path, err)
	}
	return &scaffoldOverlayUpdate{Path: path, Content: updated, Mode: info.Mode().Perm()}, nil
}

func liveEveryFromOverlay(path string, raw map[string]any) (string, error) {
	liveEvery := "90d"
	drillRaw, exists := raw["drill"]
	if !exists {
		return liveEvery, nil
	}
	drill, ok := drillRaw.(map[string]any)
	if !ok {
		return "", fmt.Errorf("production overlay %s [drill] must be a table", path)
	}
	if liveTarget, _ := drill["live_target"].(bool); liveTarget {
		return "", fmt.Errorf("production overlay %s declares [drill].live_target = true; run --only-live-target against the production env, not the live-target env", path)
	}
	value, exists := drill["live_every"]
	if !exists {
		return liveEvery, nil
	}
	current, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("production overlay %s [drill].live_every must be a string", path)
	}
	if strings.TrimSpace(current) != "" && current != "off" {
		return current, nil
	}
	return liveEvery, nil
}

func updateDrillSection(content, liveContext, liveEvery string) (string, error) {
	lines := strings.Split(content, "\n")
	drillStart, drillEnd, err := findDrillSection(lines)
	if err != nil {
		return "", err
	}
	if drillStart < 0 {
		return appendDrillSection(content, liveContext, liveEvery), nil
	}
	foundContext, foundEvery := applyDrillValues(lines, drillStart, drillEnd, liveContext, liveEvery)
	insertAt := drillInsertIndex(lines, drillStart, drillEnd)
	additions := drillAdditions(foundContext, foundEvery, liveContext, liveEvery)
	if len(additions) > 0 {
		lines = insertLines(lines, insertAt, additions)
	}
	return strings.Join(lines, "\n"), nil
}

func findDrillSection(lines []string) (int, int, error) {
	drillStart := -1
	for index, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "[drill]" {
			if drillStart >= 0 {
				return 0, 0, fmt.Errorf("[drill] section declared more than once")
			}
			drillStart = index
			continue
		}
		if drillStart >= 0 && index > drillStart && strings.HasPrefix(trimmed, "[") {
			return drillStart, index, nil
		}
	}
	if drillStart < 0 {
		return -1, len(lines), nil
	}
	return drillStart, len(lines), nil
}

func appendDrillSection(content, liveContext, liveEvery string) string {
	prefix := content
	if prefix != "" {
		if !strings.HasSuffix(prefix, "\n") {
			prefix += "\n"
		}
		prefix += "\n"
	}
	return prefix + fmt.Sprintf("[drill]\nlive_context = %q\nlive_every = %q\n", liveContext, liveEvery)
}

func applyDrillValues(lines []string, drillStart, drillEnd int, liveContext, liveEvery string) (bool, bool) {
	foundContext := false
	foundEvery := false
	for index := drillStart + 1; index < drillEnd; index++ {
		key, ok := tomlSectionKey(lines[index])
		if !ok {
			continue
		}
		switch key {
		case "live_context":
			lines[index] = replaceTomlStringValue(lines[index], liveContext)
			foundContext = true
		case "live_every":
			lines[index] = replaceTomlStringValue(lines[index], liveEvery)
			foundEvery = true
		}
	}
	return foundContext, foundEvery
}

func drillInsertIndex(lines []string, drillStart, drillEnd int) int {
	insertAt := drillEnd
	for insertAt-1 > drillStart && strings.TrimSpace(lines[insertAt-1]) == "" {
		insertAt--
	}
	return insertAt
}

func drillAdditions(foundContext, foundEvery bool, liveContext, liveEvery string) []string {
	additions := []string{}
	if !foundContext {
		additions = append(additions, fmt.Sprintf("live_context = %q", liveContext))
	}
	if !foundEvery {
		additions = append(additions, fmt.Sprintf("live_every = %q", liveEvery))
	}
	return additions
}

func insertLines(lines []string, at int, additions []string) []string {
	updated := make([]string, 0, len(lines)+len(additions))
	updated = append(updated, lines[:at]...)
	updated = append(updated, additions...)
	updated = append(updated, lines[at:]...)
	return updated
}

func tomlSectionKey(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "[") {
		return "", false
	}
	equals := strings.IndexByte(trimmed, '=')
	if equals <= 0 {
		return "", false
	}
	key := strings.TrimSpace(trimmed[:equals])
	if key == "" || strings.ContainsAny(key, " \t.\"'") {
		return "", false
	}
	return key, true
}

func replaceTomlStringValue(line, value string) string {
	equals := strings.IndexByte(line, '=')
	if equals < 0 {
		return fmt.Sprintf("live_context = %q", value)
	}
	prefix := line[:equals+1]
	rest := line[equals+1:]
	leading := len(rest) - len(strings.TrimLeft(rest, " \t"))
	prefix += rest[:leading]
	body := rest[leading:]
	suffix := body[tomlValueTokenEnd(body):]
	return prefix + fmt.Sprintf("%q", value) + suffix
}

func tomlValueTokenEnd(body string) int {
	if body == "" {
		return 0
	}
	switch body[0] {
	case '"':
		return tomlDoubleQuotedValueEnd(body)
	case '\'':
		return tomlSingleQuotedValueEnd(body)
	default:
		return tomlBareValueEnd(body)
	}
}

func tomlDoubleQuotedValueEnd(body string) int {
	for index := 1; index < len(body); index++ {
		if body[index] == '\\' {
			index++
			continue
		}
		if body[index] == '"' {
			return index + 1
		}
	}
	return len(body)
}

func tomlSingleQuotedValueEnd(body string) int {
	if end := strings.IndexByte(body[1:], '\''); end >= 0 {
		return end + 2
	}
	return len(body)
}

func tomlBareValueEnd(body string) int {
	for index := 0; index < len(body); index++ {
		ch := body[index]
		if ch == ' ' || ch == '\t' {
			return index
		}
		if ch == '#' && (index == 0 || body[index-1] == ' ' || body[index-1] == '\t') {
			return index
		}
	}
	return len(body)
}

func writeScaffoldOverlayUpdate(dir string, update scaffoldOverlayUpdate) error {
	temp, err := os.CreateTemp(dir, ".scaffold-overlay-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()
	if _, err := temp.WriteString(update.Content); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Chmod(update.Mode); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, update.Path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func scaffoldBaseTOML(project, publicKey string) string {
	return fmt.Sprintf(`# Base fudgedr configuration generated by "fudgectl scaffold".
# Schema 1 is strict: unknown keys are rejected fail-closed.
# Environment-specific values belong in fudge.<env>.toml (maps merge, scalars replace).

schema = 1

[project]
name = %q
schedule = "daily 02:00"
compose = ["compose.yaml"]

[retention]
keep_last = 7
keep_failed_days = 7

[signing]
public_key = %q
`, project, publicKey)
}

func scaffoldOverlayTOML(project, env, liveContext string) string {
	machine := project + "-" + env + "-1"
	liveLine := "live_every = \"off\"\n"
	if liveContext != "" {
		liveLine = fmt.Sprintf("live_context = %q\n", liveContext)
	}
	return fmt.Sprintf(`# Environment overlay generated by "fudgectl scaffold".
# Maps ([hosts.*], [drivers.*]) merge by key; scalars and arrays replace.

uncloud_context = %q

[project]
coordinator = %q

[s3]
endpoint = "https://s3.example.com"
bucket = %q

[hosts.%s]
ssh = "root@203.0.113.10"

[drill]
host = "root@203.0.113.20"
%s
[quiesce]
services = ["app"]

# Replace this example component with your application's drivers.
[drivers.app_data]
type = "volume"
host = %q
service = "app"
volume = "app_data"
`, project+"-"+env, machine, project+"-"+env, machine, liveLine, machine)
}

func scaffoldLiveTargetTOML(project, env, liveEnv, liveContext string) string {
	liveMachine := project + "-" + liveEnv + "-1"
	return fmt.Sprintf(`# Live-target overlay generated by "fudgectl scaffold" (--with-live-target).
# Shares the production signing key (from fudge.toml) and S3 bucket.

uncloud_context = %q

[project]
coordinator = %q

[s3]
endpoint = "https://s3.example.com"
bucket = %q

[hosts.%s]
ssh = "root@203.0.113.30"

[drill]
offline_every = "off"
live_every = "off"
live_target = true

[quiesce]
services = ["app"]

[drivers.app_data]
type = "volume"
host = %q
service = "app"
volume = "app_data"
`, liveContext, liveMachine, project+"-"+env, liveMachine, liveMachine)
}

func scaffoldComposeYAML() string {
	return `# Minimal compose file generated by "fudgectl scaffold".
# Keep the app_data volume in sync with [drivers.app_data].
services:
  app:
    image: alpine:3.20
    command: ["sleep", "infinity"]
    volumes:
      - app_data:/data

volumes:
  app_data:
`
}

func scaffoldGitignore() string {
	return `# Generated by "fudgectl scaffold": keep operator secrets out of version control.
env.*.sh
*.signing.key
`
}

func scaffoldEnvFile(project, env, privateKey string) string {
	keyComment := "# Set FUDGE_SIGNING_PRIVATE_KEY to the private key matching [signing].public_key in fudge.toml."
	keyLine := `FUDGE_SIGNING_PRIVATE_KEY=""`
	if privateKey != "" {
		keyComment = "# The generated signing private key is embedded below; do not copy it elsewhere."
		keyLine = fmt.Sprintf("FUDGE_SIGNING_PRIVATE_KEY=%q", privateKey)
	}
	return fmt.Sprintf(`# Operator-side secret values for project %s environment %s.
# Keep this file mode 0600 and out of version control.
%s

FUDGE_S3_WRITE_ACCESS_KEY_ID=""
FUDGE_S3_WRITE_SECRET_ACCESS_KEY=""
FUDGE_S3_PEER_ACCESS_KEY_ID=""
FUDGE_S3_PEER_SECRET_ACCESS_KEY=""
FUDGE_S3_READONLY_ACCESS_KEY_ID=""
FUDGE_S3_READONLY_SECRET_ACCESS_KEY=""
RESTIC_PASSWORD=""
RESTIC_PASSWORD_PEER=""
RESTIC_PASSWORD_DRILL=""
%s
HEALTHCHECKS_API_KEY=""
HEALTHCHECKS_PING_KEY=""
`, project, env, keyComment, keyLine)
}

func scaffoldLiveTargetEnvFile(project, env string) string {
	return fmt.Sprintf(`# Operator-side secret values for live-target project %s environment %s.
# Keep this file mode 0600 and out of version control.

FUDGE_S3_ACCESS_KEY_ID=""
FUDGE_S3_SECRET_ACCESS_KEY=""
RESTIC_PASSWORD=""
`, project, env)
}
