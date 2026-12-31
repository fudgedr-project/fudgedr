package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxComposeYAMLNodes = 10000

var composeVarNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type composeFile struct {
	Services map[string]*composeService `yaml:"services"`
	Volumes  map[string]composeVolume   `yaml:"volumes"`
}

type composeVolume struct {
	Name     string          `yaml:"name"`
	External composeExternal `yaml:"external"`
}

func (v composeVolume) EffectiveName(key string) string {
	if v.Name != "" {
		return v.Name
	}
	if v.External.Name != "" {
		return v.External.Name
	}
	return key
}

type composeExternal struct {
	Name string
}

func (e *composeExternal) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return nil
		}
		var enabled bool
		if err := node.Decode(&enabled); err != nil {
			return fmt.Errorf("external must be a boolean or table")
		}
		return nil
	case yaml.MappingNode:
		var raw struct {
			Name string `yaml:"name"`
		}
		if err := node.Decode(&raw); err != nil {
			return err
		}
		e.Name = raw.Name
		return nil
	default:
		return fmt.Errorf("external must be a boolean or table")
	}
}

type composeService struct {
	Image     string
	Restart   string
	Volumes   []composeMount
	XMachines []string
}

type composeMount struct {
	Type   string
	Source string
	Target string
	Mode   string
}

type composeMountList []composeMount

func (m *composeMountList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("volumes must be a list")
	}
	for _, item := range node.Content {
		mount, err := decodeComposeMount(item)
		if err != nil {
			return err
		}
		*m = append(*m, mount)
	}
	return nil
}

func decodeComposeMount(node *yaml.Node) (composeMount, error) {
	switch node.Kind {
	case yaml.ScalarNode:
		return parseComposeMountString(node.Value), nil
	case yaml.MappingNode:
		var entry struct {
			Type     string `yaml:"type"`
			Source   string `yaml:"source"`
			Target   string `yaml:"target"`
			ReadOnly bool   `yaml:"read_only"`
		}
		if err := node.Decode(&entry); err != nil {
			return composeMount{}, err
		}
		mount := composeMount{Type: entry.Type, Source: entry.Source, Target: entry.Target}
		if entry.ReadOnly {
			mount.Mode = "ro"
		}
		if mount.Type == "" {
			if strings.HasPrefix(mount.Source, "/") || strings.HasPrefix(mount.Source, ".") {
				mount.Type = "bind"
			} else {
				mount.Type = "volume"
			}
		}
		return mount, nil
	default:
		return composeMount{}, fmt.Errorf("unsupported volume entry")
	}
}

var composeMountModePattern = regexp.MustCompile(`^[A-Za-z]+(,[A-Za-z]+)*$`)

func parseComposeMountString(value string) composeMount {
	parts := strings.Split(value, ":")
	switch len(parts) {
	case 1:
		return composeMount{Type: "anonymous", Target: parts[0]}
	case 2:
		if composeMountModePattern.MatchString(parts[1]) && strings.HasPrefix(parts[0], "/") {
			return composeMount{Type: "anonymous", Target: parts[0], Mode: parts[1]}
		}
		return composeMount{Type: mountTypeForSource(parts[0]), Source: parts[0], Target: parts[1]}
	default:
		return composeMount{
			Type:   mountTypeForSource(parts[0]),
			Source: parts[0],
			Target: parts[1],
			Mode:   strings.Join(parts[2:], ":"),
		}
	}
}

func mountTypeForSource(source string) string {
	if strings.HasPrefix(source, "/") || strings.HasPrefix(source, ".") || strings.HasPrefix(source, "~") {
		return "bind"
	}
	return "volume"
}

type machineList []string

func (m *machineList) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		for _, item := range strings.Split(node.Value, ",") {
			trimmed := strings.TrimSpace(item)
			if trimmed != "" {
				*m = append(*m, trimmed)
			}
		}
	case yaml.SequenceNode:
		for _, item := range node.Content {
			if item.Kind != yaml.ScalarNode {
				return fmt.Errorf("x-machines entries must be strings")
			}
			trimmed := strings.TrimSpace(item.Value)
			if trimmed != "" {
				*m = append(*m, trimmed)
			}
		}
	default:
		return fmt.Errorf("x-machines must be a string or list")
	}
	return nil
}

var forbiddenComposeServiceStorageKeys = map[string]bool{
	"mounts": true, "volumes_from": true, "extends": true, "devices": true,
}

func (s *composeService) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index].Value
			if forbiddenComposeServiceStorageKeys[key] {
				return fmt.Errorf("compose service uses unsupported storage key %q", key)
			}
		}
	}
	var raw struct {
		Image     string           `yaml:"image"`
		Restart   string           `yaml:"restart"`
		Volumes   composeMountList `yaml:"volumes"`
		XMachines machineList      `yaml:"x-machines"`
	}
	if err := node.Decode(&raw); err != nil {
		return err
	}
	s.Image = raw.Image
	s.Restart = raw.Restart
	s.Volumes = raw.Volumes
	s.XMachines = raw.XMachines
	return nil
}

// ValidateCompose validates drivers and quiesce coverage against operator-local compose files.
func ValidateCompose(cfg *Config, configDir string) error {
	return ValidateComposeWithVariables(cfg, configDir, nil)
}

// ValidateComposeWithVariables validates compose files using env-file variables
// as a fallback when a variable is not present in the process environment.
func ValidateComposeWithVariables(cfg *Config, configDir string, variables map[string]string) error {
	if err := cfg.validateQuiesceDatastore(); err != nil {
		return err
	}
	merged, err := loadCompose(cfg, configDir, variables)
	if err != nil {
		return err
	}
	if err := validateUnusedIgnoreMounts(cfg, merged); err != nil {
		return err
	}
	declaredVolumes, declaredPaths, err := validateComposeDrivers(cfg, merged)
	if err != nil {
		return err
	}
	if err := validateEphemeralServiceMounts(cfg, merged, declaredVolumes, declaredPaths); err != nil {
		return err
	}
	if err := populateDatabaseDriverImagesFromCompose(cfg, merged, true); err != nil {
		return err
	}
	if err := validateQuiesceServices(cfg, merged); err != nil {
		return err
	}
	if err := validateStorageCoverage(cfg, merged, declaredVolumes, declaredPaths); err != nil {
		return err
	}
	return validateDatastoreServices(cfg, merged)
}

func validateComposeDrivers(cfg *Config, merged *composeFile) (map[string]string, map[string]string, error) {
	declaredVolumes := map[string]string{}
	declaredPaths := map[string]string{}
	for _, name := range cfg.DriverNames() {
		driver := cfg.Drivers[name]
		service, ok := merged.Services[driver.Service]
		if !ok {
			return nil, nil, fmt.Errorf("driver %q references unknown compose service %q", name, driver.Service)
		}
		if service == nil {
			return nil, nil, fmt.Errorf("driver %q references null compose service %q", name, driver.Service)
		}
		if err := validateDriverPlacement(name, driver, service); err != nil {
			return nil, nil, err
		}
		switch driver.Type {
		case "volume":
			if err := registerVolumeDriver(cfg, merged, name, driver, service, declaredVolumes); err != nil {
				return nil, nil, err
			}
		case "path":
			if err := registerPathDriver(cfg, merged, name, driver, service, declaredPaths); err != nil {
				return nil, nil, err
			}
		case "sqlite":
			if err := registerSQLiteDriver(cfg, merged, name, driver, service, declaredVolumes, declaredPaths); err != nil {
				return nil, nil, err
			}
		}
	}
	return declaredVolumes, declaredPaths, nil
}

func registerSQLiteDriver(cfg *Config, merged *composeFile, name string, driver DriverConfig, service *composeService, declaredVolumes, declaredPaths map[string]string) error {
	parent := path.Dir(driver.Path)
	if parent == "/" || parent == "." {
		return fmt.Errorf("sqlite driver %q path %q parent directory must not be root", name, driver.Path)
	}
	if driver.HostPath != "" {
		return registerSQLiteHostPath(name, driver, service, parent, declaredPaths)
	}
	if driver.Volume != "" {
		_, effective, ok := findSQLiteVolumeDefinition(merged, driver.Volume)
		if !ok {
			return fmt.Errorf("sqlite driver %q references unknown compose volume %q", name, driver.Volume)
		}
		if !serviceMountsVolumeAt(merged, service, effective, parent) {
			return fmt.Errorf("sqlite driver %q: service %q does not mount volume %q at database parent directory %q", name, driver.Service, driver.Volume, parent)
		}
		return registerSQLiteVolumeTarget(name, effective, declaredVolumes)
	}
	effective, ok := serviceVolumeAt(merged, service, parent)
	if !ok {
		if !serviceHasVolumeMountAt(service, parent) {
			return fmt.Errorf("sqlite driver %q: service %q must mount a volume at database parent directory %q or declare volume/host_path", name, driver.Service, parent)
		}
		return nil
	}
	return registerSQLiteVolumeTarget(name, effective, declaredVolumes)
}

func registerSQLiteVolumeTarget(name, effective string, declaredVolumes map[string]string) error {
	if effective == "" {
		return nil
	}
	if existing, ok := declaredVolumes[effective]; ok {
		return fmt.Errorf("volume %q is declared by both driver %q and %q", effective, existing, name)
	}
	declaredVolumes[effective] = name
	return nil
}

func serviceVolumeAt(merged *composeFile, service *composeService, target string) (string, bool) {
	if service == nil {
		return "", false
	}
	cleanedTarget := path.Clean(target)
	for _, mount := range service.Volumes {
		if mount.Type != "volume" || path.Clean(mount.Target) != cleanedTarget || mount.Source == "" {
			continue
		}
		if effective := resolvedVolumeName(merged, mount.Source); effective != "" {
			return effective, true
		}
	}
	return "", false
}

func registerSQLiteHostPath(name string, driver DriverConfig, service *composeService, parent string, declaredPaths map[string]string) error {
	if !serviceMountsBindAt(service, driver.HostPath, parent) {
		return fmt.Errorf("sqlite driver %q: service %q does not bind mount host_path %q at database parent directory %q", name, driver.Service, driver.HostPath, parent)
	}
	comparisonKey := canonicalizeHostPath(driver.HostPath)
	if existing, ok := declaredPaths[comparisonKey]; ok {
		return fmt.Errorf("path %q is declared by both driver %q and %q", driver.HostPath, existing, name)
	}
	declaredPaths[comparisonKey] = name
	return nil
}

func findSQLiteVolumeDefinition(merged *composeFile, declared string) (string, string, bool) {
	if definition, ok := merged.Volumes[declared]; ok {
		return declared, definition.EffectiveName(declared), true
	}
	for logical, definition := range merged.Volumes {
		if definition.EffectiveName(logical) == declared {
			return logical, declared, true
		}
	}
	return "", "", false
}

func serviceMountsVolumeAt(merged *composeFile, service *composeService, effectiveVolume, target string) bool {
	if service == nil {
		return false
	}
	cleanedTarget := path.Clean(target)
	for _, mount := range service.Volumes {
		if mount.Type != "volume" || path.Clean(mount.Target) != cleanedTarget {
			continue
		}
		if resolvedVolumeName(merged, mount.Source) == effectiveVolume {
			return true
		}
	}
	return false
}

func serviceHasVolumeMountAt(service *composeService, target string) bool {
	if service == nil {
		return false
	}
	cleanedTarget := path.Clean(target)
	for _, mount := range service.Volumes {
		if (mount.Type == "volume" || mount.Type == "anonymous") && path.Clean(mount.Target) == cleanedTarget {
			return true
		}
	}
	return false
}

func serviceMountsBindAt(service *composeService, source, target string) bool {
	if service == nil {
		return false
	}
	normalizedSource := canonicalizeHostPath(source)
	cleanedTarget := path.Clean(target)
	for _, mount := range service.Volumes {
		if mount.Type != "bind" || path.Clean(mount.Target) != cleanedTarget {
			continue
		}
		if canonicalizeHostPath(mount.Source) == normalizedSource {
			return true
		}
	}
	return false
}

func registerVolumeDriver(cfg *Config, merged *composeFile, name string, driver DriverConfig, service *composeService, declaredVolumes map[string]string) error {
	definition, ok := merged.Volumes[driver.Volume]
	if !ok {
		return fmt.Errorf("volume driver %q references unknown compose volume %q", name, driver.Volume)
	}
	effectiveVolume := definition.EffectiveName(driver.Volume)
	if !serviceMountsVolume(merged, service, effectiveVolume) {
		return fmt.Errorf("volume driver %q: service %q does not mount volume %q", name, driver.Service, driver.Volume)
	}
	if existing, ok := declaredVolumes[effectiveVolume]; ok {
		return fmt.Errorf("volume %q is declared by both driver %q and %q", effectiveVolume, existing, name)
	}
	declaredVolumes[effectiveVolume] = name
	for _, mountingService := range servicesMountingVolume(merged, effectiveVolume) {
		if !serviceQuiesced(cfg, mountingService) && !isOneShotService(merged.Services[mountingService]) {
			return fmt.Errorf("volume driver %q: service %q mounts volume %q and must be in [quiesce].services", name, mountingService, driver.Volume)
		}
	}
	return nil
}

func registerPathDriver(cfg *Config, merged *composeFile, name string, driver DriverConfig, service *composeService, declaredPaths map[string]string) error {
	targetPath := cleanConfiguredPath(driver.Path)
	if targetPath == "/" || targetPath == "." {
		return fmt.Errorf("path driver %q path %q is not a valid absolute directory", name, driver.Path)
	}
	if !serviceMountsBind(service, targetPath) {
		return fmt.Errorf("path driver %q: service %q does not bind mount %q", name, driver.Service, targetPath)
	}
	comparisonKey := canonicalizeHostPath(targetPath)
	if existing, ok := declaredPaths[comparisonKey]; ok {
		return fmt.Errorf("path %q is declared by both driver %q and %q", targetPath, existing, name)
	}
	declaredPaths[comparisonKey] = name
	if !serviceQuiesced(cfg, driver.Service) && !isOneShotService(service) {
		return fmt.Errorf("path driver %q: writer service %q must be in [quiesce].services", name, driver.Service)
	}
	return validateBindQuiesceCoverage(cfg, merged, name, targetPath)
}

func validateBindQuiesceCoverage(cfg *Config, merged *composeFile, driverName, targetPath string) error {
	serviceNames := make([]string, 0, len(merged.Services))
	for serviceName := range merged.Services {
		serviceNames = append(serviceNames, serviceName)
	}
	sort.Strings(serviceNames)
	for _, serviceName := range serviceNames {
		service := merged.Services[serviceName]
		if service == nil || serviceQuiesced(cfg, serviceName) || isOneShotService(service) {
			continue
		}
		for _, mount := range service.Volumes {
			if mount.Type != "bind" || mount.isReadOnly() {
				continue
			}
			source := canonicalizeHostPath(mount.Source)
			if pathsOverlap(source, targetPath) {
				return fmt.Errorf("path driver %q: service %q bind mounts overlapping path %q and must be in [quiesce].services", driverName, serviceName, source)
			}
		}
	}
	return nil
}

func pathsOverlap(first, second string) bool {
	first = canonicalizeHostPath(first)
	second = canonicalizeHostPath(second)
	if first == second {
		return true
	}
	return strings.HasPrefix(first, second+string(filepath.Separator)) || strings.HasPrefix(second, first+string(filepath.Separator))
}

func loadCompose(cfg *Config, configDir string, variables map[string]string) (*composeFile, error) {
	return loadComposePaths(cfg.Project.Compose, configDir, variables)
}

func rawComposePaths(raw map[string]any) []string {
	project, _ := raw["project"].(map[string]any)
	if project == nil {
		return nil
	}
	switch compose := project["compose"].(type) {
	case []any:
		paths := make([]string, 0, len(compose))
		for _, entry := range compose {
			if path, ok := entry.(string); ok {
				paths = append(paths, path)
			}
		}
		return paths
	case []string:
		return append([]string{}, compose...)
	default:
		return nil
	}
}

func loadComposePaths(paths []string, configDir string, variables map[string]string) (*composeFile, error) {
	merged := &composeFile{Services: map[string]*composeService{}, Volumes: map[string]composeVolume{}}
	for _, relative := range paths {
		path := relative
		if !filepath.IsAbs(path) {
			path = filepath.Join(configDir, relative)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read compose file %s: %w", path, err)
		}
		file, err := parseComposeFile(data, path, variables)
		if err != nil {
			return nil, err
		}
		if err := resolveComposeBindSources(file, filepath.Dir(path)); err != nil {
			return nil, err
		}
		if err := mergeCompose(merged, file); err != nil {
			return nil, err
		}
	}
	return merged, nil
}

func parseComposeFile(data []byte, sourcePath string, variables map[string]string) (*composeFile, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse compose file %s: %w", sourcePath, err)
	}
	if root.Kind != 0 {
		expanded, err := expandComposeYAML(&root)
		if err != nil {
			return nil, fmt.Errorf("compose file %s: %w", sourcePath, err)
		}
		root = *expanded
	}
	fileVariables, err := composeVariablesWithDotEnv(sourcePath, variables)
	if err != nil {
		return nil, fmt.Errorf("compose file %s: %w", sourcePath, err)
	}
	file := &composeFile{}
	if root.Kind == 0 {
		return file, nil
	}
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		if err := expandComposeNode(root.Content[0], fileVariables); err != nil {
			return nil, fmt.Errorf("compose file %s: %w", sourcePath, err)
		}
		if err := root.Content[0].Decode(file); err != nil {
			return nil, fmt.Errorf("parse compose file %s: %w", sourcePath, err)
		}
		if err := validateComposeEntries(file, sourcePath); err != nil {
			return nil, err
		}
		return file, nil
	}
	if err := expandComposeNode(&root, fileVariables); err != nil {
		return nil, fmt.Errorf("compose file %s: %w", sourcePath, err)
	}
	if err := root.Decode(file); err != nil {
		return nil, fmt.Errorf("parse compose file %s: %w", sourcePath, err)
	}
	if err := validateComposeEntries(file, sourcePath); err != nil {
		return nil, err
	}
	return file, nil
}

func validateComposeEntries(file *composeFile, sourcePath string) error {
	for name, service := range file.Services {
		if service == nil {
			return fmt.Errorf("compose file %s: service %q is null", sourcePath, name)
		}
		if err := validateComposeServiceMounts(name, service); err != nil {
			return fmt.Errorf("compose file %s: %w", sourcePath, err)
		}
	}
	return nil
}

func expandComposeYAML(root *yaml.Node) (*yaml.Node, error) {
	budget := maxComposeYAMLNodes
	return cloneComposeYAMLNode(root, map[*yaml.Node]bool{}, &budget)
}

func cloneComposeYAMLNode(node *yaml.Node, active map[*yaml.Node]bool, budget *int) (*yaml.Node, error) {
	if node == nil {
		return nil, nil
	}
	*budget--
	if *budget < 0 {
		return nil, fmt.Errorf("compose YAML expanded node count exceeds %d", maxComposeYAMLNodes)
	}
	switch node.Kind {
	case yaml.AliasNode:
		if node.Alias == nil {
			return nil, fmt.Errorf("compose YAML alias %q has no target", node.Value)
		}
		target := node.Alias
		if active[target] {
			return nil, fmt.Errorf("compose YAML alias cycle detected")
		}
		active[target] = true
		expanded, err := cloneComposeYAMLNode(target, active, budget)
		delete(active, target)
		return expanded, err
	case yaml.MappingNode:
		return cloneComposeYAMLMapping(node, active, budget)
	case yaml.DocumentNode, yaml.SequenceNode:
		cloned := shallowComposeYAMLNode(node)
		for _, child := range node.Content {
			expanded, err := cloneComposeYAMLNode(child, active, budget)
			if err != nil {
				return nil, err
			}
			cloned.Content = append(cloned.Content, expanded)
		}
		return cloned, nil
	default:
		return shallowComposeYAMLNode(node), nil
	}
}

func cloneComposeYAMLMapping(node *yaml.Node, active map[*yaml.Node]bool, budget *int) (*yaml.Node, error) {
	cloned := shallowComposeYAMLNode(node)
	explicit := []*yaml.Node{}
	merged := []*yaml.Node{}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, err := cloneComposeYAMLNode(node.Content[index], active, budget)
		if err != nil {
			return nil, err
		}
		value, err := cloneComposeYAMLNode(node.Content[index+1], active, budget)
		if err != nil {
			return nil, err
		}
		if key.Value == "<<" || key.Tag == "!!merge" {
			pairs, err := composeMergePairs(value)
			if err != nil {
				return nil, err
			}
			merged = append(merged, pairs...)
			continue
		}
		explicit = append(explicit, key, value)
	}
	seen := map[string]bool{}
	for index := 0; index+1 < len(explicit); index += 2 {
		seen[explicit[index].Value] = true
	}
	cloned.Content = append(cloned.Content, explicit...)
	for index := 0; index+1 < len(merged); index += 2 {
		if seen[merged[index].Value] {
			continue
		}
		seen[merged[index].Value] = true
		cloned.Content = append(cloned.Content, merged[index], merged[index+1])
	}
	return cloned, nil
}

func composeMergePairs(value *yaml.Node) ([]*yaml.Node, error) {
	switch value.Kind {
	case yaml.MappingNode:
		return append([]*yaml.Node{}, value.Content...), nil
	case yaml.SequenceNode:
		pairs := []*yaml.Node{}
		for _, item := range value.Content {
			if item.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("compose YAML merge key must reference a mapping or sequence of mappings")
			}
			pairs = append(pairs, item.Content...)
		}
		return pairs, nil
	default:
		return nil, fmt.Errorf("compose YAML merge key must reference a mapping or sequence of mappings")
	}
}

func shallowComposeYAMLNode(node *yaml.Node) *yaml.Node {
	cloned := *node
	cloned.Anchor = ""
	cloned.Alias = nil
	cloned.Content = nil
	return &cloned
}

func validateComposeServiceMounts(serviceName string, service *composeService) error {
	seenTargets := map[string]bool{}
	for index := range service.Volumes {
		mount := &service.Volumes[index]
		if strings.TrimSpace(mount.Target) == "" {
			return fmt.Errorf("service %q has a volume mount with an empty target", serviceName)
		}
		if !strings.HasPrefix(mount.Target, "/") {
			return fmt.Errorf("service %q volume target %q must be an absolute path", serviceName, mount.Target)
		}
		cleaned := path.Clean(mount.Target)
		if seenTargets[cleaned] {
			return fmt.Errorf("service %q has duplicate volume target %q", serviceName, cleaned)
		}
		seenTargets[cleaned] = true
		mount.Target = cleaned
		switch mount.Type {
		case "bind":
			if strings.TrimSpace(mount.Source) == "" {
				return fmt.Errorf("service %q bind mount %q requires a source", serviceName, cleaned)
			}
		case "volume":
			if mount.Source == "" {
				mount.Type = "anonymous"
			}
		case "tmpfs":
		}
	}
	return nil
}

func expandComposeNode(node *yaml.Node, variables map[string]string) error {
	if node.Kind == yaml.AliasNode || node.Anchor != "" {
		return fmt.Errorf("YAML anchors and aliases are not supported")
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		return expandComposeChildren(node.Content, variables)
	case yaml.MappingNode:
		return expandComposeMapping(node.Content, variables)
	case yaml.ScalarNode:
		return expandComposeScalar(node, variables)
	default:
		return nil
	}
}

func expandComposeChildren(children []*yaml.Node, variables map[string]string) error {
	for _, child := range children {
		if err := expandComposeNode(child, variables); err != nil {
			return err
		}
	}
	return nil
}

func expandComposeMapping(content []*yaml.Node, variables map[string]string) error {
	for index := 0; index+1 < len(content); index += 2 {
		key := content[index]
		if key.Value == "<<" || key.Tag == "!!merge" {
			return fmt.Errorf("YAML merge keys are not supported")
		}
		if err := expandComposeNode(content[index+1], variables); err != nil {
			return err
		}
	}
	return nil
}

func expandComposeScalar(node *yaml.Node, variables map[string]string) error {
	if node.Tag != "!!str" && !strings.Contains(node.Value, "$") {
		return nil
	}
	expanded, err := interpolateComposeString(node.Value, variables)
	if err != nil {
		return err
	}
	node.Value = expanded
	node.Tag = "!!str"
	return nil
}

func interpolateComposeString(input string, variables map[string]string) (string, error) {
	if !strings.Contains(input, "$") {
		return input, nil
	}
	var builder strings.Builder
	for index := 0; index < len(input); {
		if input[index] != '$' {
			builder.WriteByte(input[index])
			index++
			continue
		}
		replacement, next, handled, err := composeDollarExpression(input, index, variables)
		if err != nil {
			return "", err
		}
		if handled {
			builder.WriteString(replacement)
			index = next
			continue
		}
		builder.WriteByte('$')
		index++
	}
	return builder.String(), nil
}

func composeDollarExpression(input string, index int, variables map[string]string) (string, int, bool, error) {
	if index+1 >= len(input) {
		return "", index, false, nil
	}
	switch next := input[index+1]; {
	case next == '$':
		return "$", index + 2, true, nil
	case next == '{':
		closing := strings.IndexByte(input[index+2:], '}')
		if closing < 0 {
			return "", index, false, fmt.Errorf("unterminated variable interpolation in %q", input)
		}
		expression := input[index+2 : index+2+closing]
		value, err := resolveComposeVariable(expression, variables)
		if err != nil {
			return "", index, false, err
		}
		return value, index + 2 + closing + 1, true, nil
	case isComposeVarStart(next):
		end := index + 1
		for end < len(input) && isComposeVarChar(input[end]) {
			end++
		}
		value, err := resolveComposeVariable(input[index+1:end], variables)
		if err != nil {
			return "", index, false, err
		}
		return value, end, true, nil
	default:
		return "", index, false, nil
	}
}

func isComposeVarStart(char byte) bool {
	return (char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z') || char == '_'
}

func isComposeVarChar(char byte) bool {
	return isComposeVarStart(char) || (char >= '0' && char <= '9')
}

func parseComposeVariable(expression string) (name, operator, operand string) {
	for index := range len(expression) {
		if expression[index] == ':' && index+1 < len(expression) && (expression[index+1] == '-' || expression[index+1] == '?' || expression[index+1] == '+') {
			return expression[:index], expression[index : index+2], expression[index+2:]
		}
		if expression[index] == '-' || expression[index] == '?' || expression[index] == '+' {
			return expression[:index], expression[index : index+1], expression[index+1:]
		}
	}
	return expression, "", ""
}

func resolveComposeVariable(expression string, variables map[string]string) (string, error) {
	name, operator, operand := parseComposeVariable(expression)
	if !composeVarNamePattern.MatchString(name) {
		return "", fmt.Errorf("invalid variable interpolation %q", "${"+expression+"}")
	}
	value, set := os.LookupEnv(name)
	if !set {
		value, set = variables[name]
	}
	return resolveComposeOperator(expression, name, operator, operand, value, set)
}

func resolveComposeOperator(expression, name, operator, operand, value string, set bool) (string, error) {
	switch operator {
	case "":
		if !set {
			return "", fmt.Errorf("unresolved compose variable %s", name)
		}
		return value, nil
	case ":-":
		if !set || value == "" {
			return operand, nil
		}
		return value, nil
	case "-":
		if !set {
			return operand, nil
		}
		return value, nil
	case ":+":
		if set && value != "" {
			return operand, nil
		}
		return "", nil
	case "+":
		if set {
			return operand, nil
		}
		return "", nil
	case ":?", "?":
		return resolveRequiredComposeVariable(name, operator, operand, value, set)
	default:
		return "", fmt.Errorf("unsupported variable interpolation operator in %q", "${"+expression+"}")
	}
}

func resolveRequiredComposeVariable(name, operator, operand, value string, set bool) (string, error) {
	missing := !set || (operator == ":?" && value == "")
	if !missing {
		return value, nil
	}
	if operand == "" {
		return "", fmt.Errorf("compose variable %s is required", name)
	}
	return "", fmt.Errorf("compose variable %s: %s", name, operand)
}

func composeVariablesWithDotEnv(sourcePath string, variables map[string]string) (map[string]string, error) {
	dotenv, err := loadComposeDotEnv(filepath.Dir(sourcePath))
	if err != nil {
		return nil, err
	}
	if len(dotenv) == 0 {
		return variables, nil
	}
	merged := make(map[string]string, len(dotenv)+len(variables))
	for key, value := range dotenv {
		merged[key] = value
	}
	for key, value := range variables {
		merged[key] = value
	}
	return merged, nil
}

func loadComposeDotEnv(dir string) (map[string]string, error) {
	path := filepath.Join(dir, ".env")
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read compose .env %s: %w", path, err)
	}
	values := map[string]string{}
	for index, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		separator := strings.IndexByte(line, '=')
		if separator <= 0 {
			return nil, fmt.Errorf("compose .env %s line %d: expected KEY=VALUE", path, index+1)
		}
		key := strings.TrimSpace(line[:separator])
		if !composeVarNamePattern.MatchString(key) {
			return nil, fmt.Errorf("compose .env %s line %d: invalid key %q", path, index+1, key)
		}
		value, err := parseEnvValue(strings.TrimSpace(line[separator+1:]))
		if err != nil {
			return nil, fmt.Errorf("compose .env %s line %d: %w", path, index+1, err)
		}
		values[key] = value
	}
	return values, nil
}

func resolveComposeBindSources(merged *composeFile, configDir string) error {
	for name, service := range merged.Services {
		if service == nil {
			return fmt.Errorf("compose service %q is null", name)
		}
		for index := range service.Volumes {
			mount := &service.Volumes[index]
			if mount.Type != "bind" || mount.Source == "" || strings.HasPrefix(mount.Source, "~") {
				continue
			}
			resolved, err := resolveComposeBindSource(mount.Source, configDir)
			if err != nil {
				return err
			}
			mount.Source = resolved
		}
	}
	return nil
}

func resolveComposeBindSource(source, configDir string) (string, error) {
	resolved := source
	if !filepath.IsAbs(source) {
		abs, err := filepath.Abs(filepath.Join(configDir, source))
		if err != nil {
			return "", fmt.Errorf("resolve bind source %q: %w", source, err)
		}
		resolved = abs
	}
	cleaned := cleanConfiguredPath(resolved)
	if cleaned == "/" {
		return "", fmt.Errorf("bind source %q must not be the filesystem root", source)
	}
	return cleaned, nil
}

func mergeCompose(target, overlay *composeFile) error {
	if target.Services == nil {
		target.Services = map[string]*composeService{}
	}
	for name, service := range overlay.Services {
		if err := mergeComposeService(target, name, service); err != nil {
			return err
		}
	}
	if target.Volumes == nil {
		target.Volumes = map[string]composeVolume{}
	}
	for name, volume := range overlay.Volumes {
		target.Volumes[name] = volume
	}
	return nil
}

func mergeComposeService(target *composeFile, name string, service *composeService) error {
	if service == nil {
		return fmt.Errorf("compose service %q is null", name)
	}
	existing, ok := target.Services[name]
	if !ok || existing == nil {
		copied := *service
		target.Services[name] = &copied
		return nil
	}
	if service.Image != "" {
		existing.Image = service.Image
	}
	if service.Restart != "" {
		existing.Restart = service.Restart
	}
	if len(service.Volumes) > 0 {
		mergedVolumes, err := mergeComposeVolumes(existing.Volumes, service.Volumes)
		if err != nil {
			return err
		}
		existing.Volumes = mergedVolumes
	}
	if len(service.XMachines) > 0 {
		existing.XMachines = service.XMachines
	}
	return nil
}

func mergeComposeVolumes(base, overlay []composeMount) ([]composeMount, error) {
	merged := append([]composeMount(nil), base...)
	indexByTarget := make(map[string]int, len(merged))
	for index, mount := range merged {
		indexByTarget[mount.Target] = index
	}
	seenOverlay := map[string]bool{}
	for _, mount := range overlay {
		if mount.Target == "" {
			return nil, fmt.Errorf("compose service has a volume mount with an empty target")
		}
		if seenOverlay[mount.Target] {
			return nil, fmt.Errorf("compose service has duplicate volume target %q", mount.Target)
		}
		seenOverlay[mount.Target] = true
		if index, ok := indexByTarget[mount.Target]; ok {
			merged[index] = mount
			continue
		}
		indexByTarget[mount.Target] = len(merged)
		merged = append(merged, mount)
	}
	return merged, nil
}

func isOneShotService(service *composeService) bool {
	return service != nil && strings.EqualFold(strings.TrimSpace(service.Restart), "no")
}

func validateUnusedIgnoreMounts(cfg *Config, merged *composeFile) error {
	for _, entry := range cfg.Compose.IgnoreMounts {
		if !ignoreMountEntryMatches(merged, entry) {
			return fmt.Errorf("[compose].ignore_mounts entry %q does not match any compose mount", entry)
		}
	}
	return nil
}

func ignoreMountEntryMatches(merged *composeFile, entry string) bool {
	if strings.HasPrefix(entry, "/") {
		target := path.Clean(entry)
		for _, service := range merged.Services {
			if service == nil {
				continue
			}
			for _, mount := range service.Volumes {
				if path.Clean(mount.Target) == target {
					return true
				}
			}
		}
		return false
	}
	serviceName, target, ok := strings.Cut(entry, ":")
	if !ok {
		return false
	}
	service := merged.Services[serviceName]
	if service == nil {
		return false
	}
	cleanedTarget := path.Clean(target)
	for _, mount := range service.Volumes {
		if path.Clean(mount.Target) == cleanedTarget {
			return true
		}
	}
	return false
}

func validateEphemeralServiceMounts(cfg *Config, merged *composeFile, declaredVolumes, declaredPaths map[string]string) error {
	for _, serviceName := range cfg.Compose.EphemeralServices {
		service, ok := merged.Services[serviceName]
		if !ok || service == nil {
			return fmt.Errorf("[compose].ephemeral_services references unknown compose service %q", serviceName)
		}
		for _, mount := range service.Volumes {
			if err := validateEphemeralServiceMount(merged, serviceName, mount, declaredVolumes, declaredPaths); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateEphemeralServiceMount(merged *composeFile, serviceName string, mount composeMount, declaredVolumes, declaredPaths map[string]string) error {
	if mount.Type == "volume" {
		effectiveVolume := resolvedVolumeName(merged, mount.Source)
		if _, declared := declaredVolumes[effectiveVolume]; declared {
			return fmt.Errorf("[compose].ephemeral_services service %q must not mount declared volume %q", serviceName, mount.Source)
		}
		return nil
	}
	if mount.Type != "bind" {
		return nil
	}
	source := canonicalizeHostPath(mount.Source)
	for declared := range declaredPaths {
		if pathsOverlap(source, declared) {
			return fmt.Errorf("[compose].ephemeral_services service %q must not mount declared path %q", serviceName, mount.Source)
		}
	}
	return nil
}

func isEphemeralService(cfg *Config, serviceName string) bool {
	if cfg == nil {
		return false
	}
	for _, ephemeral := range cfg.Compose.EphemeralServices {
		if ephemeral == serviceName {
			return true
		}
	}
	return false
}

func mountIgnored(cfg *Config, serviceName, target string) bool {
	if cfg == nil {
		return false
	}
	cleanedTarget := path.Clean(target)
	for _, entry := range cfg.Compose.IgnoreMounts {
		if strings.HasPrefix(entry, "/") {
			if path.Clean(entry) == cleanedTarget {
				return true
			}
			continue
		}
		service, entryTarget, ok := strings.Cut(entry, ":")
		if ok && service == serviceName && path.Clean(entryTarget) == cleanedTarget {
			return true
		}
	}
	return false
}

func validateDriverPlacement(name string, driver DriverConfig, service *composeService) error {
	if service == nil {
		return fmt.Errorf("driver %q references null compose service %q", name, driver.Service)
	}
	if len(service.XMachines) == 0 {
		return nil
	}
	for _, machine := range service.XMachines {
		if machine == driver.Host {
			return nil
		}
	}
	return fmt.Errorf("driver %q host %q does not match compose x-machines %v for service %q", name, driver.Host, service.XMachines, driver.Service)
}

func serviceMountsVolume(merged *composeFile, service *composeService, effectiveVolume string) bool {
	if service == nil {
		return false
	}
	for _, mount := range service.Volumes {
		if mount.Type == "volume" && resolvedVolumeName(merged, mount.Source) == effectiveVolume {
			return true
		}
	}
	return false
}

func resolvedVolumeName(merged *composeFile, logicalName string) string {
	if definition, ok := merged.Volumes[logicalName]; ok {
		return definition.EffectiveName(logicalName)
	}
	return logicalName
}

func serviceMountsBind(service *composeService, path string) bool {
	if service == nil {
		return false
	}
	normalized := canonicalizeHostPath(path)
	for _, mount := range service.Volumes {
		if mount.Type == "bind" && canonicalizeHostPath(mount.Source) == normalized {
			return true
		}
	}
	return false
}

func servicesMountingVolume(merged *composeFile, effectiveVolume string) []string {
	names := []string{}
	for name, service := range merged.Services {
		if service != nil && serviceMountsVolumeWritable(merged, service, effectiveVolume) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func serviceMountsVolumeWritable(merged *composeFile, service *composeService, effectiveVolume string) bool {
	for _, mount := range service.Volumes {
		if mount.Type == "volume" && !mount.isReadOnly() && resolvedVolumeName(merged, mount.Source) == effectiveVolume {
			return true
		}
	}
	return false
}

func serviceQuiesced(cfg *Config, service string) bool {
	for _, quiesced := range cfg.Quiesce.Services {
		if quiesced == service {
			return true
		}
	}
	return false
}

func validateQuiesceServices(cfg *Config, merged *composeFile) error {
	for _, service := range cfg.Quiesce.Services {
		if entry, ok := merged.Services[service]; !ok || entry == nil {
			return fmt.Errorf("[quiesce].services references unknown compose service %q", service)
		}
	}
	return nil
}

func validateStorageCoverage(cfg *Config, merged *composeFile, declaredVolumes, declaredPaths map[string]string) error {
	serviceNames := make([]string, 0, len(merged.Services))
	for serviceName := range merged.Services {
		serviceNames = append(serviceNames, serviceName)
	}
	sort.Strings(serviceNames)
	for _, serviceName := range serviceNames {
		service := merged.Services[serviceName]
		if service == nil {
			return fmt.Errorf("compose service %q is null", serviceName)
		}
		for _, mount := range service.Volumes {
			if err := validateStorageMount(cfg, merged, serviceName, mount, declaredVolumes, declaredPaths); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateStorageMount(cfg *Config, merged *composeFile, serviceName string, mount composeMount, declaredVolumes, declaredPaths map[string]string) error {
	if mountIgnored(cfg, serviceName, mount.Target) {
		return nil
	}
	switch mount.Type {
	case "volume":
		effectiveVolume := resolvedVolumeName(merged, mount.Source)
		if _, ok := declaredVolumes[effectiveVolume]; ok {
			return nil
		}
		if !isDatastoreVolumeMount(cfg, serviceName, mount.Target) {
			return fmt.Errorf("undeclared volume %q mounted by service %q at %q (declare a [drivers.*] entry or add the target to [compose].ignore_mounts)", mount.Source, serviceName, mount.Target)
		}
	case "bind":
		if mount.isReadOnly() {
			return nil
		}
		if _, ok := declaredPaths[canonicalizeHostPath(mount.Source)]; !ok {
			return fmt.Errorf("service %q has undeclared bind mount %q (declare a [drivers.*] entry or add the target to [compose].ignore_mounts)", serviceName, mount.Source)
		}
	case "anonymous":
		if !isDatastoreVolumeMount(cfg, serviceName, mount.Target) {
			return fmt.Errorf("service %q has undeclared anonymous volume at %q (declare a [drivers.*] entry or add the target to [compose].ignore_mounts)", serviceName, mount.Target)
		}
	case "tmpfs":
		return nil
	default:
		return fmt.Errorf("service %q has unsupported mount type %q at %q", serviceName, mount.Type, mount.Target)
	}
	return nil
}

func (m composeMount) isReadOnly() bool {
	for _, part := range strings.Split(m.Mode, ",") {
		if strings.TrimSpace(part) == "ro" {
			return true
		}
	}
	return false
}

func isDatastoreVolumeMount(cfg *Config, serviceName, target string) bool {
	cleaned := path.Clean(target)
	for _, driver := range cfg.Drivers {
		if driver.Service != serviceName {
			continue
		}
		switch driver.Type {
		case "postgres":
			if cleaned == datastoreDataDir(driver, "/var/lib/postgresql/data") {
				return true
			}
		case "mysql":
			if cleaned == datastoreDataDir(driver, "/var/lib/mysql") {
				return true
			}
		case "sqlite":
			parent := path.Dir(driver.Path)
			if cleaned != "/" && parent != "/" && cleaned == parent {
				return true
			}
		}
	}
	return false
}

func datastoreDataDir(driver DriverConfig, defaultDir string) string {
	if driver.DataDir == "" {
		return defaultDir
	}
	return path.Clean(driver.DataDir)
}

func containsString(items []string, wanted string) bool {
	for _, item := range items {
		if item == wanted {
			return true
		}
	}
	return false
}

// Supported datastore policy: image references are normalized to a repository
// name (registry, tag, and digest stripped, official library/ prefix removed).
// Only official postgres/mysql/mariadb repositories require and accept a
// matching driver; known unsupported datastore repositories are rejected; all
// other images are treated as application services.
var supportedDatastoreDrivers = map[string]string{
	"postgres": "postgres",
	"mysql":    "mysql",
	"mariadb":  "mysql",
}

var unsupportedDatastoreRepositories = map[string]bool{
	"redis": true, "valkey": true, "mongo": true, "mongodb": true,
	"clickhouse": true, "clickhouse-server": true, "elasticsearch": true, "opensearch": true,
	"rabbitmq": true, "memcached": true, "cassandra": true, "couchdb": true,
	"influxdb": true, "neo4j": true,
}

var ephemeralCacheQueueRepositories = map[string]bool{
	"redis": true, "valkey": true, "memcached": true, "rabbitmq": true,
}

func normalizeComposeImageRepo(image string) string {
	trimmed := strings.ToLower(strings.TrimSpace(image))
	if trimmed == "" {
		return ""
	}
	if at := strings.IndexByte(trimmed, '@'); at >= 0 {
		trimmed = trimmed[:at]
	}
	lastSlash := strings.LastIndexByte(trimmed, '/')
	if colon := strings.LastIndexByte(trimmed, ':'); colon > lastSlash {
		trimmed = trimmed[:colon]
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		parts = parts[1:]
	}
	if len(parts) > 1 && parts[0] == "library" {
		parts = parts[1:]
	}
	return strings.Join(parts, "/")
}

func composeImageBaseName(repository string) string {
	if slash := strings.LastIndexByte(repository, '/'); slash >= 0 {
		return repository[slash+1:]
	}
	return repository
}

func requiredDatastoreDriver(repository string) string {
	if driverType, ok := supportedDatastoreDrivers[repository]; ok {
		return driverType
	}
	switch composeImageBaseName(repository) {
	case "postgres", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	default:
		return ""
	}
}

func validateDatastoreServices(cfg *Config, merged *composeFile) error {
	serviceNames := make([]string, 0, len(merged.Services))
	for serviceName := range merged.Services {
		serviceNames = append(serviceNames, serviceName)
	}
	sort.Strings(serviceNames)
	for _, serviceName := range serviceNames {
		service := merged.Services[serviceName]
		if service == nil {
			return fmt.Errorf("compose service %q is null", serviceName)
		}
		if isEphemeralService(cfg, serviceName) {
			continue
		}
		repository := normalizeComposeImageRepo(service.Image)
		if repository == "" {
			continue
		}
		if unsupportedDatastoreRepositories[repository] || unsupportedDatastoreRepositories[composeImageBaseName(repository)] {
			if ephemeralCacheQueueRepositories[repository] || ephemeralCacheQueueRepositories[composeImageBaseName(repository)] {
				return fmt.Errorf("service %q uses unsupported datastore image %q (cache/queue datastore: fudgedr does not back up this datastore; declare the service in [compose].ephemeral_services if its data is ephemeral, or use a supported backed-up driver)", serviceName, service.Image)
			}
			return fmt.Errorf("service %q uses unsupported datastore image %q (declare the service in [compose].ephemeral_services if short-lived)", serviceName, service.Image)
		}
		requiredType := requiredDatastoreDriver(repository)
		if requiredType == "" {
			continue
		}
		if !hasDriverForService(cfg, serviceName, requiredType) {
			return fmt.Errorf("service %q (%s) has no %s driver", serviceName, service.Image, requiredType)
		}
	}
	return nil
}

func hasDriverForService(cfg *Config, serviceName, driverType string) bool {
	for _, driver := range cfg.Drivers {
		if driver.Service == serviceName && driver.Type == driverType {
			return true
		}
	}
	return false
}
