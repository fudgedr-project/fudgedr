package config

import (
	"fmt"
	"path/filepath"

	"github.com/BurntSushi/toml"
)

func RenderHostShippedTOML(canonical []byte) ([]byte, error) {
	var raw map[string]any
	if _, err := toml.Decode(string(canonical), &raw); err != nil {
		return nil, fmt.Errorf("parse canonical config for host rendering: %w", err)
	}
	if drill, ok := raw["drill"].(map[string]any); ok {
		delete(drill, "live_verify_command")
	}
	if project, ok := raw["project"].(map[string]any); ok {
		delete(project, "compose")
	}
	delete(raw, "compose")
	return RenderTOML(raw)
}

// cleanConfiguredPath cleans a host path lexically while preserving its final
// component so host-side symlink preflight can reject configured symlinks.
func cleanConfiguredPath(value string) string {
	return filepath.Clean(value)
}

// canonicalizeHostPath canonicalizes only ancestor directories of a path and
// preserves the final component, so comparisons detect aliases through
// symlinked parents without silently resolving a configured final symlink.
func canonicalizeHostPath(value string) string {
	cleaned := filepath.Clean(value)
	if cleaned == "/" || cleaned == "." || cleaned == "" {
		return cleaned
	}
	parent := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	resolvedParent := resolveExistingAncestor(parent)
	if resolvedParent == "" {
		return cleaned
	}
	return filepath.Join(resolvedParent, base)
}

func resolveExistingAncestor(parent string) string {
	current := parent
	suffix := []string{}
	for {
		if resolved, err := filepath.EvalSymlinks(current); err == nil {
			return filepath.Join(append([]string{resolved}, suffix...)...)
		}
		next := filepath.Dir(current)
		if next == current {
			return ""
		}
		suffix = append([]string{filepath.Base(current)}, suffix...)
		current = next
	}
}

func populateComposeDriverImagesFrom(raw map[string]any, cfg *Config, merged *composeFile) {
	if cfg == nil || merged == nil {
		return
	}
	_ = populateDatabaseDriverImagesFromCompose(cfg, merged, false)
	populateComposeDriverVolumesFrom(raw, cfg, merged)
	drivers, _ := raw["drivers"].(map[string]any)
	for _, name := range cfg.DriverNames() {
		driver := cfg.Drivers[name]
		if !isDatabaseDriverType(driver.Type) || driver.Image == "" {
			continue
		}
		entry, ok := drivers[name].(map[string]any)
		if !ok {
			continue
		}
		if _, set := entry["image"]; !set {
			entry["image"] = driver.Image
		}
	}
}

func populateComposeDriverVolumesFrom(raw map[string]any, cfg *Config, merged *composeFile) {
	if cfg == nil || merged == nil {
		return
	}
	drivers, _ := raw["drivers"].(map[string]any)
	for _, name := range cfg.DriverNames() {
		driver := cfg.Drivers[name]
		if (driver.Type != "sqlite" && driver.Type != "volume") || driver.Volume == "" {
			continue
		}
		definition, ok := merged.Volumes[driver.Volume]
		if !ok {
			continue
		}
		effective := definition.EffectiveName(driver.Volume)
		if effective == driver.Volume {
			continue
		}
		entry, ok := drivers[name].(map[string]any)
		if !ok {
			continue
		}
		entry["volume"] = effective
	}
}

func isDatabaseDriverType(driverType string) bool {
	return driverType == "postgres" || driverType == "mysql" || driverType == "sqlite"
}

func populateDatabaseDriverImagesFromCompose(cfg *Config, merged *composeFile, strict bool) error {
	if cfg == nil || merged == nil {
		return nil
	}
	for _, name := range cfg.DriverNames() {
		driver := cfg.Drivers[name]
		if !isDatabaseDriverType(driver.Type) || driver.Image != "" {
			continue
		}
		service, ok := merged.Services[driver.Service]
		if !ok || service == nil {
			continue
		}
		image, err := databaseDriverImageFromService(name, driver, service, strict)
		if err != nil {
			return err
		}
		if image == "" {
			continue
		}
		driver.Image = image
		cfg.Drivers[name] = driver
	}
	if strict {
		return validateDatabaseDriverImages(cfg)
	}
	return nil
}

func databaseDriverImageFromService(name string, driver DriverConfig, service *composeService, strict bool) (string, error) {
	if service.Image == "" {
		if strict {
			return "", fmt.Errorf("driver %q: %s driver requires a non-empty image (set [drivers.%s].image or compose service %q image)", name, driver.Type, name, driver.Service)
		}
		return "", nil
	}
	if !validImageReference(service.Image) {
		if strict {
			return "", fmt.Errorf("driver %q image %q is invalid", name, service.Image)
		}
		return "", nil
	}
	return service.Image, nil
}
