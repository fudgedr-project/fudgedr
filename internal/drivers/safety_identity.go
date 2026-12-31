package drivers

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

// TargetIdentity resolves the local target identity used to validate safety
// cleanup resources without reading snapshots, measuring targets, or checking
// disk space.
func TargetIdentity(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, source s3store.ComponentRecord, profile string) (*PreflightOutcome, error) {
	if err := validateSourceMatch(componentName, driver, source); err != nil {
		return nil, err
	}
	local, err := runtime.UC.LocalMachine(ctx)
	if err != nil {
		return nil, err
	}
	if local.Name != driver.Host {
		return nil, fmt.Errorf("component %q assigned to host %q, local machine is %q", componentName, driver.Host, local.Name)
	}
	outcome := &PreflightOutcome{
		Component: componentName, Host: driver.Host, Type: driver.Type,
		SnapshotID: source.SnapshotID, MediaKind: source.MediaKind, Manifest: source.Manifest,
	}
	services, err := runtime.UC.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	container, containerErr := uncloudx.ResolveContainerAnyState(services, driver.Service, driver.Host, driver.Primary)
	switch driver.Type {
	case "postgres", "mysql":
		if err := targetIdentityDatabase(componentName, outcome, container, containerErr); err != nil {
			return nil, err
		}
	case "sqlite":
		if err := targetIdentitySQLite(componentName, outcome, container, containerErr); err != nil {
			return nil, err
		}
	case "volume":
		if err := targetIdentityVolume(ctx, runtime, componentName, driver, profile, outcome, container, containerErr); err != nil {
			return nil, err
		}
	case "path":
		if err := targetIdentityPath(runtime, componentName, driver, profile, outcome, container, containerErr); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("component %q has unsupported type %q", componentName, driver.Type)
	}
	return outcome, nil
}

func targetIdentityDatabase(componentName string, outcome *PreflightOutcome, container uncloudx.ContainerInfo, containerErr error) error {
	if containerErr != nil {
		return fmt.Errorf("component %q: %w", componentName, containerErr)
	}
	setExistingContainer(outcome, container)
	return nil
}

func targetIdentitySQLite(componentName string, outcome *PreflightOutcome, container uncloudx.ContainerInfo, containerErr error) error {
	if containerErr != nil {
		if isServiceNotFoundError(containerErr) {
			return nil
		}
		return fmt.Errorf("component %q: %w", componentName, containerErr)
	}
	setExistingContainer(outcome, container)
	return nil
}

func targetIdentityVolume(ctx context.Context, runtime Runtime, componentName string, driver config.DriverConfig, profile string, outcome *PreflightOutcome, container uncloudx.ContainerInfo, containerErr error) error {
	if err := preflightAbsentAllowed(runtime.Cfg, profile, driver, containerErr); err != nil {
		return fmt.Errorf("component %q: %w", componentName, err)
	}
	if containerErr == nil {
		setExistingContainer(outcome, container)
	}
	volumeName := driver.Volume
	if outcome.ServiceExists {
		inspect, err := runtime.Docker.InspectContainer(ctx, outcome.ContainerID)
		if err != nil {
			return fmt.Errorf("component %q: inspect container %s: %w", componentName, outcome.ContainerID, err)
		}
		volumeName, err = resolveVolumeName(container, inspect, driver.Volume)
		if err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
	} else {
		if volumeName == "" {
			return fmt.Errorf("component %q: declared volume is required when the target container is absent", componentName)
		}
		resolved, err := resolveAbsentServiceVolume(ctx, runtime, volumeName)
		if err != nil {
			return fmt.Errorf("component %q: %w", componentName, err)
		}
		volumeName = resolved
	}
	volume, err := runtime.Docker.InspectVolume(ctx, volumeName)
	if err != nil {
		return fmt.Errorf("component %q: target volume %q: %w", componentName, volumeName, err)
	}
	if volume.Mountpoint == "" {
		return fmt.Errorf("component %q: target volume %q has empty mountpoint", componentName, volumeName)
	}
	outcome.VolumeName = volumeName
	outcome.Mountpoint = volume.Mountpoint
	return nil
}

func targetIdentityPath(runtime Runtime, componentName string, driver config.DriverConfig, profile string, outcome *PreflightOutcome, container uncloudx.ContainerInfo, containerErr error) error {
	if err := preflightAbsentAllowed(runtime.Cfg, profile, driver, containerErr); err != nil {
		return fmt.Errorf("component %q: %w", componentName, err)
	}
	if containerErr == nil {
		setExistingContainer(outcome, container)
	}
	path := filepath.Clean(driver.Path)
	if !filepath.IsAbs(path) {
		return fmt.Errorf("component %q: target path %s must be absolute", componentName, driver.Path)
	}
	outcome.Path = path
	return nil
}
