package core

import (
	"context"
	"fmt"
)

// RepoProbeResult reports restic repository probe/init status.
type RepoProbeResult struct {
	Exists      bool   `json:"exists"`
	Initialized bool   `json:"initialized"`
	Error       string `json:"error,omitempty"`
}

func RequireRestic(rt *Runtime) error {
	if rt.Restic == nil {
		return fmt.Errorf("RESTIC_PASSWORD is not configured for the restic client")
	}
	return nil
}

// RunRepoProbe probes the restic repository and optionally initializes it.
func RunRepoProbe(ctx context.Context, rt *Runtime, ensure bool) (*RepoProbeResult, error) {
	if rt.Restic == nil {
		return nil, fmt.Errorf("restic client is not configured")
	}
	result := &RepoProbeResult{}
	exists, err := rt.Restic.Probe(ctx)
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	result.Exists = exists
	if !exists && ensure {
		if err := rt.Restic.EnsureRepo(ctx); err != nil {
			result.Error = err.Error()
			return result, err
		}
		result.Initialized = true
		result.Exists = true
	}
	return result, nil
}
