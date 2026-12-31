package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

const (
	probeCleanupTimeout = 10 * time.Second
)

func (d *DoctorRunner) CheckLiveTargetCredentials(ctx context.Context) {
	if d.RT.IsLiveTarget() {
		d.checkLiveTargetRuntimeCredentials(ctx)
		return
	}
	if d.RT.Config.Drill.LiveTarget {
		return
	}
	liveContext := d.RT.Config.Drill.LiveContext
	if liveContext == "" {
		if d.RT.Config.Drill.LiveEvery == "off" {
			d.Info("live-target-credentials", "live drills disabled; live-target credentials not configured")
		} else {
			d.Fail("live-target-credentials", "[drill].live_context is unset")
		}
		return
	}
	if !d.conditionalWriteOK {
		d.Fail("live-target-credentials", "conditional-write support unavailable; refusing production locks/lease.json permission probe")
		return
	}
	targetEnv, _, err := config.FindLiveTargetEnvWithOptions(d.RT.ConfigPath, liveContext, d.RT.LiveTargetLoadOptions())
	if err != nil {
		d.Fail("live-target-credentials", err.Error())
		return
	}
	var secrets *config.Secrets
	if d.RT.EnvFromProcess {
		secrets = d.RT.Secrets
	} else {
		envPath := filepath.Join(d.RT.ConfigDir, "env."+targetEnv+".sh")
		if _, err := os.Stat(envPath); err != nil {
			d.Fail("live-target-credentials", fmt.Sprintf("live target env file %s: %v", envPath, err))
			return
		}
		secrets, err = config.ResolveEnvFileContext(ctx, envPath)
		if err != nil {
			d.Fail("live-target-credentials", err.Error())
			return
		}
	}
	sign.RegisterSecrets(secrets.RedactionValues())
	accessKey, secretKey, err := secrets.S3Credentials(config.RoleLiveTarget)
	if err != nil {
		d.Fail("live-target-credentials", err.Error())
		return
	}
	sign.RegisterSecrets([]string{accessKey, secretKey})
	region, _ := secrets.Get("AWS_DEFAULT_REGION")
	if region == "" {
		region = "us-east-1"
	}
	credentials := s3store.Credentials{AccessKey: accessKey, SecretKey: secretKey, Region: region}
	options := s3store.StoreOptions{AllowInsecureS3: core.SecretsAllowInsecureS3(secrets)}
	productionStore, err := s3store.NewStoreWithOptions(ctx, d.RT.Config.S3.Endpoint, d.RT.Config.S3.Bucket,
		d.RT.SourceProject+"/"+d.RT.SourceEnv, credentials, options)
	if err != nil {
		d.Fail("live-target-credentials", err.Error())
		return
	}
	controlStore, err := s3store.NewLiveControlStoreWithOptions(ctx, d.RT.Config.S3.Endpoint, d.RT.Config.S3.Bucket,
		d.RT.SourceProject, d.RT.SourceEnv, targetEnv, credentials, options)
	if err != nil {
		d.Fail("live-target-credentials", err.Error())
		return
	}
	if err := ProbeLiveTargetCredentialsForTarget(ctx, productionStore, controlStore, targetEnv, true); err != nil {
		d.Fail("live-target-credentials", err.Error())
		return
	}
	d.ok("live-target-credentials", "live target credentials are scoped to production reads, live control writes, and read-only production lease checks")
}

func (d *DoctorRunner) checkLiveTargetRuntimeCredentials(ctx context.Context) {
	if !d.conditionalWriteOK {
		d.Fail("live-target-credentials", "conditional-write support unavailable; refusing production locks/lease.json permission probe")
		return
	}
	if d.RT.Store == nil || d.RT.ControlStore == nil {
		d.Fail("live-target-credentials", "live-target runtime requires production source and live control stores")
		return
	}
	if err := ProbeLiveTargetCredentialsForTarget(ctx, d.RT.Store, d.RT.ControlStore, d.RT.EnvName, true); err != nil {
		d.Fail("live-target-credentials", err.Error())
		return
	}
	d.ok("live-target-credentials", "live target credentials are scoped to production reads, live control writes, and read-only production lease checks")
}

func ProbeLiveTargetCredentialsForTarget(ctx context.Context, productionStore, controlStore *s3store.Store, targetEnv string, conditionalWriteOK bool) error {
	if !conditionalWriteOK {
		return fmt.Errorf("conditional-write support unavailable; refusing production locks/lease.json permission probe")
	}
	for _, prefix := range []string{"runs/", "drills/", "restic/"} {
		if _, err := productionStore.List(ctx, prefix); err != nil {
			return fmt.Errorf("read %s failed: %w", prefix, err)
		}
	}
	if _, err := productionStore.Head(ctx, "restic/config"); err != nil && !errors.Is(err, s3store.ErrNotFound) {
		return fmt.Errorf("read restic/config failed: %w", err)
	}
	if _, err := productionStore.List(ctx, "restic/config"); err != nil {
		return fmt.Errorf("list restic/config failed: %w", err)
	}
	if controlStore != nil {
		if _, err := controlStore.List(ctx, ""); err != nil {
			return fmt.Errorf("read live control namespace failed: %w", err)
		}
	}
	probeID := s3store.NewRunID(time.Now().UTC()) + "-" + fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	if controlStore != nil {
		if err := probeLiveTargetControlWrites(ctx, controlStore, probeID); err != nil {
			return err
		}
	}
	if err := probeProductionLeasePermissions(ctx, productionStore, probeID); err != nil {
		return err
	}
	if err := probeLiveTargetForbiddenWrites(ctx, productionStore, probeID); err != nil {
		return err
	}
	if err := probeLiveTargetForbiddenScopes(ctx, productionStore, probeID, targetEnv); err != nil {
		return err
	}
	return nil
}

func probeLiveTargetControlWrites(ctx context.Context, controlStore *s3store.Store, probeID string) error {
	key := s3store.ProbeKey(probeID)
	if err := probeAllowedWriteDelete(ctx, controlStore, key, "live control namespace"); err != nil {
		return err
	}
	return nil
}

func probeAllowedWriteDelete(ctx context.Context, store *s3store.Store, key, scope string) error {
	etag, putErr := store.PutConditional(ctx, key, []byte("probe"), "text/plain", "*", "")
	if putErr != nil {
		if errors.Is(putErr, s3store.ErrForbidden) {
			return fmt.Errorf("live target cannot write %s: %w", scope, putErr)
		}
		if cleanupErr := cleanupRelativeProbe(ctx, store, key); cleanupErr != nil {
			return fmt.Errorf("write %s: %w; cleanup: %v", scope, putErr, cleanupErr)
		}
		return fmt.Errorf("live target cannot write %s: %w", scope, putErr)
	}
	if _, updateErr := store.PutConditional(ctx, key, []byte("probe-update"), "text/plain", "", etag); updateErr != nil {
		if cleanupErr := cleanupRelativeProbe(ctx, store, key); cleanupErr != nil {
			return fmt.Errorf("conditional update %s: %w; cleanup: %v", scope, updateErr, cleanupErr)
		}
		return fmt.Errorf("live target cannot conditionally update %s: %w", scope, updateErr)
	}
	if err := cleanupRelativeProbe(ctx, store, key); err != nil {
		return fmt.Errorf("live target cannot delete probe in %s: %w", scope, err)
	}
	return nil
}

// probeProductionLeasePermissions verifies read-only access to the exact
// production lease and denies conditional writes/deletes against it without
// mutating the object (the conditional request uses an impossible ETag).
func probeProductionLeasePermissions(ctx context.Context, store *s3store.Store, _ string) error {
	const leaseKey = "locks/lease.json"
	if _, err := store.Head(ctx, leaseKey); err != nil && !errors.Is(err, s3store.ErrNotFound) {
		if errors.Is(err, s3store.ErrForbidden) {
			return fmt.Errorf("read production locks/lease.json denied: %w", err)
		}
		return fmt.Errorf("head production locks/lease.json: %w", err)
	}
	const impossibleETag = `"00000000000000000000000000000000"`
	if _, err := store.PutConditional(ctx, leaseKey, []byte("probe"), "application/json", "", impossibleETag); err == nil || !errors.Is(err, s3store.ErrForbidden) {
		if err == nil || errors.Is(err, s3store.ErrPrecondition) {
			return fmt.Errorf("live target credentials can write production locks/lease.json; expected access denied")
		}
		return fmt.Errorf("probe production locks/lease.json write denial: %w", err)
	}
	if err := store.DeleteConditional(ctx, leaseKey, impossibleETag); err == nil || !errors.Is(err, s3store.ErrForbidden) {
		if err == nil || errors.Is(err, s3store.ErrPrecondition) {
			return fmt.Errorf("live target credentials can delete production locks/lease.json; expected access denied")
		}
		return fmt.Errorf("probe production locks/lease.json delete denial: %w", err)
	}
	return nil
}

func probeLiveTargetForbiddenWrites(ctx context.Context, store *s3store.Store, probeID string) error {
	for _, prefix := range []string{"runs/", "drills/", "restic/", "state/", s3store.ProbeNamespace} {
		key := prefix + ".fudge-doctor-probe-" + probeID
		if err := probeForbiddenWriteDelete(ctx, store, key, "write "+prefix, "delete in "+prefix); err != nil {
			return err
		}
	}
	for _, key := range []string{
		"locks/other-" + probeID + ".json",
		"locks/.fudge-doctor-forbidden/" + probeID,
		"locks/.fudge-doctor-probes/" + probeID,
	} {
		if err := probeForbiddenWriteDelete(ctx, store, key, "write other locks/ key", "delete other locks/ key"); err != nil {
			return err
		}
	}
	return nil
}

func probeForbiddenWriteDelete(ctx context.Context, store *s3store.Store, relative, writeLabel, deleteLabel string) error {
	if _, err := store.PutConditional(ctx, relative, []byte("probe"), "text/plain", "*", ""); err == nil {
		cleanupErr := cleanupRelativeProbe(ctx, store, relative)
		if cleanupErr != nil {
			return fmt.Errorf("live target credentials can %s (%s); probe cleanup failed: %v", writeLabel, relative, cleanupErr)
		}
		return fmt.Errorf("live target credentials can %s (%s); expected read-only", writeLabel, relative)
	} else if !errors.Is(err, s3store.ErrForbidden) {
		return fmt.Errorf("probe %s %s: %w", writeLabel, relative, err)
	}
	if err := store.DeleteUnconditional(ctx, relative); err == nil {
		return fmt.Errorf("live target credentials can %s (%s); expected read-only", deleteLabel, relative)
	} else if !errors.Is(err, s3store.ErrForbidden) {
		return fmt.Errorf("probe %s %s: %w", deleteLabel, relative, err)
	}
	return nil
}

func probeLiveTargetForbiddenScopes(ctx context.Context, store *s3store.Store, probeID, targetEnv string) error {
	project, env, err := store.ProjectEnv()
	if err != nil {
		return fmt.Errorf("resolve store project/env: %w", err)
	}
	otherProject := "other-project"
	if otherProject == project {
		otherProject = "another-project"
	}
	otherEnv := "other-env"
	if otherEnv == env {
		otherEnv = "another-env"
	}
	otherTargetEnv := "other-live-env"
	if otherTargetEnv == targetEnv {
		otherTargetEnv = "another-live-env"
	}
	prefixes := []string{
		"",
		otherProject + "/",
		project + "/" + otherEnv + "/",
		project + "/" + env + "/state/",
		project + "/" + env + "/locks/",
		project + "/" + env + "/" + s3store.ProbeNamespace,
	}
	if targetEnv != "" {
		prefixes = append(prefixes, project+"/"+env+"/live/"+otherTargetEnv+"/")
	}
	for _, prefix := range prefixes {
		if _, err := store.ListFullPrefix(ctx, prefix); err == nil {
			return fmt.Errorf("live target credentials can list bucket prefix %q; expected forbidden", prefix)
		} else if !errors.Is(err, s3store.ErrForbidden) {
			return fmt.Errorf("probe list bucket prefix %q: %w", prefix, err)
		}
	}
	crossKeys := []string{
		otherProject + "/" + env + "/locks/.fudge-doctor-forbidden/" + probeID,
		otherProject + "/" + env + "/state/.fudge-doctor-probe-" + probeID,
		project + "/" + otherEnv + "/locks/.fudge-doctor-forbidden/" + probeID,
		project + "/" + otherEnv + "/state/.fudge-doctor-probe-" + probeID,
	}
	if targetEnv != "" {
		crossKeys = append(crossKeys,
			project+"/"+env+"/live/"+otherTargetEnv+"/state/.fudge-doctor-probe-"+probeID)
	}
	for _, key := range crossKeys {
		if err := probeForbiddenFullKey(ctx, store, key); err != nil {
			return err
		}
	}
	return nil
}

func probeForbiddenFullKey(ctx context.Context, store *s3store.Store, key string) error {
	if err := store.PutFullKey(ctx, key, []byte("probe"), "text/plain"); err == nil {
		cleanupErr := cleanupFullProbe(ctx, store, key)
		if cleanupErr != nil {
			return fmt.Errorf("live target credentials can write cross-scope key %s; probe cleanup failed: %v", key, cleanupErr)
		}
		return fmt.Errorf("live target credentials can write cross-scope key %s; expected forbidden", key)
	} else if !errors.Is(err, s3store.ErrForbidden) {
		return fmt.Errorf("probe cross-scope write %s: %w", key, err)
	}
	if err := store.DeleteFullKey(ctx, key); err == nil {
		return fmt.Errorf("live target credentials can delete cross-scope key %s; expected forbidden", key)
	} else if !errors.Is(err, s3store.ErrForbidden) {
		return fmt.Errorf("probe cross-scope delete %s: %w", key, err)
	}
	return nil
}

func cleanupRelativeProbe(ctx context.Context, store *s3store.Store, key string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), probeCleanupTimeout)
	defer cancel()
	if err := store.DeleteUnconditional(cleanupCtx, key); err != nil && !errors.Is(err, s3store.ErrNotFound) {
		return fmt.Errorf("delete probe %s: %w", key, err)
	}
	if _, err := store.Head(cleanupCtx, key); errors.Is(err, s3store.ErrNotFound) {
		return nil
	} else if err != nil {
		return fmt.Errorf("verify probe cleanup %s: %w", key, err)
	}
	return fmt.Errorf("probe %s still present after cleanup delete", key)
}

func cleanupFullProbe(ctx context.Context, store *s3store.Store, key string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), probeCleanupTimeout)
	defer cancel()
	if err := store.DeleteFullKey(cleanupCtx, key); err != nil && !errors.Is(err, s3store.ErrNotFound) {
		return fmt.Errorf("delete probe %s: %w", key, err)
	}
	keys, err := store.ListFullPrefix(cleanupCtx, key)
	if err != nil {
		return fmt.Errorf("verify probe cleanup %s: %w", key, err)
	}
	for _, present := range keys {
		if present == key {
			return fmt.Errorf("probe %s still present after cleanup delete", key)
		}
	}
	return nil
}
