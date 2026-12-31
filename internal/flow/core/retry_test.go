package core_test

import (
	"context"
	"errors"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"strings"
	"testing"
	"time"
)

func retryRuntime(quiesce func(context.Context, []string, time.Duration) error, sleep func(context.Context, time.Duration) error) *Runtime {
	return &Runtime{
		Config:       &config.Config{Quiesce: config.QuiesceConfig{Services: []string{"web", "worker"}}},
		QuiesceStart: quiesce,
		RetrySleep:   sleep,
	}
}

func assertQuiesceRetryExhaustion(t *testing.T, timeout time.Duration, invoke func(*Runtime) error) {
	t.Helper()
	var attempts int
	var delays []time.Duration
	var timeouts []time.Duration
	rt := retryRuntime(
		func(_ context.Context, services []string, callTimeout time.Duration) error {
			attempts++
			timeouts = append(timeouts, callTimeout)
			if len(services) != 2 || services[0] != "web" {
				t.Fatalf("services = %v", services)
			}
			return errors.New("start-fail")
		},
		func(_ context.Context, delay time.Duration) error {
			delays = append(delays, delay)
			return nil
		},
	)
	err := invoke(rt)
	if err == nil || !strings.Contains(err.Error(), "start-fail") {
		t.Fatalf("err = %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
	if len(delays) != 2 || delays[0] != 500*time.Millisecond || delays[1] != time.Second {
		t.Fatalf("backoff delays = %v", delays)
	}
	for _, gotTimeout := range timeouts {
		if gotTimeout != timeout {
			t.Fatalf("timeout = %s, want %s", gotTimeout, timeout)
		}
	}
}

// Spec: SAF-008
func TestQuiesceStartRetryAttemptsBackoffAndTimeout(t *testing.T) {
	t.Parallel()
	helpers := []struct {
		name    string
		timeout time.Duration
		invoke  func(*Runtime) error
	}{
		{name: "backup", timeout: 2 * time.Minute, invoke: func(rt *Runtime) error { return backup.QuiesceStartBackup(context.Background(), rt, nil) }},
		{name: "restore", timeout: 2 * time.Minute, invoke: func(rt *Runtime) error { return restore.QuiesceStartRestore(context.Background(), rt, nil) }},
		{name: "cleanup", timeout: 90 * time.Second, invoke: func(rt *Runtime) error {
			return core.RestartQuiescedServices(context.Background(), rt, []string{"web", "worker"})
		}},
	}
	for _, tc := range helpers {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertQuiesceRetryExhaustion(t, tc.timeout, tc.invoke)
		})
	}
}

// Spec: SAF-008
func TestQuiesceStartRestartingFailFastIsNotRetried(t *testing.T) {
	t.Parallel()
	var attempts int
	var delays int
	rt := retryRuntime(
		func(context.Context, []string, time.Duration) error {
			attempts++
			return uncloudx.ErrContainerRestarting
		},
		func(context.Context, time.Duration) error {
			delays++
			return nil
		},
	)
	err := backup.QuiesceStartBackup(context.Background(), rt, nil)
	if !errors.Is(err, uncloudx.ErrContainerRestarting) || attempts != 1 || delays != 0 {
		t.Fatalf("restarting fail-fast err=%v attempts=%d delays=%d", err, attempts, delays)
	}
}

func TestQuiesceStartTransientRecoveryStopsRetrying(t *testing.T) {
	t.Parallel()
	var attempts int
	var delays []time.Duration
	rt := retryRuntime(
		func(context.Context, []string, time.Duration) error {
			attempts++
			if attempts == 1 {
				return errors.New("transient")
			}
			return nil
		},
		func(_ context.Context, delay time.Duration) error {
			delays = append(delays, delay)
			return nil
		},
	)
	if err := backup.QuiesceStartBackup(context.Background(), rt, nil); err != nil {
		t.Fatalf("transient recovery failed: %v", err)
	}
	if attempts != 2 || len(delays) != 1 || delays[0] != 500*time.Millisecond {
		t.Fatalf("attempts=%d delays=%v", attempts, delays)
	}
}

func TestQuiesceStartExhaustionDoesNotRetryFurther(t *testing.T) {
	t.Parallel()
	var attempts int
	rt := retryRuntime(
		func(context.Context, []string, time.Duration) error {
			attempts++
			return errors.New("permanent")
		},
		func(context.Context, time.Duration) error { return nil },
	)
	err := core.RestartQuiescedServices(context.Background(), rt, []string{"web", "worker"})
	if err == nil || !strings.Contains(err.Error(), "permanent") {
		t.Fatalf("err = %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts after exhaustion = %d, want 3", attempts)
	}
}

func TestQuiesceStartCancellationDuringBackoffStopsStarts(t *testing.T) {
	t.Parallel()
	var attempts int
	sentinel := errors.New("sleep-canceled")
	rt := retryRuntime(
		func(context.Context, []string, time.Duration) error {
			attempts++
			return errors.New("start-fail")
		},
		func(context.Context, time.Duration) error { return sentinel },
	)
	err := restore.QuiesceStartRestore(context.Background(), rt, nil)
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want sentinel", err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
}

func TestRetrySleepDefaultHonorsContext(t *testing.T) {
	t.Parallel()
	rt := &Runtime{}
	if err := rt.RetrySleepDelay(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("short sleep failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := rt.RetrySleepDelay(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled sleep err = %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("canceled sleep took %s", elapsed)
	}
}
