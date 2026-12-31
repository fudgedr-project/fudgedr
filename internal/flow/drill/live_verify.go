package drill

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

const (
	LiveVerifyOutputLimit    = 4096
	liveVerifyCommandTimeout = 90 * time.Second
)

// runLiveVerifyCommand executes the optional operator-configured
// [drill].live_verify_command locally after a successful live drill data
// restore and before the signed marker is written. The live-target host never
// supplies or executes this command.
func RunLiveVerifyCommand(ctx context.Context, prod *Runtime, result *RestoreResult, targetHost, liveContext, resolvedRunID string) error {
	if prod == nil || prod.Config == nil || result == nil || !result.Success || !result.Verification.OK {
		return nil
	}
	command := strings.TrimSpace(prod.Config.Drill.LiveVerifyCommand)
	if command == "" {
		return nil
	}
	runID := result.SourceRunID
	if runID == "" {
		runID = resolvedRunID
	}
	if runID == "" {
		runID = DrillUnknownRunID
	}
	if prod.Secrets != nil {
		sign.RegisterSecrets(prod.Secrets.RedactionValues())
	}
	verifyCtx, cancel := context.WithTimeout(ctx, liveVerifyCommandTimeout)
	defer cancel()
	var output tailBuffer
	output.limit = LiveVerifyOutputLimit
	redactor := sign.NewRedactingWriter(&output)
	err := runLiveVerifyProcess(verifyCtx, command, liveVerifyEnvironment(prod, targetHost, liveContext, runID), redactor)
	if flushErr := redactor.Flush(); err == nil {
		err = flushErr
	}
	if verifyCtx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("timeout: %w", context.DeadlineExceeded)
	} else if verifyCtx.Err() != nil && err == nil {
		err = verifyCtx.Err()
	}
	detail := core.RedactText(prod, sanitizeLiveVerifyDetail(output.String()))
	detail = sign.BoundedRedact(detail, nil, LiveVerifyOutputLimit)
	check := s3store.CheckResult{Component: "live-verify", Driver: "command", OK: err == nil, Detail: detail}
	if err == nil && check.Detail == "" {
		check.Detail = "exit 0"
	}
	result.Checks = append(result.Checks, check)
	result.Verification.Checks = append(result.Verification.Checks, check)
	if err == nil {
		return nil
	}
	cause := fmt.Errorf("live verify command failed: %w", err)
	if detail != "" {
		cause = fmt.Errorf("%w: %s", cause, detail)
	}
	result.Success = false
	result.Verification.OK = false
	result.Verification.Errors = append(result.Verification.Errors, cause.Error())
	result.Error = core.RedactText(prod, cause.Error())
	return cause
}

func runLiveVerifyProcess(ctx context.Context, command string, environment []string, redactor io.Writer) error {
	// Pass the command over stdin rather than argv so the command string is not
	// exposed in the operator process list, and bound captured output to a tail.
	cmd := exec.CommandContext(ctx, "/bin/sh", "-s")
	cmd.Stdin = strings.NewReader(command + "\n")
	cmd.Env = environment
	readPipe, writePipe, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create live verify output pipe: %w", err)
	}
	cmd.Stdout = writePipe
	cmd.Stderr = writePipe
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return killProcessGroup(cmd.Process.Pid)
	}
	if err := cmd.Start(); err != nil {
		_ = readPipe.Close()
		_ = writePipe.Close()
		return err
	}
	_ = writePipe.Close()
	readDone := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(redactor, readPipe)
		readDone <- copyErr
	}()
	waitErr := waitLeaderThenKillGroup(cmd)
	readErr := drainLiveVerifyPipe(readPipe, readDone)
	if waitErr == nil {
		waitErr = readErr
	}
	return waitErr
}

func drainLiveVerifyPipe(pipe *os.File, readDone <-chan error) error {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case readErr := <-readDone:
		_ = pipe.Close()
		return readErr
	case <-timer.C:
		_ = pipe.Close()
		<-readDone
		return nil
	}
}

func killProcessGroup(pid int) error {
	if pid <= 0 {
		return nil
	}
	err := syscall.Kill(-pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func liveVerifyEnvironment(prod *Runtime, targetHost, liveContext, runID string) []string {
	allowed := map[string]bool{
		"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "LC_ALL": true, "LC_CTYPE": true,
	}
	environment := make([]string, 0, 16)
	for _, entry := range os.Environ() {
		key, _, found := strings.Cut(entry, "=")
		if !found {
			continue
		}
		if allowed[key] || strings.HasPrefix(key, "XDG_") {
			environment = append(environment, entry)
		}
	}
	return append(environment,
		"FUDGE_PROJECT="+prod.SourceProject,
		"FUDGE_ENV="+prod.SourceEnv,
		"FUDGE_LIVE_CONTEXT="+liveContext,
		"FUDGE_LIVE_TARGET_HOST="+targetHost,
		"FUDGE_LIVE_RUN_ID="+runID,
	)
}

func sanitizeLiveVerifyDetail(value string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			return r
		}
		return ' '
	}, value))
}
