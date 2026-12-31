package fudgecmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/provision"
)

// peerSubcommandRunner runs a validated peer subcommand; tests may replace it.
var peerSubcommandRunner = dispatchPeerSubcommand

// runPeerDispatch handles the SSH forced command installed on peer hosts. It
// re-parses SSH_ORIGINAL_COMMAND without invoking a shell and dispatches only
// the peer subcommands and flags the coordinator is allowed to use, pinned to
// the forced command's allowed directory and environment.
func runPeerDispatch(ctx context.Context, allowedDir, allowedEnv string) (int, error) {
	return runPeerDispatchWithInput(ctx, allowedDir, allowedEnv, os.Stdin)
}

func runPeerDispatchWithInput(ctx context.Context, allowedDir, allowedEnv string, stdin io.Reader) (int, error) {
	if err := validatePeerDispatchScope(allowedDir, allowedEnv); err != nil {
		return 2, err
	}
	raw := strings.TrimSpace(os.Getenv("SSH_ORIGINAL_COMMAND"))
	if raw == "" {
		return 2, fmt.Errorf("peer-dispatch requires SSH_ORIGINAL_COMMAND")
	}
	if raw == "true" || raw == ":" {
		return 0, nil
	}
	words, timeout, err := unwrapPeerCommandWords(raw)
	if err != nil {
		return 2, fmt.Errorf("parse SSH_ORIGINAL_COMMAND: %w", err)
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	invocation, err := parsePeerDispatchInvocation(words, allowedDir, allowedEnv)
	if err != nil {
		return 2, err
	}
	dispatchCtx, cancelDispatch := context.WithCancel(ctx)
	defer cancelDispatch()
	if invocation.subcommand == "cleanup-scratch-peer" {
		return runPeerScratchCleanup(dispatchCtx, stdin, invocation, allowedDir, allowedEnv)
	}
	if invocation.subcommand == "backup-peer" {
		startPeerStdinWatcher(cancelDispatch, stdin)
		return peerSubcommandRunner(dispatchCtx, invocation, nil)
	}
	payload, buffered, err := readPeerJSONPayload(stdin)
	if err != nil {
		return 2, fmt.Errorf("decode peer request: %w", err)
	}
	if err := buildinfo.ValidatePeerPayloadProtocolVersion(payload); err != nil {
		if errors.Is(err, buildinfo.ErrProtocolVersion) {
			return 2, err
		}
		return 2, fmt.Errorf("decode peer request: %w", err)
	}
	startPeerStdinWatcher(cancelDispatch, buffered)
	return peerSubcommandRunner(dispatchCtx, invocation, payload)
}

func dispatchPeerSubcommand(ctx context.Context, invocation peerDispatchInvocation, payload []byte) (int, error) {
	switch invocation.subcommand {
	case "backup-peer":
		return dispatch(ctx, invocation.subcommand, invocation.subArgs, invocation.configPath, invocation.envName, invocation.envFile, invocation.readOnly)
	case "preflight-peer":
		return runPreflightPeerPayload(ctx, invocation.configPath, invocation.envName, invocation.envFile, invocation.readOnly, payload)
	case "restore-peer":
		return runRestorePeerPayload(ctx, invocation.configPath, invocation.envName, invocation.envFile, invocation.readOnly, payload)
	case "cleanup-safety-peer":
		return runCleanupSafetyPeerPayload(ctx, invocation.configPath, invocation.envName, invocation.envFile, invocation.readOnly, payload)
	default:
		return 2, fmt.Errorf("peer-dispatch refuses subcommand %q", invocation.subcommand)
	}
}

func readPeerJSONPayload(stdin io.Reader) ([]byte, *bufio.Reader, error) {
	buffered := bufio.NewReader(stdin)
	var payload json.RawMessage
	if err := json.NewDecoder(buffered).Decode(&payload); err != nil {
		return nil, nil, err
	}
	if len(payload) == 0 {
		return nil, nil, fmt.Errorf("peer request is empty")
	}
	return []byte(payload), buffered, nil
}

func startPeerStdinWatcher(cancel context.CancelFunc, stdin io.Reader) {
	if stdin == nil {
		cancel()
		return
	}
	go func() {
		defer cancel()
		_, _ = io.Copy(io.Discard, stdin)
	}()
}

type peerDispatchInvocation struct {
	subcommand string
	subArgs    []string
	configPath string
	envName    string
	envFile    string
	readOnly   bool
}

func parsePeerDispatchInvocation(words []string, allowedDir, allowedEnv string) (peerDispatchInvocation, error) {
	if len(words) < 2 {
		return peerDispatchInvocation{}, fmt.Errorf("SSH_ORIGINAL_COMMAND is incomplete")
	}
	binary := words[0]
	if !filepath.IsAbs(binary) || binary != provision.FudgeBinaryPath() {
		return peerDispatchInvocation{}, fmt.Errorf("peer-dispatch refuses binary %q", binary)
	}
	globalValues, subcommand, subArgs, err := extractGlobals(words[1:])
	if err != nil {
		return peerDispatchInvocation{}, err
	}
	if len(globalValues["config"]) != 1 || len(globalValues["env"]) != 1 || len(globalValues["env-file"]) != 1 {
		return peerDispatchInvocation{}, fmt.Errorf("peer-dispatch requires exactly one --config, --env, and --env-file")
	}
	configPath := firstValue(globalValues, "config")
	envName := firstValue(globalValues, "env")
	envFile := firstValue(globalValues, "env-file")
	if !filepath.IsAbs(configPath) || !filepath.IsAbs(envFile) || strings.TrimSpace(envName) == "" {
		return peerDispatchInvocation{}, fmt.Errorf("peer-dispatch requires absolute config/env-file paths and a non-empty env")
	}
	if err := validatePeerDispatchPaths(allowedDir, allowedEnv, configPath, envName, envFile); err != nil {
		return peerDispatchInvocation{}, err
	}
	readOnly := hasFlag(globalValues, "read-only")
	if err := validatePeerDispatchSubcommand(subcommand, subArgs, readOnly); err != nil {
		return peerDispatchInvocation{}, err
	}
	return peerDispatchInvocation{
		subcommand: subcommand, subArgs: subArgs, configPath: configPath,
		envName: envName, envFile: envFile, readOnly: readOnly,
	}, nil
}

func runPeerScratchCleanup(ctx context.Context, stdin io.Reader, invocation peerDispatchInvocation, allowedDir, allowedEnv string) (int, error) {
	payload, buffered, err := readPeerJSONPayload(stdin)
	if err != nil {
		return 2, fmt.Errorf("decode peer scratch cleanup request: %w", err)
	}
	if err := buildinfo.ValidatePeerPayloadProtocolVersion(payload); err != nil {
		if errors.Is(err, buildinfo.ErrProtocolVersion) {
			return 2, err
		}
		return 2, fmt.Errorf("decode peer scratch cleanup request: %w", err)
	}
	dispatchCtx, cancelDispatch := context.WithCancel(ctx)
	defer cancelDispatch()
	startPeerStdinWatcher(cancelDispatch, buffered)
	if err := core.RunPeerScratchCleanup(dispatchCtx, payload, allowedDir, allowedEnv, invocation.configPath, invocation.envName, invocation.envFile); err != nil {
		return 1, err
	}
	return 0, nil
}

func validatePeerDispatchScope(allowedDir, allowedEnv string) error {
	if strings.TrimSpace(allowedDir) == "" || !filepath.IsAbs(allowedDir) || filepath.Clean(allowedDir) != allowedDir || strings.ContainsAny(allowedDir, "\x00\r\n") {
		return fmt.Errorf("peer-dispatch requires a clean absolute --allowed-dir")
	}
	if strings.TrimSpace(allowedEnv) == "" {
		return fmt.Errorf("peer-dispatch requires a non-empty --allowed-env")
	}
	if err := config.ValidateName(allowedEnv); err != nil {
		return fmt.Errorf("peer-dispatch --allowed-env: %w", err)
	}
	return nil
}

func validatePeerDispatchPaths(allowedDir, allowedEnv, configPath, envName, envFile string) error {
	expectedConfig := filepath.Join(allowedDir, "fudge.toml")
	expectedEnv := filepath.Join(allowedDir, "fudge.env")
	if configPath != expectedConfig {
		return fmt.Errorf("peer-dispatch config path %q is outside allowed scope", configPath)
	}
	if envFile != expectedEnv {
		return fmt.Errorf("peer-dispatch env file %q is outside allowed scope", envFile)
	}
	if envName != allowedEnv {
		return fmt.Errorf("peer-dispatch env %q is outside allowed scope", envName)
	}
	return nil
}

func parsePeerHandlerFlags(args []string, boolFlags, valueFlags map[string]bool) (map[string][]string, error) {
	values, err := ParseFlags(args, boolFlags, valueFlags)
	if err != nil && strings.Contains(err.Error(), "missing value for --protocol-version") {
		return nil, buildinfo.PeerProtocolError("malformed")
	}
	return values, err
}

func validatePeerDispatchSubcommand(subcommand string, args []string, readOnly bool) error {
	switch subcommand {
	case "backup-peer":
		values, err := parsePeerHandlerFlags(args, map[string]bool{}, map[string]bool{
			"run-id": true, "machine": true, "lease-owner": true, "lease-run-id": true,
			"lease-etag": true, "lease-generation": true, "lease-expires-at": true, "deadline": true,
			"protocol-version": true,
		})
		if err != nil {
			return err
		}
		return buildinfo.ValidateProtocolFlagValues(values["protocol-version"])
	case "preflight-peer", "restore-peer", "cleanup-safety-peer":
		if !readOnly {
			return fmt.Errorf("peer-dispatch requires --read-only for %s", subcommand)
		}
		values, err := parsePeerHandlerFlags(args, map[string]bool{}, map[string]bool{"protocol-version": true})
		if err != nil {
			return err
		}
		return buildinfo.ValidateProtocolFlagValues(values["protocol-version"])
	case "cleanup-scratch-peer":
		values, err := parsePeerHandlerFlags(args, map[string]bool{}, map[string]bool{"protocol-version": true})
		if err != nil {
			return err
		}
		return buildinfo.ValidateProtocolFlagValues(values["protocol-version"])
	default:
		return fmt.Errorf("peer-dispatch refuses subcommand %q", subcommand)
	}
}

func unwrapPeerCommandWords(raw string) ([]string, time.Duration, error) {
	words, err := parsePeerCommandWords(raw)
	if err != nil {
		return nil, 0, err
	}
	if len(words) == 0 || words[0] != "timeout" {
		return words, 0, nil
	}
	if len(words) != 7 || words[1] != "--signal=TERM" || words[2] != "--kill-after=10s" ||
		words[4] != "sh" || words[5] != "-c" {
		return nil, 0, fmt.Errorf("peer-dispatch refuses timeout wrapper")
	}
	timeout, err := parseTimeoutSeconds(words[3])
	if err != nil {
		return nil, 0, fmt.Errorf("peer-dispatch refuses timeout wrapper: %w", err)
	}
	inner, err := parsePeerCommandWords(words[6])
	if err != nil {
		return nil, 0, err
	}
	return inner, timeout, nil
}

func parseTimeoutSeconds(value string) (time.Duration, error) {
	if len(value) < 2 || value[len(value)-1] != 's' {
		return 0, fmt.Errorf("invalid timeout %q", value)
	}
	for _, ch := range value[:len(value)-1] {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("invalid timeout %q", value)
		}
	}
	seconds, err := strconv.ParseInt(value[:len(value)-1], 10, 64)
	if err != nil || seconds <= 0 {
		return 0, fmt.Errorf("invalid timeout %q", value)
	}
	const maxSeconds = int64(1<<63-1) / int64(time.Second)
	if seconds > maxSeconds {
		return 0, fmt.Errorf("timeout %q is too large", value)
	}
	return time.Duration(seconds) * time.Second, nil
}

func parsePeerCommandWords(command string) ([]string, error) {
	words := []string{}
	var current strings.Builder
	inWord := false
	for index := 0; index < len(command); index++ {
		ch := command[index]
		switch ch {
		case ' ', '\t':
			if inWord {
				words = append(words, current.String())
				current.Reset()
				inWord = false
			}
		case '\'', '"':
			inWord = true
			next, err := appendQuotedWord(&current, command, index, ch)
			if err != nil {
				return nil, err
			}
			index = next
		case '\\':
			inWord = true
			index++
			if index >= len(command) {
				return nil, fmt.Errorf("trailing backslash")
			}
			current.WriteByte(command[index])
		case '\n', '\r', 0:
			return nil, fmt.Errorf("control character in command")
		default:
			inWord = true
			current.WriteByte(ch)
		}
	}
	if inWord {
		words = append(words, current.String())
	}
	return words, nil
}

func appendQuotedWord(builder *strings.Builder, command string, start int, quote byte) (int, error) {
	for index := start + 1; index < len(command); index++ {
		ch := command[index]
		if ch == quote {
			return index, nil
		}
		if quote == '"' && ch == '\\' {
			index++
			if index >= len(command) {
				return 0, fmt.Errorf("trailing backslash")
			}
			ch = command[index]
		}
		builder.WriteByte(ch)
	}
	return 0, fmt.Errorf("unterminated quote")
}
