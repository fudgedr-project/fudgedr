package fudgecmd

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
)

const testAllowedDir = "/etc/fudge/x"

func TestParsePeerCommandWordsHandlesShellQuoting(t *testing.T) {
	t.Parallel()
	words, err := parsePeerCommandWords(`'/usr/local/bin/fudge' --config '/etc/fudge/a-b/fudge.toml' --env 'prod' --env-file '/etc/fudge/a-b/fudge.env' --json backup-peer --run-id 'run-1' --machine 'peer' --deadline '2026-01-01T00:00:00Z'`)
	if err != nil {
		t.Fatal(err)
	}
	if len(words) != 15 || words[0] != "/usr/local/bin/fudge" || words[14] != "2026-01-01T00:00:00Z" {
		t.Fatalf("parsed words = %q", words)
	}
	if _, err := parsePeerCommandWords(`fudge 'unterminated`); err == nil {
		t.Fatal("unterminated quote accepted")
	}
	if _, err := parsePeerCommandWords("fudge\nid"); err == nil {
		t.Fatal("control character accepted")
	}
}

func TestUnwrapPeerCommandWordsTimeoutWrapper(t *testing.T) {
	t.Parallel()
	inner := `/usr/local/bin/fudge --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --json backup-peer --run-id run-1`
	raw := "timeout --signal=TERM --kill-after=10s 600s sh -c " + sshx.ShellQuote(inner)
	words, timeout, err := unwrapPeerCommandWords(raw)
	if err != nil {
		t.Fatal(err)
	}
	if timeout != 600*time.Second {
		t.Fatalf("timeout = %s, want 600s", timeout)
	}
	if len(words) < 2 || words[0] != "/usr/local/bin/fudge" || words[1] != "--config" {
		t.Fatalf("unwrapped words = %q", words)
	}
	for _, bad := range []string{
		"timeout --signal=KILL --kill-after=10s 600s sh -c 'true'",
		"timeout --signal=TERM --kill-after=10s nope sh -c 'true'",
		"timeout --signal=TERM --kill-after=10s 600s bash -c 'true'",
		"timeout --signal=TERM --kill-after=10s 0s sh -c 'true'",
	} {
		if _, _, err := unwrapPeerCommandWords(bad); err == nil {
			t.Fatalf("malformed timeout wrapper accepted: %s", bad)
		}
	}
}

func TestValidatePeerDispatchSubcommandAllowlist(t *testing.T) {
	t.Parallel()
	if err := validatePeerDispatchSubcommand("backup-peer", []string{"--protocol-version", "1", "--run-id", "run-1", "--machine", "peer", "--lease-owner", "o", "--lease-run-id", "r", "--lease-etag", "e", "--lease-expires-at", "x", "--deadline", "d"}, false); err != nil {
		t.Fatalf("allowed backup-peer flags rejected: %v", err)
	}
	if err := validatePeerDispatchSubcommand("backup-peer", []string{"--protocol-version", "1", "--unknown", "x"}, false); err == nil {
		t.Fatal("unknown backup-peer flag accepted")
	}
	if err := validatePeerDispatchSubcommand("backup-peer", []string{"--run-id", "run-1"}, false); !errors.Is(err, buildinfo.ErrProtocolVersion) {
		t.Fatalf("backup-peer without protocol version = %v", err)
	}
	if err := validatePeerDispatchSubcommand("preflight-peer", nil, false); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("preflight-peer without read-only = %v", err)
	}
	if err := validatePeerDispatchSubcommand("preflight-peer", []string{"--protocol-version", "1"}, false); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("preflight-peer without read-only with version = %v", err)
	}
	if err := validatePeerDispatchSubcommand("restore-peer", []string{"--protocol-version", "1"}, true); err != nil {
		t.Fatalf("restore-peer read-only rejected: %v", err)
	}
	if err := validatePeerDispatchSubcommand("restore-peer", nil, true); !errors.Is(err, buildinfo.ErrProtocolVersion) {
		t.Fatalf("restore-peer without protocol version = %v", err)
	}
	if err := validatePeerDispatchSubcommand("cleanup-safety-peer", []string{"--protocol-version", "1"}, true); err != nil {
		t.Fatalf("cleanup-safety-peer rejected: %v", err)
	}
	for _, subcommand := range []string{"backup", "restore", "prune", "peer-dispatch", "live-drill", "cleanup-quiesce"} {
		if err := validatePeerDispatchSubcommand(subcommand, nil, true); err == nil {
			t.Fatalf("peer-dispatch allowed %q", subcommand)
		}
	}
	if err := validatePeerDispatchSubcommand("cleanup-scratch-peer", nil, false); !errors.Is(err, buildinfo.ErrProtocolVersion) {
		t.Fatalf("cleanup-scratch-peer without protocol version = %v", err)
	}
	if err := validatePeerDispatchSubcommand("cleanup-scratch-peer", []string{"--protocol-version", "1"}, false); err != nil {
		t.Fatalf("cleanup-scratch-peer with protocol version rejected: %v", err)
	}
	if err := validatePeerDispatchSubcommand("cleanup-scratch-peer", []string{"--protocol-version", "1", "--request-file", "/tmp/x"}, false); err == nil {
		t.Fatal("cleanup-scratch-peer unknown arguments accepted")
	}
}

func TestRunPeerDispatchEnforcesAllowedScope(t *testing.T) {
	t.Setenv("SSH_ORIGINAL_COMMAND", "true")
	for _, tc := range []struct {
		dir, env, want string
	}{
		{"", "prod", "allowed-dir"},
		{"relative", "prod", "allowed-dir"},
		{"/etc/fudge/x/../y", "prod", "allowed-dir"},
		{testAllowedDir, "", "allowed-env"},
		{testAllowedDir, "Bad Env", "allowed-env"},
	} {
		if _, err := runPeerDispatch(t.Context(), tc.dir, tc.env); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("scope (%q,%q) error = %v, want %q", tc.dir, tc.env, err, tc.want)
		}
	}
	t.Setenv("SSH_ORIGINAL_COMMAND", `'/usr/local/bin/fudge' --config '/etc/fudge/other/fudge.toml' --env prod --env-file '/etc/fudge/other/fudge.env' --json backup-peer --run-id run-1`)
	if _, err := runPeerDispatch(t.Context(), testAllowedDir, "prod"); err == nil || !strings.Contains(err.Error(), "outside allowed scope") {
		t.Fatalf("out-of-scope config dir accepted: %v", err)
	}
	t.Setenv("SSH_ORIGINAL_COMMAND", `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env other --env-file '/etc/fudge/x/fudge.env' --json backup-peer --run-id run-1`)
	if _, err := runPeerDispatch(t.Context(), testAllowedDir, "prod"); err == nil || !strings.Contains(err.Error(), "outside allowed scope") {
		t.Fatalf("out-of-scope env accepted: %v", err)
	}
	t.Setenv("SSH_ORIGINAL_COMMAND", `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/env.prod.sh' --json backup-peer --run-id run-1`)
	if _, err := runPeerDispatch(t.Context(), testAllowedDir, "prod"); err == nil || !strings.Contains(err.Error(), "outside allowed scope") {
		t.Fatalf("unexpected env filename accepted: %v", err)
	}
	t.Setenv("SSH_ORIGINAL_COMMAND", `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --json cleanup-quiesce`)
	if _, err := runPeerDispatch(t.Context(), testAllowedDir, "prod"); err == nil || !strings.Contains(err.Error(), "refuses subcommand") {
		t.Fatalf("cleanup-quiesce accepted via peer-dispatch: %v", err)
	}
}

func TestRunPeerDispatchRejectsUnsafeOriginalCommand(t *testing.T) {
	for _, noop := range []string{"true", ":"} {
		t.Setenv("SSH_ORIGINAL_COMMAND", noop)
		if code, err := runPeerDispatch(t.Context(), testAllowedDir, "prod"); err != nil || code != 0 {
			t.Fatalf("reachability no-op %q = %d %v", noop, code, err)
		}
	}
	t.Setenv("SSH_ORIGINAL_COMMAND", `id`)
	if _, err := runPeerDispatch(t.Context(), testAllowedDir, "prod"); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("single-word original command = %v", err)
	}
	t.Setenv("SSH_ORIGINAL_COMMAND", `'/bin/sh' --config /etc/fudge/x/fudge.toml --env prod --env-file /etc/fudge/x/fudge.env backup-peer`)
	if _, err := runPeerDispatch(t.Context(), testAllowedDir, "prod"); err == nil || !strings.Contains(err.Error(), "refuses binary") {
		t.Fatalf("non-fudge binary accepted: %v", err)
	}
	t.Setenv("SSH_ORIGINAL_COMMAND", `'/opt/other/fudge' --config /etc/fudge/x/fudge.toml --env prod --env-file /etc/fudge/x/fudge.env backup-peer`)
	if _, err := runPeerDispatch(t.Context(), testAllowedDir, "prod"); err == nil || !strings.Contains(err.Error(), "refuses binary") {
		t.Fatalf("unexpected absolute fudge path accepted: %v", err)
	}
	t.Setenv("SSH_ORIGINAL_COMMAND", `'/usr/local/bin/fudge' --config relative --env prod --env-file /etc/fudge/x/fudge.env --json backup-peer`)
	if _, err := runPeerDispatch(t.Context(), testAllowedDir, "prod"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("relative config path accepted: %v", err)
	}
	t.Setenv("SSH_ORIGINAL_COMMAND", `'/usr/local/bin/fudge' --config /etc/fudge/x/fudge.toml --env prod --env-file /etc/fudge/x/fudge.env --json prune`)
	if _, err := runPeerDispatch(t.Context(), testAllowedDir, "prod"); err == nil || !strings.Contains(err.Error(), "refuses subcommand") {
		t.Fatalf("non-peer subcommand accepted: %v", err)
	}
}

func TestPeerDispatchJSONRequestDoesNotWaitForEOFAndEOFCancels(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	payload := `{"protocol_version":1,"component":"cfg","read_only":true}`
	t.Setenv("SSH_ORIGINAL_COMMAND", `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --read-only --json preflight-peer --protocol-version 1`)
	started := make(chan string, 1)
	oldRunner := peerSubcommandRunner
	peerSubcommandRunner = func(ctx context.Context, _ peerDispatchInvocation, got []byte) (int, error) {
		started <- string(got)
		<-ctx.Done()
		return 1, ctx.Err()
	}
	t.Cleanup(func() { peerSubcommandRunner = oldRunner })
	done := make(chan error, 1)
	go func() {
		_, err := runPeerDispatchWithInput(t.Context(), testAllowedDir, "prod", reader)
		done <- err
	}()
	if _, err := io.WriteString(writer, payload); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-started:
		if got != payload {
			t.Fatalf("peer payload = %q, want %q", got, payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("peer dispatch waited for stdin EOF before starting")
	}
	select {
	case err := <-done:
		t.Fatalf("peer dispatch exited before EOF: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	_ = writer.Close()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("peer dispatch error after EOF = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stdin EOF did not cancel peer dispatch")
	}
}

func TestPeerDispatchBackupStartsEOFWatcherImmediately(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	t.Setenv("SSH_ORIGINAL_COMMAND", `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --json backup-peer --run-id run-1 --protocol-version 1`)
	started := make(chan struct{})
	oldRunner := peerSubcommandRunner
	peerSubcommandRunner = func(ctx context.Context, _ peerDispatchInvocation, payload []byte) (int, error) {
		if payload != nil {
			return 2, errors.New("backup-peer unexpectedly received a payload")
		}
		close(started)
		<-ctx.Done()
		return 1, ctx.Err()
	}
	t.Cleanup(func() { peerSubcommandRunner = oldRunner })
	done := make(chan error, 1)
	go func() {
		_, err := runPeerDispatchWithInput(t.Context(), testAllowedDir, "prod", reader)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("backup-peer did not start without stdin data")
	}
	select {
	case err := <-done:
		t.Fatalf("backup-peer exited before EOF: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	_ = writer.Close()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("backup-peer error after EOF = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stdin EOF did not cancel backup-peer")
	}
}

func TestReadSingleJSONPayloadDoesNotWaitForEOF(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	payload := `{"component":"cfg","read_only":true}`
	type result struct {
		payload []byte
		err     error
	}
	done := make(chan result, 1)
	go func() {
		data, err := readSingleJSONPayload(reader)
		done <- result{payload: data, err: err}
	}()
	if _, err := io.WriteString(writer, payload); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("decode payload: %v", got.err)
		}
		if string(got.payload) != payload {
			t.Fatalf("payload = %q, want %q", got.payload, payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("direct peer JSON decode waited for stdin EOF")
	}
}

func TestPeerDispatchRejectsMalformedJSONBeforeRunning(t *testing.T) {
	t.Setenv("SSH_ORIGINAL_COMMAND", `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --read-only --json restore-peer --protocol-version 1`)
	oldRunner := peerSubcommandRunner
	peerSubcommandRunner = func(context.Context, peerDispatchInvocation, []byte) (int, error) {
		t.Error("runner invoked for malformed JSON")
		return 0, nil
	}
	t.Cleanup(func() { peerSubcommandRunner = oldRunner })
	if code, err := runPeerDispatchWithInput(t.Context(), testAllowedDir, "prod", strings.NewReader("{not-json")); err == nil || code != 2 {
		t.Fatalf("malformed JSON dispatch = %d %v, want code 2 error", code, err)
	}
}

func TestPeerDispatchRejectsProtocolVersionErrorsBeforeDispatch(t *testing.T) {
	cases := []struct {
		name    string
		command string
		payload string
		want    string
	}{
		{
			name:    "backup missing flag",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --json backup-peer --run-id run-1`,
			want:    "coordinator protocol version missing",
		},
		{
			name:    "backup duplicate flag",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --json backup-peer --run-id run-1 --protocol-version 1 --protocol-version 1`,
			want:    "coordinator protocol version duplicate",
		},
		{
			name:    "backup malformed flag",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --json backup-peer --run-id run-1 --protocol-version abc`,
			want:    "malformed",
		},
		{
			name:    "backup missing flag value",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --json backup-peer --run-id run-1 --protocol-version`,
			want:    "malformed",
		},
		{
			name:    "backup mismatched compiled flag",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --json backup-peer --run-id run-1 --protocol-version 2`,
			want:    "coordinator protocol version 2",
		},
		{
			name:    "preflight missing flag",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --read-only --json preflight-peer`,
			payload: `{"protocol_version":1,"component":"cfg","read_only":true}`,
			want:    "coordinator protocol version missing",
		},
		{
			name:    "preflight missing payload field",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --read-only --json preflight-peer --protocol-version 1`,
			payload: `{"component":"cfg","read_only":true}`,
			want:    "coordinator protocol version missing",
		},
		{
			name:    "preflight mismatched flag and payload",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --read-only --json preflight-peer --protocol-version 1`,
			payload: `{"protocol_version":2,"component":"cfg","read_only":true}`,
			want:    "coordinator protocol version 2",
		},
		{
			name:    "preflight duplicate payload field",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --read-only --json preflight-peer --protocol-version 1`,
			payload: `{"protocol_version":1,"protocol_version":1,"component":"cfg","read_only":true}`,
			want:    "coordinator protocol version duplicate",
		},
		{
			name:    "preflight malformed payload field",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --read-only --json preflight-peer --protocol-version 1`,
			payload: `{"protocol_version":"1","component":"cfg","read_only":true}`,
			want:    "malformed",
		},
		{
			name:    "cleanup scratch missing flag",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --json cleanup-scratch-peer`,
			payload: `{"protocol_version":1}`,
			want:    "coordinator protocol version missing",
		},
		{
			name:    "cleanup scratch missing payload field",
			command: `'/usr/local/bin/fudge' --config '/etc/fudge/x/fudge.toml' --env prod --env-file '/etc/fudge/x/fudge.env' --json cleanup-scratch-peer --protocol-version 1`,
			payload: `{}`,
			want:    "coordinator protocol version missing",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSH_ORIGINAL_COMMAND", tc.command)
			invoked := false
			oldRunner := peerSubcommandRunner
			peerSubcommandRunner = func(context.Context, peerDispatchInvocation, []byte) (int, error) {
				invoked = true
				return 0, nil
			}
			t.Cleanup(func() { peerSubcommandRunner = oldRunner })
			code, err := runPeerDispatchWithInput(t.Context(), testAllowedDir, "prod", strings.NewReader(tc.payload))
			if code != 2 || !errors.Is(err, buildinfo.ErrProtocolVersion) {
				t.Fatalf("dispatch = %d %v, want code 2 protocol version error", code, err)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "peer protocol version 1") || !strings.Contains(err.Error(), "fudgectl sync") {
				t.Fatalf("error = %v, want %q with both versions and remediation", err, tc.want)
			}
			if invoked {
				t.Fatal("peer runner invoked despite protocol version error")
			}
		})
	}
}

func TestPeerDirectHandlersRequireProtocolVersion(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"--protocol-version"},
		{"--protocol-version", "1", "--protocol-version", "1"},
		{"--protocol-version", "abc"},
		{"--protocol-version", "2"},
	} {
		code, err := runBackupPeer(context.Background(), append([]string{"--run-id", "run-1"}, args...), "", "", "", false)
		if code != 2 || !errors.Is(err, buildinfo.ErrProtocolVersion) {
			t.Fatalf("backup-peer args %v = %d %v, want code 2 protocol error", args, code, err)
		}
		if !strings.Contains(err.Error(), "peer protocol version 1") || !strings.Contains(err.Error(), "fudgectl sync") {
			t.Fatalf("backup-peer error = %v, want versions and remediation", err)
		}
	}
	jsonHandlers := map[string]func(context.Context, []string, string, string, string, bool) (int, error){
		"preflight-peer":      runPreflightPeer,
		"restore-peer":        runRestorePeer,
		"cleanup-safety-peer": runCleanupSafetyPeer,
	}
	for name, handler := range jsonHandlers {
		for _, args := range [][]string{
			{"--protocol-version", "1", "--protocol-version", "1"},
			{"--protocol-version", "abc"},
			{"--protocol-version", "2"},
		} {
			code, err := handler(context.Background(), args, "", "", "", true)
			if code != 2 || !errors.Is(err, buildinfo.ErrProtocolVersion) {
				t.Fatalf("%s args %v = %d %v, want code 2 protocol error", name, args, code, err)
			}
		}
	}
	for _, args := range [][]string{
		{"--protocol-version", "1", "--protocol-version", "1"},
		{"--protocol-version", "abc"},
		{"--protocol-version", "2"},
	} {
		code, err := runCleanupScratchPeer(context.Background(), args, "/etc/fudge/x/fudge.toml", "prod", "/etc/fudge/x/fudge.env")
		if code != 2 || !errors.Is(err, buildinfo.ErrProtocolVersion) {
			t.Fatalf("cleanup-scratch-peer args %v = %d %v, want code 2 protocol error", args, code, err)
		}
	}
}

func TestPeerDirectJSONHandlersRejectPayloadProtocolVersion(t *testing.T) {
	for _, payload := range []string{
		`{}`,
		`{"protocol_version":"1"}`,
		`{"protocol_version":2}`,
		`{"protocol_version":1,"protocol_version":1}`,
	} {
		code, err := runPreflightPeerPayload(context.Background(), "", "", "", true, []byte(payload))
		if code != 2 || !errors.Is(err, buildinfo.ErrProtocolVersion) {
			t.Fatalf("preflight-peer payload %s = %d %v, want code 2 protocol error", payload, code, err)
		}
		code, err = runRestorePeerPayload(context.Background(), "", "", "", true, []byte(payload))
		if code != 2 || !errors.Is(err, buildinfo.ErrProtocolVersion) {
			t.Fatalf("restore-peer payload %s = %d %v, want code 2 protocol error", payload, code, err)
		}
		code, err = runCleanupSafetyPeerPayload(context.Background(), "", "", "", true, []byte(payload))
		if code != 2 || !errors.Is(err, buildinfo.ErrProtocolVersion) {
			t.Fatalf("cleanup-safety-peer payload %s = %d %v, want code 2 protocol error", payload, code, err)
		}
	}
}

func TestPeerDispatchMainRequiresAllowedScope(t *testing.T) {
	t.Setenv("SSH_ORIGINAL_COMMAND", "true")
	if code := peerDispatchMain([]string{"peer-dispatch"}); code != 2 {
		t.Fatalf("peer-dispatch without scope exit = %d, want 2", code)
	}
	if code := peerDispatchMain([]string{"peer-dispatch", "--allowed-dir", "relative", "--allowed-env", "prod"}); code != 2 {
		t.Fatalf("peer-dispatch with relative scope exit = %d, want 2", code)
	}
	if code := peerDispatchMain([]string{"peer-dispatch", "--allowed-dir", testAllowedDir, "--allowed-env", "prod"}); code != 0 {
		t.Fatalf("peer-dispatch with valid scope exit = %d, want 0", code)
	}
}
