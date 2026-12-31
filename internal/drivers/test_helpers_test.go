package drivers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
)

// writeFakeExecDocker creates a docker shim that runs `docker exec -i <cid> ...`
// against the host shell with binDir prepended to PATH. It returns binDir.
func writeFakeExecDocker(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dockerPath := filepath.Join(dir, "docker")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "exec" ]; then
  shift
  if [ "$1" = "-i" ]; then shift; fi
  shift
  PATH="%s:$PATH" exec "$@"
fi
exit 1
`, binDir)
	if err := os.WriteFile(dockerPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binDir
}

func writeFakeTool(t *testing.T, binDir, name, content string) {
	t.Helper()
	if (name == "psql" || name == "mysql") && strings.HasPrefix(content, "#!/usr/bin/env -S python3 -S") {
		writePersistentFakeSQLTool(t, binDir, name, content)
		return
	}
	writeFakeToolFile(t, binDir, name, content)
}

func writeFakeToolFile(t *testing.T, binDir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(binDir, name), []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

const fakeSQLServerSource = `import io
import json
import os
import socket
import struct
import sys
import threading
import traceback


def recv_exact(conn, count):
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = conn.recv(remaining)
        if not chunk:
            raise EOFError()
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_u32(conn):
    return struct.unpack(">I", recv_exact(conn, 4))[0]


def recv_bytes(conn):
    return recv_exact(conn, recv_u32(conn))


def send_bytes(conn, data):
    conn.sendall(struct.pack(">I", len(data)) + data)


run_lock = threading.Lock()


def run_source(code_object, argv, stdin_text):
    old_argv, old_stdin, old_stdout, old_stderr = sys.argv, sys.stdin, sys.stdout, sys.stderr
    out = io.StringIO()
    err = io.StringIO()
    sys.argv = ["fake-sql"] + argv
    sys.stdin = io.StringIO(stdin_text)
    sys.stdout = out
    sys.stderr = err
    code = 0
    try:
        exec(code_object, {"__name__": "__main__"})
    except SystemExit as exc:
        value = exc.code
        if value is None:
            code = 0
        elif isinstance(value, int):
            code = value
        else:
            err.write(str(value) + "\n")
            code = 1
    except BaseException:
        traceback.print_exc()
        code = 1
    finally:
        sys.argv, sys.stdin, sys.stdout, sys.stderr = old_argv, old_stdin, old_stdout, old_stderr
    return out.getvalue(), err.getvalue(), code


def send_result(conn, out, err, code):
    send_bytes(conn, out.encode("utf-8"))
    send_bytes(conn, err.encode("utf-8"))
    send_bytes(conn, str(code).encode("utf-8"))


def load_code(config_path, cache):
    code_object = cache.get(config_path)
    if code_object is None:
        with open(config_path, "r", encoding="utf-8") as handle:
            source = json.load(handle)["source"]
        code_object = compile(source, "<fake-sql>", "exec")
        cache[config_path] = code_object
    return code_object


def handle_connection(conn, cache):
    try:
        config_path = recv_bytes(conn).decode("utf-8")
        mode = recv_bytes(conn).decode("utf-8")
        argc = recv_u32(conn)
        argv = [recv_bytes(conn).decode("utf-8") for _ in range(argc)]
        with run_lock:
            code_object = load_code(config_path, cache)
        if mode == "interactive":
            while True:
                try:
                    line = recv_bytes(conn).decode("utf-8")
                except EOFError:
                    break
                with run_lock:
                    out, err, code = run_source(code_object, argv, line)
                send_result(conn, out, err, code)
            return
        stdin_text = recv_bytes(conn).decode("utf-8")
        with run_lock:
            out, err, code = run_source(code_object, argv, stdin_text)
        send_result(conn, out, err, code)
    except Exception:
        try:
            send_result(conn, "", traceback.format_exc(), 1)
        except Exception:
            pass
    finally:
        conn.close()


def main():
    socket_path = sys.argv[1]
    try:
        os.unlink(socket_path)
    except FileNotFoundError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(socket_path)
    server.listen(256)
    cache = {}
    while True:
        conn, _ = server.accept()
        threading.Thread(target=handle_connection, args=(conn, cache), daemon=True).start()


if __name__ == "__main__":
    main()
`

const fakeSQLPerlClientTemplate = `#!/usr/bin/perl
use strict;
use warnings;
use IO::Socket::UNIX;
use Socket qw(SOCK_STREAM);
my $socket_path = %s;
my $config_path = %s;
my $python_path = %s;
my $interactive_flag = %s;
$| = 1;
my $sock = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $socket_path)
    or do { print STDERR "fake sql connect failed: $!\n"; exit 127; };
binmode($sock);
binmode(STDIN);
binmode(STDOUT);
binmode(STDERR);
my @args = @ARGV;
my $has_query = 0;
for my $arg (@args) {
    if ($arg eq "-c" || $arg eq "-e") {
        $has_query = 1;
    }
}
my $interactive = 0;
if (!$has_query) {
    for my $arg (@args) {
        if ($arg eq $interactive_flag) {
            $interactive = 1;
        }
    }
}
if (!$has_query && !$interactive) {
    exec("python3", "-S", $python_path, @args);
    print STDERR "fake sql exec failed: $!\n";
    exit 127;
}
sub send_u32 {
    my ($value) = @_;
    print $sock pack("N", $value);
}
sub send_bytes {
    my ($data) = @_;
    send_u32(length($data));
    print $sock $data;
}
sub read_exact {
    my ($count) = @_;
    my $buffer = "";
    while (length($buffer) < $count) {
        my $chunk = "";
        my $got = read($sock, $chunk, $count - length($buffer));
        die "fake sql read failed\n" unless defined $got && $got > 0;
        $buffer .= $chunk;
    }
    return $buffer;
}
sub read_bytes {
    my $length = unpack("N", read_exact(4));
    return read_exact($length);
}
send_bytes($config_path);
send_bytes($interactive ? "interactive" : "batch");
send_u32(scalar @args);
for my $arg (@args) {
    send_bytes($arg);
}
if ($interactive) {
    while (my $line = <STDIN>) {
        send_bytes($line);
        my $out = read_bytes();
        my $err = read_bytes();
        my $code = int(read_bytes());
        print STDOUT $out;
        print STDERR $err;
        exit $code if $code != 0;
    }
    close($sock);
    exit 0;
}
send_bytes("");
my $out = read_bytes();
my $err = read_bytes();
my $code = int(read_bytes());
print STDOUT $out;
print STDERR $err;
exit $code;
`

var (
	fakeSQLOnce       sync.Once
	fakeSQLSockets    []string
	fakeSQLStartErr   error
	fakeSQLServerCmds []*exec.Cmd
	fakeSQLServerDirs []string
	fakeSQLCounter    atomic.Uint64
)

func ensureFakeSQLServer(t *testing.T) string {
	t.Helper()
	sockets, err := ensureFakeSQLServers()
	if err != nil {
		t.Fatalf("start fake SQL server: %v", err)
	}
	return sockets[0]
}

func ensureFakeSQLServers() ([]string, error) {
	fakeSQLOnce.Do(func() {
		count := runtime.NumCPU()
		if count > 6 {
			count = 6
		}
		if count < 1 {
			count = 1
		}
		for range count {
			socketPath, cmd, dir, err := startFakeSQLServer()
			if err != nil {
				fakeSQLStartErr = err
				return
			}
			fakeSQLSockets = append(fakeSQLSockets, socketPath)
			fakeSQLServerCmds = append(fakeSQLServerCmds, cmd)
			fakeSQLServerDirs = append(fakeSQLServerDirs, dir)
		}
	})
	return fakeSQLSockets, fakeSQLStartErr
}

func startFakeSQLServer() (string, *exec.Cmd, string, error) {
	dir, err := os.MkdirTemp("/tmp", "fudge-fake-sql-")
	if err != nil {
		return "", nil, "", err
	}
	socketPath := filepath.Join(dir, "s")
	serverPath := filepath.Join(dir, "server.py")
	if err := os.WriteFile(serverPath, []byte(fakeSQLServerSource), 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, "", err
	}
	cmd := exec.Command("python3", "-S", serverPath, socketPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, "", err
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, statErr := os.Stat(socketPath); statErr == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
			_ = os.RemoveAll(dir)
			return "", nil, "", fmt.Errorf("timed out waiting for socket: %s", strings.TrimSpace(stderr.String()))
		}
		time.Sleep(5 * time.Millisecond)
	}
	return socketPath, cmd, dir, nil
}

func stopFakeSQLServer() {
	for _, cmd := range fakeSQLServerCmds {
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}
	for _, dir := range fakeSQLServerDirs {
		if dir != "" {
			_ = os.RemoveAll(dir)
		}
	}
}

func perlSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(value, "\\", "\\\\"), "'", "\\'") + "'"
}

var fakeSQLConfigs sync.Map

type fakeToolHandler func(args []string, stdin io.Reader) (stdout, stderr string, exitCode int)

var fakeToolHandlers sync.Map

func writeFakeToolHandler(t *testing.T, binDir, name string, handler fakeToolHandler) {
	t.Helper()
	fakeToolHandlers.Store(filepath.Join(binDir, name), handler)
}

func appendFakeLog(path, text string) error {
	handle, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := handle.WriteString(text)
	closeErr := handle.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func registerResticHook(t *testing.T, binary string, run resticx.TestRunFunc) *resticx.Client {
	t.Helper()
	client := resticx.New(resticx.Repo{Binary: binary})
	client.RunFunc = run
	return client
}

func hookRestic(t *testing.T, run resticx.TestRunFunc) *resticx.Client {
	t.Helper()
	return registerResticHook(t, filepath.Join(t.TempDir(), "restic"), run)
}

func hookDocker(t *testing.T, run dockerx.TestRunFunc) *dockerx.Client {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "docker")
	return &dockerx.Client{Binary: binary, RunFunc: run}
}

func fakeDockerClient(binDir string) *dockerx.Client {
	return newFakeDockerClient(filepath.Join(filepath.Dir(binDir), "docker"), binDir, "")
}

func newFakeDockerClient(dockerPath, binDir, inspectJSON string) *dockerx.Client {
	return &dockerx.Client{
		Binary: dockerPath,
		RunFunc: func(ctx context.Context, args []string, stdin io.Reader) (dockerx.Result, error) {
			return runFakeDocker(ctx, binDir, inspectJSON, args, stdin)
		},
		StartExecFunc: func(ctx context.Context, args []string, stdin io.Reader) (io.ReadCloser, func() (dockerx.Result, error), error) {
			result, err := runFakeDocker(ctx, binDir, inspectJSON, args, stdin)
			if err != nil {
				return nil, nil, err
			}
			stdout := io.NopCloser(strings.NewReader(result.RawStdout))
			return stdout, func() (dockerx.Result, error) { return result, nil }, nil
		},
		StartInteractiveFunc: func(ctx context.Context, args []string, stderr io.Writer) (io.WriteCloser, io.Reader, func() (dockerx.Result, error), error) {
			return startFakeInteractiveExec(ctx, binDir, args, stderr)
		},
	}
}

func fakeResticHook(logPath string, respond func(args []string) (stdout, stderr string, exitCode int)) resticx.TestRunFunc {
	return func(_ context.Context, args []string, stdin io.Reader, _ []*os.File, stdout, stderr io.Writer) (int, error) {
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		if logPath != "" {
			if err := appendFakeLog(logPath, strings.Join(args, " ")+"\n"); err != nil {
				return 1, err
			}
		}
		out, errText, code := respond(args)
		if out != "" {
			_, _ = io.WriteString(stdout, out)
		}
		if errText != "" {
			_, _ = io.WriteString(stderr, errText)
		}
		return code, nil
	}
}

func hasResticArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func runFakeToolHandler(binDir, name string, args []string, stdin io.Reader) (dockerx.Result, bool, error) {
	value, ok := fakeToolHandlers.Load(filepath.Join(binDir, name))
	if !ok {
		return dockerx.Result{}, false, nil
	}
	stdout, stderr, exitCode := value.(fakeToolHandler)(args, stdin)
	return dockerx.Result{RawStdout: stdout, RawStderr: stderr, ExitCode: exitCode}, true, nil
}

func writePersistentFakeSQLTool(t *testing.T, binDir, name, content string) {
	t.Helper()
	socketPath := ensureFakeSQLServer(t)
	configData, err := json.Marshal(struct {
		Source string `json:"source"`
	}{Source: content})
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, name+".json")
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	pythonPath := filepath.Join(configDir, name+".py")
	if err := os.WriteFile(pythonPath, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
	interactiveFlag := "-q"
	if name == "mysql" {
		interactiveFlag = "--unbuffered"
	}
	client := fmt.Sprintf(fakeSQLPerlClientTemplate, perlSingleQuote(socketPath), perlSingleQuote(configPath), perlSingleQuote(pythonPath), perlSingleQuote(interactiveFlag))
	writeFakeToolFile(t, binDir, name, client)
	fakeSQLConfigs.Store(filepath.Join(binDir, name), configPath)
}

func registerFakeDockerHook(t *testing.T, dockerPath, binDir, inspectJSON string) *dockerx.Client {
	t.Helper()
	return newFakeDockerClient(dockerPath, binDir, inspectJSON)
}

func startFakeInteractiveExec(ctx context.Context, binDir string, args []string, stderrWriter io.Writer) (io.WriteCloser, io.Reader, func() (dockerx.Result, error), error) {
	if len(args) < 4 || args[0] != "exec" {
		return nil, nil, nil, fmt.Errorf("fake interactive docker: unsupported args %v", args)
	}
	command := args[3:]
	tool := ""
	var toolArgs []string
	if len(command) >= 3 && command[0] == "sh" && command[1] == "-c" {
		positional := []string{}
		if len(command) > 4 {
			positional = command[4:]
		}
		var ok bool
		tool, toolArgs, ok = extractSQLCommand(command[2], positional)
		if !ok {
			return nil, nil, nil, fmt.Errorf("fake interactive docker: unsupported shell command %q", command[2])
		}
	} else {
		tool = filepath.Base(command[0])
		toolArgs = command[1:]
	}
	value, ok := fakeSQLConfigs.Load(filepath.Join(binDir, tool))
	if !ok {
		return nil, nil, nil, fmt.Errorf("fake interactive docker: no interactive fake for %q", tool)
	}
	configPath := value.(string)
	socketPath := ensureFakeSQLServerForHook()
	if socketPath == "" {
		return nil, nil, nil, fmt.Errorf("fake interactive docker: fake SQL server unavailable")
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, nil, nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := writeFakeSQLBytes(conn, []byte(configPath)); err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	if err := writeFakeSQLBytes(conn, []byte("interactive")); err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	if err := writeFakeSQLUint32(conn, uint32(len(toolArgs))); err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	for _, arg := range toolArgs {
		if err := writeFakeSQLBytes(conn, []byte(arg)); err != nil {
			_ = conn.Close()
			return nil, nil, nil, err
		}
	}
	stdinReader, stdinWriter := io.Pipe()
	stdoutReader, stdoutWriter := io.Pipe()
	done := make(chan struct{})
	var (
		result  dockerx.Result
		waitErr error
	)
	go func() {
		defer close(done)
		defer conn.Close()
		defer stdoutWriter.Close()
		lines := make(chan string, 64)
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			defer close(lines)
			reader := bufio.NewReader(stdinReader)
			for {
				line, readErr := reader.ReadString('\n')
				if len(line) > 0 {
					lines <- line
				}
				if readErr != nil {
					return
				}
			}
		}()
		defer func() {
			_ = stdinReader.Close()
			<-readDone
		}()
		for line := range lines {
			if err := writeFakeSQLBytes(conn, []byte(line)); err != nil {
				waitErr = err
				return
			}
			out, err := readFakeSQLBytes(conn)
			if err != nil {
				waitErr = err
				return
			}
			errOut, err := readFakeSQLBytes(conn)
			if err != nil {
				waitErr = err
				return
			}
			codeBytes, err := readFakeSQLBytes(conn)
			if err != nil {
				waitErr = err
				return
			}
			code, err := strconv.Atoi(string(codeBytes))
			if err != nil {
				waitErr = err
				return
			}
			result.ExitCode = code
			result.RawStderr = string(errOut)
			result.Stderr = string(errOut)
			if len(errOut) > 0 && stderrWriter != nil {
				_, _ = stderrWriter.Write(errOut)
			}
			if len(out) > 0 {
				if _, err := stdoutWriter.Write(out); err != nil {
					waitErr = err
					return
				}
			}
			if code != 0 {
				return
			}
		}
	}()
	wait := func() (dockerx.Result, error) {
		<-done
		if waitErr != nil {
			return result, waitErr
		}
		return result, nil
	}
	return stdinWriter, stdoutReader, wait, nil
}

func runFakeDocker(ctx context.Context, binDir, inspectJSON string, args []string, stdin io.Reader) (dockerx.Result, error) {
	if len(args) > 0 && args[0] == "inspect" && inspectJSON != "" {
		return dockerx.Result{RawStdout: inspectJSON + "\n"}, nil
	}
	if len(args) > 0 && args[0] == "exec" {
		rest := args[1:]
		if len(rest) > 0 && rest[0] == "-i" {
			rest = rest[1:]
		}
		if len(rest) > 1 {
			command := rest[1:]
			if command[0] == "psql" || command[0] == "mysql" {
				if result, ok, err := runFakeSQLTool(ctx, binDir, command[0], command[1:], stdin); ok {
					return result, err
				}
			}
			if result, ok, err := runFakeToolHandler(binDir, filepath.Base(command[0]), command[1:], stdin); ok {
				return result, err
			}
			if command[0] == "sh" && len(command) >= 3 && command[1] == "-c" {
				positional := []string{}
				if len(command) > 4 {
					positional = command[4:]
				}
				if tool, argv, ok := extractSQLCommand(command[2], positional); ok {
					if result, ok, err := runFakeSQLTool(ctx, binDir, tool, argv, stdin); ok {
						return result, err
					}
					if result, ok, err := runFakeToolHandler(binDir, tool, argv, stdin); ok {
						return result, err
					}
				}
			}
			return runFakeCommandDirect(ctx, binDir, command, stdin)
		}
	}
	return dockerx.Result{}, fmt.Errorf("fake docker: unsupported args %v", args)
}

func runFakeCommandDirect(ctx context.Context, binDir string, command []string, stdin io.Reader) (dockerx.Result, error) {
	if len(command) == 0 {
		return dockerx.Result{}, fmt.Errorf("fake docker: empty command")
	}
	if result, ok, err := runFakeToolHandler(binDir, filepath.Base(command[0]), command[1:], stdin); ok {
		return result, err
	}
	executable := command[0]
	if !strings.Contains(executable, "/") {
		candidate := filepath.Join(binDir, executable)
		if _, err := os.Stat(candidate); err == nil {
			executable = candidate
		}
	}
	cmd := exec.CommandContext(ctx, executable, command[1:]...)
	cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	result := dockerx.Result{RawStdout: stdout.String(), RawStderr: stderr.String()}
	if err == nil {
		return result, nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		result.ExitCode = exitErr.ExitCode()
		return result, nil
	}
	return result, err
}

func extractSQLCommand(script string, positional []string) (string, []string, bool) {
	for _, tool := range []string{"psql", "mysql", "pg_restore", "pg_dumpall", "pg_dump", "mysqldump", "pg_isready"} {
		index := findShellTool(script, tool)
		if index < 0 {
			continue
		}
		words, ok := splitShellWords(script[index:])
		if !ok || len(words) == 0 {
			return "", nil, false
		}
		for i := range words {
			words[i] = substitutePositional(words[i], positional)
		}
		return tool, words, true
	}
	return "", nil, false
}

func findShellTool(script, tool string) int {
	search := 0
	for {
		index := strings.Index(script[search:], tool)
		if index < 0 {
			return -1
		}
		index += search
		beforeOK := index == 0 || isShellSeparator(script[index-1])
		after := index + len(tool)
		afterOK := after == len(script) || script[after] == ' ' || script[after] == '\t'
		if beforeOK && afterOK {
			return after
		}
		search = index + len(tool)
	}
}

func isShellSeparator(value byte) bool {
	return value == ' ' || value == '\t' || value == '\n' || value == ';' || value == '&' || value == '|'
}

func substitutePositional(word string, positional []string) string {
	for i := len(positional); i >= 1; i-- {
		word = strings.ReplaceAll(word, "$"+strconv.Itoa(i), positional[i-1])
	}
	return word
}

func splitShellWords(value string) ([]string, bool) {
	words := []string{}
	var current strings.Builder
	inWord := false
	for i := 0; i < len(value); i++ {
		ch := value[i]
		switch ch {
		case ' ', '\t', '\n':
			if inWord {
				words = append(words, current.String())
				current.Reset()
				inWord = false
			}
		case '\'':
			inWord = true
			i++
			for ; i < len(value); i++ {
				if value[i] == '\'' {
					break
				}
				current.WriteByte(value[i])
			}
			if i >= len(value) {
				return nil, false
			}
		case '"':
			inWord = true
			i++
			for ; i < len(value); i++ {
				if value[i] == '"' {
					break
				}
				if value[i] == '\\' && i+1 < len(value) {
					i++
					current.WriteByte(value[i])
					continue
				}
				current.WriteByte(value[i])
			}
			if i >= len(value) {
				return nil, false
			}
		case '\\':
			inWord = true
			if i+1 >= len(value) {
				return nil, false
			}
			i++
			current.WriteByte(value[i])
		case ';', '|', '&', '<', '>', '(', ')':
			return nil, false
		default:
			inWord = true
			current.WriteByte(ch)
		}
	}
	if inWord {
		words = append(words, current.String())
	}
	return words, true
}

func runFakeSQLTool(ctx context.Context, binDir, tool string, argv []string, stdin io.Reader) (dockerx.Result, bool, error) {
	value, ok := fakeSQLConfigs.Load(filepath.Join(binDir, tool))
	if !ok {
		return dockerx.Result{}, false, nil
	}
	configPath := value.(string)
	stdinText := ""
	hasQuery := false
	for _, arg := range argv {
		if arg == "-c" || arg == "-e" {
			hasQuery = true
		}
	}
	if !hasQuery && stdin != nil {
		data, err := io.ReadAll(stdin)
		if err != nil {
			return dockerx.Result{}, true, err
		}
		stdinText = string(data)
	}
	socketPath := ensureFakeSQLServerForHook()
	if socketPath == "" {
		return dockerx.Result{}, false, nil
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return dockerx.Result{}, true, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := writeFakeSQLBytes(conn, []byte(configPath)); err != nil {
		return dockerx.Result{}, true, err
	}
	if err := writeFakeSQLBytes(conn, []byte("batch")); err != nil {
		return dockerx.Result{}, true, err
	}
	if err := writeFakeSQLUint32(conn, uint32(len(argv))); err != nil {
		return dockerx.Result{}, true, err
	}
	for _, arg := range argv {
		if err := writeFakeSQLBytes(conn, []byte(arg)); err != nil {
			return dockerx.Result{}, true, err
		}
	}
	if err := writeFakeSQLBytes(conn, []byte(stdinText)); err != nil {
		return dockerx.Result{}, true, err
	}
	stdout, err := readFakeSQLBytes(conn)
	if err != nil {
		return dockerx.Result{}, true, err
	}
	stderr, err := readFakeSQLBytes(conn)
	if err != nil {
		return dockerx.Result{}, true, err
	}
	codeBytes, err := readFakeSQLBytes(conn)
	if err != nil {
		return dockerx.Result{}, true, err
	}
	code, err := strconv.Atoi(string(codeBytes))
	if err != nil {
		return dockerx.Result{}, true, err
	}
	return dockerx.Result{RawStdout: string(stdout), RawStderr: string(stderr), ExitCode: code}, true, nil
}

func ensureFakeSQLServerForHook() string {
	sockets, err := ensureFakeSQLServers()
	if err != nil || len(sockets) == 0 {
		return ""
	}
	index := fakeSQLCounter.Add(1) - 1
	return sockets[index%uint64(len(sockets))]
}

func writeFakeSQLUint32(w io.Writer, value uint32) error {
	var buffer [4]byte
	binary.BigEndian.PutUint32(buffer[:], value)
	_, err := w.Write(buffer[:])
	return err
}

func writeFakeSQLBytes(w io.Writer, data []byte) error {
	if err := writeFakeSQLUint32(w, uint32(len(data))); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	_, err := w.Write(data)
	return err
}

func readFakeSQLBytes(r io.Reader) ([]byte, error) {
	var length uint32
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	return data, nil
}

func indentPython(body string) string {
	out := ""
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) == "" {
			out += "\n"
			continue
		}
		out += "    " + line + "\n"
	}
	return out
}

func writeFakePSQL(t *testing.T, binDir, body string) {
	t.Helper()
	writeFakePSQLWithLog(t, binDir, body, os.Getenv("FAKE_PSQL_LOG"))
}

func writeFakePSQLWithLog(t *testing.T, binDir, body, logPath string) {
	t.Helper()
	logValue := "None"
	if logPath != "" {
		logValue = fmt.Sprintf("%q", logPath)
	}
	script := `#!/usr/bin/env -S python3 -S
import os, sys
log = ` + logValue + `
def respond(q):
` + indentPython(body) + `
args = sys.argv[1:]
def handle(q):
    if log:
        with open(log, "a") as f:
            f.write("QUERY:" + q + "\n")
    out = respond(q)
    if (out is None or out == "") and "pg_stat_activity" in q:
        out = "0"
    if out:
        sys.stdout.write(out)
        sys.stdout.flush()
if "-c" in args:
    handle(args[args.index("-c") + 1])
    sys.exit(0)
for line in sys.stdin:
    line = line.rstrip("\n")
    if log:
        with open(log, "a") as f:
            f.write(line + "\n")
    stripped = line.strip()
    if not stripped:
        continue
    if "FUDGE_SENTINEL_END" in stripped:
        sys.stdout.write("FUDGE_SENTINEL_END\n")
        sys.stdout.flush()
        continue
    handle(stripped)
`
	writeFakeTool(t, binDir, "psql", script)
}

func writeFakeMySQL(t *testing.T, binDir, body string) {
	t.Helper()
	writeFakeMySQLWithLog(t, binDir, body, os.Getenv("FAKE_MYSQL_LOG"))
}

func writeFakeMySQLWithLog(t *testing.T, binDir, body, logPath string) {
	t.Helper()
	logValue := "None"
	if logPath != "" {
		logValue = fmt.Sprintf("%q", logPath)
	}
	script := `#!/usr/bin/env -S python3 -S
import os, sys
def respond(q):
` + indentPython(body) + `
args = sys.argv[1:]
def handle(q):
    out = respond(q)
    if (out is None or out == "") and "pg_stat_activity" in q:
        out = "0"
    if out:
        sys.stdout.write(out)
        sys.stdout.flush()
if "-e" in args:
    handle(args[args.index("-e") + 1])
    sys.exit(0)
log = ` + logValue + `
for line in sys.stdin:
    line = line.rstrip("\n")
    if log:
        with open(log, "a") as f:
            f.write(line + "\n")
    stripped = line.strip()
    if not stripped:
        continue
    if "FUDGE_SENTINEL_END" in stripped:
        sys.stdout.write("FUDGE_SENTINEL_END\n")
        sys.stdout.flush()
        continue
    handle(stripped)
`
	writeFakeTool(t, binDir, "mysql", script)
}
