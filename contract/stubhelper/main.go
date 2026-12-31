package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func main() {
	name := filepath.Base(os.Args[0])
	args := os.Args[1:]
	if name == "restic" || name == "docker" {
		appendFakeEventLog(name, args)
	}
	switch name {
	case "restic":
		os.Exit(runRestic(args))
	case "docker":
		os.Exit(runDocker(args))
	case "systemctl":
		os.Exit(runSystemctl(args))
	case "systemd-run":
		os.Exit(runSystemdRun(args))
	case "uc":
		os.Exit(runUC(args))
	case "ssh":
		os.Exit(runSSH(args))
	case "sha256sum":
		os.Exit(runSHA256Sum(args))
	case "stat":
		os.Exit(runStat(args))
	case "chown":
		os.Exit(0)
	case "install":
		os.Exit(runInstall(args))
	case "ssh-keygen":
		os.Exit(runSSHKeygen(args))
	case "uncloudd":
		fmt.Println("Version: 0.22.1")
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown stub helper invocation: %s\n", name)
		os.Exit(2)
	}
}

func appendFakeEventLog(name string, args []string) {
	path := os.Getenv("FAKE_EVENT_LOG")
	if path == "" {
		return
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	_, _ = file.WriteString(name + " " + strings.Join(args, " ") + "\n")
	_ = file.Close()
}

func runSHA256Sum(args []string) int {
	if len(args) > 0 && args[0] == "-c" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		return 0
	}
	for _, path := range args {
		if strings.HasPrefix(path, "-") {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return failf("sha256sum: cannot read %s", path)
		}
		sum := sha256.Sum256(data)
		fmt.Printf("%x  %s\n", sum, path)
	}
	return 0
}

func runStat(args []string) int {
	format := ""
	path := ""
	for index := 0; index < len(args); index++ {
		switch args[index] {
		case "-c", "--format":
			if index+1 < len(args) {
				format = args[index+1]
				index++
			}
		default:
			if strings.HasPrefix(args[index], "-") {
				continue
			}
			path = args[index]
		}
	}
	if path == "" {
		return failLine("stat: cannot stat ")
	}
	info, err := os.Stat(path)
	if err != nil {
		return failf("stat: cannot stat %s", path)
	}
	mode := strconv.FormatUint(uint64(info.Mode().Perm()), 8)
	if strings.Contains(format, "a") {
		fmt.Printf("%s root:root\n", mode)
	} else {
		fmt.Println(mode)
	}
	return 0
}

func parseInstallMode(value string) (os.FileMode, bool) {
	value = strings.TrimPrefix(value, "0o")
	if value == "" {
		value = "0755"
	}
	parsed, err := strconv.ParseUint(value, 8, 32)
	if err != nil {
		return 0, false
	}
	return os.FileMode(parsed), true
}

func parseInstallArgs(args []string) (bool, os.FileMode, []string, error) {
	directory := false
	modeValue := "0755"
	paths := []string{}
	for index := 0; index < len(args); index++ {
		switch args[index] {
		case "-d":
			directory = true
		case "-m":
			if index+1 < len(args) {
				modeValue = args[index+1]
				index++
			}
		case "-o", "-g":
			index++
		default:
			if !strings.HasPrefix(args[index], "-") {
				paths = append(paths, args[index])
			}
		}
	}
	mode, ok := parseInstallMode(modeValue)
	if !ok {
		return false, 0, nil, fmt.Errorf("install: invalid mode %q", modeValue)
	}
	return directory, mode, paths, nil
}

func runInstall(args []string) int {
	directory, mode, paths, err := parseInstallArgs(args)
	if err != nil {
		return failLine(err.Error())
	}
	if directory {
		for _, path := range paths {
			if err := os.MkdirAll(path, 0o755); err != nil {
				return failf("install: %v", err)
			}
			if err := os.Chmod(path, mode); err != nil {
				return failf("install: %v", err)
			}
		}
		return 0
	}
	if len(paths) < 2 {
		return 0
	}
	data, err := os.ReadFile(paths[0])
	if err != nil {
		return failf("install: %v", err)
	}
	if err := os.WriteFile(paths[1], data, mode); err != nil {
		return failf("install: %v", err)
	}
	if err := os.Chmod(paths[1], mode); err != nil {
		return failf("install: %v", err)
	}
	return 0
}

func runSSHKeygen(args []string) int {
	const publicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDibfJRqod7Uw1ZNxVcd6vmpvSflGBQwM9vDHIaBWRWV fudge-test\n"
	derive := false
	path := ""
	for index := 0; index < len(args); index++ {
		switch args[index] {
		case "-y":
			derive = true
		case "-f":
			if index+1 < len(args) {
				path = args[index+1]
				index++
			}
		}
	}
	if derive {
		if path != "" {
			if data, err := os.ReadFile(path + ".pub"); err == nil {
				fmt.Print(string(data))
				return 0
			}
		}
		fmt.Print(publicKey)
		return 0
	}
	if path == "" {
		return 0
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return failf("ssh-keygen: %v", err)
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := os.WriteFile(path, []byte("FAKE-PRIVATE-KEY\n"), 0o600); err != nil {
			return failf("ssh-keygen: %v", err)
		}
	}
	if err := os.WriteFile(path+".pub", []byte(publicKey), 0o644); err != nil {
		return failf("ssh-keygen: %v", err)
	}
	return 0
}

func stubStateDir() string {
	return envOr("FAKE_STATE_DIR", "/tmp")
}

func envOr(name, def string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return def
}

func envIs(name, value string) bool {
	return os.Getenv(name) == value
}

func failLine(message string) int {
	fmt.Fprintln(os.Stderr, message)
	return 1
}

func failf(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	return 1
}

func unsupportedCommand(kind, cmd string) int {
	fmt.Fprintf(os.Stderr, "unsupported %s command: %s\n", kind, cmd)
	return 2
}

func encodeJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func printJSON(value any) int {
	data, err := encodeJSON(value)
	if err != nil {
		return failf("encode json: %v", err)
	}
	fmt.Println(string(data))
	return 0
}

func jsonLine(value any) string {
	data, err := encodeJSON(value)
	if err != nil {
		return ""
	}
	return string(data) + "\n"
}

func pyQuote(value string) string {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
	return strings.TrimSuffix(buf.String(), "\n")
}

func pyList(items []string) string {
	parts := make([]string, len(items))
	for index, item := range items {
		parts[index] = pyQuote(item)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

type fileLock struct {
	file *os.File
}

func lockStateDir(dir string) (*fileLock, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(dir, ".stub.lock"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, err
	}
	return &fileLock{file: file}, nil
}

func (l *fileLock) unlock() {
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	_ = l.file.Close()
}

func appendLogLine(stateDir, name, line string) error {
	lock, err := lockStateDir(stateDir)
	if err != nil {
		return err
	}
	defer lock.unlock()
	file, err := os.OpenFile(filepath.Join(stateDir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := file.WriteString(line); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func writeStateFile(path string, value any) error {
	data, err := encodeJSON(value)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func readStateMap(path string, def func() map[string]any) map[string]any {
	data, err := os.ReadFile(path)
	if err != nil {
		return def()
	}
	var state map[string]any
	if err := json.Unmarshal(data, &state); err != nil || state == nil {
		return def()
	}
	return state
}

func mapValue(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	if value, ok := m[key].(map[string]any); ok {
		return value
	}
	return nil
}

func ensureMap(m map[string]any, key string) map[string]any {
	if value, ok := m[key].(map[string]any); ok {
		return value
	}
	value := map[string]any{}
	m[key] = value
	return value
}

func ensureSlice(m map[string]any, key string) []any {
	if value, ok := m[key].([]any); ok {
		return value
	}
	value := []any{}
	m[key] = value
	return value
}

func sliceValue(value any) []any {
	switch items := value.(type) {
	case []any:
		if items == nil {
			return []any{}
		}
		return items
	case []string:
		out := make([]any, len(items))
		for index, item := range items {
			out[index] = item
		}
		return out
	default:
		return []any{}
	}
}

func nonNilMap(value any) map[string]any {
	if m, ok := value.(map[string]any); ok && m != nil {
		return m
	}
	return map[string]any{}
}

func stringValue(value any, def string) string {
	if s, ok := value.(string); ok {
		return s
	}
	return def
}

func boolValue(value any) bool {
	if b, ok := value.(bool); ok {
		return b
	}
	return false
}

func intValue(value any, def int) int {
	switch number := value.(type) {
	case float64:
		return int(number)
	case int:
		return number
	case int64:
		return int(number)
	default:
		return def
	}
}

func containsArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func containsString(items []any, want string) bool {
	for _, item := range items {
		if stringValue(item, "") == want {
			return true
		}
	}
	return false
}

func hasAny(text string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}
