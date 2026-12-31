package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// runSSH implements the contract-test ssh stub. Commands that survive the
// probe/rewrite stages are executed with /bin/bash -c using the exported
// environment, matching the previous bash stub's eval semantics without
// evaluating untrusted shell text to parse wrapper arguments.
func runSSH(args []string) int {
	target, command, ok := parseSSHArgs(args)
	if !ok {
		return 255
	}
	machine := sshMachine(target)
	command = unwrapSSHCommand(command)
	if code, done := sshIdentityCommand(machine, command); done {
		return code
	}
	stateDir := os.Getenv("FAKE_STATE_DIR")
	if stateDir != "" {
		appendSSHLog(stateDir, machine, command)
	}
	if code, done := sshFailureInjection(machine, command); done {
		return code
	}
	if command == "true" {
		return 0
	}
	if code, done := sshHostProbe(machine, command); done {
		return code
	}
	if code, done := sshUtilityProbe(machine, command); done {
		return code
	}
	if code, done := sshVersionLookup(machine, command); done {
		return code
	}
	command = sshRewritePaths(command, machine, stateDir)
	return runSSHCommand(command, sshChildEnv(machine))
}

func parseSSHArgs(args []string) (string, string, bool) {
	i := 0
	for i < len(args) {
		arg := args[i]
		i++
		switch {
		case arg == "-o" || arg == "-i" || arg == "-p" || arg == "-l" || arg == "-F" || arg == "-J":
			if i < len(args) {
				i++
			}
		case strings.HasPrefix(arg, "-"):
		default:
			if arg == "" {
				return "", "", false
			}
			return arg, strings.Join(args[i:], " "), true
		}
	}
	return "", "", false
}

func sshMachine(target string) string {
	switch {
	case strings.Contains(target, "10.210.1.1") || strings.Contains(target, "host-b"):
		return "host-b"
	case strings.Contains(target, "10.210.0.1") || strings.Contains(target, "host-a"):
		return "host-a"
	case strings.Contains(target, "staging") || strings.Contains(target, "stage-a"):
		return "stage-a"
	case strings.Contains(target, "drill"):
		return "drill"
	case strings.Contains(target, "host-old"):
		return "host-old"
	default:
		return "host-a"
	}
}

func unwrapSSHCommand(command string) string {
	for range 4 {
		if strings.HasPrefix(command, "sudo -n sh -c ") {
			command = shellFirstWord(strings.TrimPrefix(command, "sudo -n sh -c "))
			continue
		}
		if strings.HasPrefix(command, "timeout") {
			if idx := strings.Index(command, " sh -c "); idx >= 0 {
				command = shellFirstWord(command[idx+len(" sh -c "):])
				continue
			}
		}
		break
	}
	return command
}

// shellFirstWord returns the first word of a shell-quoted argument list with
// quote removal, mirroring `eval "set -- $rest"; $1` for ShellQuote output.
// It intentionally performs no parameter expansion or command substitution.
func shellFirstWord(input string) string {
	var out strings.Builder
	i := 0
	for i < len(input) && isShellSpace(input[i]) {
		i++
	}
	for i < len(input) && !isShellSpace(input[i]) {
		switch input[i] {
		case '\'':
			i = appendSingleQuoted(&out, input, i)
		case '"':
			i = appendDoubleQuoted(&out, input, i)
		case '\\':
			i = appendBackslash(&out, input, i)
		default:
			out.WriteByte(input[i])
			i++
		}
	}
	return out.String()
}

func appendSingleQuoted(out *strings.Builder, input string, i int) int {
	i++
	for i < len(input) && input[i] != '\'' {
		out.WriteByte(input[i])
		i++
	}
	if i < len(input) {
		i++
	}
	return i
}

func appendDoubleQuoted(out *strings.Builder, input string, i int) int {
	i++
	for i < len(input) && input[i] != '"' {
		if input[i] == '\\' && i+1 < len(input) && strings.ContainsRune("$`\"\\\n", rune(input[i+1])) {
			if input[i+1] != '\n' {
				out.WriteByte(input[i+1])
			}
			i += 2
			continue
		}
		out.WriteByte(input[i])
		i++
	}
	if i < len(input) {
		i++
	}
	return i
}

func appendBackslash(out *strings.Builder, input string, i int) int {
	if i+1 < len(input) {
		if input[i+1] != '\n' {
			out.WriteByte(input[i+1])
		}
		return i + 2
	}
	return i + 1
}

func isShellSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

func inCSVList(item, list string) bool {
	return strings.Contains(","+list+",", ","+item+",")
}

func sshIdentityCommand(machine, command string) (int, bool) {
	sudoOnly := os.Getenv("FAKE_SSH_SUDO_ONLY")
	nonroot := os.Getenv("FAKE_SSH_NONROOT")
	if command == "id -u" {
		if (nonroot != "" && inCSVList(machine, nonroot)) || (sudoOnly != "" && inCSVList(machine, sudoOnly)) {
			fmt.Println("1000")
		} else {
			fmt.Println("0")
		}
		return 0, true
	}
	if command == "sudo -n true" {
		if nonroot != "" && inCSVList(machine, nonroot) {
			return 1, true
		}
		if sudoOnly != "" && inCSVList(machine, sudoOnly) {
			return 0, true
		}
		return 1, true
	}
	return 0, false
}

func appendSSHLog(stateDir, machine, command string) {
	file, err := os.OpenFile(filepath.Join(stateDir, "ssh.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(file, "%s\t%s\n", machine, command)
	_ = file.Close()
}

func sshFailureInjection(machine, command string) (int, bool) {
	secret := os.Getenv("FAKE_LEAK_SECRET")
	if machine == "host-b" && envIs("FAKE_FAIL_SSH_PEER", "1") {
		return failf("injected peer ssh failure %s", secret), true
	}
	if machine == "host-b" && envIs("FAKE_FAIL_SSH_PEER_RESTORE", "1") && strings.Contains(command, "restore-peer") {
		return failf("injected peer restore ssh failure %s", secret), true
	}
	if machine == "stage-a" && envIs("FAKE_FAIL_SSH_LIVE_DRILL", "1") && strings.Contains(command, "live-drill") {
		return failf("injected live drill ssh failure %s", secret), true
	}
	if hosts := os.Getenv("FAKE_FAIL_SSH_HOSTS"); hosts != "" && inCSVList(machine, hosts) {
		fmt.Fprintf(os.Stderr, "ssh: connect to host %s port 22: Connection refused %s\n", machine, secret)
		return 255, true
	}
	if match := os.Getenv("FAKE_FAIL_SSH_MATCH"); match != "" {
		matchMachine, matchText := match, match
		if before, after, ok := strings.Cut(match, ":"); ok {
			matchMachine, matchText = before, after
		}
		if machine == matchMachine && strings.Contains(command, matchText) {
			return failf("injected ssh command failure for %s", machine), true
		}
	}
	if envIs("FAKE_SSH_NIL_PEER_OUTCOME", "1") && strings.Contains(command, "preflight-peer") {
		fmt.Println(`{"protocol_version":1,"ok":true}`)
		return 0, true
	}
	return 0, false
}

func sshEnvOr(name, def string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return def
}

func sshHostProbe(machine, command string) (int, bool) {
	switch {
	case command == "cat /etc/os-release":
		fmt.Print("ID=debian\nVERSION_ID=\"13\"\n")
		return 0, true
	case command == "uname -s":
		fmt.Println(sshEnvOr("FAKE_HOST_OS_"+machineKey(machine), "Linux"))
		return 0, true
	case strings.HasPrefix(command, "test -d /run/systemd/system") && strings.Contains(command, "command -v systemctl"):
		if list := os.Getenv("FAKE_NO_SYSTEMD"); list != "" && inCSVList(machine, list) {
			fmt.Fprintln(os.Stderr, "systemd unavailable")
			return 1, true
		}
		return 0, true
	case command == "uname -m":
		fmt.Println(sshEnvOr("FAKE_HOST_ARCH_"+machineKey(machine), "x86_64"))
		return 0, true
	case strings.Contains(command, "uncloudd version"):
		return sshUnclouddVersion(machine), true
	case command == "test -S /run/uncloud/api/uncloud.sock":
		return sshSocketProbe(machine), true
	case strings.Contains(command, "/var/lib/uncloud/machine.json"):
		return sshMachineIdentity(machine), true
	case strings.Contains(command, "/etc/machine-id"):
		return sshMachineID(machine), true
	}
	return 0, false
}

func sshUnclouddVersion(machine string) int {
	if list := os.Getenv("FAKE_NO_UNCLOUDD"); list != "" && inCSVList(machine, list) {
		fmt.Fprintln(os.Stderr, "uncloudd missing")
		return 127
	}
	fmt.Printf("Version: %s\n", sshEnvOr("FAKE_UNCLOUDD_VERSION_"+machineKey(machine), "0.22.1"))
	return 0
}

func sshSocketProbe(machine string) int {
	if machine == "drill" {
		return 1
	}
	if list := os.Getenv("FAKE_NO_UNCLOUD_SOCKET"); list != "" && inCSVList(machine, list) {
		return 1
	}
	return 0
}

func sshMachineID(machine string) int {
	if list := os.Getenv("FAKE_NO_MACHINE_ID"); list != "" && inCSVList(machine, list) {
		return 42
	}
	if override := os.Getenv("FAKE_MACHINE_ID_" + machineKey(machine)); override != "" {
		fmt.Println(override)
		return 0
	}
	sum := sha256.Sum256([]byte("fudge-contract-machine-" + machine))
	fmt.Println(hex.EncodeToString(sum[:16]))
	return 0
}

func sshMachineIdentity(machine string) int {
	identity := os.Getenv("FAKE_MACHINE_IDENTITY_" + machineKey(machine))
	if machine == "drill" && identity == "" {
		return 42
	}
	if identity == "" {
		identity = machine
	}
	fmt.Printf(`{"Name":"%s"}`, identity)
	return 0
}

func sshUtilityProbe(_ string, command string) (int, bool) {
	if strings.HasPrefix(command, "ssh-keyscan") {
		fields := strings.Fields(command)
		host := ""
		if len(fields) > 0 {
			host = fields[len(fields)-1]
		}
		host = strings.NewReplacer("'", "", `"`, "").Replace(host)
		fmt.Printf("%s ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDibfJRqod7Uw1ZNxVcd6vmpvSflGBQwM9vDHIaBWRWV\n", host)
		return 0, true
	}
	return 0, false
}

func sshVersionLookup(machine, command string) (int, bool) {
	fudgePath := sshEnvOr("FUDGE_REMOTE_FUDGE_BIN", "/usr/local/bin/fudge")
	resticPath := sshEnvOr("FUDGE_RESTIC_BIN", "/usr/local/bin/restic")
	key := machineKey(machine)
	hasFudge := strings.Contains(command, "/usr/local/bin/fudge") || strings.Contains(command, fudgePath)
	hasRestic := strings.Contains(command, "/usr/local/bin/restic") || strings.Contains(command, resticPath)
	hasHash := strings.Contains(command, "sha256sum")
	hasConfig := strings.Contains(command, "/etc/fudge/"+prodEnvKey()+"/fudge.toml") && hasHash
	checks := []struct {
		match  bool
		prefix string
	}{
		{hasFudge && strings.Contains(command, "--version"), "FAKE_FUDGE_VERSION_"},
		{hasRestic && strings.Contains(command, "version"), "FAKE_RESTIC_VERSION_"},
		{hasFudge && hasHash, "FAKE_REMOTE_FUDGE_HASH_"},
		{hasRestic && hasHash, "FAKE_REMOTE_RESTIC_HASH_"},
		{hasConfig, "FAKE_REMOTE_CONFIG_HASH_"},
	}
	for _, check := range checks {
		if !check.match {
			continue
		}
		if out := os.Getenv(check.prefix + key); out != "" {
			fmt.Println(out)
			return 0, true
		}
	}
	return 0, false
}

func sshRewritePaths(command, machine, stateDir string) string {
	if envIs("FAKE_PER_HOST_ROOT", "1") {
		return sshRewritePerHostRoot(command, machine, stateDir)
	}
	return sshRewriteSharedRoot(command, stateDir)
}

func sshRewritePerHostRoot(command, machine, stateDir string) string {
	rootsRoot := os.Getenv("FAKE_HOST_ROOTS_ROOT")
	if rootsRoot == "" {
		base := stateDir
		if base == "" {
			base = "/tmp"
		}
		rootsRoot = base + "/hosts"
	}
	root := rootsRoot + "/" + machine
	_ = os.Setenv("FAKE_HOST_ROOT", root)
	_ = os.MkdirAll(filepath.Join(root, "run"), 0o755)
	command = strings.ReplaceAll(command, "/run/", root+"/run/")
	prefixes := []string{"/etc/fudge", "/usr/local/bin", "/etc/systemd/system", "/root/.ssh", "/var/lib/fudge", "/var/lib/uncloud", "/run/uncloud"}
	if !hasAny(command, prefixes...) {
		return command
	}
	for _, prefix := range prefixes {
		command = strings.ReplaceAll(command, prefix, root+prefix)
	}
	return command
}

func sshRewriteSharedRoot(command, stateDir string) string {
	base := stateDir
	if base == "" {
		base = "/tmp"
	}
	runDir := base + "/run"
	_ = os.MkdirAll(runDir, 0o755)
	command = strings.ReplaceAll(command, "/run/", runDir+"/")
	if fudgeBin := sshEnvOr("FUDGE_REMOTE_FUDGE_BIN", "/usr/local/bin/fudge"); fudgeBin != "/usr/local/bin/fudge" && strings.Contains(command, "/usr/local/bin/fudge") {
		command = strings.ReplaceAll(command, "/usr/local/bin/fudge", fudgeBin)
	}
	if resticBin := sshEnvOr("FUDGE_RESTIC_BIN", "/usr/local/bin/restic"); resticBin != "/usr/local/bin/restic" && strings.Contains(command, "/usr/local/bin/restic") {
		command = strings.ReplaceAll(command, "/usr/local/bin/restic", resticBin)
	}
	prodPrefix := "/etc/fudge/" + prodEnvKey()
	if prodDir := os.Getenv("FUDGE_TEST_PROD_CONFIG_DIR"); prodDir != "" && strings.Contains(command, prodPrefix) {
		command = strings.ReplaceAll(command, prodPrefix, prodDir)
	}
	stagingPrefix := "/etc/fudge/" + stagingEnvKey()
	if stagingDir := os.Getenv("FUDGE_TEST_STAGING_CONFIG_DIR"); stagingDir != "" && strings.Contains(command, stagingPrefix) {
		command = strings.ReplaceAll(command, stagingPrefix, stagingDir)
	}
	return command
}

func stubEnvKey(project, env string) string {
	sum := sha256.Sum256([]byte(project + "\x00" + env))
	return project + "-" + env + "-" + hex.EncodeToString(sum[:4])
}

func prodEnvKey() string {
	if override := os.Getenv("FAKE_PROD_ENV_KEY"); override != "" {
		return override
	}
	if override := os.Getenv("FAKE_ENV_KEY"); override != "" {
		return override
	}
	return stubEnvKey("ct", "production")
}

func stagingEnvKey() string {
	if override := os.Getenv("FAKE_STAGING_ENV_KEY"); override != "" {
		return override
	}
	if override := os.Getenv("FAKE_ENV_KEY"); override != "" {
		return override
	}
	return stubEnvKey("ct", "staging")
}

func sshChildEnv(machine string) []string {
	env := os.Environ()
	env = setEnvValue(env, "FAKE_MACHINE_NAME", machine)
	socket := ""
	switch machine {
	case "stage-a":
		socket = firstNonEmptyEnv("FAKE_STAGING_SOCKET", "FUDGE_UNCLOUD_SOCKET")
	case "host-b":
		socket = firstNonEmptyEnv("FAKE_PROD_B_SOCKET", "FAKE_PROD_SOCKET", "FUDGE_UNCLOUD_SOCKET")
	default:
		socket = firstNonEmptyEnv("FAKE_PROD_SOCKET", "FUDGE_UNCLOUD_SOCKET")
	}
	return setEnvValue(env, "FUDGE_UNCLOUD_SOCKET", socket)
}

func setEnvValue(env []string, key, value string) []string {
	prefix := key + "="
	for i, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}

func firstNonEmptyEnv(names ...string) string {
	for _, name := range names {
		if value := os.Getenv(name); value != "" {
			return value
		}
	}
	return ""
}

func machineKey(machine string) string {
	return strings.ToUpper(strings.ReplaceAll(machine, "-", "_"))
}

func runSSHCommand(command string, env []string) int {
	cmd := exec.Command("/bin/bash", "-c", command)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if code := exitErr.ExitCode(); code >= 0 {
			return code
		}
		return 1
	}
	return failf("ssh stub command: %v", err)
}
