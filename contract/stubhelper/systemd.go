package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func systemctlDefault() map[string]any {
	return map[string]any{}
}

func runSystemctl(args []string) int {
	stateDir := stubStateDir()
	machine := envOr("FAKE_MACHINE_NAME", "host-a")
	path := filepath.Join(stateDir, "systemctl_state.json")
	if code := recordSystemctl(path, machine, args); code != 0 {
		return code
	}
	if len(args) == 0 {
		return 0
	}
	cmd := args[0]
	switch cmd {
	case "daemon-reload":
		return systemctlDaemonReload(path, machine)
	case "enable", "disable", "start", "stop", "restart":
		return systemctlMutate(path, machine, cmd, args[len(args)-1])
	case "is-enabled":
		return systemctlIsEnabled(path, machine, args[len(args)-1])
	case "is-active":
		return systemctlIsActive(path, machine, args)
	case "show":
		return systemctlShow(path, machine, args)
	default:
		return 0
	}
}

func recordSystemctl(path, machine string, args []string) int {
	lock, err := lockStateDir(filepath.Dir(path))
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(path, systemctlDefault)
	units := ensureMap(state, machine)
	log := ensureSlice(units, "log")
	log = append(log, append([]string{}, args...))
	units["log"] = log
	state[machine] = units
	if err := writeStateFile(path, state); err != nil {
		return failf("save state: %v", err)
	}
	return 0
}

func systemctlDaemonReload(path, machine string) int {
	lock, err := lockStateDir(filepath.Dir(path))
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(path, systemctlDefault)
	units := ensureMap(state, machine)
	for _, raw := range units {
		if unit, ok := raw.(map[string]any); ok {
			unit["need_reload"] = "no"
		}
	}
	state[machine] = units
	if err := writeStateFile(path, state); err != nil {
		return failf("save state: %v", err)
	}
	return 0
}

func systemctlMutate(path, machine, cmd, target string) int {
	lock, err := lockStateDir(filepath.Dir(path))
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(path, systemctlDefault)
	units := ensureMap(state, machine)
	unit, ok := units[target].(map[string]any)
	if !ok {
		unit = map[string]any{"enabled": false, "active": false, "need_reload": "no"}
		units[target] = unit
	}
	switch cmd {
	case "enable":
		unit["enabled"] = true
	case "disable":
		unit["enabled"] = false
	case "start", "restart":
		unit["active"] = true
	case "stop":
		unit["active"] = false
	}
	state[machine] = units
	if err := writeStateFile(path, state); err != nil {
		return failf("save state: %v", err)
	}
	return 0
}

func systemctlUnit(path, machine, target string) map[string]any {
	state := readStateMap(path, systemctlDefault)
	units := mapValue(state, machine)
	if units == nil {
		return nil
	}
	unit, _ := units[target].(map[string]any)
	return unit
}

func systemctlIsEnabled(path, machine, target string) int {
	unit := systemctlUnit(path, machine, target)
	if unit != nil && boolValue(unit["enabled"]) {
		fmt.Println("enabled")
		return 0
	}
	fmt.Println("disabled")
	return 1
}

func systemctlIsActive(path, machine string, args []string) int {
	target := args[len(args)-1]
	unit := systemctlUnit(path, machine, target)
	active := unit != nil && boolValue(unit["active"])
	if containsArg(args, "--quiet") {
		if active {
			return 0
		}
		return 3
	}
	if active {
		fmt.Println("active")
		return 0
	}
	fmt.Println("inactive")
	return 3
}

func systemctlShow(path, machine string, args []string) int {
	target := args[len(args)-1]
	unit := systemctlUnit(path, machine, target)
	value := "no"
	if unit != nil {
		value = stringValue(unit["need_reload"], "no")
	}
	if containsArg(args, "NeedDaemonReload") {
		if containsArg(args, "--value") {
			fmt.Println(value)
		} else {
			fmt.Println("NeedDaemonReload=" + value)
		}
		return 0
	}
	fmt.Println("0")
	return 0
}

func runSystemdRun(args []string) int {
	if raw := strings.TrimSpace(os.Getenv("FAKE_SYSTEMD_RUN_EXIT_CODE")); raw != "" {
		code, err := strconv.Atoi(raw)
		if err == nil && code > 0 {
			fmt.Fprintln(os.Stderr, "injected systemd-run exit code")
			return code
		}
	}
	logPath := ""
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		arg := args[i]
		if index := strings.Index(arg, "append:"); index >= 0 {
			logPath = arg[index+len("append:"):]
		}
		i++
	}
	command := append([]string{}, args[i:]...)
	if len(command) > 0 && command[0] == "/usr/local/bin/fudge" {
		if value, ok := os.LookupEnv("FUDGE_REMOTE_FUDGE_BIN"); ok {
			command[0] = value
		}
	}
	if len(command) == 0 {
		return 1
	}
	out := os.Stdout
	var file *os.File
	if logPath != "" {
		opened, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return failf("open log: %v", err)
		}
		file = opened
		defer file.Close()
		out = file
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	if err == nil {
		return 0
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return exitErr.ExitCode()
	}
	return failf("systemd-run command: %v", err)
}
