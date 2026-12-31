package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type ucNetwork struct {
	Subnet       string `json:"Subnet"`
	ManagementIP string `json:"ManagementIP"`
}

type ucMachine struct {
	Name          string    `json:"Name"`
	ID            string    `json:"ID"`
	State         string    `json:"State"`
	Hostname      string    `json:"Hostname"`
	Arch          string    `json:"Arch"`
	DaemonVersion string    `json:"DaemonVersion"`
	Network       ucNetwork `json:"Network"`
}

func runUC(args []string) int {
	stateDir := stubStateDir()
	context := parseUCContext(args)
	path := filepath.Join(stateDir, "uc_state.json")
	if config := os.Getenv("UNCLOUD_CONFIG"); config != "" {
		if info, err := os.Stat(config); err == nil && info.IsDir() {
			path = filepath.Join(config, "uc_state.json")
		} else {
			path = config
		}
	}
	state := map[string]json.RawMessage{}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &state)
	}
	if raw, ok := state[context]; ok {
		fmt.Println(string(raw))
		return 0
	}
	if context == "staging-ctx" {
		return printJSON([]ucMachine{{
			Name: "stage-a", ID: "m-s", State: "up", Hostname: "stage-a", Arch: "amd64", DaemonVersion: "0.22.1",
			Network: ucNetwork{Subnet: "10.210.0.0/24", ManagementIP: "fdcc::3"},
		}})
	}
	return printJSON([]ucMachine{
		{
			Name: "host-a", ID: "m-a", State: "up", Hostname: "host-a", Arch: "amd64", DaemonVersion: "0.22.1",
			Network: ucNetwork{Subnet: "10.210.0.0/24", ManagementIP: "fdcc::1"},
		},
		{
			Name: "host-b", ID: "m-b", State: "up", Hostname: "host-b", Arch: "amd64", DaemonVersion: "0.22.1",
			Network: ucNetwork{Subnet: "10.210.1.0/24", ManagementIP: "fdcc::2"},
		},
	})
}

func parseUCContext(args []string) string {
	context := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--context" && i+1 < len(args):
			context = args[i+1]
			i++
		case arg == "-c" && i+1 < len(args):
			context = args[i+1]
			i++
		case strings.HasPrefix(arg, "--context="):
			context = strings.TrimPrefix(arg, "--context=")
		case strings.HasPrefix(arg, "-c="):
			context = strings.TrimPrefix(arg, "-c=")
		case arg == "--uncloud-config" && i+1 < len(args):
			i++
		}
	}
	return context
}
