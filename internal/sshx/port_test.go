package sshx

import (
	"strings"
	"testing"
)

// Spec: CFG-010
func TestSSHArgsSupportsHostPortAndTargetHostStripsPort(t *testing.T) {
	t.Parallel()
	runner := &Runner{SSHBinary: "ssh"}
	args := runner.sshArgs(Target{SSH: "root@host-a:2222"}, "true")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-p 2222 -- root@host-a true") {
		t.Fatalf("ssh args = %q", joined)
	}
	if got := TargetHost("root@host-a:2222"); got != "host-a" {
		t.Fatalf("TargetHost = %q", got)
	}
	if got := TargetHost("root@[fdcc::1]:2222"); got != "fdcc::1" {
		t.Fatalf("TargetHost IPv6 = %q", got)
	}
}

// Spec: CFG-010
func TestKnownHostsHostFormatsPortsAndIPv6(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"root@host-a":                 "host-a",
		"root@host-a:22":              "host-a",
		"root@host-a:2222":            "[host-a]:2222",
		"root@10.0.0.5":               "10.0.0.5",
		"root@10.0.0.5:2222":          "[10.0.0.5]:2222",
		"root@[fdcc::1]":              "fdcc::1",
		"root@[fdcc::1]:22":           "fdcc::1",
		"root@[fdcc::1]:2222":         "[fdcc::1]:2222",
		"root@ssh-gateway.example:22": "ssh-gateway.example",
	}
	for target, want := range cases {
		if got := KnownHostsHost(target); got != want {
			t.Errorf("KnownHostsHost(%q) = %q, want %q", target, got, want)
		}
	}
}
