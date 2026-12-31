package doctor

import (
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/config"
)

func roleKeysConfig(peers []string, drill config.DrillConfig, liveTarget bool) *config.Config {
	hosts := map[string]config.HostConfig{"coord": {}}
	for _, peer := range peers {
		hosts[peer] = config.HostConfig{}
	}
	drill.LiveTarget = liveTarget
	return &config.Config{
		Project: config.ProjectConfig{Coordinator: "coord"},
		Hosts:   hosts,
		Drill:   drill,
	}
}

func findRoleKeysCheck(result *DoctorResult) (DoctorCheck, bool) {
	for _, check := range result.Checks {
		if check.Name == "restic-role-keys" {
			return check, true
		}
	}
	return DoctorCheck{}, false
}

// Spec: OPS-015, STO-016, STO-017
func TestDoctorWarnsWhenResticRoleKeysFallBackOrMatch(t *testing.T) {
	t.Parallel()
	drill := config.DrillConfig{OfflineEvery: "30d", Host: "drill"}
	cases := []struct {
		name     string
		peers    []string
		drill    config.DrillConfig
		secrets  map[string]string
		live     bool
		want     string
		contains []string
		absent   []string
	}{
		{
			name:  "both unset",
			peers: []string{"peer1"},
			drill: drill,
			secrets: map[string]string{
				"RESTIC_PASSWORD": "coordinator-password",
			},
			want:     "warning",
			contains: []string{"peer", "RESTIC_PASSWORD_PEER", "drill", "RESTIC_PASSWORD_DRILL", "unset"},
		},
		{
			name:  "both equal coordinator",
			peers: []string{"peer1"},
			drill: drill,
			secrets: map[string]string{
				"RESTIC_PASSWORD":       "shared-password",
				"RESTIC_PASSWORD_PEER":  "shared-password",
				"RESTIC_PASSWORD_DRILL": "shared-password",
			},
			want:     "warning",
			contains: []string{"peer", "RESTIC_PASSWORD_PEER", "drill", "RESTIC_PASSWORD_DRILL", "equals RESTIC_PASSWORD"},
		},
		{
			name:  "peer and drill equal each other",
			peers: []string{"peer1"},
			drill: drill,
			secrets: map[string]string{
				"RESTIC_PASSWORD":       "coordinator-password",
				"RESTIC_PASSWORD_PEER":  "shared-role-password",
				"RESTIC_PASSWORD_DRILL": "shared-role-password",
			},
			want:     "warning",
			contains: []string{"peer and drill restic keys are equal; use distinct values"},
		},
		{
			name:  "peer only fallback",
			peers: []string{"peer1"},
			drill: config.DrillConfig{OfflineEvery: "off"},
			secrets: map[string]string{
				"RESTIC_PASSWORD":       "coordinator-password",
				"RESTIC_PASSWORD_DRILL": "drill-password",
			},
			want:     "warning",
			contains: []string{"peer", "RESTIC_PASSWORD_PEER"},
			absent:   []string{"drill restic key"},
		},
		{
			name:  "drill host configured fallback",
			drill: config.DrillConfig{OfflineEvery: "off", Host: "drill"},
			secrets: map[string]string{
				"RESTIC_PASSWORD":      "coordinator-password",
				"RESTIC_PASSWORD_PEER": "peer-password",
			},
			want:     "warning",
			contains: []string{"drill", "RESTIC_PASSWORD_DRILL"},
			absent:   []string{"peer restic key"},
		},
		{
			name:  "distinct role keys",
			peers: []string{"peer1"},
			drill: drill,
			secrets: map[string]string{
				"RESTIC_PASSWORD":       "coordinator-password",
				"RESTIC_PASSWORD_PEER":  "peer-password",
				"RESTIC_PASSWORD_DRILL": "drill-password",
			},
			want:     "ok",
			contains: []string{"distinct from RESTIC_PASSWORD"},
		},
		{
			name:    "no peer or drill roles",
			drill:   config.DrillConfig{OfflineEvery: "off"},
			secrets: map[string]string{"RESTIC_PASSWORD": "coordinator-password"},
			want:    "",
		},
		{
			name:    "live target skipped",
			peers:   []string{"peer1"},
			drill:   drill,
			live:    true,
			secrets: map[string]string{"RESTIC_PASSWORD": "coordinator-password"},
			want:    "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt := &Runtime{
				Config:  roleKeysConfig(tc.peers, tc.drill, tc.live),
				Secrets: &config.Secrets{Values: tc.secrets},
			}
			runner := &DoctorRunner{RT: rt, Result: &DoctorResult{OK: true}}
			runner.checkResticRoleKeys()
			check, found := findRoleKeysCheck(runner.Result)
			if tc.want == "" {
				if found {
					t.Fatalf("unexpected restic-role-keys check: %+v", check)
				}
				return
			}
			if !found {
				t.Fatal("missing restic-role-keys check")
			}
			if check.Status != tc.want {
				t.Fatalf("status = %q, want %q: %+v", check.Status, tc.want, check)
			}
			for _, want := range tc.contains {
				if !strings.Contains(check.Message, want) {
					t.Fatalf("message %q missing %q", check.Message, want)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(check.Message, absent) {
					t.Fatalf("message %q unexpectedly contains %q", check.Message, absent)
				}
			}
			if tc.want == "warning" {
				if !strings.Contains(check.Remediation, "repo rotate-key --role peer|drill") || !strings.Contains(check.Remediation, "RESTIC_PASSWORD_PEER") {
					t.Fatalf("remediation missing role key guidance: %q", check.Remediation)
				}
			}
		})
	}
}
