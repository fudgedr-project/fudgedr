package config

import (
	"strings"
	"testing"
)

func TestMergeRawRejectsShapeMismatches(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		base    map[string]any
		overlay map[string]any
	}{
		{
			name:    "base scalar overlay table",
			base:    map[string]any{"project": "scalar"},
			overlay: map[string]any{"project": map[string]any{"name": "p"}},
		},
		{
			name:    "base table overlay scalar",
			base:    map[string]any{"project": map[string]any{"name": "p"}},
			overlay: map[string]any{"project": "scalar"},
		},
		{
			name:    "nested scalar overlay table",
			base:    map[string]any{"lease": map[string]any{"ttl": "15m"}},
			overlay: map[string]any{"lease": map[string]any{"ttl": map[string]any{"x": "y"}}},
		},
		{
			name:    "named table base scalar",
			base:    map[string]any{"hosts": "scalar"},
			overlay: map[string]any{"hosts": map[string]any{"a": map[string]any{"ssh": "root@a"}}},
		},
		{
			name:    "named table entry scalar",
			base:    map[string]any{"hosts": map[string]any{"a": map[string]any{"ssh": "root@a"}}},
			overlay: map[string]any{"hosts": map[string]any{"a": "scalar"}},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			merged, err := mergeRaw(testCase.base, testCase.overlay)
			if err == nil || !strings.Contains(err.Error(), "shape mismatch") {
				t.Fatalf("expected shape mismatch error, got merged=%v err=%v", merged, err)
			}
			if merged != nil {
				t.Fatalf("expected nil merged map on error, got %v", merged)
			}
		})
	}
}

// Spec: CFG-005
func TestMergeRawPreservesTableOverlayMergeAndNamedReplacement(t *testing.T) {
	t.Parallel()
	base := map[string]any{
		"project": map[string]any{"name": "p", "schedule": "hourly"},
		"hosts": map[string]any{
			"a": map[string]any{"ssh": "root@a", "host_key": "old-key"},
			"b": map[string]any{"ssh": "root@b"},
		},
	}
	overlay := map[string]any{
		"project": map[string]any{"coordinator": "a"},
		"hosts":   map[string]any{"a": map[string]any{"ssh": "root@new"}},
	}
	merged, err := mergeRaw(base, overlay)
	if err != nil {
		t.Fatalf("mergeRaw: %v", err)
	}
	project := merged["project"].(map[string]any)
	if project["name"] != "p" || project["schedule"] != "hourly" || project["coordinator"] != "a" {
		t.Fatalf("project table merge wrong: %v", project)
	}
	hosts := merged["hosts"].(map[string]any)
	entryA := hosts["a"].(map[string]any)
	if entryA["ssh"] != "root@new" {
		t.Fatalf("overlay host entry did not replace ssh: %v", entryA)
	}
	if entryA["host_key"] != "old-key" {
		t.Fatalf("overlay host entry dropped base host_key: %v", entryA)
	}
	if _, exists := hosts["b"]; !exists {
		t.Fatalf("base host entry not retained: %v", hosts)
	}
}

func TestMergeRawMergesDriverFields(t *testing.T) {
	t.Parallel()
	base := map[string]any{
		"drivers": map[string]any{
			"db": map[string]any{
				"type": "postgres", "host": "a", "service": "db",
				"database": "base", "globals": "iac", "aliases": []any{"old"},
			},
		},
	}
	overlay := map[string]any{
		"drivers": map[string]any{
			"db":    map[string]any{"host": "b", "database": "prod", "aliases": []any{"new"}},
			"cache": map[string]any{"type": "volume", "service": "app", "volume": "cache"},
		},
	}
	merged, err := mergeRaw(base, overlay)
	if err != nil {
		t.Fatalf("mergeRaw: %v", err)
	}
	drivers := merged["drivers"].(map[string]any)
	db := drivers["db"].(map[string]any)
	if db["type"] != "postgres" || db["service"] != "db" || db["globals"] != "iac" {
		t.Fatalf("base driver fields not inherited: %v", db)
	}
	if db["host"] != "b" || db["database"] != "prod" {
		t.Fatalf("overlay driver fields not applied: %v", db)
	}
	aliases := db["aliases"].([]any)
	if len(aliases) != 1 || aliases[0] != "new" {
		t.Fatalf("overlay aliases not replaced: %v", aliases)
	}
	if _, ok := drivers["cache"]; !ok {
		t.Fatalf("new overlay driver not added: %v", drivers)
	}
}

func TestMergeRawRejectsDriverFieldShapeMismatch(t *testing.T) {
	t.Parallel()
	base := map[string]any{
		"drivers": map[string]any{"db": map[string]any{"type": "postgres", "database": "db"}},
	}
	overlay := map[string]any{
		"drivers": map[string]any{"db": map[string]any{"database": map[string]any{"x": "y"}}},
	}
	merged, err := mergeRaw(base, overlay)
	if err == nil || !strings.Contains(err.Error(), "shape mismatch") {
		t.Fatalf("expected shape mismatch, got merged=%v err=%v", merged, err)
	}
}
