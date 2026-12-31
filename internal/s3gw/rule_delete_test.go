package s3gw

import "testing"

func TestCheckDeleteSeparatesWriteAndDelete(t *testing.T) {
	t.Parallel()
	deny := false
	restricted := Credential{Rules: []Rule{{Prefix: "restic/", Write: true, Delete: &deny}}}
	if !checkWrite(restricted, "restic/data/object") {
		t.Fatal("write denied when only delete was disabled")
	}
	if checkDelete(restricted, "restic/data/object") {
		t.Fatal("delete allowed when delete=false")
	}
	legacy := Credential{Rules: []Rule{{Prefix: "restic/", Write: true}}}
	if !checkDelete(legacy, "restic/data/object") {
		t.Fatal("legacy write rule lost delete permission")
	}
	allow := true
	explicit := Credential{Rules: []Rule{{Prefix: "restic/", Write: false, Delete: &allow}}}
	if !checkDelete(explicit, "restic/data/object") || checkWrite(explicit, "restic/data/object") {
		t.Fatal("explicit delete-only rule not honored")
	}
}
