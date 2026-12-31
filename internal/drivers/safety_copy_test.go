package drivers

import (
	"context"
	"testing"
)

func TestVerifyMySQLSafetyCopyExcludesMetadataTable(t *testing.T) {
	t.Parallel()
	binDir := writeFakeExecDocker(t)
	writeFakeMySQLWithLog(t, binDir, `
if "information_schema.SCHEMATA" in q:
    return "1\n"
if "information_schema.tables" in q:
    return "5f66756467655f7361666574795f6f626a65637473\n7461626c655f61\n"
return ""
`, "")
	docker := fakeDockerClient(binDir)
	runtime := Runtime{Docker: docker}
	if err := verifyMySQLSafetyCopy(context.Background(), runtime, "cid", "safety_db", 1); err != nil {
		t.Fatalf("metadata table counted toward safety copy: %v", err)
	}
	if err := verifyMySQLSafetyCopy(context.Background(), runtime, "cid", "safety_db", 2); err == nil {
		t.Fatal("safety copy with only metadata and one table accepted as two tables")
	}
}
