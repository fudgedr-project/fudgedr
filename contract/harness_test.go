package contract

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

var (
	fudgeBinary       string
	fudgectlBinary    string
	stubHelperBinary  string
	sharedStubsDir    string
	fudgeHash         string
	resticHash        string
	stubHelperContent string
)

func TestMain(m *testing.M) {
	if testListRequested(os.Args[1:]) {
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "fcd-run-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := buildContractBinaries(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	if os.Getenv("FUDGE_CONTRACT_BUILD_ONLY") == "1" {
		_ = os.RemoveAll(dir)
		os.Exit(0)
	}
	if err := prepareContractTestEnvironment(dir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	cleanupProvisionSnapshots()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func testListRequested(args []string) bool {
	for _, arg := range args {
		if arg == "-test.list" || arg == "--test.list" ||
			strings.HasPrefix(arg, "-test.list=") || strings.HasPrefix(arg, "--test.list=") {
			return true
		}
	}
	return false
}

func prepareContractTestEnvironment(dir string) error {
	var err error
	if fudgeHash, err = hashFile(fudgeBinary); err != nil {
		return err
	}
	sharedStubsDir = filepath.Join(dir, "stubs")
	if err := createSharedStubs(sharedStubsDir, stubHelperBinary); err != nil {
		return err
	}
	resticWrapper, err := os.ReadFile(filepath.Join(sharedStubsDir, "restic"))
	if err != nil {
		return err
	}
	stubHelperContent = string(resticWrapper)
	sum := sha256.Sum256(resticWrapper)
	resticHash = fmt.Sprintf("%x", sum[:])
	return nil
}

type contractBinaryBuild struct {
	out string
	pkg string
}

func buildContractBinaries() error {
	sourceHash, err := contractSourceHash()
	if err != nil {
		return err
	}
	cacheRoot, defaultRoot, err := contractCacheRoot()
	if err != nil {
		return err
	}
	currentEntry := sourceHash[:16] + contractRaceCacheSuffix()
	cacheDir := filepath.Join(cacheRoot, currentEntry)
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	pruneCacheEntries(cacheRoot, currentEntry)
	if defaultRoot {
		pruneCacheEntries(filepath.Dir(cacheRoot), filepath.Base(cacheRoot))
	}
	builds := []contractBinaryBuild{
		{filepath.Join(cacheDir, "fudge"), "./cmd/fudge"},
		{filepath.Join(cacheDir, "fudgectl"), "./cmd/fudgectl"},
		{filepath.Join(cacheDir, "stubhelper"), "./contract/stubhelper"},
	}
	errCh := make(chan error, len(builds))
	for _, build := range builds {
		go func(build contractBinaryBuild) {
			errCh <- buildContractBinary(build)
		}(build)
	}
	for range builds {
		if err := <-errCh; err != nil {
			return err
		}
	}
	fudgeBinary = builds[0].out
	fudgectlBinary = builds[1].out
	stubHelperBinary = builds[2].out
	return nil
}

func contractCacheRoot() (string, bool, error) {
	if override := strings.TrimSpace(os.Getenv("FUDGE_CONTRACT_CACHE_DIR")); override != "" {
		return override, false, nil
	}
	root, err := repoRootDir()
	if err != nil {
		return "", false, err
	}
	workspaceHash := sha256.Sum256([]byte(root))
	return filepath.Join(
		os.TempDir(),
		fmt.Sprintf("fudge-contract-cache-%d", os.Getuid()),
		fmt.Sprintf("%x", workspaceHash[:16]),
	), true, nil
}

func repoRootDir() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found from %s", dir)
		}
		dir = parent
	}
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func contractRaceCacheSuffix() string {
	if raceEnabled {
		return "-race"
	}
	return ""
}

func cachedContractBinaryValid(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.Size() <= 0 {
		return false
	}
	data, err := os.ReadFile(path + ".sha256")
	if err != nil {
		return false
	}
	expected := strings.TrimSpace(string(data))
	if expected == "" {
		return false
	}
	actual, err := hashFile(path)
	if err != nil {
		return false
	}
	return actual == expected
}

func buildContractBinary(build contractBinaryBuild) error {
	if cachedContractBinaryValid(build.out) {
		return nil
	}
	dir := filepath.Dir(build.out)
	tempFile, err := os.CreateTemp(dir, "."+filepath.Base(build.out)+".tmp-*")
	if err != nil {
		return err
	}
	temp := tempFile.Name()
	if err := tempFile.Close(); err != nil {
		_ = os.Remove(temp)
		return err
	}
	defer os.Remove(temp)
	args := []string{"build"}
	if raceEnabled {
		args = append(args, "-race")
	}
	args = append(args, "-tags", "e2e", "-o", temp, build.pkg)
	cmd := exec.Command("go", args...)
	cmd.Dir = ".."
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("build %s: %v\n%s", build.pkg, err, output)
	}
	if err := os.Chmod(temp, 0o755); err != nil {
		return err
	}
	digest, err := hashFile(temp)
	if err != nil {
		return err
	}
	if err := os.Rename(temp, build.out); err != nil {
		if !cachedContractBinaryValid(build.out) {
			return fmt.Errorf("cache %s: %w", build.out, err)
		}
		return nil
	}
	if err := writeFileAtomic(build.out+".sha256", []byte(digest+"\n"), 0o600); err != nil {
		return fmt.Errorf("cache checksum %s: %w", build.out, err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tempFile, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	temp := tempFile.Name()
	defer os.Remove(temp)
	if _, err := tempFile.Write(data); err != nil {
		_ = tempFile.Close()
		return err
	}
	if err := tempFile.Chmod(mode); err != nil {
		_ = tempFile.Close()
		return err
	}
	if err := tempFile.Close(); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

const (
	contractCacheKeep   = 8
	contractCacheMaxAge = 7 * 24 * time.Hour
)

// pruneCacheEntries bounds cache directories by entry count and age.
func pruneCacheEntries(root, current string) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	type candidate struct {
		path string
		mod  time.Time
	}
	candidates := make([]candidate, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == current {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		candidates = append(candidates, candidate{filepath.Join(root, entry.Name()), info.ModTime()})
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].mod.After(candidates[j].mod)
	})
	now := time.Now()
	for index, item := range candidates {
		if index >= contractCacheKeep || now.Sub(item.mod) > contractCacheMaxAge {
			_ = os.RemoveAll(item.path)
		}
	}
}

func contractSourceHash() (string, error) {
	digest := sha256.New()
	for _, value := range []string{
		"go=" + runtime.Version(),
		"goos=" + envOr("GOOS", runtime.GOOS),
		"goarch=" + envOr("GOARCH", runtime.GOARCH),
		"goflags=" + os.Getenv("GOFLAGS"),
		"tags=e2e",
	} {
		_, _ = digest.Write([]byte(value))
		_, _ = digest.Write([]byte{0})
	}
	root := ".."
	for _, entry := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(filepath.Join(root, entry))
		if err != nil {
			return "", err
		}
		_, _ = digest.Write([]byte(entry))
		_, _ = digest.Write(data)
	}
	for _, dir := range []string{"cmd", "internal", "contract/stubhelper"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			_, _ = digest.Write([]byte(rel))
			_, _ = digest.Write(data)
			return nil
		})
		if err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%x", digest.Sum(nil)), nil
}

type harnessTB interface {
	Helper()
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Cleanup(func())
}

type testHarness struct {
	t              harnessTB
	mysql          bool
	dir            string
	stateDir       string
	stubsDir       string
	hostDir        string
	stagingHostDir string
	repoDir        string
	s3             *fakeS3
	prodUC         *fakeUncloud
	prodPeerUC     *fakeUncloud
	stagingUC      *fakeUncloud
	publicKey      ed25519.PublicKey
	privateKey     ed25519.PrivateKey
	publicB64      string
	privateB64     string
	prodVol        string
	prodPath       string
	stageVol       string
	stagePath      string
	baseEnv        []string
	store          *s3store.Store
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	return newFullHarness(t)
}

func newMySQLTestHarness(t *testing.T) *testHarness {
	t.Helper()
	return newHarness(t, true)
}

func newFullHarness(t *testing.T) *testHarness {
	t.Helper()
	return newHarness(t, false)
}

// newFakeS3Harness builds the minimal fake S3 store and signing keys for tests
// that do not need the full fake-uncloud/config fixture.
func newFakeS3Harness(t *testing.T) *testHarness {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "fcd-s3-")
	if err != nil {
		t.Fatal(err)
	}
	h := &testHarness{
		t: t, dir: dir,
		stateDir: filepath.Join(dir, "state"),
		stubsDir: sharedStubsDir,
	}
	if err := os.MkdirAll(h.stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	h.publicB64, h.privateB64, err = sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	h.publicKey, _ = sign.ParsePublicKey(h.publicB64)
	h.privateKey, _ = sign.ParsePrivateKey(h.privateB64)
	h.s3 = newFakeS3()
	store, err := s3store.NewStore(context.Background(), h.s3.URL(), "test-bucket", "ct/production",
		s3store.Credentials{AccessKey: "fake", SecretKey: "fake-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	h.store = store
	h.baseEnv = raceChildEnv(filterEnv(os.Environ()))
	t.Cleanup(func() {
		h.s3.close()
		_ = os.RemoveAll(dir)
	})
	return h
}

func newHarness(t harnessTB, mysql bool) *testHarness {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "fcd-")
	if err != nil {
		t.Fatal(err)
	}
	h := &testHarness{
		t: t, mysql: mysql, dir: dir,
		stateDir:       filepath.Join(dir, "state"),
		stubsDir:       sharedStubsDir,
		hostDir:        filepath.Join(dir, "host"),
		stagingHostDir: filepath.Join(dir, "staging-host"),
		repoDir:        filepath.Join(dir, "repo"),
		prodVol:        filepath.Join(dir, "volumes", "prod", "data", "_data"),
		prodPath:       filepath.Join(dir, "hostpath", "config"),
		stageVol:       filepath.Join(dir, "volumes", "stage", "data", "_data"),
		stagePath:      filepath.Join(dir, "hostpath", "stage", "config"),
	}
	for _, path := range []string{h.stateDir, h.hostDir, h.stagingHostDir, h.repoDir, h.prodVol, h.prodPath, h.stageVol, h.stagePath} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(h.prodVol, "canary.txt"), []byte("old-prod-volume"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.prodPath, "canary.txt"), []byte("old-prod-path"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.stageVol, "canary.txt"), []byte("old-stage-volume"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.stagePath, "canary.txt"), []byte("old-stage-path"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.publicB64, h.privateB64, err = sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	h.publicKey, _ = sign.ParsePublicKey(h.publicB64)
	h.privateKey, _ = sign.ParsePrivateKey(h.privateB64)
	h.s3 = newFakeS3()
	prodMachines := []fakeMachine{
		{ID: "m-a", Name: "host-a", Subnet: "10.210.0.0/24", ManagementIP: "fdcc::1"},
		{ID: "m-b", Name: "host-b", Subnet: "10.210.1.0/24", ManagementIP: "fdcc::2"},
	}
	dbImage := "postgres:16"
	dbEnv := []string{"POSTGRES_USER=postgres", "POSTGRES_DB=nextcloud", "POSTGRES_PASSWORD=secret"}
	if mysql {
		dbImage = "mysql:8.0"
		dbEnv = []string{"MYSQL_ROOT_PASSWORD=secret", "MYSQL_DATABASE=nextcloud"}
	}
	prodContainers := []*fakeContainer{
		{MachineID: "m-a", MachineName: "host-a", ServiceID: "svc-db", ServiceName: "db", ID: "db-a", Name: "db-aaaa", Image: dbImage, Running: true},
		{MachineID: "m-a", MachineName: "host-a", ServiceID: "svc-web", ServiceName: "web", ID: "web-a", Name: "web-aaaa", Image: "nextcloud:30-apache", Running: true},
		{MachineID: "m-b", MachineName: "host-b", ServiceID: "svc-files", ServiceName: "files", ID: "files-b", Name: "files-bbbb", Image: "busybox", Running: true, Mounts: []map[string]any{{"Type": "volume", "Name": "data", "Source": h.prodVol, "Destination": "/data"}}},
	}
	h.prodUC, err = newFakeUncloud("host-a", prodMachines, prodContainers)
	if err != nil {
		t.Fatal(err)
	}
	h.prodPeerUC, err = newFakeUncloudWithState("host-b", h.prodUC.state)
	if err != nil {
		t.Fatal(err)
	}
	stageMachines := []fakeMachine{{ID: "m-s", Name: "stage-a", Subnet: "10.210.0.0/24", ManagementIP: "fdcc::3"}}
	stageContainers := []*fakeContainer{
		{MachineID: "m-s", MachineName: "stage-a", ServiceID: "svc-db", ServiceName: "db", ID: "stage-db", Name: "db-stage", Image: dbImage, Running: true},
		{MachineID: "m-s", MachineName: "stage-a", ServiceID: "svc-web", ServiceName: "web", ID: "stage-web", Name: "web-stage", Image: "nextcloud:30-apache", Running: true},
		{MachineID: "m-s", MachineName: "stage-a", ServiceID: "svc-files", ServiceName: "files", ID: "stage-files", Name: "files-stage", Image: "busybox", Running: true, Mounts: []map[string]any{{"Type": "volume", "Name": "data", "Source": h.stageVol, "Destination": "/data"}}},
	}
	h.stagingUC, err = newFakeUncloud("stage-a", stageMachines, stageContainers)
	if err != nil {
		t.Fatal(err)
	}
	eventLog := filepath.Join(h.stateDir, "events.log")
	h.prodUC.state.eventLog = eventLog
	h.prodPeerUC.state.eventLog = eventLog
	h.stagingUC.state.eventLog = eventLog
	dockerState := map[string]any{
		"containers": map[string]any{
			"db-a":        map[string]any{"name": "db-aaaa", "image": dbImage, "running": true, "env": dbEnv, "labels": map[string]string{"uncloud.service.name": "db"}, "mounts": []any{}},
			"web-a":       map[string]any{"name": "web-aaaa", "image": "nextcloud:30-apache", "running": true, "env": []string{}, "labels": map[string]string{"uncloud.service.name": "web"}, "mounts": []any{}},
			"files-b":     map[string]any{"name": "files-bbbb", "image": "busybox", "running": true, "env": []string{}, "labels": map[string]string{"uncloud.service.name": "files"}, "mounts": []any{map[string]any{"Type": "volume", "Name": "data", "Source": h.prodVol, "Destination": "/data"}}},
			"stage-db":    map[string]any{"name": "db-stage", "image": dbImage, "running": true, "env": dbEnv, "labels": map[string]string{"uncloud.service.name": "db"}, "mounts": []any{}},
			"stage-web":   map[string]any{"name": "web-stage", "image": "nextcloud:30-apache", "running": true, "env": []string{}, "labels": map[string]string{"uncloud.service.name": "web"}, "mounts": []any{}},
			"stage-files": map[string]any{"name": "files-stage", "image": "busybox", "running": true, "env": []string{}, "labels": map[string]string{"uncloud.service.name": "files"}, "mounts": []any{map[string]any{"Type": "volume", "Name": "data", "Source": h.stageVol, "Destination": "/data"}}},
		},
		"volumes": map[string]any{
			"host-b/data":  map[string]any{"mountpoint": h.prodVol, "labels": map[string]string{}},
			"stage-a/data": map[string]any{"mountpoint": h.stageVol, "labels": map[string]string{}},
		},
		"images": []string{"postgres:16", "nextcloud:30-apache", "busybox"},
		"next":   1,
	}
	writeJSON(t, filepath.Join(h.stateDir, "docker_state.json"), dockerState)
	writeJSON(t, filepath.Join(h.stateDir, "restic_state.json"), map[string]any{"repo_exists": false, "snapshots": []any{}})
	h.writeConfigs()
	store, err := s3store.NewStore(context.Background(), h.s3.URL(), "test-bucket", "ct/production",
		s3store.Credentials{AccessKey: "fake", SecretKey: "fake-secret", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	h.store = store
	env := filterEnv(os.Environ())
	inheritedPath := os.Getenv("PATH")
	if inheritedPath == "" {
		inheritedPath = "/usr/bin:/bin"
	}
	env = append(env,
		"PATH="+sharedStubsDir+":"+inheritedPath,
		"FUDGE_E2E_TEST_MODE=1",
		"FAKE_STATE_DIR="+h.stateDir,
		"FAKE_HOST_ROOTS_ROOT="+filepath.Join(h.dir, "hosts"),
		"FUDGE_RESTIC_CACHE_DIR="+filepath.Join(h.dir, "cache"),
		"FUDGE_VERSION="+buildinfo.Version,
		"FUDGE_RESTIC_VERSION=0.20.0",
		"FUDGE_FUDGE_BINARY_AMD64="+fudgeBinary,
		"FUDGE_FUDGE_BINARY_ARM64="+fudgeBinary,
		"FUDGE_FUDGE_SHA256_AMD64="+fudgeHash,
		"FUDGE_FUDGE_SHA256_ARM64="+fudgeHash,
		"FUDGE_RESTIC_BINARY_AMD64="+filepath.Join(h.stubsDir, "restic"),
		"FUDGE_RESTIC_BINARY_ARM64="+filepath.Join(h.stubsDir, "restic"),
		"FUDGE_RESTIC_SHA256_AMD64="+resticHash,
		"FUDGE_RESTIC_SHA256_ARM64="+resticHash,
		"FAKE_MACHINE_NAME=host-a",
		"UNCLOUD_CONFIG="+filepath.Join(h.stateDir, "uc_state.json"),
		"FUDGE_UNCLOUD_SOCKET="+h.prodUC.socketPath,
		"FAKE_PROD_SOCKET="+h.prodUC.socketPath,
		"FAKE_PROD_B_SOCKET="+h.prodPeerUC.socketPath,
		"FAKE_STAGING_SOCKET="+h.stagingUC.socketPath,
		"FUDGE_DOCKER_BIN="+filepath.Join(h.stubsDir, "docker"),
		"FUDGE_RESTIC_BIN="+filepath.Join(h.stubsDir, "restic"),
		"FUDGE_SSH_BIN="+filepath.Join(h.stubsDir, "ssh"),
		"FAKE_EVENT_LOG="+eventLog,
		"FUDGE_TEST_PROD_CONFIG_DIR="+h.hostDir,
		"FUDGE_TEST_STAGING_CONFIG_DIR="+h.stagingHostDir,
	)
	h.baseEnv = raceChildEnv(env)
	t.Cleanup(func() {
		h.prodUC.close()
		h.prodPeerUC.close()
		h.stagingUC.close()
		h.s3.close()
		_ = os.RemoveAll(dir)
	})
	return h
}

func raceChildEnv(env []string) []string {
	if !raceEnabled {
		return env
	}
	return append(env, "GORACE=atexit_sleep_ms=0")
}

func filterEnv(env []string) []string {
	allowed := map[string]bool{
		"HOME": true, "TMPDIR": true, "TMP": true, "TEMP": true,
		"LANG": true, "LC_ALL": true, "LC_CTYPE": true, "LC_MESSAGES": true,
		"LC_COLLATE": true, "LC_NUMERIC": true, "LC_TIME": true, "LC_MONETARY": true,
	}
	out := make([]string, 0, len(env))
	for _, entry := range env {
		name := entry
		if index := strings.IndexByte(entry, '='); index >= 0 {
			name = entry[:index]
		}
		if allowed[name] {
			out = append(out, entry)
		}
	}
	return out
}

func hashFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum[:]), nil
}

func fileSHA256(t harnessTB, path string) string {
	t.Helper()
	hash, err := hashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func writeJSON(t harnessTB, path string, value any) {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (h *testHarness) writeConfigs() {
	dbDriverType := "postgres"
	dbImage := "postgres:16"
	dbDataPath := "/var/lib/postgresql/data"
	dbGlobals := "globals = \"iac\"\n"
	if h.mysql {
		dbDriverType = "mysql"
		dbImage = "mysql:8.0"
		dbDataPath = "/var/lib/mysql"
		dbGlobals = ""
	}
	baseConfig := fmt.Sprintf(`schema = 1
uncloud_context = "prod-ctx"

[project]
name = "ct"
schedule = "hourly"
compose = ["compose.yaml"]

[retention]
keep_last = 1
keep_failed_days = 7

[s3]
endpoint = %q
bucket = "test-bucket"

[signing]
public_key = %q

[lease]
ttl = "15m"

[validation]
read_data_subset = "5%%"
dump_parse = false

[drill]
live_context = "staging-ctx"
offline_every = "off"
live_every = "off"
grace = "24h"

[quiesce]
services = ["web", "files"]
`, h.s3.URL(), h.publicB64)
	productionOverlay := fmt.Sprintf(`uncloud_context = "prod-ctx"

[project]
coordinator = "host-a"

[hosts.host-a]
ssh = "root@host-a"

[hosts.host-b]
ssh = "root@host-b"

[drill]
host = "root@drill"

[drivers.db]
type = "%s"
host = "host-a"
service = "db"
database = "nextcloud"
%s
[drivers.data]
type = "volume"
host = "host-b"
service = "files"
volume = "data"

[drivers.cfg]
type = "path"
host = "host-a"
service = "web"
path = %q
`, dbDriverType, dbGlobals, h.prodPath)
	stagingOverlay := fmt.Sprintf(`uncloud_context = "staging-ctx"

[project]
coordinator = "stage-a"
compose = ["compose.staging.yaml"]

[hosts.stage-a]
ssh = "root@staging"

[drill]
live_target = true

[drivers.db]
type = "%s"
host = "stage-a"
service = "db"
database = "nextcloud"
%s
[drivers.data]
type = "volume"
host = "stage-a"
service = "files"
volume = "data"

[drivers.cfg]
type = "path"
host = "stage-a"
service = "web"
path = %q
`, dbDriverType, dbGlobals, h.stagePath)
	hostEnv := fmt.Sprintf("AWS_ACCESS_KEY_ID=\"fake\"\nAWS_SECRET_ACCESS_KEY=\"fake-secret\"\nAWS_DEFAULT_REGION=\"us-east-1\"\nRESTIC_PASSWORD=\"repo-pass\"\nFUDGE_SIGNING_PRIVATE_KEY=\"%s\"\n", h.privateB64)
	stagingEnv := "AWS_ACCESS_KEY_ID=\"fake\"\nAWS_SECRET_ACCESS_KEY=\"fake-secret\"\nAWS_DEFAULT_REGION=\"us-east-1\"\nRESTIC_PASSWORD=\"live-repo-pass\"\n"
	if err := os.WriteFile(filepath.Join(h.repoDir, "fudge.toml"), []byte(baseConfig), 0o644); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.repoDir, "fudge.production.toml"), []byte(productionOverlay), 0o644); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.repoDir, "fudge.staging.toml"), []byte(stagingOverlay), 0o644); err != nil {
		h.t.Fatal(err)
	}
	prodCompose := fmt.Sprintf(`services:
  db:
    image: %s
    volumes:
      - pgdata:%s
  web:
    image: nextcloud:30-apache
    volumes:
      - %s:/srv/config
  files:
    image: busybox
    volumes:
      - data:/data
volumes:
  data: {}
  pgdata: {}
`, dbImage, dbDataPath, h.prodPath)
	stageCompose := fmt.Sprintf(`services:
  db:
    image: %s
    volumes:
      - pgdata:%s
  web:
    image: nextcloud:30-apache
    volumes:
      - %s:/srv/config
  files:
    image: busybox
    volumes:
      - data:/data
volumes:
  data: {}
  pgdata: {}
`, dbImage, dbDataPath, h.stagePath)
	if err := os.WriteFile(filepath.Join(h.repoDir, "compose.yaml"), []byte(prodCompose), 0o644); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.repoDir, "compose.staging.yaml"), []byte(stageCompose), 0o644); err != nil {
		h.t.Fatal(err)
	}
	_, prodCanonical, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "production")
	if err != nil {
		h.t.Fatalf("load production config: %v", err)
	}
	_, stageCanonical, err := config.LoadEnvironment(filepath.Join(h.repoDir, "fudge.toml"), "staging")
	if err != nil {
		h.t.Fatalf("load staging config: %v", err)
	}
	prodHostCanonical, err := config.RenderHostShippedTOML([]byte(prodCanonical))
	if err != nil {
		h.t.Fatalf("render production host config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.hostDir, "fudge.toml"), []byte(prodHostCanonical), 0o600); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.hostDir, "fudge.env"), []byte(hostEnv), 0o600); err != nil {
		h.t.Fatal(err)
	}
	stageHostCanonical, err := config.RenderHostShippedTOML([]byte(stageCanonical))
	if err != nil {
		h.t.Fatalf("render staging host config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.stagingHostDir, "fudge.toml"), []byte(stageHostCanonical), 0o600); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.stagingHostDir, "fudge.env"), []byte(stagingEnv), 0o600); err != nil {
		h.t.Fatal(err)
	}
	prodEnvFile := fmt.Sprintf("FUDGE_S3_WRITE_ACCESS_KEY_ID=\"fake\"\nFUDGE_S3_WRITE_SECRET_ACCESS_KEY=\"fake-secret\"\nFUDGE_S3_PEER_ACCESS_KEY_ID=\"peer\"\nFUDGE_S3_PEER_SECRET_ACCESS_KEY=\"peer-secret\"\nFUDGE_S3_READONLY_ACCESS_KEY_ID=\"readonly\"\nFUDGE_S3_READONLY_SECRET_ACCESS_KEY=\"readonly-secret\"\nFUDGE_S3_ACCESS_KEY_ID=\"livekey123\"\nFUDGE_S3_SECRET_ACCESS_KEY=\"live-secret\"\nRESTIC_PASSWORD=\"repo-pass\"\nRESTIC_PASSWORD_PEER=\"peer-repo-pass\"\nRESTIC_PASSWORD_DRILL=\"drill-repo-pass\"\nFUDGE_SIGNING_PRIVATE_KEY=\"%s\"\n", h.privateB64)
	if err := os.WriteFile(filepath.Join(h.repoDir, "env.production.sh"), []byte(prodEnvFile), 0o600); err != nil {
		h.t.Fatal(err)
	}
	stageEnvFile := "FUDGE_S3_ACCESS_KEY_ID=\"livekey123\"\nFUDGE_S3_SECRET_ACCESS_KEY=\"live-secret\"\nRESTIC_PASSWORD=\"live-repo-pass\"\n"
	if err := os.WriteFile(filepath.Join(h.repoDir, "env.staging.sh"), []byte(stageEnvFile), 0o600); err != nil {
		h.t.Fatal(err)
	}
	knownHostsName := "fudge_" + config.EnvKey("ct", "production") + "_known_hosts"
	for machine, peerIP := range map[string]string{"host-a": "10.210.1.1", "host-b": "10.210.0.1"} {
		path := filepath.Join(h.dir, "hosts", machine, "root", ".ssh", knownHostsName)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			h.t.Fatal(err)
		}
		content := peerIP + " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDibfJRqod7Uw1ZNxVcd6vmpvSflGBQwM9vDHIaBWRWV\n"
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			h.t.Fatal(err)
		}
	}
}

type runResult struct {
	exitCode int
	stdout   string
	stderr   string
}

func (h *testHarness) savePruneState(state s3store.PruneState) error {
	h.t.Helper()
	ctx := context.Background()
	lease, err := s3store.AcquireLease(ctx, h.store, "ct", "production", "seed", "seed-run", "prune", time.Minute)
	if err != nil {
		return fmt.Errorf("acquire prune state seed lease: %w", err)
	}
	if err := s3store.SavePruneStateSigned(ctx, h.store, h.privateKey, state, lease); err != nil {
		return fmt.Errorf("save signed prune state: %w", err)
	}
	if err := lease.Release(ctx); err != nil {
		return fmt.Errorf("release prune state seed lease: %w", err)
	}
	return nil
}

func (h *testHarness) hostPathEnv() []string {
	// Host runtime invocations need the built binary and dummy peer paths so the
	// SSH stub executes local fudge; provision sync/init must not inherit these
	// overrides or the shared provision snapshot renders test-specific paths.
	return []string{
		"FUDGE_REMOTE_FUDGE_BIN=" + fudgeBinary,
		"FUDGE_PEER_KEY=/tmp/dummy-key",
		"FUDGE_PEER_KNOWN_HOSTS=/tmp/dummy-known",
	}
}

func (h *testHarness) runFudge(subcommand string, args []string, stdin []byte, extraEnv ...string) runResult {
	h.t.Helper()
	argv := []string{
		fudgeBinary, "--config", filepath.Join(h.hostDir, "fudge.toml"),
		"--env", "production", "--env-file", filepath.Join(h.hostDir, "fudge.env"),
		"--json", subcommand,
	}
	argv = append(argv, args...)
	env := append([]string{}, extraEnv...)
	env = append(env, h.hostPathEnv()...)
	return h.exec(argv, stdin, env...)
}

func (h *testHarness) runStagingFudge(subcommand string, args []string, stdin []byte, extraEnv ...string) runResult {
	h.t.Helper()
	argv := []string{
		fudgeBinary, "--config", filepath.Join(h.stagingHostDir, "fudge.toml"),
		"--env", "staging", "--env-file", filepath.Join(h.stagingHostDir, "fudge.env"),
		"--json", subcommand,
	}
	argv = append(argv, args...)
	env := append([]string{}, extraEnv...)
	env = append(env, h.hostPathEnv()...)
	env = append(env, "FAKE_MACHINE_NAME=stage-a", "FUDGE_UNCLOUD_SOCKET="+h.stagingUC.socketPath)
	return h.exec(argv, stdin, env...)
}

func (h *testHarness) runFudgectl(args []string, extraEnv ...string) runResult {
	h.t.Helper()
	return h.runFudgectlEnv("production", args, extraEnv...)
}

func (h *testHarness) runFudgectlEnv(envName string, args []string, extraEnv ...string) runResult {
	h.t.Helper()
	argv := []string{
		fudgectlBinary, "--config", filepath.Join(h.repoDir, "fudge.toml"),
		"--env", envName, "--json",
	}
	argv = append(argv, args...)
	env := append([]string{}, extraEnv...)
	if len(args) == 0 || (args[0] != "init" && args[0] != "sync") {
		env = append(env, h.hostPathEnv()...)
	}
	return h.exec(argv, nil, env...)
}

func (h *testHarness) exec(argv []string, stdin []byte, extraEnv ...string) runResult {
	h.t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = h.dir
	cmd.Env = append(append([]string{}, h.baseEnv...), extraEnv...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			h.t.Fatalf("exec %v: %v", argv, err)
		}
	}
	return runResult{exitCode: code, stdout: stdout.String(), stderr: stderr.String()}
}

func (h *testHarness) mustBackup(extraEnv ...string) s3store.RunRecord {
	h.t.Helper()
	result := h.runFudge("backup", nil, nil, extraEnv...)
	if result.exitCode != 0 {
		h.t.Fatalf("backup failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	var payload struct {
		Status string            `json:"status"`
		Record s3store.RunRecord `json:"record"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil {
		h.t.Fatalf("parse backup output: %v\n%s", err, result.stdout)
	}
	if payload.Status != s3store.RunStatusCommitted {
		h.t.Fatalf("backup status = %s", payload.Status)
	}
	return payload.Record
}

func (h *testHarness) records() []s3store.RecordEntry {
	h.t.Helper()
	entries, err := s3store.ListRunRecords(context.Background(), h.store, h.publicKey)
	if err != nil {
		h.t.Fatal(err)
	}
	return entries
}
