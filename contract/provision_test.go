package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/buildinfo"
	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

const fakeFudgeScript = `#!/bin/bash
if [ "$1" = "--version" ] || [ "$1" = "version" ]; then
  echo "fudge ` + buildinfo.Version + `"
  exit 0
fi
sub=""
for a in "$@"; do
  case "$a" in
    ensure-repo|repo-probe) sub="$a" ;;
  esac
done
restic="${FUDGE_RESTIC_BIN:-restic}"
if [ "$sub" = "repo-probe" ] || [ "$sub" = "ensure-repo" ]; then
  if out=$("$restic" cat config 2>&1); then
    exit 0
  fi
  case "$out" in
    *"repository does not exist"*|*"specified key does not exist"*|*NoSuchKey*|*"no such file or directory"*)
      if [ "$sub" = "ensure-repo" ]; then
        "$restic" init >/dev/null 2>&1
        exit $?
      fi
      ;;
  esac
  printf '%s\n' "$out" >&2
  exit 1
fi
exit 0
`

type provisionFixture struct {
	t     harnessTB
	h     *testHarness
	amd64 string
	arm64 string
	env   []string
}

func newProvisionFixture(t *testing.T) *provisionFixture {
	t.Helper()
	return newProvisionFixtureTB(t)
}

func newProvisionFixtureTB(t harnessTB) *provisionFixture {
	t.Helper()
	h := newHarness(t, false)
	amd64 := filepath.Join(h.dir, "fake-fudge-amd64")
	arm64 := filepath.Join(h.dir, "fake-fudge-arm64")
	if err := os.WriteFile(amd64, []byte(fakeFudgeScript+"# variant amd64\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(arm64, []byte(fakeFudgeScript+"# variant arm64\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	env := []string{
		"FAKE_PER_HOST_ROOT=1",
		"FUDGE_FUDGE_BINARY_AMD64=" + amd64,
		"FUDGE_FUDGE_BINARY_ARM64=" + arm64,
		"FUDGE_FUDGE_SHA256_AMD64=" + fileSHA256(t, amd64),
		"FUDGE_FUDGE_SHA256_ARM64=" + fileSHA256(t, arm64),
	}
	return &provisionFixture{t: t, h: h, amd64: amd64, arm64: arm64, env: env}
}

func (f *provisionFixture) init(extraEnv ...string) runResult {
	f.t.Helper()
	env := append(append([]string{}, f.env...), extraEnv...)
	return f.h.runFudgectl([]string{"init", "--allow-tofu"}, env...)
}

func (f *provisionFixture) sync(extraEnv ...string) runResult {
	f.t.Helper()
	return f.syncArgs(nil, extraEnv...)
}

func (f *provisionFixture) syncArgs(args []string, extraEnv ...string) runResult {
	f.t.Helper()
	env := append(append([]string{}, f.env...), extraEnv...)
	argv := append([]string{"sync"}, args...)
	return f.h.runFudgectl(argv, env...)
}

func (f *provisionFixture) syncInProcess(extraEnv ...string) provision.ReconcileResult {
	f.t.Helper()
	extra := append([]string{"FUDGE_UC_BIN=" + filepath.Join(f.h.stubsDir, "uc")}, extraEnv...)
	result := f.sync(extra...)
	if result.exitCode != 0 {
		f.t.Fatalf("in-process sync failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	return parseReconcileResult(f.t, result)
}

func shellQuoteForTest(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

func (f *provisionFixture) root(machine string) string {
	return filepath.Join(f.h.dir, "hosts", machine)
}

func (f *provisionFixture) hostPath(machine string, parts ...string) string {
	return filepath.Join(append([]string{f.root(machine)}, parts...)...)
}

func (f *provisionFixture) mustInit(extraEnv ...string) provision.ReconcileResult {
	f.t.Helper()
	result := f.init(extraEnv...)
	if result.exitCode != 0 {
		f.t.Fatalf("init failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	return parseReconcileResult(f.t, result)
}

func parseReconcileResult(t harnessTB, result runResult) provision.ReconcileResult {
	t.Helper()
	var envelope struct {
		OK    bool                      `json:"ok"`
		Data  provision.ReconcileResult `json:"data"`
		Error *struct{ Message string } `json:"error"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &envelope); err != nil {
		t.Fatalf("parse reconcile result: %v\n%s", err, result.stdout)
	}
	if !envelope.OK {
		t.Fatalf("reconcile envelope not ok: %+v stderr=%s", envelope, result.stderr)
	}
	return envelope.Data
}

func readHostFile(t harnessTB, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func fileMode(t harnessTB, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info.Mode().Perm()
}

func (f *provisionFixture) assertNoArtifacts() {
	f.t.Helper()
	for _, machine := range []string{"host-a", "host-b", "drill"} {
		for _, path := range []string{
			f.hostPath(machine, "etc", "fudge", "ct-production-4c5a31a2", "fudge.toml"),
			f.hostPath(machine, "usr", "local", "bin", "fudge"),
		} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				f.t.Fatalf("mutation occurred before preflight failure: %s exists", path)
			}
		}
	}
}

func (f *provisionFixture) sshLog() string {
	data, _ := os.ReadFile(filepath.Join(f.h.stateDir, "ssh.log"))
	return string(data)
}

func (f *provisionFixture) systemctlState() map[string]any {
	data, err := os.ReadFile(filepath.Join(f.h.stateDir, "systemctl_state.json"))
	if err != nil {
		return map[string]any{}
	}
	state := map[string]any{}
	_ = json.Unmarshal(data, &state)
	return state
}

func (f *provisionFixture) systemctlLog(machine string) []string {
	state := f.systemctlState()
	machineState, _ := state[machine].(map[string]any)
	raw, _ := machineState["log"].([]any)
	entries := make([]string, 0, len(raw))
	for _, entry := range raw {
		entries = append(entries, fmt.Sprint(entry))
	}
	return entries
}

var (
	syncSnapshotOnce sync.Once
	syncSnapshotDir  string
	syncSnapshotErr  error
	snapshotDirsMu   sync.Mutex
	snapshotDirs     []string
)

type provisionSnapshotMeta struct {
	OldDir  string `json:"old_dir"`
	OldS3   string `json:"old_s3"`
	OldPub  string `json:"old_pub"`
	OldPriv string `json:"old_priv"`
}

func cleanupProvisionSnapshots() {
	snapshotDirsMu.Lock()
	defer snapshotDirsMu.Unlock()
	for _, dir := range snapshotDirs {
		_ = os.RemoveAll(dir)
	}
}

func copyFile(src, dst string, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, mode)
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		return copyFile(path, target, info.Mode().Perm())
	})
}

func buildProvisionSnapshot(t harnessTB, f *provisionFixture, resultJSON []byte) string {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "fcd-snap-")
	if err != nil {
		t.Fatal(err)
	}
	snapshotDirsMu.Lock()
	snapshotDirs = append(snapshotDirs, root)
	snapshotDirsMu.Unlock()
	if err := copyTree(filepath.Join(f.h.dir, "hosts"), filepath.Join(root, "hosts")); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(filepath.Join(f.h.repoDir, ".fudgectl-state"), filepath.Join(root, "repo", ".fudgectl-state")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fudge.toml", "fudge.production.toml", "fudge.staging.toml", "compose.yaml", "compose.staging.yaml"} {
		if err := copyFile(filepath.Join(f.h.repoDir, name), filepath.Join(root, "repo", name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"restic_state.json", "restic.log", "ssh.log", "systemctl_state.json"} {
		src := filepath.Join(f.h.stateDir, name)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		if err := copyFile(src, filepath.Join(root, "state", name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	meta := provisionSnapshotMeta{OldDir: f.h.dir, OldS3: f.h.s3.URL(), OldPub: f.h.publicB64, OldPriv: f.h.privateB64}
	metaData, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(filepath.Join(root, "meta.json"), metaData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "result.json"), resultJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func replaceFileTokens(root string, replacements [][2]string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&0o111 != 0 || info.Size() > 256*1024 {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		updated := string(data)
		for _, pair := range replacements {
			if pair[0] != "" {
				updated = strings.ReplaceAll(updated, pair[0], pair[1])
			}
		}
		if updated == string(data) {
			return nil
		}
		return os.WriteFile(path, []byte(updated), info.Mode().Perm())
	})
}

func refreshSnapshotStateHashes(t harnessTB, f *provisionFixture) {
	t.Helper()
	state, err := provision.LoadState(f.h.repoDir, "ct", "production")
	if err != nil {
		t.Fatal(err)
	}
	cfg, canonical, err := config.LoadEnvironment(filepath.Join(f.h.repoDir, "fudge.toml"), "production")
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := config.ResolveEnvFile(filepath.Join(f.h.repoDir, "env.production.sh"))
	if err != nil {
		t.Fatal(err)
	}
	configHash := config.ConfigHash([]byte(canonical))
	update := func(host *provision.HostState) {
		if host == nil {
			return
		}
		envBytes, err := config.RenderHostEnv(config.Role(host.Role), cfg, secrets)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(envBytes)
		host.ConfigHash = configHash
		host.EnvHash = hex.EncodeToString(sum[:])
	}
	for machine, host := range state.Hosts {
		update(&host)
		state.Hosts[machine] = host
	}
	update(state.DrillHost)
	if err := provision.SaveState(f.h.repoDir, state); err != nil {
		t.Fatal(err)
	}
}

func copyHostsSnapshot(src, dst string) error {
	return filepath.WalkDir(src, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if strings.HasSuffix(filepath.ToSlash(rel), "/usr/local/bin/restic") {
			_ = os.Remove(target)
			if err := os.Link(path, target); err == nil {
				return nil
			}
		}
		return copyFile(path, target, info.Mode().Perm())
	})
}

func applyProvisionSnapshot(t harnessTB, f *provisionFixture, snapshotDir string) provision.ReconcileResult {
	t.Helper()
	if err := copyHostsSnapshot(filepath.Join(snapshotDir, "hosts"), filepath.Join(f.h.dir, "hosts")); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(filepath.Join(snapshotDir, "repo", ".fudgectl-state"), filepath.Join(f.h.repoDir, ".fudgectl-state")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fudge.toml", "fudge.production.toml", "fudge.staging.toml", "compose.yaml", "compose.staging.yaml"} {
		if err := copyFile(filepath.Join(snapshotDir, "repo", name), filepath.Join(f.h.repoDir, name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"restic_state.json", "restic.log", "ssh.log", "systemctl_state.json"} {
		src := filepath.Join(snapshotDir, "state", name)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		if err := copyFile(src, filepath.Join(f.h.stateDir, name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	metaData, err := os.ReadFile(filepath.Join(snapshotDir, "meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	var meta provisionSnapshotMeta
	if err := json.Unmarshal(metaData, &meta); err != nil {
		t.Fatal(err)
	}
	replacements := [][2]string{
		{meta.OldDir, f.h.dir},
		{meta.OldS3, f.h.s3.URL()},
		{meta.OldPub, f.h.publicB64},
		{meta.OldPriv, f.h.privateB64},
	}
	for _, root := range []string{
		filepath.Join(f.h.dir, "hosts"),
		filepath.Join(f.h.stateDir),
		filepath.Join(f.h.repoDir),
	} {
		if err := replaceFileTokens(root, replacements); err != nil {
			t.Fatal(err)
		}
	}
	refreshSnapshotStateHashes(t, f)
	resultData, err := os.ReadFile(filepath.Join(snapshotDir, "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	return parseReconcileResult(t, runResult{stdout: string(resultData)})
}

func newInitializedProvisionFixture(t *testing.T) (*provisionFixture, provision.ReconcileResult) {
	t.Helper()
	return newSyncedProvisionFixture(t)
}

func prepareSharedProvisionPreconditions(t harnessTB, f *provisionFixture) []string {
	t.Helper()
	f.h.rewriteBase(t, func(text string) string {
		return strings.Replace(text, "schedule = \"hourly\"", "schedule = \"daily 03:30\"", 1)
	})
	// Pre-seed host-a env with matching content and wrong mode so sync repairs metadata only.
	cfg, canonical, err := config.LoadEnvironment(filepath.Join(f.h.repoDir, "fudge.toml"), "production")
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := config.ResolveEnvFile(filepath.Join(f.h.repoDir, "env.production.sh"))
	if err != nil {
		t.Fatal(err)
	}
	hostDir := filepath.Join(f.h.dir, "hosts", "host-a", "etc", "fudge", "ct-production-4c5a31a2")
	if err := os.MkdirAll(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hostCanonical, err := config.RenderHostShippedTOML([]byte(canonical))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostDir, "fudge.toml"), hostCanonical, 0o600); err != nil {
		t.Fatal(err)
	}
	envBytes, err := config.RenderHostEnv(config.RoleCoordinator, cfg, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostDir, "fudge.env"), envBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	// Pre-seed coordinator units with matching daily content so only stale NeedDaemonReload forces reload.
	serviceName, timerName := provision.UnitNames("ct", "production")
	serviceUnit, err := provision.RenderServiceUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	timerUnit, err := provision.RenderTimerUnit(cfg, "production")
	if err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Join(f.h.dir, "hosts", "host-a", "etc", "systemd", "system")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, serviceName), []byte(serviceUnit), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, timerName), []byte(timerUnit), 0o644); err != nil {
		t.Fatal(err)
	}
	systemdState := map[string]any{
		"host-a": map[string]any{
			timerName: map[string]any{"enabled": true, "active": true, "need_reload": "yes"},
		},
	}
	writeJSON(t, filepath.Join(f.h.stateDir, "systemctl_state.json"), systemdState)
	preseedCoordinatorPeerKey(t, f)
	// Pre-seed a removed host with state and artifacts for cleanup verification.
	oldConfig := filepath.Join(f.h.dir, "hosts", "host-old", "etc", "fudge", "ct-production-4c5a31a2", "fudge.toml")
	oldBinary := filepath.Join(f.h.dir, "hosts", "host-old", "usr", "local", "bin", "fudge")
	oldService := filepath.Join(f.h.dir, "hosts", "host-old", "etc", "systemd", "system", "fudge-ct-production.service")
	oldTimer := filepath.Join(f.h.dir, "hosts", "host-old", "etc", "systemd", "system", "fudge-ct-production.timer")
	legacyService := "[Service]\nEnvironmentFile=\"/etc/fudge/ct-production-4c5a31a2/fudge.env\"\nExecStart=/usr/local/bin/fudge --config \"/etc/fudge/ct-production-4c5a31a2/fudge.toml\" --env \"production\" --env-file \"/etc/fudge/ct-production-4c5a31a2/fudge.env\" backup\n"
	legacyTimer := "[Timer]\nUnit=fudge-ct-production.service\n"
	for path, content := range map[string]string{oldConfig: "old-config", oldBinary: "old-binary", oldService: legacyService, oldTimer: legacyTimer} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	state, err := provision.LoadState(f.h.repoDir, "ct", "production")
	if err != nil {
		t.Fatal(err)
	}
	state.Hosts["host-old"] = provision.HostState{Machine: "host-old", SSH: "root@host-old", Role: "peer"}
	if err := provision.SaveState(f.h.repoDir, state); err != nil {
		t.Fatal(err)
	}
	return []string{
		"FAKE_SSH_SUDO_ONLY=host-a",
		"FAKE_HOST_ARCH_HOST_A=aarch64",
	}
}

func preseedLegacyCoordinatorPeerKey(t harnessTB, f *provisionFixture) {
	t.Helper()
	keyDir := filepath.Join(f.h.dir, "hosts", "host-a", "root", ".ssh")
	if err := os.MkdirAll(keyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"fudge_ct-production_ed25519":     "FAKE-PRIVATE-KEY\n",
		"fudge_ct-production_ed25519.pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDibfJRqod7Uw1ZNxVcd6vmpvSflGBQwM9vDHIaBWRWV fudge-ct-production\n",
	} {
		if err := os.WriteFile(filepath.Join(keyDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func preseedCoordinatorPeerKey(t harnessTB, f *provisionFixture) {
	t.Helper()
	keyDir := filepath.Join(f.h.dir, "hosts", "host-a", "root", ".ssh")
	if err := os.MkdirAll(keyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"fudge_ct-production-4c5a31a2_ed25519":     "FAKE-PRIVATE-KEY\n",
		"fudge_ct-production-4c5a31a2_ed25519.pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDibfJRqod7Uw1ZNxVcd6vmpvSflGBQwM9vDHIaBWRWV fudge-ct-production-4c5a31a2\n",
	} {
		if err := os.WriteFile(filepath.Join(keyDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

type snapshotTB struct {
	cleanups []func()
}

func (s *snapshotTB) Helper()                           {}
func (s *snapshotTB) Fatal(args ...any)                 { panic(fmt.Sprint(args...)) }
func (s *snapshotTB) Fatalf(format string, args ...any) { panic(fmt.Sprintf(format, args...)) }
func (s *snapshotTB) Cleanup(fn func())                 { s.cleanups = append(s.cleanups, fn) }
func (s *snapshotTB) runCleanups() {
	for index := len(s.cleanups) - 1; index >= 0; index-- {
		s.cleanups[index]()
	}
}

func ensureSharedProvisionSnapshot(t harnessTB) {
	syncSnapshotOnce.Do(func() {
		f := newProvisionFixtureTB(t)
		env := prepareSharedProvisionPreconditions(t, f)
		result := f.syncInProcess(env...)
		envelope := map[string]any{
			"schema": "fudge/v1", "command": "sync", "ok": true, "data": result,
		}
		data, err := json.Marshal(envelope)
		if err != nil {
			syncSnapshotErr = err
			return
		}
		syncSnapshotDir = buildProvisionSnapshot(t, f, data)
	})
}

func prepareSharedProvisionSnapshot() (err error) {
	tb := &snapshotTB{}
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%v", recovered)
		}
		tb.runCleanups()
	}()
	ensureSharedProvisionSnapshot(tb)
	if syncSnapshotErr != nil {
		return syncSnapshotErr
	}
	return nil
}

func newSyncedProvisionFixture(t *testing.T) (*provisionFixture, provision.ReconcileResult) {
	t.Helper()
	ensureSharedProvisionSnapshot(t)
	if syncSnapshotErr != nil {
		t.Fatal(syncSnapshotErr)
	}
	f := newProvisionFixture(t)
	result := applyProvisionSnapshot(t, f, syncSnapshotDir)
	return f, result
}

func countSystemctl(logEntries []string, command string) int {
	count := 0
	for _, entry := range logEntries {
		if strings.Contains(entry, command) {
			count++
		}
	}
	return count
}

// Spec: CFG-009, CFG-011, CFG-013, PROV-001, STO-018
func TestInitPreflightFailsClosedBeforeMutation(t *testing.T) {
	t.Parallel()
	f := newProvisionFixture(t)
	cases := []struct {
		name     string
		env      []string
		contains string
	}{
		{"unsupported arch", []string{"FAKE_HOST_ARCH_HOST_A=riscv64"}, "unsupported architecture"},
		{"machine name mismatch", []string{"FAKE_MACHINE_IDENTITY_HOST_A=host-x"}, "does not match configured host key"},
		{"missing uncloudd", []string{"FAKE_NO_UNCLOUDD=host-a"}, "missing uncloudd"},
		{"drill production identity", []string{"FAKE_MACHINE_IDENTITY_DRILL=host-a"}, "production uncloud machine identity"},
		{"missing docker", []string{"FAKE_NO_DOCKER=host-a"}, "missing a running Docker daemon"},
	}
	for _, tc := range cases {
		result := f.init(tc.env...)
		if result.exitCode == 0 || !strings.Contains(result.stdout+result.stderr, tc.contains) {
			t.Fatalf("%s: expected failure containing %q, exit=%d stdout=%s stderr=%s", tc.name, tc.contains, result.exitCode, result.stdout, result.stderr)
		}
		f.assertNoArtifacts()
	}
	writeUCState(t, f.h, map[string]any{"prod-ctx": []map[string]any{{
		"Name": "host-a", "ID": "m-a", "State": "up", "Hostname": "host-a", "Arch": "amd64", "DaemonVersion": "0.22.1",
		"Network": map[string]any{"Subnet": "10.210.0.0/24", "ManagementIP": "fdcc::1"},
	}}})
	missing := f.init()
	if missing.exitCode == 0 || !strings.Contains(missing.stdout+missing.stderr, "not present in Uncloud context") {
		t.Fatalf("missing machine not rejected: exit=%d stdout=%s stderr=%s", missing.exitCode, missing.stdout, missing.stderr)
	}
	_ = os.Remove(filepath.Join(f.h.stateDir, "uc_state.json"))
	composePath := filepath.Join(f.h.repoDir, "compose.yaml")
	composeData, _ := os.ReadFile(composePath)
	_ = os.WriteFile(composePath, []byte(strings.Replace(string(composeData), "      - "+f.h.prodPath+":/srv/config", "      - "+f.h.prodPath+":/srv/config\n      - /tmp/undeclared:/undeclared", 1)), 0o644)
	badConfig := f.init()
	if badConfig.exitCode == 0 || !strings.Contains(badConfig.stdout+badConfig.stderr, "undeclared bind") {
		t.Fatalf("bad config not rejected: exit=%d stdout=%s stderr=%s", badConfig.exitCode, badConfig.stdout, badConfig.stderr)
	}
	f.assertNoArtifacts()
}

// Spec: PROV-002
func TestInitRequiresRootOrPasswordlessSudo(t *testing.T) {
	t.Parallel()
	fresh := newProvisionFixture(t)
	denied := fresh.init("FAKE_SSH_NONROOT=host-a")
	if denied.exitCode == 0 || !strings.Contains(denied.stdout+denied.stderr, "requires root or passwordless sudo") {
		t.Fatalf("non-root without sudo accepted: exit=%d stdout=%s stderr=%s", denied.exitCode, denied.stdout, denied.stderr)
	}
	fresh.assertNoArtifacts()
	f, ok := newSyncedProvisionFixture(t)
	if len(ok.Hosts) != 3 {
		t.Fatalf("sudo-only provisioning hosts = %+v", ok.Hosts)
	}
	if _, err := os.Stat(f.hostPath("host-a", "etc", "fudge", "ct-production-4c5a31a2", "fudge.toml")); err != nil {
		t.Fatalf("sudo-only host artifacts missing: %v", err)
	}
}

// Spec: PROV-003
func TestInitSyncUsesUnixSocketsWithoutUC(t *testing.T) {
	t.Parallel()
	f, _ := newInitializedProvisionFixture(t)
	logged := f.sshLog()
	if !strings.Contains(logged, "test -S /run/uncloud/api/uncloud.sock") {
		t.Fatalf("ssh log missing uncloud socket probe:\n%s", logged)
	}
	for _, forbidden := range []string{" uc ", "uc machine", "DOCKER_HOST=tcp", "uncloud api"} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("ssh log contains forbidden host operation %q:\n%s", forbidden, logged)
		}
	}
}

func assertHostArtifacts(t harnessTB, f *provisionFixture, machine, canonical string) {
	t.Helper()
	variant := "variant amd64"
	if machine == "host-a" {
		variant = "variant arm64"
	}
	if got := readHostFile(t, f.hostPath(machine, "usr", "local", "bin", "fudge")); !strings.Contains(got, variant) {
		t.Fatalf("%s fudge artifact = %q", machine, got)
	}
	if got := readHostFile(t, f.hostPath(machine, "usr", "local", "bin", "restic")); got != stubHelperContent {
		t.Fatalf("%s restic artifact mismatch", machine)
	}
	configPath := f.hostPath(machine, "etc", "fudge", "ct-production-4c5a31a2", "fudge.toml")
	envPath := f.hostPath(machine, "etc", "fudge", "ct-production-4c5a31a2", "fudge.env")
	hostCanonical, err := config.RenderHostShippedTOML([]byte(canonical))
	if err != nil {
		t.Fatal(err)
	}
	if got := readHostFile(t, configPath); got != string(hostCanonical) {
		t.Fatalf("%s config does not match host-shipped merged config", machine)
	}
	for _, check := range []struct {
		path string
		mode os.FileMode
	}{
		{configPath, 0o600}, {envPath, 0o600}, {f.hostPath(machine, "usr", "local", "bin", "fudge"), 0o755},
	} {
		if mode := fileMode(t, check.path); mode != check.mode {
			t.Fatalf("%s mode %s = %o, want %o", machine, check.path, mode, check.mode)
		}
	}
}

func assertRoleEnvScoping(t harnessTB, f *provisionFixture) {
	t.Helper()
	coordEnv := readHostFile(t, f.hostPath("host-a", "etc", "fudge", "ct-production-4c5a31a2", "fudge.env"))
	peerEnv := readHostFile(t, f.hostPath("host-b", "etc", "fudge", "ct-production-4c5a31a2", "fudge.env"))
	drillEnv := readHostFile(t, f.hostPath("drill", "etc", "fudge", "ct-production-4c5a31a2", "fudge.env"))
	if !strings.Contains(coordEnv, "FUDGE_SIGNING_PRIVATE_KEY=") || !strings.Contains(coordEnv, "AWS_ACCESS_KEY_ID=\"fake\"") {
		t.Fatalf("coordinator env missing role keys:\n%s", coordEnv)
	}
	if strings.Contains(peerEnv, "FUDGE_SIGNING_PRIVATE_KEY") || !strings.Contains(peerEnv, "AWS_ACCESS_KEY_ID=\"peer\"") {
		t.Fatalf("peer env role scoping wrong:\n%s", peerEnv)
	}
	if strings.Contains(drillEnv, "FUDGE_SIGNING_PRIVATE_KEY") || !strings.Contains(drillEnv, "AWS_ACCESS_KEY_ID=\"readonly\"") || !strings.Contains(drillEnv, "FUDGE_SIGNING_PUBLIC_KEY=") {
		t.Fatalf("drill env role scoping wrong:\n%s", drillEnv)
	}
	if strings.Contains(drillEnv, "fake-secret") {
		t.Fatalf("drill env leaked write secret:\n%s", drillEnv)
	}
}

// Spec: PROV-004
func TestInitInstallsProductionArtifacts(t *testing.T) {
	t.Parallel()
	f, result := newInitializedProvisionFixture(t)
	if len(result.Hosts) != 3 || !result.RepoInitialized {
		t.Fatalf("init result = %+v", result)
	}
	_, canonicalText, err := config.LoadEnvironment(filepath.Join(f.h.repoDir, "fudge.toml"), "production")
	if err != nil {
		t.Fatal(err)
	}
	for _, machine := range []string{"host-a", "host-b", "drill"} {
		assertHostArtifacts(t, f, machine, canonicalText)
	}
	assertRoleEnvScoping(t, f)
	if _, err := os.Stat(filepath.Join(f.h.repoDir, ".fudgectl-state", "ct-production-4c5a31a2.json")); err != nil {
		t.Fatalf("reconcile state missing: %v", err)
	}
}

// Spec: PROV-005
func TestInitBootstrapsDrillHost(t *testing.T) {
	t.Parallel()
	f, _ := newInitializedProvisionFixture(t)
	for _, path := range []string{
		f.hostPath("drill", "etc", "fudge", "ct-production-4c5a31a2", "fudge.toml"),
		f.hostPath("drill", "etc", "fudge", "ct-production-4c5a31a2", "fudge.env"),
		f.hostPath("drill", "usr", "local", "bin", "fudge"),
		f.hostPath("drill", "usr", "local", "bin", "restic"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("drill artifact missing %s: %v", path, err)
		}
	}
	if _, err := os.Stat(f.hostPath("drill", "etc", "systemd", "system", "fudge-ct-production.timer")); !os.IsNotExist(err) {
		t.Fatalf("drill host unexpectedly has timer: %v", err)
	}
	logged := f.sshLog()
	for _, want := range []string{"test -S /run/uncloud/api/uncloud.sock", "machine.json"} {
		if !strings.Contains(logged, want) {
			t.Fatalf("drill isolation probe %q missing:\n%s", want, logged)
		}
	}
}

// Spec: COORD-007
func TestInitRequiresAllowTOFUWhenHostKeysUnset(t *testing.T) {
	t.Parallel()
	fresh := newProvisionFixture(t)
	result := fresh.h.runFudgectl([]string{"init"}, fresh.env...)
	if result.exitCode != 2 || !strings.Contains(result.stdout+result.stderr, "--allow-tofu") {
		t.Fatalf("init without --allow-tofu = exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	fresh.assertNoArtifacts()
}

// Spec: CLI-004, COORD-007
func TestDryRunDoesNotMutateLegacyCoordinatorKeyPaths(t *testing.T) {
	t.Parallel()
	f := newProvisionFixture(t)
	preseedLegacyCoordinatorPeerKey(t, f)
	result := f.h.runFudgectl([]string{"sync", "--dry-run", "--json"}, f.env...)
	if result.exitCode != 0 {
		t.Fatalf("dry-run sync with legacy key paths failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	if _, err := os.Stat(f.hostPath("host-a", "root", ".ssh", "fudge_ct-production_ed25519")); err != nil {
		t.Fatalf("dry-run removed legacy coordinator key path: %v", err)
	}
	if _, err := os.Stat(f.hostPath("host-a", "root", ".ssh", "fudge_ct-production-4c5a31a2_ed25519")); !os.IsNotExist(err) {
		t.Fatalf("dry-run created migrated coordinator key path: %v", err)
	}
}

// Spec: COORD-007
func TestSyncMigratesLegacyCoordinatorKeyPathsAndComments(t *testing.T) {
	t.Parallel()
	f := newProvisionFixture(t)
	preseedLegacyCoordinatorPeerKey(t, f)
	result := f.init()
	if result.exitCode != 0 {
		t.Fatalf("init with legacy key paths failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	if _, err := os.Stat(f.hostPath("host-a", "root", ".ssh", "fudge_ct-production_ed25519")); !os.IsNotExist(err) {
		t.Fatalf("legacy coordinator key path still exists: %v", err)
	}
	if _, err := os.Stat(f.hostPath("host-a", "root", ".ssh", "fudge_ct-production-4c5a31a2_ed25519")); err != nil {
		t.Fatalf("migrated coordinator key path missing: %v", err)
	}
	authorized := readHostFile(t, f.hostPath("host-b", "root", ".ssh", "authorized_keys"))
	if !strings.Contains(authorized, "fudge-ct-production-4c5a31a2") || strings.Contains(authorized, "fudge-ct-production\"") {
		t.Fatalf("authorized_keys comment not migrated:\n%s", authorized)
	}
}

// Spec: PROV-006, PROV-007
func TestInitDockerConsentAndChecksum(t *testing.T) {
	t.Parallel()
	fresh := newProvisionFixture(t)
	overlayPath := filepath.Join(fresh.h.repoDir, "fudge.production.toml")
	overlay, err := os.ReadFile(overlayPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(overlay), "host = \"root@drill\"", "host = \"root@drill\"\ninstall_docker = true", 1)
	if updated == string(overlay) {
		t.Fatal("drill host entry not found in production overlay")
	}
	if err := os.WriteFile(overlayPath, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
	rejected := fresh.init()
	if rejected.exitCode == 0 || !strings.Contains(rejected.stdout+rejected.stderr, "install_docker is deprecated") {
		t.Fatalf("install_docker = true accepted: exit=%d stdout=%s stderr=%s", rejected.exitCode, rejected.stdout, rejected.stderr)
	}
	fresh.assertNoArtifacts()
	missing := fresh.init("FAKE_NO_DOCKER=drill")
	if missing.exitCode == 0 || !strings.Contains(missing.stdout+missing.stderr, "provision Docker via IaC") {
		t.Fatalf("missing drill Docker accepted: exit=%d stdout=%s stderr=%s", missing.exitCode, missing.stdout, missing.stderr)
	}
	fresh.assertNoArtifacts()
}

func TestInitAndSyncProbeConditionalWrites(t *testing.T) {
	t.Parallel()
	f, _ := newInitializedProvisionFixture(t)
	f.h.s3.mu.Lock()
	f.h.s3.ignorePreconditions = true
	f.h.s3.mu.Unlock()
	result := f.sync()
	f.h.s3.mu.Lock()
	f.h.s3.ignorePreconditions = false
	f.h.s3.mu.Unlock()
	if result.exitCode == 0 || !strings.Contains(result.stdout+result.stderr, "conditional-write probe") {
		t.Fatalf("sync with broken preconditions = exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	if count := f.h.s3.objectCount("ct/production/probes/"); count != 0 {
		t.Fatalf("sync probe left %d objects behind", count)
	}
}

// Spec: PROV-007
func TestSyncReconcilesDrillPrerequisites(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	if strings.Contains(f.sshLog(), "get.docker.com") {
		t.Fatalf("sync must not run the rolling Docker installer:\n%s", f.sshLog())
	}
	missing := f.sync("FAKE_NO_DOCKER=drill")
	if missing.exitCode == 0 || !strings.Contains(missing.stdout+missing.stderr, "provision Docker via IaC") {
		t.Fatalf("sync accepted missing drill Docker: exit=%d stdout=%s stderr=%s", missing.exitCode, missing.stdout, missing.stderr)
	}
}

// Spec: PROV-008, STO-013
func TestInitSyncResticRepoProbeIdempotent(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	resticLogPath := filepath.Join(f.h.stateDir, "restic.log")
	data, _ := os.ReadFile(resticLogPath)
	if got := strings.Count(string(data), "[\"init\"]"); got != 1 {
		t.Fatalf("init/sync ran restic init %d times, want 1:\n%s", got, string(data))
	}
	if !strings.Contains(string(data), "[\"cat\", \"config\"]") {
		t.Fatalf("sync did not probe existing repository:\n%s", string(data))
	}
}

// Spec: PROV-009
func TestSyncReconcilesAllHostsAndPartialResults(t *testing.T) {
	t.Parallel()
	_, syncedResult := newSyncedProvisionFixture(t)
	machines := map[string]bool{}
	for _, host := range syncedResult.Hosts {
		machines[host.Machine] = true
	}
	if len(syncedResult.Hosts) != 3 || !machines["host-a"] || !machines["host-b"] || !machines["drill"] {
		t.Fatalf("sync hosts = %+v", syncedResult.Hosts)
	}
	f, _ := newInitializedProvisionFixture(t)
	f.h.rewriteProduction(t, func(text string) string {
		text = strings.Replace(text, "[hosts.host-b]\nssh = \"root@host-b\"\n", "", 1)
		return strings.Replace(text, "[drivers.data]\ntype = \"volume\"\nhost = \"host-b\"", "[drivers.data]\ntype = \"volume\"\nhost = \"host-a\"", 1)
	})
	state, err := provision.LoadState(f.h.repoDir, "ct", "production")
	if err != nil {
		t.Fatal(err)
	}
	state.Hosts = map[string]provision.HostState{}
	state.DrillHost = nil
	if err := provision.SaveState(f.h.repoDir, state); err != nil {
		t.Fatal(err)
	}
	partial := f.sync("FAKE_FAIL_SSH_MATCH=drill:install -d")
	if partial.exitCode == 0 {
		t.Fatalf("sync with drill failure succeeded: %s", partial.stdout)
	}
	statePath := filepath.Join(f.h.repoDir, ".fudgectl-state", "ct-production-4c5a31a2.json")
	stateData, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("partial state not persisted: %v", err)
	}
	if err := json.Unmarshal(stateData, &state); err != nil {
		t.Fatal(err)
	}
	if _, ok := state.Hosts["host-a"]; !ok {
		t.Fatalf("partial state missing host-a: %+v", state.Hosts)
	}
	if _, ok := state.Hosts["host-b"]; ok {
		t.Fatalf("partial state recorded removed host-b: %+v", state.Hosts)
	}
	if state.DrillHost != nil {
		t.Fatalf("partial state unexpectedly recorded drill: %+v", state.DrillHost)
	}
}

// Spec: PROV-010, STO-020
func TestSyncShipsPinnedArchArtifacts(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	if got := readHostFile(t, f.hostPath("host-a", "usr", "local", "bin", "fudge")); !strings.Contains(got, "variant arm64") {
		t.Fatalf("host-a did not receive arm64 artifact")
	}
	if got := readHostFile(t, f.hostPath("host-b", "usr", "local", "bin", "fudge")); !strings.Contains(got, "variant amd64") {
		t.Fatalf("host-b did not receive amd64 artifact")
	}
	entries, err := os.ReadDir(f.hostPath("host-a", "etc", "fudge", "ct-production-4c5a31a2"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), "compose") {
			t.Fatalf("compose file shipped to host: %s", entry.Name())
		}
	}
	unsupported := f.sync("FAKE_HOST_ARCH_HOST_A=riscv64")
	if unsupported.exitCode == 0 || !strings.Contains(unsupported.stdout+unsupported.stderr, "unsupported architecture") {
		t.Fatalf("unsupported arch accepted: %s", unsupported.stdout)
	}
	badHash := f.sync("FUDGE_FUDGE_SHA256_AMD64=" + strings.Repeat("0", 64))
	if badHash.exitCode == 0 || !strings.Contains(badHash.stdout+badHash.stderr, "checksum mismatch") {
		t.Fatalf("wrong pinned hash accepted: %s", badHash.stdout)
	}
	badVersion := f.sync("FUDGE_VERSION=9.9.9")
	if badVersion.exitCode == 0 || !strings.Contains(badVersion.stdout+badVersion.stderr, "version mismatch") {
		t.Fatalf("mismatched version accepted: %s", badVersion.stdout+badVersion.stderr)
	}
}

// Spec: PROV-011, STO-015
func TestSyncUploadIfChangedAndModeRepair(t *testing.T) {
	t.Parallel()
	f, result := newSyncedProvisionFixture(t)
	var hostA *provision.HostResult
	for index := range result.Hosts {
		if result.Hosts[index].Machine == "host-a" {
			hostA = &result.Hosts[index]
		}
	}
	if hostA == nil {
		t.Fatalf("host-a result missing: %+v", result.Hosts)
	}
	if hostA.ConfigChanged || hostA.EnvChanged {
		t.Fatalf("unchanged config/env reported as changed: %+v", *hostA)
	}
	envPath := f.hostPath("host-a", "etc", "fudge", "ct-production-4c5a31a2", "fudge.env")
	if mode := fileMode(t, envPath); mode != 0o600 {
		t.Fatalf("env mode not repaired: %o", mode)
	}
	logged := f.sshLog()
	for _, check := range []struct {
		target string
		count  int
	}{
		{`mv -f "$tmp" '/usr/local/bin/fudge'`, 3},
		{`mv -f "$tmp" '/usr/local/bin/restic'`, 3},
		{`mv -f "$tmp" '/etc/fudge/ct-production-4c5a31a2/fudge.toml'`, 2},
		{`mv -f "$tmp" '/etc/fudge/ct-production-4c5a31a2/fudge.env'`, 2},
	} {
		if count := strings.Count(logged, check.target); count != check.count {
			t.Fatalf("unexpected rewrite count for %s: got %d want %d", check.target, count, check.count)
		}
	}
}

// Spec: COORD-001, COORD-013, COORD-014, PROV-012, PROV-013
func TestSyncNamespaceAndCoordinatorOnlyTimer(t *testing.T) {
	t.Parallel()
	f, _ := newInitializedProvisionFixture(t)
	serviceName, timerName := provision.UnitNames("ct", "production")
	for _, name := range []string{serviceName, timerName} {
		if _, err := os.Stat(f.hostPath("host-a", "etc", "systemd", "system", name)); err != nil {
			t.Fatalf("coordinator missing unit %s: %v", name, err)
		}
		for _, machine := range []string{"host-b", "drill"} {
			if _, err := os.Stat(f.hostPath(machine, "etc", "systemd", "system", name)); !os.IsNotExist(err) {
				t.Fatalf("%s unexpectedly has unit %s", machine, name)
			}
		}
	}
	for _, machine := range []string{"host-a", "host-b", "drill"} {
		if _, err := os.Stat(f.hostPath(machine, "etc", "fudge", "ct-production-4c5a31a2", "fudge.toml")); err != nil {
			t.Fatalf("%s missing namespaced config dir: %v", machine, err)
		}
	}
}

// Spec: PROV-014
func TestSyncSystemdReloadAndStaleState(t *testing.T) {
	t.Parallel()
	f, result := newSyncedProvisionFixture(t)
	_, timerName := provision.UnitNames("ct", "production")
	logEntries := f.systemctlLog("host-a")
	if countSystemctl(logEntries, "daemon-reload") < 1 || countSystemctl(logEntries, "restart "+timerName) < 1 {
		t.Fatalf("stale NeedDaemonReload did not trigger reload/restart: %v", logEntries)
	}
	if countSystemctl(logEntries, "enable "+timerName) < 1 {
		t.Fatalf("timer not enabled on reload: %v", logEntries)
	}
	state := f.systemctlState()
	machineState, _ := state["host-a"].(map[string]any)
	unit, _ := machineState[timerName].(map[string]any)
	if unit["need_reload"] != "no" {
		t.Fatalf("timer need_reload not cleared: %+v", unit)
	}
	for _, host := range result.Hosts {
		if host.Machine == "host-a" && !host.TimerChanged {
			t.Fatalf("stale timer repair not reported as changed: %+v", host)
		}
	}
}

// Spec: PROV-015
func TestSyncForgetsPermanentlyDeadCoordinator(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	f.h.rewriteProduction(t, func(text string) string {
		text = strings.Replace(text, `coordinator = "host-a"`, `coordinator = "host-b"`, 1)
		text = strings.Replace(text, "[hosts.host-a]\nssh = \"root@host-a\"\n\n", "", 1)
		return strings.ReplaceAll(text, `host = "host-a"`, `host = "host-b"`)
	})
	first := f.sync("FAKE_FAIL_SSH_HOSTS=host-a")
	if first.exitCode == 0 {
		t.Fatalf("sync with unreachable removed coordinator succeeded: %s", first.stdout)
	}
	var firstEnvelope struct {
		OK    bool                      `json:"ok"`
		Data  provision.ReconcileResult `json:"data"`
		Error *struct{ Message string } `json:"error"`
	}
	if err := json.Unmarshal([]byte(first.stdout), &firstEnvelope); err != nil {
		t.Fatalf("parse first sync envelope: %v\n%s", err, first.stdout)
	}
	if firstEnvelope.OK || !firstEnvelope.Data.RepoInitialized {
		t.Fatalf("surviving hosts did not finalize before cleanup failure: %+v", firstEnvelope)
	}
	if !strings.Contains(strings.Join(firstEnvelope.Data.Warnings, "\n"), "healthchecks") {
		t.Fatalf("finalize healthchecks phase did not run before cleanup failure: %+v", firstEnvelope.Data.Warnings)
	}
	state, err := provision.LoadState(f.h.repoDir, "ct", "production")
	if err != nil {
		t.Fatal(err)
	}
	if state.Coordinator != "host-b" || len(state.PendingCleanup) != 1 || state.PendingCleanup[0].Machine != "host-a" {
		t.Fatalf("state after cleanup failure = %+v", state)
	}
	_, timerName := provision.UnitNames("ct", "production")
	if _, err := os.Stat(f.hostPath("host-b", "etc", "systemd", "system", timerName)); err != nil {
		t.Fatalf("new coordinator timer missing after cleanup failure: %v", err)
	}

	declared := f.syncArgs([]string{"--forget-unreachable-host", "host-b", "--yes"}, "FAKE_FAIL_SSH_HOSTS=host-b")
	if declared.exitCode != 2 || !strings.Contains(declared.stdout, "still declared") {
		t.Fatalf("declared unreachable host forget exit=%d stdout=%s stderr=%s", declared.exitCode, declared.stdout, declared.stderr)
	}
	reachable := f.syncArgs([]string{"--forget-unreachable-host", "host-a", "--yes"}, "FAKE_FAIL_SSH_MATCH=host-a:rm")
	if reachable.exitCode == 0 || !strings.Contains(reachable.stdout, "refusing --forget-unreachable-host host-a") {
		t.Fatalf("reachable cleanup failure was forgotten: exit=%d stdout=%s stderr=%s", reachable.exitCode, reachable.stdout, reachable.stderr)
	}
	state, err = provision.LoadState(f.h.repoDir, "ct", "production")
	if err != nil {
		t.Fatal(err)
	}
	if len(state.PendingCleanup) != 1 || state.PendingCleanup[0].Machine != "host-a" {
		t.Fatalf("reachable pending host was cleared: %+v", state.PendingCleanup)
	}

	forgotten := f.syncArgs([]string{"--forget-unreachable-host", "host-a", "--yes"}, "FAKE_FAIL_SSH_HOSTS=host-a")
	if forgotten.exitCode != 0 {
		t.Fatalf("forget unreachable host failed: exit=%d stdout=%s stderr=%s", forgotten.exitCode, forgotten.stdout, forgotten.stderr)
	}
	var finalEnvelope struct {
		OK   bool                      `json:"ok"`
		Data provision.ReconcileResult `json:"data"`
	}
	if err := json.Unmarshal([]byte(forgotten.stdout), &finalEnvelope); err != nil {
		t.Fatalf("parse forget envelope: %v\n%s", err, forgotten.stdout)
	}
	if !finalEnvelope.OK || len(finalEnvelope.Data.ForgottenHosts) != 1 || finalEnvelope.Data.ForgottenHosts[0].Machine != "host-a" ||
		finalEnvelope.Data.ForgottenHosts[0].AuditNote == "" || len(finalEnvelope.Data.SecretRotationChecklist) == 0 ||
		!strings.Contains(strings.Join(finalEnvelope.Data.SecretRotationChecklist, "\n"), "rotate S3 access keys") {
		t.Fatalf("forget result missing audit/checklist: %+v", finalEnvelope)
	}
	if strings.Contains(forgotten.stderr, "confirmation required") || strings.Contains(forgotten.stderr, "rotate S3 access keys") {
		t.Fatalf("json confirmation leaked to stderr:\n%s", forgotten.stderr)
	}
	state, err = provision.LoadState(f.h.repoDir, "ct", "production")
	if err != nil {
		t.Fatal(err)
	}
	if len(state.PendingCleanup) != 0 {
		t.Fatalf("forgotten host remained pending: %+v", state.PendingCleanup)
	}
}

// Spec: STO-018, DRL-013
func TestSigningKeyRotationSyncsProductionAndLiveTarget(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	keyPath := filepath.Join(t.TempDir(), "fudge-signing.new")
	generated := f.h.exec([]string{fudgectlBinary, "--json", "keygen", "--out", keyPath}, nil)
	if generated.exitCode != 0 {
		t.Fatalf("keygen failed: exit=%d stdout=%s stderr=%s", generated.exitCode, generated.stdout, generated.stderr)
	}
	var keyEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			PublicKey string `json:"public_key"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(generated.stdout), &keyEnvelope); err != nil || !keyEnvelope.OK || keyEnvelope.Data.PublicKey == "" {
		t.Fatalf("parse keygen output: %v\n%s", err, generated.stdout)
	}
	newPrivateBytes, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	newPrivate := strings.TrimSpace(string(newPrivateBytes))
	oldPublic := f.h.publicB64
	f.h.rewriteBase(t, func(text string) string {
		oldLine := fmt.Sprintf("public_key = %q", oldPublic)
		updated := strings.Replace(text, oldLine, fmt.Sprintf("public_key = %q\ntrusted_public_keys = [%q]", keyEnvelope.Data.PublicKey, oldPublic), 1)
		if updated == text {
			t.Fatalf("base config public_key line not found")
		}
		return updated
	})
	envPath := filepath.Join(f.h.repoDir, "env.production.sh")
	envData, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	oldEnvLine := fmt.Sprintf("FUDGE_SIGNING_PRIVATE_KEY=%q", f.h.privateB64)
	updatedEnv := strings.Replace(string(envData), oldEnvLine, fmt.Sprintf("FUDGE_SIGNING_PRIVATE_KEY=%q", newPrivate), 1)
	if updatedEnv == string(envData) {
		t.Fatalf("production env signing key line not found")
	}
	if err := os.WriteFile(envPath, []byte(updatedEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	if prod := f.sync(); prod.exitCode != 0 {
		t.Fatalf("production sync after signing rotation failed: exit=%d stdout=%s stderr=%s", prod.exitCode, prod.stdout, prod.stderr)
	}
	if live := f.h.runFudgectlEnv("staging", []string{"sync"}, f.env...); live.exitCode != 0 {
		t.Fatalf("live-target sync after signing rotation failed: exit=%d stdout=%s stderr=%s", live.exitCode, live.stdout, live.stderr)
	}
	coordEnv := readHostFile(t, f.hostPath("host-a", "etc", "fudge", "ct-production-4c5a31a2", "fudge.env"))
	if want := fmt.Sprintf("FUDGE_SIGNING_PRIVATE_KEY=%q", newPrivate); !strings.Contains(coordEnv, want) {
		t.Fatalf("coordinator env missing rotated signing key:\n%s", coordEnv)
	}
	if strings.Contains(coordEnv, fmt.Sprintf("FUDGE_SIGNING_PRIVATE_KEY=%q", f.h.privateB64)) {
		t.Fatalf("coordinator env retained old signing key:\n%s", coordEnv)
	}
	liveEnvPath := filepath.Join(f.root("stage-a"), strings.TrimPrefix(provision.HostDir("ct", "staging"), "/"), "fudge.env")
	liveEnv := readHostFile(t, liveEnvPath)
	if want := fmt.Sprintf("FUDGE_SIGNING_PUBLIC_KEY=%q", keyEnvelope.Data.PublicKey); !strings.Contains(liveEnv, want) {
		t.Fatalf("live-target env missing rotated public key:\n%s", liveEnv)
	}
	if strings.Contains(liveEnv, "FUDGE_SIGNING_PRIVATE_KEY") {
		t.Fatalf("live-target env received signing private key:\n%s", liveEnv)
	}
}

// Spec: PROV-015
func TestSyncRemovesRemovedHostArtifacts(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	oldConfig := f.hostPath("host-old", "etc", "fudge", "ct-production-4c5a31a2", "fudge.toml")
	oldBinary := f.hostPath("host-old", "usr", "local", "bin", "fudge")
	oldTimer := f.hostPath("host-old", "etc", "systemd", "system", "fudge-ct-production.timer")
	if _, err := os.Stat(oldConfig); !os.IsNotExist(err) {
		t.Fatalf("removed host config not deleted: %v", err)
	}
	if _, err := os.Stat(oldTimer); !os.IsNotExist(err) {
		t.Fatalf("removed host timer not deleted: %v", err)
	}
	if _, err := os.Stat(oldBinary); err != nil {
		t.Fatalf("shared binary deleted from removed host: %v", err)
	}
	state, err := provision.LoadState(f.h.repoDir, "ct", "production")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := state.Hosts["host-old"]; ok {
		t.Fatalf("removed host remained in state: %+v", state.Hosts)
	}
}

// Spec: PROV-016
func TestSyncReportsManualPrerequisitesNoPolicyMutation(t *testing.T) {
	t.Parallel()
	f, result := newInitializedProvisionFixture(t)
	joined := strings.Join(result.Warnings, "\n")
	if !strings.Contains(joined, "manual prerequisite") || !strings.Contains(joined, "firewall") || !strings.Contains(joined, "operator SSH host keys") {
		t.Fatalf("manual prerequisite warnings missing: %v", result.Warnings)
	}
	logged := strings.ToLower(f.sshLog())
	for _, forbidden := range []string{"iptables", "ip6tables", "ufw ", "nft ", "firewall-cmd"} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("policy mutation command observed: %s", forbidden)
		}
	}
}

// Spec: PROV-017, PROV-018
func TestSyncTimerCadenceAndUnitTemplate(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	serviceName, timerName := provision.UnitNames("ct", "production")
	timerPath := f.hostPath("host-a", "etc", "systemd", "system", timerName)
	servicePath := f.hostPath("host-a", "etc", "systemd", "system", serviceName)
	timerUnit := readHostFile(t, timerPath)
	for _, want := range []string{
		"OnCalendar=*-*-* 03:30:00", "Persistent=true", "RandomizedDelaySec=5m", "Unit=" + serviceName,
	} {
		if !strings.Contains(timerUnit, want) {
			t.Fatalf("timer unit missing %q:\n%s", want, timerUnit)
		}
	}
	serviceUnit := readHostFile(t, servicePath)
	for _, want := range []string{
		"TimeoutStartSec=65min", "KillMode=control-group",
		"EnvironmentFile=\"/etc/fudge/ct-production-4c5a31a2/fudge.env\"",
		"ExecStart=\"/usr/local/bin/fudge\" --config \"/etc/fudge/ct-production-4c5a31a2/fudge.toml\" --env \"production\" --env-file \"/etc/fudge/ct-production-4c5a31a2/fudge.env\" backup",
	} {
		if !strings.Contains(serviceUnit, want) {
			t.Fatalf("service unit missing %q:\n%s", want, serviceUnit)
		}
	}
	hourly, err := config.ParseSchedule("hourly")
	if err != nil || hourly.OnCalendar() != "*-*-* *:00:00" {
		t.Fatalf("hourly schedule derivation wrong: %+v err=%v", hourly, err)
	}
	daily, err := config.ParseSchedule("daily 03:30")
	if err != nil || daily.OnCalendar() != "*-*-* 03:30:00" {
		t.Fatalf("daily schedule derivation wrong: %+v err=%v", daily, err)
	}
	if countSystemctl(f.systemctlLog("host-a"), "restart "+timerName) < 1 {
		t.Fatalf("timer not reloaded after schedule change")
	}
}

// Spec: PROV-019
func TestInitSyncDoctorUncloudPinCompatibility(t *testing.T) {
	t.Parallel()
	f := newProvisionFixture(t)
	old := f.init("FAKE_UNCLOUDD_VERSION_HOST_A=0.21.5")
	if old.exitCode == 0 || !strings.Contains(old.stdout+old.stderr, "incompatible with pinned 0.22.x") {
		t.Fatalf("incompatible uncloudd accepted by init: exit=%d stdout=%s stderr=%s", old.exitCode, old.stdout, old.stderr)
	}
	missing := f.init("FAKE_NO_UNCLOUDD=host-a")
	if missing.exitCode == 0 || !strings.Contains(missing.stdout+missing.stderr, "missing uncloudd") {
		t.Fatalf("missing uncloudd accepted by init: %s", missing.stdout)
	}
	doctorResult, envelope := f.h.doctorFast("FAKE_UNCLOUDD_VERSION_HOST_A=0.21.5")
	if doctorResult.exitCode == 0 {
		t.Fatalf("doctor accepted incompatible uncloudd: %s", doctorResult.stdout)
	}
	requireDoctorCheck(t, envelope, "uncloudd-host-a", "failure", "incompatible")
}

// Spec: COORD-006, COORD-007, COORD-008, COORD-010, COORD-011
func TestInitInstallsPinnedCoordinatorPeerKey(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	pubKey := strings.TrimSpace(readHostFile(t, f.hostPath("host-a", "root", ".ssh", "fudge_ct-production-4c5a31a2_ed25519.pub")))
	fields := strings.Fields(pubKey)
	if len(fields) < 2 {
		t.Fatalf("coordinator public key malformed: %q", pubKey)
	}
	blob := fields[1]
	authorizedPath := f.hostPath("host-b", "root", ".ssh", "authorized_keys")
	authorized := readHostFile(t, authorizedPath)
	forcedCommand := f.hostPath("host-b", "usr", "local", "bin", "fudge")
	if !strings.Contains(authorized, `restrict,from="10.210.0.1",command="`+forcedCommand+` peer-dispatch --allowed-dir '`) ||
		!strings.Contains(authorized, `' --allowed-env 'production'" `+pubKey) {
		t.Fatalf("peer authorized_keys missing restricted coordinator key:\n%s", authorized)
	}
	knownHosts := readHostFile(t, f.hostPath("host-a", "root", ".ssh", "fudge_ct-production-4c5a31a2_known_hosts"))
	if !strings.Contains(knownHosts, "10.210.1.1 ssh-ed25519") {
		t.Fatalf("known_hosts missing pinned peer key:\n%s", knownHosts)
	}
	authorized = readHostFile(t, authorizedPath)
	if strings.Contains(authorized, "IStaleKey") {
		t.Fatalf("stale coordinator key not pruned:\n%s", authorized)
	}
	if strings.Count(authorized, blob) != 1 {
		t.Fatalf("coordinator key count = %d:\n%s", strings.Count(authorized, blob), authorized)
	}
	// Wrong pinned host_key IP fails closed before mutation.
	pinnedBad := newProvisionFixture(t)
	pinnedBad.h.rewriteProduction(t, func(text string) string {
		return strings.Replace(text, "ssh = \"root@host-b\"", "ssh = \"root@host-b\"\nhost_key = \"10.210.9.9 ssh-ed25519 AAAA\"", 1)
	})
	bad := pinnedBad.init()
	if bad.exitCode == 0 || !strings.Contains(bad.stdout+bad.stderr, "does not match peer IP") {
		t.Fatalf("wrong pinned host key IP accepted: exit=%d stdout=%s stderr=%s", bad.exitCode, bad.stdout, bad.stderr)
	}
	sshLog := f.sshLog()
	if strings.Contains(sshLog, "ssh-keygen -t") {
		t.Fatalf("existing coordinator key was regenerated:\n%s", sshLog)
	}
	if !strings.Contains(sshLog, "ssh-keygen -y") {
		t.Fatalf("coordinator key pair verification not observed:\n%s", sshLog)
	}
}

// Spec: COORD-007, COORD-014
func TestSyncRotatesCoordinatorPeerKeyOnCoordinatorChange(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	serviceName, timerName := provision.UnitNames("ct", "production")
	f.h.rewriteProduction(t, func(text string) string {
		return strings.Replace(text, `coordinator = "host-a"`, `coordinator = "host-b"`, 1)
	})
	result := f.sync()
	if result.exitCode != 0 {
		t.Fatalf("sync after coordinator change failed: exit=%d stdout=%s stderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	if _, err := os.Stat(f.hostPath("host-b", "root", ".ssh", "fudge_ct-production-4c5a31a2_ed25519")); err != nil {
		t.Fatalf("new coordinator peer key not generated: %v", err)
	}
	if _, err := os.Stat(f.hostPath("host-b", "etc", "systemd", "system", timerName)); err != nil {
		t.Fatalf("new coordinator missing timer: %v", err)
	}
	if _, err := os.Stat(f.hostPath("host-a", "etc", "systemd", "system", timerName)); !os.IsNotExist(err) {
		t.Fatalf("old coordinator still has timer: %v", err)
	}
	authorized := readHostFile(t, f.hostPath("host-a", "root", ".ssh", "authorized_keys"))
	if !strings.Contains(authorized, "ssh-ed25519") || !strings.Contains(authorized, "peer-dispatch") {
		t.Fatalf("old coordinator host authorized_keys missing new coordinator peer key:\n%s", authorized)
	}
	if selfAuthorized, err := os.ReadFile(f.hostPath("host-b", "root", ".ssh", "authorized_keys")); err == nil && strings.Contains(string(selfAuthorized), "peer-dispatch") {
		t.Fatalf("new coordinator authorized_keys retained old coordinator peer key:\n%s", selfAuthorized)
	}
	if _, err := os.Stat(f.hostPath("host-b", "etc", "systemd", "system", serviceName)); err != nil {
		t.Fatalf("new coordinator missing service unit: %v", err)
	}
}

// Spec: COORD-007, COORD-014
func TestSyncCoordinatorRotationRetriesAfterPeerFailure(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	_, timerName := provision.UnitNames("ct", "production")
	f.h.rewriteProduction(t, func(text string) string {
		return strings.Replace(text, `coordinator = "host-a"`, `coordinator = "host-b"`, 1)
	})
	failed := f.sync("FAKE_FAIL_SSH_MATCH=host-a:fudge-authorized")
	if failed.exitCode == 0 {
		t.Fatalf("sync with peer authorization failure succeeded: %s", failed.stdout)
	}
	if _, err := os.Stat(f.hostPath("host-b", "etc", "systemd", "system", timerName)); !os.IsNotExist(err) {
		t.Fatalf("new coordinator timer installed before key rotation succeeded: %v", err)
	}
	state, err := provision.LoadState(f.h.repoDir, "ct", "production")
	if err != nil {
		t.Fatal(err)
	}
	if state.CoordinatorRotationFrom != "host-a" {
		t.Fatalf("pending coordinator rotation not persisted: %+v", state)
	}
	retry := f.sync()
	if retry.exitCode != 0 {
		t.Fatalf("sync retry after partial coordinator rotation failed: exit=%d stdout=%s stderr=%s", retry.exitCode, retry.stdout, retry.stderr)
	}
	state, err = provision.LoadState(f.h.repoDir, "ct", "production")
	if err != nil {
		t.Fatal(err)
	}
	if state.CoordinatorRotationFrom != "" {
		t.Fatalf("coordinator rotation still pending after retry: %+v", state)
	}
}

// Spec: PROV-009, PROV-015, STO-003
func TestSyncResumesPendingCleanupFromS3OnCleanWorkstation(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	f.h.rewriteProduction(t, func(text string) string {
		text = strings.Replace(text, "[hosts.host-b]\nssh = \"root@host-b\"\n", "", 1)
		return strings.Replace(text, "[drivers.data]\ntype = \"volume\"\nhost = \"host-b\"", "[drivers.data]\ntype = \"volume\"\nhost = \"host-a\"", 1)
	})
	oldConfig := f.hostPath("host-b", "etc", "fudge", "ct-production-4c5a31a2", "fudge.toml")
	if _, err := os.Stat(oldConfig); err != nil {
		t.Fatalf("host-b artifact precondition: %v", err)
	}
	first := f.sync("FAKE_FAIL_SSH_MATCH=host-b:rm")
	if first.exitCode == 0 {
		t.Fatalf("sync with failed removed-host cleanup succeeded: %s", first.stdout)
	}
	if count := f.h.s3.objectCount("ct/production/state/sync.json"); count != 1 {
		t.Fatalf("signed sync state objects = %d, want 1", count)
	}
	if err := os.RemoveAll(filepath.Join(f.h.repoDir, ".fudgectl-state")); err != nil {
		t.Fatal(err)
	}
	retry := f.sync()
	if retry.exitCode != 0 {
		t.Fatalf("clean-workstation sync retry failed: exit=%d stdout=%s stderr=%s", retry.exitCode, retry.stdout, retry.stderr)
	}
	if _, err := os.Stat(oldConfig); !os.IsNotExist(err) {
		t.Fatalf("pending cleanup did not remove host-b artifact: %v", err)
	}
	state, err := provision.LoadState(f.h.repoDir, "ct", "production")
	if err != nil {
		t.Fatal(err)
	}
	if len(state.PendingCleanup) != 0 {
		t.Fatalf("pending cleanup remained after clean-workstation retry: %+v", state.PendingCleanup)
	}
}

// Spec: PROV-009, STO-003
func TestSyncResumesCoordinatorRotationFromS3OnCleanWorkstation(t *testing.T) {
	t.Parallel()
	f, _ := newSyncedProvisionFixture(t)
	_, timerName := provision.UnitNames("ct", "production")
	f.h.rewriteProduction(t, func(text string) string {
		return strings.Replace(text, `coordinator = "host-a"`, `coordinator = "host-b"`, 1)
	})
	failed := f.sync("FAKE_FAIL_SSH_MATCH=host-a:fudge-authorized")
	if failed.exitCode == 0 {
		t.Fatalf("sync with peer authorization failure succeeded: %s", failed.stdout)
	}
	if err := os.RemoveAll(filepath.Join(f.h.repoDir, ".fudgectl-state")); err != nil {
		t.Fatal(err)
	}
	retry := f.sync()
	if retry.exitCode != 0 {
		t.Fatalf("clean-workstation rotation retry failed: exit=%d stdout=%s stderr=%s", retry.exitCode, retry.stdout, retry.stderr)
	}
	if _, err := os.Stat(f.hostPath("host-b", "etc", "systemd", "system", timerName)); err != nil {
		t.Fatalf("new coordinator timer missing after clean-workstation retry: %v", err)
	}
	state, err := provision.LoadState(f.h.repoDir, "ct", "production")
	if err != nil {
		t.Fatal(err)
	}
	if state.CoordinatorRotationFrom != "" {
		t.Fatalf("coordinator rotation remained pending after clean-workstation retry: %+v", state)
	}
}

func assertDockerLogStrict(t harnessTB, h *testHarness) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.stateDir, "docker.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var entry struct {
			Machine string   `json:"machine"`
			Argv    []string `json:"argv"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("parse docker log: %v\n%s", err, line)
		}
		joined := strings.Join(entry.Argv, " ")
		for _, secret := range []string{"fake-secret", "repo-pass", h.privateB64} {
			if secret != "" && strings.Contains(joined, secret) {
				t.Fatalf("secret leaked into docker argv on %s: %s", entry.Machine, joined)
			}
		}
		if strings.Contains(joined, "pg_dump") && !strings.Contains(joined, `PGPASSWORD="${POSTGRES_PASSWORD:-}" exec pg_dump -Fc --snapshot=`) {
			t.Fatalf("postgres dump argv not using container env/expected flags: %s", joined)
		}
		if (strings.Contains(joined, "pg_restore") || strings.Contains(joined, "psql")) && strings.Contains(joined, "POSTGRES_PASSWORD=") {
			t.Fatalf("postgres password literal in argv: %s", joined)
		}
	}
}

func assertLogHasNoSecrets(t harnessTB, path string, secrets ...string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(string(data), secret) {
			t.Fatalf("secret leaked into %s", filepath.Base(path))
		}
	}
}

func assertProvisionIsolation(t *testing.T) {
	t.Helper()
	f, _ := newInitializedProvisionFixture(t)
	coordEnv := readHostFile(t, f.hostPath("host-a", "etc", "fudge", "ct-production-4c5a31a2", "fudge.env"))
	peerEnv := readHostFile(t, f.hostPath("host-b", "etc", "fudge", "ct-production-4c5a31a2", "fudge.env"))
	drillEnv := readHostFile(t, f.hostPath("drill", "etc", "fudge", "ct-production-4c5a31a2", "fudge.env"))
	if coordEnv == peerEnv || peerEnv == drillEnv || coordEnv == drillEnv {
		t.Fatalf("host env files not isolated by role")
	}
	if strings.Contains(peerEnv, "FUDGE_SIGNING_PRIVATE_KEY") || strings.Contains(drillEnv, "FUDGE_SIGNING_PRIVATE_KEY") {
		t.Fatalf("signing key leaked to non-coordinator host")
	}
	if strings.Contains(drillEnv, "fake-secret") {
		t.Fatalf("write secret leaked to drill host")
	}
	assertLogHasNoSecrets(t, filepath.Join(f.h.stateDir, "ssh.log"), "fake-secret", "readonly-secret", "repo-pass", f.h.privateB64)
	for _, machine := range []string{"host-a", "host-b", "drill"} {
		if _, err := os.Stat(f.hostPath(machine, "etc", "fudge", "ct-production-4c5a31a2", "fudge.toml")); err != nil {
			t.Fatalf("%s host root missing isolated config: %v", machine, err)
		}
	}
}

// Spec: BKP-008, COORD-002, DRV-014, PROV-009
func TestContractStubStrictness(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	record := h.mustBackup()
	if record.Status != s3store.RunStatusCommitted {
		t.Fatalf("backup status = %s", record.Status)
	}
	assertDockerLogStrict(t, h)
	resticData, err := os.ReadFile(filepath.Join(h.stateDir, "restic.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resticData), "--stdin") || !strings.Contains(string(resticData), "--stdin-filename") || !strings.Contains(string(resticData), "db.dump") {
		t.Fatalf("restic stdin streaming flags missing:\n%s", resticData)
	}
	assertLogHasNoSecrets(t, filepath.Join(h.stateDir, "ssh.log"), "fake-secret", "repo-pass", h.privateB64)
	assertProvisionIsolation(t)
}
