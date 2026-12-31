package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func resticDefault() map[string]any {
	return map[string]any{"repo_exists": false, "snapshots": []any{}, "keys": []any{}}
}

func runRestic(args []string) int {
	stateDir := stubStateDir()
	if err := appendLogLine(stateDir, "restic.log", pyList(args)+"\n"); err != nil {
		return failf("restic log: %v", err)
	}
	cmd, rest := parseResticCommand(args)
	if cmd == "" {
		return 2
	}
	path := filepath.Join(stateDir, "restic_state.json")
	switch cmd {
	case "cat":
		return resticCat(path, rest)
	case "init":
		return resticInit(path)
	case "version":
		fmt.Println("restic 0.20.0 compiled with go1.24")
		return 0
	case "check":
		if envIs("FAKE_FAIL_RESTIC_CHECK", "1") {
			return failLine("check failed")
		}
		return 0
	case "backup":
		return resticBackup(path, rest)
	case "snapshots":
		return resticSnapshots(path, rest)
	case "stats":
		return resticStats(path, rest)
	case "dump":
		return resticDump(path, rest)
	case "restore":
		return resticRestore(path, rest)
	case "forget":
		return resticForget(path, rest)
	case "key":
		return resticKey(path, rest)
	case "unlock":
		if envIs("FAKE_FAIL_RESTIC_UNLOCK", "1") {
			return failLine("unlock failed")
		}
		return 0
	default:
		return unsupportedCommand("restic", cmd)
	}
}

var resticGlobalValueFlags = map[string]bool{
	"--cache-dir": true, "--limit-upload": true, "--limit-download": true,
	"--retry-lock": true, "--option": true, "-o": true,
	"--password-file": true, "-p": true, "--repo": true, "-r": true,
	"--key-hint": true, "--from-repo": true, "--compression": true,
}

func parseResticCommand(args []string) (string, []string) {
	for i := 0; i < len(args); {
		arg := args[i]
		switch {
		case arg == "--":
			if i+1 < len(args) {
				return args[i+1], args[i+2:]
			}
			return "", nil
		case resticGlobalValueFlags[arg]:
			i += 2
		case strings.HasPrefix(arg, "-"):
			i++
		default:
			return arg, args[i+1:]
		}
	}
	return "", nil
}

func resticCat(path string, rest []string) int {
	if message := os.Getenv("FAKE_RESTIC_PROBE_ERROR"); message != "" {
		return failLine(message)
	}
	state := readStateMap(path, resticDefault)
	if len(rest) > 0 && rest[0] == "snapshot" {
		return resticCatSnapshot(state, rest)
	}
	if boolValue(state["repo_exists"]) {
		fmt.Println(`{"version":2}`)
		return 0
	}
	return failLine("Fatal: repository does not exist: unable to open config file: Stat: The specified key does not exist.")
}

func resticCatSnapshot(state map[string]any, rest []string) int {
	sid := ""
	if len(rest) > 1 {
		sid = rest[1]
	}
	for _, raw := range sliceValue(state["snapshots"]) {
		snap, ok := raw.(map[string]any)
		if !ok || stringValue(snap["id"], "") != sid {
			continue
		}
		return printJSON(map[string]any{
			"id":    sid,
			"paths": sliceValue(snap["paths"]),
			"tags":  sliceValue(snap["tags"]),
		})
	}
	return failLine("snapshot not found")
}

func resticInit(path string) int {
	lock, err := lockStateDir(filepath.Dir(path))
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(path, resticDefault)
	changed := false
	if !boolValue(state["repo_exists"]) {
		state["repo_exists"] = true
		ensureSlice(state, "snapshots")
		changed = true
	}
	keys := ensureSlice(state, "keys")
	if len(keys) == 0 {
		state["keys"] = append(keys, resticNewKey("00000001", "", "", os.Getenv("RESTIC_PASSWORD"), true))
		changed = true
	}
	if changed {
		if err := writeStateFile(path, state); err != nil {
			return failf("save state: %v", err)
		}
	}
	fmt.Println("created restic repository")
	return 0
}

func resticNewKey(id, user, host, password string, current bool) map[string]any {
	return map[string]any{
		"id": id, "userName": user, "hostName": host, "password": password,
		"current": current, "created": time.Now().UTC().Format(time.RFC3339),
	}
}

func resticKeyByPassword(keys []any, password string) map[string]any {
	if password == "" {
		return nil
	}
	for _, raw := range keys {
		key, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if stringValue(key["password"], "") == password {
			return key
		}
	}
	return nil
}

func resticWrongPassword() int {
	fmt.Fprintln(os.Stderr, "Fatal: wrong password")
	return 12
}

func resticKey(path string, rest []string) int {
	if len(rest) == 0 {
		return failLine("key command required")
	}
	switch rest[0] {
	case "list":
		return resticKeyList(path, rest[1:])
	case "add":
		return resticKeyAdd(path, rest[1:])
	case "remove":
		return resticKeyRemove(path, rest[1:])
	default:
		return unsupportedCommand("restic key", rest[0])
	}
}

func resticKeyList(path string, rest []string) int {
	state := readStateMap(path, resticDefault)
	keys := sliceValue(state["keys"])
	auth := resticKeyByPassword(keys, os.Getenv("RESTIC_PASSWORD"))
	if auth == nil {
		return resticWrongPassword()
	}
	authID := stringValue(auth["id"], "")
	output := make([]map[string]any, 0, len(keys))
	for _, raw := range keys {
		key, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		id := stringValue(key["id"], "")
		output = append(output, map[string]any{
			"current":  id == authID,
			"id":       id,
			"userName": stringValue(key["userName"], ""),
			"hostName": stringValue(key["hostName"], ""),
			"created":  stringValue(key["created"], ""),
		})
	}
	if containsArg(rest, "--json") {
		return printJSON(output)
	}
	for _, entry := range output {
		fmt.Printf("%s %v\n", entry["id"], entry["userName"])
	}
	return 0
}

func resticKeyAdd(path string, rest []string) int {
	user, host, passwordFile := parseResticKeyAddArgs(rest)
	if user == "" || host == "" || passwordFile == "" {
		return failLine("key add requires --user, --host, and --new-password-file")
	}
	lock, err := lockStateDir(filepath.Dir(path))
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(path, resticDefault)
	keys := ensureSlice(state, "keys")
	if resticKeyByPassword(keys, os.Getenv("RESTIC_PASSWORD")) == nil {
		return resticWrongPassword()
	}
	data, err := os.ReadFile(passwordFile)
	if err != nil {
		return failf("read new password file: %v", err)
	}
	newPassword := strings.TrimRight(string(data), "\r\n")
	if newPassword == "" {
		return failLine("new password is empty")
	}
	id := nextResticKeyID(keys)
	state["keys"] = append(keys, resticNewKey(id, user, host, newPassword, false))
	if err := writeStateFile(path, state); err != nil {
		return failf("save state: %v", err)
	}
	fmt.Printf("saved new key with ID %s\n", id)
	return 0
}

func parseResticKeyAddArgs(args []string) (string, string, string) {
	var user, host, passwordFile string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--user" && i+1 < len(args):
			user = args[i+1]
			i++
		case strings.HasPrefix(arg, "--user="):
			user = strings.TrimPrefix(arg, "--user=")
		case arg == "--host" && i+1 < len(args):
			host = args[i+1]
			i++
		case strings.HasPrefix(arg, "--host="):
			host = strings.TrimPrefix(arg, "--host=")
		case arg == "--new-password-file" && i+1 < len(args):
			passwordFile = args[i+1]
			i++
		case strings.HasPrefix(arg, "--new-password-file="):
			passwordFile = strings.TrimPrefix(arg, "--new-password-file=")
		}
	}
	return user, host, passwordFile
}

func nextResticKeyID(keys []any) string {
	var maxID uint64
	for _, raw := range keys {
		key, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		parsed, err := strconv.ParseUint(stringValue(key["id"], ""), 16, 64)
		if err == nil && parsed > maxID {
			maxID = parsed
		}
	}
	return fmt.Sprintf("%08x", maxID+1)
}

func resticKeyRemove(path string, rest []string) int {
	keyID := ""
	for _, arg := range rest {
		if !strings.HasPrefix(arg, "-") {
			keyID = arg
			break
		}
	}
	if keyID == "" {
		return failLine("key remove requires a key ID")
	}
	lock, err := lockStateDir(filepath.Dir(path))
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(path, resticDefault)
	keys := sliceValue(state["keys"])
	auth := resticKeyByPassword(keys, os.Getenv("RESTIC_PASSWORD"))
	if auth == nil {
		return resticWrongPassword()
	}
	if stringValue(auth["id"], "") == keyID {
		return failLine("cannot remove current key")
	}
	kept := make([]any, 0, len(keys))
	removed := false
	for _, raw := range keys {
		key, ok := raw.(map[string]any)
		if ok && stringValue(key["id"], "") == keyID {
			removed = true
			continue
		}
		kept = append(kept, raw)
	}
	if !removed {
		return failf("key %s not found", keyID)
	}
	state["keys"] = kept
	if err := writeStateFile(path, state); err != nil {
		return failf("save state: %v", err)
	}
	return 0
}

func resticBackup(path string, rest []string) int {
	if envIs("FAKE_FAIL_RESTIC_BACKUP", "1") {
		return failLine("backup failed")
	}
	tags := []string{}
	stdinMode := false
	stdinName := "stdin"
	target := ""
	targetSet := false
	for j := 0; j < len(rest); {
		arg := rest[j]
		switch {
		case arg == "--tag" && j+1 < len(rest):
			tags = append(tags, rest[j+1])
			j += 2
		case arg == "--stdin":
			stdinMode = true
			j++
		case arg == "--stdin-filename" && j+1 < len(rest):
			stdinName = rest[j+1]
			j += 2
		case arg == "--json":
			j++
		case !strings.HasPrefix(arg, "-"):
			target = arg
			targetSet = true
			j++
		default:
			j++
		}
	}
	kind, snapPath, content, files, size, code := resticBackupSource(stdinMode, stdinName, target, targetSet)
	if code != 0 {
		return code
	}
	lock, err := lockStateDir(filepath.Dir(path))
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(path, resticDefault)
	snapshots := ensureSlice(state, "snapshots")
	snapID := fmt.Sprintf("%08x", len(snapshots)+1)
	snapshots = append(snapshots, map[string]any{
		"id": snapID, "tags": append([]string{}, tags...), "paths": []string{snapPath}, "kind": kind,
		"time":    time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"content": content, "files": files, "size": size,
	})
	state["snapshots"] = snapshots
	if err := writeStateFile(path, state); err != nil {
		return failf("save state: %v", err)
	}
	return printJSON(map[string]any{"message_type": "summary", "snapshot_id": snapID})
}

func resticBackupSource(stdinMode bool, stdinName, target string, targetSet bool) (string, string, string, map[string]string, int, int) {
	if stdinMode {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", "", "", nil, 0, failf("read stdin: %v", err)
		}
		size := len(data)
		if size < 64 {
			size = 64
		}
		return "file", "/" + stdinName, base64.StdEncoding.EncodeToString(data), map[string]string{}, size, 0
	}
	if !targetSet {
		return "", "", "", nil, 0, failLine("source missing: None")
	}
	if target == "" || !pathExists(target) {
		return "", "", "", nil, 0, failf("source missing: %s", target)
	}
	info, err := os.Stat(target)
	if err != nil {
		return "", "", "", nil, 0, failf("source missing: %s", target)
	}
	if info.IsDir() {
		files, total, err := snapshotDirectory(target)
		if err != nil {
			return "", "", "", nil, 0, failf("snapshot dir: %v", err)
		}
		size := total
		if size < 64 {
			size = 64
		}
		return "dir", target, "", files, size, 0
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return "", "", "", nil, 0, failf("read source: %v", err)
	}
	size := len(data)
	if size < 64 {
		size = 64
	}
	return "file", target, base64.StdEncoding.EncodeToString(data), map[string]string{}, size, 0
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func snapshotDirectory(root string) (map[string]string, int, error) {
	files := map[string]string{}
	total := 0
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[rel] = base64.StdEncoding.EncodeToString(data)
		total += len(data)
		return nil
	})
	return files, total, err
}

func resticSnapshots(path string, rest []string) int {
	tags := []string{}
	ids := []string{}
	for j := 0; j < len(rest); {
		arg := rest[j]
		switch {
		case arg == "--tag" && j+1 < len(rest):
			tags = append(tags, rest[j+1])
			j += 2
		case arg == "--json":
			j++
		case strings.HasPrefix(arg, "-"):
			j++
		default:
			ids = append(ids, arg)
			j++
		}
	}
	state := readStateMap(path, resticDefault)
	out := []any{}
	for _, raw := range sliceValue(state["snapshots"]) {
		snap, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		id := stringValue(snap["id"], "")
		if len(ids) > 0 && !containsArg(ids, id) {
			continue
		}
		if !hasAllTags(snap["tags"], tags) {
			continue
		}
		size := 64
		if value, ok := snap["size"]; ok {
			size = intValue(value, 64)
		}
		out = append(out, map[string]any{
			"id": id, "tags": sliceValue(snap["tags"]), "time": snap["time"], "paths": sliceValue(snap["paths"]),
			"summary": map[string]any{"total_bytes_processed": size},
		})
	}
	return printJSON(out)
}

func hasAllTags(value any, tags []string) bool {
	snapTags := sliceValue(value)
	for _, tag := range tags {
		if !containsString(snapTags, tag) {
			return false
		}
	}
	return true
}

func resticStats(path string, rest []string) int {
	if len(rest) == 0 {
		return 1
	}
	snapID := rest[len(rest)-1]
	size := 64
	state := readStateMap(path, resticDefault)
	for _, raw := range sliceValue(state["snapshots"]) {
		snap, ok := raw.(map[string]any)
		if !ok || stringValue(snap["id"], "") != snapID {
			continue
		}
		if value, ok := snap["size"]; ok {
			size = intValue(value, 64)
		}
	}
	return printJSON(map[string]any{"total_size": size})
}

func resticDump(path string, rest []string) int {
	if envIs("FAKE_FAIL_RESTIC_DUMP", "1") {
		return failLine("dump failed")
	}
	if len(rest) == 0 {
		return 1
	}
	snapID := rest[0]
	state := readStateMap(path, resticDefault)
	for _, raw := range sliceValue(state["snapshots"]) {
		snap, ok := raw.(map[string]any)
		if !ok || stringValue(snap["id"], "") != snapID {
			continue
		}
		if stringValue(snap["kind"], "") == "dir" {
			return failLine("cannot dump directory")
		}
		data, err := base64.StdEncoding.DecodeString(stringValue(snap["content"], ""))
		if err != nil {
			return failf("decode snapshot: %v", err)
		}
		_, _ = os.Stdout.Write(data)
		return 0
	}
	return failLine("snapshot not found")
}

func resticRestore(path string, rest []string) int {
	if envIs("FAKE_FAIL_RESTIC_RESTORE", "1") {
		return failLine("restore failed")
	}
	if len(rest) == 0 {
		return 1
	}
	snapID := rest[0]
	targetDir := ""
	for j := 1; j < len(rest); {
		if rest[j] == "--target" && j+1 < len(rest) {
			targetDir = rest[j+1]
			j += 2
		} else {
			j++
		}
	}
	if targetDir == "" {
		return failLine("missing target")
	}
	targetDir = resolveRestoreTarget(targetDir)
	snap := findSnapshot(path, snapID)
	if snap == nil {
		return failLine("snapshot not found")
	}
	original := "/data"
	paths := sliceValue(snap["paths"])
	if len(paths) > 0 {
		if value, ok := paths[0].(string); ok {
			original = value
		}
	}
	dest := filepath.Join(targetDir, strings.TrimLeft(original, "/"))
	if stringValue(snap["kind"], "") == "dir" {
		return restoreDirectorySnapshot(snap, dest)
	}
	return restoreFileSnapshot(snap, dest)
}

func resolveRestoreTarget(targetDir string) string {
	for _, prefix := range []string{"/dev/fd/3", "/proc/self/fd/3"} {
		if targetDir == prefix {
			if resolved := resolveFD3(); resolved != "" {
				return resolved
			}
			return targetDir
		}
		if strings.HasPrefix(targetDir, prefix+"/") {
			if resolved := resolveFD3(); resolved != "" {
				return filepath.Join(resolved, strings.TrimPrefix(targetDir, prefix+"/"))
			}
			return targetDir
		}
	}
	return targetDir
}

func resolveFD3() string {
	if runtime.GOOS == "linux" {
		if resolved, err := os.Readlink("/proc/self/fd/3"); err == nil && resolved != "" {
			return resolved
		}
		return ""
	}
	buffer := make([]byte, 1024)
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, 3, 0x32, uintptr(unsafe.Pointer(&buffer[0])))
	if errno != 0 {
		return ""
	}
	if end := bytes.IndexByte(buffer, 0); end >= 0 {
		return string(buffer[:end])
	}
	return string(buffer)
}

func findSnapshot(path, snapID string) map[string]any {
	state := readStateMap(path, resticDefault)
	var found map[string]any
	for _, raw := range sliceValue(state["snapshots"]) {
		candidate, ok := raw.(map[string]any)
		if ok && stringValue(candidate["id"], "") == snapID {
			found = candidate
		}
	}
	return found
}

func restoreDirectorySnapshot(snap map[string]any, dest string) int {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return failf("mkdir: %v", err)
	}
	files := mapValue(snap, "files")
	if len(files) == 0 {
		if err := os.WriteFile(filepath.Join(dest, "restored.txt"), []byte("restored"), 0o644); err != nil {
			return failf("write restored file: %v", err)
		}
		return 0
	}
	for rel, encoded := range files {
		full := filepath.Join(dest, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return failf("mkdir: %v", err)
		}
		data, err := base64.StdEncoding.DecodeString(stringValue(encoded, ""))
		if err != nil {
			return failf("decode snapshot file: %v", err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			return failf("write restored file: %v", err)
		}
	}
	return 0
}

func restoreFileSnapshot(snap map[string]any, dest string) int {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return failf("mkdir: %v", err)
	}
	data, err := base64.StdEncoding.DecodeString(stringValue(snap["content"], ""))
	if err != nil {
		return failf("decode snapshot: %v", err)
	}
	if err := os.WriteFile(dest, data, 0o644); err != nil {
		return failf("write restored file: %v", err)
	}
	return 0
}

func resticForget(path string, rest []string) int {
	if envIs("FAKE_FAIL_RESTIC_FORGET", "1") {
		return failLine("forget failed")
	}
	ids := []string{}
	for _, arg := range rest {
		if !strings.HasPrefix(arg, "-") {
			ids = append(ids, arg)
		}
	}
	lock, err := lockStateDir(filepath.Dir(path))
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(path, resticDefault)
	filtered := []any{}
	for _, raw := range sliceValue(state["snapshots"]) {
		snap, ok := raw.(map[string]any)
		if ok && containsArg(ids, stringValue(snap["id"], "")) {
			continue
		}
		filtered = append(filtered, raw)
	}
	state["snapshots"] = filtered
	if err := writeStateFile(path, state); err != nil {
		return failf("save state: %v", err)
	}
	return 0
}
