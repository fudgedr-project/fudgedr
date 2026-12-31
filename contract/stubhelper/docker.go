package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type dockerEnv struct {
	stateDir  string
	statePath string
	machine   string
}

func dockerDefault() map[string]any {
	return map[string]any{
		"containers": map[string]any{}, "volumes": map[string]any{}, "images": []any{}, "next": 1,
	}
}

func runDocker(args []string) int {
	stateDir := stubStateDir()
	machine := envOr("FAKE_MACHINE_NAME", "host-a")
	logLine := `{"machine": ` + pyQuote(machine) + `, "argv": ` + pyList(args) + "}\n"
	if err := appendLogLine(stateDir, "docker.log", logLine); err != nil {
		return failf("docker log: %v", err)
	}
	env := &dockerEnv{stateDir: stateDir, statePath: filepath.Join(stateDir, "docker_state.json"), machine: machine}
	cmd := ""
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "inspect":
		return env.inspect(args)
	case "volume":
		return env.volume(args)
	case "image":
		return env.image(args)
	case "pull":
		return env.pull(args)
	case "ps":
		return env.ps(args)
	case "rm":
		return env.remove(args)
	case "run":
		return env.run(args)
	case "version":
		return env.version(args)
	case "exec":
		return env.exec(args)
	default:
		return unsupportedCommand("docker", cmd)
	}
}

func (d *dockerEnv) inspect(args []string) int {
	if len(args) < 2 {
		return 1
	}
	cid := args[1]
	state := readStateMap(d.statePath, dockerDefault)
	container, ok := mapValue(state, "containers")[cid].(map[string]any)
	if !ok {
		return 1
	}
	running := boolValue(container["running"])
	status := "exited"
	if running {
		status = "running"
	}
	info := map[string]any{
		"Id":   cid,
		"Name": "/" + stringValue(container["name"], ""),
		"Config": map[string]any{
			"Image":  stringValue(container["image"], "postgres:16"),
			"Env":    sliceValue(container["env"]),
			"Labels": nonNilMap(container["labels"]),
		},
		"State":  map[string]any{"Running": running, "Status": status},
		"Mounts": sliceValue(container["mounts"]),
	}
	return printJSON([]any{info})
}

func (d *dockerEnv) volume(args []string) int {
	sub := ""
	if len(args) > 1 {
		sub = args[1]
	}
	switch sub {
	case "inspect":
		return d.volumeInspect(args)
	case "create":
		return d.volumeCreate(args)
	case "ls":
		return d.volumeList(args)
	case "rm":
		return d.volumeRemove(args)
	default:
		return unsupportedCommand("docker", "volume")
	}
}

func (d *dockerEnv) volumeInspect(args []string) int {
	name := args[len(args)-1]
	state := readStateMap(d.statePath, dockerDefault)
	volume, ok := mapValue(state, "volumes")[d.machine+"/"+name].(map[string]any)
	if !ok {
		return 1
	}
	mountpoint, ok := volume["mountpoint"].(string)
	if !ok {
		return 1
	}
	if err := os.MkdirAll(mountpoint, 0o755); err != nil {
		return failf("mkdir mountpoint: %v", err)
	}
	if containsArg(args, "-f") || containsArg(args, "--format") {
		fmt.Println(mountpoint)
		return 0
	}
	return printJSON([]any{map[string]any{
		"Name": name, "Mountpoint": mountpoint, "Labels": nonNilMap(volume["labels"]),
	}})
}

func (d *dockerEnv) volumeCreate(args []string) int {
	labels := map[string]any{}
	name := ""
	for i := 2; i < len(args); {
		if args[i] == "--label" && i+1 < len(args) {
			key, value, _ := strings.Cut(args[i+1], "=")
			labels[key] = value
			i += 2
			continue
		}
		name = args[i]
		i++
	}
	mountpoint := filepath.Join(d.stateDir, "volumes", d.machine, name, "_data")
	if err := os.MkdirAll(mountpoint, 0o755); err != nil {
		return failf("mkdir volume: %v", err)
	}
	lock, err := lockStateDir(d.stateDir)
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(d.statePath, dockerDefault)
	volumes := ensureMap(state, "volumes")
	volumes[d.machine+"/"+name] = map[string]any{"mountpoint": mountpoint, "labels": labels}
	state["volumes"] = volumes
	if err := writeStateFile(d.statePath, state); err != nil {
		return failf("save state: %v", err)
	}
	fmt.Println(name)
	return 0
}

func (d *dockerEnv) volumeList(args []string) int {
	filt := ""
	for i := 2; i < len(args); {
		if args[i] == "--filter" && i+1 < len(args) {
			filt = args[i+1]
			i += 2
		} else {
			i++
		}
	}
	state := readStateMap(d.statePath, dockerDefault)
	volumes := mapValue(state, "volumes")
	keys := []string{}
	for key := range volumes {
		if strings.HasPrefix(key, d.machine+"/") {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		volume, _ := volumes[key].(map[string]any)
		if !volumeMatchesFilter(volume, filt) {
			continue
		}
		parts := strings.SplitN(key, "/", 2)
		if len(parts) == 2 {
			fmt.Println(parts[1])
		}
	}
	return 0
}

func volumeMatchesFilter(volume map[string]any, filt string) bool {
	if filt == "" || !strings.HasPrefix(filt, "label=") {
		return true
	}
	key, value, _ := strings.Cut(filt[len("label="):], "=")
	labels := nonNilMap(volume["labels"])
	actual, ok := labels[key]
	if !ok {
		return false
	}
	return value == "" || stringValue(actual, "") == value
}

func (d *dockerEnv) volumeRemove(args []string) int {
	name := args[len(args)-1]
	lock, err := lockStateDir(d.stateDir)
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(d.statePath, dockerDefault)
	volumes := ensureMap(state, "volumes")
	delete(volumes, d.machine+"/"+name)
	state["volumes"] = volumes
	if err := writeStateFile(d.statePath, state); err != nil {
		return failf("save state: %v", err)
	}
	return 0
}

func (d *dockerEnv) image(args []string) int {
	sub := ""
	if len(args) > 1 {
		sub = args[1]
	}
	image := args[len(args)-1]
	if sub != "inspect" {
		return 0
	}
	state := readStateMap(d.statePath, dockerDefault)
	if containsString(sliceValue(state["images"]), image) {
		return 0
	}
	return 1
}

func (d *dockerEnv) pull(args []string) int {
	image := args[len(args)-1]
	lock, err := lockStateDir(d.stateDir)
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(d.statePath, dockerDefault)
	images := ensureSlice(state, "images")
	if containsString(images, image) {
		return 0
	}
	images = append(images, image)
	state["images"] = images
	if err := writeStateFile(d.statePath, state); err != nil {
		return failf("save state: %v", err)
	}
	return 0
}

func (d *dockerEnv) ps(args []string) int {
	filt := ""
	for i := 1; i < len(args); {
		if args[i] == "--filter" && i+1 < len(args) {
			filt = args[i+1]
			i += 2
		} else {
			i++
		}
	}
	state := readStateMap(d.statePath, dockerDefault)
	containers := mapValue(state, "containers")
	ids := make([]string, 0, len(containers))
	for cid := range containers {
		ids = append(ids, cid)
	}
	sort.Strings(ids)
	for _, cid := range ids {
		container, _ := containers[cid].(map[string]any)
		if containerMatchesFilter(container, filt) {
			fmt.Println(cid)
		}
	}
	return 0
}

func containerMatchesFilter(container map[string]any, filt string) bool {
	if filt == "" {
		return true
	}
	if strings.HasPrefix(filt, "label=") {
		key, value, _ := strings.Cut(filt[len("label="):], "=")
		labels := nonNilMap(container["labels"])
		actual, ok := labels[key]
		if !ok || (value != "" && stringValue(actual, "") != value) {
			return false
		}
	}
	if strings.HasPrefix(filt, "status=running") {
		return boolValue(container["running"])
	}
	return true
}

func (d *dockerEnv) remove(args []string) int {
	cid := args[len(args)-1]
	lock, err := lockStateDir(d.stateDir)
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(d.statePath, dockerDefault)
	containers := ensureMap(state, "containers")
	delete(containers, cid)
	state["containers"] = containers
	if err := writeStateFile(d.statePath, state); err != nil {
		return failf("save state: %v", err)
	}
	return 0
}

func (d *dockerEnv) run(args []string) int {
	if containsArg(args, "--rm") && !containsArg(args, "-d") {
		if containsArg(args, "pg_restore") && containsArg(args, "--list") {
			if envIs("FAKE_PG_RESTORE_LIST_EARLY", "1") {
				buffer := make([]byte, 1)
				_, _ = os.Stdin.Read(buffer)
				return 0
			}
			data, _ := io.ReadAll(os.Stdin)
			if len(data) > 0 {
				return 0
			}
			return 1
		}
		_, _ = io.ReadAll(os.Stdin)
		return 0
	}
	if !containsArg(args, "-d") {
		return 0
	}
	spec := parseDockerRun(args)
	lock, err := lockStateDir(d.stateDir)
	if err != nil {
		return failf("lock: %v", err)
	}
	defer lock.unlock()
	state := readStateMap(d.statePath, dockerDefault)
	next := intValue(state["next"], 1)
	cid := fmt.Sprintf("drill-ctr-%d", next)
	state["next"] = next + 1
	containerName := spec.name
	if containerName == "" {
		containerName = cid
	}
	containerImage := spec.image
	if containerImage == "" {
		containerImage = "postgres:16"
	}
	containers := ensureMap(state, "containers")
	containers[cid] = map[string]any{
		"name": containerName, "image": containerImage, "running": true,
		"labels": spec.labels, "env": spec.env, "mounts": spec.mounts,
		"user": spec.user, "entrypoint": spec.entrypoint,
	}
	state["containers"] = containers
	if err := writeStateFile(d.statePath, state); err != nil {
		return failf("save state: %v", err)
	}
	fmt.Println(cid)
	return 0
}

type dockerRunSpec struct {
	name       string
	labels     map[string]any
	env        []any
	mounts     []any
	image      string
	user       string
	entrypoint string
}

func parseDockerRun(args []string) dockerRunSpec {
	spec := dockerRunSpec{labels: map[string]any{}, env: []any{}, mounts: []any{}}
	for i := 1; i < len(args); {
		arg := args[i]
		if arg == "--" {
			i++
			if i < len(args) {
				spec.image = args[i]
			}
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			spec.image = arg
			break
		}
		if value, hasValue := dockerRunFlagValue(arg); hasValue {
			applyDockerRunFlag(&spec, arg, value)
			i++
			continue
		}
		switch arg {
		case "-d", "--rm", "-i", "-t", "--init", "--read-only":
			i++
		default:
			if next := dockerRunFlagWithNext(arg); next && i+1 < len(args) {
				applyDockerRunFlag(&spec, arg, args[i+1])
				i += 2
				continue
			}
			i++
		}
	}
	return spec
}

func dockerRunFlagValue(arg string) (string, bool) {
	if !strings.Contains(arg, "=") {
		return "", false
	}
	_, value, _ := strings.Cut(arg, "=")
	return value, true
}

func dockerRunFlagWithNext(arg string) bool {
	switch arg {
	case "--name", "--label", "-e", "--env", "--entrypoint", "--user", "-u", "-v", "--volume", "--mount", "-p", "--publish", "--network", "--workdir", "-w", "--hostname", "-h", "--platform":
		return true
	default:
		return false
	}
}

func applyDockerRunFlag(spec *dockerRunSpec, arg, value string) {
	name := arg
	if strings.Contains(arg, "=") {
		name, _, _ = strings.Cut(arg, "=")
	}
	switch name {
	case "--name":
		spec.name = value
	case "--label":
		key, labelValue, _ := strings.Cut(value, "=")
		spec.labels[key] = labelValue
	case "-e", "--env":
		spec.env = append(spec.env, value)
	case "--entrypoint":
		spec.entrypoint = value
	case "--user", "-u":
		spec.user = value
	case "-v", "--volume":
		if mount, ok := parseDockerVolumeSpec(value); ok {
			spec.mounts = append(spec.mounts, mount)
		}
	case "--mount":
		if mount, ok := parseDockerMountSpec(value); ok {
			spec.mounts = append(spec.mounts, mount)
		}
	}
}

func parseDockerMountSpec(value string) (map[string]any, bool) {
	fields := map[string]string{}
	for _, part := range strings.Split(value, ",") {
		key, fieldValue, ok := strings.Cut(part, "=")
		if !ok || key == "" || fieldValue == "" {
			return nil, false
		}
		fields[key] = fieldValue
	}
	mountType := fields["type"]
	source := fields["source"]
	destination := fields["target"]
	if destination == "" {
		destination = fields["destination"]
	}
	if mountType == "" || source == "" || destination == "" {
		return nil, false
	}
	mount := map[string]any{"Type": mountType, "Source": source, "Destination": destination}
	if mountType == "volume" {
		mount["Name"] = source
	}
	return mount, true
}

func parseDockerVolumeSpec(value string) (map[string]any, bool) {
	parts := strings.Split(value, ":")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return nil, false
	}
	source, destination := parts[0], parts[1]
	mountType := "volume"
	if strings.HasPrefix(source, "/") || strings.HasPrefix(source, ".") {
		mountType = "bind"
	}
	mount := map[string]any{"Type": mountType, "Destination": destination}
	if mountType == "volume" {
		mount["Name"] = source
		mount["Source"] = source
	} else {
		mount["Source"] = source
	}
	return mount, true
}

func (d *dockerEnv) version(args []string) int {
	if containsArg(strings.Split(os.Getenv("FAKE_NO_DOCKER"), ","), d.machine) {
		if _, err := os.Stat(filepath.Join(d.stateDir, "docker-installed-"+d.machine)); err != nil {
			fmt.Fprintln(os.Stderr, "docker: command not found")
			return 127
		}
	}
	if containsArg(strings.Split(os.Getenv("FAKE_DOCKER_DAEMON_FAIL"), ","), d.machine) {
		return failLine("Cannot connect to the Docker daemon")
	}
	version := envOr("FAKE_DOCKER_VERSION", "29.10.1")
	if containsArg(args, "--format") {
		fmt.Println(version)
		return 0
	}
	fmt.Println("Client: Docker Engine\nServer: " + version)
	return 0
}

func (d *dockerEnv) exec(args []string) int {
	i := 1
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		i++
	}
	if i >= len(args) {
		return 1
	}
	cid := args[i]
	argv := args[i+1:]
	state := readStateMap(d.statePath, dockerDefault)
	_, ok := mapValue(state, "containers")[cid]
	if !ok && !strings.HasPrefix(cid, "drill-ctr-") {
		return 1
	}
	if len(argv) == 0 {
		return 0
	}
	first := argv[0]
	if first == "sh" {
		if len(argv) >= 3 {
			return dockerExecSh(cid, argv[2], argv[3:])
		}
		return 0
	}
	return dockerExecDirect(cid, argv)
}

func dockerExecDirect(cid string, argv []string) int {
	first := argv[0]
	switch first {
	case "pg_dump":
		return dockerExecPgDump(argv)
	case "pg_dumpall":
		fmt.Print(stubGlobalsSQL())
		return 0
	case "psql":
		return dockerExecPsql(argv)
	case "pg_restore":
		if containsArg(argv, "--list") {
			_, _ = io.ReadAll(os.Stdin)
			return 0
		}
		return dockerExecPgRestoreDirect()
	case "mysql":
		return dockerExecMysql(argv)
	case "sqlite3":
		return dockerExecSQLite(argv)
	case "stat":
		return dockerExecStat(argv)
	case "chown", "chmod":
		return 0
	case "pg_isready", "createdb", "mysqladmin":
		return 0
	default:
		return 0
	}
}

func dockerExecStat(argv []string) int {
	fmt.Println("0 0 644")
	return 0
}

func dockerExecSQLite(argv []string) int {
	joined := strings.Join(argv, " ")
	switch {
	case strings.Contains(joined, "--version"):
		fmt.Println("3.45.1 2024-01-01 00:00:00 (stub)")
		return 0
	case strings.Contains(joined, "sqlite_master"):
		fmt.Println("T|7573657273")
		fmt.Println("C|7573657273|5")
		fmt.Println("O|view|7631")
		return 0
	case strings.Contains(joined, "sqlite_version"):
		fmt.Println("3.45.1")
		return 0
	case strings.Contains(joined, "PRAGMA wal_checkpoint"):
		fmt.Println("0|-1|-1")
		return 0
	case strings.Contains(joined, ".backup"):
		return 0
	case strings.Contains(joined, ".restore"):
		return 0
	case strings.Contains(joined, "PRAGMA integrity_check"):
		fmt.Println("ok")
		return 0
	case strings.Contains(joined, "SELECT 1"):
		fmt.Println("1")
		return 0
	case strings.Contains(joined, "SELECT 'C|'") || (strings.Contains(joined, "count(*)") && strings.Contains(joined, "main.")):
		fmt.Println("C|7573657273|5")
		return 0
	default:
		return 0
	}
}

func dockerExecSh(cid, script string, extra []string) int {
	if isPsqlInteractive(script) {
		return emitPsqlInteractive()
	}
	if isMysqlInteractive(script) {
		return emitMysqlInteractive()
	}
	if strings.Contains(script, "pg_dumpall") {
		fmt.Print(stubGlobalsSQL())
		return 0
	}
	if strings.Contains(script, "pg_dump") {
		return dockerPgDumpScript()
	}
	if strings.Contains(script, "mysqldump") {
		return dockerMysqlDumpScript()
	}
	if strings.Contains(script, "pg_restore") {
		if strings.Contains(script, "--list") {
			_, _ = io.ReadAll(os.Stdin)
			return 0
		}
		return dockerPgRestoreScript(cid)
	}
	if strings.Contains(script, "psql") {
		return dockerPsqlScript(script, extra)
	}
	if strings.Contains(script, "mysql") {
		return dockerMysqlScript(cid, script)
	}
	if handled, code := dockerExecSQLiteSh(script); handled {
		return code
	}
	return 0
}

func dockerExecSQLiteSh(script string) (bool, int) {
	switch {
	case isSQLiteShellScript(script):
		return true, dockerExecSQLite([]string{script})
	case strings.Contains(script, "cat >"):
		_, _ = io.ReadAll(os.Stdin)
		if envIs("FAKE_FAIL_RESTORE", "1") {
			return true, failLine("restore failed")
		}
		return true, 0
	case strings.Contains(script, "cat "):
		fmt.Print("SQLITE-CANARY")
		return true, 0
	case strings.Contains(script, "wc -c"):
		fmt.Println("12")
		return true, 0
	case strings.Contains(script, "test ! -e"), strings.Contains(script, "test ! -L"), strings.Contains(script, "test -d"):
		return true, 0
	case strings.Contains(script, "test -L"):
		return true, 1
	case strings.Contains(script, "test -e"), strings.Contains(script, "test -f"):
		return true, 0
	case strings.Contains(script, "mv "), strings.Contains(script, "rm "):
		return true, 0
	}
	return false, 0
}

func isSQLiteShellScript(script string) bool {
	if strings.Contains(script, "sqlite_master") {
		return true
	}
	fields := strings.FieldsFunc(script, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', ';', '|', '&', '(', ')', '<', '>':
			return true
		}
		return false
	})
	for _, field := range fields {
		trimmed := strings.Trim(field, `'"`)
		if trimmed == "sqlite3" || strings.HasSuffix(trimmed, "/sqlite3") {
			return true
		}
	}
	return false
}

func isPsqlInteractive(script string) bool {
	return strings.Contains(script, "psql") && strings.Contains(script, "-At") &&
		strings.Contains(script, "-q") && !strings.Contains(script, "-c ")
}

func isMysqlInteractive(script string) bool {
	return strings.Contains(script, "mysql") && strings.Contains(script, "--raw") &&
		!strings.Contains(script, "-e ") && !strings.Contains(script, "mysqldump")
}

func dockerPgDumpScript() int {
	if envIs("FAKE_FAIL_DUMP", "1") {
		return failf("dump failed %s", os.Getenv("FAKE_LEAK_SECRET"))
	}
	if envIs("FAKE_FAIL_DUMP_MID", "1") {
		fmt.Print("PARTIAL")
		return 1
	}
	fmt.Print("PGDUMP-CANARY")
	return 0
}

func dockerMysqlDumpScript() int {
	if envIs("FAKE_FAIL_DUMP", "1") {
		return failLine("dump failed")
	}
	if envIs("FAKE_FAIL_DUMP_MID", "1") {
		fmt.Print("PARTIAL")
		return 1
	}
	fmt.Print("MYSQLDUMP-CANARY")
	return 0
}

func dockerPgRestoreScript(cid string) int {
	_, _ = io.ReadAll(os.Stdin)
	if envIs("FAKE_FAIL_RESTORE", "1") {
		return failLine("restore failed")
	}
	if envIs("FAKE_FAIL_RESTORE_STREAM", "1") && strings.HasPrefix(cid, "drill-ctr-") {
		return failLine("offline restore failed")
	}
	if envIs("FAKE_FAIL_OFFLINE_RESTORE", "1") && strings.HasPrefix(cid, "drill-ctr-") {
		return failLine("offline restore failed")
	}
	return 0
}

func dockerPsqlScript(script string, extra []string) int {
	if strings.Contains(script, "SHOW server_version") {
		fmt.Println("16.1")
		return 0
	}
	if strings.Contains(script, "pg_database") && len(extra) < 5 {
		fmt.Println("0")
		return 0
	}
	if strings.Contains(script, "-c ") || strings.Contains(script, " -c ") {
		sql := script
		if len(extra) > 0 {
			sql = extra[len(extra)-1]
		}
		if envIs("FAKE_FAIL_POST_SWAP_VERIFY", "1") && len(extra) >= 4 && extra[2] == "nextcloud" && strings.Contains(sql, "SELECT 1") {
			return failLine("post-swap verify failed")
		}
		out, fail := queryPsql(sql)
		if fail != "" {
			return failLine(fail)
		}
		if out != "" {
			fmt.Println(out)
		}
		return 0
	}
	data, _ := io.ReadAll(os.Stdin)
	_ = appendLogLine(stubStateDir(), "psql-stdin.log", string(data))
	if envIs("FAKE_FAIL_GLOBALS", "1") && strings.Contains(string(data), "GLOBALS-SQL") {
		return failLine("globals restore failed")
	}
	return 0
}

func stubGlobalsSQL() string {
	return "-- GLOBALS-SQL\nCREATE ROLE postgres;\nGRANT postgres TO postgres;\n"
}

func dockerMysqlScript(cid, script string) int {
	if strings.Contains(script, "-e ") {
		return dockerMysqlExecSQL(script)
	}
	_, _ = io.ReadAll(os.Stdin)
	if envIs("FAKE_FAIL_RESTORE", "1") || envIs("FAKE_FAIL_MYSQL_RESTORE", "1") {
		return failLine("restore failed")
	}
	if envIs("FAKE_FAIL_OFFLINE_RESTORE", "1") && strings.HasPrefix(cid, "drill-ctr-") {
		return failLine("offline restore failed")
	}
	return 0
}

func dockerMysqlExecSQL(sql string) int {
	applyDatabaseSQL("mysql", sql)
	if handled, code := mysqlExecSimple(sql); handled {
		return code
	}
	if handled, code := mysqlExecSchema(sql); handled {
		return code
	}
	if handled, code := mysqlExecObjects(sql); handled {
		return code
	}
	if handled, code := mysqlExecCounts(sql); handled {
		return code
	}
	return 0
}

func mysqlExecSimple(sql string) (bool, int) {
	if strings.Contains(sql, "@@GLOBAL.read_only") || strings.Contains(sql, "@@global.read_only") {
		fmt.Println("0")
		return true, 0
	}
	if strings.Contains(strings.ToUpper(sql), "SET GLOBAL READ_ONLY") {
		return true, 0
	}
	if strings.Contains(sql, "SELECT VERSION()") {
		out, fail := queryMysql("SELECT VERSION()")
		if fail != "" {
			return true, failLine(fail)
		}
		fmt.Println(out)
		return true, 0
	}
	if strings.Contains(sql, "character_set_database") {
		fmt.Println(envOr("FAKE_MYSQL_CHARSET", "utf8mb4"))
		return true, 0
	}
	if strings.Contains(sql, "collation_database") {
		fmt.Println(envOr("FAKE_MYSQL_COLLATION", "utf8mb4_0900_ai_ci"))
		return true, 0
	}
	if strings.Contains(sql, "SHOW CREATE") {
		return true, mysqlShowCreate(sql)
	}
	return false, 0
}

func mysqlShowCreate(sql string) int {
	kind := "View"
	switch {
	case strings.Contains(sql, "SHOW CREATE PROCEDURE"):
		kind = "Procedure"
	case strings.Contains(sql, "SHOW CREATE FUNCTION"):
		kind = "Function"
	case strings.Contains(sql, "SHOW CREATE EVENT"):
		kind = "Event"
	case strings.Contains(sql, "SHOW CREATE TRIGGER"):
		kind = "Trigger"
	}
	fmt.Printf("<resultset><row><field name=\"Create %s\">CREATE %s fixture</field></row></resultset>\n", kind, kind)
	return 0
}

func mysqlExecSchema(sql string) (bool, int) {
	if strings.Contains(sql, "information_schema.tables") {
		if strings.Contains(sql, "JSON_OBJECT") && strings.Contains(sql, "'table'") {
			database := mysqlLiteralFrom(sql, "table_schema")
			if database == "nextcloud" && !strings.Contains(sql, "'nextcloud'") {
				database = mysqlLiteralFrom(sql, "schema")
			}
			fmt.Println(jsonLine(map[string]any{"schema": database, "table": "users"}))
			return true, 0
		}
		if strings.Contains(sql, "HEX(table_name)") {
			fmt.Println("7573657273")
			return true, 0
		}
		if strings.Contains(sql, "BASE TABLE") || strings.Contains(sql, "SELECT table_name") {
			fmt.Println("users")
			return true, 0
		}
		if strings.Contains(sql, "data_length") {
			fmt.Println("1024")
			return true, 0
		}
	}
	if strings.Contains(sql, "information_schema.SCHEMATA") {
		if strings.Contains(sql, "COUNT(*)") {
			fmt.Println(stubDatabaseExists("mysql", sql, "SCHEMA_NAME"))
			return true, 0
		}
		fmt.Printf("%s\t%s\n", envOr("FAKE_MYSQL_CHARSET", "utf8mb4"), envOr("FAKE_MYSQL_COLLATION", "utf8mb4_0900_ai_ci"))
		return true, 0
	}
	return false, 0
}

type mysqlObjectSpec struct {
	table    string
	markers  []string
	legacy   string
	hexView  bool
	jsonKind string
	jsonName string
}

func mysqlExecObjects(sql string) (bool, int) {
	specs := []mysqlObjectSpec{
		{table: "information_schema.views", markers: []string{"SELECT table_name", "HEX(table_name)", "JSON_OBJECT"}, legacy: "v1", hexView: true, jsonKind: "kind", jsonName: "view"},
		{table: "information_schema.routines", markers: []string{"SELECT CONCAT", "JSON_OBJECT"}, legacy: "PROCEDURE:p1", jsonKind: "routine_kind", jsonName: "PROCEDURE"},
		{table: "information_schema.events", markers: []string{"SELECT event_name", "JSON_OBJECT"}, legacy: "e1", jsonKind: "kind", jsonName: "event"},
		{table: "information_schema.triggers", markers: []string{"SELECT trigger_name", "JSON_OBJECT"}, legacy: "t1", jsonKind: "kind", jsonName: "trigger"},
	}
	for _, spec := range specs {
		if !strings.Contains(sql, spec.table) || !hasAny(sql, spec.markers...) {
			continue
		}
		mysqlEmitObject(sql, spec)
		return true, 0
	}
	return false, 0
}

func mysqlEmitObject(sql string, spec mysqlObjectSpec) {
	if !envIs("FAKE_MYSQL_OBJECTS", "1") {
		return
	}
	if strings.Contains(sql, "JSON_OBJECT") {
		name := "v1"
		switch spec.table {
		case "information_schema.routines":
			name = "p1"
		case "information_schema.events":
			name = "e1"
		case "information_schema.triggers":
			name = "t1"
		}
		fmt.Println(jsonLine(map[string]any{spec.jsonKind: spec.jsonName, "name": name}))
		return
	}
	if spec.hexView && strings.Contains(sql, "HEX(table_name)") {
		fmt.Println("7631")
		return
	}
	fmt.Println(spec.legacy)
}

func mysqlExecCounts(sql string) (bool, int) {
	if strings.Contains(sql, "JSON_OBJECT") && strings.Contains(sql, "COUNT(*)") {
		database := mysqlLiteralFrom(sql, "schema")
		table := mysqlLiteralFrom(sql, "table")
		if table == "nextcloud" {
			table = "users"
		}
		fmt.Println(jsonLine(map[string]any{"schema": database, "table": table, "count": 5}))
		return true, 0
	}
	if strings.Contains(sql, "COUNT(*)") && !strings.Contains(sql, "SELECT COUNT(*)") {
		fmt.Println("users\t5")
		return true, 0
	}
	if strings.Contains(sql, "SELECT COUNT(*)") {
		return true, mysqlQueryLine("SELECT COUNT(*)")
	}
	if strings.Contains(sql, "SELECT 1") {
		if envIs("FAKE_FAIL_POST_SWAP_VERIFY", "1") && strings.Contains(sql, "'nextcloud'") {
			return true, failLine("post-swap verify failed")
		}
		return true, mysqlQueryLine("SELECT 1")
	}
	if hasAny(sql, "CREATE DATABASE", "DROP DATABASE", "RENAME TABLE", "DROP VIEW", "CREATE ", "DROP ") {
		if strings.Contains(sql, "RENAME TABLE") && envIs("FAKE_FAIL_SWAP", "1") {
			return true, failLine("swap failed")
		}
		return true, 0
	}
	if strings.Contains(sql, "SELECT VERSION()") {
		fmt.Println("8.0.36")
		return true, 0
	}
	return false, 0
}

func mysqlQueryLine(sql string) int {
	out, fail := queryMysql(sql)
	if fail != "" {
		return failLine(fail)
	}
	fmt.Println(out)
	return 0
}

func queryPsql(sql string) (string, string) {
	applyDatabaseSQL("postgres", sql)
	switch {
	case strings.Contains(sql, "SHOW server_version"):
		return "16.1", ""
	case strings.Contains(sql, "UNION ALL") && strings.Contains(sql, "count(*)"):
		return "public.users|5\npublic.posts|5", ""
	case strings.Contains(sql, "SELECT rolname FROM pg_roles"):
		return "postgres", ""
	case strings.Contains(sql, "FROM pg_database WHERE datname"):
		return stubDatabaseExists("postgres", sql, "datname"), ""
	case strings.Contains(sql, "schemaname || '.' || tablename"):
		return "public.users\npublic.posts", ""
	case strings.Contains(sql, "SELECT 'view:'"):
		return "", ""
	case strings.Contains(sql, "pg_database_size"):
		return "1024", ""
	case strings.Contains(sql, "pg_stat_activity"):
		return "0", ""
	case strings.Contains(sql, "SELECT count(*)"):
		if envIs("FAKE_FAIL_VERIFY", "1") {
			return "", "verify failed"
		}
		return "5", ""
	case strings.Contains(sql, "SELECT 1"):
		if envIs("FAKE_FAIL_VERIFY", "1") {
			return "", "verify failed"
		}
		return "1", ""
	case strings.Contains(sql, "ALTER DATABASE") && strings.Contains(sql, "RENAME TO"):
		if envIs("FAKE_FAIL_SWAP", "1") {
			return "", "swap failed"
		}
		return "", ""
	default:
		return "", ""
	}
}

func queryMysql(sql string) (string, string) {
	applyDatabaseSQL("mysql", sql)
	switch {
	case strings.Contains(sql, "@@GLOBAL.read_only") || strings.Contains(sql, "@@global.read_only"):
		return "0", ""
	case strings.Contains(strings.ToUpper(sql), "SET GLOBAL READ_ONLY"):
		return "", ""
	case strings.Contains(sql, "SELECT VERSION()"):
		return envOr("FAKE_MYSQL_VERSION", "8.0.36"), ""
	case strings.Contains(sql, "character_set_database"):
		return "utf8mb4", ""
	case strings.Contains(sql, "collation_database"):
		return "utf8mb4_0900_ai_ci", ""
	case strings.Contains(sql, "SELECT HEX(table_name) FROM information_schema.tables"):
		return "7573657273", ""
	case strings.Contains(sql, "SELECT HEX(table_name) FROM information_schema.views"):
		if envIs("FAKE_MYSQL_OBJECTS", "1") {
			return "7631", ""
		}
		return "", ""
	case strings.Contains(sql, "JSON_OBJECT('routine_kind'"):
		if envIs("FAKE_MYSQL_OBJECTS", "1") {
			return jsonLine(map[string]any{"routine_kind": "PROCEDURE", "name": "p1"}), ""
		}
		return "", ""
	case strings.Contains(sql, "information_schema.PROCESSLIST") || strings.Contains(sql, "metadata_locks") || strings.Contains(sql, "innodb_trx"):
		return "", ""
	case strings.Contains(sql, "FROM information_schema.tables") && strings.Contains(sql, "BASE TABLE"):
		return "users", ""
	case strings.Contains(sql, "SELECT table_name FROM information_schema.tables"):
		return "users", ""
	case strings.Contains(sql, "SCHEMA_NAME") && strings.Contains(sql, "SCHEMATA"):
		return stubDatabaseExists("mysql", sql, "SCHEMA_NAME"), ""
	case strings.Contains(sql, "SELECT COUNT(*)"):
		if envIs("FAKE_FAIL_VERIFY", "1") {
			return "", "verify failed"
		}
		return "5", ""
	case hasAny(sql, "information_schema.views", "information_schema.routines", "information_schema.triggers", "information_schema.events"):
		return "", ""
	case strings.Contains(sql, "data_length + index_length"):
		return "1024", ""
	case strings.Contains(sql, "SELECT 1"):
		if envIs("FAKE_FAIL_VERIFY", "1") {
			return "", "verify failed"
		}
		return "1", ""
	case strings.Contains(sql, "RENAME TABLE"):
		if envIs("FAKE_FAIL_SWAP", "1") {
			return "", "swap failed"
		}
		return "", ""
	default:
		return "", ""
	}
}

func dockerExecPgDump(argv []string) int {
	if containsArg(argv, "--version") {
		fmt.Println("pg_dump (PostgreSQL) 16.1")
		return 0
	}
	if envIs("FAKE_FAIL_DUMP", "1") {
		return failLine("dump failed")
	}
	fmt.Print("PGDUMP-CANARY")
	return 0
}

func dockerExecPsql(argv []string) int {
	joined := strings.Join(argv, " ")
	sql := joined
	if len(argv) > 0 {
		sql = argv[len(argv)-1]
	}
	if strings.Contains(joined, "SHOW server_version") {
		sql = "SHOW server_version"
	}
	applyDatabaseSQL("postgres", sql)
	if strings.Contains(joined, "CREATE DATABASE") {
		return 0
	}
	if !strings.Contains(sql, "SELECT") && !strings.Contains(sql, "ALTER") {
		sql = joined
	}
	out, fail := queryPsql(sql)
	if fail != "" {
		return failLine(fail)
	}
	if out != "" {
		fmt.Println(out)
	}
	return 0
}

func dockerExecPgRestoreDirect() int {
	_, _ = io.ReadAll(os.Stdin)
	if envIs("FAKE_FAIL_RESTORE", "1") {
		return failLine("restore failed")
	}
	return 0
}

func dockerExecMysql(argv []string) int {
	out, fail := queryMysql(strings.Join(argv, " "))
	if fail != "" {
		return failLine(fail)
	}
	if out != "" {
		fmt.Println(out)
	}
	return 0
}

func emitPsqlInteractive() int {
	reader := bufio.NewReader(os.Stdin)
	for {
		raw, err := reader.ReadString('\n')
		if len(raw) == 0 && err != nil {
			break
		}
		line := strings.TrimRight(raw, "\r\n")
		if envIs("FAKE_FAIL_GLOBALS", "1") && strings.Contains(line, "GLOBALS-SQL") {
			return failLine("globals restore failed")
		}
		out, fail := psqlInteractiveLine(line)
		if fail != "" {
			return failLine(fail)
		}
		if out != "" {
			fmt.Print(out)
		}
		if err != nil {
			break
		}
	}
	return 0
}

func psqlInteractiveLine(line string) (string, string) {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(line, "SELECT 'FUDGE_SENTINEL_END';"):
		return "FUDGE_SENTINEL_END\n", ""
	case strings.Contains(line, "SELECT pg_export_snapshot();"):
		return "00000001-00000001-1\n", ""
	case strings.Contains(line, "FROM pg_tables") || strings.Contains(lower, "relkind in ('r','p')"):
		return "{\"schema\":\"public\",\"table\":\"users\"}\n{\"schema\":\"public\",\"table\":\"posts\"}\n", ""
	case strings.Contains(lower, "union all") && strings.Contains(lower, "count(*)"):
		if envIs("FAKE_FAIL_VERIFY", "1") {
			return "", "verify failed"
		}
		return "{\"schema\":\"public\",\"table\":\"users\",\"count\":5}\n{\"schema\":\"public\",\"table\":\"posts\",\"count\":5}\n", ""
	case strings.Contains(lower, "from pg_database where datname"):
		return stubDatabaseExists("postgres", line, "datname") + "\n", ""
	case strings.Contains(lower, "from pg_views") || strings.Contains(lower, "c.relkind = 'v'"):
		if envIs("FAKE_PG_OBJECTS", "1") {
			return "{\"kind\":\"view\",\"schema\":\"public\",\"name\":\"v1\"}\n", ""
		}
		return "", ""
	case strings.Contains(lower, "from pg_proc") || strings.Contains(lower, "from pg_trigger") || strings.Contains(lower, "c.relkind = 'm'") || strings.Contains(lower, "from pg_extension"):
		return "", ""
	case strings.Contains(lower, "select count(*)") || strings.Contains(lower, "select 1"):
		if envIs("FAKE_FAIL_VERIFY", "1") {
			return "", "verify failed"
		}
		return "1\n", ""
	case strings.Contains(lower, "alter database") && strings.Contains(lower, "rename to"):
		if envIs("FAKE_FAIL_SWAP", "1") {
			return "", "swap failed"
		}
		return "", ""
	default:
		return "", ""
	}
}

func emitMysqlInteractive() int {
	reader := bufio.NewReader(os.Stdin)
	for {
		raw, err := reader.ReadString('\n')
		if len(raw) == 0 && err != nil {
			break
		}
		line := strings.TrimRight(raw, "\r\n")
		out, fail := mysqlInteractiveLine(line)
		if fail != "" {
			return failLine(fail)
		}
		if out != "" {
			fmt.Print(out)
		}
		if err != nil {
			break
		}
	}
	return 0
}

func mysqlInteractiveLine(line string) (string, string) {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(line, "SELECT 'FUDGE_SENTINEL_END';"):
		return "FUDGE_SENTINEL_END\n", ""
	case strings.Contains(lower, "information_schema.tables") && strings.Contains(lower, "base table"):
		database := mysqlLiteralFrom(line, "table_schema")
		return jsonLine(map[string]any{"schema": database, "table": "users"}), ""
	case strings.Contains(lower, "json_object") && strings.Contains(lower, "count(*)"):
		if envIs("FAKE_FAIL_VERIFY", "1") {
			return "", "verify failed"
		}
		database := mysqlLiteralFrom(line, "schema")
		return jsonLine(map[string]any{"schema": database, "table": "users", "count": 5}), ""
	case strings.Contains(lower, "information_schema.views"):
		if envIs("FAKE_MYSQL_OBJECTS", "1") {
			return "{\"kind\":\"view\",\"name\":\"v1\"}\n", ""
		}
		return "", ""
	case strings.Contains(lower, "information_schema.routines"):
		if envIs("FAKE_MYSQL_OBJECTS", "1") {
			return "{\"kind\":\"routine\",\"routine_kind\":\"PROCEDURE\",\"name\":\"p1\"}\n", ""
		}
		return "", ""
	case strings.Contains(lower, "information_schema.triggers"):
		if envIs("FAKE_MYSQL_OBJECTS", "1") {
			return "{\"kind\":\"trigger\",\"name\":\"t1\"}\n", ""
		}
		return "", ""
	case strings.Contains(lower, "information_schema.events"):
		if envIs("FAKE_MYSQL_OBJECTS", "1") {
			return "{\"kind\":\"event\",\"name\":\"e1\"}\n", ""
		}
		return "", ""
	default:
		return "", ""
	}
}

func stubDatabaseExists(engine, sql, key string) string {
	sql = strings.ReplaceAll(sql, `'"'"'`, `'`)
	name := "nextcloud"
	if parsed, ok := sqlLiteralAfterEquals(sql, key, engine == "mysql"); ok && parsed != "" {
		name = parsed
	}
	if databaseTracked(engine, name) {
		return "1"
	}
	if containsArg(strings.Split(os.Getenv("FAKE_EXISTING_DATABASES"), ","), name) {
		return "1"
	}
	if name == "nextcloud" {
		return "1"
	}
	if strings.HasPrefix(name, "fudge_") && envIs("FAKE_PREEXISTING_DB", "1") {
		return "1"
	}
	return "0"
}

var (
	createDatabaseSQLPattern = regexp.MustCompile(`(?i)CREATE\s+DATABASE(?:\s+IF\s+NOT\s+EXISTS)?\s+([^\s;]+)`)
	dropDatabaseSQLPattern   = regexp.MustCompile(`(?i)DROP\s+DATABASE(?:\s+IF\s+EXISTS)?\s+([^\s;]+)`)
	alterDatabaseSQLPattern  = regexp.MustCompile(`(?i)ALTER\s+DATABASE\s+([^\s;]+)\s+RENAME\s+TO\s+([^\s;]+)`)
)

func cleanSQLIdentifier(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, "`\"'")
	trimmed = strings.ReplaceAll(trimmed, "``", "`")
	trimmed = strings.ReplaceAll(trimmed, `""`, `"`)
	return trimmed
}

func databaseStatePath() string {
	return filepath.Join(stubStateDir(), "databases.json")
}

func loadDatabaseState() map[string]map[string]bool {
	state := map[string]map[string]bool{}
	data, err := os.ReadFile(databaseStatePath())
	if err == nil {
		_ = json.Unmarshal(data, &state)
	}
	for _, engine := range []string{"postgres", "mysql"} {
		if state[engine] == nil {
			state[engine] = map[string]bool{}
		}
	}
	return state
}

func databaseTracked(engine, name string) bool {
	lock, err := lockStateDir(stubStateDir())
	if err != nil {
		return false
	}
	defer lock.unlock()
	return loadDatabaseState()[engine][name]
}

func applyDatabaseSQL(engine, sql string) {
	if !strings.Contains(strings.ToUpper(sql), "DATABASE") {
		return
	}
	lock, err := lockStateDir(stubStateDir())
	if err != nil {
		return
	}
	defer lock.unlock()
	state := loadDatabaseState()
	changed := false
	for _, match := range createDatabaseSQLPattern.FindAllStringSubmatch(sql, -1) {
		state[engine][cleanSQLIdentifier(match[1])] = true
		changed = true
	}
	for _, match := range alterDatabaseSQLPattern.FindAllStringSubmatch(sql, -1) {
		from := cleanSQLIdentifier(match[1])
		to := cleanSQLIdentifier(match[2])
		delete(state[engine], from)
		state[engine][to] = true
		changed = true
	}
	for _, match := range dropDatabaseSQLPattern.FindAllStringSubmatch(sql, -1) {
		delete(state[engine], cleanSQLIdentifier(match[1]))
		changed = true
	}
	if changed {
		_ = writeStateFile(databaseStatePath(), state)
	}
}

func sqlLiteralAfterEquals(sql, key string, backslashEscapes bool) (string, bool) {
	pattern := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(key) + `\s*=\s*(E)?'`)
	loc := pattern.FindStringSubmatchIndex(sql)
	if loc == nil {
		return "", false
	}
	escape := backslashEscapes || (len(loc) > 2 && loc[2] >= 0)
	var builder strings.Builder
	for index := loc[1]; index < len(sql); index++ {
		ch := sql[index]
		if ch == '\\' && escape && index+1 < len(sql) {
			index++
			switch sql[index] {
			case 'n':
				builder.WriteByte('\n')
			case 'r':
				builder.WriteByte('\r')
			case 't':
				builder.WriteByte('\t')
			default:
				builder.WriteByte(sql[index])
			}
			continue
		}
		if ch == '\'' {
			if index+2 < len(sql) && sql[index+1] == '\'' {
				builder.WriteByte('\'')
				index++
				continue
			}
			return builder.String(), true
		}
		builder.WriteByte(ch)
	}
	return "", false
}

func mysqlLiteralFrom(line, key string) string {
	quoted := regexp.QuoteMeta(key)
	comma := regexp.MustCompile(`'` + quoted + `',\s*'([^']*)'`)
	if match := comma.FindStringSubmatch(line); match != nil {
		return match[1]
	}
	assign := regexp.MustCompile(quoted + `\s*=\s*'([^']*)'`)
	if match := assign.FindStringSubmatch(line); match != nil {
		return match[1]
	}
	return "nextcloud"
}
