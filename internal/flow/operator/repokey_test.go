package operator

import (
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/provision"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
)

type repoKeyFakeObject struct {
	Body []byte
	Etag string
}

type repoKeyFakeS3 struct {
	mu      sync.Mutex
	objects map[string]repoKeyFakeObject
}

func newRepoKeyStore(t *testing.T) (*s3store.Store, *repoKeyFakeS3) {
	t.Helper()
	fake := &repoKeyFakeS3{objects: map[string]repoKeyFakeObject{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.handle(w, r)
	}))
	t.Cleanup(server.Close)
	store, err := s3store.NewStore(context.Background(), server.URL, "bucket", "p/e",
		s3store.Credentials{AccessKey: "k", SecretKey: "s", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return store, fake
}

func (f *repoKeyFakeS3) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.TrimPrefix(r.URL.Path, "/")
	switch r.Method {
	case http.MethodGet:
		object, ok := f.objects[key]
		if !ok {
			writeRepoKeyS3Error(w, http.StatusNotFound, "NoSuchKey")
			return
		}
		w.Header().Set("ETag", `"`+object.Etag+`"`)
		_, _ = w.Write(object.Body)
	case http.MethodHead:
		object, ok := f.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("ETag", `"`+object.Etag+`"`)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(object.Body)))
	case http.MethodPut:
		if r.Header.Get("If-None-Match") == "*" {
			if _, exists := f.objects[key]; exists {
				writeRepoKeyS3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
				return
			}
		}
		if match := strings.Trim(r.Header.Get("If-Match"), `"`); match != "" {
			object, exists := f.objects[key]
			if !exists || object.Etag != match {
				writeRepoKeyS3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
				return
			}
		}
		body, _ := io.ReadAll(r.Body)
		sum := md5.Sum(body)
		etag := hex.EncodeToString(sum[:])
		f.objects[key] = repoKeyFakeObject{Body: body, Etag: etag}
		w.Header().Set("ETag", `"`+etag+`"`)
	case http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		writeRepoKeyS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

func writeRepoKeyS3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `<Error><Code>`+code+`</Code><Message>`+code+`</Message></Error>`)
}

type keyResticFake struct {
	mu            sync.Mutex
	keys          []resticx.Key
	probeMode     string
	probeKeys     []resticx.Key
	listCalls     int
	addCalls      int
	removeCalls   int
	addFail       bool
	removeFail    bool
	omitAddedID   bool
	addedPassword string
	addedUser     string
	addedHost     string
	removedIDs    []string
	currentID     string
}

func (f *keyResticFake) hook() resticx.TestRunFunc {
	return func(_ context.Context, args []string, _ io.Reader, extraFiles []*os.File, stdout, stderr io.Writer) (int, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		command, rest := repoKeyResticCommand(args)
		switch command {
		case "list":
			return f.handleList(stdout, stderr)
		case "add":
			return f.handleAdd(rest, extraFiles, stdout, stderr)
		case "remove":
			return f.handleRemove(rest, stdout, stderr)
		default:
			_, _ = io.WriteString(stderr, "unsupported restic command\n")
			return 2, nil
		}
	}
}

func repoKeyResticCommand(args []string) (string, []string) {
	for i := range args {
		if args[i] == "key" && i+1 < len(args) {
			return args[i+1], args[i+2:]
		}
	}
	return "", nil
}

func (f *keyResticFake) handleList(stdout, stderr io.Writer) (int, error) {
	f.listCalls++
	if f.probeMode != "" && f.listCalls == 2 {
		switch f.probeMode {
		case "fail":
			_, _ = io.WriteString(stderr, "Fatal: wrong password\n")
			return 12, nil
		case "error":
			_, _ = io.WriteString(stderr, "network error\n")
			return 1, nil
		case "success":
			return writeRepoKeyJSON(stdout, f.probeKeys)
		}
	}
	currentID := f.currentID
	if currentID == "" {
		currentID = "00000001"
	}
	keys := make([]resticx.Key, len(f.keys))
	for i, key := range f.keys {
		key.Current = key.ID == currentID
		keys[i] = key
	}
	return writeRepoKeyJSON(stdout, keys)
}

func writeRepoKeyJSON(w io.Writer, value any) (int, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return 1, err
	}
	_, err = w.Write(data)
	return 0, err
}

func (f *keyResticFake) handleAdd(rest []string, extraFiles []*os.File, stdout, stderr io.Writer) (int, error) {
	f.addCalls++
	if f.addFail {
		_, _ = io.WriteString(stderr, "add failed\n")
		return 1, nil
	}
	user, host, passwordFile := parseKeyAddArgs(rest)
	f.addedUser, f.addedHost = user, host
	if passwordFile != "" {
		var data []byte
		var err error
		if len(extraFiles) > 0 {
			data, err = io.ReadAll(extraFiles[0])
		} else {
			data, err = os.ReadFile(passwordFile)
		}
		if err != nil {
			_, _ = io.WriteString(stderr, "read password file failed\n")
			return 1, nil
		}
		f.addedPassword = string(data)
	}
	id := fmt.Sprintf("%08x", len(f.keys)+1)
	f.keys = append(f.keys, resticx.Key{ID: id, UserName: user, HostName: host})
	if !f.omitAddedID {
		_, _ = fmt.Fprintf(stdout, "saved new key with ID %s\n", id)
	}
	return 0, nil
}

func parseKeyAddArgs(args []string) (string, string, string) {
	var user, host, passwordFile string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--user":
			if i+1 < len(args) {
				user = args[i+1]
				i++
			}
		case "--host":
			if i+1 < len(args) {
				host = args[i+1]
				i++
			}
		case "--new-password-file":
			if i+1 < len(args) {
				passwordFile = args[i+1]
				i++
			}
		}
	}
	return user, host, passwordFile
}

func (f *keyResticFake) handleRemove(rest []string, stdout, stderr io.Writer) (int, error) {
	f.removeCalls++
	if f.removeFail {
		_, _ = io.WriteString(stderr, "remove failed\n")
		return 1, nil
	}
	id := ""
	for _, arg := range rest {
		if !strings.HasPrefix(arg, "-") {
			id = arg
			break
		}
	}
	f.removedIDs = append(f.removedIDs, id)
	kept := make([]resticx.Key, 0, len(f.keys))
	for _, key := range f.keys {
		if key.ID != id {
			kept = append(kept, key)
		}
	}
	f.keys = kept
	return 0, nil
}

func newKeyRestic(t *testing.T, fake *keyResticFake) *resticx.Client {
	t.Helper()
	client := resticx.New(resticx.Repo{Binary: filepath.Join(t.TempDir(), "restic")})
	client.RunFunc = fake.hook()
	return client
}

func repoKeyTestRuntime(t *testing.T, resticClient *resticx.Client, store *s3store.Store) *Runtime {
	t.Helper()
	cfg := &config.Config{
		Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
		Lease:   config.LeaseConfig{TTL: "15m"},
		Hosts:   map[string]config.HostConfig{"coord": {SSH: "root@coord"}},
	}
	resticClient.Repo.Endpoint = "http://127.0.0.1:1"
	resticClient.Repo.Bucket = "b"
	resticClient.Repo.Project = "p"
	resticClient.Repo.Env = "e"
	resticClient.Repo.Password = "coord-pass"
	return &Runtime{
		Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "fudge.toml"), ConfigDir: t.TempDir(),
		EnvName: "e", SourceProject: "p", SourceEnv: "e", Canonical: []byte("schema = 1\n"),
		Store: store, Secrets: &config.Secrets{Values: map[string]string{"RESTIC_PASSWORD": "coord-pass"}},
		LocalMachine: &uncloudx.MachineInfo{Name: "coord"},
		Restic:       resticClient,
	}
}

func assertLeaseFree(t *testing.T, ctx context.Context, store *s3store.Store) {
	t.Helper()
	info, _, err := s3store.LoadLease(ctx, store)
	if err != nil {
		t.Fatalf("load lease: %v", err)
	}
	if info != nil && !info.Released {
		t.Fatalf("lease still active: %+v", info)
	}
}

// Spec: CLI-023, STO-020, STO-022
func TestRunRepoKeyAddNewKeyUnderLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newRepoKeyStore(t)
	fake := &keyResticFake{
		keys: []resticx.Key{
			{ID: "00000001", UserName: "", HostName: "coord"},
			{ID: "00000002", UserName: "fudge:p:e:drill", HostName: "fudgedr"},
			{ID: "000000aa", UserName: "fudge:p:e:peer", HostName: "fudgedr"},
		},
		probeMode: "fail",
	}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	result, err := RunRepoKeyAdd(ctx, rt, RepoKeyAddOptions{Role: "drill", Password: "drill-pass"})
	if err != nil {
		t.Fatalf("RunRepoKeyAdd: %v", err)
	}
	if !result.Added || result.KeyID != "00000004" || result.Role != "drill" {
		t.Fatalf("result = %+v", result)
	}
	if len(result.PreviousKeyIDs) != 1 || result.PreviousKeyIDs[0] != "00000002" {
		t.Fatalf("previous keys = %v", result.PreviousKeyIDs)
	}
	if fake.addCalls != 1 || fake.addedUser != "fudge:p:e:drill" || fake.addedHost != "fudgedr" || fake.addedPassword != "drill-pass" {
		t.Fatalf("add call = %+v", fake)
	}
	assertLeaseFree(t, ctx, store)
}

// Spec: CLI-023, STO-020
func TestRunRepoKeyAddExistingKeyNoDuplicate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newRepoKeyStore(t)
	fake := &keyResticFake{
		keys: []resticx.Key{
			{ID: "00000001", UserName: "", HostName: "coord"},
			{ID: "00000003", UserName: "fudge:p:e:drill", HostName: "fudgedr"},
			{ID: "00000002", UserName: "fudge:p:e:drill", HostName: "fudgedr"},
		},
		probeMode: "success",
		probeKeys: []resticx.Key{
			{ID: "00000001", UserName: "", HostName: "coord"},
			{ID: "00000003", UserName: "fudge:p:e:drill", HostName: "fudgedr", Current: true},
			{ID: "00000002", UserName: "fudge:p:e:drill", HostName: "fudgedr"},
		},
	}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	result, err := RunRepoKeyAdd(ctx, rt, RepoKeyAddOptions{Role: "drill", Password: "drill-pass"})
	if err != nil {
		t.Fatalf("RunRepoKeyAdd: %v", err)
	}
	if result.Added || result.KeyID != "00000003" {
		t.Fatalf("result = %+v", result)
	}
	if len(result.PreviousKeyIDs) != 1 || result.PreviousKeyIDs[0] != "00000002" {
		t.Fatalf("previous keys = %v", result.PreviousKeyIDs)
	}
	if fake.addCalls != 0 {
		t.Fatalf("AddKey called %d times", fake.addCalls)
	}
	assertLeaseFree(t, ctx, store)
}

// Spec: CLI-023
func TestRunRepoKeyAddProbeFailClosed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		probeKeys []resticx.Key
	}{
		{name: "untagged", probeKeys: []resticx.Key{{ID: "00000001", Current: true}}},
		{name: "other role", probeKeys: []resticx.Key{{ID: "000000bb", UserName: "fudge:p:e:peer", Current: true}}},
		{name: "missing current", probeKeys: []resticx.Key{{ID: "00000002", UserName: "fudge:p:e:drill"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := newRepoKeyStore(t)
			fake := &keyResticFake{keys: []resticx.Key{{ID: "00000001"}}, probeMode: "success", probeKeys: tc.probeKeys}
			rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
			if _, err := RunRepoKeyAdd(context.Background(), rt, RepoKeyAddOptions{Role: "drill", Password: "drill-pass"}); err == nil {
				t.Fatal("probe fail-closed case accepted")
			}
			if fake.addCalls != 0 {
				t.Fatalf("AddKey called %d times", fake.addCalls)
			}
		})
	}
	store, _ := newRepoKeyStore(t)
	fake := &keyResticFake{keys: []resticx.Key{{ID: "00000001"}}, probeMode: "error"}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	if _, err := RunRepoKeyAdd(context.Background(), rt, RepoKeyAddOptions{Role: "drill", Password: "drill-pass"}); err == nil {
		t.Fatal("probe transport error accepted")
	}
}

// Spec: CLI-023
func TestRunRepoKeyAddDryRunNoLeaseOrMutation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newRepoKeyStore(t)
	fake := &keyResticFake{
		keys: []resticx.Key{
			{ID: "00000001"},
			{ID: "00000002", UserName: "fudge:p:e:drill", HostName: "fudgedr"},
		},
		probeMode: "fail",
	}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	result, err := RunRepoKeyAdd(ctx, rt, RepoKeyAddOptions{Role: "drill", Password: "drill-pass", DryRun: true})
	if err != nil {
		t.Fatalf("RunRepoKeyAdd dry-run: %v", err)
	}
	if !result.Added || result.KeyID != "" || len(result.PreviousKeyIDs) != 1 || result.PreviousKeyIDs[0] != "00000002" {
		t.Fatalf("dry-run result = %+v", result)
	}
	if fake.addCalls != 0 || fake.removeCalls != 0 {
		t.Fatalf("dry-run mutated keys: add=%d remove=%d", fake.addCalls, fake.removeCalls)
	}
	info, _, err := s3store.LoadLease(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if info != nil {
		t.Fatalf("dry-run acquired lease: %+v", info)
	}
}

// Spec: CLI-023
func TestRunRepoKeyAddLeaseHeldAndAddFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newRepoKeyStore(t)
	held, err := s3store.AcquireLease(ctx, store, "p", "e", "other", "run-1", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	fake := &keyResticFake{keys: []resticx.Key{{ID: "00000001"}}, probeMode: "fail"}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	if _, err := RunRepoKeyAdd(ctx, rt, RepoKeyAddOptions{Role: "drill", Password: "drill-pass"}); err == nil {
		t.Fatal("lease-held add accepted")
	}
	if fake.addCalls != 0 {
		t.Fatal("AddKey called while lease held")
	}
	if err := held.Release(ctx); err != nil {
		t.Fatal(err)
	}
	failFake := &keyResticFake{keys: []resticx.Key{{ID: "00000001"}}, probeMode: "fail", addFail: true}
	failRT := repoKeyTestRuntime(t, newKeyRestic(t, failFake), store)
	if _, err := RunRepoKeyAdd(ctx, failRT, RepoKeyAddOptions{Role: "drill", Password: "drill-pass"}); err == nil {
		t.Fatal("AddKey failure accepted")
	}
	assertLeaseFree(t, ctx, store)
}

// Spec: CLI-023
func TestRunRepoKeyAddRejectsMissingKeyID(t *testing.T) {
	t.Parallel()
	store, _ := newRepoKeyStore(t)
	fake := &keyResticFake{keys: []resticx.Key{{ID: "00000001"}}, probeMode: "fail", omitAddedID: true}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	_, err := RunRepoKeyAdd(context.Background(), rt, RepoKeyAddOptions{Role: "drill", Password: "drill-pass"})
	if err == nil || !strings.Contains(err.Error(), "unable to parse new key ID") {
		t.Fatalf("RunRepoKeyAdd error = %v, want unparsable key ID failure", err)
	}
}

// Spec: CLI-023
func TestResolveNewKeyIDRejectsParsedExistingKey(t *testing.T) {
	t.Parallel()
	tag := "fudge:p:e:drill"
	before := []resticx.Key{
		{ID: "00000001"},
		{ID: "00000002", UserName: tag},
	}
	after := []resticx.Key{
		{ID: "00000001"},
		{ID: "00000002", UserName: tag},
		{ID: "00000003", UserName: tag},
	}
	resolved, err := resolveNewKeyID("00000002", before, after, tag)
	if err != nil {
		t.Fatalf("resolveNewKeyID: %v", err)
	}
	if resolved != "00000003" {
		t.Fatalf("resolved existing key id: %q", resolved)
	}
	if _, err := resolveNewKeyID("00000002", before, before, tag); err == nil {
		t.Fatal("resolveNewKeyID accepted existing key id with no new key")
	}
}

// Spec: CLI-023
func TestRunRepoKeyAddValidation(t *testing.T) {
	t.Parallel()
	store, _ := newRepoKeyStore(t)
	fake := &keyResticFake{keys: []resticx.Key{{ID: "00000001"}}}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	cases := []RepoKeyAddOptions{
		{Role: "bogus", Password: "drill-pass"},
		{Role: "drill", Password: ""},
		{Role: "drill", Password: "coord-pass"},
		{Role: "drill", Password: " drill-pass"},
		{Role: "drill", Password: "drill-pass "},
		{Role: "drill", Password: "drill\tpass"},
		{Role: "drill", Password: "drill\npass"},
		{Role: "drill", Password: "drill\x7fpass"},
	}
	for _, opts := range cases {
		if _, err := RunRepoKeyAdd(context.Background(), rt, opts); err == nil || !strings.Contains(err.Error(), "usage") && err.Error() == "" {
			t.Fatalf("options %+v accepted: %v", opts, err)
		}
	}
	notCoordinator := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	notCoordinator.LocalMachine = &uncloudx.MachineInfo{Name: "other"}
	if _, err := RunRepoKeyAdd(context.Background(), notCoordinator, RepoKeyAddOptions{Role: "drill", Password: "drill-pass"}); err == nil {
		t.Fatal("non-coordinator add accepted")
	}
}

// Spec: CLI-023
func TestRunRepoKeyRemoveTaggedSkipMissingRefuseCurrentOtherRole(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newRepoKeyStore(t)
	fake := &keyResticFake{keys: []resticx.Key{
		{ID: "00000001"},
		{ID: "00000002", UserName: "fudge:p:e:drill", HostName: "fudgedr"},
		{ID: "000000bb", UserName: "fudge:p:e:peer", HostName: "fudgedr"},
	}}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	result, err := RunRepoKeyRemove(ctx, rt, RepoKeyRemoveOptions{Role: "drill", KeyIDs: []string{"00000002", "000000ff"}})
	if err != nil {
		t.Fatalf("RunRepoKeyRemove: %v", err)
	}
	if len(result.RemovedKeyIDs) != 1 || result.RemovedKeyIDs[0] != "00000002" {
		t.Fatalf("removed = %v", result.RemovedKeyIDs)
	}
	if len(result.SkippedKeyIDs) != 1 || result.SkippedKeyIDs[0] != "000000ff" {
		t.Fatalf("skipped = %v", result.SkippedKeyIDs)
	}
	assertLeaseFree(t, ctx, store)
	if _, err := RunRepoKeyRemove(ctx, rt, RepoKeyRemoveOptions{Role: "drill", KeyIDs: []string{"00000001"}}); err == nil {
		t.Fatal("current key removal accepted")
	}
	if _, err := RunRepoKeyRemove(ctx, rt, RepoKeyRemoveOptions{Role: "drill", KeyIDs: []string{"000000bb"}}); err == nil {
		t.Fatal("other-role key removal accepted")
	}
	if len(fake.removedIDs) != 1 {
		t.Fatalf("unexpected RemoveKey calls: %v", fake.removedIDs)
	}
}

// Spec: CLI-023
func TestRepoKeyRolesAndCoordinatorPreviousKeyIDs(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"peer", "drill", "live-target", "coordinator"} {
		spec, err := parseRepoKeyRole(role)
		if err != nil || spec.CLI != role || spec.Tag != role {
			t.Fatalf("parseRepoKeyRole(%q) = %+v err=%v", role, spec, err)
		}
	}
	if _, err := parseRepoKeyRole("bogus"); err == nil {
		t.Fatal("bogus role accepted")
	}
	keys := []resticx.Key{
		{ID: "00000001", UserName: "", Current: true},
		{ID: "00000002", UserName: "fudge:p:e:coordinator"},
	}
	ids := previousRepoKeyIDs("coordinator", keys, "fudge:p:e:coordinator")
	if len(ids) != 2 || ids[0] != "00000002" || ids[1] != "00000001" {
		t.Fatalf("coordinator previous key IDs = %v", ids)
	}
	if ids := previousRepoKeyIDs("peer", keys, "fudge:p:e:peer"); len(ids) != 0 {
		t.Fatalf("peer previous key IDs included untagged coordinator key: %v", ids)
	}
}

// Spec: CLI-023
func TestRunRepoKeyAddCoordinatorExistingResultIncludesPreviousKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newRepoKeyStore(t)
	tag := "fudge:p:e:coordinator"
	fake := &keyResticFake{
		currentID: "00000002",
		probeMode: "success",
		keys: []resticx.Key{
			{ID: "00000001", UserName: "", HostName: "coord"},
			{ID: "00000002", UserName: tag, HostName: "fudgedr"},
		},
	}
	fake.probeKeys = []resticx.Key{
		{ID: "00000001", UserName: "", HostName: "coord"},
		{ID: "00000002", UserName: tag, HostName: "fudgedr", Current: true},
	}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	rt.Secrets.Values["RESTIC_PASSWORD"] = "new-coord-pass"
	rt.Secrets.Values["RESTIC_PASSWORD_COORDINATOR"] = "new-coord-pass"
	result, err := RunRepoKeyAdd(ctx, rt, RepoKeyAddOptions{Role: "coordinator", Password: "new-coord-pass"})
	if err != nil {
		t.Fatalf("coordinator resume add: %v", err)
	}
	if result.Added || result.KeyID != "00000002" || len(result.PreviousKeyIDs) != 1 || result.PreviousKeyIDs[0] != "00000001" {
		t.Fatalf("coordinator resume result = %+v", result)
	}
}

// Spec: CLI-023
func TestExistingCoordinatorKeyResultIncludesOldKeyWhenOperatorUsesOldPassword(t *testing.T) {
	t.Parallel()
	tag := "fudge:p:e:coordinator"
	probeKeys := []resticx.Key{
		{ID: "00000001", UserName: ""},
		{ID: "00000002", UserName: tag, Current: true},
	}
	allKeys := []resticx.Key{
		{ID: "00000001", UserName: "", Current: true},
		{ID: "00000002", UserName: tag},
	}
	result, err := existingRepoKeyResult("coordinator", probeKeys, allKeys, tag)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.PreviousKeyIDs) != 1 || result.PreviousKeyIDs[0] != "00000001" {
		t.Fatalf("existing coordinator previous keys = %v", result.PreviousKeyIDs)
	}
}

// Spec: CLI-023
func TestRepoRotateCoordinatorSyncTargetUsesNewPasswordForFallbackRoles(t *testing.T) {
	t.Parallel()
	var calls []repoKeySSHCall
	rt := repoKeySSHRuntime(t, &calls, func(repoKeySSHCall) sshx.Result {
		t.Fatal("SSH called while resolving sync target")
		return sshx.Result{}
	})
	rt.Secrets.Values["RESTIC_PASSWORD_COORDINATOR"] = "new-coord-pass"
	delete(rt.Secrets.Values, "RESTIC_PASSWORD_DRILL")
	rt.Secrets.Values["FUDGE_ALLOW_SHARED_RESTIC_KEYS"] = "1"
	target, err := resolveRepoRotateSyncTarget(context.Background(), rt, "coordinator", "new-coord-pass")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := target.secrets.Get("RESTIC_PASSWORD"); got != "new-coord-pass" {
		t.Fatalf("sync RESTIC_PASSWORD = %q, want new coordinator password", got)
	}
	for _, role := range []config.Role{config.RoleCoordinator, config.RolePeer, config.RoleDrill} {
		if got, err := target.secrets.ResticPassword(role); err != nil || got != "new-coord-pass" {
			t.Fatalf("sync ResticPassword(%s) = %q err=%v, want new coordinator password", role, got, err)
		}
	}
}

// Spec: CLI-023
func TestRunRepoKeyRemoveCoordinatorAllowsOldUntaggedKeyOnlyWithActiveTaggedKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newRepoKeyStore(t)
	fake := &keyResticFake{
		currentID: "00000003",
		keys: []resticx.Key{
			{ID: "00000001", UserName: "", HostName: "coord"},
			{ID: "00000003", UserName: "fudge:p:e:coordinator", HostName: "fudgedr"},
		},
	}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	result, err := RunRepoKeyRemove(ctx, rt, RepoKeyRemoveOptions{Role: "coordinator", KeyIDs: []string{"00000001"}})
	if err != nil {
		t.Fatalf("coordinator old key removal: %v", err)
	}
	if len(result.RemovedKeyIDs) != 1 || result.RemovedKeyIDs[0] != "00000001" {
		t.Fatalf("removed = %v", result.RemovedKeyIDs)
	}
	assertLeaseFree(t, ctx, store)
	fake.keys = []resticx.Key{{ID: "00000001", UserName: "", HostName: "coord"}}
	if _, err := RunRepoKeyRemove(ctx, rt, RepoKeyRemoveOptions{Role: "coordinator", KeyIDs: []string{"00000001"}}); err == nil {
		t.Fatal("untagged coordinator key removal accepted without active tagged coordinator key")
	}
}

// Spec: CLI-023
func TestRunRepoKeyRemoveRejectsMalformedKeyIDs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newRepoKeyStore(t)
	fake := &keyResticFake{keys: []resticx.Key{
		{ID: "00000001"},
		{ID: "00000002", UserName: "fudge:p:e:drill", HostName: "fudgedr"},
	}}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	badCases := [][]string{
		{""},
		{"abc"},
		{"0000000"},
		{"zzzzzzzz"},
		{strings.Repeat("a", 65)},
		{"00000001-x"},
		{"00000002", "not-hex"},
	}
	for _, ids := range badCases {
		if _, err := RunRepoKeyRemove(ctx, rt, RepoKeyRemoveOptions{Role: "drill", KeyIDs: ids}); err == nil {
			t.Fatalf("malformed key IDs %q accepted", ids)
		}
	}
	if fake.listCalls != 0 || fake.removeCalls != 0 {
		t.Fatalf("malformed IDs reached restic: list=%d remove=%d", fake.listCalls, fake.removeCalls)
	}
	info, _, err := s3store.LoadLease(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if info != nil {
		t.Fatalf("malformed IDs acquired lease: %+v", info)
	}
}

// Spec: CLI-023
func TestRunRepoKeyRemoveNoKeyIDsNoLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newRepoKeyStore(t)
	held, err := s3store.AcquireLease(ctx, store, "p", "e", "other", "run-1", "backup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Release(ctx) }()
	fake := &keyResticFake{keys: []resticx.Key{{ID: "00000001"}}}
	rt := repoKeyTestRuntime(t, newKeyRestic(t, fake), store)
	result, err := RunRepoKeyRemove(ctx, rt, RepoKeyRemoveOptions{Role: "drill"})
	if err != nil {
		t.Fatalf("RunRepoKeyRemove empty: %v", err)
	}
	if len(result.RemovedKeyIDs) != 0 || len(result.SkippedKeyIDs) != 0 {
		t.Fatalf("result = %+v", result)
	}
}

type repoKeySSHCall struct {
	command string
	stdin   string
}

func repoKeySSHRuntime(t *testing.T, calls *[]repoKeySSHCall, handler func(call repoKeySSHCall) sshx.Result) *Runtime {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "ssh")
	runner := &sshx.Runner{SSHBinary: binary, RunFunc: func(_ context.Context, _ sshx.Target, command string, stdin []byte, _, _ io.Writer) (sshx.Result, error) {
		if command == "id -u" {
			return sshx.Result{RawStdout: "0\n", Stdout: "0\n"}, nil
		}
		call := repoKeySSHCall{command: command, stdin: string(stdin)}
		*calls = append(*calls, call)
		return handler(call), nil
	}}
	rt := &Runtime{
		Config: &config.Config{
			Project: config.ProjectConfig{Name: "p", Coordinator: "coord"},
			Hosts:   map[string]config.HostConfig{"coord": {SSH: "root@coord"}},
			Lease:   config.LeaseConfig{TTL: "15m"},
		},
		ConfigPath: filepath.Join(t.TempDir(), "fudge.toml"), ConfigDir: t.TempDir(),
		EnvName: "e", SourceProject: "p", SourceEnv: "e", Canonical: []byte("schema = 1\n"),
		Secrets: &config.Secrets{Values: map[string]string{
			"RESTIC_PASSWORD": "coord-pass", "RESTIC_PASSWORD_DRILL": "drill-pass",
		}},
		SSH: runner,
	}
	return rt
}

func repoKeySSHResult(stdout string, exitCode int) sshx.Result {
	return sshx.Result{RawStdout: stdout, Stdout: stdout, ExitCode: exitCode}
}

func stubRepoKeySync(t *testing.T, result *provision.ReconcileResult, err error) *int {
	t.Helper()
	calls := 0
	old := repoKeySync
	repoKeySync = func(context.Context, provision.ReconcileOptions) (*provision.ReconcileResult, error) {
		calls++
		return result, err
	}
	t.Cleanup(func() { repoKeySync = old })
	return &calls
}

func TestRunRepoRotateKeyPropagatesSyncStateOptions(t *testing.T) {
	var calls []repoKeySSHCall
	rt := repoKeySSHRuntime(t, &calls, func(call repoKeySSHCall) sshx.Result {
		if strings.Contains(call.command, "repo-key-add") {
			return repoKeySSHResult(`{"role":"drill","key_id":"00000003","added":true,"previous_key_ids":[]}`, 0)
		}
		return sshx.Result{ExitCode: 1}
	})
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &s3store.Store{}
	historical := []s3store.HistoricalKey{{PublicKey: publicKey, RevokedAt: time.Now().UTC().Add(-time.Hour)}}
	rt.Store, rt.PublicKey, rt.PrivateKey = store, publicKey, privateKey
	rt.TrustedPublicKeys = []ed25519.PublicKey{publicKey}
	rt.HistoricalKeys = historical
	var captured provision.ReconcileOptions
	old := repoKeySync
	repoKeySync = func(_ context.Context, opts provision.ReconcileOptions) (*provision.ReconcileResult, error) {
		captured = opts
		return &provision.ReconcileResult{Mode: "sync"}, nil
	}
	t.Cleanup(func() { repoKeySync = old })
	if _, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "drill"}); err != nil {
		t.Fatal(err)
	}
	if captured.Store != store || len(captured.PublicKey) == 0 || len(captured.PrivateKey) == 0 || len(captured.TrustedPublicKeys) != 1 || len(captured.HistoricalKeys) != 1 {
		t.Fatalf("repo rotate-key sync state options not propagated: %+v", captured)
	}
}

func TestRunRepoRotateKeyDryRun(t *testing.T) {
	var calls []repoKeySSHCall
	rt := repoKeySSHRuntime(t, &calls, func(call repoKeySSHCall) sshx.Result {
		if strings.Contains(call.command, "repo-key-add") {
			if !strings.Contains(call.command, "--dry-run") {
				t.Errorf("dry-run add missing --dry-run: %s", call.command)
			}
			return repoKeySSHResult(`{"role":"drill","key_id":"","added":true,"previous_key_ids":["old"]}`, 0)
		}
		t.Errorf("unexpected command: %s", call.command)
		return sshx.Result{ExitCode: 1}
	})
	syncCalls := stubRepoKeySync(t, &provision.ReconcileResult{}, nil)
	result, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "drill", DryRun: true})
	if err != nil {
		t.Fatalf("rotate dry-run: %v", err)
	}
	if !result.Added || result.KeyID != "" || result.Sync != nil || len(result.PreviousKeyIDs) != 1 {
		t.Fatalf("result = %+v", result)
	}
	if *syncCalls != 0 {
		t.Fatalf("dry-run called sync %d times", *syncCalls)
	}
	if len(calls) != 1 || strings.Contains(calls[0].command, "drill-pass") {
		t.Fatalf("calls = %+v", calls)
	}
	var payload struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal([]byte(calls[0].stdin), &payload); err != nil || payload.Password != "drill-pass" {
		t.Fatalf("stdin payload = %q err=%v", calls[0].stdin, err)
	}
}

func TestRunRepoRotateKeySuccessAndRemoveFailure(t *testing.T) {
	var calls []repoKeySSHCall
	removeFail := false
	rt := repoKeySSHRuntime(t, &calls, func(call repoKeySSHCall) sshx.Result {
		switch {
		case strings.Contains(call.command, "repo-key-add"):
			return repoKeySSHResult(`{"role":"drill","key_id":"00000003","added":true,"previous_key_ids":["00000002"]}`, 0)
		case strings.Contains(call.command, "repo-key-remove"):
			if !strings.Contains(call.command, "--role") || !strings.Contains(call.command, "drill") || !strings.Contains(call.command, "--key-id") || !strings.Contains(call.command, "00000002") {
				t.Errorf("remove args wrong: %s", call.command)
			}
			if removeFail {
				return repoKeySSHResult(`{"role":"drill","removed_key_ids":[],"skipped_key_ids":[]}`, 1)
			}
			return repoKeySSHResult(`{"role":"drill","removed_key_ids":["00000002"],"skipped_key_ids":[]}`, 0)
		default:
			t.Errorf("unexpected command: %s", call.command)
			return sshx.Result{ExitCode: 1}
		}
	})
	syncResult := &provision.ReconcileResult{Mode: "sync", Project: "p", Env: "e"}
	syncCalls := stubRepoKeySync(t, syncResult, nil)
	result, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "drill"})
	if err != nil {
		t.Fatalf("rotate success: %v", err)
	}
	if *syncCalls != 1 || result.Sync != syncResult || result.KeyID != "00000003" || !result.Added {
		t.Fatalf("result = %+v syncCalls=%d", result, *syncCalls)
	}
	if len(result.RemovedKeyIDs) != 1 || result.RemovedKeyIDs[0] != "00000002" {
		t.Fatalf("removed = %v", result.RemovedKeyIDs)
	}
	calls = nil
	removeFail = true
	failed, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "drill"})
	if err == nil || failed == nil || failed.Sync != syncResult {
		t.Fatalf("remove failure result=%+v err=%v", failed, err)
	}
}

func TestRunRepoRotateKeySyncFailureRetainsKeys(t *testing.T) {
	var calls []repoKeySSHCall
	rt := repoKeySSHRuntime(t, &calls, func(call repoKeySSHCall) sshx.Result {
		if strings.Contains(call.command, "repo-key-remove") {
			t.Error("remove called after sync failure")
			return sshx.Result{ExitCode: 1}
		}
		return repoKeySSHResult(`{"role":"drill","key_id":"00000003","added":true,"previous_key_ids":["00000002"]}`, 0)
	})
	stubRepoKeySync(t, nil, fmt.Errorf("host sync boom"))
	result, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "drill"})
	if err == nil {
		t.Fatal("sync failure accepted")
	}
	if result == nil || result.KeyID != "00000003" || len(result.PreviousKeyIDs) != 1 {
		t.Fatalf("partial result = %+v", result)
	}
	if !strings.Contains(err.Error(), "00000003") || !strings.Contains(err.Error(), "retained") {
		t.Fatalf("error = %v", err)
	}
	for _, call := range calls {
		if strings.Contains(call.command, "repo-key-remove") {
			t.Fatal("remove invoked after sync failure")
		}
	}
}

func TestRunRepoRotateKeyValidation(t *testing.T) {
	t.Parallel()
	var calls []repoKeySSHCall
	rt := repoKeySSHRuntime(t, &calls, func(repoKeySSHCall) sshx.Result {
		t.Fatal("coordinator called during validation failure")
		return sshx.Result{}
	})
	if _, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "bogus"}); err == nil {
		t.Fatal("invalid role accepted")
	}
	if _, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "peer"}); err == nil {
		t.Fatal("missing peer password accepted")
	}
	rt.Secrets.Values["RESTIC_PASSWORD_DRILL"] = "coord-pass"
	if _, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "drill"}); err == nil {
		t.Fatal("equal passwords accepted")
	}
	for _, badPassword := range []string{"short", " drill-pass", "drill-pass ", "drill\tpass", "drill\npass", "drill\x7fpass"} {
		rt.Secrets.Values["RESTIC_PASSWORD_DRILL"] = badPassword
		if _, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "drill"}); err == nil {
			t.Fatalf("malformed role password %q accepted", badPassword)
		}
	}
	rt.Secrets.Values["RESTIC_PASSWORD_DRILL"] = "drill-pass"
	if _, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "coordinator"}); err == nil {
		t.Fatal("missing coordinator role password accepted")
	}
	rt.Secrets.Values["RESTIC_PASSWORD_LIVE_TARGET"] = "live-pass"
	if _, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "live-target"}); err == nil || !strings.Contains(err.Error(), "live_context") {
		t.Fatalf("live-target rotation without live_context = %v", err)
	}
	rt.LiveTarget = true
	if _, err := RunRepoRotateKeyOperator(context.Background(), rt, RepoRotateKeyOptions{Role: "drill"}); err == nil {
		t.Fatal("live-target runtime accepted")
	}
}
