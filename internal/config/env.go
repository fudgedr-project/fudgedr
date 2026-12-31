package config

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

// KnownEnvKeys are the operator env-file keys fudgedr resolves.
var KnownEnvKeys = []string{
	"FUDGE_S3_WRITE_ACCESS_KEY_ID",
	"FUDGE_S3_WRITE_SECRET_ACCESS_KEY",
	"FUDGE_S3_PEER_ACCESS_KEY_ID",
	"FUDGE_S3_PEER_SECRET_ACCESS_KEY",
	"FUDGE_S3_READONLY_ACCESS_KEY_ID",
	"FUDGE_S3_READONLY_SECRET_ACCESS_KEY",
	"FUDGE_S3_ACCESS_KEY_ID",
	"FUDGE_S3_SECRET_ACCESS_KEY",
	"RESTIC_PASSWORD",
	"RESTIC_PASSWORD_PEER",
	"RESTIC_PASSWORD_DRILL",
	"RESTIC_PASSWORD_LIVE_TARGET",
	"RESTIC_PASSWORD_COORDINATOR",
	"FUDGE_SIGNING_PRIVATE_KEY",
	"HEALTHCHECKS_API_KEY",
	"HEALTHCHECKS_PING_KEY",
	"HEALTHCHECKS_PING_URL_BACKUP",
	"HEALTHCHECKS_PING_URL_OFFLINE_DRILL",
	"HEALTHCHECKS_PING_URL_LIVE_DRILL",
	"AWS_DEFAULT_REGION",
	"FUDGE_ALLOW_INSECURE_S3",
	"FUDGE_E2E_TEST_MODE",
	"FUDGE_REMOTE_CONFIG_DIR",
	"FUDGE_REMOTE_FUDGE_BIN",
	"FUDGE_PEER_KEY",
	"FUDGE_PEER_KNOWN_HOSTS",
	"FUDGE_ALLOW_SHARED_PEER_CREDENTIALS",
	"FUDGE_ALLOW_SHARED_RESTIC_KEYS",
}

var hostPathOverrideKeys = []string{
	"FUDGE_REMOTE_CONFIG_DIR",
	"FUDGE_REMOTE_FUDGE_BIN",
	"FUDGE_PEER_KEY",
	"FUDGE_PEER_KNOWN_HOSTS",
}

// hostEnvOnlyKeys are rendered host env keys that are not operator env-file keys.
var hostEnvOnlyKeys = []string{
	"AWS_ACCESS_KEY_ID",
	"AWS_SECRET_ACCESS_KEY",
	"FUDGE_SIGNING_PUBLIC_KEY",
}

// Secrets holds resolved operator env values.
type Secrets struct {
	Values        map[string]string
	validationErr error
}

const (
	minResticPasswordBytes = 8
	minSecretBytes         = 4
)

// ValidateSecretValue enforces minimum lengths for configured secret env values.
// Empty values are allowed as placeholders.
func ValidateSecretValue(key, value string) error {
	if value == "" || !SecretEnvKeys[key] {
		return nil
	}
	minimum := minSecretBytes
	if strings.HasPrefix(key, "RESTIC_PASSWORD") {
		minimum = minResticPasswordBytes
	}
	if len(value) < minimum {
		return fmt.Errorf("%s must be at least %d bytes after op:// resolution (got %d)", key, minimum, len(value))
	}
	return nil
}

func validateSecretValues(values map[string]string) error {
	return validateSecretValuesWithOptions(values, false)
}

func validateSecretValuesLazy(values map[string]string) error {
	return validateSecretValuesWithOptions(values, true)
}

func validateSecretValuesWithOptions(values map[string]string, skipOpReferences bool) error {
	keys := make([]string, 0, len(values))
	for key := range values {
		if SecretEnvKeys[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := values[key]
		if skipOpReferences && strings.HasPrefix(value, "op://") {
			continue
		}
		if err := ValidateSecretValue(key, value); err != nil {
			return err
		}
	}
	return nil
}

// ValidationError returns the secret minimum-length validation error for the
// secrets, if any.
func (s *Secrets) ValidationError() error {
	if s == nil {
		return nil
	}
	if s.validationErr != nil {
		return s.validationErr
	}
	return validateSecretValues(s.Values)
}

const envFileResolveTimeout = 30 * time.Second

// ResolveEnvFile parses env.<env>.sh as declarative KEY=VALUE lines and captures known keys.
func ResolveEnvFile(path string) (*Secrets, error) {
	return ResolveEnvFileContext(context.Background(), path)
}

// openEnvFile opens a regular 0600 file without following a final symlink and
// returns the open descriptor for fd-based sourcing or parsing.
func openEnvFile(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("env file %s must not be a symbolic link", path)
		}
		return nil, fmt.Errorf("read env file %s: %w", path, &os.PathError{Op: "open", Path: path, Err: err})
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("read env file %s: unable to wrap descriptor", path)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("read env file %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, fmt.Errorf("env file %s must be a regular file", path)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		_ = file.Close()
		return nil, fmt.Errorf("env file %s must have mode 0600 (got %04o); run: chmod 600 %s", path, perm, path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		_ = file.Close()
		return nil, fmt.Errorf("env file %s: unable to determine owner", path)
	}
	if euid := os.Geteuid(); euid == 0 {
		if stat.Uid != 0 {
			_ = file.Close()
			return nil, fmt.Errorf("env file %s must be owned by root (uid 0); got uid %d", path, stat.Uid)
		}
	} else if stat.Uid != uint32(euid) {
		_ = file.Close()
		return nil, fmt.Errorf("env file %s must be owned by the current user (uid %d); got uid %d", path, euid, stat.Uid)
	}
	return file, nil
}

// ResolveEnvFileContext parses env.<env>.sh with cancellation support.
func ResolveEnvFileContext(ctx context.Context, path string) (*Secrets, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("resolve env file %s: %w", path, err)
	}
	file, err := openEnvFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	secrets, err := resolveEnvFileFromFile(ctx, path, file)
	if err != nil {
		return nil, err
	}
	sign.RegisterSecrets(secrets.RedactionValues())
	return secrets, nil
}

func resolveOptionalEnvFile(path string) (*Secrets, bool, error) {
	file, err := openEnvFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer file.Close()
	secrets, err := resolveEnvFileFromFile(context.Background(), path, file)
	if err != nil {
		return nil, false, err
	}
	sign.RegisterSecrets(secrets.RedactionValues())
	return secrets, true, nil
}

func resolveEnvFileFromFile(ctx context.Context, path string, file *os.File) (*Secrets, error) {
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("read env file %s: %w", path, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("resolve env file %s: %w", path, err)
	}
	return parseDeclarativeEnvFile(ctx, path, data)
}

func parseDeclarativeEnvValues(ctx context.Context, path string, data []byte) (map[string]string, map[string]int, error) {
	known := make(map[string]bool, len(KnownEnvKeys))
	for _, key := range KnownEnvKeys {
		known[key] = true
	}
	values := map[string]string{}
	lineNumbers := map[string]int{}
	for index, rawLine := range strings.Split(string(data), "\n") {
		lineNumber := index + 1
		if err := ctx.Err(); err != nil {
			return nil, nil, fmt.Errorf("resolve env file %s: %w", path, err)
		}
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		separator := strings.IndexByte(line, '=')
		if separator <= 0 {
			return nil, nil, fmt.Errorf("env file %s line %d: expected KEY=VALUE", path, lineNumber)
		}
		key := strings.TrimSpace(line[:separator])
		if !known[key] {
			return nil, nil, fmt.Errorf("env file %s line %d: unknown key %q", path, lineNumber, key)
		}
		value, err := parseEnvValue(strings.TrimSpace(line[separator+1:]))
		if err != nil {
			return nil, nil, fmt.Errorf("env file %s line %d (%s): %w", path, lineNumber, key, err)
		}
		values[key] = value
		lineNumbers[key] = lineNumber
	}
	return values, lineNumbers, nil
}

func parseDeclarativeEnvFile(ctx context.Context, path string, data []byte) (*Secrets, error) {
	values, lineNumbers, err := parseDeclarativeEnvValues(ctx, path, data)
	if err != nil {
		return nil, err
	}
	if err := resolveEnvSecretProviders(ctx, path, values, lineNumbers); err != nil {
		return nil, err
	}
	if err := validateSecretValues(values); err != nil {
		return nil, fmt.Errorf("env file %s: %w", path, err)
	}
	return &Secrets{Values: values}, nil
}

func parseDeclarativeEnvFileLazy(ctx context.Context, path string, data []byte) (*Secrets, error) {
	values, _, err := parseDeclarativeEnvValues(ctx, path, data)
	if err != nil {
		return nil, err
	}
	if err := validateSecretValuesLazy(values); err != nil {
		return nil, fmt.Errorf("env file %s: %w", path, err)
	}
	return &Secrets{Values: values}, nil
}

// ParseEnvFileLazy parses declarative operator env-file content (KEY=VALUE,
// optional export prefix, and quoted values) without resolving op:// secret
// provider references. Unresolved op:// values are preserved verbatim.
func ParseEnvFileLazy(data []byte) (map[string]string, error) {
	secrets, err := parseDeclarativeEnvFileLazy(context.Background(), "env", data)
	if err != nil {
		return nil, err
	}
	return secrets.Values, nil
}

type opInjectUnavailableError struct{ err error }

func (e *opInjectUnavailableError) Error() string { return e.err.Error() }
func (e *opInjectUnavailableError) Unwrap() error { return e.err }

func resolveEnvSecretProviders(ctx context.Context, path string, values map[string]string, lineNumbers map[string]int) error {
	keys := []string{}
	for key, value := range values {
		if strings.HasPrefix(value, "op://") {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := validateOpReference(values[key]); err != nil {
			return fmt.Errorf("env file %s line %d (%s): %w", path, lineNumbers[key], key, err)
		}
	}
	providerCtx, cancel := context.WithTimeout(ctx, envFileResolveTimeout)
	defer cancel()
	if len(keys) == 1 {
		key := keys[0]
		resolved, err := resolveOpRead(providerCtx, values[key])
		if err != nil {
			return fmt.Errorf("env file %s line %d (%s): %w", path, lineNumbers[key], key, err)
		}
		values[key] = resolved
		return nil
	}
	refs := make([]string, len(keys))
	for index, key := range keys {
		refs[index] = values[key]
	}
	resolved, err := resolveOpInject(providerCtx, refs)
	if err == nil {
		for index, key := range keys {
			values[key] = resolved[index]
		}
		return nil
	}
	var unavailable *opInjectUnavailableError
	if !errors.As(err, &unavailable) {
		if ctxErr := providerCtx.Err(); ctxErr != nil {
			return fmt.Errorf("env file %s: resolve op:// references: %w", path, ctxErr)
		}
		return fmt.Errorf("env file %s: %w", path, err)
	}
	for _, key := range keys {
		resolved, readErr := resolveOpRead(providerCtx, values[key])
		if readErr != nil {
			return fmt.Errorf("env file %s line %d (%s): %w", path, lineNumbers[key], key, readErr)
		}
		values[key] = resolved
	}
	return nil
}

func validateOpReference(ref string) error {
	if strings.Contains(ref, "{{") || strings.Contains(ref, "}}") {
		return fmt.Errorf("op:// reference must not contain '{{' or '}}'")
	}
	for _, r := range ref {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("op:// reference must not contain control characters")
		}
	}
	return nil
}

func resolveOpRead(ctx context.Context, ref string) (string, error) {
	if err := validateOpReference(ref); err != nil {
		return "", err
	}
	stdout, _, err := runOp(ctx, "", "read", ref)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("resolve %s: %w", ref, ctxErr)
		}
		return "", fmt.Errorf("resolve %s via op read: %w", ref, err)
	}
	return strings.TrimRight(stdout, "\r\n"), nil
}

func resolveOpInject(ctx context.Context, refs []string) ([]string, error) {
	for _, ref := range refs {
		if err := validateOpReference(ref); err != nil {
			return nil, err
		}
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, fmt.Errorf("generate op inject marker: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)
	starts := make([]string, len(refs))
	ends := make([]string, len(refs))
	var template strings.Builder
	for index, ref := range refs {
		starts[index] = fmt.Sprintf("FUDGE_OP_%s_%d_START", nonce, index)
		ends[index] = fmt.Sprintf("FUDGE_OP_%s_%d_END", nonce, index)
		fmt.Fprintf(&template, "%s{{ %s }}%s\n", starts[index], ref, ends[index])
	}
	stdout, stderr, err := runOp(ctx, template.String(), "inject")
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("resolve op:// references: %w", ctxErr)
		}
		lower := strings.ToLower(stderr)
		if errors.Is(err, exec.ErrNotFound) ||
			strings.Contains(lower, "unknown command") ||
			strings.Contains(lower, "unknown subcommand") ||
			strings.Contains(lower, "not a valid command") {
			return nil, &opInjectUnavailableError{err: fmt.Errorf("op inject unavailable: %w", err)}
		}
		return nil, fmt.Errorf("resolve op:// references via op inject: %w", err)
	}
	resolved := make([]string, len(refs))
	for index := range refs {
		start := strings.Index(stdout, starts[index])
		if start < 0 {
			return nil, fmt.Errorf("resolve op:// references via op inject: response missing marker %d", index)
		}
		start += len(starts[index])
		end := strings.Index(stdout[start:], ends[index])
		if end < 0 {
			return nil, fmt.Errorf("resolve op:// references via op inject: response missing end marker %d", index)
		}
		resolved[index] = stdout[start : start+end]
	}
	return resolved, nil
}

func runOp(ctx context.Context, stdin string, args ...string) (string, string, error) {
	command := exec.CommandContext(ctx, "op", args...)
	command.Env = isolatedProviderEnv()
	if stdin != "" {
		command.Stdin = strings.NewReader(stdin)
	}
	var stdout strings.Builder
	var stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	return stdout.String(), stderr.String(), err
}

func isolatedProviderEnv() []string {
	allowed := map[string]bool{
		"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "LC_ALL": true, "LC_CTYPE": true,
	}
	environment := make([]string, 0, 16)
	for _, entry := range os.Environ() {
		key, _, found := strings.Cut(entry, "=")
		if !found {
			continue
		}
		if allowed[key] || strings.HasPrefix(key, "XDG_") || strings.HasPrefix(key, "OP_") {
			environment = append(environment, entry)
		}
	}
	return environment
}

// Get returns the value and whether it was set.
func (s *Secrets) Get(key string) (string, bool) {
	if s == nil || s.Values == nil {
		return "", false
	}
	value, ok := s.Values[key]
	return value, ok && value != ""
}

// Role identifies the credential scope rendered to a host.
type Role string

const (
	RoleCoordinator Role = "coordinator"
	RolePeer        Role = "peer"
	RoleDrill       Role = "drill"
	RoleLiveTarget  Role = "live_target"
)

// SharedResticKeysAllowed reports whether the operator explicitly opted into
// the legacy shared-restic-key fallback for peer and drill roles.
func (s *Secrets) SharedResticKeysAllowed() bool {
	if s != nil {
		if value, ok := s.Get("FUDGE_ALLOW_SHARED_RESTIC_KEYS"); ok {
			return value == "1"
		}
	}
	return os.Getenv("FUDGE_ALLOW_SHARED_RESTIC_KEYS") == "1"
}

func (s *Secrets) validateRoleResticPair(role Role, roleKey, password string) error {
	if s == nil || s.SharedResticKeysAllowed() {
		return nil
	}
	otherKey := "RESTIC_PASSWORD_DRILL"
	otherRole := RoleDrill
	if role == RoleDrill {
		otherKey = "RESTIC_PASSWORD_PEER"
		otherRole = RolePeer
	}
	otherPassword, ok := s.Get(otherKey)
	if ok && otherPassword == password {
		return fmt.Errorf("%s and %s must differ for %s and %s hosts (set FUDGE_ALLOW_SHARED_RESTIC_KEYS=1 only for the legacy shared-restic-key fallback)", roleKey, otherKey, role, otherRole)
	}
	return nil
}

// ResticPassword returns the restic repository password for a role. Peer and
// drill hosts require their dedicated role keys unless the operator explicitly
// opts into the legacy shared-restic-key fallback with
// FUDGE_ALLOW_SHARED_RESTIC_KEYS=1. The coordinator uses
// RESTIC_PASSWORD_COORDINATOR when set and otherwise RESTIC_PASSWORD; the
// live-target role uses RESTIC_PASSWORD_LIVE_TARGET when set and otherwise its
// own env source RESTIC_PASSWORD.
func (s *Secrets) ResticPassword(role Role) (string, error) {
	if s == nil {
		return "", fmt.Errorf("RESTIC_PASSWORD is required")
	}
	switch role {
	case RoleCoordinator:
		if password, ok := s.Get("RESTIC_PASSWORD_COORDINATOR"); ok {
			return password, nil
		}
		return s.requiredCoordinatorResticPassword()
	case RoleLiveTarget:
		return s.liveTargetResticPassword()
	case RolePeer:
		return s.roleResticPassword(RolePeer, "RESTIC_PASSWORD_PEER")
	case RoleDrill:
		return s.roleResticPassword(RoleDrill, "RESTIC_PASSWORD_DRILL")
	default:
		return "", fmt.Errorf("unknown role %q", role)
	}
}

func (s *Secrets) requiredCoordinatorResticPassword() (string, error) {
	if password, ok := s.Get("RESTIC_PASSWORD"); ok {
		return password, nil
	}
	return "", fmt.Errorf("RESTIC_PASSWORD is required")
}

func (s *Secrets) roleResticPassword(role Role, key string) (string, error) {
	coordinatorPassword, hasCoordinator := s.Get("RESTIC_PASSWORD")
	allowShared := s.SharedResticKeysAllowed()
	if password, ok := s.Get(key); ok {
		if hasCoordinator && password == coordinatorPassword && !allowShared {
			return "", fmt.Errorf("%s must differ from RESTIC_PASSWORD (set FUDGE_ALLOW_SHARED_RESTIC_KEYS=1 only for the legacy shared-restic-key fallback)", key)
		}
		if err := s.validateRoleResticPair(role, key, password); err != nil {
			return "", err
		}
		return password, nil
	}
	if !allowShared {
		return "", fmt.Errorf("%s is required for %s hosts (set FUDGE_ALLOW_SHARED_RESTIC_KEYS=1 only for the legacy shared-restic-key fallback)", key, role)
	}
	return s.requiredCoordinatorResticPassword()
}

func (s *Secrets) liveTargetResticPassword() (string, error) {
	coordinatorPassword, hasCoordinator := s.Get("RESTIC_PASSWORD")
	allowShared := s.SharedResticKeysAllowed()
	if password, ok := s.Get("RESTIC_PASSWORD_LIVE_TARGET"); ok {
		if hasCoordinator && password == coordinatorPassword && !allowShared {
			return "", fmt.Errorf("RESTIC_PASSWORD_LIVE_TARGET must differ from RESTIC_PASSWORD (set FUDGE_ALLOW_SHARED_RESTIC_KEYS=1 only for the legacy shared-restic-key fallback)")
		}
		return password, nil
	}
	return s.requiredCoordinatorResticPassword()
}

// ValidateLiveTargetResticPassword rejects a live-target role password that
// equals the coordinator RESTIC_PASSWORD unless the legacy shared-key fallback
// is explicitly enabled.
func (s *Secrets) ValidateLiveTargetResticPassword(coordinatorPassword string) error {
	if s == nil || coordinatorPassword == "" || s.SharedResticKeysAllowed() {
		return nil
	}
	password, err := s.ResticPassword(RoleLiveTarget)
	if err != nil {
		return err
	}
	if password == coordinatorPassword {
		return fmt.Errorf("live-target restic password must differ from coordinator RESTIC_PASSWORD (set FUDGE_ALLOW_SHARED_RESTIC_KEYS=1 only for the legacy shared-restic-key fallback)")
	}
	return nil
}

// S3Credentials returns access key and secret for a role.
func (s *Secrets) S3Credentials(role Role) (string, string, error) {
	switch role {
	case RoleCoordinator:
		return s.requirePair("FUDGE_S3_WRITE_ACCESS_KEY_ID", "FUDGE_S3_WRITE_SECRET_ACCESS_KEY")
	case RolePeer:
		return s.peerS3Credentials()
	case RoleDrill:
		return s.requirePair("FUDGE_S3_READONLY_ACCESS_KEY_ID", "FUDGE_S3_READONLY_SECRET_ACCESS_KEY")
	case RoleLiveTarget:
		return s.requirePair("FUDGE_S3_ACCESS_KEY_ID", "FUDGE_S3_SECRET_ACCESS_KEY")
	default:
		return "", "", fmt.Errorf("unknown role %q", role)
	}
}

// PeerCredentialsFallback reports whether peer-specific credentials are absent
// and RenderHostEnv falls back to the shared write credentials.
func (s *Secrets) PeerCredentialsFallback() bool {
	if s == nil {
		return false
	}
	_, hasAccess := s.Get("FUDGE_S3_PEER_ACCESS_KEY_ID")
	_, hasSecret := s.Get("FUDGE_S3_PEER_SECRET_ACCESS_KEY")
	return !hasAccess && !hasSecret
}

// peerS3Credentials returns peer-specific S3 credentials. Missing peer
// credentials fail closed unless the operator explicitly opts into the legacy
// shared-write fallback.
func (s *Secrets) peerS3Credentials() (string, string, error) {
	accessKey, hasAccess := s.Get("FUDGE_S3_PEER_ACCESS_KEY_ID")
	secretKey, hasSecret := s.Get("FUDGE_S3_PEER_SECRET_ACCESS_KEY")
	if hasAccess && hasSecret {
		return accessKey, secretKey, nil
	}
	if hasAccess != hasSecret {
		if !hasAccess {
			return "", "", fmt.Errorf("FUDGE_S3_PEER_ACCESS_KEY_ID is required when FUDGE_S3_PEER_SECRET_ACCESS_KEY is set")
		}
		return "", "", fmt.Errorf("FUDGE_S3_PEER_SECRET_ACCESS_KEY is required when FUDGE_S3_PEER_ACCESS_KEY_ID is set")
	}
	if legacy, ok := s.Get("FUDGE_ALLOW_SHARED_PEER_CREDENTIALS"); ok && legacy == "1" {
		return s.requirePair("FUDGE_S3_WRITE_ACCESS_KEY_ID", "FUDGE_S3_WRITE_SECRET_ACCESS_KEY")
	}
	return "", "", fmt.Errorf("FUDGE_S3_PEER_ACCESS_KEY_ID and FUDGE_S3_PEER_SECRET_ACCESS_KEY are required for peer hosts (set FUDGE_ALLOW_SHARED_PEER_CREDENTIALS=1 only for the legacy shared-write fallback)")
}

func (s *Secrets) requirePair(keyKey, secretKey string) (string, string, error) {
	accessKey, ok := s.Get(keyKey)
	if !ok {
		return "", "", fmt.Errorf("%s is required", keyKey)
	}
	secretKeyValue, ok := s.Get(secretKey)
	if !ok {
		return "", "", fmt.Errorf("%s is required", secretKey)
	}
	return accessKey, secretKeyValue, nil
}

// RenderHostEnv renders the role-scoped systemd EnvironmentFile content.
func RenderHostEnv(role Role, cfg *Config, secrets *Secrets) ([]byte, error) {
	if err := secrets.ValidationError(); err != nil {
		return nil, err
	}
	values, err := renderHostEnvValues(role, cfg, secrets)
	if err != nil {
		return nil, err
	}
	return encodeHostEnv(values)
}

func renderHostEnvValues(role Role, cfg *Config, secrets *Secrets) (map[string]string, error) {
	values := map[string]string{}
	accessKey, secretKey, err := secrets.S3Credentials(role)
	if err != nil {
		return nil, err
	}
	values["AWS_ACCESS_KEY_ID"] = accessKey
	values["AWS_SECRET_ACCESS_KEY"] = secretKey
	region, ok := secrets.Get("AWS_DEFAULT_REGION")
	if !ok {
		region = "us-east-1"
	}
	values["AWS_DEFAULT_REGION"] = region
	resticPassword, err := secrets.ResticPassword(role)
	if err != nil {
		return nil, err
	}
	values["RESTIC_PASSWORD"] = resticPassword
	if insecure, ok := secrets.Get("FUDGE_ALLOW_INSECURE_S3"); ok && insecure == "1" {
		if testMode, testOK := secrets.Get("FUDGE_E2E_TEST_MODE"); testOK && testmode.EnabledBySecret(testMode) {
			values["FUDGE_ALLOW_INSECURE_S3"] = "1"
			values["FUDGE_E2E_TEST_MODE"] = "1"
		}
	}
	if err := applyRoleHostEnv(role, cfg, secrets, values); err != nil {
		return nil, err
	}
	if role == RoleCoordinator || role == RolePeer {
		for _, key := range hostPathOverrideKeys {
			if value, ok := hostPathOverrideValue(secrets, key); ok {
				if err := validateHostPathOverride(key, value); err != nil {
					return nil, err
				}
				values[key] = value
			}
		}
	}
	return values, nil
}

func applyRoleHostEnv(role Role, cfg *Config, secrets *Secrets, values map[string]string) error {
	switch role {
	case RoleCoordinator:
		return applyCoordinatorHostEnv(cfg, secrets, values)
	case RolePeer:
		// Write credentials and restic password only.
	case RoleDrill:
		values["FUDGE_SIGNING_PUBLIC_KEY"] = cfg.Signing.PublicKey
	case RoleLiveTarget:
		values["FUDGE_SIGNING_PUBLIC_KEY"] = cfg.Signing.PublicKey
	}
	return nil
}

func applyCoordinatorHostEnv(cfg *Config, secrets *Secrets, values map[string]string) error {
	privateKey, ok := secrets.Get("FUDGE_SIGNING_PRIVATE_KEY")
	if !ok {
		return fmt.Errorf("FUDGE_SIGNING_PRIVATE_KEY is required for coordinator role")
	}
	parsedKey, err := sign.ParsePrivateKey(privateKey)
	if err != nil {
		return fmt.Errorf("FUDGE_SIGNING_PRIVATE_KEY: %w", err)
	}
	expectedPublic, err := sign.ParsePublicKey(cfg.Signing.PublicKey)
	if err != nil {
		return fmt.Errorf("[signing].public_key: %w", err)
	}
	if sign.PublicKeyBase64(parsedKey) != base64.StdEncoding.EncodeToString(expectedPublic) {
		return fmt.Errorf("FUDGE_SIGNING_PRIVATE_KEY does not match [signing].public_key")
	}
	values["FUDGE_SIGNING_PRIVATE_KEY"] = base64.StdEncoding.EncodeToString(parsedKey.Seed())
	if pingKey, ok := secrets.Get("HEALTHCHECKS_PING_KEY"); ok {
		values["HEALTHCHECKS_PING_KEY"] = pingKey
	}
	for _, key := range []string{
		"HEALTHCHECKS_PING_URL_BACKUP",
		"HEALTHCHECKS_PING_URL_OFFLINE_DRILL",
		"HEALTHCHECKS_PING_URL_LIVE_DRILL",
	} {
		if value, ok := secrets.Get(key); ok {
			values[key] = value
		}
	}
	return nil
}

func encodeHostEnv(values map[string]string) ([]byte, error) {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var builder strings.Builder
	for _, key := range keys {
		escaped, err := quoteEnvValue(values[key])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		builder.WriteString(key)
		builder.WriteString("=")
		builder.WriteString(escaped)
		builder.WriteString("\n")
	}
	return []byte(builder.String()), nil
}

func validateHostPathOverride(key, value string) error {
	if strings.TrimSpace(value) == "" || !filepath.IsAbs(value) || filepath.Clean(value) != value {
		return fmt.Errorf("%s must be a clean absolute path", key)
	}
	if strings.ContainsAny(value, " \t\r\n\x00") {
		return fmt.Errorf("%s must not contain whitespace or control characters", key)
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return fmt.Errorf("%s must not contain path traversal", key)
		}
	}
	return nil
}

func hostPathOverrideValue(secrets *Secrets, key string) (string, bool) {
	testMode := testmode.Enabled()
	if !testMode && secrets != nil {
		if value, ok := secrets.Get("FUDGE_E2E_TEST_MODE"); ok && testmode.EnabledBySecret(value) {
			testMode = true
		}
	}
	if !testMode {
		return "", false
	}
	if value, ok := secrets.Get(key); ok {
		return value, true
	}
	if value, ok := os.LookupEnv(key); ok && value != "" {
		return value, true
	}
	return "", false
}

func quoteEnvValue(value string) (string, error) {
	if strings.ContainsAny(value, "\x00\n\r") {
		return "", fmt.Errorf("value contains unsupported control characters")
	}
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + replacer.Replace(value) + `"`, nil
}

// ParseEnvFile parses a rendered systemd EnvironmentFile (KEY="value" or KEY=value).
func ParseEnvFile(data []byte) (map[string]string, error) {
	values := map[string]string{}
	for lineNumber, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		index := strings.IndexByte(line, '=')
		if index <= 0 {
			return nil, fmt.Errorf("env line %d: missing '='", lineNumber+1)
		}
		key := strings.TrimSpace(line[:index])
		value := strings.TrimSpace(line[index+1:])
		parsed, err := parseEnvValue(value)
		if err != nil {
			return nil, fmt.Errorf("env line %d (%s): %w", lineNumber+1, key, err)
		}
		values[key] = parsed
	}
	return values, nil
}

func parseEnvValue(value string) (string, error) {
	value = stripEnvInlineComment(strings.TrimSpace(value))
	if value == "" {
		return "", nil
	}
	if strings.HasPrefix(value, `"`) {
		if len(value) < 2 || !strings.HasSuffix(value, `"`) {
			return "", fmt.Errorf("unterminated double-quoted value")
		}
		inner := value[1 : len(value)-1]
		var builder strings.Builder
		for index := 0; index < len(inner); index++ {
			ch := inner[index]
			if ch == '\\' && index+1 < len(inner) {
				index++
				switch inner[index] {
				case 'n':
					builder.WriteByte('\n')
				case 'r':
					builder.WriteByte('\r')
				case 't':
					builder.WriteByte('\t')
				default:
					builder.WriteByte(inner[index])
				}
				continue
			}
			builder.WriteByte(ch)
		}
		return builder.String(), nil
	}
	if strings.HasPrefix(value, `'`) {
		if len(value) < 2 || !strings.HasSuffix(value, `'`) {
			return "", fmt.Errorf("unterminated single-quoted value")
		}
		return value[1 : len(value)-1], nil
	}
	return value, nil
}

// stripEnvInlineComment removes a trailing "# comment" that starts outside
// quotes at a word boundary. Hashes inside quoted values or inside unquoted
// tokens (for example a#b) are preserved.
func stripEnvInlineComment(value string) string {
	var quote byte
	escaped := false
	for index := 0; index < len(value); index++ {
		ch := value[index]
		if quote == '"' && ch == '\\' && !escaped {
			escaped = true
			continue
		}
		if !escaped && (ch == '"' || ch == '\'') {
			quote = toggleEnvQuote(quote, ch)
			continue
		}
		escaped = false
		if quote == 0 && ch == '#' && isEnvCommentBoundary(value, index) {
			return strings.TrimSpace(value[:index])
		}
	}
	return value
}

func toggleEnvQuote(quote, ch byte) byte {
	if quote == 0 {
		return ch
	}
	if quote == ch {
		return 0
	}
	return quote
}

func isEnvCommentBoundary(value string, index int) bool {
	return index == 0 || value[index-1] == ' ' || value[index-1] == '\t'
}

// ApplyEnvFile parses a host env file and sets values in the process environment.
func ApplyEnvFile(path string) error {
	file, err := openEnvFile(path)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		return err
	}
	values, err := ParseEnvFile(data)
	if err != nil {
		return err
	}
	known := make(map[string]bool, len(KnownEnvKeys)+len(hostEnvOnlyKeys))
	for _, key := range KnownEnvKeys {
		known[key] = true
	}
	for _, key := range hostEnvOnlyKeys {
		known[key] = true
	}
	for key := range values {
		if !known[key] {
			return fmt.Errorf("env file %s: key %q is not allowed in host env files", path, key)
		}
	}
	if err := validateSecretValues(values); err != nil {
		return fmt.Errorf("env file %s: %w", path, err)
	}
	sign.RegisterSecrets((&Secrets{Values: values}).RedactionValues())
	for key, value := range values {
		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}
	return nil
}

// SecretsFromEnvironment collects known secret/env keys from the process environment.
func SecretsFromEnvironment() *Secrets {
	return secretsFromEnvironmentWith(validateSecretValues)
}

func secretsFromEnvironmentLazy() *Secrets {
	return secretsFromEnvironmentWith(validateSecretValuesLazy)
}

func secretsFromEnvironmentWith(validate func(map[string]string) error) *Secrets {
	values := map[string]string{}
	for _, key := range KnownEnvKeys {
		if value, ok := os.LookupEnv(key); ok && value != "" {
			values[key] = value
		}
	}
	secrets := &Secrets{Values: values, validationErr: validate(values)}
	sign.RegisterSecrets(secrets.RedactionValues())
	return secrets
}

// ResolveOperatorSecrets loads operator secrets from an explicit env file,
// default env file, or the allowlisted process environment.
func ResolveOperatorSecrets(ctx context.Context, defaultEnvFile, envFile string, fromProcess bool) (*Secrets, string, error) {
	if fromProcess {
		if envFile != "" {
			return nil, "", fmt.Errorf("--env-file and --env-from-process are mutually exclusive")
		}
		secrets := SecretsFromEnvironment()
		if err := secrets.ValidationError(); err != nil {
			return nil, "", err
		}
		return secrets, "process-environment", nil
	}
	path := envFile
	if path == "" {
		path = defaultEnvFile
	}
	secrets, err := ResolveEnvFileContext(ctx, path)
	if err != nil {
		return nil, path, err
	}
	return secrets, path, nil
}

// ResolveOptionalOperatorSecrets is ResolveOperatorSecrets for offline
// commands where the default env file may be absent.
func ResolveOptionalOperatorSecrets(ctx context.Context, defaultEnvFile, envFile string, fromProcess bool) (*Secrets, string, error) {
	if fromProcess {
		if envFile != "" {
			return nil, "", fmt.Errorf("--env-file and --env-from-process are mutually exclusive")
		}
		secrets := SecretsFromEnvironment()
		if err := secrets.ValidationError(); err != nil {
			return nil, "", err
		}
		return secrets, "process-environment", nil
	}
	path := envFile
	if path == "" {
		path = defaultEnvFile
		if _, err := os.Lstat(path); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, path, nil
			}
			return nil, path, err
		}
	}
	secrets, err := ResolveEnvFileContext(ctx, path)
	if err != nil {
		return nil, path, err
	}
	return secrets, path, nil
}

// ResolveEnvFileLazy parses an operator env file with the same file, mode, and
// declarative syntax checks as ResolveEnvFile, but never invokes op:// secret
// providers and preserves unresolved op:// values verbatim.
func ResolveEnvFileLazy(path string) (*Secrets, error) {
	return resolveEnvFileLazyContext(context.Background(), path)
}

func resolveEnvFileLazyContext(ctx context.Context, path string) (*Secrets, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("resolve env file %s: %w", path, err)
	}
	file, err := openEnvFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("read env file %s: %w", path, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("resolve env file %s: %w", path, err)
	}
	secrets, err := parseDeclarativeEnvFileLazy(ctx, path, data)
	if err != nil {
		return nil, err
	}
	sign.RegisterSecrets(secrets.RedactionValues())
	return secrets, nil
}

// ResolveOptionalOperatorSecretsLazy is ResolveOptionalOperatorSecrets without
// op:// provider execution, for structural read-only queries such as config get
// and recover --plan.
func ResolveOptionalOperatorSecretsLazy(ctx context.Context, defaultEnvFile, envFile string, fromProcess bool) (*Secrets, string, error) {
	if fromProcess {
		if envFile != "" {
			return nil, "", fmt.Errorf("--env-file and --env-from-process are mutually exclusive")
		}
		secrets := secretsFromEnvironmentLazy()
		if err := secrets.ValidationError(); err != nil {
			return nil, "", err
		}
		return secrets, "process-environment", nil
	}
	path := envFile
	if path == "" {
		path = defaultEnvFile
		if _, err := os.Lstat(path); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, path, nil
			}
			return nil, path, err
		}
	}
	secrets, err := resolveEnvFileLazyContext(ctx, path)
	if err != nil {
		return nil, path, err
	}
	return secrets, path, nil
}

// SecretEnvKeys are the known env-file keys whose values must never be logged.
// Non-secret settings such as AWS_DEFAULT_REGION and FUDGE_ALLOW_INSECURE_S3
// are intentionally excluded so redaction cannot corrupt ordinary diagnostics.
var SecretEnvKeys = map[string]bool{
	"AWS_SECRET_ACCESS_KEY":               true,
	"FUDGE_S3_WRITE_SECRET_ACCESS_KEY":    true,
	"FUDGE_S3_PEER_SECRET_ACCESS_KEY":     true,
	"FUDGE_S3_READONLY_SECRET_ACCESS_KEY": true,
	"FUDGE_S3_SECRET_ACCESS_KEY":          true,
	"RESTIC_PASSWORD":                     true,
	"RESTIC_PASSWORD_PEER":                true,
	"RESTIC_PASSWORD_DRILL":               true,
	"RESTIC_PASSWORD_LIVE_TARGET":         true,
	"RESTIC_PASSWORD_COORDINATOR":         true,
	"FUDGE_SIGNING_PRIVATE_KEY":           true,
	"HEALTHCHECKS_API_KEY":                true,
	"HEALTHCHECKS_PING_KEY":               true,
	"HEALTHCHECKS_PING_URL_BACKUP":        true,
	"HEALTHCHECKS_PING_URL_OFFLINE_DRILL": true,
	"HEALTHCHECKS_PING_URL_LIVE_DRILL":    true,
}

// RedactionValues returns non-empty secret values from the explicit secret-key
// allowlist that must never be logged, including the normalized signing seed
// derived from a PEM or base64 private key.
func (s *Secrets) RedactionValues() []string {
	if s == nil {
		return nil
	}
	seen := map[string]bool{}
	values := make([]string, 0, len(s.Values)+1)
	add := func(value string) {
		if len(value) < 4 || seen[value] {
			return
		}
		seen[value] = true
		values = append(values, value)
	}
	for key, value := range s.Values {
		if !SecretEnvKeys[key] {
			continue
		}
		add(value)
		if key == "FUDGE_SIGNING_PRIVATE_KEY" {
			if parsed, err := sign.ParsePrivateKey(value); err == nil {
				add(base64.StdEncoding.EncodeToString(parsed.Seed()))
			}
		}
	}
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	return values
}
