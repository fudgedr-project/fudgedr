package config

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/sign"
	"github.com/fudgedr-project/fudgedr/internal/sshx"
	"github.com/fudgedr-project/fudgedr/internal/testmode"
)

func (c *Config) Validate() error {
	return c.ValidateWithOptions(ValidateOptions{})
}

// ValidateWithOptions checks schema and semantic constraints without compose files.
// All semantic errors are accumulated and returned as a joined error.
func (c *Config) ValidateWithOptions(opts ValidateOptions) error {
	c.applySingleHostDefaults()
	if strings.TrimSpace(c.Quiesce.StopGrace) == "" {
		c.Quiesce.StopGrace = "30s"
	}
	checks := []func() error{
		c.validateCore,
		func() error { return c.validateStorageAndLease(resolveAllowInsecureS3(opts)) },
		c.validateDeadlines,
		c.validateHealthchecks,
		c.validateHosts,
		c.validateDrill,
		c.validateQuiesce,
		c.validateComposeOptOuts,
		c.validateDrivers,
		c.validateQuiesceDatastore,
		c.validateResticAndMetrics,
	}
	var errs []error
	for _, check := range checks {
		if err := check(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// applySingleHostDefaults binds an omitted coordinator and omitted driver hosts
// to the sole host of a single-host environment.
func (c *Config) validateComposeOptOuts() error {
	var errs []error
	seen := map[string]bool{}
	driverServices := map[string]string{}
	for _, name := range c.DriverNames() {
		driver := c.Drivers[name]
		if driver.Service != "" {
			if _, exists := driverServices[driver.Service]; !exists {
				driverServices[driver.Service] = name
			}
		}
	}
	for _, service := range c.Compose.EphemeralServices {
		if !serviceNamePattern.MatchString(service) {
			errs = append(errs, fmt.Errorf("[compose].ephemeral_services contains invalid service name %q", service))
			continue
		}
		if seen[service] {
			errs = append(errs, fmt.Errorf("[compose].ephemeral_services contains duplicate service %q", service))
			continue
		}
		seen[service] = true
		if driverName, ok := driverServices[service]; ok {
			errs = append(errs, fmt.Errorf("[compose].ephemeral_services must not include driver service %q (driver %q)", service, driverName))
		}
	}
	seenIgnore := map[string]bool{}
	for _, entry := range c.Compose.IgnoreMounts {
		if err := validateIgnoreMountEntry(entry); err != nil {
			errs = append(errs, err)
			continue
		}
		if seenIgnore[entry] {
			errs = append(errs, fmt.Errorf("[compose].ignore_mounts contains duplicate entry %q", entry))
			continue
		}
		seenIgnore[entry] = true
	}
	return errors.Join(errs...)
}

func validateIgnoreMountEntry(entry string) error {
	target := entry
	if !strings.HasPrefix(entry, "/") {
		separator := strings.IndexByte(entry, ':')
		if separator <= 0 || separator == len(entry)-1 {
			return fmt.Errorf("[compose].ignore_mounts entry %q must be an absolute target or service:/target", entry)
		}
		if !serviceNamePattern.MatchString(entry[:separator]) {
			return fmt.Errorf("[compose].ignore_mounts entry %q has invalid service name", entry)
		}
		target = entry[separator+1:]
	}
	if !strings.HasPrefix(target, "/") {
		return fmt.Errorf("[compose].ignore_mounts entry %q must target an absolute path", entry)
	}
	return nil
}

func (c *Config) validateQuiesceDatastore() error {
	var errs []error
	for _, service := range c.Quiesce.Services {
		for _, name := range c.DriverNames() {
			driver := c.Drivers[name]
			if driver.Service == service && isDatabaseDriverType(driver.Type) && driver.Type != "sqlite" {
				errs = append(errs, fmt.Errorf("[quiesce].services must not include datastore service %q (component %q uses %s logical backup)", service, name, driver.Type))
			}
		}
	}
	return errors.Join(errs...)
}

func (c *Config) validateCore() error {
	var errs []error
	if c.Schema != SchemaVersion {
		errs = append(errs, fmt.Errorf("schema must be %d, got %d", SchemaVersion, c.Schema))
	}
	if strings.TrimSpace(c.UncloudContext) == "" {
		errs = append(errs, fmt.Errorf("uncloud_context is required"))
	}
	if strings.TrimSpace(c.Project.Name) == "" {
		errs = append(errs, fmt.Errorf("[project].name is required"))
	} else if err := ValidateName(c.Project.Name); err != nil {
		errs = append(errs, fmt.Errorf("[project].name: %w", err))
	}
	if strings.TrimSpace(c.Project.Coordinator) == "" {
		errs = append(errs, fmt.Errorf("[project].coordinator is required"))
	}
	if _, err := ParseSchedule(c.Project.Schedule); err != nil {
		errs = append(errs, fmt.Errorf("[project].schedule: %w", err))
	}
	if len(c.Project.Compose) == 0 && !c.allowMissingCompose {
		errs = append(errs, fmt.Errorf("[project].compose is required"))
	}
	return errors.Join(errs...)
}

// Spec: CFG-026, CFG-027
func (c *Config) validateResticAndMetrics() error {
	var errs []error
	if c.Restic.LimitUpload < 0 {
		errs = append(errs, fmt.Errorf("[restic].limit_upload must be >= 0, got %d", c.Restic.LimitUpload))
	}
	if c.Restic.LimitDownload < 0 {
		errs = append(errs, fmt.Errorf("[restic].limit_download must be >= 0, got %d", c.Restic.LimitDownload))
	}
	if c.Metrics.Textfile != "" && !filepath.IsAbs(c.Metrics.Textfile) {
		errs = append(errs, fmt.Errorf("[metrics].textfile must be an absolute path, got %q", c.Metrics.Textfile))
	}
	return errors.Join(errs...)
}

func resolveAllowInsecureS3(opts ValidateOptions) bool {
	if opts.AllowInsecureS3 != nil {
		return *opts.AllowInsecureS3
	}
	return os.Getenv("FUDGE_ALLOW_INSECURE_S3") == "1" && testmode.Enabled()
}

var bucketNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// ValidateBucketName enforces S3 bucket naming and rejects IAM policy metacharacters.
func ValidateBucketName(name string) error {
	if !bucketNamePattern.MatchString(name) {
		return fmt.Errorf("bucket name %q must be 3-63 lowercase letters, digits, dots, or hyphens and start and end with a letter or digit", name)
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, "/*?$") {
		return fmt.Errorf("bucket name %q contains forbidden characters or traversal", name)
	}
	return nil
}

func (c *Config) validateStorageAndLease(allowInsecureS3 bool) error {
	var errs []error
	if c.Retention.KeepLast < 1 {
		errs = append(errs, fmt.Errorf("[retention].keep_last must be >= 1"))
	}
	if c.Retention.KeepFailedDays < 0 {
		errs = append(errs, fmt.Errorf("[retention].keep_failed_days must be >= 0"))
	}
	endpoint := strings.TrimSpace(c.S3.Endpoint)
	bucket := strings.TrimSpace(c.S3.Bucket)
	if endpoint == "" || bucket == "" {
		errs = append(errs, fmt.Errorf("[s3].endpoint and [s3].bucket are required"))
	} else if err := ValidateEndpointURLWithOption(c.S3.Endpoint, allowInsecureS3); err != nil {
		errs = append(errs, fmt.Errorf("[s3].endpoint: %w", err))
	}
	if bucket != "" {
		if err := ValidateBucketName(c.S3.Bucket); err != nil {
			errs = append(errs, fmt.Errorf("[s3].bucket: %w", err))
		}
	}
	if err := c.validateSigningConfig(); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, c.validateLeaseAndValidation()...)
	return errors.Join(errs...)
}

func (c *Config) validateLeaseAndValidation() []error {
	var errs []error
	if c.Lease.TTL == "" {
		c.Lease.TTL = "15m"
	}
	ttl, err := ParseDuration(c.Lease.TTL)
	if err != nil {
		errs = append(errs, fmt.Errorf("[lease].ttl: %w", err))
	} else if ttl < 2*time.Minute {
		errs = append(errs, fmt.Errorf("[lease].ttl must be at least 2m"))
	} else if ttl > 24*time.Hour {
		errs = append(errs, fmt.Errorf("[lease].ttl must be at most 24h"))
	}
	if c.Validation.ReadDataSubset != "" && !validReadDataSubset(c.Validation.ReadDataSubset) {
		errs = append(errs, fmt.Errorf("[validation].read_data_subset has invalid value %q", c.Validation.ReadDataSubset))
	}
	return errs
}

func (c *Config) validateSigningConfig() error {
	if strings.TrimSpace(c.Signing.PublicKey) == "" {
		return fmt.Errorf("[signing].public_key is required")
	}
	primaryKey, err := sign.ParsePublicKey(c.Signing.PublicKey)
	if err != nil {
		return fmt.Errorf("[signing].public_key: %w", err)
	}
	seenKeys := map[string]bool{string(primaryKey): true}
	for index, encoded := range c.Signing.TrustedPublicKeys {
		parsed, err := sign.ParsePublicKey(encoded)
		if err != nil {
			return fmt.Errorf("[signing].trusted_public_keys[%d]: %w", index, err)
		}
		if seenKeys[string(parsed)] {
			return fmt.Errorf("[signing].trusted_public_keys[%d] duplicates another trusted key", index)
		}
		seenKeys[string(parsed)] = true
	}
	for index, encoded := range c.Signing.HistoricalPublicKeys {
		parsedKey, err := parseHistoricalPublicKey(encoded)
		if err != nil {
			return fmt.Errorf("[signing].historical_public_keys[%d]: %w", index, err)
		}
		if seenKeys[parsedKey] {
			return fmt.Errorf("[signing].historical_public_keys[%d] duplicates another verification key", index)
		}
		seenKeys[parsedKey] = true
	}
	return nil
}

// parseHistoricalPublicKey parses "<base64-ed25519-public-key>@<RFC3339-timestamp>"
// and returns the verification key.
func parseHistoricalPublicKey(encoded string) (string, error) {
	trimmed := strings.TrimSpace(encoded)
	separator := strings.LastIndexByte(trimmed, '@')
	if separator <= 0 || separator == len(trimmed)-1 {
		return "", fmt.Errorf("historical key must be <public-key>@<revoked-at RFC3339>")
	}
	publicKey, err := sign.ParsePublicKey(trimmed[:separator])
	if err != nil {
		return "", err
	}
	if _, err := time.Parse(time.RFC3339Nano, trimmed[separator+1:]); err != nil {
		return "", fmt.Errorf("revoked_at: %w", err)
	}
	return string(publicKey), nil
}

func (c *Config) validateHealthchecks() error {
	var errs []error
	if c.Healthchecks.Period != "" {
		if _, err := ParseDuration(c.Healthchecks.Period); err != nil {
			errs = append(errs, fmt.Errorf("[healthchecks].period: %w", err))
		}
	}
	if c.Healthchecks.Grace != "" {
		if _, err := ParseDuration(c.Healthchecks.Grace); err != nil {
			errs = append(errs, fmt.Errorf("[healthchecks].grace: %w", err))
		}
	}
	return errors.Join(errs...)
}

var readDataSubsetBytesPattern = regexp.MustCompile(`^[1-9][0-9]*[bBkKmMgGtT]?$`)

func validReadDataSubset(value string) bool {
	if strings.HasSuffix(value, "%") {
		number := strings.TrimSuffix(value, "%")
		parsed, err := strconv.ParseFloat(number, 64)
		return err == nil && parsed > 0 && parsed <= 100
	}
	if strings.Contains(value, "/") {
		parts := strings.Split(value, "/")
		if len(parts) != 2 {
			return false
		}
		numerator, numeratorOK := parsePositiveDecimal(parts[0])
		denominator, denominatorOK := parsePositiveDecimal(parts[1])
		return numeratorOK && denominatorOK && numerator >= 1 && numerator <= denominator && denominator <= 256
	}
	return readDataSubsetBytesPattern.MatchString(value)
}

func parsePositiveDecimal(value string) (int, bool) {
	if value == "" {
		return 0, false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed <= 0 {
		return 0, false
	}
	return parsed, true
}

func (c *Config) validateHosts() error {
	var errs []error
	if len(c.Hosts) == 0 {
		errs = append(errs, fmt.Errorf("at least one [hosts.<machine>] entry is required"))
	} else if _, ok := c.Hosts[c.Project.Coordinator]; !ok {
		errs = append(errs, fmt.Errorf("coordinator %q must be declared under [hosts.<machine>]", c.Project.Coordinator))
	}
	identities := map[string]string{}
	for _, name := range c.HostList() {
		host := c.Hosts[name]
		if strings.TrimSpace(name) == "" {
			errs = append(errs, fmt.Errorf("host machine name is required"))
			continue
		}
		if err := validateSSH(host.SSH); err != nil {
			errs = append(errs, fmt.Errorf("[hosts.%s].ssh: %w", name, err))
		} else {
			identity := SSHHostIdentity(host.SSH)
			if other, exists := identities[identity]; exists && other != name {
				errs = append(errs, fmt.Errorf("[hosts.%s].ssh aliases [hosts.%s].ssh (%s)", name, other, identity))
			}
			identities[identity] = name
		}
		if err := validateHostKey(host.HostKey); err != nil {
			errs = append(errs, fmt.Errorf("[hosts.%s].host_key: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

func validateSSH(value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("ssh is required")
	}
	if strings.HasPrefix(value, "-") {
		return fmt.Errorf("ssh %q must not begin with '-'", value)
	}
	if strings.IndexFunc(value, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("ssh %q contains whitespace or control characters", value)
	}
	if strings.Count(value, "@") != 1 {
		return fmt.Errorf("ssh %q must be user@host", value)
	}
	parts := strings.SplitN(value, "@", 2)
	user, hostPort := parts[0], parts[1]
	if !sshUserPattern.MatchString(user) {
		return fmt.Errorf("ssh user %q is invalid", user)
	}
	host, port, err := splitSSHHostPort(hostPort)
	if err != nil {
		return err
	}
	if host == "" {
		return fmt.Errorf("ssh host is required")
	}
	if port != "" {
		parsed, parseErr := strconv.Atoi(port)
		if parseErr != nil || parsed < 1 || parsed > 65535 {
			return fmt.Errorf("ssh port %q is invalid", port)
		}
	}
	if strings.Trim(host, "0123456789.") == "" {
		addr, addrErr := netip.ParseAddr(host)
		if addrErr != nil || !addr.Is4() {
			return fmt.Errorf("ssh host %q is not a valid IPv4 address", host)
		}
		return nil
	}
	if addr, addrErr := netip.ParseAddr(host); addrErr == nil {
		if !addr.Is6() {
			return fmt.Errorf("ssh host %q is invalid", host)
		}
		return nil
	}
	if !hostnamePattern.MatchString(host) {
		return fmt.Errorf("ssh host %q is invalid", host)
	}
	return nil
}

func splitSSHHostPort(value string) (string, string, error) {
	if strings.HasPrefix(value, "[") {
		closeIndex := strings.LastIndex(value, "]")
		if closeIndex < 0 {
			return "", "", fmt.Errorf("ssh host %q is missing closing bracket", value)
		}
		host := value[1:closeIndex]
		rest := value[closeIndex+1:]
		if rest == "" {
			return host, "", nil
		}
		if !strings.HasPrefix(rest, ":") || len(rest) == 1 {
			return "", "", fmt.Errorf("ssh host %q has invalid port", value)
		}
		return host, rest[1:], nil
	}
	if strings.Count(value, ":") == 1 {
		parts := strings.SplitN(value, ":", 2)
		return parts[0], parts[1], nil
	}
	return value, "", nil
}

func validateHostKey(hostKey string) error {
	if strings.TrimSpace(hostKey) == "" {
		return nil
	}
	keyLines := 0
	for lineNumber, raw := range strings.Split(hostKey, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := validateHostKeyLine(lineNumber+1, strings.Fields(line)); err != nil {
			return err
		}
		keyLines++
	}
	if keyLines == 0 {
		return fmt.Errorf("host_key must contain at least one key line")
	}
	return nil
}

func validateHostKeyLine(lineNumber int, fields []string) error {
	if len(fields) == 0 {
		return fmt.Errorf("line %d is empty", lineNumber)
	}
	for _, field := range fields {
		if strings.IndexFunc(field, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return fmt.Errorf("line %d contains control characters", lineNumber)
		}
	}
	keyIndex := 0
	if !sshx.IsKnownHostKeyType(fields[0]) {
		if len(fields) < 3 {
			return fmt.Errorf("line %d must be 'keytype base64 [comment]' or 'host keytype base64 [comment]'", lineNumber)
		}
		if err := sshx.ValidateKnownHostsHostToken(fields[0]); err != nil {
			return fmt.Errorf("line %d: invalid host token %q: %w", lineNumber, fields[0], err)
		}
		keyIndex = 1
	}
	if len(fields) < keyIndex+2 {
		return fmt.Errorf("line %d is missing key data", lineNumber)
	}
	if !sshx.IsKnownHostKeyType(fields[keyIndex]) {
		return fmt.Errorf("line %d: unsupported key type %q", lineNumber, fields[keyIndex])
	}
	decoded, err := base64.StdEncoding.DecodeString(fields[keyIndex+1])
	if err != nil || len(decoded) == 0 {
		return fmt.Errorf("line %d: key data is not valid non-empty base64", lineNumber)
	}
	return nil
}

func (c *Config) validateDrill() error {
	drill := &c.Drill
	applyDrillDefaults(drill)
	var errs []error
	if drill.InstallDocker {
		errs = append(errs, fmt.Errorf("[drill].install_docker is deprecated and unsupported; provision Docker via IaC and remove install_docker = true"))
	}
	if strings.TrimSpace(drill.LiveTargetEnv) != "" {
		if err := ValidateName(drill.LiveTargetEnv); err != nil {
			errs = append(errs, fmt.Errorf("[drill].live_target_env: %w", err))
		}
	}
	if drill.Host != "" {
		if err := validateSSH(drill.Host); err != nil {
			errs = append(errs, fmt.Errorf("[drill].host: %w", err))
		}
	}
	if err := validateHostKey(drill.HostKey); err != nil {
		errs = append(errs, fmt.Errorf("[drill].host_key: %w", err))
	}
	if err := validateLiveVerifyCommand(drill.LiveVerifyCommand); err != nil {
		errs = append(errs, err)
	}
	if err := validateDrillTarget(c, drill); err != nil {
		errs = append(errs, err)
	}
	if _, _, err := ParseCadence(drill.OfflineEvery); err != nil {
		errs = append(errs, fmt.Errorf("[drill].offline_every: %w", err))
	}
	if _, _, err := ParseCadence(drill.LiveEvery); err != nil {
		errs = append(errs, fmt.Errorf("[drill].live_every: %w", err))
	}
	if _, err := ParseDuration(drill.Grace); err != nil {
		errs = append(errs, fmt.Errorf("[drill].grace: %w", err))
	}
	return errors.Join(errs...)
}

func validateLiveTargetOverlayLiveVerify(overlay, merged map[string]any) error {
	overlayDrill, _ := overlay["drill"].(map[string]any)
	if overlayDrill == nil {
		return nil
	}
	mergedDrill, _ := merged["drill"].(map[string]any)
	liveTarget, _ := mergedDrill["live_target"].(bool)
	if !liveTarget {
		return nil
	}
	if _, declared := overlayDrill["live_verify_command"]; declared {
		return fmt.Errorf("[drill].live_verify_command may only be declared in the production config, not a live-target overlay")
	}
	if _, declared := overlayDrill["host_key"]; declared {
		return fmt.Errorf("[drill].host_key may only be declared in the production config, not a live-target overlay")
	}
	return nil
}

func validateLiveVerifyCommand(command string) error {
	if command == "" {
		return nil
	}
	if strings.TrimSpace(command) == "" {
		return fmt.Errorf("[drill].live_verify_command must not be blank")
	}
	if strings.ContainsAny(command, "\x00\r\n") {
		return fmt.Errorf("[drill].live_verify_command must not contain NUL or newline control characters")
	}
	return nil
}

func validateDrillTarget(c *Config, drill *DrillConfig) error {
	// CFG-024 exempts live-target overlays from CFG-014 drill host and cadence requirements.
	if drill.LiveTarget {
		return validateLiveTargetDrillConfig(c)
	}
	if strings.TrimSpace(drill.Host) == "" && drill.OfflineEvery != "off" {
		return fmt.Errorf("[drill].host is required unless [drill].offline_every = \"off\"")
	}
	if drill.LiveEvery == "off" {
		return validateDrillHostSeparation(c, drill.Host)
	}
	if strings.TrimSpace(drill.LiveContext) == "" {
		return fmt.Errorf("[drill].live_context is required unless [drill].live_every = \"off\"")
	}
	if drill.LiveContext == c.UncloudContext {
		return fmt.Errorf("[drill].live_context must not equal production uncloud_context %q", c.UncloudContext)
	}
	return validateDrillHostSeparation(c, drill.Host)
}

func validateLiveTargetDrillConfig(c *Config) error {
	if len(c.Hosts) != 1 {
		return fmt.Errorf("[drill].live_target requires a single host, found %d (if this live-target overlay inherits production hosts, set replace_hosts = true in the overlay)", len(c.Hosts))
	}
	targetHost := ""
	for name := range c.Hosts {
		targetHost = name
	}
	for _, name := range c.DriverNames() {
		driver := c.Drivers[name]
		if driver.Host != targetHost {
			return fmt.Errorf("[drill].live_target requires all components assigned to host %q; component %q is assigned to %q (if this live-target overlay inherits production drivers, set replace_drivers = true in the overlay)", targetHost, name, driver.Host)
		}
	}
	return nil
}

func validateDrillHostSeparation(c *Config, drillHost string) error {
	if drillHost == "" {
		return nil
	}
	drillIdentity := SSHHostIdentity(drillHost)
	for _, name := range c.HostList() {
		host := c.Hosts[name]
		if drillIdentity == SSHHostIdentity(host.SSH) {
			return fmt.Errorf("[drill].host %q must not equal production host %q ssh target", drillHost, name)
		}
	}
	return nil
}

// SSHHostIdentity returns a canonical comparison key for an SSH target: the
// lowercased host (or canonical IP) without user, trailing dot, or port.
func SSHHostIdentity(value string) string {
	trimmed := strings.TrimSpace(value)
	if index := strings.LastIndex(trimmed, "@"); index >= 0 {
		trimmed = trimmed[index+1:]
	}
	host, _, err := splitSSHHostPort(trimmed)
	if err != nil {
		host = trimmed
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String()
	}
	return host
}

const sshHostLookupTimeout = 2 * time.Second

var sshHostAddressCache sync.Map

// ResolveSSHHostAddresses returns the canonical IP addresses for an SSH
// target's host. IP literals return themselves; hostnames are resolved with a
// bounded, process-cached lookup. DNS failures are best-effort and return nil.
func ResolveSSHHostAddresses(value string) []string {
	identity := SSHHostIdentity(value)
	if identity == "" {
		return nil
	}
	if addr, err := netip.ParseAddr(identity); err == nil {
		return []string{addr.Unmap().String()}
	}
	if cached, ok := sshHostAddressCache.Load(identity); ok {
		return append([]string(nil), cached.([]string)...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), sshHostLookupTimeout)
	defer cancel()
	resolved, err := net.DefaultResolver.LookupHost(ctx, identity)
	addresses := make([]string, 0, len(resolved))
	if err == nil {
		seen := map[string]bool{}
		for _, entry := range resolved {
			addr, parseErr := netip.ParseAddr(entry)
			if parseErr != nil {
				continue
			}
			canonical := addr.Unmap().String()
			if !seen[canonical] {
				seen[canonical] = true
				addresses = append(addresses, canonical)
			}
		}
	}
	sshHostAddressCache.Store(identity, addresses)
	return append([]string(nil), addresses...)
}

func resolveSSHHostAddressSets(values []string) map[string][]string {
	results := make(map[string][]string, len(values))
	identities := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		identity := SSHHostIdentity(value)
		if identity == "" || seen[identity] {
			continue
		}
		seen[identity] = true
		identities = append(identities, identity)
	}
	var mutex sync.Mutex
	var waitGroup sync.WaitGroup
	for _, identity := range identities {
		waitGroup.Add(1)
		go func(identity string) {
			defer waitGroup.Done()
			addresses := ResolveSSHHostAddresses(identity)
			mutex.Lock()
			results[identity] = addresses
			mutex.Unlock()
		}(identity)
	}
	waitGroup.Wait()
	return results
}

// ValidateLiveTargetHostIsolation verifies every live-target host SSH target is
// distinct from production hosts and the standalone drill host by canonical SSH
// identity and by resolved IP address set.
func ValidateLiveTargetHostIsolation(production, live *Config) error {
	if production == nil || live == nil {
		return fmt.Errorf("live-target isolation requires production and live-target configs")
	}
	productionHosts := map[string]string{}
	sshTargets := make([]string, 0, len(production.Hosts)+len(live.Hosts)+1)
	for _, name := range production.HostList() {
		host := production.Hosts[name]
		if identity := SSHHostIdentity(host.SSH); identity != "" {
			productionHosts[identity] = name
		}
		sshTargets = append(sshTargets, host.SSH)
	}
	drillIdentity := SSHHostIdentity(production.Drill.Host)
	if production.Drill.Host != "" {
		sshTargets = append(sshTargets, production.Drill.Host)
	}
	for _, name := range live.HostList() {
		sshTargets = append(sshTargets, live.Hosts[name].SSH)
	}
	addressSets := resolveSSHHostAddressSets(sshTargets)
	productionAddresses := productionHostAddresses(production, addressSets)
	drillAddresses := sshAddressSet(addressSets[drillIdentity])
	for _, name := range live.HostList() {
		host := live.Hosts[name]
		if err := validateLiveTargetHost(name, host.SSH, production.Drill.Host, productionHosts, productionAddresses, drillAddresses, addressSets); err != nil {
			return err
		}
	}
	return nil
}

func productionHostAddresses(production *Config, addressSets map[string][]string) map[string]string {
	addresses := map[string]string{}
	for name, host := range production.Hosts {
		for _, address := range addressSets[SSHHostIdentity(host.SSH)] {
			addresses[address] = name
		}
	}
	return addresses
}

func sshAddressSet(addresses []string) map[string]bool {
	set := make(map[string]bool, len(addresses))
	for _, address := range addresses {
		set[address] = true
	}
	return set
}

func validateLiveTargetHost(name, sshTarget, drillHost string, productionHosts, productionAddresses map[string]string, drillAddresses map[string]bool, addressSets map[string][]string) error {
	identity := SSHHostIdentity(sshTarget)
	if identity == "" {
		return fmt.Errorf("live-target host %s has empty SSH target", name)
	}
	if productionHost, ok := productionHosts[identity]; ok {
		return fmt.Errorf("live-target host %s (%s) must be distinct from production host %q ssh target", name, sshTarget, productionHost)
	}
	if drillIdentity := SSHHostIdentity(drillHost); drillIdentity != "" && identity == drillIdentity {
		return fmt.Errorf("live-target host %s (%s) must be distinct from [drill].host %q", name, sshTarget, drillHost)
	}
	for _, address := range addressSets[identity] {
		if productionHost, ok := productionAddresses[address]; ok {
			return fmt.Errorf("live-target host %s (%s) resolves to production host %q address %s", name, sshTarget, productionHost, address)
		}
		if drillAddresses[address] {
			return fmt.Errorf("live-target host %s (%s) resolves to [drill].host %q address %s", name, sshTarget, drillHost, address)
		}
	}
	return nil
}

// ResolveLiveTargetSourceEnv finds the unique non-live-target sibling overlay
// with the same project and [drill].live_context matching the live target's
// uncloud_context.
// ValidateLiveTargetIsolation resolves [drill].live_context in the operator's
// sibling overlays and verifies the live-target host is distinct from every
// production host and the standalone drill host. It is an operator-side check
// and must not be called from host-side merged config loading.
func ValidateLiveTargetIsolation(configPath string, production *Config) error {
	return ValidateLiveTargetIsolationWithOptions(configPath, production, LoadOptions{})
}

// ValidateLiveTargetIsolationWithOptions is ValidateLiveTargetIsolation with
// explicit load options for live-target overlay discovery.
func ValidateLiveTargetIsolationWithOptions(configPath string, production *Config, base LoadOptions) error {
	if production == nil || production.Drill.LiveTarget {
		return nil
	}
	if strings.TrimSpace(production.Drill.LiveEvery) == "off" {
		return nil
	}
	liveContext := strings.TrimSpace(production.Drill.LiveContext)
	if liveContext == "" {
		return fmt.Errorf("[drill].live_context is required")
	}
	envName, liveConfig, err := FindLiveTargetEnvWithOptions(configPath, liveContext, base)
	if err != nil {
		return fmt.Errorf("[drill].live_context %q: %w", liveContext, err)
	}
	if liveConfig.Project.Name != production.Project.Name {
		return fmt.Errorf("live-target env %s project %q does not match production project %q", envName, liveConfig.Project.Name, production.Project.Name)
	}
	if liveConfig.UncloudContext != liveContext {
		return fmt.Errorf("live-target env %s uncloud_context %q does not match [drill].live_context %q", envName, liveConfig.UncloudContext, liveContext)
	}
	if err := validateLiveTargetConfigParity(envName, production, liveConfig); err != nil {
		return err
	}
	return ValidateLiveTargetHostIsolation(production, liveConfig)
}

func validateLiveTargetConfigParity(envName string, production, liveConfig *Config) error {
	productionKey, err := sign.ParsePublicKey(production.Signing.PublicKey)
	if err != nil {
		return fmt.Errorf("production [signing].public_key: %w", err)
	}
	liveKey, err := sign.ParsePublicKey(liveConfig.Signing.PublicKey)
	if err != nil {
		return fmt.Errorf("live-target env %s [signing].public_key: %w", envName, err)
	}
	if !bytes.Equal(productionKey, liveKey) {
		return fmt.Errorf("live-target env %s signing.public_key must match production signing.public_key", envName)
	}
	if liveConfig.S3.Endpoint != production.S3.Endpoint || liveConfig.S3.Bucket != production.S3.Bucket {
		return fmt.Errorf("live-target env %s [s3] endpoint and bucket must match production", envName)
	}
	return nil
}

func (c *Config) validateQuiesce() error {
	stopGrace, err := ParseDuration(c.Quiesce.StopGrace)
	if err != nil {
		return fmt.Errorf("[quiesce].stop_grace: %w", err)
	}
	if stopGrace > 10*time.Minute {
		return fmt.Errorf("[quiesce].stop_grace must be at most 10m")
	}
	seen := map[string]bool{}
	for _, service := range c.Quiesce.Services {
		if !serviceNamePattern.MatchString(service) {
			return fmt.Errorf("[quiesce].services contains invalid service name %q", service)
		}
		if seen[service] {
			return fmt.Errorf("[quiesce].services contains duplicate service %q", service)
		}
		seen[service] = true
	}
	return nil
}

func (c *Config) validateDrivers() error {
	if len(c.Drivers) == 0 {
		return fmt.Errorf("at least one [drivers.<name>] entry is required")
	}
	names := map[string]string{}
	aliases := map[string]string{}
	sanitizedNames := map[string]string{}
	var errs []error
	for _, name := range c.DriverNames() {
		driver := c.Drivers[name]
		if !componentNamePattern.MatchString(name) {
			errs = append(errs, fmt.Errorf("invalid component name %q", name))
			continue
		}
		sanitized := sanitizedDriverIdentifier(name)
		if other, exists := sanitizedNames[sanitized]; exists && other != name {
			errs = append(errs, fmt.Errorf("component names %q and %q collide on sanitized identifier %q", other, name, sanitized))
		}
		sanitizedNames[sanitized] = name
		if err := normalizePathDriver(c, name, &driver); err != nil {
			errs = append(errs, err)
		}
		if err := c.validateDriver(name, driver); err != nil {
			errs = append(errs, err)
		}
		names[name] = name
		if err := registerAliases(name, driver.Aliases, aliases); err != nil {
			errs = append(errs, err)
		}
	}
	if err := validateAliasCollisions(names, aliases); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func normalizePathDriver(c *Config, name string, driver *DriverConfig) error {
	if driver.Type != "path" || driver.Path == "" {
		return nil
	}
	cleaned := cleanConfiguredPath(driver.Path)
	if cleaned == "/" || cleaned == "." {
		return fmt.Errorf("path driver %q path must not be root", name)
	}
	driver.Path = cleaned
	c.Drivers[name] = *driver
	return nil
}

var driverIdentifierPattern = regexp.MustCompile(`[^A-Za-z0-9_]`)

// sanitizedDriverIdentifier matches the database-name component truncation used
// by drivers.databaseObjectName for the standard 23-character operation ID so
// collision checks reject names that would share a deterministic database name.
func sanitizedDriverIdentifier(value string) string {
	sanitized := driverIdentifierPattern.ReplaceAllString(value, "_")
	if sanitized == "" {
		return "x"
	}
	if len(sanitized) > 26 {
		sanitized = sanitized[:26]
	}
	return sanitized
}

func registerAliases(name string, list []string, aliases map[string]string) error {
	for _, alias := range list {
		if !componentNamePattern.MatchString(alias) {
			return fmt.Errorf("driver %q has invalid alias %q", name, alias)
		}
		if other, exists := aliases[alias]; exists {
			return fmt.Errorf("alias %q is declared by both %q and %q", alias, other, name)
		}
		aliases[alias] = name
	}
	return nil
}

func validateAliasCollisions(names, aliases map[string]string) error {
	aliasNames := make([]string, 0, len(aliases))
	for alias := range aliases {
		aliasNames = append(aliasNames, alias)
	}
	sort.Strings(aliasNames)
	var errs []error
	for _, alias := range aliasNames {
		owner := aliases[alias]
		if _, exists := names[alias]; exists && alias != owner {
			errs = append(errs, fmt.Errorf("alias %q declared by component %q collides with component name %q", alias, owner, alias))
		}
	}
	return errors.Join(errs...)
}

func (c *Config) validateDriver(name string, driver DriverConfig) error {
	if _, ok := c.Hosts[driver.Host]; !ok {
		return fmt.Errorf("driver %q assigned to unknown host %q", name, driver.Host)
	}
	if strings.TrimSpace(driver.Service) == "" {
		return fmt.Errorf("driver %q requires service", name)
	}
	switch driver.Type {
	case "postgres", "mysql":
		return validateDatabaseDriver(name, driver)
	case "sqlite":
		return validateSQLiteDriver(name, driver)
	case "volume":
		return validateVolumeDriverConfig(name, driver)
	case "path":
		return validatePathDriverConfig(name, driver)
	default:
		return fmt.Errorf("driver %q has unsupported type %q (want postgres, mysql, sqlite, volume, or path)", name, driver.Type)
	}
}

func validateDatabaseDriver(name string, driver DriverConfig) error {
	if driver.Image != "" && !validImageReference(driver.Image) {
		return fmt.Errorf("driver %q image %q is invalid", name, driver.Image)
	}
	if driver.HostPath != "" || driver.HelperImage != "" {
		return fmt.Errorf("driver %q of type %s cannot declare host_path or helper_image", name, driver.Type)
	}
	if err := validateDatabaseDriverFieldScope(name, driver); err != nil {
		return err
	}
	if driver.Database != "" {
		if err := validateConfiguredDatabaseName(driver.Type, driver.Database); err != nil {
			return fmt.Errorf("driver %q: %w", name, err)
		}
	}
	if driver.DataDir != "" {
		if !path.IsAbs(driver.DataDir) {
			return fmt.Errorf("driver %q data_dir must be an absolute path", name)
		}
		if path.Clean(driver.DataDir) == "/" {
			return fmt.Errorf("driver %q data_dir must not be root", name)
		}
	}
	if driver.Type == "postgres" {
		if driver.Globals == "" {
			driver.Globals = "iac"
		}
		if driver.Globals != "iac" && driver.Globals != "tar" {
			return fmt.Errorf("driver %q globals must be iac or tar", name)
		}
		return nil
	}
	if driver.Globals != "" {
		return fmt.Errorf("driver %q of type mysql cannot declare globals", name)
	}
	return nil
}

func validateSQLiteDriver(name string, driver DriverConfig) error {
	if driver.Image != "" && !validImageReference(driver.Image) {
		return fmt.Errorf("driver %q image %q is invalid", name, driver.Image)
	}
	if driver.HelperImage != "" && !validImageReference(driver.HelperImage) {
		return fmt.Errorf("sqlite driver %q helper_image %q is invalid", name, driver.HelperImage)
	}
	if err := validateSQLiteOwnerMode(name, driver); err != nil {
		return err
	}
	if err := validateSQLitePathConfig(name, driver.Path); err != nil {
		return err
	}
	if driver.Volume != "" && driver.HostPath != "" {
		return fmt.Errorf("sqlite driver %q cannot declare both volume and host_path", name)
	}
	if driver.HostPath != "" {
		if err := validateSQLiteHostPath(name, driver.HostPath); err != nil {
			return err
		}
	}
	if driver.Database != "" || driver.Globals != "" || driver.DataDir != "" {
		return fmt.Errorf("sqlite driver %q cannot declare database, globals, or data_dir", name)
	}
	return nil
}

func validateSQLiteOwnerMode(name string, driver DriverConfig) error {
	if driver.Owner != "" && !pathOwnerPattern.MatchString(driver.Owner) {
		return fmt.Errorf("sqlite driver %q owner %q must be <uid>:<gid> numeric ids", name, driver.Owner)
	}
	if driver.Mode != "" {
		if !pathModePattern.MatchString(driver.Mode) {
			return fmt.Errorf("sqlite driver %q mode %q must be octal permission bits", name, driver.Mode)
		}
		parsed, err := strconv.ParseUint(driver.Mode, 8, 32)
		if err != nil || parsed > 0o7777 {
			return fmt.Errorf("sqlite driver %q mode %q must be between 0000 and 7777", name, driver.Mode)
		}
	}
	return nil
}

func validateSQLitePathConfig(name, value string) error {
	if value == "" || !path.IsAbs(value) {
		return fmt.Errorf("sqlite driver %q requires an absolute path", name)
	}
	if path.Clean(value) == "/" {
		return fmt.Errorf("sqlite driver %q path must not be root", name)
	}
	if path.Clean(value) != value {
		return fmt.Errorf("sqlite driver %q path %q must be clean", name, value)
	}
	if path.Dir(value) == "/" {
		return fmt.Errorf("sqlite driver %q path %q parent directory must not be root", name, value)
	}
	if strings.IndexFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("sqlite driver %q path %q contains control characters", name, value)
	}
	if strings.ContainsRune(value, '\'') {
		return fmt.Errorf("sqlite driver %q path %q must not contain single quotes", name, value)
	}
	return nil
}

func validateSQLiteHostPath(name, value string) error {
	if !filepath.IsAbs(value) {
		return fmt.Errorf("sqlite driver %q host_path must be absolute", name)
	}
	if filepath.Clean(value) != value || filepath.Clean(value) == "/" {
		return fmt.Errorf("sqlite driver %q host_path %q must be a clean non-root path", name, value)
	}
	if strings.IndexFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("sqlite driver %q host_path %q contains control characters", name, value)
	}
	return nil
}

var imageReferencePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}$`)

func validImageReference(image string) bool {
	if strings.HasPrefix(image, "-") || strings.IndexFunc(image, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return false
	}
	return imageReferencePattern.MatchString(image)
}

// ValidateResolvedDatabaseDriverImages verifies every postgres, mysql, and
// sqlite driver has a non-empty valid image after compose population.
func ValidateResolvedDatabaseDriverImages(cfg *Config) error {
	return validateDatabaseDriverImages(cfg)
}

func validateDatabaseDriverImages(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	for _, name := range cfg.DriverNames() {
		driver := cfg.Drivers[name]
		if !isDatabaseDriverType(driver.Type) {
			continue
		}
		if strings.TrimSpace(driver.Image) == "" {
			return fmt.Errorf("driver %q: %s driver requires a non-empty image", name, driver.Type)
		}
		if !validImageReference(driver.Image) {
			return fmt.Errorf("driver %q image %q is invalid", name, driver.Image)
		}
	}
	return nil
}

func validateConfiguredDatabaseName(engine, database string) error {
	if strings.HasPrefix(database, "-") {
		return fmt.Errorf("database %q must not begin with '-'", database)
	}
	if strings.IndexFunc(database, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("database %q contains control characters", database)
	}
	if engine == "postgres" && database == "postgres" {
		return fmt.Errorf("postgres database %q is reserved and cannot be a backup or restore target", database)
	}
	return nil
}

func validateVolumeDriverConfig(name string, driver DriverConfig) error {
	if driver.Image != "" && !validImageReference(driver.Image) {
		return fmt.Errorf("driver %q image %q is invalid", name, driver.Image)
	}
	if driver.HostPath != "" || driver.HelperImage != "" {
		return fmt.Errorf("volume driver %q cannot declare host_path or helper_image", name)
	}
	if driver.Owner != "" || driver.Mode != "" {
		return fmt.Errorf("volume driver %q cannot declare owner or mode", name)
	}
	if driver.Volume == "" {
		return fmt.Errorf("volume driver %q requires volume", name)
	}
	if driver.Database != "" || driver.Globals != "" || driver.Path != "" || driver.DataDir != "" {
		return fmt.Errorf("volume driver %q cannot declare database, globals, data_dir, or path", name)
	}
	return nil
}

func validateDatabaseDriverFieldScope(name string, driver DriverConfig) error {
	if driver.Owner != "" || driver.Mode != "" {
		return fmt.Errorf("driver %q of type %s cannot declare owner or mode", name, driver.Type)
	}
	if driver.Volume != "" || driver.Path != "" {
		return fmt.Errorf("driver %q of type %s cannot declare volume or path", name, driver.Type)
	}
	return nil
}

var pathOwnerPattern = regexp.MustCompile(`^[0-9]+:[0-9]+$`)
var pathModePattern = regexp.MustCompile(`^[0-7]{3,4}$`)

func validatePathDriverConfig(name string, driver DriverConfig) error {
	if driver.HostPath != "" || driver.HelperImage != "" {
		return fmt.Errorf("path driver %q cannot declare host_path or helper_image", name)
	}
	if driver.Path == "" || !filepath.IsAbs(driver.Path) {
		return fmt.Errorf("path driver %q requires an absolute path", name)
	}
	if driver.Database != "" || driver.Globals != "" || driver.Volume != "" || driver.DataDir != "" {
		return fmt.Errorf("path driver %q cannot declare database, globals, data_dir, or volume", name)
	}
	if driver.Owner != "" && !pathOwnerPattern.MatchString(driver.Owner) {
		return fmt.Errorf("path driver %q owner %q must be <uid>:<gid> numeric ids", name, driver.Owner)
	}
	if driver.Mode != "" {
		if !pathModePattern.MatchString(driver.Mode) {
			return fmt.Errorf("path driver %q mode %q must be octal permission bits", name, driver.Mode)
		}
		parsed, err := strconv.ParseUint(driver.Mode, 8, 32)
		if err != nil || parsed > 0o7777 {
			return fmt.Errorf("path driver %q mode %q must be between 0000 and 7777", name, driver.Mode)
		}
	}
	return nil
}
