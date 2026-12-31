package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const SchemaVersion = 1

// DefaultSQLiteHelperImage is the pinned sqlite3 helper image used when a
// sqlite driver does not configure helper_image.
const DefaultSQLiteHelperImage = "keinos/sqlite3@sha256:0138718854c2b65d4134b2f835e9feede6245f72064efbc86a0dc702f7850329"

const (
	ProfileRestore = "restore"
	ProfileRecover = "recover"
)

var (
	ErrUsage = errors.New("configuration error")

	componentNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	serviceNamePattern   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dailySchedulePattern = regexp.MustCompile(`^daily ([0-9]{1,2}):([0-9]{2})$`)
	everySchedulePattern = regexp.MustCompile(`^every ([1-9][0-9]*) (h|d)$`)
	safeNamePattern      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)
	sshUserPattern       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	hostnamePattern      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// ValidateName checks a project or environment name: lowercase letters, digits,
// and hyphens, starting and ending with a letter or digit, at most 32 characters.
func ValidateName(value string) error {
	if value == "" {
		return fmt.Errorf("name is required")
	}
	if len(value) > 32 {
		return fmt.Errorf("name %q exceeds 32 characters", value)
	}
	if !safeNamePattern.MatchString(value) {
		return fmt.Errorf("name %q must be lowercase letters, digits, or hyphens, starting and ending with a letter or digit", value)
	}
	return nil
}

// EnvKey returns the collision-free scoped key for a project and environment.
func EnvKey(project, env string) string {
	sum := sha256.Sum256([]byte(project + "\x00" + env))
	return project + "-" + env + "-" + hex.EncodeToString(sum[:4])
}

// ValidateEnvKeys rejects distinct environment names that derive the same scoped key.
func ValidateEnvKeys(project string, envNames []string) error {
	seen := map[string]string{}
	for _, envName := range envNames {
		key := EnvKey(project, envName)
		if other, ok := seen[key]; ok && other != envName {
			return fmt.Errorf("environment %q and %q collide on scoped key %q", other, envName, key)
		}
		seen[key] = envName
	}
	return nil
}

// Config is the merged schema-1 fudgedr configuration.
type Config struct {
	Schema         int                     `toml:"schema"`
	UncloudContext string                  `toml:"uncloud_context"`
	Project        ProjectConfig           `toml:"project"`
	Retention      RetentionConfig         `toml:"retention"`
	S3             S3Config                `toml:"s3"`
	Signing        SigningConfig           `toml:"signing"`
	Lease          LeaseConfig             `toml:"lease"`
	Validation     ValidationConfig        `toml:"validation"`
	Restic         ResticConfig            `toml:"restic"`
	Metrics        MetricsConfig           `toml:"metrics"`
	Deadlines      DeadlinesConfig         `toml:"deadlines"`
	Healthchecks   HealthchecksConfig      `toml:"healthchecks"`
	Hosts          map[string]HostConfig   `toml:"hosts"`
	Drill          DrillConfig             `toml:"drill"`
	Quiesce        QuiesceConfig           `toml:"quiesce"`
	Compose        ComposeConfig           `toml:"compose"`
	Drivers        map[string]DriverConfig `toml:"drivers"`

	allowInsecureS3     bool
	allowMissingCompose bool
}

// AllowInsecureS3 reports whether the loaded configuration explicitly opted
// into a non-loopback plain-HTTP S3 endpoint for the e2e gateway.
func (c *Config) AllowInsecureS3() bool {
	return c != nil && c.allowInsecureS3
}

type ComposeConfig struct {
	EphemeralServices []string `toml:"ephemeral_services"`
	IgnoreMounts      []string `toml:"ignore_mounts"`
}

type ProjectConfig struct {
	Name        string   `toml:"name"`
	Coordinator string   `toml:"coordinator"`
	Schedule    string   `toml:"schedule"`
	Compose     []string `toml:"compose"`
}

type RetentionConfig struct {
	KeepLast       int `toml:"keep_last"`
	KeepFailedDays int `toml:"keep_failed_days"`
}

type S3Config struct {
	Endpoint string `toml:"endpoint"`
	Bucket   string `toml:"bucket"`
}

type SigningConfig struct {
	PublicKey            string   `toml:"public_key"`
	TrustedPublicKeys    []string `toml:"trusted_public_keys"`
	HistoricalPublicKeys []string `toml:"historical_public_keys"`
}

type LeaseConfig struct {
	TTL string `toml:"ttl"`
}

// ResticConfig holds optional restic transfer limits in KiB/s.
type ResticConfig struct {
	LimitUpload   int `toml:"limit_upload"`
	LimitDownload int `toml:"limit_download"`
}

// MetricsConfig holds optional Prometheus textfile metrics configuration.
type MetricsConfig struct {
	Textfile string `toml:"textfile"`
}

type ValidationConfig struct {
	ReadDataSubset string `toml:"read_data_subset"`
	DumpParse      bool   `toml:"dump_parse"`
}

type HealthchecksConfig struct {
	Period string `toml:"period"`
	Grace  string `toml:"grace"`
}

type HostConfig struct {
	SSH     string `toml:"ssh"`
	HostKey string `toml:"host_key"`
}

type DrillConfig struct {
	Host              string `toml:"host"`
	HostKey           string `toml:"host_key"`
	LiveContext       string `toml:"live_context"`
	LiveTargetEnv     string `toml:"live_target_env"`
	InstallDocker     bool   `toml:"install_docker"`
	OfflineEvery      string `toml:"offline_every"`
	LiveEvery         string `toml:"live_every"`
	Grace             string `toml:"grace"`
	LiveTarget        bool   `toml:"live_target"`
	LiveVerifyCommand string `toml:"live_verify_command"`
}

type QuiesceConfig struct {
	Services  []string `toml:"services"`
	StopGrace string   `toml:"stop_grace"`
}

type DriverConfig struct {
	Type        string   `toml:"type"`
	Image       string   `toml:"image"`
	Host        string   `toml:"host"`
	Service     string   `toml:"service"`
	Database    string   `toml:"database"`
	Globals     string   `toml:"globals"`
	Primary     string   `toml:"primary"`
	Volume      string   `toml:"volume"`
	Path        string   `toml:"path"`
	HostPath    string   `toml:"host_path"`
	HelperImage string   `toml:"helper_image"`
	Owner       string   `toml:"owner"`
	Mode        string   `toml:"mode"`
	DataDir     string   `toml:"data_dir"`
	Aliases     []string `toml:"aliases"`
}

// ComponentID returns the stable component name.
func ComponentID(name string, d DriverConfig) string { return name }

// Schedule is a parsed canonical schedule expression.
type Schedule struct {
	Raw       string
	Kind      string
	Hour      int
	Minute    int
	EveryN    int
	EveryUnit string
	Interval  time.Duration
}

// ParseSchedule accepts daily HH:MM, hourly, and every N h/d.
func ParseSchedule(expression string) (Schedule, error) {
	trimmed := strings.TrimSpace(expression)
	if trimmed == "hourly" {
		return Schedule{Raw: trimmed, Kind: "hourly", Interval: time.Hour}, nil
	}
	if match := dailySchedulePattern.FindStringSubmatch(trimmed); match != nil {
		hour, _ := strconv.Atoi(match[1])
		minute, _ := strconv.Atoi(match[2])
		if hour > 23 || minute > 59 {
			return Schedule{}, fmt.Errorf("invalid daily time %q", trimmed)
		}
		return Schedule{
			Raw: fmt.Sprintf("daily %02d:%02d", hour, minute), Kind: "daily", Hour: hour, Minute: minute,
			Interval: 24 * time.Hour,
		}, nil
	}
	if match := everySchedulePattern.FindStringSubmatch(trimmed); match != nil {
		count, _ := strconv.Atoi(match[1])
		unit := match[2]
		if err := validateEverySchedule(count, unit); err != nil {
			return Schedule{}, err
		}
		interval := time.Duration(count) * time.Hour
		if unit == "d" {
			interval = time.Duration(count) * 24 * time.Hour
		}
		return Schedule{
			Raw: trimmed, Kind: "every", EveryN: count, EveryUnit: unit, Interval: interval,
		}, nil
	}
	return Schedule{}, fmt.Errorf("unsupported schedule %q (want daily HH:MM, hourly, or every N h/d)", expression)
}

func validateEverySchedule(count int, unit string) error {
	if count < 1 {
		return fmt.Errorf("every N %s requires N >= 1", unit)
	}
	switch unit {
	case "h":
		if 24%count != 0 {
			return fmt.Errorf("every %d h is not supported: N must divide 24 (1, 2, 3, 4, 6, 8, 12, 24)", count)
		}
	case "d":
		if count != 1 {
			return fmt.Errorf("every %d d is not supported: only every 1 d is supported", count)
		}
	default:
		return fmt.Errorf("unsupported schedule unit %q", unit)
	}
	return nil
}

// OnCalendar returns the systemd OnCalendar expression derived from the schedule.
func (s Schedule) OnCalendar() string {
	switch s.Kind {
	case "hourly":
		return "*-*-* *:00:00"
	case "daily":
		return fmt.Sprintf("*-*-* %02d:%02d:00", s.Hour, s.Minute)
	case "every":
		if s.EveryUnit == "d" {
			if s.EveryN == 1 {
				return "*-*-* 00:00:00"
			}
			return ""
		}
		switch s.EveryN {
		case 1:
			return "*-*-* *:00:00"
		case 24:
			return "*-*-* 00:00:00"
		case 0:
			return ""
		default:
			return fmt.Sprintf("*-*-* 00/%d:00:00", s.EveryN)
		}
	default:
		return ""
	}
}

// Period returns the interval between scheduled runs.
func (s Schedule) Period() time.Duration { return s.Interval }

var durationTokenPattern = regexp.MustCompile(`([0-9]+)([dhms])`)

// ParseDuration parses durations with d/h/m/s units (for example 30d, 15m, 24h).
func ParseDuration(value string) (time.Duration, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0, fmt.Errorf("empty duration")
	}
	matches := durationTokenPattern.FindAllStringSubmatch(trimmed, -1)
	if len(matches) == 0 {
		return 0, fmt.Errorf("invalid duration %q", value)
	}
	var consumed strings.Builder
	for _, match := range matches {
		consumed.WriteString(match[0])
	}
	if consumed.String() != trimmed {
		return 0, fmt.Errorf("invalid duration %q", value)
	}
	var total time.Duration
	for _, match := range matches {
		count, err := strconv.ParseUint(match[1], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: %w", value, err)
		}
		var unit time.Duration
		switch match[2] {
		case "d":
			unit = 24 * time.Hour
		case "h":
			unit = time.Hour
		case "m":
			unit = time.Minute
		case "s":
			unit = time.Second
		}
		if count > uint64(math.MaxInt64)/uint64(unit) {
			return 0, fmt.Errorf("duration overflows: %q", value)
		}
		add := time.Duration(count) * unit
		if add > time.Duration(math.MaxInt64)-total {
			return 0, fmt.Errorf("duration overflows: %q", value)
		}
		total += add
	}
	if total <= 0 {
		return 0, fmt.Errorf("duration must be positive: %q", value)
	}
	return total, nil
}

// ParseCadence parses a drill cadence value, accepting "off".
func ParseCadence(value string) (time.Duration, bool, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "off" {
		return 0, false, nil
	}
	duration, err := ParseDuration(trimmed)
	if err != nil {
		return 0, false, err
	}
	return duration, true, nil
}

// LoadOptions controls configuration loading behavior.
type LoadOptions struct {
	// AllowInsecureS3 overrides the FUDGE_ALLOW_INSECURE_S3 process environment
	// when non-nil.
	AllowInsecureS3 *bool
	// ComposeVariables supplies env-file values for compose interpolation when
	// resolving driver images during environment loading.
	ComposeVariables map[string]string
	// IgnoreEnvFileOptIn prevents live-target sibling discovery from reading
	// env.<env>.sh for FUDGE_ALLOW_INSECURE_S3 opt-ins. It is set when the
	// selected secret source is explicit (--env-file/FUDGE_ENV_FILE) or process
	// environment (--env-from-process/FUDGE_SECRETS_FROM_ENV).
	IgnoreEnvFileOptIn bool
	// skipLiveTargetEnvResolution prevents recursive sibling overlay resolution
	// when FindLiveTargetEnv loads candidate overlays.
	skipLiveTargetEnvResolution bool
}

// ValidateOptions controls configuration validation behavior.
type ValidateOptions struct {
	// AllowInsecureS3 overrides the FUDGE_ALLOW_INSECURE_S3 process environment
	// when non-nil.
	AllowInsecureS3 *bool
	// AllowMissingCompose permits host-shipped merged configs where
	// [project].compose was stripped as operator-only.
	AllowMissingCompose bool
}

// LoadEnvironment loads base fudge.toml + fudge.<env>.toml from the directory of configPath.
func (c *Config) applySingleHostDefaults() {
	if len(c.Hosts) != 1 {
		return
	}
	soleHost := ""
	for name := range c.Hosts {
		soleHost = name
	}
	if strings.TrimSpace(c.Project.Coordinator) == "" {
		c.Project.Coordinator = soleHost
	}
	for name, driver := range c.Drivers {
		if strings.TrimSpace(driver.Host) == "" {
			driver.Host = soleHost
			c.Drivers[name] = driver
		}
	}
}

func applyRawDefaults(raw map[string]any) {
	applyDeadlineRawDefaults(raw)
	applyRawHostDefaults(raw)
	quiesce, ok := raw["quiesce"].(map[string]any)
	if !ok {
		quiesce = map[string]any{}
		raw["quiesce"] = quiesce
	}
	if _, ok := quiesce["stop_grace"]; !ok {
		quiesce["stop_grace"] = "30s"
	}
	validation, ok := raw["validation"].(map[string]any)
	if !ok {
		validation = map[string]any{}
		raw["validation"] = validation
	}
	if _, ok := validation["read_data_subset"]; !ok {
		validation["read_data_subset"] = "5%"
	}
	lease, ok := raw["lease"].(map[string]any)
	if !ok {
		lease = map[string]any{}
		raw["lease"] = lease
	}
	if _, ok := lease["ttl"]; !ok {
		lease["ttl"] = "15m"
	}
	drill, ok := raw["drill"].(map[string]any)
	if !ok {
		drill = map[string]any{}
		raw["drill"] = drill
	}
	applyRawSQLiteHelperDefaults(raw)
	for key, defaultValue := range map[string]string{
		"offline_every": "30d",
		"live_every":    "90d",
		"grace":         "24h",
	} {
		if _, ok := drill[key]; !ok {
			drill[key] = defaultValue
		}
	}
}

func applyRawSQLiteHelperDefaults(raw map[string]any) {
	drivers, _ := raw["drivers"].(map[string]any)
	for _, entry := range drivers {
		driver, ok := entry.(map[string]any)
		if !ok || driver["type"] != "sqlite" {
			continue
		}
		if _, ok := driver["helper_image"]; !ok {
			driver["helper_image"] = DefaultSQLiteHelperImage
		}
	}
}

func applyDeadlineRawDefaults(raw map[string]any) {
	deadlines, ok := raw["deadlines"].(map[string]any)
	if !ok {
		deadlines = map[string]any{}
		raw["deadlines"] = deadlines
	}
	for key, defaultValue := range map[string]string{
		"backup":        "30m",
		"prune":         "30m",
		"restore":       "45m",
		"offline_drill": "30m",
		"live_drill":    "45m",
	} {
		if _, ok := deadlines[key]; !ok {
			deadlines[key] = defaultValue
		}
	}
}

func applyRawHostDefaults(raw map[string]any) {
	hosts, _ := raw["hosts"].(map[string]any)
	if len(hosts) != 1 {
		return
	}
	soleHost := ""
	for name := range hosts {
		soleHost = name
	}
	applyRawCoordinatorDefault(raw, soleHost)
	applyRawDriverHostDefaults(raw, soleHost)
}

func applyRawCoordinatorDefault(raw map[string]any, soleHost string) {
	project, ok := raw["project"].(map[string]any)
	if !ok {
		project = map[string]any{}
		raw["project"] = project
	}
	if _, hasCoordinator := project["coordinator"]; hasCoordinator {
		return
	}
	project["coordinator"] = soleHost
}

func applyRawDriverHostDefaults(raw map[string]any, soleHost string) {
	drivers, _ := raw["drivers"].(map[string]any)
	for _, entry := range drivers {
		driver, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if _, hasHost := driver["host"]; hasHost {
			continue
		}
		driver["host"] = soleHost
	}
}

func applyRawComposeHostInference(raw map[string]any, merged *composeFile) {
	if merged == nil {
		return
	}
	hosts, _ := raw["hosts"].(map[string]any)
	if len(hosts) <= 1 {
		return
	}
	drivers, _ := raw["drivers"].(map[string]any)
	for _, entry := range drivers {
		driver, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if rawHost, exists := driver["host"]; exists {
			if host, ok := rawHost.(string); !ok || strings.TrimSpace(host) != "" {
				continue
			}
		}
		serviceName, _ := driver["service"].(string)
		service := merged.Services[serviceName]
		if service == nil || len(service.XMachines) != 1 {
			continue
		}
		machine := strings.TrimSpace(service.XMachines[0])
		if machine == "" {
			continue
		}
		driver["host"] = machine
	}
}

func applyDrillDefaults(drill *DrillConfig) {
	if drill.OfflineEvery == "" {
		drill.OfflineEvery = "30d"
	}
	if drill.LiveEvery == "" {
		drill.LiveEvery = "90d"
	}
	if drill.Grace == "" {
		drill.Grace = "24h"
	}
}

// ConfigHash returns the SHA-256 hash of canonical merged config bytes.
func ConfigHash(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// HostList returns sorted host machine names.
func (c *Config) HostList() []string {
	names := make([]string, 0, len(c.Hosts))
	for name := range c.Hosts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// PeerHosts returns sorted non-coordinator host machine names.
func (c *Config) PeerHosts() []string {
	names := make([]string, 0, len(c.Hosts))
	for name := range c.Hosts {
		if name != c.Project.Coordinator {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// DriverNames returns sorted component names.
func (c *Config) DriverNames() []string {
	names := make([]string, 0, len(c.Drivers))
	for name := range c.Drivers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// DriversForHost returns sorted component names assigned to the host.
func (c *Config) DriversForHost(host string) []string {
	names := []string{}
	for name, driver := range c.Drivers {
		if driver.Host == host {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// StopGraceDuration returns the configured quiesce stop grace.
func (c *Config) StopGraceDuration() time.Duration {
	if c == nil {
		return 30 * time.Second
	}
	duration, err := ParseDuration(c.Quiesce.StopGrace)
	if err != nil || duration <= 0 {
		return 30 * time.Second
	}
	return duration
}

// EffectiveGlobals returns the postgres globals policy with default iac.
func (d DriverConfig) EffectiveGlobals() string {
	if d.Type == "postgres" && d.Globals == "" {
		return "iac"
	}
	return d.Globals
}

// EffectiveSchedule returns the parsed project schedule.
func (c *Config) EffectiveSchedule() Schedule {
	schedule, _ := ParseSchedule(c.Project.Schedule)
	return schedule
}
