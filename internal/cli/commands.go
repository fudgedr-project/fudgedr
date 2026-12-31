package cli

import (
	"fmt"
	"strings"
)

type flagKind int

const (
	boolFlag flagKind = iota
	valueFlag
)

type flagSpec struct {
	Name        string
	Kind        flagKind
	ValueHint   string
	Default     string
	Description string
}

type commandSpec struct {
	Name           string
	Summary        string
	Flags          []flagSpec
	Positionals    string
	MaxPositionals int
	NoEnv          bool
}

var commandSpecs = []commandSpec{
	{
		Name:    "init",
		Summary: "Provision and initialize hosts, repository, signing key, and timers. --dry-run runs read-only preflight and prints the planned hosts without modifying them.",
		Flags: []flagSpec{
			{Name: "dry-run", Kind: boolFlag, Description: "run read-only preflight and print planned hosts without modifying them"},
			{Name: "allow-tofu", Kind: boolFlag, Description: "allow init to proceed when any [hosts.*].host_key or [drill].host_key is unset (TOFU ssh-keyscan for peer pins)"},
			{Name: "allow-unpinned-binary", Kind: boolFlag, Description: "allow uploading an unpinned external local fudge binary when no compiled-in or env SHA-256 pin is set (embedded release payloads are always pinned)"},
		},
	},
	{
		Name:    "sync",
		Summary: "Reconcile host binaries, config, env, keys, and systemd units. Existing pinned peer host keys are never overwritten unless --repin-host-keys is passed or a static host_key is configured. --dry-run runs read-only preflight and prints the planned hosts without modifying them.",
		Flags: []flagSpec{
			{Name: "dry-run", Kind: boolFlag, Description: "run read-only preflight and print planned hosts without modifying them"},
			{Name: "allow-tofu", Kind: boolFlag, Description: "allow sync to pin unpinned peer host keys via unauthenticated ssh-keyscan (TOFU) after displaying fingerprints"},
			{Name: "allow-unpinned-binary", Kind: boolFlag, Description: "allow uploading an unpinned external local fudge binary when no compiled-in or env SHA-256 pin is set (embedded release payloads are always pinned)"},
			{Name: "repin-host-keys", Kind: boolFlag, Description: "overwrite pinned peer host keys with the observed host keys"},
			{Name: "forget-unreachable-host", Kind: valueFlag, ValueHint: "<machine>", Description: "remove a permanently unreachable removed host from PendingCleanup after cleanup fails; repeatable; requires --yes or interactive confirmation"},
			{Name: "yes", Kind: boolFlag, Description: "confirm --forget-unreachable-host without prompting"},
		},
	},
	{
		Name:    "doctor",
		Summary: "Run read-only diagnostics for config, hosts, S3, repository, leases, and drills.",
	},
	{
		Name:    "backup run",
		Summary: "Run an adhoc backup on the coordinator and stream progress to stderr.",
		Flags: []flagSpec{
			{Name: "dry-run", Kind: boolFlag, Description: "print the backup plan without mutating hosts or storage"},
		},
	},
	{
		Name:    "backup list",
		Summary: "List verified run records.",
		Flags: []flagSpec{
			{Name: "limit", Kind: valueFlag, ValueHint: "<n>", Description: "show at most N runs"},
			{Name: "status", Kind: valueFlag, ValueHint: "<status>", Description: "filter by run status (committed or failed)"},
			{Name: "since", Kind: valueFlag, ValueHint: "<time>", Description: "only runs with a recorded start time at or after an RFC3339 time or within a duration such as 7d (runs with an empty or unparseable start time are excluded)"},
		},
	},
	{
		Name:    "restore",
		Summary: "Restore a committed verified run into the target environment. Use --component to limit the restore to selected components (repeatable or comma-separated). Non-dry-run restores require --yes or an interactive terminal confirmation. Use --dry-run to print the plan without mutation.",
		Flags: []flagSpec{
			{Name: "run", Kind: valueFlag, ValueHint: "<id>", Description: "run ID to restore (default: latest eligible committed run)"},
			{Name: "component", Kind: valueFlag, ValueHint: "<name>", Description: "limit the restore to a component (repeatable or comma-separated)"},
			{Name: "map", Kind: valueFlag, ValueHint: "old=new", Description: "map a source component name to a target component (repeatable)"},
			{Name: "allow-unbacked", Kind: boolFlag, Description: "allow restoring components without a recorded verification manifest"},
			{Name: "allow-major-version-upgrade", Kind: boolFlag, Description: "allow restoring across database major versions (unparseable versions still fail)"},
			{Name: "dry-run", Kind: boolFlag, Description: "print the restore plan without mutation"},
			{Name: "yes", Kind: boolFlag, Description: "confirm a non-dry-run restore without prompting"},
		},
	},
	{
		Name:    "recover",
		Summary: "Recover into replacement hosts using the recover profile. Use --component to limit the restore to selected components. Non-dry-run recovers require --yes or an interactive terminal confirmation.",
		Flags: []flagSpec{
			{Name: "run", Kind: valueFlag, ValueHint: "<id>", Description: "run ID to recover (default: latest eligible committed run)"},
			{Name: "component", Kind: valueFlag, ValueHint: "<name>", Description: "limit the recover to a component (repeatable or comma-separated)"},
			{Name: "map", Kind: valueFlag, ValueHint: "old=new", Description: "map a source component name to a target component (repeatable)"},
			{Name: "allow-unbacked", Kind: boolFlag, Description: "allow recovering components without a recorded verification manifest"},
			{Name: "allow-major-version-upgrade", Kind: boolFlag, Description: "allow recovering across database major versions (unparseable versions still fail)"},
			{Name: "dry-run", Kind: boolFlag, Description: "print the recover plan without mutation"},
			{Name: "plan", Kind: boolFlag, Description: "print the read-only Phase 1 recovery plan (data services, effective volumes, and path directories) without contacting hosts"},
			{Name: "skip-preflight", Kind: boolFlag, Description: "skip target preflight (valid only with recover --dry-run)"},
			{Name: "yes", Kind: boolFlag, Description: "confirm a non-dry-run recover without prompting"},
		},
	},
	{
		Name:    "extract",
		Summary: "Read-only, no-lock extraction of one committed verified component into a new local directory. Postgres components write db.dump (or extracted tar entries when globals=tar); MySQL components write db.sql; SQLite components write db.sqlite; volume/path components write the verified tree.",
		Flags: []flagSpec{
			{Name: "run", Kind: valueFlag, ValueHint: "<id>", Description: "run ID to extract from (default: latest eligible committed run)"},
			{Name: "component", Kind: valueFlag, ValueHint: "<name>", Description: "component name to extract"},
			{Name: "to-dir", Kind: valueFlag, ValueHint: "<path>", Description: "new local destination directory"},
		},
	},
	{
		Name:    "drill offline",
		Summary: "Run a data-only restore drill on the drill host.",
		Flags: []flagSpec{
			{Name: "run", Kind: valueFlag, ValueHint: "<id>", Description: "run ID to drill (default: latest eligible committed run)"},
			{Name: "dry-run", Kind: boolFlag, Description: "print the drill plan without mutation"},
			{Name: "repair-marker", Kind: boolFlag, Description: "archive and replace an invalid existing drill marker instead of failing closed"},
		},
	},
	{
		Name:    "drill live",
		Summary: "Run a live restore drill into the configured live-target environment. Non-dry-run drills require --yes or an interactive terminal confirmation.",
		Flags: []flagSpec{
			{Name: "run", Kind: valueFlag, ValueHint: "<id>", Description: "run ID to drill (default: latest eligible committed run)"},
			{Name: "map", Kind: valueFlag, ValueHint: "old=new", Description: "map a source component name to a target component (repeatable)"},
			{Name: "allow-unbacked", Kind: boolFlag, Description: "allow drilling components without a recorded verification manifest"},
			{Name: "dry-run", Kind: boolFlag, Description: "print the drill plan without mutation"},
			{Name: "repair-marker", Kind: boolFlag, Description: "archive and replace an invalid existing drill marker instead of failing closed"},
			{Name: "yes", Kind: boolFlag, Description: "confirm a non-dry-run drill without prompting"},
		},
	},
	{
		Name:    "verify",
		Summary: "Verify run records, restic repository, and snapshots.",
	},
	{
		Name:    "status",
		Summary: "Show latest run, drill markers, lease, quiesce state, and prune state.",
	},
	{
		Name:    "prune",
		Summary: "Prune expired snapshots and tombstone pruned run records under lease. Non-dry-run prunes require --yes or an interactive terminal confirmation.",
		Flags: []flagSpec{
			{Name: "dry-run", Kind: boolFlag, Description: "print the prune plan without mutation"},
			{Name: "yes", Kind: boolFlag, Description: "confirm a non-dry-run prune without prompting"},
		},
	},
	{
		Name:    "repo rotate-key",
		Summary: "Rotate a per-role restic repository key: add a tagged role key under lease, run full sync, then remove prior role-tagged keys. Non-dry-run rotations require --yes or an interactive terminal confirmation.",
		Flags: []flagSpec{
			{Name: "role", Kind: valueFlag, ValueHint: "<peer|drill|live-target|coordinator>", Description: "role whose restic key to rotate: peer, drill, live-target, or coordinator"},
			{Name: "dry-run", Kind: boolFlag, Description: "list and probe restic keys without acquiring a lease or mutating repository keys or hosts"},
			{Name: "yes", Kind: boolFlag, Description: "confirm a non-dry-run rotation without prompting"},
		},
	},
	{
		Name:    "config validate",
		Summary: "Run offline validation: config layers, compose, env file permissions/keys, role secret completeness, signing key parity, and live-target isolation.",
	},
	{
		Name:           "config get",
		Summary:        "Print merged canonical config. With a dot path (for example drivers.db.host), print just that value: scalars as plain text, maps/lists as JSON. --raw prints merged config JSON (or the unquoted path value); --lines prints list items or sorted map keys one per line.",
		Positionals:    "[dot.path]",
		MaxPositionals: 1,
		Flags: []flagSpec{
			{Name: "raw", Kind: boolFlag, Description: "print merged config JSON (or the unquoted path value)"},
			{Name: "lines", Kind: boolFlag, Description: "print list items or sorted map keys one per line (requires a dot path)"},
		},
	},
	{
		Name:    "iam policy",
		Summary: "Generate an IAM policy JSON document from merged config for role coordinator, peer, drill, live-target, or operator-ro. AWS IAM JSON is emitted; see reference-env.md for Cloudflare R2, Backblaze B2, MinIO, and Hetzner Object Storage policy equivalents.",
		Flags: []flagSpec{
			{Name: "role", Kind: valueFlag, ValueHint: "<role>", Description: "IAM role: coordinator, peer, drill, live-target, or operator-ro"},
		},
	},
	{
		Name:    "keygen",
		Summary: "Generate an Ed25519 signing key pair. --out writes the private key to a new 0600 file; --print-private-key prints it to stdout (avoid in shared terminals/CI).",
		NoEnv:   true,
		Flags: []flagSpec{
			{Name: "out", Kind: valueFlag, ValueHint: "<path>", Description: "write the private key to a new 0600 file"},
			{Name: "print-private-key", Kind: boolFlag, Description: "print the private key to stdout"},
		},
	},
	{
		Name:    "scaffold",
		Summary: "Generate starter fudge.toml, fudge.<env>.toml, compose.yaml, env.<env>.sh (0600, containing the generated signing private key), signing public key, and .gitignore in --dir (default .). Existing compose.yaml and .gitignore are kept unchanged; other existing targets fail closed. --project defaults to example; --env defaults to production. --with-live-target also generates a live-target overlay and env.<env>-live.sh; --only-env generates only env files; --only-live-target generates fudge.<env>-live.toml and env.<env>-live.sh and updates the existing fudge.<env>.toml [drill] section with live_context and an enabled live_every (failing closed if that overlay is missing or malformed).",
		Flags: []flagSpec{
			{Name: "dir", Kind: valueFlag, ValueHint: "<path>", Default: ".", Description: "target directory"},
			{Name: "project", Kind: valueFlag, ValueHint: "<name>", Default: "example", Description: "project name"},
			{Name: "with-live-target", Kind: boolFlag, Description: "also generate a live-target overlay and env.<env>-live.sh"},
			{Name: "only-env", Kind: boolFlag, Description: "generate only env.<env>.sh (and env.<env>-live.sh with --with-live-target)"},
			{Name: "only-live-target", Kind: boolFlag, Description: "generate only fudge.<env>-live.toml and env.<env>-live.sh, and update fudge.<env>.toml [drill] with live_context and live_every (implies --with-live-target; fails closed if fudge.<env>.toml is missing or malformed)"},
		},
	},
	{
		Name:           "help",
		Summary:        "Show top-level help or per-command help.",
		Positionals:    "[command]",
		MaxPositionals: 2,
		NoEnv:          true,
	},
}

var (
	commandSpecByName  = map[string]*commandSpec{}
	commandSubcommands = map[string][]string{}
)

func init() {
	for index := range commandSpecs {
		spec := &commandSpecs[index]
		commandSpecByName[spec.Name] = spec
		if first, _, ok := strings.Cut(spec.Name, " "); ok {
			commandSubcommands[first] = append(commandSubcommands[first], strings.TrimPrefix(spec.Name, first+" "))
		}
	}
}

func commandGroups() []string {
	groups := []string{}
	for index := 0; index < len(commandSpecs); {
		spec := commandSpecs[index]
		first, _, hasSubcommand := strings.Cut(spec.Name, " ")
		if !hasSubcommand {
			groups = append(groups, spec.Name)
			index++
			continue
		}
		subcommands := []string{}
		for index < len(commandSpecs) {
			currentFirst, currentSubcommand, ok := strings.Cut(commandSpecs[index].Name, " ")
			if !ok || currentFirst != first {
				break
			}
			subcommands = append(subcommands, currentSubcommand)
			index++
		}
		groups = append(groups, first+" "+strings.Join(subcommands, "|"))
	}
	return groups
}

func commandListText() string {
	return strings.Join(commandGroups(), ", ")
}

func flagSetFor(command string) *flagSet {
	spec, ok := commandSpecByName[command]
	if !ok {
		panic("unknown command spec: " + command)
	}
	bools := []string{}
	values := []string{}
	for _, flag := range spec.Flags {
		if flag.Kind == boolFlag {
			bools = append(bools, flag.Name)
		} else {
			values = append(values, flag.Name)
		}
	}
	set := newFlagSet(bools, values)
	set.maxPositionals = spec.MaxPositionals
	return set
}

func renderCommandHelp(spec *commandSpec) string {
	var builder strings.Builder
	builder.WriteString(cliUsagePrefix)
	builder.WriteString("[--json] ")
	builder.WriteString(spec.Name)
	if spec.Positionals != "" {
		builder.WriteString(" ")
		builder.WriteString(spec.Positionals)
	}
	for _, flag := range spec.Flags {
		builder.WriteString(" [")
		builder.WriteString(flag.usageToken())
		builder.WriteString("]")
	}
	builder.WriteString("\n\n")
	builder.WriteString(spec.Summary)
	builder.WriteString("\n")
	if len(spec.Flags) > 0 {
		builder.WriteString("\nflags:\n")
		for _, flag := range spec.Flags {
			builder.WriteString("  ")
			builder.WriteString(flag.usageToken())
			builder.WriteString("\n      ")
			builder.WriteString(flag.Description)
			if flag.Default != "" {
				fmt.Fprintf(&builder, " (default %q)", flag.Default)
			}
			builder.WriteString("\n")
		}
	}
	builder.WriteString("\nglobal flags:\n")
	builder.WriteString("  --config <path>    base config path (default fudge.toml)\n")
	builder.WriteString("  --env <env>        environment name (or FUDGE_ENV)\n")
	builder.WriteString("  --env-file <path>  operator env file path (or FUDGE_ENV_FILE)\n")
	builder.WriteString("  --env-from-process load allowlisted secrets from process env (or FUDGE_SECRETS_FROM_ENV=1)\n")
	builder.WriteString("  --json             emit JSON envelope output\n")
	builder.WriteString("  --help, -h         show help\n")
	return builder.String()
}

func (f flagSpec) usageToken() string {
	if f.Kind == boolFlag {
		return "--" + f.Name
	}
	hint := f.ValueHint
	if hint == "" {
		hint = "<value>"
	}
	return "--" + f.Name + " " + hint
}

func topLevelHelp() string {
	var builder strings.Builder
	builder.WriteString("usage: fudgectl [--config <path>] [--env <env>] [--env-file <path>] [--env-from-process] [--json] <command> [flags]\n\n")
	builder.WriteString("commands:\n")
	builder.WriteString("  " + strings.Join(commandGroups(), ", ") + "\n\n")
	for _, spec := range commandSpecs {
		fmt.Fprintf(&builder, "  %-18s %s\n", spec.Name, spec.Summary)
	}
	noEnv := []string{}
	for _, spec := range commandSpecs {
		if spec.NoEnv {
			noEnv = append(noEnv, spec.Name)
		}
	}
	builder.WriteString("\nenvironment: ")
	if len(noEnv) > 0 {
		builder.WriteString(strings.Join(noEnv, ", ") + " require no environment; ")
	}
	builder.WriteString("scaffold defaults to production; other commands require --env or FUDGE_ENV\n\n")
	builder.WriteString("global flags:\n")
	builder.WriteString("  --config <path>    base config path (default fudge.toml)\n")
	builder.WriteString("  --env <env>        environment name (or FUDGE_ENV)\n")
	builder.WriteString("  --env-file <path>  operator env file path (or FUDGE_ENV_FILE)\n")
	builder.WriteString("  --env-from-process load allowlisted secrets from process env (or FUDGE_SECRETS_FROM_ENV=1)\n")
	builder.WriteString("  --json             emit JSON envelope output\n")
	builder.WriteString("  --help, -h         show help\n")
	return builder.String()
}
