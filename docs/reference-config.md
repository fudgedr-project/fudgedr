# Configuration reference

`fudgedr` configuration is strict schema 1 TOML layered as:

1. `fudge.toml` — base config (required, declares `schema = 1`).
2. `fudge.<env>.toml` — environment overlay (optional; merged over the base).
3. `env.<env>.sh` — operator-local secret file (mode `0600`; `KEY=VALUE` allowlist, no shell evaluation).

Unknown keys, wrong value kinds, and invalid values fail closed. `fudgectl config validate` checks config layers, compose files, env-file permissions/keys, role secret completeness, signing-key parity, and live-target isolation. `fudgectl config get [path]` prints the merged canonical config.

## Merge rules

- Scalars replace base values; arrays replace base arrays.
- `[hosts.<name>]` and `[drivers.<name>]` tables merge by name: overlay keys merge into the named entry (for example an overlay `ssh` keeps a base `host_key`), and drivers merge field-by-field. In single-host environments, omitted `[project].coordinator` and driver `host` values default to the sole host; in multi-host environments, omitted driver hosts are inferred from a single Compose `x-machines` entry.
- `replace_hosts = true` / `replace_drivers = true` in an overlay drops the base map before merging that overlay; they are invalid in the base file.
- `[project].compose` is operator-only and replaced by the overlay when present. `[drill].live_target_env` is derived from sibling overlays and must not be declared in input files.
- Host-shipped `fudge.toml` is rendered from the merged config with operator-only fields stripped: `[drill].live_verify_command`, `[project].compose`, and the top-level `[compose]` table.

## Top-level fields

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `schema` | integer | base | — | Must be `1`; only valid in the base config. |
| `uncloud_context` | string | yes | — | Uncloud context for the environment. |
| `replace_hosts`, `replace_drivers` | bool | no | false | Overlay-only merge controls. |

### `[project]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Lowercase project identifier used in S3 prefixes, units, and Healthchecks names. |
| `coordinator` | string | no (single-host default) | sole host when `[hosts]` has one entry | Uncloud machine name of the coordinator; must exist in `[hosts]` and the uncloud context. Required when multiple hosts are declared. |
| `schedule` | string | yes | — | `hourly`, `daily HH:MM` (unpadded hour accepted and normalized, e.g. `daily 2:00` → `daily 02:00`), or `every N h` / `every 1 d`. |
| `compose` | string[] | yes (operator) | — | Compose file list relative to the config directory. Stripped from host-shipped config. |

### `[retention]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `keep_last` | integer | yes | — | Must be ≥ 1; number of eligible committed runs retained. |
| `keep_failed_days` | integer | no | 0 | Must be ≥ 0; age-based retention for failed/ineligible records. |

### `[s3]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `endpoint` | string | yes | — | `https://` endpoint; plain HTTP is allowed only for loopback or explicit test-mode opt-in. |
| `bucket` | string | yes | — | Single bucket per environment; no replica. |

### `[signing]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `public_key` | string | yes | — | Ed25519 primary public key (base64). |
| `trusted_public_keys` | string[] | no | — | Overlap-window public keys accepted for verification. |
| `historical_public_keys` | string[] | no | — | `<base64-public-key>@<RFC3339 revoked_at>` entries accepted only for evidence timestamped at/before revocation. |

### `[lease]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `ttl` | duration | no | `15m` | Lease TTL (minimum `2m`, maximum `24h`). Heartbeat runs at TTL/3. |

### `[validation]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `read_data_subset` | string | no | `5%` | Restic read-back subset: `N%` (0 < N ≤ 100), positive byte count with optional case-insensitive single-letter `b`/`k`/`m`/`g`/`t` suffix (bare bytes allowed), or shard fraction `n/t` with 1 ≤ n ≤ t ≤ 256. |
| `dump_parse` | bool | no | false | Enable PostgreSQL tar dump parsing validation. |

### `[restic]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `limit_upload` | integer | no | `0` | Restic upload limit in KiB/s; `0` or omitted means unlimited, negative values fail validation. Passed as `--limit-upload`. |
| `limit_download` | integer | no | `0` | Restic download limit in KiB/s; `0` or omitted means unlimited, negative values fail validation. Passed as `--limit-download`. |

### `[metrics]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `textfile` | string | no | — | Absolute path for atomic Prometheus textfile gauges (`fudge_backup_last_*`); omitted or empty disables metrics, relative paths fail validation. |

### `[deadlines]`

All values accept integer `d`/`h`/`m`/`s` tokens and are bounded to `1m`–`24h`. `backup` must be at least `1m` when `[quiesce].services` is empty; otherwise its minimum is the greater of the 10-minute quiesce stop convergence budget and configured `[quiesce].stop_grace`, plus the quiesce-start retry and backoff budgets, rounded up to the next whole second (`16m2s` under current bounds). `backup + prune` must be at most `23h50m`.

| Field | Default | Notes |
|---|---|---|
| `backup` | `30m` | Backup phase deadline; minimum `1m` without quiesce services, otherwise `16m2s` under current bounds. |
| `prune` | `30m` | Post-backup/standalone prune deadline. |
| `restore` | `45m` | Restore/recover deadline. |
| `offline_drill` | `30m` | Offline drill deadline. |
| `live_drill` | `45m` | Live drill deadline. |

Deadline math: the backup systemd unit deadline is `backup + prune + 5m` finalization reserve (default `65m`); the adhoc wait/SSH timeout is the unit plus 5m (default `70m`), so `backup + prune` is capped at `23h50m` to keep both within `24h`. Post-commit prune is capped at the earlier of now + `[deadlines].prune` and the unit/parent deadline minus a 5m reserve. See SAF-013/CFG-025.

### `[healthchecks]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `period` | duration | no | schedule period | Overrides the backup check period; omit to derive from `[project].schedule`. |
| `grace` | duration | no | `1h` | Backup check grace. |

### `[hosts.<name>]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `ssh` | string | yes | — | `user@host` or `user@host:port`; IPv6 may use `user@[addr]` or `user@[addr]:port`. |
| `host_key` | string | no | — | Pinned OpenSSH `known_hosts` line(s): `<key-type> <base64-key> [comment]` with key type restricted to `ssh-ed25519`, `ecdsa-sha2-nistp256`, or `rsa-sha2-512` (`ssh-rsa`/`ssh-dss` rejected), optionally prefixed by a host token (`hostname`, IPv4, IPv6, or `[host]:port`). Wildcards, negation, hashed hosts, `@` markers, control characters, and invalid ports are rejected. Non-22 ports are formatted as `[host]:port`; when a configured host differs from the operator SSH target (for example a WireGuard IPv4 pin with a public hostname), pinned `known_hosts` contains entries for both hosts. Replaces TOFU pinning. |

### `[drill]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `host` | string | production (unless offline disabled) | — | Standalone drill host SSH target; must be distinct from production hosts and live-target hosts. |
| `host_key` | string | no | — | Optional pinned `known_hosts` line(s) for the standalone drill host using the same syntax and port/fallback rules as `[hosts.<name>].host_key`. Included in `--allow-tofu` checks; live-target overlays must not declare it and it is never used for live-target hosts. |
| `live_context` | string | production (unless live disabled) | — | Non-production uncloud context for live drills. |
| `live_target_env` | string | derived | — | Resolved from sibling overlays; never declare in input config. |
| `install_docker` | bool | no | false | Deprecated; `true` is rejected by validation. Provision Docker via IaC. |
| `offline_every` | cadence | no | `30d` | Offline drill cadence or `off`. |
| `live_every` | cadence | no | `90d` | Live drill cadence or `off`. |
| `grace` | duration | no | `24h` | Drill SLA grace. |
| `live_target` | bool | live-target overlay | false | Marks a live-target overlay. |
| `live_verify_command` | string | no | — | Operator-local command run after a successful live drill; stripped from host config. |

### `[quiesce]`

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `services` | string[] | yes (when drivers have writers) | — | Uncloud services stopped before backup/restore and restarted after; no custom scripts. |
| `stop_grace` | duration | no | `30s` | Per-service stop grace (maximum `10m`). |

### `[compose]`

Compose files support YAML anchors, aliases, and merge keys with a bounded expanded node count. Each compose file loads `.env` beside it; interpolation precedence is operator process environment, then operator env-file values, then `.env`. Bare `$VAR`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:+alt}`, `${VAR+alt}`, and `${VAR:?message}` are supported. `tmpfs` mounts and read-only (`:ro` / `read_only: true`) bind mounts are automatically exempt from undeclared-storage validation; writable bind mounts and named/anonymous volumes still require a declared driver, datastore exemption, or `ignore_mounts`.

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `ephemeral_services` | string[] | no | — | Compose services exempt from storage/datastore policy checks; cannot be drivers. |
| `ignore_mounts` | string[] | no | — | Absolute target paths or `service:/absolute/target` entries exempt from undeclared-storage checks. |

### `[drivers.<name>]`

The table key is the stable component ID (unique per project/env).

| Field | Type | Notes |
|---|---|---|
| `type` | string | `postgres`, `mysql`, `sqlite`, `volume`, or `path`. |
| `host` | string | Uncloud machine name (must exist in `[hosts]`). May be omitted in a single-host environment (defaults to the sole host) or when the driver's Compose service declares exactly one `x-machines` entry; inferred hosts are persisted in the canonical merged config. |
| `service` | string | Uncloud service name. |
| `image` | string | Optional expected image reference; validated non-empty and safe. Preflight/backup/restore/live drill fail closed if the resolved container image differs; offline drills use the signed run record image per DRV-020. |
| `database` | string | Database name for postgres/mysql; validated safe identifier (rejected for sqlite). |
| `globals` | string | PostgreSQL globals policy: `iac` (default) or `tar`; rejected for mysql/sqlite. |
| `primary` | string | Primary replica selector for multi-replica databases. |
| `volume` | string | Compose volume key for `volume` drivers, or logical compose volume containing the `sqlite` database parent directory for `sqlite` drivers; effective name honors compose `name`/`external` overrides. |
| `host_path` | string | Absolute clean host directory for `sqlite` drivers whose database lives on a bind mount instead of a named volume (no control characters or commas; colons allowed); must be bind-mounted by the service at the database parent directory. Rejected for other driver types. |
| `path` | string | Absolute host path for `path` drivers, or clean absolute container path to the database file for `sqlite` drivers (not `/`, parent directory not `/`, no control characters, single quotes, or commas; colons allowed). |
| `helper_image` | string | Optional `sqlite` helper container image (valid non-empty image reference); defaults to the pinned sqlite3 helper image digest in `DEFAULTS.md`. Rejected for other driver types. |
| `owner` | string | Optional `path` driver host-directory owner, or `sqlite` freshly created database file owner, as numeric `<uid>:<gid>`; surfaced in `recover --plan --json` and rejected for other driver types. |
| `mode` | string | Optional `path` driver host-directory mode, or `sqlite` freshly created database file mode, as octal permission bits (for example `0770`); surfaced in `recover --plan --json` and rejected for other driver types. |
| `data_dir` | string | Optional container data directory override for postgres/mysql; rejected for sqlite. |
| `aliases` | string[] | Alternative component names for restore mapping. |

#### SQLite driver

A `sqlite` driver backs up a SQLite database file through a pinned helper `sqlite3` container (from `helper_image`, defaulting to the pinned digest in `DEFAULTS.md`), so the app container need not be running and the app image need not include `sqlite3`. It requires `service`, a clean absolute container `path` to the database file (not `/`, parent directory not `/`, with no control characters, single quotes, or commas; colons are allowed), and a non-empty valid `image` — either configured explicitly or populated from the compose service image for app-image compatibility checks; `primary` is optional. Optional `volume` names the logical compose volume containing the database parent directory, or optional `host_path` names the absolute clean host directory (no commas; colons allowed) bind-mounted there; declaring both `volume` and `host_path` is rejected. The helper container mounts the target volume or `host_path` at the database parent directory with a structured Docker `--mount type=volume|bind,source=...,target=...` argument. Optional `owner`/`mode` set the freshly created database file's ownership and permissions (for example during `recover` into an empty volume). `database`, `globals`, and `data_dir` are rejected. The driver service may be listed in `[quiesce].services`; restore requires the service quiesced or stopped. Compose validation exempts a named or anonymous volume mounted by that service at the database parent directory from undeclared-storage rejection, and warns when the SQLite volume holds non-database sibling files not covered by another driver.

Backup runs against the helper container with the target volume or `host_path` mounted at the database parent directory. It requires the configured `path` to be an existing regular, non-symlink database file (failing closed without creating a missing database), verifies declared `owner`/`mode` when configured, runs `PRAGMA wal_checkpoint(PASSIVE)`, creates a consistent copy with `sqlite3 -batch -cmd ".timeout 30000" <path> ".backup '<temp>'"` in the same directory, verifies `PRAGMA integrity_check` returns `ok`, and records a version-2 manifest with table keys quoted as `"main"."table"` plus view/trigger objects. Restore and live-drill preflight run against the helper container mounting the target volume/`host_path` at the parent directory and require a matching configured app `image` when the app container exists, the target parent directory inside the mount, a valid version-2 manifest, a readable snapshot, sufficient disk space, and source/target helper `sqlite3` major.minor version compatibility unless `--allow-major-version-upgrade` is supplied. Restore requires the SQLite service to be quiesced in `[quiesce].services` or its container stopped; it fails closed when the service container is running with active `-wal`/`-shm` sidecar files or when running unquiesced, and warns when the service is stopped but sidecar files remain. Restore requires the target database file to already exist and be a regular, non-symlink file (`recover` into a fresh empty volume may create it using declared `owner`/`mode` or `root:root 0644`): it stages and verifies the snapshot stream (SHA-256, integrity, and manifest), takes an online `.backup` safety copy of the live database and verifies its integrity, restores with `.restore` directly into the live database, preserves target ownership/mode, and verifies the restored database (`SELECT 1`, integrity, and manifest tables).

```toml
[drivers.appdb]
type = "sqlite"
host = "a"
service = "app"
path = "/data/app.sqlite"
volume = "app_data"              # or host_path = "/srv/app/data"
helper_image = "keinos/sqlite3@sha256:..."  # optional; defaults to the pinned digest
# Optional app-image compatibility check; populated from the compose service image when omitted.
image = "ghcr.io/example/app:1.0"
primary = "primary"
```

## Operator env file (`env.<env>.sh`)

Strict `KEY=VALUE` allowlist, mode `0600`; no shell evaluation or expansion. Common keys: `FUDGE_S3_WRITE_ACCESS_KEY_ID`, `FUDGE_S3_WRITE_SECRET_ACCESS_KEY`, `FUDGE_S3_PEER_ACCESS_KEY_ID`, `FUDGE_S3_PEER_SECRET_ACCESS_KEY`, `FUDGE_S3_READONLY_ACCESS_KEY_ID`, `FUDGE_S3_READONLY_SECRET_ACCESS_KEY`, `FUDGE_S3_ACCESS_KEY_ID`, `FUDGE_S3_SECRET_ACCESS_KEY`, `RESTIC_PASSWORD`, `RESTIC_PASSWORD_PEER`, `RESTIC_PASSWORD_DRILL`, `RESTIC_PASSWORD_LIVE_TARGET`, `RESTIC_PASSWORD_COORDINATOR`, `FUDGE_SIGNING_PRIVATE_KEY`, `HEALTHCHECKS_API_KEY`, `HEALTHCHECKS_PING_KEY`, `HEALTHCHECKS_PING_URL_*`, `AWS_DEFAULT_REGION`, and `FUDGE_ALLOW_INSECURE_S3` (test mode only for non-loopback HTTP). Non-empty `RESTIC_PASSWORD*` values must be at least 8 bytes and all other configured secret values at least 4 bytes after `op://` resolution; empty placeholders are allowed. `op://` references containing `{{`, `}}`, or C0/DEL control characters are rejected before invoking `op`. See [reference-env.md](reference-env.md).

## Validation and generation commands

- `fudgectl config validate` — offline validation.
- `fudgectl config get [dot.path] [--raw|--lines]` — merged canonical values.
- `fudgectl recover --plan --json` — read-only Phase 1 recovery plan: `phase1_services`, effective `volumes`, `path_dirs` (including optional `owner`/`mode`), and `compose_files`.
- `fudgectl iam policy --role <role>` — IAM policy generated from embedded canonical templates.
