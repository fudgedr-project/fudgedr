# fudgedr IaC contract and config reference

Normative requirements live in `../spec/requirements/` (cite IDs, not line numbers). Operational field tables are in `docs/reference-config.md` and `docs/reference-env.md`; examples live in `e2e/iac/`.

## 1. Configuration layers and merge rules

fudgedr composes three layers (CFG-001, ADR-0015):

1. `fudge.toml` — required base, declares `schema = 1` (CFG-002).
2. `fudge.<env>.toml` — optional environment overlay.
3. `env.<env>.sh` — operator-local secret source (`--env-file` / `FUDGE_ENV_FILE` or process env with `--env-from-process` / `FUDGE_SECRETS_FROM_ENV=1`).

Rules:

- Unknown keys, wrong types, invalid values fail closed (CFG-003).
- Scalars and arrays **replace** base values; `[hosts.<name>]` and `[drivers.<name>]` **merge by key** and field-by-field (CFG-005). An overlay `compose = [...]` replaces the base list; include every file for that env.
- `replace_hosts = true` / `replace_drivers = true` drop the base map before merging that overlay; valid only in overlays.
- `[project].compose` is operator-only and never shipped to hosts. Host-shipped `fudge.toml` also strips `[drill].live_verify_command` and `[compose]` (PROV-010).
- `[drill].live_target_env` is derived from sibling overlays; never declare it in input files.
- Environment selection: `--env <name>` wins over `FUDGE_ENV` (CFG-004).

## 2. Base `fudge.toml` checklist

Required/shared fields (see `docs/reference-config.md` for all defaults and bounds):

| Section | Key fields | Notes |
|---|---|---|
| top | `schema = 1` | Only in base. |
| `[project]` | `name`, `schedule`, `compose` | `schedule`: `hourly`, `daily HH:MM`, `every N h`, `every 1 d` (CFG-015/019). `compose` lists Compose files relative to config dir. |
| `[retention]` | `keep_last`, `keep_failed_days` | `keep_last >= 1`; failed age default 0. |
| `[s3]` | `endpoint`, `bucket` | HTTPS endpoint; single bucket per env; no replica (CFG-017, ADR-0014). |
| `[signing]` | `public_key`, optional `trusted_public_keys`, `historical_public_keys` | Ed25519 public key; private key stays on operator/coordinator. |
| `[lease]` | `ttl` | Default `15m`; bounds `2m`–`24h`. |
| `[validation]` | `read_data_subset`, `dump_parse` | Default `5%`, `false`. |
| `[restic]` | `limit_upload`, `limit_download` | Optional KiB/s limits. |
| `[metrics]` | `textfile` | Optional absolute Prometheus textfile path. |
| `[deadlines]` | `backup`, `prune`, `restore`, `offline_drill`, `live_drill` | Bounded `1m`–`24h`; backup min depends on quiesce; `backup + prune <= 23h50m`. |
| `[healthchecks]` | `period`, `grace` | Period defaults from schedule; grace default `1h`. |
| `[drill]` | `live_context`, `offline_every`, `live_every`, `grace`, optional `live_verify_command` | Defaults `30d`, `90d`, `24h`. Disable with `"off"`. |
| `[quiesce]` | `services`, optional `stop_grace` | Project-wide Uncloud service array; no custom scripts (CFG-006/007); stop grace default `30s`, max `10m`. |
| `[compose]` | `ephemeral_services`, `ignore_mounts` | Narrow escape hatches only (CFG-013); prefer declaring drivers. |
| `[drivers.<name>]` | see below | Table key is the stable component ID. |

### Drivers

Types: `postgres`, `mysql`, `sqlite`, `volume`, `path` (CFG-008, DRV-*). Fields:

| Field | Applies to | Meaning |
|---|---|---|
| `type` | all | Driver type. |
| `host` | all | Uncloud machine name; must be in `[hosts]`. Omit only in single-host env or when the Compose service has exactly one `x-machines` entry (inferred host is persisted in merged config). |
| `service` | all | Uncloud service name. |
| `database` | postgres/mysql | Database name (safe identifier). |
| `globals` | postgres | `iac` (default) or `tar`; rejected for mysql/sqlite. |
| `primary` | databases/multi-replica | Primary replica selector. |
| `volume` | volume/sqlite | Compose volume key (volume driver), or logical volume containing the SQLite DB parent dir (sqlite). |
| `host_path` | sqlite | Absolute host directory when the DB lives on a bind mount; rejected for other types. |
| `path` | path/sqlite | Host path for `path` driver; absolute container DB file path for `sqlite` (not `/`; parent not `/`). |
| `image` | all/optional | Expected app image; for sqlite required or populated from the Compose service image; mismatch fails preflight/backup/restore. |
| `helper_image` | sqlite | Optional pinned sqlite3 helper image. |
| `owner`, `mode` | path/sqlite | Optional numeric `<uid>:<gid>` and octal mode for path host dir / freshly created sqlite DB file. |
| `data_dir` | postgres/mysql | Optional container data directory override. |
| `aliases` | all | Alternative component names for restore mapping. |

Storage rules (CFG-013):

- Every writable named volume and writable bind mount must map to a declared driver component (or `[compose].ephemeral_services`/`ignore_mounts` opt-out). `tmpfs` and read-only binds are exempt.
- Every service that writes declared storage must be listed in `[quiesce].services`.
- Use absolute bind-mount sources; Uncloud rejects relative bind mounts, and fudgedr resolves relative paths relative to the Compose file dir.
- Compose validation loads `.env` beside each Compose file; interpolation precedence is operator process env, operator env-file, then `.env`. Unresolved required variables are errors. YAML anchors/aliases/merge keys are supported with bounded expansion.

## 3. Environment overlays

Production/general overlay `fudge.<env>.toml`:

```toml
uncloud_context = "myapp-prod"          # CFG-010

[project]
coordinator = "myapp-prod-1"            # required multi-host; defaults to sole host
compose = ["compose.yaml", "compose.production.yaml"]

[hosts.myapp-prod-1]                    # key = Uncloud machine name (CFG-010/011)
ssh = "root@10.0.0.51"
# host_key = "ssh-ed25519 AAAA... pinned-key"

[hosts.myapp-prod-2]
ssh = "root@10.0.0.52"

[drill]
host = "root@drill.example.com"         # standalone host outside cluster (DRL-001)
# host_key = "..."

[drivers.myapp_db]
host = "myapp-prod-1"
```

- `[hosts.<name>].ssh` accepts `user@host`, `user@host:port`, `user@[ipv6]`, `user@[ipv6]:port`. Root or passwordless sudo required (PROV-002).
- `[hosts.<name>].host_key` and `[drill].host_key` accept operator-pinned OpenSSH known_hosts lines (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-512`); wildcards/hashes are rejected. `fudgectl init` requires `--allow-tofu` when any host key is unset.
- `fudgectl init/sync` validate declared machine names against `uc machine ls -o json --context <ctx>` (CFG-011) and check each production host's `/var/lib/uncloud/machine.json` name matches its `[hosts.<name>]` key (PROV-001).
- Drill host must be standalone (not in the Uncloud cluster, distinct from production and live-target hosts), direct SSH, Linux (Debian 13 in the examples) with Docker provisioned by IaC. `[drill].install_docker = true` is rejected (PROV-006).
- If `offline_every = "off"`, `[drill].host` is not required; if `live_every = "off"`, `live_context` is not required/resolved.

### Live-target overlay (`fudge.<env>-live.toml`)

```toml
uncloud_context = "myapp-staging"       # separate non-production context

[project]
coordinator = "myapp-staging-1"
compose = ["compose.yaml", "compose.staging.yaml"]

[hosts.myapp-staging-1]
ssh = "root@10.0.0.61"

[drill]
offline_every = "off"
live_every = "off"
live_target = true                      # no backup timer/service (CFG-024, PROV-013)

[drivers.myapp_db]
host = "myapp-staging-1"
```

- Same `[s3]` endpoint/bucket and `[signing].public_key` as production (inherited from base) so the live drill can verify production run records/markers (DRL-013).
- Production overlay sets `[drill].live_context = "myapp-staging"`.
- Live-target env file `env.<env>-live.sh` uses `FUDGE_S3_ACCESS_KEY_ID/SECRET` scoped per STO-022 (read production `runs/`, `drills/`, `restic/` and exact production `locks/lease.json`; read/write/delete `live/<target-env>/`; never write/delete production lease or access production `state/`, `probes/`, other `locks/`). `fudgectl sync --env staging` installs no timer/service.
- Provision and deploy the live target before the first live drill; `drill live` targets staging and leaves production untouched.

## 4. Secrets

`env.<env>.sh` is a regular non-symlink file owned by the effective user (or root), mode `0600`, declarative `KEY=VALUE` only (no shell evaluation/expansion). `op://...` references are resolved locally on the operator with `op read`/`op inject`. Commit only `env.<env>.sh.example`; `.gitignore` should contain `env.*.sh` and `!env.*.sh.example`.

Role-scoped keys (STO-014/016/017/022; full rules in `docs/reference-env.md`):

| Key(s) | Consumer | Scope/notes |
|---|---|---|
| `FUDGE_S3_WRITE_ACCESS_KEY_ID`, `FUDGE_S3_WRITE_SECRET_ACCESS_KEY` | Coordinator (rendered as `AWS_*`) | Production prefix read/write; delete only allowed prefixes. |
| `FUDGE_S3_PEER_ACCESS_KEY_ID`, `FUDGE_S3_PEER_SECRET_ACCESS_KEY` | Peers | Restic-prefix scoped; required for peers. Legacy shared-write fallback only with `FUDGE_ALLOW_SHARED_PEER_CREDENTIALS=1`. |
| `FUDGE_S3_READONLY_ACCESS_KEY_ID`, `FUDGE_S3_READONLY_SECRET_ACCESS_KEY` | Drill host | Read-only runs/drills/restic/lease. |
| `FUDGE_S3_ACCESS_KEY_ID`, `FUDGE_S3_SECRET_ACCESS_KEY` | Live-target hosts | STO-022 live control namespace + read production evidence; never write production lease. |
| `RESTIC_PASSWORD` | Coordinator | Coordinator repo key. |
| `RESTIC_PASSWORD_PEER`, `RESTIC_PASSWORD_DRILL` | Peer / drill host | Required and distinct from coordinator and each other; shared fallback only with `FUDGE_ALLOW_SHARED_RESTIC_KEYS=1` and warnings. |
| `RESTIC_PASSWORD_LIVE_TARGET` (or its own `RESTIC_PASSWORD`) | Live target | Must differ from coordinator key. |
| `RESTIC_PASSWORD_COORDINATOR` | Coordinator rotation | New coordinator key during rotation. |
| `FUDGE_SIGNING_PRIVATE_KEY` | Coordinator/operator | Never shipped to peers/drill/live target; public key is `[signing].public_key`. |
| `HEALTHCHECKS_API_KEY` | Operator only | Never rendered to hosts. |
| `HEALTHCHECKS_PING_KEY`, `HEALTHCHECKS_PING_URL_BACKUP`, `_OFFLINE_DRILL`, `_LIVE_DRILL` | Coordinator / operator | Check pings. |
| `AWS_DEFAULT_REGION` | Operator/host | Optional S3 region. |

Secret values are validated after resolution: non-empty `RESTIC_PASSWORD*` >= 8 bytes; other configured secrets >= 4 bytes; empty placeholders allowed. Use `fudgectl --env <env> config validate` to check env file permissions/keys/role completeness/signing-key parity/live-target isolation.

## 5. Hosts, S3, and IAM provisioning

Reference: `docs/iac-opentofu-example/` and `e2e/iac/common/iam/README.md`.

- **S3:** one bucket per project/env; enable Versioning and Object Lock capability. Leave default retention off or apply evidence-only retention to `runs/`, `drills/`, `restic/` (excluding `restic/locks/*`) so `locks/`, `state/`, `probes/` remain deletable. Do not widen policies to bucket-wide access or unscoped `ListBucket`.
- **IAM:** generate policies from the config and apply out of band; create access keys out of band and place them only in `env.<env>.sh` (never Terraform state). Four roles: coordinator, peer, drill, live-target; optional operator-read-only audit policy. Live-target policy is normative STO-022.
- **Hosts:** Linux (Debian 13 in the examples) with Docker and Uncloud installed/initialized; coordinator + peers in the production Uncloud context; drill host standalone direct-SSH outside the cluster; live target separate non-production context. Cloud-init can install Docker + pinned Uncloud (`https://get.uncloud.run/install.sh`), but fudgedr itself never installs Docker.
- **Prerequisites:** root or passwordless sudo SSH; architecture amd64/arm64; systemd PID 1; `/var/lib/uncloud/machine.json` machine name matches config; Uncloud daemon major.minor compatible with the pinned client (PROV-019). Manual firewall prerequisites (coordinator-to-peer SSH on the Uncloud interface, port 22) are reported, never changed by fudgedr (PROV-016).
- **Provider differences:** AWS IAM syntax applies to AWS; Cloudflare R2, Backblaze B2, MinIO, Hetzner need provider-specific policy syntax. R2 API tokens are bucket-scoped and do not evaluate AWS IAM policies.

## 6. Two-phase recovery contract

Normative: RST-011/012/013/014, SAF-017, TST-008.

**Forbidden:** running a full `uc deploy` of the app before data restore; deploying app containers or app init/schema/readiness hooks in the data phase; running `bootstrap.sh` or migrations during recovery; starting app services after a failed restore/recover.

**Required order** (`recover.sh <env> [flags]`):

1. **Data phase**
   - Deploy only data services and create volumes/path dirs. No app containers, no app hooks.
   - Use the read-only plan `fudgectl --config fudge.toml --env <env> recover --plan --json`:
     - `data.phase1_services[]` — compose services to deploy (for example `db`; empty for SQLite-only apps).
     - `data.volumes[]` — `{name, machine}`; create missing with `uc --context <ctx> volume create <name> -m <machine>` (check `uc volume ls -q -m <machine>` first).
     - `data.path_dirs[]` — `{ssh, path, owner, mode}`; create host directories over SSH with `install -d -o <uid> -g <gid> -m <mode>`; fall back to `app.env` `APP_UID`/`APP_GID` and mode `0770` when driver owner/mode are omitted.
     - `data.compose_files[]` — compose files for this env.
   - Path-driver host directories must exist before restore preflight on new hosts (RST-001).
2. **Restore phase**
   - Run `fudgectl --config fudge.toml --env <env> recover [flags]` between phases.
   - It verifies the signed run record/manifests, maps components, preflights, acquires the lease, quiesces configured services, stage-and-swaps, runs per-driver checks, and leaves app services stopped or absent (RST-011/012/013).
   - It never runs `uc deploy`; a failure aborts and never starts the app (SAF-017).
3. **App phase**
   - `uc --context <ctx> deploy -y -f compose.yaml -f compose.<env>.yaml` (full app).
   - `uc` owns readiness and ingress; run app-level verification after this phase to prove restored state.

`recover.sh` behavior:

- `--dry-run`, `--plan`, `--help` delegate to `fudgectl` and make no `uc`/volume/SSH/path mutations (CLI-004).
- Non-dry-run requires `--yes` or interactive TTY confirmation; non-interactive without `--yes` exits 2.
- `--skip-preflight` is valid only with `--dry-run`; non-dry-run recovery refuses it before phase 1.
- Validate flags read-only with `fudgectl recover --dry-run --skip-preflight "$@"` before phase 1.
- Do not use `deploy.sh` as a recovery path.

`app.env` manifest (consumed by common scripts):

```dotenv
DATA_DRIVER=myapp_db
DATA_DB_SERVICE=db
APP_UID=10001
APP_GID=10001
```

For SQLite-only apps, `DATA_DB_SERVICE` may be empty; the app container is absent in phase 1 and phase 1 only ensures volumes/path dirs exist.

## 7. Script responsibilities

| Script | Contract |
|---|---|
| `dr.sh` | Wrapper: `fudgectl --config fudge.toml --env "${ENV:-${FUDGE_ENV:-production}}" "$@"`. |
| `lib.sh` | Loads merged config via `fudgectl config get --raw`; helpers for `config_get`, `uc_exec`, `uc proxy`, path-dir creation, recover flag parsing. Reuse `e2e/iac/common/lib.sh` or adapt. |
| `deploy.sh <env>` | Normal deploy only: load config, resolve context/compose files, create path dirs, `uc --context "$CONTEXT" deploy -y ...`, then `bootstrap.sh <env>`. |
| `bootstrap.sh <env>` | Idempotent post-deploy app init/config; only after normal deploy, never during recover. |
| `recover.sh <env>` | Two-phase recovery wrapper above; symlink/copy `e2e/iac/common/recover.sh` (Python) or `recover-jq.sh` (jq-only). |
| `exercise.sh <env> <run-id>` | Create deterministic app mutations via internal `uc proxy`/API; used by Tier 3 e2e. |
| `verify.sh <env> <run-id>` | Read-only app/API verification of bootstrap and mutations; run after recovery app phase. |

## 8. Verification sequence

```sh
# Config and secret validation (offline)
fudgectl --config fudge.toml --env production config validate
fudgectl --config fudge.toml --env production config get --raw
fudgectl --config fudge.toml --env production iam policy --role coordinator

# Host reconciliation and operational checks
fudgectl --config fudge.toml --env production init --allow-tofu
fudgectl --config fudge.toml --env production sync
fudgectl --config fudge.toml --env production doctor

# Normal deploy (not recovery)
./deploy.sh production

# Backup and drills
fudgectl --config fudge.toml --env production backup run --dry-run
fudgectl --config fudge.toml --env production backup run
fudgectl --config fudge.toml --env production drill offline --dry-run
fudgectl --config fudge.toml --env production drill offline

# Live target: provision/sync/deploy staging first
fudgectl --config fudge.toml --env staging config validate
fudgectl --config fudge.toml --env staging init --allow-tofu
fudgectl --config fudge.toml --env staging sync
fudgectl --config fudge.toml --env staging doctor
./deploy.sh staging
fudgectl --config fudge.toml --env production drill live --dry-run
fudgectl --config fudge.toml --env production drill live

# Recovery and verification
fudgectl --config fudge.toml --env production recover --plan --json
./recover.sh production --dry-run
./recover.sh production --yes
./verify.sh production <run-id>
fudgectl --config fudge.toml --env production verify
fudgectl --config fudge.toml --env production status
```

Expected behavior: `doctor` passes (or reports only disabled-cadence advisories); backup creates a signed committed run; drills write signed markers; `recover --plan --json` makes no mutations; `recover.sh --dry-run` makes no `uc`/volume/SSH mutations; failed restore/recover never starts the app; `verify` passes.

## 9. Common failures

- **`config validate` unknown key / missing compose file:** schema 1 is strict; overlay `compose` replaces base, so list all files. Driver host omitted in multi-host env without single `x-machines` fails.
- **`config validate` env file error:** mode must be `0600`, regular non-symlink, owned by effective user; declarative `KEY=VALUE` only; role secret keys must be present/distinct; `op://` resolution must succeed.
- **`config validate` compose storage error:** declare a `[drivers.*]` for every writable volume/bind mount, add writers to `[quiesce].services`, or use `[compose].ephemeral_services`/`ignore_mounts` only for genuine exceptions. Use absolute bind sources.
- **`init` refuses `--allow-tofu`:** some `[hosts.*].host_key` or `[drill].host_key` is unset; pin keys or pass `--allow-tofu` explicitly.
- **`init`/`sync` fails machine check:** `[hosts.<name>]` key must equal the host's Uncloud machine name; context must contain it; `/var/lib/uncloud/machine.json` must match.
- **`doctor` Docker missing on drill host:** provision Docker via IaC; `[drill].install_docker = true` is rejected.
- **`drill live` fails:** live target not provisioned/synced/deployed, wrong context/hosts, missing live-target env keys, or live target shares production context (must be non-production).
- **Recovery starts app before restore / app state missing:** you used `deploy.sh` or ran app deploy/bootstrap before `fudgectl recover`; fix script order and use the two-phase contract.
- **Restore preflight fails on new host:** missing volume/path dir; create phase-1 volumes and path dirs from `recover --plan --json` with correct owner/mode before `fudgectl recover`.
- **Live drill cannot verify production records:** live target must share production `[s3]` endpoint/bucket and `[signing].public_key`, with STO-022-scoped credentials.
- **S3 access denied:** policy prefix/role mismatch; regenerate with `fudgectl iam policy --role <role>`; check provider-specific policy syntax (R2/B2/MinIO).
- **Secrets leaked into logs/state:** never echo env values; `fudgectl` redacts known secrets; Terraform must not manage access keys.
