# Nextcloud demo IaC repo

Example operator IaC repo for fudgedr, the disaster-recovery companion to
uncloud. It deploys a small Nextcloud stack to a production cluster and a
non-production staging cluster used as the live drill target. Normative
behavior lives in the workspace `spec/`; requirements are cited by ID.

## Layout

| Path | Purpose |
|---|---|
| `fudge.toml` | Schema-1 base fudgedr config shared by all environments |
| `fudge.production.toml` | Production env overlay (context, hosts, S3 bucket, drivers) |
| `fudge.staging.toml` | Live drill context overlay (`live_target = true`) |
| `env.production.sh.example` | Operator-local production secrets template |
| `env.staging.sh.example` | Live drill context scoped credentials template |
| `compose.yaml` | Shared Nextcloud services (`db`, `app`) and volumes |
| `compose.production.yaml` | Production context, placement, ingress, secret sources |
| `compose.staging.yaml` | Staging context, placement, ingress, secret sources |
| `deploy.sh` | Normal full `uc deploy` followed by `bootstrap.sh` (not a recovery path) |
| `bootstrap.sh` | Idempotent post-deploy application bootstrap via `uc exec` |
| `exercise.sh` | Exercise the app API and persist deterministic run-tagged mutations |
| `verify.sh` | Read-only API and app-state verification of the mutations and bootstrap state |
| `app.env` | Declarative manifest (driver names, UID/GID, DB service) for the shared IaC scripts |
| `lib.sh` | Symlink to `../common/lib.sh` shared helpers |
| `recover.sh` | Symlink to `../common/recover.sh`: two-phase recovery: data deploy -> `fudgectl recover` -> app deploy |
| `dr.sh` | Symlink to `../common/dr.sh` `fudgectl` wrapper for this repo |

Copy `env.<env>.sh.example` to `env.<env>.sh` and fill in the secret values
before running fudgedr. `env.*.sh` is gitignored (ADR-0015).

## Environments

| Env | Uncloud context | Coordinator | Other hosts | Role |
|---|---|---|---|---|
| `production` | `nextcloud-prod` | `nextcloud-prod-1` | peer `nextcloud-prod-2`; standalone drill host `root@drill.example.com` | Scheduled backups, offline/live drills, restore/recover |
| `staging` | `nextcloud-staging` | `nextcloud-staging-1` | — | Live drill target; `[drill] live_target = true`, no backup timer/service (CFG-024, PROV-013) |

Configuration layers compose as base `fudge.toml` + env overlay
`fudge.<env>.toml` + `env.<env>.sh` (CFG-001). Overlay scalars and arrays
replace base values; maps (`[hosts.*]`, `[drivers.*]`) merge by key (CFG-005).
The env overlay wins. Unknown keys are rejected fail-closed (CFG-003).

## Components and storage

| Component | Driver | Production host | Staging host | Source |
|---|---|---|---|---|
| `nextcloud_db` | `postgres` (`globals = "iac"`) | `nextcloud-prod-1` | `nextcloud-staging-1` | `db` database `nextcloud` |
| `nextcloud_data` | `volume` | `nextcloud-prod-2` | `nextcloud-staging-1` | volume `nextcloud_data` |
| `nextcloud_config` | `path` | `nextcloud-prod-2` | `nextcloud-staging-1` | `/srv/nextcloud/config` |

- Component names are stable IDs; aliases `db`, `data`, and `config` map
  snapshots taken before the current names (CFG-008, ADR-0018).
- `[quiesce] services = ["app"]` stops the Nextcloud app/writer before dump and
  restore; `db` stays running for `pg_dump` (CFG-006, SAF-005, ADR-0008).
- `db_data` is the Postgres container's own datastore volume and is backed up
  logically by `nextcloud_db`; it is not a volume-driver component. Every app
  volume and bind mount is declared as a driver (CFG-013, DRV-007, DRV-008).
- Current config is restore destination authority: driver `host` values decide
  target hosts; snapshot host tags are source metadata only (COORD-015,
  ADR-0018).
- `NC_dbuser` and `NC_dbpassword` pin Nextcloud's runtime database credentials
  to the IaC-managed `nextcloud` role, and `NC_setup_create_db_user = "false"`
  disables Nextcloud's PostgreSQL installer role creation. Nextcloud would
  otherwise create an `oc_admin` role that is not restored under
  `globals = "iac"`, breaking recovery and live-drill targets.

## Credential scoping

`env.<env>.sh` is resolved locally on the operator and never supplies config
structure (STO-014). `fudgectl sync` renders a root-owned 0600
`/etc/fudge/<project>-<env>-<first8hex(sha256(project+"\x00"+env))>/fudge.env`
per host role (STO-015, STO-022). STO-022 is the single source of truth for
live-target credential scope; the table below summarizes it:

| Host role | Receives |
|---|---|
| Operator | Resolves `env.<env>.sh`; holds `HEALTHCHECKS_API_KEY` (never shipped) and the signing private key source |
| Coordinator | `FUDGE_S3_WRITE_*` rendered as `AWS_*`, `RESTIC_PASSWORD`, `FUDGE_SIGNING_PRIVATE_KEY`, `HEALTHCHECKS_PING_KEY` |
| Peer | `FUDGE_S3_PEER_*` rendered as `AWS_*` (restic-prefix scoped), `RESTIC_PASSWORD`; legacy `FUDGE_S3_WRITE_*` fallback requires `FUDGE_ALLOW_SHARED_PEER_CREDENTIALS=1` |
| Drill host | `FUDGE_S3_READONLY_*` rendered as `AWS_*`, `RESTIC_PASSWORD`, pinned `[signing] public_key` |
| Live drill context hosts (`staging`) | `FUDGE_S3_*` rendered as `AWS_*`: read production `runs/`, `drills/`, `restic/`; read the exact production `locks/lease.json`, read/write/delete the live control namespace `<project>/<env>/live/<target-env>/` (including its live control lease and live probes); never write/delete the production lease; no production `state/`, `probes/`, or other `locks/` keys (STO-022); production `RESTIC_PASSWORD`, pinned `[signing] public_key` |

The compose overlays source their `db_password` and `nextcloud_admin_password`
secrets from the operator environment; export `NEXTCLOUD_DB_PASSWORD` and
`NEXTCLOUD_ADMIN_PASSWORD` before running `./deploy.sh` or `./recover.sh`.

Coordinator hosts use `FUDGE_S3_WRITE_*`; peers use dedicated
`FUDGE_S3_PEER_*` credentials scoped to the restic prefix (plus signed run
records and the exact lease object) and do not share coordinator write/delete
credentials unless the legacy `FUDGE_ALLOW_SHARED_PEER_CREDENTIALS=1` fallback is
explicitly enabled (STO-016, STO-022). Live drill context hosts use the same `[s3]` endpoint/bucket and
`[signing] public_key` as production so they can verify production run records
and markers (DRL-013). `fudgectl sync --env staging` installs no backup timer or
service (`live_target = true`, PROV-013), and the staging overlay declares no
drill host; live drills pass the production project/env and read the production
repo read-only through the production-prefix-scoped credentials (DRL-009,
DRL-013, STO-022).

## Workflows

First-time setup (after `env.production.sh` is in place and hosts are Debian 13
with uncloud initialized):

```bash
./dr.sh init --allow-tofu
./dr.sh sync
./dr.sh doctor
```

Staging is the live drill target. Provision and deploy it before the first live
drill so its coordinator, volume, and `/srv/nextcloud/config` path exist
(RST-001, DRL-009):

```bash
cp env.staging.sh.example env.staging.sh   # fill in secret values
ENV=staging ./dr.sh init --allow-tofu
ENV=staging ./dr.sh sync
ENV=staging ./dr.sh doctor
./deploy.sh staging                        # staging app stack for live drill target
```

Deploy and normal operations:

```bash
./deploy.sh production          # normal full deploy + bootstrap; not for recovery
./dr.sh backup run --dry-run
./dr.sh backup run
./dr.sh backup list
./dr.sh verify
./dr.sh status
./dr.sh prune --dry-run
```

Scheduled backups run on the production coordinator timer (`daily 02:00`) with
quiesce, peer dispatch over the uncloud WireGuard mesh, validation, signed run
records, retention, and Healthchecks pings (BKP-001, OPS-006).

Drills:

```bash
./dr.sh drill offline --dry-run
./dr.sh drill offline
./dr.sh drill live --dry-run
./dr.sh drill live              # targets nextcloud-staging; production untouched
```

The offline drill runs on the standalone drill host with read-only credentials;
the live drill restores into the staging context declared by
`[drill] live_context` (DRL-001, DRL-007, DRL-009). Provision and deploy staging
first as shown above.

### Bootstrap, exercise, and verify

`./deploy.sh <env>` runs `uc deploy` and then `./bootstrap.sh <env>`, which waits
for the Nextcloud installation and sets `trusted_domains` and
`default_phone_region` through `uc exec` as `www-data`. `bootstrap.sh` is
idempotent and requires `NEXTCLOUD_ADMIN_PASSWORD` to be exported.

`./exercise.sh <env> <run-id>` and `./verify.sh <env> <run-id>` are used by the
Tier 3 e2e harness and can be run manually. They expose the app through
`uc proxy` and use the Nextcloud OCS and WebDAV APIs to create a run-scoped user
and file, modify the file, and verify the exact mutations plus bootstrap config.
`exercise.sh` mutates data before the backup; `verify.sh` is read-only.

Recovery does not run `bootstrap.sh`: the restored database, volume, and config
path already contain the application state, and the IaC app phase only deploys
and starts the app with `uc` (RST-014). Run `./verify.sh <env> <run-id>` after
the app phase to assert the restored state.

### Recovery (two-phase IaC contract)

`./deploy.sh` is a normal deployment and must not be used as a recovery path:
it deploys and starts the app before data restore, which violates RST-014.
Use `./recover.sh <env> [fudgectl recover flags]`:

```bash
./recover.sh production --dry-run
./recover.sh production --yes
./recover.sh production --yes --run <run-id>
./recover.sh production --yes --map old_component=nextcloud_db
./recover.sh production --yes --allow-unbacked
```

`recover.sh` enforces the order (RST-012, RST-014):

1. **Data phase**: deploy only `db` (no app containers, no app
   init/schema/readiness hooks), create the `nextcloud_data` volume on the app
   host, and create the `/srv/nextcloud/config` path-driver directory on the app
   host so preflight passes on new hosts (RST-001).
2. **Restore phase**: `fudgectl recover` restores the latest committed verified
   run (or `--run`) between the phases and leaves app services absent/stopped;
   `fudgectl` never runs `uc deploy` (RST-012, RST-013).
3. **App phase**: deploy and start the full app with `uc` without running
   first-deployment application bootstrap; readiness and ingress are
   IaC-owned. Verify restored application state after this phase.

`--dry-run` only runs `fudgectl recover --dry-run` and makes no `uc`, volume,
SSH, or path mutations (CLI-004). Any failure aborts before the app phase, and
a post-mutation failure never starts the app (SAF-017, RST-011).
