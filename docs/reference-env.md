# Environment reference

Operator environment variables, host runtime overrides, and operational notes for fudgedr.

## Operator secret file (`env.<env>.sh`)

`fudgectl` reads configuration from `fudge.toml`, `fudge.<env>.toml`, and the
operator secret file `env.<env>.sh`. The secret file must be a regular file
with mode `0600`; group/world-readable files are rejected. `FUDGE_ENV` supplies
the environment name when `--env` is omitted.

Operator env-file keys:

- S3 credentials: `FUDGE_S3_WRITE_ACCESS_KEY_ID` / `FUDGE_S3_WRITE_SECRET_ACCESS_KEY` (production), `FUDGE_S3_READONLY_ACCESS_KEY_ID` / `FUDGE_S3_READONLY_SECRET_ACCESS_KEY` (drill), `FUDGE_S3_ACCESS_KEY_ID` / `FUDGE_S3_SECRET_ACCESS_KEY` (live target), and optional `AWS_DEFAULT_REGION`.
- Peer credentials: `FUDGE_S3_PEER_ACCESS_KEY_ID` / `FUDGE_S3_PEER_SECRET_ACCESS_KEY` restrict peers to the restic repository prefix. They are required for peer hosts; set `FUDGE_ALLOW_SHARED_PEER_CREDENTIALS=1` only for the legacy shared-write fallback, which `fudgectl sync` and `doctor` warn about.
- Repository and signing: `RESTIC_PASSWORD` (coordinator repository key), required role keys `RESTIC_PASSWORD_PEER` and `RESTIC_PASSWORD_DRILL` (each must be distinct from `RESTIC_PASSWORD` and from the other), optional `RESTIC_PASSWORD_LIVE_TARGET` (must differ from coordinator `RESTIC_PASSWORD`; live-target hosts otherwise use their own env source `RESTIC_PASSWORD`) and `RESTIC_PASSWORD_COORDINATOR` (new coordinator password during coordinator rotation; coordinator hosts otherwise use `RESTIC_PASSWORD`). Host env files always expose the selected key as `RESTIC_PASSWORD`. Shared peer/drill key fallback is permitted only when the operator explicitly sets `FUDGE_ALLOW_SHARED_RESTIC_KEYS=1`, and `fudgectl sync`, `config validate`, and `doctor` warn about it. Also `FUDGE_SIGNING_PRIVATE_KEY`.
- Healthchecks: `HEALTHCHECKS_API_KEY`, `HEALTHCHECKS_PING_KEY`, `HEALTHCHECKS_PING_URL_BACKUP`, `HEALTHCHECKS_PING_URL_OFFLINE_DRILL`, `HEALTHCHECKS_PING_URL_LIVE_DRILL`.

Secret values are validated after `op://` resolution on env-file load, process-environment loading, and host env rendering: every non-empty `RESTIC_PASSWORD*` value must be at least 8 bytes and every other configured secret value at least 4 bytes; empty placeholders are allowed. `fudgectl repo rotate-key` additionally requires the role password to be at least 8 bytes and to contain no leading/trailing whitespace or control characters.

## Secret managers and CI/CD

`fudgectl` accepts three operator secret sources (CFG-001, CLI-002, STO-014):

- Default file: `<config-dir>/env.<env>.sh`.
- Explicit file: `--env-file <path>` or `FUDGE_ENV_FILE=<path>` overrides the
  default path for every command, including offline `config validate`,
  `config get`, `iam policy`, and `recover plan`. The explicit file must exist
  and must still be a regular non-symlink file owned by the exact effective
  user (or uid 0 when running as root) with mode `0600`; group/world-readable
  files and symlinks are rejected.
- Process environment: `--env-from-process` or `FUDGE_SECRETS_FROM_ENV=1` reads
  only the allowlisted `KnownEnvKeys` listed above from the process environment
  and registers their values for redaction immediately. Unrelated ambient
  variables (for example `AWS_SECRET_ACCESS_KEY` or arbitrary CI variables) are
  ignored and never copied into rendered host `fudge.env` files.
  `--env-from-process=false` overrides `FUDGE_SECRETS_FROM_ENV=1`.

`--env-file` (or `FUDGE_ENV_FILE`) and `--env-from-process` are mutually
exclusive and fail closed with a usage error. With `--env-file`, live-target
role validation continues to read `<config-dir>/env.<live-env>.sh`. With
`--env-from-process`, live target role validation uses the same allowlisted
process environment, so multi-environment runs must provide both production and
live-target keys (or run each environment with its own process environment).
On-disk env files are parsed declaratively, never shell-sourced.

Examples:

```sh
# 1Password references in a 0600 env file (multiple refs use one `op inject` call)
fudgectl --env production --config fudge.toml --env-file ~/.config/fudgedr/env.production.sh sync

# sops: inject allowlisted secrets into the process environment
sops exec-env secrets.yaml -- \
  fudgectl --env production --config fudge.toml --env-from-process sync

# Doppler
doppler run --project fudgedr --config prd -- \
  fudgectl --env production --config fudge.toml --env-from-process sync

# Vault Agent template (or a 0600 file rendered with `vault kv get`)
vault agent -config vault-agent.hcl
fudgectl --env production --config fudge.toml --env-from-process sync

# GitHub Actions: map repository/environment secrets into the allowlisted keys
# env:
#   FUDGE_S3_WRITE_ACCESS_KEY_ID: ${{ secrets.FUDGE_S3_WRITE_ACCESS_KEY_ID }}
#   FUDGE_S3_WRITE_SECRET_ACCESS_KEY: ${{ secrets.FUDGE_S3_WRITE_SECRET_ACCESS_KEY }}
#   RESTIC_PASSWORD: ${{ secrets.RESTIC_PASSWORD }}
#   FUDGE_SIGNING_PRIVATE_KEY: ${{ secrets.FUDGE_SIGNING_PRIVATE_KEY }}
fudgectl --env production --config fudge.toml --env-from-process config validate
```

`op://` references in an env file are resolved locally on the operator with a
30-second timeout and an isolated child environment (`PATH`, `HOME`, `TMPDIR`,
locale, `XDG_*`, and `OP_*`). References containing `{{`, `}}`, or C0/DEL
control characters are rejected with the env file path, line, and key before
invoking `op`. A single reference uses `op read`; multiple references are
batched through one `op inject` invocation. If `op inject` is unsupported,
resolution falls back to sequential `op read`; if `op` is missing entirely or
`op inject` fails for another reason, resolution fails closed without fallback.
Resolved values are then checked against the secret minimum lengths above.

## Provisioning and doctor variables

- `FUDGE_VERSION` and `FUDGE_RESTIC_VERSION`: configured binary versions for `fudgectl init`/`sync`/`doctor`; synced binaries must report these exact versions. `FUDGE_VERSION` defaults to the compiled release version (`0.1.2`) and `FUDGE_RESTIC_VERSION` defaults to the pinned `0.20.0`. A release-tagged `fudgectl` uses these versions for its embedded payloads; a conflicting override fails closed unless an explicit binary path is supplied. Overrides for externally supplied binaries remain accepted.
- `FUDGE_FUDGE_BINARY` / `FUDGE_FUDGE_BINARY_AMD64` / `FUDGE_FUDGE_BINARY_ARM64` and `FUDGE_RESTIC_BINARY` / `FUDGE_RESTIC_BINARY_AMD64` / `FUDGE_RESTIC_BINARY_ARM64`: host binary paths per architecture. Resolution order is: explicit path, then the embedded release payload (in `fudgectl` binaries built with `-tags release`), then a `fudge-linux-<arch>` / `restic-linux-<arch>` file in the directory containing the running `fudgectl` executable. Release-tagged builds never let sibling files shadow embedded payloads; builds without `-tags release` omit the embedded payload and use env/sibling paths.
- `FUDGE_FUDGE_SHA256_AMD64` / `FUDGE_FUDGE_SHA256_ARM64` and `FUDGE_RESTIC_SHA256_AMD64` / `FUDGE_RESTIC_SHA256_ARM64`: SHA-256 override pins enforced fail-closed before upload. When unset, fudge and restic use their compiled-in release checksums (including embedded release payloads); externally supplied binaries fail closed when no compiled-in or environment pin exists unless `--allow-unpinned-binary` is passed (local development) or the binary was built with `-tags e2e` (neither opt-in applies to embedded payloads). Any mismatch with a configured pin fails closed. When an embedded payload is selected, a conflicting environment override fails closed with remediation to set an explicit binary path or unset the override, while a matching value is accepted without warning. When an environment override differs from the compiled-in release pin for an externally supplied binary, `fudgectl init`/`sync` surface a visible warning in reconcile results, doctor output, and stderr (never stdout JSON). Embedded payloads are verified against their pin before upload and before `doctor` reports binary health.
- Docker is provisioned via IaC on every host including the drill host; `[drill].install_docker = true` is deprecated and rejected, and fudgedr does not download or run a Docker installer.
- `FUDGE_UC_BIN`: `uc` binary path used to list Uncloud machines; production builds always use `uc` and ignore this override unless built with `-tags e2e`.
- `FUDGE_ALLOW_INSECURE_S3=1`: explicit local-test opt-in for plain `http://` S3 endpoints. `https://` is required otherwise; loopback hosts are allowed for local tests. Non-loopback HTTP additionally requires `FUDGE_E2E_TEST_MODE=1` in a binary built with `-tags e2e`; production builds ignore `FUDGE_E2E_TEST_MODE`. Doctor fails without test mode and warns when test mode permits plain HTTP.
- Coordinator-to-peer SSH key: `fudgectl init` generates the dedicated EnvKey-derived coordinator key at `/root/.ssh/fudge_<EnvKey>_ed25519` with comment `fudge-<EnvKey>` and requires `--allow-tofu` when any `[hosts.*].host_key` or the standalone drill host's `[drill].host_key` is unset; `fudgectl sync` preserves it on ordinary syncs, migrates legacy `/root/.ssh/fudge_<project>-<env>_ed25519{,.pub}`, `known_hosts`, and `authorized_keys` comments without rotating key material, and rotates it automatically when `[project].coordinator` changes (see the coordinator-loss runbook). A missing key without a recorded coordinator change still fails closed. Configured `host_key` lines pin exactly those keys and are restricted to `ssh-ed25519`, `ecdsa-sha2-nistp256`, and `rsa-sha2-512` (`ssh-rsa`/`ssh-dss` rejected), with non-22 ports written as `[host]:port` and fallback entries emitted for a different operator SSH host. `fudgectl sync` fails closed on unpinned peer host keys unless `--allow-tofu` or `--repin-host-keys` is passed, in which case `ssh-keyscan` pins are accepted with SHA-256 fingerprint display. Coordinator key files reject symlinks and the private key is root-owned `root:root` mode `0600`; peer `authorized_keys` rejects symlinks and is root-owned `root:root` mode `0600` when present. Sync verifies `/usr/local/bin` and `/etc/systemd/system` are root-owned, non-symlink, and not group- or world-writable.
- SSH transport hardening: every SSH invocation enforces `StrictHostKeyChecking=yes`, `ForwardAgent=no`, `ClearAllForwardings=yes`, and `ControlMaster=no`; `FUDGE_SSH_STRICT` no longer weakens strict host-key checking; `SSH_AUTH_SOCK` is stripped from SSH child environments unless `FUDGE_SSH_ALLOW_AGENT=1` is explicitly set.
- Runtime overrides (production): `FUDGE_SSH_IDENTITY`, `FUDGE_SSH_KNOWN_HOSTS`, `FUDGE_SSH_ALLOW_AGENT=1`, `FUDGE_RESTIC_CACHE_DIR`, `FUDGE_UNCLOUD_SOCKET`, `FUDGE_SCRATCH_ROOT`.
- Test-only runtime overrides (ignored unless the binary was built with `-tags e2e` and `FUDGE_E2E_TEST_MODE=1` is active): `FUDGE_SSH_BIN`, `FUDGE_DOCKER_BIN`, `FUDGE_RESTIC_BIN`, `FUDGE_UC_BIN`, `FUDGE_REMOTE_CONFIG_DIR`, `FUDGE_REMOTE_FUDGE_BIN`, `FUDGE_PEER_KEY`, `FUDGE_PEER_KNOWN_HOSTS`.

## Compose escape hatches

Strict compose validation rejects undeclared volumes/bind mounts and requires
writers of declared storage to be listed in `[quiesce].services`. Two explicit
opt-outs are available (CFG-013):

- `[compose].ephemeral_services`: list of valid, unique compose service names
  for short-lived non-driver services. Listed services are exempt only from
  unsupported storage-key/mount validation and unsupported datastore-image
  policy checks; they must not be referenced as `[drivers.*].service` or mount
  a declared driver volume/path target, and quiesce coverage remains required
  for any service that writes declared driver storage.
- `[compose].ignore_mounts`: entries of an absolute target path or
  `service:/absolute/target`; exempts matching mount targets (bind mounts,
  named volumes, and anonymous volumes) from undeclared-storage validation.
  Service-scoped entries only apply to that service.

Invalid names, duplicate entries, and malformed entries fail configuration
validation.

## Backup consistency notes

- MySQL backups use `mysqldump --single-transaction`, which provides a consistent snapshot only for InnoDB tables. Non-InnoDB tables (for example MyISAM) are not transactionally consistent under concurrent writes; operators requiring consistency for those tables must quiesce writers or migrate the tables to InnoDB.
- PostgreSQL `globals = "tar"` captures and reapplies cluster roles; existing roles keep their credentials and attributes, and applying globals is treated as a live cluster mutation before the database swap.
- SQLite should use the first-class `sqlite` driver: backup, restore, and live-drill verification run through a pinned helper `sqlite3` container (`helper_image`, defaulting to the pinned digest in `DEFAULTS.md`) mounting the target `volume` or `host_path` at the database parent directory with a structured `--mount type=volume|bind,source=...,target=...` argument, so the app container need not be running and the app image need not include `sqlite3`; the service may be listed in `[quiesce].services`. The database path must be a clean absolute container path whose parent directory exists inside the helper mount, with no control characters, single quotes, or commas (colons allowed); the database must exist as a regular non-symlink file for backup/restore/live drill (`recover` into a fresh empty volume may create it using declared `owner`/`mode` or `root:root 0644`). Restore requires the SQLite service quiesced in `[quiesce].services` or its container stopped, fails closed on active `-wal`/`-shm` sidecars while the container is running, and warns when stopped with sidecars. Manifests use version-2 `"main"."table"` keys, and restore requires matching helper `sqlite3` major.minor versions unless `--allow-major-version-upgrade` is passed. A SQLite file captured through a raw `volume` or `path` driver is copied as a file and can be inconsistent under WAL or concurrent writers; prefer the `sqlite` driver, or quiesce writers and verify `PRAGMA integrity_check` through application/IaC checks.

## Operational prerequisites and limits

- **Lease TTLs are anchored to the S3 `Date` header.** Lease acquisition, expiry, takeover, heartbeat verification, and release use the endpoint date for TTL math (`SAF-002`, `SAF-004`); peer dispatch deadlines are also propagated and validated against S3 server time and fail closed when it is unavailable. Hosts still run NTP or chrony for timestamp ordering; `fudgectl doctor` and provisioning preflight fail closed on clock skew greater than 30 seconds against the S3 `Date` header and warn when NTP is unavailable.
- **S3 strong consistency is required.** Run-record, tombstone, marker, and snapshot discovery relies on S3 LIST as well as GET. The `OPS-016` conditional-write probe verifies immediate HEAD/GET/LIST visibility after create and absence after delete; providers with eventually consistent LIST/GET are unsupported and doctor/backup fail closed.
- **Deadlines are configurable with safe defaults.** `[deadlines]` accepts `backup` (30m), `prune` (30m), `restore` (45m), `offline_drill` (30m), and `live_drill` (45m), each bounded to 1m–24h, with `backup` required to be at least `16m2s` (the minimum integer-second value exceeding the 16m1.5s quiesce budget: 10m quiesce stop plus 6m quiesce-start retries and 1.5s backoff); the backup unit and adhoc wait deadlines are derived automatically (defaults 65m and 70m). See `SAF-013` and `CFG-025`.
- **Optional live drill verification.** `[drill].live_verify_command` may be declared in the base config or a non-live-target env overlay (a live-target overlay declaring it fails validation). It is non-secret operator configuration and runs locally on the operator after a successful live drill data restore and quiesce start, before the signed marker is written; host runtimes never execute it. It receives only allowlisted path/temp/locale variables (`PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`, `LC_CTYPE`, `XDG_*`) plus `FUDGE_PROJECT`, `FUDGE_ENV`, `FUDGE_LIVE_CONTEXT`, `FUDGE_LIVE_TARGET_HOST`, and `FUDGE_LIVE_RUN_ID` (never signing, S3, restic, Healthchecks, or unrelated secrets), has a 90-second timeout, runs in its own process group, and captures at most the last 4 KiB of redacted output. Exit 0 records a passing `live-verify` check in the marker verification summary; non-zero/error/timeout records a failure marker and fails the drill without stopping the target's restored services.
- **Probe namespaces are distinct.** Production conditional-write probes use `<project>/<env>/probes/` and live-control probes use `<project>/<env>/live/<target-env>/probes/` (`OPS-016`); the live-target credential sentinel also uses `<project>/<env>/live/<target-env>/probes/` (`OPS-026`). `STO-022` is the sole owner of live-target credential scope; production `state/` is never probed or written by live-target credentials.
- Host directories are collision-free: `/etc/fudge/<project>-<env>-<first8hex(sha256(project+"\x00"+env))>/`; `FUDGE_REMOTE_CONFIG_DIR` overrides the path for tests.
- Drill host isolation: Tier 3 live requires a 4-host group with distinct coordinator, peer, standalone drill host, and staging/live-target host. Offline and live drill cadences can be disabled with `"off"`; doctor reports disabled cadences as advisory.

## Signing key rotation and revocation

See [spec/runbooks/key-loss.md](../../spec/runbooks/key-loss.md) for the full runbook.

- Rotate the Ed25519 signing key without invalidating historical evidence:
  generate a new keypair, set the new public key as `[signing].public_key`, move
  the prior public key into `[signing].trusted_public_keys` for an overlap
  window, replace `FUDGE_SIGNING_PRIVATE_KEY` in the operator `env.<env>.sh`, and
  run `fudgectl --env <env> sync`; when a live-target env exists, update its
  `[signing].public_key` override if present and run `fudgectl --env <live-env> sync`
  so the coordinator receives the new private key and the live-target host
  receives the new public key. Run records, tombstones, and drill markers signed
  by either the primary or any trusted key verify during the overlap.
- Revoke a compromised signing key by moving it out of
  `[signing].trusted_public_keys` and into `[signing].historical_public_keys` as
  `<base64-public-key>@<RFC3339 revoked_at>` (and, if it was primary, rotating to
  a new primary key), syncing production and any live-target env, and running
  `fudgectl doctor`. Historical keys
  verify only records, tombstones, and markers timestamped at or before
  `revoked_at` and are never used for new writes; remove
  `FUDGE_SIGNING_PRIVATE_KEY` from the operator and coordinator env files when
  retiring a key.
- Malformed or signature-invalid drill markers fail closed without resetting
  `last_success` unless `fudgectl drill offline|live --repair-marker` is
  passed; with that flag the invalid marker is archived under
  `drills/<kind>/archive/` before an ETag-CAS replacement, `fudgectl` logs a
  warning, and doctor reports the archive/repair.
- Rotate the coordinator-to-peer SSH key automatically on coordinator change by
  updating `[project].coordinator` and running `fudgectl sync`; sync installs the
  new restricted key alongside existing peer entries, verifies reachability, then
  removes prior fudge coordinator entries (including legacy `fudge-<project>-<env>`) and is resumable after a partial
  failure. For a manual rotation without changing coordinator, remove
  `/root/.ssh/fudge_<EnvKey>_ed25519{,.pub}` from the coordinator and the
  matching restricted entry from peer `authorized_keys`, then run `fudgectl init`
  to generate and install the new key.
- Rotate per-role restic repository keys with
  `fudgectl repo rotate-key --role <peer|drill|live-target|coordinator>`: it
  adds a new tagged role key with `restic key add`, runs full `sync` so the
  role receives the new `RESTIC_PASSWORD` in its rendered `fudge.env` (for
  `live-target`, syncing the configured live-target environment), then removes
  prior role-tagged keys with `restic key remove` (STO-020, ADR-0032). On sync
  failure prior keys are retained so the rotation is resumable. Coordinator
  rotation also removes the previous coordinator key once the new tagged key is
  active; update `RESTIC_PASSWORD` in the env source to the new value and
  remove `RESTIC_PASSWORD_COORDINATOR` afterward.
- For a live-target environment with a distinct restic key, update
  `RESTIC_PASSWORD_LIVE_TARGET` (or `RESTIC_PASSWORD`) in the relevant env
  source and sync after `fudgectl repo rotate-key --role live-target`; do not
  rotate repository keys manually with `restic key passwd` (STO-020).
- Stale restic lock objects under `restic/locks/` are reported by
  `fudgectl doctor`; backups and prunes clear stale locks with `restic unlock`
  only after verifying the project lease and only when the repository exists.
  See [spec/runbooks/coordinator-loss.md](../../spec/runbooks/coordinator-loss.md)
  for coordinator failover and credential-rotation steps.

## IaC recovery wrapper and provider IAM notes

`fudgectl recover --plan --json` returns `phase1_services`, effective
`volumes`, `path_dirs` (including optional path-driver `owner`/`mode`), and
`compose_files`. A minimal `jq`-only reference wrapper that parses this plan
without Python is provided at `e2e/iac/common/recover-jq.sh`; it creates data
services/volumes/path directories, runs `fudgectl recover`, and then deploys
the app via `uc`. Terraform or Ansible can consume the same JSON plan instead
of shelling out to the wrapper.

`fudgectl iam policy` emits AWS IAM JSON templates. Other S3-compatible
providers use provider-specific policy syntax and scope controls; map the same
role prefixes from STO-016/STO-017/STO-022:

- **Cloudflare R2:** R2 API tokens are bucket-scoped and do not evaluate AWS IAM
  `s3:prefix` JSON, so they cannot enforce role prefix isolation within the
  single bucket (ADR-0014/STO-012); use a provider that enforces prefix-level
  IAM conditions where role isolation is required, or accept the reduced
  isolation and scope each token to the minimum bucket access needed.
- **Backblaze B2:** use application keys restricted to the bucket and allowed
  prefixes (`runs/`, `drills/`, `restic/`, `state/`, `locks/`, live control
  namespace) with capabilities matching each role; B2 application keys enforce
  prefix scoping natively.
- **MinIO:** use AWS IAM-compatible bucket policies or service-account policies
  with `s3:prefix` conditions; verify conditional-write support with doctor.
- **Hetzner Object Storage:** use S3-compatible bucket/user policies or
  per-bucket credentials with prefix scoping supported by the provider; keep
  evidence prefixes protected with versioning/Object Lock where available.

## Healthchecks

Healthchecks checks use collision-free scoped slugs
`<project>-<env>-<first8hex(sha256(project+"\x00"+env))>-<kind>` and ownership
tag `fudgedr-<project>-<env>-<first8hex(...)>`; updates and deletes require an
exact tag match. `[healthchecks].period`/`grace` override only the backup check;
drill checks use `[drill]` cadence and grace. Disabled drill cadences use a
365-day sentinel period.

## E2E environment

See [e2e environment reference](reference-e2e.md).
