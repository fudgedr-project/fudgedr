# fudgedr

Disaster recovery for applications deployed with [uncloud](https://www.uncloud.run):
quiesce app writers, back up Postgres/MySQL databases and Docker volumes/bind
mounts with restic, verify what was captured, and restore into the same or
replacement hosts. A coordinator runs scheduled backups; a dedicated drill host
proves restores offline, and a non-production live-target context proves
application data restores against a real Uncloud deployment.

`fudge` is the host binary; `fudgectl` is the operator CLI. S3 holds the restic
repository, signed run records, drill markers, leases, and control state.

## Install with Homebrew

Supported platforms: macOS Intel/Apple Silicon and Linux amd64/arm64.

```sh
brew install fudgedr-project/tap/fudgectl
```

Homebrew 6.0+ requires explicit trust for non-official taps; the fully qualified
command above trusts only this formula. To tap manually:

```sh
brew tap fudgedr-project/tap
brew trust --formula fudgedr-project/tap/fudgectl
brew install fudgectl
```

Homebrew installs only the operator CLI `fudgectl`. Hosts receive the pinned
`fudge` and `restic` binaries from `fudgectl init` and `fudgectl sync`; the
Homebrew package does not install host binaries, Docker, or `uc`. Prerequisites
for provisioning remain `uc` on `PATH` and SSH access to the target hosts (plus
Docker as documented below).

After upgrading `fudgectl`, run `fudgectl --env <env> sync` to ship the updated
embedded `fudge` and `restic` binaries to hosts. Release artifacts are published
with SHA-256 checksums, a CycloneDX SBOM, and GitHub build provenance
attestations; see [docs/release.md](docs/release.md) for verification commands.

## 5-minute quickstart

Prerequisites: Docker and `uc` on the operator, SSH access to the hosts, and
an S3-compatible bucket with conditional-write support. Release `fudgectl`
binaries embed pinned `fudge` and `restic` payloads for `linux/amd64` and
`linux/arm64`, so release installs need no sibling binaries or binary-path
environment variables. Source builds additionally require Go 1.26+ and host
binaries supplied via `FUDGE_*_BINARY*` or sibling `fudge-linux-<arch>` /
`restic-linux-<arch>` files.

1. **Scaffold a starter repo** (defaults to `production`):

   ```sh
   fudgectl scaffold --dir ./fudge-app --project myapp
   cd fudge-app
   ```

   This writes `fudge.toml`, `fudge.production.toml`, `compose.yaml`,
   `env.production.sh` (0600, with a generated signing key), the public key, and
   `.gitignore`. Use `--with-live-target` to also generate a live-target overlay
   and `env.production-live.sh`.

2. **Fill in host, S3, and secret values** in `fudge.production.toml` and
   `env.production.sh`. Keep `env.*.sh` out of version control.

3. **Validate** the merged config and secrets:

   ```sh
   fudgectl --env production config validate
   ```

4. **Generate least-privilege S3 policies** for each role and apply them at
   your provider:

   ```sh
   fudgectl --env production iam policy --role coordinator
   fudgectl --env production iam policy --role peer
   fudgectl --env production iam policy --role drill
   fudgectl --env production iam policy --role live-target
   ```

   The `live-target` role is available only when a live-target overlay resolves
   from configuration; omit it when live drills are disabled. Templates also
   live in `e2e/iac/common/iam/`. For live drills, keep production
   `locks/lease.json` read-only and give the live target write/delete only in
   its own live control namespace. Where supported, enable S3 Versioning or
   Object Lock on `runs/`, `drills/`, and `restic/` (excluding
   `restic/locks/*`).

5. **Provision and verify**:

   ```sh
   fudgectl --env production init --allow-tofu
   fudgectl --env production sync
   fudgectl --env production doctor
   ```

   `init` installs pinned binaries, writes config and secrets, and sets up the
   coordinator-to-peer key; it requires `--allow-tofu` when any
   `[hosts.*].host_key` or the standalone drill host's `[drill].host_key` is
   unset. All hosts, including the drill host, must
   already run Docker provisioned via IaC; `[drill].install_docker = true` is
   deprecated and rejected. `sync` renders per-host env files, systemd units,
   and Healthchecks checks. `doctor` verifies config, hosts, binaries, S3
   access, signed evidence, drill SLAs, and backup freshness.

6. **Run a backup and inspect status**:

   ```sh
   fudgectl --env production backup run
   fudgectl --env production status
   ```

   Scheduled backups use the canonical `[project].schedule`; `backup run` is
   adhoc and streams logs to stderr.

 7. **Prove a restore** when a drill host and/or live-target overlay is configured:

   ```sh
   fudgectl --env production drill offline
   fudgectl --env production drill live
   ```

   Live drills require a live-target overlay (`--with-live-target`) with
   `[drill].live_context` set and the live-target environment provisioned and
   synced (for example, `fudgectl --env production-live init --allow-tofu` and `sync`) before
   `drill live`; offline drills require a standalone drill host.
   `fudgectl restore` and `fudgectl recover` restore the latest committed,
   verified run (or `--run <id>`); `recover` leaves app services stopped so IaC
   can start the app after data is restored. Pass `--dry-run` to inspect the
   plan, or `--yes` for non-interactive mutation.

To skip drills entirely, set `offline_every = "off"` and/or
`live_every = "off"` in `[drill]`; the corresponding host or `live_context` may
then be omitted, and `doctor` reports the disabled cadence as advisory.

## CLI overview

| Command | Purpose |
|---|---|
| `scaffold` | Generate starter config, compose, env file, and signing key |
| `config validate` / `config get [--raw\|--lines]` | Validate merged config; print merged JSON or a scalar/list value (or sorted map keys with `--lines`) |
| `iam policy --role <role>` | Print role-scoped S3 IAM policy JSON |
| `keygen` | Generate an Ed25519 signing key pair |
| `init` | Provision hosts, pinned binaries, config, and coordinator peer SSH key (Docker is an IaC prerequisite; `install_docker = true` is rejected) |
| `sync` | Render config/secrets, install units, reconcile peer access, Healthchecks |
| `doctor` | Run operational checks; failures include remediation commands |
| `status` | Show latest committed run, drill markers, lease/quiesce state, prune failures |
| `backup run` | Run an adhoc backup under the S3 lease |
| `backup list` | List committed and failed run records with `--limit`, `--status`, `--since` |
| `restore` / `recover` | Restore a committed run; `recover` keeps app services stopped |
| `extract` | Read-only single-component extraction |
| `drill offline` / `drill live` | Run restore drills and write signed drill markers |
| `prune` | Apply retention under the lease |
| `repo rotate-key --role <role>` | Rotate a per-role restic repository key (`peer`, `drill`, `live-target`, `coordinator`) |
| `verify` | Verify signed records, repository, and snapshots |
| `help [cmd]` | Show top-level or per-command help |

## Configuration and secrets

`fudge.toml` is the shared base; `fudge.<env>.toml` is the environment overlay
(`replace_hosts`/`replace_drivers` for standalone live-target overlays).
`env.<env>.sh` is a 0600 secret file resolved locally on the operator. See
[spec/requirements/config.md](../spec/requirements/config.md) for the canonical
example and validation rules. `[compose].ephemeral_services` and
`[compose].ignore_mounts` declare supported compose escape hatches;
`[quiesce].stop_grace` sets the Docker stop grace (default `30s`, maximum
`10m`); `[drill].live_verify_command` optionally runs an operator-local
verification command after a successful live drill restore and records its
result in the signed drill marker (see
[docs/reference-env.md](docs/reference-env.md)); and the canonical merged
config persists the operator-resolved `[drill].live_target_env` for hosts
(host runtimes fail closed when `live_context` is configured but unresolved).
Peer hosts require
`FUDGE_S3_PEER_ACCESS_KEY_ID`/`FUDGE_S3_PEER_SECRET_ACCESS_KEY`; the legacy
shared-write fallback requires explicit `FUDGE_ALLOW_SHARED_PEER_CREDENTIALS=1`.

Field-by-field config, defaults, merge rules, and deadline math are documented
in [docs/reference-config.md](docs/reference-config.md). Operator env vars, host
runtime overrides, signing-key rotation, and operational limits are documented
in [docs/reference-env.md](docs/reference-env.md).

## Safety model

 - **Leases:** every mutating operation holds a conditional-write S3 lease with
   ETag fencing and a monotonic generation token. Live drills use a lease under
   `<project>/<env>/live/<target-env>/locks/lease.json`, read the production
   lease only to verify it is inactive, and never write or delete the production
   lease; production and live acquisitions use asymmetric fail-closed exclusion
   (live drills yield on an active production lease; production polls up to 5s)
   with no acquisition-timestamp tie-break.
- **Restore safety:** failed restores never start the app; safety copies are
  retained until all components pass post-swap verification; post-mutation
  failures leave services stopped and report mutated components.
- **Evidence:** run records and drill markers are Ed25519-signed. Historical
  signing keys verify only evidence timestamped at or before `revoked_at`.
- **Verification:** volume/path backups re-check the tree manifest after restic
  backup to detect mid-backup drift; tree manifests include mode and ownership
  (version 4, with version-2/version-3 compatibility); database dumps are parsed and
  hash-checked, and postgres `globals=tar` manifests include a signed
  `globals_sha256` verified before applying globals.

See [spec/risks.md](../spec/risks.md) for accepted residual risks, including
drill-host and coordinator signing-key compromise, single-bucket risk, and
the residual inconsistency risk when SQLite files are backed up through raw
`volume`/`path` drivers instead of the first-class `sqlite` driver (which runs
online `PRAGMA wal_checkpoint(PASSIVE)` + `.backup` + `PRAGMA integrity_check`
inside the service container and restores online with `.backup`/`.restore`).

## Tests

```sh
make test-unit        # Go unit tier (./internal/... ./cmd/...)
make test-contract    # Go stub contract tier
make test-e2e-unit    # Python e2e unit tier
make lint             # gofmt + go vet + cognitive complexity gate
make verify           # all non-live quality gates (race tests, manifests, lint, build, secrets, e2e-unit, traceability)
make verify-ci        # verify + TST-001 (35s) / TST-002 (30s) cold-cache timing gates
make e2e-preflight    # validate FUDGE_E2E_CREDENTIALS_FILE, hosts, SSH key, binaries, and uc
make test-e2e-full    # Tier 3 live matrix + outer proofs
make verify-all       # full session gate: verify + e2e-preflight + test-e2e-full
make update-manifests # sync e2e/required_tests.json (Go tests are dynamically discovered; core proofs live in required_proofs.json)
make install-hooks    # install .githooks/pre-push (runs make verify)
make release-assets   # build/fetch release payloads into gitignored internal/provision/assets
make release-smoke    # verify embedded release payloads, notices, and exact version output
make release-package  # build and verify four release tarballs, checksums.txt, and sbom.cdx.json
make release-fudgectl # build release-tagged fudgectl with embedded host binaries
```

Python e2e tests use [uv](https://docs.astral.sh/uv/). Tier 3 live runs require
a 4-host group (coordinator, peer, drill host, staging/live-target host) and
credentials supplied via environment variables or a 0600 credentials file; see
[docs/reference-e2e.md](docs/reference-e2e.md) for host inventory, matrix
selection, and cleanup behavior.

## License

Apache-2.0. See [LICENSE](LICENSE). Release artifacts embed restic 0.20.0 under
the BSD 2-Clause License; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
