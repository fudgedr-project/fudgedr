# E2E test reference

Python e2e tests are managed with [uv](https://docs.astral.sh/uv/).

```sh
uv sync --project e2e
uv run --project e2e pytest e2e/test_*.py -q   # unit tier
uv run --project e2e pytest e2e/outer -q       # host/S3 outer proofs
uv run --project e2e pytest e2e/live -q        # Tier 3 live matrix
```

The Tier 3 live suite runs the app matrix in `e2e/harness/matrix.py`
(`e2e/iac/nextcloud`, `e2e/iac/erpnext`, and `e2e/iac/memos` with SQLite).
Select one or more profiles per invocation with
`FUDGE_E2E_MATRIX=nextcloud,erpnext,memos` (default: all). Required-test
enforcement for the live tier expands only the selected profiles, so documented
subset runs pass enforcement without `--allow-focused` (TST-004).

Test hosts are not hardcoded. The official way to inject secrets, upstream scope
guards, SSH key, and test host inventory into local and coding sessions is a
**`0600` credentials file** pointed to by `FUDGE_E2E_CREDENTIALS_FILE` (stored
outside git repositories, default `~/.config/fudgedr/e2e.env`):

```sh
make e2e-creds-init                                    # create 0600 template
# or migrate a legacy SESSION.md:
python3 scripts/e2e_credentials.py init --from-session ../SESSION.md --ssh-key ~/.ssh/fudge_e2e_ed25519
export FUDGE_E2E_CREDENTIALS_FILE=~/.config/fudgedr/e2e.env
make e2e-creds-check                                   # validate without printing secrets
make e2e-creds-fix                                     # repair 0600 mode, legacy lines, duplicates
make e2e-preflight                                     # validate credentials + operator binaries + uc
```

All `FUDGE_E2E_*` settings live in `FUDGE_E2E_CREDENTIALS_FILE` (`FUDGE_E2E_S3_ACCESS_KEY`,
`FUDGE_E2E_S3_ACCESS_SECRET`, `FUDGE_E2E_S3_ENDPOINT`, `FUDGE_E2E_S3_BUCKET`,
`FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET`, `FUDGE_E2E_EXPECTED_S3_ENDPOINT`,
`FUDGE_E2E_HEALTHCHECKS_API_KEY`, `FUDGE_E2E_HEALTHCHECKS_PING_KEY`,
`FUDGE_E2E_HOSTS` or `FUDGE_E2E_HOST_<LABEL>`, and `FUDGE_E2E_SSH_KEY`, plus
optional `FUDGE_E2E_S3_READONLY_SECRET` and `FUDGE_E2E_TAILSCALE_API_KEY`).
`FUDGE_E2E_HEALTHCHECKS_API_KEY` and `FUDGE_E2E_HEALTHCHECKS_PING_KEY` are
required by `make e2e-creds-check` / `make e2e-preflight` and `live.yml` so
Healthchecks integration is always exercised during Tier 3 e2e runs. Process
environment variables override the credentials file when set, and the harness
also accepts `--hosts`/`--test-hosts`/`--e2e-hosts`. The workspace `SESSION.md`
is never read at runtime; migrate it with `scripts/e2e_credentials.py init --from-session`,
do not commit it, and rotate any credentials that were ever stored in it.

`FUDGE_E2E_SSH_KEY` accepts either a filesystem path or inline private-key
content; inline content is materialized to a 0600 file inside the fixture
workdir and removed with it. The live workflow materializes the secret to a
0600 file as well.

The harness adapts role assignment and parallelism to the number of test hosts
provided (minimum 2, no maximum). The Tier 3 live tier requires every suite
group to have 4 distinct hosts with distinct coordinator, peer, standalone drill
host, and staging/live-target roles (DRL-001); live preflight fails closed when
those distinct roles are unavailable. Hosts are partitioned into balanced 2–4
host groups:

- 4-host group: distinct coordinator, peer, standalone drill host, and
  staging/live-target host (required for Tier 3 live runs).
- 3-host group: coordinator, peer, and one shared drill/staging host. The host
  is kept standalone for production sync and offline drills, then Uncloud is
  started on demand for live drills and stopped again before recovery. Accepted
  for outer/unit fixtures, rejected by live-tier preflight.
- 2-host group: single-host production (coordinator runs both production
  machines' services) plus one shared drill/staging host. Accepted for
  outer/unit fixtures, rejected by live-tier preflight.

Larger inventories form multiple groups. For example, 8 hosts partition into
`[4, 4]`, allowing two live profiles to run concurrently; live runs require
every group to be a 4-host group. When multiple groups and profiles are
available, the live tier automatically enables one `pytest-xdist` worker per
usable group unless `-n` is passed explicitly:

```sh
FUDGE_E2E_MATRIX=nextcloud,erpnext,memos \
  uv run --project e2e pytest e2e/live -q
```

or pass the hosts explicitly:

```sh
uv run --project e2e pytest \
  --hosts host-a,host-b,host-c,host-d,host-e,host-f,host-g,host-h,host-i,host-j \
  e2e/live
```

The harness groups tests with `pytest-xdist` `xdist_group` markers per host
group and takes an order-independent inter-process lock per host plus per-host
S3 ownership lock objects, so reordered inventories share locks, overlapping
inventories conflict, and disjoint groups run concurrently while profiles
sharing a host serialize safely. Inventories with fewer than 2 hosts, duplicate
hosts, or non-4-host groups on the live tier fail closed.

The ownership lock is verified before every mutating phase and host operation;
loss of ownership aborts immediately. Lock acquisition probes provider
conditional write/update/delete support on a unique probe key, heartbeat and
verify transient errors are retried and recorded without being treated as
ownership loss, and release uses a CAS delete with the last known ETag. A
failed setup only stops the gateway process and releases locks/home owned by
the invocation; it never cleans the logical bucket or hosts. Teardown cleans
the gateway bucket, healthchecks, and hosts only after setup completed.
Cleanup inspects and classifies every host before mutating any host, fails
closed on ambiguity (including unknown `/etc/fudge/*` entries and unowned
`fudge-*` units), cleans only fixture-owned state, and reports all affected
hosts on baseline or cleanup failures. Healthchecks checks are run/group
scoped and require the exact fixture ownership tag; generic `fudgedr` /
`fudgedr-e2e` tags are rejected.

The 15-minute suite deadline (with a 14-minute-10-second phase budget and bounded
teardown) bounds host commands, waits, image pulls, cluster init/deploy,
cleanup, builds/downloads, and host-lock acquisition. Local runs can override
the limits with `FUDGE_E2E_PHASE_BUDGET_SECONDS` and
`FUDGE_E2E_HARD_BUDGET_SECONDS`. Build artifacts are
cached by content hash under `FUDGE_E2E_CACHE_DIR` (default
`/tmp/fudge-bin/cache`); only architectures required by the hosts are built.
The pinned uncloud v0.22.0 `uc` CLI is downloaded from the official release,
verified against pinned archive and binary SHA-256 checksums for the operator
OS/architecture, cached there, and linked as `bin/uc` (`FUDGE_UC_BIN`).
Temporary `/tmp/fudge-e2e-*` workdirs and unique `/tmp/fuc-*` homes are removed
after reports are written. Reports are written with mode 0600; on failure the
report is also preserved outside the workdir under `FUDGE_E2E_REPORT_DIR` or
`/tmp/fudge-e2e-reports/fudge-e2e-report-<profile>-<run>-<random>.json`, and a
concise failure summary is printed before temporary files are removed.

`FUDGE_E2E_PHASES` accepts a comma-separated subset of non-setup phase names
(for example `backup,offline_drill`) to reproduce a failure without running the
full matrix profile; setup and teardown always run.

Required-test manifest enforcement applies to full-tier runs selected from
pytest path arguments (root/directory/file/glob; live/outer files and globs
select their tier) and rejects unmanifested tests, skipped/xfailed tests, and
xpassed tests. Live-tier enforcement requires every required test for the selected profiles
(`FUDGE_E2E_MATRIX` subset, or every `MATRIX` profile by default) to be
collected and pass, so subset runs pass enforcement without bypassing it. For a
focused local run, pass `--allow-focused` explicitly; it bypasses
missing-required/outcome enforcement and allows unmanifested tests locally,
while still rejecting skipped, xfailed, and xpassed tests; under `CI` the flag
does not relax manifest enforcement. `FUDGE_E2E_ALLOW_FOCUSED` is no longer
honored, and `-k` does not disable manifest enforcement by itself.
`FUDGE_E2E_STOP_AFTER=<phase>` may stop a local live run after the named phase
for debugging (ignored when `CI` is set).
