# fudgedr e2e test harness

This directory contains the three-tier e2e harness: the Python unit tests for harness
helpers (`test_*.py`), the Tier 3 live matrix (`live/`), the outer dirty-host and
fail-closed proofs (`outer/`), and the reference IaC repositories (`iac/`). Required
tests are tracked in `required_tests.json`.

The harness contracts below were moved from `spec/requirements/testing.md`; TST-018
through TST-023 are withdrawn as normative requirements and retained here as
non-normative implementation contracts for the test harness.

## Test-only S3 gateway (`fudge-s3gw`)

`cmd/fudge-s3gw` (implementation in `internal/s3gw`) is a test-only in-process or
standalone S3-compatible gateway binary used by e2e, contract, and security tests. It
is never deployed to production hosts; the production architecture remains the two
binaries defined by ADR-0001 in the `spec` repository (`decisions/0001-two-binaries.md`),
`fudgectl` and `fudge`.

## Dirty-host detection, cleanup, and ownership

### TST-018 — E2E automatically detects and cleans dirty hosts before tests
After verifying target identity and exclusive ownership per TST-019, and at the start of each Tier 3 live e2e suite invocation before any test setup or mutation, the e2e suite shall automatically detect dirty hosts across every host in the e2e test environment, clean all residual test-owned state from those hosts, and verify the clean baseline before tests proceed; detection, cleanup, and verification shall require no operator intervention, be idempotent so repeated runs converge to the same clean baseline and already-clean hosts are a no-op, and complete within a bounded deadline counted toward TST-003's per-invocation 15-minute limit.

### TST-019 — Dirty-host cleanup preconditions and ownership
Before detection or cleanup, the e2e suite shall verify the configured project/env and uncloud contexts (test cluster context and `[drill] live_context`) match those declared by the e2e fixture, verify every host against the host inventory declared by the e2e fixture (all hosts in the test Uncloud cluster and live drill context, the standalone drill host, and any recover target hosts), verify the configured S3 endpoint, bucket identity, and fresh empty disposable prefix against the shared e2e upstream bucket declared by the e2e fixture using read-only HeadBucket/listing and expected-bucket checks, verify config/gateway identity and host identities, and, when Healthchecks is enabled, verify check slugs match the test project/env and inventory hash declared by the e2e fixture and cannot collide with production checks, and acquire an exclusive e2e ownership lock with a unique invocation ID stored outside test-owned host state and renewed while active; lock probes shall use a per-run namespace under the upstream prefix and be cleaned in teardown; the lock shall be held through tests and teardown, verified before every cleanup or teardown mutation, released on termination, and taken over only when expired and the previous invocation is confirmed inactive; hosts provisioned during a test shall be verified clean against the clean baseline before any setup or mutation on them, failing the test before use if dirty, unreachable, or uninspectable.

### TST-020 — Dirty-host cleanup scope and safety
Cleanup shall remove only test-owned state attributed to the fixture by ownership markers, run-ID patterns, unit contents, or fixture labels/names (including test-created SSH trust entries for keys owned by the e2e fixture identified by key fingerprint and restore staging or safety artifacts within paths, volumes, or database names owned by the e2e fixture, and product residue such as cleanup/adhoc units, scratch directories, and collision-free `fudge-<16hex>` units verified by unit contents), shall not invoke product mutating flows (`fudgectl init`, `sync`, `backup`, `restore`, `recover`, `drill`, or `prune`) or product quiesce, and shall not start app services, while stopping and removing only test-owned units, processes, containers, volumes, and Uncloud resources is permitted; cleanup shall preserve host prerequisites, shared fudge and restic binaries per PROV-015, operator SSH access, firewall rules per PROV-016, and unrelated project/env state, and shall never modify hosts or state outside the e2e test environment.

### TST-021 — Dirty-host cleanup fails closed
If any host in the initial e2e test environment inventory is unreachable or cannot be inspected, the configured project/env or uncloud contexts, S3 endpoint, bucket identity/prefix scope, Healthchecks scope, or host inventory is not the declared e2e test environment, the e2e ownership lock is held by another active invocation or cannot be verified, detected residual state that could be test-owned is ambiguous or cannot be attributed to the test project/env or an unrelated project/env declared by the e2e fixture, the clean baseline cannot be established, or cleanup or clean-baseline verification fails or times out, then the e2e suite shall fail before tests execute and report every affected host and the observed residual state or failure reason; if the e2e ownership lock is lost or cannot be verified after tests start, the suite shall abort immediately without further cleanup or teardown mutation and report the failure; it shall modify no host or state when any TST-019 precondition is unverified (including target identity, host inventory, S3 endpoint/bucket/prefix scope, Healthchecks scope, and exclusive ownership), and shall never modify unmarked, ambiguous, or out-of-scope state. Clean-baseline verification shall compare content fingerprints (ETag/size and bounded SHA-256 for `runs/` and `restic/`) rather than only key names, and shall pass fixture SSH public-key blobs and hostname identity into every baseline check.

### TST-022 — Proof of e2e dirty-host detection and cleanup
The test suite shall prove through an outer e2e fixture or wrapper that seeds residual test-owned state before invoking the Tier 3 suite that dirty hosts are detected and cleaned before any Tier 3 test executes, that cleanup preserves host prerequisites and unrelated project/env state and is a no-op on already-clean hosts, that repeated dirty runs converge, that realistic product residue (cleanup/adhoc units, scratch directories, collision-free units) is attributed and cleaned while mismatched and unrelated state and unmarked state that cannot be attributed to the test project/env are preserved, that content-only S3 mutations preserving the key set are detected by baseline content snapshots, that SSH trust entries for keys owned by the e2e fixture identified by key fingerprint and staging or safety artifacts within paths, volumes, or databases owned by the e2e fixture are cleaned, that hosts provisioned during tests are verified clean before use, and that tests proving product stale drill scratch, restore-artifact, or stale-state cleanup per TST-010, TST-014, TST-015, DRL-005, DRV-017, DRV-018, RST-009, and SAF-015 seed that state after the clean baseline; clean/no-op or repeated-run convergence proofs may use a cleanup-only mode without executing Tier 3 tests.

### TST-023 — Proof of e2e dirty-host fail-closed and ownership behavior
The test suite shall prove through an outer e2e fixture or wrapper that target-context, S3-endpoint/bucket-identity/prefix-scope (including wrong bucket), Healthchecks, host-inventory, unreachable, uninspectable, ambiguous or unattributable residual-state, ownership-lock-held-by-another-active-invocation, unverifiable-ownership-lock, expired-lock-with-active-previous-invocation, expired-lock-with-confirmed-inactive-previous-invocation, lost-ownership, clean-baseline-unestablishable, cleanup-failure, clean-baseline-verification-failure, and timeout cases each fail closed per TST-021; that unmarked or ambiguous state that could be test-owned fails closed without modification while mismatched and unrelated state is preserved; that each pre-test failure case fails the run before Tier 3 tests execute and reports every affected host and observed state or failure reason; that the e2e ownership lock is released on termination and taken over only when expired and the previous invocation is confirmed inactive; and that ownership loss during tests or teardown aborts without further cleanup or teardown mutation.

## Tier 3 harness clarifications

Tier 3 live and outer proofs run on a dedicated scheduled runner (not pull requests).
Tier 3 enables Healthchecks when the credentials provide keys and pre-test cleanup
deletes only fixture-owned test check slugs after collision checks. Dirty-host
detection, cleanup, and clean-baseline verification run inside the suite's hard
15-minute deadline with per-command timeouts (host inspection 120s, cleanup 300s). The
reusable Tier 3 cluster is operator-owned and disposed of by the operator; each
invocation's disposable logical bucket namespace/prefix over the shared e2e upstream
bucket and test-owned Healthchecks checks are cleaned during teardown. Ownership uses
an inter-process host-group file lock plus an S3 conditional-create lock object with
TTL and heartbeat; lock probes use a per-run namespace under the upstream prefix, and
the upstream bucket must match `fudge-e2e` unless explicitly overridden by
`FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET`. Host-group lock acquisition times out after
120 seconds with holder diagnostics instead of blocking for the full suite budget.

### Phase-granular live runs

The Tier 3 live suite exposes phase-granular fixtures backed by prerequisite phase
execution so local debugging runs only the phases a selected test needs. The phases,
in order, are `pre_pull_images`,
`init_prod`, `deploy_exercise_prod`, `backup`, `lease_failure`, `offline_drill`,
`live_drill`, `recover_new_hosts`, `prune`, `status`, and `doctor`; `setup` always runs
first.

- `pytest e2e/live -k test_backup_verify_and_list` runs only `setup` plus the phases up
  to `backup` for the selected profile.
- `pytest e2e/live --phase backup` runs `setup` and every prerequisite through `backup`
  for all selected profiles. `--phase` accepts comma-separated names and may be repeated.
- `pytest e2e/live --profile nextcloud` restricts the matrix to comma-separated profile
  names (`nextcloud`, `erpnext`, `memos`) and overrides `FUDGE_E2E_MATRIX`.
- `FUDGE_E2E_PHASES` (explicit phase selection), `FUDGE_E2E_STOP_AFTER` (local
  stop-after prefix, ignored under `CI`), per-profile/command budgets, and the report
  schema are preserved. `report["timings"]` records every executed phase, including
  `setup`, and failed phases record their elapsed time before re-raising.
- A phase failure fails tests that depend on that phase and later phases, while tests
  whose required phases already completed still pass.

### Matrix execution: 4 hosts serial vs 12 hosts parallel

The minimum 4-host inventory forms one host group, so pytest-xdist runs one worker and
the three profiles execute serially within the 45-minute live command budget. A
12-host inventory forms three host groups; pytest-xdist starts one worker per usable
group (`min(host_groups, profiles)`) and runs the profiles in parallel, each with its
own 15-minute profile budget and host-group lock. CI can alternatively split the matrix
into per-profile jobs using `--profile nextcloud`, `--profile erpnext`, and
`--profile memos` (or separate `FUDGE_E2E_MATRIX` values), avoiding host-group
contention while keeping the same budgets and report artifacts.
