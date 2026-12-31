# fudgedr Code Writing Workflow

`../spec/` is the authoritative specification. Read the relevant spec files before changing code, cite requirements by ID (`TST-001`, `CFG-012`, …), and preserve its invariants (fail-closed validation, no fallback operations, never destroy a live target on failed restore, no app start before data).

## 1. Plan

- Restate the objective, constraints, and non-goals.
- Read the relevant source and spec requirements; identify affected packages, commands, config, and tests.
- Split the work into small, independently verifiable increments, each with its own test/verification step.
- Identify shared interfaces and file ownership before parallelizing.
- Work one frozen vertical slice (subsystem/invariant cluster) per session. Keep P2/P3 polish or unrelated refactors out of an active P0/P1 fix slice—record them in the backlog instead.
- If the slice has spec contradictions, resolve and commit `../spec/` first before writing code; never mix spec discovery with code fixes in the same pass.
- For high-risk or open-ended slices, have an adversarial reviewer subagent attack the plan before implementation: falsify assumptions, find counterexamples, failure modes, security/data-loss risks, and simpler alternatives. Require findings with severity (`P0`/`P1` blocking vs `P2` non-blocking), exact evidence, and a binary verdict (`PASS` or `BLOCK`). Verify each finding against the repo and spec; do not start implementation while a blocking finding is unresolved.
- Record the plan in a todo list and update it as work proceeds.

## 2. Delegate with subagents

- Maximize throughput by using subagents for independent work: read-only research on unfamiliar code, disjoint implementation slices, independent review, and long-running checks.
- Launch independent subagents in one batch; do not serialize independent work or idle while they run.
- One writer per file set. Fix shared interfaces/contracts before fan-out; the main session owns integration and final judgment.
- Brief every subagent with: objective, owned paths, fixed contracts, non-goals, acceptance command, and return format.
- Do not spawn for one-file or trivial edits, and do not outsource the top-level plan or final verification.
- Read and verify subagent results against files and tests before relying on them.

## 3. Implement incrementally

- Make the smallest coherent change that keeps the build and existing tests green.
- Keep production Go functions within the cognitive complexity budget: `make lint` (`gofmt`, `go vet ./...`, and `go tool gocognit -test=false -over 20 .`) must pass cleanly. Refactor complex functions into smaller helpers instead of suppressing them with `//gocognit:ignore`; any ignore directive requires a justification comment.
- Write comments only when necessary: explain non-obvious reasons, invariants, or constraints that code cannot express. Never restate what the code does; delete stale or redundant comments instead of maintaining them.
- Use verbose, meaningful names for variables, methods, types/classes, and arguments. Prefer full descriptive words over abbreviations and single-letter names (except conventional loop indices or spec-defined identifiers); names should make the code self-documenting.
- Add or update tests with the code, following the three tiers in `../spec/requirements/testing.md`: Tier 1 Go unit (<35s), Tier 2 contract/integration (<30s), Tier 3 live e2e (<15m per profile).
- Go tests are dynamically discovered and enforced (`discovered == passed`, zero skips) with a small curated `required_proofs.json`; whenever you add, rename, or remove a Python e2e test, run `make update-manifests` to sync `e2e/required_tests.json`. Map tests to requirements with `// Spec: <ID>` (Go) or `# Spec: <ID>` (Python) comments directly above the test function and regenerate `../spec/traceability.md` with `python3 ../spec/check_traceability.py --write` when mappings change.
- During iteration, run only the narrowest tests covering the changed code and its callers (for example `go test ./internal/<pkg>` or `uv run --frozen --project e2e pytest e2e/test_harness_hosts.py -k <name> --allow-focused`); fix failures before moving on.
- Execute every edge case named in the request as a test or CLI call; reasoning it through is not verification.
- Fix root causes; update affected callers and existing assertions; remove obsolete code instead of adding shims.
- **Kill bug classes, not just instances:** whenever a fix addresses a recurring class of bug (clock skew, help drift, missing secret registration, unpinned paths), add a regression test or static check that prevents the entire class from returning.
- Never weaken, skip, or delete a test to make a change pass; keep the required proofs in `testing.md` intact (`TST-004`).

## 3.5. In-Session Diff Review (Before Final Gate)

Close the review loop inside the implementing session instead of deferring to a separate cold-start review session:

- After local narrow tests pass and before running `make verify-all`, spawn a fresh `reviewer` (or `security-reviewer` for trust-boundary slices) subagent scoped **only** to the current git diff, affected files, and cited spec IDs.
- Require the reviewer to report **only P0/P1 blocking findings** (security, data loss, fencing/correctness, broken recovery, spec violation) with exact `file:line`, a concrete failure/exploit trace, and a binary verdict (`PASS` or `BLOCK`). Non-blocking P2/P3 observations go to the backlog, not the active fix loop.
- Fix valid blocking findings in the same session and re-run the narrow tests + one fresh diff review.
- **Hard cap: max 2 review-fix cycles per slice.** If a slice does not reach `PASS` after 2 cycles, stop and surface the exact disagreement and tradeoffs to the user.
- Once a slice passes its diff review and `make verify-all`, mark it **closed**; do not re-audit closed slices in later review passes.

## 4. Official E2E Credentials & Host Config Workflow

Tier 3 e2e secrets and test host inventory are injected via a **`0600` credentials file** referenced by `FUDGE_E2E_CREDENTIALS_FILE` (stored outside git repositories, default `~/.config/fudgedr/e2e.env`). Never commit credentials files or `SESSION.md`, and never print secret values.

- **Initialize a new credentials file** (or migrate a legacy `SESSION.md`):
  ```sh
  make e2e-creds-init
  # or migrate an existing legacy session file:
  uv run --frozen --project e2e python scripts/e2e_credentials.py init --from-session ../SESSION.md --ssh-key ~/.ssh/fudge_e2e_ed25519
  export FUDGE_E2E_CREDENTIALS_FILE=~/.config/fudgedr/e2e.env
  ```
- **Validate credentials, scope guards, Healthchecks, hosts, and operator preflight:**
  ```sh
  make e2e-creds-check     # validates file mode 0600, S3 + Healthchecks keys, expected scope, SSH key, 4-host groups
  make e2e-preflight       # also validates operator binaries (go, ssh, tailscale, ...) and pinned uc artifact
  ```
- **Repair a broken credentials file** (fixes permissions to `0600`, normalizes legacy lines to `FUDGE_E2E_*`, deduplicates keys, trims endpoint slashes, and flags any missing required keys):
  ```sh
  make e2e-creds-fix
  # if FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET / FUDGE_E2E_EXPECTED_S3_ENDPOINT need syncing from S3_BUCKET/ENDPOINT:
  uv run --frozen --project e2e python scripts/e2e_credentials.py fix --sync-expected-scope
  ```

## 5. End-of-Session Verification (Mandatory)

Every coding session MUST run the full verification gate and full Tier 3 e2e suite before reporting done:

```sh
make verify-all
```

`make verify-all` (backed by `scripts/verify.sh --with-e2e`) runs:
1. Contract binary prebuild (`make prebuild-contract`)
2. Go test suite with `-race` and `TST-004` required-test manifest enforcement (`scripts/check_go_tests.py`)
3. Repo script self-tests (`test_check_go_tests.py`, `test_check_secrets.py`, `test_e2e_credentials.py`)
4. Formatting (`gofmt`), `go vet ./...`, cognitive complexity gate (`go tool gocognit -test=false -over 20 .`), and `go build ./...`
5. Workspace secret scan (`scripts/check_secrets.py .`)
6. Python e2e unit tier (`uv run --frozen --project e2e pytest e2e/test_*.py -q`)
7. Sibling spec traceability self-tests and matrix check (`../spec/test_check_traceability.py`, `../spec/check_traceability.py`)
8. E2E credentials & operator preflight (`make e2e-preflight`)
9. Full Tier 3 live matrix (`uv run --frozen --project e2e pytest e2e/live -q`) and outer proofs (`uv run --frozen --project e2e pytest e2e/outer -q`)

Additional targets:
- `make verify` — all non-live quality gates (steps 1–7), enforcing dynamic Go test discovery/required proofs and Python required-test manifests.
- `make verify-fast` — pre-push fast gate: non-race Go tests with the same dynamic discovery/required-proof enforcement, formatting/vet/complexity/build, and the secret scan.
- `make verify-ci` — cold-cache `TST-001` (35s) and `TST-002` (30s) timing gates reusing their reports for manifest enforcement, plus the non-test quality gates (no separate race run).
- `make install-hooks` — installs `.githooks/pre-push` to run `make verify-fast` automatically before `git push`.

Rules:
- **Do not report done unless `make verify-all` passes** (zero failures, zero skipped required tests).
- **If `make e2e-preflight` fails:** first attempt repair with `make e2e-creds-fix` if the issue is permissions/format. If credentials, 4-host inventory, SSH key, or Tailscale access are genuinely unavailable in the environment, run `make verify`, report the exact `make e2e-preflight` output, and explicitly mark Tier 3 e2e as **blocked** (never silently skip it or claim full completion).
- Report changed files, exact verification commands/results, and any remaining risks.
