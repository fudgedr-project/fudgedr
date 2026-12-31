#!/usr/bin/env bash
# Canonical verification runner for fudgedr (local + session end-to-end gate).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

WITH_E2E=0
CHECK_TIMING=0
FAST=0
NO_SPEC=0

for arg in "$@"; do
  case "$arg" in
    --with-e2e)
      WITH_E2E=1
      ;;
    --timing)
      CHECK_TIMING=1
      ;;
    --fast)
      FAST=1
      ;;
    --no-spec)
      NO_SPEC=1
      ;;
    -h|--help)
      cat <<'HELP'
Usage: scripts/verify.sh [--fast] [--timing] [--with-e2e] [--no-spec]

Runs all fudgedr quality gates:
  - Pre-build contract stub binaries (with -race for the race gate; in --fast
    only when ./contract is among the changed packages)
  - Go tests with -race, dynamic Go test discovery, and required_proofs.json enforcement (TST-004)
  - Required e2e test manifest freshness check (all modes)
  - Python script self-tests (check_go_tests, check_secrets, e2e_credentials, build_release_assets, build_release)
  - gofmt check, go vet, go tool gocognit -test=false -over 20 ., go build
  - Secret scan (scripts/check_secrets.py .)
  - Python e2e unit tier (uv run --frozen --project e2e pytest e2e/test_*.py -q)
  - Spec traceability self-tests/matrix check and docs/defaults drift check
    against Go config defaults/structs (requires ../spec or FUDGE_SPEC_DIR;
    missing spec fails closed unless --no-spec is explicitly passed)
  - Optional TST-001 (35s) / TST-002 (30s) cold-cache timing gates (--timing),
    reusing their reports for required-test manifest enforcement instead of a second Go run
  - With --with-e2e: e2e preflight + full Tier 3 e2e/live and e2e/outer suites

--fast runs non-race Go tests, go vet, and gocognit only for changed Go packages
(plus formatting/build, secret scan, manifest freshness, and spec checks) for pre-push.
--no-spec skips spec traceability and doc-drift checks.
HELP
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

SPEC_DIR=""
if [ "${NO_SPEC}" -eq 0 ]; then
  if [ -n "${FUDGE_SPEC_DIR:-}" ]; then
    if [ ! -f "${FUDGE_SPEC_DIR}/DEFAULTS.md" ] || [ ! -f "${FUDGE_SPEC_DIR}/check_traceability.py" ]; then
      echo "ERROR: FUDGE_SPEC_DIR=${FUDGE_SPEC_DIR} does not contain DEFAULTS.md and check_traceability.py" >&2
      exit 1
    fi
    SPEC_DIR="${FUDGE_SPEC_DIR}"
  elif [ -f ../spec/DEFAULTS.md ] && [ -f ../spec/check_traceability.py ]; then
    SPEC_DIR="../spec"
  elif [ -f ./spec/DEFAULTS.md ] && [ -f ./spec/check_traceability.py ]; then
    SPEC_DIR="./spec"
  else
    echo "ERROR: sibling spec repository not found at ../spec (or ./spec)." >&2
    echo "Pass --no-spec to explicitly skip spec traceability and docs/defaults drift checks, or set FUDGE_SPEC_DIR." >&2
    exit 1
  fi
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fudgedr-verify.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

step() {
  printf '\n==> %s\n' "$1"
}

changed_go_packages() {
  if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    printf './internal/...\n./cmd/...\n./contract\n'
    return
  fi
  local base="HEAD"
  if git rev-parse --verify --quiet '@{upstream}' >/dev/null 2>&1; then
    local merge_base
    merge_base="$(git merge-base '@{upstream}' HEAD 2>/dev/null || true)"
    if [ -n "${merge_base}" ]; then
      base="${merge_base}"
    fi
  fi
  if { git diff --name-only "${base}" -- go.mod go.sum 2>/dev/null || true; } | grep -q .; then
    printf './internal/...\n./cmd/...\n./contract\n'
    return
  fi
  local files
  files="$(
    {
      git diff --name-only "${base}" -- '*.go' 2>/dev/null || true
      git ls-files --others --exclude-standard -- '*.go' 2>/dev/null || true
    } | sed '/^$/d' | sort -u
  )"
  if [ -z "${files}" ]; then
    return
  fi
  printf '%s\n' "${files}" | while IFS= read -r file; do
    dir="$(dirname "${file}")"
    case "${dir}" in
      contract|contract/*)
        printf './contract\n'
        ;;
      internal|internal/*|cmd|cmd/*)
        printf './%s\n' "${dir}"
        ;;
    esac
  done | sort -u
}

CHANGED_PACKAGES=()
if [ "${FAST}" -eq 1 ]; then
  while IFS= read -r package; do
    [ -n "${package}" ] && CHANGED_PACKAGES+=("${package}")
  done < <(changed_go_packages)
fi

step "Pre-building contract stub binaries"
if [ "${FAST}" -eq 1 ]; then
  if [[ " ${CHANGED_PACKAGES[*]:-} " == *" ./contract "* ]]; then
    FUDGE_CONTRACT_BUILD_ONLY=1 go test ./contract -run '^$' -count=1
  else
    echo "Skipped (./contract is not among changed packages)"
  fi
elif [ "${CHECK_TIMING}" -eq 1 ]; then
  FUDGE_CONTRACT_BUILD_ONLY=1 go test ./contract -run '^$' -count=1
else
  FUDGE_CONTRACT_BUILD_ONLY=1 go test -race ./contract -run '^$' -count=1
fi

if [ "${FAST}" -eq 1 ]; then
  if [ "${#CHANGED_PACKAGES[@]}" -eq 0 ]; then
    step "Go tests (fast, no -race) skipped: no changed Go packages"
  else
    step "Go tests (fast, no -race, changed packages): ${CHANGED_PACKAGES[*]}"
    go_rc=0
    go test -json "${CHANGED_PACKAGES[@]}" -count=1 > "${TMP_DIR}/go-test.json" || go_rc=$?
    python3 - "${TMP_DIR}/go-test.json" <<'PY'
import json
import sys

skipped = []
failed = []
with open(sys.argv[1], encoding="utf-8") as handle:
    for line in handle:
        line = line.strip()
        if not line:
            continue
        event = json.loads(line)
        if event.get("Test") and event.get("Action") == "skip":
            skipped.append(f"{event.get('Package', '')}::{event['Test']}")
        elif event.get("Test") and event.get("Action") == "fail":
            failed.append(f"{event.get('Package', '')}::{event['Test']}")
if skipped or failed:
    if skipped:
        print("skipped Go tests are not allowed: " + ", ".join(sorted(skipped)), file=sys.stderr)
    if failed:
        print("failed Go tests: " + ", ".join(sorted(failed)), file=sys.stderr)
    raise SystemExit(1)
PY
    if [ "${go_rc}" -ne 0 ]; then
      echo "go test exited with status ${go_rc}" >&2
      exit "${go_rc}"
    fi
  fi
elif [ "${CHECK_TIMING}" -eq 1 ]; then
  step "Pre-warming Tier 1 and Tier 2 Go compile caches"
  go test -run '^$' ./internal/... ./cmd/... -count=1

  step "Tier 1 unit tests (TST-001 budget <= 35000ms)"
  python3 scripts/tier_timing.py --report "${TMP_DIR}/tier1.json" --label "Tier 1 unit tests" --budget-ms 35000 -- go test -json ./internal/... ./cmd/... -count=1

  step "Tier 2 contract tests (TST-002 budget <= 30000ms)"
  python3 scripts/tier_timing.py --report "${TMP_DIR}/tier2.json" --label "Tier 2 contract tests" --budget-ms 30000 -- go test -json -count=1 -parallel=32 ./contract

  step "Required Go test enforcement (reusing timing reports)"
  cat "${TMP_DIR}/tier1.json" "${TMP_DIR}/tier2.json" > "${TMP_DIR}/go-test.json"
  python3 scripts/check_go_tests.py "${TMP_DIR}/go-test.json"
else
  step "Go tests (-race) + dynamic discovery/required proofs enforcement"
  go_rc=0
  go test -race -json ./internal/... ./cmd/... ./contract -count=1 > "${TMP_DIR}/go-test.json" || go_rc=$?
  python3 scripts/check_go_tests.py "${TMP_DIR}/go-test.json"
  if [ "${go_rc}" -ne 0 ]; then
    echo "go test -race exited with status ${go_rc}" >&2
    exit "${go_rc}"
  fi
fi

if [ "${FAST}" -eq 0 ]; then
  step "Repository script self-tests"
  python3 -m unittest scripts/test_check_go_tests.py
  python3 -m unittest scripts/test_check_secrets.py
  python3 -m unittest scripts/test_e2e_credentials.py
  python3 -m unittest scripts/test_build_release_assets.py
  python3 -m unittest scripts/test_build_release.py
fi

step "Formatting, vet, cognitive complexity, and build"
unformatted="$(gofmt -l .)"
if [ -n "${unformatted}" ]; then
  echo "Unformatted Go files (run: gofmt -w .):" >&2
  printf '%s\n' "${unformatted}" >&2
  exit 1
fi
if [ "${FAST}" -eq 1 ]; then
  if [ "${#CHANGED_PACKAGES[@]}" -eq 0 ]; then
    echo "Skipping vet and gocognit: no changed Go packages"
  elif [[ " ${CHANGED_PACKAGES[*]} " == *" ./internal/... "* || " ${CHANGED_PACKAGES[*]} " == *" ./cmd/... "* ]]; then
    go vet ./...
    go tool gocognit -test=false -over 20 .
  else
    go vet "${CHANGED_PACKAGES[@]}"
    go tool gocognit -test=false -over 20 "${CHANGED_PACKAGES[@]}"
  fi
else
  go vet ./...
  go tool gocognit -test=false -over 20 .
fi
go build ./...

step "Secret scan"
secret_scan_root="."
if [ -d ../spec ] || [ -d ../fudgedr-docs ]; then
  secret_scan_root=".."
fi
python3 scripts/check_secrets.py "${secret_scan_root}"

step "Required test manifest freshness"
PYTHONPATH=e2e uv run --frozen --project e2e python -m harness.required_tests --check

if [ "${FAST}" -eq 0 ]; then
  step "Python e2e unit tier (TST-004 manifest enforced)"
  uv run --frozen --project e2e pytest e2e/test_*.py -q
fi

if [ "${NO_SPEC}" -eq 1 ]; then
  step "Spec traceability and doc drift checks skipped (--no-spec)"
else
  step "Spec traceability and doc drift checks (${SPEC_DIR})"
  python3 -m unittest scripts/test_check_doc_drift.py
  python3 "${SPEC_DIR}/test_check_traceability.py"
  python3 "${SPEC_DIR}/check_traceability.py"
  python3 scripts/check_doc_drift.py --spec-dir "${SPEC_DIR}"
fi

if [ "${WITH_E2E}" -eq 1 ]; then
  step "Tier 3 e2e credentials & operator preflight"
  uv run --frozen --project e2e python scripts/e2e_credentials.py check --tier live --preflight

  step "Tier 3 live e2e matrix"
  uv run --frozen --project e2e pytest e2e/live -q

  step "Tier 3 outer e2e proofs"
  uv run --frozen --project e2e pytest e2e/outer -q
fi

printf '\nAll requested fudgedr verification checks passed.\n'
