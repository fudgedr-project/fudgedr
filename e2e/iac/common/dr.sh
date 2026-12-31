#!/usr/bin/env bash
# Thin fudgectl wrapper for an IaC repo.
# Usage: ./dr.sh <fudgectl args...>
# Environment selection: ENV overrides FUDGE_ENV; defaults to production
# (CFG-004). Examples:
#   ./dr.sh init --allow-tofu
#   ./dr.sh sync
#   ./dr.sh doctor
#   ./dr.sh backup run --dry-run
#   ./dr.sh backup list
#   ./dr.sh restore --run <run-id> --dry-run
#   ./dr.sh recover --dry-run
#   ./dr.sh drill offline
#   ./dr.sh drill live
#   ./dr.sh verify
#   ./dr.sh status
#   ./dr.sh prune --dry-run
#   ENV=staging ./dr.sh sync
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

ARGS=(--config fudge.toml)
if [[ -n "${ENV:-}" ]]; then
  ARGS+=(--env "$ENV")
elif [[ -z "${FUDGE_ENV:-}" ]]; then
  ARGS+=(--env production)
fi

exec fudgectl "${ARGS[@]}" "$@"
