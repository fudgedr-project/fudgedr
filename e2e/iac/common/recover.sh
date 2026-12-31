#!/usr/bin/env bash
# Two-phase recovery for existing or replacement hosts (RST-012, RST-014).
#
# Usage: ./recover.sh <env> [fudgectl recover flags...]
#
# Order:
#   1. Data phase: deploy data services and volumes only; no app containers and
#      no app init/schema/readiness hooks. Create the path-driver host directory.
#   2. Restore phase: fudgectl recover restores the latest committed run (or
#      --run) and leaves app services absent/stopped; it never runs uc deploy.
#   3. App phase: deploy and start the full app via uc; readiness and ingress
#      are IaC-owned.
#
# --dry-run is read-only: only `fudgectl recover --dry-run` runs (CLI-004).
set -euo pipefail

ENV="${1:?usage: recover.sh <env> [fudgectl recover flags...]}"
shift

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
# shellcheck source=lib.sh
# shellcheck disable=SC1091
source ./lib.sh

# Delegate --help, --dry-run, and --plan straight to fudgectl. Non-dry-run
# recovery runs a read-only dry-run before the data phase and requires --yes
# (or an interactive confirmation) before mutating anything (CLI-004, RST-014).
parse_recover_flags "$@" || exit 2
if [[ "$RECOVER_HELP" == true || "$RECOVER_DRY_RUN" == true || "$RECOVER_PLAN" == true ]]; then
  exec fudgectl --config fudge.toml --env "$ENV" recover "$@"
fi

if [[ "$RECOVER_SKIP_PREFLIGHT" == true ]]; then
  echo "recover.sh: --skip-preflight is only valid with recover --dry-run; refusing non-dry-run recovery before Phase 1" >&2
  exit 2
fi

[[ -f "fudge.$ENV.toml" ]] || { echo "unknown env '$ENV': missing fudge.$ENV.toml" >&2; exit 2; }

# Load the canonical merged config (CFG-005) via `fudgectl config get --json`.
# Current fudgedr config is the restore destination authority (COORD-015,
# ADR-0018).
load_config_json
load_app_manifest

CONFIG="fudge.$ENV.toml"
CONTEXT="$(config_get "" uncloud_context)"
[[ -n "$CONTEXT" ]] || { echo "missing uncloud_context in $CONFIG" >&2; exit 2; }
load_recover_plan_json || exit 2
PLAN_JSON="$RECOVER_PLAN_JSON"

COMPOSE_FILES=()
while IFS= read -r compose_file; do
  [[ -n "$compose_file" ]] && COMPOSE_FILES+=("$compose_file")
done < <(config_get "project" compose)
(( ${#COMPOSE_FILES[@]} > 0 )) || { echo "missing [project].compose in $CONFIG" >&2; exit 2; }
COMPOSE=()
for compose_file in "${COMPOSE_FILES[@]}"; do
  [[ -f "$compose_file" ]] || { echo "unknown env '$ENV': missing compose file $compose_file" >&2; exit 2; }
  COMPOSE+=(-f "$compose_file")
done

UC=(uc --context "$CONTEXT")

# Validate the recover arguments against the current cluster before any phase 1
# mutation (CLI-004, RST-014).
fudgectl --config fudge.toml --env "$ENV" recover --dry-run --skip-preflight "$@"

RECOVER_ARGS=("$@")
if [[ "$RECOVER_YES" != true ]]; then
  if [[ -t 0 ]]; then
    read -r -p "recover.sh will deploy data resources for env '$ENV'; continue? [y/N] " answer
    case "$answer" in
      y|Y|yes|YES) RECOVER_ARGS+=(--yes) ;;
      *) echo "recover.sh: aborted" >&2; exit 1 ;;
    esac
  else
    echo "recover.sh: non-dry-run recovery mutates data; pass --yes to confirm" >&2
    exit 2
  fi
fi

# Phase 1 — data services and volumes only (RST-014), using the read-only
# recover plan so multi-driver apps, compose volume name overrides, and path
# directories on distinct hosts are handled without shell-side config guessing.
PHASE1_SERVICES=()
while IFS= read -r service; do
  [[ -n "$service" ]] && PHASE1_SERVICES+=("$service")
done < <(python3 - "$PLAN_JSON" <<'PY'
import json
import sys

data = json.loads(sys.argv[1]).get("data", {})
for service in data.get("phase1_services") or []:
    print(service)
PY
)
for service in "${PHASE1_SERVICES[@]}"; do
  "${UC[@]}" deploy -y "${COMPOSE[@]}" "$service"
done

while IFS=$'\t' read -r volume_name machine; do
  [[ -n "$volume_name" && -n "$machine" ]] || continue
  VOLUMES="$("${UC[@]}" volume ls -q -m "$machine")"
  if ! grep -qx "$volume_name" <<<"$VOLUMES"; then
    "${UC[@]}" volume create "$volume_name" -m "$machine"
  fi
done < <(python3 - "$PLAN_JSON" <<'PY'
import json
import sys

data = json.loads(sys.argv[1]).get("data", {})
for volume in data.get("volumes") or []:
    print(f"{volume.get('name', '')}\t{volume.get('machine', '')}")
PY
)

# Path-driver host directories must exist before recover preflight (RST-001);
# the app container is not deployed until phase 3, so create each over SSH on
# its own host with the configured owner/mode (falling back to app.env
# APP_UID/APP_GID and 0770).
create_path_driver_dirs || exit 2

# Phase 2 — restore data between the IaC data and app phases (RST-012).
# A failure aborts here and never reaches the app phase (RST-011, SAF-017).
fudgectl --config fudge.toml --env "$ENV" recover "${RECOVER_ARGS[@]}"

# Phase 3 — deploy and start the full app; uc owns readiness and ingress.
"${UC[@]}" deploy -y "${COMPOSE[@]}"
