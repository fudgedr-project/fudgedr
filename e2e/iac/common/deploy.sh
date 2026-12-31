#!/usr/bin/env bash
# Full application deploy for normal (non-recovery) deployments.
# Do NOT use this as a recovery path: it deploys and starts the app before data
# is restored. Use recover.sh between IaC data and app phases (RST-014).
#
# Usage: ./deploy.sh <env>
set -euo pipefail

ENV="${1:?usage: deploy.sh <env>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
# shellcheck source=lib.sh
# shellcheck disable=SC1091
source ./lib.sh
load_app_manifest

[[ -f "fudge.$ENV.toml" ]] || { echo "unknown env '$ENV': missing fudge.$ENV.toml" >&2; exit 2; }

load_config_json
CONTEXT="$(config_get "" uncloud_context)"
APP_MACHINE="$(config_get "drivers.$DATA_DRIVER" host)"
[[ -n "$CONTEXT" ]] || { echo "missing CONTEXT in fudge.$ENV.toml" >&2; exit 2; }
[[ -n "$APP_MACHINE" ]] || { echo "missing driver host for $DATA_DRIVER in fudge.$ENV.toml" >&2; exit 2; }

COMPOSE_FILES=()
while IFS= read -r compose_file; do
  [[ -n "$compose_file" ]] && COMPOSE_FILES+=("$compose_file")
done < <(config_get "project" compose)
(( ${#COMPOSE_FILES[@]} > 0 )) || { echo "missing [project].compose in fudge.$ENV.toml" >&2; exit 2; }
COMPOSE=()
for compose_file in "${COMPOSE_FILES[@]}"; do
  [[ -f "$compose_file" ]] || { echo "unknown env '$ENV': missing compose file $compose_file" >&2; exit 2; }
  COMPOSE+=(-f "$compose_file")
done

# Each path-driver host directory must exist with the app image's ownership
# before the bind mount is created.
create_path_driver_dirs || exit 2

uc --context "$CONTEXT" deploy -y "${COMPOSE[@]}"
exec ./bootstrap.sh "$ENV"
