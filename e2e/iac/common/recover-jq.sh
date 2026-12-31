#!/usr/bin/env bash
# Minimal jq-only two-phase recovery reference wrapper (RST-012/RST-014).
# Usage: ./recover-jq.sh <env> [fudgectl recover flags...]
set -euo pipefail

ENV="${1:?usage: recover-jq.sh <env> [fudgectl recover flags...]}"
shift
command -v jq >/dev/null 2>&1 || { echo "recover-jq.sh requires jq" >&2; exit 2; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
# shellcheck source=lib.sh
# shellcheck disable=SC1091
source ./lib.sh

parse_recover_flags "$@" || exit 2
if [[ "$RECOVER_HELP" == true || "$RECOVER_DRY_RUN" == true || "$RECOVER_PLAN" == true ]]; then
  exec fudgectl --config fudge.toml --env "$ENV" recover "$@"
fi
if [[ "$RECOVER_SKIP_PREFLIGHT" == true ]]; then
  echo "recover-jq.sh: --skip-preflight is only valid with recover --dry-run; refusing non-dry-run recovery before Phase 1" >&2
  exit 2
fi

CONFIG="fudge.$ENV.toml"
[[ -f "$CONFIG" ]] || { echo "recover-jq.sh: missing $CONFIG" >&2; exit 2; }
CONTEXT="$(fudgectl --config fudge.toml --env "$ENV" --json config get | jq -r '.data.config.uncloud_context // empty')"
[[ -n "$CONTEXT" ]] || { echo "recover-jq.sh: missing uncloud_context in $CONFIG" >&2; exit 2; }

COMPOSE_FILES=()
while IFS= read -r file; do
  [[ -n "$file" ]] && COMPOSE_FILES+=("$file")
done < <(fudgectl --config fudge.toml --env "$ENV" --json config get project.compose | jq -r '.data.value[]?')
(( ${#COMPOSE_FILES[@]} > 0 )) || { echo "recover-jq.sh: missing [project].compose in $CONFIG" >&2; exit 2; }
COMPOSE=()
for file in "${COMPOSE_FILES[@]}"; do
  [[ -f "$file" ]] || { echo "recover-jq.sh: missing compose file $file" >&2; exit 2; }
  COMPOSE+=(-f "$file")
done

PLAN_JSON="$(fudgectl --config fudge.toml --env "$ENV" --json recover --plan)"
UC=(uc --context "$CONTEXT")

load_app_ids || exit 2

# Validate arguments read-only before Phase 1 mutation; require explicit --yes
# for non-interactive runs and confirm interactively when a TTY is available.
fudgectl --config fudge.toml --env "$ENV" recover --dry-run --skip-preflight "$@"
if [[ "$RECOVER_YES" != true ]]; then
  if [[ -t 0 ]]; then
    read -r -p "recover-jq.sh will deploy data resources for env '$ENV'; continue? [y/N] " answer
    case "$answer" in
      y|Y|yes|YES) set -- "$@" --yes ;;
      *) echo "recover-jq.sh: aborted" >&2; exit 1 ;;
    esac
  else
    echo "recover-jq.sh: non-dry-run recovery mutates data; pass --yes to confirm" >&2
    exit 2
  fi
fi

while IFS= read -r service; do
  [[ -n "$service" ]] && "${UC[@]}" deploy -y "${COMPOSE[@]}" "$service"
done < <(jq -r '.data.phase1_services[]?' <<<"$PLAN_JSON")

while IFS=$'\t' read -r volume machine; do
  [[ -n "$volume" && -n "$machine" ]] || continue
  if ! "${UC[@]}" volume ls -q -m "$machine" | grep -qx "$volume"; then
    "${UC[@]}" volume create "$volume" -m "$machine"
  fi
done < <(jq -r '.data.volumes[]? | [.name, .machine] | @tsv' <<<"$PLAN_JSON")

entries="$(jq -r '.data.path_dirs[]? | [.ssh, .path, (.owner // "-"), (.mode // "-")] | @tsv' <<<"$PLAN_JSON")" || exit 2
while IFS=$'\t' read -r ssh_target path owner mode; do
  [[ -n "$ssh_target" ]] || continue
  [[ "$owner" == "-" ]] && owner=""
  [[ "$mode" == "-" ]] && mode=""
  ssh_install_path_dir "$ssh_target" "$path" "$owner" "$mode" || exit 2
done <<<"$entries"

fudgectl --config fudge.toml --env "$ENV" recover "$@"
"${UC[@]}" deploy -y "${COMPOSE[@]}"
