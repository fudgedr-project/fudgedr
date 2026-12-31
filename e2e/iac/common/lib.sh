#!/usr/bin/env bash
# shellcheck disable=SC2034 # globals are consumed by scripts sourcing this file
# Shared helpers for the demo IaC scripts. Source after setting ENV and cd to
# the repo root.

# Resolve the merged config as JSON using fudgectl's canonical merge (CFG-005).
# There is no local fallback: a config validation failure must surface.
load_config_json() {
  local output
  command -v fudgectl >/dev/null 2>&1 || { echo "fudgectl not found in PATH" >&2; exit 2; }
  if ! output="$(fudgectl --config fudge.toml --env "$ENV" config get --raw)"; then
    echo "failed to load merged config for env '$ENV' via 'fudgectl config get --raw'" >&2
    exit 2
  fi
  [[ "$output" == \{* ]] || { echo "fudgectl config get --raw did not return a JSON object for env '$ENV'" >&2; exit 2; }
  CONFIG_JSON="$output"
}

# Print a config value from the already-loaded CONFIG_JSON. `section` is a
# top-level table or `table.<exact key>`; only the first dot separates the
# table from the key, so dotted driver and host names under
# [drivers.*]/[hosts.*] are not split (CFG-005, CFG-008). Maps print their
# sorted keys and lists print one item per line; scalars print unquoted.
config_get() {
  local section="$1"
  local key="$2"
  local path="$section"
  if [[ -n "$key" ]]; then
    if [[ -n "$path" ]]; then
      path="$path.$key"
    else
      path="$key"
    fi
  fi
  [[ -n "${CONFIG_JSON:-}" ]] || { echo "config_get called before load_config_json" >&2; return 2; }
  command -v python3 >/dev/null 2>&1 || { echo "config_get requires python3" >&2; return 2; }
  CONFIG_JSON="$CONFIG_JSON" python3 - "$path" <<'PY'
import json
import os
import sys

path = sys.argv[1]
root = json.loads(os.environ["CONFIG_JSON"])
segments = path.split(".")
current = root
index = 0
while index < len(segments):
    if isinstance(current, dict):
        for end in range(len(segments), index, -1):
            key = ".".join(segments[index:end])
            if key in current:
                current = current[key]
                index = end
                break
        else:
            sys.exit(f"config path {path!r} not found")
    elif isinstance(current, list):
        try:
            position = int(segments[index])
        except ValueError:
            sys.exit(f"config path {path!r} index {segments[index]!r} is invalid")
        if position < 0 or position >= len(current):
            sys.exit(f"config path {path!r} index {segments[index]!r} is invalid")
        current = current[position]
        index += 1
    else:
        sys.exit(f"config path {path!r} not found")

if current is None:
    print()
elif isinstance(current, bool):
    print("true" if current else "false")
elif isinstance(current, (int, float)):
    print(current)
elif isinstance(current, str):
    print(current)
elif isinstance(current, list):
    for item in current:
        if isinstance(item, str):
            print(item)
        else:
            print(json.dumps(item, separators=(",", ":"), ensure_ascii=False))
elif isinstance(current, dict):
    for key in sorted(current):
        print(key)
else:
    print(json.dumps(current, separators=(",", ":"), ensure_ascii=False))
PY
}

# Resolve the read-only recover plan as JSON (CLI-008, RST-014).
load_recover_plan_json() {
  command -v fudgectl >/dev/null 2>&1 || { echo "fudgectl not found in PATH" >&2; return 2; }
  local output
  if ! output="$(fudgectl --config fudge.toml --env "$ENV" --json recover --plan)"; then
    echo "failed to compute recover plan for env '$ENV' via 'fudgectl recover --plan'" >&2
    return 2
  fi
  [[ "$output" == \{* ]] || { echo "fudgectl recover --plan did not return a JSON object for env '$ENV'" >&2; return 2; }
  RECOVER_PLAN_JSON="$output"
}

# Parse the declarative per-app manifest into APP_MANIFEST_* variables without
# touching the process environment.
read_app_manifest() {
  local manifest="${ROOT:-.}/app.env"
  [[ -f "$manifest" ]] || { echo "missing app manifest $manifest" >&2; return 2; }
  APP_MANIFEST_DATA_DRIVER=""
  APP_MANIFEST_DATA_DB_SERVICE=""
  APP_MANIFEST_SEEN_DB_SERVICE=false
  APP_MANIFEST_APP_UID=""
  APP_MANIFEST_APP_GID=""
  local line key value
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*$ ]] && continue
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    [[ "$line" == *=* ]] || { echo "invalid line in $manifest: $line" >&2; return 2; }
    key="$(printf '%s' "${line%%=*}" | tr -d '[:space:]')"
    value="$(printf '%s' "${line#*=}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    case "$key" in
      DATA_DRIVER) APP_MANIFEST_DATA_DRIVER="$value" ;;
      DATA_DB_SERVICE) APP_MANIFEST_DATA_DB_SERVICE="$value"; APP_MANIFEST_SEEN_DB_SERVICE=true ;;
      APP_UID) APP_MANIFEST_APP_UID="$value" ;;
      APP_GID) APP_MANIFEST_APP_GID="$value" ;;
      *) echo "unknown key '$key' in $manifest" >&2; return 2 ;;
    esac
  done < "$manifest"
  local field
  for field in "$APP_MANIFEST_APP_UID" "$APP_MANIFEST_APP_GID"; do
    if [[ -n "$field" && ! "$field" =~ ^[0-9]+$ ]]; then
      echo "APP_UID/APP_GID in $manifest must be numeric" >&2
      return 2
    fi
  done
}

# Load the full per-app manifest; explicit APP_UID/APP_GID env values win.
load_app_manifest() {
  local explicit_uid="${APP_UID:-}"
  local explicit_gid="${APP_GID:-}"
  read_app_manifest || return 2
  DATA_DRIVER="$APP_MANIFEST_DATA_DRIVER"
  DATA_DB_SERVICE="$APP_MANIFEST_DATA_DB_SERVICE"
  APP_UID="${explicit_uid:-$APP_MANIFEST_APP_UID}"
  APP_GID="${explicit_gid:-$APP_MANIFEST_APP_GID}"
  [[ -n "$DATA_DRIVER" ]] || { echo "missing DATA_DRIVER in app.env" >&2; return 2; }
  [[ "$DATA_DRIVER" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "DATA_DRIVER in app.env contains invalid characters" >&2; return 2; }
  [[ "$APP_MANIFEST_SEEN_DB_SERVICE" == true ]] || { echo "missing DATA_DB_SERVICE in app.env" >&2; return 2; }
  if [[ -n "$DATA_DB_SERVICE" ]]; then
    [[ "$DATA_DB_SERVICE" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "DATA_DB_SERVICE in app.env contains invalid characters" >&2; return 2; }
  fi
  [[ -n "$APP_UID" && "$APP_UID" =~ ^[0-9]+$ ]] || { echo "APP_UID in app.env must be numeric" >&2; return 2; }
  [[ -n "$APP_GID" && "$APP_GID" =~ ^[0-9]+$ ]] || { echo "APP_GID in app.env must be numeric" >&2; return 2; }
}

# Auto-source APP_UID/APP_GID from app.env for recover wrappers without
# clobbering explicit process environment values.
load_app_ids() {
  local explicit_uid="${APP_UID:-}"
  local explicit_gid="${APP_GID:-}"
  if [[ -f "${ROOT:-.}/app.env" ]]; then
    read_app_manifest || return 2
  else
    APP_MANIFEST_APP_UID=""
    APP_MANIFEST_APP_GID=""
  fi
  APP_UID="${explicit_uid:-$APP_MANIFEST_APP_UID}"
  APP_GID="${explicit_gid:-$APP_MANIFEST_APP_GID}"
  if [[ -n "$APP_UID" && ! "$APP_UID" =~ ^[0-9]+$ ]]; then
    echo "APP_UID must be numeric" >&2
    return 2
  fi
  if [[ -n "$APP_GID" && ! "$APP_GID" =~ ^[0-9]+$ ]]; then
    echo "APP_GID must be numeric" >&2
    return 2
  fi
}

recover_bool_value() {
  case "$1" in
    1|t|T|TRUE|true|True) printf 'true\n' ;;
    0|f|F|FALSE|false|False) printf 'false\n' ;;
    *) return 1 ;;
  esac
}

# Unified recover flag parser shared by recover.sh and recover-jq.sh.
# Supports --dry-run, --plan, --yes, and --skip-preflight with explicit
# =true/=false values; unknown flags are left for fudgectl to validate.
parse_recover_flags() {
  RECOVER_HELP=false
  RECOVER_DRY_RUN=false
  RECOVER_PLAN=false
  RECOVER_YES=false
  RECOVER_SKIP_PREFLIGHT=false
  local arg value parsed
  for arg in "$@"; do
    case "$arg" in
      -h|--help) RECOVER_HELP=true ;;
      --plan) RECOVER_PLAN=true ;;
      --plan=*)
        value="${arg#--plan=}"
        parsed="$(recover_bool_value "$value")" || { echo "invalid boolean value for --plan: $value" >&2; return 2; }
        RECOVER_PLAN="$parsed"
        ;;
      --dry-run) RECOVER_DRY_RUN=true ;;
      --dry-run=*)
        value="${arg#--dry-run=}"
        parsed="$(recover_bool_value "$value")" || { echo "invalid boolean value for --dry-run: $value" >&2; return 2; }
        RECOVER_DRY_RUN="$parsed"
        ;;
      --yes) RECOVER_YES=true ;;
      --yes=*)
        value="${arg#--yes=}"
        parsed="$(recover_bool_value "$value")" || { echo "invalid boolean value for --yes: $value" >&2; return 2; }
        RECOVER_YES="$parsed"
        ;;
      --skip-preflight) RECOVER_SKIP_PREFLIGHT=true ;;
      --skip-preflight=*)
        value="${arg#--skip-preflight=}"
        parsed="$(recover_bool_value "$value")" || { echo "invalid boolean value for --skip-preflight: $value" >&2; return 2; }
        RECOVER_SKIP_PREFLIGHT="$parsed"
        ;;
    esac
  done
  return 0
}

# Parse a CFG-010 SSH target (user@host, user@host:port, user@[ipv6],
# user@[ipv6]:port, or bare IPv6) into SSH_USER, SSH_HOST, SSH_PORT, SSH_DEST.
# An omitted user defaults to root and an omitted port defaults to 22.
parse_ssh_target() {
  local original="$1"
  SSH_USER=""
  SSH_HOST=""
  SSH_PORT=""
  SSH_DEST=""
  if [[ -z "$original" || "$original" == -* ]]; then
    echo "invalid SSH target '$original'" >&2
    return 2
  fi
  if [[ "$original" =~ [[:space:][:cntrl:]] ]]; then
    echo "invalid SSH target '$original'" >&2
    return 2
  fi
  local target="$original"
  if [[ "$target" == *@* ]]; then
    if [[ "$target" == *@*@* ]]; then
      echo "invalid SSH target '$original'" >&2
      return 2
    fi
    SSH_USER="${target%%@*}"
    target="${target#*@}"
    [[ "$SSH_USER" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ ]] || { echo "invalid SSH user in target '$original'" >&2; return 2; }
  else
    SSH_USER="root"
  fi
  local host="$target" port=""
  if [[ "$target" == \[* ]]; then
    [[ "$target" == *\]* ]] || { echo "invalid SSH host brackets in target '$original'" >&2; return 2; }
    local rest="${target#\[}"
    host="${rest%%\]*}"
    rest="${rest#*\]}"
    if [[ -n "$rest" ]]; then
      [[ "$rest" == :* && -n "${rest#:}" ]] || { echo "invalid SSH host in target '$original'" >&2; return 2; }
      port="${rest#:}"
    fi
    [[ "$host" == *:* ]] || { echo "bracketed SSH host in target '$original' must be IPv6" >&2; return 2; }
  elif [[ "$target" == *\[* || "$target" == *\]* ]]; then
    echo "invalid SSH host brackets in target '$original'" >&2
    return 2
  else
    local colons="${target//[^:]/}"
    if [[ "${#colons}" -eq 1 ]]; then
      host="${target%%:*}"
      port="${target#*:}"
    else
      host="$target"
    fi
  fi
  [[ -n "$host" ]] || { echo "invalid SSH host in target '$original'" >&2; return 2; }
  [[ "$host" =~ ^[A-Za-z0-9:][A-Za-z0-9._:%-]*$ ]] || { echo "invalid SSH host '$host' in target '$original'" >&2; return 2; }
  if [[ -n "$port" ]]; then
    [[ "$port" =~ ^[0-9]+$ ]] || { echo "invalid SSH port '$port' in target '$original'" >&2; return 2; }
    (( 10#$port >= 1 && 10#$port <= 65535 )) || { echo "invalid SSH port '$port' in target '$original'" >&2; return 2; }
  else
    port=22
  fi
  SSH_HOST="$host"
  SSH_PORT="$port"
  SSH_DEST="${SSH_USER}@${SSH_HOST}"
}

shell_quote() {
  local value="$1"
  printf "'%s'" "${value//\'/\'\\\'\'}"
}

# Emit one tab-separated line per path driver from the recover plan:
# "<ssh target>\t<path>\t<owner or ->\t<mode or ->".
list_path_drivers() {
  [[ -n "${RECOVER_PLAN_JSON:-}" ]] || load_recover_plan_json || return 2
  command -v python3 >/dev/null 2>&1 || { echo "list_path_drivers requires python3" >&2; return 2; }
  RECOVER_PLAN_JSON="$RECOVER_PLAN_JSON" python3 - <<'PY'
import json
import os
import sys

payload = json.loads(os.environ["RECOVER_PLAN_JSON"])
data = payload.get("data") if isinstance(payload, dict) else None
if not isinstance(data, dict):
    sys.exit("recover --plan JSON is missing the data object")
for item in data.get("path_dirs") or []:
    if not isinstance(item, dict):
        sys.exit("recover --plan path_dirs entry is not an object")
    ssh = item.get("ssh") or ""
    path = item.get("path") or ""
    if not ssh or not path:
        sys.exit("recover --plan path_dirs entry is missing ssh or path")
    owner = item.get("owner") or "-"
    mode = item.get("mode") or "-"
    fields = (ssh, path, owner, mode)
    if any(any(ch in field for ch in "\t\r\n") for field in fields):
        sys.exit("recover --plan path_dirs entry contains control characters")
    print("\t".join(fields))
PY
}

ssh_install_path_dir() {
  local ssh_target="$1"
  local path="$2"
  local owner="${3:-}"
  local mode="${4:-}"
  local uid gid
  parse_ssh_target "$ssh_target" || return 2
  [[ -n "$path" && "$path" == /* ]] || { echo "invalid path '$path' (want absolute)" >&2; return 2; }
  if [[ "$path" == *$'\n'* || "$path" == *$'\r'* ]]; then
    echo "invalid path '$path' (contains control characters)" >&2
    return 2
  fi
  if [[ -n "$owner" ]]; then
    [[ "$owner" =~ ^[0-9]+:[0-9]+$ ]] || { echo "invalid path owner '$owner' (want uid:gid)" >&2; return 2; }
    uid="${owner%%:*}"
    gid="${owner#*:}"
  else
    [[ -n "${APP_UID:-}" && -n "${APP_GID:-}" ]] || { echo "path owner not configured and APP_UID/APP_GID are unset" >&2; return 2; }
    [[ "$APP_UID" =~ ^[0-9]+$ && "$APP_GID" =~ ^[0-9]+$ ]] || { echo "APP_UID/APP_GID must be numeric" >&2; return 2; }
    uid="$APP_UID"
    gid="$APP_GID"
  fi
  if [[ -z "$mode" ]]; then
    mode="0770"
  fi
  [[ "$mode" =~ ^[0-7]{3,4}$ ]] || { echo "invalid path mode '$mode' (want octal)" >&2; return 2; }
  local -a ssh_opts=(-n -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null)
  local known_hosts
  known_hosts="${SSH_KNOWN_HOSTS:-${FUDGE_SSH_KNOWN_HOSTS:-}}"
  if [[ -n "$known_hosts" ]]; then
    ssh_opts+=(-o "UserKnownHostsFile=$known_hosts")
  fi
  if [[ "$SSH_PORT" != "22" ]]; then
    ssh_opts+=(-p "$SSH_PORT")
  fi
  local install_cmd="install"
  if [[ "$SSH_USER" != "root" ]]; then
    install_cmd="sudo -n install"
  fi
  local remote_cmd
  remote_cmd="$install_cmd -d -o $(shell_quote "$uid") -g $(shell_quote "$gid") -m $(shell_quote "$mode") $(shell_quote "$path")"
  ssh "${ssh_opts[@]}" -- "$SSH_DEST" "$remote_cmd"
}

create_path_driver_dirs() {
  local ssh_target path owner mode entries
  entries="$(list_path_drivers)" || return 2
  while IFS=$'\t' read -r ssh_target path owner mode; do
    [[ -n "$ssh_target" ]] || continue
    [[ "$owner" == "-" ]] && owner=""
    [[ "$mode" == "-" ]] && mode=""
    ssh_install_path_dir "$ssh_target" "$path" "$owner" "$mode" || return 2
  done <<<"$entries"
}

require_env() {
  local name="$1"
  [[ -n "${!name:-}" ]] || { echo "missing required environment variable $name" >&2; exit 2; }
}

uc_exec() {
  local allow_stdin=false
  if [[ "${1:-}" == "--stdin" ]]; then
    allow_stdin=true
    shift
  fi
  if [[ "$allow_stdin" == true ]]; then
    uc --context "$CONTEXT" exec -T "$@"
  else
    uc --context "$CONTEXT" exec -T "$@" </dev/null
  fi
}

start_proxy() {
  local service="$1" remote_port="$2"
  local deadline=$((SECONDS + 240)) last_log=""
  while (( SECONDS < deadline )); do
    PROXY_LOG="$(mktemp "${TMPDIR:-/tmp}/fudge-proxy.XXXXXX")"
    uc --context "$CONTEXT" proxy "$service" "0:$remote_port" >"$PROXY_LOG" 2>&1 </dev/null &
    PROXY_PID=$!
    local poll_deadline=$((SECONDS + 10))
    while (( SECONDS < poll_deadline )); do
      if ! kill -0 "$PROXY_PID" 2>/dev/null; then
        break
      fi
      local addr
      addr="$(grep -Eo '\[::1\]:[0-9]+|127\.0\.0\.1:[0-9]+' "$PROXY_LOG" | head -n1 || true)"
      if [[ -n "$addr" ]]; then
        APP_URL="http://$addr"
        return 0
      fi
      sleep 0.1
    done
    if kill -0 "$PROXY_PID" 2>/dev/null; then
      echo "uc proxy did not become ready: $(cat "$PROXY_LOG")" >&2
      stop_proxy
      return 1
    fi
    last_log="$(cat "$PROXY_LOG" 2>/dev/null || true)"
    wait "$PROXY_PID" 2>/dev/null || true
    PROXY_PID=""
    rm -f "$PROXY_LOG"
    PROXY_LOG=""
    if grep -q "not found in the cluster" <<<"$last_log"; then
      echo "uc proxy failed: $last_log" >&2
      return 1
    fi
    sleep 2
  done
  echo "uc proxy could not connect to service '$service': $last_log" >&2
  return 1
}

stop_proxy() {
  if [[ -n "${PROXY_PID:-}" ]]; then
    kill "$PROXY_PID" 2>/dev/null || true
    wait "$PROXY_PID" 2>/dev/null || true
    PROXY_PID=""
  fi
  if [[ -n "${PROXY_LOG:-}" ]]; then
    rm -f "$PROXY_LOG"
    PROXY_LOG=""
  fi
}

wait_http() {
  local url="$1" timeout="${2:-120}"
  shift 2
  local deadline=$((SECONDS + timeout))
  until curl -fsS --max-time 5 "$@" "$url" >/dev/null 2>&1; do
    (( SECONDS < deadline )) || return 1
    sleep 1
  done
}
