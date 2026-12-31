#!/usr/bin/env bash
# Bootstrap a freshly deployed Memos environment (idempotent).
#
# Creates the first administrator through the API when the instance needs
# setup, writes declarative configuration into the /srv/memos/config path
# driver through `uc exec`, validates it, and applies it.
#
# Usage: ./bootstrap.sh <env>
set -euo pipefail

ENV="${1:?usage: bootstrap.sh <env>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
# shellcheck disable=SC1091
source ./lib.sh

[[ -f "fudge.$ENV.toml" ]] || { echo "unknown env '$ENV': missing fudge.$ENV.toml" >&2; exit 2; }
require_env MEMOS_ADMIN_PASSWORD
load_config_json
CONTEXT="$(config_get "" uncloud_context)"
[[ -n "$CONTEXT" ]] || { echo "missing uncloud_context in fudge.$ENV.toml" >&2; exit 2; }

deadline=$((SECONDS + 180))
until uc_exec app wget -q -O /dev/null http://127.0.0.1:5230/healthz 2>/dev/null; do
  (( SECONDS < deadline )) || { echo "memos app did not become ready" >&2; exit 1; }
  sleep 2
done

trap stop_proxy EXIT
start_proxy app 5230

PYTHONPATH="$ROOT" python3 - "$APP_URL" <<'PY'
from __future__ import annotations

import os
import sys

import fudge_http

base_url = sys.argv[1]
admin_password = os.environ["MEMOS_ADMIN_PASSWORD"]

status, profile = fudge_http.request_json("GET", base_url, "/api/instance/profile", retries=60)
if status != 200:
    raise RuntimeError(f"memos profile unavailable: {status} {profile}")
if profile.get("needsSetup") is True:
    status, created = fudge_http.request_json("POST", base_url, "/api/users", json_body={
        "username": "admin",
        "password": admin_password,
        "role": "ADMIN",
        "state": "NORMAL",
    })
    if status != 200:
        raise RuntimeError(f"create memos admin failed: {status} {created}")

status, session = fudge_http.request_json("POST", base_url, "/api/auth/signin", json_body={
    "passwordCredentials": {"username": "admin", "password": admin_password},
}, retries=10)
if status != 200 or not session.get("accessToken"):
    raise RuntimeError(f"memos admin signin failed after setup: {status} {session}")
PY

uc_exec --stdin app sh -c \
  'su-exec 10001:10001 tee /etc/memos/config/fudge-bootstrap.json >/dev/null' <<'JSON'
{
  "instanceSettings": [
    {
      "name": "instance/settings/GENERAL",
      "generalSetting": {
        "disallowUserRegistration": true,
        "customProfile": {
          "title": "Fudge E2E",
          "description": "Disaster recovery test instance"
        }
      }
    }
  ]
}
JSON

if ! validate_output="$(uc_exec app su-exec 10001:10001 /usr/local/memos/memos config validate --config-dir /etc/memos/config 2>&1)"; then
  uc_exec app rm -f /etc/memos/config/fudge-bootstrap.json >/dev/null 2>&1 || true
  echo "memos declarative config validation failed: $validate_output" >&2
  exit 1
fi

applied=false
apply_output=""
for _ in 1 2 3 4 5; do
  if apply_output="$(uc_exec app su-exec 10001:10001 /usr/local/memos/memos config apply --data /var/opt/memos --config-dir /etc/memos/config 2>&1)"; then
    applied=true
    break
  fi
  sleep 2
done
if [[ "$applied" != true ]]; then
  echo "memos declarative config apply failed: $apply_output" >&2
  exit 1
fi

printf '{"ok":true,"app":"memos","env":"%s","bootstrap":"configured"}\n' "$ENV"
