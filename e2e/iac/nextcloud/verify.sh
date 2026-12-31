#!/usr/bin/env bash
# Verify Nextcloud bootstrap state and the exact mutations created by
# exercise.sh through the application API and read-only occ checks.
#
# Usage: ./verify.sh <env> <run-id>
set -euo pipefail

ENV="${1:?usage: verify.sh <env> <run-id>}"
RUN_ID="${2:?usage: verify.sh <env> <run-id>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
# shellcheck disable=SC1091
source ./lib.sh

[[ -f "fudge.$ENV.toml" ]] || { echo "unknown env '$ENV': missing fudge.$ENV.toml" >&2; exit 2; }
require_env NEXTCLOUD_ADMIN_PASSWORD
load_config_json
CONTEXT="$(config_get "" uncloud_context)"
[[ -n "$CONTEXT" ]] || { echo "missing uncloud_context in fudge.$ENV.toml" >&2; exit 2; }

deadline=$((SECONDS + 180))
until uc_exec app curl -fsS http://127.0.0.1/status.php 2>/dev/null | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("installed") is True else 1)'; do
  (( SECONDS < deadline )) || { echo "nextcloud app did not become ready" >&2; exit 1; }
  sleep 2
done

trap stop_proxy EXIT
start_proxy app 80

region="$(uc_exec app su -p www-data -s /bin/sh -c \
  'php /var/www/html/occ config:system:get default_phone_region' 2>/dev/null || true)"
if [[ "$region" != "US" ]]; then
  echo "nextcloud bootstrap config mismatch: default_phone_region=${region:-<empty>}" >&2
  exit 1
fi

PYTHONPATH="$ROOT" python3 - "$APP_URL" "$RUN_ID" "$region" <<'PY'
from __future__ import annotations

import base64
import json
import os
import sys
import urllib.parse

import fudge_http

base_url, run_id, region = sys.argv[1], sys.argv[2], sys.argv[3]
admin_password = os.environ["NEXTCLOUD_ADMIN_PASSWORD"]
user_id = f"fudge-{run_id}"
file_name = f"fudge-e2e-{run_id}.txt"
expected_content = f"fudge-e2e-{run_id}-updated"
authorization = "Basic " + base64.b64encode(f"admin:{admin_password}".encode()).decode()


def request(method: str, path: str, *, retries: int = 1):
    headers = {
        "Host": "localhost",
        "Authorization": authorization,
        "OCS-APIRequest": "true",
        "Accept": "application/json",
    }
    return fudge_http.request(method, base_url, path, headers=headers, retries=retries)


status, payload = request("GET", "/status.php", retries=60)
if status != 200 or json.loads(payload).get("installed") is not True:
    raise RuntimeError(f"nextcloud not installed: {status} {payload[:200]!r}")

status, payload = request("GET", f"/ocs/v1.php/cloud/users/{user_id}?format=json")
meta = json.loads(payload).get("ocs", {}).get("meta", {}) if status == 200 else {}
if meta.get("statuscode") != 100:
    raise RuntimeError(f"nextcloud user {user_id} missing: {status} {payload[:300]!r}")

dav_path = f"/remote.php/dav/files/admin/{urllib.parse.quote(file_name)}"
status, payload = request("GET", dav_path)
if status != 200:
    raise RuntimeError(f"webdav file {file_name} missing: {status} {payload[:300]!r}")
actual = payload.decode()
if actual != expected_content:
    raise RuntimeError(f"webdav file content mismatch: expected {expected_content!r}, got {actual!r}")

print(json.dumps({
    "ok": True,
    "app": "nextcloud",
    "run_id": run_id,
    "user": user_id,
    "file": file_name,
    "content": expected_content,
    "config": {"default_phone_region": region},
}))
PY
