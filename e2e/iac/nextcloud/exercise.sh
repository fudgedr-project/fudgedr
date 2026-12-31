#!/usr/bin/env bash
# Exercise Nextcloud through its HTTP API and persist deterministic mutations
# tagged by run ID. Run after bootstrap and before the production backup.
#
# Usage: ./exercise.sh <env> <run-id>
set -euo pipefail

ENV="${1:?usage: exercise.sh <env> <run-id>}"
RUN_ID="${2:?usage: exercise.sh <env> <run-id>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
# shellcheck disable=SC1091
source ./lib.sh

[[ -f "fudge.$ENV.toml" ]] || { echo "unknown env '$ENV': missing fudge.$ENV.toml" >&2; exit 2; }
require_env NEXTCLOUD_ADMIN_PASSWORD
load_config_json
CONTEXT="$(config_get "" uncloud_context)"
[[ -n "$CONTEXT" ]] || { echo "missing uncloud_context in fudge.$ENV.toml" >&2; exit 2; }

trap stop_proxy EXIT
start_proxy app 80

PYTHONPATH="$ROOT" python3 - "$APP_URL" "$RUN_ID" <<'PY'
from __future__ import annotations

import base64
import json
import os
import secrets
import sys
import urllib.parse

import fudge_http

base_url, run_id = sys.argv[1], sys.argv[2]
admin_password = os.environ["NEXTCLOUD_ADMIN_PASSWORD"]
user_id = f"fudge-{run_id}"
file_name = f"fudge-e2e-{run_id}.txt"
initial_content = f"fudge-e2e-{run_id}-initial"
final_content = f"fudge-e2e-{run_id}-updated"

authorization = "Basic " + base64.b64encode(f"admin:{admin_password}".encode()).decode()


def request(method: str, path: str, *, body: bytes | None = None, content_type: str | None = None, retries: int = 1):
    headers = {
        "Host": "localhost",
        "Authorization": authorization,
        "OCS-APIRequest": "true",
        "Accept": "application/json",
    }
    if content_type:
        headers["Content-Type"] = content_type
    return fudge_http.request(
        method, base_url, path, headers=headers, body=body, retries=retries,
        accept_http_errors=(200, 201, 204),
    )


status, payload = request("GET", "/status.php", retries=60)
if status != 200 or json.loads(payload).get("installed") is not True:
    raise RuntimeError(f"nextcloud not installed: {status} {payload[:200]!r}")

status, payload = request("GET", f"/ocs/v1.php/cloud/users/{user_id}?format=json")
if status == 200 and json.loads(payload).get("ocs", {}).get("meta", {}).get("statuscode") == 100:
    pass
else:
    form = urllib.parse.urlencode({
        "userid": user_id,
        "password": secrets.token_urlsafe(24),
    }).encode()
    status, payload = request(
        "POST", "/ocs/v1.php/cloud/users", body=form,
        content_type="application/x-www-form-urlencoded",
    )
    meta = json.loads(payload).get("ocs", {}).get("meta", {})
    if meta.get("statuscode") not in (100, 102):
        raise RuntimeError(f"create nextcloud user failed: {status} {meta}")
    status, payload = request("GET", f"/ocs/v1.php/cloud/users/{user_id}?format=json")
    meta = json.loads(payload).get("ocs", {}).get("meta", {})
    if meta.get("statuscode") != 100:
        raise RuntimeError(f"nextcloud user missing after create: {meta}")

dav_path = f"/remote.php/dav/files/admin/{urllib.parse.quote(file_name)}"
for content in (initial_content, final_content):
    status, payload = request("PUT", dav_path, body=content.encode(), content_type="text/plain")
    if status not in (200, 201, 204):
        raise RuntimeError(f"webdav put failed: {status} {payload[:200]!r}")

status, payload = request("GET", dav_path)
if status != 200 or payload.decode() != final_content:
    raise RuntimeError(f"webdav get mismatch after exercise: {status} {payload[:200]!r}")

print(json.dumps({
    "ok": True,
    "app": "nextcloud",
    "run_id": run_id,
    "user": user_id,
    "file": file_name,
    "content": final_content,
    "initial_content": initial_content,
    "final_content": final_content,
}))
PY
