#!/usr/bin/env bash
# Verify ERPNext bootstrap state and the exact mutations created by
# exercise.sh through the application API (API-key auth, no login session)
# and read-only container file checks.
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
load_config_json
CONTEXT="$(config_get "" uncloud_context)"
[[ -n "$CONTEXT" ]] || { echo "missing uncloud_context in fudge.$ENV.toml" >&2; exit 2; }

deadline=$((SECONDS + 180))
until uc_exec app curl -fsS -H 'Host: erpnext.example.com' http://127.0.0.1:8000/api/method/ping >/dev/null 2>&1; do
  (( SECONDS < deadline )) || { echo "erpnext app did not become ready" >&2; exit 1; }
  sleep 2
done

trap stop_proxy EXIT

verify_token="$(uc_exec app cat /home/frappe/frappe-bench/config/fudge-verify-token 2>/dev/null || true)"
if [[ -z "$verify_token" ]]; then
  echo "erpnext verify token missing from /home/frappe/frappe-bench/config/fudge-verify-token" >&2
  exit 1
fi

config_marker="$(uc_exec app cat /home/frappe/frappe-bench/config/fudge-bootstrap.json 2>/dev/null || true)"
if ! python3 - "$config_marker" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
if data.get("site") != "erpnext.example.com" or data.get("bootstrap") != "fudge-e2e":
    sys.exit(1)
PY
then
  echo "erpnext bootstrap config marker missing or mismatched in /home/frappe/frappe-bench/config/fudge-bootstrap.json" >&2
  exit 1
fi

file_name="fudge-e2e-${RUN_ID}.txt"
file_content="fudge-e2e-${RUN_ID}-file"
uploaded_content="$(uc_exec app cat "/home/frappe/frappe-bench/sites/erpnext.example.com/private/files/$file_name" 2>/dev/null || true)"
if [[ "$uploaded_content" != "$file_content" ]]; then
  echo "erpnext uploaded file missing or mismatched at sites/erpnext.example.com/private/files/$file_name" >&2
  exit 1
fi

start_proxy app 8000

PYTHONPATH="$ROOT" FUDGE_VERIFY_TOKEN="$verify_token" python3 - "$APP_URL" "$RUN_ID" <<'PY'
from __future__ import annotations

import json
import os
import sys
import urllib.parse

import fudge_http

base_url, run_id = sys.argv[1], sys.argv[2]
verify_token = os.environ["FUDGE_VERIFY_TOKEN"]
site = "erpnext.example.com"
todo_description = f"fudge-e2e-{run_id}"
file_name = f"fudge-e2e-{run_id}.txt"


def request(path: str, retries: int = 1):
    headers = {
        "Host": site,
        "Accept": "application/json",
        "Authorization": f"token {verify_token}",
    }
    return fudge_http.request(
        "GET", base_url, path, headers=headers, timeout=30, retries=retries, error_preview=500,
    )


status, payload = request("/api/method/ping", retries=60)
if status != 200:
    raise RuntimeError(f"erpnext ping failed: {status} {payload[:300]!r}")

query = urllib.parse.urlencode({
    "fields": json.dumps(["name", "description", "status"]),
    "filters": json.dumps([["description", "=", todo_description]]),
})
status, payload = request(f"/api/resource/ToDo?{query}")
rows = json.loads(payload).get("data", []) if status == 200 else []
if not any(row.get("status") == "Closed" and row.get("description") == todo_description for row in rows):
    raise RuntimeError(f"ToDo {todo_description!r} Closed missing: {status} {payload[:500]!r}")

query = urllib.parse.urlencode({
    "fields": json.dumps(["name", "file_name", "file_url", "is_private"]),
    "filters": json.dumps([["file_name", "=", file_name]]),
})
status, payload = request(f"/api/resource/File?{query}")
files = json.loads(payload).get("data", []) if status == 200 else []
if not any(row.get("file_name") == file_name and row.get("is_private") == 1 for row in files):
    raise RuntimeError(f"uploaded File {file_name!r} missing: {status} {payload[:500]!r}")

print(json.dumps({
    "ok": True,
    "app": "erpnext",
    "run_id": run_id,
    "site": site,
    "todo": {"description": todo_description, "status": "Closed"},
    "file": {"name": file_name, "content": f"fudge-e2e-{run_id}-file"},
    "config": {"bootstrap": "fudge-e2e"},
}))
PY
