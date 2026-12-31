#!/usr/bin/env bash
# Exercise ERPNext through its HTTP API and persist deterministic mutations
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
require_env ERPNEXT_ADMIN_PASSWORD
load_config_json
CONTEXT="$(config_get "" uncloud_context)"
[[ -n "$CONTEXT" ]] || { echo "missing uncloud_context in fudge.$ENV.toml" >&2; exit 2; }

trap stop_proxy EXIT
start_proxy app 8000

PYTHONPATH="$ROOT" python3 - "$APP_URL" "$RUN_ID" <<'PY'
from __future__ import annotations

import http.cookiejar
import json
import os
import sys
import urllib.parse
import urllib.request
import uuid

import fudge_http

base_url, run_id = sys.argv[1], sys.argv[2]
admin_password = os.environ["ERPNEXT_ADMIN_PASSWORD"]
site = "erpnext.example.com"
todo_description = f"fudge-e2e-{run_id}"
file_name = f"fudge-e2e-{run_id}.txt"
file_content = f"fudge-e2e-{run_id}-file"

cookies = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies))


def request(method: str, path: str, *, body: bytes | None = None, content_type: str | None = None, retries: int = 1):
    headers = {"Host": site, "Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    return fudge_http.request(
        method, base_url, path, headers=headers, body=body, opener=opener,
        timeout=30, retries=retries, error_preview=500,
    )


form = urllib.parse.urlencode({"usr": "Administrator", "pwd": admin_password}).encode()
status, payload = request(
    "POST", "/api/method/login", body=form,
    content_type="application/x-www-form-urlencoded", retries=60,
)
if status != 200:
    raise RuntimeError(f"erpnext login failed: {status} {payload[:300]!r}")

status, payload = request(
    "POST", "/api/resource/ToDo",
    body=json.dumps({"description": todo_description, "status": "Open"}).encode(),
    content_type="application/json",
)
created = json.loads(payload)
todo_name = created.get("data", {}).get("name")
if status != 200 or not todo_name:
    raise RuntimeError(f"create ToDo failed: {status} {payload[:300]!r}")

status, payload = request(
    "PUT", f"/api/resource/ToDo/{urllib.parse.quote(todo_name)}",
    body=json.dumps({"status": "Closed"}).encode(),
    content_type="application/json",
)
updated = json.loads(payload)
if status != 200 or updated.get("data", {}).get("status") != "Closed":
    raise RuntimeError(f"update ToDo failed: {status} {payload[:300]!r}")

boundary = "----fudge" + uuid.uuid4().hex
parts = []


def add_field(name: str, value: str) -> None:
    parts.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
    )


add_field("is_private", "1")
add_field("doctype", "ToDo")
add_field("docname", todo_name)
parts.append(
    f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{file_name}"\r\n'
    f'Content-Type: text/plain\r\n\r\n'.encode() + file_content.encode() + b"\r\n"
)
parts.append(f"--{boundary}--\r\n".encode())
status, payload = request(
    "POST", "/api/method/upload_file", body=b"".join(parts),
    content_type=f"multipart/form-data; boundary={boundary}",
)
uploaded = json.loads(payload)
message = uploaded.get("message") if isinstance(uploaded, dict) else None
if status != 200 or not isinstance(message, dict) or not message.get("file_name"):
    raise RuntimeError(f"upload file failed: {status} {payload[:500]!r}")

print(json.dumps({
    "ok": True,
    "app": "erpnext",
    "run_id": run_id,
    "site": site,
    "todo": {"description": todo_description, "status": "Closed"},
    "todo_initial": {"description": todo_description, "status": "Open"},
    "todo_final": {"description": todo_description, "status": "Closed"},
    "file": {"name": file_name, "content": file_content},
    "initial_content": todo_description,
    "final_content": f"{todo_description}:Closed",
    "file_content": file_content,
}))
PY

# Generate an API key/secret for read-only verification and store it in the
# path-driver config directory without exposing it in argv or logs.
uc_exec --stdin app bash -lc 'cd /home/frappe/frappe-bench/sites && /home/frappe/frappe-bench/env/bin/python -' >&2 <<'PY'
import frappe
from frappe.utils.password import set_encrypted_password

frappe.init(site="erpnext.example.com")
frappe.connect()
frappe.set_user("Administrator")
api_key = frappe.generate_hash(length=15)
api_secret = frappe.generate_hash(length=15)
frappe.db.set_value("User", "Administrator", "api_key", api_key, update_modified=False)
set_encrypted_password("User", "Administrator", api_secret, "api_secret")
frappe.db.commit()
with open("/home/frappe/frappe-bench/config/fudge-verify-token", "w", encoding="utf-8") as handle:
    handle.write(api_key + ":" + api_secret)
PY
