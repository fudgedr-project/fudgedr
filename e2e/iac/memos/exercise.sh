#!/usr/bin/env bash
# Exercise Memos through its HTTP API and persist deterministic mutations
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
require_env MEMOS_ADMIN_PASSWORD
load_config_json
CONTEXT="$(config_get "" uncloud_context)"
[[ -n "$CONTEXT" ]] || { echo "missing uncloud_context in fudge.$ENV.toml" >&2; exit 2; }

trap stop_proxy EXIT
start_proxy app 5230

PYTHONPATH="$ROOT" python3 - "$APP_URL" "$RUN_ID" "$CONTEXT" <<'PY'
from __future__ import annotations

import json
import os
import subprocess
import sys

import fudge_http

base_url, run_id, context = sys.argv[1], sys.argv[2], sys.argv[3]
admin_password = os.environ["MEMOS_ADMIN_PASSWORD"]
initial_content = f"fudge-e2e-{run_id}-initial"
final_content = f"fudge-e2e-{run_id}-updated"

status, session = fudge_http.request_json("POST", base_url, "/api/auth/signin", json_body={
    "passwordCredentials": {"username": "admin", "password": admin_password},
}, retries=60)
access_token = session.get("accessToken")
if status != 200 or not access_token:
    raise RuntimeError(f"memos signin failed: {status} {session}")
auth_headers = {"Authorization": f"Bearer {access_token}"}

status, created = fudge_http.request_json("POST", base_url, "/api/memos", headers=auth_headers, json_body={
    "content": initial_content,
    "visibility": "PRIVATE",
    "state": "NORMAL",
})
if status != 200 or not created.get("name"):
    raise RuntimeError(f"create memo failed: {status} {created}")
memo_id = created["name"].removeprefix("memos/")

status, updated = fudge_http.request_json(
    "PATCH", base_url, f"/api/memos/{memo_id}?updateMask=content", headers=auth_headers,
    json_body={"content": final_content, "visibility": "PRIVATE", "state": "NORMAL"},
)
if status != 200 or updated.get("content") != final_content:
    raise RuntimeError(f"update memo failed: {status} {updated}")

status, token_response = fudge_http.request_json("POST", base_url, "/api/users/admin/personalAccessTokens", headers=auth_headers, json_body={
    "parent": "users/admin",
    "description": "fudge-e2e-verify",
    "expiresInDays": 0,
})
verify_token = token_response.get("token")
if status != 200 or not verify_token:
    raise RuntimeError(f"create memos access token failed: {status} {token_response}")

uc_bin = os.environ.get("FUDGE_UC_BIN", "uc")
write_result = subprocess.run(
    [
        uc_bin, "--context", context, "exec", "-T", "app", "sh", "-c",
        "su-exec 10001:10001 tee /etc/memos/config/fudge-verify-token >/dev/null",
    ],
    input=verify_token.encode(),
    capture_output=True,
    timeout=120,
)
if write_result.returncode != 0:
    raise RuntimeError(f"write memos verify token failed: {write_result.stderr.decode(errors='replace')}")

print(json.dumps({
    "ok": True,
    "app": "memos",
    "run_id": run_id,
    "memo_content": final_content,
    "initial_content": initial_content,
    "final_content": final_content,
    "admin": "admin",
}))
PY
