#!/usr/bin/env bash
# Verify Memos bootstrap state and the exact mutations created by exercise.sh
# through the application API and read-only declarative-config checks.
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
until uc_exec app wget -q -O /dev/null http://127.0.0.1:5230/healthz 2>/dev/null; do
  (( SECONDS < deadline )) || { echo "memos app did not become ready" >&2; exit 1; }
  sleep 2
done

trap stop_proxy EXIT

verify_token="$(uc_exec app cat /etc/memos/config/fudge-verify-token 2>/dev/null || true)"
if [[ -z "$verify_token" ]]; then
  echo "memos verify token missing from /etc/memos/config/fudge-verify-token" >&2
  exit 1
fi

config_json="$(uc_exec app cat /etc/memos/config/fudge-bootstrap.json 2>/dev/null || true)"
if ! python3 - "$config_json" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
matched = False
for item in data.get("instanceSettings", []):
    if item.get("name") != "instance/settings/GENERAL":
        continue
    general = item.get("generalSetting") or {}
    profile = general.get("customProfile") or {}
    if general.get("disallowUserRegistration") is True and profile.get("title") == "Fudge E2E":
        matched = True
if not matched:
    sys.exit(1)
PY
then
  echo "memos bootstrap config missing or mismatched in /etc/memos/config/fudge-bootstrap.json" >&2
  exit 1
fi

state_json="$(uc_exec app su-exec 10001:10001 /usr/local/memos/memos config state --data /var/opt/memos --config-dir /etc/memos/config --json 2>&1 || true)"
if ! python3 - "$state_json" <<'PY'
import json
import sys

def contains(value):
    if isinstance(value, dict):
        if value.get("name") == "instance/settings/GENERAL":
            return True
        return any(contains(item) for item in value.values())
    if isinstance(value, list):
        return any(contains(item) for item in value)
    return False

if not contains(json.loads(sys.argv[1])):
    sys.exit(1)
PY
then
  echo "memos declarative config state does not include instance/settings/GENERAL: $state_json" >&2
  uc_exec app sh -c 'id; ls -la /etc/memos/config /var/opt/memos 2>&1; stat -c "%u:%g %a %n" /etc/memos/config /etc/memos/config/* /var/opt/memos/* 2>&1; /usr/local/memos/memos config validate --config-dir /etc/memos/config 2>&1 || true' >&2 || true
  exit 1
fi

start_proxy app 5230

PYTHONPATH="$ROOT" FUDGE_VERIFY_TOKEN="$verify_token" python3 - "$APP_URL" "$RUN_ID" <<'PY'
from __future__ import annotations

import json
import os
import sys

import fudge_http

base_url, run_id = sys.argv[1], sys.argv[2]
verify_token = os.environ["FUDGE_VERIFY_TOKEN"]
expected_content = f"fudge-e2e-{run_id}-updated"

status, payload = fudge_http.request_json(
    "GET", base_url, "/api/memos",
    headers={"Authorization": f"Bearer {verify_token}"},
    retries=60,
)
memos = payload.get("memos", []) if status == 200 else []
if not any(memo.get("content") == expected_content for memo in memos):
    raise RuntimeError(f"memo content {expected_content!r} missing from {len(memos)} memos")

print(json.dumps({
    "ok": True,
    "app": "memos",
    "run_id": run_id,
    "memo_content": expected_content,
    "admin": "admin",
    "config": {"managed": ["instance/settings/GENERAL"]},
}))
PY
