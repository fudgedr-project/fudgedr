#!/usr/bin/env bash
# Bootstrap a freshly deployed ERPNext environment (idempotent).
#
# The ERPNext image only starts gunicorn; it does not create a site. This
# script configures the common DB settings, creates the site and installs the
# erpnext app through `uc exec` (reading credentials from the container
# environment, never argv), writes the path-driver config marker, and waits
# for the site API to respond.
#
# Usage: ./bootstrap.sh <env>
set -euo pipefail

ENV="${1:?usage: bootstrap.sh <env>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
# shellcheck disable=SC1091
source ./lib.sh

[[ -f "fudge.$ENV.toml" ]] || { echo "unknown env '$ENV': missing fudge.$ENV.toml" >&2; exit 2; }
require_env ERPNEXT_ADMIN_PASSWORD
require_env ERPNEXT_DB_PASSWORD
load_config_json
CONTEXT="$(config_get "" uncloud_context)"
[[ -n "$CONTEXT" ]] || { echo "missing uncloud_context in fudge.$ENV.toml" >&2; exit 2; }

SITE="erpnext.example.com"
SITE_DIR="/home/frappe/frappe-bench/sites/$SITE"
READY_MARKER="/home/frappe/frappe-bench/sites/.fudge-bootstrap-ready"
CONFIG_MARKER="/home/frappe/frappe-bench/config/fudge-bootstrap.json"

deadline=$((SECONDS + 240))
# shellcheck disable=SC2016
until uc_exec app bash -lc 'cd /home/frappe/frappe-bench && test -f sites/apps.txt && timeout 2 bash -c "</dev/tcp/$DB_HOST/$DB_PORT"' 2>/dev/null; do
  (( SECONDS < deadline )) || { echo "erpnext app/db did not become ready" >&2; exit 1; }
  sleep 2
done

# The path-driver bind mount overrides the image's bench config directory;
# recreate the pids directory so bench recognizes the bench root and exposes
# Frappe commands such as set-config.
uc_exec app bash -lc 'cd /home/frappe/frappe-bench && mkdir -p config/pids && touch config/bench_build.lock' >/dev/null

# shellcheck disable=SC2016
uc_exec app bash -lc 'cd /home/frappe/frappe-bench && bench set-config -g db_host "$DB_HOST" && bench set-config -gp db_port "$DB_PORT" && bench set-config -g db_type mariadb' >/dev/null

if ! uc_exec app test -f "$READY_MARKER" 2>/dev/null; then
  if uc_exec app test -d "$SITE_DIR" 2>/dev/null; then
    uc_exec app rm -rf "$SITE_DIR"
  fi
  uc_exec --stdin app bash -lc 'cd /home/frappe/frappe-bench/sites && /home/frappe/frappe-bench/env/bin/python -' <<'PY'
import os

import frappe
import frappe.utils.background_jobs as background_jobs
from frappe.installer import _new_site

# The demo stack has no Redis service (unsupported datastore per DRV-021).
# Run enqueued install hooks synchronously so site/app installation succeeds.
_original_enqueue = background_jobs.enqueue


def _sync_enqueue(*args, **kwargs):
    kwargs["now"] = True
    return _original_enqueue(*args, **kwargs)


background_jobs.enqueue = _sync_enqueue

site = "erpnext.example.com"
frappe.init(site=site, new_site=True)
_new_site(
    db_name="erpnext",
    site=site,
    admin_password=os.environ["ADMIN_PASSWORD"],
    install_apps=["erpnext"],
    db_password=os.environ["DB_PASSWORD"],
    db_type="mariadb",
    db_host=os.environ["DB_HOST"],
    db_port=int(os.environ["DB_PORT"]),
    setup_db=False,
    mariadb_user_host_login_scope="%",
)
PY
  # shellcheck disable=SC2016
uc_exec app bash -lc 'cd /home/frappe/frappe-bench && bench set-config -g default_site erpnext.example.com' >/dev/null
  uc_exec app touch "$READY_MARKER"
fi

deadline=$((SECONDS + 180))
until uc_exec app curl -fsS -H "Host: $SITE" http://127.0.0.1:8000/api/method/ping >/dev/null 2>&1; do
  (( SECONDS < deadline )) || { echo "erpnext site API did not become ready" >&2; exit 1; }
  sleep 2
done

uc_exec --stdin app bash -lc "umask 002; cat > $CONFIG_MARKER" <<'JSON'
{"site":"erpnext.example.com","bootstrap":"fudge-e2e"}
JSON

printf '{"ok":true,"app":"erpnext","env":"%s","bootstrap":"configured"}\n' "$ENV"
