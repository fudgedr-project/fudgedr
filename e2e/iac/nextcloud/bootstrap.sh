#!/usr/bin/env bash
# Bootstrap a freshly deployed Nextcloud environment (idempotent).
#
# The Nextcloud image performs the initial installation (database schema and
# admin user) from its compose environment. This script waits for that
# installation, then applies the operator-owned system configuration through
# `uc exec` as the www-data user.
#
# Usage: ./bootstrap.sh <env>
set -euo pipefail

ENV="${1:?usage: bootstrap.sh <env>}"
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
until uc_exec app curl -fsS http://127.0.0.1/status.php 2>/dev/null | grep -q '"installed":true'; do
  (( SECONDS < deadline )) || { echo "nextcloud app did not become ready" >&2; exit 1; }
  sleep 2
done

uc_exec app su -p www-data -s /bin/sh -c \
  'php /var/www/html/occ config:system:set trusted_domains 0 --value=localhost' >/dev/null
uc_exec app su -p www-data -s /bin/sh -c \
  'php /var/www/html/occ config:system:set trusted_domains 1 --value=127.0.0.1' >/dev/null
uc_exec app su -p www-data -s /bin/sh -c \
  'php /var/www/html/occ config:system:set default_phone_region --value=US' >/dev/null

printf '{"ok":true,"app":"nextcloud","env":"%s","bootstrap":"configured"}\n' "$ENV"
