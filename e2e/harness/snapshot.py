"""Production state snapshots and delta assertions for live e2e drills."""

from __future__ import annotations

import hashlib
import json
import os
import shlex

from harness import hosts as hosts_mod
from harness.materialize import Materialized
from harness.session import Fixture, HostSpec
from harness.ssh import FailClosed, SSH, bounded_timeout, check_deadline

ALLOWED_S3_DELTAS = ("locks/", "state/", "drills/", "live/")
HOST_FIELDS = ("containers", "volumes", "units", "active_units", "config_hashes")
# Large restic blobs are verified by S3 ETag + size from listing metadata;
# only small JSON metadata prefixes are downloaded and content-hashed.
CONTENT_HASH_PREFIXES = ("runs/",)
MAX_HASH_OBJECT_BYTES = 32 * 1024 * 1024
MAX_HASH_TOTAL_BYTES = 256 * 1024 * 1024
MAX_HASH_OBJECTS = 500

CONFIG_HASH_SCRIPT = r"""
import hashlib, json, os, sys
root = sys.argv[1]
hashes = {}
if os.path.isdir(root):
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            try:
                with open(path, "rb") as handle:
                    hashes[path] = hashlib.sha256(handle.read()).hexdigest()
            except OSError as error:
                hashes[path] = "error:" + str(error)
print(json.dumps(hashes, sort_keys=True))
"""


def production_hosts(fixture: Fixture) -> tuple[HostSpec, ...]:
    return fixture.production_hosts


def config_env_hashes(ssh: SSH, host: HostSpec, fixture: Fixture, *, deadline: float | None = None) -> dict[str, str]:
    check_deadline(deadline, f"config/env hashing on {host.ip}")
    root = fixture.production_config_dir
    script = f"python3 -c {shlex.quote(CONFIG_HASH_SCRIPT)} {shlex.quote(root)}"
    timeout = bounded_timeout(120, deadline, f"config/env hashing on {host.ip}") if deadline is not None else 120
    result = ssh.run(host.ssh, script, timeout=timeout, check=True)
    try:
        value = json.loads(result.stdout)
    except (json.JSONDecodeError, ValueError) as error:
        raise FailClosed(f"config/env hash inspection on {host.ip} returned invalid JSON: {error}") from error
    if not isinstance(value, dict):
        raise FailClosed(f"config/env hash inspection on {host.ip} returned non-object JSON")
    return {str(path): str(digest) for path, digest in sorted(value.items())}


def _normalize_host_info(info: dict, config_hashes: dict[str, str]) -> dict:
    containers = sorted(
        f"{str(container.get('names', '')).lstrip('/')}:{container.get('image', '')}:{container.get('state', '')}"
        for container in info.get("containers", [])
    )
    volumes = sorted(str(volume.get("name", "")) for volume in info.get("volumes", []))
    units = sorted(str(path) for path in info.get("units", []))
    active_units = sorted(
        (line.split()[0] if line.split() else line)
        for line in info.get("active_units", [])
        if str(line).strip()
    )
    return {
        "containers": containers,
        "volumes": volumes,
        "units": units,
        "active_units": active_units,
        "config_hashes": dict(sorted(config_hashes.items())),
    }


def _snapshot_s3_objects(mat: Materialized, prefix: str, *, deadline: float | None) -> dict[str, dict]:
    from harness.suite import s3_get, s3_list_objects

    listed = s3_list_objects(mat, prefix, deadline=deadline)
    objects: dict[str, dict] = {}
    hashed_bytes = 0
    hashed_objects = 0
    for full_key in sorted(listed):
        metadata = listed[full_key]
        relative = full_key[len(prefix):] if full_key.startswith(prefix) else full_key
        entry = {"etag": metadata["etag"], "size": metadata["size"], "sha256": None}
        if relative.startswith(CONTENT_HASH_PREFIXES):
            size = metadata["size"]
            if (
                hashed_objects < MAX_HASH_OBJECTS
                and size <= MAX_HASH_OBJECT_BYTES
                and hashed_bytes + size <= MAX_HASH_TOTAL_BYTES
            ):
                body = s3_get(mat, full_key, deadline=deadline)
                if body is None:
                    raise FailClosed(f"snapshot object {full_key} disappeared during read")
                entry["sha256"] = hashlib.sha256(body).hexdigest()
                hashed_bytes += len(body)
                hashed_objects += 1
        objects[relative] = entry
    return objects


def production_snapshot(ssh: SSH, fixture: Fixture, mat: Materialized, *, deadline: float | None = None) -> dict:
    check_deadline(deadline, "production snapshot")

    def inspect(host: HostSpec) -> dict:
        if deadline is not None:
            info = hosts_mod.host_inspect(ssh, host, deadline=deadline)
            hashes = config_env_hashes(ssh, host, fixture, deadline=deadline)
        else:
            info = hosts_mod.host_inspect(ssh, host)
            hashes = config_env_hashes(ssh, host, fixture)
        return _normalize_host_info(info, hashes)

    results = hosts_mod._parallel_host_map(
        production_hosts(fixture), inspect, deadline=deadline, what="production snapshot"
    )
    host_snapshots: dict[str, dict] = {}
    errors: list[tuple[HostSpec, BaseException]] = []
    for host, value, error in results:
        if error is not None:
            errors.append((host, error))
        else:
            host_snapshots[host.ip] = value
    if errors:
        if len(errors) == 1:
            raise errors[0][1]
        raise FailClosed(
            "production snapshot failed on multiple hosts: "
            + "; ".join(f"{host.ip}: {error}" for host, error in errors)
        )
    check_deadline(deadline, "production snapshot S3 listing")
    prefix = fixture.production_prefix + "/"
    s3_objects = _snapshot_s3_objects(mat, prefix, deadline=deadline)
    return {
        "hosts": host_snapshots,
        "s3_keys": sorted(s3_objects),
        "s3_objects": s3_objects,
    }


def _is_allowed_key(key: str, allowed_prefixes: tuple[str, ...]) -> bool:
    clean = key.lstrip("/")
    for prefix in allowed_prefixes:
        normalized = prefix.lstrip("/")
        if normalized.endswith("/"):
            if clean.startswith(normalized):
                return True
        elif clean == normalized or clean.startswith(normalized + "/"):
            return True
    return False


def diff_production_snapshots(
    before: dict,
    after: dict,
    *,
    allowed_prefixes: tuple[str, ...] = ALLOWED_S3_DELTAS,
) -> dict:
    unexpected: list[str] = []
    allowed: list[str] = []
    before_hosts = before.get("hosts") or {}
    after_hosts = after.get("hosts") or {}
    for ip in sorted(set(before_hosts) | set(after_hosts)):
        old = before_hosts.get(ip) or {}
        new = after_hosts.get(ip) or {}
        for field in HOST_FIELDS:
            old_value = old.get(field, [] if field != "config_hashes" else {})
            new_value = new.get(field, [] if field != "config_hashes" else {})
            if old_value != new_value:
                unexpected.append(
                    f"host {ip} {field} changed: before={old_value!r} after={new_value!r}"
                )
    old_objects = before.get("s3_objects") or {}
    new_objects = after.get("s3_objects") or {}
    if old_objects or new_objects:
        for key in sorted(set(old_objects) | set(new_objects)):
            old = old_objects.get(key)
            new = new_objects.get(key)
            changed = old != new
            if not changed:
                continue
            if _is_allowed_key(key, allowed_prefixes):
                allowed.append(key)
                continue
            if old is None:
                unexpected.append(f"s3 key added outside allowed prefixes: {key}")
            elif new is None:
                unexpected.append(f"s3 key removed outside allowed prefixes: {key}")
            elif old.get("size") != new.get("size"):
                unexpected.append(
                    f"s3 object size changed outside allowed prefixes: {key} "
                    f"before={old.get('size')} after={new.get('size')}"
                )
            elif old.get("sha256") is not None and new.get("sha256") is not None and old.get("sha256") != new.get("sha256"):
                unexpected.append(
                    f"s3 object content changed outside allowed prefixes: {key} "
                    f"before={old.get('sha256')} after={new.get('sha256')}"
                )
            else:
                unexpected.append(
                    f"s3 object metadata changed outside allowed prefixes: {key} "
                    f"before={old.get('etag')} after={new.get('etag')}"
                )
    else:
        old_keys = set(before.get("s3_keys") or [])
        new_keys = set(after.get("s3_keys") or [])
        for key in sorted(new_keys - old_keys):
            if _is_allowed_key(key, allowed_prefixes):
                allowed.append(key)
            else:
                unexpected.append(f"s3 key added outside allowed prefixes: {key}")
        for key in sorted(old_keys - new_keys):
            if _is_allowed_key(key, allowed_prefixes):
                allowed.append(key)
            else:
                unexpected.append(f"s3 key removed outside allowed prefixes: {key}")
    return {
        "ok": not unexpected,
        "unexpected": unexpected,
        "allowed": allowed,
        "before": before,
        "after": after,
    }


def assert_production_untouched(
    before: dict,
    after: dict,
    *,
    allowed_prefixes: tuple[str, ...] = ALLOWED_S3_DELTAS,
) -> dict:
    result = diff_production_snapshots(before, after, allowed_prefixes=allowed_prefixes)
    if not result["ok"]:
        raise FailClosed("production state changed unexpectedly: " + "; ".join(result["unexpected"]))
    return result
