"""Host identity, dirty-host detection/cleanup, baseline verification, and Uncloud helpers."""

from __future__ import annotations

import base64
import concurrent.futures
import json
import os
import re
import shlex
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

from harness.materialize import Materialized
from harness.s3 import S3Client, S3ProtocolError, S3TransportError, parse_list_objects_v2
from harness.session import Fixture, HostSpec, expected_upstream_scope, normalize_s3_endpoint
from harness.ssh import (
    FailClosed,
    HarnessError,
    SSH,
    bounded_timeout,
    check_deadline,
    resolve_ssh_key,
    run,
)

HOST_INSPECT_SCRIPT = r"""
import glob, json, os, subprocess, sys

def run(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)

def run_argv(argv):
    return subprocess.run(argv, shell=False, capture_output=True, text=True)

def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default

data = {}
data["hostname"] = run("hostname").stdout.strip()
data["os_release"] = open("/etc/os-release", encoding="utf-8").read() if os.path.exists("/etc/os-release") else ""
data["docker_active"] = run("systemctl is-active docker").stdout.strip() == "active"
data["uncloud_active"] = run("systemctl is-active uncloud.service").stdout.strip() == "active"
data["uncloud_socket"] = os.path.exists("/run/uncloud/api/uncloud.sock")
machine = load_json("/var/lib/uncloud/machine.json", {})
data["uncloud_machine"] = {"name": machine.get("Name", ""), "id": machine.get("ID", "")}
data["uncloud_machine_file"] = os.path.exists("/var/lib/uncloud/machine.json")
data["uncloudd_version"] = run("uncloudd version 2>/dev/null || /usr/local/bin/uncloudd version 2>/dev/null").stdout
data["fudge_dirs"] = sorted(glob.glob("/etc/fudge/*"))
data["units"] = sorted(glob.glob("/etc/systemd/system/fudge-*"))
data["unit_contents"] = {}
for unit_path in data["units"]:
    try:
        with open(unit_path, "r", encoding="utf-8", errors="replace") as handle:
            data["unit_contents"][unit_path] = handle.read(4096)
    except Exception:
        data["unit_contents"][unit_path] = ""
data["active_units"] = run("systemctl list-units --all --no-legend --plain 'fudge-*'").stdout.splitlines()
containers = []
ps = run("docker ps -a --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Labels}}'").stdout
for line in ps.splitlines():
    parts = line.split("\t")
    if len(parts) < 5:
        continue
    labels = {}
    for item in parts[4].split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            labels[k] = v
        elif item:
            labels[item] = ""
    containers.append({"id": parts[0], "names": parts[1], "image": parts[2], "state": parts[3], "labels": labels})
data["containers"] = containers
volumes = []
vs = run("docker volume ls --format '{{.Name}}'").stdout
for name in vs.splitlines():
    name = name.strip()
    if not name:
        continue
    info = load_json("/dev/null", {})
    r = run_argv(["docker", "volume", "inspect", name])
    if r.returncode == 0:
        try:
            info = json.loads(r.stdout)[0]
        except Exception:
            info = {}
    volumes.append({"name": name, "labels": info.get("Labels") or {}, "mountpoint": info.get("Mountpoint", "")})
data["volumes"] = volumes
data["ssh_files"] = sorted(glob.glob("/root/.ssh/fudge_*"))
data["ssh_pub_keys"] = {}
data["ssh_pub_key_errors"] = []
for pub_path in sorted(glob.glob("/root/.ssh/fudge_*.pub")):
    try:
        data["ssh_pub_keys"][pub_path] = open(pub_path, encoding="utf-8").read().strip()
    except Exception as error:
        data["ssh_pub_key_errors"].append(f"{pub_path}: {error}")
auth_path = "/root/.ssh/authorized_keys"
data["authorized_keys"] = open(auth_path, encoding="utf-8").read().splitlines() if os.path.exists(auth_path) else []
data["srv_entries"] = sorted(os.listdir("/srv")) if os.path.exists("/srv") else []
for app_name in ("nextcloud", "erpnext", "memos"):
    entries = []
    if os.path.isdir("/srv/" + app_name):
        entries = ["/srv/" + app_name + "/" + name for name in sorted(os.listdir("/srv/" + app_name))]
    data["srv_" + app_name] = entries
safety = []
sqlite_scratch_prefixes = (".fudge-", "fudge_safety_", "fudge_tmp_", "fudge_roles_")
for volume in volumes:
    mp = volume.get("mountpoint", "")
    if mp and os.path.isdir(mp):
        for name in sorted(os.listdir(mp)):
            if name.startswith(sqlite_scratch_prefixes):
                safety.append(os.path.join(mp, name))
    if mp:
        volume_dir = os.path.dirname(mp)
        mount_base = os.path.basename(mp)
        if os.path.basename(volume_dir) == volume.get("name", "") and os.path.isdir(volume_dir):
            for name in sorted(os.listdir(volume_dir)):
                if name.startswith(".fudge-staging-") or name.startswith(mount_base + ".fudge-safety-") or name.startswith(("fudge_safety_", "fudge_tmp_", "fudge_roles_")):
                    safety.append(os.path.join(volume_dir, name))
if os.path.isdir("/srv"):
    for root_dir, dirs, files in os.walk("/srv"):
        depth = root_dir[len("/srv"):].count(os.sep)
        if depth >= 4:
            dirs[:] = []
        for name in sorted(files):
            if name.startswith(("fudge_safety_", "fudge_tmp_", "fudge_roles_")):
                safety.append(os.path.join(root_dir, name))
data["safety_paths"] = safety
scratch = "/var/lib/fudge/scratch"
data["scratch"] = sorted(os.listdir(scratch)) if os.path.exists(scratch) else []
data["binaries"] = {p: os.path.exists(p) for p in ("/usr/local/bin/fudge", "/usr/local/bin/restic")}
print(json.dumps(data))
"""


def _ssh_host(ssh: SSH, host: HostSpec) -> str:
    return host.ssh


def _validate_string_list(value: object, field: str, host: HostSpec, *, required: bool = True) -> None:
    if value is None and not required:
        return
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise FailClosed(f"inspection of {host.ip} has invalid {field}: expected list of strings")


def _validate_inspect_schema(value: dict, host: HostSpec) -> None:
    string_fields = (
        "hostname", "os_release", "uncloudd_version",
    )
    for field in string_fields:
        if not isinstance(value.get(field), str):
            raise FailClosed(f"inspection of {host.ip} has invalid {field}: expected string")
    bool_fields = ("docker_active", "uncloud_active", "uncloud_socket")
    for field in bool_fields:
        if not isinstance(value.get(field), bool):
            raise FailClosed(f"inspection of {host.ip} has invalid {field}: expected bool")
    machine = value.get("uncloud_machine")
    if (
        not isinstance(machine, dict)
        or not isinstance(machine.get("name"), str)
        or not isinstance(machine.get("id"), str)
    ):
        raise FailClosed(f"inspection of {host.ip} has invalid uncloud_machine: expected name/id strings")
    if "uncloud_machine_file" in value and not isinstance(value["uncloud_machine_file"], bool):
        raise FailClosed(f"inspection of {host.ip} has invalid uncloud_machine_file: expected bool")
    list_fields = (
        "fudge_dirs", "units", "active_units", "ssh_files", "authorized_keys",
        "safety_paths", "scratch",
    )
    for field in list_fields:
        _validate_string_list(value.get(field), field, host)
    _validate_string_list(value.get("ssh_pub_key_errors"), "ssh_pub_key_errors", host)
    for field in ("ssh_pub_keys", "unit_contents", "binaries"):
        if field not in value:
            continue
        mapping = value[field]
        expected = bool if field == "binaries" else str
        if not isinstance(mapping, dict) or not all(
            isinstance(key, str) and isinstance(item, expected) for key, item in mapping.items()
        ):
            raise FailClosed(f"inspection of {host.ip} has invalid {field}: expected string-keyed mapping")
    containers = value.get("containers")
    if not isinstance(containers, list):
        raise FailClosed(f"inspection of {host.ip} has invalid containers: expected list")
    for container in containers:
        if not isinstance(container, dict):
            raise FailClosed(f"inspection of {host.ip} has malformed container entry")
        for field in ("id", "names", "image", "state"):
            if not isinstance(container.get(field), str):
                raise FailClosed(f"inspection of {host.ip} container missing string {field}")
        labels = container.get("labels")
        if not isinstance(labels, dict) or not all(
            isinstance(key, str) and isinstance(item, str) for key, item in labels.items()
        ):
            raise FailClosed(f"inspection of {host.ip} container has malformed labels")
    volumes = value.get("volumes")
    if not isinstance(volumes, list):
        raise FailClosed(f"inspection of {host.ip} has invalid volumes: expected list")
    for volume in volumes:
        if not isinstance(volume, dict):
            raise FailClosed(f"inspection of {host.ip} has malformed volume entry")
        if not isinstance(volume.get("name"), str) or not isinstance(volume.get("mountpoint"), str):
            raise FailClosed(f"inspection of {host.ip} volume missing string name/mountpoint")
        labels = volume.get("labels")
        if not isinstance(labels, dict) or not all(
            isinstance(key, str) and isinstance(item, str) for key, item in labels.items()
        ):
            raise FailClosed(f"inspection of {host.ip} volume has malformed labels")
    for key in value:
        if key.startswith("srv_"):
            _validate_string_list(value[key], key, host)


def host_inspect(ssh: SSH, host: HostSpec, *, deadline: float | None = None) -> dict:
    script = "python3 -c " + shlex.quote(HOST_INSPECT_SCRIPT)
    timeout = bounded_timeout(120, deadline, f"inspection of {host.ip}") if deadline is not None else 120
    check_deadline(deadline, f"inspection of {host.ip}")
    result = ssh.run(host.ssh, script, timeout=timeout, check=True)
    check_deadline(deadline, f"inspection of {host.ip}")
    try:
        value = json.loads(result.stdout)
    except (json.JSONDecodeError, ValueError) as error:
        raise FailClosed(f"inspection of {host.ip} returned invalid JSON: {error}") from error
    if not isinstance(value, dict):
        raise FailClosed(f"inspection of {host.ip} returned non-object JSON")
    _validate_inspect_schema(value, host)
    pub_errors = value.get("ssh_pub_key_errors") or []
    if pub_errors:
        raise FailClosed(f"inspection of {host.ip} failed to read fixture SSH public keys: {pub_errors}")
    return value


_STOPPED = object()


def _host_workers(count: int) -> int:
    configured = int(os.environ.get("FUDGE_E2E_HOST_WORKERS", "4") or "4")
    return max(1, min(configured, count))


def _parallel_host_map(hosts, fn, *, lock=None, deadline: float | None = None, what: str = "host operation"):
    """Run fn(host) over hosts in parallel, preserving order.

    OwnershipLost stops scheduling, cancels pending work, waits for running
    tasks, and is re-raised ahead of any per-host errors.
    """
    items = list(hosts)
    if not items:
        return []
    if lock is not None:
        lock.verify()
    stop = threading.Event()
    ownership: list[BaseException | None] = [None]

    def invoke(host):
        if stop.is_set():
            return _STOPPED, None
        try:
            if lock is not None:
                lock.verify()
            check_deadline(deadline, f"{what} on {host.ip}")
            return fn(host), None
        except Exception as error:  # noqa: BLE001 - aggregated per host
            from harness.lock import OwnershipLost

            if isinstance(error, OwnershipLost):
                if ownership[0] is None:
                    ownership[0] = error
                stop.set()
            return None, error

    outcomes: dict[int, tuple] = {}
    if len(items) == 1:
        outcomes[0] = invoke(items[0])
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=_host_workers(len(items))) as pool:
            futures = {pool.submit(invoke, host): index for index, host in enumerate(items)}
            for future in concurrent.futures.as_completed(list(futures)):
                if future.cancelled():
                    continue
                index = futures[future]
                try:
                    outcomes[index] = future.result()
                except concurrent.futures.CancelledError:
                    continue
                if ownership[0] is not None:
                    for pending in futures:
                        if pending is not future:
                            pending.cancel()
    if ownership[0] is not None:
        raise ownership[0]
    results = []
    for index, host in enumerate(items):
        value, error = outcomes.get(index, (_STOPPED, None))
        if value is _STOPPED:
            continue
        results.append((host, value, error))
    return results


def healthchecks_request(url: str, api_key: str, *, method: str = "GET", timeout: int = 30) -> bytes:
    """Call the Healthchecks API with the key in an HTTP header, never argv."""
    request = urllib.request.Request(url, method=method, headers={"X-Api-Key": api_key})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


KEY_TYPE_PREFIXES = ("ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-")


def _authorized_tokens(line: str) -> list[tuple[str, int, int]]:
    """Split an authorized_keys line into whitespace tokens, respecting quotes."""
    tokens: list[tuple[str, int, int]] = []
    index = 0
    length = len(line)
    while index < length:
        while index < length and line[index].isspace():
            index += 1
        if index >= length:
            break
        start = index
        quoted = False
        while index < length:
            char = line[index]
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == '"':
                quoted = not quoted
                index += 1
                continue
            if char.isspace() and not quoted:
                break
            index += 1
        tokens.append((line[start:index], start, index))
    return tokens


def parse_authorized_key(line: str) -> tuple[str, str, str] | None:
    """Return (key_type, key_blob, comment), skipping any leading options."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    tokens = _authorized_tokens(stripped)
    for position, (token, _start, _end) in enumerate(tokens):
        if not token.startswith(KEY_TYPE_PREFIXES):
            continue
        if position + 1 >= len(tokens):
            return None
        blob, _blob_start, blob_end = tokens[position + 1]
        comment = stripped[blob_end:].strip()
        return token, blob, comment
    return None


def authorized_key_blobs(lines) -> set[str]:
    blobs: set[str] = set()
    for line in lines:
        parsed = parse_authorized_key(line)
        if parsed is not None:
            blobs.add(parsed[1])
    return blobs


def _healthcheck_tags(check: dict) -> set[str]:
    raw_tags = check.get("tags") or ""
    if isinstance(raw_tags, (list, tuple)):
        return {str(tag).strip() for tag in raw_tags if str(tag).strip()}
    return {tag.strip() for tag in str(raw_tags).replace(";", ",").split(",") if tag.strip()}


def healthcheck_owned(fixture: Fixture, check: dict) -> bool:
    """Require the exact run-scoped fixture ownership tag before touching a check."""
    tags = _healthcheck_tags(check)
    if "fudgedr" in tags or "fudgedr-e2e" in tags:
        return False
    return fixture.healthcheck_tag in tags


def fixture_ssh_pub_key_blobs(fixture: Fixture, infos: dict[str, dict]) -> frozenset[str]:
    blobs: set[str] = set()
    for info in infos.values():
        pub_keys = info.get("ssh_pub_keys") or {}
        if isinstance(pub_keys, dict):
            lines = [
                value for path, value in pub_keys.items()
                if os.path.basename(path).endswith(".pub") and _project_scoped(fixture, os.path.basename(path), "fudge_")
            ]
        else:
            lines = list(pub_keys)
        blobs.update(authorized_key_blobs(lines))
    return frozenset(blobs)


def _project_scoped(fixture: Fixture, name: str, prefix: str = "") -> bool:
    return any(name.startswith(f"{prefix}{project}-") for project in fixture.project_prefixes)


_HASHED_UNIT = re.compile(r"^fudge-[0-9a-f]{16}\.(service|timer)$")


def _attributed_to_fixture(fixture: Fixture, *values: str) -> bool:
    for value in values:
        if not value:
            continue
        if fixture.run_id and fixture.run_id in value:
            return True
        if any(project in value for project in fixture.project_prefixes):
            return True
    return False


def _generic_prefix_attributed(fixture: Fixture, name: str) -> bool:
    for prefix in ("fudge-adhoc-", "fudge-cleanup-"):
        if not name.startswith(prefix):
            continue
        rest = name[len(prefix):]
        if fixture.run_id and rest.startswith(fixture.run_id):
            return True
        if any(rest.startswith(f"{project}-") for project in fixture.project_prefixes):
            return True
    return False


def _upstream_aws(fixture: Fixture, args: list[str], *, deadline: float | None = None):
    """Compatibility wrapper exposing upstream S3 checks as CompletedProcess-like results."""
    check_deadline(deadline, "upstream S3 scope check")
    session = fixture.session
    client = S3Client(
        session["s3_endpoint"],
        fixture.upstream_bucket,
        session["s3_access_key"],
        session["s3_access_secret"],
    )
    try:
        rest = args[args.index("s3api") + 1:] if "s3api" in args else list(args)
        op = rest[0] if rest else ""

        def opt(name: str) -> str | None:
            if name in rest:
                index = rest.index(name)
                if index + 1 < len(rest):
                    return rest[index + 1]
            return None

        if op == "head-bucket":
            response = client.head_bucket(deadline=deadline)
        elif op == "list-objects-v2":
            response = client.list_objects_v2(
                opt("--prefix") or "",
                continuation_token=opt("--continuation-token"),
                deadline=deadline,
            )
        else:
            return SimpleNamespace(returncode=2, stdout="", stderr=f"unsupported upstream S3 op: {op}")
        if not response.ok:
            return SimpleNamespace(returncode=1, stdout="", stderr=response.text)
        if op == "head-bucket":
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        try:
            page = parse_list_objects_v2(response)
        except S3ProtocolError as error:
            return SimpleNamespace(returncode=1, stdout="", stderr=str(error))
        payload = {
            "Contents": [
                {"Key": item["key"], "ETag": '"' + item["etag"] + '"', "Size": item["size"]}
                for item in page["contents"]
            ],
            "IsTruncated": page["is_truncated"],
        }
        if page["next_continuation_token"]:
            payload["NextContinuationToken"] = page["next_continuation_token"]
        return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")
    except S3TransportError as error:
        return SimpleNamespace(returncode=255, stdout="", stderr=str(error))
    finally:
        client.close()


def validate_expected_upstream_scope(fixture: Fixture) -> dict:
    """Require independent expected bucket/endpoint inputs and match them fail-closed."""
    try:
        expected = expected_upstream_scope()
    except RuntimeError as error:
        raise FailClosed(str(error)) from error
    bucket = fixture.upstream_bucket
    if bucket != expected["bucket"]:
        raise FailClosed(
            f"S3 upstream bucket {bucket!r} does not match FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET {expected['bucket']!r}"
        )
    endpoint = normalize_s3_endpoint(fixture.session.get("s3_endpoint", ""))
    if endpoint != expected["endpoint"]:
        raise FailClosed(
            f"S3 endpoint {endpoint!r} does not match FUDGE_E2E_EXPECTED_S3_ENDPOINT {expected['endpoint']!r}"
        )
    return expected


def verify_upstream_scope(fixture: Fixture, *, deadline: float | None = None) -> dict:
    """Read-only verification of the shared upstream bucket and fresh fixture prefix (TST-019)."""
    bucket = fixture.upstream_bucket
    validate_expected_upstream_scope(fixture)
    head = _upstream_aws(fixture, ["s3api", "head-bucket", "--bucket", bucket], deadline=deadline)
    if head.returncode != 0:
        raise FailClosed(f"S3 upstream bucket HeadBucket failed for {bucket!r}: {head.stderr or head.stdout}")
    prefix = fixture.upstream_prefix + "/"
    keys: list[str] = []
    token: str | None = None
    while True:
        args = [
            "s3api", "list-objects-v2", "--bucket", bucket,
            "--prefix", prefix, "--output", "json",
        ]
        if token:
            args.extend(["--continuation-token", token])
        result = _upstream_aws(fixture, args, deadline=deadline)
        if result.returncode != 0:
            raise FailClosed(f"S3 upstream prefix listing failed for {prefix!r}: {result.stderr or result.stdout}")
        text = (result.stdout or "").strip()
        try:
            payload = json.loads(text) if text and text != "null" else {}
        except (json.JSONDecodeError, ValueError) as error:
            raise FailClosed(f"S3 upstream prefix listing returned malformed JSON for {prefix!r}: {error}") from error
        if not isinstance(payload, dict):
            raise FailClosed(f"S3 upstream prefix listing returned non-object JSON for {prefix!r}")
        contents = payload.get("Contents") or []
        if not isinstance(contents, list):
            raise FailClosed(f"S3 upstream prefix listing returned malformed contents for {prefix!r}")
        for item in contents:
            if not isinstance(item, dict) or not isinstance(item.get("Key"), str):
                raise FailClosed(f"S3 upstream prefix listing returned malformed entry for {prefix!r}")
            keys.append(item["Key"])
        if not payload.get("IsTruncated"):
            break
        token = payload.get("NextContinuationToken")
        if not isinstance(token, str) or not token:
            raise FailClosed(f"S3 upstream prefix listing truncated without continuation token for {prefix!r}")
    if keys:
        raise FailClosed(
            f"S3 upstream prefix {prefix!r} is not empty ({len(keys)} objects, e.g. {sorted(keys)[0]!r})"
        )
    return {"bucket": bucket, "prefix": prefix, "objects": 0}


def classify_inspect(
    fixture: Fixture,
    host: HostSpec,
    info: dict,
    *,
    fixture_pub_key_blobs: set[str] | frozenset[str] | None = None,
) -> dict:
    machine_name = (info.get("uncloud_machine") or {}).get("name", "")
    machine_owned = machine_name in fixture.all_machine_names
    machine_unrelated = machine_name.startswith("unrelated-")
    roles = fixture.roles_of(host)
    role_owned = bool(roles) and any(candidate.ssh == host.ssh for candidate in fixture.hosts)
    ambiguous: list[str] = []
    test_owned: list[str] = []
    preserved: list[str] = []
    project_prefixes = fixture.project_prefixes

    def project_scoped(name: str, prefix: str = "") -> bool:
        return any(name.startswith(f"{prefix}{project}-") for project in project_prefixes)

    if machine_name and not machine_owned and not machine_unrelated:
        ambiguous.append(f"uncloud machine name {machine_name!r} is neither fixture-owned nor unrelated")
    elif machine_unrelated:
        preserved.append(f"uncloud_machine:{machine_name}")
    if "drill" in roles and info.get("uncloud_machine_file") and not machine_name:
        test_owned.append("uncloud_empty_identity")

    for path in info.get("fudge_dirs", []):
        base = os.path.basename(path)
        if project_scoped(base):
            test_owned.append(f"dir:{path}")
        elif base == "unrelated-keep" or base.startswith("unrelated-"):
            preserved.append(f"dir:{path}")
        else:
            ambiguous.append(f"/etc/fudge entry {path!r} is not attributable to the fixture")
    unit_contents = info.get("unit_contents") or {}

    def unit_attributed(path: str, name: str) -> bool:
        if name.startswith(("fudge-adhoc-", "fudge-cleanup-")):
            return _generic_prefix_attributed(fixture, name)
        if project_scoped(name, "fudge-"):
            return True
        if _HASHED_UNIT.match(name):
            content = unit_contents.get(path, "")
            if not content:
                content = unit_contents.get(f"/etc/systemd/system/{name}", "")
            return _attributed_to_fixture(fixture, content)
        return False

    for path in info.get("units", []):
        base = os.path.basename(path)
        if base.startswith("fudge-unrelated-"):
            preserved.append(f"unit:{path}")
        elif base.startswith("fudge-") and unit_attributed(path, base):
            test_owned.append(f"unit:{path}")
        elif base.startswith("fudge-"):
            ambiguous.append(f"unit {path!r} is not attributable to the fixture")
    for line in info.get("active_units", []):
        unit = line.split()[0] if line.split() else ""
        if unit.startswith("fudge-unrelated-"):
            preserved.append(f"active_unit:{unit}")
        elif unit.startswith("fudge-") and unit_attributed(f"/etc/systemd/system/{unit}", unit):
            test_owned.append(f"active_unit:{unit}")
        elif unit.startswith("fudge-"):
            ambiguous.append(f"active unit {unit!r} is not attributable to the fixture")

    fixture_volumes = fixture.fixture_volumes

    def resource_attributed(name: str, labels: dict, *, is_volume: bool = False) -> bool:
        if is_volume and name in fixture_volumes:
            return True
        values = [name]
        for key, value in labels.items():
            if key.startswith("fudge.drill") or key.startswith("fudge.e2e"):
                values.append(str(value))
        return _attributed_to_fixture(fixture, *values)

    for container in info.get("containers", []):
        name = container["names"].lstrip("/")
        labels = container.get("labels") or {}
        if name == "uncloud-corrosion" or labels.get("uncloudd.managed") is not None:
            preserved.append(f"container:{name}")
            continue
        if labels.get("fudge.e2e.unrelated") == "1" or name == fixture.unrelated_resource or name.startswith("unrelated-"):
            preserved.append(f"container:{name}")
            continue
        explicit_test = (
            any(key.startswith("fudge.drill") or key.startswith("fudge.e2e") for key in labels)
            or name.startswith("fudge-drill-")
        )
        generic_name = name.startswith(("fudge-adhoc-", "fudge-cleanup-"))
        uncloud_managed = "uncloud.managed" in labels or "uncloud.service.name" in labels or "uncloudd.managed" in labels
        attributed = resource_attributed(name, labels)
        if machine_unrelated and (explicit_test or generic_name or uncloud_managed) and not attributed:
            preserved.append(f"container:{name}")
            continue
        if explicit_test:
            if attributed:
                test_owned.append(f"container:{name}")
            else:
                ambiguous.append(
                    f"container {name!r} has fudge.drill/fudge.e2e labels without fixture project/run attribution"
                )
        elif generic_name:
            if _generic_prefix_attributed(fixture, name):
                test_owned.append(f"container:{name}")
            else:
                ambiguous.append(f"container {name!r} has generic fudge prefix without project attribution")
        elif machine_owned and uncloud_managed:
            test_owned.append(f"container:{name}")
        elif uncloud_managed or name in ("app", "db") or name.startswith(("app-", "db-")):
            ambiguous.append(f"container {name!r} could be test-owned but host is not attributed to the fixture")
        elif name.startswith("fudge-"):
            ambiguous.append(f"container {name!r} has fudge- prefix without attribution")
    volume_status: dict[str, str] = {}
    for volume in info.get("volumes", []):
        name = volume["name"]
        labels = volume.get("labels") or {}
        mountpoint = os.path.normpath(volume.get("mountpoint", "")) if volume.get("mountpoint") else ""
        if labels.get("fudge.e2e.unrelated") == "1" or name == fixture.unrelated_resource or name.startswith("unrelated-"):
            preserved.append(f"volume:{name}")
            if mountpoint:
                volume_status[mountpoint] = "preserved"
            continue
        explicit_test = (
            any(key.startswith("fudge.drill") or key.startswith("fudge.e2e") for key in labels)
            or name.startswith("fudge-drill-")
        )
        generic_name = name.startswith(("fudge-adhoc-", "fudge-cleanup-"))
        uncloud_managed = "uncloud.managed" in labels or "uncloud.service.name" in labels or "uncloudd.managed" in labels
        attributed = resource_attributed(name, labels, is_volume=True)
        if machine_unrelated and (explicit_test or generic_name or uncloud_managed) and not attributed:
            preserved.append(f"volume:{name}")
            if mountpoint:
                volume_status[mountpoint] = "preserved"
            continue
        if explicit_test:
            if attributed:
                test_owned.append(f"volume:{name}")
                if mountpoint:
                    volume_status[mountpoint] = "test_owned"
            else:
                ambiguous.append(
                    f"volume {name!r} has fudge.drill/fudge.e2e labels without fixture project/run attribution"
                )
                if mountpoint:
                    volume_status[mountpoint] = "ambiguous"
        elif generic_name:
            if _generic_prefix_attributed(fixture, name):
                test_owned.append(f"volume:{name}")
                if mountpoint:
                    volume_status[mountpoint] = "test_owned"
            else:
                ambiguous.append(f"volume {name!r} has generic fudge prefix without project attribution")
                if mountpoint:
                    volume_status[mountpoint] = "ambiguous"
        elif machine_owned and (name in fixture_volumes or "uncloud.managed" in labels or name.startswith("fudge-")):
            test_owned.append(f"volume:{name}")
            if mountpoint:
                volume_status[mountpoint] = "test_owned"
        elif name in fixture_volumes or name.startswith("fudge-"):
            ambiguous.append(f"volume {name!r} could be test-owned but host is not attributed to the fixture")
            if mountpoint:
                volume_status[mountpoint] = "ambiguous"

    pub_keys = info.get("ssh_pub_keys") or {}
    if isinstance(pub_keys, dict):
        scoped_pub_lines = [
            value for path, value in pub_keys.items()
            if os.path.basename(path).endswith(".pub") and project_scoped(os.path.basename(path), "fudge_")
        ]
    else:
        scoped_pub_lines = list(pub_keys)
    fixture_pub_keys = authorized_key_blobs(scoped_pub_lines)
    if fixture_pub_key_blobs:
        fixture_pub_keys.update(fixture_pub_key_blobs)
    for path in info.get("ssh_files", []):
        base = os.path.basename(path)
        if project_scoped(base, "fudge_"):
            test_owned.append(f"ssh_file:{path}")
        elif base.startswith("fudge_unrelated"):
            preserved.append(f"ssh_file:{path}")
    for line in info.get("authorized_keys", []):
        parsed = parse_authorized_key(line)
        if parsed is None:
            continue
        _, blob, comment = parsed
        if blob in fixture_pub_keys:
            test_owned.append("authorized_keys:fixture")
        elif fixture.unrelated_ssh_comment in comment:
            preserved.append("authorized_keys:unrelated")
        else:
            preserved.append("authorized_keys:other")
    for srv_key in fixture.srv_keys:
        for path in info.get(srv_key, []):
            base = os.path.basename(path)
            if base.startswith("unrelated-"):
                preserved.append(f"path:{path}")
            elif not fixture.is_fixture_owned_path(path):
                ambiguous.append(f"/srv path {path!r} is not attributable to the fixture")
            elif machine_unrelated:
                preserved.append(f"path:{path}")
            elif machine_owned or role_owned:
                test_owned.append(f"path:{path}")
            else:
                ambiguous.append(
                    f"/srv path {path!r} is fixture-named but host machine is not attributed to the fixture"
                )
    volume_dir_status: dict[str, str] = {}
    for volume in info.get("volumes", []):
        mountpoint = volume.get("mountpoint", "")
        if mountpoint:
            volume_dir_status[os.path.dirname(os.path.normpath(mountpoint))] = volume_status.get(
                os.path.normpath(mountpoint), ""
            )
    for path in info.get("safety_paths", []):
        clean_path = os.path.normpath(path)
        status = ""
        for mountpoint, mount_status in volume_status.items():
            if clean_path == mountpoint or clean_path.startswith(mountpoint + os.sep):
                status = mount_status
                break
        if not status:
            status = volume_dir_status.get(os.path.dirname(clean_path), "")
        if status == "test_owned":
            test_owned.append(f"path:{path}")
        elif status == "preserved":
            preserved.append(f"path:{path}")
        elif status == "ambiguous":
            ambiguous.append(f"safety path {path!r} is on an unattributed volume")
        else:
            ambiguous.append(f"safety path {path!r} is not attributable to a fixture-owned volume")
    for entry in info.get("scratch", []):
        if any(entry.startswith(f"{project}-") for project in project_prefixes) or entry.startswith(f"{fixture.run_id}-"):
            test_owned.append(f"scratch:{entry}")
        elif entry.startswith("unrelated-"):
            preserved.append(f"scratch:{entry}")
        else:
            ambiguous.append(f"scratch entry {entry!r} is not attributable to the fixture")
    return {"test_owned": sorted(set(test_owned)), "preserved": sorted(set(preserved)), "ambiguous": sorted(set(ambiguous))}


def _gateway_config(gateway) -> dict | None:
    config_path = getattr(gateway, "config_path", None)
    if config_path is None:
        return None
    path = Path(config_path)
    if not path.exists():
        raise FailClosed(f"gateway config {path} is missing")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception as error:
        raise FailClosed(f"gateway config is unreadable: {error}") from error
    if not isinstance(value, dict):
        raise FailClosed("gateway config is not a JSON object")
    return value


def check_identity(fixture: Fixture, mat: Materialized, ssh: SSH, *, deadline: float | None = None) -> dict:
    validate_expected_upstream_scope(fixture)
    # Config identity
    production_text = (mat.repo_dir / "fudge.production.toml").read_text(encoding="utf-8")
    staging_text = (mat.repo_dir / "fudge.staging.toml").read_text(encoding="utf-8")
    base_text = (mat.repo_dir / "fudge.toml").read_text(encoding="utf-8")
    expected = {
        "project": f'name = "{fixture.project}"',
        "prod_context": f'uncloud_context = "{fixture.prod_context}"',
        "staging_context": f'uncloud_context = "{fixture.staging_context}"',
        "prod_endpoint": f'endpoint = "{mat.gateway.endpoint}"',
        "prod_bucket": f'bucket = "{fixture.logical_bucket}"',
        "live_context": f'live_context = "{fixture.staging_context}"',
    }
    checks = [
        (base_text, expected["project"]),
        (base_text, expected["live_context"]),
        (base_text, expected["prod_endpoint"]),
        (base_text, expected["prod_bucket"]),
        (production_text, expected["prod_context"]),
        (staging_text, expected["staging_context"]),
    ]
    for text, needle in checks:
        if needle not in text:
            raise FailClosed(f"materialized config identity mismatch: missing {needle!r}")
    gateway_config = _gateway_config(mat.gateway)
    if gateway_config is not None:
        if gateway_config.get("upstream_bucket") != fixture.upstream_bucket:
            raise FailClosed(
                f"gateway config upstream_bucket {gateway_config.get('upstream_bucket')!r} "
                f"does not match declared e2e test bucket {fixture.upstream_bucket!r}"
            )
        expected_upstream_endpoint = fixture.session.get("s3_endpoint")
        if gateway_config.get("upstream_endpoint") != expected_upstream_endpoint:
            raise FailClosed(
                f"gateway config upstream_endpoint {gateway_config.get('upstream_endpoint')!r} "
                f"does not match configured S3 endpoint {expected_upstream_endpoint!r}"
            )
        if gateway_config.get("prefix") != fixture.upstream_prefix:
            raise FailClosed(
                f"S3 upstream prefix {gateway_config.get('prefix')!r} does not match declared "
                f"fixture prefix {fixture.upstream_prefix!r}"
            )
    else:
        if mat.gateway.fixture.upstream_bucket != fixture.upstream_bucket:
            raise FailClosed("S3 bucket does not match declared e2e test bucket")
        upstream_prefix = getattr(mat.gateway.fixture, "upstream_prefix", None)
        if upstream_prefix is None:
            upstream_prefix = getattr(mat.gateway, "upstream_prefix", None)
        if upstream_prefix != fixture.upstream_prefix:
            raise FailClosed(
                f"S3 upstream prefix {upstream_prefix!r} does not match declared fixture prefix {fixture.upstream_prefix!r}"
            )
    declared_targets = {host.ssh for host in fixture.hosts}
    for text in (production_text, staging_text):
        section = ""
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line
                continue
            match = re.match(r'^(ssh|host)\s*=\s*"([^"]+)"', line)
            if not match:
                continue
            key, target = match.groups()
            is_host_entry = (section.startswith("[hosts.") and key == "ssh") or (
                section == "[drill]" and key == "host"
            )
            if is_host_entry and target not in declared_targets:
                raise FailClosed(f"fixture config declares undeclared host {target!r}")
    for host in fixture.hosts:
        roles = fixture.roles_of(host)
        if not roles:
            raise FailClosed(f"host {host.ssh} has no declared fixture role")
        if "drill" in roles:
            if f'host = "{host.ssh}"' not in production_text:
                raise FailClosed(f"standalone drill host {host.ssh} not declared in production drill config")
        if "staging" in roles:
            if f'ssh = "{host.ssh}"' not in staging_text:
                raise FailClosed(f"staging/live-target host {host.ssh} not declared in staging config")
        if any(role in ("coordinator", "peer") for role in roles):
            if f'ssh = "{host.ssh}"' not in production_text:
                raise FailClosed(
                    f"production host {host.ssh} ({fixture.role_of(host)}) not declared in production config"
                )

    # Healthchecks scope and collision check (optional when no API key is configured)
    api_key = fixture.session.get("healthchecks_api_key")
    if api_key:
        request_timeout = 30
        if deadline is not None:
            check_deadline(deadline, "healthchecks identity check")
            request_timeout = bounded_timeout(30, deadline, "healthchecks identity check")
        try:
            payload = json.loads(
                healthchecks_request(
                    "https://healthchecks.io/api/v3/checks/", api_key, timeout=request_timeout
                ).decode()
            )
        except Exception as error:
            raise FailClosed(f"healthchecks API unavailable: {error}") from error
        checks_payload = payload.get("checks", [])
        by_slug = {check.get("slug"): check for check in checks_payload}
        for slug in fixture.healthcheck_slugs:
            if not slug.startswith(fixture.healthcheck_key + "-"):
                raise FailClosed(f"healthcheck slug {slug} is not scoped to fixture project/env")
            existing = by_slug.get(slug)
            if existing is not None and not healthcheck_owned(fixture, existing):
                raise FailClosed(f"healthcheck slug collision with non-test check: {slug}")

    # Host inventory and prerequisites (inspect hosts in parallel, report all failures)
    seen_targets: set[str] = set()
    for host in fixture.hosts:
        if host.ssh in seen_targets:
            raise FailClosed(f"duplicate host in e2e inventory: {host.ssh}")
        seen_targets.add(host.ssh)

    def inspect_and_validate(host: HostSpec) -> dict:
        roles = fixture.roles_of(host)
        role = fixture.role_of(host)
        if deadline is not None:
            info = host_inspect(ssh, host, deadline=deadline)
        else:
            info = host_inspect(ssh, host)
        if host.expected_hostname and info["hostname"] != host.expected_hostname:
            raise FailClosed(
                f"host inventory mismatch: {host.ip} is {info['hostname']!r}, expected {host.expected_hostname!r}"
            )
        if not info.get("hostname"):
            raise FailClosed(f"host {host.ip} reported an empty hostname")
        if 'VERSION_ID="13"' not in info.get("os_release", ""):
            raise FailClosed(f"host {host.ip} is not Debian 13")
        if not info.get("docker_active"):
            raise FailClosed(f"host {host.ip} Docker is not active")
        machine = (info.get("uncloud_machine") or {}).get("name", "")
        if "drill" in roles and "staging" not in roles:
            if info.get("uncloud_socket"):
                raise FailClosed(f"host {host.ip} is configured as drill host but has an active uncloud socket")
            if machine in fixture.all_machine_names:
                raise FailClosed(
                    f"host {host.ip} is configured as drill host but has fixture machine identity {machine!r}"
                )
        elif "staging" in roles:
            match = re.search(r"Version:\s*([0-9]+\.[0-9]+\.[0-9A-Za-z.-]+)", info.get("uncloudd_version", ""))
            if not match or not match.group(1).startswith("0.22."):
                raise FailClosed(f"host {host.ip} uncloudd version is incompatible: {match.group(1) if match else 'unknown'}")
        else:
            if not info.get("uncloud_active") or not info.get("uncloud_socket"):
                raise FailClosed(f"host {host.ip} uncloud daemon/socket is not ready")
            match = re.search(r"Version:\s*([0-9]+\.[0-9]+\.[0-9A-Za-z.-]+)", info.get("uncloudd_version", ""))
            if not match or not match.group(1).startswith("0.22."):
                raise FailClosed(f"host {host.ip} uncloudd version is incompatible: {match.group(1) if match else 'unknown'}")
        return {
            "ip": host.ip,
            "hostname": host.hostname,
            "role": role,
            "roles": list(roles),
            "machine": machine,
        }, info

    inventory = []
    inspections: dict[str, dict] = {}
    errors = []
    for host, result, error in _parallel_host_map(
        fixture.hosts, inspect_and_validate, deadline=deadline, what="identity inspection"
    ):
        if error is not None:
            errors.append(str(error))
        else:
            entry, info = result
            inventory.append(entry)
            inspections[host.ssh] = info
    if errors:
        raise FailClosed("; ".join(errors))
    return {"inventory": inventory, "inspections": inspections}


BENIGN_CLEANUP_PATTERNS = (
    "no such container",
    "no such volume",
    "no such network",
    "cannot find device",
    "unit ",
)
_UNIT_BENIGN = re.compile(r"unit .*(not loaded|not found|does not exist)")


def cleanup_command_error(command: str, returncode: int, stderr: str) -> str | None:
    """Return an error string for an unexpected cleanup command outcome, else None."""
    if returncode == 0:
        return None
    text = (stderr or "").strip()
    lowered = text.lower()
    if any(pattern in lowered for pattern in ("no such container", "no such volume", "no such network", "cannot find device")):
        return None
    if _UNIT_BENIGN.search(lowered):
        return None
    if command.startswith("systemctl") and ("not loaded" in lowered or "not found" in lowered):
        return None
    if command.startswith("docker network") and "not found" in lowered:
        return None
    if command.startswith("rm ") and "no such file or directory" in lowered:
        return None
    return f"{command}: {text or f'exit {returncode}'}"


def parse_cleanup_result(stdout: str) -> dict:
    """Parse and validate cleanup script JSON output; fail closed on errors."""
    text = (stdout or "").strip()
    if not text:
        raise FailClosed("cleanup script returned no output")
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, ValueError) as error:
        raise FailClosed(f"cleanup script returned malformed JSON: {error}") from error
    if not isinstance(payload, dict) or not isinstance(payload.get("ok"), bool) or not isinstance(payload.get("errors"), list):
        raise FailClosed(f"cleanup script returned malformed result: {payload!r}")
    if payload["ok"] is not True or payload["errors"]:
        raise FailClosed("cleanup script reported errors: " + "; ".join(str(item) for item in payload["errors"]))
    return payload


CLEANUP_SCRIPT = r"""
import base64, glob, json, os, re, shlex, subprocess, sys, time

plan = json.loads(base64.b64decode(sys.argv[1]).decode())
errors = []

def is_benign(command, text):
    lowered = (text or "").lower()
    if any(pattern in lowered for pattern in ("no such container", "no such volume", "no such network", "cannot find device")):
        return True
    if re.search(r"unit .*(not loaded|not found|does not exist)", lowered):
        return True
    if command.startswith("systemctl") and ("not loaded" in lowered or "not found" in lowered):
        return True
    if command.startswith("docker network") and "not found" in lowered:
        return True
    if command.startswith("rm ") and "no such file or directory" in lowered:
        return True
    return False

def run(cmd, check=True):
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.returncode != 0 and check:
        text = (result.stderr or result.stdout or "").strip()
        if not is_benign(cmd, text):
            errors.append(f"{cmd}: {text or ('exit %d' % result.returncode)}")
    return result

# Stop/disable and remove test units
for unit in plan.get("units", []):
    name = os.path.basename(unit)
    run(f"systemctl disable --now {shlex.quote(name)}")
    try:
        os.remove(unit)
    except FileNotFoundError:
        pass
    except OSError as error:
        errors.append(f"remove unit {unit}: {error}")
for active in plan.get("active_units", []):
    unit = active.split()[0] if active.split() else ""
    if unit:
        run(f"systemctl stop {shlex.quote(unit)}")
        run(f"systemctl reset-failed {shlex.quote(unit)}")
for unit in plan.get("units", []):
    name = os.path.basename(unit)
    run(f"systemctl reset-failed {shlex.quote(name)}")
run("systemctl daemon-reload")

# Remove test containers and volumes
for cid in plan.get("containers", []):
    run(f"docker rm -fv {shlex.quote(cid)}")
for volume in plan.get("volumes", []):
    inspect = run(f"docker volume inspect -f '{{{{.Mountpoint}}}}' {shlex.quote(volume)}")
    mp = inspect.stdout.strip()
    if mp:
        run(f"rm -rf {shlex.quote(mp)}/.fudge-*")
        volume_dir = os.path.dirname(mp)
        mount_base = os.path.basename(mp)
        if os.path.basename(volume_dir) == volume:
            run(f"rm -rf {shlex.quote(volume_dir)}/.fudge-staging-* {shlex.quote(volume_dir)}/{mount_base}.fudge-safety-*")
    run(f"docker volume rm -f {shlex.quote(volume)}")

# Remove project config dirs and test paths
for path in plan.get("dirs", []):
    run(f"rm -rf {shlex.quote(path)}")
for path in plan.get("paths", []):
    run(f"rm -rf {shlex.quote(path)}")
# Remove fixture SSH keys and authorized_keys entries
for path in plan.get("ssh_files", []):
    candidates = (path,) if path.endswith(".pub") else (path, path + ".pub")
    for candidate in candidates:
        try:
            os.remove(candidate)
        except FileNotFoundError:
            pass
        except OSError as error:
            errors.append(f"remove ssh file {candidate}: {error}")
KEY_TYPE_PREFIXES = ("ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-")

def auth_tokens(line):
    tokens = []
    index = 0
    length = len(line)
    while index < length:
        while index < length and line[index].isspace():
            index += 1
        if index >= length:
            break
        start = index
        quoted = False
        while index < length:
            char = line[index]
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == '"':
                quoted = not quoted
                index += 1
                continue
            if char.isspace() and not quoted:
                break
            index += 1
        tokens.append(line[start:index])
    return tokens

def auth_blob(line):
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    tokens = auth_tokens(stripped)
    for position, token in enumerate(tokens):
        if token.startswith(KEY_TYPE_PREFIXES):
            if position + 1 < len(tokens):
                return tokens[position + 1]
            return None
    return None

auth_path = "/root/.ssh/authorized_keys"
if os.path.exists(auth_path):
    try:
        lines = open(auth_path, encoding="utf-8").read().splitlines()
        blobs = set(plan.get("auth_key_blobs", []))
        kept = []
        for line in lines:
            blob = auth_blob(line)
            if blob is not None and blob in blobs:
                continue
            kept.append(line)
        tmp = auth_path + ".fudge-tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for line in kept:
                f.write(line + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, auth_path)
    except OSError as error:
        errors.append(f"authorized_keys rewrite: {error}")

# Reset uncloud if host is fixture-owned
if plan.get("reset_uncloud"):
    run("systemctl stop uncloud.service")
    run("systemctl stop uncloud.socket")
    for cid in run("docker ps -aq --filter label=uncloud.managed").stdout.split():
        run(f"docker rm -fv {shlex.quote(cid)}")
    run("docker rm -fv uncloud-corrosion")
    run("docker network rm uncloud")
    run("ip link del uncloud")
    run("rm -rf /var/lib/uncloud/*")
    run("rm -f /run/uncloud/api/uncloud.sock")
    if plan.get("stop_uncloud"):
        run("systemctl stop uncloud.socket")
        run("systemctl stop uncloud.service")
        deadline = time.time() + 15
        while time.time() < deadline and os.path.exists("/run/uncloud/api/uncloud.sock"):
            time.sleep(1)
        if os.path.exists("/run/uncloud/api/uncloud.sock"):
            errors.append("uncloud socket still present after stop")
    else:
        run("systemctl start uncloud.socket")
        run("systemctl start uncloud.service")
        deadline = time.time() + 60
        while time.time() < deadline:
            if os.path.exists("/run/uncloud/api/uncloud.sock"):
                break
            time.sleep(1)
        if not os.path.exists("/run/uncloud/api/uncloud.sock"):
            errors.append("uncloud socket did not become ready after reset")
print(json.dumps({"ok": not errors, "errors": errors}))
"""


def cleanup_host(
    ssh: SSH,
    host: HostSpec,
    fixture: Fixture,
    classification: dict,
    *,
    reset_uncloud: bool,
    lock=None,
    deadline: float | None = None,
    auth_key_blobs: set[str] | frozenset[str] | None = None,
) -> bool:
    check_deadline(deadline, f"cleanup of {host.ip}")
    if lock is not None:
        lock.verify()
    if classification.get("ambiguous"):
        raise FailClosed(f"ambiguous residual state on {host.ip}: {classification['ambiguous']}")
    test_owned = classification.get("test_owned", [])
    effective_reset_uncloud = reset_uncloud or "uncloud_empty_identity" in test_owned
    if not test_owned and not effective_reset_uncloud:
        return False
    units, active_units, containers, volumes, dirs, paths, ssh_files = [], [], [], [], [], [], []
    for entry in test_owned:
        kind, _, value = entry.partition(":")
        if kind == "unit":
            units.append(value)
        elif kind == "active_unit":
            active_units.append(value)
        elif kind == "container":
            # resolve container ID by name
            cid = ssh.output(host.ssh, f"docker ps -aq --filter name=^{shlex.quote(value)}$").splitlines()
            containers.extend(cid)
        elif kind == "volume":
            volumes.append(value)
        elif kind == "dir":
            dirs.append(value)
        elif kind == "path":
            paths.append(value)
        elif kind == "scratch":
            paths.append(f"/var/lib/fudge/scratch/{value}")
        elif kind == "ssh_file":
            ssh_files.append(value)
    resolved_auth_key_blobs: set[str] = set(auth_key_blobs or ())
    for key_file in ssh_files:
        if os.path.basename(key_file).endswith("_known_hosts"):
            continue
        pub = key_file if key_file.endswith(".pub") else key_file + ".pub"
        result = ssh.run(host.ssh, f"cat {shlex.quote(pub)}", check=False)
        if getattr(result, "returncode", 0) != 0:
            raise FailClosed(
                f"failed to read fixture SSH public key {pub} on {host.ip}: {getattr(result, 'stderr', '')}"
            )
        for line in (result.stdout or "").splitlines():
            parsed = parse_authorized_key(line.strip())
            if parsed is not None:
                resolved_auth_key_blobs.add(parsed[1])
    plan = {
        "units": units,
        "active_units": active_units,
        "containers": containers,
        "volumes": volumes,
        "dirs": dirs,
        "paths": paths,
        "ssh_files": ssh_files,
        "auth_key_blobs": sorted(resolved_auth_key_blobs),
        "reset_uncloud": effective_reset_uncloud,
        "stop_uncloud": "drill" in fixture.roles_of(host),
    }
    encoded = base64.b64encode(json.dumps(plan).encode()).decode()
    timeout = bounded_timeout(300, deadline, f"cleanup of {host.ip}") if deadline is not None else 300
    if lock is not None:
        lock.verify()
    result = ssh.run(host.ssh, f"python3 -c {shlex.quote(CLEANUP_SCRIPT)} {shlex.quote(encoded)}", timeout=timeout)
    check_deadline(deadline, f"cleanup of {host.ip}")
    if getattr(result, "returncode", 0) != 0:
        raise HarnessError(
            f"cleanup command failed on {host.ip}: {getattr(result, 'stderr', '')}"
        )
    parse_cleanup_result(result.stdout)
    return True


def verify_baseline(
    ssh: SSH,
    host: HostSpec,
    fixture: Fixture,
    *,
    deadline: float | None = None,
    info: dict | None = None,
    fixture_pub_key_blobs: set[str] | frozenset[str] | None = None,
    expected_hostname: str | None = None,
) -> dict:
    check_deadline(deadline, f"baseline verification of {host.ip}")
    if info is None:
        if deadline is not None:
            info = host_inspect(ssh, host, deadline=deadline)
        else:
            info = host_inspect(ssh, host)
    classification = classify_inspect(fixture, host, info, fixture_pub_key_blobs=fixture_pub_key_blobs)
    roles = fixture.roles_of(host)
    role = fixture.role_of(host)
    problems = []
    if classification["test_owned"]:
        problems.append(f"residual test-owned state: {classification['test_owned']}")
    if classification["ambiguous"]:
        problems.append(f"ambiguous residual state: {classification['ambiguous']}")
    wanted_hostname = expected_hostname or host.expected_hostname
    if wanted_hostname and info.get("hostname") != wanted_hostname:
        problems.append(
            f"hostname mismatch: got {info.get('hostname')!r}, expected {wanted_hostname!r}"
        )
    if not info.get("hostname"):
        problems.append("hostname is empty")
    if 'VERSION_ID="13"' not in info.get("os_release", ""):
        problems.append("host is not Debian 13")
    if not info.get("docker_active"):
        problems.append("docker is not active")
    binaries = info.get("binaries") or {}
    for binary in ("/usr/local/bin/fudge", "/usr/local/bin/restic"):
        if not binaries.get(binary):
            problems.append(f"required binary missing: {binary}")
    machine_name = (info.get("uncloud_machine") or {}).get("name", "")
    if "drill" in roles and info.get("uncloud_machine_file") and not machine_name:
        problems.append("drill host has an empty uncloud machine identity file")
    if "drill" in roles and "staging" not in roles:
        if info.get("uncloud_socket"):
            problems.append("drill host has an active uncloud socket")
        if machine_name and not machine_name.startswith("unrelated-"):
            problems.append(f"drill host has uncloud machine identity {machine_name!r}")
    elif "staging" in roles:
        match = re.search(r"Version:\s*([0-9]+\.[0-9]+\.[0-9A-Za-z.-]+)", info.get("uncloudd_version", ""))
        if not match or not match.group(1).startswith("0.22."):
            problems.append(
                f"uncloudd version is incompatible: {match.group(1) if match else 'unknown'}"
            )
        if "drill" in roles:
            if machine_name:
                problems.append(f"shared drill/staging host has uncloud machine identity {machine_name!r}")
        elif machine_name and not machine_name.startswith("unrelated-"):
            problems.append(f"uncloud machine is still initialized as {machine_name!r}")
    else:
        if not info.get("uncloud_active") or not info.get("uncloud_socket"):
            problems.append("uncloud daemon/socket is not ready")
        match = re.search(r"Version:\s*([0-9]+\.[0-9]+\.[0-9A-Za-z.-]+)", info.get("uncloudd_version", ""))
        if not match or not match.group(1).startswith("0.22."):
            problems.append(
                f"uncloudd version is incompatible: {match.group(1) if match else 'unknown'}"
            )
        if machine_name and not machine_name.startswith("unrelated-"):
            problems.append(f"uncloud machine is still initialized as {machine_name!r}")
    if problems:
        raise FailClosed(f"clean baseline failed on {host.ip}: " + "; ".join(problems))
    check_deadline(deadline, f"baseline verification of {host.ip}")
    return {
        "host": host.ip,
        "hostname": info["hostname"],
        "role": role,
        "roles": list(roles),
        "binaries": binaries,
        "classification": classification,
    }


def verify_clean_hosts(
    ssh: SSH,
    fixture: Fixture,
    hosts: list[HostSpec] | tuple[HostSpec, ...] | None = None,
    *,
    lock=None,
    deadline: float | None = None,
) -> list[dict]:
    """Verify newly provisioned/recover target hosts are clean before use (TST-019)."""
    check_deadline(deadline, "new host baseline verification")
    if lock is not None:
        lock.verify()
    targets = tuple(hosts) if hosts is not None else fixture.hosts

    infos: dict[str, dict] = {}
    inspection_errors: list[str] = []
    for host, info, error in _parallel_host_map(
        targets,
        lambda item: host_inspect(ssh, item, deadline=deadline) if deadline is not None else host_inspect(ssh, item),
        lock=lock, deadline=deadline, what="new host inspection",
    ):
        if error is not None:
            inspection_errors.append(f"inspection failed on {host.ip}: {error}")
        else:
            infos[host.ssh] = info
    if inspection_errors:
        raise FailClosed("; ".join(inspection_errors))
    fixture_pub_blobs = fixture_ssh_pub_key_blobs(fixture, infos)

    def check(host: HostSpec) -> dict:
        if deadline is not None:
            return verify_baseline(
                ssh, host, fixture, deadline=deadline, info=infos[host.ssh],
                fixture_pub_key_blobs=fixture_pub_blobs, expected_hostname=host.expected_hostname,
            )
        return verify_baseline(
            ssh, host, fixture, info=infos[host.ssh],
            fixture_pub_key_blobs=fixture_pub_blobs, expected_hostname=host.expected_hostname,
        )

    results: list[dict] = []
    failures: list[str] = []
    for host, result, error in _parallel_host_map(
        targets, check, lock=lock, deadline=deadline, what="new host baseline verification"
    ):
        if error is not None:
            message = str(error)
            if host.ip not in message:
                message = f"{host.ip}: {message}"
            failures.append(message)
        else:
            results.append(result)
    if failures:
        raise FailClosed("; ".join(failures))
    return results


def cleanup_all_hosts(
    ssh: SSH,
    fixture: Fixture,
    lock=None,
    *,
    deadline: float | None = None,
    initial_inspections: dict[str, dict] | None = None,
) -> dict:
    check_deadline(deadline, "cleanup pass")
    if lock is not None:
        lock.verify()

    def inspect_one(host: HostSpec) -> dict:
        if initial_inspections and host.ssh in initial_inspections:
            return initial_inspections[host.ssh]
        if deadline is not None:
            return host_inspect(ssh, host, deadline=deadline)
        return host_inspect(ssh, host)

    infos: dict[str, dict] = {}
    inspection_errors: list[str] = []
    for host, info, error in _parallel_host_map(
        fixture.hosts, inspect_one, lock=lock, deadline=deadline, what="inspection"
    ):
        if error is not None:
            inspection_errors.append(f"inspection failed on {host.ip}: {error}")
        else:
            infos[host.ssh] = info
    # Strict barrier: classify every inspected host before any mutation.
    inspections = [(host, infos[host.ssh]) for host in fixture.hosts if host.ssh in infos]
    fixture_pub_blobs = fixture_ssh_pub_key_blobs(fixture, infos)
    classified = [
        (host, info, classify_inspect(fixture, host, info, fixture_pub_key_blobs=fixture_pub_blobs))
        for host, info in inspections
    ]
    ambiguous = [
        f"{host.ip}: {classification['ambiguous']}"
        for host, _info, classification in classified
        if classification["ambiguous"]
    ]
    if inspection_errors or ambiguous:
        parts = []
        if inspection_errors:
            parts.extend(inspection_errors)
        if ambiguous:
            parts.append("ambiguous residual state on " + "; ".join(ambiguous))
        raise FailClosed("; ".join(parts))

    def cleanup_one(host: HostSpec) -> bool:
        info = infos[host.ssh]
        classification = next(item[2] for item in classified if item[0] is host)
        machine_name = (info.get("uncloud_machine") or {}).get("name", "")
        reset_uncloud = machine_name in fixture.all_machine_names
        if deadline is not None:
            return cleanup_host(
                ssh, host, fixture, classification,
                reset_uncloud=reset_uncloud, lock=lock, deadline=deadline,
                auth_key_blobs=fixture_pub_blobs,
            )
        return cleanup_host(
            ssh, host, fixture, classification,
            reset_uncloud=reset_uncloud, lock=lock,
            auth_key_blobs=fixture_pub_blobs,
        )

    report: dict[str, dict] = {}
    changed_hosts: set[str] = set()
    cleanup_failed_hosts: set[str] = set()
    errors: list[str] = []
    changed = False
    for host, did_change, error in _parallel_host_map(
        [host for host, _info, _cls in classified],
        cleanup_one, lock=lock, deadline=deadline, what="cleanup",
    ):
        classification = next(item[2] for item in classified if item[0] is host)
        if error is not None:
            cleanup_failed_hosts.add(host.ssh)
            errors.append(f"cleanup failed on {host.ip}: {error}")
            report[host.ip] = {
                "cleaned": classification["test_owned"],
                "preserved": classification["preserved"],
                "error": str(error),
            }
            continue
        changed = changed or bool(did_change)
        if did_change:
            changed_hosts.add(host.ssh)
        report[host.ip] = {"cleaned": classification["test_owned"], "preserved": classification["preserved"]}

    # Strict barrier: baseline verification after all cleanup attempts.
    def baseline_one(host: HostSpec) -> dict:
        reuse = host.ssh not in changed_hosts and host.ssh not in cleanup_failed_hosts
        info = infos[host.ssh] if reuse else None
        if deadline is not None:
            return verify_baseline(
                ssh, host, fixture, deadline=deadline, info=info,
                fixture_pub_key_blobs=fixture_pub_blobs,
                expected_hostname=host.expected_hostname,
            )
        return verify_baseline(
            ssh, host, fixture, info=info,
            fixture_pub_key_blobs=fixture_pub_blobs,
            expected_hostname=host.expected_hostname,
        )

    baselines: list[dict] = []
    for host, baseline, error in _parallel_host_map(
        fixture.hosts, baseline_one, lock=lock, deadline=deadline, what="baseline verification"
    ):
        if error is not None:
            errors.append(f"baseline failed on {host.ip}: {error}")
        else:
            baselines.append(baseline)
    if errors:
        raise FailClosed("; ".join(errors))
    return {"changed": changed, "hosts": report, "baseline": baselines}


def ensure_uncloud_stopped(
    ssh: SSH,
    host: HostSpec,
    *,
    lock=None,
    deadline: float | None = None,
    timeout: int = 60,
) -> None:
    """Stop Uncloud on a shared drill/staging host before production sync."""
    check_deadline(deadline, f"uncloud shutdown on {host.ip}")
    if lock is not None:
        lock.verify()
    effective_timeout = (
        bounded_timeout(timeout, deadline, f"uncloud shutdown on {host.ip}")
        if deadline is not None else timeout
    )
    script = (
        "systemctl stop uncloud.service uncloud.socket || true; "
        "rm -f /run/uncloud/api/uncloud.sock; "
        "for _ in $(seq 1 30); do "
        "test ! -S /run/uncloud/api/uncloud.sock && exit 0; sleep 1; done; "
        "echo 'uncloud socket is still present' >&2; exit 1"
    )
    try:
        ssh.run(host.ssh, script, timeout=effective_timeout, check=True)
    except HarnessError as error:
        raise HarnessError(f"failed to stop uncloud on {host.ip}: {error}") from error
    check_deadline(deadline, f"uncloud shutdown on {host.ip}")
    if lock is not None:
        lock.verify()


def ensure_uncloud_ready(
    ssh: SSH,
    host: HostSpec,
    *,
    lock=None,
    deadline: float | None = None,
    timeout: int = 90,
) -> None:
    """Start Uncloud on a shared drill/staging host before live-drill setup."""
    check_deadline(deadline, f"uncloud startup on {host.ip}")
    if lock is not None:
        lock.verify()
    effective_timeout = (
        bounded_timeout(timeout, deadline, f"uncloud startup on {host.ip}")
        if deadline is not None else timeout
    )
    script = (
        "systemctl start uncloud.socket uncloud.service && "
        "for _ in $(seq 1 60); do "
        "test -S /run/uncloud/api/uncloud.sock && exit 0; sleep 1; done; "
        "echo 'uncloud socket did not become ready' >&2; exit 1"
    )
    try:
        ssh.run(host.ssh, script, timeout=effective_timeout, check=True)
    except HarnessError as error:
        raise HarnessError(f"failed to start uncloud on {host.ip}: {error}") from error
    check_deadline(deadline, f"uncloud startup on {host.ip}")
    if lock is not None:
        lock.verify()


def init_cluster(
    mat: Materialized,
    context: str,
    config_path: Path,
    machines: list[tuple[HostSpec, str]],
    *,
    fresh: bool = True,
    lock=None,
    deadline: float | None = None,
) -> None:
    check_deadline(deadline, f"cluster {context} initialization")
    if fresh:
        config_path.unlink(missing_ok=True)
    key = str(resolve_ssh_key(mat.fixture.workdir))
    env = mat.base_env()
    env["UNCLOUD_CONFIG"] = str(config_path)
    first_host, first_machine = machines[0]
    if lock is not None:
        lock.verify()
    run(
        [
            str(mat.bin_dir / "uc"), "--uncloud-config", str(config_path),
            "machine", "init", first_host.ssh, "-c", context, "-n", first_machine,
            "-y", "--no-caddy", "--no-dns", "--no-install", "-i", key,
        ],
        env=env,
        cwd=mat.repo_dir,
        timeout=600,
        deadline=deadline,
    )
    for host, machine in machines[1:]:
        check_deadline(deadline, f"cluster {context} machine add {host.ip}")
        if lock is not None:
            lock.verify()
        run(
            [
                str(mat.bin_dir / "uc"), "--uncloud-config", str(config_path),
                "-c", context, "machine", "add", host.ssh, "-n", machine,
                "-y", "--no-caddy", "--no-install", "-i", key,
            ],
            env=env,
            cwd=mat.repo_dir,
            timeout=600,
            deadline=deadline,
        )
    limit = time.monotonic() + 240
    if deadline is not None:
        limit = min(limit, deadline)
    while time.monotonic() < limit:
        check_deadline(deadline, f"cluster {context} readiness wait")
        listing = run(
            [str(mat.bin_dir / "uc"), "--uncloud-config", str(config_path), "-c", context, "machine", "ls", "-o", "json"],
            env=env, cwd=mat.repo_dir, timeout=60, check=False, deadline=deadline,
        )
        if listing.returncode == 0:
            try:
                entries = json.loads(listing.stdout)
                up = [entry for entry in entries if str(entry.get("State", "")).lower() == "up"]
                if len(up) >= len(machines):
                    return
            except Exception:
                pass
        sleep_for = min(3.0, max(0.0, limit - time.monotonic()))
        if sleep_for > 0:
            time.sleep(sleep_for)
    if deadline is not None and time.monotonic() >= deadline:
        raise HarnessError(f"e2e hard deadline exceeded waiting for cluster {context} machines")
    raise HarnessError(f"cluster {context} did not report {len(machines)} Up machines")


def deploy(
    mat: Materialized,
    env_name: str,
    *,
    services: list[str] | None = None,
    lock=None,
    deadline: float | None = None,
) -> None:
    check_deadline(deadline, f"deploy {env_name}")
    if lock is not None:
        lock.verify()
    config_path = mat.uncloud_config_for(env_name)
    context = mat.fixture.prod_context if env_name == mat.fixture.env_production else mat.fixture.staging_context
    args = [
        str(mat.bin_dir / "uc"), "--uncloud-config", str(config_path), "-c", context,
        "deploy", "-y", "-f", "compose.yaml", "-f", f"compose.{env_name}.yaml",
    ]
    if services:
        args.extend(services)
    run(args, cwd=mat.repo_dir, env=mat.base_env(), timeout=900, deadline=deadline)


def service_containers(ssh: SSH, host: HostSpec, service: str, *, running_only: bool = False) -> list[str]:
    flag = " --filter status=running" if running_only else ""
    result = ssh.run(
        host.ssh,
        f"docker ps -aq --filter label=uncloud.service.name={shlex.quote(service)}{flag}",
        check=True,
    )
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def wait_service_running(
    ssh: SSH, host: HostSpec, service: str, timeout: int = 300, *, deadline: float | None = None
) -> None:
    limit = time.monotonic() + timeout
    if deadline is not None:
        limit = min(limit, deadline)
    while time.monotonic() < limit:
        check_deadline(deadline, f"wait for service {service} on {host.ip}")
        if service_containers(ssh, host, service, running_only=True):
            return
        sleep_for = min(2.0, max(0.0, limit - time.monotonic()))
        if sleep_for > 0:
            time.sleep(sleep_for)
    if deadline is not None and time.monotonic() >= deadline:
        raise HarnessError(f"e2e hard deadline exceeded waiting for service {service} on {host.ip}")
    raise HarnessError(f"service {service} did not become running on {host.ip}")


def service_is_running(ssh: SSH, host: HostSpec, service: str) -> bool:
    return bool(service_containers(ssh, host, service, running_only=True))


def ensure_app_path(
    ssh: SSH, host: HostSpec, fixture: Fixture, *, lock=None, deadline: float | None = None
) -> None:
    profile = fixture.profile
    if not profile.has_path:
        return
    check_deadline(deadline, f"ensure app path on {host.ip}")
    if lock is not None:
        lock.verify()
    timeout = bounded_timeout(120, deadline, f"ensure app path on {host.ip}") if deadline is not None else 120
    ssh.run(
        host.ssh,
        f"install -d -o {profile.path_uid} -g {profile.path_gid} -m 0770 {shlex.quote(profile.path)}",
        timeout=timeout,
    )



