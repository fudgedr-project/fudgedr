"""End-to-end live suite orchestration for one matrix IaC profile."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import secrets
import shlex
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from harness import hosts as hosts_mod
from harness.build import Artifacts
from harness.gateway import Gateway
from harness.lock import (
    OwnershipLock,
    OwnershipLost,
    cleanup_per_run_lock_namespace,
    lock_keys_for_fixture,
)
from harness.materialize import Materialized, materialize
from harness.matrix import NEXTCLOUD, AppProfile
from harness.session import Fixture, acquire_host_group_lock, new_fixture, release_host_group_lock, scoped_unit_base
from harness.s3 import S3Client, S3ProtocolError, parse_list_objects_v2
from harness.snapshot import assert_production_untouched, production_snapshot
from harness.ssh import (
    FailClosed,
    HarnessError,
    SSH,
    bounded_timeout,
    check_deadline,
    resolve_ssh_key,
    run,
)

_ARTIFACTS_CLASS = Artifacts


def _budget_seconds(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as error:
        raise HarnessError(f"{name} must be an integer number of seconds") from error
    if value <= 0:
        raise HarnessError(f"{name} must be positive")
    return value


HARD_BUDGET_SECONDS = _budget_seconds("FUDGE_E2E_HARD_BUDGET_SECONDS", 15 * 60 - 5)
PHASE_BUDGET_SECONDS = _budget_seconds("FUDGE_E2E_PHASE_BUDGET_SECONDS", 14 * 60 + 10)
# Tier 3 budgets are distinct: one live profile/suite invocation is bounded at 15m;
# a live command covering all three profiles is bounded at 45m; outer proofs have
# their own 10m command budget so CI steps never conflate the two.
LIVE_PROFILE_BUDGET_SECONDS = _budget_seconds("FUDGE_E2E_LIVE_PROFILE_BUDGET_SECONDS", 15 * 60)
LIVE_COMMAND_BUDGET_SECONDS = _budget_seconds("FUDGE_E2E_LIVE_COMMAND_BUDGET_SECONDS", 45 * 60)
OUTER_COMMAND_BUDGET_SECONDS = _budget_seconds("FUDGE_E2E_OUTER_BUDGET_SECONDS", 10 * 60)
DEFAULT_REPORT_DIR = "/tmp/fudge-e2e-reports"
PHASES = (
    ("pre_pull_images", "pre_pull_images"),
    ("init_prod", "init_prod"),
    ("deploy_exercise_prod", "deploy_and_exercise_prod"),
    ("backup", "backup_flows"),
    ("lease_failure", "lease_and_failure_flows"),
    ("offline_drill", "offline_drill_flows"),
    ("live_drill", "live_drill_flows"),
    ("recover_new_hosts", "recover_new_hosts_flow"),
    ("prune", "prune_flows"),
    ("status", "status_check"),
    ("doctor", "doctor_check"),
)

LIVE_TEST_PHASE_REQUIREMENTS = {
    "test_app_bootstrap_exercise_and_verify": "backup",
    "test_backup_verify_and_list": "backup",
    "test_failed_runs_never_selected_and_lease_fencing": "lease_failure",
    "test_offline_drill_and_cleanup": "offline_drill",
    "test_live_drill_isolation_and_restore": "live_drill",
    "test_recover_new_hosts_two_phase": "recover_new_hosts",
    "test_no_fallback_for_failed_run": "lease_failure",
    "test_prune_and_cleanup": "prune",
    "test_status_doctor_and_cleanup": "doctor",
}
TESTS_REQUIRING_TEARDOWN = frozenset({"test_status_doctor_and_cleanup"})


def phase_names() -> tuple[str, ...]:
    return tuple(name for name, _attribute in PHASES)


def parse_phase_names(raw, *, source: str = "phase") -> set[str]:
    if isinstance(raw, str):
        parts = [part.strip() for part in raw.split(",") if part.strip()]
    else:
        parts = []
        for value in raw or ():
            parts.extend(part.strip() for part in str(value).split(",") if part.strip())
    known = set(phase_names()) | {"setup"}
    unknown = [name for name in parts if name not in known]
    if unknown:
        raise HarnessError(f"unknown {source} entries: {', '.join(unknown)}")
    return set(parts)


def phase_prefix(phase: str) -> set[str]:
    names = phase_names()
    if phase == "setup":
        return {"setup"}
    if phase not in names:
        raise HarnessError(f"unknown phase {phase!r}; want setup or one of {', '.join(names)}")
    return set(names[: names.index(phase) + 1])


def required_phases_for(phases) -> set[str]:
    if isinstance(phases, str):
        phases = parse_phase_names(phases)
    selected: set[str] = set()
    for phase in phases:
        selected |= phase_prefix(phase)
    return selected


def base_test_name(item) -> str:
    if isinstance(item, str):
        tail = item.split("::")[-1]
        return tail.split("[", 1)[0]
    original = getattr(item, "originalname", None)
    if original:
        return str(original)
    return str(getattr(item, "name", "")).split("[", 1)[0]


def stop_after_selected_phases(env=None) -> set[str] | None:
    env = os.environ if env is None else env
    stop_after = env.get("FUDGE_E2E_STOP_AFTER", "").strip()
    if not stop_after or env.get("CI"):
        return None
    names = list(phase_names())
    if stop_after == "setup":
        return {"setup"}
    if stop_after not in names:
        raise HarnessError(
            f"unknown FUDGE_E2E_STOP_AFTER phase {stop_after!r}; want setup or one of {', '.join(names)}"
        )
    allowed = set(names[: names.index(stop_after) + 1])
    existing = env.get("FUDGE_E2E_PHASES", "").strip()
    if existing:
        allowed &= parse_phase_names(existing, source="FUDGE_E2E_PHASES")
    if not allowed:
        return {"setup"}
    return allowed


def env_selected_phases(env=None) -> set[str] | None:
    env = os.environ if env is None else env
    stop_after = stop_after_selected_phases(env)
    if stop_after is not None:
        return stop_after
    raw = env.get("FUDGE_E2E_PHASES", "").strip()
    if not raw:
        return None
    return parse_phase_names(raw, source="FUDGE_E2E_PHASES")


def required_phases_for_tests(test_names) -> set[str] | None:
    names = [base_test_name(name) for name in test_names]
    if not names:
        return None
    required: set[str] = set()
    for name in names:
        phase = LIVE_TEST_PHASE_REQUIREMENTS.get(name)
        if phase is None:
            return set(phase_names())
        required |= phase_prefix(phase)
    return required


def resolve_selected_phases(*, cli_phases=None, test_names=(), env=None) -> set[str] | None:
    all_names = set(phase_names())
    selected: set[str] | None = None
    explicit = False
    env_selected = env_selected_phases(env)
    if env_selected is not None:
        selected = set(env_selected)
        explicit = True
    if cli_phases:
        cli_selected = required_phases_for(cli_phases)
        selected = cli_selected if selected is None else selected & cli_selected
        explicit = True
    required = required_phases_for_tests(test_names)
    if required is not None:
        selected = required if selected is None else selected & required
    if selected is None:
        return None
    if not selected:
        selected = {"setup"}
    if not explicit and selected == all_names:
        return None
    return selected


def enforce_budget(label: str, elapsed_seconds: float, budget_seconds: float) -> None:
    if elapsed_seconds > budget_seconds:
        raise HarnessError(
            f"{label} exceeded budget: {elapsed_seconds:.1f}s > {budget_seconds}s"
        )


def parse_rfc3339_timestamp(value: str, label: str) -> tuple[int, int]:
    """Parse RFC3339Nano into (UTC epoch seconds, nanoseconds) without losing precision."""
    text = (value or "").strip()
    match = re.match(
        r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$",
        text,
    )
    if not match:
        raise HarnessError(f"{label} is not RFC3339: {value!r}")
    base, fraction, zone = match.groups()
    offset = "+00:00" if zone == "Z" else zone
    try:
        parsed = datetime.fromisoformat(base + offset)
    except ValueError as error:
        raise HarnessError(f"{label} is not RFC3339: {value!r}: {error}") from error
    if parsed.tzinfo is None:
        raise HarnessError(f"{label} is missing timezone: {value!r}")
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    seconds = int((parsed.astimezone(timezone.utc) - epoch).total_seconds())
    nanos = int(((fraction or "") + "0" * 9)[:9])
    return seconds, nanos


def assert_app_started_after_verification(started_at: str, verification_completed_at: str) -> None:
    # Docker StartedAt and RestoreResult.VerificationCompletedAt are recorded on the
    # same target host clock, so compare directly with no cross-host tolerance.
    started = parse_rfc3339_timestamp(started_at, "app container StartedAt")
    verified = parse_rfc3339_timestamp(
        verification_completed_at, "restore VerificationCompletedAt"
    )
    if started < verified:
        raise HarnessError(
            f"app container StartedAt {started_at} precedes restore "
            f"VerificationCompletedAt {verification_completed_at}"
        )


def _s3_client(mat: Materialized, *, live: bool = False) -> S3Client:
    gateway = mat.gateway
    creds = gateway.creds
    access_key = creds.live_access_key if live else creds.prod_access_key
    secret_key = creds.live_secret_key if live else creds.prod_secret_key
    cache = getattr(mat, "_s3_clients", None)
    if cache is None:
        cache = {}
        try:
            setattr(mat, "_s3_clients", cache)
        except Exception:
            pass
    key = (gateway.endpoint, mat.fixture.logical_bucket, access_key, secret_key)
    client = cache.get(key)
    if client is None:
        client = S3Client(gateway.endpoint, mat.fixture.logical_bucket, access_key, secret_key)
        cache[key] = client
    return client


def close_s3_clients(mat: Materialized) -> None:
    cache = getattr(mat, "_s3_clients", None)
    if not isinstance(cache, dict):
        return
    for client in list(cache.values()):
        try:
            client.close()
        except Exception:
            pass
    cache.clear()


def _s3_deadline(mat: Materialized, deadline: float | None) -> float | None:
    return deadline if deadline is not None else getattr(mat, "deadline", None)


def s3_get(mat: Materialized, key: str, *, deadline: float | None = None) -> bytes | None:
    response = _s3_client(mat).get_object(key, deadline=_s3_deadline(mat, deadline))
    if not response.ok:
        if response.not_found:
            return None
        raise FailClosed(f"s3 get-object failed for {key}: {response.text}")
    return response.body


def s3_put(mat: Materialized, key: str, data: bytes, *, deadline: float | None = None) -> None:
    response = _s3_client(mat).put_object(key, data, deadline=_s3_deadline(mat, deadline))
    if not response.ok:
        raise FailClosed(f"s3 put-object failed for {key}: {response.text}")


def s3_delete(mat: Materialized, key: str, *, deadline: float | None = None) -> None:
    response = _s3_client(mat).delete_object(key, deadline=_s3_deadline(mat, deadline))
    if response.ok or response.not_found:
        return
    raise FailClosed(f"s3 delete-object failed for {key}: {response.text}")


def s3_lease_active(mat: Materialized, key: str, *, deadline: float | None = None) -> bool:
    body = s3_get(mat, key, deadline=deadline)
    if body is None:
        return False
    try:
        payload = json.loads(body)
    except (TypeError, ValueError):
        return True
    return not bool(payload.get("released"))


def s3_exists(mat: Materialized, key: str, *, deadline: float | None = None) -> bool:
    response = _s3_client(mat).head_object(key, deadline=_s3_deadline(mat, deadline))
    if response.ok:
        return True
    if response.not_found:
        return False
    raise FailClosed(f"s3 head-object failed for {key}: {response.text}")


def s3_list_objects(
    mat: Materialized, prefix: str, *, deadline: float | None = None
) -> dict[str, dict]:
    client = _s3_client(mat)
    effective = _s3_deadline(mat, deadline)
    objects: dict[str, dict] = {}
    token: str | None = None
    while True:
        response = client.list_objects_v2(prefix, continuation_token=token, deadline=effective)
        if not response.ok:
            raise FailClosed(f"s3 list-objects-v2 failed for {prefix}: {response.text}")
        try:
            page = parse_list_objects_v2(response)
        except S3ProtocolError as error:
            raise FailClosed(f"s3 list-objects-v2 returned malformed XML for {prefix}: {error}") from error
        for item in page["contents"]:
            objects[item["key"]] = {"etag": item["etag"], "size": item["size"]}
        if not page["is_truncated"]:
            return objects
        token = page["next_continuation_token"]
        if not isinstance(token, str) or not token:
            raise FailClosed(f"s3 list-objects-v2 truncated without continuation token for {prefix}")
        if len(objects) > 100000:
            raise FailClosed(f"s3 list-objects-v2 exceeded object bound for {prefix}")


def s3_list(mat: Materialized, prefix: str, *, deadline: float | None = None) -> list[str]:
    return sorted(s3_list_objects(mat, prefix, deadline=deadline))


def _json_payload(text: str) -> dict:
    try:
        value = json.loads(text)
    except Exception:
        return {}
    return value if isinstance(value, dict) else {}


def _last_json_payload(text: str, required_data_keys: tuple[str, ...] = ()) -> dict:
    def valid(value) -> bool:
        if not isinstance(value, dict) or "ok" not in value:
            return False
        data = value.get("data")
        if required_data_keys:
            if not isinstance(data, dict) or not all(key in data for key in required_data_keys):
                return False
        return True

    try:
        whole = json.loads(text)
    except Exception:
        whole = None
    if valid(whole):
        return whole
    decoder = json.JSONDecoder()
    index = len(text)
    while True:
        index = text.rfind("{", 0, index)
        if index < 0:
            break
        try:
            value, _end = decoder.raw_decode(text, index)
        except Exception:
            continue
        if valid(value):
            return value
    raise HarnessError(f"no JSON result found in script output: {text[-2000:]!r}")


def delete_test_healthchecks(
    fixture: Fixture, *, only_test_owned: bool = True, lock=None, deadline: float | None = None
) -> None:
    api_key = fixture.session.get("healthchecks_api_key")
    if not api_key:
        return
    request_timeout = 30
    if deadline is not None:
        check_deadline(deadline, "healthchecks cleanup")
        request_timeout = bounded_timeout(30, deadline, "healthchecks cleanup")
    try:
        payload = json.loads(
            hosts_mod.healthchecks_request(
                "https://healthchecks.io/api/v3/checks/", api_key, timeout=request_timeout
            ).decode()
        )
    except Exception as error:
        raise FailClosed(f"healthchecks API unavailable: {error}") from error
    checks = payload.get("checks", [])
    stale_prefix = fixture.healthcheck_stale_tag_prefix
    current_slugs = set(fixture.healthcheck_slugs)
    for check in checks:
        slug = check.get("slug")
        tags = hosts_mod._healthcheck_tags(check)
        current_owned = hosts_mod.healthcheck_owned(fixture, check)
        stale_same_group = any(tag.startswith(stale_prefix) for tag in tags)
        if slug in current_slugs:
            if only_test_owned and not current_owned and not stale_same_group:
                raise FailClosed(f"refusing to delete non-test check with colliding slug {slug}")
        elif not stale_same_group:
            continue
        if lock is not None:
            lock.verify()
        if deadline is not None:
            check_deadline(deadline, "healthchecks cleanup")
            request_timeout = bounded_timeout(30, deadline, "healthchecks cleanup")
        try:
            hosts_mod.healthchecks_request(
                f"https://healthchecks.io/api/v3/checks/{check['uuid']}", api_key,
                method="DELETE", timeout=request_timeout,
            )
        except Exception as error:
            raise FailClosed(f"healthchecks delete failed: {error}") from error


def detect_host_arches(ssh: SSH, fixture: Fixture, *, deadline: float | None = None) -> tuple[str, ...]:
    def arch_for(host):
        check_deadline(deadline, f"architecture detection on {host.ip}")
        timeout = bounded_timeout(60, deadline, f"architecture detection on {host.ip}") if deadline is not None else 60
        result = ssh.run(host.ssh, "uname -m", timeout=timeout, check=True)
        raw = result.stdout.strip().lower()
        if raw in ("x86_64", "amd64"):
            return "amd64"
        if raw in ("aarch64", "arm64"):
            return "arm64"
        raise HarnessError(f"unsupported host architecture {raw!r} on {host.ip}")

    arches: set[str] = set()
    errors: list[str] = []
    hosts = list(fixture.hosts)
    if len(hosts) <= 1:
        for host in hosts:
            try:
                arches.add(arch_for(host))
            except Exception as error:
                errors.append(f"{host.ip}: {error}")
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(hosts))) as pool:
            futures = {pool.submit(arch_for, host): host for host in hosts}
            for future in concurrent.futures.as_completed(futures):
                host = futures[future]
                try:
                    arches.add(future.result())
                except Exception as error:
                    errors.append(f"{host.ip}: {error}")
    if errors:
        raise FailClosed("architecture detection failed: " + "; ".join(errors))
    if not arches:
        return ("amd64", "arm64")
    return tuple(sorted(arches))


def assert_no_drill_leftovers(
    ssh: SSH, host: hosts_mod.HostSpec, *, deadline: float | None = None
) -> None:
    checks = (
        ("drill containers", "docker ps -aq --filter label=fudge.drill"),
        ("drill volumes", "docker volume ls -q --filter label=fudge.drill"),
        ("scratch dirs", "if [ -d /var/lib/fudge/scratch ]; then ls -A /var/lib/fudge/scratch; fi"),
    )
    for label, command in checks:
        timeout = bounded_timeout(120, deadline, f"{label} check on {host.ip}") if deadline else 120
        result = ssh.run(host.ssh, command, timeout=timeout, check=False)
        if result.returncode != 0:
            raise HarnessError(
                f"{label} check failed on {host.ip} (exit {result.returncode}): {result.stderr.strip()}"
            )
        if result.stdout.strip():
            raise HarnessError(f"{label} left on {host.ip}: {result.stdout.strip()}")


def assert_live_credential_scope(
    mat: Materialized, fixture: Fixture, *, deadline: float | None = None
) -> dict:
    prefix = fixture.production_prefix + "/"
    live_prefix = prefix + "live/" + fixture.env_staging + "/"
    client = _s3_client(mat, live=True)
    effective = _s3_deadline(mat, deadline)
    for allowed_prefix in (prefix + "runs/", prefix + "drills/", prefix + "restic/", live_prefix):
        response = client.list_objects_v2(allowed_prefix, deadline=effective)
        if not response.ok:
            raise FailClosed(
                f"live credentials cannot list {allowed_prefix}: {response.text}"
            )
    denied = (
        prefix + "state/e2e-live-probe.json",
        prefix + "runs/e2e-live-probe.json",
        prefix + "drills/live/e2e-live-probe.json",
        prefix + "restic/e2e-live-probe.json",
        prefix + "locks/e2e-live-probe.json",
    )
    for key in denied:
        response = client.put_object(key, b"{}", deadline=effective)
        if response.ok:
            raise FailClosed(f"live credentials wrote forbidden production key {key}")
        text = response.text
        if "AccessDenied" not in text and "403" not in text:
            raise FailClosed(f"live credential denial for {key} was not AccessDenied: {text}")
    live_probe_key = live_prefix + "state/e2e-live-probe.json"
    put = client.put_object(live_probe_key, b"{}", deadline=effective)
    if not put.ok:
        raise FailClosed(f"live credentials cannot write live namespace: {put.text}")
    delete = client.delete_object(live_probe_key, deadline=effective)
    if not delete.ok:
        raise FailClosed(
            f"live credentials cannot delete live namespace probe: {delete.text}"
        )
    return {"read": "ok", "denied": sorted(denied), "live_write": "ok"}

class LiveSuite:
    def __init__(self, fixture: Fixture | None = None, *, profile: AppProfile | None = None) -> None:
        self.fixture = fixture or new_fixture(profile=profile or NEXTCLOUD)
        self.workdir = self.fixture.workdir
        self.workdir.mkdir(parents=True, exist_ok=True)
        self._owns_workdir = bool(self.fixture.workdir_owned)
        self.ssh = SSH(self.workdir)
        self.artifacts: Artifacts | None = None
        self.gateway: Gateway | None = None
        self.mat: Materialized | None = None
        self.lock: OwnershipLock | None = None
        self.host_lock_fd: list[int] | int | None = None
        self.home: Path | None = None
        self.gateway_started = False
        self.staging_cluster_ready = False
        self.lock_acquired = False
        self._phase_failures: dict[str, str] = {}
        self._primary_failed = False
        self.lock_attempted = False
        self.ownership_verified = False
        self.setup_complete = False
        self.test_started = False
        self.report_path: Path | None = None
        self.report: dict = {
            "run_id": self.fixture.run_id,
            "profile": self.fixture.profile.name,
            "project": self.fixture.project,
            "hosts": [
                {"ssh": host.ssh, "roles": list(host.roles)}
                for host in self.fixture.hosts
            ],
            "active_phase": "",
            "phases": {},
            "timings": {},
            "errors": [],
        }
        self.started = time.monotonic()
        self.deadline = self.started + HARD_BUDGET_SECONDS
        self.phase_deadline = self.started + PHASE_BUDGET_SECONDS
        self.ssh.deadline = self.phase_deadline

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def _verify_lock(self) -> None:
        if self.lock is not None and self.lock_acquired:
            self.lock.verify()

    def begin(self, selected_phases: set[str] | None) -> None:
        self.report["selected_phases"] = sorted(selected_phases) if selected_phases is not None else "all"
        self.phase("setup", self.setup)
        self.test_started = True

    def execute_phase(self, name: str) -> None:
        attributes = dict(PHASES)
        if name not in attributes:
            raise HarnessError(f"unknown live phase {name!r}")
        self.phase(name, getattr(self, attributes[name]))

    def ensure_phases(self, selected: set[str] | None, *, through: str | None = None) -> None:
        names = phase_names()
        if through is not None:
            if through not in names:
                raise HarnessError(f"unknown live phase {through!r}")
            target_index = names.index(through)
        else:
            target_index = len(names) - 1
        for index, name in enumerate(names):
            if index > target_index:
                break
            if name in self._phase_failures:
                raise HarnessError(f"live phase {name} failed earlier: {self._phase_failures[name]}")
            if selected is not None and name not in selected:
                continue
            if self.report["phases"].get(name) == "ok":
                continue
            try:
                self.execute_phase(name)
            except BaseException as error:
                self._phase_failures[name] = f"{type(error).__name__}: {error}"
                self.report["errors"].append(f"{type(error).__name__}: {error}")
                self._primary_failed = True
                raise

    def finalize(self, *, primary_failed: bool = False) -> BaseException | None:
        if "duration_seconds" in self.report:
            return None
        return self._finalize(primary_failed)

    def phase(self, name: str, fn, *args, **kwargs):
        self.report["active_phase"] = name
        if time.monotonic() >= self.phase_deadline:
            raise HarnessError(f"Tier 3 suite exceeded phase budget before phase {name}")
        started = time.monotonic()
        try:
            result = fn(*args, **kwargs)
        except BaseException:
            self.report["timings"][name] = round(time.monotonic() - started, 1)
            if name != "setup":
                self.report["phases"][name] = "failed"
            raise
        if time.monotonic() > self.phase_deadline:
            self.report["timings"][name] = round(time.monotonic() - started, 1)
            self.report["phases"][name] = "failed"
            raise HarnessError(f"Tier 3 suite exceeded phase budget during phase {name}")
        if self.lock is not None and self.lock_acquired:
            self.lock.verify()
        self.report["timings"][name] = round(time.monotonic() - started, 1)
        self.report["phases"][name] = "ok"
        return result

    def app_script(self, script: str, env_name: str, *args: str, timeout: int = 600) -> dict:
        self._verify_lock()
        result = self.mat.run_script(script, [env_name, *args], env_name=env_name, timeout=timeout)
        output = result.stdout.strip()
        try:
            payload = json.loads(output)
        except json.JSONDecodeError as error:
            raise HarnessError(f"{script} returned non-JSON output: {output!r}") from error
        if payload.get("ok") is not True:
            raise HarnessError(f"{script} failed: {payload}")
        return payload

    def _cleanup_setup_failure(self) -> None:
        if self.gateway is not None:
            try:
                self.gateway.stop()
            except Exception as error:
                self.report["errors"].append(f"gateway stop: {error}")
        if self.lock_acquired and self.lock is not None:
            try:
                self.lock.release()
            except Exception as error:
                self.report["errors"].append(f"lock release: {error}")
            self.lock = None
        if self.host_lock_fd is not None:
            try:
                release_host_group_lock(self.host_lock_fd)
            except Exception as error:
                self.report["errors"].append(f"host group lock release: {error}")
            self.host_lock_fd = None
        self.report["errors"].extend(self._cleanup_temp_paths(workdir=False))

    def setup(self) -> None:
        fixture = self.fixture
        self.ssh.deadline = self.phase_deadline
        self.host_lock_fd = acquire_host_group_lock(fixture, deadline=self.phase_deadline)
        try:
            home = Path(tempfile.mkdtemp(prefix="fuc-", dir="/tmp"))
            home.chmod(0o700)
            self.home = home
            (home / ".ssh").mkdir(mode=0o700)
            ssh_key = resolve_ssh_key(self.workdir)
            self.ssh.identity_path = ssh_key
            key_link = home / ".ssh" / "id_ed25519"
            key_link.symlink_to(ssh_key)
            self.ssh.pin_hosts([host.ip for host in fixture.hosts])
            known_hosts_link = home / ".ssh" / "known_hosts"
            known_hosts_link.symlink_to(self.ssh.known_hosts)
            if Artifacts is _ARTIFACTS_CLASS:
                arches = detect_host_arches(self.ssh, fixture, deadline=self.phase_deadline)
            else:
                arches = None
            self.artifacts = Artifacts(self.workdir).build(arches=arches, deadline=self.phase_deadline)
            self.gateway = Gateway(fixture, self.artifacts.gateway, deadline=self.phase_deadline)
            self.gateway.deadline = self.phase_deadline
            self.gateway.start()
            self.gateway_started = True
            self.mat = materialize(
                fixture, self.gateway, self.artifacts,
                known_hosts=self.ssh.known_hosts,
                uncloud_prod_config=self.workdir / "uncloud-prod.yaml",
                uncloud_staging_config=self.workdir / "uncloud-staging.yaml",
                home=home,
                deadline=self.phase_deadline,
            )
            self.mat.deadline = self.phase_deadline
            hosts_mod.verify_upstream_scope(fixture, deadline=self.phase_deadline)
            hosts_mod.check_identity(
                fixture, self.mat, self.ssh, deadline=self.phase_deadline
            )
            self.lock = OwnershipLock(
                fixture, keys=lock_keys_for_fixture(fixture), deadline=self.phase_deadline
            )
            self.lock_attempted = True
            self.lock.acquire()
            self.lock_acquired = True
            self.lock.verify()
            self.ownership_verified = True
            delete_test_healthchecks(
                fixture, only_test_owned=True, lock=self.lock, deadline=self.phase_deadline
            )
            cleanup = hosts_mod.cleanup_all_hosts(
                self.ssh, fixture, lock=self.lock, deadline=self.phase_deadline,
            )
            self.report["pretest_cleanup"] = cleanup
            if fixture.shared_drill_staging:
                hosts_mod.ensure_uncloud_stopped(
                    self.ssh, fixture.drill_host, lock=self.lock, deadline=self.phase_deadline
                )
            self.setup_complete = True
            self.report["phases"]["setup"] = "ok"
        except Exception:
            self._cleanup_setup_failure()
            raise

    def pre_pull_images(self) -> None:
        tasks = [(host, image) for host in self.fixture.hosts for image in self.fixture.profile.images]
        if not tasks:
            return
        self._verify_lock()
        stop = __import__("threading").Event()
        ownership: list[BaseException | None] = [None]
        errors: list[str] = []

        def pull(item):
            host, image = item
            if stop.is_set():
                return
            try:
                self._verify_lock()
                check_deadline(self.phase_deadline, f"image pull on {host.ip}")
                timeout = bounded_timeout(600, self.phase_deadline, f"image pull on {host.ip}")
                result = self.ssh.run(
                    host.ssh,
                    f"docker image inspect {shlex.quote(image)} >/dev/null 2>&1 || docker pull {shlex.quote(image)}",
                    timeout=timeout, check=False,
                )
                if result.returncode != 0:
                    raise HarnessError(f"failed to prepare image {image} on {host.ip}: {result.stderr[-1000:]}")
            except OwnershipLost as error:
                if ownership[0] is None:
                    ownership[0] = error
                stop.set()
            except Exception as error:
                errors.append(str(error))

        if len(tasks) == 1:
            pull(tasks[0])
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(tasks))) as pool:
                futures = {pool.submit(pull, item): item for item in tasks}
                for future in concurrent.futures.as_completed(list(futures)):
                    if future.cancelled():
                        continue
                    try:
                        future.result()
                    except concurrent.futures.CancelledError:
                        continue
                    if ownership[0] is not None:
                        for pending in futures:
                            if pending is not future:
                                pending.cancel()
        if ownership[0] is not None:
            raise ownership[0]
        if errors:
            raise HarnessError("; ".join(errors))

    def init_prod(self) -> None:
        mat = self.mat
        fixture = self.fixture
        self._verify_lock()
        hosts_mod.init_cluster(
            mat, fixture.prod_context, mat.uncloud_prod_config,
            list(zip(fixture.production_hosts, fixture.prod_machines)),
            lock=self.lock,
            deadline=self.phase_deadline,
        )
        self._verify_lock()
        hosts_mod.ensure_app_path(
            self.ssh, fixture.app_host, fixture, lock=self.lock, deadline=self.phase_deadline
        )
        self._verify_lock()
        self.mat.run_dr(["init", "--json", "--allow-tofu"], env_name="production", timeout=600)
        self._verify_lock()
        self.ensure_staging_cluster()
        self.mat.run_dr(["sync", "--json"], env_name="production", timeout=600)
        self.assert_env_scoping()
        self.assert_production_units_hardened()
        self.assert_strict_restic_fallback_rejected()
        self.report["prod_cluster"] = {"context": fixture.prod_context, "machines": list(fixture.prod_machines)}

    def ensure_staging_cluster(self) -> None:
        if self.staging_cluster_ready:
            return
        fixture = self.fixture
        staging_host = fixture.staging_host
        self._verify_lock()
        hosts_mod.ensure_uncloud_ready(
            self.ssh, staging_host, lock=self.lock, deadline=self.phase_deadline
        )
        hosts_mod.init_cluster(
            self.mat, fixture.staging_context, self.mat.uncloud_staging_config,
            [(staging_host, fixture.staging_machine)],
            lock=self.lock,
            deadline=self.phase_deadline,
        )
        self.staging_cluster_ready = True

    def assert_env_scoping(self) -> None:
        fixture = self.fixture
        project_dir = fixture.production_config_dir
        coordinator = self.ssh.output(fixture.coordinator_host.ssh, f"cat {project_dir}/fudge.env")
        peer_host = fixture.peer_host
        peer = (
            self.ssh.output(peer_host.ssh, f"cat {project_dir}/fudge.env")
            if peer_host is not None else None
        )
        drill = self.ssh.output(fixture.drill_host.ssh, f"cat {project_dir}/fudge.env")
        healthchecks = bool(
            fixture.session.get("healthchecks_api_key") or fixture.session.get("healthchecks_ping_key")
        )
        healthchecks_ping_required = bool(fixture.session.get("healthchecks_ping_key"))
        if "FUDGE_SIGNING_PRIVATE_KEY" not in coordinator or (
            healthchecks_ping_required and "HEALTHCHECKS_PING_KEY" not in coordinator
        ):
            raise HarnessError("coordinator env missing signing/ping keys")
        if peer is not None:
            if "FUDGE_SIGNING_PRIVATE_KEY" in peer or "AWS_ACCESS_KEY_ID" not in peer or (
                healthchecks and "HEALTHCHECKS" in peer
            ):
                raise HarnessError("peer env not scoped correctly")
            if self.mat.gateway.creds.drill_secret_key in peer:
                raise HarnessError("read-only secret unexpectedly on peer env")
        if "FUDGE_SIGNING_PRIVATE_KEY" in drill or "FUDGE_SIGNING_PUBLIC_KEY" not in drill or (
            healthchecks and "HEALTHCHECKS" in drill
        ):
            raise HarnessError("drill env not scoped correctly")
        if self.mat.gateway.creds.prod_secret_key in drill:
            raise HarnessError("write secret leaked to drill env")
        mode = self.ssh.output(fixture.coordinator_host.ssh, f"stat -c '%a' {project_dir}/fudge.env")
        if mode != "600":
            raise HarnessError(f"fudge.env mode is {mode}, want 600")
        scoping = {"coordinator": "ok", "drill": "ok"}
        if peer is not None:
            scoping["peer"] = "ok"
        self.report["env_scoping"] = scoping

    def assert_production_units_hardened(self) -> None:
        fixture = self.fixture
        unit = f"/etc/systemd/system/{scoped_unit_base(fixture.project, fixture.env_production)}.service"
        required = (
            "UMask=0077",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "ProtectHome=read-only",
            "CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_KILL CAP_SETGID CAP_SETUID CAP_SYS_CHROOT",
        )
        content = self.ssh.output(fixture.coordinator_host.ssh, f"cat {shlex.quote(unit)}")
        missing = [line for line in required if line not in content.splitlines()]
        if missing:
            raise HarnessError(f"production systemd unit missing hardening directives: {missing}")
        self.report["systemd_hardening"] = "ok"

    def assert_strict_restic_fallback_rejected(self) -> None:
        fixture = self.fixture
        source = Path(self.mat.repo_dir) / f"env.{fixture.env_production}.sh"
        filtered = "\n".join(
            line for line in source.read_text(encoding="utf-8").splitlines()
            if not line.startswith("FUDGE_ALLOW_SHARED_RESTIC_KEYS=")
        ) + "\n"
        strict_env = Path(self.workdir) / "env.production.strict.sh"
        strict_env.write_text(filtered, encoding="utf-8")
        strict_env.chmod(0o600)
        result = run(
            [
                str(self.mat.artifacts.fudgectl),
                "--json",
                "--config",
                "fudge.toml",
                "--env",
                fixture.env_production,
                "--env-file",
                str(strict_env),
                "config",
                "validate",
            ],
            cwd=self.mat.repo_dir,
            env=self.mat.dr_env(),
            timeout=bounded_timeout(120, self.phase_deadline, "strict restic fallback validation"),
            check=False,
            deadline=self.phase_deadline,
        )
        if result.returncode != 2 or "FUDGE_ALLOW_SHARED_RESTIC_KEYS" not in result.stdout:
            raise HarnessError(
                f"config validate without FUDGE_ALLOW_SHARED_RESTIC_KEYS did not fail closed: "
                f"exit={result.returncode} stdout={result.stdout[-500:]} stderr={result.stderr[-500:]}"
            )
        self.report["strict_restic_fallback"] = "rejected"

    def deploy_and_exercise_prod(self) -> None:
        fixture = self.fixture
        profile = fixture.profile
        self._verify_lock()
        self.mat.run_script("deploy.sh", ["production"], env_name="production", timeout=1200)
        if profile.has_db:
            hosts_mod.wait_service_running(
                self.ssh, fixture.db_host, profile.db_service, timeout=300, deadline=self.phase_deadline
            )
        hosts_mod.wait_service_running(
            self.ssh, fixture.app_host, profile.app_service, timeout=300, deadline=self.phase_deadline
        )
        exercise = self.app_script("exercise.sh", "production", fixture.run_id, timeout=600)
        self.report["exercise"] = exercise
        self.report["prod_verify"] = self.app_script("verify.sh", "production", fixture.run_id, timeout=600)
        self.report["mutation"] = {
            "initial_content": exercise.get("initial_content"),
            "final_content": exercise.get("final_content"),
            "verify": self.report["prod_verify"],
        }

    def backup_flows(self) -> None:
        fixture = self.fixture
        profile = fixture.profile
        mat = self.mat
        runs_before = s3_list(mat, f"{fixture.production_prefix}/runs/")
        restic_before = s3_list(mat, f"{fixture.production_prefix}/restic/")
        expected_components = profile.component_count
        dry = json.loads(mat.run_dr(["backup", "run", "--dry-run", "--json"], env_name="production", timeout=300).stdout)
        if not dry.get("ok") or len(dry["data"].get("plan", {}).get("components", [])) != expected_components:
            raise HarnessError(f"backup dry-run plan invalid: {dry}")
        if s3_lease_active(mat, f"{fixture.production_prefix}/locks/lease.json"):
            raise HarnessError("dry-run acquired lease")
        if s3_list(mat, f"{fixture.production_prefix}/runs/") != runs_before or s3_list(mat, f"{fixture.production_prefix}/restic/") != restic_before:
            raise HarnessError("dry-run mutated records/repository")
        self.report["backup_dry_run"] = dry["data"]["plan"]

        self._verify_lock()
        backup = json.loads(mat.run_dr(["backup", "run", "--json"], env_name="production", timeout=900).stdout)
        if not backup.get("ok") or backup["data"].get("status") != "committed":
            raise HarnessError(f"backup failed: {backup}")
        record = backup["data"]["record"]
        run_id = record["run_id"]
        self.report["backup"] = {"run_id": run_id, "record": record}
        if len(record.get("components", [])) != expected_components:
            raise HarnessError(f"expected {expected_components} components, got {record.get('components')}")
        if s3_lease_active(mat, f"{fixture.production_prefix}/locks/lease.json"):
            raise HarnessError("backup did not release lease")
        if not hosts_mod.service_is_running(self.ssh, fixture.app_host, profile.app_service):
            raise HarnessError("app service not restarted after backup")

        verify = json.loads(mat.run_dr(["verify", "--json"], env_name="production", timeout=600).stdout)
        if not verify.get("ok") or not verify["data"].get("records_ok") or not verify["data"].get("repository_ok") or not verify["data"].get("snapshots_ok"):
            raise HarnessError(f"verify failed: {verify}")
        self.report["verify"] = verify["data"]

        post_backup = self.app_script("verify.sh", "production", fixture.run_id, timeout=600)
        if post_backup != self.report["prod_verify"]:
            raise HarnessError(f"backup changed app data: {post_backup} != {self.report['prod_verify']}")
        self.report["post_backup_verify"] = post_backup

        listing = json.loads(mat.run_dr(["backup", "list", "--json"], env_name="production", timeout=300).stdout)
        if not listing.get("ok") or not any(r["run_id"] == run_id and r["status"] == "committed" and r["valid"] for r in listing["data"]["runs"]):
            raise HarnessError(f"backup list missing committed run: {listing}")
        self.report["backup_list"] = listing["data"]["runs"]

    def lease_and_failure_flows(self) -> None:
        fixture = self.fixture
        profile = fixture.profile
        mat = self.mat
        lease_key = f"{fixture.production_prefix}/locks/lease.json"
        future = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))
        past = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))
        self._verify_lock()
        s3_put(mat, lease_key, json.dumps({
            "schema": 1, "project": fixture.project, "env": fixture.env_production,
            "owner": "other-owner", "run_id": "other-run", "operation": "backup",
            "acquired_at": past, "heartbeat_at": past, "expires_at": future, "ttl_seconds": 900,
        }).encode())
        contention = mat.run_dr(["backup", "run", "--json"], env_name="production", timeout=300, check=False)
        if contention.returncode == 0:
            raise HarnessError("backup succeeded despite active lease")
        self._verify_lock()
        s3_delete(mat, lease_key)
        if not hosts_mod.service_is_running(self.ssh, fixture.app_host, profile.app_service):
            raise HarnessError("lease contention stopped app")
        self.report["lease_contention"] = {"exit": contention.returncode}

        # expired lease takeover
        self._verify_lock()
        s3_put(mat, lease_key, json.dumps({
            "schema": 1, "project": fixture.project, "env": fixture.env_production,
            "owner": "expired-owner", "run_id": "expired-run", "operation": "backup",
            "acquired_at": past, "heartbeat_at": past, "expires_at": past, "ttl_seconds": 900,
        }).encode())
        takeover = json.loads(mat.run_dr(["backup", "run", "--json"], env_name="production", timeout=900).stdout)
        if not takeover.get("ok") or takeover["data"].get("status") != "committed":
            raise HarnessError(f"expired lease takeover failed: {takeover}")
        self.report["lease_takeover"] = {"run_id": takeover["data"]["run_id"]}

        # failed backup never selected: on multi-host production hide the
        # coordinator's project SSH key so peer dumps fail while quiesce start
        # (uncloud API) still succeeds; on single-host production corrupt the
        # restic password so the coordinator dump fails after state is prepared.
        path_host = fixture.app_host
        path = shlex.quote(profile.path)
        if fixture.peer_host is not None:
            project_key = f"/root/.ssh/fudge_{fixture.production_env_key}_ed25519"
            hidden_key = project_key + ".fudge-hidden"
            self._verify_lock()
            self.ssh.run(fixture.coordinator_host.ssh, f"mv {shlex.quote(project_key)} {shlex.quote(hidden_key)}")
            try:
                failed = mat.run_dr(["backup", "run", "--json"], env_name="production", timeout=900, check=False)
            finally:
                self.ssh.run(fixture.coordinator_host.ssh, f"mv {shlex.quote(hidden_key)} {shlex.quote(project_key)}")
        else:
            env_path = f"{fixture.production_config_dir}/fudge.env"
            original = self.ssh.read_file(fixture.coordinator_host.ssh, env_path)
            if original is None:
                raise HarnessError(f"coordinator env file missing: {env_path}")
            lines = original.decode("utf-8").splitlines()
            replaced = False
            for index, line in enumerate(lines):
                if line.startswith("RESTIC_PASSWORD="):
                    lines[index] = 'RESTIC_PASSWORD="e2e-invalid-restic-password"'
                    replaced = True
            if not replaced:
                raise HarnessError("coordinator env file has no RESTIC_PASSWORD for failure injection")
            modified = ("\n".join(lines) + "\n").encode("utf-8")
            self._verify_lock()
            self.ssh.write_file(fixture.coordinator_host.ssh, env_path, modified, mode=0o600)
            try:
                failed = mat.run_dr(["backup", "run", "--json"], env_name="production", timeout=900, check=False)
            finally:
                self.ssh.write_file(fixture.coordinator_host.ssh, env_path, original, mode=0o600)
        if failed.returncode == 0:
            raise HarnessError("backup failure injection unexpectedly succeeded")
        listing = json.loads(mat.run_dr(["backup", "list", "--json"], env_name="production", timeout=300).stdout)
        failed_runs = [r for r in listing["data"]["runs"] if r["status"] == "failed"]
        if not failed_runs:
            raise HarnessError("failed backup did not write failed run record")
        failed_run_id = failed_runs[0]["run_id"]
        if not hosts_mod.service_is_running(self.ssh, path_host, profile.app_service):
            raise HarnessError("app not restarted after failed backup")
        incomplete_run_id = "29991231T235959Z-abcdef"
        incomplete_key = f"{fixture.production_prefix}/runs/{incomplete_run_id}.json"
        self._verify_lock()
        s3_put(mat, incomplete_key, json.dumps({
            "schema": 1,
            "record": {
                "schema": 1,
                "run_id": incomplete_run_id,
                "project": fixture.project,
                "env": fixture.env_production,
                "status": "committed",
                "verification": {"ok": True},
                "components": [],
            },
        }).encode())
        try:
            restore_dry = json.loads(mat.run_dr(["restore", "--dry-run", "--json"], env_name="production", timeout=300).stdout)
            listing_after = json.loads(mat.run_dr(["backup", "list", "--json"], env_name="production", timeout=300).stdout)
        finally:
            s3_delete(mat, incomplete_key)
        selected_run_id = (restore_dry.get("data") or {}).get("source_run_id")
        if not restore_dry.get("ok") or not isinstance(selected_run_id, str) or not selected_run_id:
            raise HarnessError(f"restore dry-run did not select a committed run: {restore_dry}")
        if selected_run_id in (failed_run_id, incomplete_run_id):
            raise HarnessError(f"restore dry-run selected failed/incomplete run: {restore_dry}")
        selected_entry = next(
            (entry for entry in listing_after["data"]["runs"] if entry.get("run_id") == selected_run_id),
            None,
        )
        if (
            selected_entry is None
            or selected_entry.get("status") != "committed"
            or selected_entry.get("valid") is not True
        ):
            raise HarnessError(f"restore dry-run selected non-committed/invalid run: {selected_entry}")
        incomplete_entry = next(
            (entry for entry in listing_after["data"]["runs"] if entry.get("run_id") == incomplete_run_id),
            None,
        )
        if incomplete_entry is not None and incomplete_entry.get("valid") is True:
            raise HarnessError(f"incomplete committed run was accepted as valid: {incomplete_entry}")
        self.report["failed_backup"] = {
            "run_id": failed_run_id,
            "selected": selected_run_id,
            "incomplete_run_id": incomplete_run_id,
        }

        # TST-012: an explicitly requested failed run must fail rather than
        # falling back to the latest committed run or another operation.
        explicit_restore = mat.run_dr(
            ["restore", "--run", failed_run_id, "--dry-run", "--json"],
            env_name="production", timeout=300, check=False,
        )
        explicit_restore_payload = _json_payload(explicit_restore.stdout)
        explicit_restore_data = explicit_restore_payload.get("data") or {}
        if explicit_restore.returncode == 0 or explicit_restore_payload.get("ok") is True:
            raise HarnessError(f"restore accepted failed run {failed_run_id}: {explicit_restore.stdout}")
        if explicit_restore_data.get("source_run_id"):
            raise HarnessError(f"failed run restore selected a fallback run: {explicit_restore.stdout}")
        restore_error = explicit_restore_payload.get("error") or explicit_restore_data.get("error") or ""
        if failed_run_id not in str(restore_error):
            raise HarnessError(
                f"failed run restore error did not identify failed run {failed_run_id}: {explicit_restore.stdout}"
            )
        explicit_drill = mat.run_dr(
            ["drill", "offline", "--run", failed_run_id, "--dry-run", "--json"],
            env_name="production", timeout=300, check=False,
        )
        explicit_drill_payload = _json_payload(explicit_drill.stdout)
        explicit_drill_data = explicit_drill_payload.get("data") or {}
        if explicit_drill.returncode == 0 or explicit_drill_payload.get("ok") is True:
            raise HarnessError(f"offline drill accepted failed run {failed_run_id}: {explicit_drill.stdout}")
        if explicit_drill_data.get("source_run_id"):
            raise HarnessError(f"failed run drill selected a fallback run: {explicit_drill.stdout}")
        drill_error = explicit_drill_payload.get("error") or explicit_drill_data.get("error") or ""
        if failed_run_id not in str(drill_error):
            raise HarnessError(
                f"failed run drill error did not identify failed run {failed_run_id}: {explicit_drill.stdout}"
            )
        self.report["no_fallback"] = {
            "failed_run_id": failed_run_id,
            "restore_exit": explicit_restore.returncode,
            "restore_ok": explicit_restore_payload.get("ok"),
            "restore_source_run_id": explicit_restore_data.get("source_run_id"),
            "restore_error": explicit_restore_payload.get("error") or explicit_restore_data.get("error"),
            "drill_exit": explicit_drill.returncode,
            "drill_ok": explicit_drill_payload.get("ok"),
            "drill_source_run_id": explicit_drill_data.get("source_run_id"),
            "drill_error": explicit_drill_payload.get("error") or explicit_drill_data.get("error"),
        }

        # restore preflight failure leaves live target untouched
        before = self.app_script("verify.sh", "production", fixture.run_id, timeout=600)
        missing_path = shlex.quote(profile.path + ".fudge-missing")
        self._verify_lock()
        self.ssh.run(path_host.ssh, f"mv {path} {missing_path}")
        try:
            restore_fail = mat.run_dr(["restore", "--yes", "--json"], env_name="production", timeout=600, check=False)
        finally:
            self.ssh.run(path_host.ssh, f"rm -rf {path} && mv {missing_path} {path}")
        self._verify_lock()
        if restore_fail.returncode == 0:
            raise HarnessError("restore succeeded with missing target path")
        after = self.app_script("verify.sh", "production", fixture.run_id, timeout=600)
        if before != after or not hosts_mod.service_is_running(self.ssh, path_host, profile.app_service):
            raise HarnessError(f"failed restore changed live target: before={before} after={after}")
        self.report["failed_restore"] = {"exit": restore_fail.returncode, "preserved": after}

        # stale quiesce state recovery
        app_containers = hosts_mod.service_containers(self.ssh, path_host, profile.app_service, running_only=True)
        if app_containers:
            self._verify_lock()
            self.ssh.run(path_host.ssh, f"docker stop {shlex.quote(app_containers[0])}")
        state = {
            "schema": 1, "project": fixture.project, "env": fixture.env_production,
            "run_id": "stale-run", "operation": "backup", "operation_id": "stale-op",
            "target_context": fixture.prod_context,
            "services": list(profile.quiesce_services), "phase": "stopped", "mutated": False,
            "owner": "stale-owner", "coordinator": fixture.prod_machines[0],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        self._verify_lock()
        s3_put(mat, f"{fixture.production_prefix}/state/quiesce.json", mat.sign_envelope("quiesce_state", state))
        self._verify_lock()
        stale = json.loads(mat.run_dr(["backup", "run", "--json"], env_name="production", timeout=900).stdout)
        if not stale.get("ok") or stale["data"].get("status") != "committed":
            raise HarnessError(f"stale quiesce recovery backup failed: {stale}")
        if not hosts_mod.service_is_running(self.ssh, path_host, profile.app_service):
            raise HarnessError("stale quiesce recovery did not restart app")
        stale_verify = self.app_script("verify.sh", "production", fixture.run_id, timeout=600)
        if stale_verify != self.report["prod_verify"]:
            raise HarnessError(f"stale quiesce recovery changed app data: {stale_verify}")
        self.report["stale_quiesce_recovery"] = {"run_id": stale["data"]["run_id"], "verify": stale_verify}

    def offline_drill_flows(self) -> None:
        fixture = self.fixture
        mat = self.mat
        drill_host = fixture.drill_host
        before = self.app_script("verify.sh", "production", fixture.run_id, timeout=600)
        snapshot_before = production_snapshot(self.ssh, fixture, mat, deadline=self.phase_deadline)
        dry = json.loads(mat.run_dr(["drill", "offline", "--dry-run", "--json"], env_name="production", timeout=300).stdout)
        if not dry.get("ok") or not dry["data"].get("plan", {}).get("components"):
            raise HarnessError(f"offline drill dry-run invalid: {dry}")
        if s3_exists(mat, f"{fixture.production_prefix}/drills/offline/latest.json"):
            raise HarnessError("offline drill dry-run wrote marker")
        stale_invocation = f"{fixture.project}-{fixture.env_production}-20200101T000000Z-aaaaaa"
        fresh_invocation = f"{fixture.project}-{fixture.env_production}-{fixture.run_id}-fresh01"
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        old = "2020-01-01T00:00:00Z"
        image = fixture.profile.images[0]
        self._seed_drill_resource(drill_host, stale_invocation, old, image)
        self._seed_drill_resource(drill_host, fresh_invocation, now, image)
        try:
            self._verify_lock()
            real = json.loads(mat.run_dr(["drill", "offline", "--json"], env_name="production", timeout=1200).stdout)
            if not real.get("ok") or not real["data"].get("success"):
                raise HarnessError(f"offline drill failed: {real}")
            marker = json.loads(s3_get(mat, f"{fixture.production_prefix}/drills/offline/latest.json"))
            marker_record = marker.get("record") or {}
            if marker_record.get("result") != "success":
                raise HarnessError(f"offline marker invalid: {marker}")
            if not isinstance(marker_record.get("verification"), dict) or marker_record["verification"].get("ok") is not True:
                raise HarnessError(f"offline marker verification invalid: {marker}")
            if marker_record.get("last_success") is None:
                raise HarnessError(f"offline marker missing last_success: {marker}")
            stale_left = self.ssh.run(
                drill_host.ssh,
                f"docker ps -aq --filter label=fudge.drill.invocation={shlex.quote(stale_invocation)}",
                check=False,
            )
            if stale_left.returncode != 0 or stale_left.stdout.strip():
                raise HarnessError(
                    f"stale drill container was not cleaned: rc={stale_left.returncode} {stale_left.stdout} {stale_left.stderr}"
                )
            stale_volume_left = self.ssh.run(
                drill_host.ssh,
                f"docker volume ls -q --filter label=fudge.drill.invocation={shlex.quote(stale_invocation)}",
                check=False,
            )
            if stale_volume_left.returncode != 0 or stale_volume_left.stdout.strip():
                raise HarnessError(
                    f"stale drill volume was not cleaned: rc={stale_volume_left.returncode} "
                    f"{stale_volume_left.stdout} {stale_volume_left.stderr}"
                )
            stale_dir_left = self.ssh.run(
                drill_host.ssh,
                f"test ! -e /var/lib/fudge/scratch/{shlex.quote(stale_invocation)}",
                check=False,
            )
            if stale_dir_left.returncode != 0:
                raise HarnessError(f"stale drill scratch dir was not cleaned: {stale_dir_left.stderr}")
            fresh_left = self.ssh.run(
                drill_host.ssh,
                f"docker ps -a --format '{{{{.Names}}}}' | grep -x {shlex.quote('fudge-drill-' + fresh_invocation + '-data')}",
                check=False,
            )
            if fresh_left.returncode != 0:
                raise HarnessError("concurrent fresh drill container was deleted by stale cleanup")
            fresh_dir = self.ssh.run(
                drill_host.ssh,
                f"test -d /var/lib/fudge/scratch/{shlex.quote(fresh_invocation)}",
                check=False,
            )
            if fresh_dir.returncode != 0:
                raise HarnessError("concurrent fresh drill scratch dir was deleted by stale cleanup")
        finally:
            self._cleanup_drill_resource(drill_host, stale_invocation)
            self._cleanup_drill_resource(drill_host, fresh_invocation)
        assert_no_drill_leftovers(self.ssh, drill_host, deadline=self.phase_deadline)
        after = self.app_script("verify.sh", "production", fixture.run_id, timeout=600)
        if before != after:
            raise HarnessError(f"offline drill changed production app data: {before} -> {after}")
        failed_run = self.report.get("failed_backup", {}).get("run_id")
        record_after = None
        if failed_run:
            self._verify_lock()
            failed_drill = mat.run_dr(["drill", "offline", "--run", failed_run, "--json"], env_name="production", timeout=600, check=False)
            if failed_drill.returncode == 0:
                raise HarnessError("offline drill accepted failed run")
            marker_after = json.loads(s3_get(mat, f"{fixture.production_prefix}/drills/offline/latest.json"))
            record_after = marker_after.get("record") or {}
            if record_after.get("result") != "failure":
                raise HarnessError(f"failed drill marker result invalid: {record_after}")
            if record_after.get("run_id") != failed_run:
                raise HarnessError(f"failed drill marker run_id invalid: {record_after}")
            if not isinstance(record_after.get("error"), str) or not record_after["error"].strip():
                raise HarnessError(f"failed drill marker error missing: {record_after}")
            verification = record_after.get("verification")
            if not isinstance(verification, dict) or verification.get("ok") is not False:
                raise HarnessError(f"failed drill marker verification invalid: {record_after}")
            if record_after.get("last_success") is None:
                raise HarnessError("failed drill attempt clobbered last_success")
        snapshot_after = production_snapshot(self.ssh, fixture, mat, deadline=self.phase_deadline)
        snapshot_diff = assert_production_untouched(snapshot_before, snapshot_after)
        self.report["offline_drill"] = {
            "run_id": real["data"]["run_id"],
            "marker": marker["record"],
            "failed_marker": record_after,
            "production_untouched": before == after and snapshot_diff["ok"],
            "mutation_before": before,
            "mutation_after": after,
            "production_snapshot_before": snapshot_before,
            "production_snapshot_after": snapshot_after,
            "production_snapshot_diff": snapshot_diff,
        }

    def _seed_drill_resource(self, host: hosts_mod.HostSpec, invocation: str, created: str, image: str) -> None:
        name = f"fudge-drill-{invocation}-data"
        scratch = f"/var/lib/fudge/scratch/{invocation}"
        marker = json.dumps({"owner": "fudgedr", "invocation": invocation, "created": created})
        labels = (
            f"--label fudge.drill={shlex.quote(invocation)} "
            f"--label fudge.drill.owner=fudgedr "
            f"--label fudge.drill.invocation={shlex.quote(invocation)} "
            f"--label fudge.drill.created={shlex.quote(created)} "
            "--label fudge.run=e2e "
            "--label fudge.component=data"
        )
        script = (
            "set -e; "
            f"install -d -m 700 {shlex.quote(scratch)}; "
            f"printf '%s\\n' {shlex.quote(marker)} > {shlex.quote(scratch + '/.fudge-drill-owner')}; "
            f"docker rm -f {shlex.quote(name)} >/dev/null 2>&1 || true; "
            f"docker volume rm -f {shlex.quote(name)} >/dev/null 2>&1 || true; "
            f"docker create --name {shlex.quote(name)} {labels} {shlex.quote(image)} true >/dev/null; "
            f"docker volume create {labels} {shlex.quote(name)} >/dev/null"
        )
        result = self.ssh.run(host.ssh, script, check=False)
        if result.returncode != 0:
            raise HarnessError(f"failed to seed drill resource {invocation} on {host.ip}: {result.stderr}")

    def _cleanup_drill_resource(self, host: hosts_mod.HostSpec, invocation: str) -> None:
        name = f"fudge-drill-{invocation}-data"
        scratch = f"/var/lib/fudge/scratch/{invocation}"
        self.ssh.run(
            host.ssh,
            f"docker rm -fv {shlex.quote(name)} >/dev/null 2>&1 || true; "
            f"docker volume rm -f {shlex.quote(name)} >/dev/null 2>&1 || true; "
            f"rm -rf {shlex.quote(scratch)}",
            check=False,
        )

    def _assert_multi_host_live_target_rejected(self, mat: Materialized, fixture: Fixture) -> None:
        staging_config = mat.repo_dir / "fudge.staging.toml"
        original = staging_config.read_text(encoding="utf-8")
        try:
            staging_config.write_text(
                original + f'\n[hosts.e2e-extra]\nssh = "{fixture.coordinator_host.ssh}"\n',
                encoding="utf-8",
            )
            result = mat.run_dr(["status", "--json"], env_name="staging", timeout=120, check=False)
        finally:
            staging_config.write_text(original, encoding="utf-8")
        output = (result.stdout or "") + (result.stderr or "")
        if result.returncode == 0 or "live_target" not in output:
            raise FailClosed(
                f"multi-host live-target config was not rejected (exit {result.returncode}): {output[-2000:]}"
            )

    def _service_started_at(self, host: hosts_mod.HostSpec, service: str) -> str:
        containers = hosts_mod.service_containers(self.ssh, host, service)
        if not containers:
            raise HarnessError(f"service {service} has no container on {host.ip}")
        result = self.ssh.run(
            host.ssh,
            f"docker inspect -f '{{{{.State.StartedAt}}}}' {shlex.quote(containers[0])}",
            check=False,
        )
        if result.returncode != 0 or not result.stdout.strip():
            raise HarnessError(
                f"cannot inspect start time of {service} on {host.ip}: {result.stderr}"
            )
        return result.stdout.strip()

    def live_drill_flows(self) -> None:
        fixture = self.fixture
        profile = fixture.profile
        mat = self.mat
        staging_host = fixture.staging_host
        self._verify_lock()
        self.ensure_staging_cluster()
        self._verify_lock()
        self.mat.run_dr(["init", "--json", "--allow-tofu"], env_name="staging", timeout=600)
        self._verify_lock()
        self.mat.run_dr(["sync", "--json"], env_name="staging", timeout=600)
        # no timer on live target
        units = self.ssh.output(staging_host.ssh, "ls /etc/systemd/system/fudge-* 2>/dev/null || true")
        if units.strip():
            raise HarnessError(f"staging live target has systemd units: {units}")
        staging_env = self.ssh.output(staging_host.ssh, f"cat {fixture.staging_config_dir}/fudge.env")
        if "FUDGE_SIGNING_PRIVATE_KEY" in staging_env or "FUDGE_SIGNING_PUBLIC_KEY" not in staging_env:
            raise HarnessError("staging env scoping wrong")
        if "HEALTHCHECKS" in staging_env:
            raise HarnessError("staging env leaked healthchecks credentials")
        if mat.gateway.creds.prod_secret_key in staging_env:
            raise HarnessError("staging env leaked production write secret")
        if mat.gateway.creds.live_access_key not in staging_env:
            raise HarnessError("staging env missing live-target credentials")
        self._assert_multi_host_live_target_rejected(mat, fixture)
        self._verify_lock()
        hosts_mod.ensure_app_path(
            self.ssh, staging_host, fixture, lock=self.lock, deadline=self.phase_deadline
        )
        self._verify_lock()
        hosts_mod.deploy(mat, "staging", lock=self.lock, deadline=self.phase_deadline)
        if profile.has_db:
            hosts_mod.wait_service_running(
                self.ssh, staging_host, profile.db_service, timeout=300, deadline=self.phase_deadline
            )
        hosts_mod.wait_service_running(
            self.ssh, staging_host, profile.app_service, timeout=300, deadline=self.phase_deadline
        )
        prod_before = self.app_script("verify.sh", "production", fixture.run_id, timeout=600)
        live_scope = assert_live_credential_scope(mat, fixture, deadline=self.phase_deadline)
        snapshot_before = production_snapshot(self.ssh, fixture, mat, deadline=self.phase_deadline)
        dry = json.loads(mat.run_dr(["drill", "live", "--dry-run", "--json"], env_name="production", timeout=300).stdout)
        if not dry.get("ok") or not dry["data"].get("plan", {}).get("mapping"):
            raise HarnessError(f"live drill dry-run invalid: {dry}")
        staging_started_before = self._service_started_at(staging_host, profile.app_service)
        self._verify_lock()
        real = json.loads(mat.run_dr(["drill", "live", "--yes", "--json"], env_name="production", timeout=1200).stdout)
        if not real.get("ok") or not real["data"].get("success"):
            raise HarnessError(f"live drill failed: {real}")
        result_data = real["data"]
        if result_data.get("lifecycle") != "services_restarted":
            raise HarnessError(f"live drill success lifecycle invalid: {result_data}")
        if not isinstance(result_data.get("verification"), dict) or result_data["verification"].get("ok") is not True:
            raise HarnessError(f"live drill success verification invalid: {result_data}")
        if not isinstance(result_data.get("source_run_id"), str) or not result_data["source_run_id"]:
            raise HarnessError(f"live drill success missing source_run_id: {result_data}")
        verification_completed_at = result_data.get("verification_completed_at")
        if not isinstance(verification_completed_at, str) or not verification_completed_at.strip():
            raise HarnessError(
                f"live drill success missing verification_completed_at: {result_data}"
            )
        parse_rfc3339_timestamp(
            verification_completed_at, "restore VerificationCompletedAt"
        )
        hosts_mod.wait_service_running(
            self.ssh, staging_host, profile.app_service, timeout=300, deadline=self.phase_deadline
        )
        staging_started_after = self._service_started_at(staging_host, profile.app_service)
        if staging_started_after == staging_started_before:
            raise HarnessError("live drill did not restart staging app after data restore")
        assert_app_started_after_verification(staging_started_after, verification_completed_at)
        prod_after = self.app_script("verify.sh", "production", fixture.run_id, timeout=600)
        if prod_before != prod_after:
            raise HarnessError(f"live drill changed production app data: {prod_before} -> {prod_after}")
        staging_verify = self.app_script("verify.sh", "staging", fixture.run_id, timeout=600)
        expected = self.report["prod_verify"]
        if staging_verify != expected:
            raise HarnessError(f"live drill did not restore production app data into staging: {staging_verify} != {expected}")
        if not hosts_mod.service_is_running(self.ssh, staging_host, profile.app_service):
            raise HarnessError("staging app not running after live drill")
        marker = json.loads(s3_get(mat, f"{fixture.production_prefix}/drills/live/latest.json"))
        marker_record = marker.get("record") or {}
        if marker_record.get("result") != "success":
            raise HarnessError(f"live marker invalid: {marker}")
        if not isinstance(marker_record.get("verification"), dict) or marker_record["verification"].get("ok") is not True:
            raise HarnessError(f"live marker verification invalid: {marker}")
        if marker_record.get("last_success") is None:
            raise HarnessError(f"live marker missing last_success: {marker}")
        if s3_lease_active(mat, f"{fixture.production_prefix}/locks/lease.json"):
            raise HarnessError("live drill did not release lease")
        live_prefix = f"{fixture.production_prefix}/live/{fixture.env_staging}"
        live_lease_absent = not s3_lease_active(mat, f"{live_prefix}/locks/lease.json")
        live_pending_absent = not s3_exists(mat, f"{live_prefix}/state/pending-drill.json")
        if not live_lease_absent:
            raise HarnessError("live drill left live-namespace lease")
        if not live_pending_absent:
            raise HarnessError("live drill left live-namespace pending result")
        snapshot_after = production_snapshot(self.ssh, fixture, mat, deadline=self.phase_deadline)
        snapshot_diff = assert_production_untouched(
            snapshot_before, snapshot_after, allowed_prefixes=("locks/", "drills/", "live/")
        )
        assert_no_drill_leftovers(self.ssh, staging_host, deadline=self.phase_deadline)
        for host in fixture.production_hosts:
            assert_no_drill_leftovers(self.ssh, host, deadline=self.phase_deadline)
        self.report["live_drill"] = {
            "run_id": real["data"]["source_run_id"],
            "marker": marker["record"],
            "staging_verify": staging_verify,
            "staging_started_before": staging_started_before,
            "staging_started_after": staging_started_after,
            "verification_completed_at": verification_completed_at,
            "live_credential_scope": live_scope,
            "production_lease_absent": True,
            "live_namespace_lease_absent": live_lease_absent,
            "live_namespace_pending_absent": live_pending_absent,
            "production_untouched": prod_before == prod_after and snapshot_diff["ok"],
            "mutation_before": prod_before,
            "mutation_after": prod_after,
            "production_snapshot_before": snapshot_before,
            "production_snapshot_after": snapshot_after,
            "production_snapshot_diff": snapshot_diff,
        }
        if fixture.shared_drill_staging:
            self._cleanup_shared_staging_host()

    def _cleanup_shared_staging_host(self) -> None:
        fixture = self.fixture
        host = fixture.staging_host
        self._verify_lock()
        info = hosts_mod.host_inspect(self.ssh, host, deadline=self.phase_deadline)
        pub_blobs = hosts_mod.fixture_ssh_pub_key_blobs(fixture, {host.ssh: info})
        classification = hosts_mod.classify_inspect(
            fixture, host, info, fixture_pub_key_blobs=pub_blobs
        )
        if classification["ambiguous"]:
            raise FailClosed(
                f"ambiguous state on shared drill/staging host {host.ip}: {classification['ambiguous']}"
            )
        machine_name = (info.get("uncloud_machine") or {}).get("name", "")
        reset_uncloud = machine_name in fixture.all_machine_names
        hosts_mod.cleanup_host(
            self.ssh, host, fixture, classification,
            reset_uncloud=reset_uncloud, lock=self.lock, deadline=self.phase_deadline,
            auth_key_blobs=pub_blobs,
        )
        hosts_mod.ensure_uncloud_stopped(
            self.ssh, host, lock=self.lock, deadline=self.phase_deadline
        )
        baseline = hosts_mod.verify_baseline(
            self.ssh, host, fixture, deadline=self.phase_deadline,
            fixture_pub_key_blobs=pub_blobs, expected_hostname=host.expected_hostname,
        )
        self.report["shared_staging_cleanup"] = {
            "reset_uncloud": reset_uncloud,
            "baseline": baseline,
        }

    def recover_new_hosts_flow(self) -> None:
        fixture = self.fixture
        profile = fixture.profile
        mat = self.mat
        # Recover targets are the production hosts re-provisioned with new
        # machine names. Reset and verify them clean before any mutation.
        targets = fixture.production_hosts
        infos: dict[str, dict] = {}
        errors: list[str] = []
        for host, info, error in hosts_mod._parallel_host_map(
            targets,
            lambda item: hosts_mod.host_inspect(self.ssh, item, deadline=self.phase_deadline),
            lock=self.lock, deadline=self.phase_deadline, what="recover inspection",
        ):
            if error is not None:
                errors.append(f"inspection failed on {host.ip}: {error}")
            else:
                infos[host.ssh] = info
        if errors:
            raise FailClosed("; ".join(errors))
        pub_blobs = hosts_mod.fixture_ssh_pub_key_blobs(fixture, infos)
        inspections = [
            (host, hosts_mod.classify_inspect(fixture, host, infos[host.ssh], fixture_pub_key_blobs=pub_blobs))
            for host in targets
        ]
        ambiguous = [
            f"{host.ip}: {classification['ambiguous']}"
            for host, classification in inspections
            if classification["ambiguous"]
        ]
        if ambiguous:
            raise FailClosed("ambiguous state before recover reset: " + "; ".join(ambiguous))
        classifications = {host.ssh: classification for host, classification in inspections}
        cleanup_errors: list[str] = []
        for host, _result, error in hosts_mod._parallel_host_map(
            targets,
            lambda item: hosts_mod.cleanup_host(
                self.ssh, item, fixture, classifications[item.ssh],
                reset_uncloud=True, lock=self.lock, deadline=self.phase_deadline,
                auth_key_blobs=pub_blobs,
            ),
            lock=self.lock, deadline=self.phase_deadline, what="recover cleanup",
        ):
            if error is not None:
                cleanup_errors.append(f"cleanup failed on {host.ip}: {error}")
        if cleanup_errors:
            raise FailClosed("; ".join(cleanup_errors))
        hosts_mod.verify_clean_hosts(
            self.ssh, fixture, targets, lock=self.lock, deadline=self.phase_deadline
        )
        # Rename production machines in configs for the new recover machines.
        replacements = list(zip(fixture.prod_machines, fixture.recover_machines))
        production = mat.repo_dir / "fudge.production.toml"
        text = production.read_text(encoding="utf-8")
        for old, new in replacements:
            text = text.replace(old, new)
        production.write_text(text, encoding="utf-8")
        compose_prod = mat.repo_dir / "compose.production.yaml"
        compose_text = compose_prod.read_text(encoding="utf-8")
        for old, new in replacements:
            compose_text = compose_text.replace(old, new)
        compose_prod.write_text(compose_text, encoding="utf-8")
        self._verify_lock()
        hosts_mod.init_cluster(
            mat, fixture.prod_context, mat.uncloud_prod_config,
            list(zip(fixture.production_hosts, fixture.recover_machines)),
            fresh=True,
            lock=self.lock,
            deadline=self.phase_deadline,
        )
        self._verify_lock()
        mat.run_dr(["init", "--json", "--allow-tofu"], env_name="production", timeout=600)
        self._verify_lock()
        mat.run_dr(["sync", "--json"], env_name="production", timeout=600)
        # Timer only on new coordinator (host A), removed from peer (host B) when present.
        unit_name = scoped_unit_base(fixture.project, "production") + ".timer"
        unit_a = self.ssh.output(fixture.coordinator_host.ssh, f"test -f /etc/systemd/system/{unit_name} && echo yes || true")
        unit_b = (
            self.ssh.output(fixture.peer_host.ssh, f"test -f /etc/systemd/system/{unit_name} && echo yes || true")
            if fixture.peer_host is not None else ""
        )
        if unit_a.strip() != "yes" or unit_b.strip():
            raise HarnessError(f"timer placement wrong after coordinator change: a={unit_a!r} b={unit_b!r}")
        if hosts_mod.service_containers(self.ssh, fixture.app_host, profile.app_service):
            raise HarnessError("app container exists before recover data restore")
        # Invoke the IaC recover.sh contract: data phase, restore phase, app phase.
        self._verify_lock()
        recover_script = mat.run_script(
            "recover.sh", ["production", "--yes", "--json"], env_name="production", timeout=1200
        )
        recover = _last_json_payload(recover_script.stdout, required_data_keys=("success",))
        if (
            not recover.get("ok")
            or not recover["data"].get("success")
            or recover["data"].get("lifecycle") != "app_left_stopped"
            or not isinstance(recover["data"].get("verification"), dict)
            or recover["data"]["verification"].get("ok") is not True
        ):
            raise HarnessError(f"recover.sh failed: {recover}")
        hosts_mod.wait_service_running(
            self.ssh, fixture.app_host, profile.app_service, timeout=300, deadline=self.phase_deadline
        )
        recover_verify = self.app_script("verify.sh", "production", fixture.run_id, timeout=600)
        expected = self.report["prod_verify"]
        if recover_verify != expected:
            raise HarnessError(f"recover.sh app phase changed restored data: {recover_verify} != {expected}")
        self.report["recover_new_hosts"] = {"recover": recover["data"], "verify": recover_verify}

    def prune_flows(self) -> None:
        fixture = self.fixture
        mat = self.mat
        lease_key = f"{fixture.production_prefix}/locks/lease.json"
        prune_state_key = f"{fixture.production_prefix}/state/prune.json"
        state_before = s3_get(mat, prune_state_key)
        dry = json.loads(mat.run_dr(["prune", "--dry-run", "--json"], env_name="production", timeout=300).stdout)
        data = dry.get("data") or {}
        plan = data.get("plan")
        if not dry.get("ok") or not data.get("dry_run") or not isinstance(plan, dict):
            raise HarnessError(f"prune dry-run plan invalid: {dry}")
        for field in ("keep_committed", "prune_committed", "prune_failed"):
            value = plan.get(field)
            if value is not None and not isinstance(value, list):
                raise HarnessError(f"prune dry-run plan has invalid {field}: {plan}")
        if not isinstance(plan.get("keep_committed"), list) or not plan["keep_committed"]:
            raise HarnessError(f"prune dry-run plan has no kept runs: {plan}")
        backup_run = self.report.get("backup", {}).get("run_id")
        if backup_run and backup_run not in plan["keep_committed"]:
            raise HarnessError(f"prune dry-run plan does not keep latest committed run {backup_run}: {plan}")
        if s3_lease_active(mat, lease_key):
            raise HarnessError("prune dry-run acquired lease")
        if s3_get(mat, prune_state_key) != state_before:
            raise HarnessError("prune dry-run mutated prune state")
        self._verify_lock()
        real = json.loads(mat.run_dr(["prune", "--yes", "--json"], env_name="production", timeout=900).stdout)
        state = (real.get("data") or {}).get("state") or {}
        if not real.get("ok") or state.get("status") != "success":
            raise HarnessError(f"prune failed: {real}")
        if s3_lease_active(mat, lease_key):
            raise HarnessError("prune did not release lease")
        stored = _json_payload((s3_get(mat, prune_state_key) or b"{}").decode())
        record = stored.get("record") if isinstance(stored.get("record"), dict) else stored
        if (
            stored.get("domain") != "fudge/prune-state/v1"
            or not stored.get("signature")
            or record.get("status") != "success"
        ):
            raise HarnessError(f"persisted prune state invalid: {stored}")
        self.report["prune"] = {
            "dry_run_plan": plan,
            "state": state,
            "lease_released": True,
        }

    def doctor_check(self) -> None:
        result = self.mat.run_dr(["doctor", "--json"], env_name="production", timeout=600, check=False)
        payload = json.loads(result.stdout)
        self.report["doctor"] = payload
        if result.returncode != 0 or not payload.get("ok"):
            failures = [c for c in payload.get("data", {}).get("checks", []) if c.get("status") == "failure"]
            raise HarnessError(f"doctor failed: {failures}")

    def status_check(self) -> None:
        result = json.loads(self.mat.run_dr(["status", "--json"], env_name="production", timeout=300).stdout)
        if not result.get("ok") or not result["data"].get("latest_committed"):
            raise HarnessError(f"status missing latest committed run: {result}")
        self.report["status"] = result["data"]

    def teardown(self, *, cleanup_workdir: bool = True) -> None:
        fixture = self.fixture
        errors: list[str] = []
        ownership_lost = False
        self.report["active_phase"] = "teardown"
        self.ssh.deadline = self.deadline
        if self.lock is not None:
            self.lock.deadline = self.deadline

        def verify_before_teardown(step: str) -> bool:
            if self.lock is None:
                return True
            try:
                self.lock.verify()
                return True
            except Exception as error:
                errors.append(f"{step}: ownership verification failed: {error}")
                return False

        try:
            if self.setup_complete:
                if not verify_before_teardown("host cleanup"):
                    ownership_lost = True
                if not ownership_lost and self.mat is not None and self.lock is not None:
                    try:
                        cleanup = hosts_mod.cleanup_all_hosts(
                            self.ssh, fixture, lock=self.lock, deadline=self.deadline
                        )
                        self.report["teardown_cleanup"] = cleanup
                    except OwnershipLost as error:
                        ownership_lost = True
                        errors.append(f"host cleanup: {error}")
                    except Exception as error:
                        errors.append(f"host cleanup: {error}")
                if not ownership_lost and self.gateway is not None:
                    if verify_before_teardown("gateway cleanup"):
                        try:
                            self.gateway.deadline = self.deadline
                            self.report["gateway_deleted"] = self.gateway.cleanup()
                        except OwnershipLost as error:
                            ownership_lost = True
                            errors.append(f"gateway cleanup: {error}")
                        except Exception as error:
                            errors.append(f"gateway cleanup: {error}")
                    else:
                        ownership_lost = True
                if not ownership_lost and self.lock is not None:
                    if verify_before_teardown("healthchecks cleanup"):
                        try:
                            delete_test_healthchecks(
                                fixture, only_test_owned=True, lock=self.lock, deadline=self.deadline
                            )
                        except OwnershipLost as error:
                            ownership_lost = True
                            errors.append(f"healthchecks cleanup: {error}")
                        except Exception as error:
                            errors.append(f"healthchecks cleanup: {error}")
                    else:
                        ownership_lost = True
        finally:
            if self.mat is not None:
                close_s3_clients(self.mat)
            try:
                self.ssh.close()
            except Exception:
                pass
            if self.gateway is not None:
                try:
                    self.gateway.stop()
                except Exception as error:
                    errors.append(f"gateway stop: {error}")
            if self.gateway_started and (self.lock_acquired or self.lock_attempted) and not ownership_lost:
                try:
                    self.report["per_run_lock_cleanup"] = cleanup_per_run_lock_namespace(
                        fixture, deadline=self.deadline
                    )
                except Exception as error:
                    errors.append(f"per-run lock namespace cleanup: {error}")
            if self.lock_acquired and self.lock is not None and not ownership_lost:
                try:
                    self.lock.release()
                except Exception as error:
                    errors.append(f"lock release: {error}")
                self.lock = None
            if self.host_lock_fd is not None:
                try:
                    release_host_group_lock(self.host_lock_fd)
                except Exception as error:
                    errors.append(f"host group lock release: {error}")
                self.host_lock_fd = None
            self.setup_complete = False
            errors.extend(self._cleanup_temp_paths(workdir=cleanup_workdir))
        if errors:
            self.report["errors"].extend(errors)
            raise HarnessError("; ".join(errors))

    def _cleanup_temp_paths(self, *, workdir: bool = True) -> list[str]:
        errors: list[str] = []
        targets: list[tuple[str, Path | None, bool]] = [
            ("private-key home", self.home, True),
            ("workdir", self.workdir, workdir and self._owns_workdir),
        ]
        if self.home is not None:
            self.home = None
        for label, path, enabled in targets:
            if not enabled or path is None:
                continue
            if path.is_symlink():
                errors.append(f"{label} cleanup refused symlink {path}")
                continue
            if path.exists():
                try:
                    shutil.rmtree(path)
                except OSError as error:
                    errors.append(f"{label} cleanup failed for {path}: {error}")
            if path.exists():
                errors.append(f"{label} cleanup left {path}")
        return errors

    def _write_report(self, *, preserve: bool = False) -> Path:
        content = json.dumps(self.report, indent=2, default=str) + "\n"
        report_path = self.workdir / "report.json"
        if self.workdir.exists():
            fd = os.open(report_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
            report_path.chmod(0o600)
            self.report_path = report_path
        if preserve:
            report_dir = Path(os.environ.get("FUDGE_E2E_REPORT_DIR") or DEFAULT_REPORT_DIR)
            report_dir.mkdir(parents=True, exist_ok=True)
            try:
                report_dir.chmod(0o700)
            except OSError:
                pass
            preserved = report_dir / (
                f"fudge-e2e-report-{self.fixture.profile.name}-{self.fixture.run_id}-{secrets.token_hex(4)}.json"
            )
            fd = os.open(preserved, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
            preserved.chmod(0o600)
            self.report_path = preserved
        return self.report_path or report_path

    def _print_failure_summary(self) -> None:
        errors = "; ".join(str(item) for item in self.report.get("errors", []))
        timings = self.report.get("timings", {})
        print(
            f"e2e failure profile={self.fixture.profile.name} run_id={self.fixture.run_id} "
            f"phase={self.report.get('active_phase', '')!r} errors={errors} "
            f"timings={timings} report={self.report_path}",
            flush=True,
        )

    @staticmethod
    def _selected_phases() -> set[str] | None:
        raw = os.environ.get("FUDGE_E2E_PHASES", "").strip()
        if not raw:
            return None
        names = [part.strip() for part in raw.split(",") if part.strip()]
        known = {name for name, _attr in PHASES}
        unknown = [name for name in names if name not in known and name != "setup"]
        if unknown:
            raise HarnessError(f"unknown FUDGE_E2E_PHASES entries: {', '.join(unknown)}")
        return set(names)

    def _finalize(self, primary_failed: bool) -> BaseException | None:
        teardown_error: BaseException | None = None
        try:
            self.teardown(cleanup_workdir=False)
        except BaseException as error:
            teardown_error = error
            self.report["errors"].append(f"teardown: {error}")
        self.report["duration_seconds"] = round(time.monotonic() - self.started, 1)
        cleanup_errors = self._cleanup_temp_paths(workdir=True)
        if cleanup_errors:
            self.report["errors"].extend(cleanup_errors)
            if teardown_error is None and not primary_failed:
                teardown_error = HarnessError("; ".join(cleanup_errors))
        failed = primary_failed or teardown_error is not None or bool(self.report["errors"])
        self._write_report(preserve=failed or self._owns_workdir or bool(os.environ.get("FUDGE_E2E_REPORT_DIR")))
        if failed:
            self._print_failure_summary()
        return teardown_error

    def __enter__(self) -> "LiveSuite":
        self.phase("setup", self.setup)
        self.test_started = True
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None and not self.report["errors"]:
            self.report["errors"].append(f"{exc_type.__name__}: {exc}")
        teardown_error = self._finalize(exc_type is not None)
        if teardown_error is not None and exc_type is None:
            raise teardown_error
        return False

    def run(self) -> dict:
        primary_error: BaseException | None = None
        try:
            selected = self._selected_phases()
            self.begin(selected)
            for name, attribute in PHASES:
                if selected is None or name in selected:
                    self.phase(name, getattr(self, attribute))
        except BaseException as error:
            primary_error = error
            self.report["errors"].append(f"{type(error).__name__}: {error}")
            raise
        finally:
            teardown_error = self._finalize(primary_error is not None)
            if teardown_error is not None and primary_error is None:
                raise teardown_error
        return self.report
