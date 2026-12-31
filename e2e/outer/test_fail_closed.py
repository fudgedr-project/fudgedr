"""Outer e2e proofs for fail-closed identity, ownership, cleanup, and lock cases (TST-021, TST-023)."""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from harness import hosts
from harness.lock import OwnershipLock, OwnershipLost
from harness.s3 import S3Client
from harness.session import Fixture, HostSpec, new_fixture
from harness.ssh import FailClosed, HarnessError

pytestmark = pytest.mark.outer


def _iso(delta_seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)).isoformat()


def _fixture(tmp_path: Path) -> Fixture:
    fixture = new_fixture(tmp_path)
    assert 2 <= len(fixture.hosts) <= 4
    hosts = tuple(HostSpec(host.key, host.target, host.ip) for host in fixture.hosts)
    rebuilt = Fixture(
        session=fixture.session,
        run_id=fixture.run_id,
        workdir=fixture.workdir,
        profile=fixture.profile,
        hosts=hosts,
    )
    assert rebuilt.shared_drill_staging == fixture.shared_drill_staging
    assert rebuilt.single_host_production == fixture.single_host_production
    assert rebuilt.prod_machines == fixture.prod_machines
    return rebuilt


def _materialized(tmp_path: Path, fixture: Fixture, *, prod_context: str | None = None, staging_context: str | None = None, bucket: str | None = None):
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    prod_context = prod_context or fixture.prod_context
    staging_context = staging_context or fixture.staging_context
    bucket = bucket or fixture.logical_bucket
    endpoint = "http://127.0.0.1:18080"
    base = (
        f'name = "{fixture.project}"\n'
        f'live_context = "{fixture.staging_context}"\n'
        f'endpoint = "{endpoint}"\n'
        f'bucket = "{bucket}"\n'
    )
    prod_lines = [
        f'uncloud_context = "{prod_context}"',
        f'ssh = "{fixture.coordinator_host.ssh}"',
    ]
    if fixture.peer_host is not None:
        prod_lines.append(f'ssh = "{fixture.peer_host.ssh}"')
    prod_lines.append(f'host = "{fixture.drill_host.ssh}"')
    prod = "\n".join(prod_lines) + "\n"
    staging = (
        f'uncloud_context = "{staging_context}"\n'
        f'ssh = "{fixture.staging_host.ssh}"\n'
    )
    (repo / "fudge.toml").write_text(base, encoding="utf-8")
    (repo / "fudge.production.toml").write_text(prod, encoding="utf-8")
    (repo / "fudge.staging.toml").write_text(staging, encoding="utf-8")
    config_path = tmp_path / "gateway.json"
    config_path.write_text(json.dumps({
        "upstream_endpoint": fixture.session["s3_endpoint"],
        "upstream_bucket": fixture.upstream_bucket,
        "prefix": fixture.upstream_prefix,
        "logical_bucket": fixture.logical_bucket,
    }), encoding="utf-8")
    gateway = SimpleNamespace(
        endpoint=endpoint,
        config_path=config_path,
        fixture=SimpleNamespace(
            upstream_bucket=fixture.upstream_bucket,
            upstream_prefix=fixture.upstream_prefix,
        ),
    )
    return SimpleNamespace(repo_dir=repo, gateway=gateway)


def _healthchecks_empty(monkeypatch) -> None:
    monkeypatch.setattr(hosts, "healthchecks_request", lambda *args, **kwargs: json.dumps({"checks": []}).encode())


def _valid_host_info(host) -> dict:
    return {
        "hostname": host.hostname,
        "os_release": 'ID=debian\nVERSION_ID="13"\n',
        "docker_active": True,
        "uncloud_active": True,
        "uncloud_socket": True,
        "uncloud_machine": {"name": "", "id": ""},
        "uncloudd_version": "Version: 0.22.0",
        "binaries": {"/usr/local/bin/fudge": True, "/usr/local/bin/restic": True},
    }


def _isolated_lock_key() -> str:
    """Return a per-test lock key so outer proofs never touch the global lock."""
    return f"_e2e-locks/outer-test-{secrets.token_hex(8)}.json"


def _lock_s3_client(fixture: Fixture) -> S3Client:
    return S3Client(
        fixture.session["s3_endpoint"],
        fixture.upstream_bucket,
        fixture.session["s3_access_key"],
        fixture.session["s3_access_secret"],
    )


def _delete_lock(fixture: Fixture, key: str) -> None:
    client = _lock_s3_client(fixture)
    try:
        response = client.delete_object(key)
    finally:
        client.close()
    if not response.ok and not response.not_found:
        raise HarnessError(f"delete outer lock {key} failed: {response.text}")


def _put_lock(fixture: Fixture, body: str, key: str) -> None:
    client = _lock_s3_client(fixture)
    try:
        response = client.put_object(key, body)
    finally:
        client.close()
    if not response.ok:
        raise HarnessError(f"put outer lock {key} failed: {response.text}")


def test_target_context_s3_bucket_and_host_inventory_fail_closed(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    fixture.session.pop("healthchecks_api_key", None)
    _healthchecks_empty(monkeypatch)

    mat = _materialized(tmp_path, fixture, prod_context="wrong-context")
    with pytest.raises(FailClosed, match="identity mismatch"):
        hosts.check_identity(fixture, mat, SimpleNamespace())

    mat = _materialized(tmp_path, fixture)
    config = json.loads(mat.gateway.config_path.read_text(encoding="utf-8"))
    config["upstream_bucket"] = "wrong-bucket"
    mat.gateway.config_path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(FailClosed, match="upstream_bucket"):
        hosts.check_identity(fixture, mat, SimpleNamespace())

    mat = _materialized(tmp_path, fixture)
    config = json.loads(mat.gateway.config_path.read_text(encoding="utf-8"))
    config["upstream_endpoint"] = "https://wrong.example.test"
    mat.gateway.config_path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(FailClosed, match="upstream_endpoint"):
        hosts.check_identity(fixture, mat, SimpleNamespace())

    mat = _materialized(tmp_path, fixture)
    config = json.loads(mat.gateway.config_path.read_text(encoding="utf-8"))
    config["prefix"] = "wrong-prefix"
    mat.gateway.config_path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(FailClosed, match="upstream prefix"):
        hosts.check_identity(fixture, mat, SimpleNamespace())

    mat = _materialized(tmp_path, fixture)
    prod_path = mat.repo_dir / "fudge.production.toml"
    prod_path.write_text(
        prod_path.read_text(encoding="utf-8") + '\n[hosts.extra]\nssh = "root@10.9.9.9"\n',
        encoding="utf-8",
    )
    with pytest.raises(FailClosed, match="undeclared host"):
        hosts.check_identity(fixture, mat, SimpleNamespace())

    mat = _materialized(tmp_path, fixture)
    def wrong_host(ssh, host):
        info = _valid_host_info(host)
        if host.ssh == fixture.app_host.ssh:
            info["hostname"] = "wrong-host"
        return info
    monkeypatch.setattr(hosts, "host_inspect", wrong_host)
    with pytest.raises(FailClosed, match=fixture.app_host.ip):
        hosts.check_identity(fixture, mat, SimpleNamespace())
    # The standalone drill host must not require Uncloud daemon/socket/version.
    drill_info = _valid_host_info(fixture.drill_host)
    drill_info.update({
        "uncloud_active": False,
        "uncloud_socket": False,
        "uncloudd_version": "Version: 0.22.0",
    })

    def drill_ok(ssh, host):
        if host.ssh == fixture.drill_host.ssh:
            return drill_info
        return _valid_host_info(host)

    monkeypatch.setattr(hosts, "host_inspect", drill_ok)
    assert hosts.check_identity(fixture, mat, SimpleNamespace())["inventory"]

    def unreachable(ssh, host):
        raise FailClosed(f"ssh unreachable for {host.ip}")
    monkeypatch.setattr(hosts, "host_inspect", unreachable)
    with pytest.raises(FailClosed, match="unreachable"):
        hosts.check_identity(fixture, mat, SimpleNamespace())

    def uninspectable(ssh, host):
        raise FailClosed(f"cannot inspect {host.ip}")
    monkeypatch.setattr(hosts, "host_inspect", uninspectable)
    with pytest.raises(FailClosed, match="cannot inspect"):
        hosts.check_identity(fixture, mat, SimpleNamespace())


def test_upstream_bucket_scope_fails_closed_before_write(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    monkeypatch.delenv("FUDGE_E2E_CREDENTIALS_FILE", raising=False)
    calls: list[list[str]] = []

    def fake_aws(fix, args, **kwargs):
        calls.append(args)
        return SimpleNamespace(returncode=0, stdout="{}", stderr="")

    monkeypatch.setattr(hosts, "_upstream_aws", fake_aws)
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", fixture.upstream_bucket)
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_S3_ENDPOINT", fixture.session["s3_endpoint"])

    # Missing expected bucket or endpoint fails closed before any AWS call.
    monkeypatch.delenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", raising=False)
    with pytest.raises(FailClosed, match="FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET"):
        hosts.verify_upstream_scope(fixture)
    assert calls == []

    monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", fixture.upstream_bucket)
    monkeypatch.delenv("FUDGE_E2E_EXPECTED_S3_ENDPOINT", raising=False)
    with pytest.raises(FailClosed, match="FUDGE_E2E_EXPECTED_S3_ENDPOINT"):
        hosts.verify_upstream_scope(fixture)
    assert calls == []

    # Wrong endpoint or bucket (including a plausible fudge-e2e-* bucket) fails closed.
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", fixture.upstream_bucket)
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_S3_ENDPOINT", "https://s3.other.test")
    with pytest.raises(FailClosed, match="FUDGE_E2E_EXPECTED_S3_ENDPOINT"):
        hosts.verify_upstream_scope(fixture)
    assert calls == []

    monkeypatch.setenv("FUDGE_E2E_EXPECTED_S3_ENDPOINT", fixture.session["s3_endpoint"])
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", "fudge-e2e-other")
    with pytest.raises(FailClosed, match="FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET"):
        hosts.verify_upstream_scope(fixture)
    assert calls == []

    monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", "fudge-e2e-prod")
    production_bucket = Fixture(
        session={**fixture.session, "s3_bucket": "production-dr-bucket"},
        run_id=fixture.run_id,
        workdir=fixture.workdir,
        profile=fixture.profile,
        hosts=fixture.hosts,
    )
    with pytest.raises(FailClosed, match="FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET"):
        hosts.verify_upstream_scope(production_bucket)
    assert calls == []

    monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", fixture.upstream_bucket)

    def non_empty_aws(fix, args, **kwargs):
        calls.append(args)
        if "head-bucket" in args:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps({
                "Contents": [{"Key": f"{fix.upstream_prefix}/runs/existing.json"}],
                "IsTruncated": False,
            }),
            stderr="",
        )

    monkeypatch.setattr(hosts, "_upstream_aws", non_empty_aws)
    with pytest.raises(FailClosed, match="not empty"):
        hosts.verify_upstream_scope(fixture)
    assert all("put-object" not in args and "delete-object" not in args for args in calls)


def test_healthchecks_collision_and_scope_fail_closed(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    fixture.session["healthchecks_api_key"] = "hc-test-key"
    mat = _materialized(tmp_path, fixture)
    for tags in ("", "fudgedr", "fudgedr-e2e", f"prod,fudgedr"):
        payload = {"checks": [{"slug": fixture.healthcheck_slugs[0], "name": "production-check", "tags": tags}]}
        monkeypatch.setattr(hosts, "healthchecks_request", lambda *args, **kwargs: json.dumps(payload).encode())
        with pytest.raises(FailClosed, match="collision"):
            hosts.check_identity(fixture, mat, SimpleNamespace())
    # An untagged check whose name equals the slug must still fail closed.
    payload = {"checks": [{"slug": fixture.healthcheck_slugs[0], "name": fixture.healthcheck_slugs[0], "tags": ""}]}
    monkeypatch.setattr(hosts, "healthchecks_request", lambda *args, **kwargs: json.dumps(payload).encode())
    with pytest.raises(FailClosed, match="collision"):
        hosts.check_identity(fixture, mat, SimpleNamespace())
    # A check carrying this run's exact ownership tag is recognized as test-owned.
    owned = {"checks": [{"slug": fixture.healthcheck_slugs[0], "name": "run-check", "tags": fixture.healthcheck_tag}]}
    monkeypatch.setattr(hosts, "healthchecks_request", lambda *args, **kwargs: json.dumps(owned).encode())

    def valid_info(ssh, host):
        info = _valid_host_info(host)
        if "drill" in host.roles and "staging" not in host.roles:
            info["uncloud_active"] = False
            info["uncloud_socket"] = False
        return info

    monkeypatch.setattr(hosts, "host_inspect", valid_info)
    assert hosts.check_identity(fixture, mat, SimpleNamespace())["inventory"]
    # Optional healthchecks: no API key means no healthchecks call is required.
    fixture.session.pop("healthchecks_api_key", None)
    def unexpected(*args, **kwargs):
        raise AssertionError("healthchecks must not be called without credentials")
    monkeypatch.setattr(hosts, "healthchecks_request", unexpected)
    monkeypatch.setattr(hosts, "host_inspect", valid_info)
    assert hosts.check_identity(fixture, mat, SimpleNamespace())["inventory"]


def test_ambiguous_state_and_preserved_unrelated_state(tmp_path):
    fixture = _fixture(tmp_path)
    info = {
        "uncloud_machine": {"name": ""},
        "fudge_dirs": ["/etc/fudge/unrelated-keep", "/etc/fudge/fudge-e2e-nextcloud-production"],
        "units": [],
        "active_units": [],
        "containers": [
            {"id": "1", "names": "unrelated-container", "labels": {"fudge.e2e.unrelated": "1"}},
            {"id": "2", "names": "app-ambiguous", "labels": {}},
        ],
        "volumes": [{"name": fixture.unrelated_resource, "labels": {"fudge.e2e.unrelated": "1"}, "mountpoint": ""}],
        "ssh_files": [],
        "authorized_keys": [f"ssh-ed25519 AAAA unrelated-keep"],
        "srv_nextcloud": ["/srv/nextcloud/unrelated-keep"],
        "safety_paths": [],
        "scratch": [],
    }
    classification = hosts.classify_inspect(fixture, fixture.app_host, info)
    assert classification["ambiguous"]
    assert "dir:/etc/fudge/fudge-e2e-nextcloud-production" in classification["test_owned"]
    assert "dir:/etc/fudge/unrelated-keep" in classification["preserved"]
    assert "path:/srv/nextcloud/unrelated-keep" in classification["preserved"]
    assert "authorized_keys:unrelated" in classification["preserved"]

    class NoSSH:
        def run(self, *args, **kwargs):
            raise AssertionError("cleanup must not mutate ambiguous state")
        def output(self, *args, **kwargs):
            raise AssertionError("cleanup must not mutate ambiguous state")
    with pytest.raises(FailClosed, match="ambiguous"):
        hosts.cleanup_host(NoSSH(), fixture.app_host, fixture, classification, reset_uncloud=False)

    clean = dict(info)
    clean["containers"] = [info["containers"][0]]
    clean["fudge_dirs"] = ["/etc/fudge/unrelated-keep"]
    clean["srv_nextcloud"] = ["/srv/nextcloud/unrelated-keep"]
    clean["authorized_keys"] = ["ssh-ed25519 AAAA unrelated-keep"]
    clean_classification = hosts.classify_inspect(fixture, fixture.app_host, clean)
    assert clean_classification["ambiguous"] == []
    assert clean_classification["test_owned"] == []
    assert hosts.cleanup_host(NoSSH(), fixture.app_host, fixture, clean_classification, reset_uncloud=False) is False


def test_clean_baseline_and_cleanup_failures_fail_closed(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    host = fixture.coordinator_host
    info = _valid_host_info(host)
    info["fudge_dirs"] = ["/etc/fudge/fudge-e2e-nextcloud-production"]
    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, h: info)
    with pytest.raises(FailClosed, match="clean baseline failed"):
        hosts.verify_baseline(SimpleNamespace(), host, fixture)

    # Cleanup script failure fails closed.
    class FailingSSH:
        def run(self, *args, **kwargs):
            raise HarnessError("cleanup command failed")
        def output(self, *args, **kwargs):
            return ""
    classification = {"ambiguous": [], "test_owned": ["dir:/etc/fudge/fudge-e2e-nextcloud-production"], "preserved": []}
    with pytest.raises(HarnessError, match="cleanup command failed"):
        hosts.cleanup_host(FailingSSH(), host, fixture, classification, reset_uncloud=False)

    # Cleanup timeout fails closed.
    class TimeoutSSH:
        def run(self, *args, **kwargs):
            raise subprocess.TimeoutExpired(cmd="ssh", timeout=1)
        def output(self, *args, **kwargs):
            return ""
    with pytest.raises((subprocess.TimeoutExpired, HarnessError)):
        hosts.cleanup_host(TimeoutSSH(), host, fixture, classification, reset_uncloud=False)


@pytest.mark.outer_live
def test_ownership_lock_held_unverifiable_and_takeover(tmp_path):
    fixture = _fixture(tmp_path)
    key = _isolated_lock_key()
    _delete_lock(fixture, key)
    try:
        lock_a = OwnershipLock(fixture, key=key)
        try:
            lock_a.acquire()
            lock_b = OwnershipLock(fixture, key=key)
            with pytest.raises(FailClosed, match="held by active invocation"):
                lock_b.acquire()
        finally:
            lock_a.release()

        # Expired lock whose previous invocation is still active.
        _put_lock(fixture, json.dumps({
            "invocation_id": "active-previous", "hostname": socket.gethostname(), "pid": 4242,
            "acquired_at": _iso(-3600), "heartbeat_at": _iso(-3600), "expires_at": _iso(-60), "ttl_seconds": 120,
        }), key)
        with pytest.raises(FailClosed, match="still active"):
            OwnershipLock(fixture, key=key, pid_check=lambda pid: True).acquire()
        _delete_lock(fixture, key)

        # Expired lock owned by an unverifiable host/pid includes a recovery hint.
        _put_lock(fixture, json.dumps({
            "invocation_id": "unverifiable-previous", "hostname": "some-other-host", "pid": 1,
            "acquired_at": _iso(-3600), "heartbeat_at": _iso(-3600), "expires_at": _iso(-60), "ttl_seconds": 120,
        }), key)
        with pytest.raises(FailClosed, match="unverifiable") as error:
            OwnershipLock(fixture, key=key, pid_check=lambda pid: True).acquire()
        message = str(error.value).lower()
        assert key in str(error.value)
        assert "delete" in message or "remove" in message
        _delete_lock(fixture, key)

        # Unreadable lock body fails closed.
        _put_lock(fixture, "not-json", key)
        with pytest.raises(FailClosed, match="unreadable"):
            OwnershipLock(fixture, key=key).acquire()
        _delete_lock(fixture, key)

        # Expired lock whose previous invocation is confirmed inactive may be taken over.
        _put_lock(fixture, json.dumps({
            "invocation_id": "inactive-previous", "hostname": socket.gethostname(), "pid": 4242,
            "acquired_at": _iso(-3600), "heartbeat_at": _iso(-3600), "expires_at": _iso(-60), "ttl_seconds": 120,
        }), key)
        lock_c = OwnershipLock(fixture, key=key, pid_check=lambda pid: False)
        try:
            lock_c.acquire()
            current, _ = lock_c.read_lock()
            assert current["invocation_id"] == lock_c.invocation_id
        finally:
            lock_c.release()
    finally:
        _delete_lock(fixture, key)


@pytest.mark.outer_live
def test_lost_ownership_aborts_before_mutation(tmp_path):
    fixture = _fixture(tmp_path)
    key = _isolated_lock_key()
    _delete_lock(fixture, key)
    lock = OwnershipLock(fixture, key=key)
    try:
        lock.acquire()
        _put_lock(fixture, json.dumps({
            "invocation_id": "other-invocation", "hostname": socket.gethostname(), "pid": os.getpid(),
            "acquired_at": _iso(0), "heartbeat_at": _iso(0), "expires_at": _iso(3600), "ttl_seconds": 120,
        }), key)
        with pytest.raises(OwnershipLost):
            lock.verify()

        class NoMutationSSH:
            def run(self, *args, **kwargs):
                raise AssertionError("cleanup must not mutate after ownership loss")
            def output(self, *args, **kwargs):
                raise AssertionError("cleanup must not mutate after ownership loss")
        classification = {"ambiguous": [], "test_owned": ["dir:/etc/fudge/fudge-e2e-nextcloud-production"], "preserved": []}
        with pytest.raises(OwnershipLost):
            hosts.cleanup_host(NoMutationSSH(), fixture.coordinator_host, fixture, classification, reset_uncloud=False, lock=lock)
    finally:
        lock.release()
        _delete_lock(fixture, key)


def test_overlapping_host_inventories_conflict_and_reordered_keys_match(tmp_path, monkeypatch):
    from harness.lock import lock_key_for_fixture, lock_keys_for_fixture
    from harness.session import acquire_host_group_lock, release_host_group_lock

    hosts_a = ("root@100.64.0.1", "root@100.64.0.2", "root@100.64.0.3", "root@100.64.0.4")
    fixture_a = _fixture(tmp_path / "a")
    fixture_a = Fixture(
        session=fixture_a.session, run_id="run-outer-lock-a", workdir=tmp_path / "wa",
        profile=fixture_a.profile, hosts=hosts_a,
    )
    fixture_reordered = Fixture(
        session=fixture_a.session, run_id="run-outer-lock-b", workdir=tmp_path / "wb",
        profile=fixture_a.profile, hosts=tuple(reversed(hosts_a)),
    )
    fixture_overlap = Fixture(
        session=fixture_a.session, run_id="run-outer-lock-c", workdir=tmp_path / "wc",
        profile=fixture_a.profile,
        hosts=("root@100.64.0.4", "root@100.64.0.5", "root@100.64.0.6", "root@100.64.0.7"),
    )
    assert lock_key_for_fixture(fixture_a) == lock_key_for_fixture(fixture_reordered)
    assert set(lock_keys_for_fixture(fixture_a)) == set(lock_keys_for_fixture(fixture_reordered))
    assert set(lock_keys_for_fixture(fixture_a)) & set(lock_keys_for_fixture(fixture_overlap))

    monkeypatch.setenv("FUDGE_E2E_LOCK_DIR", str(tmp_path / "host-locks"))
    monkeypatch.setenv("FUDGE_E2E_HOST_LOCK_TIMEOUT", "0.2")
    held = acquire_host_group_lock(fixture_a, timeout=0.2)
    try:
        with pytest.raises(RuntimeError, match="timed out waiting for e2e host lock"):
            acquire_host_group_lock(fixture_reordered, timeout=0.2)
        with pytest.raises(RuntimeError, match="timed out waiting for e2e host lock"):
            acquire_host_group_lock(fixture_overlap, timeout=0.2)
    finally:
        release_host_group_lock(held)


def test_teardown_with_lost_or_unverifiable_lock_does_not_mutate(tmp_path, monkeypatch):
    import harness.suite as suite_mod
    from harness.lock import OwnershipLost, TransientLockError

    class NoMutationGateway:
        deadline = None

        def __init__(self):
            self.cleanup_calls = 0
            self.stop_calls = 0

        def cleanup(self):
            self.cleanup_calls += 1
            raise AssertionError("gateway cleanup must not run without verified ownership")

        def stop(self):
            self.stop_calls += 1

    for error in (OwnershipLost("ownership lost"), TransientLockError("lock unverifiable")):
        fixture = _fixture(tmp_path / type(error).__name__)
        suite = suite_mod.LiveSuite(fixture=fixture)
        suite.setup_complete = True
        suite.mat = SimpleNamespace()
        suite.gateway = NoMutationGateway()
        suite.lock_acquired = True

        class FailingVerifyLock:
            def __init__(self, raised):
                self.raised = raised
                self.release_calls = 0

            def verify(self):
                raise self.raised

            def release(self):
                self.release_calls += 1

        monkeypatch.setattr(
            hosts, "cleanup_all_hosts",
            lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("host cleanup must not run")),
        )
        monkeypatch.setattr(
            suite_mod, "delete_test_healthchecks",
            lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("healthchecks delete must not run")),
        )
        lock = FailingVerifyLock(error)
        suite.lock = lock
        with pytest.raises(HarnessError, match="ownership verification failed"):
            suite.teardown(cleanup_workdir=False)
        assert suite.gateway.cleanup_calls == 0
        assert suite.gateway.stop_calls == 1
        assert lock.release_calls == 0
