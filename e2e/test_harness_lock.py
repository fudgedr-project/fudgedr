"""Tests for e2e ownership locks and per-run lock namespaces."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import time
from datetime import datetime, timedelta, timezone

import pytest

import harness.lock as lock_mod
from harness.lock import OwnershipLost
from harness.ssh import FailClosed

from harness_test_support import LOCK_KEY, _install_fake_aws, _unit_fixture


def _iso(delta_seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)).isoformat()


def _lock_request_count(fake, op, key):
    return len([item for item in fake.state()["requests"] if item["op"] == op and item["key"] == key])


def test_lock_acquire_probes_conditionals_cleans_probes_and_releases(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-ok")
    fake = _install_fake_aws(tmp_path, monkeypatch).attach(fixture)
    lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, ttl_seconds=120, retry_sleep=lambda seconds: None)
    lock.acquire()
    try:
        objects = fake.state()["objects"]
        assert LOCK_KEY in objects and lock.invocation_id in objects[LOCK_KEY]["body"]
        probe_prefix = lock_mod.per_run_lock_namespace(fixture) + "probe-"
        probe_keys = [key for key in objects if key.startswith(probe_prefix)]
        assert probe_keys == []
        probe_requests = [
            request for request in fake.state()["requests"]
            if request["op"] == "put-object" and request["key"].startswith(probe_prefix)
        ]
        assert probe_requests
    finally:
        lock.release()
    assert LOCK_KEY not in fake.state()["objects"]


def test_lock_rejects_empty_etag_and_cleans_probe(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-empty")
    fake = _install_fake_aws(tmp_path, monkeypatch, empty_etag=True).attach(fixture)
    lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, retry_sleep=lambda seconds: None)
    with pytest.raises(FailClosed, match=r"(?i)etag"):
        lock.acquire()
    objects = fake.state()["objects"]
    assert LOCK_KEY not in objects
    assert not any(key.startswith(lock_mod.per_run_lock_namespace(fixture) + "probe-") for key in objects)


def test_lock_rejects_provider_ignoring_preconditions_and_cleans_probe(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-probe")
    fake = _install_fake_aws(tmp_path, monkeypatch, ignore_preconditions=True).attach(fixture)
    lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, retry_sleep=lambda seconds: None)
    with pytest.raises(FailClosed, match=r"(?i)precondition|conditional|probe"):
        lock.acquire()
    objects = fake.state()["objects"]
    assert LOCK_KEY not in objects
    assert not any(key.startswith(lock_mod.per_run_lock_namespace(fixture) + "probe-") for key in objects)


def test_lock_ambiguous_probe_create_heads_and_cleans_with_fresh_context(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-ambiguous")
    fake = _install_fake_aws(tmp_path, monkeypatch, ambiguous_create=True).attach(fixture)
    lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, retry_sleep=lambda seconds: None)
    with pytest.raises(FailClosed, match="probe create failed"):
        lock.acquire()
    objects = fake.state()["objects"]
    assert LOCK_KEY not in objects
    assert not any(key.startswith(lock_mod.per_run_lock_namespace(fixture) + "probe-") for key in objects)
    probe_requests = [
        request for request in fake.state()["requests"]
        if request["key"].startswith(lock_mod.per_run_lock_namespace(fixture) + "probe-")
    ]
    assert [request["op"] for request in probe_requests].count("put-object") == 1
    assert any(request["op"] == "head-object" for request in probe_requests)
    assert any(request["op"] == "delete-object" for request in probe_requests)

    # Cleanup must use a fresh deadline even if the lock deadline expired during create.
    (tmp_path / "expired").mkdir(parents=True, exist_ok=True)
    fixture2 = _unit_fixture(tmp_path / "expired", monkeypatch, run_id="run-lock-ambiguous-expired")
    fake2 = _install_fake_aws(tmp_path / "expired", monkeypatch, ambiguous_create=True).attach(fixture2)
    lock2 = lock_mod.OwnershipLock(fixture2, key=LOCK_KEY, retry_sleep=lambda seconds: None)
    original_put = lock2._put_object

    def ambiguous_then_expire(key, body, **kwargs):
        original_put(key, body, **kwargs)
        lock2.deadline = time.monotonic() - 1
        return False, None, "ambiguous create response"

    monkeypatch.setattr(lock2, "_put_object", ambiguous_then_expire)
    with pytest.raises(FailClosed, match="probe create failed"):
        lock2._probe_conditional_support()
    assert not any(
        key.startswith(lock_mod.per_run_lock_namespace(fixture2) + "probe-")
        for key in fake2.state()["objects"]
    )


def test_lock_heartbeat_retries_and_records_transient_failure(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-hb")
    fake = _install_fake_aws(
        tmp_path, monkeypatch,
        fail=[{
            "id": "hb-transient", "op": "get-object", "key": LOCK_KEY,
            "count": 1, "rc": 255, "stderr": "Could not connect to the endpoint URL",
        }],
    ).attach(fixture)
    lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, ttl_seconds=120, retry_sleep=lambda seconds: None)
    lock.acquire()
    try:
        before = _lock_request_count(fake, "get-object", LOCK_KEY)
        lock.heartbeat()
        after = _lock_request_count(fake, "get-object", LOCK_KEY)
        assert after - before >= 2
        assert lock.lost is False
        assert lock.transient_errors
    finally:
        lock.release()


def test_lock_verify_transient_retries_are_bounded_and_keep_ownership(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-verify")
    fake = _install_fake_aws(
        tmp_path, monkeypatch,
        fail=[{
            "id": "verify-transient", "op": "get-object", "key": LOCK_KEY,
            "count": 99, "rc": 255, "stderr": "Could not connect to the endpoint URL",
        }],
    ).attach(fixture)
    lock = lock_mod.OwnershipLock(
        fixture, key=LOCK_KEY, transient_retries=2, retry_sleep=lambda seconds: None,
    )
    lock.acquire()
    try:
        before = _lock_request_count(fake, "get-object", LOCK_KEY)
        with pytest.raises(lock_mod.TransientLockError):
            lock.verify()
        after = _lock_request_count(fake, "get-object", LOCK_KEY)
        assert 1 < after - before <= 4
        assert lock.lost is False
        assert lock.transient_errors
    finally:
        lock.release()
    assert LOCK_KEY not in fake.state()["objects"]


def test_lock_verify_caches_within_ttl_and_rechecks_after_expiry(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-verify-cache")
    fake = _install_fake_aws(tmp_path, monkeypatch).attach(fixture)
    lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, retry_sleep=lambda seconds: None)
    lock.acquire()
    try:
        before = _lock_request_count(fake, "get-object", LOCK_KEY)
        lock.verify()
        lock.verify()
        lock.verify()
        assert _lock_request_count(fake, "get-object", LOCK_KEY) - before == 1

        # A cached success must not mask ownership loss once the short TTL expires.
        other = json.dumps({
            "invocation_id": "other-invocation", "hostname": socket.gethostname(), "pid": os.getpid(),
            "acquired_at": _iso(0), "heartbeat_at": _iso(0), "expires_at": _iso(3600), "ttl_seconds": 120,
        })
        fake.set_object(LOCK_KEY, other, '"other-etag"')
        lock._verified_at = time.monotonic() - lock_mod.VERIFY_CACHE_TTL - 1
        with pytest.raises(OwnershipLost):
            lock.verify()
        assert lock.lost is True
    finally:
        lock.release()


def test_lock_confirmed_loss_sets_lost_and_release_ignores_cas_conflict(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-loss")
    fake = _install_fake_aws(tmp_path, monkeypatch).attach(fixture)
    lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, retry_sleep=lambda seconds: None)
    lock.acquire()
    other = json.dumps({
        "invocation_id": "other-invocation", "hostname": socket.gethostname(), "pid": os.getpid(),
        "acquired_at": _iso(0), "heartbeat_at": _iso(0), "expires_at": _iso(3600), "ttl_seconds": 120,
    })
    fake.set_object(LOCK_KEY, other, '"other-etag"')
    with pytest.raises(OwnershipLost):
        lock.verify()
    assert lock.lost is True
    lock.release()
    objects = fake.state()["objects"]
    assert LOCK_KEY in objects and objects[LOCK_KEY]["body"] == other


def test_lock_heartbeat_confirmed_loss_sets_lost(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-hb-loss")
    fake = _install_fake_aws(tmp_path, monkeypatch).attach(fixture)
    lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, retry_sleep=lambda seconds: None)
    lock.acquire()
    other = json.dumps({
        "invocation_id": "other-invocation", "hostname": socket.gethostname(), "pid": os.getpid(),
        "acquired_at": _iso(0), "heartbeat_at": _iso(0), "expires_at": _iso(3600), "ttl_seconds": 120,
    })
    fake.set_object(LOCK_KEY, other, '"other-etag"')
    try:
        lock.heartbeat()
    except OwnershipLost:
        pass
    assert lock.lost is True
    lock.release()


def test_lock_release_after_failed_heartbeat_still_cas_deletes(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-release")
    fake = _install_fake_aws(
        tmp_path, monkeypatch,
        fail=[{
            "id": "release-transient", "op": "get-object", "key": LOCK_KEY,
            "count": 99, "rc": 255, "stderr": "Could not connect to the endpoint URL",
        }],
    ).attach(fixture)
    lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, retry_sleep=lambda seconds: None)
    lock.acquire()
    try:
        lock.heartbeat()
    except Exception:
        pass
    assert LOCK_KEY in fake.state()["objects"]
    lock.release()
    assert LOCK_KEY not in fake.state()["objects"]


def test_lock_unverifiable_recovery_hint_and_pid_liveness_injection(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-pid")
    fake = _install_fake_aws(tmp_path, monkeypatch).attach(fixture)
    expired = json.dumps({
        "invocation_id": "unverifiable-previous", "hostname": "some-other-host", "pid": 4242,
        "acquired_at": _iso(-3600), "heartbeat_at": _iso(-3600), "expires_at": _iso(-60), "ttl_seconds": 120,
    })
    fake.set_object(LOCK_KEY, expired, '"etag-1"')
    with pytest.raises(FailClosed, match="unverifiable") as error:
        lock_mod.OwnershipLock(
            fixture, key=LOCK_KEY, pid_check=lambda pid: True, retry_sleep=lambda seconds: None,
        ).acquire()
    message = str(error.value)
    assert LOCK_KEY in message
    assert any(word in message.lower() for word in ("delete", "remove", "recover", "manual"))

    same_host = json.dumps({
        "invocation_id": "active-previous", "hostname": socket.gethostname(), "pid": 4242,
        "acquired_at": _iso(-3600), "heartbeat_at": _iso(-3600), "expires_at": _iso(-60), "ttl_seconds": 120,
    })
    fake.set_object(LOCK_KEY, same_host, '"etag-2"')
    seen = []
    with pytest.raises(FailClosed, match="still active"):
        lock_mod.OwnershipLock(
            fixture, key=LOCK_KEY,
            pid_check=lambda pid: seen.append(pid) or True,
            retry_sleep=lambda seconds: None,
        ).acquire()
    assert seen == [4242]

    fake.set_object(LOCK_KEY, same_host, '"etag-3"')
    takeover = lock_mod.OwnershipLock(
        fixture, key=LOCK_KEY, pid_check=lambda pid: False, retry_sleep=lambda seconds: None,
    )
    try:
        takeover.acquire()
        assert takeover.invocation_id in fake.state()["objects"][LOCK_KEY]["body"]
    finally:
        takeover.release()


def test_lock_keys_are_order_independent_and_overlap_detected(tmp_path, monkeypatch):
    hosts_a = ("root@100.64.0.1", "root@100.64.0.2", "root@100.64.0.3", "root@100.64.0.4")
    fixture_a = _unit_fixture(tmp_path / "a", monkeypatch, run_id="run-lock-a", hosts=hosts_a)
    fixture_reordered = _unit_fixture(
        tmp_path / "b", monkeypatch, run_id="run-lock-b", hosts=tuple(reversed(hosts_a))
    )
    fixture_overlap = _unit_fixture(
        tmp_path / "c", monkeypatch, run_id="run-lock-c",
        hosts=("root@100.64.0.4", "root@100.64.0.5", "root@100.64.0.6", "root@100.64.0.7"),
    )
    fixture_disjoint = _unit_fixture(
        tmp_path / "d", monkeypatch, run_id="run-lock-d",
        hosts=("root@100.64.0.8", "root@100.64.0.9", "root@100.64.0.10", "root@100.64.0.11"),
    )
    assert lock_mod.lock_key_for_fixture(fixture_a) == lock_mod.lock_key_for_fixture(fixture_reordered)
    assert set(lock_mod.lock_keys_for_fixture(fixture_a)) == set(
        lock_mod.lock_keys_for_fixture(fixture_reordered)
    )
    assert set(lock_mod.lock_keys_for_fixture(fixture_a)) & set(
        lock_mod.lock_keys_for_fixture(fixture_overlap)
    )
    assert not set(lock_mod.lock_keys_for_fixture(fixture_a)) & set(
        lock_mod.lock_keys_for_fixture(fixture_disjoint)
    )

    fake = _install_fake_aws(tmp_path, monkeypatch)
    for item in (fixture_a, fixture_reordered, fixture_overlap, fixture_disjoint):
        fake.attach(item)
    lock_a = lock_mod.OwnershipLock(
        fixture_a, keys=lock_mod.lock_keys_for_fixture(fixture_a), retry_sleep=lambda seconds: None
    )
    lock_a.acquire()
    try:
        lock_overlap = lock_mod.OwnershipLock(
            fixture_overlap,
            keys=lock_mod.lock_keys_for_fixture(fixture_overlap),
            retry_sleep=lambda seconds: None,
        )
        with pytest.raises(FailClosed, match="held by active invocation"):
            lock_overlap.acquire()
        lock_reordered = lock_mod.OwnershipLock(
            fixture_reordered,
            keys=lock_mod.lock_keys_for_fixture(fixture_reordered),
            retry_sleep=lambda seconds: None,
        )
        with pytest.raises(FailClosed, match="held by active invocation"):
            lock_reordered.acquire()
        lock_disjoint = lock_mod.OwnershipLock(
            fixture_disjoint,
            keys=lock_mod.lock_keys_for_fixture(fixture_disjoint),
            retry_sleep=lambda seconds: None,
        )
        lock_disjoint.acquire()
        lock_disjoint.release()
    finally:
        lock_a.release()
    objects = fake.state()["objects"]
    assert not any(key.startswith("_e2e-locks/fudge-e2e-host-") for key in objects)


def test_lock_rejects_provider_failing_current_conditional_delete(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-delete")
    for config in ({"fail_current_conditional_delete": True}, {"reject_conditional_delete": True}):
        case_dir = tmp_path / str(sorted(config)[0])
        case_dir.mkdir(parents=True, exist_ok=True)
        fake = _install_fake_aws(case_dir, monkeypatch, **config).attach(fixture)
        lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, retry_sleep=lambda seconds: None)
        with pytest.raises(FailClosed, match=r"(?i)conditional delete|stale delete"):
            lock.acquire()
        assert LOCK_KEY not in fake.state()["objects"]
        probe_deletes = [
            request for request in fake.state()["requests"]
            if request["op"] == "delete-object"
            and request["key"].startswith(lock_mod.per_run_lock_namespace(fixture) + "probe-")
        ]
        assert probe_deletes
        assert all("--if-match" in request["args"] for request in probe_deletes)


def test_lock_probe_namespace_is_per_run_and_cleaned_without_touching_global_locks(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-namespace")
    fake = _install_fake_aws(tmp_path, monkeypatch).attach(fixture)
    global_lock = "_e2e-locks/fudge-e2e-host-" + hashlib.sha256(b"root@100.64.0.1").hexdigest()[:16] + ".json"
    fake.set_object(global_lock, "{}", '"global-etag"')
    namespace = lock_mod.per_run_lock_namespace(fixture)
    fake.set_object(namespace + "probe-leftover", "{}", '"probe-etag"')
    lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, retry_sleep=lambda seconds: None)
    lock.acquire()
    lock.release()
    assert LOCK_KEY not in fake.state()["objects"]
    assert global_lock in fake.state()["objects"]
    deleted = lock_mod.cleanup_per_run_lock_namespace(fixture)
    assert deleted == 1
    objects = fake.state()["objects"]
    assert not any(key.startswith(namespace) for key in objects)
    assert global_lock in objects


def test_lock_release_fails_closed_when_conditional_delete_rejected(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-lock-release-reject")
    fake = _install_fake_aws(tmp_path, monkeypatch).attach(fixture)
    lock = lock_mod.OwnershipLock(fixture, key=LOCK_KEY, retry_sleep=lambda seconds: None)
    lock.acquire()
    fake.set_config(reject_conditional_delete=True)
    with pytest.raises(FailClosed, match="ownership lock release failed"):
        lock.release()
    assert LOCK_KEY in fake.state()["objects"]
    lock_deletes = [
        request for request in fake.state()["requests"]
        if request["op"] == "delete-object" and request["key"] == LOCK_KEY
    ]
    assert lock_deletes
    assert all("--if-match" in request["args"] for request in lock_deletes)
