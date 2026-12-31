"""Tests for e2e production snapshot hashing and diffing."""

from __future__ import annotations

import copy
import hashlib
import threading
import time
from types import SimpleNamespace

import pytest

import harness.snapshot as snapshot_mod
import harness.suite as suite_mod
from harness import hosts
from harness.ssh import FailClosed

from harness_test_support import _s3_mat, _unit_fixture, _valid_info


def test_production_snapshot_diff_allows_expected_deltas_only():
    before = {
        "hosts": {
            "10.0.0.1": {
                "containers": ["c1"],
                "volumes": ["v1"],
                "units": ["u1"],
                "active_units": ["u1"],
                "config_hashes": {"/etc/fudge/x": "aaa"},
            }
        },
        "s3_keys": ["runs/r1.json", "locks/lease.json", "state/prune.json"],
    }
    after = copy.deepcopy(before)
    added = ["locks/lease-new.json", "state/quiesce.json", "drills/offline/latest.json"]
    after["s3_keys"].extend(added)
    diff = snapshot_mod.diff_production_snapshots(before, after)
    assert diff["ok"] is True
    assert diff["unexpected"] == []
    assert set(diff["allowed"]) == set(added)
    assert snapshot_mod.assert_production_untouched(before, after)["ok"] is True

    mutations = [
        lambda state: state["s3_keys"].append("restic/data/blob"),
        lambda state: state["s3_keys"].append("runs/r2.json"),
        lambda state: state["s3_keys"].remove("runs/r1.json"),
        lambda state: state["hosts"]["10.0.0.1"]["containers"].append("c2"),
        lambda state: state["hosts"]["10.0.0.1"]["volumes"].append("v2"),
        lambda state: state["hosts"]["10.0.0.1"]["units"].append("u2"),
        lambda state: state["hosts"]["10.0.0.1"]["config_hashes"].__setitem__("/etc/fudge/x", "bbb"),
        lambda state: state["hosts"].__setitem__("10.0.0.2", copy.deepcopy(state["hosts"]["10.0.0.1"])),
    ]
    for mutate in mutations:
        changed = copy.deepcopy(before)
        mutate(changed)
        result = snapshot_mod.diff_production_snapshots(before, changed)
        assert result["ok"] is False and result["unexpected"], changed
        with pytest.raises(FailClosed):
            snapshot_mod.assert_production_untouched(before, changed)


def test_production_snapshot_diff_detects_content_only_tamper_and_allows_live_delta():
    before = {
        "hosts": {},
        "s3_keys": ["runs/r1.json", "live/staging/state/pending-drill.json"],
        "s3_objects": {
            "runs/r1.json": {"etag": "e1", "size": 10, "sha256": "a" * 64},
            "live/staging/state/pending-drill.json": {"etag": "l1", "size": 2, "sha256": None},
        },
    }
    allowed = copy.deepcopy(before)
    allowed["s3_keys"].append("live/staging/locks/lease.json")
    allowed["s3_objects"]["live/staging/locks/lease.json"] = {"etag": "l2", "size": 2, "sha256": None}
    result = snapshot_mod.diff_production_snapshots(before, allowed)
    assert result["ok"] is True
    assert result["allowed"] == ["live/staging/locks/lease.json"]

    content_only = copy.deepcopy(before)
    content_only["s3_objects"]["runs/r1.json"]["sha256"] = "b" * 64
    tampered = snapshot_mod.diff_production_snapshots(before, content_only)
    assert tampered["ok"] is False
    assert any("content changed" in item for item in tampered["unexpected"])
    with pytest.raises(FailClosed):
        snapshot_mod.assert_production_untouched(before, content_only)

    etag_only = copy.deepcopy(before)
    etag_only["s3_objects"]["runs/r1.json"]["etag"] = "e2"
    assert snapshot_mod.diff_production_snapshots(before, etag_only)["ok"] is False


def test_production_snapshot_hashes_runs_and_restic_without_hashing_state(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-snapshot")
    mat = _s3_mat(tmp_path)
    prefix = fixture.production_prefix + "/"
    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, host, **kwargs: _valid_info(host))
    monkeypatch.setattr(snapshot_mod, "config_env_hashes", lambda ssh, host, fix, **kwargs: {})
    objects = {
        prefix + "runs/r1.json": {"etag": "e1", "size": 5},
        prefix + "restic/data/abc": {"etag": "e2", "size": 4},
        prefix + "restic/index/idx": {"etag": "e4", "size": 3},
        prefix + "state/quiesce.json": {"etag": "e3", "size": 1},
    }
    monkeypatch.setattr(suite_mod, "s3_list_objects", lambda m, p, **kwargs: objects)
    fetched: list[str] = []

    def fake_get(mat, key, **kwargs):
        fetched.append(key)
        return {prefix + "runs/r1.json": b"12345"}.get(key)

    monkeypatch.setattr(suite_mod, "s3_get", fake_get)
    snapshot = snapshot_mod.production_snapshot(SimpleNamespace(), fixture, mat)
    assert snapshot["s3_keys"] == [
        "restic/data/abc",
        "restic/index/idx",
        "runs/r1.json",
        "state/quiesce.json",
    ]
    assert fetched == [prefix + "runs/r1.json"]
    assert snapshot["s3_objects"]["runs/r1.json"]["sha256"] == hashlib.sha256(b"12345").hexdigest()
    assert snapshot["s3_objects"]["restic/data/abc"]["sha256"] is None
    assert snapshot["s3_objects"]["restic/index/idx"]["sha256"] is None
    assert snapshot["s3_objects"]["state/quiesce.json"]["sha256"] is None
    assert snapshot["s3_objects"]["runs/r1.json"]["size"] == 5

    etag_changed = copy.deepcopy(snapshot)
    etag_changed["s3_objects"]["restic/data/abc"]["etag"] = "e2-new"
    result = snapshot_mod.diff_production_snapshots(snapshot, etag_changed)
    assert result["ok"] is False
    assert any("restic/data/abc" in item for item in result["unexpected"])
    size_changed = copy.deepcopy(snapshot)
    size_changed["s3_objects"]["restic/data/abc"]["size"] = 5
    assert snapshot_mod.diff_production_snapshots(snapshot, size_changed)["ok"] is False


def test_production_snapshot_inspects_hosts_in_parallel_and_preserves_order(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-snapshot-parallel")
    mat = _s3_mat(tmp_path)
    hosts_list = list(fixture.production_hosts)
    assert len(hosts_list) >= 2
    deadline = time.monotonic() + 60
    barrier = threading.Barrier(len(hosts_list), timeout=2)
    active = 0
    max_active = 0
    active_lock = threading.Lock()

    def fake_inspect(ssh, host, **kwargs):
        nonlocal active, max_active
        assert kwargs.get("deadline") == deadline
        with active_lock:
            active += 1
            max_active = max(max_active, active)
        barrier.wait()
        try:
            return _valid_info(host)
        finally:
            with active_lock:
                active -= 1

    def fake_config_hashes(ssh, host, fix, **kwargs):
        assert kwargs.get("deadline") == deadline
        return {f"/etc/fudge/{host.ip}": host.ip}

    monkeypatch.setattr(hosts, "host_inspect", fake_inspect)
    monkeypatch.setattr(snapshot_mod, "config_env_hashes", fake_config_hashes)
    monkeypatch.setattr(suite_mod, "s3_list_objects", lambda m, p, **kwargs: {})
    snapshot = snapshot_mod.production_snapshot(SimpleNamespace(), fixture, mat, deadline=deadline)
    assert max_active >= 2
    assert list(snapshot["hosts"]) == [host.ip for host in hosts_list]
    for host in hosts_list:
        assert snapshot["hosts"][host.ip]["config_hashes"] == {f"/etc/fudge/{host.ip}": host.ip}
