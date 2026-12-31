"""Tests for e2e host cleanup classification and execution."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from harness import hosts
from harness.session import CREDENTIAL_ENV
from harness.ssh import FailClosed, HarnessError

from harness_test_support import (
    CRED_VALUES,
    FIXTURE_BLOB,
    _clear_credential_env,
    _completed,
    _unit_fixture,
    _valid_info,
)


def test_cleanup_all_hosts_classifies_all_before_mutation_and_aggregates_baselines(tmp_path, monkeypatch):
    from harness.session import new_fixture

    _clear_credential_env(monkeypatch)
    for key in ("s3_access_key", "s3_access_secret", "s3_endpoint", "s3_bucket"):
        monkeypatch.setenv(CREDENTIAL_ENV[key], CRED_VALUES[key])
    fixture = new_fixture(
        tmp_path / "fixture",
        hosts=("root@100.64.0.1", "root@100.64.0.2", "root@100.64.0.3", "root@100.64.0.4"),
    )
    infos = {}
    for host in fixture.hosts:
        info = _valid_info(host)
        if host.ssh == fixture.staging_host.ssh:
            info["scratch"] = ["foreign-state"]
        infos[host.ssh] = info
    inspected: list[str] = []

    def inspect(ssh, host):
        inspected.append(host.ssh)
        return infos[host.ssh]

    monkeypatch.setattr(hosts, "host_inspect", inspect)

    def no_cleanup(*args, **kwargs):
        raise AssertionError("cleanup must not mutate when any host is ambiguous")

    monkeypatch.setattr(hosts, "cleanup_host", no_cleanup)
    with pytest.raises(FailClosed, match="ambiguous residual state"):
        hosts.cleanup_all_hosts(SimpleNamespace(), fixture, lock=None)
    assert inspected == [host.ssh for host in fixture.hosts]

    for info in infos.values():
        info["scratch"] = []
    calls: list[str] = []
    monkeypatch.setattr(hosts, "cleanup_host", lambda ssh, host, fix, cls, **kwargs: calls.append(host.ssh) or False)
    failures = {fixture.coordinator_host.ssh, fixture.staging_host.ssh}

    def baseline(ssh, host, fix, **kwargs):
        if host.ssh in failures:
            raise FailClosed(f"clean baseline failed on {host.ip}: broken")
        return {"host": host.ip, "classification": {"test_owned": [], "ambiguous": []}}

    monkeypatch.setattr(hosts, "verify_baseline", baseline)
    with pytest.raises(FailClosed) as error:
        hosts.cleanup_all_hosts(SimpleNamespace(), fixture, lock=None)
    message = str(error.value)
    assert fixture.coordinator_host.ip in message
    assert fixture.staging_host.ip in message
    assert len(calls) == 4

    def unexpected_inspect(*args, **kwargs):
        raise AssertionError("initial inspections must be reused")

    monkeypatch.setattr(hosts, "host_inspect", unexpected_inspect)
    monkeypatch.setattr(hosts, "cleanup_host", lambda *args, **kwargs: False)
    monkeypatch.setattr(hosts, "verify_baseline", lambda ssh, host, fix, **kwargs: {"host": host.ip, "classification": {"test_owned": [], "ambiguous": []}})
    reused = hosts.cleanup_all_hosts(SimpleNamespace(), fixture, lock=None, initial_inspections=infos)
    assert reused["changed"] is False


def test_cleanup_command_classification_and_result_parsing():
    benign = [
        ("docker rm -fv x", 1, "Error response from daemon: No such container: x"),
        ("docker volume rm -f x", 1, "Error response from daemon: No such volume: x"),
        ("docker network rm x", 1, "Error response from daemon: network x not found"),
        ("systemctl disable --now x.service", 1, "Failed to disable unit: Unit x.service not found."),
        ("systemctl stop x.service", 5, "Failed to stop x.service: Unit x.service not loaded."),
        ("systemctl reset-failed x.service", 1, "Failed to reset failed state: Unit x.service not loaded."),
        ("ip link del uncloud", 1, 'Cannot find device "uncloud"'),
        ("rm -rf /missing", 0, ""),
    ]
    for command, returncode, stderr in benign:
        assert hosts.cleanup_command_error(command, returncode, stderr) is None, (command, stderr)
    unexpected = [
        ("docker rm -fv x", 1, "Error response from daemon: conflict: container is running"),
        ("docker volume rm -f x", 1, "Error response from daemon: volume is in use"),
        ("systemctl daemon-reload", 1, "Failed to reload daemon: Access denied"),
        ("ip link del uncloud", 2, "RTNETLINK answers: Operation not permitted"),
    ]
    for command, returncode, stderr in unexpected:
        message = hosts.cleanup_command_error(command, returncode, stderr)
        assert message and command in message

    assert hosts.parse_cleanup_result('{"ok": true, "errors": []}') == {"ok": True, "errors": []}
    for bad in (
        "",
        "not-json",
        '{"ok": true}',
        '{"errors": []}',
        '{"ok": false, "errors": ["docker rm failed"]}',
        '{"ok": true, "errors": ["docker rm failed"]}',
    ):
        with pytest.raises(FailClosed):
            hosts.parse_cleanup_result(bad)


def test_cleanup_host_requires_ok_json_and_is_idempotent(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch)
    host = fixture.coordinator_host
    classification = {
        "ambiguous": [],
        "test_owned": [f"dir:{fixture.production_config_dir}"],
        "preserved": [],
    }

    class ScriptSSH:
        def __init__(self, stdout='{"ok": true, "errors": []}', returncode=0, stderr=""):
            self.stdout = stdout
            self.returncode = returncode
            self.stderr = stderr
            self.commands = []

        def run(self, target, command, **kwargs):
            self.commands.append(command)
            if command.startswith("python3 -c "):
                return _completed(self.returncode, stdout=self.stdout, stderr=self.stderr)
            return _completed(0)

        def output(self, target, command, **kwargs):
            self.commands.append(command)
            return ""

    ok_ssh = ScriptSSH()
    assert hosts.cleanup_host(ok_ssh, host, fixture, classification, reset_uncloud=False) is True
    assert hosts.cleanup_host(ok_ssh, host, fixture, classification, reset_uncloud=False) is True

    with pytest.raises(FailClosed, match="docker rm failed"):
        hosts.cleanup_host(
            ScriptSSH('{"ok": false, "errors": ["docker rm failed"]}'),
            host, fixture, classification, reset_uncloud=False,
        )
    with pytest.raises(FailClosed):
        hosts.cleanup_host(ScriptSSH("malformed"), host, fixture, classification, reset_uncloud=False)
    with pytest.raises((HarnessError, subprocess.TimeoutExpired)):
        hosts.cleanup_host(
            ScriptSSH("", returncode=1, stderr="ssh transport failed"),
            host, fixture, classification, reset_uncloud=False,
        )


def test_cleanup_all_hosts_aggregates_timeout_and_script_failures(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, host, **kwargs: _valid_info(host))
    calls: list[str] = []

    def fake_cleanup(ssh, host, fix, classification, **kwargs):
        calls.append(host.ssh)
        if host.ssh == fixture.coordinator_host.ssh:
            raise subprocess.TimeoutExpired(cmd="ssh", timeout=1)
        if host.ssh == fixture.peer_host.ssh:
            raise FailClosed("cleanup script failed: malformed output")
        return False

    monkeypatch.setattr(hosts, "cleanup_host", fake_cleanup)
    monkeypatch.setattr(
        hosts, "verify_baseline",
        lambda ssh, host, fix, **kwargs: {"host": host.ip, "classification": {"test_owned": [], "ambiguous": []}},
    )
    with pytest.raises(FailClosed) as error:
        hosts.cleanup_all_hosts(SimpleNamespace(), fixture, lock=None)
    message = str(error.value)
    assert fixture.coordinator_host.ip in message
    assert fixture.peer_host.ip in message
    assert set(calls) == {host.ssh for host in fixture.hosts}


def test_cleanup_all_hosts_ownership_lost_takes_precedence(tmp_path, monkeypatch):
    from harness.lock import OwnershipLost

    fixture = _unit_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, host, **kwargs: _valid_info(host))

    def fake_cleanup(ssh, host, fix, classification, **kwargs):
        if host.ssh == fixture.coordinator_host.ssh:
            raise FailClosed("cleanup failed")
        if host.ssh == fixture.peer_host.ssh:
            raise OwnershipLost("ownership lost")
        return False

    monkeypatch.setattr(hosts, "cleanup_host", fake_cleanup)
    monkeypatch.setattr(hosts, "verify_baseline", lambda ssh, host, fix, **kwargs: {"host": host.ip, "classification": {}})
    with pytest.raises(OwnershipLost):
        hosts.cleanup_all_hosts(SimpleNamespace(), fixture, lock=None)


def test_cleanup_all_hosts_propagates_coordinator_pub_key_blob_to_peers(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-pub-blobs")
    infos = {host.ssh: _valid_info(host) for host in fixture.hosts}
    coordinator = fixture.coordinator_host
    peer = fixture.peer_host
    assert peer is not None
    pub_path = f"/root/.ssh/fudge_{fixture.project}-production_ed25519.pub"
    infos[coordinator.ssh]["ssh_pub_keys"] = {pub_path: f"ssh-ed25519 {FIXTURE_BLOB} fudge-key"}
    infos[peer.ssh]["authorized_keys"] = [
        f'restrict,from="100.64.0.1" ssh-ed25519 {FIXTURE_BLOB} fudge-{fixture.project}-production'
    ]
    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, host, **kwargs: infos[host.ssh])
    recorded: dict[str, tuple[dict, set[str]]] = {}

    def fake_cleanup(ssh, host, fix, classification, **kwargs):
        recorded[host.ssh] = (classification, set(kwargs.get("auth_key_blobs") or ()))
        return False

    monkeypatch.setattr(hosts, "cleanup_host", fake_cleanup)
    monkeypatch.setattr(
        hosts, "verify_baseline",
        lambda ssh, host, fix, **kwargs: {"host": host.ip, "classification": {"test_owned": [], "ambiguous": []}},
    )
    hosts.cleanup_all_hosts(SimpleNamespace(), fixture, lock=None)
    peer_classification, peer_blobs = recorded[peer.ssh]
    assert "authorized_keys:fixture" in peer_classification["test_owned"]
    assert FIXTURE_BLOB in peer_blobs
    assert FIXTURE_BLOB in recorded[coordinator.ssh][1]


def test_cleanup_host_fails_closed_on_pub_key_read_error(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-pub-error")
    host = fixture.coordinator_host
    pub_path = f"/root/.ssh/fudge_{fixture.project}-production_ed25519.pub"
    classification = {"ambiguous": [], "test_owned": [f"ssh_file:{pub_path}"], "preserved": []}

    class FailingPubSSH:
        def run(self, target, command, **kwargs):
            if command.startswith("cat "):
                return _completed(1, stderr="Permission denied")
            raise AssertionError("cleanup must not run after pub key read failure")

        def output(self, target, command, **kwargs):
            return ""

    with pytest.raises(FailClosed, match="failed to read fixture SSH public key"):
        hosts.cleanup_host(
            FailingPubSSH(), host, fixture, classification, reset_uncloud=False
        )
