"""Tests for the e2e gateway process, environment, and credentials."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import harness.gateway as gateway_mod

from harness_test_support import _unit_fixture


@pytest.fixture(autouse=True)
def _clear_operator_ip_cache():
    gateway_mod.clear_operator_tailscale_ip_cache()
    yield
    gateway_mod.clear_operator_tailscale_ip_cache()


def test_gateway_start_closes_log_fd_and_uses_minimal_env(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(gateway_mod, "operator_tailscale_ip", lambda *args, **kwargs: "100.64.0.9")
    monkeypatch.setenv("FUDGE_CANARY", "secret-canary")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret-canary")
    monkeypatch.setenv("HEALTHCHECKS_API_KEY", "secret-canary")
    captured = {}

    class FakePopen:
        def __init__(self, argv, stdout=None, stderr=None, env=None, start_new_session=False, **kwargs):
            captured["stdout"] = stdout
            captured["env"] = env or {}
            self.returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            return 0

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(gateway_mod.subprocess, "Popen", FakePopen)
    gateway = gateway_mod.Gateway(fixture, Path("/bin/true"))
    monkeypatch.setattr(gateway, "admin", lambda path, **kwargs: {"objects": 0, "deleted": 0})
    gateway.start()
    try:
        assert captured["stdout"].closed
        env = captured["env"]
        assert "secret-canary" not in json.dumps(env)
        assert not any(
            key.startswith(("FUDGE_", "AWS_", "HEALTHCHECKS_", "UNCLOUD_", "RESTIC_"))
            for key in env
        )
        assert env.get("PATH")
    finally:
        gateway.stop()


def test_gateway_start_retries_on_bind_failure(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(gateway_mod, "operator_tailscale_ip", lambda *args, **kwargs: "100.64.0.9")
    attempts = []

    class FakePopen:
        def __init__(self, argv, stdout=None, stderr=None, env=None, start_new_session=False, **kwargs):
            attempts.append(argv)
            self.returncode = None
            if len(attempts) == 1:
                message = "listen tcp 0.0.0.0:12345: bind: address already in use\n"
                try:
                    stdout.write(message)
                except TypeError:
                    stdout.write(message.encode())
                stdout.flush()
                self.returncode = 1

        def poll(self):
            return self.returncode

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            return 0

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(gateway_mod.subprocess, "Popen", FakePopen)
    gateway = gateway_mod.Gateway(fixture, Path("/bin/true"))
    monkeypatch.setattr(gateway, "admin", lambda path, **kwargs: {"objects": 0, "deleted": 0})
    gateway.start()
    try:
        assert len(attempts) >= 2
        assert gateway.process is not None
    finally:
        gateway.stop()


def test_operator_tailscale_ip_uses_minimal_env(monkeypatch):
    monkeypatch.delenv("FUDGE_E2E_OPERATOR_IP", raising=False)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret-canary")
    monkeypatch.setenv("FUDGE_CANARY", "secret-canary")
    captured = []
    runs = []

    def fake_run(argv, **kwargs):
        captured.append(kwargs.get("env") or {})
        runs.append(list(argv))
        return SimpleNamespace(returncode=0, stdout="100.64.0.9\n", stderr="")

    monkeypatch.setattr(gateway_mod.subprocess, "run", fake_run)
    assert gateway_mod.operator_tailscale_ip() == "100.64.0.9"
    assert gateway_mod.operator_tailscale_ip() == "100.64.0.9"
    assert len(runs) == 1
    assert "secret-canary" not in json.dumps(captured[0])
    assert not any(key.startswith(("FUDGE_", "AWS_", "HEALTHCHECKS_")) for key in captured[0])

    monkeypatch.setenv("FUDGE_E2E_OPERATOR_IP", "100.64.0.10")
    assert gateway_mod.operator_tailscale_ip() == "100.64.0.10"
    assert len(runs) == 1
    gateway_mod.clear_operator_tailscale_ip_cache()
    monkeypatch.delenv("FUDGE_E2E_OPERATOR_IP")
    assert gateway_mod.operator_tailscale_ip() == "100.64.0.9"
    assert len(runs) == 2


def test_gateway_live_credentials_scoped_to_live_namespace_and_exact_lease(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-gateway-live")
    monkeypatch.setattr(gateway_mod, "operator_tailscale_ip", lambda *args, **kwargs: "100.64.0.9")
    gateway = gateway_mod.Gateway(fixture, Path("/bin/true"))
    config = gateway._config()
    rules = config["credentials"][gateway.creds.live_access_key]["rules"]
    prefix = fixture.production_prefix + "/"
    live_prefix = prefix + "live/" + fixture.env_staging + "/"
    exact = [rule for rule in rules if rule.get("exact")]
    assert exact == [{
        "prefix": prefix + "locks/lease.json",
        "exact": True,
        "read": True,
        "write": False,
    }]
    assert {"prefix": live_prefix, "read": True, "write": True} in rules
    assert not any(rule["prefix"] == prefix + "locks/.fudge-doctor-probes/" for rule in rules)
    for rule in rules:
        if rule.get("write"):
            assert rule["prefix"] == live_prefix
    for forbidden in (prefix + "state/", prefix + "runs/", prefix + "drills/", prefix + "restic/", prefix + "probes/"):
        matching = [rule for rule in rules if rule["prefix"] == forbidden]
        assert all(rule.get("write") is not True for rule in matching)
