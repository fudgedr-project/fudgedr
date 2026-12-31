"""Tests for e2e SSH environment, argv, and key resolution."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

import harness.ssh as ssh_mod
from harness.ssh import FailClosed


def test_clean_env_uses_allowlist(tmp_path, monkeypatch):
    monkeypatch.setenv("FUDGE_CANARY", "secret-canary")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret-canary")
    monkeypatch.setenv("HEALTHCHECKS_API_KEY", "secret-canary")
    env = ssh_mod.clean_env({"EXTRA": "1"})
    assert env["EXTRA"] == "1"
    assert env.get("PATH")
    assert "secret-canary" not in json.dumps(env)
    assert not any(key.startswith(("FUDGE_", "AWS_", "HEALTHCHECKS_")) for key in env)

    captured = {}

    def fake_subprocess_run(argv, **kwargs):
        captured["env"] = kwargs.get("env")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(ssh_mod.subprocess, "run", fake_subprocess_run)
    ssh = ssh_mod.SSH(tmp_path)
    ssh.identity_path = tmp_path / "id_ed25519"
    ssh.identity_path.write_text("fake-key", encoding="utf-8")
    ssh.run("root@100.64.0.1", "true")
    assert captured["env"] is not None
    assert captured["env"].get("PATH")
    assert "secret-canary" not in json.dumps(captured["env"])
    assert not any(key.startswith(("FUDGE_", "AWS_", "HEALTHCHECKS_")) for key in captured["env"])


def test_ssh_argv_uses_private_control_master_path(tmp_path, monkeypatch):
    captured = {}

    def fake_subprocess_run(argv, **kwargs):
        captured["argv"] = argv
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(ssh_mod.subprocess, "run", fake_subprocess_run)
    ssh = ssh_mod.SSH(tmp_path)
    ssh.identity_path = tmp_path / "id_ed25519"
    ssh.identity_path.write_text("fake-key", encoding="utf-8")
    try:
        ssh.run("root@100.64.0.1", "true")
        argv = captured["argv"]
        assert "ControlMaster=auto" in argv
        assert "ControlPersist=120s" in argv
        control_paths = [item for item in argv if item.startswith("ControlPath=")]
        assert len(control_paths) == 1
        control_path = Path(control_paths[0].split("=", 1)[1])
        control_dir = control_path.parent
        assert control_path.name == "%C"
        assert control_dir.is_dir()
        assert (control_dir.stat().st_mode & 0o777) == 0o700
        assert str(control_dir).startswith("/tmp") or str(control_dir).startswith(tempfile.gettempdir())
        assert len(str(control_dir)) + 1 + 40 < 104
        assert str(control_dir) not in str(tmp_path)
        ssh.close()
        assert not control_dir.exists()
    finally:
        ssh.close()


def test_resolve_ssh_key_requires_explicit_key(tmp_path, monkeypatch):
    monkeypatch.delenv("FUDGE_E2E_SSH_KEY", raising=False)
    with pytest.raises(FailClosed, match="FUDGE_E2E_SSH_KEY"):
        ssh_mod.resolve_ssh_key(tmp_path)
