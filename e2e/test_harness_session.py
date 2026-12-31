"""Tests for e2e session loading, credentials, and upstream scope."""

from __future__ import annotations

import hashlib
import os
import time
from types import SimpleNamespace

import pytest

import harness.session as session_mod
import harness.ssh as ssh_mod
from harness import hosts
from harness.matrix import NEXTCLOUD
from harness.session import CREDENTIAL_ENV, load_host_inventory, load_session
from harness.ssh import FailClosed

from harness_test_support import (
    CRED_VALUES,
    HOSTS_ENV,
    _clear_credential_env,
    _set_credential_env,
    _unit_fixture,
)


def test_env_credentials_and_hosts_skip_session_file(tmp_path, monkeypatch):
    _clear_credential_env(monkeypatch)
    _set_credential_env(monkeypatch)
    monkeypatch.setenv("FUDGE_E2E_HOSTS", HOSTS_ENV)
    monkeypatch.setenv("FUDGE_E2E_SESSION_FILE", str(tmp_path / "missing-session.md"))
    session = load_session()
    for key, value in CRED_VALUES.items():
        assert session[key] == value
    assert [host.ssh for host in load_host_inventory(session)] == [
        "root@100.64.0.1",
        "root@100.64.0.2",
        "root@100.64.0.3",
    ]


def test_env_overrides_credentials_file(tmp_path, monkeypatch):
    _clear_credential_env(monkeypatch)
    credentials = tmp_path / "e2e.env"
    credentials.write_text(
        "\n".join([
            "FUDGE_E2E_S3_ACCESS_KEY=session-key",
            "FUDGE_E2E_S3_ACCESS_SECRET=session-secret",
            "FUDGE_E2E_S3_READONLY_SECRET=session-readonly",
            "FUDGE_E2E_S3_ENDPOINT=https://s3.session.test",
            "FUDGE_E2E_S3_BUCKET=session-bucket",
            "FUDGE_E2E_HEALTHCHECKS_API_KEY=session-hc",
            "FUDGE_E2E_HEALTHCHECKS_PING_KEY=session-ping",
            "FUDGE_E2E_TAILSCALE_API_KEY=session-ts",
            "FUDGE_E2E_HOSTS=root@100.64.0.1,root@100.64.0.2,root@100.64.0.3",
        ]) + "\n",
        encoding="utf-8",
    )
    credentials.chmod(0o600)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(credentials))
    monkeypatch.setenv("FUDGE_E2E_S3_ACCESS_KEY", "env-override-key")
    session = load_session()
    assert session["s3_access_key"] == "env-override-key"
    assert session["s3_access_secret"] == "session-secret"
    assert [host.ssh for host in load_host_inventory(session)] == [
        "root@100.64.0.1",
        "root@100.64.0.2",
        "root@100.64.0.3",
    ]


def test_credentials_file_requires_0600_and_supplies_values(tmp_path, monkeypatch):
    _clear_credential_env(monkeypatch)
    credentials = tmp_path / "credentials.env"
    lines = [f"FUDGE_E2E_{key.upper()}={value}" for key, value in CRED_VALUES.items()]
    credentials.write_text("\n".join(lines) + "\n", encoding="utf-8")
    credentials.chmod(0o644)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(credentials))
    monkeypatch.setenv("FUDGE_E2E_HOSTS", HOSTS_ENV)
    monkeypatch.setenv("FUDGE_E2E_SESSION_FILE", str(tmp_path / "missing-session.md"))
    with pytest.raises(RuntimeError, match="0600") as error:
        load_session()
    assert "env-secret-value" not in str(error.value)

    credentials.chmod(0o600)
    session = load_session()
    for key, value in CRED_VALUES.items():
        assert session[key] == value


def test_credentials_file_supplies_hosts_and_ssh_key(tmp_path, monkeypatch):
    _clear_credential_env(monkeypatch)
    ssh_key = tmp_path / "e2e_id_ed25519"
    ssh_key.write_text("dummy-private-key\n", encoding="utf-8")
    ssh_key.chmod(0o600)
    credentials = tmp_path / "e2e.env"
    lines = [f"FUDGE_E2E_{key.upper()}={value}" for key, value in CRED_VALUES.items()]
    lines.extend([
        "FUDGE_E2E_HOSTS=a=root@100.64.0.1#h1,b=root@100.64.0.2#h2,c=root@100.64.0.3#h3,d=root@100.64.0.4#h4",
        f"FUDGE_E2E_SSH_KEY={ssh_key}",
    ])
    credentials.write_text("\n".join(lines) + "\n", encoding="utf-8")
    credentials.chmod(0o600)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(credentials))

    session = load_session()
    inventory = session_mod.load_host_inventory(session)
    assert [host.ssh for host in inventory] == [
        "root@100.64.0.1",
        "root@100.64.0.2",
        "root@100.64.0.3",
        "root@100.64.0.4",
    ]
    assert [host.expected_hostname for host in inventory] == ["h1", "h2", "h3", "h4"]
    assert ssh_mod.resolve_ssh_key(tmp_path) == ssh_key

    # Process env still overrides credentials file.
    override_key = tmp_path / "override_key"
    override_key.write_text("override\n", encoding="utf-8")
    override_key.chmod(0o600)
    monkeypatch.setenv("FUDGE_E2E_SSH_KEY", str(override_key))
    assert ssh_mod.resolve_ssh_key(tmp_path) == override_key


def test_missing_credential_error_does_not_leak_secrets(tmp_path, monkeypatch):
    _clear_credential_env(monkeypatch)
    credentials = tmp_path / "e2e.env"
    credentials.write_text(
        "\n".join([
            "FUDGE_E2E_S3_ACCESS_KEY=only-key",
            "FUDGE_E2E_S3_ACCESS_SECRET=top-secret-canary",
            "FUDGE_E2E_S3_READONLY_SECRET=readonly-canary",
            "FUDGE_E2E_S3_ENDPOINT=https://s3.example.test",
            "FUDGE_E2E_HEALTHCHECKS_API_KEY=hc-api-canary",
            "FUDGE_E2E_HEALTHCHECKS_PING_KEY=hc-ping-canary",
            "FUDGE_E2E_TAILSCALE_API_KEY=ts-canary",
        ]) + "\n",
        encoding="utf-8",
    )
    credentials.chmod(0o600)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(credentials))
    monkeypatch.setenv("FUDGE_E2E_HOSTS", HOSTS_ENV)
    with pytest.raises(RuntimeError, match="missing credential s3_bucket") as error:
        load_session()
    message = str(error.value)
    for canary in (
        "top-secret-canary", "readonly-canary", "hc-api-canary", "hc-ping-canary", "ts-canary",
    ):
        assert canary not in message


def test_optional_credentials_not_required_and_env_hosts_satisfy_inventory(tmp_path, monkeypatch):
    _clear_credential_env(monkeypatch)
    required = {
        "s3_access_key": "key",
        "s3_access_secret": "secret",
        "s3_endpoint": "https://s3.example.test",
        "s3_bucket": "bucket",
    }
    for key, value in required.items():
        monkeypatch.setenv(CREDENTIAL_ENV[key], value)
    monkeypatch.setenv("FUDGE_E2E_HOST_A", "root@100.64.0.1")
    monkeypatch.setenv("FUDGE_E2E_HOST_B", "root@100.64.0.2")
    monkeypatch.setenv("FUDGE_E2E_HOST_C", "root@100.64.0.3")
    monkeypatch.setenv("FUDGE_E2E_HOST_D", "root@100.64.0.4")
    session = load_session()
    for key, value in required.items():
        assert session[key] == value
    for optional in ("healthchecks_api_key", "healthchecks_ping_key", "tailscale_api_key", "s3_readonly_secret"):
        assert optional not in session
    assert [host.ssh for host in load_host_inventory(session)] == [
        "root@100.64.0.1",
        "root@100.64.0.2",
        "root@100.64.0.3",
        "root@100.64.0.4",
    ]


def test_workspace_session_file_is_not_read_implicitly(tmp_path, monkeypatch):
    _clear_credential_env(monkeypatch)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    implicit = workspace / "SESSION.md"
    implicit.write_text(
        "\n".join([
            "100.64.0.1 - test host a",
            "access key implicit-key",
            "access secret implicit-secret",
            "endpoint https://s3.implicit.test",
            "bucket implicit-bucket",
        ]),
        encoding="utf-8",
    )
    implicit.chmod(0o600)
    assert not hasattr(session_mod, "WORKSPACE_ROOT")
    monkeypatch.chdir(workspace)
    monkeypatch.setenv("FUDGE_E2E_HOSTS", HOSTS_ENV)
    with pytest.raises(RuntimeError, match="missing credential"):
        load_session()




def test_explicit_session_file_is_not_read(tmp_path, monkeypatch):
    _clear_credential_env(monkeypatch)
    session_path = tmp_path / "SESSION.md"
    session_path.write_text(
        "\n".join([
            "100.64.0.1 - test host a",
            "access key key",
            "access secret secret-value",
            "endpoint https://s3.example.test",
            "bucket bucket",
        ]),
        encoding="utf-8",
    )
    session_path.chmod(0o600)
    monkeypatch.setenv("FUDGE_E2E_SESSION_FILE", str(session_path))
    with pytest.raises(RuntimeError, match="missing credential"):
        load_session()


def test_fixture_project_slugs_and_tags_are_run_and_group_scoped(tmp_path, monkeypatch):
    fixture_a = _unit_fixture(tmp_path / "a", monkeypatch, run_id="run-exact")
    inventory = session_mod.host_inventory_hash(fixture_a.hosts)
    digest = hashlib.sha256(f"run-exact{NEXTCLOUD.name}0{inventory}".encode()).hexdigest()[:4]
    expected = f"{NEXTCLOUD.project}-g0-{inventory}{digest}"
    assert session_mod.run_scoped_project(NEXTCLOUD, "run-exact", 0, inventory) == expected
    assert len(expected) <= 32
    assert session_mod.run_scoped_project(NEXTCLOUD, "run-exact", 1, inventory) != expected
    assert session_mod.run_scoped_project(NEXTCLOUD, "run-other", 0, inventory) != expected

    fixture_b = _unit_fixture(tmp_path / "b", monkeypatch, run_id="run-other")
    assert fixture_a.project == expected
    assert fixture_a.project != fixture_b.project
    assert fixture_a.healthcheck_tag == f"fudgedr-{fixture_a.healthcheck_key}"
    assert fixture_a.healthcheck_tag != fixture_b.healthcheck_tag
    assert set(fixture_a.healthcheck_slugs).isdisjoint(fixture_b.healthcheck_slugs)
    assert fixture_a.healthcheck_stale_tag_prefix == f"fudgedr-{NEXTCLOUD.project}-g0-{inventory}"
    assert all(slug.startswith(fixture_a.healthcheck_key + "-") for slug in fixture_a.healthcheck_slugs)

    monkeypatch.setenv(
        "FUDGE_E2E_HOSTS",
        ",".join(f"root@100.64.0.{index}" for index in range(1, 9)),
    )
    group0 = session_mod.new_fixture(tmp_path / "g0", profile=NEXTCLOUD, host_group_index=0)
    group1 = session_mod.new_fixture(tmp_path / "g1", profile=NEXTCLOUD, host_group_index=1)
    assert group0.project != group1.project
    assert group0.healthcheck_stale_tag_prefix != group1.healthcheck_stale_tag_prefix
    assert set(group0.healthcheck_slugs).isdisjoint(group1.healthcheck_slugs)

    disjoint = _unit_fixture(
        tmp_path / "disjoint", monkeypatch, run_id="run-exact",
        hosts=("root@100.64.0.5", "root@100.64.0.6", "root@100.64.0.7", "root@100.64.0.8"),
    )
    assert disjoint.healthcheck_stale_tag_prefix != fixture_a.healthcheck_stale_tag_prefix


def test_expected_upstream_scope_helper_requires_independent_inputs(tmp_path, monkeypatch):
    _clear_credential_env(monkeypatch)
    with pytest.raises(RuntimeError, match="FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET"):
        session_mod.expected_upstream_scope()
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", "env-bucket")
    with pytest.raises(RuntimeError, match="FUDGE_E2E_EXPECTED_S3_ENDPOINT"):
        session_mod.expected_upstream_scope()
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_S3_ENDPOINT", "https://s3.env.test/")
    assert session_mod.expected_upstream_scope() == {
        "bucket": "env-bucket",
        "endpoint": "https://s3.env.test",
    }

    monkeypatch.delenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET")
    monkeypatch.delenv("FUDGE_E2E_EXPECTED_S3_ENDPOINT")
    credentials = tmp_path / "credentials.env"
    credentials.write_text(
        "FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET=file-bucket\n"
        "FUDGE_E2E_EXPECTED_S3_ENDPOINT=https://s3.file.test\n",
        encoding="utf-8",
    )
    credentials.chmod(0o644)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(credentials))
    with pytest.raises(RuntimeError, match="0600"):
        session_mod.expected_upstream_scope()
    credentials.chmod(0o600)
    assert session_mod.expected_upstream_scope() == {
        "bucket": "file-bucket",
        "endpoint": "https://s3.file.test",
    }


def test_host_group_lock_default_timeout_and_holder_diagnostics(tmp_path, monkeypatch):
    assert session_mod.DEFAULT_HOST_LOCK_TIMEOUT == 120.0
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-host-lock-diag")
    lock_dir = tmp_path / "host-locks"
    monkeypatch.setenv("FUDGE_E2E_LOCK_DIR", str(lock_dir))
    monkeypatch.delenv("FUDGE_E2E_HOST_LOCK_TIMEOUT", raising=False)
    held = session_mod.acquire_host_group_lock(fixture, timeout=5)
    try:
        with pytest.raises(RuntimeError, match="timed out waiting for e2e host lock") as error:
            session_mod.acquire_host_group_lock(fixture, timeout=0.05)
        message = str(error.value)
        assert fixture.hosts[0].ssh in message
        assert str(lock_dir) in message
        assert "holder:" in message
        assert f'"pid": {os.getpid()}' in message

        started = time.monotonic()
        with pytest.raises(RuntimeError, match="timed out waiting for e2e host lock"):
            session_mod.acquire_host_group_lock(
                fixture, timeout=100, deadline=time.monotonic() + 0.05
            )
        assert time.monotonic() - started < 2
    finally:
        session_mod.release_host_group_lock(held)


def test_validate_expected_upstream_scope_rejects_missing_and_mismatch(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-expected-scope")
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", fixture.upstream_bucket)
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_S3_ENDPOINT", fixture.session["s3_endpoint"])
    assert hosts.validate_expected_upstream_scope(fixture)["bucket"] == fixture.upstream_bucket

    monkeypatch.delenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET")
    with pytest.raises(FailClosed, match="FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET"):
        hosts.validate_expected_upstream_scope(fixture)
    with pytest.raises(FailClosed, match="FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET"):
        hosts.check_identity(fixture, SimpleNamespace(), SimpleNamespace())

    monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", "fudge-e2e-wrong")
    with pytest.raises(FailClosed, match="does not match FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET"):
        hosts.validate_expected_upstream_scope(fixture)

    monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", fixture.upstream_bucket)
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_S3_ENDPOINT", "https://s3.wrong.test")
    with pytest.raises(FailClosed, match="does not match FUDGE_E2E_EXPECTED_S3_ENDPOINT"):
        hosts.validate_expected_upstream_scope(fixture)
