"""Outer proofs for C3/S4 cleanup safety and Tier 3 wrapper fail-closed behavior."""

from __future__ import annotations

import base64
import copy
import json
import shlex
from pathlib import Path
from types import SimpleNamespace

import pytest

import harness.snapshot as snapshot_mod
import harness.suite as suite_mod
from harness import hosts
from harness.session import Fixture, HostSpec, new_fixture
from harness.ssh import FailClosed, HarnessError

pytestmark = [pytest.mark.outer, pytest.mark.outer_hermetic]

_FIXTURE_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
_UNRELATED_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"


def _fixture(tmp_path: Path) -> Fixture:
    fixture = new_fixture(tmp_path)
    assert 2 <= len(fixture.hosts) <= 4
    assert "drill" in fixture.drill_host.roles
    assert "staging" in fixture.staging_host.roles
    return fixture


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
        "fudge_dirs": [],
        "units": [],
        "active_units": [],
        "containers": [],
        "volumes": [],
        "ssh_files": [],
        "ssh_pub_keys": {},
        "authorized_keys": [],
        "srv_nextcloud": [],
        "safety_paths": [],
        "scratch": [],
    }


class _NoMutationSSH:
    def run(self, *args, **kwargs):
        raise AssertionError("cleanup must not mutate ambiguous state")

    def output(self, *args, **kwargs):
        raise AssertionError("cleanup must not mutate ambiguous state")


def test_unrelated_srv_entry_is_ambiguous_and_fails_closed(tmp_path):
    fixture = _fixture(tmp_path)
    host = fixture.app_host
    info = _valid_host_info(host)
    info["uncloud_machine"] = {"name": fixture.prod_machines[0], "id": "owned-id"}
    info["srv_nextcloud"] = [
        "/srv/nextcloud/config",
        "/srv/nextcloud/config.fudge-safety-outer",
        "/srv/nextcloud/.fudge-staging-outer",
        "/srv/nextcloud/unrelated-keep",
        "/srv/nextcloud/foreign-file",
        "/srv/nextcloud/foreign-dir/nested",
    ]
    classification = hosts.classify_inspect(fixture, host, info)
    assert "path:/srv/nextcloud/config" in classification["test_owned"]
    assert "path:/srv/nextcloud/config.fudge-safety-outer" in classification["test_owned"]
    assert "path:/srv/nextcloud/.fudge-staging-outer" in classification["test_owned"]
    assert "path:/srv/nextcloud/unrelated-keep" in classification["preserved"]
    assert any("/srv/nextcloud/foreign-file" in item for item in classification["ambiguous"])
    assert any("/srv/nextcloud/foreign-dir/nested" in item for item in classification["ambiguous"])
    assert not any("foreign" in item for item in classification["test_owned"])
    with pytest.raises(FailClosed, match="ambiguous"):
        hosts.cleanup_host(_NoMutationSSH(), host, fixture, classification, reset_uncloud=False)


def test_fixture_named_srv_path_requires_fixture_owned_machine(tmp_path):
    fixture = _fixture(tmp_path)
    external = HostSpec("external", "root@external")
    fixture_paths = ["/srv/nextcloud/config", "/srv/nextcloud/config.fudge-safety-outer"]

    unattributed = _valid_host_info(external)
    unattributed["srv_nextcloud"] = list(fixture_paths)
    unattributed_classification = hosts.classify_inspect(fixture, external, unattributed)
    assert unattributed_classification["test_owned"] == []
    assert len(unattributed_classification["ambiguous"]) == len(fixture_paths)

    unrelated = _valid_host_info(external)
    unrelated["uncloud_machine"] = {"name": "unrelated-cluster", "id": "unrelated-id"}
    unrelated["srv_nextcloud"] = list(fixture_paths)
    unrelated_classification = hosts.classify_inspect(fixture, external, unrelated)
    assert unrelated_classification["test_owned"] == []
    assert unrelated_classification["ambiguous"] == []
    for path in fixture_paths:
        assert f"path:{path}" in unrelated_classification["preserved"]
    assert hosts.cleanup_host(
        _NoMutationSSH(), external, fixture, unrelated_classification, reset_uncloud=False
    ) is False


def test_unrelated_machine_name_preserved_and_passes_baseline(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    host = fixture.coordinator_host
    info = _valid_host_info(host)
    info["uncloud_machine"] = {"name": "unrelated-cluster", "id": "unrelated-id"}
    classification = hosts.classify_inspect(fixture, host, info)
    assert classification["ambiguous"] == []
    assert "uncloud_machine:unrelated-cluster" in classification["preserved"]

    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, h: info)
    baseline = hosts.verify_baseline(SimpleNamespace(), host, fixture)
    assert baseline["classification"]["test_owned"] == []
    assert "uncloud_machine:unrelated-cluster" in baseline["classification"]["preserved"]

    for rejected in (fixture.prod_machines[0], "prod-cluster"):
        rejected_info = dict(info)
        rejected_info["uncloud_machine"] = {"name": rejected, "id": "id"}
        monkeypatch.setattr(hosts, "host_inspect", lambda ssh, h, value=rejected_info: value)
        with pytest.raises(FailClosed, match="still initialized"):
            hosts.verify_baseline(SimpleNamespace(), host, fixture)


def test_reset_uncloud_only_for_fixture_owned_machine(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    host = fixture.coordinator_host

    unrelated = _valid_host_info(host)
    unrelated["uncloud_machine"] = {"name": "unrelated-cluster", "id": "unrelated-id"}
    unrelated["containers"] = [{"id": "c1", "names": "fudge-drill-outer", "labels": {"fudge.drill": "outer"}}]
    unrelated["volumes"] = [{"name": "fudge-drill-vol-outer", "labels": {"fudge.drill": "outer"}, "mountpoint": ""}]
    calls: list[bool] = []

    def fake_cleanup(ssh, h, fix, classification, *, reset_uncloud, lock=None, **kwargs):
        calls.append(reset_uncloud)
        return True

    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, h, **kwargs: unrelated)
    monkeypatch.setattr(hosts, "cleanup_host", fake_cleanup)
    monkeypatch.setattr(hosts, "verify_baseline", lambda ssh, h, fix, **kwargs: {"host": h.ip, "classification": {}})
    hosts.cleanup_all_hosts(SimpleNamespace(), fixture, lock=None)
    assert calls and not any(calls), "unrelated machine name must not trigger reset_uncloud"

    owned = dict(unrelated)
    owned["uncloud_machine"] = {"name": fixture.prod_machines[0], "id": "owned-id"}
    owned["containers"] = []
    owned["volumes"] = []
    calls.clear()
    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, h: owned)
    hosts.cleanup_all_hosts(SimpleNamespace(), fixture, lock=None)
    assert calls and all(calls), "fixture-owned machine name must trigger reset_uncloud"


class _RecordingSSH:
    def __init__(
        self,
        pub_path: str,
        pub_line: str,
        *,
        cleanup_stdout: str = '{"ok": true, "errors": []}',
        cleanup_returncode: int = 0,
    ) -> None:
        self.pub_path = pub_path
        self.pub_line = pub_line
        self.cleanup_stdout = cleanup_stdout
        self.cleanup_returncode = cleanup_returncode
        self.commands: list[str] = []

    def run(self, target, command, **kwargs):
        self.commands.append(command)
        if command.startswith("cat "):
            if self.pub_path in command:
                return SimpleNamespace(stdout=self.pub_line + "\n", returncode=0, stderr="")
            return SimpleNamespace(stdout="", returncode=0, stderr="")
        if command.startswith("python3 -c "):
            return SimpleNamespace(stdout=self.cleanup_stdout, returncode=self.cleanup_returncode, stderr="")
        return SimpleNamespace(stdout="", returncode=0, stderr="")

    def output(self, target, command, **kwargs):
        self.commands.append(command)
        return ""


def test_ssh_key_cleanup_uses_key_blobs_and_preserves_marker_comment(tmp_path):
    fixture = _fixture(tmp_path)
    host = fixture.coordinator_host
    key_path = f"/root/.ssh/fudge_{fixture.project}-production_ed25519"
    pub_path = key_path + ".pub"
    info = _valid_host_info(host)
    info["ssh_files"] = [key_path, pub_path]
    info["ssh_pub_keys"] = {pub_path: f"ssh-ed25519 {_FIXTURE_BLOB}"}
    info["authorized_keys"] = [
        f'restrict,from="100.64.0.1" ssh-ed25519 {_FIXTURE_BLOB}',
        f"ssh-ed25519 {_UNRELATED_BLOB} fudge-{fixture.project}-production",
    ]
    classification = hosts.classify_inspect(fixture, host, info)
    assert classification["ambiguous"] == []
    assert "authorized_keys:fixture" in classification["test_owned"]
    assert "authorized_keys:other" in classification["preserved"]
    assert f"ssh_file:{key_path}" in classification["test_owned"]
    assert f"ssh_file:{pub_path}" in classification["test_owned"]

    ssh = _RecordingSSH(pub_path, f"ssh-ed25519 {_FIXTURE_BLOB}")
    assert hosts.cleanup_host(ssh, host, fixture, classification, reset_uncloud=False) is True
    cleanup_commands = [command for command in ssh.commands if command.startswith("python3 -c ")]
    assert cleanup_commands
    argv = shlex.split(cleanup_commands[-1])
    plan = json.loads(base64.b64decode(argv[-1]).decode())
    assert plan["auth_key_blobs"] == [_FIXTURE_BLOB]
    assert "auth_markers" not in plan
    assert "auth_key_prefixes" not in plan
    assert key_path in plan["ssh_files"]


def test_cleanup_json_failure_and_idempotency(tmp_path):
    fixture = _fixture(tmp_path)
    host = fixture.coordinator_host
    assert fixture.healthcheck_tag == f"fudgedr-{fixture.healthcheck_key}"
    assert all(
        slug.startswith(f"{fixture.healthcheck_key}-")
        for slug in fixture.healthcheck_slugs
    )
    classification = {
        "ambiguous": [],
        "test_owned": [f"dir:{fixture.production_config_dir}"],
        "preserved": [],
    }
    ssh = _RecordingSSH("/root/.ssh/none", "")
    assert hosts.cleanup_host(ssh, host, fixture, classification, reset_uncloud=False) is True
    assert hosts.cleanup_host(ssh, host, fixture, classification, reset_uncloud=False) is True

    failing = _RecordingSSH(
        "/root/.ssh/none", "",
        cleanup_stdout=json.dumps({"ok": False, "errors": ["docker rm -fv failed: conflict"]}),
    )
    with pytest.raises(HarnessError, match="docker rm -fv failed"):
        hosts.cleanup_host(failing, host, fixture, classification, reset_uncloud=False)

    malformed = _RecordingSSH("/root/.ssh/none", "", cleanup_stdout="not-json")
    with pytest.raises(HarnessError):
        hosts.cleanup_host(malformed, host, fixture, classification, reset_uncloud=False)


def test_cleanup_command_logs_are_scoped_and_avoid_product_flows(tmp_path):
    fixture = _fixture(tmp_path)
    host = fixture.coordinator_host
    classification = {
        "ambiguous": [],
        "test_owned": [f"dir:{fixture.production_config_dir}"],
        "preserved": [],
    }
    ssh = _RecordingSSH("/root/.ssh/none", "")
    assert hosts.cleanup_host(ssh, host, fixture, classification, reset_uncloud=False) is True
    joined = "\n".join(ssh.commands)
    for forbidden in ("fudgectl", "quiesce", " backup ", " restore ", " recover ", " drill ", " prune "):
        assert forbidden not in joined
    cleanup_commands = [command for command in ssh.commands if command.startswith("python3 -c ")]
    assert len(cleanup_commands) == 1
    argv = shlex.split(cleanup_commands[0])
    plan = json.loads(base64.b64decode(argv[-1]).decode())
    assert plan["dirs"] == [fixture.production_config_dir]
    assert plan["containers"] == [] and plan["volumes"] == []
    assert plan["reset_uncloud"] is False


def test_tier3_entry_point_fails_closed_before_live_phases(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    suite = suite_mod.LiveSuite(fixture=fixture)

    def fake_pin_hosts(self, ips, *args, **kwargs):
        path = self.workdir / "known_hosts"
        path.write_text("", encoding="utf-8")
        self.known_hosts = path
        return path

    class FakeArtifacts:
        def __init__(self, workdir):
            self.workdir = workdir

        def build(self, *args, **kwargs):
            return SimpleNamespace(gateway=Path("/bin/true"))

    class FakeGateway:
        def __init__(self, fixture, binary, **kwargs):
            self.fixture = fixture
            self.binary = binary

        def start(self, *args, **kwargs):
            return None

        def cleanup(self):
            return 0

        def stop(self):
            return None

    def fail_identity(*args, **kwargs):
        raise FailClosed("preflight identity mismatch")

    class FakeLock:
        def __init__(self, fixture, **kwargs):
            self.fixture = fixture

        def acquire(self):
            return None

        def verify(self):
            return None

        def release(self):
            return None

    monkeypatch.setattr(suite_mod, "OwnershipLock", FakeLock)
    monkeypatch.setattr(suite_mod, "acquire_host_group_lock", lambda fixture, **kwargs: None)
    monkeypatch.setattr(suite_mod, "release_host_group_lock", lambda fd: None)
    monkeypatch.setattr(suite_mod, "Artifacts", FakeArtifacts)
    monkeypatch.setattr(suite_mod, "Gateway", FakeGateway)
    monkeypatch.setattr(suite_mod, "materialize", lambda *args, **kwargs: SimpleNamespace(deadline=None, home=None))
    monkeypatch.setattr(suite_mod, "detect_host_arches", lambda *args, **kwargs: ("amd64",))
    monkeypatch.setattr(suite_mod, "resolve_ssh_key", lambda workdir=None: tmp_path / "id_ed25519")
    monkeypatch.setenv("FUDGE_E2E_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setattr(suite_mod.SSH, "pin_hosts", fake_pin_hosts)
    monkeypatch.setattr(hosts, "verify_upstream_scope", lambda *args, **kwargs: {"objects": 0})
    monkeypatch.setattr(hosts, "check_identity", fail_identity)

    with pytest.raises(FailClosed, match="preflight identity mismatch"):
        suite.run()
    assert suite.report["phases"] == {}
    assert suite.report["errors"]
    assert suite.report_path.exists()
    preserved = json.loads(suite.report_path.read_text(encoding="utf-8"))
    assert preserved["errors"] and preserved["phases"] == {}


def test_realistic_product_residue_is_attributed_and_unrelated_fails_closed(tmp_path):
    fixture = _fixture(tmp_path)
    host = fixture.coordinator_host
    invocation = f"{fixture.project}-production-20260101T000000Z-abcdef"
    hashed_unit = "/etc/systemd/system/fudge-0123456789abcdef.service"
    info = _valid_host_info(host)
    info["units"] = [
        hashed_unit,
        f"/etc/systemd/system/fudge-cleanup-{invocation}.service",
        f"/etc/systemd/system/fudge-adhoc-{invocation}.service",
    ]
    info["unit_contents"] = {hashed_unit: f"Description=fudgedr backup for {fixture.project}-production"}
    info["scratch"] = [invocation]
    info["containers"] = [{
        "id": "c1", "names": f"fudge-drill-{invocation}-data", "image": "postgres:16", "state": "created",
        "labels": {
            "fudge.drill": invocation,
            "fudge.drill.owner": "fudgedr",
            "fudge.drill.invocation": invocation,
            "fudge.run": "20260101T000000Z-abcdef",
        },
    }]
    info["volumes"] = [{
        "name": f"fudge-drill-{invocation}-data",
        "labels": {
            "fudge.drill": invocation,
            "fudge.drill.owner": "fudgedr",
            "fudge.drill.invocation": invocation,
        },
        "mountpoint": "",
    }]
    classification = hosts.classify_inspect(fixture, host, info)
    assert classification["ambiguous"] == []
    assert classification["test_owned"] == sorted([
        f"container:fudge-drill-{invocation}-data",
        f"scratch:{invocation}",
        f"unit:{hashed_unit}",
        f"unit:/etc/systemd/system/fudge-cleanup-{invocation}.service",
        f"unit:/etc/systemd/system/fudge-adhoc-{invocation}.service",
        f"volume:fudge-drill-{invocation}-data",
    ])

    foreign = _valid_host_info(host)
    foreign["units"] = [
        "/etc/systemd/system/fudge-abcdef0123456789.service",
        "/etc/systemd/system/fudge-cleanup-other-production-20260101T000000Z-abcdef.service",
    ]
    foreign["unit_contents"] = {"/etc/systemd/system/fudge-abcdef0123456789.service": "Description=other"}
    foreign["containers"] = [{
        "id": "c1", "names": "fudge-drill-other-data", "image": "postgres:16", "state": "created",
        "labels": {"fudge.drill": "other", "fudge.drill.owner": "fudgedr"},
    }]
    foreign["volumes"] = [{
        "name": "fudge-drill-other-data",
        "labels": {"fudge.e2e.custom": "1"},
        "mountpoint": "",
    }]
    foreign["scratch"] = ["other-scratch"]
    foreign_classification = hosts.classify_inspect(fixture, host, foreign)
    assert foreign_classification["test_owned"] == []
    assert foreign_classification["ambiguous"]


def test_content_only_s3_tamper_is_rejected():
    before = {
        "hosts": {},
        "s3_keys": ["runs/r1.json", "restic/data/abc"],
        "s3_objects": {
            "runs/r1.json": {"etag": "e1", "size": 12, "sha256": "a" * 64},
            "restic/data/abc": {"etag": "e2", "size": 8, "sha256": "b" * 64},
        },
    }
    after = copy.deepcopy(before)
    after["s3_objects"]["runs/r1.json"]["sha256"] = "c" * 64
    result = snapshot_mod.diff_production_snapshots(before, after)
    assert result["ok"] is False
    assert any("content changed" in item for item in result["unexpected"])
    with pytest.raises(FailClosed, match="production state changed"):
        snapshot_mod.assert_production_untouched(before, after)
    after_etag = copy.deepcopy(before)
    after_etag["s3_objects"]["restic/data/abc"]["etag"] = "e9"
    assert snapshot_mod.diff_production_snapshots(before, after_etag)["ok"] is False
