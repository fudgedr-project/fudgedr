"""Tests for e2e host inspection, classification, baselines, and healthchecks."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import harness.session as session_mod
from harness import hosts
from harness.session import CREDENTIAL_ENV
from harness.ssh import FailClosed

from harness_test_support import (
    CRED_VALUES,
    FIXTURE_BLOB,
    OTHER_BLOB,
    _clear_credential_env,
    _completed,
    _unit_fixture,
    _valid_info,
)


def test_parse_authorized_key_skips_options_to_key_type_and_blob():
    blob = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    parsed = hosts.parse_authorized_key(
        f'restrict,from="100.64.0.1",command="echo hi" ssh-ed25519 {blob} fudge-comment'
    )
    assert parsed == ("ssh-ed25519", blob, "fudge-comment")
    assert hosts.authorized_key_blobs([f'restrict ssh-ed25519 {blob} comment']) == {blob}
    assert hosts.parse_authorized_key("# ssh-ed25519 comment") is None


def test_healthcheck_ownership_requires_explicit_tag(tmp_path, monkeypatch):
    from harness.session import new_fixture

    _clear_credential_env(monkeypatch)
    for key in ("s3_access_key", "s3_access_secret", "s3_endpoint", "s3_bucket"):
        monkeypatch.setenv(CREDENTIAL_ENV[key], CRED_VALUES[key])
    fixture = new_fixture(
        tmp_path / "fixture",
        hosts=("root@100.64.0.1", "root@100.64.0.2", "root@100.64.0.3", "root@100.64.0.4"),
    )
    assert fixture.healthcheck_tag == f"fudgedr-{fixture.healthcheck_key}"
    assert fixture.healthcheck_slugs == tuple(
        f"{fixture.healthcheck_key}-{kind}" for kind in ("backup", "offline-drill", "live-drill")
    )
    assert hosts.healthcheck_owned(fixture, {"tags": fixture.healthcheck_tag})
    assert hosts.healthcheck_owned(fixture, {"tags": f"prod,{fixture.healthcheck_tag}"})
    assert hosts.healthcheck_owned(fixture, {"tags": fixture.healthcheck_tag.replace(",", ";")})
    assert not hosts.healthcheck_owned(fixture, {"tags": "fudgedr"})
    assert not hosts.healthcheck_owned(fixture, {"tags": "fudgedr-e2e"})
    assert not hosts.healthcheck_owned(fixture, {"tags": "prod,fudgedr-e2e"})
    assert not hosts.healthcheck_owned(fixture, {"tags": "", "name": "slug"})
    assert not hosts.healthcheck_owned(fixture, {"tags": "production", "name": "slug"})



def test_drill_host_baseline_skips_uncloud_checks(tmp_path, monkeypatch):
    from harness.session import new_fixture

    _clear_credential_env(monkeypatch)
    for key in ("s3_access_key", "s3_access_secret", "s3_endpoint", "s3_bucket"):
        monkeypatch.setenv(CREDENTIAL_ENV[key], CRED_VALUES[key])
    fixture = new_fixture(
        tmp_path / "fixture",
        hosts=("root@100.64.0.1", "root@100.64.0.2", "root@100.64.0.3", "root@100.64.0.4"),
    )
    drill_info = _valid_info(fixture.drill_host)
    drill_info.update({
        "uncloud_active": False,
        "uncloud_socket": False,
        "uncloudd_version": "",
        "uncloud_machine": {"name": "", "id": ""},
    })
    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, host: drill_info)
    baseline = hosts.verify_baseline(SimpleNamespace(), fixture.drill_host, fixture)
    assert baseline["role"] == "drill"
    with pytest.raises(FailClosed, match="uncloud"):
        hosts.verify_baseline(SimpleNamespace(), fixture.staging_host, fixture)


def test_shared_drill_staging_baseline_allows_stopped_or_ready_uncloud(tmp_path, monkeypatch):
    fixture = _unit_fixture(
        tmp_path,
        monkeypatch,
        hosts=("root@100.64.0.1", "root@100.64.0.2", "root@100.64.0.3"),
    )
    shared = fixture.drill_host
    assert shared is fixture.staging_host
    assert shared.roles == ("drill", "staging")
    stopped = _valid_info(shared)
    stopped.update({
        "uncloud_active": False,
        "uncloud_socket": False,
        "uncloudd_version": "Version: 0.22.0",
        "uncloud_machine": {"name": "", "id": ""},
    })
    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, host: stopped)
    baseline = hosts.verify_baseline(SimpleNamespace(), shared, fixture)
    assert baseline["roles"] == ["drill", "staging"]

    ready = dict(stopped)
    ready["uncloud_active"] = True
    ready["uncloud_socket"] = True
    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, host: ready)
    assert hosts.verify_baseline(SimpleNamespace(), shared, fixture)["roles"] == ["drill", "staging"]

    wrong_version = dict(stopped)
    wrong_version["uncloudd_version"] = ""
    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, host: wrong_version)
    with pytest.raises(FailClosed, match="uncloud"):
        hosts.verify_baseline(SimpleNamespace(), shared, fixture)

    initialized = dict(stopped)
    initialized["uncloud_machine"] = {"name": fixture.profile.staging_machine, "id": "id"}
    monkeypatch.setattr(hosts, "host_inspect", lambda ssh, host: initialized)
    with pytest.raises(FailClosed, match="machine identity"):
        hosts.verify_baseline(SimpleNamespace(), shared, fixture)


def test_shared_drill_staging_cleanup_stops_uncloud_after_reset(tmp_path, monkeypatch):
    fixture = _unit_fixture(
        tmp_path,
        monkeypatch,
        hosts=("root@100.64.0.1", "root@100.64.0.2", "root@100.64.0.3"),
    )
    host = fixture.drill_host
    classification = {
        "ambiguous": [],
        "test_owned": [f"dir:{fixture.staging_config_dir}"],
        "preserved": [],
    }
    commands: list[str] = []

    class ScriptSSH:
        def run(self, target, command, **kwargs):
            commands.append(command)
            if command.startswith("python3 -c "):
                return _completed(0, stdout='{"ok": true, "errors": []}')
            return _completed(0)

        def output(self, target, command, **kwargs):
            return ""

    assert hosts.cleanup_host(
        ScriptSSH(), host, fixture, classification, reset_uncloud=True
    ) is True
    cleanup_command = [command for command in commands if command.startswith("python3 -c ")][-1]
    plan = json.loads(base64.b64decode(hosts.shlex.split(cleanup_command)[-1]).decode())
    assert plan["reset_uncloud"] is True
    assert plan["stop_uncloud"] is True

    commands.clear()
    assert hosts.cleanup_host(
        ScriptSSH(), fixture.coordinator_host, fixture, classification, reset_uncloud=False
    ) is True
    cleanup_command = [command for command in commands if command.startswith("python3 -c ")][-1]
    plan = json.loads(base64.b64decode(hosts.shlex.split(cleanup_command)[-1]).decode())
    assert plan["stop_uncloud"] is False


def test_drill_empty_uncloud_identity_is_cleaned_and_baseline_rejects_it(tmp_path, monkeypatch):
    fixture = _unit_fixture(
        tmp_path,
        monkeypatch,
        hosts=("root@100.64.0.1", "root@100.64.0.2", "root@100.64.0.3"),
    )
    host = fixture.drill_host
    info = _valid_info(host)
    info.update({
        "uncloud_active": False,
        "uncloud_socket": False,
        "uncloud_machine": {"name": "", "id": ""},
        "uncloud_machine_file": True,
    })
    classification = hosts.classify_inspect(fixture, host, info)
    assert "uncloud_empty_identity" in classification["test_owned"]
    with pytest.raises(FailClosed, match="empty uncloud machine identity"):
        hosts.verify_baseline(SimpleNamespace(), host, fixture, info=info)

    commands: list[str] = []

    class ScriptSSH:
        def run(self, target, command, **kwargs):
            commands.append(command)
            if command.startswith("python3 -c "):
                return _completed(0, stdout='{"ok": true, "errors": []}')
            return _completed(0)

        def output(self, target, command, **kwargs):
            return ""

    assert hosts.cleanup_host(
        ScriptSSH(), host, fixture, classification, reset_uncloud=False
    ) is True
    cleanup_command = [command for command in commands if command.startswith("python3 -c ")][-1]
    plan = json.loads(base64.b64decode(hosts.shlex.split(cleanup_command)[-1]).decode())
    assert plan["reset_uncloud"] is True
    assert plan["stop_uncloud"] is True


def test_healthchecks_request_puts_key_in_header_not_argv(monkeypatch):
    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({"checks": []}).encode()

    def fake_urlopen(request, timeout=None):
        captured["url"] = request.full_url
        captured["method"] = request.get_method()
        captured["headers"] = {key.lower(): value for key, value in request.header_items()}
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr(hosts.urllib.request, "urlopen", fake_urlopen)
    body = hosts.healthchecks_request("https://healthchecks.io/api/v3/checks/", "canary-key")
    assert json.loads(body) == {"checks": []}
    assert captured["headers"]["x-api-key"] == "canary-key"
    assert captured["method"] == "GET"
    hosts.healthchecks_request("https://healthchecks.io/api/v3/checks/x", "canary-key", method="DELETE")
    assert captured["method"] == "DELETE"


def test_classify_inspect_fails_closed_on_unknown_fudge_dirs_and_units(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch)
    host = fixture.coordinator_host

    info = _valid_info(host)
    info["fudge_dirs"] = ["/etc/fudge/foreign-state"]
    classification = hosts.classify_inspect(fixture, host, info)
    assert any("/etc/fudge/foreign-state" in item for item in classification["ambiguous"])

    info = _valid_info(host)
    info["units"] = ["/etc/systemd/system/fudge-foreign.service"]
    classification = hosts.classify_inspect(fixture, host, info)
    assert any("fudge-foreign.service" in item for item in classification["ambiguous"])

    info = _valid_info(host)
    info["active_units"] = ["fudge-foreign.service loaded active running"]
    classification = hosts.classify_inspect(fixture, host, info)
    assert any("fudge-foreign.service" in item for item in classification["ambiguous"])

    info = _valid_info(host)
    info["units"] = ["/etc/systemd/system/fudge-unrelated-keep.service"]
    classification = hosts.classify_inspect(fixture, host, info)
    assert classification["ambiguous"] == []
    assert "unit:/etc/systemd/system/fudge-unrelated-keep.service" in classification["preserved"]


def test_verify_baseline_requires_shared_binaries(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch)
    host = fixture.coordinator_host
    for binary in ("/usr/local/bin/fudge", "/usr/local/bin/restic"):
        info = _valid_info(host)
        info["binaries"] = {"/usr/local/bin/fudge": True, "/usr/local/bin/restic": True}
        info["binaries"][binary] = False
        monkeypatch.setattr(hosts, "host_inspect", lambda ssh, h, value=info: value)
        with pytest.raises(FailClosed, match=Path(binary).name):
            hosts.verify_baseline(SimpleNamespace(), host, fixture)


def test_pub_only_fixture_key_cleanup_and_unrelated_fudge_pub(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch)
    host = fixture.coordinator_host
    key_path = f"/root/.ssh/fudge_{fixture.project}-production_ed25519"
    pub_path = key_path + ".pub"
    unrelated_pub = "/root/.ssh/fudge_unrelated-keep_ed25519.pub"
    info = _valid_info(host)
    info["ssh_files"] = [pub_path, unrelated_pub]
    info["ssh_pub_keys"] = {
        pub_path: f"ssh-ed25519 {FIXTURE_BLOB}",
        unrelated_pub: f"ssh-ed25519 {OTHER_BLOB} keep",
    }
    info["authorized_keys"] = [
        f'restrict,from="100.64.0.1" ssh-ed25519 {FIXTURE_BLOB}',
        f"ssh-ed25519 {OTHER_BLOB} unrelated-keep",
    ]
    classification = hosts.classify_inspect(fixture, host, info)
    assert f"ssh_file:{pub_path}" in classification["test_owned"]
    assert f"ssh_file:{unrelated_pub}" not in classification["test_owned"]
    assert "authorized_keys:fixture" in classification["test_owned"]
    assert "authorized_keys:unrelated" in classification["preserved"]

    clean_info = _valid_info(host)
    clean_info["ssh_files"] = [pub_path]
    clean_info["ssh_pub_keys"] = {pub_path: f"ssh-ed25519 {FIXTURE_BLOB}"}
    clean_info["authorized_keys"] = [f'restrict,from="100.64.0.1" ssh-ed25519 {FIXTURE_BLOB}']
    classification = hosts.classify_inspect(fixture, host, clean_info)
    assert classification["ambiguous"] == []

    commands: list[str] = []

    class RecordingSSH:
        def run(self, target, command, **kwargs):
            commands.append(command)
            if command.startswith("cat "):
                if pub_path in command:
                    return _completed(0, stdout=f"ssh-ed25519 {FIXTURE_BLOB}\n")
                return _completed(0, stdout="")
            if command.startswith("python3 -c "):
                return _completed(0, stdout='{"ok": true, "errors": []}')
            return _completed(0)

        def output(self, target, command, **kwargs):
            commands.append(command)
            return ""

    assert hosts.cleanup_host(RecordingSSH(), host, fixture, classification, reset_uncloud=False) is True
    cleanup_commands = [command for command in commands if command.startswith("python3 -c ")]
    assert cleanup_commands
    plan = json.loads(hosts.base64.b64decode(hosts.shlex.split(cleanup_commands[-1])[-1]).decode())
    assert plan["auth_key_blobs"] == [FIXTURE_BLOB]
    assert pub_path in plan["ssh_files"]
    assert unrelated_pub not in plan["ssh_files"]


def _inspect_payload(host) -> dict:
    return {
        "hostname": host.hostname,
        "os_release": 'ID=debian\nVERSION_ID="13"\n',
        "docker_active": True,
        "uncloud_active": True,
        "uncloud_socket": True,
        "uncloud_machine": {"name": "", "id": ""},
        "uncloud_machine_file": False,
        "uncloudd_version": "Version: 0.22.0",
        "fudge_dirs": [],
        "units": [],
        "unit_contents": {},
        "active_units": [],
        "containers": [],
        "volumes": [],
        "ssh_files": [],
        "ssh_pub_keys": {},
        "ssh_pub_key_errors": [],
        "authorized_keys": [],
        "srv_nextcloud": [],
        "safety_paths": [],
        "scratch": [],
        "binaries": {"/usr/local/bin/fudge": True, "/usr/local/bin/restic": True},
    }


def test_host_inspect_fails_closed_on_pub_key_read_errors(tmp_path):
    host = SimpleNamespace(ip="100.64.0.1", ssh="root@100.64.0.1", hostname="box")
    payload_value = _inspect_payload(host)
    payload_value["ssh_pub_key_errors"] = ["/root/.ssh/fudge_x.pub: Permission denied"]
    payload = json.dumps(payload_value)

    class ErrorSSH:
        def run(self, target, command, **kwargs):
            return _completed(0, stdout=payload)

    with pytest.raises(FailClosed, match="failed to read fixture SSH public keys"):
        hosts.host_inspect(ErrorSSH(), host)


def test_host_inspect_schema_validation_fails_closed():
    host = SimpleNamespace(ip="100.64.0.1", ssh="root@100.64.0.1", hostname="box")

    class PayloadSSH:
        def __init__(self, value):
            self.value = value

        def run(self, target, command, **kwargs):
            return _completed(0, stdout=json.dumps(self.value))

    valid = _inspect_payload(host)
    assert hosts.host_inspect(PayloadSSH(valid), host)["hostname"] == "box"

    malformed_cases = []
    missing = copy.deepcopy(valid)
    missing.pop("docker_active")
    malformed_cases.append(missing)
    wrong_bool = copy.deepcopy(valid)
    wrong_bool["docker_active"] = "yes"
    malformed_cases.append(wrong_bool)
    bad_machine = copy.deepcopy(valid)
    bad_machine["uncloud_machine"] = {"name": "x"}
    malformed_cases.append(bad_machine)
    bad_container = copy.deepcopy(valid)
    bad_container["containers"] = [{"id": "1", "names": "x", "image": "img", "state": "running", "labels": []}]
    malformed_cases.append(bad_container)
    bad_volume = copy.deepcopy(valid)
    bad_volume["volumes"] = [{"name": "v", "labels": {"a": 1}, "mountpoint": "/x"}]
    malformed_cases.append(bad_volume)
    bad_list = copy.deepcopy(valid)
    bad_list["scratch"] = "not-a-list"
    malformed_cases.append(bad_list)
    for value in malformed_cases:
        with pytest.raises(FailClosed, match="inspection of 100.64.0.1"):
            hosts.host_inspect(PayloadSSH(value), host)


def test_product_residue_attribution_requires_project_or_run_markers(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-product")
    host = fixture.coordinator_host
    hashed_unit = "/etc/systemd/system/fudge-0123456789abcdef.service"
    cleanup_unit = (
        f"/etc/systemd/system/fudge-cleanup-{fixture.project}-production-20260101T000000Z-abcdef.service"
    )
    adhoc_unit = (
        f"/etc/systemd/system/fudge-adhoc-{fixture.project}-production-20260101T000000Z-abcdef.service"
    )
    scratch = f"{fixture.project}-production-20260101T000000Z-abcdef"
    drill_name = f"fudge-drill-{scratch}-data"
    info = _valid_info(host)
    info["units"] = [hashed_unit, cleanup_unit, adhoc_unit]
    info["unit_contents"] = {hashed_unit: f"Description=fudgedr backup for {fixture.project}-production"}
    info["scratch"] = [scratch]
    info["containers"] = [{
        "id": "c1", "names": drill_name, "image": "postgres:16", "state": "created",
        "labels": {
            "fudge.drill": scratch,
            "fudge.drill.owner": "fudgedr",
            "fudge.drill.invocation": scratch,
            "fudge.run": "20260101T000000Z-abcdef",
        },
    }]
    classification = hosts.classify_inspect(fixture, host, info)
    assert classification["ambiguous"] == []
    for expected in (
        f"unit:{hashed_unit}", f"unit:{cleanup_unit}", f"unit:{adhoc_unit}",
        f"scratch:{scratch}", f"container:{drill_name}",
    ):
        assert expected in classification["test_owned"], expected

    ambiguous = _valid_info(host)
    foreign_hash = "/etc/systemd/system/fudge-fedcba9876543210.service"
    ambiguous["units"] = [
        foreign_hash,
        "/etc/systemd/system/fudge-cleanup-foreign-production-20260101T000000Z-abcdef.service",
        "/etc/systemd/system/fudge-adhoc-foreign-production-20260101T000000Z-abcdef.service",
    ]
    ambiguous["unit_contents"] = {foreign_hash: "Description=unrelated service"}
    ambiguous["containers"] = [
        {"id": "c1", "names": "fudge-drill-foreign-data", "image": "postgres:16", "state": "created",
         "labels": {"fudge.drill": "foreign", "fudge.drill.owner": "fudgedr"}},
        {"id": "c2", "names": "fudge-drill-e2e", "image": "postgres:16", "state": "created",
         "labels": {"fudge.e2e.custom": "1"}},
    ]
    ambiguous["scratch"] = ["foreign-scratch"]
    ambiguous_classification = hosts.classify_inspect(fixture, host, ambiguous)
    assert len(ambiguous_classification["ambiguous"]) >= 6
    assert ambiguous_classification["test_owned"] == []


def test_srv_paths_require_fixture_owned_machine_and_fixture_pattern(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-srv-owner")
    host = fixture.coordinator_host
    external = session_mod.HostSpec("external", "root@external")
    info = _valid_info(external)
    info["srv_nextcloud"] = ["/srv/nextcloud/config", "/srv/nextcloud/config.fudge-safety-op"]
    unattributed = hosts.classify_inspect(fixture, external, info)
    assert unattributed["test_owned"] == []
    assert len(unattributed["ambiguous"]) == 2

    unrelated_info = dict(info)
    unrelated_info["uncloud_machine"] = {"name": "unrelated-cluster", "id": "unrelated-id"}
    unrelated = hosts.classify_inspect(fixture, external, unrelated_info)
    assert unrelated["test_owned"] == []
    assert unrelated["ambiguous"] == []
    assert "path:/srv/nextcloud/config" in unrelated["preserved"]

    owned_info = dict(info)
    owned_info["uncloud_machine"] = {"name": fixture.prod_machines[0], "id": "owned-id"}
    owned_info["srv_nextcloud"] = [
        "/srv/nextcloud/config",
        "/srv/nextcloud/config.fudge-safety-op",
        "/srv/nextcloud/foreign-file",
    ]
    owned = hosts.classify_inspect(fixture, host, owned_info)
    assert "path:/srv/nextcloud/config" in owned["test_owned"]
    assert "path:/srv/nextcloud/config.fudge-safety-op" in owned["test_owned"]
    assert any("/srv/nextcloud/foreign-file" in item for item in owned["ambiguous"])


def test_volume_sibling_safety_paths_classified_and_cleaned(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-volume-siblings")
    host = fixture.app_host
    volume_name = fixture.profile.volume_name
    mountpoint = f"/var/lib/docker/volumes/{volume_name}/_data"
    volume_dir = f"/var/lib/docker/volumes/{volume_name}"
    sibling_staging = f"{volume_dir}/.fudge-staging-op-comp"
    sibling_safety = f"{volume_dir}/_data.fudge-safety-op"
    inside = f"{mountpoint}/.fudge-inside"
    info = _valid_info(host)
    info["volumes"] = [{
        "name": volume_name,
        "labels": {"fudge.drill": "op"},
        "mountpoint": mountpoint,
    }]
    info["safety_paths"] = [inside, sibling_staging, sibling_safety]
    classification = hosts.classify_inspect(fixture, host, info)
    for path in (inside, sibling_staging, sibling_safety):
        assert f"path:{path}" in classification["test_owned"]
    assert classification["ambiguous"] == []

    unrelated_mount = "/var/lib/docker/volumes/unrelated-vol/_data"
    unrelated_info = _valid_info(host)
    unrelated_info["volumes"] = [{
        "name": "unrelated-vol",
        "labels": {"fudge.e2e.unrelated": "1"},
        "mountpoint": unrelated_mount,
    }]
    unrelated_info["safety_paths"] = ["/var/lib/docker/volumes/unrelated-vol/.fudge-staging-op-comp"]
    unrelated_classification = hosts.classify_inspect(fixture, host, unrelated_info)
    assert "path:/var/lib/docker/volumes/unrelated-vol/.fudge-staging-op-comp" in unrelated_classification["preserved"]
    assert unrelated_classification["ambiguous"] == []

    class RecordingSSH:
        def run(self, target, command, **kwargs):
            if command.startswith("python3 -c "):
                return _completed(0, stdout='{"ok": true, "errors": []}')
            return _completed(0)

        def output(self, target, command, **kwargs):
            return ""

    commands: list[str] = []

    class CaptureSSH(RecordingSSH):
        def run(self, target, command, **kwargs):
            commands.append(command)
            return super().run(target, command, **kwargs)

    hosts.cleanup_host(CaptureSSH(), host, fixture, classification, reset_uncloud=False)
    cleanup_command = [command for command in commands if command.startswith("python3 -c ")][-1]
    plan = json.loads(base64.b64decode(hosts.shlex.split(cleanup_command)[-1]).decode())
    assert sibling_staging in plan["paths"]
    assert sibling_safety in plan["paths"]


def test_unrelated_machine_fudge_resources_preserved(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-unrelated-fudge")
    host = fixture.coordinator_host
    info = _valid_info(host)
    info["uncloud_machine"] = {"name": "unrelated-cluster", "id": "unrelated-id"}
    info["containers"] = [
        {"id": "c1", "names": "fudge-drill-outer", "labels": {"fudge.drill": "outer"}},
        {"id": "c2", "names": "fudge-adhoc-other", "labels": {}},
    ]
    info["volumes"] = [{
        "name": "fudge-drill-vol-outer",
        "labels": {"fudge.drill": "outer"},
        "mountpoint": "",
    }]
    classification = hosts.classify_inspect(fixture, host, info)
    assert classification["ambiguous"] == []
    assert classification["test_owned"] == []
    assert "container:fudge-drill-outer" in classification["preserved"]
    assert "container:fudge-adhoc-other" in classification["preserved"]
    assert "volume:fudge-drill-vol-outer" in classification["preserved"]
    baseline = hosts.verify_baseline(SimpleNamespace(), host, fixture, info=info)
    assert baseline["classification"]["test_owned"] == []
