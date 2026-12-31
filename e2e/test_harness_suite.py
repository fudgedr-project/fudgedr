"""Tests for e2e LiveSuite setup, teardown, reporting, and budgets."""

from __future__ import annotations

import json
import shutil
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import harness.session as session_mod
import harness.ssh as ssh_mod
import harness.suite as suite_mod
from harness import hosts
from harness.ssh import FailClosed, HarnessError

from harness_test_support import _unit_fixture


def test_last_json_payload_parses_indented_nested_and_trailing_output():
    payload = {"ok": True, "data": {"success": True, "nested": {"items": [1, 2, 3]}}}
    text = "recover phase starting\n" + json.dumps(payload, indent=2) + "\ntrailing diagnostics\n"
    assert suite_mod._last_json_payload(text, required_data_keys=("success",)) == payload

    first = {"ok": True, "data": {"success": False}}
    second = {"ok": True, "data": {"success": True, "extra": {"k": "v"}}}
    combined = json.dumps(first, indent=2) + "\n" + json.dumps(second, indent=2) + "\n"
    assert suite_mod._last_json_payload(combined, required_data_keys=("success",)) == second

    truncated = "log\n" + json.dumps(second, indent=2) + '\n{"ok": true, "data": {'
    assert suite_mod._last_json_payload(truncated, required_data_keys=("success",)) == second

    with pytest.raises(HarnessError, match="no JSON result"):
        suite_mod._last_json_payload("no json here", required_data_keys=("success",))
    with pytest.raises(HarnessError, match="no JSON result"):
        suite_mod._last_json_payload(json.dumps({"ok": True, "data": {"other": 1}}, indent=2), required_data_keys=("success",))



def test_delete_test_healthchecks_scopes_stale_same_group_and_preserves_other_groups(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-hc")
    fixture.session["healthchecks_api_key"] = "hc-key"
    stale_project = session_mod.run_scoped_project(
        fixture.profile, "old-run", fixture.host_group_index, fixture.host_inventory_hash
    )
    other_project = session_mod.run_scoped_project(
        fixture.profile, "other-inventory", fixture.host_group_index, "fffff"
    )
    stale_key = session_mod.healthcheck_key(stale_project, fixture.env_production)
    other_key = session_mod.healthcheck_key(other_project, fixture.env_production)
    checks = [
        {"uuid": "current", "slug": fixture.healthcheck_slugs[0], "tags": fixture.healthcheck_tag},
        {"uuid": "stale", "slug": f"{stale_key}-backup", "tags": f"fudgedr-{stale_key}"},
        {"uuid": "other", "slug": f"{other_key}-backup", "tags": f"fudgedr-{other_key}"},
        {"uuid": "prod", "slug": "production-backup", "tags": "production"},
    ]
    deleted: list[str] = []

    def fake_request(url, api_key, *, method="GET", timeout=30):
        if method == "GET":
            return json.dumps({"checks": checks}).encode()
        deleted.append(url.rsplit("/", 1)[-1])
        return b""

    monkeypatch.setattr(hosts, "healthchecks_request", fake_request)
    suite_mod.delete_test_healthchecks(fixture)
    assert set(deleted) == {"current", "stale"}

    collision = [{"uuid": "generic", "slug": fixture.healthcheck_slugs[0], "tags": "fudgedr"}]
    deleted.clear()

    def colliding_request(url, api_key, *, method="GET", timeout=30):
        if method == "GET":
            return json.dumps({"checks": collision}).encode()
        deleted.append(url)
        return b""

    monkeypatch.setattr(hosts, "healthchecks_request", colliding_request)
    with pytest.raises(FailClosed, match="refusing to delete non-test check"):
        suite_mod.delete_test_healthchecks(fixture)
    assert deleted == []


def _install_setup_fakes(monkeypatch, tmp_path, failure):
    calls = {
        "gateway_cleanup": [],
        "gateway_stop": [],
        "gateway_start": [],
        "cleanup_hosts": [],
        "delete_hc": [],
        "lock_acquire": [],
        "lock_release": [],
        "host_lock_release": [],
        "verify_upstream_scope": [],
        "per_run_lock_cleanup": [],
        "order": [],
    }
    state = {"home": None, "suite": None}
    monkeypatch.setenv("FUDGE_E2E_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setattr(suite_mod, "acquire_host_group_lock", lambda *args, **kwargs: 42)
    monkeypatch.setattr(suite_mod, "release_host_group_lock", lambda fd: calls["host_lock_release"].append(fd))
    monkeypatch.setattr(suite_mod, "detect_host_arches", lambda *args, **kwargs: ("amd64",))
    monkeypatch.setattr(suite_mod, "resolve_ssh_key", lambda workdir=None: tmp_path / "id_ed25519")

    def fake_pin(self, ips, *args, **kwargs):
        path = self.workdir / "known_hosts"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
        self.known_hosts = path
        return path

    monkeypatch.setattr(ssh_mod.SSH, "pin_hosts", fake_pin)

    class FakeArtifacts:
        def __init__(self, workdir):
            self.workdir = workdir

        def build(self, *args, **kwargs):
            return SimpleNamespace(gateway=Path("/bin/true"), env=lambda: {})

    monkeypatch.setattr(suite_mod, "Artifacts", FakeArtifacts)

    class FakeGateway:
        def __init__(self, fixture, binary, **kwargs):
            self.fixture = fixture
            if state["suite"] is not None:
                state["home"] = state["suite"].home

        def start(self, *args, **kwargs):
            calls["gateway_start"].append(self)
            if failure == "non_empty_bucket":
                raise FailClosed("fresh logical bucket is not empty")

        def cleanup(self):
            calls["gateway_cleanup"].append(self)
            return 1

        def stop(self):
            calls["gateway_stop"].append(self)

    monkeypatch.setattr(suite_mod, "Gateway", FakeGateway)

    def fake_materialize(fixture, *args, **kwargs):
        return SimpleNamespace(
            deadline=None,
            home=kwargs.get("home"),
            repo_dir=fixture.workdir / "iac",
            gateway=None,
        )

    monkeypatch.setattr(suite_mod, "materialize", fake_materialize)

    def fake_check_identity(*args, **kwargs):
        calls["order"].append("check_identity")
        state["home"] = state["suite"].home
        if failure == "identity":
            raise FailClosed("preflight identity mismatch")
        return {"inventory": []}

    monkeypatch.setattr(hosts, "check_identity", fake_check_identity)

    def fake_verify_upstream_scope(fix, **kwargs):
        calls["verify_upstream_scope"].append(fix)
        calls["order"].append("verify_upstream_scope")
        if failure == "wrong_bucket":
            raise FailClosed("S3 upstream bucket is not a declared e2e bucket")
        return {"bucket": fix.upstream_bucket, "prefix": fix.upstream_prefix + "/", "objects": 0}

    monkeypatch.setattr(hosts, "verify_upstream_scope", fake_verify_upstream_scope)

    def fake_cleanup_lock_namespace(fix, **kwargs):
        calls["per_run_lock_cleanup"].append(fix)
        return 0

    monkeypatch.setattr(suite_mod, "cleanup_per_run_lock_namespace", fake_cleanup_lock_namespace)

    class FakeLock:
        def __init__(self, fixture, **kwargs):
            self.fixture = fixture

        def acquire(self):
            calls["lock_acquire"].append(self)
            calls["order"].append("lock_acquire")

        def verify(self):
            return None

        def release(self):
            calls["lock_release"].append(self)

    monkeypatch.setattr(suite_mod, "OwnershipLock", FakeLock)

    def fake_delete_hc(*args, **kwargs):
        calls["delete_hc"].append(args)
        calls["order"].append("delete_healthchecks")
        if failure == "healthchecks":
            raise FailClosed("healthchecks delete failed")

    monkeypatch.setattr(suite_mod, "delete_test_healthchecks", fake_delete_hc)

    def fake_cleanup_hosts(*args, **kwargs):
        calls["cleanup_hosts"].append(args)
        return {"changed": False, "hosts": {}, "baseline": []}

    monkeypatch.setattr(hosts, "cleanup_all_hosts", fake_cleanup_hosts)
    return calls, state


def test_live_suite_setup_failure_never_mutates_bucket_or_hosts(tmp_path, monkeypatch):
    for failure in ("non_empty_bucket", "wrong_bucket", "identity", "healthchecks"):
        calls, state = _install_setup_fakes(monkeypatch, tmp_path, failure)
        fixture = _unit_fixture(
            tmp_path / f"work-{failure}", monkeypatch, run_id=f"run-{failure}",
        )
        suite = suite_mod.LiveSuite(fixture=fixture)
        state["suite"] = suite
        with pytest.raises(FailClosed):
            suite.run()
        assert calls["gateway_cleanup"] == []
        assert calls["cleanup_hosts"] == []
        assert [fd for fd in calls["host_lock_release"] if fd is not None] == [42]
        assert calls["gateway_stop"], f"{failure}: gateway process was not stopped"
        assert suite.setup_complete is False
        if failure == "non_empty_bucket":
            assert calls["delete_hc"] == []
            assert calls["lock_release"] == []
            assert calls["lock_acquire"] == []
            assert calls["per_run_lock_cleanup"] == []
        elif failure in ("wrong_bucket", "identity"):
            assert calls["delete_hc"] == []
            assert calls["lock_acquire"] == []
            assert calls["lock_release"] == []
            assert calls["per_run_lock_cleanup"] == []
        else:
            assert len(calls["delete_hc"]) == 1
            assert len(calls["lock_acquire"]) == 1
            assert len(calls["lock_release"]) == 1
            assert len(calls["per_run_lock_cleanup"]) == 1
        assert state["home"] is not None
        assert not state["home"].exists()
        assert suite.report_path is not None and suite.report_path.exists()
        assert fixture.workdir.exists()


def test_wrong_upstream_bucket_fails_closed_before_any_write(tmp_path, monkeypatch):
    calls, state = _install_setup_fakes(monkeypatch, tmp_path, "wrong_bucket")
    fixture = _unit_fixture(tmp_path / "wrong-bucket", monkeypatch, run_id="run-wrong-bucket")
    suite = suite_mod.LiveSuite(fixture=fixture)
    state["suite"] = suite
    with pytest.raises(FailClosed, match="upstream bucket"):
        suite.setup()
    assert calls["order"] == ["verify_upstream_scope"]
    assert calls["lock_acquire"] == []
    assert calls["delete_hc"] == []
    assert calls["cleanup_hosts"] == []
    assert calls["gateway_cleanup"] == []
    assert suite.report["errors"] == []


def test_direct_teardown_after_failed_setup_does_not_mutate(tmp_path, monkeypatch):
    calls, state = _install_setup_fakes(monkeypatch, tmp_path, "identity")
    fixture = _unit_fixture(tmp_path / "direct", monkeypatch, run_id="run-direct")
    suite = suite_mod.LiveSuite(fixture=fixture)
    state["suite"] = suite
    with pytest.raises(FailClosed, match="identity mismatch"):
        suite.setup()
    suite.teardown()
    assert calls["gateway_cleanup"] == []
    assert calls["cleanup_hosts"] == []
    assert [fd for fd in calls["host_lock_release"] if fd is not None] == [42]
    assert state["home"] is not None and not state["home"].exists()


def test_failure_report_preserved_outside_temp_workdir(tmp_path, monkeypatch):
    report_dir = tmp_path / "reports"
    monkeypatch.setenv("FUDGE_E2E_REPORT_DIR", str(report_dir))
    fixture = _unit_fixture(None, monkeypatch, run_id="run-report-preserve")
    workdir = fixture.workdir
    assert fixture.workdir_owned is True
    suite = suite_mod.LiveSuite(fixture=fixture)

    def fail_setup():
        raise FailClosed("simulated setup failure")

    monkeypatch.setattr(suite, "setup", fail_setup)
    try:
        with pytest.raises(FailClosed, match="simulated setup failure"):
            suite.run()
        assert suite.report_path is not None
        assert suite.report_path.exists()
        assert str(suite.report_path).startswith(str(report_dir))
        report = json.loads(suite.report_path.read_text(encoding="utf-8"))
        assert report["phases"] == {}
        assert any("simulated setup failure" in item for item in report["errors"])
        assert not workdir.exists()
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def test_finalize_preserves_temp_cleanup_errors_in_report(tmp_path, monkeypatch):
    report_dir = tmp_path / "reports"
    monkeypatch.setenv("FUDGE_E2E_REPORT_DIR", str(report_dir))
    fixture = _unit_fixture(None, monkeypatch, run_id="run-cleanup-error")
    workdir = fixture.workdir
    suite = suite_mod.LiveSuite(fixture=fixture)
    monkeypatch.setattr(suite, "setup", lambda: None)
    monkeypatch.setattr(suite, "teardown", lambda cleanup_workdir=True: None)
    monkeypatch.setattr(
        suite,
        "_cleanup_temp_paths",
        lambda *, workdir=True: ["workdir cleanup failed: simulated"],
    )
    try:
        with pytest.raises(HarnessError, match="simulated"):
            with suite:
                pass
        assert suite.report_path is not None and suite.report_path.exists()
        report = json.loads(suite.report_path.read_text(encoding="utf-8"))
        assert any("simulated" in item for item in report["errors"])
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def test_direct_teardown_context_manager_and_temp_path_tracking(tmp_path, monkeypatch):
    sibling = Path(tempfile.mkdtemp(prefix="fudge-e2e-sibling-", dir="/tmp"))
    try:
        fixture = _unit_fixture(None, monkeypatch, run_id="run-teardown-direct")
        suite = suite_mod.LiveSuite(fixture=fixture)
        assert fixture.workdir_owned is True
        suite.teardown()
        assert not fixture.workdir.exists()
        assert sibling.exists()

        fixture2 = _unit_fixture(None, monkeypatch, run_id="run-teardown-context")
        suite2 = suite_mod.LiveSuite(fixture=fixture2)
        monkeypatch.setattr(suite_mod.LiveSuite, "setup", lambda self: None)
        with suite2:
            assert fixture2.workdir.exists()
        assert not fixture2.workdir.exists()

        user_workdir = tmp_path / "user-workdir"
        user_fixture = _unit_fixture(
            tmp_path, monkeypatch, workdir=user_workdir, run_id="run-user-workdir",
        )
        assert user_fixture.workdir_owned is False
        user_suite = suite_mod.LiveSuite(fixture=user_fixture)
        user_suite.teardown()
        assert user_workdir.exists()

        private_tmp = Path("/private/tmp")
        if private_tmp.is_dir():
            mac_dir = Path(tempfile.mkdtemp(prefix="fudge-e2e-mac-", dir=str(private_tmp)))
            mac_fixture = _unit_fixture(None, monkeypatch, run_id="run-mac-path")
            mac_fixture = session_mod.replace(mac_fixture, workdir=mac_dir)
            mac_suite = suite_mod.LiveSuite(fixture=mac_fixture)
            mac_suite.teardown()
            assert not mac_dir.exists()
    finally:
        shutil.rmtree(sibling, ignore_errors=True)


def test_teardown_extends_lock_deadline_to_hard_budget(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path / "work", monkeypatch, run_id="run-lock-deadline")
    suite = suite_mod.LiveSuite(fixture=fixture)
    suite.setup_complete = True
    suite.mat = SimpleNamespace()
    suite.lock_acquired = True

    class FakeLock:
        def __init__(self) -> None:
            self.deadline = None
            self.verify_calls = 0
            self.release_calls = 0

        def verify(self) -> None:
            self.verify_calls += 1
            assert self.deadline == suite.deadline

        def release(self) -> None:
            self.release_calls += 1

    lock = FakeLock()
    lock.deadline = suite.phase_deadline
    suite.lock = lock
    now = time.monotonic()
    suite.started = now
    suite.phase_deadline = now - 1
    suite.deadline = now + 60

    def fake_cleanup(*args, **kwargs):
        assert lock.deadline == suite.deadline
        return {"changed": False, "hosts": {}, "baseline": []}

    monkeypatch.setattr(hosts, "cleanup_all_hosts", fake_cleanup)
    monkeypatch.setattr(suite_mod, "delete_test_healthchecks", lambda *args, **kwargs: None)
    suite.gateway = SimpleNamespace(cleanup=lambda: 0, stop=lambda: None)
    suite.teardown(cleanup_workdir=False)
    assert lock.verify_calls >= 1
    assert lock.release_calls == 1


def test_app_started_after_verification_compares_same_host_timestamps():
    verified = "2026-01-01T00:00:00.123456789Z"
    suite_mod.assert_app_started_after_verification("2026-01-01T00:00:00.123456789Z", verified)
    suite_mod.assert_app_started_after_verification("2026-01-01T00:00:01.000000000Z", verified)
    with pytest.raises(HarnessError, match="precedes restore VerificationCompletedAt"):
        suite_mod.assert_app_started_after_verification("2026-01-01T00:00:00.123456788Z", verified)
    with pytest.raises(HarnessError, match="RFC3339"):
        suite_mod.assert_app_started_after_verification("not-a-time", verified)


def test_tier3_budget_policy_is_per_profile_and_per_command(monkeypatch):
    assert suite_mod.LIVE_PROFILE_BUDGET_SECONDS == 15 * 60
    assert suite_mod.LIVE_COMMAND_BUDGET_SECONDS == 45 * 60
    assert suite_mod.OUTER_COMMAND_BUDGET_SECONDS == 10 * 60
    suite_mod.enforce_budget("profile", 900.0, suite_mod.LIVE_PROFILE_BUDGET_SECONDS)
    with pytest.raises(HarnessError, match="profile exceeded budget"):
        suite_mod.enforce_budget("profile", 900.1, suite_mod.LIVE_PROFILE_BUDGET_SECONDS)
    with pytest.raises(HarnessError, match="command exceeded budget"):
        suite_mod.enforce_budget("command", 600.1, suite_mod.OUTER_COMMAND_BUDGET_SECONDS)


def test_teardown_reports_gateway_stop_and_temp_cleanup_failures(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path / "work", monkeypatch, run_id="run-teardown-errors")
    suite = suite_mod.LiveSuite(fixture=fixture)
    home = tmp_path / "home"
    home.mkdir()
    suite.home = home

    def failing_stop():
        raise OSError("gateway stop failed")

    suite.gateway = SimpleNamespace(cleanup=lambda: 0, stop=failing_stop)
    monkeypatch.setattr(
        suite_mod.shutil, "rmtree",
        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("rmtree failed")),
    )
    with pytest.raises(HarnessError) as error:
        suite.teardown(cleanup_workdir=False)
    message = str(error.value)
    assert "gateway stop failed" in message
    assert "private-key home cleanup failed" in message


def test_setup_propagates_architecture_detection_failure(tmp_path, monkeypatch):
    calls, state = _install_setup_fakes(monkeypatch, tmp_path, "none")
    fixture = _unit_fixture(tmp_path / "arch", monkeypatch, run_id="run-arch-failure")
    suite = suite_mod.LiveSuite(fixture=fixture)
    state["suite"] = suite
    monkeypatch.setattr(suite_mod, "_ARTIFACTS_CLASS", suite_mod.Artifacts)
    monkeypatch.setattr(
        suite_mod, "detect_host_arches",
        lambda *args, **kwargs: (_ for _ in ()).throw(FailClosed("unsupported host architecture")),
    )
    with pytest.raises(FailClosed, match="unsupported host architecture"):
        suite.setup()
    assert calls["gateway_start"] == []
    assert calls["lock_acquire"] == []
    assert [fd for fd in calls["host_lock_release"] if fd is not None] == [42]


def test_live_suite_verifies_preconditions_before_ownership_lock_and_healthchecks(tmp_path, monkeypatch):
    calls, state = _install_setup_fakes(monkeypatch, tmp_path, "healthchecks")
    fixture = _unit_fixture(tmp_path / "order", monkeypatch, run_id="run-order")
    suite = suite_mod.LiveSuite(fixture=fixture)
    state["suite"] = suite
    with pytest.raises(FailClosed, match="healthchecks delete failed"):
        suite.setup()
    order = calls["order"]
    assert (
        order.index("verify_upstream_scope")
        < order.index("check_identity")
        < order.index("lock_acquire")
        < order.index("delete_healthchecks")
    )
    assert calls["cleanup_hosts"] == []


def test_teardown_attempts_all_cleanups_after_failure(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-teardown-all")
    suite = suite_mod.LiveSuite(fixture=fixture)
    suite.setup_complete = True
    suite.mat = SimpleNamespace()
    attempts: list[str] = []

    class FakeLock:
        def verify(self):
            attempts.append("verify")

        def release(self):
            attempts.append("release")

    class FakeGateway:
        deadline = None

        def cleanup(self):
            attempts.append("gateway_cleanup")
            raise HarnessError("gateway cleanup failed")

        def stop(self):
            attempts.append("gateway_stop")

    suite.lock = FakeLock()
    suite.lock_acquired = True
    suite.gateway = FakeGateway()

    def fail_hosts(*args, **kwargs):
        attempts.append("host_cleanup")
        raise FailClosed("host cleanup failed")

    def fail_healthchecks(*args, **kwargs):
        attempts.append("healthchecks_cleanup")
        raise FailClosed("healthchecks cleanup failed")

    monkeypatch.setattr(hosts, "cleanup_all_hosts", fail_hosts)
    monkeypatch.setattr(suite_mod, "delete_test_healthchecks", fail_healthchecks)
    with pytest.raises(HarnessError) as error:
        suite.teardown(cleanup_workdir=False)
    message = str(error.value)
    assert "host cleanup failed" in message
    assert "gateway cleanup failed" in message
    assert "healthchecks cleanup failed" in message
    assert "host_cleanup" in attempts and "gateway_cleanup" in attempts and "healthchecks_cleanup" in attempts
    assert "gateway_stop" in attempts


# Spec: OPS-001
def test_assert_env_scoping_allows_api_key_only_healthchecks(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-hc-api-only")
    fixture.session["healthchecks_api_key"] = "hc-api"
    fixture.session.pop("healthchecks_ping_key", None)
    suite = suite_mod.LiveSuite(fixture=fixture)
    suite.mat = SimpleNamespace(
        gateway=SimpleNamespace(
            creds=SimpleNamespace(drill_secret_key="drill-secret", prod_secret_key="prod-secret")
        )
    )

    class FakeSSH:
        def output(self, target, command, **kwargs):
            if command.startswith("stat "):
                return "600"
            if target == fixture.coordinator_host.ssh:
                return 'FUDGE_SIGNING_PRIVATE_KEY="private"\n'
            if target == fixture.peer_host.ssh:
                return 'AWS_ACCESS_KEY_ID="peer-key"\n'
            if target == fixture.drill_host.ssh:
                return 'FUDGE_SIGNING_PUBLIC_KEY="public"\nAWS_ACCESS_KEY_ID="drill-key"\n'
            return ""

    suite.ssh = FakeSSH()
    suite.assert_env_scoping()
    fixture.session["healthchecks_ping_key"] = "hc-ping"
    with pytest.raises(HarnessError, match="ping"):
        suite.assert_env_scoping()


def test_phase_selection_helpers_cover_prerequisites_env_and_cli():
    names = suite_mod.phase_names()
    assert "backup" in names and names[-1] == "doctor"
    backup_prefix = suite_mod.phase_prefix("backup")
    assert backup_prefix == set(names[: names.index("backup") + 1])
    assert "lease_failure" not in backup_prefix
    assert suite_mod.phase_prefix("setup") == {"setup"}
    assert suite_mod.parse_phase_names("backup, offline_drill") == {"backup", "offline_drill"}
    with pytest.raises(HarnessError, match="unknown"):
        suite_mod.parse_phase_names("bogus", source="--phase")
    assert suite_mod.stop_after_selected_phases({"FUDGE_E2E_STOP_AFTER": "backup"}) == backup_prefix
    assert suite_mod.stop_after_selected_phases({"FUDGE_E2E_STOP_AFTER": "backup", "CI": "true"}) is None
    assert suite_mod.env_selected_phases({"FUDGE_E2E_PHASES": "backup,offline_drill"}) == {
        "backup",
        "offline_drill",
    }
    assert suite_mod.env_selected_phases(
        {"FUDGE_E2E_STOP_AFTER": "backup", "FUDGE_E2E_PHASES": "backup,offline_drill"}
    ) == {"backup"}

    all_test_names = list(suite_mod.LIVE_TEST_PHASE_REQUIREMENTS)
    assert suite_mod.required_phases_for_tests(["test_backup_verify_and_list"]) == backup_prefix
    assert suite_mod.required_phases_for_tests(all_test_names) == set(names)
    assert suite_mod.resolve_selected_phases(test_names=all_test_names) is None
    assert suite_mod.resolve_selected_phases(
        test_names=["test_backup_verify_and_list"]
    ) == backup_prefix
    assert suite_mod.resolve_selected_phases(
        cli_phases={"backup"}, test_names=all_test_names
    ) == backup_prefix
    assert suite_mod.resolve_selected_phases(
        test_names=["test_backup_verify_and_list"],
        env={"FUDGE_E2E_PHASES": "backup"},
    ) == {"backup"}
    assert suite_mod.resolve_selected_phases(
        test_names=["test_backup_verify_and_list"],
        env={"FUDGE_E2E_STOP_AFTER": "backup"},
    ) == backup_prefix


def test_live_suite_ensure_phases_records_timings_and_isolates_failures(tmp_path, monkeypatch):
    fixture = _unit_fixture(tmp_path, monkeypatch, run_id="run-phase-timings")
    suite = suite_mod.LiveSuite(fixture=fixture)
    monkeypatch.setattr(
        suite_mod,
        "PHASES",
        (("alpha", "alpha"), ("beta", "beta"), ("gamma", "gamma")),
    )
    calls: list[str] = []
    suite.alpha = lambda: calls.append("alpha")

    def fail_beta():
        calls.append("beta")
        raise FailClosed("beta failed")

    suite.beta = fail_beta
    suite.gamma = lambda: calls.append("gamma")

    with pytest.raises(FailClosed, match="beta failed"):
        suite.ensure_phases(None, through="beta")
    assert calls == ["alpha", "beta"]
    assert set(suite.report["timings"]) == {"alpha", "beta"}
    assert suite.report["phases"] == {"alpha": "ok", "beta": "failed"}
    assert any("beta failed" in item for item in suite.report["errors"])

    with pytest.raises(HarnessError, match="failed earlier"):
        suite.ensure_phases(None, through="gamma")
    assert calls == ["alpha", "beta"]
    assert "gamma" not in suite.report["timings"]
