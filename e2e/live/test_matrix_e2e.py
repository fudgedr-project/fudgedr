from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

import harness.suite as suite_mod
from harness.matrix import PROFILES, selected_profiles
from harness.suite import LiveSuite

pytestmark = pytest.mark.live

def _selected_phases_for_stop_after() -> set[str] | None:
    return suite_mod.stop_after_selected_phases()


def _is_live_item(item) -> bool:
    if "live" in (getattr(item, "keywords", {}) or {}):
        return True
    path = getattr(item, "path", None)
    if path is not None:
        return "live" in Path(str(path)).parts
    return False


@pytest.fixture(scope="session")
def live_phase_plan(request):
    raw = request.config.getoption("live_phases") or []
    cli_phases = suite_mod.parse_phase_names(raw, source="--phase") if raw else None
    test_names = [
        suite_mod.base_test_name(item)
        for item in request.session.items
        if _is_live_item(item)
    ]
    return suite_mod.resolve_selected_phases(cli_phases=cli_phases, test_names=test_names)


@pytest.fixture(scope="session", params=selected_profiles(), ids=lambda profile: profile.name)
def live_context(request, live_phase_plan):
    profile = request.param
    started = time.monotonic()
    suite = LiveSuite(profile=profile)
    suite.report["selected_phases"] = (
        sorted(live_phase_plan) if live_phase_plan is not None else "all"
    )
    try:
        suite.phase("setup", suite.setup)
        suite.test_started = True
    except BaseException as error:
        suite.report["errors"].append(f"{type(error).__name__}: {error}")
        suite._primary_failed = True
        try:
            suite.finalize(primary_failed=True)
        except BaseException:
            pass
        raise
    try:
        yield suite
    finally:
        primary = bool(suite._primary_failed) or bool(suite.report["errors"])
        teardown_error = suite.finalize(primary_failed=primary)
        duration = time.monotonic() - started
        budget_error: BaseException | None = None
        try:
            suite_mod.enforce_budget(
                f"Tier 3 live profile {profile.name}",
                duration,
                suite_mod.LIVE_PROFILE_BUDGET_SECONDS,
            )
        except BaseException as error:
            budget_error = error
        if not primary and budget_error is not None:
            raise budget_error
        if teardown_error is not None and not primary:
            raise teardown_error


@pytest.fixture
def live_report(request, live_context, live_phase_plan):
    suite = live_context
    test_name = suite_mod.base_test_name(request.node)
    required_phase = suite_mod.LIVE_TEST_PHASE_REQUIREMENTS.get(test_name)
    if (
        required_phase is not None
        and live_phase_plan is not None
        and required_phase not in live_phase_plan
    ):
        raise suite_mod.HarnessError(
            f"{test_name} requires live phase {required_phase!r}, "
            f"not selected: {sorted(live_phase_plan)}"
        )
    try:
        suite.ensure_phases(live_phase_plan, through=required_phase)
        if test_name in suite_mod.TESTS_REQUIRING_TEARDOWN:
            teardown_error = suite.finalize(
                primary_failed=bool(suite._primary_failed) or bool(suite.report["errors"])
            )
            if teardown_error is not None:
                raise teardown_error
    except Exception:
        report_path = suite.report_path or (suite.workdir / "report.json")
        if report_path.exists():
            print(report_path.read_text(encoding="utf-8"))
        raise
    return suite.report


def _assert_production_untouched(section, live_report):
    assert section["production_untouched"] is True
    diff = section["production_snapshot_diff"]
    assert diff["ok"] is True
    assert diff["unexpected"] == []
    before = section["production_snapshot_before"]
    after = section["production_snapshot_after"]
    assert diff["before"] == before and diff["after"] == after
    assert before["hosts"] and after["hosts"]
    assert set(before["hosts"]) == set(after["hosts"])
    for host in before["hosts"].values():
        assert set(host) >= {"containers", "volumes", "units", "active_units", "config_hashes"}
        assert host["config_hashes"]
    assert section["mutation_before"] == section["mutation_after"] == live_report["prod_verify"]


# Spec: TST-003, TST-024
def test_app_bootstrap_exercise_and_verify(live_report):
    run_id = live_report["run_id"]
    profile = live_report["profile"]
    exercise = live_report["exercise"]
    verify = live_report["prod_verify"]
    mutation = live_report["mutation"]
    assert exercise["ok"] is True
    assert verify["ok"] is True
    assert verify == live_report["post_backup_verify"]
    assert mutation["verify"] == verify
    assert mutation["initial_content"] == exercise["initial_content"]
    assert mutation["final_content"] == exercise["final_content"]
    if profile == "nextcloud":
        expected_initial = f"fudge-e2e-{run_id}-initial"
        expected_final = f"fudge-e2e-{run_id}-updated"
        assert exercise["initial_content"] == expected_initial
        assert exercise["final_content"] == expected_final
        assert exercise["content"] == expected_final
        assert exercise["user"] == f"fudge-{run_id}"
        assert exercise["file"] == f"fudge-e2e-{run_id}.txt"
        assert verify["content"] == expected_final
        assert verify["user"] == exercise["user"]
        assert verify["file"] == exercise["file"]
        assert verify["config"] == {"default_phone_region": "US"}
    elif profile == "memos":
        expected_initial = f"fudge-e2e-{run_id}-initial"
        expected_final = f"fudge-e2e-{run_id}-updated"
        assert exercise["initial_content"] == expected_initial
        assert exercise["final_content"] == expected_final
        assert exercise["memo_content"] == expected_final
        assert verify["memo_content"] == expected_final
        assert verify["admin"] == "admin"
        assert verify["config"] == {"managed": ["instance/settings/GENERAL"]}
    else:
        todo_description = f"fudge-e2e-{run_id}"
        file_content = f"fudge-e2e-{run_id}-file"
        assert exercise["initial_content"] == todo_description
        assert exercise["final_content"] == f"{todo_description}:Closed"
        assert exercise["todo_initial"] == {"description": todo_description, "status": "Open"}
        assert exercise["todo_final"] == {"description": todo_description, "status": "Closed"}
        assert exercise["file"] == {"name": f"fudge-e2e-{run_id}.txt", "content": file_content}
        assert exercise["file_content"] == file_content
        assert verify["todo"] == exercise["todo_final"]
        assert verify["file"] == exercise["file"]
        assert verify["site"] == "erpnext.example.com"
        assert verify["config"] == {"bootstrap": "fudge-e2e"}


# Spec: COORD-006, OPS-024, SAF-005, SAF-007, SAF-008, TST-003
def test_backup_verify_and_list(live_report):
    backup = live_report["backup"]
    assert backup["record"]["status"] == "committed"
    profile = PROFILES[live_report["profile"]]
    assert len(backup["record"]["components"]) == profile.component_count
    verify = live_report["verify"]
    assert verify["records_ok"] and verify["repository_ok"] and verify["snapshots_ok"]
    runs = live_report["backup_list"]
    assert any(run["run_id"] == backup["run_id"] and run["status"] == "committed" for run in runs)


# Spec: SAF-010, SAF-011, SAF-012, SAF-014, SAF-015, SAF-016, TST-003, TST-005, TST-006, TST-007, TST-014
def test_failed_runs_never_selected_and_lease_fencing(live_report):
    assert "lease_contention" in live_report
    assert "lease_takeover" in live_report
    failed = live_report["failed_backup"]
    assert isinstance(failed["selected"], str) and failed["selected"]
    assert failed["selected"] != failed["run_id"]
    assert failed["selected"] != failed["incomplete_run_id"]
    assert live_report["failed_restore"]["exit"] != 0
    assert live_report["failed_restore"]["preserved"] == live_report["prod_verify"]
    assert live_report["stale_quiesce_recovery"]["verify"] == live_report["prod_verify"]


# Spec: DRL-002, DRL-003, DRL-004, DRL-005, DRL-006, TST-003, TST-010
def test_offline_drill_and_cleanup(live_report):
    offline = live_report["offline_drill"]
    assert offline["marker"]["result"] == "success"
    assert offline["marker"]["last_success"] is not None
    failed_marker = offline["failed_marker"]
    assert failed_marker is not None
    assert failed_marker["result"] == "failure"
    assert failed_marker["run_id"] == live_report["failed_backup"]["run_id"]
    assert failed_marker["error"]
    assert failed_marker["verification"]["ok"] is False
    assert failed_marker["last_success"] is not None
    _assert_production_untouched(offline, live_report)


# Spec: DRL-007, DRL-009, DRL-010, DRL-011, SAF-017, TST-003, TST-008, TST-011, TST-015, TST-017
def test_live_drill_isolation_and_restore(live_report):
    live = live_report["live_drill"]
    assert live["marker"]["result"] == "success"
    assert live["staging_verify"] == live_report["prod_verify"]
    assert live["staging_started_before"] != live["staging_started_after"]
    assert live["verification_completed_at"]
    suite_mod.assert_app_started_after_verification(
        live["staging_started_after"], live["verification_completed_at"]
    )
    assert live["production_lease_absent"] is True
    assert live["live_namespace_lease_absent"] is True
    assert live["live_namespace_pending_absent"] is True
    assert live["live_credential_scope"]["read"] == "ok"
    assert live["live_credential_scope"]["live_write"] == "ok"
    assert live["live_credential_scope"]["denied"]
    _assert_production_untouched(live, live_report)


# Spec: COORD-013, RST-014, TST-003
def test_recover_new_hosts_two_phase(live_report):
    recover = live_report["recover_new_hosts"]
    assert recover["recover"]["success"] is True
    assert recover["recover"]["lifecycle"] == "app_left_stopped"
    assert recover["verify"] == live_report["prod_verify"]


def _error_message(error):
    if isinstance(error, dict):
        return str(error.get("message") or error.get("code") or "")
    return str(error or "")


# Spec: TST-003, TST-012
def test_no_fallback_for_failed_run(live_report):
    no_fallback = live_report["no_fallback"]
    assert no_fallback["failed_run_id"] == live_report["failed_backup"]["run_id"]
    assert no_fallback["restore_exit"] != 0
    assert no_fallback["restore_ok"] is not True
    assert no_fallback["failed_run_id"] in _error_message(no_fallback["restore_error"])
    assert no_fallback["restore_source_run_id"] in (None, "")
    assert no_fallback["drill_exit"] != 0
    assert no_fallback["drill_ok"] is not True
    assert no_fallback["failed_run_id"] in _error_message(no_fallback["drill_error"])
    assert no_fallback["drill_source_run_id"] in (None, "")


# Spec: OPS-025, TST-003
def test_prune_and_cleanup(live_report):
    prune = live_report["prune"]
    assert prune["dry_run_plan"]["keep_committed"]
    assert live_report["backup"]["run_id"] in prune["dry_run_plan"]["keep_committed"]
    assert prune["state"]["status"] == "success"
    assert prune["lease_released"] is True


# Spec: DRL-012, OPS-006, OPS-007, OPS-011, OPS-013, TST-003
def test_status_doctor_and_cleanup(live_report):
    assert live_report["status"]["latest_committed"]
    assert live_report["doctor"]["ok"] is True
    baseline = live_report["teardown_cleanup"]["baseline"]
    assert baseline
    assert all(item["classification"]["test_owned"] == [] for item in baseline)
    assert all(item["classification"]["ambiguous"] == [] for item in baseline)
    assert live_report["gateway_deleted"] > 0
    assert live_report["errors"] == []
