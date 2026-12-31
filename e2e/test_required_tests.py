"""Unit proofs that required-test manifest enforcement fails closed (TST-004)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

import conftest
import harness.required_tests as required_mod
from harness.matrix import MATRIX
from harness.required_tests import evaluate_required, expected_nodeids


def test_manifest_entry_normalizes_paths_and_live_profile_params():
    assert required_mod.manifest_entry("e2e/test_required_tests.py::test_case", "unit") == "test_required_tests.py::test_case"
    assert required_mod.manifest_entry("e2e/live/test_matrix_e2e.py::test_case[erpnext]", "live") == "live/test_matrix_e2e.py::test_case"
    assert required_mod.manifest_entry("e2e/live/test_matrix_e2e.py::test_case[erpnext]", "outer") == "live/test_matrix_e2e.py::test_case[erpnext]"
    assert required_mod.manifest_entry("not a nodeid", "unit") is None


def test_write_manifest_sorts_tiers(tmp_path):
    path = tmp_path / "required_tests.json"
    required_mod.write_manifest({"unit": ["b", "a"], "outer": [], "live": ["z", "y"]}, path)
    assert path.read_text(encoding="utf-8") == (
        '{\n  "unit": [\n    "a",\n    "b"\n  ],\n'
        '  "outer": [],\n  "live": [\n    "y",\n    "z"\n  ]\n}\n'
    )


def test_compare_manifest_reports_missing_and_extra_per_tier():
    committed = {
        "unit": ["a.py::test_one", "a.py::test_removed"],
        "outer": ["outer/test_x.py::test_outer"],
        "live": [],
    }
    collected = {
        "unit": ["a.py::test_one", "a.py::test_new"],
        "outer": [],
        "live": ["live/test_y.py::test_live_new"],
    }
    problems = required_mod.compare_manifest(committed, collected)
    assert any("unit manifest tests not collected" in p and "a.py::test_removed" in p for p in problems)
    assert any("unit collected tests not in manifest" in p and "a.py::test_new" in p for p in problems)
    assert any("outer manifest tests not collected" in p and "outer/test_x.py::test_outer" in p for p in problems)
    assert any("live collected tests not in manifest" in p and "live/test_y.py::test_live_new" in p for p in problems)
    assert required_mod.compare_manifest(committed, committed) == []


def test_check_cli_exits_zero_when_current_and_nonzero_with_diff_when_stale(
    monkeypatch, tmp_path, capsys
):
    manifest_path = tmp_path / "required_tests.json"
    committed = {
        "unit": ["a.py::test_one"],
        "outer": [],
        "live": ["live/test_old.py::test_gone"],
    }
    required_mod.write_manifest(committed, manifest_path)
    monkeypatch.setattr(required_mod, "collect_manifest", lambda path=manifest_path: committed)
    assert required_mod.main(["--check", "--manifest", str(manifest_path)]) == 0
    assert "up to date" in capsys.readouterr().out

    collected = {
        "unit": ["a.py::test_one", "a.py::test_new"],
        "outer": [],
        "live": [],
    }
    monkeypatch.setattr(required_mod, "collect_manifest", lambda path=manifest_path: collected)
    assert required_mod.main(["--check", "--manifest", str(manifest_path)]) == 1
    captured = capsys.readouterr()
    assert "stale" in captured.err
    assert "live/test_old.py::test_gone" in captured.err
    assert "a.py::test_new" in captured.err


def test_check_and_update_flags_are_mutually_exclusive():
    with pytest.raises(SystemExit):
        required_mod.main(["--check", "--update"])


def _set_required_creds(monkeypatch) -> None:
    for name in (
        "FUDGE_E2E_S3_ACCESS_KEY",
        "FUDGE_E2E_S3_ACCESS_SECRET",
        "FUDGE_E2E_S3_ENDPOINT",
        "FUDGE_E2E_S3_BUCKET",
    ):
        monkeypatch.setenv(name, "value")


class _FakeConfig:
    def __init__(self, *, args=None, allow_focused=False, hosts=None, markexpr="", worker=False):
        self.args = list(args or [])
        self.invocation_params = SimpleNamespace(dir=str(Path(conftest.__file__).resolve().parent.parent))
        self.option = SimpleNamespace(collectonly=False)
        self._opts = {
            "e2e_hosts": list(hosts or []),
            "markexpr": markexpr,
            "allow_focused": allow_focused,
        }
        self._fudge_allow_focused = allow_focused
        self.pluginmanager = SimpleNamespace(
            get_plugin=lambda name: None,
            register=lambda *args, **kwargs: None,
        )
        if worker:
            self.workerinput = {"workerid": "gw0"}

    def getoption(self, name):
        if name in self._opts:
            return self._opts[name]
        return False if name == "allow_focused" else None


class _FakeItem:
    def __init__(self, path: Path, nodeid: str, markers=()):
        self.path = Path(path)
        self.nodeid = nodeid
        self.keywords = set(markers)
        self.markers = []

    def add_marker(self, marker):
        self.markers.append(marker)

    def get_closest_marker(self, name):
        return object() if name in self.keywords else None


# Spec: TST-004
def test_required_test_enforcement_fails_closed():
    required = ["a.py::test_one", "a.py::test_two"]
    collected = ["a.py::test_one", "a.py::test_two"]
    assert evaluate_required(required, collected) == []

    missing = evaluate_required(required, ["a.py::test_one"])
    assert missing and "a.py::test_two" in missing[0]

    renamed = evaluate_required(required, ["a.py::test_one", "a.py::test_renamed"])
    assert renamed and "a.py::test_two" in renamed[0]

    skipped = evaluate_required(required, collected, skipped=["a.py::test_two"])
    assert skipped and "skipped" in skipped[0] and "a.py::test_two" in skipped[0]

    xfailed = evaluate_required(required, collected, xfailed=["a.py::test_one"])
    assert xfailed and "xfailed" in xfailed[0] and "a.py::test_one" in xfailed[0]

    xpassed = evaluate_required(required, collected, xpassed=["a.py::test_one"])
    assert xpassed and "xpassed" in xpassed[0] and "a.py::test_one" in xpassed[0]

    unmanifested = evaluate_required(required, [*collected, "a.py::test_extra"])
    assert unmanifested and "unmanifested" in unmanifested[0] and "a.py::test_extra" in unmanifested[0]

    focused_missing = evaluate_required(required, ["a.py::test_one"], allow_missing=True)
    assert focused_missing == []
    focused_extra = evaluate_required(
        required, ["a.py::test_one", "a.py::test_extra"], allow_missing=True
    )
    assert focused_extra and "unmanifested" in focused_extra[0] and "a.py::test_extra" in focused_extra[0]
    local_extra = evaluate_required(
        required,
        ["a.py::test_one", "a.py::test_extra"],
        allow_missing=True,
        allow_unmanifested=True,
    )
    assert local_extra == []


# Spec: TST-004
def test_required_live_manifest_expands_profiles():
    manifest = {"live": ["live/test_x.py::test_case"], "outer": [], "unit": []}
    expected = expected_nodeids(manifest, {"live"}, ["nextcloud", "memos"])
    assert expected == {
        "live/test_x.py::test_case[nextcloud]",
        "live/test_x.py::test_case[memos]",
    }
    assert expected_nodeids(manifest, {"outer"}, ["nextcloud"]) == set()


# Spec: TST-004
def test_evaluate_outcomes_requires_every_required_node_passed():
    required = {"a.py::test_one", "a.py::test_two"}
    assert required_mod.evaluate_outcomes(required, {"a.py::test_one", "a.py::test_two"}) == []

    missing = required_mod.evaluate_outcomes(required, {"a.py::test_one"})
    assert any("a.py::test_two" in problem for problem in missing)

    failed = required_mod.evaluate_outcomes(
        required, {"a.py::test_one"}, failed={"a.py::test_two": "boom"},
    )
    assert any("a.py::test_two" in problem for problem in failed)

    for kwargs, word in (
        ({"skipped": ["a.py::test_two"]}, "skipped"),
        ({"xfailed": ["a.py::test_two"]}, "xfailed"),
        ({"xpassed": ["a.py::test_two"]}, "xpassed"),
    ):
        problems = required_mod.evaluate_outcomes(required, {"a.py::test_one"}, **kwargs)
        assert any("a.py::test_two" in problem and word in problem for problem in problems)


# Spec: TST-004
def test_selected_tiers_handles_root_dir_file_glob_and_focused_args():
    e2e_root = Path(required_mod.__file__).resolve().parents[1]
    base = e2e_root.parent
    all_tiers = {"unit", "outer", "live"}
    assert required_mod.selected_tiers(["e2e"], base, e2e_root) == all_tiers
    assert required_mod.selected_tiers(["e2e/."], base, e2e_root) == all_tiers
    assert required_mod.selected_tiers([str(e2e_root)], base, e2e_root) == all_tiers
    assert required_mod.selected_tiers(["."], e2e_root, e2e_root) == all_tiers
    assert required_mod.selected_tiers([], base, e2e_root) == all_tiers
    assert required_mod.selected_tiers(["e2e/live"], base, e2e_root) == {"live"}
    assert required_mod.selected_tiers(["e2e/outer"], base, e2e_root) == {"outer"}
    assert required_mod.selected_tiers(["e2e/live/test_matrix_e2e.py"], base, e2e_root) == {"live"}
    assert required_mod.selected_tiers(
        ["e2e/live/test_matrix_e2e.py::test_case"], base, e2e_root
    ) == {"live"}
    assert required_mod.selected_tiers(
        ["e2e/outer/test_fail_closed.py::test_case"], base, e2e_root
    ) == {"outer"}
    assert required_mod.selected_tiers(["e2e/live/test_*.py"], base, e2e_root) == {"live"}
    assert required_mod.selected_tiers(["e2e/outer/test_*.py"], base, e2e_root) == {"outer"}
    assert required_mod.selected_tiers(["e2e/test_*.py"], base, e2e_root) == {"unit"}
    unit_files = [
        path.relative_to(base).as_posix() for path in sorted(e2e_root.glob("test_*.py"))
    ]
    assert required_mod.selected_tiers(unit_files, base, e2e_root) == {"unit"}
    assert required_mod.selected_tiers(["e2e/test_required_tests.py"], base, e2e_root) == {"unit"}
    assert required_mod.selected_tiers(
        ["e2e/test_required_tests.py::test_case"], base, e2e_root
    ) == {"unit"}


# Spec: TST-004
def test_local_focused_args_auto_enable_without_ci(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    assert conftest.auto_focused_args(["-k", "backup"])
    assert conftest.auto_focused_args(["e2e/test_required_tests.py::test_case"])
    assert not conftest.auto_focused_args(["e2e/test_required_tests.py"])
    config = _FakeConfig()
    config.invocation_params.args = ["-k", "backup"]
    assert conftest.local_focused_invocation(config)
    monkeypatch.setenv("CI", "true")
    assert not conftest.auto_focused_args(["-k", "backup"])
    assert not conftest.local_focused_invocation(config)


# Spec: TST-004
def test_focused_unit_file_requires_allow_focused(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    e2e_root = Path(conftest.__file__).resolve().parent
    manifest = {
        "unit": [
            "test_required_tests.py::test_present",
            "test_required_tests.py::test_required_missing",
        ],
        "outer": [],
        "live": [],
    }
    monkeypatch.setattr(conftest, "load_manifest", lambda *args, **kwargs: manifest)
    monkeypatch.setattr(conftest, "selected_profiles", lambda: MATRIX, raising=False)
    item = _FakeItem(e2e_root / "test_required_tests.py", "test_required_tests.py::test_present")
    args = ["e2e/test_required_tests.py"]
    with pytest.raises(pytest.UsageError, match="missing required tests"):
        conftest.pytest_collection_modifyitems(_FakeConfig(args=args), [item])
    conftest.pytest_collection_modifyitems(_FakeConfig(args=args, allow_focused=True), [item])


# Spec: TST-004
def test_allow_focused_flag_bypasses_missing_required_and_allows_new_tests(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    e2e_root = Path(conftest.__file__).resolve().parent
    manifest = {
        "unit": [
            "test_required_tests.py::test_present",
            "test_required_tests.py::test_required_missing",
        ],
        "outer": [],
        "live": [],
    }
    monkeypatch.setattr(conftest, "selected_tiers", lambda *args, **kwargs: {"unit"}, raising=False)
    monkeypatch.setattr(conftest, "enforced_tiers", lambda *args, **kwargs: {"unit"}, raising=False)
    monkeypatch.setattr(conftest, "load_manifest", lambda *args, **kwargs: manifest)
    monkeypatch.setattr(conftest, "selected_profiles", lambda: MATRIX, raising=False)
    monkeypatch.delenv("FUDGE_E2E_ALLOW_FOCUSED", raising=False)

    item = _FakeItem(e2e_root / "test_required_tests.py", "test_required_tests.py::test_present")
    with pytest.raises(pytest.UsageError, match="missing required tests"):
        conftest.pytest_collection_modifyitems(_FakeConfig(allow_focused=False), [item])

    monkeypatch.setenv("FUDGE_E2E_ALLOW_FOCUSED", "1")
    with pytest.raises(pytest.UsageError, match="missing required tests"):
        conftest.pytest_collection_modifyitems(_FakeConfig(allow_focused=False), [item])

    conftest.pytest_collection_modifyitems(_FakeConfig(allow_focused=True), [item])

    unmanifested = _FakeItem(
        e2e_root / "test_required_tests.py", "test_required_tests.py::test_unlisted",
    )
    conftest.pytest_collection_modifyitems(_FakeConfig(allow_focused=True), [unmanifested])

    monkeypatch.setenv("CI", "true")
    with pytest.raises(pytest.UsageError, match="unmanifested tests"):
        conftest.pytest_collection_modifyitems(_FakeConfig(allow_focused=True), [unmanifested])


def test_unmanifested_tests_rejected_even_when_focused(monkeypatch):
    e2e_root = Path(conftest.__file__).resolve().parent
    manifest = {
        "unit": ["test_required_tests.py::test_present"],
        "outer": [],
        "live": [],
    }
    monkeypatch.setattr(conftest, "selected_tiers", lambda *args, **kwargs: {"unit"}, raising=False)
    monkeypatch.setattr(conftest, "load_manifest", lambda *args, **kwargs: manifest)
    monkeypatch.setattr(conftest, "selected_profiles", lambda: MATRIX, raising=False)

    present = _FakeItem(e2e_root / "test_required_tests.py", "test_required_tests.py::test_present")
    extra = _FakeItem(e2e_root / "test_required_tests.py", "test_required_tests.py::test_extra")
    monkeypatch.delenv("CI", raising=False)
    conftest.pytest_collection_modifyitems(_FakeConfig(allow_focused=True), [present, extra])
    with pytest.raises(pytest.UsageError, match="unmanifested tests"):
        conftest.pytest_collection_modifyitems(_FakeConfig(allow_focused=False), [present, extra])
    monkeypatch.setenv("CI", "true")
    with pytest.raises(pytest.UsageError, match="unmanifested tests"):
        conftest.pytest_collection_modifyitems(_FakeConfig(allow_focused=True), [present, extra])


# Spec: TST-004
def test_sessionfinish_skips_outcome_enforcement_on_workers_only(monkeypatch):
    manifest = {
        "unit": ["test_required_tests.py::test_required"],
        "outer": [],
        "live": [],
    }
    monkeypatch.setattr(conftest, "selected_tiers", lambda *args, **kwargs: {"unit"}, raising=False)
    monkeypatch.setattr(conftest, "enforced_tiers", lambda *args, **kwargs: {"unit"}, raising=False)
    monkeypatch.setattr(conftest, "load_manifest", lambda *args, **kwargs: manifest)
    monkeypatch.setattr(conftest, "selected_profiles", lambda: MATRIX, raising=False)

    def make_config(worker):
        config = _FakeConfig(worker=worker)
        config._fudge_required_problems = []
        config._fudge_outcomes = {
            "passed": set(),
            "failed": {},
            "skipped": [],
            "xfailed": [],
            "xpassed": [],
        }
        config._fudge_expected_required = {"test_required_tests.py::test_required"}
        config._fudge_tiers = {"unit"}
        return config

    worker_session = SimpleNamespace(config=make_config(True), exitstatus=0)
    conftest.pytest_sessionfinish(worker_session, 0)
    assert worker_session.exitstatus == 0

    controller_session = SimpleNamespace(config=make_config(False), exitstatus=0)
    conftest.pytest_sessionfinish(controller_session, 0)
    assert controller_session.exitstatus == 1

    passed_config = make_config(False)
    passed_config._fudge_outcomes["passed"] = {"test_required_tests.py::test_required"}
    passed_session = SimpleNamespace(config=passed_config, exitstatus=0)
    conftest.pytest_sessionfinish(passed_session, 0)
    assert passed_session.exitstatus == 0


# Spec: TST-004
def test_tier_preflight_requires_at_least_two_hosts(monkeypatch):
    _set_required_creds(monkeypatch)
    monkeypatch.setattr(conftest, "missing_capabilities", lambda: [], raising=False)
    monkeypatch.setattr(conftest, "_missing_capabilities", lambda: [], raising=False)
    monkeypatch.setenv("FUDGE_E2E_HOSTS", "root@100.64.0.1")

    config = _FakeConfig(args=["e2e/live"], markexpr="")
    with pytest.raises(pytest.UsageError) as error:
        conftest.validate_tier_preflight(config, {"live"})
    assert "at least 2" in str(error.value)

    with pytest.raises(pytest.UsageError):
        conftest.pytest_configure(_FakeConfig(args=["e2e/live"], markexpr=""))

    for hosts in (
        "root@100.64.0.1,root@100.64.0.2",
        "root@100.64.0.1,root@100.64.0.2,root@100.64.0.3",
    ):
        monkeypatch.setenv("FUDGE_E2E_HOSTS", hosts)
        with pytest.raises(pytest.UsageError, match="4-host"):
            conftest.validate_tier_preflight(config, {"live"})

    monkeypatch.setenv(
        "FUDGE_E2E_HOSTS",
        "root@100.64.0.1,root@100.64.0.2,root@100.64.0.3,root@100.64.0.4",
    )
    assert conftest.validate_tier_preflight(config, {"live"}) is None
    for hosts in (
        "root@100.64.0.1,root@100.64.0.2",
        "root@100.64.0.1,root@100.64.0.2,root@100.64.0.3",
    ):
        monkeypatch.setenv("FUDGE_E2E_HOSTS", hosts)
        assert conftest.validate_tier_preflight(config, {"outer"}) is None

    unit_config = _FakeConfig(args=["e2e/test_*.py"])
    assert conftest.validate_tier_preflight(unit_config, {"unit"}) is None

    # markexpr substrings never select a tier or trigger host preflight.
    monkeypatch.setenv("FUDGE_E2E_HOSTS", "root@100.64.0.1")
    conftest.pytest_configure(_FakeConfig(args=["e2e/test_*.py"], markexpr="live or outer"))
    with pytest.raises(pytest.UsageError):
        conftest.pytest_configure(_FakeConfig(args=["e2e/live"], markexpr="not live"))


def test_collect_only_skips_tier_preflight(monkeypatch):
    def fail_preflight(*args, **kwargs):
        raise AssertionError("tier preflight must not run during collection")

    monkeypatch.setattr(conftest, "validate_tier_preflight", fail_preflight, raising=False)
    config = _FakeConfig(args=["e2e/outer"])
    config.option.collectonly = True
    conftest.pytest_configure(config)


def test_outer_preflight_only_runs_for_live_outer_items(monkeypatch):
    calls = []
    monkeypatch.setattr(
        conftest,
        "validate_tier_preflight",
        lambda config, tiers: calls.append(tiers),
        raising=False,
    )
    config = _FakeConfig(args=["e2e/outer"])
    conftest.pytest_configure(config)
    assert getattr(config, "_fudge_outer_preflight_pending", False) is True

    hermetic = _FakeItem(
        Path("e2e/outer/test_cleanup_safety.py"),
        "outer/test_cleanup_safety.py::test_cleanup_safe",
        {"outer", "outer_hermetic"},
    )
    conftest.validate_outer_preflight_if_needed(config, [hermetic])
    assert calls == []

    live = _FakeItem(
        Path("e2e/outer/test_dirty_hosts.py"),
        "outer/test_dirty_hosts.py::test_dirty",
        {"outer", "outer_live"},
    )
    conftest.validate_outer_preflight_if_needed(config, [live])
    assert calls == [{"outer"}]


def test_outer_preflight_requires_at_least_two_hosts(monkeypatch):
    _set_required_creds(monkeypatch)
    monkeypatch.setattr(conftest, "missing_capabilities", lambda: [], raising=False)
    monkeypatch.setattr(conftest, "_missing_capabilities", lambda: [], raising=False)
    config = _FakeConfig(args=["e2e/outer"])
    monkeypatch.setenv("FUDGE_E2E_HOSTS", "root@100.64.0.1")
    with pytest.raises(pytest.UsageError, match="at least 2"):
        conftest.validate_tier_preflight(config, {"outer"})
    monkeypatch.setenv("FUDGE_E2E_HOSTS", "root@100.64.0.1,root@100.64.0.2")
    assert conftest.validate_tier_preflight(config, {"outer"}) is None


def test_live_auto_enables_xdist_workers_from_host_groups(monkeypatch):
    _set_required_creds(monkeypatch)
    monkeypatch.setattr(conftest, "missing_capabilities", lambda: [], raising=False)
    monkeypatch.setattr(conftest, "_missing_capabilities", lambda: [], raising=False)
    monkeypatch.setenv(
        "FUDGE_E2E_HOSTS",
        ",".join(f"root@100.64.0.{index}" for index in range(1, 11)),
    )
    config = _FakeConfig(args=["e2e/live"])
    assert getattr(config.option, "numprocesses", None) is None
    conftest.pytest_cmdline_main(config)
    assert config.option.numprocesses == 3

    explicit = _FakeConfig(args=["e2e/live"])
    explicit.option.numprocesses = 2
    conftest.pytest_cmdline_main(explicit)
    assert explicit.option.numprocesses == 2

    unit = _FakeConfig(args=["e2e/test_*.py"])
    conftest.pytest_cmdline_main(unit)
    assert getattr(unit.option, "numprocesses", None) is None


# Spec: TST-004
def test_live_and_outer_paths_and_markers_are_exempt_from_unit_env_isolation():
    e2e_root = Path(conftest.__file__).resolve().parent
    assert conftest.is_live_or_outer_path(e2e_root / "live" / "test_matrix_e2e.py", e2e_root)
    assert conftest.is_live_or_outer_path(e2e_root / "outer" / "test_fail_closed.py", e2e_root)
    assert not conftest.is_live_or_outer_path(e2e_root / "test_required_tests.py", e2e_root)

    live_marker = _FakeItem(e2e_root / "test_required_tests.py", "test_x.py::test_case", {"live"})
    outer_marker = _FakeItem(e2e_root / "test_required_tests.py", "test_x.py::test_case", {"outer"})
    unit_item = _FakeItem(e2e_root / "test_required_tests.py", "test_x.py::test_case")
    live_path = _FakeItem(e2e_root / "live" / "test_matrix_e2e.py", "live/test_matrix_e2e.py::test_case")
    assert conftest.is_live_or_outer_item(live_marker)
    assert conftest.is_live_or_outer_item(outer_marker)
    assert conftest.is_live_or_outer_item(live_path)
    assert not conftest.is_live_or_outer_item(unit_item)


# Spec: TST-003
def test_live_tier_preflight_requires_four_distinct_roles(monkeypatch):
    _set_required_creds(monkeypatch)
    monkeypatch.setattr(conftest, "missing_capabilities", lambda: [], raising=False)
    monkeypatch.setattr(conftest, "_missing_capabilities", lambda: [], raising=False)
    config = _FakeConfig(args=["e2e/live"])
    for hosts in (
        "root@100.64.0.1,root@100.64.0.2",
        "root@100.64.0.1,root@100.64.0.2,root@100.64.0.3",
        ",".join(f"root@100.64.0.{index}" for index in range(1, 6)),
    ):
        monkeypatch.setenv("FUDGE_E2E_HOSTS", hosts)
        with pytest.raises(pytest.UsageError, match="4-host"):
            conftest.validate_tier_preflight(config, {"live"})
    monkeypatch.setenv(
        "FUDGE_E2E_HOSTS",
        "root@100.64.0.1,root@100.64.0.2,root@100.64.0.3,root@100.64.0.4",
    )
    assert conftest.validate_tier_preflight(config, {"live"}) is None
    monkeypatch.setenv(
        "FUDGE_E2E_HOSTS",
        ",".join(f"root@100.64.0.{index}" for index in range(1, 9)),
    )
    assert conftest.validate_tier_preflight(config, {"live"}) is None


# Spec: TST-004
def test_matrix_subset_enforces_only_selected_live_profiles(monkeypatch):
    from harness.matrix import NEXTCLOUD

    e2e_root = Path(conftest.__file__).resolve().parent
    manifest = {
        "unit": [],
        "outer": [],
        "live": ["live/test_matrix_e2e.py::test_case"],
    }
    monkeypatch.setattr(conftest, "selected_tiers", lambda *args, **kwargs: {"live"}, raising=False)
    monkeypatch.setattr(conftest, "load_manifest", lambda *args, **kwargs: manifest)
    monkeypatch.setattr(conftest, "selected_profiles", lambda: (NEXTCLOUD,))
    monkeypatch.setattr(conftest, "preferred_host_group_index", lambda profile: 0)
    monkeypatch.setenv("FUDGE_E2E_MATRIX", "nextcloud")
    selected_item = _FakeItem(
        e2e_root / "live" / "test_matrix_e2e.py",
        "test_matrix_e2e.py::test_case[nextcloud]",
        {"live"},
    )
    conftest.pytest_collection_modifyitems(_FakeConfig(args=["e2e/live"]), [selected_item])

    unselected_item = _FakeItem(
        e2e_root / "live" / "test_matrix_e2e.py",
        "test_matrix_e2e.py::test_case[erpnext]",
        {"live"},
    )
    with pytest.raises(pytest.UsageError, match="missing required tests"):
        conftest.pytest_collection_modifyitems(_FakeConfig(args=["e2e/live"]), [unselected_item])
