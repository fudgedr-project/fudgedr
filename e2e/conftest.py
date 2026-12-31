"""Pytest setup, capability checks, and no-skip enforcement for e2e tiers."""

from __future__ import annotations

import os
import shutil
import sys
import time
from pathlib import Path

import pytest

E2E_ROOT = Path(__file__).resolve().parent
if str(E2E_ROOT) not in sys.path:
    sys.path.insert(0, str(E2E_ROOT))

import harness.build as build_mod  # noqa: E402
import harness.suite as suite_mod  # noqa: E402
from harness.matrix import MATRIX, selected_profiles  # noqa: E402
from harness.required_tests import (  # noqa: E402
    TIERS,
    evaluate_outcomes,
    evaluate_required,
    expected_nodeids,
    load_manifest,
    normalize_nodeid,
    selected_tiers,
)
from harness.session import (  # noqa: E402
    host_groups,
    load_session,
    preferred_host_group_index,
    require_live_host_isolation,
)


def missing_capabilities() -> list[str]:
    missing = []
    for binary in ("go", "ssh", "ssh-keyscan", "curl", "openssl", "tailscale"):
        if shutil.which(binary) is None:
            missing.append(binary)
    try:
        load_session()
    except Exception as error:
        missing.append(f"SESSION credentials ({error})")
    uc_problem = build_mod.uc_preflight_error()
    if uc_problem:
        missing.append(f"uc artifact ({uc_problem})")
    return missing


def _missing_capabilities() -> list[str]:
    return missing_capabilities()


def is_live_or_outer_path(path: Path, e2e_root: Path = E2E_ROOT) -> bool:
    try:
        rel = Path(path).resolve().relative_to(Path(e2e_root).resolve())
    except ValueError:
        return False
    return bool(rel.parts and rel.parts[0] in ("live", "outer"))


def is_live_or_outer_item(item) -> bool:
    keywords = getattr(item, "keywords", {}) or {}
    if "live" in keywords or "outer" in keywords:
        return True
    path = getattr(item, "path", None)
    if path is not None and is_live_or_outer_path(Path(path), E2E_ROOT):
        return True
    fspath = getattr(item, "fspath", None)
    if fspath is not None and is_live_or_outer_path(Path(fspath), E2E_ROOT):
        return True
    return False


def validate_outer_preflight_if_needed(config, items) -> None:
    if getattr(config, "_fudge_outer_preflight_pending", False) and any(
        "outer_live" in getattr(item, "keywords", {}) for item in items
    ):
        validate_tier_preflight(config, {"outer"})


def validate_tier_preflight(config, tiers: set[str]) -> None:
    if "live" not in tiers and "outer" not in tiers:
        return
    missing = missing_capabilities()
    if missing:
        raise pytest.UsageError("e2e tier missing capabilities: " + ", ".join(missing))
    try:
        if "live" in tiers:
            require_live_host_isolation()
        else:
            host_groups()
    except Exception as error:
        raise pytest.UsageError(f"e2e host inventory invalid: {error}") from error


def _split_csv_option(values) -> list[str]:
    entries: list[str] = []
    for value in values or []:
        entries.extend(part.strip() for part in str(value).split(",") if part.strip())
    return entries


def _apply_live_cli_options(config) -> None:
    profiles = _split_csv_option(config.getoption("live_profiles") or [])
    if profiles:
        os.environ["FUDGE_E2E_MATRIX"] = ",".join(profiles)
        try:
            selected_profiles()
        except ValueError as error:
            raise pytest.UsageError(str(error)) from error
    phases = _split_csv_option(config.getoption("live_phases") or [])
    if phases:
        try:
            suite_mod.parse_phase_names(phases, source="--phase")
        except suite_mod.HarnessError as error:
            raise pytest.UsageError(str(error)) from error


def pytest_addoption(parser) -> None:
    parser.addoption(
        "--profile",
        dest="live_profiles",
        action="append",
        default=[],
        metavar="PROFILES",
        help=(
            "comma-separated Tier 3 live matrix profiles (nextcloud, erpnext, memos); "
            "overrides FUDGE_E2E_MATRIX."
        ),
    )
    parser.addoption(
        "--phase",
        dest="live_phases",
        action="append",
        default=[],
        metavar="PHASES",
        help=(
            "comma-separated Tier 3 live phases to run with prerequisites (setup or one of "
            + ", ".join(suite_mod.phase_names())
            + ")."
        ),
    )
    parser.addoption(
        "--hosts",
        "--test-hosts",
        "--e2e-hosts",
        dest="e2e_hosts",
        action="append",
        default=[],
        metavar="HOSTS",
        help=(
            "comma/whitespace separated e2e test hosts (targets or key=target#hostname). "
            "Overrides FUDGE_E2E_HOSTS and explicit credentials-file test host entries. Tier 3 live "
            "runs require 4 distinct hosts per group: coordinator, peer, drill, and "
            "staging/live-target (TST-003/DRL-001). 2-3 host groups are only for non-live "
            "outer/unit fixtures (single-host or shared drill/staging roles). Larger "
            "inventories form multiple groups for parallel pytest-xdist runs."
        ),
    )
    parser.addoption(
        "--allow-focused",
        action="store_true",
        dest="allow_focused",
        default=False,
        help="Allow focused local runs by bypassing missing-required/outcome enforcement and allowing unmanifested tests (still rejects skipped/xfailed/xpassed; ignored when CI is set).",
    )


class _RequiredOutcomePlugin:
    def __init__(self, config) -> None:
        self.config = config

    def _nodeid(self, report) -> str:
        fspath = getattr(report, "fspath", None)
        if fspath is None:
            fspath = getattr(report, "path", None)
        if fspath is not None:
            try:
                path = Path(fspath)
                if not path.is_absolute():
                    root = getattr(self.config, "rootpath", None) or getattr(self.config, "rootdir", None)
                    if root is not None:
                        candidate = Path(str(root)) / path
                        if candidate.exists():
                            path = candidate
                return normalize_nodeid(path, report.nodeid, E2E_ROOT)
            except Exception:
                pass
        return report.nodeid

    def pytest_runtest_logreport(self, report) -> None:
        outcomes = getattr(self.config, "_fudge_outcomes", None)
        if outcomes is None:
            outcomes = {
                "passed": set(),
                "failed": {},
                "skipped": [],
                "xfailed": [],
                "xpassed": [],
            }
            self.config._fudge_outcomes = outcomes
        nodeid = self._nodeid(report)
        outcome = getattr(report, "outcome", "")
        when = getattr(report, "when", "")
        wasxfail = hasattr(report, "wasxfail")
        if when == "call":
            if outcome == "passed":
                if wasxfail:
                    outcomes["xpassed"].append(nodeid)
                else:
                    outcomes["passed"].add(nodeid)
            elif outcome == "failed":
                outcomes["failed"][nodeid] = str(getattr(report, "longrepr", ""))
            elif outcome == "skipped":
                if wasxfail:
                    outcomes["xfailed"].append(nodeid)
                else:
                    outcomes["skipped"].append(nodeid)
        elif when == "setup":
            if outcome == "failed":
                outcomes["failed"].setdefault(nodeid, str(getattr(report, "longrepr", "")))
            elif outcome == "skipped":
                if wasxfail:
                    outcomes["xfailed"].append(nodeid)
                else:
                    outcomes["skipped"].append(nodeid)
        elif when == "teardown":
            if outcome == "failed":
                outcomes["failed"].setdefault(nodeid, str(getattr(report, "longrepr", "")))


@pytest.hookimpl(tryfirst=True)
def pytest_cmdline_main(config) -> None:
    """Enable one xdist worker per usable host group before xdist parses -n."""
    if hasattr(config, "workerinput"):
        return None
    _apply_live_cli_options(config)
    hosts = config.getoption("e2e_hosts") or []
    if hosts:
        os.environ["FUDGE_E2E_HOSTS"] = ",".join(hosts)
    if getattr(config.option, "numprocesses", None) is not None:
        return None
    tiers = selected_tiers(list(config.args), Path(config.invocation_params.dir), E2E_ROOT)
    if "live" not in tiers:
        return None
    try:
        workers = min(len(host_groups()), len(selected_profiles()))
    except Exception:
        return None
    if workers > 1:
        config.option.numprocesses = workers
    return None


def _updating_manifest() -> bool:
    return os.environ.get("FUDGE_E2E_UPDATE_MANIFEST") == "1"


def auto_focused_args(args: list[str]) -> bool:
    """Return whether local pytest args select a focused subset (-k or file::test)."""
    if os.environ.get("CI"):
        return False
    for arg in args:
        if arg == "-k" or arg.startswith("-k"):
            return True
        if not arg.startswith("-") and "::" in arg:
            return True
    return False


def local_focused_invocation(config) -> bool:
    invocation = getattr(config, "invocation_params", None)
    args = getattr(invocation, "args", None)
    if args is None:
        args = getattr(config, "args", [])
    return auto_focused_args([str(arg) for arg in args])


def allow_focused_enabled(config) -> bool:
    if os.environ.get("CI"):
        return False
    return bool(config.getoption("allow_focused") or local_focused_invocation(config))


def pytest_sessionstart(session) -> None:
    if hasattr(session.config, "workerinput"):
        return
    session.config._fudge_command_started = time.monotonic()


def pytest_configure(config) -> None:
    _apply_live_cli_options(config)
    hosts = config.getoption("e2e_hosts") or []
    if hosts:
        os.environ["FUDGE_E2E_HOSTS"] = ",".join(hosts)
    tiers = selected_tiers(list(config.args), Path(config.invocation_params.dir), E2E_ROOT)
    config._fudge_selected_tiers = tiers
    config._fudge_allow_focused = allow_focused_enabled(config)
    is_worker = hasattr(config, "workerinput")
    if not is_worker and not _updating_manifest():
        collect_only = bool(getattr(config.option, "collectonly", False))
        if not collect_only:
            if "live" in tiers:
                validate_tier_preflight(config, {"live"})
            elif "outer" in tiers:
                config._fudge_outer_preflight_pending = True
        manifest = load_manifest()
        profile_names = [profile.name for profile in selected_profiles()]
        config._fudge_expected_required = expected_nodeids(manifest, tiers, profile_names)
        config.pluginmanager.register(_RequiredOutcomePlugin(config), "fudge-required-outcomes")


def _item_profile_name(item) -> str | None:
    nodeid = item.nodeid
    for profile in selected_profiles():
        if nodeid.endswith(f"[{profile.name}]"):
            return profile.name
    return None


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config, items) -> None:
    for item in items:
        group = 0
        if "live" in item.keywords:
            profile_name = _item_profile_name(item)
            profile = next((p for p in selected_profiles() if p.name == profile_name), None)
            if profile is not None:
                try:
                    group = preferred_host_group_index(profile)
                except Exception:
                    group = 0
        elif "outer" in item.keywords:
            group = 0
        else:
            continue
        item.add_marker(pytest.mark.xdist_group(name=f"e2e-hosts-{group}"))

    if _updating_manifest():
        return
    validate_outer_preflight_if_needed(config, items)
    tiers = selected_tiers(list(config.args), Path(config.invocation_params.dir), E2E_ROOT)
    manifest = load_manifest()
    profile_names = [profile.name for profile in selected_profiles()]
    expected = expected_nodeids(manifest, tiers, profile_names)
    collected = {normalize_nodeid(item.path, item.nodeid, E2E_ROOT) for item in items}
    problems: list[str] = []
    allow_focused = bool(getattr(config, "_fudge_allow_focused", False) or allow_focused_enabled(config))
    problems.extend(evaluate_required(
        expected,
        collected,
        allow_missing=allow_focused,
        allow_unmanifested=allow_focused and not os.environ.get("CI"),
    ))
    config._fudge_required_problems = problems
    if problems:
        raise pytest.UsageError("required test enforcement failed: " + "; ".join(problems))


@pytest.fixture(autouse=True)
def _isolate_unit_env(request, monkeypatch):
    if is_live_or_outer_item(request.node):
        return
    for name in list(os.environ):
        if name.startswith("FUDGE_E2E_"):
            monkeypatch.delenv(name, raising=False)


def _terminal_stat_nodeids(terminal, key: str) -> list[str]:
    entries = []
    for report in terminal.stats.get(key, []):
        nodeid = getattr(report, "nodeid", str(report))
        fspath = getattr(report, "fspath", None)
        if fspath is not None:
            try:
                nodeid = normalize_nodeid(Path(fspath), nodeid, E2E_ROOT)
            except Exception:
                pass
        entries.append(nodeid)
    return entries


def pytest_sessionfinish(session, exitstatus) -> None:
    if session.config.option.collectonly:
        return
    if hasattr(session.config, "workerinput"):
        return
    terminal = session.config.pluginmanager.get_plugin("terminalreporter")
    problems = list(getattr(session.config, "_fudge_required_problems", []))
    outcomes = getattr(session.config, "_fudge_outcomes", None) or {
        "passed": set(), "failed": {}, "skipped": [], "xfailed": [], "xpassed": [],
    }
    skipped = list(outcomes.get("skipped", []))
    xfailed = list(outcomes.get("xfailed", []))
    xpassed = list(outcomes.get("xpassed", []))
    if terminal is not None:
        skipped.extend(item for item in _terminal_stat_nodeids(terminal, "skipped") if item not in skipped)
        xfailed.extend(item for item in _terminal_stat_nodeids(terminal, "xfailed") if item not in xfailed)
        xpassed.extend(item for item in _terminal_stat_nodeids(terminal, "xpassed") if item not in xpassed)
    allow_focused = bool(getattr(session.config, "_fudge_allow_focused", False) or allow_focused_enabled(session.config))
    if allow_focused:
        problems.extend(evaluate_required((), (), skipped=skipped, xfailed=xfailed, xpassed=xpassed))
    else:
        required = set(getattr(session.config, "_fudge_expected_required", set()))
        problems.extend(evaluate_outcomes(
            required,
            outcomes.get("passed", set()),
            failed=outcomes.get("failed", {}),
            skipped=skipped,
            xfailed=xfailed,
            xpassed=xpassed,
        ))
    tiers = getattr(session.config, "_fudge_selected_tiers", None)
    if tiers is None:
        tiers = selected_tiers(
            list(getattr(session.config, "args", [])),
            Path(session.config.invocation_params.dir),
            E2E_ROOT,
        )
    elapsed = time.monotonic() - getattr(session.config, "_fudge_command_started", time.monotonic())
    budgets = []
    if "live" in tiers:
        budgets.append((
            "Tier 3 live command (all selected profiles)",
            suite_mod.LIVE_COMMAND_BUDGET_SECONDS,
        ))
    if "outer" in tiers:
        budgets.append((
            "Tier 3 outer command",
            suite_mod.OUTER_COMMAND_BUDGET_SECONDS,
        ))
    for label, budget in budgets:
        try:
            suite_mod.enforce_budget(label, elapsed, budget)
        except Exception as error:
            problems.append(str(error))
    if problems:
        if terminal is not None:
            terminal.write_sep("=", "required test enforcement failed")
            for problem in problems:
                terminal.write_line(problem)
        session.exitstatus = 1
