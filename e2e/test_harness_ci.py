"""Structural tests for CI workflow pins, budgets, and script coverage."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_CACHE = "/tmp/fudge-contract-cache"


def assert_pinned_actions(workflow, name):
    for job in (workflow.get("jobs") or {}).values():
        for step in job.get("steps") or []:
            uses = step.get("uses")
            if not uses:
                continue
            assert "@latest" not in uses, f"{name} action uses @latest: {uses}"
            action, _, ref = uses.partition("@")
            assert action and len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), (
                f"{name} action not pinned: {uses}"
            )


def _split_shell_commands(script: str) -> list[list[str]]:
    commands: list[list[str]] = []

    def parse_segment(segment: str) -> None:
        segment = segment.strip()
        if not segment or segment in {"fi", "done", "else", "then", "do"}:
            return
        for inner in re.findall(r"\$\(([^()]*)\)", segment):
            parse_segment(inner)
        try:
            tokens = shlex.split(segment)
        except ValueError:
            tokens = segment.split()
        if tokens:
            commands.append(tokens)

    pending = ""
    for raw_line in str(script or "").splitlines():
        line = raw_line.rstrip()
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        line = pending + line
        pending = ""
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        stripped = re.sub(r"^(?:if|elif|then|else|do|while|until|!)\s+", "", stripped)
        for segment in re.split(r"(?:&&|\|\||;|\|)", stripped):
            parse_segment(segment)
    if pending.strip():
        parse_segment(pending)
    return commands


def _strip_env_prefix(tokens: list[str]) -> tuple[dict[str, str], list[str]]:
    env: dict[str, str] = {}
    index = 0
    while index < len(tokens):
        match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", tokens[index])
        if not match:
            break
        env[match.group(1)] = match.group(2)
        index += 1
    return env, tokens[index:]


def _steps(workflow, job_name: str) -> list[dict]:
    return list((workflow["jobs"][job_name].get("steps") or []))


def _step_commands(step: dict) -> list[tuple[dict[str, str], list[str]]]:
    result = []
    for tokens in _split_shell_commands(step.get("run", "")):
        env, argv = _strip_env_prefix(tokens)
        if argv:
            result.append((env, argv))
    return result


def _go_test(argv: list[str]) -> dict | None:
    if len(argv) < 2 or argv[0] != "go" or argv[1] != "test":
        return None
    flags: dict[str, list[object]] = {}
    packages: list[str] = []
    index = 2
    while index < len(argv):
        token = argv[index]
        if token.startswith("-"):
            if "=" in token:
                key, value = token.split("=", 1)
                flags.setdefault(key, []).append(value)
            elif token in {"-run", "-count", "-timeout", "-tags", "-p"} and index + 1 < len(argv):
                flags.setdefault(token, []).append(argv[index + 1])
                index += 1
            else:
                flags.setdefault(token, []).append(True)
        else:
            packages.append(token)
        index += 1
    return {"flags": flags, "packages": packages}


def _has_flag(invocation: dict, flag: str, value: object | None = None) -> bool:
    values = invocation["flags"].get(flag)
    if not values:
        return False
    if value is None:
        return True
    return value in values


def _tier_timing(argv: list[str]) -> tuple[int, list[str]] | None:
    if len(argv) < 4 or argv[0] not in {"python", "python3"} or argv[1] != "scripts/tier_timing.py":
        return None
    rest = argv[2:]
    if "--" not in rest:
        return None
    separator = rest.index("--")
    options = rest[:separator]
    budget = None
    index = 0
    while index < len(options):
        if options[index] == "--budget-ms" and index + 1 < len(options):
            budget = int(options[index + 1])
            index += 2
        else:
            index += 1
    if budget is None:
        return None
    return budget, rest[separator + 1:]


def _job_commands(workflow, job_name: str) -> list[list[str]]:
    commands: list[list[str]] = []
    for step in _steps(workflow, job_name):
        commands.extend(argv for _, argv in _step_commands(step))
    return commands


def _effective_env(workflow, job_name: str, step: dict, command_env: dict[str, str]) -> dict:
    env: dict = {}
    env.update(workflow["jobs"][job_name].get("env") or {})
    env.update(step.get("env") or {})
    env.update(command_env)
    return env


def _has_go_version(workflow, job_name: str) -> bool:
    return any(
        str((step.get("with") or {}).get("go-version", "")) == "1.26.0"
        for step in _steps(workflow, job_name)
    )


def _uses_steps(workflow, prefix: str) -> list[tuple[str, dict]]:
    matches = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        for step in job.get("steps") or []:
            if str(step.get("uses", "")).startswith(prefix):
                matches.append((job_name, step))
    return matches


def _pytest_targets(argv: list[str]) -> list[str] | None:
    if "pytest" not in argv:
        return None
    if argv[0] not in {"uv", "pytest"}:
        return None
    return [token for token in argv[argv.index("pytest") + 1:] if not token.startswith("-")]


def test_ci_workflows_pin_tools_time_monotonically_and_cover_script_tests():
    ci = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    live = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "live.yml").read_text(encoding="utf-8")
    )

    assert_pinned_actions(ci, "ci")
    assert_pinned_actions(live, "live")
    try:
        assert_pinned_actions(
            {
                "jobs": {
                    "first": {"steps": [{"uses": "actions/checkout@" + "a" * 40}]},
                    "last": {"steps": [{"uses": "actions/checkout@v4"}]},
                }
            },
            "synthetic",
        )
    except AssertionError:
        pass
    else:
        raise AssertionError("assert_pinned_actions did not reject unpinned action in last job")

    jobs = ci["jobs"]
    assert {"tier1", "tier2", "race", "lint-and-traceability", "verify-go-reports", "e2e-unit"} <= set(jobs)
    assert not jobs["lint-and-traceability"].get("needs")
    assert jobs["verify-go-reports"]["needs"] == ["tier1", "tier2"]

    for job_name in ("tier1", "tier2", "race", "lint-and-traceability", "verify-go-reports"):
        assert _has_go_version(ci, job_name), f"ci job {job_name} does not configure go-version 1.26.0"
    assert _has_go_version(live, "live"), "live job does not configure go-version 1.26.0"

    for workflow, name in ((ci, "ci"), (live, "live")):
        uv_steps = [step for _, step in _uses_steps(workflow, "astral-sh/setup-uv@")]
        assert uv_steps, f"{name} does not configure setup-uv"
        for step in uv_steps:
            assert (step.get("with") or {}).get("enable-cache") is True, (
                f"{name} setup-uv must enable cache"
            )

    # Tier 1/2 timing budgets and pre-warm compile steps.
    for job_name, budget, expected_packages in (
        ("tier1", 35000, ["./internal/...", "./cmd/..."]),
        ("tier2", 30000, ["./contract"]),
    ):
        steps = _steps(ci, job_name)
        timing_index = None
        for index, step in enumerate(steps):
            for _, argv in _step_commands(step):
                timing = _tier_timing(argv)
                if timing is None:
                    continue
                timing_budget, go_argv = timing
                assert timing_budget == budget, f"{job_name} budget is {timing_budget}, expected {budget}"
                invocation = _go_test(go_argv)
                assert invocation is not None, f"{job_name} tier_timing does not run go test: {go_argv}"
                assert invocation["packages"] == expected_packages, (
                    f"{job_name} tier_timing packages {invocation['packages']} != {expected_packages}"
                )
                assert _has_flag(invocation, "-json"), f"{job_name} tier_timing must use go test -json"
                timing_index = index
        assert timing_index is not None, f"{job_name} does not run scripts/tier_timing.py"

        prewarm_found = False
        for index, step in enumerate(steps[:timing_index]):
            for env, argv in _step_commands(step):
                invocation = _go_test(argv)
                if invocation is None:
                    continue
                is_prewarm = _has_flag(invocation, "-run", "^$")
                if job_name == "tier1":
                    is_prewarm = is_prewarm and set(expected_packages) <= set(invocation["packages"])
                else:
                    is_prewarm = (
                        is_prewarm
                        and "./contract" in invocation["packages"]
                        and (
                            env.get("FUDGE_CONTRACT_BUILD_ONLY") == "1"
                            or _effective_env(ci, job_name, step, env).get("FUDGE_CONTRACT_BUILD_ONLY") == "1"
                        )
                    )
                if is_prewarm:
                    prewarm_found = True
        assert prewarm_found, f"{job_name} must pre-warm compile before tier_timing"

    # Race job: -race prebuild of contract binaries before the race test invocation.
    race_steps = _steps(ci, "race")
    race_prebuild_index = None
    race_test_index = None
    for index, step in enumerate(race_steps):
        for _, argv in _step_commands(step):
            invocation = _go_test(argv)
            if invocation is None or not _has_flag(invocation, "-race"):
                continue
            if _has_flag(invocation, "-run", "^$") and "./contract" in invocation["packages"]:
                race_prebuild_index = index
            elif {"./internal/...", "./cmd/...", "./contract"} <= set(invocation["packages"]):
                race_test_index = index
    assert race_prebuild_index is not None, "race job must prebuild contract binaries with -race"
    assert race_test_index is not None, "race job must run go test -race across internal/cmd/contract"
    assert race_prebuild_index < race_test_index, "race prebuild must precede race tests"

    # Contract binary cache: path, env, and hashFiles key inputs.
    for job_name in ("tier2", "race"):
        cache_steps = [
            step for step in _steps(ci, job_name)
            if str(step.get("uses", "")).startswith("actions/cache@")
        ]
        assert cache_steps, f"{job_name} does not configure actions/cache"
        assert cache_steps[0]["with"]["path"] == CONTRACT_CACHE
    tier2_cache = next(
        step for step in _steps(ci, "tier2")
        if str(step.get("uses", "")).startswith("actions/cache@")
    )
    race_cache = next(
        step for step in _steps(ci, "race")
        if str(step.get("uses", "")).startswith("actions/cache@")
    )
    tier2_key = str(tier2_cache["with"]["key"])
    race_key = str(race_cache["with"]["key"])
    assert "hashFiles(" in tier2_key, "tier2 cache key must include hashFiles inputs"
    hash_inputs = tier2_key[tier2_key.index("hashFiles("):]
    assert "-race" in race_key, "race cache key must include -race"
    assert race_key.endswith(hash_inputs), "race cache key must keep the same hashFiles inputs"

    for job_name in ("tier2", "race"):
        for step in _steps(ci, job_name):
            for command_env, argv in _step_commands(step):
                if _go_test(argv) is None:
                    continue
                env = _effective_env(ci, job_name, step, command_env)
                assert env.get("FUDGE_CONTRACT_CACHE_DIR") == CONTRACT_CACHE, (
                    f"{job_name} go test step must set FUDGE_CONTRACT_CACHE_DIR={CONTRACT_CACHE}"
                )
    for step in _steps(ci, "tier1"):
        for command_env, argv in _step_commands(step):
            if _go_test(argv) is None:
                continue
            env = _effective_env(ci, "tier1", step, command_env)
            if "FUDGE_CONTRACT_CACHE_DIR" in env:
                assert env["FUDGE_CONTRACT_CACHE_DIR"] == CONTRACT_CACHE

    # Verify Go test reports without --allow-new.
    verify_commands = _job_commands(ci, "verify-go-reports")
    assert any(
        argv[:3] == ["python3", "scripts/check_go_tests.py", "go-test.json"]
        for argv in verify_commands
    ), "verify-go-reports must run scripts/check_go_tests.py go-test.json"
    assert not any("--allow-new" in argv for argv in verify_commands)

    # Lint and traceability steps.
    lint_steps = _steps(ci, "lint-and-traceability")
    lint_commands = _job_commands(ci, "lint-and-traceability")
    for module in (
        "scripts/test_check_go_tests.py",
        "scripts/test_check_secrets.py",
        "scripts/test_e2e_credentials.py",
    ):
        assert any(
            argv[:3] == ["python3", "-m", "unittest"] and module in argv[3:]
            for argv in lint_commands
        ), f"lint-and-traceability missing unittest {module}"
    assert any(argv and argv[0] == "gofmt" and "-l" in argv for argv in lint_commands)
    assert any(argv[:3] == ["go", "vet", "./..."] for argv in lint_commands)
    assert any(
        argv[:3] == ["go", "tool", "gocognit"]
        and "-test=false" in argv
        and "-over" in argv
        and argv[argv.index("-over") + 1] == "20"
        for argv in lint_commands
    )
    assert any(argv[:3] == ["go", "build", "./..."] for argv in lint_commands)
    assert any(argv[:3] == ["python3", "scripts/check_secrets.py", "."] for argv in lint_commands)
    assert any(argv[:2] == ["python3", "spec/test_check_traceability.py"] for argv in lint_commands)
    assert any(
        argv[:2] == ["python3", "spec/check_traceability.py"] and "--write" not in argv
        for argv in lint_commands
    )
    assert any(
        argv[:2] == ["python3", "spec/check_traceability.py"] and "--write" in argv
        for argv in lint_commands
    )
    assert any(
        argv[:3] == ["python3", "-m", "unittest"]
        and "scripts/test_check_doc_drift.py" in argv[3:]
        for argv in lint_commands
    ), "lint-and-traceability missing doc drift checker self-tests"
    drift_steps = [
        step for step in lint_steps
        if any(
            argv[:2] == ["python3", "scripts/check_doc_drift.py"]
            for _, argv in _step_commands(step)
        )
    ]
    assert drift_steps, "lint-and-traceability must run scripts/check_doc_drift.py"
    assert any(
        _effective_env(ci, "lint-and-traceability", step, {}).get("FUDGE_SPEC_DIR") == "spec"
        for step in drift_steps
    ), "lint-and-traceability doc drift step must set FUDGE_SPEC_DIR=spec"
    assert any(
        "FUDGE_SPEC_REF" in _effective_env(ci, "lint-and-traceability", step, {})
        for step in lint_steps
    )

    manifest_check_found = False
    for step in lint_steps:
        for command_env, argv in _step_commands(step):
            env = _effective_env(ci, "lint-and-traceability", step, command_env)
            if (
                argv[:2] == ["uv", "run"]
                and "--frozen" in argv
                and "--project" in argv
                and argv[argv.index("--project") + 1] == "e2e"
                and "harness.required_tests" in argv
                and "--check" in argv
                and env.get("PYTHONPATH") == "e2e"
            ):
                manifest_check_found = True
    assert manifest_check_found, (
        "lint-and-traceability must check manifest freshness with "
        "PYTHONPATH=e2e uv run --frozen --project e2e python -m harness.required_tests --check"
    )

    assert _uses_steps(ci, "actions/upload-artifact@")
    assert _uses_steps(ci, "actions/download-artifact@")

    unit_commands = _job_commands(ci, "e2e-unit")
    assert any(
        argv[:2] == ["uv", "run"]
        and "--frozen" in argv
        and "--project" in argv
        and argv[argv.index("--project") + 1] == "e2e"
        and "pytest" in argv
        and "e2e/test_*.py" in argv
        and "-q" in argv
        for argv in unit_commands
    ), "e2e-unit must run uv run --frozen --project e2e pytest e2e/test_*.py -q"

    # Live workflow: credentials materialization, budgets, scope envs, cleanup, and separate tiers.
    live_steps = _steps(live, "live")
    live_commands = _job_commands(live, "live")
    materialize = [
        step for step in live_steps
        if (step.get("env") or {}).get("FUDGE_E2E_SSH_KEY_SECRET") == "${{ secrets.FUDGE_E2E_SSH_KEY }}"
    ]
    assert materialize, "live workflow must materialize the FUDGE_E2E_SSH_KEY secret"
    materialize_run = str(materialize[0].get("run", ""))
    assert "FUDGE_E2E_SSH_KEY secret is required" in materialize_run
    assert "fudge-e2e-ssh-key" in materialize_run
    assert any(
        step.get("if") == "always()"
        and any(
            argv[:2] == ["rm", "-f"] and any("fudge-e2e-ssh-key" in arg for arg in argv[2:])
            for _, argv in _step_commands(step)
        )
        for step in live_steps
    ), "live workflow must remove the materialized SSH key on always()"
    assert any(
        step.get("if") == "always()"
        and str(step.get("uses", "")).startswith("actions/upload-artifact@")
        for step in live_steps
    ), "live workflow must upload failure reports on always()"

    pytest_commands = [argv for argv in live_commands if _pytest_targets(argv) is not None]
    live_targets = [targets for targets in (_pytest_targets(argv) for argv in pytest_commands)]
    assert any("e2e/live" in targets and "e2e/outer" not in targets for targets in live_targets), (
        "live workflow must run e2e/live in a dedicated pytest invocation"
    )
    assert any("e2e/outer" in targets and "e2e/live" not in targets for targets in live_targets), (
        "live workflow must run e2e/outer in a dedicated pytest invocation"
    )
    assert not any("e2e/live" in targets and "e2e/outer" in targets for targets in live_targets), (
        "live and outer tiers must not be combined in one pytest invocation"
    )

    env_occurrences = {"FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET": 0, "FUDGE_E2E_EXPECTED_S3_ENDPOINT": 0}
    budget_envs: dict[str, str] = {}
    for step in live_steps:
        for key, value in (step.get("env") or {}).items():
            if key in env_occurrences:
                env_occurrences[key] += 1
            if key.startswith("FUDGE_E2E_") and key.endswith("_BUDGET_SECONDS"):
                budget_envs[key] = str(value)
    for env_name, count in env_occurrences.items():
        assert count == 2, f"live workflow must pass {env_name} to both live and outer steps (got {count})"
    for budget_key in (
        "FUDGE_E2E_LIVE_PROFILE_BUDGET_SECONDS",
        "FUDGE_E2E_LIVE_COMMAND_BUDGET_SECONDS",
        "FUDGE_E2E_OUTER_BUDGET_SECONDS",
    ):
        assert budget_key in budget_envs, f"live workflow missing budget env {budget_key}"
        assert int(budget_envs[budget_key]) > 0, f"{budget_key} must be a positive integer"
