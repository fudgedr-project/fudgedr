#!/usr/bin/env python3
"""Enforce TST-004 for Go tests: every discovered test and curated proof must pass, never skip or fail."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROOFS = ROOT / "required_proofs.json"
MODULE = "github.com/fudgedr-project/fudgedr"


def discover_tests() -> set[str]:
    output = subprocess.check_output(
        ["go", "test", "-list", "^Test", "-p", "1", "./..."],
        cwd=ROOT,
        text=True,
    )
    found: set[str] = set()
    pending: list[str] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        fields = line.split()
        if fields[0] in {"ok", "?"} and len(fields) >= 2:
            package = fields[1]
            if package.startswith(MODULE):
                for name in pending:
                    found.add(f"{package}::{name}")
            pending = []
            continue
        if line == "TestMain":
            continue
        if re.fullmatch(r"Test\w+", line):
            pending.append(line)
            continue
        raise ValueError(f"unexpected go test -list output line: {line}")
    if pending:
        raise ValueError("go test -list output ended without a package status line: " + ", ".join(pending))
    return found


def load_proofs(path: Path = PROOFS) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    proofs = data.get("proofs")
    if not isinstance(proofs, list) or not all(isinstance(item, str) for item in proofs):
        raise ValueError("required_proofs.json must contain a proofs list of package::Test strings")
    seen: set[str] = set()
    duplicates: list[str] = []
    for item in proofs:
        if item in seen and item not in duplicates:
            duplicates.append(item)
        seen.add(item)
    if duplicates:
        raise ValueError("required_proofs.json has duplicate entries: " + ", ".join(sorted(duplicates)))
    return seen


def parse_events(report_path: Path) -> tuple[set[str], set[str], set[str], set[str]]:
    passed: set[str] = set()
    skipped: set[str] = set()
    failed: set[str] = set()
    failed_packages: set[str] = set()
    with report_path.open(encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"malformed go test JSON at {report_path}:{lineno}: {exc}") from exc
            if not isinstance(event, dict):
                raise ValueError(f"malformed go test JSON at {report_path}:{lineno}: expected an object")
            package = event.get("Package", "")
            test = event.get("Test", "")
            action = event.get("Action", "")
            if not package.startswith(MODULE):
                continue
            if test:
                key = f"{package}::{test}"
                if action == "pass":
                    passed.add(key)
                elif action == "skip":
                    skipped.add(key)
                elif action == "fail":
                    failed.add(key)
            elif action == "fail":
                failed_packages.add(package)
    return passed, skipped, failed, failed_packages


def extract_failure_output(report_path: Path, failed: set[str], failed_packages: set[str]) -> list[str]:
    if not failed and not failed_packages:
        return []
    lines: list[str] = []
    with report_path.open(encoding="utf-8") as handle:
        for raw_line in handle:
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            event = json.loads(raw_line)
            if not isinstance(event, dict) or event.get("Action") != "output":
                continue
            package = event.get("Package", "")
            test = event.get("Test", "")
            key = f"{package}::{test}" if test else ""
            if (key and key in failed) or (not test and package in failed_packages):
                output = event.get("Output", "")
                if output:
                    lines.append(output.rstrip("\n"))
    return lines


def evaluate(
    discovered: set[str],
    proofs: set[str],
    passed: set[str],
    skipped: set[str],
    failed: set[str],
    failed_packages: set[str],
) -> list[str]:
    problems: list[str] = []
    stale_proofs = sorted(proofs - discovered)
    if stale_proofs:
        problems.append("required proof entries without a test function: " + ", ".join(stale_proofs))
    not_passed = sorted(discovered - passed)
    if not_passed:
        problems.append("discovered Go tests did not pass: " + ", ".join(not_passed))
    missing_proofs = sorted(proofs - passed)
    if missing_proofs:
        problems.append("required proofs did not pass: " + ", ".join(missing_proofs))
    if skipped:
        problems.append("skipped Go tests are not allowed: " + ", ".join(sorted(skipped)))
    if failed:
        problems.append("failed Go tests: " + ", ".join(sorted(failed)))
    if failed_packages:
        problems.append("failed Go packages: " + ", ".join(sorted(failed_packages)))
    return problems


def main() -> int:
    args = sys.argv[1:]
    if "--update" in args:
        print(
            "Go test discovery is dynamic; required_proofs.json is curated and not generated. "
            "Update e2e/required_tests.json with the e2e manifest command instead.",
            file=sys.stderr,
        )
        return 2
    report_path = Path(args[0]) if args else ROOT / "go-test.json"
    if not report_path.is_absolute():
        report_path = Path.cwd() / report_path
    try:
        proofs = load_proofs()
        passed, skipped, failed, failed_packages = parse_events(report_path)
        discovered = discover_tests()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Go required-test enforcement failed: {exc}", file=sys.stderr)
        return 1
    problems = evaluate(discovered, proofs, passed, skipped, failed, failed_packages)
    if problems:
        failure_lines = extract_failure_output(report_path, failed, failed_packages)
        if failure_lines:
            print("Go test failure output:\n" + "\n".join(failure_lines[-200:]), file=sys.stderr)
        print("Go required-test enforcement failed:\n" + "\n".join(problems), file=sys.stderr)
        return 1
    print(f"Go required-test enforcement passed: {len(discovered)} discovered tests, {len(proofs)} required proofs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
