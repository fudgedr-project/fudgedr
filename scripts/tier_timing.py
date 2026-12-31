#!/usr/bin/env python3
"""Run one verification tier, write its go test -json report, and enforce a budget."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path


def print_failed_tests(report_path: Path) -> None:
    failed: set[tuple[str, str]] = set()
    try:
        with report_path.open(encoding="utf-8") as report:
            for line in report:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if event.get("Action") == "fail" and event.get("Test"):
                    failed.add((event.get("Package", ""), event["Test"]))
    except OSError:
        return
    if not failed:
        return
    print(f"Failed tests ({len(failed)}):", file=sys.stderr)
    for package, test in sorted(failed):
        print(f"  {package}::{test}", file=sys.stderr)
    try:
        with report_path.open(encoding="utf-8") as report:
            for line in report:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if (
                    event.get("Action") == "output"
                    and (event.get("Package", ""), event.get("Test", "")) in failed
                ):
                    sys.stderr.write(event.get("Output", ""))
    except OSError:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, help="path to write go test -json output")
    parser.add_argument("--label", default="tier", help="human-readable tier label")
    parser.add_argument("--budget-ms", type=int, default=0, help="optional elapsed-time budget")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("missing command after --")
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic_ns()
    with report_path.open("w", encoding="utf-8") as report:
        result = subprocess.run(command, stdout=report)
    elapsed_ms = (time.monotonic_ns() - started) // 1_000_000
    budget = f" (budget {args.budget_ms}ms)" if args.budget_ms else ""
    print(f"{args.label} elapsed: {elapsed_ms}ms{budget}", flush=True)
    if result.returncode != 0:
        print_failed_tests(report_path)
        return result.returncode
    if args.budget_ms and elapsed_ms > args.budget_ms:
        print(f"{args.label} exceeded budget: {elapsed_ms}ms > {args.budget_ms}ms", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
