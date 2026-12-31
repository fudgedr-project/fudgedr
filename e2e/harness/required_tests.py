"""Required pytest node manifest enforcement for e2e tiers (TST-004)."""

from __future__ import annotations

import argparse
import glob
import json
import os
import subprocess
import sys
from pathlib import Path

E2E_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = E2E_ROOT / "required_tests.json"
TIERS = ("unit", "outer", "live")


def load_manifest(path: Path = MANIFEST_PATH) -> dict[str, list[str]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    manifest: dict[str, list[str]] = {}
    for tier in TIERS:
        entries = data.get(tier)
        if not isinstance(entries, list) or not all(isinstance(entry, str) for entry in entries):
            raise ValueError(f"required test manifest {path} has invalid tier {tier!r}")
        manifest[tier] = entries
    return manifest


def _classify_selected_path(
    path: Path,
    e2e_root: Path,
    unit_files: set[str],
    tiers: set[str],
    requested_unit: set[str],
) -> None:
    resolved = path.resolve()
    root = e2e_root.resolve()
    try:
        rel = resolved.relative_to(root)
    except ValueError:
        if resolved == root or root.is_relative_to(resolved):
            tiers.update(TIERS)
        return
    if not rel.parts:
        tiers.update(TIERS)
        return
    first = rel.parts[0]
    if first in ("live", "outer"):
        tiers.add(first)
        return
    if len(rel.parts) == 1 and rel.name in unit_files and path.is_file():
        requested_unit.add(rel.as_posix())


def selected_tiers(args: list[str], base_dir: Path, e2e_root: Path = E2E_ROOT) -> set[str]:
    """Return tiers selected by parsed pytest path args (root/dir/file/glob)."""
    if not args:
        return set(TIERS)
    e2e_root = Path(e2e_root)
    base_dir = Path(base_dir)
    unit_files = {item.name for item in e2e_root.glob("test_*.py")}
    tiers: set[str] = set()
    requested_unit: set[str] = set()
    for arg in args:
        raw = str(arg).split("::", 1)[0]
        if not raw or raw.startswith("-"):
            continue
        has_glob = any(char in raw for char in "*?[")
        candidates: list[Path] = []
        if has_glob:
            pattern_base = raw if Path(raw).is_absolute() else str(base_dir / raw)
            matches = sorted(glob.glob(pattern_base, recursive=True))
            if not matches:
                pattern_root = raw if Path(raw).is_absolute() else str(e2e_root / raw)
                matches = sorted(glob.glob(pattern_root, recursive=True))
            candidates = [Path(match) for match in matches]
        else:
            path = Path(raw)
            if not path.is_absolute():
                path = base_dir / path
            candidates = [path]
        for candidate in candidates:
            _classify_selected_path(candidate, e2e_root, unit_files, tiers, requested_unit)
    if requested_unit:
        tiers.add("unit")
    return tiers


def enforced_tiers(args: list[str], base_dir: Path, e2e_root: Path = E2E_ROOT) -> set[str]:
    return selected_tiers(args, base_dir, e2e_root)


def expected_nodeids(manifest: dict[str, list[str]], tiers: set[str], profile_names: list[str]) -> set[str]:
    expected: set[str] = set()
    for tier in sorted(tiers):
        for entry in manifest.get(tier, []):
            if tier == "live" and "[" not in entry:
                for name in profile_names:
                    expected.add(f"{entry}[{name}]")
            else:
                expected.add(entry)
    return expected


def normalize_nodeid(path: Path, nodeid: str, e2e_root: Path = E2E_ROOT) -> str:
    try:
        rel = Path(path).resolve().relative_to(Path(e2e_root).resolve()).as_posix()
    except ValueError:
        rel = Path(path).as_posix()
    tail = nodeid.split("::", 1)[1] if "::" in nodeid else nodeid
    return f"{rel}::{tail}"


def manifest_entry(nodeid: str, tier: str) -> str | None:
    """Normalize a collected pytest nodeid for the manifest, stripping live profile params."""
    line = nodeid.strip()
    if "::" not in line or not line.split("::", 1)[0].endswith(".py"):
        return None
    path, tail = line.split("::", 1)
    if path.startswith("e2e/"):
        path = path[len("e2e/"):]
    if tier == "live" and "[" in tail:
        tail = tail.split("[", 1)[0]
    return f"{path}::{tail}"


def collect_manifest(path: Path = MANIFEST_PATH) -> dict[str, list[str]]:
    root = E2E_ROOT.parent
    env = os.environ.copy()
    env["FUDGE_E2E_UPDATE_MANIFEST"] = "1"
    unit_files = [str(path.relative_to(root)) for path in sorted((root / "e2e").glob("test_*.py"))]
    selections = {
        "unit": unit_files,
        "outer": ["e2e/outer"],
        "live": ["e2e/live"],
    }
    manifest: dict[str, list[str]] = {}
    for tier, args in selections.items():
        completed = subprocess.run(
            [sys.executable, "-m", "pytest", "--collect-only", *args],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"collect {tier} tests failed (exit {completed.returncode}): "
                f"{completed.stdout[-2000:]}\n{completed.stderr[-2000:]}"
            )
        entries = {
            entry
            for line in completed.stdout.splitlines()
            if (entry := manifest_entry(line, tier)) is not None
        }
        if not entries:
            raise RuntimeError(f"no {tier} tests collected")
        manifest[tier] = sorted(entries)
    return manifest


def write_manifest(manifest: dict[str, list[str]], path: Path = MANIFEST_PATH) -> None:
    ordered = {tier: sorted(manifest[tier]) for tier in TIERS}
    Path(path).write_text(json.dumps(ordered, indent=2) + "\n", encoding="utf-8")


def compare_manifest(
    committed: dict[str, list[str]], collected: dict[str, list[str]]
) -> list[str]:
    """Return stale-manifest problems comparing committed entries to collected nodeids."""
    problems: list[str] = []
    for tier in TIERS:
        committed_set = set(committed.get(tier, []))
        collected_set = set(collected.get(tier, []))
        missing = sorted(committed_set - collected_set)
        extra = sorted(collected_set - committed_set)
        if missing:
            problems.append(f"{tier} manifest tests not collected: " + ", ".join(missing))
        if extra:
            problems.append(f"{tier} collected tests not in manifest: " + ", ".join(extra))
    return problems


def evaluate_required(
    required: set[str] | list[str],
    collected: set[str] | list[str],
    *,
    skipped: list[str] | set[str] = (),
    xfailed: list[str] | set[str] = (),
    xpassed: list[str] | set[str] = (),
    allow_missing: bool = False,
    allow_unmanifested: bool = False,
) -> list[str]:
    problems: list[str] = []
    if not allow_missing:
        missing = sorted(set(required) - set(collected))
        if missing:
            problems.append("missing required tests: " + ", ".join(missing))
    unmanifested = sorted(set(collected) - set(required))
    if unmanifested and not allow_unmanifested:
        problems.append("unmanifested tests are not allowed: " + ", ".join(unmanifested))
    if skipped:
        problems.append("skipped tests are not allowed: " + ", ".join(sorted(str(item) for item in skipped)))
    if xfailed:
        problems.append("xfailed tests are not allowed: " + ", ".join(sorted(str(item) for item in xfailed)))
    if xpassed:
        problems.append("xpassed tests are not allowed: " + ", ".join(sorted(str(item) for item in xpassed)))
    return problems


def evaluate_outcomes(
    required: set[str] | list[str],
    passed: set[str] | list[str],
    *,
    failed: dict[str, str] | list[str] | set[str] = (),
    skipped: list[str] | set[str] = (),
    xfailed: list[str] | set[str] = (),
    xpassed: list[str] | set[str] = (),
) -> list[str]:
    problems: list[str] = []
    missing = sorted(set(required) - set(passed))
    if missing:
        problems.append("required tests did not pass: " + ", ".join(missing))
    failed_ids = sorted(failed.keys() if isinstance(failed, dict) else (str(item) for item in failed))
    if failed_ids:
        problems.append("failed tests are not allowed: " + ", ".join(failed_ids))
    if skipped:
        problems.append("skipped tests are not allowed: " + ", ".join(sorted(str(item) for item in skipped)))
    if xfailed:
        problems.append("xfailed tests are not allowed: " + ", ".join(sorted(str(item) for item in xfailed)))
    if xpassed:
        problems.append("xpassed tests are not allowed: " + ", ".join(sorted(str(item) for item in xpassed)))
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage the required e2e test manifest")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--update", action="store_true", help="collect tests and rewrite required_tests.json")
    action.add_argument("--check", action="store_true", help="fail when required_tests.json is stale")
    parser.add_argument("--manifest", type=Path, default=MANIFEST_PATH)
    args = parser.parse_args(argv)
    if not args.update and not args.check:
        parser.print_help()
        return 2
    if args.check:
        collected = collect_manifest(args.manifest)
        committed = load_manifest(args.manifest)
        problems = compare_manifest(committed, collected)
        if problems:
            print(
                f"Required test manifest {args.manifest} is stale; run: "
                "PYTHONPATH=e2e uv run --frozen --project e2e python -m harness.required_tests --update",
                file=sys.stderr,
            )
            for problem in problems:
                print(f"  - {problem}", file=sys.stderr)
            return 1
        print(f"Required test manifest is up to date: {args.manifest}")
        return 0
    manifest = collect_manifest(args.manifest)
    write_manifest(manifest, args.manifest)
    print(f"Updated {args.manifest}: " + ", ".join(f"{tier}={len(manifest[tier])}" for tier in TIERS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
