#!/usr/bin/env python3
"""Initialize, validate, and repair FUDGE_E2E_CREDENTIALS_FILE (mode 0600).

Official workflow for injecting e2e secrets and test host inventory into coding
sessions without ever echoing secret values to stdout/stderr.
"""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
E2E_ROOT = REPO_ROOT / "e2e"
if str(E2E_ROOT) not in sys.path:
    sys.path.insert(0, str(E2E_ROOT))

from harness.session import (  # noqa: E402
    OPTIONAL_KEYS,
    REQUIRED_KEYS,
    group_host_inventory,
    host_entries_from_values,
    is_placeholder,
    live_host_group_problem,
    normalize_s3_endpoint,
    parse_credentials_text,
    parse_host_entry,
)

DEFAULT_CREDENTIALS_PATH = Path.home() / ".config" / "fudgedr" / "e2e.env"

PREFLIGHT_BINARIES = ("go", "ssh", "ssh-keyscan", "curl", "openssl", "tailscale")


def _inside_git_repo(path: Path) -> Path | None:
    resolved = path.resolve()
    for parent in (resolved.parent, *resolved.parent.parents):
        if (parent / ".git").exists():
            return parent
    return None


def _write_0600_atomic(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent == DEFAULT_CREDENTIALS_PATH.parent:
        try:
            path.parent.chmod(0o700)
        except OSError:
            pass
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        tmp_path.chmod(0o600)
        os.replace(tmp_path, path)
        path.chmod(0o600)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise




def render_credentials_file(values: dict[str, str], *, include_placeholders: bool = False) -> str:
    lines = [
        "# fudgedr Tier 3 e2e credentials and host inventory (mode 0600).",
        "# Keep this file OUTSIDE any git repository.",
        "# Use with: export FUDGE_E2E_CREDENTIALS_FILE=<path>",
        "",
        "# Required S3 upstream bucket credentials",
    ]
    placeholders = {
        "FUDGE_E2E_S3_ACCESS_KEY": "REPLACE_ME_S3_ACCESS_KEY",
        "FUDGE_E2E_S3_ACCESS_SECRET": "REPLACE_ME_S3_ACCESS_SECRET",
        "FUDGE_E2E_S3_ENDPOINT": "https://s3.example.invalid",
        "FUDGE_E2E_S3_BUCKET": "REPLACE_ME_E2E_BUCKET",
        "FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET": "REPLACE_ME_E2E_BUCKET",
        "FUDGE_E2E_EXPECTED_S3_ENDPOINT": "https://s3.example.invalid",
        "FUDGE_E2E_HEALTHCHECKS_API_KEY": "REPLACE_ME_HEALTHCHECKS_API_KEY",
        "FUDGE_E2E_HEALTHCHECKS_PING_KEY": "REPLACE_ME_HEALTHCHECKS_PING_KEY",
        "FUDGE_E2E_HOSTS": "h1=root@100.64.0.1#host1,h2=root@100.64.0.2#host2,h3=root@100.64.0.3#host3,h4=root@100.64.0.4#host4",
        "FUDGE_E2E_SSH_KEY": "/path/to/e2e_id_ed25519",
    }
    sections = [
        (None, ("FUDGE_E2E_S3_ACCESS_KEY", "FUDGE_E2E_S3_ACCESS_SECRET", "FUDGE_E2E_S3_ENDPOINT", "FUDGE_E2E_S3_BUCKET")),
        ("# Independent upstream scope guard (must match bucket & endpoint above)", ("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", "FUDGE_E2E_EXPECTED_S3_ENDPOINT")),
        ("# Required Healthchecks integration (always exercised during Tier 3 e2e)", ("FUDGE_E2E_HEALTHCHECKS_API_KEY", "FUDGE_E2E_HEALTHCHECKS_PING_KEY")),
        ("# Test host inventory (4 distinct hosts per group for Tier 3 live) & SSH key path", ("FUDGE_E2E_HOSTS", "FUDGE_E2E_SSH_KEY")),
        ("# Optional integrations", OPTIONAL_KEYS),
    ]
    emitted: set[str] = set()
    for header, keys in sections:
        if header:
            lines.append("")
            lines.append(header)
        for key in keys:
            emitted.add(key)
            val = values.get(key, "")
            if key in ("FUDGE_E2E_S3_ENDPOINT", "FUDGE_E2E_EXPECTED_S3_ENDPOINT") and val:
                val = normalize_s3_endpoint(val)
            if val:
                lines.append(f"{key}={val}")
            elif include_placeholders and key in placeholders:
                lines.append(f"{key}={placeholders[key]}")
            elif key in REQUIRED_KEYS:
                lines.append(f"# MISSING: {key}={placeholders[key]}")
            else:
                lines.append(f"# {key}=")

    extra_keys = sorted(k for k in values if k not in emitted and values[k])
    if extra_keys:
        lines.append("")
        lines.append("# Additional settings")
        for key in extra_keys:
            lines.append(f"{key}={values[key]}")

    return "\n".join(lines) + "\n"


def resolve_target_path(explicit: str | None) -> Path | None:
    if explicit:
        return Path(explicit).expanduser()
    env_path = os.environ.get("FUDGE_E2E_CREDENTIALS_FILE", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    return None


def cmd_init(args: argparse.Namespace) -> int:
    target = resolve_target_path(args.path) or DEFAULT_CREDENTIALS_PATH
    git_root = _inside_git_repo(target)
    if git_root is not None and not args.allow_in_repo:
        print(
            f"Refusing to create credentials file inside git repository ({git_root}): {target}\n"
            f"Use a path outside git (default: {DEFAULT_CREDENTIALS_PATH}).",
            file=sys.stderr,
        )
        return 1
    if target.exists() and not args.force:
        print(
            f"Credentials file already exists: {target}\n"
            f"Pass --force to overwrite, or run: python3 scripts/e2e_credentials.py fix --path {target}",
            file=sys.stderr,
        )
        return 1

    values: dict[str, str] = {}
    if args.from_session:
        session_path = Path(args.from_session).expanduser()
        try:
            text = session_path.read_text(encoding="utf-8")
        except OSError as error:
            print(f"Cannot read session file {session_path}: {error.strerror}", file=sys.stderr)
            return 1
        values.update(parse_credentials_text(text).values)
        if values.get("FUDGE_E2E_S3_BUCKET") and not values.get("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET"):
            values["FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET"] = values["FUDGE_E2E_S3_BUCKET"]
        if values.get("FUDGE_E2E_S3_ENDPOINT") and not values.get("FUDGE_E2E_EXPECTED_S3_ENDPOINT"):
            values["FUDGE_E2E_EXPECTED_S3_ENDPOINT"] = normalize_s3_endpoint(values["FUDGE_E2E_S3_ENDPOINT"])
    if args.ssh_key:
        values["FUDGE_E2E_SSH_KEY"] = str(Path(args.ssh_key).expanduser())

    content = render_credentials_file(values, include_placeholders=True)
    _write_0600_atomic(target, content)
    print(f"Initialized 0600 e2e credentials file: {target}")
    print(f"Next steps:\n  1. Edit {target} to fill any REPLACE_ME values\n  2. export FUDGE_E2E_CREDENTIALS_FILE={target}\n  3. make e2e-creds-check")
    return 0


def _check_hosts(effective: dict[str, str], tier: str) -> tuple[list[str], int, int]:
    problems: list[str] = []
    entries = host_entries_from_values(effective)
    if not entries:
        if tier == "live":
            problems.append(
                "missing FUDGE_E2E_HOSTS (need 4 distinct hosts per group for Tier 3 live)"
            )
        else:
            problems.append("missing FUDGE_E2E_HOSTS (need at least 2 distinct test hosts)")
        return problems, 0, 0
    try:
        hosts = tuple(parse_host_entry(entry, idx + 1) for idx, entry in enumerate(entries))
        groups = group_host_inventory(hosts)
    except RuntimeError as error:
        problems.append(f"invalid host inventory: {error}")
        return problems, len(entries), 0
    if tier == "live":
        for group in groups:
            issue = live_host_group_problem(group)
            if issue:
                problems.append(issue)
    return problems, len(hosts), len(groups)


def _check_ssh_key(effective: dict[str, str]) -> list[str]:
    problems: list[str] = []
    raw = effective.get("FUDGE_E2E_SSH_KEY", "").strip()
    if not raw or is_placeholder(raw):
        return ["missing or placeholder FUDGE_E2E_SSH_KEY (set path to 0600 private key or inline PEM)"]
    if "-----BEGIN" in raw or "\n" in raw:
        return []
    key_path = Path(raw).expanduser()
    if not key_path.exists():
        problems.append(f"FUDGE_E2E_SSH_KEY path does not exist: {key_path}")
        return problems
    if not key_path.is_file():
        problems.append(f"FUDGE_E2E_SSH_KEY is not a regular file: {key_path}")
        return problems
    mode = stat.S_IMODE(key_path.stat().st_mode)
    if mode & 0o077:
        problems.append(f"FUDGE_E2E_SSH_KEY {key_path} has mode {mode:04o}; run: chmod 600 {key_path}")
    return problems


def cmd_check(args: argparse.Namespace) -> int:
    target = resolve_target_path(args.path)
    problems: list[str] = []
    file_values: dict[str, str] = {}

    if target is not None:
        if not target.exists():
            problems.append(
                f"credentials file does not exist: {target} (run: make e2e-creds-init)"
            )
        elif not target.is_file():
            problems.append(f"credentials file is not a regular file: {target}")
        else:
            git_root = _inside_git_repo(target)
            if git_root is not None and not args.allow_in_repo:
                problems.append(
                    f"credentials file {target} is inside git repo {git_root}; move it outside git (e.g. {DEFAULT_CREDENTIALS_PATH})"
                )
            mode = stat.S_IMODE(target.stat().st_mode)
            if mode != 0o600:
                problems.append(
                    f"credentials file {target} has mode {mode:04o}; require 0600 (run: make e2e-creds-fix)"
                )
            try:
                text = target.read_text(encoding="utf-8")
            except OSError as error:
                problems.append(f"credentials file {target} is not readable: {error.strerror}")
            else:
                parsed = parse_credentials_text(text)
                file_values = parsed.values
                if parsed.duplicates:
                    problems.append(
                        f"duplicate keys in {target}: {', '.join(sorted(parsed.duplicates))} (run: make e2e-creds-fix)"
                    )
                if parsed.legacy_lines:
                    problems.append(
                        f"legacy SESSION.md syntax in {target} ({len(parsed.legacy_lines)} lines; run: make e2e-creds-fix)"
                    )
                for bad in parsed.bad_lines:
                    problems.append(f"syntax error in {target}: {bad}")
    elif args.tier != "unit":
        has_any_env = any(os.environ.get(key, "").strip() for key in REQUIRED_KEYS)
        if not has_any_env:
            problems.append(
                "FUDGE_E2E_CREDENTIALS_FILE is not set and no FUDGE_E2E_* env vars are exported "
                f"(run: make e2e-creds-init, edit {DEFAULT_CREDENTIALS_PATH}, then export FUDGE_E2E_CREDENTIALS_FILE={DEFAULT_CREDENTIALS_PATH})"
            )

    effective: dict[str, str] = dict(file_values)
    for key, val in os.environ.items():
        if key.startswith("FUDGE_E2E_") and val.strip():
            effective[key] = val.strip()

    host_count = 0
    group_count = 0
    if args.tier != "unit":
        required_scope_keys = (
            "FUDGE_E2E_S3_ACCESS_KEY",
            "FUDGE_E2E_S3_ACCESS_SECRET",
            "FUDGE_E2E_S3_ENDPOINT",
            "FUDGE_E2E_S3_BUCKET",
            "FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET",
            "FUDGE_E2E_EXPECTED_S3_ENDPOINT",
        )
        required_keys = required_scope_keys + (
            ("FUDGE_E2E_HEALTHCHECKS_API_KEY", "FUDGE_E2E_HEALTHCHECKS_PING_KEY")
            if args.tier == "live"
            else ()
        )
        for key in required_keys:
            val = effective.get(key, "")
            if not val or is_placeholder(val):
                problems.append(f"missing or placeholder {key}")

        bucket = effective.get("FUDGE_E2E_S3_BUCKET", "").strip()
        expected_bucket = effective.get("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", "").strip()
        if bucket and expected_bucket and not is_placeholder(bucket) and not is_placeholder(expected_bucket):
            if bucket != expected_bucket:
                problems.append("FUDGE_E2E_S3_BUCKET does not match FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET")

        endpoint = normalize_s3_endpoint(effective.get("FUDGE_E2E_S3_ENDPOINT", ""))
        expected_endpoint = normalize_s3_endpoint(effective.get("FUDGE_E2E_EXPECTED_S3_ENDPOINT", ""))
        if endpoint and expected_endpoint and not is_placeholder(endpoint) and not is_placeholder(expected_endpoint):
            if endpoint != expected_endpoint:
                problems.append("FUDGE_E2E_S3_ENDPOINT does not match FUDGE_E2E_EXPECTED_S3_ENDPOINT")

        if args.tier == "live":
            problems.extend(_check_ssh_key(effective))
        host_problems, host_count, group_count = _check_hosts(effective, args.tier)
        problems.extend(host_problems)

    if args.preflight:
        missing_bins = [binary for binary in PREFLIGHT_BINARIES if shutil.which(binary) is None]
        if missing_bins:
            problems.append("missing required operator binaries: " + ", ".join(missing_bins))
        try:
            import harness.build as build_mod

            uc_problem = build_mod.uc_preflight_error()
            if uc_problem:
                problems.append(f"uc artifact preflight failed: {uc_problem}")
        except Exception as error:
            problems.append(f"uc artifact check failed: {error}")

    if problems:
        print("E2E credentials/preflight check FAILED (secret values redacted):", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1

    source = str(target) if target is not None else "process environment"
    print(
        f"E2E credentials check passed ({source}): tier={args.tier}, "
        f"hosts={host_count}, groups={group_count}"
        + (", preflight=ok" if args.preflight else "")
    )
    return 0


def cmd_fix(args: argparse.Namespace) -> int:
    target = resolve_target_path(args.path)
    if target is None:
        print(
            f"FUDGE_E2E_CREDENTIALS_FILE is not set and --path was not given.\n"
            f"Run: python3 scripts/e2e_credentials.py fix --path {DEFAULT_CREDENTIALS_PATH}",
            file=sys.stderr,
        )
        return 1
    if not target.exists():
        print(
            f"Credentials file does not exist: {target}\n"
            f"Run: python3 scripts/e2e_credentials.py init --path {target}",
            file=sys.stderr,
        )
        return 1
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as error:
        print(f"Cannot read credentials file {target}: {error.strerror}", file=sys.stderr)
        return 1

    parsed = parse_credentials_text(text)
    if parsed.bad_lines:
        print(f"Cannot auto-fix unparseable lines in {target}:", file=sys.stderr)
        for bad in parsed.bad_lines:
            print(f"  - {bad}", file=sys.stderr)
        return 1
    values = parsed.values
    duplicates = parsed.duplicates
    legacy_lines = parsed.legacy_lines

    if args.sync_expected_scope:
        if values.get("FUDGE_E2E_S3_BUCKET") and not is_placeholder(values["FUDGE_E2E_S3_BUCKET"]):
            values["FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET"] = values["FUDGE_E2E_S3_BUCKET"]
        if values.get("FUDGE_E2E_S3_ENDPOINT") and not is_placeholder(values["FUDGE_E2E_S3_ENDPOINT"]):
            values["FUDGE_E2E_EXPECTED_S3_ENDPOINT"] = normalize_s3_endpoint(values["FUDGE_E2E_S3_ENDPOINT"])

    rendered = render_credentials_file(values, include_placeholders=False)
    _write_0600_atomic(target, rendered)
    notes: list[str] = ["mode=0600"]
    if legacy_lines:
        notes.append(f"normalized {len(legacy_lines)} legacy line(s)")
    if duplicates:
        notes.append(f"deduplicated {len(duplicates)} key(s)")
    if args.sync_expected_scope:
        notes.append("synced expected upstream scope")
    print(f"Repaired {target} ({', '.join(notes)})")

    check_args = argparse.Namespace(
        path=str(target),
        tier=args.tier,
        preflight=False,
        allow_in_repo=args.allow_in_repo,
    )
    return cmd_check(check_args)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Manage FUDGE_E2E_CREDENTIALS_FILE (mode 0600) for Tier 3 e2e runs."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create a 0600 credentials file template (or migrate from SESSION.md)")
    p_init.add_argument("--path", help=f"Target credentials file path (default: $FUDGE_E2E_CREDENTIALS_FILE or {DEFAULT_CREDENTIALS_PATH})")
    p_init.add_argument("--from-session", help="Optional legacy SESSION.md file to migrate into KEY=VALUE format")
    p_init.add_argument("--ssh-key", help="Optional path to SSH private key to prefill FUDGE_E2E_SSH_KEY")
    p_init.add_argument("--force", action="store_true", help="Overwrite an existing credentials file")
    p_init.add_argument("--allow-in-repo", action="store_true", help=argparse.SUPPRESS)
    p_init.set_defaults(func=cmd_init)

    p_check = sub.add_parser("check", help="Validate credentials file, permissions, scope, hosts, and optional preflight")
    p_check.add_argument("--path", help="Credentials file path (default: $FUDGE_E2E_CREDENTIALS_FILE)")
    p_check.add_argument("--tier", choices=("live", "outer", "unit"), default="live", help="Target e2e tier (default: live)")
    p_check.add_argument("--preflight", action="store_true", help="Also verify operator binaries and pinned uc artifact")
    p_check.add_argument("--allow-in-repo", action="store_true", help=argparse.SUPPRESS)
    p_check.set_defaults(func=cmd_check)

    p_fix = sub.add_parser("fix", help="Repair permissions (0600), normalize legacy lines, and deduplicate keys")
    p_fix.add_argument("--path", help="Credentials file path (default: $FUDGE_E2E_CREDENTIALS_FILE)")
    p_fix.add_argument("--tier", choices=("live", "outer", "unit"), default="live", help="Target e2e tier for post-fix check")
    p_fix.add_argument("--sync-expected-scope", action="store_true", help="Set FUDGE_E2E_EXPECTED_* from FUDGE_E2E_S3_BUCKET/ENDPOINT")
    p_fix.add_argument("--allow-in-repo", action="store_true", help=argparse.SUPPRESS)
    p_fix.set_defaults(func=cmd_fix)

    parsed = parser.parse_args(argv)
    return parsed.func(parsed)


if __name__ == "__main__":
    raise SystemExit(main())
