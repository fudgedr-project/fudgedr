#!/usr/bin/env python3
"""Fail when high-confidence credentials appear in workspace files."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", "node_modules", ".lima", ".colima"}
MAX_BYTES = 2 * 1024 * 1024

PATTERNS = [
    ("tailscale api key", re.compile(r"tskey-[A-Za-z0-9-]{20,}")),
    ("healthchecks api key", re.compile(r"hcw_[A-Za-z0-9]{20,}")),
    ("session access secret", re.compile(r"(?im)^\s*access secret\s+([0-9a-f-]{16,})\s*$")),
    ("session read-only secret", re.compile(r"(?im)^\s*read only secret\s+([0-9a-f-]{16,})\s*$")),
    ("session healthchecks api key", re.compile(r"(?im)^\s*healthchecks api key\s+(\S{16,})\s*$")),
    ("session healthchecks ping key", re.compile(r"(?im)^\s*healthchecks ping key\s+(\S{16,})\s*$")),
    ("session tailscale api key", re.compile(r"(?im)^\s*tailscale api key\s+(\S{20,})\s*$")),
    ("AWS access key ID", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("private key PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----")),
    ("signing private key", re.compile(r'(?im)^\s*(?:export\s+)?FUDGE_SIGNING_PRIVATE_KEY\s*=\s*["\']?[A-Za-z0-9+/=]{40,}')),
    ("AWS secret access key", re.compile(r"(?im)^\s*(?:export\s+)?AWS_SECRET_ACCESS_KEY\s*=\s*[\"']?[A-Za-z0-9/+=]{32,}")),
    ("fudge S3 access key ID", re.compile(r"(?im)^\s*(?:export\s+)?FUDGE_S3_[A-Z0-9_]*ACCESS_KEY_ID\s*=\s*[\"']?(?![\"']?\s*(?:$|#))[A-Za-z0-9/+=_-]{16,}")),
    ("fudge S3 secret access key", re.compile(r"(?im)^\s*(?:export\s+)?FUDGE_S3_[A-Z0-9_]*SECRET_ACCESS_KEY\s*=\s*[\"']?[A-Za-z0-9/+=]{32,}")),
    ("restic password", re.compile(r"(?m)^\s*(?:export\s+)?RESTIC_PASSWORD(?:_[A-Z0-9_]+)?\s*=\s*[\"']?(?!e2e-)(?![\"']?\s*(?:$|#))[^\s\"'#]{16,}")),
    ("healthchecks api key assignment", re.compile(r"(?im)^\s*(?:export\s+)?HEALTHCHECKS_API_KEY\s*=\s*[\"']?(?!hcw_)(?![\"']?\s*(?:$|#))[^\s\"'#]{16,}")),
    ("healthchecks ping key assignment", re.compile(r"(?im)^\s*(?:export\s+)?HEALTHCHECKS_PING_KEY\s*=\s*[\"']?(?!hcw_)(?![\"']?\s*(?:$|#))[^\s\"'#]{16,}")),
    ("healthchecks ping URL", re.compile(r"(?im)^\s*(?:export\s+)?HEALTHCHECKS_PING_URL_[A-Z0-9_]+\s*=\s*[\"']?https?://[^\s\"'#]{16,}")),
    ("gateway JSON secret", re.compile(r'"(?:upstream_secret_key|admin_token|prod_secret_key|drill_secret_key|live_secret_key)"\s*:\s*"[A-Za-z0-9/+=_-]{16,}"')),
]


def scan(root: Path) -> list[str]:
    findings: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if not path.is_file():
                continue
            try:
                if path.stat().st_size > MAX_BYTES:
                    continue
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            for name, pattern in PATTERNS:
                for match in pattern.finditer(text):
                    line = text.count("\n", 0, match.start()) + 1
                    findings.append(f"{path}:{line}: {name}")
    return findings


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "..").resolve()
    findings = scan(root)
    if findings:
        print("potential live credentials found (values redacted):", file=sys.stderr)
        for finding in findings:
            print(f"  {finding}", file=sys.stderr)
        return 1
    print(f"secret scan passed: {root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
