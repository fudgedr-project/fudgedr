"""Parity check for duplicated fudge_http.py helper across IaC fixtures."""

from __future__ import annotations

from pathlib import Path


def test_fudge_http_parity_across_iac():
    iac_root = Path(__file__).resolve().parent / "iac"
    common = iac_root / "common" / "fudge_http.py"
    assert common.is_file()
    common_bytes = common.read_bytes()
    app_copies = sorted(iac_root.glob("*/fudge_http.py"))
    assert {path.parent.name for path in app_copies} >= {"common", "nextcloud", "erpnext", "memos"}
    for copy in app_copies:
        assert copy.read_bytes() == common_bytes, f"{copy} drifted from {common}"
