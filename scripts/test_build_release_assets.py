#!/usr/bin/env python3
"""Self-tests for scripts/build_release_assets.py."""

from __future__ import annotations

import gzip
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_release_assets as assets

REPO_ROOT = Path(__file__).resolve().parent.parent


def _parse_version(text: str, name: str) -> str:
    match = re.search(rf'^\s*{name}\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise AssertionError(f"{name} not found")
    return match.group(1)


def _parse_map(text: str, name: str) -> dict[str, str]:
    match = re.search(
        rf"{name}\s*=\s*(?:map\[[^\]]+\][A-Za-z0-9_]*\s*)?\{{(.*?)\}}", text, re.DOTALL
    )
    if not match:
        raise AssertionError(f"{name} map not found")
    entries = dict(re.findall(r'"([^"]+)"\s*:\s*"([0-9a-f]{64})"', match.group(1)))
    if not entries:
        raise AssertionError(f"{name} map empty")
    return entries


class BuildReleaseAssetsTest(unittest.TestCase):
    def test_restic_pins_match_go_and_e2e_sources(self):
        go_source = (REPO_ROOT / "internal/provision/binary.go").read_text(encoding="utf-8")
        e2e_source = (REPO_ROOT / "e2e/harness/build.py").read_text(encoding="utf-8")

        self.assertEqual(assets.RESTIC_VERSION, _parse_version(go_source, "PinnedResticVersion"))
        self.assertEqual(assets.RESTIC_VERSION, _parse_version(e2e_source, "RESTIC_VERSION"))
        self.assertEqual(assets.RESTIC_BINARY_SHA256, _parse_map(go_source, "pinnedResticSHA256"))
        self.assertEqual(
            assets.RESTIC_BINARY_SHA256, _parse_map(e2e_source, "RESTIC_BINARY_SHA256")
        )
        self.assertEqual(
            assets.RESTIC_ARCHIVE_SHA256, _parse_map(e2e_source, "RESTIC_ARCHIVE_SHA256")
        )
        self.assertEqual(set(assets.RESTIC_ARCHIVE_SHA256), set(assets.ARCHES))
        self.assertEqual(set(assets.RESTIC_BINARY_SHA256), set(assets.ARCHES))

    def test_gzip_deterministic_is_stable_and_decompresses(self):
        payload = b"fudge-release-binary" * 1024
        first = assets.gzip_deterministic(payload)
        second = assets.gzip_deterministic(payload)
        self.assertEqual(first, second)
        self.assertEqual(gzip.decompress(first), payload)
        self.assertEqual(first[4:8], b"\x00\x00\x00\x00")
        self.assertEqual(first[3] & 0x08, 0)

    def test_gzip_output_differs_for_different_payloads(self):
        self.assertNotEqual(
            assets.gzip_deterministic(b"one"), assets.gzip_deterministic(b"two")
        )

    def test_format_ldflags(self):
        amd64 = "a" * 64
        arm64 = "b" * 64
        expected = (
            "-X github.com/fudgedr-project/fudgedr/internal/provision.pinnedFudgeSHA256AMD64="
            + amd64
            + " -X github.com/fudgedr-project/fudgedr/internal/provision.pinnedFudgeSHA256ARM64="
            + arm64
            + "\n"
        )
        self.assertEqual(assets.format_ldflags(amd64, arm64), expected)
        self.assertEqual(len(assets.format_ldflags(amd64, arm64).splitlines()), 1)

    def test_default_paths_resolve_against_repo_root(self):
        self.assertEqual(assets.REPO_ROOT, REPO_ROOT)
        self.assertEqual(
            assets.resolve_path(assets.DEFAULT_OUTPUT),
            REPO_ROOT / "internal/provision/assets",
        )
        self.assertEqual(
            assets.resolve_path(assets.DEFAULT_LDFLAGS_FILE),
            REPO_ROOT / "build/release-ldflags.txt",
        )
        self.assertEqual(
            assets.resolve_path(assets.DEFAULT_METADATA_FILE),
            REPO_ROOT / "build/release-assets.json",
        )

    def test_artifact_metadata_records_hashes_and_sizes(self):
        payload = b"fudge-binary"
        compressed = assets.gzip_deterministic(payload)
        entry = assets.artifact_metadata(payload, compressed, "fudge-linux-amd64.gz")
        self.assertEqual(entry["asset"], "fudge-linux-amd64.gz")
        self.assertEqual(entry["uncompressed_sha256"], assets.sha256_hex(payload))
        self.assertEqual(entry["uncompressed_size"], len(payload))
        self.assertEqual(entry["gzip_sha256"], assets.sha256_hex(compressed))
        self.assertEqual(entry["gzip_size"], len(compressed))
        self.assertNotIn("version", entry)

        restic_entry = assets.artifact_metadata(
            payload, compressed, "restic-linux-amd64.gz", {"version": assets.RESTIC_VERSION}
        )
        self.assertEqual(restic_entry["version"], assets.RESTIC_VERSION)

    def test_metadata_document_is_deterministic_and_sorted(self):
        fudge = {
            "amd64": {"asset": "fudge-linux-amd64.gz", "uncompressed_sha256": "a" * 64},
            "arm64": {"asset": "fudge-linux-arm64.gz", "uncompressed_sha256": "b" * 64},
        }
        restic = {
            "amd64": {
                "asset": "restic-linux-amd64.gz",
                "uncompressed_sha256": "c" * 64,
                "version": assets.RESTIC_VERSION,
            },
            "arm64": {
                "asset": "restic-linux-arm64.gz",
                "uncompressed_sha256": "d" * 64,
                "version": assets.RESTIC_VERSION,
            },
        }
        first = assets.metadata_document(fudge, restic)
        second = assets.metadata_document(fudge, restic)
        self.assertEqual(first, second)
        document = json.loads(first.decode("utf-8"))
        self.assertEqual(document["schema"], assets.METADATA_SCHEMA)
        self.assertEqual(set(document["fudge"]), set(assets.ARCHES))
        self.assertEqual(set(document["restic"]), set(assets.ARCHES))
        self.assertEqual(document["restic"]["amd64"]["version"], assets.RESTIC_VERSION)
        self.assertEqual(document["restic"]["arm64"]["version"], assets.RESTIC_VERSION)
        self.assertLess(first.index(b'"amd64"'), first.index(b'"arm64"'))


if __name__ == "__main__":
    unittest.main()
