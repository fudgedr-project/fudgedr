#!/usr/bin/env python3
"""Self-tests for scripts/build_release.py."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_release as release

REPO_ROOT = Path(__file__).resolve().parent.parent


FUDGE_PAYLOADS = {"amd64": b"fudge-amd64-binary", "arm64": b"fudge-arm64-binary"}
RESTIC_PAYLOADS = {"amd64": b"restic-amd64-binary", "arm64": b"restic-arm64-binary"}


def _write_fake_repo(root: Path, version: str = "0.1.0") -> dict[str, str]:
    (root / "internal/buildinfo").mkdir(parents=True, exist_ok=True)
    (root / "internal/provision").mkdir(parents=True, exist_ok=True)
    (root / "LICENSE").write_bytes(b"Apache License\nVersion 2.0, January 2004\n")
    (root / "THIRD_PARTY_NOTICES.md").write_bytes(
        b"# Notices\nrestic is licensed under the BSD 2-Clause License.\n"
    )
    (root / "internal/buildinfo/version.go").write_text(
        f'package buildinfo\n\nconst Version = "{version}"\n', encoding="utf-8"
    )
    restic_pins = {
        arch: release.sha256_hex(payload) for arch, payload in RESTIC_PAYLOADS.items()
    }
    (root / "internal/provision/binary.go").write_text(
        "package provision\n\n"
        "const (\n"
        '\tPinnedResticVersion = "0.20.0"\n'
        ")\n\n"
        "var pinnedResticSHA256 = map[string]string{\n"
        f'\t"amd64": "{restic_pins["amd64"]}",\n'
        f'\t"arm64": "{restic_pins["arm64"]}",\n'
        "}\n",
        encoding="utf-8",
    )
    return restic_pins


def _write_fake_assets(root: Path, restic_pins: dict[str, str]) -> dict[str, Path]:
    assets_dir = root / "internal/provision/assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    fudge = FUDGE_PAYLOADS
    restic = RESTIC_PAYLOADS
    metadata: dict[str, object] = {
        "schema": release.ASSET_METADATA_SCHEMA,
        "fudge": {},
        "restic": {},
    }
    for arch, payload in fudge.items():
        compressed = release.gzip_deterministic(payload)
        (assets_dir / f"fudge-linux-{arch}.gz").write_bytes(compressed)
        metadata["fudge"][arch] = release_artifact_entry(
            payload, compressed, f"fudge-linux-{arch}.gz"
        )
    for arch, payload in restic.items():
        compressed = release.gzip_deterministic(payload)
        (assets_dir / f"restic-linux-{arch}.gz").write_bytes(compressed)
        entry = release_artifact_entry(payload, compressed, f"restic-linux-{arch}.gz")
        entry["version"] = "0.20.0"
        metadata["restic"][arch] = entry
    ldflags_file = root / "build/release-ldflags.txt"
    ldflags_file.parent.mkdir(parents=True, exist_ok=True)
    ldflags_file.write_text(
        f"-X github.com/fudgedr-project/fudgedr/internal/provision.pinnedFudgeSHA256AMD64="
        f"{release.sha256_hex(fudge['amd64'])} "
        f"-X github.com/fudgedr-project/fudgedr/internal/provision.pinnedFudgeSHA256ARM64="
        f"{release.sha256_hex(fudge['arm64'])}\n",
        encoding="utf-8",
    )
    metadata_file = root / "build/release-assets.json"
    metadata_file.write_text(json.dumps(metadata), encoding="utf-8")
    return {
        "assets_dir": assets_dir,
        "ldflags_file": ldflags_file,
        "metadata_file": metadata_file,
        "restic_pins": restic_pins,
    }


def release_artifact_entry(payload: bytes, compressed: bytes, asset: str) -> dict[str, object]:
    return {
        "asset": asset,
        "gzip_sha256": release.sha256_hex(compressed),
        "gzip_size": len(compressed),
        "uncompressed_sha256": release.sha256_hex(payload),
        "uncompressed_size": len(payload),
    }


def _fake_go_modules() -> tuple[str, list[tuple[str, str]]]:
    return (
        "github.com/fudgedr-project/fudgedr",
        [
            ("github.com/BurntSushi/toml", "v1.6.0"),
            ("github.com/aws/aws-sdk-go-v2", "v1.41.7"),
        ],
    )


def _artifact_hashes(version: str = "0.1.0") -> dict[str, str]:
    return {
        release.artifact_name(version, goos, goarch): f"{index}" * 64
        for index, (goos, goarch) in enumerate(release.TARGETS, start=1)
    }


class BuildReleaseTest(unittest.TestCase):
    def test_tarball_is_deterministic_with_expected_entries_and_modes(self):
        binary = b"fake-fudgectl-binary"
        license_bytes = b"license text"
        notices_bytes = b"notices text"
        first = release.build_tarball_bytes(binary, license_bytes, notices_bytes)
        second = release.build_tarball_bytes(binary, license_bytes, notices_bytes)
        self.assertEqual(first, second)
        self.assertEqual(first[4:8], b"\x00\x00\x00\x00")
        self.assertEqual(first[3] & 0x08, 0)
        with tarfile.open(fileobj=io.BytesIO(first), mode="r:gz") as archive:
            members = archive.getmembers()
            self.assertEqual(
                [member.name for member in members],
                ["LICENSE", "THIRD_PARTY_NOTICES.md", "fudgectl"],
            )
            expected_modes = {"LICENSE": 0o644, "THIRD_PARTY_NOTICES.md": 0o644, "fudgectl": 0o755}
            for member in members:
                self.assertTrue(member.isfile())
                self.assertEqual(member.mode, expected_modes[member.name])
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)
                self.assertEqual(member.uname, "")
                self.assertEqual(member.gname, "")
                self.assertEqual(member.mtime, 0)
            extracted = archive.extractfile("fudgectl")
            assert extracted is not None
            self.assertEqual(extracted.read(), binary)

    def test_verify_tarball_rejects_bad_entries_and_modes(self):
        license_bytes = b"license text"
        notices_bytes = b"notices text"
        good = release.build_tarball_bytes(b"binary", license_bytes, notices_bytes)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "good.tar.gz"
            path.write_bytes(good)
            self.assertEqual(release.verify_tarball(path, license_bytes, notices_bytes), b"binary")
            bad = Path(tmp) / "bad.tar.gz"
            bad.write_bytes(
                release.gzip_deterministic(
                    release.build_tar_bytes(
                        [
                            ("LICENSE", license_bytes, 0o644),
                            ("THIRD_PARTY_NOTICES.md", notices_bytes, 0o644),
                            ("fudgectl", b"binary", 0o644),
                        ]
                    )
                )
            )
            with self.assertRaises(release.ReleaseError):
                release.verify_tarball(bad, license_bytes, notices_bytes)

    def test_checksum_format_is_sorted_and_parseable(self):
        checksums = {"b.tar.gz": "b" * 64, "a.tar.gz": "a" * 64}
        text = release.format_checksums(checksums)
        self.assertEqual(text, f"{'a' * 64}  a.tar.gz\n{'b' * 64}  b.tar.gz\n")
        self.assertEqual(release.parse_checksums(text), checksums)
        with self.assertRaises(release.ReleaseError):
            release.parse_checksums("not a checksum line\n")
        with self.assertRaises(release.ReleaseError):
            release.parse_checksums(f"{'a' * 64}  same\n{'b' * 64}  same\n")
        with self.assertRaises(release.ReleaseError):
            release.parse_checksums("")

    def test_version_mismatch_and_invalid_versions_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_fake_repo(root, "0.1.0")
            release.validate_version("0.1.0", root)
            with self.assertRaises(release.ReleaseError):
                release.validate_version("0.2.0", root)
            with self.assertRaises(release.ReleaseError):
                release.validate_version("v0.1.0", root)
            with self.assertRaises(release.ReleaseError):
                release.validate_version("0.1", root)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(release.main(["build", "--version", "9.9.9"]), 1)
        self.assertIn("does not match", stderr.getvalue())

    def test_validate_assets_accepts_matching_and_rejects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            restic_pins = _write_fake_repo(root)
            paths = _write_fake_assets(root, restic_pins)
            metadata = release.validate_assets(
                paths["assets_dir"],
                paths["metadata_file"],
                paths["ldflags_file"],
                root,
            )
            self.assertEqual(metadata["restic"]["amd64"]["version"], "0.20.0")

            (paths["assets_dir"] / "fudge-linux-amd64.gz").unlink()
            with self.assertRaises(release.ReleaseError):
                release.validate_assets(
                    paths["assets_dir"], paths["metadata_file"], paths["ldflags_file"], root
                )

    def test_validate_assets_rejects_pin_and_metadata_mismatches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            restic_pins = _write_fake_repo(root)
            paths = _write_fake_assets(root, restic_pins)

            original_ldflags = paths["ldflags_file"].read_text(encoding="utf-8")
            paths["ldflags_file"].write_text(
                original_ldflags.replace(original_ldflags.split("=")[1][:64], "0" * 64),
                encoding="utf-8",
            )
            with self.assertRaises(release.ReleaseError):
                release.validate_assets(
                    paths["assets_dir"], paths["metadata_file"], paths["ldflags_file"], root
                )
            paths["ldflags_file"].write_text(original_ldflags, encoding="utf-8")

            original_metadata = json.loads(paths["metadata_file"].read_text(encoding="utf-8"))
            tampered = json.loads(json.dumps(original_metadata))
            tampered["fudge"]["amd64"]["gzip_sha256"] = "0" * 64
            paths["metadata_file"].write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(release.ReleaseError):
                release.validate_assets(
                    paths["assets_dir"], paths["metadata_file"], paths["ldflags_file"], root
                )

            tampered = json.loads(json.dumps(original_metadata))
            tampered["restic"]["arm64"]["version"] = "9.9.9"
            paths["metadata_file"].write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(release.ReleaseError):
                release.validate_assets(
                    paths["assets_dir"], paths["metadata_file"], paths["ldflags_file"], root
                )

    def test_sbom_includes_go_modules_artifacts_and_embedded_payloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            restic_pins = _write_fake_repo(root)
            paths = _write_fake_assets(root, restic_pins)
            metadata = release.validate_assets(
                paths["assets_dir"], paths["metadata_file"], paths["ldflags_file"], root
            )
            artifact_hashes = _artifact_hashes()
            go_modules = _fake_go_modules()
            sbom = release.build_sbom("0.1.0", artifact_hashes, go_modules, metadata)
            release.validate_sbom(sbom, "0.1.0", artifact_hashes, go_modules, root)
            components = {component["bom-ref"]: component for component in sbom["components"]}
            self.assertEqual(components["go-module:github.com/fudgedr-project/fudgedr"]["version"], "0.1.0")
            self.assertEqual(components["go-module:github.com/BurntSushi/toml"]["version"], "v1.6.0")
            for name, digest in artifact_hashes.items():
                component = components[f"artifact:{name}"]
                self.assertEqual(component["hashes"][0]["content"], digest)
                properties = release.component_properties(component)
                self.assertIn(properties["fudgedr:os"], {"darwin", "linux"})
                self.assertIn(properties["fudgedr:arch"], {"amd64", "arm64"})
            for arch in release.ARCHES:
                fudge = components[f"embedded:fudge:linux:{arch}"]
                self.assertEqual(fudge["version"], "0.1.0")
                self.assertEqual(fudge["licenses"][0]["license"]["id"], "Apache-2.0")
                fudge_properties = release.component_properties(fudge)
                self.assertEqual(fudge_properties["fudgedr:os"], "linux")
                self.assertEqual(fudge_properties["fudgedr:arch"], arch)
                self.assertEqual(len(fudge_properties["fudgedr:uncompressed_sha256"]), 64)
                self.assertEqual(len(fudge_properties["fudgedr:gzip_sha256"]), 64)
                restic = components[f"embedded:restic:linux:{arch}"]
                self.assertEqual(restic["version"], "0.20.0")
                self.assertEqual(restic["licenses"][0]["license"]["id"], "BSD-2-Clause")
                restic_properties = release.component_properties(restic)
                self.assertEqual(len(restic_properties["fudgedr:uncompressed_sha256"]), 64)
                self.assertEqual(len(restic_properties["fudgedr:gzip_sha256"]), 64)

    def test_sbom_validation_rejects_missing_or_tampered_components(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            restic_pins = _write_fake_repo(root)
            paths = _write_fake_assets(root, restic_pins)
            metadata = release.validate_assets(
                paths["assets_dir"], paths["metadata_file"], paths["ldflags_file"], root
            )
            artifact_hashes = _artifact_hashes()
            go_modules = _fake_go_modules()
            sbom = release.build_sbom("0.1.0", artifact_hashes, go_modules, metadata)

            missing_embedded = json.loads(json.dumps(sbom))
            missing_embedded["components"] = [
                component
                for component in missing_embedded["components"]
                if component["bom-ref"] != "embedded:restic:linux:arm64"
            ]
            with self.assertRaises(release.ReleaseError):
                release.validate_sbom(missing_embedded, "0.1.0", artifact_hashes, go_modules, root)

            tampered_artifact = json.loads(json.dumps(sbom))
            for component in tampered_artifact["components"]:
                if component["bom-ref"].startswith("artifact:"):
                    component["hashes"][0]["content"] = "0" * 64
                    break
            with self.assertRaises(release.ReleaseError):
                release.validate_sbom(tampered_artifact, "0.1.0", artifact_hashes, go_modules, root)

            missing_version = json.loads(json.dumps(metadata))
            del missing_version["restic"]["amd64"]["version"]
            with self.assertRaises(release.ReleaseError):
                release.build_sbom("0.1.0", artifact_hashes, go_modules, missing_version)

            missing_hash = json.loads(json.dumps(metadata))
            del missing_hash["fudge"]["arm64"]["gzip_sha256"]
            with self.assertRaises(release.ReleaseError):
                release.build_sbom("0.1.0", artifact_hashes, go_modules, missing_hash)

    def test_validate_release_docs_requires_license_and_restic_notice(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_bytes(b"Apache License\nVersion 2.0, January 2004\n")
            (root / "THIRD_PARTY_NOTICES.md").write_bytes(
                b"restic is licensed under the BSD 2-Clause License.\n"
            )
            release.validate_release_docs(root)
            (root / "THIRD_PARTY_NOTICES.md").write_bytes(b"unrelated notice\n")
            with self.assertRaises(release.ReleaseError):
                release.validate_release_docs(root)
            (root / "THIRD_PARTY_NOTICES.md").unlink()
            with self.assertRaises(release.ReleaseError):
                release.validate_release_docs(root)
            (root / "LICENSE").write_bytes(b"\n")
            (root / "THIRD_PARTY_NOTICES.md").write_bytes(
                b"restic is licensed under the BSD 2-Clause License.\n"
            )
            with self.assertRaises(release.ReleaseError):
                release.validate_release_docs(root)

    def test_verify_release_rejects_tampered_checksum_missing_asset_and_extra_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            _write_fake_repo(root, "0.1.0")
            output = Path(tmp) / "release"
            output.mkdir()
            names = [release.artifact_name("0.1.0", goos, goarch) for goos, goarch in release.TARGETS]
            for name in names:
                (output / name).write_bytes(b"placeholder")
            checksums = {name: "0" * 64 for name in names}
            (output / "checksums.txt").write_text(
                release.format_checksums(checksums), encoding="utf-8"
            )
            (output / "sbom.cdx.json").write_text("{}", encoding="utf-8")

            with self.assertRaises(release.ReleaseError):
                release.verify_release("0.1.0", output, root, check_host_version=False)

            (output / names[0]).unlink()
            with self.assertRaises(release.ReleaseError):
                release.verify_release("0.1.0", output, root, check_host_version=False)

            (output / names[0]).write_bytes(b"placeholder")
            (output / "extra.txt").write_bytes(b"extra")
            with self.assertRaises(release.ReleaseError):
                release.verify_release("0.1.0", output, root, check_host_version=False)

    def test_parse_go_version_m(self):
        output = (
            "/tmp/fudgectl: go1.26.0\n"
            "\tpath\tgithub.com/fudgedr-project/fudgedr/cmd/fudgectl\n"
            "\tmod\tgithub.com/fudgedr-project/fudgedr\t(devel)\t\n"
            "\tdep\tgithub.com/aws/aws-sdk-go-v2\tv1.41.7\th1:abc\n"
            "\tdep\tgithub.com/BurntSushi/toml\tv1.6.0\th1:def\n"
            "\tbuild\t-tags=release\n"
            "\tbuild\t-trimpath=true\n"
            "\tbuild\tCGO_ENABLED=0\n"
            "\tbuild\tGOOS=linux\n"
            "\tbuild\tGOARCH=amd64\n"
        )
        main_module, deps = release.parse_go_version_m(output)
        self.assertEqual(main_module, "github.com/fudgedr-project/fudgedr")
        self.assertEqual(
            deps,
            [
                ("github.com/BurntSushi/toml", "v1.6.0"),
                ("github.com/aws/aws-sdk-go-v2", "v1.41.7"),
            ],
        )
        info = release.parse_go_build_info(output)
        self.assertEqual(info["package"], "github.com/fudgedr-project/fudgedr/cmd/fudgectl")
        self.assertEqual(info["settings"]["GOOS"], "linux")
        self.assertEqual(info["settings"]["GOARCH"], "amd64")
        self.assertEqual(info["settings"]["-tags"], "release")
        with self.assertRaises(release.ReleaseError):
            release.parse_go_version_m("/tmp/fudgectl: go1.26.0\n")

    def test_merge_go_modules_unions_dependencies_and_rejects_conflicts(self):
        first = {
            "module": "github.com/fudgedr-project/fudgedr",
            "deps": [("github.com/a/one", "v1.0.0"), ("github.com/b/two", "v2.0.0")],
        }
        second = {
            "module": "github.com/fudgedr-project/fudgedr",
            "deps": [("github.com/b/two", "v2.0.0"), ("github.com/c/three", "v3.0.0")],
        }
        module, deps = release.merge_go_modules([first, second])
        self.assertEqual(module, "github.com/fudgedr-project/fudgedr")
        self.assertEqual(
            deps,
            [
                ("github.com/a/one", "v1.0.0"),
                ("github.com/b/two", "v2.0.0"),
                ("github.com/c/three", "v3.0.0"),
            ],
        )
        with self.assertRaises(release.ReleaseError):
            release.merge_go_modules(
                [first, {"module": first["module"], "deps": [("github.com/a/one", "v9.9.9")]}]
            )
        with self.assertRaises(release.ReleaseError):
            release.merge_go_modules([first, {"module": "github.com/other/module", "deps": []}])

    def test_verify_smoke_results_requires_matching_digests(self):
        version = release.read_source_version(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "release"
            smoke = root / "smoke"
            output.mkdir()
            smoke.mkdir()
            names = {
                (goos, goarch): release.artifact_name(version, goos, goarch)
                for goos, goarch in release.TARGETS
            }
            checksums = {}
            for (goos, goarch), name in names.items():
                payload = f"{goos}-{goarch}".encode("utf-8")
                (output / name).write_bytes(payload)
                digest = release.sha256_hex(payload)
                checksums[name] = digest
                (smoke / f"smoke-{goos}-{goarch}.json").write_text(
                    json.dumps(
                        {
                            "goos": goos,
                            "goarch": goarch,
                            "archive": name,
                            "sha256": digest,
                        }
                    ),
                    encoding="utf-8",
                )
            (output / "checksums.txt").write_text(
                release.format_checksums(checksums), encoding="utf-8"
            )
            release.verify_smoke_results(version, output, smoke)

            tampered = json.loads((smoke / "smoke-linux-amd64.json").read_text(encoding="utf-8"))
            tampered["sha256"] = "0" * 64
            (smoke / "smoke-linux-amd64.json").write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(release.ReleaseError):
                release.verify_smoke_results(version, output, smoke)

            (smoke / "smoke-linux-amd64.json").unlink()
            with self.assertRaises(release.ReleaseError):
                release.verify_smoke_results(version, output, smoke)


if __name__ == "__main__":
    unittest.main()
