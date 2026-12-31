#!/usr/bin/env python3
"""Build and verify fudgectl release artifacts, checksums, and CycloneDX SBOM.

The release pipeline generates embedded host assets once, builds four
release-tagged operator binaries, packages deterministic tarballs containing
LICENSE and THIRD_PARTY_NOTICES.md, writes checksums.txt and sbom.cdx.json, and
re-verifies the complete output before upload and after download. See ADR-0034,
ADR-0035, and PROV-010.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_DIR = "build/release"
DEFAULT_ASSETS_DIR = "internal/provision/assets"
DEFAULT_LDFLAGS_FILE = "build/release-ldflags.txt"
DEFAULT_ASSETS_METADATA_FILE = "build/release-assets.json"

TARGETS = (
    ("darwin", "amd64"),
    ("darwin", "arm64"),
    ("linux", "amd64"),
    ("linux", "arm64"),
)
ARCHES = ("amd64", "arm64")
PROJECT_LICENSE = "Apache-2.0"
RESTIC_LICENSE = "BSD-2-Clause"
SBOM_SPEC_VERSION = "1.5"
ASSET_METADATA_SCHEMA = "fudge/release-assets/v1"
ARCHIVE_ENTRIES = ("LICENSE", "THIRD_PARTY_NOTICES.md", "fudgectl")
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RELEASE_ARTIFACT_RE = re.compile(
    r"^fudgectl_[0-9]+\.[0-9]+\.[0-9]+_(?:darwin|linux)_(?:amd64|arm64)\.tar\.gz$"
)
FUDGE_PIN_RES = {
    "amd64": re.compile(r"pinnedFudgeSHA256AMD64=([0-9a-f]{64})"),
    "arm64": re.compile(r"pinnedFudgeSHA256ARM64=([0-9a-f]{64})"),
}


class ReleaseError(Exception):
    """Fatal release build or verification error."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def gzip_deterministic(data: bytes) -> bytes:
    """Return a deterministic gzip stream (no filename/timestamp, level 9)."""
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0, compresslevel=9) as handle:
        handle.write(data)
    return buffer.getvalue()


def atomic_write(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink()
        except FileNotFoundError:
            pass
        raise


def resolve_path(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = REPO_ROOT / path
    return path


def artifact_name(version: str, goos: str, goarch: str) -> str:
    return f"fudgectl_{version}_{goos}_{goarch}.tar.gz"


def artifact_target(name: str, version: str) -> tuple[str, str]:
    prefix = f"fudgectl_{version}_"
    if not name.startswith(prefix) or not name.endswith(".tar.gz"):
        raise ReleaseError(f"unexpected artifact name {name!r} for version {version}")
    parts = name[len(prefix) : -len(".tar.gz")].split("_")
    if len(parts) != 2 or (parts[0], parts[1]) not in TARGETS:
        raise ReleaseError(f"unexpected artifact target in {name!r}")
    return parts[0], parts[1]


def read_source_version(repo_root: Path = REPO_ROOT) -> str:
    path = repo_root / "internal/buildinfo/version.go"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReleaseError(f"read {path}: {exc}") from exc
    match = re.search(r'^\s*const Version = "([^"]+)"', text, re.MULTILINE)
    if not match:
        raise ReleaseError(f"const Version not found in {path}")
    return match.group(1)


def validate_version(version: str, repo_root: Path = REPO_ROOT) -> None:
    if not VERSION_RE.fullmatch(version):
        raise ReleaseError(f"invalid release version {version!r}: expected X.Y.Z")
    source_version = read_source_version(repo_root)
    if version != source_version:
        raise ReleaseError(
            f"release version {version} does not match internal/buildinfo/version.go Version {source_version}"
        )


def parse_ldflags(path: Path) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReleaseError(f"read ldflags file {path}: {exc}") from exc
    pins: dict[str, str] = {}
    for arch, pattern in FUDGE_PIN_RES.items():
        matches = pattern.findall(text)
        if len(matches) != 1:
            raise ReleaseError(
                f"ldflags file {path} must contain exactly one pinnedFudgeSHA256{arch.upper()} pin"
            )
        pins[arch] = matches[0]
    return pins


def parse_go_pins(repo_root: Path = REPO_ROOT) -> tuple[str, dict[str, str]]:
    path = repo_root / "internal/provision/binary.go"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReleaseError(f"read {path}: {exc}") from exc
    version_match = re.search(r'^\s*PinnedResticVersion\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not version_match:
        raise ReleaseError(f"PinnedResticVersion not found in {path}")
    map_match = re.search(
        r"pinnedResticSHA256\s*=\s*map\[string\]string\s*\{(.*?)\}", text, re.DOTALL
    )
    if not map_match:
        raise ReleaseError(f"pinnedResticSHA256 map not found in {path}")
    pins = dict(re.findall(r'"([^"]+)"\s*:\s*"([0-9a-f]{64})"', map_match.group(1)))
    for arch in ARCHES:
        if arch not in pins:
            raise ReleaseError(f"pinnedResticSHA256 missing {arch} pin in {path}")
    return version_match.group(1), pins


def validate_release_docs(repo_root: Path = REPO_ROOT) -> tuple[bytes, bytes]:
    license_path = repo_root / "LICENSE"
    notices_path = repo_root / "THIRD_PARTY_NOTICES.md"
    try:
        license_bytes = license_path.read_bytes()
        notices_bytes = notices_path.read_bytes()
    except OSError as exc:
        raise ReleaseError(f"missing release document: {exc}") from exc
    license_text = license_bytes.decode("utf-8")
    if "Apache License" not in license_text or "Version 2.0" not in license_text:
        raise ReleaseError(f"{license_path} must contain the Apache-2.0 license text")
    notices_text = notices_bytes.decode("utf-8")
    if "restic" not in notices_text or "BSD 2-Clause" not in notices_text:
        raise ReleaseError(f"{notices_path} must include the restic BSD 2-Clause notice")
    return license_bytes, notices_bytes


def validate_assets(
    assets_dir: Path,
    metadata_file: Path,
    ldflags_file: Path,
    repo_root: Path = REPO_ROOT,
) -> dict[str, object]:
    ldflags_pins = parse_ldflags(ldflags_file)
    restic_version, restic_pins = parse_go_pins(repo_root)
    try:
        metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReleaseError(f"read assets metadata {metadata_file}: {exc}") from exc
    if not isinstance(metadata, dict) or metadata.get("schema") != ASSET_METADATA_SCHEMA:
        raise ReleaseError(f"assets metadata {metadata_file} has unexpected schema")
    for tool in ("fudge", "restic"):
        section = metadata.get(tool)
        if not isinstance(section, dict):
            raise ReleaseError(f"assets metadata missing {tool} section")
        for arch in ARCHES:
            entry = section.get(arch)
            if not isinstance(entry, dict):
                raise ReleaseError(f"assets metadata missing {tool} linux/{arch}")
            expected_asset_name = f"{tool}-linux-{arch}.gz"
            asset_name = entry.get("asset")
            if asset_name != expected_asset_name:
                raise ReleaseError(
                    f"assets metadata {tool} linux/{arch} asset = {asset_name!r}, want {expected_asset_name!r}"
                )
            asset_path = assets_dir / expected_asset_name
            try:
                compressed = asset_path.read_bytes()
            except OSError as exc:
                raise ReleaseError(f"missing {tool} gzip asset {asset_path}: {exc}") from exc
            if entry.get("gzip_sha256") != sha256_hex(compressed):
                raise ReleaseError(f"{asset_path} gzip SHA-256 does not match {metadata_file}")
            if entry.get("gzip_size") != len(compressed):
                raise ReleaseError(f"{asset_path} gzip size does not match {metadata_file}")
            try:
                uncompressed = gzip.decompress(compressed)
            except (OSError, EOFError) as exc:
                raise ReleaseError(f"decompress {asset_path}: {exc}") from exc
            expected_uncompressed = entry.get("uncompressed_sha256")
            if not isinstance(expected_uncompressed, str) or not SHA256_RE.fullmatch(
                expected_uncompressed
            ):
                raise ReleaseError(f"assets metadata {tool} linux/{arch} missing uncompressed SHA-256")
            if expected_uncompressed != sha256_hex(uncompressed):
                raise ReleaseError(f"{asset_path} uncompressed SHA-256 does not match {metadata_file}")
            if entry.get("uncompressed_size") != len(uncompressed):
                raise ReleaseError(f"{asset_path} uncompressed size does not match {metadata_file}")
            if tool == "fudge":
                if expected_uncompressed != ldflags_pins[arch]:
                    raise ReleaseError(
                        f"{asset_path} uncompressed SHA-256 does not match pinnedFudgeSHA256{arch.upper()} in {ldflags_file}"
                    )
            else:
                if entry.get("version") != restic_version:
                    raise ReleaseError(
                        f"{asset_path} version {entry.get('version')!r} does not match PinnedResticVersion {restic_version}"
                    )
                if expected_uncompressed != restic_pins[arch]:
                    raise ReleaseError(
                        f"{asset_path} uncompressed SHA-256 does not match pinnedResticSHA256[{arch}] in internal/provision/binary.go"
                    )
    return metadata


def build_tar_bytes(entries: list[tuple[str, bytes, int]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data, mode in sorted(entries, key=lambda item: item[0]):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = mode
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            info.type = tarfile.REGTYPE
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def build_tarball_bytes(binary: bytes, license_bytes: bytes, notices_bytes: bytes) -> bytes:
    entries = [
        ("LICENSE", license_bytes, 0o644),
        ("THIRD_PARTY_NOTICES.md", notices_bytes, 0o644),
        ("fudgectl", binary, 0o755),
    ]
    return gzip_deterministic(build_tar_bytes(entries))


def format_checksums(checksums: dict[str, str]) -> str:
    return "".join(f"{checksums[name]}  {name}\n" for name in sorted(checksums))


def parse_checksums(text: str) -> dict[str, str]:
    checksums: dict[str, str] = {}
    for line in text.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line)
        if not match:
            raise ReleaseError(f"malformed checksums line: {line!r}")
        digest, name = match.groups()
        if name in checksums:
            raise ReleaseError(f"duplicate checksum entry for {name}")
        checksums[name] = digest
    if not checksums:
        raise ReleaseError("checksums file is empty")
    return checksums


def parse_go_build_info(output: str) -> dict[str, object]:
    main_module = ""
    main_package = ""
    deps: list[tuple[str, str]] = []
    settings: dict[str, str] = {}
    for line in output.splitlines():
        fields = line.strip().split("\t")
        if len(fields) < 2:
            fields = line.strip().split()
        if not fields:
            continue
        kind = fields[0]
        if kind == "path" and len(fields) >= 2:
            main_package = fields[1]
        elif kind == "mod" and len(fields) >= 3:
            main_module = fields[1]
        elif kind == "dep" and len(fields) >= 3:
            deps.append((fields[1], fields[2]))
        elif kind == "build" and len(fields) >= 2:
            key, _, value = fields[1].partition("=")
            settings[key] = value
    if not main_module:
        raise ReleaseError("go version -m output did not contain the main module")
    deps.sort()
    return {
        "module": main_module,
        "package": main_package,
        "deps": deps,
        "settings": settings,
    }


def parse_go_version_m(output: str) -> tuple[str, list[tuple[str, str]]]:
    info = parse_go_build_info(output)
    return str(info["module"]), info["deps"]


def merge_go_modules(infos: list[dict[str, object]]) -> tuple[str, list[tuple[str, str]]]:
    main_module = ""
    dependencies: dict[str, str] = {}
    for info in infos:
        module = str(info["module"])
        if not main_module:
            main_module = module
        elif module != main_module:
            raise ReleaseError(f"Go main module {module} differs from {main_module}")
        raw_deps = info["deps"]
        if not isinstance(raw_deps, list):
            raise ReleaseError("go version -m dependency list is malformed")
        for name, version in raw_deps:
            existing = dependencies.get(name)
            if existing is not None and existing != version:
                raise ReleaseError(
                    f"Go dependency {name} has conflicting versions {existing} and {version}"
                )
            dependencies[name] = version
    if not main_module:
        raise ReleaseError("release build produced no Go module metadata")
    return main_module, sorted(dependencies.items())


def run_go_version_m(binary_path: Path) -> dict[str, object]:
    try:
        result = subprocess.run(
            ["go", "version", "-m", str(binary_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError as exc:
        raise ReleaseError(f"failed to run go version -m: {exc}") from exc
    if result.returncode != 0:
        raise ReleaseError(f"go version -m {binary_path} failed: {result.stderr.strip()}")
    return parse_go_build_info(result.stdout)


def component_properties(component: dict[str, object]) -> dict[str, str]:
    properties = component.get("properties")
    if not isinstance(properties, list):
        return {}
    result: dict[str, str] = {}
    for entry in properties:
        if isinstance(entry, dict) and isinstance(entry.get("name"), str):
            result[entry["name"]] = str(entry.get("value", ""))
    return result


def build_sbom(
    version: str,
    artifact_hashes: dict[str, str],
    go_modules: tuple[str, list[tuple[str, str]]],
    assets_metadata: dict[str, object],
) -> dict[str, object]:
    main_module, deps = go_modules
    components: list[dict[str, object]] = [
        {
            "type": "library",
            "bom-ref": f"go-module:{main_module}",
            "name": main_module,
            "version": version,
            "purl": f"pkg:golang/{main_module}@{version}",
        }
    ]
    for name, dep_version in deps:
        components.append(
            {
                "type": "library",
                "bom-ref": f"go-module:{name}",
                "name": name,
                "version": dep_version,
                "purl": f"pkg:golang/{name}@{dep_version}",
            }
        )
    for name, digest in sorted(artifact_hashes.items()):
        goos, goarch = artifact_target(name, version)
        components.append(
            {
                "type": "file",
                "bom-ref": f"artifact:{name}",
                "name": name,
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "properties": [
                    {"name": "fudgedr:os", "value": goos},
                    {"name": "fudgedr:arch", "value": goarch},
                ],
            }
        )
    for tool in ("fudge", "restic"):
        section = assets_metadata.get(tool)
        if not isinstance(section, dict):
            raise ReleaseError(f"embedded {tool} metadata is missing")
        for arch in ARCHES:
            entry = section.get(arch)
            if not isinstance(entry, dict):
                raise ReleaseError(f"embedded {tool} linux/{arch} metadata is missing")
            component_version = version if tool == "fudge" else entry.get("version")
            uncompressed = entry.get("uncompressed_sha256")
            gzip_sha = entry.get("gzip_sha256")
            if not isinstance(component_version, str) or not component_version:
                raise ReleaseError(f"embedded {tool} linux/{arch} is missing a version")
            if not isinstance(uncompressed, str) or not SHA256_RE.fullmatch(uncompressed):
                raise ReleaseError(f"embedded {tool} linux/{arch} is missing uncompressed SHA-256")
            if not isinstance(gzip_sha, str) or not SHA256_RE.fullmatch(gzip_sha):
                raise ReleaseError(f"embedded {tool} linux/{arch} is missing gzip SHA-256")
            license_id = PROJECT_LICENSE if tool == "fudge" else RESTIC_LICENSE
            components.append(
                {
                    "type": "application",
                    "bom-ref": f"embedded:{tool}:linux:{arch}",
                    "name": tool,
                    "version": component_version,
                    "licenses": [{"license": {"id": license_id}}],
                    "hashes": [{"alg": "SHA-256", "content": uncompressed}],
                    "properties": [
                        {"name": "fudgedr:os", "value": "linux"},
                        {"name": "fudgedr:arch", "value": arch},
                        {"name": "fudgedr:asset", "value": str(entry.get("asset", ""))},
                        {"name": "fudgedr:uncompressed_sha256", "value": uncompressed},
                        {"name": "fudgedr:uncompressed_size", "value": str(entry.get("uncompressed_size", ""))},
                        {"name": "fudgedr:gzip_sha256", "value": gzip_sha},
                        {"name": "fudgedr:gzip_size", "value": str(entry.get("gzip_size", ""))},
                    ],
                }
            )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SBOM_SPEC_VERSION,
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "fudgedr-release-builder",
                        "version": version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": "fudgectl",
                "name": "fudgectl",
                "version": version,
                "purl": f"pkg:golang/{main_module}@{version}",
            },
        },
        "components": components,
    }


def validate_sbom(
    sbom: dict[str, object],
    version: str,
    artifact_hashes: dict[str, str],
    expected_go_modules: tuple[str, list[tuple[str, str]]],
    repo_root: Path = REPO_ROOT,
) -> None:
    if (
        not isinstance(sbom, dict)
        or sbom.get("bomFormat") != "CycloneDX"
        or sbom.get("specVersion") != SBOM_SPEC_VERSION
    ):
        raise ReleaseError("sbom.cdx.json is not CycloneDX 1.5 JSON")
    metadata = sbom.get("metadata")
    if not isinstance(metadata, dict):
        raise ReleaseError("sbom.cdx.json missing metadata")
    metadata_component = metadata.get("component")
    if not isinstance(metadata_component, dict) or metadata_component.get("version") != version:
        raise ReleaseError(f"sbom.cdx.json metadata component version does not match {version}")
    components = sbom.get("components")
    if not isinstance(components, list):
        raise ReleaseError("sbom.cdx.json missing components list")
    by_ref = {
        component.get("bom-ref"): component
        for component in components
        if isinstance(component, dict) and isinstance(component.get("bom-ref"), str)
    }
    main_module, deps = expected_go_modules
    main_component = by_ref.get(f"go-module:{main_module}")
    if not isinstance(main_component, dict) or main_component.get("version") != version:
        raise ReleaseError(f"sbom.cdx.json missing main Go module {main_module}@{version}")
    expected_module_refs = {f"go-module:{main_module}"} | {
        f"go-module:{name}" for name, _ in deps
    }
    actual_module_refs = {ref for ref in by_ref if ref.startswith("go-module:")}
    if actual_module_refs != expected_module_refs:
        missing_refs = sorted(expected_module_refs - actual_module_refs)
        extra_refs = sorted(actual_module_refs - expected_module_refs)
        raise ReleaseError(
            f"sbom.cdx.json Go module set mismatch: missing={missing_refs} extra={extra_refs}"
        )
    for name, dep_version in deps:
        dep_component = by_ref.get(f"go-module:{name}")
        if not isinstance(dep_component, dict) or dep_component.get("version") != dep_version:
            raise ReleaseError(f"sbom.cdx.json missing Go dependency {name}@{dep_version}")
    for name, digest in artifact_hashes.items():
        goos, goarch = artifact_target(name, version)
        artifact_component = by_ref.get(f"artifact:{name}")
        if not isinstance(artifact_component, dict):
            raise ReleaseError(f"sbom.cdx.json missing artifact {name}")
        hashes = artifact_component.get("hashes")
        if not isinstance(hashes, list) or not any(
            isinstance(entry, dict)
            and entry.get("alg") == "SHA-256"
            and entry.get("content") == digest
            for entry in hashes
        ):
            raise ReleaseError(f"sbom.cdx.json artifact hash mismatch for {name}")
        properties = component_properties(artifact_component)
        if properties.get("fudgedr:os") != goos or properties.get("fudgedr:arch") != goarch:
            raise ReleaseError(f"sbom.cdx.json artifact OS/arch mismatch for {name}")
    restic_version, restic_pins = parse_go_pins(repo_root)
    for tool in ("fudge", "restic"):
        for arch in ARCHES:
            embedded = by_ref.get(f"embedded:{tool}:linux:{arch}")
            if not isinstance(embedded, dict):
                raise ReleaseError(f"sbom.cdx.json missing embedded {tool} linux/{arch}")
            want_version = version if tool == "fudge" else restic_version
            if embedded.get("version") != want_version:
                raise ReleaseError(f"sbom.cdx.json embedded {tool} linux/{arch} version mismatch")
            properties = component_properties(embedded)
            for key in ("fudgedr:uncompressed_sha256", "fudgedr:gzip_sha256"):
                value = properties.get(key)
                if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
                    raise ReleaseError(f"sbom.cdx.json embedded {tool} linux/{arch} missing {key}")
            if properties.get("fudgedr:os") != "linux" or properties.get("fudgedr:arch") != arch:
                raise ReleaseError(f"sbom.cdx.json embedded {tool} linux/{arch} OS/arch mismatch")
            if properties.get("fudgedr:asset") != f"{tool}-linux-{arch}.gz":
                raise ReleaseError(f"sbom.cdx.json embedded {tool} linux/{arch} asset mismatch")
            for key in ("fudgedr:uncompressed_size", "fudgedr:gzip_size"):
                value = properties.get(key)
                if not isinstance(value, str) or not value.isdigit() or int(value) <= 0:
                    raise ReleaseError(f"sbom.cdx.json embedded {tool} linux/{arch} missing {key}")
            uncompressed = properties["fudgedr:uncompressed_sha256"]
            hashes = embedded.get("hashes")
            if not isinstance(hashes, list) or not any(
                isinstance(entry, dict)
                and entry.get("alg") == "SHA-256"
                and entry.get("content") == uncompressed
                for entry in hashes
            ):
                raise ReleaseError(f"sbom.cdx.json embedded {tool} linux/{arch} hash mismatch")
            if tool == "restic" and uncompressed != restic_pins[arch]:
                raise ReleaseError(
                    f"sbom.cdx.json embedded restic linux/{arch} hash does not match pinnedResticSHA256"
                )
            want_license = PROJECT_LICENSE if tool == "fudge" else RESTIC_LICENSE
            licenses = embedded.get("licenses")
            if not isinstance(licenses, list) or not any(
                isinstance(entry, dict)
                and isinstance(entry.get("license"), dict)
                and entry["license"].get("id") == want_license
                for entry in licenses
            ):
                raise ReleaseError(
                    f"sbom.cdx.json embedded {tool} linux/{arch} missing license {want_license}"
                )


def build_go_binary(
    goos: str,
    goarch: str,
    ldflags: str,
    output: Path,
    repo_root: Path = REPO_ROOT,
) -> None:
    env = dict(os.environ)
    env.update({"CGO_ENABLED": "0", "GOOS": goos, "GOARCH": goarch, "GOFLAGS": ""})
    command = [
        "go",
        "build",
        "-tags",
        "release",
        "-trimpath",
        "-buildvcs=false",
        "-ldflags",
        f"{ldflags.strip()} -s -w",
        "-o",
        str(output),
        "./cmd/fudgectl",
    ]
    try:
        result = subprocess.run(
            command,
            cwd=str(repo_root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError as exc:
        raise ReleaseError(f"failed to run go build for {goos}/{goarch}: {exc}") from exc
    if result.returncode != 0:
        raise ReleaseError(
            f"go build for {goos}/{goarch} failed (exit {result.returncode}):\n{result.stderr.strip()}"
        )


def verify_tarball(
    path: Path,
    license_bytes: bytes,
    notices_bytes: bytes,
) -> bytes:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ReleaseError(f"read tarball {path}: {exc}") from exc
    if len(raw) < 10 or raw[:2] != b"\x1f\x8b":
        raise ReleaseError(f"{path} is not a gzip stream")
    if raw[4:8] != b"\x00\x00\x00\x00":
        raise ReleaseError(f"{path} gzip header mtime is not zero")
    if raw[3] & 0x08:
        raise ReleaseError(f"{path} gzip header includes a filename")
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            if names != list(ARCHIVE_ENTRIES):
                raise ReleaseError(f"{path} entries = {names}, want {list(ARCHIVE_ENTRIES)}")
            contents: dict[str, bytes] = {}
            for member in members:
                expected_mode = 0o755 if member.name == "fudgectl" else 0o644
                if not member.isfile():
                    raise ReleaseError(f"{path} entry {member.name} is not a regular file")
                if member.mode & 0o7777 != expected_mode:
                    raise ReleaseError(
                        f"{path} entry {member.name} mode = {oct(member.mode & 0o7777)}, want {oct(expected_mode)}"
                    )
                if member.uid != 0 or member.gid != 0:
                    raise ReleaseError(f"{path} entry {member.name} uid/gid must be 0")
                if member.uname != "" or member.gname != "":
                    raise ReleaseError(f"{path} entry {member.name} uname/gname must be empty")
                if member.mtime != 0:
                    raise ReleaseError(f"{path} entry {member.name} mtime must be 0")
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise ReleaseError(f"{path} entry {member.name} has no data")
                contents[member.name] = extracted.read()
    except (tarfile.TarError, OSError) as exc:
        raise ReleaseError(f"read tarball {path}: {exc}") from exc
    if contents["LICENSE"] != license_bytes:
        raise ReleaseError(f"{path} LICENSE does not match repository LICENSE")
    if contents["THIRD_PARTY_NOTICES.md"] != notices_bytes:
        raise ReleaseError(f"{path} THIRD_PARTY_NOTICES.md does not match repository notices")
    if not contents["fudgectl"]:
        raise ReleaseError(f"{path} fudgectl binary is empty")
    return contents["fudgectl"]


def host_target() -> tuple[str, str] | None:
    system = platform.system().lower()
    machine = platform.machine().lower()
    goos = {"darwin": "darwin", "linux": "linux"}.get(system)
    goarch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        machine
    )
    if goos is None or goarch is None or (goos, goarch) not in TARGETS:
        return None
    return goos, goarch


def verify_binary_version(path: Path, version: str) -> None:
    try:
        result = subprocess.run(
            [str(path), "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReleaseError(f"failed to run {path} --version: {exc}") from exc
    if result.returncode != 0:
        raise ReleaseError(f"{path} --version exited {result.returncode}: {result.stderr.strip()}")
    got = result.stdout.strip()
    want = f"fudgectl {version}"
    if got != want:
        raise ReleaseError(f"{path} --version output {got!r} does not match {want!r}")
    try:
        json_result = subprocess.run(
            [str(path), "--json", "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReleaseError(f"failed to run {path} --json --version: {exc}") from exc
    if json_result.returncode != 0:
        raise ReleaseError(
            f"{path} --json --version exited {json_result.returncode}: {json_result.stderr.strip()}"
        )
    try:
        payload = json.loads(json_result.stdout)
    except json.JSONDecodeError as exc:
        raise ReleaseError(f"{path} --json --version returned invalid JSON: {exc}") from exc
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict) or data.get("version") != version:
        raise ReleaseError(f"{path} --json --version data.version does not match {version}")


def verify_release(
    version: str,
    output_dir: Path,
    repo_root: Path = REPO_ROOT,
    check_host_version: bool = True,
) -> None:
    validate_version(version, repo_root)
    license_bytes, notices_bytes = validate_release_docs(repo_root)
    if not output_dir.is_dir():
        raise ReleaseError(f"output directory {output_dir} does not exist")
    expected_artifacts = {
        artifact_name(version, goos, goarch) for goos, goarch in TARGETS
    }
    expected_files = expected_artifacts | {"checksums.txt", "sbom.cdx.json"}
    actual_files = {path.name for path in output_dir.iterdir() if path.is_file()}
    missing = expected_files - actual_files
    extra = actual_files - expected_files
    if missing or extra:
        raise ReleaseError(
            f"release directory file set mismatch: missing={sorted(missing)} extra={sorted(extra)}"
        )
    try:
        checksums = parse_checksums((output_dir / "checksums.txt").read_text(encoding="utf-8"))
    except OSError as exc:
        raise ReleaseError(f"read checksums.txt: {exc}") from exc
    if set(checksums) != expected_artifacts:
        raise ReleaseError(
            f"checksums.txt entries = {sorted(checksums)}, want {sorted(expected_artifacts)}"
        )
    artifact_hashes: dict[str, str] = {}
    host = host_target()
    build_infos: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="fudgectl-verify.") as tmp:
        tmp_dir = Path(tmp)
        for goos, goarch in TARGETS:
            name = artifact_name(version, goos, goarch)
            path = output_dir / name
            actual_digest = sha256_file(path)
            if checksums[name] != actual_digest:
                raise ReleaseError(
                    f"checksum mismatch for {name}: checksums.txt has {checksums[name]}, actual {actual_digest}"
                )
            artifact_hashes[name] = actual_digest
            binary = verify_tarball(path, license_bytes, notices_bytes)
            binary_path = tmp_dir / f"fudgectl-{goos}-{goarch}"
            binary_path.write_bytes(binary)
            binary_path.chmod(0o755)
            build_info = run_go_version_m(binary_path)
            settings = build_info["settings"]
            assert isinstance(settings, dict)
            if settings.get("GOOS") != goos or settings.get("GOARCH") != goarch:
                raise ReleaseError(
                    f"{name} build target {settings.get('GOOS')}/{settings.get('GOARCH')} does not match {goos}/{goarch}"
                )
            if settings.get("CGO_ENABLED") != "0":
                raise ReleaseError(f"{name} is not built with CGO_ENABLED=0")
            if settings.get("-trimpath") != "true":
                raise ReleaseError(f"{name} is not built with -trimpath")
            tags = {tag.strip() for tag in settings.get("-tags", "").split(",") if tag.strip()}
            if tags != {"release"}:
                raise ReleaseError(f"{name} build tags are {sorted(tags)}, want ['release']")
            if not str(build_info["package"]).endswith("/cmd/fudgectl"):
                raise ReleaseError(f"{name} main package is not cmd/fudgectl")
            build_infos.append(build_info)
            if check_host_version and host == (goos, goarch):
                verify_binary_version(binary_path, version)
            binary_path.unlink()
    if not build_infos:
        raise ReleaseError("release build produced no artifacts")
    go_modules = merge_go_modules(build_infos)
    try:
        sbom = json.loads((output_dir / "sbom.cdx.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReleaseError(f"read sbom.cdx.json: {exc}") from exc
    validate_sbom(sbom, version, artifact_hashes, go_modules, repo_root)


def verify_smoke_results(
    version: str,
    output_dir: Path,
    smoke_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> None:
    validate_version(version, repo_root)
    try:
        checksums = parse_checksums((output_dir / "checksums.txt").read_text(encoding="utf-8"))
    except OSError as exc:
        raise ReleaseError(f"read checksums.txt: {exc}") from exc
    for goos, goarch in TARGETS:
        name = artifact_name(version, goos, goarch)
        result_path = smoke_dir / f"smoke-{goos}-{goarch}.json"
        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ReleaseError(f"read smoke result {result_path}: {exc}") from exc
        if not isinstance(result, dict):
            raise ReleaseError(f"smoke result {result_path} is not a JSON object")
        if (
            result.get("goos") != goos
            or result.get("goarch") != goarch
            or result.get("archive") != name
        ):
            raise ReleaseError(f"smoke result {result_path} does not match {name}")
        try:
            actual = sha256_file(output_dir / name)
        except OSError as exc:
            raise ReleaseError(f"read {output_dir / name}: {exc}") from exc
        if result.get("sha256") != actual:
            raise ReleaseError(f"smoke result digest for {name} does not match the release artifact")
        if checksums.get(name) != actual:
            raise ReleaseError(f"checksums.txt digest for {name} does not match the release artifact")


def build_release(
    version: str,
    output_dir: Path,
    assets_dir: Path,
    ldflags_file: Path,
    assets_metadata_file: Path,
    repo_root: Path = REPO_ROOT,
) -> None:
    validate_version(version, repo_root)
    license_bytes, notices_bytes = validate_release_docs(repo_root)
    assets_metadata = validate_assets(assets_dir, assets_metadata_file, ldflags_file, repo_root)
    try:
        ldflags = ldflags_file.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReleaseError(f"read ldflags file {ldflags_file}: {exc}") from exc
    expected_artifacts = {
        artifact_name(version, goos, goarch) for goos, goarch in TARGETS
    }
    with tempfile.TemporaryDirectory(prefix="fudge-release-build.") as work:
        work_dir = Path(work)
        staged = work_dir / "release"
        staged.mkdir()
        artifact_hashes: dict[str, str] = {}
        build_infos: list[dict[str, object]] = []
        for goos, goarch in TARGETS:
            binary_path = work_dir / f"fudgectl-{goos}-{goarch}"
            build_go_binary(goos, goarch, ldflags, binary_path, repo_root)
            build_infos.append(run_go_version_m(binary_path))
            binary = binary_path.read_bytes()
            binary_path.unlink()
            name = artifact_name(version, goos, goarch)
            tarball = build_tarball_bytes(binary, license_bytes, notices_bytes)
            del binary
            atomic_write(staged / name, tarball)
            artifact_hashes[name] = sha256_hex(tarball)
            del tarball
        if not build_infos:
            raise ReleaseError("release build produced no artifacts")
        go_modules = merge_go_modules(build_infos)
        atomic_write(
            staged / "checksums.txt",
            format_checksums(artifact_hashes).encode("utf-8"),
        )
        sbom = build_sbom(version, artifact_hashes, go_modules, assets_metadata)
        atomic_write(
            staged / "sbom.cdx.json",
            (json.dumps(sbom, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )
        output_dir.mkdir(parents=True, exist_ok=True)
        for existing in output_dir.iterdir():
            if not existing.is_file():
                continue
            if (
                existing.name in expected_artifacts
                or existing.name in {"checksums.txt", "sbom.cdx.json"}
                or RELEASE_ARTIFACT_RE.fullmatch(existing.name)
            ):
                existing.unlink()
        for staged_file in sorted(staged.iterdir()):
            shutil.copyfile(staged_file, output_dir / staged_file.name)
    verify_release(version, output_dir, repo_root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    build_parser = subparsers.add_parser("build", help="build release artifacts")
    build_parser.add_argument("--version", required=True)
    build_parser.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    build_parser.add_argument("--assets-dir", default=DEFAULT_ASSETS_DIR)
    build_parser.add_argument("--ldflags-file", default=DEFAULT_LDFLAGS_FILE)
    build_parser.add_argument("--assets-metadata-file", default=DEFAULT_ASSETS_METADATA_FILE)
    verify_parser = subparsers.add_parser("verify", help="verify release artifacts")
    verify_parser.add_argument("--version", required=True)
    verify_parser.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    verify_parser.add_argument(
        "--skip-host-execution",
        action="store_true",
        help="verify statically without executing the host-matching artifact",
    )
    smoke_parser = subparsers.add_parser(
        "verify-smoke", help="verify native smoke result digests against release artifacts"
    )
    smoke_parser.add_argument("--version", required=True)
    smoke_parser.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    smoke_parser.add_argument("--smoke-results-dir", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            output_dir = resolve_path(args.output_dir)
            build_release(
                args.version,
                output_dir,
                resolve_path(args.assets_dir),
                resolve_path(args.ldflags_file),
                resolve_path(args.assets_metadata_file),
            )
            print(f"built release {args.version} in {output_dir}")
        elif args.command == "verify-smoke":
            output_dir = resolve_path(args.output_dir)
            verify_smoke_results(
                args.version, output_dir, resolve_path(args.smoke_results_dir)
            )
            print(f"verified smoke results for release {args.version}")
        else:
            output_dir = resolve_path(args.output_dir)
            verify_release(
                args.version,
                output_dir,
                check_host_version=not args.skip_host_execution,
            )
            print(f"verified release {args.version} in {output_dir}")
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - fail closed with concise stderr
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
