#!/usr/bin/env python3
"""Build release-embedded host binaries (fudge + restic) for linux/amd64 and linux/arm64.

Produces deterministic gzip-compressed binaries under the output directory and a
ldflags file pinning the uncompressed fudge binary SHA-256 digests. See PROV-010
and ADR-0034.
"""

from __future__ import annotations

import argparse
import bz2
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = "internal/provision/assets"
DEFAULT_LDFLAGS_FILE = "build/release-ldflags.txt"
DEFAULT_METADATA_FILE = "build/release-assets.json"
DEFAULT_CACHE_DIR = "/tmp/fudge-bin/cache"
METADATA_SCHEMA = "fudge/release-assets/v1"

RESTIC_VERSION = "0.20.0"
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
RESTIC_ARCHIVE_SHA256 = {
    "amd64": "0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7",
    "arm64": "1188daded239bccb5952a01d2ad33e77a0d3dc34f9d9fc1e7fdda618d44938ef",
}
RESTIC_BINARY_SHA256 = {
    "amd64": "c109579d3a1a4d26094bef5400ac5645fceb1043414c05f51b8fb48272001c72",
    "arm64": "763416877dfa22cd26ac032b9cf45ea3f3363c6dad1070fa97044e4b7cf90e7b",
}
ARCHES = ("amd64", "arm64")

LDFLAGS_PACKAGE = "github.com/fudgedr-project/fudgedr/internal/provision"


class BuildError(Exception):
    """Fatal release asset build error."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def gzip_deterministic(data: bytes) -> bytes:
    """Return a deterministic gzip stream (no filename/timestamp, level 9)."""
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=9) as handle:
        handle.write(data)
    return buf.getvalue()


def format_ldflags(amd64_sha256: str, arm64_sha256: str) -> str:
    return (
        f"-X {LDFLAGS_PACKAGE}.pinnedFudgeSHA256AMD64={amd64_sha256} "
        f"-X {LDFLAGS_PACKAGE}.pinnedFudgeSHA256ARM64={arm64_sha256}\n"
    )


def artifact_metadata(
    uncompressed: bytes,
    compressed: bytes,
    asset: str,
    extra: dict[str, object] | None = None,
) -> dict[str, object]:
    entry: dict[str, object] = {
        "asset": asset,
        "gzip_sha256": sha256_hex(compressed),
        "gzip_size": len(compressed),
        "uncompressed_sha256": sha256_hex(uncompressed),
        "uncompressed_size": len(uncompressed),
    }
    if extra:
        entry.update(extra)
    return entry


def metadata_document(
    fudge: dict[str, dict[str, object]],
    restic: dict[str, dict[str, object]],
) -> bytes:
    document = {"schema": METADATA_SCHEMA, "fudge": fudge, "restic": restic}
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def restic_archive_url(arch: str) -> str:
    return (
        f"https://github.com/restic/restic/releases/download/"
        f"v{RESTIC_VERSION}/restic_{RESTIC_VERSION}_linux_{arch}.bz2"
    )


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


def verify_sha256(data: bytes, expected: str, label: str) -> None:
    actual = sha256_hex(data)
    if actual != expected:
        raise BuildError(
            f"SHA-256 mismatch for {label}: expected {expected}, got {actual}"
        )


def download_archive(arch: str) -> bytes:
    url = restic_archive_url(arch)
    try:
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read(MAX_ARCHIVE_BYTES + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise BuildError(f"failed to download {url}: {exc}") from exc
    if len(data) > MAX_ARCHIVE_BYTES:
        raise BuildError(f"restic archive for linux/{arch} exceeds {MAX_ARCHIVE_BYTES} bytes")
    return data


def resolve_restic_binary(arch: str, cache_dir: Path) -> bytes:
    archive_sha = RESTIC_ARCHIVE_SHA256[arch]
    binary_sha = RESTIC_BINARY_SHA256[arch]
    candidates = (
        cache_dir / f"restic-linux-{arch}-{archive_sha[:16]}",
        cache_dir / f"restic-linux-{arch}",
    )
    for candidate in candidates:
        if candidate.is_file():
            if candidate.stat().st_size > MAX_ARCHIVE_BYTES:
                raise BuildError(
                    f"cached restic binary {candidate} exceeds {MAX_ARCHIVE_BYTES} bytes; remove it and retry"
                )
            data = candidate.read_bytes()
            actual = sha256_hex(data)
            if actual != binary_sha:
                raise BuildError(
                    f"cached restic binary {candidate} has SHA-256 {actual}, "
                    f"expected {binary_sha}; remove it and retry"
                )
            return data

    archive = download_archive(arch)
    verify_sha256(archive, archive_sha, f"restic {RESTIC_VERSION} linux/{arch} archive")
    try:
        binary = bz2.decompress(archive)
    except OSError as exc:
        raise BuildError(f"failed to decompress restic archive for linux/{arch}: {exc}") from exc
    verify_sha256(binary, binary_sha, f"restic {RESTIC_VERSION} linux/{arch} binary")
    cache_path = candidates[0]
    atomic_write(cache_path, binary)
    return binary


def build_fudge_binary(arch: str, work_dir: Path) -> bytes:
    output = work_dir / f"fudge-linux-{arch}"
    env = dict(os.environ)
    env.update({"GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0", "GOFLAGS": ""})
    cmd = [
        "go",
        "build",
        "-trimpath",
        "-buildvcs=false",
        "-ldflags",
        "-s -w",
        "-o",
        str(output),
        "./cmd/fudge",
    ]
    try:
        result = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError as exc:
        raise BuildError(f"failed to run go build for linux/{arch}: {exc}") from exc
    if result.returncode != 0:
        raise BuildError(
            f"go build for linux/{arch} failed (exit {result.returncode}):\n{result.stderr.strip()}"
        )
    return output.read_bytes()


def resolve_path(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = REPO_ROOT / path
    return path


def run(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="output directory for .gz assets")
    parser.add_argument(
        "--ldflags-file",
        default=DEFAULT_LDFLAGS_FILE,
        help="path to write the release ldflags file",
    )
    parser.add_argument(
        "--metadata-file",
        default=DEFAULT_METADATA_FILE,
        help="path to write the release asset metadata JSON",
    )
    parser.add_argument(
        "--cache-dir",
        default=None,
        help=f"restic binary cache directory (default: $FUDGE_RELEASE_CACHE_DIR or {DEFAULT_CACHE_DIR})",
    )
    args = parser.parse_args(argv)

    output_dir = resolve_path(args.output)
    ldflags_file = resolve_path(args.ldflags_file)
    metadata_file = resolve_path(args.metadata_file)
    cache_dir = resolve_path(
        args.cache_dir or os.environ.get("FUDGE_RELEASE_CACHE_DIR") or DEFAULT_CACHE_DIR
    )

    try:
        work_dir = Path(tempfile.mkdtemp(prefix="fudge-release-assets."))
        try:
            fudge_hashes: dict[str, str] = {}
            fudge_metadata: dict[str, dict[str, object]] = {}
            for arch in ARCHES:
                fudge_binary = build_fudge_binary(arch, work_dir)
                fudge_hashes[arch] = sha256_hex(fudge_binary)
                gz = gzip_deterministic(fudge_binary)
                target = output_dir / f"fudge-linux-{arch}.gz"
                atomic_write(target, gz)
                fudge_metadata[arch] = artifact_metadata(fudge_binary, gz, target.name)
                print(f"wrote {target} (uncompressed sha256 {fudge_hashes[arch]})")

            restic_metadata: dict[str, dict[str, object]] = {}
            for arch in ARCHES:
                restic_binary = resolve_restic_binary(arch, cache_dir)
                gz = gzip_deterministic(restic_binary)
                target = output_dir / f"restic-linux-{arch}.gz"
                atomic_write(target, gz)
                restic_metadata[arch] = artifact_metadata(
                    restic_binary, gz, target.name, {"version": RESTIC_VERSION}
                )
                print(f"wrote {target} (uncompressed sha256 {sha256_hex(restic_binary)})")
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

        ldflags = format_ldflags(fudge_hashes["amd64"], fudge_hashes["arm64"])
        atomic_write(ldflags_file, ldflags.encode("utf-8"))
        print(f"wrote {ldflags_file}")
        atomic_write(metadata_file, metadata_document(fudge_metadata, restic_metadata))
        print(f"wrote {metadata_file}")
    except BuildError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - fail closed with concise stderr
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    return run(argv)


if __name__ == "__main__":
    raise SystemExit(main())
