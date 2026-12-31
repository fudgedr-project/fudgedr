"""Build fudge/fudgectl/gateway binaries and fetch pinned restic artifacts."""

from __future__ import annotations

import bz2
import concurrent.futures
import fcntl
import hashlib
import os
import platform
import re
import secrets
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.request
from contextlib import contextmanager
from pathlib import Path

from harness.ssh import HarnessError, bounded_timeout, check_deadline, clean_env, run

E2E_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = E2E_ROOT.parent
RESTIC_VERSION = "0.20.0"
UC_VERSION = "0.22.0"
CACHE_ROOT = Path(os.environ.get("FUDGE_E2E_CACHE_DIR") or "/tmp/fudge-bin/cache")

# Official v0.20.0 SHA256SUMS (linux) and the SHA-256 of the decompressed
# binaries, verified against the GitHub release archives.
RESTIC_ARCHIVE_SHA256 = {
    "amd64": "0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7",
    "arm64": "1188daded239bccb5952a01d2ad33e77a0d3dc34f9d9fc1e7fdda618d44938ef",
}
RESTIC_BINARY_SHA256 = {
    "amd64": "c109579d3a1a4d26094bef5400ac5645fceb1043414c05f51b8fb48272001c72",
    "arm64": "763416877dfa22cd26ac032b9cf45ea3f3363c6dad1070fa97044e4b7cf90e7b",
}
# Official v0.22.0 uc release archives (checksums.txt) and the SHA-256 of the
# extracted uc binaries, verified against the GitHub release archives.
UC_ARCHIVE_SHA256 = {
    "linux_amd64": "6b75557db63a7c6e43701bc8d6a74d4cc3a1dca48c82bb1f08f4b9809345c816",
    "linux_arm64": "99927c93807029a8cf7104405808f9dca0c428c0edbf6ab9f25254c9475b5ff2",
    "macos_amd64": "ca24d55fe0c3a9da4c3e2eaf7d1e6f72a41d0b967808de49a47012fcd62b3e1e",
    "macos_arm64": "54e0789a2f0f6255b499c59c1471afb4ac3d36a89d26ee6d7875b712c051eaa0",
}
UC_BINARY_SHA256 = {
    "linux_amd64": "9b382107a87c54a6db9d8f295d7211d55d6124c79f38ba9e7e4905fc4aabc7b4",
    "linux_arm64": "86dab91d26a28a3d78ac41706d89df25bc273c8db89fb552da8f101f463aa588",
    "macos_amd64": "db53d75438761123dd76d082d8b4913e0035f7c36b5d95edb3ec6932cf4403b3",
    "macos_arm64": "3c47c72cfcbefb7c95fefbb4833c830f2c0ced481c3186bcc21537e8414bd082",
}
SOURCE_INPUT_DIRS = ("cmd", "internal")
SOURCE_INPUT_FILES = ("go.mod", "go.sum")
_GO_VERSION_CACHE: str | None = None


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _expected_archive_sha(arch: str) -> str | None:
    override = os.environ.get(f"FUDGE_E2E_RESTIC_ARCHIVE_SHA256_{arch.upper()}")
    if override:
        return override.lower()
    return RESTIC_ARCHIVE_SHA256.get(arch)


def _expected_binary_sha(arch: str) -> str:
    override = os.environ.get(f"FUDGE_E2E_RESTIC_SHA256_{arch.upper()}")
    if override:
        return override.lower()
    pinned = RESTIC_BINARY_SHA256.get(arch)
    if not pinned:
        raise HarnessError(
            f"no pinned restic {RESTIC_VERSION} binary checksum for {arch}; "
            f"set FUDGE_E2E_RESTIC_SHA256_{arch.upper()}"
        )
    return pinned


def host_uc_platform() -> str:
    override = os.environ.get("FUDGE_E2E_UC_PLATFORM", "").strip()
    if override:
        return override
    if sys.platform.startswith("linux"):
        os_name = "linux"
    elif sys.platform == "darwin":
        os_name = "macos"
    else:
        return f"unsupported-{sys.platform}"
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)
    return f"{os_name}_{arch}"


def _expected_uc_archive_sha(platform_key: str) -> str | None:
    override = os.environ.get(f"FUDGE_E2E_UC_ARCHIVE_SHA256_{platform_key.upper()}")
    if override:
        return override.lower()
    return UC_ARCHIVE_SHA256.get(platform_key)


def _expected_uc_binary_sha(platform_key: str) -> str:
    override = os.environ.get(f"FUDGE_E2E_UC_BINARY_SHA256_{platform_key.upper()}")
    if override:
        return override.lower()
    pinned = UC_BINARY_SHA256.get(platform_key)
    if not pinned:
        raise HarnessError(
            f"no pinned uncloud v{UC_VERSION} uc binary checksum for {platform_key}; "
            f"set FUDGE_E2E_UC_BINARY_SHA256_{platform_key.upper()}"
        )
    return pinned


def _uc_cache_path(platform_key: str) -> Path:
    archive_sha = _expected_uc_archive_sha(platform_key)
    base = f"uc-{platform_key}"
    if archive_sha:
        return CACHE_ROOT / f"{base}-{archive_sha[:16]}"
    return CACHE_ROOT / base


def uc_preflight_error() -> str | None:
    platform_key = host_uc_platform()
    try:
        archive_sha = _expected_uc_archive_sha(platform_key)
        binary_sha = _expected_uc_binary_sha(platform_key)
    except HarnessError as error:
        return str(error)
    if not archive_sha:
        return f"no pinned uncloud v{UC_VERSION} uc archive checksum for {platform_key}"
    cached = _uc_cache_path(platform_key)
    if cached.exists():
        try:
            _verify_sha256(
                cached.read_bytes(),
                binary_sha,
                f"uc v{UC_VERSION} {platform_key} binary",
            )
        except HarnessError as error:
            return str(error)
    return None


def _verify_sha256(data: bytes, expected: str, what: str) -> None:
    actual = _sha256_hex(data)
    if actual != expected:
        raise HarnessError(f"{what} SHA-256 mismatch: got {actual}, want {expected}")


def fudge_version(repo_root: Path = REPO_ROOT) -> str:
    """Read the version emitted by the built fudge binary."""
    root = Path(repo_root)
    candidates = (
        root / "internal" / "buildinfo" / "version.go",
        root / "internal" / "flow" / "context.go",
    )
    for path in candidates:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        match = re.search(r'^const\s+Version\s*=\s*"([^"]+)"\s*$', text, re.MULTILINE)
        if match:
            return match.group(1)
    raise HarnessError(f"fudge version constant not found in {candidates[0]}")


def go_version() -> str:
    global _GO_VERSION_CACHE
    if _GO_VERSION_CACHE is None:
        result = run(["go", "version"], timeout=30, env=clean_env())
        _GO_VERSION_CACHE = result.stdout.strip()
    return _GO_VERSION_CACHE


def go_source_hash(repo_root: Path = REPO_ROOT) -> str:
    repo_root = Path(repo_root)
    digest = hashlib.sha256()
    paths: list[Path] = []
    for directory in SOURCE_INPUT_DIRS:
        root = repo_root / directory
        if root.exists():
            paths.extend(
                path for path in root.rglob("*")
                if path.is_file() and not path.name.endswith("_test.go")
            )
    for name in SOURCE_INPUT_FILES:
        path = repo_root / name
        if path.is_file():
            paths.append(path)
    for path in sorted(set(paths), key=lambda item: item.relative_to(repo_root).as_posix()):
        rel = path.relative_to(repo_root).as_posix()
        digest.update(rel.encode("utf-8"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def artifact_cache_key(
    package: str,
    *,
    goos: str = "",
    goarch: str = "",
    repo_root: Path = REPO_ROOT,
    source_hash: str | None = None,
) -> str:
    digest = hashlib.sha256()
    digest.update((source_hash or go_source_hash(repo_root)).encode("ascii"))
    digest.update(b"\0")
    digest.update(package.encode("utf-8"))
    digest.update(b"\0")
    digest.update(goos.encode("utf-8"))
    digest.update(b"\0")
    digest.update(goarch.encode("utf-8"))
    digest.update(b"\0")
    digest.update(go_version().encode("utf-8"))
    digest.update(b"\0")
    digest.update(os.environ.get("GOFLAGS", "").encode("utf-8"))
    digest.update(b"\0")
    digest.update(b"tags=e2e")
    return digest.hexdigest()


_CACHE_PRUNED = False
CACHE_KEEP_FILES = 64
CACHE_MAX_AGE_SECONDS = 14 * 24 * 60 * 60


def prune_cache(*, force: bool = False) -> None:
    """Bound the shared build cache by entry count and age."""
    global _CACHE_PRUNED
    if _CACHE_PRUNED and not force:
        return
    _CACHE_PRUNED = True
    if not CACHE_ROOT.exists():
        return
    try:
        entries = [path for path in CACHE_ROOT.iterdir() if path.is_file() and not path.name.endswith(".lock")]
        entries.sort(key=lambda path: path.stat().st_mtime, reverse=True)
        now = time.time()
        for index, path in enumerate(entries):
            try:
                too_old = now - path.stat().st_mtime > CACHE_MAX_AGE_SECONDS
            except OSError:
                continue
            if index >= CACHE_KEEP_FILES or too_old:
                path.unlink(missing_ok=True)
    except OSError:
        return


@contextmanager
def _cache_lock(name: str):
    CACHE_ROOT.mkdir(parents=True, exist_ok=True)
    prune_cache()
    lock_path = CACHE_ROOT / f"{name}.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _atomic_write(output: Path, data: bytes, mode: int = 0o755) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{output.name}-", dir=str(output.parent))
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        temp.chmod(mode)
        os.replace(temp, output)
    finally:
        temp.unlink(missing_ok=True)


def _atomic_copy(source: Path, output: Path) -> None:
    _atomic_write(output, source.read_bytes(), 0o755)


def _go_build(
    output: Path,
    package: str,
    env_extra: dict[str, str] | None = None,
    *,
    deadline: float | None = None,
    source_hash: str | None = None,
) -> None:
    check_deadline(deadline, f"go build {package}")
    env_extra = env_extra or {}
    goos = env_extra.get("GOOS", "")
    goarch = env_extra.get("GOARCH", "")
    key = artifact_cache_key(package, goos=goos, goarch=goarch, source_hash=source_hash)
    name = "go-" + package.replace("./", "").replace("/", "-") + "-" + key[:24]
    cached = CACHE_ROOT / name
    checksum_path = CACHE_ROOT / f"{name}.sha256"
    with _cache_lock(name):
        check_deadline(deadline, f"go build {package}")
        cached_ok = False
        if cached.exists() and cached.stat().st_size > 0:
            try:
                expected = checksum_path.read_text(encoding="ascii").strip()
                cached_ok = bool(expected) and hashlib.sha256(cached.read_bytes()).hexdigest() == expected
            except OSError:
                cached_ok = False
        if not cached_ok:
            env = clean_env(env_extra)
            goflags = os.environ.get("GOFLAGS")
            if goflags:
                env["GOFLAGS"] = goflags
            CACHE_ROOT.mkdir(parents=True, exist_ok=True)
            fd, temp_name = tempfile.mkstemp(prefix=f".{name}-", dir=str(CACHE_ROOT))
            os.close(fd)
            temp = Path(temp_name)
            try:
                run(
                    ["go", "build", "-tags", "e2e", "-o", str(temp), package],
                    cwd=REPO_ROOT,
                    timeout=300,
                    env=env,
                    deadline=deadline,
                )
                temp.chmod(0o755)
                data = temp.read_bytes()
                os.replace(temp, cached)
                _atomic_write(checksum_path, (hashlib.sha256(data).hexdigest() + "\n").encode("ascii"), 0o600)
            finally:
                temp.unlink(missing_ok=True)
        _atomic_copy(cached, output)
        output.chmod(0o755)


def _write_verified_binary(output: Path, data: bytes, arch: str) -> None:
    _verify_sha256(data, _expected_binary_sha(arch), f"restic {RESTIC_VERSION} linux/{arch} binary")
    _atomic_write(output, data)


def _download(url: str, destination: Path, *, deadline: float | None = None) -> None:
    timeout = bounded_timeout(300, deadline, "restic download")
    check_deadline(deadline, "restic download")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=timeout) as response:
        with open(destination, "wb") as handle:
            while True:
                check_deadline(deadline, "restic download")
                try:
                    chunk = response.read(1024 * 1024)
                except TypeError:
                    handle.write(response.read())
                    break
                if not chunk:
                    break
                handle.write(chunk)
    check_deadline(deadline, "restic download")


def _restic_cache_path(arch: str) -> Path:
    base = f"restic-linux-{arch}"
    archive_sha = _expected_archive_sha(arch)
    if archive_sha:
        return CACHE_ROOT / f"{base}-{archive_sha[:16]}"
    return CACHE_ROOT / base


def _extract_uc_binary(archive_path: Path) -> bytes:
    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            member = next((item for item in archive.getmembers() if item.name == "uc"), None)
            if member is None:
                raise HarnessError("uncloud uc archive does not contain uc binary")
            if not member.isfile():
                raise HarnessError("uncloud uc archive member uc is not a regular file")
            extracted = archive.extractfile(member)
            if extracted is None:
                raise HarnessError("uncloud uc archive member uc is unreadable")
            return extracted.read()
    except HarnessError:
        raise
    except (OSError, tarfile.TarError) as error:
        raise HarnessError(f"failed to extract uncloud uc archive: {error}") from error


def _ensure_uc(output: Path, platform_key: str, *, deadline: float | None = None) -> None:
    check_deadline(deadline, f"uc {platform_key} artifact")
    binary_sha = _expected_uc_binary_sha(platform_key)
    if output.exists():
        _verify_sha256(output.read_bytes(), binary_sha, f"uc v{UC_VERSION} {platform_key} binary")
        return
    archive_sha = _expected_uc_archive_sha(platform_key)
    if not archive_sha:
        raise HarnessError(
            f"no pinned uncloud v{UC_VERSION} uc archive checksum for {platform_key}; "
            f"set FUDGE_E2E_UC_ARCHIVE_SHA256_{platform_key.upper()}"
        )
    cached = _uc_cache_path(platform_key)
    with _cache_lock(f"uc-{platform_key}"):
        check_deadline(deadline, f"uc {platform_key} artifact")
        if cached.exists():
            data = cached.read_bytes()
            _verify_sha256(data, binary_sha, f"uc v{UC_VERSION} {platform_key} binary")
            _atomic_write(output, data)
            return
        url = f"https://github.com/psviderski/uncloud/releases/download/v{UC_VERSION}/uc_{platform_key}.tar.gz"
        CACHE_ROOT.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=f".uc-{platform_key}-", suffix=".tar.gz", dir=str(CACHE_ROOT))
        os.close(fd)
        archive_path = Path(temp_name)
        try:
            _download(url, archive_path, deadline=deadline)
            archive_data = archive_path.read_bytes()
            _verify_sha256(
                archive_data,
                archive_sha,
                f"uc v{UC_VERSION} {platform_key} archive",
            )
            binary = _extract_uc_binary(archive_path)
            _verify_sha256(binary, binary_sha, f"uc v{UC_VERSION} {platform_key} binary")
            _atomic_write(cached, binary)
            _atomic_write(output, binary)
        except HarnessError:
            raise
        except Exception as error:
            raise HarnessError(f"failed to fetch uncloud uc for {platform_key}: {error}") from error
        finally:
            archive_path.unlink(missing_ok=True)


def _ensure_restic(output: Path, arch: str, *, deadline: float | None = None) -> None:
    check_deadline(deadline, f"restic {arch} artifact")
    if output.exists():
        _write_verified_binary(output, output.read_bytes(), arch)
        return
    cached = _restic_cache_path(arch)
    legacy = CACHE_ROOT / f"restic-linux-{arch}"
    with _cache_lock(f"restic-linux-{arch}"):
        check_deadline(deadline, f"restic {arch} artifact")
        for candidate in (legacy, cached):
            if candidate.exists():
                data = candidate.read_bytes()
                _write_verified_binary(output, data, arch)
                return
        url = f"https://github.com/restic/restic/releases/download/v{RESTIC_VERSION}/restic_{RESTIC_VERSION}_linux_{arch}.bz2"
        CACHE_ROOT.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=f".restic-{arch}-", suffix=".bz2", dir=str(CACHE_ROOT))
        os.close(fd)
        compressed = Path(temp_name)
        try:
            _download(url, compressed, deadline=deadline)
            archive = compressed.read_bytes()
            expected_archive = _expected_archive_sha(arch)
            if expected_archive:
                _verify_sha256(archive, expected_archive, f"restic {RESTIC_VERSION} linux/{arch} archive")
            try:
                binary = bz2.decompress(archive)
            except OSError as error:
                raise HarnessError(f"failed to decompress restic for {arch}: {error}") from error
            _verify_sha256(binary, _expected_binary_sha(arch), f"restic {RESTIC_VERSION} linux/{arch} binary")
            _atomic_write(cached, binary)
            _write_verified_binary(output, binary, arch)
        except HarnessError:
            raise
        except Exception as error:
            raise HarnessError(f"failed to fetch restic for {arch}: {error}") from error
        finally:
            compressed.unlink(missing_ok=True)


class Artifacts:
    def __init__(self, workdir: Path) -> None:
        self.bin_dir = Path(workdir) / "bin"
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.fudgectl = self.bin_dir / "fudgectl"
        self.fudge_amd64 = self.bin_dir / "fudge-linux-amd64"
        self.fudge_arm64 = self.bin_dir / "fudge-linux-arm64"
        self.restic_amd64 = self.bin_dir / "restic-linux-amd64"
        self.restic_arm64 = self.bin_dir / "restic-linux-arm64"
        self.uc = self.bin_dir / "uc"
        self.gateway = self.bin_dir / "fudge-s3gw"
        self.arches: tuple[str, ...] = ()
        self.fudge_sha256: dict[str, str] = {}
        self.restic_sha256: dict[str, str] = {}

    def build(self, *, arches: tuple[str, ...] | None = None, deadline: float | None = None) -> "Artifacts":
        check_deadline(deadline, "artifact build")
        selected = tuple(arches) if arches is not None else ("amd64", "arm64")
        for arch in selected:
            if arch not in ("amd64", "arm64"):
                raise HarnessError(f"unsupported restic/fudge architecture: {arch}")
        self.arches = selected
        source_hash = go_source_hash()
        tasks: list[tuple[str, object]] = [
            (f"go build ./cmd/fudgectl", lambda: _go_build(self.fudgectl, "./cmd/fudgectl", deadline=deadline, source_hash=source_hash)),
            (f"go build ./cmd/fudge-s3gw", lambda: _go_build(self.gateway, "./cmd/fudge-s3gw", deadline=deadline, source_hash=source_hash)),
        ]
        fudge_paths = {"amd64": self.fudge_amd64, "arm64": self.fudge_arm64}
        restic_paths = {"amd64": self.restic_amd64, "arm64": self.restic_arm64}
        for arch in selected:
            output = fudge_paths[arch]
            tasks.append((
                f"go build ./cmd/fudge linux/{arch}",
                lambda output=output, arch=arch: _go_build(
                    output, "./cmd/fudge", {"GOOS": "linux", "GOARCH": arch},
                    deadline=deadline, source_hash=source_hash,
                ),
            ))
            restic_output = restic_paths[arch]
            tasks.append((
                f"restic linux/{arch}",
                lambda restic_output=restic_output, arch=arch: _ensure_restic(restic_output, arch, deadline=deadline),
            ))
        uc_platform = host_uc_platform()
        tasks.append((
            f"uc {uc_platform}",
            lambda: _ensure_uc(self.uc, uc_platform, deadline=deadline),
        ))
        if len(tasks) <= 1:
            for _name, fn in tasks:
                fn()
        else:
            errors: list[str] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(tasks))) as pool:
                futures = {pool.submit(fn): name for name, fn in tasks}
                for future in concurrent.futures.as_completed(futures):
                    try:
                        future.result()
                    except Exception as error:
                        errors.append(f"{futures[future]}: {error}")
            if errors:
                raise HarnessError("; ".join(errors))
        self.fudge_sha256 = {
            arch: _sha256_hex(fudge_paths[arch].read_bytes())
            for arch in selected
        }
        self.restic_sha256 = {
            arch: _sha256_hex(restic_paths[arch].read_bytes())
            for arch in selected
        }
        return self

    def env(self) -> dict[str, str]:
        env = {
            "FUDGE_VERSION": fudge_version(),
            "FUDGE_RESTIC_VERSION": RESTIC_VERSION,
            "FUDGE_FUDGE_BINARY_AMD64": str(self.fudge_amd64),
            "FUDGE_FUDGE_BINARY_ARM64": str(self.fudge_arm64),
            "FUDGE_RESTIC_BINARY_AMD64": str(self.restic_amd64),
            "FUDGE_RESTIC_BINARY_ARM64": str(self.restic_arm64),
            "FUDGE_UC_BIN": str(self.uc),
        }
        for arch, digest in self.fudge_sha256.items():
            env[f"FUDGE_FUDGE_SHA256_{arch.upper()}"] = digest
        for arch, digest in self.restic_sha256.items():
            env[f"FUDGE_RESTIC_SHA256_{arch.upper()}"] = digest
        return env
