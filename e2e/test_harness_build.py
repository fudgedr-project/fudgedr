"""Tests for e2e build artifacts, restic/uc downloads, and cache checks."""

from __future__ import annotations

import bz2
import hashlib
import os
import time

import pytest

import harness.build as build_mod
import harness.ssh as ssh_mod
from harness import build
from harness.ssh import HarnessError


def test_restic_binary_verification_fails_closed(tmp_path, monkeypatch):
    output = tmp_path / "restic-linux-amd64"
    payload = b"fake-restic-binary"
    digest = hashlib.sha256(payload).hexdigest()
    output.write_bytes(payload)
    monkeypatch.setenv("FUDGE_E2E_RESTIC_SHA256_AMD64", digest)
    build._ensure_restic(output, "amd64")
    assert output.read_bytes() == payload

    monkeypatch.setenv("FUDGE_E2E_RESTIC_SHA256_AMD64", "0" * 64)
    with pytest.raises(build.HarnessError, match="SHA-256 mismatch"):
        build._ensure_restic(output, "amd64")
    assert output.read_bytes() == payload


def test_restic_download_verifies_archive_and_binary(tmp_path, monkeypatch):
    output = tmp_path / "restic-linux-arm64"
    binary = b"fake-arm64-restic"
    archive = bz2.compress(binary)
    archive_sha = hashlib.sha256(archive).hexdigest()
    binary_sha = hashlib.sha256(binary).hexdigest()

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return archive

    monkeypatch.setattr(build.urllib.request, "urlopen", lambda url, timeout=None: FakeResponse())
    monkeypatch.setenv("FUDGE_E2E_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(build, "CACHE_ROOT", tmp_path / "cache")
    monkeypatch.setattr(build, "RESTIC_ARCHIVE_SHA256", {"testarch": archive_sha})
    monkeypatch.setattr(build, "RESTIC_BINARY_SHA256", {"testarch": binary_sha})
    build._ensure_restic(output, "testarch")
    assert output.read_bytes() == binary

    output.unlink()
    monkeypatch.setattr(build, "RESTIC_ARCHIVE_SHA256", {"testarch": "1" * 64})
    with pytest.raises(build.HarnessError, match="archive SHA-256 mismatch"):
        build._ensure_restic(output, "testarch")
    assert not output.exists()
    assert not output.with_suffix(output.suffix + ".bz2").exists()


def test_go_source_hash_and_artifact_cache_key_are_content_addressed(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "cmd" / "fudgectl").mkdir(parents=True)
    (repo / "internal" / "pkg").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/fudge\n\ngo 1.27\n", encoding="utf-8")
    (repo / "go.sum").write_text("", encoding="utf-8")
    (repo / "cmd" / "fudgectl" / "main.go").write_text("package main\n", encoding="utf-8")
    source = repo / "internal" / "pkg" / "x.go"
    source.write_text("package pkg\n", encoding="utf-8")
    test_source = repo / "internal" / "pkg" / "x_test.go"
    test_source.write_text("package pkg\n", encoding="utf-8")

    source_hash = build_mod.go_source_hash(repo)
    test_source.write_text("package pkg\n// test-only change\n", encoding="utf-8")
    assert build_mod.go_source_hash(repo) == source_hash
    (repo / "cmd" / "fudgectl" / "main_test.go").write_text("package main\n", encoding="utf-8")
    assert build_mod.go_source_hash(repo) == source_hash
    key = build_mod.artifact_cache_key("./cmd/fudgectl", repo_root=repo)
    assert len(key) >= 16
    assert build_mod.artifact_cache_key("./cmd/fudgectl", repo_root=repo) == key

    os.utime(source, (1, 1))
    assert build_mod.go_source_hash(repo) == source_hash
    assert build_mod.artifact_cache_key("./cmd/fudgectl", repo_root=repo) == key

    source.write_text("package pkg\n// changed\n", encoding="utf-8")
    assert build_mod.go_source_hash(repo) != source_hash
    assert build_mod.artifact_cache_key("./cmd/fudgectl", repo_root=repo) != key

    assert build_mod.artifact_cache_key("./cmd/fudgectl", goarch="amd64", repo_root=repo) != (
        build_mod.artifact_cache_key("./cmd/fudgectl", goarch="arm64", repo_root=repo)
    )
    assert build_mod.artifact_cache_key("./cmd/fudge", repo_root=repo) != (
        build_mod.artifact_cache_key("./cmd/fudgectl", repo_root=repo)
    )


def test_artifacts_env_sets_versions_and_sha256_pins(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "internal" / "flow").mkdir(parents=True)
    (repo / "internal" / "flow" / "context.go").write_text(
        'package flow\n\nconst Version = "9.8.7"\n', encoding="utf-8"
    )
    assert build_mod.fudge_version(repo) == "9.8.7"

    monkeypatch.setattr(build_mod, "go_source_hash", lambda: "source-hash")

    def fake_go_build(output, package, env_extra=None, **kwargs):
        output.write_bytes(f"{package}:{(env_extra or {}).get('GOARCH', 'host')}".encode())

    def fake_restic(output, arch, **kwargs):
        output.write_bytes(f"restic:{arch}".encode())

    def fake_uc(output, platform_key, **kwargs):
        output.write_bytes(f"uc:{platform_key}".encode())

    monkeypatch.setattr(build_mod, "_go_build", fake_go_build)
    monkeypatch.setattr(build_mod, "_ensure_restic", fake_restic)
    monkeypatch.setattr(build_mod, "_ensure_uc", fake_uc)
    artifacts = build_mod.Artifacts(tmp_path / "bin")
    artifacts.build(arches=("amd64", "arm64"))
    env = artifacts.env()
    assert env["FUDGE_VERSION"] == build_mod.fudge_version()
    assert env["FUDGE_RESTIC_VERSION"] == build_mod.RESTIC_VERSION
    assert env["FUDGE_UC_BIN"] == str(artifacts.uc)
    for arch in ("amd64", "arm64"):
        upper = arch.upper()
        assert env[f"FUDGE_FUDGE_BINARY_{upper}"] == str(artifacts.bin_dir / f"fudge-linux-{arch}")
        assert env[f"FUDGE_RESTIC_BINARY_{upper}"] == str(artifacts.bin_dir / f"restic-linux-{arch}")
        assert env[f"FUDGE_FUDGE_SHA256_{upper}"] == hashlib.sha256(
            artifacts.bin_dir.joinpath(f"fudge-linux-{arch}").read_bytes()
        ).hexdigest()
        assert env[f"FUDGE_RESTIC_SHA256_{upper}"] == hashlib.sha256(
            artifacts.bin_dir.joinpath(f"restic-linux-{arch}").read_bytes()
        ).hexdigest()


def test_artifact_build_enforces_deadline_before_work(tmp_path, monkeypatch):
    monkeypatch.setattr(build_mod, "_ensure_restic", lambda *args, **kwargs: None)
    monkeypatch.setattr(build_mod, "_ensure_uc", lambda *args, **kwargs: None)

    def fake_run(argv, **kwargs):
        ssh_mod.check_deadline(kwargs.get("deadline"), "build")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(build_mod, "run", fake_run)
    artifacts = build_mod.Artifacts(tmp_path / "bin")
    with pytest.raises(HarnessError, match="deadline"):
        artifacts.build(arches=("amd64",), deadline=time.monotonic() - 1)


def test_artifact_cache_verifies_restic_sha_on_hit(tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    cache.mkdir()
    monkeypatch.setenv("FUDGE_E2E_CACHE_DIR", str(cache))
    monkeypatch.setattr(build_mod, "CACHE_ROOT", cache)
    (cache / "restic-linux-amd64").write_bytes(b"corrupted-cache")
    output = tmp_path / "restic-linux-amd64"
    monkeypatch.setenv("FUDGE_E2E_RESTIC_SHA256_AMD64", hashlib.sha256(b"good-restic").hexdigest())
    with pytest.raises(build_mod.HarnessError, match="SHA-256 mismatch"):
        build_mod._ensure_restic(output, "amd64")
    assert not output.exists() or output.read_bytes() != b"corrupted-cache"


def test_download_enforces_deadline_without_network(tmp_path, monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("network must not be used after the deadline")

    monkeypatch.setattr(build_mod.urllib.request, "urlopen", unexpected)
    destination = tmp_path / "archive"
    with pytest.raises(HarnessError, match="deadline"):
        build_mod._download("https://example.invalid/archive", destination, deadline=time.monotonic() - 1)
    assert not destination.exists()


# Spec: TST-003
def test_uc_artifact_download_verifies_checksums_and_cache(tmp_path, monkeypatch):
    import io
    import tarfile

    binary = b"fake-uc-binary"
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("uc")
        info.size = len(binary)
        archive.addfile(info, io.BytesIO(binary))
    archive_data = buffer.getvalue()
    archive_sha = hashlib.sha256(archive_data).hexdigest()
    binary_sha = hashlib.sha256(binary).hexdigest()

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return archive_data

    cache = tmp_path / "cache"
    monkeypatch.setattr(build_mod, "CACHE_ROOT", cache)
    monkeypatch.setattr(build_mod.urllib.request, "urlopen", lambda url, timeout=None: FakeResponse())
    monkeypatch.setattr(build_mod, "UC_ARCHIVE_SHA256", {"testplat": archive_sha})
    monkeypatch.setattr(build_mod, "UC_BINARY_SHA256", {"testplat": binary_sha})
    output = tmp_path / "uc"
    build_mod._ensure_uc(output, "testplat")
    assert output.read_bytes() == binary

    output.unlink()
    monkeypatch.setattr(
        build_mod.urllib.request, "urlopen",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("cache hit must not download")),
    )
    build_mod._ensure_uc(output, "testplat")
    assert output.read_bytes() == binary

    output.unlink()
    build_mod._uc_cache_path("testplat").unlink()
    monkeypatch.setattr(build_mod.urllib.request, "urlopen", lambda url, timeout=None: FakeResponse())
    monkeypatch.setattr(build_mod, "UC_ARCHIVE_SHA256", {"testplat": "0" * 64})
    with pytest.raises(build_mod.HarnessError, match="archive SHA-256 mismatch"):
        build_mod._ensure_uc(output, "testplat")
    assert not output.exists()


# Spec: TST-003
def test_missing_capabilities_verifies_uc_artifact(tmp_path, monkeypatch):
    import conftest

    monkeypatch.setenv("FUDGE_E2E_UC_PLATFORM", "plan9_amd64")
    assert "no pinned uncloud" in (build_mod.uc_preflight_error() or "")
    cache = tmp_path / "cache"
    cache.mkdir()
    monkeypatch.setattr(build_mod, "CACHE_ROOT", cache)
    monkeypatch.setattr(build_mod, "UC_ARCHIVE_SHA256", {"testplat": "a" * 64})
    monkeypatch.setattr(build_mod, "UC_BINARY_SHA256", {"testplat": hashlib.sha256(b"good").hexdigest()})
    monkeypatch.setenv("FUDGE_E2E_UC_PLATFORM", "testplat")
    build_mod._uc_cache_path("testplat").write_bytes(b"corrupted")
    assert "SHA-256 mismatch" in (build_mod.uc_preflight_error() or "")

    monkeypatch.setattr(conftest.shutil, "which", lambda name: "/bin/true")
    monkeypatch.setattr(conftest, "load_session", lambda: {})
    monkeypatch.setattr(conftest.build_mod, "uc_preflight_error", lambda: "unsupported platform")
    assert conftest.missing_capabilities() == ["uc artifact (unsupported platform)"]
