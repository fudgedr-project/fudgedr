"""Tests for e2e materialization and ed25519 key generation."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

import harness.materialize as materialize_mod
from harness.ssh import HarnessError

from harness_test_support import _unit_fixture


def test_materialize_collapses_single_host_production(tmp_path, monkeypatch):
    fixture = _unit_fixture(
        tmp_path,
        monkeypatch,
        hosts=("root@100.64.0.1", "root@100.64.0.2"),
    )
    assert fixture.single_host_production is True
    ssh_key = tmp_path / "id_ed25519"
    ssh_key.write_text("fake-key\n", encoding="utf-8")
    monkeypatch.setenv("FUDGE_E2E_SSH_KEY", str(ssh_key))
    monkeypatch.setattr(materialize_mod, "generate_ed25519", lambda **kwargs: ("pub", "priv"))
    gateway = SimpleNamespace(
        endpoint="http://127.0.0.1:18080",
        creds=SimpleNamespace(
            prod_access_key="prod-key",
            prod_secret_key="prod-secret",
            peer_access_key="peer-key",
            peer_secret_key="peer-secret",
            drill_access_key="drill-key",
            drill_secret_key="drill-secret",
            live_access_key="live-key",
            live_secret_key="live-secret",
        ),
    )
    artifacts = SimpleNamespace(fudgectl=Path("/bin/true"), uc=Path("/bin/true"), env=lambda: {})
    mat = materialize_mod.materialize(
        fixture,
        gateway,
        artifacts,
        known_hosts=tmp_path / "known_hosts",
        uncloud_prod_config=tmp_path / "prod.yaml",
        uncloud_staging_config=tmp_path / "staging.yaml",
        home=tmp_path / "home",
    )
    production = (mat.repo_dir / "fudge.production.toml").read_text(encoding="utf-8")
    assert "[hosts.nextcloud-prod-2]" not in production
    assert 'host = "nextcloud-prod-2"' not in production
    assert production.count('host = "nextcloud-prod-1"') == 3
    assert f'ssh = "{fixture.coordinator_host.ssh}"' in production
    assert f'host = "{fixture.drill_host.ssh}"' in production
    compose = (mat.repo_dir / "compose.production.yaml").read_text(encoding="utf-8")
    assert "x-machines: nextcloud-prod-2" not in compose
    assert compose.count("x-machines: nextcloud-prod-1") == 2
    staging = (mat.repo_dir / "fudge.staging.toml").read_text(encoding="utf-8")
    assert f'ssh = "{fixture.staging_host.ssh}"' in staging
    assert mat.base_env()["FUDGE_ALLOW_INSECURE_S3"] == "1"
    assert (mat.bin_dir / "uc").resolve() == Path("/bin/true").resolve()
    for env_name in ("env.production.sh", "env.staging.sh"):
        assert 'FUDGE_ALLOW_INSECURE_S3="1"' in (mat.repo_dir / env_name).read_text(encoding="utf-8")


def test_generate_ed25519_and_sign_envelope_without_subprocess():
    public, private = materialize_mod.generate_ed25519()
    public_raw = base64.b64decode(public)
    seed = base64.b64decode(private)
    assert len(public_raw) == 32
    assert len(seed) == 32
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    assert private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) == public_raw
    envelope = materialize_mod.sign_ed25519_envelope(
        private, "quiesce_state", {"phase": "stopped"}
    )
    assert envelope.endswith(b"\n")

    with pytest.raises(HarnessError, match="deadline"):
        materialize_mod.generate_ed25519(deadline=time.monotonic() - 1)
    with pytest.raises(HarnessError, match="deadline"):
        materialize_mod.sign_ed25519_envelope(
            private, "quiesce_state", {"phase": "stopped"}, deadline=time.monotonic() - 1
        )


def test_sign_ed25519_envelope_roundtrip_and_tamper_rejection():
    public_b64, private_b64 = materialize_mod.generate_ed25519()
    record = {"run_id": "run-1", "status": "committed"}
    envelope = materialize_mod.sign_ed25519_envelope(private_b64, "run_record", record)
    assert envelope.endswith(b"\n")
    payload = json.loads(envelope)
    assert list(payload) == ["schema", "domain", "record", "signature"]
    assert payload["schema"] == "fudge/v1"
    assert payload["domain"] == "run_record"
    assert payload["record"] == record
    record_bytes = json.dumps(record, separators=(",", ":")).encode("utf-8")
    signature = base64.b64decode(payload["signature"])
    public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64))
    public_key.verify(signature, b"run_record\x00" + record_bytes)

    tampered_record = dict(record, status="failed")
    tampered_bytes = json.dumps(tampered_record, separators=(",", ":")).encode("utf-8")
    with pytest.raises(InvalidSignature):
        public_key.verify(signature, b"run_record\x00" + tampered_bytes)
    with pytest.raises(InvalidSignature):
        public_key.verify(signature, b"drill_marker:offline\x00" + record_bytes)
