"""Materialize one IaC demo fixture for an e2e invocation."""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import tomllib
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from harness.build import Artifacts
from harness.gateway import Gateway
from harness.session import Fixture
from harness.ssh import FailClosed, HarnessError, check_deadline, clean_env, resolve_ssh_key

IAC_ROOT = Path(__file__).resolve().parents[1] / "iac"


def generate_ed25519(*, deadline: float | None = None) -> tuple[str, str]:
    """Return (public_key_b64_raw32, private_seed_b64_32) using cryptography."""
    check_deadline(deadline, "Ed25519 key generation")
    private_key = Ed25519PrivateKey.generate()
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    private_raw = private_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    check_deadline(deadline, "Ed25519 key generation")
    if len(public_raw) != 32 or len(private_raw) != 32:
        raise HarnessError("cryptography produced unexpected Ed25519 key lengths")
    return (
        base64.b64encode(public_raw).decode(),
        base64.b64encode(private_raw).decode(),
    )


def sign_ed25519_envelope(
    private_key_b64: str, domain: str, record: dict, *, deadline: float | None = None
) -> bytes:
    """Return a signed fudge/v1 envelope matching internal/sign.SignEnvelope."""
    check_deadline(deadline, "Ed25519 envelope signing")
    if not domain.strip() or any(char in domain for char in ("\x00", "\r", "\n")):
        raise HarnessError("signature domain is required and must not contain control characters")
    seed = base64.b64decode(private_key_b64)
    if len(seed) != 32:
        raise HarnessError("materialized signing seed must be 32 bytes")
    record_bytes = json.dumps(record, separators=(",", ":")).encode("utf-8")
    payload = domain.encode("utf-8") + b"\x00" + record_bytes
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(payload)
    check_deadline(deadline, "Ed25519 envelope signing")
    envelope = (
        b'{"schema":"fudge/v1","domain":'
        + json.dumps(domain).encode("utf-8")
        + b',"record":'
        + record_bytes
        + b',"signature":"'
        + base64.b64encode(signature)
        + b'"}\n'
    )
    return envelope


@dataclass
class Materialized:
    fixture: Fixture
    repo_dir: Path
    gateway: Gateway
    artifacts: Artifacts
    public_key: str
    private_key: str
    restic_password: str
    db_password: str
    admin_password: str
    bin_dir: Path
    known_hosts: Path
    uncloud_prod_config: Path
    uncloud_staging_config: Path
    home: Path
    deadline: float | None = None

    def uncloud_config_for(self, env_name: str) -> Path:
        if env_name == self.fixture.env_production:
            return self.uncloud_prod_config
        return self.uncloud_staging_config

    def base_env(self, env_name: str | None = None) -> dict[str, str]:
        env = clean_env()
        env["PATH"] = str(self.bin_dir) + ":" + env.get("PATH", os.environ.get("PATH", ""))
        env["HOME"] = str(self.home)
        env["UNCLOUD_CONFIG"] = str(self.uncloud_config_for(env_name or self.fixture.env_production))
        env["FUDGE_UC_BIN"] = str(self.bin_dir / "uc")
        env["FUDGE_ALLOW_INSECURE_S3"] = "1"
        env["FUDGE_E2E_TEST_MODE"] = "1"
        env["FUDGE_SSH_KNOWN_HOSTS"] = str(self.known_hosts)
        env["FUDGE_SSH_STRICT"] = "1"
        env["FUDGE_SSH_IDENTITY"] = str(resolve_ssh_key(self.fixture.workdir))
        env.update(self.artifacts.env())
        profile = self.fixture.profile
        if profile.db_password_env:
            env[profile.db_password_env] = self.db_password
        if profile.admin_password_env:
            env[profile.admin_password_env] = self.admin_password
        env["FUDGE_E2E_DB_PASSWORD"] = self.db_password
        env["FUDGE_E2E_ADMIN_PASSWORD"] = self.admin_password
        return env

    def sign_envelope(self, domain: str, record: dict) -> bytes:
        return sign_ed25519_envelope(self.private_key, domain, record, deadline=self.deadline)

    def dr_env(self, env_name: str | None = None, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = self.base_env(env_name)
        if env_name:
            env["ENV"] = env_name
            env["FUDGE_ENV"] = env_name
        if extra:
            env.update(extra)
        return env

    def _bounded_timeout(self, timeout: int) -> int:
        if self.deadline is None:
            return timeout
        remaining = self.deadline - time.monotonic()
        if remaining <= 1:
            raise HarnessError("Tier 3 suite exceeded its 15-minute budget")
        return max(1, int(min(timeout, remaining)))

    def run_dr(self, args: list[str], *, env_name: str | None = None, timeout: int = 900, check: bool = True):
        env = self.dr_env(env_name)
        from harness.ssh import run

        return run(
            ["./dr.sh", *args],
            cwd=self.repo_dir,
            env=env,
            timeout=self._bounded_timeout(timeout),
            check=check,
            deadline=self.deadline,
        )

    def run_script(self, script: str, args: list[str], *, env_name: str | None = None, timeout: int = 1200, check: bool = True):
        env = self.dr_env(env_name)
        from harness.ssh import run

        return run(
            [f"./{script}", *args],
            cwd=self.repo_dir,
            env=env,
            timeout=self._bounded_timeout(timeout),
            check=check,
            deadline=self.deadline,
        )

    def uc(self, context: str, args: list[str], *, input_text: str = "", timeout: int = 900, check: bool = True):
        env = self.base_env()
        from harness.ssh import run

        config_path = self.uncloud_prod_config if context == self.fixture.prod_context else self.uncloud_staging_config
        return run(
            [str(self.bin_dir / "uc"), "--uncloud-config", str(config_path), "-c", context, *args],
            cwd=self.repo_dir,
            env=env,
            input_text=input_text,
            timeout=self._bounded_timeout(timeout),
            check=check,
            deadline=self.deadline,
        )


def _toml_key(value: str) -> str:
    if value and all(ch.isalnum() or ch in "_-" for ch in value):
        return value
    return json.dumps(value, ensure_ascii=False)


def _toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    raise FailClosed(f"unsupported TOML value: {value!r}")


def _dump_toml(data: dict) -> str:
    lines: list[str] = []
    for key, value in data.items():
        if not isinstance(value, dict):
            lines.append(f"{_toml_key(key)} = {_toml_value(value)}")
    if lines:
        lines.append("")
    for key, value in data.items():
        if not isinstance(value, dict):
            continue
        if any(isinstance(item, dict) for item in value.values()):
            for subkey, subvalue in value.items():
                if isinstance(subvalue, dict):
                    lines.append(f"[{_toml_key(key)}.{_toml_key(subkey)}]")
                    for child_key, child_value in subvalue.items():
                        lines.append(f"{_toml_key(child_key)} = {_toml_value(child_value)}")
                    lines.append("")
        else:
            lines.append(f"[{_toml_key(key)}]")
            for child_key, child_value in value.items():
                lines.append(f"{_toml_key(child_key)} = {_toml_value(child_value)}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _patch_toml(path: Path, mutate) -> None:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    mutate(data)
    path.write_text(_dump_toml(data), encoding="utf-8")


def _set_yaml_scalar(path: Path, key: str, value: str, *, expected: str | None = None, replace_all: bool = False) -> None:
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    changed = 0
    for index, line in enumerate(lines):
        stripped = line.lstrip()
        if not stripped.startswith(f"{key}:"):
            continue
        prefix_len = len(line) - len(stripped)
        current = stripped.split(":", 1)[1].strip()
        if expected is not None and current != expected:
            continue
        ending = "\n" if line.endswith("\n") else ""
        lines[index] = line[:prefix_len] + f"{key}: {value}{ending}"
        changed += 1
        if not replace_all:
            break
    if changed == 0:
        raise FailClosed(f"{path.name}: no YAML key {key!r} matched expected value")
    path.write_text("".join(lines), encoding="utf-8")

def _write_secret(path: Path, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    path.chmod(0o600)


def materialize(
    fixture: Fixture,
    gateway: Gateway,
    artifacts: Artifacts,
    *,
    known_hosts: Path,
    uncloud_prod_config: Path,
    uncloud_staging_config: Path,
    home: Path,
    deadline: float | None = None,
) -> Materialized:
    profile = fixture.profile
    repo_dir = fixture.workdir / "iac"
    if repo_dir.exists():
        shutil.rmtree(repo_dir)
    shutil.copytree(IAC_ROOT / profile.name, repo_dir)
    for env_file in repo_dir.glob("env.*.sh"):
        env_file.unlink()
    bin_dir = fixture.workdir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    for name, target in (
        ("fudgectl", artifacts.fudgectl),
        ("uc", artifacts.uc),
    ):
        link = bin_dir / name
        if link.resolve() == target.resolve():
            link.chmod(0o755)
            continue
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(target)
    public_key, private_key = generate_ed25519(deadline=deadline)
    restic_password = "e2e-restic-" + secrets.token_hex(12)
    db_password = "e2e-db-" + secrets.token_hex(10)
    admin_password = "e2e-admin-" + secrets.token_hex(10)
    session = fixture.session

    base = repo_dir / "fudge.toml"
    def patch_base(data: dict) -> None:
        data["project"]["name"] = fixture.project
        data["signing"]["public_key"] = public_key
        data["drill"]["live_context"] = fixture.staging_context
        data["s3"]["endpoint"] = gateway.endpoint
        data["s3"]["bucket"] = fixture.logical_bucket
    _patch_toml(base, patch_base)

    production = repo_dir / "fudge.production.toml"
    # Patch host SSH targets by their declared machine names, preserving the
    # base config's explicit host keys rather than matching demo values.
    production_data = tomllib.loads(production.read_text(encoding="utf-8"))
    production_hosts = production_data.get("hosts", {})
    host_updates: dict[str, str] = {}
    for machine, host in production_hosts.items():
        if host.get("ssh") == profile.demo_prod_hosts[0]:
            host_updates[machine] = fixture.coordinator_host.ssh
    if fixture.peer_host is not None:
        for machine, host in production_hosts.items():
            if host.get("ssh") == profile.demo_prod_hosts[1]:
                host_updates[machine] = fixture.peer_host.ssh
    if not host_updates:
        raise FailClosed("fudge.production.toml: no production host SSH targets matched")
    def patch_production(data: dict) -> None:
        data["uncloud_context"] = fixture.prod_context
        for machine, ssh in host_updates.items():
            data["hosts"][machine]["ssh"] = ssh
        data["drill"]["host"] = fixture.drill_host.ssh
    _patch_toml(production, patch_production)

    staging = repo_dir / "fudge.staging.toml"
    def patch_staging(data: dict) -> None:
        data["uncloud_context"] = fixture.staging_context
        matched = False
        for machine, host in data.get("hosts", {}).items():
            if host.get("ssh") == profile.demo_staging_host:
                host["ssh"] = fixture.staging_host.ssh
                matched = True
        if not matched:
            raise FailClosed("fudge.staging.toml: no staging host SSH target matched")
    _patch_toml(staging, patch_staging)

    compose_prod = repo_dir / "compose.production.yaml"
    _set_yaml_scalar(compose_prod, "x-context", fixture.prod_context, expected=f"{profile.name}-prod")
    if fixture.single_host_production:
        primary, secondary = profile.prod_machines
        def patch_single_host(data: dict) -> None:
            data.get("hosts", {}).pop(secondary, None)
            for driver in data.get("drivers", {}).values():
                if isinstance(driver, dict) and driver.get("host") == secondary:
                    driver["host"] = primary
        _patch_toml(production, patch_single_host)
        _set_yaml_scalar(compose_prod, "x-machines", primary, expected=secondary, replace_all=True)
    compose_staging = repo_dir / "compose.staging.yaml"
    _set_yaml_scalar(compose_staging, "x-context", fixture.staging_context, expected=f"{profile.name}-staging")

    production_lines = [
        f'FUDGE_S3_WRITE_ACCESS_KEY_ID="{gateway.creds.prod_access_key}"',
        f'FUDGE_S3_WRITE_SECRET_ACCESS_KEY="{gateway.creds.prod_secret_key}"',
        f'FUDGE_S3_PEER_ACCESS_KEY_ID="{gateway.creds.peer_access_key}"',
        f'FUDGE_S3_PEER_SECRET_ACCESS_KEY="{gateway.creds.peer_secret_key}"',
        f'FUDGE_S3_READONLY_ACCESS_KEY_ID="{gateway.creds.drill_access_key}"',
        f'FUDGE_S3_READONLY_SECRET_ACCESS_KEY="{gateway.creds.drill_secret_key}"',
        f'RESTIC_PASSWORD="{restic_password}"',
        f'FUDGE_SIGNING_PRIVATE_KEY="{private_key}"',
        'FUDGE_ALLOW_INSECURE_S3="1"',
        'FUDGE_ALLOW_SHARED_RESTIC_KEYS="1"',
        'FUDGE_E2E_TEST_MODE="1"',
    ]
    if session.get("healthchecks_api_key") or session.get("healthchecks_ping_key"):
        production_lines.extend([
            f'HEALTHCHECKS_API_KEY="{session.get("healthchecks_api_key", "")}"',
            f'HEALTHCHECKS_PING_KEY="{session.get("healthchecks_ping_key", "")}"',
        ])
    production_lines.append("")
    production_env = "\n".join(production_lines)
    _write_secret(repo_dir / "env.production.sh", production_env)
    staging_env = "\n".join([
        f'FUDGE_S3_ACCESS_KEY_ID="{gateway.creds.live_access_key}"',
        f'FUDGE_S3_SECRET_ACCESS_KEY="{gateway.creds.live_secret_key}"',
        f'RESTIC_PASSWORD="{restic_password}"',
        'FUDGE_ALLOW_INSECURE_S3="1"',
        'FUDGE_ALLOW_SHARED_RESTIC_KEYS="1"',
        'FUDGE_E2E_TEST_MODE="1"',
        "",
    ])
    _write_secret(repo_dir / "env.staging.sh", staging_env)

    for script in repo_dir.glob("*.sh"):
        if script.name.startswith("env."):
            script.chmod(0o600)
            continue
        script.chmod(0o755)
    return Materialized(
        fixture=fixture,
        repo_dir=repo_dir,
        gateway=gateway,
        artifacts=artifacts,
        public_key=public_key,
        private_key=private_key,
        restic_password=restic_password,
        db_password=db_password,
        admin_password=admin_password,
        bin_dir=bin_dir,
        known_hosts=known_hosts,
        uncloud_prod_config=uncloud_prod_config,
        uncloud_staging_config=uncloud_staging_config,
        home=home,
        deadline=deadline,
    )
