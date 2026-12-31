"""Manage the operator-side scoped S3 gateway for one e2e invocation."""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from harness.session import Fixture
from harness.ssh import HarnessError, FailClosed, bounded_timeout, check_deadline, clean_env


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


_OPERATOR_TAILSCALE_IP_CACHE: dict[str, str] = {}


def clear_operator_tailscale_ip_cache() -> None:
    _OPERATOR_TAILSCALE_IP_CACHE.clear()


def operator_tailscale_ip(deadline: float | None = None) -> str:
    override = os.environ.get("FUDGE_E2E_OPERATOR_IP")
    if override:
        return override
    cached = _OPERATOR_TAILSCALE_IP_CACHE.get("ip")
    if cached:
        return cached
    timeout = bounded_timeout(15, deadline, "operator tailscale IP lookup")
    try:
        result = subprocess.run(
            ["tailscale", "ip", "-4"],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=clean_env(),
        )
        if result.returncode == 0 and result.stdout.strip():
            address = result.stdout.strip().splitlines()[0]
            _OPERATOR_TAILSCALE_IP_CACHE["ip"] = address
            return address
    except Exception:
        pass
    raise FailClosed("could not determine operator Tailscale IPv4 (set FUDGE_E2E_OPERATOR_IP)")


@dataclass(frozen=True)
class ScopedCredentials:
    prod_access_key: str
    prod_secret_key: str
    peer_access_key: str
    peer_secret_key: str
    drill_access_key: str
    drill_secret_key: str
    live_access_key: str
    live_secret_key: str


class Gateway:
    MAX_BIND_ATTEMPTS = 3

    def __init__(self, fixture: Fixture, binary: Path, *, deadline: float | None = None) -> None:
        self.fixture = fixture
        self.binary = Path(binary)
        self.listen_port = free_port()
        self.admin_port = free_port()
        self.operator_ip = operator_tailscale_ip(deadline)
        self.admin_token = secrets.token_hex(16)
        self.config_path = fixture.workdir / "gateway.json"
        self.process: subprocess.Popen | None = None
        self.log_path = fixture.workdir / "gateway.log"
        self.creds = self._make_credentials()
        self.deadline = deadline

    def _allocate_ports(self) -> None:
        self.listen_port = free_port()
        self.admin_port = free_port()

    @property
    def endpoint(self) -> str:
        return f"http://{self.operator_ip}:{self.listen_port}"

    def _make_credentials(self) -> ScopedCredentials:
        prefix = self.fixture.production_prefix
        return ScopedCredentials(
            prod_access_key="gw-prod-" + secrets.token_hex(4),
            prod_secret_key=secrets.token_hex(16),
            peer_access_key="gw-peer-" + secrets.token_hex(4),
            peer_secret_key=secrets.token_hex(16),
            drill_access_key="gw-drill-" + secrets.token_hex(4),
            drill_secret_key=secrets.token_hex(16),
            live_access_key="gw-live-" + secrets.token_hex(4),
            live_secret_key=secrets.token_hex(16),
        )

    def _config(self) -> dict:
        prefix = self.fixture.production_prefix + "/"
        live_prefix = prefix + "live/" + self.fixture.env_staging + "/"
        session = self.fixture.session
        credentials = {
            self.creds.prod_access_key: {
                "secret": self.creds.prod_secret_key,
                "rules": [{"prefix": prefix, "read": True, "write": True}],
            },
            self.creds.peer_access_key: {
                "secret": self.creds.peer_secret_key,
                "rules": [
                    {"prefix": prefix + "runs/", "read": True, "write": False, "list": False},
                    {"prefix": prefix + "runs/tombstones/", "read": True, "write": False, "list": True},
                    {"prefix": prefix + "restic/", "read": True, "write": False, "list": True},
                    {
                        "prefix": prefix + "locks/lease.json",
                        "exact": True,
                        "read": True,
                        "write": False,
                    },
                    {
                        "prefix": prefix + "restic/data/",
                        "read": False,
                        "write": True,
                        "delete": False,
                        "list": False,
                    },
                    {
                        "prefix": prefix + "restic/index/",
                        "read": False,
                        "write": True,
                        "delete": False,
                        "list": False,
                    },
                    {
                        "prefix": prefix + "restic/snapshots/",
                        "read": False,
                        "write": True,
                        "delete": False,
                        "list": False,
                    },
                    {
                        "prefix": prefix + "restic/locks/",
                        "read": False,
                        "write": True,
                        "delete": True,
                        "list": False,
                    },
                ],
            },
            self.creds.drill_access_key: {
                "secret": self.creds.drill_secret_key,
                "rules": [
                    {"prefix": prefix + "runs/", "read": True, "write": False},
                    {"prefix": prefix + "drills/", "read": True, "write": False},
                    {"prefix": prefix + "restic/", "read": True, "write": False},
                    {
                        "prefix": prefix + "locks/lease.json",
                        "exact": True,
                        "read": True,
                        "write": False,
                    },
                ],
            },
            self.creds.live_access_key: {
                "secret": self.creds.live_secret_key,
                "rules": [
                    {"prefix": prefix + "runs/", "read": True, "write": False},
                    {"prefix": prefix + "drills/", "read": True, "write": False},
                    {"prefix": prefix + "restic/", "read": True, "write": False},
                    {
                        "prefix": prefix + "locks/lease.json",
                        "exact": True,
                        "read": True,
                        "write": False,
                    },
                    {"prefix": live_prefix, "read": True, "write": True},
                ],
            },
        }
        return {
            "listen_addr": f"{self.operator_ip}:{self.listen_port}",
            "admin_listen_addr": f"127.0.0.1:{self.admin_port}",
            "allow_non_loopback_listen": True,
            "admin_token": self.admin_token,
            "upstream_endpoint": session["s3_endpoint"],
            "upstream_bucket": session["s3_bucket"],
            "upstream_access_key": session["s3_access_key"],
            "upstream_secret_key": session["s3_access_secret"],
            "upstream_region": "us-east-1",
            "prefix": self.fixture.upstream_prefix,
            "logical_bucket": self.fixture.logical_bucket,
            "credentials": credentials,
        }

    def admin(self, path: str, *, method: str = "GET") -> dict:
        timeout = 30
        if self.deadline is not None:
            check_deadline(self.deadline, "gateway admin request")
            timeout = bounded_timeout(30, self.deadline, "gateway admin request")
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.admin_port}{path}",
            method=method,
            headers={"X-Admin-Token": self.admin_token},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode())

    def _write_config(self) -> None:
        self.fixture.workdir.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.config_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(self._config(), handle, indent=2)
        self.config_path.chmod(0o600)

    def _start_once(self) -> None:
        self._write_config()
        log = open(self.log_path, "w", encoding="utf-8")
        try:
            self.process = subprocess.Popen(
                [str(self.binary), "--config", str(self.config_path)],
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                env=clean_env(),
            )
        finally:
            log.close()
        deadline = time.monotonic() + 20
        if self.deadline is not None:
            deadline = min(deadline, self.deadline)
        while time.monotonic() < deadline:
            check_deadline(self.deadline, "gateway readiness")
            if self.process.poll() is not None:
                raise HarnessError(f"gateway exited early: {self.log_path.read_text()}")
            try:
                count = self.admin("/count")["objects"]
                if count != 0:
                    raise FailClosed(f"fresh logical bucket {self.fixture.logical_bucket} is not empty ({count} objects)")
                return
            except FailClosed:
                raise
            except Exception:
                time.sleep(0.2)
        raise HarnessError("gateway did not become ready")

    def start(self) -> None:
        for attempt in range(self.MAX_BIND_ATTEMPTS):
            if attempt > 0:
                self._allocate_ports()
            try:
                self._start_once()
                return
            except FailClosed:
                raise
            except HarnessError as error:
                log_text = ""
                try:
                    log_text = self.log_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    pass
                bind_failure = "address already in use" in log_text.lower() or "bind" in log_text.lower()
                if bind_failure and attempt + 1 < self.MAX_BIND_ATTEMPTS:
                    self.stop()
                    continue
                raise error

    def cleanup(self) -> int:
        deleted = self.admin("/cleanup", method="POST")["deleted"]
        remaining = self.admin("/count")["objects"]
        if remaining != 0:
            raise HarnessError(f"gateway cleanup left {remaining} objects")
        return int(deleted)

    def stop(self) -> None:
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
            self.process = None
