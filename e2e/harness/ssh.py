"""SSH, subprocess, and filesystem helpers for the e2e harness."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


class HarnessError(RuntimeError):
    pass


# ssh-keyscan opens unauthenticated connections that trigger OpenSSH
# PerSourcePenalties on repeated scans; cache per-IP scans within the process.
_KNOWN_HOSTS_CACHE: dict[tuple[int, str], tuple[float, str]] = {}
_KNOWN_HOSTS_CACHE_TTL = 600.0
_KNOWN_HOSTS_CACHE_LOCK = threading.Lock()


class FailClosed(HarnessError):
    """Pre-test identity, ownership, cleanup, or baseline failure."""


def check_deadline(deadline: float | None, what: str = "operation") -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise HarnessError(f"e2e hard deadline exceeded before {what}")


def bounded_timeout(timeout: int | float, deadline: float | None, what: str = "operation") -> int:
    if deadline is None:
        return max(1, int(timeout))
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise HarnessError(f"e2e hard deadline exceeded before {what}")
    return max(1, int(min(timeout, remaining)))


def _is_inline_key(raw: str) -> bool:
    return "-----BEGIN" in raw or "\n" in raw


def resolve_ssh_key(workdir: Path | None = None) -> Path:
    """Resolve FUDGE_E2E_SSH_KEY as a path or inline private-key content.

    Checks process environment first, then FUDGE_E2E_CREDENTIALS_FILE (mode 0600).
    Inline secret content is materialized to a 0600 file inside the fixture
    workdir so it is removed with the workdir during teardown.
    """
    raw = os.environ.get("FUDGE_E2E_SSH_KEY")
    if not raw:
        from harness.session import credentials_file_value

        try:
            raw = credentials_file_value("FUDGE_E2E_SSH_KEY")
        except RuntimeError as error:
            raise FailClosed(str(error)) from error
    if not raw:
        raise FailClosed(
            "FUDGE_E2E_SSH_KEY is required (set in FUDGE_E2E_CREDENTIALS_FILE or env as a path or inline private-key content)"
        )
    if _is_inline_key(raw):
        if workdir is None:
            raise HarnessError("inline FUDGE_E2E_SSH_KEY requires a workdir")
        workdir = Path(workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        key_path = workdir / "id_ed25519"
        content = raw if raw.endswith("\n") else raw + "\n"
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        key_path.chmod(0o600)
        return key_path
    path = Path(raw).expanduser()
    if not path.exists():
        raise FailClosed(
            f"FUDGE_E2E_SSH_KEY path does not exist and is not inline private-key content: {path}"
        )
    return path


def run(
    argv: list[str],
    *,
    input_text: str | bytes | None = None,
    timeout: int = 300,
    check: bool = True,
    env: dict[str, str] | None = None,
    cwd: Path | str | None = None,
    deadline: float | None = None,
) -> subprocess.CompletedProcess:
    check_deadline(deadline, shlex.join(argv[:2]))
    effective_timeout = bounded_timeout(timeout, deadline, shlex.join(argv[:2]))
    text_input = isinstance(input_text, str) or input_text is None
    try:
        completed = subprocess.run(
            argv,
            input=input_text,
            capture_output=True,
            text=text_input,
            timeout=effective_timeout,
            env=env,
            cwd=str(cwd) if cwd else None,
        )
    except subprocess.TimeoutExpired:
        check_deadline(deadline, shlex.join(argv[:2]))
        raise
    check_deadline(deadline, shlex.join(argv[:2]))
    if check and completed.returncode != 0:
        stdout = completed.stdout if text_input else completed.stdout.decode(errors="replace")
        stderr = completed.stderr if text_input else completed.stderr.decode(errors="replace")
        raise HarnessError(
            f"command failed: {shlex.join(argv)} exit={completed.returncode}\n"
            f"stdout={stdout[-4000:]}\nstderr={stderr[-4000:]}"
        )
    return completed


class SSH:
    def __init__(self, workdir: Path, known_hosts: Path | None = None) -> None:
        self.workdir = Path(workdir)
        self.known_hosts = known_hosts
        self.ssh_bin = os.environ.get("FUDGE_E2E_SSH_BIN", "ssh")
        self.deadline: float | None = None
        self.identity_path: Path | None = None
        self._control_dir: Path | None = None
        self._control_path: str | None = None
        self._control_targets: set[str] = set()
        self._control_lock = threading.Lock()

    def _control_path_template(self) -> str:
        if self._control_path is None:
            with self._control_lock:
                if self._control_path is None:
                    # OpenSSH limits ControlPath to 104 bytes after %C expands to a
                    # 40-character hash; use a short /tmp base instead of long TMPDIRs.
                    base = "/tmp" if Path("/tmp").is_dir() else None
                    directory = Path(tempfile.mkdtemp(prefix="fudge-ssh-", dir=base))
                    directory.chmod(0o700)
                    self._control_dir = directory
                    self._control_path = str(directory / "%C")
        return self._control_path

    def close(self) -> None:
        directory = self._control_dir
        control_path = self._control_path
        targets = sorted(self._control_targets)
        self._control_dir = None
        self._control_path = None
        self._control_targets = set()
        if directory is not None:
            if control_path is not None:
                for target in targets:
                    try:
                        subprocess.run(
                            [
                                self.ssh_bin,
                                "-o", "BatchMode=yes",
                                "-o", f"ControlPath={control_path}",
                                "-O", "exit",
                                target,
                            ],
                            capture_output=True,
                            text=True,
                            timeout=5,
                            check=False,
                        )
                    except Exception:
                        pass
            shutil.rmtree(directory, ignore_errors=True)

    def __enter__(self) -> "SSH":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def identity(self) -> Path:
        if self.identity_path is None:
            self.identity_path = resolve_ssh_key(self.workdir)
        return self.identity_path

    def pin_hosts(self, ips: list[str], port: int = 22, *, deadline: float | None = None) -> Path:
        known = self.workdir / "known_hosts"
        effective = self.deadline
        if deadline is not None and (effective is None or deadline < effective):
            effective = deadline
        check_deadline(effective, "ssh host key scan")

        def scan(ip: str) -> tuple[str, str]:
            check_deadline(effective, f"ssh-keyscan for {ip}")
            cache_key = (port, ip)
            with _KNOWN_HOSTS_CACHE_LOCK:
                cached = _KNOWN_HOSTS_CACHE.get(cache_key)
            if cached is not None and time.monotonic() - cached[0] < _KNOWN_HOSTS_CACHE_TTL:
                return ip, cached[1]
            result = run(
                ["ssh-keyscan", "-t", "ed25519", "-p", str(port), "-T", "10", ip],
                timeout=30, check=False, deadline=effective, env=clean_env(),
            )
            if result.returncode != 0 or not result.stdout.strip():
                raise FailClosed(f"ssh-keyscan failed for {ip}: {result.stderr}")
            with _KNOWN_HOSTS_CACHE_LOCK:
                _KNOWN_HOSTS_CACHE[cache_key] = (time.monotonic(), result.stdout)
            return ip, result.stdout

        lines: dict[str, str] = {}
        errors: list[str] = []
        if ips:
            with ThreadPoolExecutor(max_workers=len(ips)) as executor:
                futures = [(ip, executor.submit(scan, ip)) for ip in ips]
                for ip, future in futures:
                    try:
                        _, text = future.result()
                    except Exception as error:
                        errors.append(str(error))
                    else:
                        lines[ip] = text
        if errors:
            raise FailClosed("; ".join(errors))
        known.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(known, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("".join(lines[ip] for ip in ips))
        known.chmod(0o600)
        self.known_hosts = known
        return known

    def argv(self, target: str, command: str) -> list[str]:
        self._control_targets.add(target)
        argv = [
            self.ssh_bin,
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=3",
            "-o", "ControlMaster=auto",
            "-o", f"ControlPath={self._control_path_template()}",
            "-o", "ControlPersist=120s",
        ]
        identity = self.identity()
        if identity.exists():
            argv.extend(["-i", str(identity), "-o", "IdentitiesOnly=yes"])
        if self.known_hosts is not None:
            argv.extend([
                "-o", f"UserKnownHostsFile={self.known_hosts}",
                "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "StrictHostKeyChecking=yes",
            ])
        argv.extend([target, command])
        return argv

    def run(
        self,
        target: str,
        command: str,
        *,
        input_text: str | bytes | None = None,
        timeout: int = 300,
        check: bool = True,
        env: dict[str, str] | None = None,
        deadline: float | None = None,
    ) -> subprocess.CompletedProcess:
        effective = self.deadline
        if deadline is not None and (effective is None or deadline < effective):
            effective = deadline
        return run(
            self.argv(target, command),
            input_text=input_text,
            timeout=timeout,
            check=check,
            env=env if env is not None else clean_env(),
            deadline=effective,
        )

    def output(self, target: str, command: str, *, timeout: int = 120) -> str:
        result = self.run(target, command, timeout=timeout)
        return result.stdout.strip()

    def write_file(
        self,
        target: str,
        path: str,
        content: bytes | str,
        *,
        mode: int = 0o600,
        uid_gid: str | None = None,
        timeout: int = 120,
    ) -> None:
        data = content.encode() if isinstance(content, str) else content
        directory = os.path.dirname(path) or "/"
        script = (
            "set -euo pipefail\n"
            f"install -d -m 0700 {shlex.quote(directory)}\n"
            f"tmp=$(mktemp {shlex.quote(directory)}/.fudge.tmp.XXXXXX)\n"
            "trap 'rm -f \"$tmp\"' EXIT\n"
            "umask 077\n"
            'cat > "$tmp"\n'
            f"chmod {mode:o} \"$tmp\"\n"
        )
        if uid_gid:
            script += f"chown {shlex.quote(uid_gid)} \"$tmp\"\n"
        script += f"mv -f \"$tmp\" {shlex.quote(path)}\n"
        self.run(target, script, input_text=data, timeout=timeout)

    def read_file(self, target: str, path: str, *, timeout: int = 120) -> bytes | None:
        result = self.run(
            target,
            f"if [ -f {shlex.quote(path)} ]; then cat {shlex.quote(path)}; fi",
            timeout=timeout,
            check=False,
        )
        if result.returncode != 0:
            return None
        return result.stdout.encode() if isinstance(result.stdout, str) else result.stdout


ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "USER",
    "LOGNAME",
    "TERM",
    "SSH_AUTH_SOCK",
    "GOCACHE",
    "GOPATH",
    "GOMODCACHE",
)


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return a minimal allowlisted environment plus explicit extra values."""
    environment = {key: os.environ[key] for key in ENV_ALLOWLIST if key in os.environ}
    environment.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
    if extra:
        environment.update(extra)
    return environment
