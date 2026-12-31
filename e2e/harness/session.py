"""Load e2e credentials/hosts from env or FUDGE_E2E_CREDENTIALS_FILE."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import secrets
import socket
import stat
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path

from harness.matrix import MATRIX, NEXTCLOUD, AppProfile, selected_profiles

E2E_ROOT = Path(__file__).resolve().parents[1]

MIN_HOSTS_PER_SUITE = 2
MAX_HOSTS_PER_SUITE = 4
HOST_ROLES = ("coordinator", "peer", "drill", "staging")

CREDENTIAL_PATTERNS = {
    "s3_access_key": r"^access key (\S+)\s*$",
    "s3_access_secret": r"^access secret (\S+)\s*$",
    "s3_readonly_secret": r"^read only secret (\S+)\s*$",
    "s3_endpoint": r"^endpoint (\S+)\s*$",
    "s3_bucket": r"^bucket (\S+)\s*$",
    "healthchecks_api_key": r"^healthchecks api key (\S+)\s*$",
    "healthchecks_ping_key": r"^healthchecks ping key (\S+)\s*$",
    "tailscale_api_key": r"^tailscale api key (\S+)\s*$",
}
REQUIRED_CREDENTIALS = ("s3_access_key", "s3_access_secret", "s3_endpoint", "s3_bucket")
CREDENTIAL_ENV = {key: "FUDGE_E2E_" + key.upper() for key in CREDENTIAL_PATTERNS}
HOST_ENV_SUFFIXES = {"GROUP", "NAMES", "HOSTNAMES", "LOCK_TIMEOUT", "WORKERS"}
EXPECTED_UPSTREAM_BUCKET_ENV = "FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET"
EXPECTED_S3_ENDPOINT_ENV = "FUDGE_E2E_EXPECTED_S3_ENDPOINT"

REQUIRED_KEYS = (
    "FUDGE_E2E_S3_ACCESS_KEY",
    "FUDGE_E2E_S3_ACCESS_SECRET",
    "FUDGE_E2E_S3_ENDPOINT",
    "FUDGE_E2E_S3_BUCKET",
    "FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET",
    "FUDGE_E2E_EXPECTED_S3_ENDPOINT",
    "FUDGE_E2E_HEALTHCHECKS_API_KEY",
    "FUDGE_E2E_HEALTHCHECKS_PING_KEY",
    "FUDGE_E2E_HOSTS",
    "FUDGE_E2E_SSH_KEY",
)

OPTIONAL_KEYS = (
    "FUDGE_E2E_S3_READONLY_SECRET",
    "FUDGE_E2E_TAILSCALE_API_KEY",
    "FUDGE_E2E_MATRIX",
)

KEY_ORDER = REQUIRED_KEYS + OPTIONAL_KEYS

LEGACY_CRED_PATTERNS = {
    "FUDGE_E2E_" + key.upper(): re.compile(pattern)
    for key, pattern in CREDENTIAL_PATTERNS.items()
}

LEGACY_HOST_RE = re.compile(
    r"^(\S+)\s+-\s+test host\s+(\S+)(?:\s+hostname\s+(\S+))?\s*$"
)

PLACEHOLDER_RE = re.compile(
    r"^(?:REPLACE_ME\S*|TODO\S*|CHANGEME\S*|<[^>]+>|\$\{[^}]+\})$",
    re.I,
)

HOST_ENV_EXCLUSIONS = {
    "FUDGE_E2E_HOSTS",
    "FUDGE_E2E_HOST_NAMES",
    "FUDGE_E2E_HOSTNAMES",
    "FUDGE_E2E_HOST_GROUP",
    "FUDGE_E2E_HOST_LOCK_TIMEOUT",
    "FUDGE_E2E_HOST_WORKERS",
}


def normalize_s3_endpoint(value: str) -> str:
    return value.strip().rstrip("/")


def is_placeholder(value: str) -> bool:
    stripped = value.strip()
    return not stripped or bool(PLACEHOLDER_RE.match(stripped))


def _read_credentials_file_text(path: Path) -> str:
    try:
        info = path.stat()
    except OSError as error:
        raise RuntimeError(f"credentials file {path} is not readable: {error.strerror}") from error
    mode = stat.S_IMODE(info.st_mode)
    if mode != 0o600:
        raise RuntimeError(f"credentials file {path} has mode {mode:04o}; require 0600")
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise RuntimeError(f"credentials file {path} is not readable: {error.strerror}") from error


@dataclass(frozen=True)
class CredentialsParse:
    """Result of parsing a KEY=VALUE or legacy SESSION.md credentials text."""

    values: dict[str, str]
    duplicates: list[str]
    legacy_lines: list[str]
    bad_lines: list[str]
    legacy_hosts: list[str]

    @property
    def host_entries(self) -> list[str]:
        return host_entries_from_values(self.values)


def parse_credentials_text(text: str) -> CredentialsParse:
    """Parse credentials text into values, duplicate/legacy/bad diagnostics, and host data."""
    values: dict[str, str] = {}
    duplicates: list[str] = []
    legacy_lines: list[str] = []
    bad_lines: list[str] = []
    legacy_hosts: list[str] = []

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        host_match = LEGACY_HOST_RE.match(line)
        if host_match:
            target, label, hostname = host_match.group(1), host_match.group(2), host_match.group(3) or ""
            entry = f"{label}={target}" + (f"#{hostname}" if hostname else "")
            legacy_hosts.append(entry)
            legacy_lines.append(f"line {lineno}: legacy test host line")
            continue
        matched_legacy = False
        for env_key, pattern in LEGACY_CRED_PATTERNS.items():
            match = pattern.match(line)
            if match:
                if env_key in values and env_key not in duplicates:
                    duplicates.append(env_key)
                values[env_key] = match.group(1).strip()
                legacy_lines.append(f"line {lineno}: legacy {env_key} format")
                matched_legacy = True
                break
        if matched_legacy:
            continue
        if line.startswith("export "):
            line = line.removeprefix("export ").strip()
        if "=" not in line:
            bad_lines.append(f"line {lineno}: expected KEY=VALUE")
            continue
        name, value = line.split("=", 1)
        name = name.strip()
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            bad_lines.append(f"line {lineno}: invalid variable name")
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if name in values and name not in duplicates:
            duplicates.append(name)
        values[name] = value

    if legacy_hosts and "FUDGE_E2E_HOSTS" not in values:
        values["FUDGE_E2E_HOSTS"] = ",".join(legacy_hosts)
    return CredentialsParse(
        values=values,
        duplicates=duplicates,
        legacy_lines=legacy_lines,
        bad_lines=bad_lines,
        legacy_hosts=legacy_hosts,
    )


def parse_credentials_file(path: Path) -> CredentialsParse:
    """Read a mode-0600 credentials file and parse it with the shared parser."""
    return parse_credentials_text(_read_credentials_file_text(path))


def host_entries_from_values(values: dict[str, str]) -> list[str]:
    """Return host inventory entries from FUDGE_E2E_HOSTS or FUDGE_E2E_HOST_<LABEL> values."""
    raw_hosts = values.get("FUDGE_E2E_HOSTS", "").strip()
    if raw_hosts:
        return [part for part in re.split(r"[,\s]+", raw_hosts) if part]
    entries: list[str] = []
    for key in sorted(values):
        if not key.startswith("FUDGE_E2E_HOST_") or key in HOST_ENV_EXCLUSIONS:
            continue
        value = values[key].strip()
        if value:
            entries.append(f"{key.removeprefix('FUDGE_E2E_HOST_').lower()}={value}")
    return entries


def _parse_credentials_file_kv(path: Path) -> tuple[dict[str, str], dict[str, str]]:
    parsed = parse_credentials_file(path)
    credentials: dict[str, str] = {}
    env_values: dict[str, str] = {}
    for name, value in parsed.values.items():
        if not value:
            continue
        env_values[name] = value
        normalized = name.lower().removeprefix("fudge_e2e_")
        if normalized in CREDENTIAL_PATTERNS:
            credentials[normalized] = value
    return credentials, env_values


def credentials_file_value(name: str) -> str | None:
    """Return an optional FUDGE_E2E_* setting from FUDGE_E2E_CREDENTIALS_FILE (mode 0600)."""
    configured = os.environ.get("FUDGE_E2E_CREDENTIALS_FILE", "").strip()
    if not configured:
        return None
    _, env_values = _parse_credentials_file_kv(Path(configured))
    return env_values.get(name)


def _credentials_file_expected_scope() -> dict[str, str]:
    configured = os.environ.get("FUDGE_E2E_CREDENTIALS_FILE", "").strip()
    if not configured:
        return {}
    _, env_values = _parse_credentials_file_kv(Path(configured))
    wanted = {EXPECTED_UPSTREAM_BUCKET_ENV, EXPECTED_S3_ENDPOINT_ENV}
    return {name: value for name, value in env_values.items() if name in wanted and value}


def expected_upstream_scope() -> dict[str, str]:
    """Load the independent expected S3 bucket/endpoint scope (fail closed when absent)."""
    bucket = os.environ.get(EXPECTED_UPSTREAM_BUCKET_ENV, "").strip()
    endpoint = normalize_s3_endpoint(os.environ.get(EXPECTED_S3_ENDPOINT_ENV, ""))
    if not bucket or not endpoint:
        file_values = _credentials_file_expected_scope()
        if not bucket:
            bucket = file_values.get(EXPECTED_UPSTREAM_BUCKET_ENV, "").strip()
        if not endpoint:
            endpoint = normalize_s3_endpoint(file_values.get(EXPECTED_S3_ENDPOINT_ENV, ""))
    missing = [
        name for name, value in (
            (EXPECTED_UPSTREAM_BUCKET_ENV, bucket),
            (EXPECTED_S3_ENDPOINT_ENV, endpoint),
        ) if not value
    ]
    if missing:
        raise RuntimeError(
            "missing expected e2e upstream scope: set " + ", ".join(missing)
        )
    return {"bucket": bucket, "endpoint": endpoint}


def sanitize_slug(raw: str) -> str:
    """Match the Go configCheckSlug sanitizer: lowercase alnum runs, single dashes."""
    builder: list[str] = []
    last_dash = False
    for ch in raw.lower():
        if ("a" <= ch <= "z") or ("0" <= ch <= "9"):
            builder.append(ch)
            last_dash = False
        elif not last_dash:
            builder.append("-")
            last_dash = True
    return "".join(builder).strip("-")


def scoped_env_key(project: str, env: str) -> str:
    digest = hashlib.sha256(f"{project}\x00{env}".encode()).hexdigest()[:8]
    return f"{project}-{env}-{digest}"


def scoped_unit_base(project: str, env: str) -> str:
    digest = hashlib.sha256(f"{project}\x00{env}".encode()).hexdigest()[:16]
    return f"fudge-{digest}"


def healthcheck_key(project: str, env: str) -> str:
    return sanitize_slug(scoped_env_key(project, env))


def host_inventory_hash(hosts: tuple[HostSpec, ...] | list[HostSpec]) -> str:
    targets = sorted({host.ssh for host in hosts})
    return hashlib.sha256("\n".join(targets).encode()).hexdigest()[:5]


def run_scoped_project(
    profile: AppProfile, run_id: str, group_index: int, inventory_hash: str = ""
) -> str:
    if inventory_hash:
        digest = hashlib.sha256(
            f"{run_id}{profile.name}{group_index}{inventory_hash}".encode()
        ).hexdigest()[:4]
        project = f"{profile.project}-g{group_index}-{inventory_hash}{digest}"
    else:
        digest = hashlib.sha256(f"{run_id}{profile.name}{group_index}".encode()).hexdigest()[:6]
        project = f"{profile.project}-g{group_index}-{digest}"
    if len(project) > 32 or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", project):
        raise ValueError(f"invalid run-scoped project name {project!r}")
    return project


def _apply_host_mapping(
    mapping: dict[str, str],
    data: dict[str, str],
    inventory: list[str],
    labels: list[str],
) -> None:
    for label in labels:
        env_name = f"FUDGE_E2E_HOST_{label.upper()}"
        if not mapping.get(env_name):
            continue
        target = mapping[env_name]
        data[f"host_{label}"] = target
        hostname = ""
        existing = next((e for e in inventory if e.startswith(f"{label}=")), "")
        if "#" in existing:
            hostname = existing.rsplit("#", 1)[1]
        entry = f"{label}={target}"
        if hostname:
            entry += f"#{hostname}"
        inventory[:] = [entry if e.startswith(f"{label}=") else e for e in inventory]
    for env_name in sorted(mapping):
        if not env_name.startswith("FUDGE_E2E_HOST_"):
            continue
        suffix = env_name.removeprefix("FUDGE_E2E_HOST_")
        if not suffix or suffix in HOST_ENV_SUFFIXES:
            continue
        label = suffix.lower()
        target = mapping[env_name].strip()
        if not target or label in labels:
            continue
        data[f"host_{label}"] = target
        inventory.append(f"{label}={target}")
        labels.append(label)


def _env_credentials() -> dict[str, str]:
    values: dict[str, str] = {}
    for key, env_name in CREDENTIAL_ENV.items():
        value = os.environ.get(env_name)
        if value:
            values[key] = value
    return values


def _apply_env_hosts(data: dict[str, str], inventory: list[str], labels: list[str]) -> None:
    _apply_host_mapping(dict(os.environ), data, inventory, labels)


def load_session() -> dict[str, str]:
    """Load e2e credentials and host inventory without exposing secret values.

    Credential precedence is process environment, then FUDGE_E2E_CREDENTIALS_FILE
    (mode 0600). Legacy SESSION.md files must be migrated with
    scripts/e2e_credentials.py init --from-session.
    """
    env_hosts = os.environ.get("FUDGE_E2E_HOSTS", "").strip()
    credentials = _env_credentials()
    cred_file_env: dict[str, str] = {}
    credentials_file = os.environ.get("FUDGE_E2E_CREDENTIALS_FILE", "").strip()
    if credentials_file:
        file_creds, cred_file_env = _parse_credentials_file_kv(Path(credentials_file))
        for key, value in file_creds.items():
            credentials.setdefault(key, value)
    missing = [key for key in REQUIRED_CREDENTIALS if key not in credentials]
    if missing:
        raise RuntimeError(
            f"missing credential {', '.join(missing)}: set "
            f"{CREDENTIAL_ENV[missing[0]]} or FUDGE_E2E_CREDENTIALS_FILE"
        )
    data: dict[str, str] = dict(credentials)
    labels: list[str] = []
    inventory: list[str] = []
    if cred_file_env.get("FUDGE_E2E_HOSTS", "").strip():
        data["_cred_file_hosts"] = cred_file_env["FUDGE_E2E_HOSTS"].strip()
    if cred_file_env:
        _apply_host_mapping(cred_file_env, data, inventory, labels)
        names_from_file = cred_file_env.get("FUDGE_E2E_HOST_NAMES") or cred_file_env.get("FUDGE_E2E_HOSTNAMES")
        if names_from_file:
            data["_cred_file_host_names"] = names_from_file
    if not env_hosts:
        _apply_env_hosts(data, inventory, labels)
    if inventory:
        data["_host_inventory"] = ",".join(inventory)
    return data


@dataclass(frozen=True)
class HostSpec:
    key: str
    target: str
    expected_hostname: str = ""
    role: str = ""

    @property
    def ssh(self) -> str:
        return self.target

    @property
    def roles(self) -> tuple[str, ...]:
        return tuple(part for part in self.role.split("+") if part)

    @property
    def ip(self) -> str:
        return self.target.rsplit("@", 1)[-1]

    @property
    def hostname(self) -> str:
        return self.expected_hostname or self.ip


def parse_host_entry(entry: str, index: int) -> HostSpec:
    value = entry.strip()
    if not value:
        raise RuntimeError("empty test host entry")
    key = ""
    if "=" in value:
        candidate, remainder = value.split("=", 1)
        if candidate and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", candidate):
            key = candidate
            value = remainder.strip()
    expected_hostname = ""
    if "#" in value:
        value, expected_hostname = value.rsplit("#", 1)
        value = value.strip()
        expected_hostname = expected_hostname.strip()
    if not value:
        raise RuntimeError(f"test host entry has no target: {entry!r}")
    target = value if "@" in value else f"root@{value}"
    return HostSpec(key=key or f"h{index}", target=target, expected_hostname=expected_hostname)


def load_host_inventory(session: dict[str, str] | None = None) -> tuple[HostSpec, ...]:
    """Return the configured test hosts.

    Hosts come from (in precedence order):
    - FUDGE_E2E_HOSTS (comma/whitespace separated targets, optional key=target#hostname)
    - FUDGE_E2E_HOST_<LABEL> environment overrides
    """
    if session is None:
        session = load_session()
    env_hosts = os.environ.get("FUDGE_E2E_HOSTS", "").strip()
    cred_hosts = session.get("_cred_file_hosts", "").strip()
    entries: list[str] = []
    if env_hosts:
        entries = [part for part in re.split(r"[,\s]+", env_hosts) if part]
    elif cred_hosts:
        entries = [part for part in re.split(r"[,\s]+", cred_hosts) if part]
    else:
        raw = session.get("_host_inventory", "")
        if raw:
            entries = [part for part in raw.split(",") if part]
        else:
            env_vars = sorted(
                key for key in os.environ
                if key.startswith("FUDGE_E2E_HOST_")
                and key not in (
                    "FUDGE_E2E_HOSTS",
                    "FUDGE_E2E_HOST_NAMES",
                    "FUDGE_E2E_HOSTNAMES",
                    "FUDGE_E2E_HOST_GROUP",
                    "FUDGE_E2E_HOST_LOCK_TIMEOUT",
                    "FUDGE_E2E_HOST_WORKERS",
                )
                and os.environ[key].strip()
            )
            entries = [f"{key.removeprefix('FUDGE_E2E_HOST_').lower()}={os.environ[key]}" for key in env_vars]
    hosts = [parse_host_entry(entry, index + 1) for index, entry in enumerate(entries)]
    names_raw = (
        os.environ.get("FUDGE_E2E_HOST_NAMES")
        or os.environ.get("FUDGE_E2E_HOSTNAMES")
        or session.get("_cred_file_host_names")
    )
    if names_raw and hosts:
        names = [name.strip() for name in names_raw.split(",")]
        if len(names) == len(hosts):
            hosts = [
                HostSpec(host.key, host.target, names[index] or host.expected_hostname)
                for index, host in enumerate(hosts)
            ]
    if not hosts:
        raise RuntimeError(
            "no e2e test hosts configured; set FUDGE_E2E_HOSTS or FUDGE_E2E_HOST_<LABEL>"
        )
    return tuple(hosts)


def _suite_roles(count: int) -> tuple[tuple[str, ...], ...]:
    if count == 2:
        return (("coordinator",), ("drill", "staging"))
    if count == 3:
        return (("coordinator",), ("peer",), ("drill", "staging"))
    if count == 4:
        return (("coordinator",), ("peer",), ("drill",), ("staging",))
    raise RuntimeError(
        f"e2e suite group requires between {MIN_HOSTS_PER_SUITE} and {MAX_HOSTS_PER_SUITE} "
        f"distinct hosts, got {count}"
    )


def _assign_group_roles(group: tuple[HostSpec, ...]) -> tuple[HostSpec, ...]:
    roles = _suite_roles(len(group))
    return tuple(
        replace(host, role="+".join(host_roles))
        for host, host_roles in zip(group, roles)
    )


def _group_sizes(total: int) -> list[int]:
    if total < MIN_HOSTS_PER_SUITE:
        raise RuntimeError(
            f"e2e needs at least {MIN_HOSTS_PER_SUITE} distinct test hosts "
            f"(coordinator plus drill/staging, with peer when available), got {total}"
        )
    group_count = (total + MAX_HOSTS_PER_SUITE - 1) // MAX_HOSTS_PER_SUITE
    base, extra = divmod(total, group_count)
    return [base + (1 if index < extra else 0) for index in range(group_count)]


def group_host_inventory(inventory: tuple[HostSpec, ...]) -> list[tuple[HostSpec, ...]]:
    sizes = _group_sizes(len(inventory))
    seen: set[str] = set()
    for host in inventory:
        if host.ip in seen:
            raise RuntimeError(f"e2e host inventory contains duplicate host: {host.ssh}")
        seen.add(host.ip)
    groups: list[tuple[HostSpec, ...]] = []
    offset = 0
    for size in sizes:
        group = tuple(inventory[offset:offset + size])
        offset += size
        if len({host.ip for host in group}) != len(group):
            raise RuntimeError(
                "e2e suite group must contain distinct hosts: "
                + ", ".join(host.ssh for host in group)
            )
        groups.append(_assign_group_roles(group))
    return groups


def host_groups(session: dict[str, str] | None = None) -> list[tuple[HostSpec, ...]]:
    return group_host_inventory(load_host_inventory(session))


def live_host_group_problem(group: tuple[HostSpec, ...]) -> str | None:
    if len(group) != 4:
        return (
            f"Tier 3 live suite requires 4-host groups with distinct coordinator, peer, drill, "
            f"and staging/live-target hosts (got {len(group)} hosts: {', '.join(host.ssh for host in group)})"
        )
    expected_roles = {"coordinator", "peer", "drill", "staging"}
    assigned_roles = [role for host in group for role in host.roles]
    if len(assigned_roles) != 4 or set(assigned_roles) != expected_roles or any(len(host.roles) != 1 for host in group):
        return (
            "Tier 3 live suite requires distinct coordinator, peer, standalone drill, and "
            "staging/live-target roles: " + ", ".join(f"{host.ssh}={host.role}" for host in group)
        )
    targets = [host.ssh for host in group]
    if len(set(targets)) != len(targets):
        return "Tier 3 live suite requires distinct host SSH targets: " + ", ".join(targets)
    return None


def require_live_host_isolation(session: dict[str, str] | None = None) -> list[tuple[HostSpec, ...]]:
    groups = host_groups(session)
    for group in groups:
        problem = live_host_group_problem(group)
        if problem:
            raise RuntimeError(problem)
    return groups


def preferred_host_group_index(profile: AppProfile) -> int:
    groups = host_groups()
    profiles = selected_profiles()
    index = profiles.index(profile) if profile in profiles else 0
    return index % len(groups)


@dataclass(frozen=True)
class Fixture:
    session: dict[str, str]
    run_id: str
    workdir: Path
    profile: AppProfile = NEXTCLOUD
    env_production: str = "production"
    env_staging: str = "staging"
    unrelated_dir: str = "/etc/fudge/unrelated-keep"
    unrelated_resource: str = "fudge-e2e-unrelated-keep"
    unrelated_ssh_comment: str = "unrelated-keep"
    hosts: tuple[HostSpec, ...] = ()
    host_group_index: int = 0
    host_group_count: int = 1
    workdir_owned: bool = False

    def __post_init__(self) -> None:
        if self.hosts:
            normalized = tuple(
                host if isinstance(host, HostSpec) else parse_host_entry(str(host), index + 1)
                for index, host in enumerate(self.hosts)
            )
            if len(normalized) < MIN_HOSTS_PER_SUITE:
                raise ValueError(
                    f"suite fixture requires at least {MIN_HOSTS_PER_SUITE} distinct hosts "
                    f"(coordinator plus drill/staging, with peer when available), got {len(normalized)}"
                )
            if len(normalized) > MAX_HOSTS_PER_SUITE:
                raise ValueError(
                    f"suite fixture requires at most {MAX_HOSTS_PER_SUITE} distinct hosts, got {len(normalized)}"
                )
            if len({host.ip for host in normalized}) != len(normalized):
                raise ValueError(
                    "suite fixture requires distinct hosts: "
                    + ", ".join(host.ssh for host in normalized)
                )
            normalized = _assign_group_roles(normalized)
            object.__setattr__(self, "hosts", normalized)
            return
        groups = host_groups(self.session)
        index = self.host_group_index % len(groups)
        object.__setattr__(self, "hosts", groups[index])
        object.__setattr__(self, "host_group_index", index)
        object.__setattr__(self, "host_group_count", len(groups))

    @property
    def production_hosts(self) -> tuple[HostSpec, ...]:
        return tuple(
            host for host in self.hosts
            if any(role in ("coordinator", "peer") for role in host.roles)
        )

    @property
    def coordinator_host(self) -> HostSpec:
        return self.production_hosts[0]

    @property
    def peer_host(self) -> HostSpec | None:
        hosts = self.production_hosts
        return hosts[1] if len(hosts) > 1 else None

    @property
    def app_host(self) -> HostSpec:
        return self.peer_host or self.coordinator_host

    @property
    def db_host(self) -> HostSpec:
        return self.coordinator_host

    @property
    def drill_host(self) -> HostSpec:
        for host in self.hosts:
            if "drill" in host.roles:
                return host
        raise KeyError("drill")

    @property
    def staging_host(self) -> HostSpec:
        for host in self.hosts:
            if "staging" in host.roles:
                return host
        raise KeyError("staging")

    @property
    def single_host_production(self) -> bool:
        return len(self.production_hosts) == 1

    @property
    def shared_drill_staging(self) -> bool:
        return self.drill_host.ssh == self.staging_host.ssh

    def roles_of(self, host: HostSpec) -> tuple[str, ...]:
        if host.roles:
            return host.roles
        for candidate in self.hosts:
            if candidate.ssh == host.ssh:
                return candidate.roles
        return ()

    def role_of(self, host: HostSpec) -> str:
        return "+".join(self.roles_of(host))

    @property
    def host_inventory_hash(self) -> str:
        return host_inventory_hash(self.hosts)

    @property
    def project(self) -> str:
        return run_scoped_project(
            self.profile, self.run_id, self.host_group_index, self.host_inventory_hash
        )

    @property
    def production_env_key(self) -> str:
        return scoped_env_key(self.project, self.env_production)

    @property
    def staging_env_key(self) -> str:
        return scoped_env_key(self.project, self.env_staging)

    @property
    def production_config_dir(self) -> str:
        return f"/etc/fudge/{self.production_env_key}"

    @property
    def staging_config_dir(self) -> str:
        return f"/etc/fudge/{self.staging_env_key}"

    @property
    def healthcheck_key(self) -> str:
        return healthcheck_key(self.project, self.env_production)

    @property
    def healthcheck_tag(self) -> str:
        return sanitize_slug(f"fudgedr-{self.healthcheck_key}")

    @property
    def healthcheck_stale_tag_prefix(self) -> str:
        return (
            f"fudgedr-{self.profile.project}-g{self.host_group_index}-"
            f"{self.host_inventory_hash}"
        )

    @property
    def prod_context(self) -> str:
        return self.profile.prod_context

    @property
    def staging_context(self) -> str:
        return self.profile.staging_context

    @property
    def prod_machines(self) -> tuple[str, ...]:
        machines = self.profile.prod_machines
        return machines[:1] if self.single_host_production else machines

    @property
    def recover_machines(self) -> tuple[str, ...]:
        machines = self.profile.recover_machines
        return machines[:1] if self.single_host_production else machines

    @property
    def staging_machine(self) -> str:
        return self.profile.staging_machine

    @property
    def logical_bucket(self) -> str:
        return f"fudge-e2e-{self.profile.name}-{self.run_id}"

    @property
    def upstream_bucket(self) -> str:
        return self.session["s3_bucket"]

    @property
    def upstream_prefix(self) -> str:
        return f"{self.run_id}-{self.profile.name}"

    @property
    def all_machine_names(self) -> tuple[str, ...]:
        names: list[str] = []
        for profile in MATRIX:
            names.extend((*profile.prod_machines, *profile.recover_machines, profile.staging_machine))
        return tuple(names)

    @property
    def project_prefixes(self) -> tuple[str, ...]:
        return tuple(profile.project for profile in MATRIX)

    @property
    def fixture_volumes(self) -> frozenset[str]:
        volumes: set[str] = set()
        for profile in MATRIX:
            volumes.update(profile.fixture_volumes)
        return frozenset(volumes)

    @property
    def srv_keys(self) -> tuple[str, ...]:
        return tuple(profile.srv_key for profile in MATRIX)

    def fixture_owned_paths(self) -> frozenset[str]:
        return frozenset(profile.path for profile in MATRIX if profile.has_path)

    def is_fixture_owned_path(self, path: str) -> bool:
        clean = os.path.normpath(path)
        for profile in MATRIX:
            if not profile.has_path:
                continue
            fixture_path = os.path.normpath(profile.path)
            if clean == fixture_path:
                return True
            if clean.startswith(fixture_path + ".fudge-safety-"):
                return True
            parent, name = os.path.split(clean)
            if parent == os.path.dirname(fixture_path) and name.startswith(".fudge-staging-"):
                return True
        return False

    @property
    def healthcheck_slugs(self) -> tuple[str, ...]:
        return tuple(
            sanitize_slug(f"{self.healthcheck_key}-{kind}")
            for kind in ("backup", "offline-drill", "live-drill")
        )

    @property
    def production_prefix(self) -> str:
        return f"{self.project}/{self.env_production}"

    def host_by_key(self, key: str) -> HostSpec:
        for host in self.hosts:
            if host.key == key:
                return host
        raise KeyError(key)

    def host_by_ip(self, ip: str) -> HostSpec:
        for host in self.hosts:
            if host.ip == ip:
                return host
        raise KeyError(ip)


def new_fixture(
    workdir: Path | str | None = None,
    *,
    profile: AppProfile = NEXTCLOUD,
    hosts: tuple[HostSpec | str, ...] | None = None,
    host_group_index: int | None = None,
) -> Fixture:
    session = load_session()
    run_id = os.environ.get("FUDGE_E2E_RUN_ID") or (
        time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(3)
    )
    workdir_owned = workdir is None
    if workdir is None:
        workdir = Path("/tmp") / f"fudge-e2e-{profile.name}-{run_id}"
    if hosts is None:
        if host_group_index is None:
            configured = os.environ.get("FUDGE_E2E_HOST_GROUP")
            if configured:
                host_group_index = int(configured)
            else:
                host_group_index = preferred_host_group_index(profile)
        return Fixture(
            session=session,
            run_id=run_id,
            workdir=Path(workdir),
            profile=profile,
            host_group_index=host_group_index,
            workdir_owned=workdir_owned,
        )
    return Fixture(
        session=session,
        run_id=run_id,
        workdir=Path(workdir),
        profile=profile,
        hosts=tuple(hosts),
        workdir_owned=workdir_owned,
    )


def _host_lock_path(lock_dir: Path, host: HostSpec) -> Path:
    digest = hashlib.sha256(host.ssh.encode()).hexdigest()[:16]
    return lock_dir / f"host-{digest}.lock"


DEFAULT_HOST_LOCK_TIMEOUT = 120.0


def _lock_holder_diagnostics(path: Path) -> str:
    try:
        holder = path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError as error:
        return f"holder unreadable ({error.strerror})"
    return f"holder: {holder}" if holder else "holder: unknown"


def _write_lock_holder(fd: int) -> None:
    payload = json.dumps({
        "pid": os.getpid(),
        "hostname": socket.gethostname(),
        "acquired_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }) + "\n"
    os.ftruncate(fd, 0)
    os.lseek(fd, 0, os.SEEK_SET)
    os.write(fd, payload.encode("utf-8"))


def acquire_host_group_lock(
    fixture: Fixture, *, timeout: float | None = None, deadline: float | None = None
) -> list[int]:
    """Acquire one inter-process lock per host, order-independently."""
    if timeout is None:
        timeout = float(
            os.environ.get("FUDGE_E2E_HOST_LOCK_TIMEOUT", str(DEFAULT_HOST_LOCK_TIMEOUT))
        )
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("e2e hard deadline exceeded before acquiring host group lock")
        timeout = min(timeout, remaining)
    lock_dir = Path(
        os.environ.get("FUDGE_E2E_LOCK_DIR")
        or str(Path(tempfile.gettempdir()) / "fudge-e2e-host-locks")
    )
    lock_dir.mkdir(parents=True, exist_ok=True)
    hosts = sorted(fixture.hosts, key=lambda host: host.ssh)
    acquired: list[int] = []
    limit = time.monotonic() + timeout
    try:
        for host in hosts:
            path = _host_lock_path(lock_dir, host)
            fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    _write_lock_holder(fd)
                    acquired.append(fd)
                    break
                except BlockingIOError:
                    if time.monotonic() >= limit:
                        diagnostics = _lock_holder_diagnostics(path)
                        os.close(fd)
                        raise RuntimeError(
                            f"timed out waiting for e2e host lock for {host.ssh} after "
                            f"{timeout:g}s (lock: {path}; {diagnostics}; "
                            f"group: {', '.join(item.ssh for item in hosts)})"
                        )
                    sleep_for = min(0.5, max(0.0, limit - time.monotonic()))
                    time.sleep(sleep_for)
    except BaseException:
        for fd in reversed(acquired):
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        raise
    return acquired


def release_host_group_lock(fds: list[int] | tuple[int, ...] | int | None) -> None:
    if fds is None:
        return
    if isinstance(fds, int):
        fds = [fds]
    for fd in fds:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
