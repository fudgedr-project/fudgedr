"""Hermetic unit tests for shared IaC shell helpers and recover wrappers."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
IAC_ROOT = REPO_ROOT / "e2e" / "iac"
COMMON = IAC_ROOT / "common"
LIB = COMMON / "lib.sh"


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _run_bash(script: str, *, env: dict[str, str] | None = None, cwd: Path | None = None, stdin: str = ""):
    base_env = {
        "PATH": os.environ["PATH"],
        "HOME": str(cwd or Path.home()),
    }
    if env:
        base_env.update(env)
    return subprocess_run(["bash", "-c", script], cwd=cwd, env=base_env, stdin=stdin)


def subprocess_run(argv, *, cwd=None, env=None, stdin=""):
    return subprocess.run(
        argv,
        cwd=cwd,
        env=env,
        input=stdin,
        text=True,
        capture_output=True,
    )


@pytest.mark.parametrize(
    ("target", "user", "host", "port", "destination"),
    [
        ("root@10.0.0.10", "root", "10.0.0.10", "22", "root@10.0.0.10"),
        ("deploy@host-a.example:2222", "deploy", "host-a.example", "2222", "deploy@host-a.example"),
        ("admin@10.0.0.11:2200", "admin", "10.0.0.11", "2200", "admin@10.0.0.11"),
        ("root@[fdcc::1]", "root", "fdcc::1", "22", "root@fdcc::1"),
        ("ops@[fdcc::1]:2222", "ops", "fdcc::1", "2222", "ops@fdcc::1"),
        ("root@fdcc::2", "root", "fdcc::2", "22", "root@fdcc::2"),
        ("host-a", "root", "host-a", "22", "root@host-a"),
        ("root@host-a:22", "root", "host-a", "22", "root@host-a"),
    ],
)
def test_parse_ssh_target_supports_cfg010_forms(target, user, host, port, destination):
    script = (
        "set -euo pipefail\n"
        f"source {shlex.quote(str(LIB))}\n"
        f"parse_ssh_target {shlex.quote(target)}\n"
        'printf "%s\\t%s\\t%s\\t%s" "$SSH_USER" "$SSH_HOST" "$SSH_PORT" "$SSH_DEST"'
    )
    result = _run_bash(script)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split("\t") == [user, host, port, destination]


@pytest.mark.parametrize(
    "target",
    [
        "",
        "-oProxyCommand=evil@host",
        "root@",
        "root@host:0",
        "root@host:65536",
        "root@host:notaport",
        "root@[fdcc::1",
        "root@[fdcc::1]extra",
        "root@@host",
        "root@[10.0.0.1]:2222",
        "root@bad host",
        "root@host;touch",
    ],
)
def test_parse_ssh_target_rejects_malformed_targets(target):
    script = (
        "set -euo pipefail\n"
        f"source {shlex.quote(str(LIB))}\n"
        f"parse_ssh_target {shlex.quote(target)}"
    )
    result = _run_bash(script)
    assert result.returncode != 0
    assert result.stderr.strip()


def _install_fake_ssh(tmp_path: Path) -> tuple[Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    capture = tmp_path / "ssh.args"
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "$SSH_CAPTURE"\n',
    )
    return bin_dir, capture


def test_ssh_install_path_dir_honors_owner_mode_sudo_port_and_known_hosts(tmp_path):
    bin_dir, capture = _install_fake_ssh(tmp_path)
    script = (
        "set -euo pipefail\n"
        f"source {shlex.quote(str(LIB))}\n"
        "APP_UID=33\nAPP_GID=33\n"
        "SSH_KNOWN_HOSTS=/etc/fudge/known_hosts\n"
        "ssh_install_path_dir 'deploy@host-a.example:2222' \"/srv/app config/it's\" '1000:1001' '0750'"
    )
    result = _run_bash(
        script,
        env={"PATH": f"{bin_dir}:{os.environ['PATH']}", "SSH_CAPTURE": str(capture)},
        cwd=tmp_path,
    )
    assert result.returncode == 0, result.stderr
    args = capture.read_text(encoding="utf-8").splitlines()
    assert "-n" in args
    assert "UserKnownHostsFile=/etc/fudge/known_hosts" in args
    port_index = args.index("-p")
    assert args[port_index + 1] == "2222"
    assert args[args.index("--") + 1] == "deploy@host-a.example"
    remote = args[-1]
    assert remote == "sudo -n install -d -o '1000' -g '1001' -m '0750' '/srv/app config/it'\\''s'"


def test_ssh_install_path_dir_root_ipv6_defaults_owner_and_mode(tmp_path):
    bin_dir, capture = _install_fake_ssh(tmp_path)
    script = (
        "set -euo pipefail\n"
        f"source {shlex.quote(str(LIB))}\n"
        "APP_UID=33\nAPP_GID=33\n"
        "ssh_install_path_dir 'root@[fdcc::1]:2200' '/srv/data' '' ''"
    )
    result = _run_bash(
        script,
        env={"PATH": f"{bin_dir}:{os.environ['PATH']}", "SSH_CAPTURE": str(capture)},
        cwd=tmp_path,
    )
    assert result.returncode == 0, result.stderr
    args = capture.read_text(encoding="utf-8").splitlines()
    assert args[args.index("-p") + 1] == "2200"
    assert args[args.index("--") + 1] == "root@fdcc::1"
    assert args[-1] == "install -d -o '33' -g '33' -m '0770' '/srv/data'"


@pytest.mark.parametrize(
    ("ssh_target", "path", "owner", "mode", "stderr_part"),
    [
        ("root@host:0", "/srv/data", "", "", "invalid SSH port"),
        ("root@[fdcc::1", "/srv/data", "", "", "brackets"),
        ("root@host", "relative/path", "", "", "want absolute"),
        ("root@host", "/srv/data", "1000", "", "invalid path owner"),
        ("root@host", "/srv/data", "1000:1001", "888", "invalid path mode"),
        ("root@host", "/srv/data", "1000:1001", "17777", "invalid path mode"),
    ],
)
def test_ssh_install_path_dir_fails_closed_before_ssh(tmp_path, ssh_target, path, owner, mode, stderr_part):
    bin_dir, capture = _install_fake_ssh(tmp_path)
    script = (
        "set -euo pipefail\n"
        f"source {shlex.quote(str(LIB))}\n"
        "APP_UID=33\nAPP_GID=33\n"
        f"ssh_install_path_dir {shlex.quote(ssh_target)} {shlex.quote(path)} {shlex.quote(owner)} {shlex.quote(mode)}"
    )
    result = _run_bash(
        script,
        env={"PATH": f"{bin_dir}:{os.environ['PATH']}", "SSH_CAPTURE": str(capture)},
        cwd=tmp_path,
    )
    assert result.returncode != 0
    assert stderr_part in result.stderr
    assert not capture.exists()


def _make_app(tmp_path: Path, plan_path_dirs: list[dict], *, app_env: str | None = None) -> dict[str, Path]:
    app = tmp_path / "app"
    app.mkdir(parents=True)
    for name in ("lib.sh", "deploy.sh", "recover.sh", "recover-jq.sh"):
        shutil.copy2(COMMON / name, app / name)
    (app / "app.env").write_text(
        app_env or "DATA_DRIVER=db\nDATA_DB_SERVICE=db\nAPP_UID=33\nAPP_GID=33\n",
        encoding="utf-8",
    )
    (app / "fudge.toml").write_text("schema = 1\n", encoding="utf-8")
    (app / "fudge.production.toml").write_text("uncloud_context = \"ctx\"\n", encoding="utf-8")
    (app / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    config_json = {
        "uncloud_context": "ctx",
        "project": {"compose": ["compose.yaml"]},
        "drivers": {"db": {"host": "a"}},
    }
    plan_json = {
        "data": {
            "compose_files": ["compose.yaml"],
            "phase1_services": [],
            "volumes": [],
            "path_dirs": plan_path_dirs,
        }
    }
    config_path = tmp_path / "config.json"
    plan_path = tmp_path / "plan.json"
    config_path.write_text(json.dumps(config_json), encoding="utf-8")
    plan_path.write_text(json.dumps(plan_json), encoding="utf-8")
    log_path = tmp_path / "stub.log"
    ssh_log = tmp_path / "ssh.log"
    bootstrap_log = tmp_path / "bootstrap.log"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_executable(
        bin_dir / "fudgectl",
        """#!/usr/bin/env bash
set -euo pipefail
printf 'fudgectl %s\\n' "$*" >> "$STUB_LOG"
args="$*"
if [[ "$args" == *" config get --raw"* ]]; then
  cat "$STUB_CONFIG_JSON"
  exit 0
fi
if [[ "$args" == *" config get project.compose"* ]]; then
  printf '%s\\n' '{"data":{"value":["compose.yaml"]}}'
  exit 0
fi
if [[ "$args" == *" config get"* ]]; then
  printf '%s\\n' '{"data":{"config":{"uncloud_context":"ctx"}}}'
  exit 0
fi
if [[ "$args" == *" recover --plan"* ]]; then
  cat "$STUB_PLAN_JSON"
  exit 0
fi
if [[ "$args" == *" recover "* ]]; then
  exit 0
fi
echo "unexpected fudgectl invocation: $args" >&2
exit 1
""",
    )
    _write_executable(
        bin_dir / "uc",
        """#!/usr/bin/env bash
set -euo pipefail
printf 'uc %s\\n' "$*" >> "$STUB_LOG"
exit 0
""",
    )
    _write_executable(
        bin_dir / "ssh",
        """#!/usr/bin/env bash
set -euo pipefail
printf 'ssh %s\\n' "$*" >> "$STUB_SSH_LOG"
exit 0
""",
    )
    _write_executable(
        app / "bootstrap.sh",
        '#!/usr/bin/env bash\nprintf "bootstrap %s\\n" "$*" >> "$STUB_BOOTSTRAP_LOG"\n',
    )
    return {
        "app": app,
        "bin": bin_dir,
        "log": log_path,
        "ssh_log": ssh_log,
        "bootstrap_log": bootstrap_log,
        "config_json": config_path,
        "plan_json": plan_path,
    }


def _app_env(ctx: dict[str, Path], *, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": f"{ctx['bin']}:{os.environ['PATH']}",
        "HOME": str(ctx["app"]),
        "STUB_LOG": str(ctx["log"]),
        "STUB_SSH_LOG": str(ctx["ssh_log"]),
        "STUB_BOOTSTRAP_LOG": str(ctx["bootstrap_log"]),
        "STUB_CONFIG_JSON": str(ctx["config_json"]),
        "STUB_PLAN_JSON": str(ctx["plan_json"]),
    }
    if extra:
        env.update(extra)
    return env


def _run_script(ctx: dict[str, Path], script: str, *args: str, extra_env: dict[str, str] | None = None):
    return subprocess_run(
        ["bash", str(ctx["app"] / script), "production", *args],
        cwd=ctx["app"],
        env=_app_env(ctx, extra=extra_env),
    )


@pytest.mark.parametrize("script", ["recover.sh", "recover-jq.sh"])
def test_recover_wrappers_unify_flag_parsing_and_delegation(tmp_path, script):
    ctx = _make_app(
        tmp_path,
        [
            {
                "machine": "a",
                "ssh": "deploy@host-a:2222",
                "user": "deploy",
                "host": "host-a",
                "port": 2222,
                "path": "/srv/app config",
                "owner": "1000:1001",
                "mode": "0750",
            }
        ],
    )
    for args, expected in [
        (("--help",), "recover --help"),
        (("--dry-run=true",), "recover --dry-run=true"),
        (("--plan=true",), "recover --plan=true"),
        (("--plan=false", "--yes=true"), None),
    ]:
        for log in (ctx["log"], ctx["ssh_log"], ctx["bootstrap_log"]):
            log.unlink(missing_ok=True)
        result = _run_script(ctx, script, *args)
        assert result.returncode == 0, result.stderr
        lines = ctx["log"].read_text(encoding="utf-8").splitlines()
        if expected is not None:
            assert lines == [f"fudgectl --config fudge.toml --env production {expected}"]
            assert not ctx["ssh_log"].exists()
            assert not ctx["bootstrap_log"].exists()
        else:
            assert any("recover --plan" in line for line in lines)
            assert any("recover " in line and "--yes=true" in line for line in lines)

    for args, stderr_part in [
        (("--dry-run=false", "--skip-preflight=true"), "skip-preflight"),
        (("--yes=maybe",), "invalid boolean value"),
        (("--yes=false",), "pass --yes"),
    ]:
        for log in (ctx["log"], ctx["ssh_log"], ctx["bootstrap_log"]):
            log.unlink(missing_ok=True)
        result = _run_script(ctx, script, *args)
        assert result.returncode == 2
        assert stderr_part in result.stderr
        assert not ctx["ssh_log"].exists()
        assert not ctx["bootstrap_log"].exists()


@pytest.mark.parametrize("script", ["recover.sh", "recover-jq.sh"])
def test_recover_wrappers_install_plan_path_dirs_with_owner_mode_and_sudo(tmp_path, script):
    ctx = _make_app(
        tmp_path,
        [
            {
                "machine": "a",
                "ssh": "deploy@host-a:2222",
                "user": "deploy",
                "host": "host-a",
                "port": 2222,
                "path": "/srv/app config",
                "owner": "1000:1001",
                "mode": "0750",
            }
        ],
    )
    result = _run_script(ctx, script, "--yes=true")
    assert result.returncode == 0, result.stderr
    ssh_line = ctx["ssh_log"].read_text(encoding="utf-8").strip()
    assert "sudo -n install -d -o '1000' -g '1001' -m '0750' '/srv/app config'" in ssh_line
    assert "-p 2222" in ssh_line
    assert "deploy@host-a" in ssh_line
    log = ctx["log"].read_text(encoding="utf-8")
    assert "recover --dry-run --skip-preflight --yes=true" in log
    assert "recover --yes=true" in log
    assert "uc --context ctx deploy" in log


@pytest.mark.parametrize("script", ["recover.sh", "recover-jq.sh"])
def test_recover_wrappers_auto_source_app_ids_without_clobbering_env(tmp_path, script):
    plan = [{"machine": "a", "ssh": "root@host-a", "user": "root", "host": "host-a", "port": 22, "path": "/srv/data"}]
    ctx = _make_app(tmp_path / "from_app_env", plan)
    result = _run_script(ctx, script, "--yes=true")
    assert result.returncode == 0, result.stderr
    assert "-o '33' -g '33' -m '0770' '/srv/data'" in ctx["ssh_log"].read_text(encoding="utf-8")

    ctx_explicit = _make_app(tmp_path / "from_env", plan)
    result = _run_script(ctx_explicit, script, "--yes=true", extra_env={"APP_UID": "99", "APP_GID": "98"})
    assert result.returncode == 0, result.stderr
    assert "-o '99' -g '98' -m '0770' '/srv/data'" in ctx_explicit["ssh_log"].read_text(encoding="utf-8")


def test_deploy_uses_plan_path_dirs_with_owner_mode_and_sudo(tmp_path):
    ctx = _make_app(
        tmp_path,
        [
            {
                "machine": "a",
                "ssh": "deploy@host-a.example:2222",
                "user": "deploy",
                "host": "host-a.example",
                "port": 2222,
                "path": "/srv/app config",
                "owner": "1000:1001",
                "mode": "0750",
            }
        ],
    )
    result = subprocess_run(
        ["bash", str(ctx["app"] / "deploy.sh"), "production"],
        cwd=ctx["app"],
        env=_app_env(ctx),
    )
    assert result.returncode == 0, result.stderr
    log = ctx["log"].read_text(encoding="utf-8")
    assert "recover --plan" in log
    ssh_line = ctx["ssh_log"].read_text(encoding="utf-8").strip()
    assert "sudo -n install -d -o '1000' -g '1001' -m '0750' '/srv/app config'" in ssh_line
    assert "-p 2222" in ssh_line
    assert "deploy@host-a.example" in ssh_line
    assert ctx["bootstrap_log"].read_text(encoding="utf-8").strip() == "bootstrap production"


def test_iac_shell_helpers_are_synced_across_fixtures():
    for app in ("nextcloud", "memos", "erpnext"):
        for name in ("lib.sh", "deploy.sh", "recover.sh", "dr.sh"):
            path = IAC_ROOT / app / name
            assert path.is_symlink(), f"{path} must be a symlink to ../common/{name}"
            assert path.resolve() == (COMMON / name).resolve()
