"""Outer e2e proofs for dirty-host detection, cleanup, and convergence (TST-018, TST-020, TST-022)."""

from __future__ import annotations

import shlex

import pytest

from harness import hosts
from harness.session import Fixture
from harness.ssh import FailClosed, resolve_ssh_key
from harness.suite import LiveSuite

pytestmark = [pytest.mark.outer, pytest.mark.outer_live]

_FIXTURE_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
_UNRELATED_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
_MARKER_UNRELATED_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"


def _pin_hosts(suite: LiveSuite) -> None:
    """Pin host keys and resolve identity without tearing down the suite workdir."""
    suite.ssh.identity_path = resolve_ssh_key(suite.workdir)
    suite.ssh.pin_hosts([host.ip for host in suite.fixture.hosts])


def _seed_dirty_hosts(suite: LiveSuite) -> None:
    fixture: Fixture = suite.fixture
    ssh = suite.ssh
    host_a, host_b, host_c, host_d = (
        fixture.coordinator_host,
        fixture.app_host,
        fixture.drill_host,
        fixture.staging_host,
    )

    # Test-owned project state on every host, plus unrelated state that must be preserved.
    ssh.run(host_a.ssh, f"install -d -m 700 {fixture.production_config_dir} && echo dirty > {fixture.production_config_dir}/fudge.toml")
    ssh.run(host_a.ssh, f"printf '[Unit]\\n' > /etc/systemd/system/fudge-{fixture.project}-production.service")
    cleanup_unit = f"fudge-cleanup-{fixture.project}-production-20260101T000000Z-abcdef.service"
    adhoc_unit = f"fudge-adhoc-{fixture.project}-production-20260101T000000Z-abcdef.service"
    hashed_unit = "fudge-0123456789abcdef.service"
    ssh.run(
        host_a.ssh,
        f"printf '[Unit]\\n' > /etc/systemd/system/{cleanup_unit} && "
        f"printf '[Unit]\\n' > /etc/systemd/system/{adhoc_unit} && "
        f"printf 'Description=fudgedr backup for {fixture.project}-production\\n' > /etc/systemd/system/{hashed_unit}",
    )
    ssh.run(host_c.ssh, f"install -d -m 700 {fixture.production_config_dir} && echo dirty > {fixture.production_config_dir}/fudge.toml")
    scratch_name = f"{fixture.project}-production-20260101T000000Z-abcdef"
    ssh.run(host_c.ssh, f"install -d -m 700 /var/lib/fudge/scratch/{scratch_name} && echo x > /var/lib/fudge/scratch/{scratch_name}/file")
    staging_scratch = f"{fixture.project}-staging-20260101T000000Z-abcdef"
    ssh.run(host_d.ssh, f"install -d -m 700 /var/lib/fudge/scratch/{staging_scratch} && echo x > /var/lib/fudge/scratch/{staging_scratch}/file")

    # Test-owned container and volume with safety artifacts.
    image = ssh.output(
        host_b.ssh,
        "docker inspect -f '{{.Config.Image}}' uncloud-corrosion 2>/dev/null || echo postgres:16",
    ).strip() or "postgres:16"
    drill_invocation = f"{fixture.project}-production-20260101T000000Z-abcdef"
    drill_container = f"fudge-drill-{drill_invocation}-data"
    drill_volume = f"fudge-drill-{drill_invocation}-data"
    drill_labels = (
        f"--label fudge.drill={drill_invocation} --label fudge.drill.owner=fudgedr "
        f"--label fudge.drill.invocation={drill_invocation} "
        "--label fudge.drill.created=2026-01-01T00:00:00Z --label fudge.run=e2e"
    )
    ssh.run(host_b.ssh, f"docker rm -f {drill_container} >/dev/null 2>&1 || true")
    ssh.run(host_b.ssh, f"docker create --name {drill_container} {drill_labels} {shlex.quote(image)} true >/dev/null")
    ssh.run(host_b.ssh, f"docker volume rm -f {drill_volume} >/dev/null 2>&1 || true")
    ssh.run(host_b.ssh, f"docker volume create {drill_labels} {drill_volume} >/dev/null")
    ssh.run(
        host_b.ssh,
        f"mp=$(docker volume inspect -f '{{{{.Mountpoint}}}}' {drill_volume}) && "
        "mkdir -p \"$mp\" && echo safety > \"$mp/.fudge-staging-outer\" && "
        "vdir=$(dirname \"$mp\") && echo staging > \"$vdir/.fudge-staging-outer-sibling\" && "
        "echo safety > \"$vdir/$(basename \"$mp\").fudge-safety-outer\"",
    )
    ssh.run(host_b.ssh, "install -d -m 700 /srv/nextcloud && echo safety > /srv/nextcloud/config.fudge-safety-outer")

    # Fixture-owned SSH trust entries (comment-less fixture key) plus unrelated
    # authorized_keys entries, one of which carries the project marker substring
    # in its comment but must be preserved because its key blob is not fixture-owned.
    key_path = f"/root/.ssh/fudge_{fixture.project}-production_ed25519"
    ssh.run(
        host_a.ssh,
        "install -d -m 700 /root/.ssh && "
        f"printf '%s\\n' {shlex.quote(_FIXTURE_PUB)} > {shlex.quote(key_path + '.pub')} && "
        f"printf '%s\\n' 'fixture-private-key-placeholder' > {shlex.quote(key_path)} && "
        f'''printf '%s\\n' 'restrict,from="100.64.0.10" {_FIXTURE_PUB}' >> /root/.ssh/authorized_keys && '''
        f"printf '%s\\n' {shlex.quote(_UNRELATED_PUB + ' unrelated-keep')} >> /root/.ssh/authorized_keys && "
        f"printf '%s\\n' {shlex.quote(_MARKER_UNRELATED_PUB + f' fudge-{fixture.project}-production')} >> /root/.ssh/authorized_keys",
    )
    ssh.run(
        host_b.ssh,
        "install -d -m 700 /root/.ssh && "
        f"printf '%s\\n' 'restrict,from=\"100.64.0.10\" {_FIXTURE_PUB}' >> /root/.ssh/authorized_keys",
    )

    # Unrelated resources that cleanup must preserve.
    ssh.run(host_a.ssh, "install -d -m 700 /etc/fudge/unrelated-keep && echo keep > /etc/fudge/unrelated-keep/file")
    ssh.run(host_b.ssh, "install -d -m 700 /srv/nextcloud && echo keep > /srv/nextcloud/unrelated-keep")
    ssh.run(host_b.ssh, f"docker rm -f {shlex.quote(fixture.unrelated_resource)} >/dev/null 2>&1 || true")
    ssh.run(host_b.ssh, f"docker create --name {shlex.quote(fixture.unrelated_resource)} --label fudge.e2e.unrelated=1 {shlex.quote(image)} true >/dev/null")
    ssh.run(host_b.ssh, f"docker volume rm -f {shlex.quote(fixture.unrelated_resource)} >/dev/null 2>&1 || true")
    ssh.run(host_b.ssh, f"docker volume create --label fudge.e2e.unrelated=1 {shlex.quote(fixture.unrelated_resource)} >/dev/null")


def _cleanup_unrelated(suite: LiveSuite) -> None:
    fixture = suite.fixture
    ssh = suite.ssh
    host_a, host_b, host_c, host_d = (
        fixture.coordinator_host,
        fixture.app_host,
        fixture.drill_host,
        fixture.staging_host,
    )
    key_path = f"/root/.ssh/fudge_{fixture.project}-production_ed25519"
    ssh.run(host_a.ssh, "rm -rf /etc/fudge/unrelated-keep", check=False)
    ssh.run(host_b.ssh, "rm -f /srv/nextcloud/unrelated-keep", check=False)
    ssh.run(host_b.ssh, f"docker rm -f {shlex.quote(fixture.unrelated_resource)} >/dev/null 2>&1 || true", check=False)
    ssh.run(host_b.ssh, f"docker volume rm -f {shlex.quote(fixture.unrelated_resource)} >/dev/null 2>&1 || true", check=False)
    # Remove only the exact authorized_keys lines injected by this test.
    injected = [
        f'restrict,from="100.64.0.10" {_FIXTURE_PUB}',
        f"{_UNRELATED_PUB} unrelated-keep",
        f"{_MARKER_UNRELATED_PUB} fudge-{fixture.project}-production",
    ]
    for host, lines_to_remove in ((host_a, injected), (host_b, [injected[0]])):
        ssh.run(
            host.ssh,
            "python3 - <<'PY'\n"
            "from pathlib import Path\n"
            f"injected = {lines_to_remove!r}\n"
            "p = Path('/root/.ssh/authorized_keys')\n"
            "if p.exists():\n"
            "    lines = [line for line in p.read_text().splitlines() if line not in injected]\n"
            "    p.write_text('\\n'.join(lines) + ('\\n' if lines else ''))\n"
            "PY",
            check=False,
        )
    ssh.run(host_a.ssh, f"rm -f {shlex.quote(key_path)} {shlex.quote(key_path + '.pub')}", check=False)
    # Remove any seeded test-owned leftovers if setup failed before cleanup.
    ssh.run(host_a.ssh, f"rm -rf {shlex.quote(fixture.production_config_dir)}", check=False)
    ssh.run(host_a.ssh, f"rm -f /etc/systemd/system/fudge-{shlex.quote(fixture.project)}-production.service", check=False)
    cleanup_unit = f"fudge-cleanup-{fixture.project}-production-20260101T000000Z-abcdef.service"
    adhoc_unit = f"fudge-adhoc-{fixture.project}-production-20260101T000000Z-abcdef.service"
    hashed_unit = "fudge-0123456789abcdef.service"
    ssh.run(
        host_a.ssh,
        f"rm -f /etc/systemd/system/{shlex.quote(cleanup_unit)} "
        f"/etc/systemd/system/{shlex.quote(adhoc_unit)} /etc/systemd/system/{hashed_unit}",
        check=False,
    )
    scratch_name = f"{fixture.project}-production-20260101T000000Z-abcdef"
    staging_scratch = f"{fixture.project}-staging-20260101T000000Z-abcdef"
    ssh.run(host_c.ssh, f"rm -rf {shlex.quote(fixture.production_config_dir)} /var/lib/fudge/scratch/{shlex.quote(scratch_name)}", check=False)
    ssh.run(host_d.ssh, f"rm -rf /var/lib/fudge/scratch/{shlex.quote(staging_scratch)}", check=False)
    drill_invocation = f"{fixture.project}-production-20260101T000000Z-abcdef"
    drill_container = f"fudge-drill-{drill_invocation}-data"
    drill_volume = f"fudge-drill-{drill_invocation}-data"
    ssh.run(host_b.ssh, f"docker rm -f {shlex.quote(drill_container)} >/dev/null 2>&1 || true", check=False)
    ssh.run(
        host_b.ssh,
        f"mp=$(docker volume inspect -f '{{{{.Mountpoint}}}}' {shlex.quote(drill_volume)} 2>/dev/null) || exit 0; "
        "[ -n \"$mp\" ] || exit 0; "
        "vdir=$(dirname \"$mp\") && rm -rf \"$vdir/.fudge-staging-outer-sibling\" \"$vdir/$(basename \"$mp\").fudge-safety-outer\"",
        check=False,
    )
    ssh.run(host_b.ssh, f"docker volume rm -f {shlex.quote(drill_volume)} >/dev/null 2>&1 || true", check=False)
    ssh.run(host_b.ssh, "rm -f /srv/nextcloud/config.fudge-safety-outer", check=False)


def _assert_absent(suite: LiveSuite, target: str, command: str, message: str) -> None:
    result = suite.ssh.run(target, command, check=False)
    if result.returncode == 1:
        return
    if result.returncode == 0:
        raise AssertionError(message)
    raise AssertionError(
        f"SSH check failed on {target} (rc={result.returncode}): {message}: {result.stderr.strip()}"
    )


def _assert_test_owned_gone(suite: LiveSuite) -> None:
    fixture = suite.fixture
    ssh = suite.ssh
    host_a, host_b, host_c, host_d = (
        fixture.coordinator_host,
        fixture.app_host,
        fixture.drill_host,
        fixture.staging_host,
    )
    for host in (host_a, host_c):
        _assert_absent(
            suite, host.ssh, f"test -e {fixture.production_config_dir}",
            f"test-owned config dir remains on {host.ip}",
        )
    _assert_absent(
        suite, host_a.ssh, f"test -e /etc/systemd/system/fudge-{fixture.project}-production.service",
        "test-owned systemd unit remains",
    )
    cleanup_unit = f"fudge-cleanup-{fixture.project}-production-20260101T000000Z-abcdef.service"
    adhoc_unit = f"fudge-adhoc-{fixture.project}-production-20260101T000000Z-abcdef.service"
    hashed_unit = "fudge-0123456789abcdef.service"
    for unit in (cleanup_unit, adhoc_unit, hashed_unit):
        _assert_absent(
            suite, host_a.ssh, f"test -e /etc/systemd/system/{unit}",
            f"test-owned product unit {unit} remains",
        )
    drill_invocation = f"{fixture.project}-production-20260101T000000Z-abcdef"
    drill_container = f"fudge-drill-{drill_invocation}-data"
    drill_volume = f"fudge-drill-{drill_invocation}-data"
    _assert_absent(
        suite, host_b.ssh, f"docker ps -a --format '{{{{.Names}}}}' | grep -x {shlex.quote(drill_container)}",
        "test-owned drill container remains",
    )
    _assert_absent(
        suite, host_b.ssh, f"docker volume ls --format '{{{{.Name}}}}' | grep -x {shlex.quote(drill_volume)}",
        "test-owned drill volume remains",
    )
    _assert_absent(
        suite, host_b.ssh, "test -e /srv/nextcloud/config.fudge-safety-outer",
        "test-owned safety path remains",
    )
    _assert_absent(
        suite, host_b.ssh,
        f"mp=$(docker volume inspect -f '{{{{.Mountpoint}}}}' {shlex.quote(drill_volume)} 2>/dev/null) || exit 1; "
        "[ -n \"$mp\" ] || exit 1; "
        "vdir=$(dirname \"$mp\"); "
        "if [ -e \"$vdir/.fudge-staging-outer-sibling\" ] || [ -e \"$vdir/$(basename \"$mp\").fudge-safety-outer\" ]; then exit 0; else exit 1; fi",
        "test-owned volume sibling safety path remains",
    )
    scratch_name = f"{fixture.project}-production-20260101T000000Z-abcdef"
    staging_scratch = f"{fixture.project}-staging-20260101T000000Z-abcdef"
    _assert_absent(
        suite, host_c.ssh, f"test -e /var/lib/fudge/scratch/{scratch_name}",
        "test-owned scratch entry remains",
    )
    _assert_absent(
        suite, host_d.ssh, f"test -e /var/lib/fudge/scratch/{staging_scratch}",
        "test-owned staging scratch entry remains",
    )
    _assert_absent(
        suite, host_a.ssh, f"test -e /root/.ssh/fudge_{fixture.project}-production_ed25519",
        "fixture SSH key file remains",
    )
    _assert_absent(
        suite, host_a.ssh, f"grep -F {shlex.quote(_FIXTURE_PUB)} /root/.ssh/authorized_keys",
        "fixture authorized_keys entry remains",
    )
    _assert_absent(
        suite, host_b.ssh, f"grep -F {shlex.quote(_FIXTURE_PUB)} /root/.ssh/authorized_keys",
        "coordinator fixture authorized_keys entry remains on peer",
    )


def _assert_unrelated_preserved(suite: LiveSuite) -> None:
    fixture = suite.fixture
    ssh = suite.ssh
    host_a, host_b = fixture.coordinator_host, fixture.app_host
    checks = [
        (host_a.ssh, "test -f /etc/fudge/unrelated-keep/file"),
        (host_b.ssh, "test -f /srv/nextcloud/unrelated-keep"),
        (host_b.ssh, f"docker ps -a --format '{{{{.Names}}}}' | grep -x {shlex.quote(fixture.unrelated_resource)}"),
        (host_b.ssh, f"docker volume ls --format '{{{{.Name}}}}' | grep -x {shlex.quote(fixture.unrelated_resource)}"),
        (host_a.ssh, "grep -F 'unrelated-keep' /root/.ssh/authorized_keys"),
        (host_a.ssh, f"grep -F {shlex.quote(_MARKER_UNRELATED_PUB)} /root/.ssh/authorized_keys"),
    ]
    for target, command in checks:
        result = ssh.run(target, command, check=False)
        if result.returncode == 0:
            continue
        if result.returncode == 1:
            raise AssertionError(f"unrelated state was not preserved: {target}: {command}")
        raise AssertionError(
            f"SSH check failed on {target} (rc={result.returncode}) verifying preserved state: "
            f"{command}: {result.stderr.strip()}"
        )


def test_dirty_hosts_cleaned_before_tests_and_preserve_unrelated():
    suite = LiveSuite()
    _pin_hosts(suite)
    _seed_dirty_hosts(suite)
    try:
        suite.setup()
        try:
            cleanup = suite.report["pretest_cleanup"]
            assert cleanup["changed"] is True, cleanup
            cleaned = "\n".join(entry for host in cleanup["hosts"].values() for entry in host["cleaned"])
            assert "dir:" in cleaned and "container:" in cleaned and "volume:" in cleaned and "scratch:" in cleaned
            assert cleanup["baseline"] and all(item["classification"]["test_owned"] == [] for item in cleanup["baseline"])
            _assert_test_owned_gone(suite)
            _assert_unrelated_preserved(suite)
            # No Tier 3 test phase ran before cleanup: only setup has executed.
            assert list(suite.report["phases"].keys()) == ["setup"]
        finally:
            _cleanup_unrelated(suite)
    finally:
        suite.teardown()

    # A second invocation on the already-clean hosts is a no-op.
    clean_suite = LiveSuite()
    try:
        clean_suite.setup()
        try:
            assert clean_suite.report["pretest_cleanup"]["changed"] is False
            assert all(item["classification"]["test_owned"] == [] for item in clean_suite.report["pretest_cleanup"]["baseline"])
        finally:
            _cleanup_unrelated(clean_suite)
    finally:
        clean_suite.teardown()

    # A repeated dirty run converges to the same clean baseline, seeding with
    # the target suite's own run-scoped project.
    repeat_suite = LiveSuite()
    _pin_hosts(repeat_suite)
    _seed_dirty_hosts(repeat_suite)
    try:
        repeat_suite.setup()
        try:
            assert repeat_suite.report["pretest_cleanup"]["changed"] is True
            _assert_test_owned_gone(repeat_suite)
            assert all(item["classification"]["test_owned"] == [] for item in repeat_suite.report["pretest_cleanup"]["baseline"])
        finally:
            _cleanup_unrelated(repeat_suite)
    finally:
        repeat_suite.teardown()


def test_post_baseline_stale_state_is_detected_and_cleaned():
    suite = LiveSuite()
    try:
        suite.setup()
        fixture = suite.fixture
        staging = fixture.staging_host
        scratch = f"{fixture.project}-post-baseline"
        suite.ssh.run(
            staging.ssh,
            f"install -d -m 700 /var/lib/fudge/scratch/{scratch} && echo stale > /var/lib/fudge/scratch/{scratch}/file",
        )
        suite.ssh.run(
            staging.ssh,
            "install -d -m 700 /srv/nextcloud && echo stale > /srv/nextcloud/config.fudge-safety-post",
        )
        suite.ssh.run(
            staging.ssh,
            f"printf '[Unit]\\n' > /etc/systemd/system/fudge-{fixture.project}-staging-post.service",
        )
        cleanup = hosts.cleanup_all_hosts(suite.ssh, fixture, lock=suite.lock)
        assert cleanup["changed"] is True
        cleaned = cleanup["hosts"][staging.ip]["cleaned"]
        assert f"scratch:{scratch}" in cleaned
        assert "path:/srv/nextcloud/config.fudge-safety-post" in cleaned
        assert f"unit:/etc/systemd/system/fudge-{fixture.project}-staging-post.service" in cleaned
        assert all(item["classification"]["test_owned"] == [] for item in cleanup["baseline"])
        assert all(item["classification"]["ambiguous"] == [] for item in cleanup["baseline"])
    finally:
        suite.teardown()


def test_mid_test_provisioned_host_verified_clean_before_use():
    suite = LiveSuite()
    try:
        suite.setup()
        fixture = suite.fixture
        host = fixture.staging_host
        scratch = f"{fixture.project}-midtest"
        suite.ssh.run(host.ssh, f"install -d -m 700 /var/lib/fudge/scratch/{scratch}")
        with pytest.raises(FailClosed, match="clean baseline failed"):
            hosts.verify_clean_hosts(suite.ssh, fixture, [host], lock=suite.lock)
        result = suite.ssh.run(host.ssh, f"test -e /var/lib/fudge/scratch/{scratch}", check=False)
        assert result.returncode == 0, "verification must not mutate dirty new host"
    finally:
        suite.teardown()


def test_ambiguous_state_fails_closed_without_modification(monkeypatch):
    from harness import hosts

    suite = LiveSuite()
    try:
        suite.setup()
        fixture = suite.fixture
        host = fixture.app_host
        # Unmarked container that could be test-owned must fail closed.
        suite.ssh.run(host.ssh, "docker rm -f app-ambiguous >/dev/null 2>&1 || true")
        suite.ssh.run(host.ssh, "docker create --name app-ambiguous postgres:16 true >/dev/null")
        try:
            with pytest.raises(FailClosed, match="ambiguous"):
                hosts.cleanup_all_hosts(suite.ssh, fixture, lock=suite.lock)
            # The ambiguous container was not modified.
            result = suite.ssh.run(host.ssh, "docker ps -a --format '{{.Names}}' | grep -x app-ambiguous", check=False)
            assert result.returncode == 0
        finally:
            suite.ssh.run(host.ssh, "docker rm -f app-ambiguous >/dev/null 2>&1 || true", check=False)
    finally:
        suite.teardown()


def test_dirty_hosts_live_suite_run_cleans_before_phases(monkeypatch):
    import harness.suite as suite_mod

    import shutil

    suite = LiveSuite()
    suite._owns_workdir = False
    _pin_hosts(suite)
    _seed_dirty_hosts(suite)
    events: list[tuple] = []
    original_cleanup = hosts.cleanup_all_hosts

    def recording_cleanup(*args, **kwargs):
        result = original_cleanup(*args, **kwargs)
        events.append(("cleanup", suite.report.get("active_phase"), result.get("changed")))
        return result

    def fake_phase():
        events.append(("phase", suite.report.get("active_phase"), list(suite.report["phases"].keys())))

    monkeypatch.setattr(hosts, "cleanup_all_hosts", recording_cleanup)
    monkeypatch.setattr(suite_mod, "PHASES", (("fake_phase", "fake_phase"),))
    monkeypatch.setattr(suite_mod.LiveSuite, "_selected_phases", staticmethod(lambda: None))
    suite.fake_phase = fake_phase
    try:
        report = suite.run()
        assert report["phases"] == {"setup": "ok", "fake_phase": "ok"}
        assert report["pretest_cleanup"]["changed"] is True
        assert events[0][0] == "cleanup" and events[0][1] == "setup"
        assert events[0][2] is True
        assert events[1][0] == "phase" and events[1][1] == "fake_phase"
        assert events[1][2] == ["setup"]
        _assert_test_owned_gone(suite)
        _assert_unrelated_preserved(suite)
    finally:
        _cleanup_unrelated(suite)
        shutil.rmtree(suite.workdir, ignore_errors=True)
