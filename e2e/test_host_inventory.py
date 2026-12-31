"""Host inventory and grouping tests for arbitrary test host lists."""

from __future__ import annotations

from pathlib import Path

import pytest

from harness.matrix import ERPNEXT, MEMOS, NEXTCLOUD
from harness.session import Fixture, host_groups, load_host_inventory, load_session, new_fixture


def _write_credentials(tmp_path: Path) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "e2e.env"
    path.write_text(
        "\n".join([
            "FUDGE_E2E_S3_ACCESS_KEY=test-key",
            "FUDGE_E2E_S3_ACCESS_SECRET=test-secret",
            "FUDGE_E2E_S3_READONLY_SECRET=test-readonly",
            "FUDGE_E2E_S3_ENDPOINT=https://s3.example.test",
            "FUDGE_E2E_S3_BUCKET=test-bucket",
            "FUDGE_E2E_HEALTHCHECKS_API_KEY=test-hc-api",
            "FUDGE_E2E_HEALTHCHECKS_PING_KEY=test-hc-ping",
            "FUDGE_E2E_TAILSCALE_API_KEY=test-ts",
            "",
        ]),
        encoding="utf-8",
    )
    path.chmod(0o600)
    return path


def _hosts_env(count: int) -> str:
    return ",".join(f"root@100.64.0.{index}" for index in range(1, count + 1))


def test_host_inventory_parses_arbitrary_number_of_hosts(tmp_path, monkeypatch):
    monkeypatch.delenv("FUDGE_E2E_HOST_NAMES", raising=False)
    monkeypatch.delenv("FUDGE_E2E_HOSTNAMES", raising=False)
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    monkeypatch.setenv("FUDGE_E2E_HOSTS", _hosts_env(8))
    session = load_session()
    inventory = load_host_inventory(session)
    assert len(inventory) == 8
    assert [host.ssh for host in inventory] == [f"root@100.64.0.{index}" for index in range(1, 9)]
    groups = host_groups(session)
    assert [len(group) for group in groups] == [4, 4]


def test_env_hosts_override_and_expected_hostname(tmp_path, monkeypatch):
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    monkeypatch.setenv(
        "FUDGE_E2E_HOSTS",
        "a=root@100.64.0.1#box-a,b=root@100.64.0.2,c=root@100.64.0.3,"
        "d=root@100.64.0.4,e=root@100.64.0.5,f=root@100.64.0.6,"
        "g=root@100.64.0.7,h=root@100.64.0.8",
    )
    inventory = load_host_inventory()
    assert len(inventory) == 8
    assert inventory[0].expected_hostname == "box-a"
    groups = host_groups()
    assert len(groups) == 2
    assert all(len(group) == 4 for group in groups)


def test_fixture_selects_distinct_groups_per_profile(tmp_path, monkeypatch):
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    monkeypatch.setenv("FUDGE_E2E_HOSTS", _hosts_env(12))
    monkeypatch.setenv("FUDGE_E2E_MATRIX", "nextcloud,erpnext,memos")
    fixtures = [
        new_fixture(tmp_path / profile.name, profile=profile)
        for profile in (NEXTCLOUD, ERPNEXT, MEMOS)
    ]
    assert [fixture.host_group_index for fixture in fixtures] == [0, 1, 2]
    groups = [tuple(host.ssh for host in fixture.hosts) for fixture in fixtures]
    assert len(set(groups)) == 3
    assert all(len(group) == 4 for group in groups)


def test_four_host_group_uses_separate_staging_host(tmp_path, monkeypatch):
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    monkeypatch.setenv("FUDGE_E2E_HOSTS", _hosts_env(4))
    fixture = new_fixture(tmp_path / "memos", profile=MEMOS)
    assert len(fixture.hosts) == 4
    assert fixture.drill_host.ssh == "root@100.64.0.3"
    assert fixture.staging_host.ssh == "root@100.64.0.4"
    assert fixture.drill_host is not fixture.staging_host
    assert fixture.drill_host.role == "drill"
    assert fixture.staging_host.role == "staging"
    assert fixture.peer_host is not None
    assert fixture.app_host is fixture.peer_host
    assert fixture.single_host_production is False
    assert fixture.shared_drill_staging is False


def test_arbitrary_host_counts_partition_into_balanced_groups(tmp_path, monkeypatch):
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    expected_sizes = {
        2: [2],
        3: [3],
        4: [4],
        5: [3, 2],
        6: [3, 3],
        7: [4, 3],
        8: [4, 4],
        9: [3, 3, 3],
        10: [4, 3, 3],
        11: [4, 4, 3],
        12: [4, 4, 4],
        13: [4, 3, 3, 3],
    }
    for count, sizes in expected_sizes.items():
        monkeypatch.setenv("FUDGE_E2E_HOSTS", _hosts_env(count))
        groups = host_groups()
        assert [len(group) for group in groups] == sizes
        assert sum(sizes) == count
        flattened = [host.ssh for group in groups for host in group]
        assert len(flattened) == len(set(flattened)) == count
        for group in groups:
            roles = [role for host in group for role in host.roles]
            assert "coordinator" in roles
            assert "drill" in roles and "staging" in roles
            if len(group) >= 3:
                assert "peer" in roles
            else:
                assert "peer" not in roles


def test_two_host_group_single_host_production_and_shared_drill_staging(tmp_path, monkeypatch):
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    monkeypatch.setenv("FUDGE_E2E_HOSTS", _hosts_env(2))
    fixture = new_fixture(tmp_path / "two", profile=MEMOS)
    assert len(fixture.hosts) == 2
    assert fixture.single_host_production is True
    assert fixture.production_hosts == (fixture.coordinator_host,)
    assert fixture.peer_host is None
    assert fixture.app_host is fixture.coordinator_host
    assert fixture.db_host is fixture.coordinator_host
    assert fixture.prod_machines == (MEMOS.prod_machines[0],)
    assert fixture.recover_machines == (MEMOS.recover_machines[0],)
    assert fixture.drill_host is fixture.staging_host
    assert fixture.shared_drill_staging is True
    assert fixture.coordinator_host.roles == ("coordinator",)
    assert fixture.drill_host.roles == ("drill", "staging")


def test_three_host_group_shares_drill_and_staging_host(tmp_path, monkeypatch):
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    monkeypatch.setenv("FUDGE_E2E_HOSTS", _hosts_env(3))
    fixture = new_fixture(tmp_path / "three", profile=NEXTCLOUD)
    assert len(fixture.hosts) == 3
    assert fixture.single_host_production is False
    assert len(fixture.production_hosts) == 2
    assert fixture.peer_host is not None
    assert fixture.app_host is fixture.peer_host
    assert fixture.prod_machines == NEXTCLOUD.prod_machines
    assert fixture.drill_host is fixture.staging_host
    assert fixture.shared_drill_staging is True
    assert fixture.hosts[0].roles == ("coordinator",)
    assert fixture.hosts[1].roles == ("peer",)
    assert fixture.hosts[2].roles == ("drill", "staging")


def test_ten_hosts_partition_for_parallel_profiles(tmp_path, monkeypatch):
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    monkeypatch.setenv("FUDGE_E2E_HOSTS", _hosts_env(10))
    monkeypatch.setenv("FUDGE_E2E_MATRIX", "nextcloud,erpnext,memos")
    groups = host_groups()
    assert [len(group) for group in groups] == [4, 3, 3]
    fixtures = [
        new_fixture(tmp_path / profile.name, profile=profile)
        for profile in (NEXTCLOUD, ERPNEXT, MEMOS)
    ]
    assert [fixture.host_group_index for fixture in fixtures] == [0, 1, 2]
    assert [fixture.host_group_count for fixture in fixtures] == [3, 3, 3]
    host_sets = [frozenset(host.ssh for host in fixture.hosts) for fixture in fixtures]
    assert len(set(host_sets)) == 3
    assert fixtures[0].shared_drill_staging is False
    assert fixtures[1].shared_drill_staging is True
    assert fixtures[2].shared_drill_staging is True
    assert all(fixture.single_host_production is False for fixture in fixtures)


def test_too_few_hosts_fail_clearly(tmp_path, monkeypatch):
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    monkeypatch.setenv("FUDGE_E2E_HOSTS", _hosts_env(2))
    with pytest.raises(ValueError, match="at least 2"):
        new_fixture(tmp_path / "fixture", profile=MEMOS, hosts=("100.64.0.1",))
    fixture = new_fixture(tmp_path / "two", profile=MEMOS)
    assert len(fixture.hosts) == 2
    monkeypatch.setenv("FUDGE_E2E_HOSTS", _hosts_env(1))
    with pytest.raises(RuntimeError, match="at least 2"):
        host_groups()


def test_explicit_hosts_accept_strings(tmp_path, monkeypatch):
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    fixture = new_fixture(
        tmp_path / "fixture",
        profile=MEMOS,
        hosts=("100.64.0.11", "user@100.64.0.12", "root@100.64.0.13#drill", "root@100.64.0.14#staging"),
    )
    assert isinstance(fixture, Fixture)
    assert [host.ssh for host in fixture.hosts] == [
        "root@100.64.0.11",
        "user@100.64.0.12",
        "root@100.64.0.13",
        "root@100.64.0.14",
    ]
    assert fixture.drill_host.expected_hostname == "drill"
    assert fixture.staging_host.expected_hostname == "staging"
    assert fixture.drill_host is not fixture.staging_host
    shared = new_fixture(
        tmp_path / "shared",
        profile=MEMOS,
        hosts=("100.64.0.11", "user@100.64.0.12", "root@100.64.0.13#drill"),
    )
    assert shared.drill_host is shared.staging_host
    assert shared.drill_host.expected_hostname == "drill"
    with pytest.raises(ValueError, match="at least 2"):
        new_fixture(tmp_path / "bad", profile=MEMOS, hosts=("100.64.0.11",))
    with pytest.raises(ValueError, match="at most 4"):
        new_fixture(
            tmp_path / "too-many",
            profile=MEMOS,
            hosts=("100.64.0.11", "100.64.0.12", "100.64.0.13", "100.64.0.14", "100.64.0.15"),
        )


def test_env_host_letters_extend_inventory(tmp_path, monkeypatch):
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    monkeypatch.delenv("FUDGE_E2E_HOSTS", raising=False)
    monkeypatch.setenv("FUDGE_E2E_HOST_A", "100.64.0.1")
    monkeypatch.setenv("FUDGE_E2E_HOST_B", "100.64.0.2")
    monkeypatch.setenv("FUDGE_E2E_HOST_C", "100.64.0.3")
    monkeypatch.setenv("FUDGE_E2E_HOST_D", "100.64.0.4")
    monkeypatch.setenv("FUDGE_E2E_HOST_GROUP", "0")
    inventory = load_host_inventory()
    assert [host.ssh for host in inventory] == [
        "root@100.64.0.1",
        "root@100.64.0.2",
        "root@100.64.0.3",
        "root@100.64.0.4",
    ]


def test_env_host_workers_is_not_treated_as_host_entry(tmp_path, monkeypatch):
    path = _write_credentials(tmp_path)
    monkeypatch.setenv("FUDGE_E2E_CREDENTIALS_FILE", str(path))
    monkeypatch.delenv("FUDGE_E2E_HOSTS", raising=False)
    monkeypatch.setenv("FUDGE_E2E_HOST_WORKERS", "2")
    monkeypatch.setenv("FUDGE_E2E_HOST_A", "100.64.0.1")
    monkeypatch.setenv("FUDGE_E2E_HOST_B", "100.64.0.2")
    inventory = load_host_inventory()
    assert [host.ssh for host in inventory] == ["root@100.64.0.1", "root@100.64.0.2"]
    assert all("workers" not in host.key for host in inventory)
    groups = host_groups()
    assert [len(group) for group in groups] == [2]
