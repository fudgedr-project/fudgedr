"""E2E live test matrix: one profile per demo IaC repo and datastore driver."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class AppProfile:
    name: str
    db_type: str
    db_service: str
    app_service: str
    quiesce_services: tuple[str, ...]
    images: tuple[str, ...]
    volume_name: str
    path: str
    path_uid: int
    path_gid: int
    db_password_env: str
    admin_password_env: str
    demo_prod_hosts: tuple[str, str]
    demo_staging_host: str
    demo_drill_host: str = "root@drill.example.com"
    extra_volumes: tuple[str, ...] = ()

    @property
    def has_db(self) -> bool:
        return self.db_type in ("postgres", "mysql")

    @property
    def has_database_component(self) -> bool:
        return self.db_type in ("postgres", "mysql", "sqlite")

    @property
    def has_path(self) -> bool:
        return bool(self.path)

    @property
    def component_count(self) -> int:
        count = 0
        if self.has_database_component:
            count += 1
        if self.volume_name:
            count += 1
        if self.has_path:
            count += 1
        return count

    @property
    def project(self) -> str:
        return f"fudge-e2e-{self.name}"

    @property
    def prod_context(self) -> str:
        return f"{self.project}-prod"

    @property
    def staging_context(self) -> str:
        return f"{self.project}-staging"

    @property
    def prod_machines(self) -> tuple[str, str]:
        return (f"{self.name}-prod-1", f"{self.name}-prod-2")

    @property
    def recover_machines(self) -> tuple[str, str]:
        return (f"{self.name}-prod-new-1", f"{self.name}-prod-new-2")

    @property
    def staging_machine(self) -> str:
        return f"{self.name}-staging-1"

    @property
    def srv_key(self) -> str:
        return f"srv_{self.name}"

    @property
    def fixture_volumes(self) -> frozenset[str]:
        volumes: set[str] = set()
        if self.volume_name:
            volumes.add(self.volume_name)
        volumes.update(self.extra_volumes)
        if self.db_type in ("postgres", "mysql"):
            volumes.add("db_data")
        return frozenset(volumes)


NEXTCLOUD = AppProfile(
    name="nextcloud",
    db_type="postgres",
    db_service="db",
    app_service="app",
    quiesce_services=("app",),
    images=("postgres:16", "nextcloud:30-apache"),
    volume_name="nextcloud_data",
    path="/srv/nextcloud/config",
    path_uid=33,
    path_gid=33,
    db_password_env="NEXTCLOUD_DB_PASSWORD",
    admin_password_env="NEXTCLOUD_ADMIN_PASSWORD",
    demo_prod_hosts=("root@10.0.0.11", "root@10.0.0.12"),
    demo_staging_host="root@10.0.0.21",
)

ERPNEXT = AppProfile(
    name="erpnext",
    db_type="mysql",
    db_service="db",
    app_service="app",
    quiesce_services=("app",),
    images=("mariadb:10.6", "frappe/erpnext:v15.129.3"),
    volume_name="erpnext_sites",
    path="/srv/erpnext/config",
    path_uid=1000,
    path_gid=1000,
    db_password_env="ERPNEXT_DB_PASSWORD",
    admin_password_env="ERPNEXT_ADMIN_PASSWORD",
    demo_prod_hosts=("root@10.0.0.31", "root@10.0.0.32"),
    demo_staging_host="root@10.0.0.41",
)

MEMOS = AppProfile(
    name="memos",
    db_type="sqlite",
    db_service="",
    app_service="app",
    quiesce_services=("app",),
    images=(
        "neosmemo/memos:26.11.3",
        "keinos/sqlite3@sha256:0138718854c2b65d4134b2f835e9feede6245f72064efbc86a0dc702f7850329",
    ),
    volume_name="memos_attachments",
    extra_volumes=("memos_data",),
    path="/srv/memos/config",
    path_uid=10001,
    path_gid=10001,
    db_password_env="",
    admin_password_env="MEMOS_ADMIN_PASSWORD",
    demo_prod_hosts=("root@10.0.0.51", "root@10.0.0.52"),
    demo_staging_host="root@10.0.0.61",
)

MATRIX: tuple[AppProfile, ...] = (NEXTCLOUD, ERPNEXT, MEMOS)
PROFILES = {profile.name: profile for profile in MATRIX}


def selected_profiles() -> tuple[AppProfile, ...]:
    raw = os.environ.get("FUDGE_E2E_MATRIX", "").strip()
    if not raw:
        return MATRIX
    names = [part.strip() for part in raw.split(",") if part.strip()]
    unknown = [name for name in names if name not in PROFILES]
    if unknown:
        raise ValueError(
            f"unknown FUDGE_E2E_MATRIX profile(s): {', '.join(unknown)} "
            f"(want {', '.join(PROFILES)})"
        )
    return tuple(PROFILES[name] for name in names)
