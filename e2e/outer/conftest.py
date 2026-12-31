"""Outer-tier unit-fixture expected-scope defaults."""

from __future__ import annotations

import os

import pytest


@pytest.fixture(autouse=True)
def _expected_scope_for_unit_fixture_credentials(monkeypatch):
    # Outer tests that only exercise unit fixtures use the shared CRED_VALUES
    # credentials (bucket "env-bucket", endpoint "https://s3.env.test"). Real
    # host runs/CI must supply FUDGE_E2E_EXPECTED_* explicitly and fail closed.
    if (
        os.environ.get("FUDGE_E2E_S3_BUCKET", "").strip() == "env-bucket"
        and not os.environ.get("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET")
    ):
        monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", "env-bucket")
    if (
        os.environ.get("FUDGE_E2E_S3_ENDPOINT", "").strip().rstrip("/") == "https://s3.env.test"
        and not os.environ.get("FUDGE_E2E_EXPECTED_S3_ENDPOINT")
    ):
        monkeypatch.setenv("FUDGE_E2E_EXPECTED_S3_ENDPOINT", "https://s3.env.test")
