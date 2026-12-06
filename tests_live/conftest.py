"""Configuration for deliberately separate, non-mocked integration tests."""

from __future__ import annotations

import os

import pytest


def pytest_sessionstart(session: pytest.Session) -> None:
    # Fail rather than silently skip when these tests are run without services.
    if os.getenv("RBACX_LIVE_SERVICES") != "1":
        raise pytest.UsageError(
            "Real-service tests require RBACX_LIVE_SERVICES=1 and the Docker "
            "stack in .github/integration/docker-compose.yml"
        )
