"""Unit tests for ScopeEngine, exclusions, testing windows, and rate limiting."""

from __future__ import annotations

import time
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.core.rate_limiter import HostRateGovernor
from app.core.scope_engine import is_within_testing_window
from app.main import create_app
from app.models.schemas import ScopePolicy


def test_scope_engine_exclusions_and_categories(isolated_container):
    app = create_app(container=isolated_container)
    client = TestClient(app)
    pid = client.post(
        "/api/projects",
        json={
            "name": "ScopeTest",
            "description": "",
            "notes": "",
            "scope": ScopePolicy(
                authorized_ips=["127.0.0.1"],
                authorized_cidrs=["10.10.0.0/16"],
                authorized_domains=["*.lab.local"],
                excluded_ips=["10.10.5.5"],
                excluded_domains=["prod.lab.local"],
                permitted_categories=["port_scan", "web_assessment"],
            ).model_dump(),
        },
    ).json()["id"]

    se = isolated_container.scope_engine
    assert se.check_target(pid, "127.0.0.1", "port_scan").allowed is True
    assert se.check_target(pid, "10.10.1.20", "port_scan").allowed is True
    # Excluded IP must override CIDR inclusion
    assert se.check_target(pid, "10.10.5.5", "port_scan").allowed is False
    # Excluded subdomain must override wildcard inclusion
    assert se.check_target(pid, "https://app.lab.local", "web_assessment").allowed is True
    assert se.check_target(pid, "https://prod.lab.local", "web_assessment").allowed is False
    # Unpermitted category blocked
    assert se.check_target(pid, "127.0.0.1", "directory_discovery").allowed is False
    # Unscoped passive collection permitted only when explicitly allowed as passive
    assert se.check_target(pid, "external.example", "port_scan", allow_passive_unscoped_domain=True).allowed is False


def test_testing_window_checks(isolated_container):
    morning = datetime(2026, 6, 1, 9, 30, tzinfo=timezone.utc)
    night = datetime(2026, 6, 1, 23, 30, tzinfo=timezone.utc)
    assert is_within_testing_window("08:00", "17:00", now=morning) is True
    assert is_within_testing_window("08:00", "17:00", now=night) is False
    # Overnight window wrap
    assert is_within_testing_window("22:00", "05:00", now=night) is True
    assert is_within_testing_window("22:00", "05:00", now=morning) is False


@pytest.mark.asyncio
async def test_rate_governor_enforces_spacing():
    gov = HostRateGovernor(global_rps=10.0, max_concurrent_per_host=1)
    t0 = time.monotonic()
    for _ in range(4):
        async with gov.throttle("127.0.0.1", per_host_rps=10.0):
            pass
    elapsed = time.monotonic() - t0
    # 4 acquisitions at 10 rps require at least ~0.25s spacing after first immediate call
    assert elapsed >= 0.22
