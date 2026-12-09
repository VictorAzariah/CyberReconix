"""Unit tests for Mode 1 IP, Mode 2 IP|ports, and Mode 3 URL validation."""

from __future__ import annotations

from app.models.schemas import ProjectCreate, ScopePolicy
from app.services.validators import (
    normalize_web_target,
    validate_ip_list,
    validate_port_records,
    validate_url_list,
)


def _create_scoped_project(container, scope: ScopePolicy) -> str:
    from fastapi.testclient import TestClient
    from app.main import create_app

    app = create_app(container=container)
    client = TestClient(app)
    resp = client.post("/api/projects", json={"name": "TestScope", "description": "", "notes": "", "scope": scope.model_dump()})
    assert resp.status_code == 200
    return resp.json()["id"]


def test_ip_validation_ipv4_ipv6_duplicates_invalid(isolated_container):
    pid = _create_scoped_project(
        isolated_container,
        ScopePolicy(
            authorized_ips=["192.0.2.10", "2001:db8::1"],
            authorized_cidrs=["198.51.100.0/24"],
            excluded_ips=["198.51.100.99"],
        ),
    )
    raw = """
    192.0.2.10
    192.0.2.10
    2001:0db8:0000:0000:0000:0000:0000:0001
    198.51.100.25
    198.51.100.99
    203.0.113.5
    999.999.1.1
    """
    res = validate_ip_list(raw, scope_engine=isolated_container.scope_engine, project_id=pid)
    assert res["valid_ips"] == ["192.0.2.10", "2001:db8::1", "198.51.100.25"]
    assert res["ipv4_count"] == 2
    assert res["ipv6_count"] == 1
    assert res["duplicates"] == ["192.0.2.10"]
    assert len(res["invalid_entries"]) == 1
    assert res["invalid_entries"][0]["input"] == "999.999.1.1"
    assert len(res["out_of_scope"]) == 2
    assert res["requires_confirmation"] is True


def test_port_records_validation_pipe_and_csv(isolated_container):
    pid = _create_scoped_project(
        isolated_container,
        ScopePolicy(authorized_ips=["192.0.2.10", "192.0.2.20"]),
    )
    raw = """
    192.0.2.10|80,443,8080
    192.0.2.10|443,8443
    192.0.2.20,22,3306
    192.0.2.20|
    192.0.2.20|70000
    not-an-ip|80
    198.51.100.1|80
    """
    res = validate_port_records(raw, scope_engine=isolated_container.scope_engine, project_id=pid)
    assert len(res["valid_records"]) == 2
    by_ip = {r["ip"]: r["ports"] for r in res["valid_records"]}
    assert by_ip["192.0.2.10"] == [80, 443, 8080, 8443]
    assert by_ip["192.0.2.20"] == [22, 3306]
    assert res["duplicates"] == ["192.0.2.10"]
    assert len(res["invalid_records"]) == 3
    assert len(res["out_of_scope"]) == 1


def test_url_normalization_and_validation(isolated_container):
    pid = _create_scoped_project(
        isolated_container,
        ScopePolicy(
            authorized_domains=["example.local", "*.corp.local"],
            excluded_domains=["restricted.corp.local"],
        ),
    )
    assert normalize_web_target("example.local") == "https://example.local"
    assert normalize_web_target("http://example.local:8080/api/") == "http://example.local:8080/api"
    assert normalize_web_target("ftp://example.local") is None

    raw = """
    example.local
    https://example.local:443
    http://app.corp.local:8080
    https://restricted.corp.local
    https://outside.otherdomain.com
    not a valid url!
    """
    res = validate_url_list(raw, scope_engine=isolated_container.scope_engine, project_id=pid)
    assert res["valid_urls"] == ["https://example.local", "http://app.corp.local:8080"]
    assert res["duplicates"] == ["https://example.local"]
    assert len(res["out_of_scope"]) == 2
    assert len(res["invalid_entries"]) == 1
