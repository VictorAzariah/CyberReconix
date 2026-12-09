"""Unit tests for findings deduplication, severity calibration, vault, and HTML/DOCX/PDF reports."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.security import redact_secrets
from app.main import create_app
from app.models.schemas import ScopePolicy


def test_findings_deduplication_and_reports_with_secret_redaction(isolated_container, tmp_path):
    app = create_app(container=isolated_container)
    client = TestClient(app)

    pid = client.post(
        "/api/projects",
        json={
            "name": "ReportTest",
            "description": "Report validation project",
            "notes": "",
            "scope": ScopePolicy(authorized_ips=["127.0.0.1"]).model_dump(),
        },
    ).json()["id"]

    # Store secret in vault and verify it is scrubbed from reports
    secret_tok = "sk-or-v1-supersecretkeyvalue12345678"
    isolated_container.vault.set_secret("openrouter_api_key", secret_tok)
    assert isolated_container.vault.get_secret("openrouter_api_key") == secret_tok
    assert "[REDACTED]" in redact_secrets(f"Bearer {secret_tok}")

    fs = isolated_container.findings_service
    # Low-confidence critical without strong evidence should calibrate down, never blindly stay critical
    f1 = fs.upsert_finding(
        project_id=pid,
        asset="http://127.0.0.1:8080",
        ip_address="127.0.0.1",
        port=8080,
        service="http",
        title="Missing Content-Security-Policy",
        description="CSP header absent.",
        severity="critical",
        confidence="low",
        evidence="short",
        affected_endpoint="http://127.0.0.1:8080/",
        detection_tool="tool_a",
        recommended_fix="Add CSP header.",
    )
    assert f1["severity"] != "critical"

    # Second tool reports identical issue -> must deduplicate & merge tool names
    f2 = fs.upsert_finding(
        project_id=pid,
        asset="http://127.0.0.1:8080",
        ip_address="127.0.0.1",
        port=8080,
        service="http",
        title="Missing Content-Security-Policy",
        description="CSP header absent.",
        severity="medium",
        confidence="high",
        evidence=f"Observed without CSP; leaked header api_key={secret_tok}",
        affected_endpoint="http://127.0.0.1:8080/",
        detection_tool="tool_b",
        recommended_fix="Add CSP header.",
    )
    assert f1["id"] == f2["id"]
    assert "tool_a" in f2["detection_tool"] and "tool_b" in f2["detection_tool"]
    assert secret_tok not in f2["evidence"]

    # Generate HTML, DOCX, PDF reports
    html_path = isolated_container.reports.generate_html(pid, tmp_path / "out.html")
    docx_path = isolated_container.reports.generate_docx(pid, tmp_path / "out.docx")
    pdf_path = isolated_container.reports.generate_pdf(pid, tmp_path / "out.pdf")

    assert html_path.is_file() and html_path.stat().st_size > 500
    assert docx_path.is_file() and docx_path.stat().st_size > 5000
    assert pdf_path.is_file() and pdf_path.stat().st_size > 1000
    assert secret_tok not in html_path.read_text(encoding="utf-8")
    assert pdf_path.read_bytes().startswith(b"%PDF")
