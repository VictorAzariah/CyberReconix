"""
Professional HTML, DOCX, and PDF Report Generator for AegisScope.
All exported content passes through secret redaction so credentials, tokens,
API keys, and cookies are never embedded in generated reports.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict, List

from docx import Document
from docx.shared import Pt, RGBColor
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.config import APP_NAME, APP_TAGLINE, APP_VERSION, REPORTS_DIR, ensure_data_directories
from app.core.database import Database, row_to_dict, rows_to_dicts, utcnow_iso
from app.core.scope_engine import ScopeEngine
from app.core.security import SecretVault, redact_secrets
from app.services.findings_service import SEVERITY_ORDER


class ReportGenerator:
    """Builds structured assessment bundles and renders HTML, DOCX, and PDF reports."""

    def __init__(self, db: Database, scope_engine: ScopeEngine, vault: SecretVault) -> None:
        self.db = db
        self.scope_engine = scope_engine
        self.vault = vault

    def _active_secrets_list(self) -> List[str]:
        sec = self.vault.get_secret("openrouter_api_key")
        return [sec] if sec else []

    def _scrub(self, text: Any) -> str:
        return redact_secrets(str(text or ""), self._active_secrets_list())

    def gather_project_bundle(self, project_id: str) -> Dict[str, Any]:
        with self.db.connection() as conn:
            project = row_to_dict(conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone())
            if not project:
                raise ValueError(f"Project not found: {project_id}")
            assets = rows_to_dicts(conn.execute("SELECT * FROM assets WHERE project_id = ? ORDER BY asset_type, value", (project_id,)).fetchall())
            findings = rows_to_dicts(conn.execute("SELECT * FROM findings WHERE project_id = ?", (project_id,)).fetchall())
            tasks = rows_to_dicts(conn.execute("SELECT * FROM tasks WHERE project_id = ? ORDER BY created_at DESC LIMIT 100", (project_id,)).fetchall())
            runs = rows_to_dicts(conn.execute("SELECT * FROM assessment_runs WHERE project_id = ? ORDER BY started_at DESC", (project_id,)).fetchall())

        scope = self.scope_engine.get_scope(project_id)
        settings = self.db.get_setting("global_settings", {}) or {}
        org_name = self._scrub(settings.get("report_organization", "AegisScope Security Assessment"))

        findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 0), reverse=True)
        sev_counts = {k: 0 for k in ("critical", "high", "medium", "low", "informational")}
        for f in findings:
            sev = f["severity"].lower()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

        clean_findings = []
        for f in findings:
            refs = json.loads(f.get("references_json") or "[]")
            clean_findings.append({
                "id": f["id"],
                "title": self._scrub(f["title"]),
                "severity": f["severity"],
                "confidence": f["confidence"],
                "verification_status": f["verification_status"],
                "asset": self._scrub(f["asset"]),
                "ip_address": self._scrub(f["ip_address"]),
                "domain": self._scrub(f["domain"]),
                "port": f["port"],
                "service": self._scrub(f["service"]),
                "cve": self._scrub(f["cve"]),
                "cwe": self._scrub(f["cwe"]),
                "evidence": self._scrub(f["evidence"]),
                "affected_endpoint": self._scrub(f["affected_endpoint"]),
                "description": self._scrub(f["description"]),
                "recommended_fix": self._scrub(f["recommended_fix"]),
                "detection_tool": self._scrub(f["detection_tool"]),
                "detection_timestamp": f["detection_timestamp"],
                "assessment_method": self._scrub(f["assessment_method"]),
                "references": [self._scrub(r) for r in refs],
            })

        clean_tasks = []
        for t in tasks:
            clean_tasks.append({
                "id": t["id"],
                "mode": t["mode"],
                "target": self._scrub(t["target"]),
                "tool": self._scrub(t["tool"]),
                "tool_version": self._scrub(t["tool_version"]),
                "status": t["status"],
                "executed_command": self._scrub(t["executed_command"]),
                "started_at": t["started_at"] or "",
                "finished_at": t["finished_at"] or "",
                "stdout_tail": self._scrub(t["stdout_tail"]),
            })

        return {
            "generated_at": utcnow_iso(),
            "generator": f"{APP_NAME} v{APP_VERSION}",
            "organization": org_name,
            "project": {
                "id": project["id"],
                "name": self._scrub(project["name"]),
                "description": self._scrub(project["description"]),
                "notes": self._scrub(project["notes"]),
                "created_at": project["created_at"],
            },
            "scope": {
                "authorized_ips": scope.authorized_ips,
                "authorized_cidrs": scope.authorized_cidrs,
                "authorized_domains": scope.authorized_domains,
                "excluded_ips": scope.excluded_ips,
                "excluded_domains": scope.excluded_domains,
                "rate_limit_rps": scope.rate_limit_rps,
                "max_concurrent_targets": scope.max_concurrent_targets,
                "authorization_notes": self._scrub(scope.authorization_notes),
            },
            "summary": {
                "total_assets": len(assets),
                "total_findings": len(clean_findings),
                "severity_distribution": sev_counts,
                "runs_count": len(runs),
                "assessment_dates": [r["started_at"] for r in runs[:10]],
            },
            "assets": [
                {
                    "asset_type": a["asset_type"],
                    "value": self._scrub(a["value"]),
                    "ip_address": self._scrub(a["ip_address"]),
                    "domain": self._scrub(a["domain"]),
                    "port": a["port"],
                    "protocol": a["protocol"],
                    "service_name": self._scrub(a["service_name"]),
                    "service_version": self._scrub(a["service_version"]),
                    "url": self._scrub(a["url"]),
                    "verification_status": a["verification_status"],
                }
                for a in assets
            ],
            "findings": clean_findings,
            "tasks": clean_tasks,
        }

    def generate_html(self, project_id: str, output_path: Optional[Path] = None) -> Path:
        ensure_data_directories()
        data = self.gather_project_bundle(project_id)
        out = output_path or (REPORTS_DIR / f"aegisscope_report_{project_id}.html")

        sev = data["summary"]["severity_distribution"]
        findings_html = ""
        for f in data["findings"]:
            refs_html = "".join(f"<li>{html.escape(r)}</li>" for r in f["references"])
            findings_html += f"""
            <div class="finding-card sev-{html.escape(f['severity'])}">
              <div class="finding-header">
                <span class="badge badge-{html.escape(f['severity'])}">{html.escape(f['severity'].upper())}</span>
                <h3>{html.escape(f['title'])}</h3>
              </div>
              <p><strong>Affected Asset:</strong> {html.escape(f['asset'])} | <strong>Endpoint:</strong> {html.escape(f['affected_endpoint'] or 'N/A')} | <strong>Port/Service:</strong> {html.escape(str(f['port'] or '-'))} / {html.escape(f['service'] or '-')}</p>
              <p><strong>Tool:</strong> {html.escape(f['detection_tool'])} | <strong>Confidence:</strong> {html.escape(f['confidence'])} | <strong>Status:</strong> {html.escape(f['verification_status'])} {(' | <strong>CWE:</strong> ' + html.escape(f['cwe'])) if f['cwe'] else ''} {(' | <strong>CVE:</strong> ' + html.escape(f['cve'])) if f['cve'] else ''}</p>
              <p><strong>Description & Risk:</strong> {html.escape(f['description'])}</p>
              <pre class="evidence">{html.escape(f['evidence'] or 'No raw evidence recorded.')}</pre>
              <p><strong>Recommended Remediation:</strong> {html.escape(f['recommended_fix'] or 'Review and harden affected configuration.')}</p>
              {f'<ul>{refs_html}</ul>' if refs_html else ''}
            </div>
            """

        assets_rows = "".join(
            f"<tr><td>{html.escape(a['asset_type'])}</td><td>{html.escape(a['value'])}</td><td>{html.escape(str(a['port'] or '-'))}</td><td>{html.escape(a['service_name'] or '-')}</td><td>{html.escape(a['service_version'] or '-')}</td><td>{html.escape(a['verification_status'])}</td></tr>"
            for a in data["assets"]
        )
        tasks_rows = "".join(
            f"<tr><td>{html.escape(t['id'])}</td><td>{html.escape(t['mode'])}</td><td>{html.escape(t['tool'])}</td><td>{html.escape(t['tool_version'] or '-')}</td><td>{html.escape(t['status'])}</td><td><code>{html.escape(t['executed_command'] or '-')}</code></td></tr>"
            for t in data["tasks"]
        )
        appendices_html = "".join(
            f"<div class='appendix-block'><strong>{html.escape(t['id'])} ({html.escape(t['target'])})</strong> [{html.escape(t['started_at'])}]<pre>{html.escape((t['stdout_tail'] or '')[-1500:])}</pre></div>"
            for t in data["tasks"][:15] if t["stdout_tail"]
        )

        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AegisScope Security Assessment Report — {html.escape(data['project']['name'])}</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 36px; line-height: 1.55; }}
  .container {{ max-width: 1100px; margin: 0 auto; background: #111c33; border: 1px solid #233354; border-radius: 12px; padding: 36px; }}
  h1, h2, h3 {{ color: #f8fafc; }}
  .subtitle {{ color: #94a3b8; margin-top: -10px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(6, 1fr); gap: 12px; margin: 20px 0; }}
  .kpi {{ background: #0b1324; border: 1px solid #1e293b; border-radius: 8px; padding: 14px; text-align: center; }}
  .kpi .num {{ font-size: 24px; font-weight: 700; color: #38bdf8; }}
  .kpi .lbl {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
  table {{ width: 100%; border-collapse: collapse; margin: 16px 0 28px; font-size: 13px; }}
  th, td {{ border: 1px solid #1e293b; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #0b1324; color: #cbd5e1; }}
  .finding-card {{ background: #0b1324; border: 1px solid #1e293b; border-left: 4px solid #64748b; border-radius: 8px; padding: 16px; margin-bottom: 16px; }}
  .sev-critical {{ border-left-color: #ef4444; }}
  .sev-high {{ border-left-color: #f97316; }}
  .sev-medium {{ border-left-color: #eab308; }}
  .sev-low {{ border-left-color: #3b82f6; }}
  .sev-informational {{ border-left-color: #64748b; }}
  .finding-header {{ display: flex; align-items: center; gap: 10px; }}
  .badge {{ padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }}
  .badge-critical {{ background: #7f1d1d; color: #fecaca; }}
  .badge-high {{ background: #7c2d12; color: #fed7aa; }}
  .badge-medium {{ background: #713f12; color: #fef08a; }}
  .badge-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .badge-informational {{ background: #334155; color: #e2e8f0; }}
  pre {{ background: #060b16; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; color: #cbd5e1; white-space: pre-wrap; }}
  .appendix-block {{ margin-bottom: 16px; }}
</style>
</head>
<body>
<div class="container">
  <h1>{html.escape(APP_NAME)} Security Assessment Report</h1>
  <p class="subtitle">{html.escape(APP_TAGLINE)} &bull; {html.escape(data['organization'])} &bull; Generated {html.escape(data['generated_at'])}</p>

  <h2>1. Executive Summary</h2>
  <p><strong>Project:</strong> {html.escape(data['project']['name'])}<br/>
  <strong>Description:</strong> {html.escape(data['project']['description'] or 'Authorized security posture assessment.')}<br/>
  <strong>Authorization Scope:</strong> IPs={html.escape(', '.join(data['scope']['authorized_ips']) or 'None')} | CIDRs={html.escape(', '.join(data['scope']['authorized_cidrs']) or 'None')} | Domains={html.escape(', '.join(data['scope']['authorized_domains']) or 'None')}<br/>
  <strong>Rate Limits:</strong> {data['scope']['rate_limit_rps']} req/s (max concurrent targets: {data['scope']['max_concurrent_targets']})</p>

  <div class="kpi-grid">
    <div class="kpi"><div class="num">{data['summary']['total_assets']}</div><div class="lbl">Assets</div></div>
    <div class="kpi"><div class="num">{data['summary']['total_findings']}</div><div class="lbl">Findings</div></div>
    <div class="kpi"><div class="num">{sev['critical']}</div><div class="lbl">Critical</div></div>
    <div class="kpi"><div class="num">{sev['high']}</div><div class="lbl">High</div></div>
    <div class="kpi"><div class="num">{sev['medium']}</div><div class="lbl">Medium</div></div>
    <div class="kpi"><div class="num">{sev['low'] + sev['informational']}</div><div class="lbl">Low / Info</div></div>
  </div>

  <h2>2. Technical Findings</h2>
  {findings_html or '<p>No security findings recorded for this project yet.</p>'}

  <h2>3. Asset Inventory</h2>
  <table>
    <thead><tr><th>Type</th><th>Asset</th><th>Port</th><th>Service</th><th>Version</th><th>Scope Status</th></tr></thead>
    <tbody>{assets_rows or '<tr><td colspan="6">No assets recorded.</td></tr>'}</tbody>
  </table>

  <h2>4. Assessment Methodology & Executed Tasks</h2>
  <p>Assessments adhered to AegisScope deterministic scope validation, conservative rate limiting, and non-destructive configuration checks. Credentials and secrets are automatically redacted from all output artifacts.</p>
  <table>
    <thead><tr><th>Task ID</th><th>Mode</th><th>Tool</th><th>Version</th><th>Status</th><th>Command / Method</th></tr></thead>
    <tbody>{tasks_rows or '<tr><td colspan="6">No tasks executed yet.</td></tr>'}</tbody>
  </table>

  <h2>5. Appendices — Scan Output Excerpts</h2>
  {appendices_html or '<p>No raw scan excerpts recorded.</p>'}
</div>
</body>
</html>"""
        out.write_text(html_doc, encoding="utf-8")
        return out

    def generate_docx(self, project_id: str, output_path: Optional[Path] = None) -> Path:
        ensure_data_directories()
        data = self.gather_project_bundle(project_id)
        out = output_path or (REPORTS_DIR / f"aegisscope_report_{project_id}.docx")

        doc = Document()
        title = doc.add_heading(f"{APP_NAME} Security Assessment Report", level=0)
        p_sub = doc.add_paragraph(f"{APP_TAGLINE} | {data['organization']} | Generated: {data['generated_at']}")
        p_sub.runs[0].font.color.rgb = RGBColor(100, 116, 139)

        doc.add_heading("1. Executive Summary", level=1)
        doc.add_paragraph(f"Project: {data['project']['name']}")
        doc.add_paragraph(f"Description: {data['project']['description'] or 'Authorized security assessment.'}")
        sev = data["summary"]["severity_distribution"]
        doc.add_paragraph(
            f"Total Assets: {data['summary']['total_assets']} | Total Findings: {data['summary']['total_findings']} "
            f"(Critical: {sev['critical']}, High: {sev['high']}, Medium: {sev['medium']}, Low: {sev['low']}, Info: {sev['informational']})"
        )
        doc.add_paragraph(
            f"Scope IPs: {', '.join(data['scope']['authorized_ips']) or 'None'} | "
            f"CIDRs: {', '.join(data['scope']['authorized_cidrs']) or 'None'} | "
            f"Domains: {', '.join(data['scope']['authorized_domains']) or 'None'}"
        )

        doc.add_heading("2. Technical Findings", level=1)
        if not data["findings"]:
            doc.add_paragraph("No security findings recorded.")
        for idx, f in enumerate(data["findings"], 1):
            doc.add_heading(f"{idx}. [{f['severity'].upper()}] {f['title']}", level=2)
            doc.add_paragraph(
                f"Asset: {f['asset']} | Endpoint: {f['affected_endpoint'] or 'N/A'} | "
                f"Port/Service: {f['port'] or '-'} / {f['service'] or '-'} | Tool: {f['detection_tool']}"
            )
            doc.add_paragraph(f"Description: {f['description']}")
            doc.add_paragraph(f"Evidence: {f['evidence'] or 'N/A'}")
            doc.add_paragraph(f"Recommended Remediation: {f['recommended_fix'] or 'Review configuration.'}")

        doc.add_heading("3. Asset Inventory", level=1)
        table = doc.add_table(rows=1, cols=5)
        table.style = "Table Grid"
        hdr = table.rows[0].cells
        hdr[0].text, hdr[1].text, hdr[2].text, hdr[3].text, hdr[4].text = "Type", "Asset", "Port", "Service", "Status"
        for a in data["assets"]:
            row_cells = table.add_row().cells
            row_cells[0].text = str(a["asset_type"])
            row_cells[1].text = str(a["value"])
            row_cells[2].text = str(a["port"] or "-")
            row_cells[3].text = f"{a['service_name']} {a['service_version']}".strip() or "-"
            row_cells[4].text = str(a["verification_status"])

        doc.add_heading("4. Assessment Methodology", level=1)
        doc.add_paragraph(
            f"Rate Limit: {data['scope']['rate_limit_rps']} req/s | Max Concurrent Targets: {data['scope']['max_concurrent_targets']} | "
            "Conservative non-intrusive profiles enforced. Secrets automatically redacted."
        )
        for t in data["tasks"]:
            doc.add_paragraph(f"• {t['id']} [{t['mode']}] {t['tool']} ({t['status']}): {t['executed_command'] or 'internal'}", style="List Bullet")

        doc.add_heading("5. Appendices", level=1)
        for t in data["tasks"][:10]:
            if t["stdout_tail"]:
                p = doc.add_paragraph(f"Task {t['id']} ({t['target']}):\n{t['stdout_tail'][-800:]}")
                for r in p.runs:
                    r.font.size = Pt(8)

        doc.save(str(out))
        return out

    def generate_pdf(self, project_id: str, output_path: Optional[Path] = None) -> Path:
        ensure_data_directories()
        data = self.gather_project_bundle(project_id)
        out = output_path or (REPORTS_DIR / f"aegisscope_report_{project_id}.pdf")

        doc = SimpleDocTemplate(str(out), pagesize=LETTER, title=f"AegisScope Report - {data['project']['name']}")
        styles = getSampleStyleSheet()
        h1 = styles["Heading1"]
        h2 = styles["Heading2"]
        body = styles["BodyText"]
        mono = ParagraphStyle("MonoSmall", parent=styles["Code"], fontSize=7.5, leading=9.5)

        story: List[Any] = [
            Paragraph(f"{html.escape(APP_NAME)} Security Assessment Report", styles["Title"]),
            Paragraph(html.escape(f"{APP_TAGLINE} | {data['organization']} | Generated {data['generated_at']}"), body),
            Spacer(1, 12),
            Paragraph("1. Executive Summary", h1),
            Paragraph(html.escape(f"Project: {data['project']['name']}"), body),
            Paragraph(html.escape(f"Description: {data['project']['description'] or 'Authorized assessment.'}"), body),
        ]

        sev = data["summary"]["severity_distribution"]
        story.append(
            Paragraph(
                html.escape(
                    f"Assets: {data['summary']['total_assets']} | Findings: {data['summary']['total_findings']} "
                    f"(Critical: {sev['critical']}, High: {sev['high']}, Medium: {sev['medium']}, Low: {sev['low']}, Info: {sev['informational']})"
                ),
                body,
            )
        )
        story.append(Spacer(1, 10))

        story.append(Paragraph("2. Technical Findings", h1))
        if not data["findings"]:
            story.append(Paragraph("No security findings recorded.", body))
        for idx, f in enumerate(data["findings"], 1):
            story.append(Paragraph(html.escape(f"{idx}. [{f['severity'].upper()}] {f['title']}"), h2))
            story.append(Paragraph(html.escape(f"Asset: {f['asset']} | Endpoint: {f['affected_endpoint'] or 'N/A'} | Tool: {f['detection_tool']}"), body))
            story.append(Paragraph(html.escape(f"Description: {f['description']}"), body))
            story.append(Paragraph(html.escape(f"Evidence: {f['evidence'] or 'N/A'}"), mono))
            story.append(Paragraph(html.escape(f"Remediation: {f['recommended_fix'] or 'Review configuration.'}"), body))
            story.append(Spacer(1, 6))

        story.append(Paragraph("3. Asset Inventory", h1))
        table_data = [["Type", "Asset", "Port", "Service", "Status"]]
        for a in data["assets"][:80]:
            table_data.append([
                a["asset_type"],
                a["value"][:42],
                str(a["port"] or "-"),
                (a["service_name"] or "-")[:22],
                a["verification_status"],
            ])
        t = Table(table_data, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(t)
        story.append(Spacer(1, 10))

        story.append(Paragraph("4. Assessment Methodology & Appendices", h1))
        story.append(
            Paragraph(
                html.escape(
                    f"Rate limit: {data['scope']['rate_limit_rps']} req/s | Max concurrent targets: {data['scope']['max_concurrent_targets']}. "
                    "All credentials, API keys, and tokens are redacted prior to export."
                ),
                body,
            )
        )
        for task in data["tasks"][:15]:
            story.append(Paragraph(html.escape(f"• {task['id']} [{task['mode']}] {task['tool']} ({task['status']}): {task['executed_command'] or 'internal'}"), mono))

        doc.build(story)
        return out
