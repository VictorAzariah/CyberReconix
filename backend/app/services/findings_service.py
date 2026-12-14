"""Centralized finding normalization, deterministic rule-based severity, OWASP/CWE mapping, and triage."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any, Dict, List, Optional

from app.core.database import Database, row_to_dict, rows_to_dicts, utcnow_iso
from app.core.security import redact_secrets
from app.core.severity_engine import SEVERITY_ORDER, evaluate_deterministic_severity, map_owasp_category


def compute_finding_fingerprint(
    *,
    asset: str,
    title: str,
    port: Optional[int] = None,
    affected_endpoint: str = "",
    cve: str = "",
) -> str:
    norm_title = " ".join(title.lower().strip().split())
    key_material = f"{asset.lower().strip()}|{port or ''}|{affected_endpoint.lower().strip()}|{cve.upper().strip() or norm_title}"
    return hashlib.sha256(key_material.encode("utf-8")).hexdigest()[:32]


class FindingsService:
    """Manages normalized, evidence-backed, deduplicated security findings and triage lifecycle."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def upsert_finding(
        self,
        *,
        project_id: str,
        asset: str,
        title: str,
        description: str,
        severity: str,
        detection_tool: str,
        tool_version: str = "",
        ip_address: str = "",
        domain: str = "",
        port: Optional[int] = None,
        service: str = "",
        confidence: str = "medium",
        cve: str = "",
        cwe: str = "",
        owasp_category: str = "",
        cvss: Optional[float] = None,
        evidence: str = "",
        raw_output: str = "",
        screenshot_path: str = "",
        affected_endpoint: str = "",
        assessment_method: str = "",
        technical_impact: str = "",
        recommended_fix: str = "",
        references: Optional[List[str]] = None,
        assessment_run_id: str = "",
        likelihood: str = "medium",
        reproduction_summary: str = "",
        evidence_source_type: str = "scanner_detected",
        http_request_excerpt: str = "",
        http_response_excerpt: str = "",
        finding_category: str = "",
    ) -> Dict[str, Any]:
        clean_evidence = redact_secrets(evidence)
        clean_raw = redact_secrets(raw_output)
        clean_method = redact_secrets(assessment_method)
        clean_repro = redact_secrets(reproduction_summary)[:2000]
        clean_http_req = redact_secrets(http_request_excerpt)[:4000]
        clean_http_resp = redact_secrets(http_response_excerpt)[:4000]

        # Deterministic rule-based severity + OWASP mapping
        final_sev, sev_rationale = evaluate_deterministic_severity(
            severity,
            evidence=clean_evidence,
            confidence=confidence,
            cvss=cvss,
            cve=cve,
        )
        owasp = owasp_category or map_owasp_category(cwe=cwe, title=title)
        impact_text = technical_impact or f"{description} ({sev_rationale})"

        fp = compute_finding_fingerprint(
            asset=asset,
            title=title,
            port=port,
            affected_endpoint=affected_endpoint,
            cve=cve,
        )
        now = utcnow_iso()

        with self.db.connection() as conn:
            existing = row_to_dict(
                conn.execute(
                    "SELECT * FROM findings WHERE project_id = ? AND fingerprint = ?",
                    (project_id, fp),
                ).fetchone()
            )
            if existing:
                tools = sorted({t.strip() for t in (existing["detection_tool"] + "," + detection_tool).split(",") if t.strip()})
                merged_tool = ", ".join(tools)
                best_sev = final_sev if SEVERITY_ORDER.get(final_sev, 0) > SEVERITY_ORDER.get(existing["severity"], 0) else existing["severity"]
                merged_evidence = existing["evidence"]
                if clean_evidence and clean_evidence not in merged_evidence:
                    merged_evidence = f"{merged_evidence}\n[{detection_tool}] {clean_evidence}".strip()
                conn.execute(
                    """
                    UPDATE findings
                    SET detection_tool = ?,
                        severity = ?,
                        evidence = ?,
                        raw_output = COALESCE(NULLIF(?, ''), raw_output),
                        owasp_category = COALESCE(NULLIF(?, ''), owasp_category),
                        cvss = COALESCE(?, cvss),
                        likelihood = COALESCE(NULLIF(?, ''), likelihood),
                        reproduction_summary = COALESCE(NULLIF(?, ''), reproduction_summary),
                        http_request_excerpt = COALESCE(NULLIF(?, ''), http_request_excerpt),
                        http_response_excerpt = COALESCE(NULLIF(?, ''), http_response_excerpt),
                        finding_category = COALESCE(NULLIF(?, ''), finding_category),
                        detection_timestamp = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        merged_tool,
                        best_sev,
                        merged_evidence,
                        clean_raw[:4000],
                        owasp,
                        cvss,
                        likelihood,
                        clean_repro,
                        clean_http_req,
                        clean_http_resp,
                        finding_category,
                        now,
                        now,
                        existing["id"],
                    ),
                )
                return row_to_dict(conn.execute("SELECT * FROM findings WHERE id = ?", (existing["id"],)).fetchone()) or existing

            finding_id = f"fnd-{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO findings (
                    id, project_id, fingerprint, asset, ip_address, domain, port, service,
                    title, description, technical_impact, severity, confidence, cve, cwe, owasp_category,
                    cvss, evidence, raw_output, screenshot_path, affected_endpoint,
                    detection_tool, tool_version, detection_timestamp, assessment_method,
                    recommended_fix, references_json, verification_status, assessment_run_id,
                    likelihood, reproduction_summary, evidence_source_type,
                    http_request_excerpt, http_response_excerpt, finding_category,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    project_id,
                    fp,
                    asset,
                    ip_address,
                    domain,
                    port,
                    service,
                    title,
                    description,
                    impact_text,
                    final_sev,
                    confidence.lower(),
                    cve,
                    cwe,
                    owasp,
                    cvss,
                    clean_evidence,
                    clean_raw[:8000],
                    screenshot_path,
                    affected_endpoint,
                    detection_tool,
                    tool_version,
                    now,
                    clean_method,
                    recommended_fix,
                    json.dumps(references or []),
                    assessment_run_id,
                    likelihood,
                    clean_repro,
                    evidence_source_type,
                    clean_http_req,
                    clean_http_resp,
                    finding_category,
                    now,
                    now,
                ),
            )
            return row_to_dict(conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()) or {"id": finding_id}

    def list_findings(
        self,
        *,
        project_id: Optional[str] = None,
        severity: Optional[str] = None,
        ip_address: Optional[str] = None,
        domain: Optional[str] = None,
        port: Optional[int] = None,
        service: Optional[str] = None,
        tool: Optional[str] = None,
        cve: Optional[str] = None,
        cwe: Optional[str] = None,
        confidence: Optional[str] = None,
        status: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses = ["1=1"]
        params: List[Any] = []
        if project_id:
            clauses.append("project_id = ?")
            params.append(project_id)
        if severity:
            clauses.append("LOWER(severity) = LOWER(?)")
            params.append(severity)
        if ip_address:
            clauses.append("ip_address LIKE ?")
            params.append(f"%{ip_address}%")
        if domain:
            clauses.append("LOWER(domain) LIKE LOWER(?)")
            params.append(f"%{domain}%")
        if port is not None:
            clauses.append("port = ?")
            params.append(port)
        if service:
            clauses.append("LOWER(service) LIKE LOWER(?)")
            params.append(f"%{service}%")
        if tool:
            clauses.append("LOWER(detection_tool) LIKE LOWER(?)")
            params.append(f"%{tool}%")
        if cve:
            clauses.append("UPPER(cve) LIKE UPPER(?)")
            params.append(f"%{cve}%")
        if cwe:
            clauses.append("UPPER(cwe) LIKE UPPER(?)")
            params.append(f"%{cwe}%")
        if confidence:
            clauses.append("LOWER(confidence) = LOWER(?)")
            params.append(confidence)
        if status:
            clauses.append("LOWER(verification_status) = LOWER(?)")
            params.append(status)
        if run_id:
            clauses.append("assessment_run_id = ?")
            params.append(run_id)

        sql = f"SELECT * FROM findings WHERE {' AND '.join(clauses)} ORDER BY created_at DESC"
        with self.db.connection() as conn:
            rows = rows_to_dicts(conn.execute(sql, params).fetchall())
        for r in rows:
            r["references"] = json.loads(r.pop("references_json", "[]"))
        return rows

    def update_finding(
        self,
        finding_id: str,
        *,
        verification_status: Optional[str] = None,
        assigned_to: Optional[str] = None,
        notes: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        updates: Dict[str, Any] = {"updated_at": utcnow_iso()}
        if verification_status is not None:
            updates["verification_status"] = verification_status
        if assigned_to is not None:
            updates["assigned_to"] = assigned_to
        if notes is not None:
            updates["notes"] = notes
        if severity is not None:
            updates["severity"] = severity

        sets = ", ".join(f"{k} = ?" for k in updates.keys())
        params = list(updates.values()) + [finding_id]
        with self.db.connection() as conn:
            conn.execute(f"UPDATE findings SET {sets} WHERE id = ?", params)
            row = row_to_dict(conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone())
        if row:
            row["references"] = json.loads(row.pop("references_json", "[]"))
        return row

    def compare_runs(self, project_id: str, run_a_id: str, run_b_id: str) -> Dict[str, Any]:
        with self.db.connection() as conn:
            a_rows = rows_to_dicts(
                conn.execute("SELECT * FROM findings WHERE project_id = ? AND assessment_run_id = ?", (project_id, run_a_id)).fetchall()
            )
            b_rows = rows_to_dicts(
                conn.execute("SELECT * FROM findings WHERE project_id = ? AND assessment_run_id = ?", (project_id, run_b_id)).fetchall()
            )
        a_fps = {r["fingerprint"]: r for r in a_rows}
        b_fps = {r["fingerprint"]: r for r in b_rows}
        new_in_b = [b_fps[k] for k in b_fps.keys() - a_fps.keys()]
        resolved_since_a = [a_fps[k] for k in a_fps.keys() - b_fps.keys()]
        persisting = [b_fps[k] for k in b_fps.keys() & a_fps.keys()]
        return {
            "run_a": run_a_id,
            "run_b": run_b_id,
            "new_findings_count": len(new_in_b),
            "resolved_findings_count": len(resolved_since_a),
            "persisting_findings_count": len(persisting),
            "new_findings": new_in_b,
            "resolved_findings": resolved_since_a,
        }
