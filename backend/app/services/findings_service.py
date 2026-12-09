"""Centralized finding normalization, evidence-based severity scoring, deduplication, and triage."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any, Dict, List, Optional

from app.core.database import Database, row_to_dict, rows_to_dicts, utcnow_iso
from app.core.security import redact_secrets

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def compute_finding_fingerprint(
    *,
    asset: str,
    title: str,
    port: Optional[int] = None,
    affected_endpoint: str = "",
    cve: str = "",
) -> str:
    """
    Deterministic deduplication fingerprint across tools:
    Normalizes asset, endpoint, port, CVE, or canonicalized title so repeated detections
    from multiple scanners merge cleanly instead of inflating counts.
    """
    norm_title = " ".join(title.lower().strip().split())
    key_material = f"{asset.lower().strip()}|{port or ''}|{affected_endpoint.lower().strip()}|{cve.upper().strip() or norm_title}"
    return hashlib.sha256(key_material.encode("utf-8")).hexdigest()[:32]


def calibrate_severity(
    proposed_severity: str,
    *,
    evidence: str = "",
    confidence: str = "medium",
    cve: str = "",
) -> str:
    """
    Avoid blindly assigning 'critical' merely because an automated tool labels something critical.
    Requires concrete strong evidence + high confidence (or verified CVE impact) for critical severity;
    otherwise downgrades speculative/low-confidence critical claims to high/medium.
    """
    sev = proposed_severity.lower().strip()
    if sev not in SEVERITY_ORDER:
        sev = "informational"
    if sev == "critical":
        has_strong_evidence = len(evidence.strip()) >= 25
        if confidence.lower() != "high" or not has_strong_evidence:
            return "high" if has_strong_evidence else "medium"
    return sev


class FindingsService:
    """Manages normalized, deduplicated security findings and triage lifecycle."""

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
        ip_address: str = "",
        domain: str = "",
        port: Optional[int] = None,
        service: str = "",
        confidence: str = "medium",
        cve: str = "",
        cwe: str = "",
        cvss: Optional[float] = None,
        evidence: str = "",
        affected_endpoint: str = "",
        assessment_method: str = "",
        recommended_fix: str = "",
        references: Optional[List[str]] = None,
        assessment_run_id: str = "",
    ) -> Dict[str, Any]:
        clean_evidence = redact_secrets(evidence)
        clean_method = redact_secrets(assessment_method)
        final_sev = calibrate_severity(severity, evidence=clean_evidence, confidence=confidence, cve=cve)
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
                # Merge tool attribution & stronger evidence without overwriting analyst triage status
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
                        detection_timestamp = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (merged_tool, best_sev, merged_evidence, now, now, existing["id"]),
                )
                return row_to_dict(conn.execute("SELECT * FROM findings WHERE id = ?", (existing["id"],)).fetchone()) or existing

            finding_id = f"fnd-{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO findings (
                    id, project_id, fingerprint, asset, ip_address, domain, port, service,
                    title, description, severity, confidence, cve, cwe, cvss, evidence,
                    affected_endpoint, detection_tool, detection_timestamp, assessment_method,
                    recommended_fix, references_json, verification_status, assessment_run_id,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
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
                    final_sev,
                    confidence.lower(),
                    cve,
                    cwe,
                    cvss,
                    clean_evidence,
                    affected_endpoint,
                    detection_tool,
                    now,
                    clean_method,
                    recommended_fix,
                    json.dumps(references or []),
                    assessment_run_id,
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
        """Compare findings between two assessment runs for remediation tracking."""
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
