"""Findings & Vulnerability Management API."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request

from app.models.schemas import FindingUpdate

router = APIRouter(prefix="/api", tags=["findings"])


@router.get("/findings")
async def api_list_findings(
    request: Request,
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
    c = request.app.state.container
    return c.findings_service.list_findings(
        project_id=project_id,
        severity=severity,
        ip_address=ip_address,
        domain=domain,
        port=port,
        service=service,
        tool=tool,
        cve=cve,
        cwe=cwe,
        confidence=confidence,
        status=status,
    )


@router.patch("/findings/{finding_id}")
async def api_update_finding(finding_id: str, payload: FindingUpdate, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    updated = c.findings_service.update_finding(
        finding_id,
        verification_status=payload.verification_status,
        assigned_to=payload.assigned_to,
        notes=payload.notes,
        severity=payload.severity,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found")
    return updated


@router.get("/projects/{project_id}/compare-runs")
async def api_compare_runs(project_id: str, run_a: str, run_b: str, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    return c.findings_service.compare_runs(project_id, run_a, run_b)
