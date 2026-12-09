"""Validation, Scan Launch (Modes 1-3 + Advanced), Live Task Management & SSE Stream API."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.models.schemas import (
    AuthPostureRequest,
    CloudScanRequest,
    EnterpriseReconRequest,
    IPValidationRequest,
    Mode1ScanRequest,
    Mode2ScanRequest,
    Mode3ScanRequest,
    PortListValidationRequest,
    SubdomainScanRequest,
    URLValidationRequest,
)
from app.services.validators import validate_ip_list, validate_port_records, validate_url_list

router = APIRouter(prefix="/api", tags=["scans"])


@router.post("/validate/ips")
async def api_validate_ips(payload: IPValidationRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    return validate_ip_list(
        payload.raw_input,
        scope_engine=c.scope_engine if payload.project_id else None,
        project_id=payload.project_id,
    )


@router.post("/validate/ips/download")
async def api_download_ip_validation(payload: IPValidationRequest, request: Request) -> JSONResponse:
    c = request.app.state.container
    res = validate_ip_list(
        payload.raw_input,
        scope_engine=c.scope_engine if payload.project_id else None,
        project_id=payload.project_id,
    )
    return JSONResponse(
        content=res,
        headers={"Content-Disposition": 'attachment; filename="aegisscope_ip_validation.json"'},
    )


@router.post("/validate/ports")
async def api_validate_ports(payload: PortListValidationRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    return validate_port_records(
        payload.raw_input,
        scope_engine=c.scope_engine if payload.project_id else None,
        project_id=payload.project_id,
    )


@router.post("/validate/urls")
async def api_validate_urls(payload: URLValidationRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    return validate_url_list(
        payload.raw_input,
        scope_engine=c.scope_engine if payload.project_id else None,
        project_id=payload.project_id,
    )


@router.post("/scans/mode1")
async def api_launch_mode1(payload: Mode1ScanRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_mode1(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/mode2")
async def api_launch_mode2(payload: Mode2ScanRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_mode2(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/mode3")
async def api_launch_mode3(payload: Mode3ScanRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_mode3(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/subdomain")
async def api_launch_subdomain(payload: SubdomainScanRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_subdomain_discovery(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/cloud")
async def api_launch_cloud(payload: CloudScanRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_cloud_assessment(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/enterprise")
async def api_launch_enterprise(payload: EnterpriseReconRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_enterprise_intel(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/auth-posture")
async def api_launch_auth_posture(payload: AuthPostureRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_auth_posture(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/scans/auth-posture/policy")
async def api_auth_posture_policy(request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    return c.orchestrator.auth_posture.get_module_policy_status()


@router.get("/tasks")
async def api_list_tasks(request: Request, project_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    c = request.app.state.container
    return c.task_engine.list_tasks(project_id=project_id, limit=limit)


@router.get("/tasks/stream")
async def api_stream_tasks(request: Request) -> StreamingResponse:
    c = request.app.state.container

    async def _gen():
        async for event in c.task_engine.subscribe():
            if await request.is_disconnected():
                break
            yield f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(_gen(), media_type="text/event-stream")


@router.get("/tasks/{task_id}")
async def api_get_task(task_id: str, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    t = c.task_engine.get_task(task_id)
    if not t:
        raise HTTPException(status_code=404, detail="Task not found")
    return t


@router.get("/tasks/{task_id}/logs")
async def api_get_task_logs(task_id: str, request: Request, limit: int = 200) -> List[Dict[str, Any]]:
    c = request.app.state.container
    return c.task_engine.get_task_logs(task_id, limit=limit)


@router.post("/tasks/{task_id}/pause")
async def api_pause_task(task_id: str, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    ok = c.task_engine.pause_task(task_id)
    return {"task_id": task_id, "paused": ok}


@router.post("/tasks/{task_id}/resume")
async def api_resume_task(task_id: str, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    ok = c.task_engine.resume_task(task_id)
    return {"task_id": task_id, "resumed": ok}


@router.post("/tasks/{task_id}/cancel")
async def api_cancel_task(task_id: str, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    ok = await c.task_engine.cancel_task(task_id)
    return {"task_id": task_id, "cancelled": ok}


@router.post("/tasks/global/pause")
async def api_global_pause(request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    count = c.task_engine.global_pause()
    return {"global_paused": True, "affected_tasks": count}


@router.post("/tasks/global/resume")
async def api_global_resume(request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    count = c.task_engine.global_resume()
    return {"global_paused": False, "affected_tasks": count}


@router.post("/tasks/global/emergency-stop")
async def api_emergency_stop(request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    count = await c.task_engine.emergency_stop()
    return {"emergency_stopped": True, "stopped_tasks": count}
