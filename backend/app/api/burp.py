"""Burp Suite Integration API router (independent enable/disable, connection test, forwarding, REST sync, logs)."""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, HTTPException, Request

from app.models.schemas import BurpConfigUpdate, BurpForwardRequest, BurpSyncRequest

router = APIRouter(prefix="/api/burp", tags=["burp"])


@router.get("/config")
async def api_get_burp_config(request: Request) -> Dict[str, Any]:
    return request.app.state.container.burp.get_config()


@router.put("/config")
async def api_update_burp_config(payload: BurpConfigUpdate, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.burp.update_config(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/test")
async def api_test_burp_connection(request: Request) -> Dict[str, Any]:
    return await request.app.state.container.burp.test_connection()


@router.post("/forward")
async def api_forward_burp_request(payload: BurpForwardRequest, request: Request) -> Dict[str, Any]:
    try:
        return await request.app.state.container.burp.forward_request(
            project_id=payload.project_id,
            url=payload.url,
            method=payload.method,
            headers=payload.headers,
            body=payload.body,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/sync-issues")
async def api_sync_burp_issues(payload: BurpSyncRequest, request: Request) -> Dict[str, Any]:
    try:
        return await request.app.state.container.burp.sync_rest_issues(
            project_id=payload.project_id,
            scan_task_id=payload.scan_task_id,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/logs")
async def api_burp_logs(request: Request, limit: int = 50) -> List[Dict[str, Any]]:
    return request.app.state.container.burp.get_logs(limit=limit)


@router.get("/capabilities")
async def api_burp_capabilities(request: Request) -> Dict[str, Any]:
    return request.app.state.container.burp.get_capabilities()


@router.get("/history")
async def api_burp_history(request: Request, project_id: str = "", limit: int = 50) -> List[Dict[str, Any]]:
    return request.app.state.container.burp.get_http_history(project_id=project_id, limit=limit)


@router.post("/scans")
async def api_start_burp_scan(request: Request, payload: Dict[str, Any]) -> Dict[str, Any]:
    try:
        return await request.app.state.container.burp.start_rest_scan(
            project_id=str(payload.get("project_id") or ""),
            urls=list(payload.get("urls") or []),
            scan_mode=str(payload.get("scan_mode") or "Crawl and Audit - Lightweight"),
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/scans/{scan_task_id}")
async def api_burp_scan_status(scan_task_id: str, request: Request) -> Dict[str, Any]:
    try:
        return await request.app.state.container.burp.get_rest_scan_status(scan_task_id)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/{scan_task_id}/stop")
async def api_stop_burp_scan(scan_task_id: str, request: Request) -> Dict[str, Any]:
    try:
        return await request.app.state.container.burp.stop_rest_scan(scan_task_id)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
