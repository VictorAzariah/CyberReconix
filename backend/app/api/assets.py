"""Assets inventory, Asset Relationship Graph, and Unverified Asset Review Queue API."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Request

from app.core.database import rows_to_dicts
from app.models.schemas import AssetApprovalRequest

router = APIRouter(prefix="/api", tags=["assets"])


@router.get("/evidence")
async def api_list_evidence(
    request: Request,
    project_id: Optional[str] = None,
    limit: int = 100,
) -> Dict[str, Any]:
    """Return captured tool execution artifacts, raw outputs, screenshots, and task command logs."""
    c = request.app.state.container
    with c.db.connection() as conn:
        if project_id:
            artifacts = rows_to_dicts(
                conn.execute(
                    "SELECT * FROM evidence_artifacts WHERE project_id = ? ORDER BY created_at DESC LIMIT ?",
                    (project_id, limit),
                ).fetchall()
            )
            tasks = rows_to_dicts(
                conn.execute(
                    "SELECT id, project_id, mode, target, tool, tool_version, executed_command, exit_code, status, stdout_tail, stderr_tail, created_at, finished_at "
                    "FROM tasks WHERE project_id = ? ORDER BY created_at DESC LIMIT ?",
                    (project_id, limit),
                ).fetchall()
            )
            finding_screenshots = rows_to_dicts(
                conn.execute(
                    "SELECT id, project_id, title, asset, screenshot_path, detection_tool, created_at "
                    "FROM findings WHERE project_id = ? AND screenshot_path != '' ORDER BY created_at DESC LIMIT ?",
                    (project_id, limit),
                ).fetchall()
            )
        else:
            artifacts = rows_to_dicts(
                conn.execute("SELECT * FROM evidence_artifacts ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            )
            tasks = rows_to_dicts(
                conn.execute(
                    "SELECT id, project_id, mode, target, tool, tool_version, executed_command, exit_code, status, stdout_tail, stderr_tail, created_at, finished_at "
                    "FROM tasks ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            )
            finding_screenshots = rows_to_dicts(
                conn.execute(
                    "SELECT id, project_id, title, asset, screenshot_path, detection_tool, created_at "
                    "FROM findings WHERE screenshot_path != '' ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            )
    return {
        "artifacts": artifacts,
        "command_executions": tasks,
        "screenshots": finding_screenshots,
    }


@router.get("/assets")
async def api_list_assets(
    request: Request,
    project_id: Optional[str] = None,
    asset_type: Optional[str] = None,
    verification_status: Optional[str] = None,
) -> List[Dict[str, Any]]:
    c = request.app.state.container
    return c.asset_repo.list_assets(
        project_id=project_id,
        asset_type=asset_type,
        verification_status=verification_status,
    )


@router.get("/projects/{project_id}/graph")
async def api_asset_graph(project_id: str, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    return c.asset_repo.get_asset_graph(project_id)


@router.post("/projects/{project_id}/assets/review")
async def api_review_assets(project_id: str, payload: AssetApprovalRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    updated = c.asset_repo.review_assets(
        project_id,
        payload.asset_ids,
        payload.action,
        add_to_scope=payload.add_to_scope,
    )
    return {"updated": updated, "action": payload.action}
