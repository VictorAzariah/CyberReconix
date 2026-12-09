"""Assets inventory, Asset Relationship Graph, and Unverified Asset Review Queue API."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Request

from app.models.schemas import AssetApprovalRequest

router = APIRouter(prefix="/api", tags=["assets"])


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
