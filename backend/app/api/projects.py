"""Overview, Projects, Scope, Scan Profiles, and Assessment History API endpoints."""

from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List

from fastapi import APIRouter, HTTPException, Request

from app.core.database import row_to_dict, rows_to_dicts, utcnow_iso
from app.models.schemas import ProjectCreate, ProjectUpdate, ScanProfileCreate, ScopePolicy

router = APIRouter(prefix="/api", tags=["projects"])


@router.get("/overview")
async def get_overview(request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    with c.db.connection() as conn:
        total_projects = conn.execute("SELECT COUNT(*) AS c FROM projects").fetchone()["c"]
        total_assets = conn.execute("SELECT COUNT(*) AS c FROM assets").fetchone()["c"]
        ips_count = conn.execute("SELECT COUNT(*) AS c FROM assets WHERE asset_type = 'ip'").fetchone()["c"]
        domains_count = conn.execute("SELECT COUNT(*) AS c FROM assets WHERE asset_type IN ('domain', 'subdomain')").fetchone()["c"]
        open_ports_count = conn.execute("SELECT COUNT(*) AS c FROM assets WHERE asset_type = 'service'").fetchone()["c"]
        web_apps_count = conn.execute("SELECT COUNT(*) AS c FROM assets WHERE asset_type = 'web_app'").fetchone()["c"]
        total_findings = conn.execute("SELECT COUNT(*) AS c FROM findings").fetchone()["c"]

        total_scans = conn.execute("SELECT COUNT(*) AS c FROM tasks").fetchone()["c"]
        running_jobs = conn.execute("SELECT COUNT(*) AS c FROM tasks WHERE status IN ('queued','validating','running','paused')").fetchone()["c"]
        completed_jobs = conn.execute("SELECT COUNT(*) AS c FROM tasks WHERE status = 'completed'").fetchone()["c"]
        failed_jobs = conn.execute("SELECT COUNT(*) AS c FROM tasks WHERE status = 'failed'").fetchone()["c"]

        sev_rows = rows_to_dicts(conn.execute("SELECT severity, COUNT(*) AS cnt FROM findings GROUP BY severity").fetchall())
        asset_type_rows = rows_to_dicts(conn.execute("SELECT asset_type, COUNT(*) AS cnt FROM assets GROUP BY asset_type").fetchall())
        port_service_rows = rows_to_dicts(
            conn.execute(
                "SELECT COALESCE(NULLIF(service_name, ''), 'port-' || CAST(port AS TEXT)) AS service, COUNT(*) AS cnt "
                "FROM assets WHERE asset_type = 'service' GROUP BY service ORDER BY cnt DESC LIMIT 10"
            ).fetchall()
        )
        active_tasks = rows_to_dicts(
            conn.execute("SELECT * FROM tasks WHERE status IN ('queued','validating','running','paused') ORDER BY created_at DESC LIMIT 20").fetchall()
        )
        recent_runs = rows_to_dicts(
            conn.execute(
                "SELECT r.*, p.name AS project_name FROM assessment_runs r "
                "JOIN projects p ON p.id = r.project_id ORDER BY r.started_at DESC LIMIT 12"
            ).fetchall()
        )
        recent_findings = rows_to_dicts(
            conn.execute("SELECT id, project_id, title, severity, asset, detection_tool, created_at FROM findings ORDER BY created_at DESC LIMIT 8").fetchall()
        )
        recent_activity = rows_to_dicts(
            conn.execute("SELECT id, project_id, event_type, actor, detail, created_at FROM activity_logs ORDER BY id DESC LIMIT 12").fetchall()
        )

    sev_map = {k: 0 for k in ("critical", "high", "medium", "low", "informational")}
    for r in sev_rows:
        sev_map[r["severity"]] = r["cnt"]

    docker_info = c.docker.get_status()
    tools_info = await c.tool_manager.check_all(include_env_probes=False)
    installed_tools = sum(1 for t in tools_info["tools"] if t["installed"])
    containers = docker_info.get("containers") or []
    burp_cfg = c.burp.get_config()

    return {
        "kpis": {
            "total_projects": total_projects,
            "total_scans": total_scans,
            "running_jobs": running_jobs,
            "completed_jobs": completed_jobs,
            "failed_jobs": failed_jobs,
            "total_assets": total_assets,
            "ips_assessed": ips_count,
            "domains_discovered": domains_count,
            "open_ports": open_ports_count,
            "web_servers": web_apps_count,
            "total_findings": total_findings,
            "critical_findings": sev_map["critical"],
            "high_findings": sev_map["high"],
            "medium_findings": sev_map["medium"],
            "low_findings": sev_map["low"],
            "informational_findings": sev_map["informational"],
            "active_tasks_count": len(active_tasks),
        },
        "charts": {
            "findings_by_severity": [{"name": k.title(), "value": v, "key": k} for k, v in sev_map.items()],
            "assets_by_type": [{"name": r["asset_type"], "value": r["cnt"]} for r in asset_type_rows],
            "open_ports_by_service": [{"name": r["service"], "value": r["cnt"]} for r in port_service_rows],
            "assessment_history": [
                {
                    "date": (r["started_at"] or "")[:16].replace("T", " "),
                    "findings": r["findings_count"],
                    "targets": r["targets_count"],
                    "mode": r["mode"],
                    "project": r["project_name"],
                }
                for r in reversed(recent_runs)
            ],
        },
        "active_tasks": active_tasks,
        "recent_assessments": recent_runs,
        "recent_findings": recent_findings,
        "recent_activity": recent_activity,
        "tool_health": {
            "installed": installed_tools,
            "total": len(tools_info["tools"]),
            "wordlists_count": tools_info["wordlists_count"],
        },
        "docker_health": {
            "available": docker_info.get("docker_available", False),
            "containers_running": sum(1 for x in containers if x.get("status") == "running"),
            "containers_total": len(containers),
            "resources": docker_info.get("resources", {}),
        },
        "latest_updates": {
            "installed_version": "1.0.0",
            "repo": c.updater.get_repo_slug(),
            "backups_count": len(c.updater.list_backups()),
        },
        "burp_status": {
            "enabled": burp_cfg["enabled"],
            "proxy_url": burp_cfg["proxy_url"] or f"http://{burp_cfg['proxy_host']}:{burp_cfg['proxy_port']}",
            "installed": burp_cfg["detected_install"]["installed"],
            "version": burp_cfg["detected_install"]["version"],
        },
        "global_paused": c.task_engine.global_paused,
        "emergency_stopped": c.task_engine.emergency_stopped,
    }


@router.get("/projects")
async def list_projects(request: Request) -> List[Dict[str, Any]]:
    c = request.app.state.container
    with c.db.connection() as conn:
        rows = rows_to_dicts(conn.execute("SELECT * FROM projects ORDER BY updated_at DESC").fetchall())
        for p in rows:
            pid = p["id"]
            p["assets_count"] = conn.execute("SELECT COUNT(*) AS c FROM assets WHERE project_id = ?", (pid,)).fetchone()["c"]
            p["findings_count"] = conn.execute("SELECT COUNT(*) AS c FROM findings WHERE project_id = ?", (pid,)).fetchone()["c"]
            p["unverified_count"] = conn.execute(
                "SELECT COUNT(*) AS c FROM assets WHERE project_id = ? AND verification_status = 'unverified'", (pid,)
            ).fetchone()["c"]
    return rows


@router.post("/projects")
async def create_project(payload: ProjectCreate, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    pid = f"prj-{uuid.uuid4().hex[:10]}"
    now = utcnow_iso()
    with c.db.connection() as conn:
        conn.execute(
            "INSERT INTO projects (id, name, description, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (pid, payload.name.strip(), payload.description, payload.notes, now, now),
        )
        conn.execute(
            """
            INSERT INTO scopes (
                project_id, authorized_ips, authorized_cidrs, authorized_domains,
                excluded_ips, excluded_domains, permitted_categories,
                testing_window_enabled, testing_window_start, testing_window_end,
                rate_limit_rps, max_concurrent_targets, authorization_notes, contact_info, updated_at
            ) VALUES (?, '[]', '[]', '[]', '[]', '[]', '[]', 0, '00:00', '23:59', 2.0, 1, '', '', ?)
            """,
            (pid, now),
        )
    try:
        scope = c.scope_engine.update_scope(pid, payload.scope)
    except ValueError as exc:
        with c.db.connection() as conn:
            conn.execute("DELETE FROM projects WHERE id = ?", (pid,))
        raise HTTPException(status_code=400, detail=str(exc))

    c.db.log_activity("project_created", f"Created project '{payload.name}'", project_id=pid)
    return {"id": pid, "name": payload.name.strip(), "description": payload.description, "notes": payload.notes, "scope": scope.model_dump()}


@router.get("/projects/{project_id}")
async def get_project(project_id: str, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    with c.db.connection() as conn:
        proj = row_to_dict(conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone())
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found")
        runs = rows_to_dicts(conn.execute("SELECT * FROM assessment_runs WHERE project_id = ? ORDER BY started_at DESC", (project_id,)).fetchall())
        activity = rows_to_dicts(conn.execute("SELECT * FROM activity_logs WHERE project_id = ? ORDER BY id DESC LIMIT 50", (project_id,)).fetchall())
        evidence = rows_to_dicts(conn.execute("SELECT * FROM evidence_artifacts WHERE project_id = ? ORDER BY created_at DESC LIMIT 50", (project_id,)).fetchall())
    proj["scope"] = c.scope_engine.get_scope(project_id).model_dump()
    proj["runs"] = runs
    proj["activity"] = activity
    proj["evidence"] = evidence
    return proj


@router.patch("/projects/{project_id}")
async def update_project(project_id: str, payload: ProjectUpdate, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    with c.db.connection() as conn:
        proj = row_to_dict(conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone())
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found")
        name = payload.name.strip() if payload.name is not None else proj["name"]
        desc = payload.description if payload.description is not None else proj["description"]
        notes = payload.notes if payload.notes is not None else proj["notes"]
        conn.execute(
            "UPDATE projects SET name = ?, description = ?, notes = ?, updated_at = ? WHERE id = ?",
            (name, desc, notes, utcnow_iso(), project_id),
        )
    return await get_project(project_id, request)


@router.delete("/projects/{project_id}")
async def delete_project(project_id: str, request: Request) -> Dict[str, str]:
    c = request.app.state.container
    with c.db.connection() as conn:
        cur = conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        if (cur.rowcount or 0) == 0:
            raise HTTPException(status_code=404, detail="Project not found")
    return {"status": "deleted", "id": project_id}


@router.get("/projects/{project_id}/scope")
async def get_project_scope(project_id: str, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.scope_engine.get_scope(project_id).model_dump()
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.put("/projects/{project_id}/scope")
async def update_project_scope(project_id: str, policy: ScopePolicy, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.scope_engine.update_scope(project_id, policy).model_dump()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/profiles")
async def list_scan_profiles(request: Request) -> List[Dict[str, Any]]:
    c = request.app.state.container
    with c.db.connection() as conn:
        rows = rows_to_dicts(conn.execute("SELECT * FROM scan_profiles ORDER BY profile_type, name").fetchall())
    for r in rows:
        r["config"] = json.loads(r.pop("config_json", "{}"))
    return rows


@router.post("/profiles")
async def create_scan_profile(payload: ScanProfileCreate, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    pid = f"prof-{uuid.uuid4().hex[:8]}"
    now = utcnow_iso()
    with c.db.connection() as conn:
        conn.execute(
            "INSERT INTO scan_profiles (id, name, description, profile_type, config_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (pid, payload.name.strip(), payload.description, payload.profile_type, json.dumps(payload.config), now, now),
        )
    return {"id": pid, "name": payload.name.strip(), "description": payload.description, "profile_type": payload.profile_type, "config": payload.config}


@router.delete("/profiles/{profile_id}")
async def delete_scan_profile(profile_id: str, request: Request) -> Dict[str, str]:
    c = request.app.state.container
    with c.db.connection() as conn:
        conn.execute("DELETE FROM scan_profiles WHERE id = ?", (profile_id,))
    return {"status": "deleted", "id": profile_id}
