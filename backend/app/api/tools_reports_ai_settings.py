"""Tool Manager, Custom Command Builder, Docker Health/Logs, Reports, AI & Updater API routers."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import FileResponse

from app.adapters.base import UnsafeArgumentError
from app.adapters.web_tools import build_validated_custom_command
from app.core.database import row_to_dict
from app.models.schemas import (
    AIAnalyzeRequest,
    AIConfigUpdate,
    CustomCommandPreviewRequest,
    GlobalSettingsUpdate,
)

tools_router = APIRouter(prefix="/api/tools", tags=["tools"])
docker_router = APIRouter(prefix="/api/docker", tags=["docker"])
reports_router = APIRouter(prefix="/api", tags=["reports"])
ai_router = APIRouter(prefix="/api/ai", tags=["ai"])
settings_router = APIRouter(prefix="/api", tags=["settings"])


@tools_router.get("")
async def api_check_all_tools(request: Request, include_env_probes: bool = False) -> Dict[str, Any]:
    c = request.app.state.container
    settings = c.db.get_setting("global_settings", {}) or {}
    custom_paths = dict(settings.get("tool_paths") or {})
    if settings.get("custom_wordlist_path"):
        custom_paths["wordlist"] = settings["custom_wordlist_path"]
    return await c.tool_manager.check_all(custom_paths, include_env_probes=include_env_probes)


@tools_router.post("/update")
async def api_update_tools(
    request: Request,
    payload: Dict[str, Any] = Body(default={}),
) -> Dict[str, Any]:
    c = request.app.state.container
    settings = c.db.get_setting("global_settings", {}) or {}
    custom_paths = dict(settings.get("tool_paths") or {})
    tools = payload.get("tools")
    docker = bool(payload.get("docker", False))
    return await c.tool_manager.update_tools(tools=tools, docker=docker, custom_paths=custom_paths)


@tools_router.post("/preview-command")
async def api_preview_custom_command(payload: CustomCommandPreviewRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    if payload.project_id:
        cat = "port_scan" if payload.tool in ("nmap", "ssh_audit", "sslscan") else "web_assessment"
        chk = c.scope_engine.check_target(payload.project_id, payload.target, cat)
        if not chk.allowed:
            raise HTTPException(status_code=400, detail=f"Scope violation: {chk.reason}")
    try:
        return build_validated_custom_command(payload.tool, payload.target, payload.options)
    except (UnsafeArgumentError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@tools_router.get("/help")
async def api_list_help_catalog(request: Request) -> Dict[str, Any]:
    return {"tools": request.app.state.container.tool_help.list_help_catalog()}


@tools_router.get("/{tool_name}/help")
async def api_get_tool_help(
    tool_name: str,
    request: Request,
    subcommand: str = "",
    refresh: bool = False,
) -> Dict[str, Any]:
    c = request.app.state.container
    settings = c.db.get_setting("global_settings", {}) or {}
    custom_paths = dict(settings.get("tool_paths") or {})
    try:
        return await c.tool_help.get_tool_help(
            tool_name,
            subcommand=subcommand,
            refresh=refresh,
            custom_paths=custom_paths,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@tools_router.post("/{tool_name}/toggle")
async def api_toggle_tool_enabled(
    tool_name: str,
    request: Request,
    payload: Dict[str, Any] = Body(...),
) -> Dict[str, Any]:
    c = request.app.state.container
    from app.adapters.tool_registry import TOOL_BY_NAME
    if tool_name not in TOOL_BY_NAME:
        raise HTTPException(status_code=404, detail=f"Unknown tool: {tool_name}")
    enabled = bool(payload.get("enabled", True))
    c.db.set_tool_enabled(tool_name, enabled)
    return {"tool": tool_name, "enabled": enabled}


@tools_router.get("/{tool_name}")
async def api_check_single_tool(tool_name: str, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    settings = c.db.get_setting("global_settings", {}) or {}
    custom_paths = dict(settings.get("tool_paths") or {})
    try:
        return await c.tool_manager.check_tool(tool_name, custom_paths)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@docker_router.get("/status")
async def api_docker_status(request: Request) -> Dict[str, Any]:
    return request.app.state.container.docker.get_status()


@docker_router.get("/logs/{container_name}")
async def api_docker_logs(container_name: str, request: Request, tail: int = 120) -> Dict[str, Any]:
    return request.app.state.container.docker.get_logs(container_name, tail=tail)


@docker_router.post("/restart/{container_name}")
async def api_docker_restart(container_name: str, request: Request) -> Dict[str, Any]:
    return request.app.state.container.docker.restart_container(container_name)


@reports_router.get("/projects/{project_id}/reports/{fmt}")
async def api_download_report(project_id: str, fmt: str, request: Request, run_id: Optional[str] = None) -> FileResponse:
    c = request.app.state.container
    fmt_l = fmt.lower().strip()
    try:
        if fmt_l == "html":
            path = c.reports.generate_html(project_id, run_id=run_id)
            media = "text/html"
        elif fmt_l == "docx":
            path = c.reports.generate_docx(project_id, run_id=run_id)
            media = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        elif fmt_l == "pdf":
            path = c.reports.generate_pdf(project_id, run_id=run_id)
            media = "application/pdf"
        else:
            raise HTTPException(status_code=400, detail="Unsupported format. Choose html, docx, or pdf.")
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    return FileResponse(path=str(path), filename=path.name, media_type=media)


@ai_router.get("/config")
async def api_get_ai_config(request: Request) -> Dict[str, Any]:
    return request.app.state.container.ai.get_config_public()


@ai_router.put("/config")
async def api_update_ai_config(payload: AIConfigUpdate, request: Request) -> Dict[str, Any]:
    return request.app.state.container.ai.update_config(payload)


@ai_router.delete("/credentials")
async def api_clear_ai_credentials(request: Request) -> Dict[str, Any]:
    return request.app.state.container.ai.clear_credentials()


@ai_router.post("/test/ollama")
async def api_test_ollama(request: Request, url: str = "") -> Dict[str, Any]:
    return await request.app.state.container.ai.test_ollama(url or None)


@ai_router.post("/builtin-qwen/pull")
async def api_pull_builtin_qwen(request: Request, endpoint: str = "") -> Dict[str, Any]:
    return await request.app.state.container.ai.pull_builtin_qwen(endpoint or None)


@ai_router.post("/test/openrouter")
async def api_test_openrouter(request: Request) -> Dict[str, Any]:
    return await request.app.state.container.ai.test_openrouter()


@ai_router.post("/analyze")
@ai_router.post("/chat")
async def api_ai_analyze(payload: AIAnalyzeRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    context_parts = []
    if payload.finding_id:
        with c.db.connection() as conn:
            fnd = row_to_dict(conn.execute("SELECT * FROM findings WHERE id = ?", (payload.finding_id,)).fetchone())
        if fnd:
            context_parts.append(
                f"Finding: {fnd['title']}\nSeverity: {fnd['severity']}\nEndpoint: {fnd['affected_endpoint']}\n"
                f"Evidence: {fnd['evidence']}\nDescription: {fnd['description']}"
            )
    if payload.task_id:
        task = c.task_engine.get_task(payload.task_id)
        if task:
            context_parts.append(f"Task: {task['operation']} on {task['target']}\nCommand: {task['executed_command']}\nOutput Tail:\n{task['stdout_tail']}")
    if payload.project_id:
        findings = c.findings_service.list_findings(project_id=payload.project_id)[:25]
        summary_lines = [f"- [{f['severity'].upper()}] {f['title']} ({f['asset']})" for f in findings]
        context_parts.append("Project Findings Summary:\n" + "\n".join(summary_lines))
    if payload.raw_text:
        context_parts.append(payload.raw_text)
    if payload.question and not context_parts:
        context_parts.append("General CyberReconix defensive security query.")

    if not context_parts:
        raise HTTPException(status_code=400, detail="Provide finding_id, task_id, project_id, raw_text, or question.")
    try:
        return await c.ai.analyze(payload, "\n\n".join(context_parts))
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@settings_router.get("/settings")
async def api_get_settings(request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    defaults = GlobalSettingsUpdate().model_dump()
    saved = c.db.get_setting("global_settings", {}) or {}
    defaults.update(saved)
    return defaults


@settings_router.put("/settings")
async def api_update_settings(payload: GlobalSettingsUpdate, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    data = payload.model_dump()
    c.db.set_setting("global_settings", data)
    c.rate_governor.configure(global_rps=payload.global_rate_limit_rps)
    c.task_engine.set_max_concurrency(payload.max_concurrent_tasks)
    c.task_engine.set_max_ram_threshold(payload.max_ram_percent_threshold)
    return data


@settings_router.get("/updater/check")
async def api_check_updates(request: Request, repo: str = "") -> Dict[str, Any]:
    return await request.app.state.container.updater.check_for_updates(repo or None)


@settings_router.post("/updater/apply")
async def api_apply_updates(request: Request) -> Dict[str, Any]:
    return await request.app.state.container.updater.apply_git_update()


@settings_router.post("/updater/backup")
async def api_create_backup(request: Request) -> Dict[str, Any]:
    return request.app.state.container.updater.create_backup()


@settings_router.get("/updater/backups")
async def api_list_backups(request: Request) -> list[Dict[str, Any]]:
    return request.app.state.container.updater.list_backups()


@settings_router.post("/updater/restore")
async def api_restore_backup(filename: str, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.updater.restore_backup(filename)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
