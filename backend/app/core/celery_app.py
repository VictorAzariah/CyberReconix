"""
Celery task queue configuration for Docker Compose modular workers
(worker-orchestrator, worker-network, worker-web, worker-cloud).
Falls back cleanly to in-process TaskEngine when CYBERRECONIX_REDIS_URL is unset.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Dict

from celery import Celery

from app.config import REDIS_URL

celery_app = Celery(
    "cyberreconix",
    broker=REDIS_URL or "memory://",
    backend=REDIS_URL or "cache+memory://",
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_track_started=True,
    task_routes={
        "cyberreconix.network.*": {"queue": "network"},
        "cyberreconix.web.*": {"queue": "web"},
        "cyberreconix.cloud.*": {"queue": "cloud"},
        "cyberreconix.orchestrator.*": {"queue": "orchestrator"},
    },
)


@celery_app.task(name="cyberreconix.orchestrator.health_ping")
def worker_health_ping(worker_name: str = "orchestrator") -> Dict[str, Any]:
    return {"status": "ok", "worker": worker_name}


@celery_app.task(name="cyberreconix.network.run_network_audit")
def celery_network_audit(project_id: str, targets: list[str], ports: list[int] | None = None) -> Dict[str, Any]:
    from app.container import AppContainer
    from app.services.network_assessor import NetworkAssessor

    container = AppContainer(recover_stale=False)
    assessor = NetworkAssessor(container.scope_engine, container.rate_governor)
    results = asyncio.run(assessor.audit_targets(None, project_id, targets, ports=ports))
    return {"project_id": project_id, "audited_count": len(results)}


@celery_app.task(name="cyberreconix.web.run_web_assessment")
def celery_web_assessment(project_id: str, urls: list[str]) -> Dict[str, Any]:
    from app.container import AppContainer

    container = AppContainer(recover_stale=False)
    results = []
    for url in urls:
        chk = container.scope_engine.check_target(project_id, url, "web_assessment")
        if chk.allowed:
            res = asyncio.run(container.orchestrator.web_assessor.assess_web_target(None, url))
            results.append({"url": url, "findings": len(res.get("findings", []))})
    return {"project_id": project_id, "results": results}


@celery_app.task(name="cyberreconix.network.run_nmap_scan")
def celery_nmap_scan(
    scan_kind: str,
    target_ip: str,
    *,
    profile: str = "default_ports",
    rate_pps: float = 10.0,
    ports: list[int] | None = None,
    udp_ports: list[int] | None = None,
    risk_level: str = "low",
) -> Dict[str, Any]:
    from app.adapters.nmap_adapter import (
        NmapAdapter,
        build_service_enum_command,
        build_tcp_profile_command,
        build_udp_important_command,
    )

    nmap = NmapAdapter()
    if not nmap.is_available():
        return {"installed": False, "error": "Nmap not installed in network worker.", "hosts": []}

    if scan_kind == "tcp":
        args = build_tcp_profile_command(nmap.binary, [target_ip], profile=profile, rate_pps=rate_pps, risk_level=risk_level)  # type: ignore[arg-type]
        timeout_sec = 1800.0
    elif scan_kind == "udp":
        args = build_udp_important_command(nmap.binary, [target_ip], udp_ports=udp_ports, rate_pps=min(rate_pps, 10.0))  # type: ignore[arg-type]
        timeout_sec = 600.0
    elif scan_kind == "service":
        args = build_service_enum_command(nmap.binary, target_ip, ports or [], rate_pps=min(rate_pps, 25.0), risk_level=risk_level)  # type: ignore[arg-type]
        timeout_sec = 900.0
    else:
        raise ValueError(f"Unsupported nmap scan_kind: {scan_kind}")

    res, hosts = asyncio.run(nmap.run_scan(None, args, timeout_sec=timeout_sec))
    return {
        "installed": True,
        "exit_code": res.exit_code,
        "tool_version": res.tool_version,
        "command_str": res.command_str,
        "hosts": [
            {
                "ip": h.ip,
                "ports": [
                    {
                        "port": p.port,
                        "protocol": p.protocol,
                        "state": p.state,
                        "service_name": p.service_name,
                        "product": p.product,
                        "version": p.version,
                        "extrainfo": p.extrainfo,
                        "cpes": p.cpes,
                        "scripts": p.scripts,
                    }
                    for p in h.ports
                ],
            }
            for h in hosts
        ],
    }


@celery_app.task(name="cyberreconix.cloud.run_trivy_scan")
def celery_cloud_trivy(project_id: str, target_type: str, target: str) -> Dict[str, Any]:
    from app.container import AppContainer

    container = AppContainer(recover_stale=False)
    res = asyncio.run(container.orchestrator.cloud_assessor.run_trivy_assessment(None, target_type, target))
    recs = []
    for r in res.get("records") or []:
        recs.append({
            "target": r.target,
            "kind": r.kind,
            "vuln_id": r.vuln_id,
            "title": r.title,
            "severity": r.severity,
            "description": r.description,
            "package_name": r.package_name,
            "installed_version": r.installed_version,
            "fixed_version": r.fixed_version,
        })
    return {"project_id": project_id, "target": target, "installed": res.get("installed"), "error": res.get("error"), "records": recs}
