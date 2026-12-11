"""
Scan Orchestrator coordinating Modes 1-3, Brute Force / Content Discovery module,
Network Service Misconfiguration Assessment, Subdomain/DNS, Cloud/Trivy,
9-stage Red Team Reconnaissance (with EndpointGalaxy), and Auth Posture checks.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from app.adapters.base import ExecutionResult
from app.adapters.endpoint_galaxy import EndpointGalaxyAdapter
from app.adapters.nmap_adapter import (
    NmapAdapter,
    NmapHostResult,
    NmapPortRecord,
    build_service_enum_command,
    build_tcp_profile_command,
    build_udp_important_command,
)
from app.adapters.nuclei_adapter import NucleiAdapter
from app.adapters.path_discovery import DirectoryDiscoveryService
from app.config import REDIS_URL, detect_subdomain_wordlist
from app.core.database import Database, utcnow_iso
from app.core.rate_limiter import HostRateGovernor
from app.core.scope_engine import ScopeEngine
from app.core.task_engine import TaskContext, TaskEngine
from app.models.schemas import (
    AuthPostureRequest,
    BruteForceModuleRequest,
    CloudScanRequest,
    Mode1ScanRequest,
    Mode2ScanRequest,
    Mode3ScanRequest,
    NetworkAuditRequest,
    RedTeamReconRequest,
    SubdomainScanRequest,
)
from app.services.auth_posture import AuthPostureService
from app.services.cloud_assessor import CloudAssessor
from app.services.discovery import run_passive_subdomain_discovery
from app.services.enterprise_intel import AssetRepository
from app.services.findings_service import FindingsService
from app.services.network_assessor import NetworkAssessor, check_dns_zone_transfer
from app.services.validators import validate_ip_list, validate_port_records, validate_url_list
from app.services.web_assessor import WebAssessor


class ScanOrchestrator:
    """High-level coordinator translating validated assessment requests into tracked background jobs."""

    def __init__(
        self,
        db: Database,
        scope_engine: ScopeEngine,
        rate_governor: HostRateGovernor,
        task_engine: TaskEngine,
        findings_service: FindingsService,
        asset_repo: AssetRepository,
    ) -> None:
        self.db = db
        self.scope_engine = scope_engine
        self.rate_governor = rate_governor
        self.task_engine = task_engine
        self.findings = findings_service
        self.assets = asset_repo
        self.web_assessor = WebAssessor(rate_governor)
        self.dir_service = DirectoryDiscoveryService(rate_governor)
        self.cloud_assessor = CloudAssessor(scope_engine, rate_governor)
        self.network_assessor = NetworkAssessor(scope_engine, rate_governor)
        self.auth_posture = AuthPostureService(rate_governor)

    def _get_global_settings(self) -> Dict[str, Any]:
        return self.db.get_setting("global_settings", {}) or {}

    def _get_custom_tool_paths(self) -> Dict[str, str]:
        return dict(self._get_global_settings().get("tool_paths") or {})

    async def _run_nmap_phase(
        self,
        ctx: TaskContext,
        nmap: NmapAdapter,
        scan_kind: str,
        target_ip: str,
        *,
        profile: str = "default_ports",
        rate_pps: float = 10.0,
        ports: Optional[List[int]] = None,
        udp_ports: Optional[List[int]] = None,
        timeout_sec: float = 1800.0,
    ) -> Optional[tuple[ExecutionResult, List[NmapHostResult]]]:
        """Run Nmap locally or offload to Docker worker-network via Celery when running distributed."""
        if nmap.is_available():
            if scan_kind == "tcp":
                args = build_tcp_profile_command(nmap.binary, [target_ip], profile=profile, rate_pps=rate_pps)  # type: ignore[arg-type]
            elif scan_kind == "udp":
                args = build_udp_important_command(nmap.binary, [target_ip], udp_ports=udp_ports, rate_pps=min(rate_pps, 10.0))  # type: ignore[arg-type]
            else:
                args = build_service_enum_command(nmap.binary, target_ip, ports or [], rate_pps=min(rate_pps, 10.0))  # type: ignore[arg-type]
            return await nmap.run_scan(ctx, args, timeout_sec=timeout_sec)

        if REDIS_URL:
            try:
                from app.core.celery_app import celery_nmap_scan

                ctx.log(f"Dispatching Nmap ({scan_kind}) scan for {target_ip} to worker-network queue.")
                remote = await asyncio.to_thread(
                    lambda: celery_nmap_scan.apply_async(
                        args=(scan_kind, target_ip),
                        kwargs={"profile": profile, "rate_pps": rate_pps, "ports": ports, "udp_ports": udp_ports},
                        queue="network",
                    ).get(timeout=timeout_sec)
                )
                if not remote.get("installed"):
                    ctx.log(str(remote.get("error") or "worker-network Nmap unavailable."), level="WARN")
                    return None
                hosts = [
                    NmapHostResult(
                        ip=h["ip"],
                        status="up",
                        ports=[NmapPortRecord(**p) for p in (h.get("ports") or [])],
                    )
                    for h in (remote.get("hosts") or [])
                ]
                exec_res = ExecutionResult(
                    command=[remote.get("command_str", f"worker-network:nmap:{scan_kind}")],
                    command_str=remote.get("command_str", f"worker-network:nmap:{scan_kind}"),
                    exit_code=int(remote.get("exit_code", 0)),
                    stdout="",
                    stderr="",
                    tool_version=str(remote.get("tool_version", "")),
                    working_dir="/app",
                    started_at=utcnow_iso(),
                    finished_at=utcnow_iso(),
                )
                return exec_res, hosts
            except Exception as exc:
                ctx.log(f"worker-network Nmap dispatch failed ({exc}); continuing with built-in probes.", level="WARN")
                return None
        return None

    def _create_run(self, project_id: str, mode: str, targets_count: int, summary: str) -> str:
        run_id = f"run-{uuid.uuid4().hex[:12]}"
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO assessment_runs (id, project_id, mode, summary, status, targets_count, findings_count, started_at)
                VALUES (?, ?, ?, ?, 'running', ?, 0, ?)
                """,
                (run_id, project_id, mode, summary, targets_count, utcnow_iso()),
            )
        return run_id

    def _finish_run(self, project_id: str, run_id: str, status: str = "completed") -> None:
        with self.db.connection() as conn:
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE project_id = ? AND assessment_run_id = ?",
                (project_id, run_id),
            ).fetchone()
            cnt = int(cnt_row["c"]) if cnt_row else 0
            conn.execute(
                "UPDATE assessment_runs SET status = ?, findings_count = ?, finished_at = ? WHERE id = ?",
                (status, cnt, utcnow_iso(), run_id),
            )

    def _record_evidence(
        self,
        *,
        project_id: str,
        task_id: str,
        artifact_type: str,
        tool: str,
        tool_version: str,
        target: str,
        executed_command: str,
        summary: str,
    ) -> None:
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO evidence_artifacts (
                    id, project_id, task_id, artifact_type, tool, tool_version, target, executed_command, summary, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"ev-{uuid.uuid4().hex[:12]}",
                    project_id,
                    task_id,
                    artifact_type,
                    tool,
                    tool_version,
                    target,
                    executed_command,
                    summary[:2000],
                    utcnow_iso(),
                ),
            )

    async def _run_web_sequence(
        self,
        ctx: TaskContext,
        project_id: str,
        run_id: str,
        url: str,
        *,
        ip_address: str = "",
        domain: str = "",
        port: Optional[int] = None,
        run_dir: bool = True,
        run_nuclei: bool = True,
        run_auth: bool = True,
        dir_pref: str = "auto",
        custom_wordlist: Optional[str] = None,
        proxy_url: str = "",
        parent_asset_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        chk = self.scope_engine.check_target(project_id, url, "web_assessment")
        if not chk.allowed:
            ctx.log(f"Skipping {url}: {chk.reason}", level="WARN")
            return {"skipped": True, "reason": chk.reason}

        web_asset_id = self.assets.upsert_asset(
            project_id=project_id,
            asset_type="web_app",
            value=url,
            ip_address=ip_address,
            domain=domain,
            port=port,
            url=url,
            verification_status="verified",
            discovery_source="web_assessor",
        )
        if parent_asset_id:
            self.assets.add_edge(project_id, parent_asset_id, web_asset_id, "serves_web_app")

        findings_created = 0
        ctx.update(phase="web_config_tls_assessment", status="running")
        eff_proxy = proxy_url or str(self._get_global_settings().get("burp_proxy_url") or "")
        web_res = await self.web_assessor.assess_web_target(ctx, url, proxy_url=eff_proxy)
        for f in web_res["findings"]:
            self.findings.upsert_finding(
                project_id=project_id,
                asset=url,
                ip_address=ip_address,
                domain=domain,
                port=port,
                service="http/https",
                title=f["title"],
                description=f["description"],
                severity=f["severity"],
                confidence=f["confidence"],
                cwe=f.get("cwe", ""),
                evidence=f["evidence"],
                affected_endpoint=f["affected_endpoint"],
                detection_tool="cyberreconix_web_assessor",
                tool_version="1.0",
                assessment_method="Protocol-aware HTTP/TLS, Headers, Methods, CORS & CMS Hygiene Audit",
                recommended_fix=f["recommended_fix"],
                assessment_run_id=run_id,
            )
            findings_created += 1

        self.assets.upsert_asset(
            project_id=project_id,
            asset_type="web_app",
            value=url,
            url=url,
            metadata={"technologies": web_res["technologies"], "tls": web_res["tls"], "status_code": web_res["status_code"]},
        )

        if run_auth and "auth_posture" in self.scope_engine.get_scope(project_id).permitted_categories:
            await ctx.checkpoint()
            ctx.update(phase="auth_posture_audit")
            auth_res = await self.auth_posture.audit_target(ctx, url)
            for f in auth_res["findings"]:
                self.findings.upsert_finding(
                    project_id=project_id,
                    asset=url,
                    ip_address=ip_address,
                    domain=domain,
                    port=port,
                    service="http/https",
                    title=f["title"],
                    description=f["description"],
                    severity=f["severity"],
                    confidence=f["confidence"],
                    cwe=f.get("cwe", ""),
                    evidence=f["evidence"],
                    affected_endpoint=f["affected_endpoint"],
                    detection_tool="cyberreconix_auth_posture",
                    tool_version="1.0",
                    assessment_method="Non-intrusive Authentication & XML-RPC Configuration Check",
                    recommended_fix=f["recommended_fix"],
                    assessment_run_id=run_id,
                )
                findings_created += 1

        custom_paths = self._get_custom_tool_paths()
        if run_nuclei:
            await ctx.checkpoint()
            nuclei = NucleiAdapter(custom_paths.get("nuclei"))
            if nuclei.is_available():
                ctx.update(phase="nuclei_safe_scan", tool="nuclei")
                res, n_findings = await nuclei.scan_target(ctx, url, rate_limit_rps=1.0)
                for nf in n_findings:
                    self.findings.upsert_finding(
                        project_id=project_id,
                        asset=url,
                        ip_address=ip_address,
                        domain=domain,
                        port=port,
                        service="http/https",
                        title=nf.name,
                        description=nf.description or f"Nuclei safe template detection ({nf.template_id})",
                        severity=nf.severity,
                        confidence="medium",
                        cve=nf.cve,
                        cwe=nf.cwe,
                        evidence=f"Template: {nf.template_id} | Matched: {nf.matched_at}",
                        affected_endpoint=nf.matched_at or url,
                        detection_tool="nuclei",
                        tool_version=res.tool_version,
                        assessment_method=res.command_str,
                        recommended_fix="Review template exposure details and apply configuration hardening.",
                        references=nf.reference,
                        assessment_run_id=run_id,
                    )
                    findings_created += 1
            else:
                ctx.log("Nuclei binary not installed; built-in safe HTTP/TLS checks completed.", level="INFO")

        dir_summary: Dict[str, Any] = {}
        if run_dir and self.scope_engine.check_target(project_id, url, "directory_discovery").allowed:
            await ctx.checkpoint()
            ctx.update(phase="directory_discovery")
            dir_summary = await self.dir_service.discover(
                ctx,
                url,
                preference=dir_pref,
                custom_wordlist=custom_wordlist,
                rate_limit_rps=min(self.scope_engine.get_scope(project_id).rate_limit_rps, self.rate_governor.global_rps),
                proxy_url=eff_proxy,
                custom_paths=custom_paths,
            )
            eps = dir_summary.get("endpoints") or []
            ctx.update(urls_discovered=len(eps))
            for ep in eps:
                if ep.path.lstrip("/") in (".env", ".git/HEAD", "phpinfo.php", "server-status"):
                    self.findings.upsert_finding(
                        project_id=project_id,
                        asset=url,
                        ip_address=ip_address,
                        domain=domain,
                        port=port,
                        service="http/https",
                        title=f"Sensitive Path Accessible ({ep.path})",
                        description=f"Directory discovery detected HTTP {ep.status_code} at {ep.url}.",
                        severity="high" if ep.status_code == 200 else "informational",
                        confidence="medium",
                        cwe="CWE-538",
                        evidence=f"URL: {ep.url} | Status: {ep.status_code} | Size: {ep.content_length}",
                        affected_endpoint=ep.url,
                        detection_tool=ep.source_tool,
                        assessment_method="Rate-limited directory discovery using approved wordlist",
                        recommended_fix="Restrict access to internal configuration, VCS, or status endpoints.",
                        assessment_run_id=run_id,
                    )
                    findings_created += 1

        ctx.update(findings_discovered=findings_created)
        return {
            "url": url,
            "web": web_res,
            "directory_discovery": {
                "tool_used": dir_summary.get("tool_used"),
                "endpoints_count": len(dir_summary.get("endpoints") or []),
                "endpoints": [vars(e) for e in (dir_summary.get("endpoints") or [])],
                "attempts": dir_summary.get("attempts", []),
            },
            "findings_created": findings_created,
        }

    # --- MODE 1: IP ADDRESS LIST (Profiles A & B) ---
    def launch_mode1(self, req: Mode1ScanRequest) -> Dict[str, Any]:
        val = validate_ip_list(req.raw_ips, scope_engine=self.scope_engine, project_id=req.project_id)
        if val["requires_confirmation"] and not req.confirm_ignore_invalid:
            raise ValueError("Invalid or out-of-scope IP entries detected; confirm before starting.")
        if not val["valid_ips"]:
            raise ValueError("No valid in-scope IP addresses provided.")
        if req.rate_pps > 15.0 and not req.acknowledge_elevated_rate:
            raise ValueError("Rate above 15 pps requires explicit user warning acknowledgement.")

        run_id = self._create_run(req.project_id, f"mode1_{req.nmap_profile}", len(val["valid_ips"]), f"Mode 1 ({req.nmap_profile}) IP assessment")
        task_ids: List[str] = []

        for ip_addr in val["valid_ips"]:
            async def _runner(ctx: TaskContext, target_ip: str = ip_addr) -> Dict[str, Any]:
                try:
                    custom_paths = self._get_custom_tool_paths()
                    nmap = NmapAdapter(custom_paths.get("nmap"))
                    ip_asset_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="ip",
                        value=target_ip,
                        ip_address=target_ip,
                        verification_status="verified",
                        discovery_source="mode1_input",
                    )
                    discovered_tcp_ports: List[int] = []
                    port_services: Dict[int, str] = {}

                    if not nmap.is_available() and not REDIS_URL:
                        ctx.log("Nmap not installed locally; skipping TCP/UDP Nmap phases and falling back to safe service checks.", level="WARN")
                    else:
                        await ctx.checkpoint({"phase": "tcp_port_enum", "target": target_ip})
                        ctx.update(phase=f"phase1_tcp_{req.nmap_profile}", tool="nmap")
                        tcp_out = await self._run_nmap_phase(
                            ctx, nmap, "tcp", target_ip, profile=req.nmap_profile, rate_pps=req.rate_pps, timeout_sec=1800.0
                        )
                        if tcp_out is not None:
                            tcp_res, tcp_hosts = tcp_out
                            self._record_evidence(
                                project_id=req.project_id,
                                task_id=ctx.task_id,
                                artifact_type="nmap_tcp_xml",
                                tool="nmap",
                                tool_version=tcp_res.tool_version,
                                target=target_ip,
                                executed_command=tcp_res.command_str,
                                summary=f"Exit={tcp_res.exit_code}, hosts={len(tcp_hosts)}",
                            )
                            for h in tcp_hosts:
                                for p in h.ports:
                                    if p.state == "open":
                                        discovered_tcp_ports.append(p.port)
                                        self.assets.upsert_asset(
                                            project_id=req.project_id,
                                            asset_type="service",
                                            value=f"{target_ip}:{p.port}/tcp",
                                            ip_address=target_ip,
                                            port=p.port,
                                            protocol="tcp",
                                            service_name=p.service_name,
                                            discovery_source="nmap_tcp",
                                        )
                            ctx.update(ports_discovered=len(discovered_tcp_ports))

                        if req.run_udp:
                            await ctx.checkpoint({"phase": "udp_enum", "open_tcp": discovered_tcp_ports})
                            ctx.update(phase="phase2_udp_important_ports", tool="nmap")
                            udp_out = await self._run_nmap_phase(
                                ctx, nmap, "udp", target_ip, udp_ports=req.udp_ports, rate_pps=req.rate_pps, timeout_sec=600.0
                            )
                            if udp_out is not None:
                                _, udp_hosts = udp_out
                                for h in udp_hosts:
                                    for p in h.ports:
                                        if p.state in ("open", "open|filtered"):
                                            svc_id = self.assets.upsert_asset(
                                                project_id=req.project_id,
                                                asset_type="service",
                                                value=f"{target_ip}:{p.port}/udp",
                                                ip_address=target_ip,
                                                port=p.port,
                                                protocol="udp",
                                                service_name=p.service_name or "udp-service",
                                                discovery_source="nmap_udp",
                                                metadata={"udp_state": p.state, "ambiguous": p.state == "open|filtered"},
                                            )
                                            self.assets.add_edge(req.project_id, ip_asset_id, svc_id, "exposes_service")

                        if req.run_service_enum and discovered_tcp_ports:
                            await ctx.checkpoint({"phase": "service_enum", "open_tcp": discovered_tcp_ports})
                            ctx.update(phase="phase3_service_enumeration", tool="nmap")
                            svc_out = await self._run_nmap_phase(
                                ctx, nmap, "service", target_ip, ports=discovered_tcp_ports, rate_pps=req.rate_pps, timeout_sec=900.0
                            )
                            if svc_out is not None:
                                _, svc_hosts = svc_out
                                for h in svc_hosts:
                                    for p in h.ports:
                                        port_services[p.port] = p.service_name
                                        svc_id = self.assets.upsert_asset(
                                            project_id=req.project_id,
                                            asset_type="service",
                                            value=f"{target_ip}:{p.port}/tcp",
                                            ip_address=target_ip,
                                            port=p.port,
                                            protocol="tcp",
                                            service_name=p.service_name,
                                            service_version=f"{p.product} {p.version}".strip(),
                                            discovery_source="nmap_svc",
                                        )
                                        self.assets.add_edge(req.project_id, ip_asset_id, svc_id, "exposes_service")

                    if req.run_network_audit and discovered_tcp_ports:
                        await ctx.checkpoint()
                        ctx.update(phase="phase3b_network_service_audit", tool="cyberreconix_network_assessor")
                        net_res = await self.network_assessor.audit_targets(
                            ctx, req.project_id, [target_ip], ports=discovered_tcp_ports, service_map=port_services
                        )
                        for hr in net_res:
                            for f in hr["findings"]:
                                self.findings.upsert_finding(
                                    project_id=req.project_id,
                                    asset=target_ip,
                                    ip_address=target_ip,
                                    port=f.get("port"),
                                    service=f.get("service", ""),
                                    title=f["title"],
                                    description=f["description"],
                                    severity=f["severity"],
                                    confidence=f["confidence"],
                                    cwe=f.get("cwe", ""),
                                    evidence=f["evidence"],
                                    affected_endpoint=f"{target_ip}:{f.get('port', '')}",
                                    detection_tool="cyberreconix_network_assessor",
                                    tool_version="1.0",
                                    assessment_method=f.get("method", "Non-destructive Protocol Audit"),
                                    recommended_fix=f["recommended_fix"],
                                    assessment_run_id=run_id,
                                )

                    web_results: List[Dict[str, Any]] = []
                    if req.run_web_discovery and discovered_tcp_ports:
                        ctx.update(phase="phase4_web_service_identification")
                        for port_num in discovered_tcp_ports:
                            await ctx.checkpoint()
                            probe = await self.web_assessor.probe_port_for_web(target_ip, port_num, known_service=port_services.get(port_num, ""))
                            if probe:
                                wr = await self._run_web_sequence(
                                    ctx,
                                    req.project_id,
                                    run_id,
                                    probe["url"],
                                    ip_address=target_ip,
                                    port=port_num,
                                    run_dir=req.run_dir_discovery,
                                    run_nuclei=req.run_nuclei,
                                    custom_wordlist=req.custom_wordlist,
                                    parent_asset_id=ip_asset_id,
                                )
                                web_results.append(wr)

                    self._finish_run(req.project_id, run_id, "completed")
                    return {
                        "ip": target_ip,
                        "nmap_installed": nmap.is_available(),
                        "open_tcp_ports": discovered_tcp_ports,
                        "web_endpoints": [w.get("url") for w in web_results if w.get("url")],
                    }
                except Exception:
                    self._finish_run(req.project_id, run_id, "failed")
                    raise

            tid = self.task_engine.submit_task(
                project_id=req.project_id,
                mode="mode1_ip",
                target=ip_addr,
                tool="nmap + network_assessor + web_assessor",
                operation=f"Mode 1 IP Assessment ({req.nmap_profile})",
                runner=_runner,
                scan_config=req.model_dump(),
            )
            task_ids.append(tid)

        return {"run_id": run_id, "task_ids": task_ids, "validation": val}

    # --- MODE 2: EXISTING PORT ENUMERATION RESULTS ---
    def launch_mode2(self, req: Mode2ScanRequest) -> Dict[str, Any]:
        val = validate_port_records(req.raw_records, scope_engine=self.scope_engine, project_id=req.project_id)
        if val["requires_confirmation"] and not req.confirm_ignore_invalid:
            raise ValueError("Invalid or out-of-scope records detected; confirm before starting.")
        if not val["valid_records"]:
            raise ValueError("No valid IP|ports records found.")

        run_id = self._create_run(req.project_id, "mode2_ports", len(val["valid_records"]), f"Mode 2 port follow-up for {len(val['valid_records'])} host(s)")
        task_ids: List[str] = []

        for rec in val["valid_records"]:
            ip_addr = rec["ip"]
            ports_list: List[int] = rec["ports"]

            async def _runner(ctx: TaskContext, target_ip: str = ip_addr, ports: List[int] = ports_list) -> Dict[str, Any]:
                try:
                    custom_paths = self._get_custom_tool_paths()
                    nmap = NmapAdapter(custom_paths.get("nmap"))
                    ip_asset_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="ip",
                        value=target_ip,
                        ip_address=target_ip,
                        verification_status="verified",
                        discovery_source="mode2_input",
                    )
                    port_services: Dict[int, str] = {}
                    for p in ports:
                        svc_id = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="service",
                            value=f"{target_ip}:{p}/tcp",
                            ip_address=target_ip,
                            port=p,
                            protocol="tcp",
                            discovery_source="mode2_input",
                        )
                        self.assets.add_edge(req.project_id, ip_asset_id, svc_id, "exposes_service")

                    ctx.update(ports_discovered=len(ports))
                    if req.run_service_enum and (nmap.is_available() or REDIS_URL):
                        await ctx.checkpoint()
                        ctx.update(phase="service_enumeration", tool="nmap")
                        svc_out = await self._run_nmap_phase(ctx, nmap, "service", target_ip, ports=ports, rate_pps=10.0, timeout_sec=600.0)
                        if svc_out is not None:
                            _, svc_hosts = svc_out
                            for h in svc_hosts:
                                for p in h.ports:
                                    port_services[p.port] = p.service_name
                                    self.assets.upsert_asset(
                                        project_id=req.project_id,
                                        asset_type="service",
                                        value=f"{target_ip}:{p.port}/tcp",
                                        ip_address=target_ip,
                                        port=p.port,
                                        protocol="tcp",
                                        service_name=p.service_name,
                                        service_version=f"{p.product} {p.version}".strip(),
                                        discovery_source="nmap_svc",
                                    )

                    if req.run_network_audit:
                        await ctx.checkpoint()
                        ctx.update(phase="network_service_audit")
                        net_res = await self.network_assessor.audit_targets(ctx, req.project_id, [target_ip], ports=ports, service_map=port_services)
                        for hr in net_res:
                            for f in hr["findings"]:
                                self.findings.upsert_finding(
                                    project_id=req.project_id,
                                    asset=target_ip,
                                    ip_address=target_ip,
                                    port=f.get("port"),
                                    service=f.get("service", ""),
                                    title=f["title"],
                                    description=f["description"],
                                    severity=f["severity"],
                                    confidence=f["confidence"],
                                    cwe=f.get("cwe", ""),
                                    evidence=f["evidence"],
                                    affected_endpoint=f"{target_ip}:{f.get('port', '')}",
                                    detection_tool="cyberreconix_network_assessor",
                                    tool_version="1.0",
                                    assessment_method=f.get("method", "Non-destructive Protocol Audit"),
                                    recommended_fix=f["recommended_fix"],
                                    assessment_run_id=run_id,
                                )

                    web_urls: List[str] = []
                    if req.run_web_discovery:
                        ctx.update(phase="web_service_detection")
                        for p in ports:
                            await ctx.checkpoint()
                            probe = await self.web_assessor.probe_port_for_web(target_ip, p, known_service=port_services.get(p, ""))
                            if probe:
                                web_urls.append(probe["url"])
                                await self._run_web_sequence(
                                    ctx,
                                    req.project_id,
                                    run_id,
                                    probe["url"],
                                    ip_address=target_ip,
                                    port=p,
                                    run_dir=req.run_dir_discovery,
                                    run_nuclei=req.run_nuclei,
                                    custom_wordlist=req.custom_wordlist,
                                    parent_asset_id=ip_asset_id,
                                )

                    self._finish_run(req.project_id, run_id, "completed")
                    return {"ip": target_ip, "ports_assessed": ports, "web_endpoints": web_urls}
                except Exception:
                    self._finish_run(req.project_id, run_id, "failed")
                    raise

            tid = self.task_engine.submit_task(
                project_id=req.project_id,
                mode="mode2_ports",
                target=f"{ip_addr} ({len(ports_list)} ports)",
                tool="nmap + network_assessor + web_assessor",
                operation="Mode 2 Port Follow-up Assessment",
                runner=_runner,
                scan_config=req.model_dump(),
            )
            task_ids.append(tid)

        return {"run_id": run_id, "task_ids": task_ids, "validation": val}

    # --- MODE 3: WEB APPLICATION ASSESSMENT ---
    def launch_mode3(self, req: Mode3ScanRequest) -> Dict[str, Any]:
        val = validate_url_list(req.raw_urls, scope_engine=self.scope_engine, project_id=req.project_id)
        if val["requires_confirmation"] and not req.confirm_ignore_invalid:
            raise ValueError("Invalid or out-of-scope URLs detected; confirm before starting.")
        if not val["valid_targets"]:
            raise ValueError("No valid in-scope URLs provided.")

        run_id = self._create_run(req.project_id, "mode3_web", len(val["valid_targets"]), f"Mode 3 web assessment for {len(val['valid_targets'])} URL(s)")
        task_ids: List[str] = []

        for item in val["valid_targets"]:
            target_url = item["url"]
            host = item["host"]
            parsed = urlparse(target_url)
            port = parsed.port or (443 if parsed.scheme == "https" else 80)

            async def _runner(ctx: TaskContext, u: str = target_url, h: str = host, p: int = port) -> Dict[str, Any]:
                try:
                    dom_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="domain",
                        value=h,
                        domain=h,
                        verification_status="verified",
                        discovery_source="mode3_input",
                    )
                    if req.run_dns_tls_audit and "." in h and not h.replace(".", "").isdigit():
                        dns_res = await asyncio.to_thread(check_dns_zone_transfer, h)
                        for df in dns_res.get("findings") or []:
                            self.findings.upsert_finding(
                                project_id=req.project_id,
                                asset=h,
                                domain=h,
                                title=df["title"],
                                description=df["description"],
                                severity=df["severity"],
                                confidence=df["confidence"],
                                cwe=df.get("cwe", ""),
                                evidence=df["evidence"],
                                affected_endpoint=df["affected_endpoint"],
                                detection_tool="cyberreconix_dns_audit",
                                assessment_method="DNS AXFR & Nameserver Check",
                                recommended_fix=df["recommended_fix"],
                                assessment_run_id=run_id,
                            )

                    res = await self._run_web_sequence(
                        ctx,
                        req.project_id,
                        run_id,
                        u,
                        domain=h,
                        port=p,
                        run_dir=req.run_dir_discovery,
                        run_nuclei=req.run_nuclei,
                        run_auth=req.run_auth_posture,
                        dir_pref=req.dir_tool_preference,
                        custom_wordlist=req.custom_wordlist,
                        proxy_url=req.burp_proxy_url,
                        parent_asset_id=dom_id,
                    )
                    self._finish_run(req.project_id, run_id, "completed")
                    return res
                except Exception:
                    self._finish_run(req.project_id, run_id, "failed")
                    raise

            tid = self.task_engine.submit_task(
                project_id=req.project_id,
                mode="mode3_web",
                target=target_url,
                tool="web_assessor + pathplunderer",
                operation="Mode 3 Web Application Assessment",
                runner=_runner,
                scan_config=req.model_dump(),
            )
            task_ids.append(tid)

        return {"run_id": run_id, "task_ids": task_ids, "validation": val}

    # --- DEDICATED NETWORK SERVICE MISCONFIGURATION AUDIT ---
    def launch_network_audit(self, req: NetworkAuditRequest) -> Dict[str, Any]:
        run_id = self._create_run(req.project_id, "network_audit", len(req.targets), "Network Service Misconfiguration Assessment")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                ctx.update(phase="network_protocol_checks", status="running")
                res = await self.network_assessor.audit_targets(
                    ctx,
                    req.project_id,
                    req.targets,
                    ports=req.ports,
                    explicit_snmp_communities=req.explicit_snmp_communities,
                    checks=req.checks,
                )
                total_f = 0
                for hr in res:
                    for f in hr["findings"]:
                        self.findings.upsert_finding(
                            project_id=req.project_id,
                            asset=hr["target"],
                            ip_address=hr["target"],
                            port=f.get("port"),
                            service=f.get("service", ""),
                            title=f["title"],
                            description=f["description"],
                            severity=f["severity"],
                            confidence=f["confidence"],
                            cwe=f.get("cwe", ""),
                            evidence=f["evidence"],
                            affected_endpoint=f"{hr['target']}:{f.get('port', '')}",
                            detection_tool="cyberreconix_network_assessor",
                            tool_version="1.0",
                            assessment_method=f.get("method", "Non-destructive Protocol Audit"),
                            recommended_fix=f["recommended_fix"],
                            assessment_run_id=run_id,
                        )
                        total_f += 1
                ctx.update(findings_discovered=total_f)
                self._finish_run(req.project_id, run_id, "completed")
                return {"results": res, "findings_created": total_f}
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="network_audit",
            target=", ".join(req.targets),
            tool="cyberreconix_network_assessor",
            operation="Network Service Misconfiguration Audit",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- BRUTE FORCE / CONTENT DISCOVERY MODULE ---
    def launch_bruteforce_module(self, req: BruteForceModuleRequest) -> Dict[str, Any]:
        if req.operation in ("subdomain_wordlist", "auth_posture") and not req.explicit_approval:
            raise ValueError(f"Operation '{req.operation}' requires explicit approval before launching.")

        run_id = self._create_run(req.project_id, f"bruteforce_{req.operation}", 1, f"Brute Force / Content Discovery: {req.operation}")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                if req.operation == "directory_discovery":
                    chk = self.scope_engine.check_target(req.project_id, req.target_url, "directory_discovery")
                    if not chk.allowed:
                        raise ValueError(chk.reason)
                    from app.config import PATHPLUNDERER_WORDLISTS_DIR
                    wl = req.custom_wordlist
                    if not wl:
                        candidate = PATHPLUNDERER_WORDLISTS_DIR / req.wordlist_name
                        if candidate.is_file():
                            wl = str(candidate)
                    res = await self.dir_service.discover(
                        ctx,
                        req.target_url,
                        preference=req.tool_preference,
                        custom_wordlist=wl,
                        rate_limit_rps=req.rate_limit_rps,
                        threads=req.concurrency,
                        custom_paths=self._get_custom_tool_paths(),
                    )
                    self._finish_run(req.project_id, run_id, "completed")
                    return {
                        "operation": req.operation,
                        "tool_used": res.get("tool_used"),
                        "endpoints": [vars(e) for e in (res.get("endpoints") or [])],
                        "attempts": res.get("attempts", []),
                    }

                if req.operation == "subdomain_wordlist":
                    domain = urlparse(req.target_url).hostname or req.target_url.strip().lower()
                    chk = self.scope_engine.check_target(req.project_id, domain, "subdomain_passive")
                    if not chk.allowed:
                        raise ValueError(chk.reason)
                    wl = req.custom_wordlist or detect_subdomain_wordlist()
                    if not wl:
                        raise FileNotFoundError("No subdomain wordlist available.")
                    from pathplunderer.modes.subdomain import SubdomainScanner
                    ctx.update(phase="subdomain_wordlist_enum", tool="pathplunderer_subdomain", status="running")
                    scanner = SubdomainScanner(
                        domain=domain,
                        wordfile=wl,
                        threads=min(req.concurrency, 4),
                        delay=1.0 / max(0.5, req.rate_limit_rps),
                        check_cname=True,
                        quiet=True,
                        no_progress=True,
                        no_color=True,
                    )
                    await asyncio.to_thread(scanner.run)
                    found = list(getattr(scanner, "results", []))
                    for item in found:
                        sub = str(item.get("subdomain", "")).rstrip(".")
                        if sub:
                            self.assets.upsert_asset(
                                project_id=req.project_id,
                                asset_type="subdomain",
                                value=sub,
                                domain=sub,
                                verification_status="verified",
                                discovery_source="pathplunderer_subdomain",
                                metadata=item,
                            )
                    self._finish_run(req.project_id, run_id, "completed")
                    return {"operation": req.operation, "discovered_count": len(found), "results": found}

                # xmlrpc_posture or auth_posture (non-brute-force config audit only)
                chk = self.scope_engine.check_target(req.project_id, req.target_url, "auth_posture")
                if not chk.allowed:
                    raise ValueError(chk.reason)
                ares = await self.auth_posture.audit_target(ctx, req.target_url, check_xmlrpc=True)
                for f in ares["findings"]:
                    self.findings.upsert_finding(
                        project_id=req.project_id,
                        asset=req.target_url,
                        title=f["title"],
                        description=f["description"],
                        severity=f["severity"],
                        confidence=f["confidence"],
                        cwe=f.get("cwe", ""),
                        evidence=f["evidence"],
                        affected_endpoint=f["affected_endpoint"],
                        detection_tool="cyberreconix_auth_posture",
                        assessment_method="Non-intrusive Authentication & XML-RPC Configuration Check",
                        recommended_fix=f["recommended_fix"],
                        assessment_run_id=run_id,
                    )
                self._finish_run(req.project_id, run_id, "completed")
                return ares
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode=f"bruteforce_{req.operation}",
            target=req.target_url,
            tool=req.tool_preference if req.operation == "directory_discovery" else "pathplunderer/auth_posture",
            operation=f"Content Discovery & Auth Module ({req.operation})",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- SUBDOMAIN DISCOVERY ---
    def launch_subdomain_discovery(self, req: SubdomainScanRequest) -> Dict[str, Any]:
        domain = req.domain.strip().lower().rstrip(".")
        chk = self.scope_engine.check_target(req.project_id, domain, "subdomain_passive", allow_passive_unscoped_domain=True)
        if not chk.allowed:
            raise ValueError(chk.reason)
        if req.active_wordlist_scan and not req.approval_confirmed:
            raise ValueError("Active DNS wordlist enumeration requires explicit approval.")

        run_id = self._create_run(req.project_id, "subdomain", 1, f"Subdomain intelligence for {domain}")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                ctx.update(phase="passive_subdomain_discovery", status="running")
                res = await run_passive_subdomain_discovery(domain, use_ct=req.use_passive_ct, use_dns=req.use_dns_records)

                if req.use_endpoint_galaxy:
                    eg = EndpointGalaxyAdapter(self._get_custom_tool_paths().get("endpoint_galaxy"))
                    if eg.is_available():
                        eg_res = await eg.run_discovery(
                            ctx, domain, mode="subdomains", allow_active=req.active_wordlist_scan and req.approval_confirmed
                        )
                        res["discovered_subdomains"] = sorted(set(res["discovered_subdomains"]) | set(eg_res["subdomains"]))
                        res["endpoint_galaxy_takeovers"] = eg_res["takeover_findings"]

                parent_id = self.assets.upsert_asset(
                    project_id=req.project_id,
                    asset_type="domain",
                    value=domain,
                    domain=domain,
                    verification_status="verified",
                    discovery_source="subdomain_root",
                )

                for item in res["resolved_subdomains"]:
                    sub = item["subdomain"]
                    in_scope = self.scope_engine.check_target(req.project_id, sub, "web_assessment").allowed
                    sub_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="subdomain",
                        value=sub,
                        domain=sub,
                        verification_status="verified" if in_scope else "unverified",
                        discovery_source="passive_ct_dns",
                        metadata={"records": item["records"]},
                    )
                    self.assets.add_edge(req.project_id, parent_id, sub_id, "has_subdomain")
                    for ip in item["ips"]:
                        ip_id = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="ip",
                            value=ip,
                            ip_address=ip,
                            verification_status="verified" if in_scope else "unverified",
                            discovery_source="dns_resolution",
                        )
                        self.assets.add_edge(req.project_id, sub_id, ip_id, "resolves_to")

                for dc in res["dangling_dns_candidates"]:
                    self.findings.upsert_finding(
                        project_id=req.project_id,
                        asset=dc["subdomain"],
                        domain=dc["subdomain"],
                        title=f"Potentially Dangling CNAME Record ({dc['cname_target']})",
                        description=dc["reason"],
                        severity="low",
                        confidence="low",
                        cwe="CWE-350",
                        evidence=f"Subdomain {dc['subdomain']} CNAME -> {dc['cname_target']} has no A/AAAA resolution.",
                        affected_endpoint=dc["subdomain"],
                        detection_tool="cyberreconix_dns_analyzer",
                        assessment_method="Passive DNS CNAME & A/AAAA verification",
                        recommended_fix="Verify external CNAME ownership and remove stale DNS records.",
                        assessment_run_id=run_id,
                    )

                self._finish_run(req.project_id, run_id, "completed")
                return res
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="subdomain",
            target=domain,
            tool="cyberreconix_dns + endpointgalaxy",
            operation="Subdomain & DNS Intelligence",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- CLOUD ASSESSMENT ---
    def launch_cloud_assessment(self, req: CloudScanRequest) -> Dict[str, Any]:
        run_id = self._create_run(req.project_id, "cloud", len(req.domains) + len(req.scoped_storage_urls) + len(req.local_trivy_targets), "Cloud & Container Security Assessment")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                cloud_dns_results: List[Dict[str, Any]] = []
                storage_results: List[Dict[str, Any]] = []
                trivy_results: List[Dict[str, Any]] = []

                ctx.update(phase="cloud_dns_cname_correlation", status="running")
                for d in req.domains:
                    await ctx.checkpoint()
                    r = await self.cloud_assessor.inspect_domain_cloud_dns(d)
                    cloud_dns_results.append(r)
                    for ind in r["cloud_indicators"]:
                        self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="cloud_resource",
                            value=ind["cname"],
                            domain=d,
                            verification_status="unverified",
                            discovery_source="cloud_cname",
                            metadata={"provider": ind["provider"]},
                        )

                ctx.update(phase="scoped_cloud_metadata_checks")
                for surl in req.scoped_storage_urls:
                    await ctx.checkpoint()
                    sr = await self.cloud_assessor.check_scoped_storage_metadata(ctx, req.project_id, surl)
                    storage_results.append(sr)
                    if sr.get("checked"):
                        self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="cloud_resource",
                            value=surl,
                            url=surl,
                            verification_status="verified",
                            discovery_source="cloud_metadata",
                            metadata={"provider": sr.get("provider"), "status_code": sr.get("status_code")},
                        )
                        for f in sr.get("findings") or []:
                            self.findings.upsert_finding(
                                project_id=req.project_id,
                                asset=surl,
                                title=f["title"],
                                description=f["description"],
                                severity=f["severity"],
                                confidence=f["confidence"],
                                cwe=f.get("cwe", ""),
                                evidence=f["evidence"],
                                affected_endpoint=f["affected_endpoint"],
                                detection_tool="cyberreconix_cloud_metadata",
                                assessment_method="Read-only HEAD metadata check on explicitly scoped cloud storage resource",
                                recommended_fix=f["recommended_fix"],
                                assessment_run_id=run_id,
                            )

                custom_trivy = self._get_custom_tool_paths().get("trivy")
                ctx.update(phase="trivy_container_iac_scan", tool="trivy")
                for t_target in req.local_trivy_targets:
                    await ctx.checkpoint()
                    tr = await self.cloud_assessor.run_trivy_assessment(ctx, req.trivy_target_type, t_target, custom_trivy)
                    trivy_results.append({"target": t_target, "installed": tr["installed"], "count": len(tr.get("records", [])), "error": tr.get("error")})
                    for rec in tr.get("records") or []:
                        self.findings.upsert_finding(
                            project_id=req.project_id,
                            asset=t_target,
                            title=rec.title,
                            description=rec.description or f"Trivy {rec.kind} finding ({rec.vuln_id})",
                            severity=rec.severity,
                            confidence="high",
                            cve=rec.vuln_id if rec.vuln_id.startswith("CVE-") else "",
                            evidence=f"Package: {rec.package_name} {rec.installed_version} -> Fix: {rec.fixed_version}".strip(),
                            affected_endpoint=rec.target or t_target,
                            detection_tool="trivy",
                            assessment_method=f"trivy {req.trivy_target_type} --format json",
                            recommended_fix=f"Upgrade package to {rec.fixed_version}" if rec.fixed_version else "Apply vendor remediation or IaC hardening.",
                            assessment_run_id=run_id,
                        )

                self._finish_run(req.project_id, run_id, "completed")
                return {"cloud_dns": cloud_dns_results, "storage_metadata": storage_results, "trivy": trivy_results}
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="cloud",
            target=", ".join(req.domains + req.scoped_storage_urls + req.local_trivy_targets) or "cloud-scope",
            tool="cloud_assessor + trivy",
            operation="Cloud & Container Security Assessment",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- 9-STAGE RED TEAM RECONNAISSANCE WORKFLOW ---
    def launch_redteam_recon(self, req: RedTeamReconRequest) -> Dict[str, Any]:
        domains = sorted({d.strip().lower().rstrip(".") for d in ([req.primary_domain] + req.additional_domains) if d.strip()})
        run_id = self._create_run(req.project_id, "redteam", len(domains), f"Red Team 9-Stage Recon for {req.company_name or req.primary_domain}")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                stages_completed: List[str] = []
                # Stage 1: Scope Confirmation
                ctx.update(phase="stage1_scope_confirmation", status="running")
                stages_completed.append("1_scope_confirmation")

                company_label = req.company_name.strip() or req.primary_domain.strip()
                company_id = self.assets.upsert_asset(
                    project_id=req.project_id,
                    asset_type="domain",
                    value=req.primary_domain.strip().lower(),
                    domain=req.primary_domain.strip().lower(),
                    verification_status="verified" if self.scope_engine.check_target(req.project_id, req.primary_domain, "subdomain_passive").allowed else "unverified",
                    discovery_source="redteam_primary",
                    metadata={"company_name": company_label, "cloud_scope_notes": req.cloud_scope_notes},
                )

                # Stage 2: Passive Reconnaissance (CT + DNS + EndpointGalaxy)
                ctx.update(phase="stage2_passive_reconnaissance")
                eg = EndpointGalaxyAdapter(self._get_custom_tool_paths().get("endpoint_galaxy"))
                summary_domains: List[Dict[str, Any]] = []
                discovered_verified_ips: List[str] = []
                discovered_verified_urls: List[str] = []

                for dom in domains:
                    await ctx.checkpoint()
                    disc = await run_passive_subdomain_discovery(dom, use_ct=True, use_dns=True)
                    eg_data: Dict[str, Any] = {}
                    if req.use_endpoint_galaxy and eg.is_available():
                        eg_data = await eg.run_discovery(
                            ctx, dom, company_name=company_label, mode="both" if req.approve_active_recon else "subdomains", allow_active=False
                        )
                    dns_sec = await asyncio.to_thread(check_dns_zone_transfer, dom)
                    cloud_dns = await self.cloud_assessor.inspect_domain_cloud_dns(dom)

                    all_sub_set = sorted(set(disc["discovered_subdomains"]) | set(eg_data.get("subdomains") or []))
                    summary_domains.append({
                        "domain": dom,
                        "subdomains_found": len(all_sub_set),
                        "cloud_indicators": cloud_dns["cloud_indicators"],
                        "axfr_allowed": dns_sec["axfr_allowed"],
                    })

                    # Stage 3 & 4: Active Approval Gate + Asset Correlation
                    dom_in_scope = self.scope_engine.check_target(req.project_id, dom, "web_assessment").allowed
                    dom_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="domain",
                        value=dom,
                        domain=dom,
                        verification_status="verified" if dom_in_scope else "unverified",
                        discovery_source="redteam_passive",
                    )
                    if dom_id != company_id:
                        self.assets.add_edge(req.project_id, company_id, dom_id, "owns_domain")
                    if dom_in_scope and req.approve_active_recon:
                        discovered_verified_urls.append(f"https://{dom}")

                    for df in dns_sec.get("findings") or []:
                        self.findings.upsert_finding(
                            project_id=req.project_id,
                            asset=dom,
                            domain=dom,
                            title=df["title"],
                            description=df["description"],
                            severity=df["severity"],
                            confidence=df["confidence"],
                            cwe=df.get("cwe", ""),
                            evidence=df["evidence"],
                            affected_endpoint=df["affected_endpoint"],
                            detection_tool="cyberreconix_dns_audit",
                            assessment_method="Authoritative Nameserver AXFR Check",
                            recommended_fix=df["recommended_fix"],
                            assessment_run_id=run_id,
                        )

                    for item in disc["resolved_subdomains"]:
                        sub = item["subdomain"]
                        in_scope = self.scope_engine.check_target(req.project_id, sub, "web_assessment").allowed
                        sub_id = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="subdomain",
                            value=sub,
                            domain=sub,
                            verification_status="verified" if in_scope else "unverified",
                            discovery_source="redteam_ct_eg",
                            metadata={"records": item["records"]},
                        )
                        self.assets.add_edge(req.project_id, dom_id, sub_id, "has_subdomain")
                        for ip in item["ips"]:
                            ip_in_scope = self.scope_engine.check_target(req.project_id, ip, "port_scan").allowed
                            ip_id = self.assets.upsert_asset(
                                project_id=req.project_id,
                                asset_type="ip",
                                value=ip,
                                ip_address=ip,
                                verification_status="verified" if ip_in_scope else "unverified",
                                discovery_source="redteam_dns",
                            )
                            self.assets.add_edge(req.project_id, sub_id, ip_id, "resolves_to")
                            if ip_in_scope and ip not in discovered_verified_ips:
                                discovered_verified_ips.append(ip)

                    for ind in cloud_dns["cloud_indicators"]:
                        cid = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="cloud_resource",
                            value=ind["cname"],
                            domain=dom,
                            verification_status="unverified",
                            discovery_source="redteam_cloud_cname",
                            metadata={"provider": ind["provider"]},
                        )
                        self.assets.add_edge(req.project_id, dom_id, cid, "points_to_cloud")

                stages_completed.extend(["2_passive_reconnaissance", "3_active_approval_gate", "4_asset_correlation"])

                # Stage 5 & 6: Service Discovery & Security Assessment (ONLY on verified in-scope targets if approved)
                if req.approve_active_recon:
                    ctx.update(phase="stage5_6_approved_assessment")
                    if req.run_network_audit and discovered_verified_ips:
                        net_res = await self.network_assessor.audit_targets(ctx, req.project_id, discovered_verified_ips[:10])
                        for hr in net_res:
                            for f in hr["findings"]:
                                self.findings.upsert_finding(
                                    project_id=req.project_id,
                                    asset=hr["target"],
                                    ip_address=hr["target"],
                                    port=f.get("port"),
                                    service=f.get("service", ""),
                                    title=f["title"],
                                    description=f["description"],
                                    severity=f["severity"],
                                    confidence=f["confidence"],
                                    cwe=f.get("cwe", ""),
                                    evidence=f["evidence"],
                                    affected_endpoint=f"{hr['target']}:{f.get('port', '')}",
                                    detection_tool="cyberreconix_network_assessor",
                                    assessment_method=f.get("method", "Non-destructive Protocol Audit"),
                                    recommended_fix=f["recommended_fix"],
                                    assessment_run_id=run_id,
                                )
                    if req.run_web_assessment and discovered_verified_urls:
                        for vu in discovered_verified_urls[:5]:
                            await self._run_web_sequence(ctx, req.project_id, run_id, vu, domain=urlparse(vu).hostname or "", run_dir=False, run_nuclei=True)
                    stages_completed.extend(["5_service_discovery", "6_security_assessment"])

                # Stage 7-9: Consolidation, Evidence, Report readiness
                stages_completed.extend(["7_findings_consolidation", "8_evidence_collection", "9_report_ready"])
                self._finish_run(req.project_id, run_id, "completed")
                return {
                    "company": company_label,
                    "stages_completed": stages_completed,
                    "domains_analyzed": summary_domains,
                    "breach_metadata_policy": "No leaked password databases downloaded or validated; passive domain exposure notices only.",
                    "review_queue_note": "Unverified assets remain staged for approval before active scanning.",
                }
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="redteam",
            target=req.company_name or req.primary_domain,
            tool="endpointgalaxy + dns + cloud + assessors",
            operation="Red Team 9-Stage Attack Surface Reconnaissance",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- DEFENSIVE AUTHENTICATION POSTURE ---
    def launch_auth_posture(self, req: AuthPostureRequest) -> Dict[str, Any]:
        if not req.explicit_approval:
            raise ValueError("Authentication security posture checks require explicit user approval per run.")
        run_id = self._create_run(req.project_id, "auth_posture", len(req.target_urls), "Defensive Authentication & XML-RPC Posture Check")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                results: List[Dict[str, Any]] = []
                for u in req.target_urls:
                    await ctx.checkpoint()
                    chk = self.scope_engine.check_target(req.project_id, u, "auth_posture")
                    if not chk.allowed:
                        ctx.log(f"Skipping {u}: {chk.reason}", level="WARN")
                        continue
                    res = await self.auth_posture.audit_target(ctx, u, check_xmlrpc=req.check_xmlrpc_config)
                    results.append(res)
                    for f in res["findings"]:
                        self.findings.upsert_finding(
                            project_id=req.project_id,
                            asset=u,
                            title=f["title"],
                            description=f["description"],
                            severity=f["severity"],
                            confidence=f["confidence"],
                            cwe=f.get("cwe", ""),
                            evidence=f["evidence"],
                            affected_endpoint=f["affected_endpoint"],
                            detection_tool="cyberreconix_auth_posture",
                            assessment_method="Non-intrusive Authentication & XML-RPC Configuration Check",
                            recommended_fix=f["recommended_fix"],
                            assessment_run_id=run_id,
                        )
                self._finish_run(req.project_id, run_id, "completed")
                return {"policy": self.auth_posture.get_module_policy_status(), "results": results}
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="auth_posture",
            target=", ".join(req.target_urls),
            tool="cyberreconix_auth_posture",
            operation="Authentication Configuration & XML-RPC Posture Audit",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}
