"""
Scan Orchestrator coordinating Mode 1, Mode 2, Mode 3, Subdomain, Cloud, Enterprise Recon,
and Defensive Authentication Posture workflows through ScopeEngine, RateGovernor, and TaskEngine.
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from app.adapters.endpoint_galaxy import EndpointGalaxyAdapter
from app.adapters.nmap_adapter import (
    NmapAdapter,
    build_service_enum_command,
    build_tcp_full_command,
    build_udp_important_command,
)
from app.adapters.nuclei_adapter import NucleiAdapter
from app.adapters.path_discovery import DirectoryDiscoveryService
from app.core.database import Database, utcnow_iso
from app.core.rate_limiter import HostRateGovernor
from app.core.scope_engine import ScopeEngine
from app.core.task_engine import TaskContext, TaskEngine
from app.models.schemas import (
    AuthPostureRequest,
    CloudScanRequest,
    EnterpriseReconRequest,
    Mode1ScanRequest,
    Mode2ScanRequest,
    Mode3ScanRequest,
    SubdomainScanRequest,
)
from app.services.auth_posture import AuthPostureService
from app.services.cloud_assessor import CloudAssessor
from app.services.discovery import run_passive_subdomain_discovery
from app.services.enterprise_intel import AssetRepository
from app.services.findings_service import FindingsService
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
        self.auth_posture = AuthPostureService(rate_governor)

    def _get_custom_tool_paths(self) -> Dict[str, str]:
        settings = self.db.get_setting("global_settings", {}) or {}
        return dict(settings.get("tool_paths") or {})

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
        web_res = await self.web_assessor.assess_web_target(ctx, url)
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
                detection_tool="aegisscope_web_assessor",
                assessment_method="Protocol-aware HTTP/TLS & Security Header Audit",
                recommended_fix=f["recommended_fix"],
                assessment_run_id=run_id,
            )
            findings_created += 1

        # Update web asset metadata with technologies & TLS
        self.assets.upsert_asset(
            project_id=project_id,
            asset_type="web_app",
            value=url,
            url=url,
            metadata={"technologies": web_res["technologies"], "tls": web_res["tls"], "status_code": web_res["status_code"]},
        )

        # Auth posture check (non-brute-force)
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
                    detection_tool="aegisscope_auth_posture",
                    assessment_method="Non-intrusive Authentication & XML-RPC Configuration Check",
                    recommended_fix=f["recommended_fix"],
                    assessment_run_id=run_id,
                )
                findings_created += 1

        # Safe Nuclei templates (if installed)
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
                        assessment_method=res.command_str,
                        recommended_fix="Review template exposure details and apply configuration hardening.",
                        references=nf.reference,
                        assessment_run_id=run_id,
                    )
                    findings_created += 1
            else:
                ctx.log("Nuclei binary not installed; skipping external Nuclei pass (built-in safe HTTP/TLS checks completed).", level="INFO")

        # Approved directory discovery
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

    # --- MODE 1: IP ADDRESS LIST ---
    def launch_mode1(self, req: Mode1ScanRequest) -> Dict[str, Any]:
        val = validate_ip_list(req.raw_ips, scope_engine=self.scope_engine, project_id=req.project_id)
        if val["requires_confirmation"] and not req.confirm_ignore_invalid:
            raise ValueError("Invalid or out-of-scope IP entries detected; confirm before starting.")
        if not val["valid_ips"]:
            raise ValueError("No valid in-scope IP addresses provided.")
        if req.rate_pps > 15.0 and not req.acknowledge_elevated_rate:
            raise ValueError("Rate above 15 pps requires explicit user warning acknowledgement.")

        run_id = self._create_run(req.project_id, "mode1_ip", len(val["valid_ips"]), f"Mode 1 IP scan for {len(val['valid_ips'])} target(s)")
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

                    if not nmap.is_available():
                        ctx.log("Nmap is not installed on this host. Skipping TCP/UDP Nmap phases; install Nmap to enable full port enumeration.", level="WARN")
                    else:
                        # Phase 1: Full TCP port enumeration
                        await ctx.checkpoint()
                        ctx.update(phase="phase1_tcp_port_enumeration", tool="nmap")
                        tcp_args = build_tcp_full_command(nmap.binary, [target_ip], rate_pps=req.rate_pps)  # type: ignore[arg-type]
                        tcp_res, tcp_hosts = await nmap.run_scan(ctx, tcp_args, timeout_sec=1800.0)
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

                        # Phase 2: Important UDP ports
                        if req.run_udp:
                            await ctx.checkpoint()
                            ctx.update(phase="phase2_udp_important_ports", tool="nmap")
                            udp_args = build_udp_important_command(nmap.binary, [target_ip], udp_ports=req.udp_ports, rate_pps=min(req.rate_pps, 10.0))  # type: ignore[arg-type]
                            _, udp_hosts = await nmap.run_scan(ctx, udp_args, timeout_sec=600.0)
                            for h in udp_hosts:
                                for p in h.ports:
                                    # Record open vs open|filtered distinctly; never report ambiguous open|filtered as confirmed vuln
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

                        # Phase 3: Service & version identification
                        if req.run_service_enum and discovered_tcp_ports:
                            await ctx.checkpoint()
                            ctx.update(phase="phase3_service_enumeration", tool="nmap")
                            svc_args = build_service_enum_command(nmap.binary, target_ip, discovered_tcp_ports, rate_pps=min(req.rate_pps, 10.0))  # type: ignore[arg-type]
                            _, svc_hosts = await nmap.run_scan(ctx, svc_args, timeout_sec=900.0)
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

                    # Phase 4 & 5: Web identification & web scanning across all discovered TCP ports
                    web_results: List[Dict[str, Any]] = []
                    if req.run_web_discovery and discovered_tcp_ports:
                        ctx.update(phase="phase4_web_service_identification")
                        for port_num in discovered_tcp_ports:
                            await ctx.checkpoint()
                            probe = await self.web_assessor.probe_port_for_web(target_ip, port_num, known_service=port_services.get(port_num, ""))
                            if probe:
                                ctx.log(f"Identified web endpoint: {probe['url']} (status={probe['status_code']})")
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
                tool="nmap + web_assessor",
                operation="Mode 1 IP Attack Surface Assessment",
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
                    if req.run_service_enum and nmap.is_available():
                        await ctx.checkpoint()
                        ctx.update(phase="service_enumeration", tool="nmap")
                        svc_args = build_service_enum_command(nmap.binary, target_ip, ports, rate_pps=10.0)  # type: ignore[arg-type]
                        _, svc_hosts = await nmap.run_scan(ctx, svc_args, timeout_sec=600.0)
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
                    elif req.run_service_enum:
                        ctx.log("Nmap not installed; proceeding directly to protocol-aware HTTP/TLS identification on supplied ports.", level="WARN")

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
                tool="nmap + web_assessor",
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
                tool="web_assessor + dir_discovery",
                operation="Mode 3 Web Application Assessment",
                runner=_runner,
                scan_config=req.model_dump(),
            )
            task_ids.append(tid)

        return {"run_id": run_id, "task_ids": task_ids, "validation": val}

    # --- SUBDOMAIN & DIRECTORY DISCOVERY ---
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

                # Optional EndpointGalaxy passive enrichment if installed
                eg = EndpointGalaxyAdapter(self._get_custom_tool_paths().get("endpoint_galaxy"))
                if eg.is_available():
                    ctx.log("Running EndpointGalaxy in passive-only mode...")
                    _, eg_subs = await eg.run_passive(ctx, domain)
                    merged = sorted(set(res["discovered_subdomains"]) | set(eg_subs))
                    res["discovered_subdomains"] = merged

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
                        detection_tool="aegisscope_dns_analyzer",
                        assessment_method="Passive DNS CNAME & A/AAAA verification",
                        recommended_fix="Verify whether the external CNAME target is still owned/provisioned; remove stale DNS records.",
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
            tool="aegisscope_dns_ct",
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
                                detection_tool="aegisscope_cloud_metadata",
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
                return {
                    "cloud_dns": cloud_dns_results,
                    "storage_metadata": storage_results,
                    "trivy": trivy_results,
                }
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

    # --- ENTERPRISE ATTACK SURFACE INTELLIGENCE ---
    def launch_enterprise_intel(self, req: EnterpriseReconRequest) -> Dict[str, Any]:
        domains = sorted({d.strip().lower().rstrip(".") for d in ([req.primary_domain] + req.additional_domains) if d.strip()})
        run_id = self._create_run(req.project_id, "enterprise", len(domains), f"Enterprise passive attack surface mapping for {req.company_name or req.primary_domain}")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                ctx.update(phase="passive_enterprise_discovery", status="running")
                company_label = req.company_name.strip() or req.primary_domain.strip()
                company_id = self.assets.upsert_asset(
                    project_id=req.project_id,
                    asset_type="domain",
                    value=req.primary_domain.strip().lower(),
                    domain=req.primary_domain.strip().lower(),
                    verification_status="verified" if self.scope_engine.check_target(req.project_id, req.primary_domain, "subdomain_passive").allowed else "unverified",
                    discovery_source="enterprise_primary",
                    metadata={"company_name": company_label, "cloud_scope_notes": req.cloud_scope_notes},
                )

                summary_domains: List[Dict[str, Any]] = []
                for dom in domains:
                    await ctx.checkpoint()
                    disc = await run_passive_subdomain_discovery(dom, use_ct=True, use_dns=True)
                    cloud_dns = await self.cloud_assessor.inspect_domain_cloud_dns(dom)
                    summary_domains.append({"domain": dom, "subdomains_found": len(disc["discovered_subdomains"]), "cloud_indicators": cloud_dns["cloud_indicators"]})

                    dom_in_scope = self.scope_engine.check_target(req.project_id, dom, "web_assessment").allowed
                    dom_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="domain",
                        value=dom,
                        domain=dom,
                        verification_status="verified" if dom_in_scope else "unverified",
                        discovery_source="enterprise_passive",
                    )
                    if dom_id != company_id:
                        self.assets.add_edge(req.project_id, company_id, dom_id, "owns_domain")

                    for item in disc["resolved_subdomains"]:
                        sub = item["subdomain"]
                        in_scope = self.scope_engine.check_target(req.project_id, sub, "web_assessment").allowed
                        # Passive discovery places unapproved assets in review queue ('unverified')
                        sub_id = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="subdomain",
                            value=sub,
                            domain=sub,
                            verification_status="verified" if in_scope else "unverified",
                            discovery_source="enterprise_passive_ct",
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
                                discovery_source="enterprise_passive_dns",
                            )
                            self.assets.add_edge(req.project_id, sub_id, ip_id, "resolves_to")

                    for ind in cloud_dns["cloud_indicators"]:
                        cid = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="cloud_resource",
                            value=ind["cname"],
                            domain=dom,
                            verification_status="unverified",
                            discovery_source="enterprise_cloud_cname",
                            metadata={"provider": ind["provider"]},
                        )
                        self.assets.add_edge(req.project_id, dom_id, cid, "points_to_cloud")

                self._finish_run(req.project_id, run_id, "completed")
                return {
                    "company": company_label,
                    "domains_analyzed": summary_domains,
                    "review_queue_note": "Newly discovered infrastructure is staged as 'unverified' until explicitly reviewed and approved into scope.",
                }
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="enterprise",
            target=req.company_name or req.primary_domain,
            tool="enterprise_passive_intel",
            operation="Enterprise Attack Surface Intelligence",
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
                            detection_tool="aegisscope_auth_posture",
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
            tool="aegisscope_auth_posture",
            operation="Authentication Configuration & XML-RPC Posture Audit",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}
