"""Pydantic schemas for AegisScope API and internal services."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


SeverityLevel = Literal["critical", "high", "medium", "low", "informational"]
FindingStatus = Literal["open", "confirmed", "false_positive", "accepted_risk", "remediated"]
TaskStatus = Literal[
    "queued",
    "validating",
    "running",
    "paused",
    "completed",
    "failed",
    "cancelled",
    "waiting_for_approval",
]
VerificationStatus = Literal["verified", "unverified", "excluded"]


class ScopePolicy(BaseModel):
    authorized_ips: List[str] = Field(default_factory=list)
    authorized_cidrs: List[str] = Field(default_factory=list)
    authorized_domains: List[str] = Field(default_factory=list)
    excluded_ips: List[str] = Field(default_factory=list)
    excluded_domains: List[str] = Field(default_factory=list)
    permitted_categories: List[str] = Field(
        default_factory=lambda: [
            "port_scan",
            "service_enum",
            "web_assessment",
            "directory_discovery",
            "subdomain_passive",
            "cloud_passive",
            "container_scan",
            "auth_posture",
        ]
    )
    testing_window_enabled: bool = False
    testing_window_start: str = "00:00"
    testing_window_end: str = "23:59"
    rate_limit_rps: float = Field(default=2.0, ge=0.1, le=50.0)
    max_concurrent_targets: int = Field(default=1, ge=1, le=10)
    authorization_notes: str = ""
    contact_info: str = ""


class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = ""
    notes: str = ""
    scope: ScopePolicy = Field(default_factory=ScopePolicy)


class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    description: Optional[str] = None
    notes: Optional[str] = None


class IPValidationRequest(BaseModel):
    project_id: Optional[str] = None
    raw_input: str


class PortListValidationRequest(BaseModel):
    project_id: Optional[str] = None
    raw_input: str


class URLValidationRequest(BaseModel):
    project_id: Optional[str] = None
    raw_input: str


class Mode1ScanRequest(BaseModel):
    project_id: str
    raw_ips: str
    confirm_ignore_invalid: bool = False
    rate_pps: float = Field(default=10.0, ge=0.5, le=100.0)
    acknowledge_elevated_rate: bool = False
    run_udp: bool = True
    udp_ports: List[int] = Field(default_factory=lambda: [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 1900, 5353])
    run_service_enum: bool = True
    run_web_discovery: bool = True
    run_dir_discovery: bool = True
    run_nuclei: bool = True
    custom_wordlist: Optional[str] = None


class Mode2ScanRequest(BaseModel):
    project_id: str
    raw_records: str
    confirm_ignore_invalid: bool = False
    run_service_enum: bool = True
    run_web_discovery: bool = True
    run_dir_discovery: bool = True
    run_nuclei: bool = True
    repeat_full_port_scan: bool = False
    custom_wordlist: Optional[str] = None


class Mode3ScanRequest(BaseModel):
    project_id: str
    raw_urls: str
    confirm_ignore_invalid: bool = False
    run_dir_discovery: bool = True
    run_nuclei: bool = True
    run_auth_posture: bool = True
    dir_tool_preference: Literal["auto", "builtin", "pathplunderer", "gobuster", "feroxbuster"] = "auto"
    custom_wordlist: Optional[str] = None


class SubdomainScanRequest(BaseModel):
    project_id: str
    domain: str
    use_passive_ct: bool = True
    use_dns_records: bool = True
    active_wordlist_scan: bool = False
    approval_confirmed: bool = False
    custom_wordlist: Optional[str] = None
    run_dir_discovery: bool = False


class CloudScanRequest(BaseModel):
    project_id: str
    domains: List[str] = Field(default_factory=list)
    scoped_storage_urls: List[str] = Field(default_factory=list)
    local_trivy_targets: List[str] = Field(default_factory=list)
    trivy_target_type: Literal["fs", "image", "config"] = "fs"


class EnterpriseReconRequest(BaseModel):
    project_id: str
    primary_domain: str
    company_name: str = ""
    additional_domains: List[str] = Field(default_factory=list)
    company_ip_ranges: List[str] = Field(default_factory=list)
    cloud_scope_notes: str = ""


class AuthPostureRequest(BaseModel):
    project_id: str
    target_urls: List[str]
    check_xmlrpc_config: bool = True
    explicit_approval: bool = False


class FindingUpdate(BaseModel):
    verification_status: Optional[FindingStatus] = None
    assigned_to: Optional[str] = None
    notes: Optional[str] = None
    severity: Optional[SeverityLevel] = None


class AssetApprovalRequest(BaseModel):
    asset_ids: List[str]
    action: Literal["approve", "exclude"]
    add_to_scope: bool = True


class AIConfigUpdate(BaseModel):
    provider: Literal["none", "openrouter", "ollama"] = "none"
    openrouter_api_key: Optional[str] = None
    openrouter_model: str = "openai/gpt-4o-mini"
    openrouter_custom_model: str = ""
    openrouter_disclosure_accepted: bool = False
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.1"


class AIAnalyzeRequest(BaseModel):
    task_type: Literal[
        "explain_finding",
        "summarize_nmap",
        "correlate_project",
        "remediation_plan",
        "dedup_review",
        "executive_summary",
        "explain_error",
    ]
    project_id: Optional[str] = None
    finding_id: Optional[str] = None
    task_id: Optional[str] = None
    raw_text: Optional[str] = None
    confirm_external_transmission: bool = False


class GlobalSettingsUpdate(BaseModel):
    global_rate_limit_rps: float = Field(default=5.0, ge=0.2, le=50.0)
    max_concurrent_tasks: int = Field(default=3, ge=1, le=10)
    request_timeout_sec: float = Field(default=10.0, ge=2.0, le=120.0)
    max_retries: int = Field(default=2, ge=0, le=5)
    default_scan_profile: Literal["conservative", "balanced"] = "conservative"
    custom_wordlist_path: str = ""
    tool_paths: Dict[str, str] = Field(default_factory=dict)
    report_organization: str = "AegisScope Security Team"
    github_repo: str = ""
