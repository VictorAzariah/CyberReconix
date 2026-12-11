export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational'
export type FindingStatus =
  | 'new'
  | 'open'
  | 'confirmed'
  | 'needs_verification'
  | 'false_positive'
  | 'accepted_risk'
  | 'remediated'
export type TaskStatus =
  | 'queued'
  | 'validating'
  | 'running'
  | 'paused'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'waiting_for_approval'

export interface ScopePolicy {
  authorized_ips: string[]
  authorized_cidrs: string[]
  authorized_domains: string[]
  excluded_ips: string[]
  excluded_domains: string[]
  permitted_categories: string[]
  testing_window_enabled: boolean
  testing_window_start: string
  testing_window_end: string
  rate_limit_rps: number
  max_concurrent_targets: number
  authorization_notes: string
  contact_info: string
}

export interface Project {
  id: string
  name: string
  description: string
  notes: string
  created_at: string
  updated_at: string
  assets_count?: number
  findings_count?: number
  unverified_count?: number
  scope?: ScopePolicy
  runs?: AssessmentRun[]
  activity?: Array<{ id: number; event_type: string; detail: string; created_at: string }>
}

export interface AssessmentRun {
  id: string
  project_id: string
  project_name?: string
  mode: string
  summary: string
  status: string
  targets_count: number
  findings_count: number
  started_at: string
  finished_at?: string | null
}

export interface Asset {
  id: string
  project_id: string
  asset_type: 'ip' | 'domain' | 'subdomain' | 'service' | 'cloud_resource' | 'web_app'
  value: string
  ip_address: string
  domain: string
  port?: number | null
  protocol: string
  service_name: string
  service_version: string
  url: string
  verification_status: 'verified' | 'unverified' | 'excluded'
  discovery_source: string
  metadata: Record<string, unknown>
  created_at: string
}

export interface Finding {
  id: string
  project_id: string
  asset: string
  ip_address: string
  domain: string
  port?: number | null
  service: string
  title: string
  description: string
  technical_impact?: string
  severity: Severity
  confidence: string
  cve: string
  cwe: string
  owasp_category?: string
  cvss?: number | null
  evidence: string
  raw_output?: string
  affected_endpoint: string
  detection_tool: string
  tool_version?: string
  detection_timestamp: string
  assessment_method: string
  recommended_fix: string
  references: string[]
  verification_status: FindingStatus
  assigned_to: string
  notes: string
  assessment_run_id: string
  created_at: string
}

export interface ScanTask {
  id: string
  project_id: string
  mode: string
  phase: string
  target: string
  tool: string
  operation: string
  status: TaskStatus
  progress: number | null
  progress_indeterminate: number
  current_rate: number
  ports_discovered: number
  urls_discovered: number
  findings_discovered: number
  executed_command: string
  working_directory: string
  tool_version: string
  exit_code?: number | null
  stdout_tail: string
  stderr_tail: string
  error_message: string
  created_at: string
  started_at?: string | null
  finished_at?: string | null
}

export interface OverviewData {
  kpis: {
    total_projects: number
    total_scans: number
    running_jobs: number
    completed_jobs: number
    failed_jobs: number
    total_assets: number
    ips_assessed: number
    domains_discovered: number
    open_ports: number
    web_servers: number
    total_findings: number
    critical_findings: number
    high_findings: number
    medium_findings: number
    low_findings: number
    informational_findings: number
    active_tasks_count: number
  }
  charts: {
    findings_by_severity: Array<{ name: string; value: number; key: string }>
    assets_by_type: Array<{ name: string; value: number }>
    open_ports_by_service: Array<{ name: string; value: number }>
    assessment_history: Array<{ date: string; findings: number; targets: number; mode: string; project: string }>
  }
  active_tasks: ScanTask[]
  recent_assessments: AssessmentRun[]
  recent_findings: Array<{ id: string; project_id: string; title: string; severity: string; asset: string; detection_tool: string; created_at: string }>
  recent_activity?: Array<{ id: number; project_id: string; event_type: string; actor: string; detail: string; created_at: string }>
  tool_health?: { installed: number; total: number; wordlists_count: number }
  docker_health?: { available: boolean; containers_running: number; containers_total: number; resources: Record<string, number> }
  latest_updates?: { installed_version: string; repo: string; backups_count: number }
  global_paused: boolean
  emergency_stopped: boolean
}

export interface EvidenceData {
  artifacts: Array<{
    id: string
    project_id: string
    task_id: string
    artifact_type: string
    tool: string
    tool_version: string
    target: string
    executed_command: string
    summary: string
    created_at: string
  }>
  command_executions: Array<{
    id: string
    project_id: string
    mode: string
    target: string
    tool: string
    tool_version: string
    executed_command: string
    exit_code: number | null
    status: string
    stdout_tail: string
    stderr_tail: string
    created_at: string
    finished_at: string | null
  }>
  screenshots: Array<{
    id: string
    project_id: string
    title: string
    asset: string
    screenshot_path: string
    detection_tool: string
    created_at: string
  }>
}

export interface ToolStatus {
  name: string
  display_name: string
  mandatory: boolean
  installed: boolean
  executable_path: string | null
  version: string | null
  latest_known_version: string
  pinned_verified_version?: string
  install_method?: string
  dependency_status?: string
  health_status?: string
  docker_available?: boolean
  docker_image_service?: string | null
  kali_wsl_available?: boolean | null
  update_available: boolean
  compatible: boolean
  compatibility_note: string
  description: string
  install_instructions: Record<string, string>
}

export interface ToolsSummary {
  platform: string
  tools: ToolStatus[]
  wordlist: { path: string | null; source: string | null; exists: string }
  wordlists_count?: number
  wordlists?: Array<{ name: string; source: string; path: string; size_bytes: number }>
  builtin_modules: Array<{ name: string; status: string; description: string }>
}

export interface ChecklistItem {
  id: string
  tool: string
  name: string
  purpose: string
  available: boolean
  installed_version: string
  latest_known_version: string
  expected_impact: string
  execution_mode: string
  default_enabled: boolean
  requires_separate_approval: boolean
}

export interface ScanProfile {
  id: string
  name: string
  description: string
  profile_type: string
  config: Record<string, unknown>
}

export interface DockerContainerInfo {
  id: string
  name: string
  service: string
  status: string
  health: string
  image: string
}

export interface DockerStatus {
  docker_available: boolean
  docker_mode: boolean
  containers: DockerContainerInfo[]
  resources: { cpu_percent: number; memory_percent: number; memory_used_gb: number; memory_total_gb: number }
  error: string | null
}

export interface AIConfigPublic {
  master_ai_disabled: boolean
  provider: 'none' | 'openrouter' | 'ollama' | 'builtin_qwen'
  openrouter_has_key: boolean
  openrouter_key_masked: string | null
  openrouter_model: string
  openrouter_custom_model: string
  openrouter_disclosure_accepted: boolean
  openrouter_disclosure_text: string
  ollama_url: string
  ollama_model: string
  builtin_qwen_model: string
  builtin_qwen_endpoint: string
  builtin_qwen_meta?: { model_id: string; quantization: string; estimated_ram_gb: number; gguf_sources: string[]; note: string }
}

export interface GlobalSettings {
  global_rate_limit_rps: number
  max_concurrent_tasks: number
  max_ram_percent_threshold: number
  request_timeout_sec: number
  max_retries: number
  default_scan_profile: 'conservative' | 'balanced' | 'lightweight'
  custom_wordlist_path: string
  burp_proxy_url: string
  tool_paths: Record<string, string>
  report_organization: string
  github_repo: string
}
