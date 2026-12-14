# AI Privacy & Optional Local Inference (`v2.0.0`)

CyberReconix treats AI strictly as an **optional, read-only analytical assistant**. All scanning, port/web detection, CVE version matching, and rule-based severity calculations run deterministically without AI.

## Privacy Guardrails

1. **Local AI Only Privacy Mode (`local_ai_only = True` by default)**:
   - Blocks `openrouter` inference (`analyze` & `test/openrouter` return HTTP `400`).
   - Blocks non-local Ollama URLs outside loopback/container-internal hostnames (`127.0.0.1`, `localhost`, `::1`, `host.docker.internal`, `ollama`).
   - Never falls back silently from local Ollama to external cloud APIs.
   - Surface state live in the sidebar status indicator (`Local AI Only` / `AI Disabled (Safe)` / `External AI Active`).
2. **Credential Scrubbing Before Prompts**:
   - `AIService` redacts all `SecretVault` values (`openrouter_api_key`, `wpscan_api_key`, `burp_rest_api_key`) and bearer/password patterns before assembling any prompt.
3. **Read-Only Non-Executive Boundary**:
   - AI outputs never override deterministic CVSS/confidence severity, never modify project scope, and never invoke shell tools or active scans.
4. **Master Disable Switch**:
   - Setting `master_ai_disabled = True` disables every AI endpoint cleanly for air-gapped or low-memory environments.

## Supported Engines

- **Ollama (Local HTTP / Binary Detection)**: Connects to local Ollama (`http://127.0.0.1:11434`), auto-discovers installed models (`/api/tags`), and optimizes Qwen3.5 response speed on CPU/iGPU hosts (`think: False`).
- **Built-in Lightweight Qwen 3.5 2B (`qwen3.5:2b`)**: Q4_K_M quantized (~1.3 GB RAM) one-click pull/verify profile for 16 GB RAM hosts.
- **OpenRouter (Cloud Opt-In)**: Disabled when `local_ai_only = True`; requires explicit disclosure acknowledgment and OS-vaulted key when unlocked.

## Analysis Modes

- `chat`, `explain_finding`, `owasp_cwe_map`, `remediation_plan`, `correlate_project`, `dedup_review`, `executive_summary`, `summarize_nmap`, `explain_error`, plus **v2.0 modes**:
  - `analyze_http`: Inspects HTTP request/response excerpts for security header & session hygiene.
  - `analyze_js`: Reviews JS/TS code & discovered API routes for client-side logic exposures.
  - `suggest_next_steps`: Proposes safe manual validation next steps.
  - `false_positive_check`: Evaluates evidence strength and backport/version caveats.
