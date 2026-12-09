# Security Policy

## Scope & Authorized Use

AegisScope is designed exclusively for authorized security posture assessments of systems owned by the operator or covered by explicit written authorization.

### Built-in Safety Guardrails

1. **Localhost Management Binding**: The FastAPI dashboard binds strictly to `127.0.0.1` by default.
2. **Pre-Execution Scope Enforcement**: Every active check validates target IPs, CIDRs, domains, exclusion lists, assessment categories, and testing windows before execution.
3. **Unverified Discovery Staging**: Passive discovery results in Enterprise Intelligence and Subdomain modules are staged as `unverified` and cannot be actively scanned until reviewed and explicitly promoted to scope.
4. **Conservative Rate Defaults**: Active scans enforce global and per-host token-bucket limits (`HostRateGovernor`) and bounded task concurrency.
5. **Excluded Offensive Capabilities**: Automated credential brute-forcing (`Hydra`, `Medusa`, XML-RPC password attacks), exploitation, fuzzing, 403 bypasses, denial-of-service checks, and third-party cloud bucket brute-forcing are disabled and excluded.
6. **Secret Protection**: Optional OpenRouter API keys are encrypted via Windows DPAPI (`CryptProtectData`) on Windows or `0o600` restricted vaults on POSIX, never stored in browser `localStorage`, and automatically redacted from logs and generated reports.

## Reporting a Vulnerability in AegisScope

If you discover a security vulnerability inside AegisScope itself (e.g., command injection, scope bypass, path traversal, or secret leakage), please report it privately via GitHub Security Advisories or directly to the repository owner before public disclosure.
