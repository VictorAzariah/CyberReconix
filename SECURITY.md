# Security Policy

## Authorized Use & Guardrails

CyberReconix is strictly intended for authorized security assessments on owned assets or targets with explicit written permission.

1. **Localhost Binding**: Frontend and backend services bind to `127.0.0.1` by default (`127.0.0.1:3000` and `127.0.0.1:8742`).
2. **Scope Enforcement**: Every active scan checks target IP/CIDR/domain allowlists, overriding exclusions, permitted categories, and UTC testing windows before execution.
3. **Least-Privilege Docker Workers**: Only `worker-network` receives `NET_RAW` and `NET_ADMIN` capabilities; no containers run in unrestricted `privileged` mode.
4. **Excluded High-Risk Modules**: Automated password brute-forcing (`Hydra`, `Medusa`, XML-RPC password attacks), SQL injection exploit automation (`SQLMap`), lateral movement (`NetExec`), 403 bypasses, denial-of-service tests, and LFI/exploit payload wordlists are excluded by design.
5. **Credential & Secret Hygiene**: Optional OpenRouter API keys are encrypted in the OS credential vault (Windows DPAPI or `0o600` POSIX permissions), never stored in browser `localStorage`, and automatically redacted from logs, console output, and exported reports.

## Reporting Vulnerabilities

Please report any security issues in CyberReconix privately via GitHub Security Advisories on `VictorAzariah/CyberReconix`.
