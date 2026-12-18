# Security Policy (`v2.1.0`)

## Authorized Use & Guardrails

FlawHawk is strictly intended for authorized security assessments on owned assets or targets with explicit written permission.

1. **Localhost Binding**: Frontend (`127.0.0.1:3000`) and backend (`127.0.0.1:8742`) bind to loopback by default.
2. **Scope Enforcement**: Every scan validates IP/CIDR/domain allowlists, overriding exclusions, permitted categories, and UTC testing windows before running.
3. **Least-Privilege Docker Workers**: Only `worker-network` receives `NET_RAW` and `NET_ADMIN` capabilities; no container runs in unrestricted `privileged` mode.
4. **Excluded High-Risk Actions**: Automated password guessing (`Hydra`, `Medusa`, XML-RPC credential spraying), raw multi-wordlist POST Intruder/attack-payload spraying (`loxs`), destructive SQLMap/Ghauri flags (`--dump`, `--os-shell`, `--sql-shell`), DoS tests, and unsolicited AD or subdomain enumeration are blocked or never implemented.
5. **Credential & Secret Hygiene**: OpenRouter keys, WPScan API keys, and Burp REST keys are stored in the OS credential vault (`SecretVault`: Windows DPAPI or POSIX `0o600`), masked in the UI, scrubbed from AI prompts/logs/reports, and never committed to Git.
6. **Local AI Only Privacy Mode**: Enabled by default (`local_ai_only=True`) to block external cloud LLM calls unless explicitly turned off by the operator.

## Reporting Vulnerabilities

Report any security defects privately via GitHub Security Advisories on `VictorAzariah/FlawHawk`.
