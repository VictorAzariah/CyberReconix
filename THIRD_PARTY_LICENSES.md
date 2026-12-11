# Third-Party Licenses and Attribution

CyberReconix is original software licensed under the [MIT License](LICENSE).

## Bundled Internal Modules

1. **PathPlunderer v4.3** (`backend/vendor/pathplunderer/`)
   - Author: Victor Azariah (`https://github.com/VictorAzariah/PathPlunderer`)
   - License: **Apache License 2.0** (full text preserved in `backend/vendor/pathplunderer/LICENSE`)
   - Modifications (per Apache-2.0 Section 4b, documented in `NOTICE_MODIFICATIONS.txt`): Credential brute-force (`xmlrpc.py`) and parameter fuzzing (`fuzz.py`) removed; CyberReconix executes directory/subdomain/vhost discovery under strict rate limits with 403 bypass and secret scraping disabled.
   - Wordlists (`wordlists/pathplunderer/`): Includes 68 discovery wordlists (including `common.txt`). Exploit/traversal/LFI payload files (`LFI-*`, `Windows-LFI-Payloads_by-adeadfed.txt`, `fuzz-Bo0oM.txt`) are excluded by safety policy.

2. **EndpointGalaxy v4.2.0** (`backend/vendor/endpointgalaxy/`)
   - Author: Victor Azariah & EndpointGalaxy Contributors (`https://github.com/VictorAzariah/EndpointGalaxy`)
   - License: **MIT License** (full text preserved in `backend/vendor/endpointgalaxy/LICENSE`)
   - Integration: Bundled in-process for passive and approval-gated Red Team reconnaissance.

## Architectural References (No Source Copied)

- **reNgine** (`https://github.com/yogeshojha/rengine`) — GPL-3.0. Reviewed as a high-level architectural reference for modular Docker scanning workflows; **no source code was copied** into CyberReconix.
- **ARTEX** — Reviewed strictly as a conceptual reference for Red Team workflow orchestration; **no source code was copied** into CyberReconix.

## Optional External Tool Integrations (Not Copied Into Repository)

| Tool | Upstream License | Notes |
| --- | --- | --- |
| Nmap | Nmap Public Source License (NPSL) | Executed via CLI inside `worker-network` or native host |
| Nuclei | MIT | Executed via CLI restricted to safe non-intrusive tags |
| Trivy | Apache-2.0 | Pinned `v0.58.1` official release installed in `worker-cloud` |
| Gobuster | Apache-2.0 | Optional directory fallback |
| Feroxbuster | MIT | Optional directory fallback |
| httpx | MIT | Optional external CLI; Python `httpx` built in |
| OWASP ZAP | Apache-2.0 | Optional baseline/passive web scanner |
| WPScan | GPL-3.0 / WPScan License | Optional external CLI; CyberReconix provides built-in passive CMS hygiene checks |
