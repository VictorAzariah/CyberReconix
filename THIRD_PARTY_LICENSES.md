# Third-Party Licenses and Attribution (`v2.0.0`)

CyberReconix is original software licensed under the [MIT License](LICENSE).

## Bundled Internal Modules

1. **PathPlunderer v4.3** (`backend/vendor/pathplunderer/`)
   - Author: Victor Azariah (`https://github.com/VictorAzariah/PathPlunderer`)
   - License: **Apache License 2.0** (full text preserved in `backend/vendor/pathplunderer/LICENSE`)
   - Integration: Full updated module tree including `modes/fuzz.py`, `modes/xmlrpc.py`, and **74** wordlists under `wordlists/pathplunderer/` (`common.txt`, API specs, subdomain lists). CyberReconix executes strictly rate-limited directory/subdomain/vhost discovery and approval-gated XML-RPC posture verification by default.

2. **EndpointGalaxy v4.3.0** (`backend/vendor/endpointgalaxy/`)
   - Author: Victor Azariah & EndpointGalaxy Contributors (`https://github.com/VictorAzariah/EndpointGalaxy`)
   - License: **MIT License** (full text preserved in `backend/vendor/endpointgalaxy/LICENSE`)
   - Integration: Bundled in-process for passive and approval-gated Red Team reconnaissance including `reporting.py`.

## Architectural References (No Source Copied)

- **reNgine** (`https://github.com/yogeshojha/rengine`) — GPL-3.0. Conceptual reference for modular Docker scanning pipelines; no source copied.

## Optional External Tool Integrations (Detected on Host / Docker / WSL)

| Tool | Upstream License | Notes |
| --- | --- | --- |
| Nmap | Nmap Public Source License (NPSL) | Executed in `worker-network` (`CAP_NET_RAW`/`NET_ADMIN`) or native host |
| Nuclei / Katana / httpx / Subfinder / dnsx | MIT | Checksum-verified official ProjectDiscovery binaries |
| Trivy | Apache-2.0 | Pinned `v0.77.0` checksum-verified in `worker-cloud` |
| Gobuster / Feroxbuster | Apache-2.0 / MIT | Fallback web directory discovery engines |
| SQLMap / Ghauri | GPL-2.0 / GPL-3.0 | Non-destructive `--level=1 --risk=1` verification only |
| Kiterunner / Arjun | Apache-2.0 / MIT | Rate-limited API route & parameter discovery |
| BloodHound / `bloodhound-python` | GPL-3.0 / MIT | Optional authorization-gated AD collector & JSON analyzer |
| OWASP OFFAT / Wapiti / ZAP | MIT / GPL-2.0 / Apache-2.0 | Web & API assessment adapters |
| WPScan | GPL-3.0 / WPScan License | Passive CMS check w/ SecretVault-protected API token |
