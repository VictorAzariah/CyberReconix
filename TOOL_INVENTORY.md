# Tool Inventory & Integration Policy (`v2.1.0` — 44 Registered Tools)

Every tool registered in `backend/app/adapters/tool_registry.py` exposes live CLI help (`? Help` modal & `Tool Help & Docs`), version probing, availability badges (Local / Docker / Kali WSL), category filtering, enable/disable toggles, execution telemetry, and last error status.

## Bundled Internal Engines (Included in Repo, Docker & `pip` Wheel)

| Module | Version | License | Purpose |
| --- | --- | --- | --- |
| PathPlunderer | 4.3 | Apache-2.0 | Safe rate-limited directory discovery (`common.txt`), subdomain, vhost & XML-RPC posture modules (`74` PathPlunderer wordlists + `2` Kiterunner `.kite` routes) |
| EndpointGalaxy | 4.3.0 | MIT | Passive & approval-gated Red Team subdomain/endpoint discovery & `reporting.py` |
| FlawHawk Network Probes | 2.1.0 | MIT | Non-destructive **30+ protocol** posture engine across Windows/AD, Linux, Databases, Messaging, and Container/VPN services (always flags open TCP Telnet) |
| FlawHawk ApiAssessor & JS/TS Analyzer | 2.1.0 | MIT | OpenAPI/Postman/WSDL analysis, dual-token BOLA/BFLA, JWT security checks, JS/TS route extraction, entropy secret validation, source maps |
| FlawHawk VersionIntelService | 2.1.0 | MIT | CPE/banner CVE intelligence with NVD API/offline seed cache & distro backport awareness |
| FlawHawk Severity & Report Engine | 2.1.0 | MIT | Deterministic CVSS/evidence/confidence severity & 20-field HTML/DOCX/PDF generator |

## Integrated Security Tools (Docker Workers, Python Venv & Kali WSL)

| Category | Tools | Execution Location |
| --- | --- | --- |
| **Network & AD / TLS** | `nmap`, `sslscan`, `ssh-audit`, `smbclient`, `rpcclient`, `ldapsearch`, `snmpwalk`, `showmount`, `rpcinfo`, `testssl.sh`, `netexec`, `enum4linux-ng`, `bloodhound_python`, `bloodhound` | `worker-network` + Kali WSL |
| **Web, API & SQLi** | `nuclei`, `katana`, `httpx`, `wapiti`, `offat`, `kiterunner` (`routes.kite`), `arjun`, `schemathesis`, `pynt` (isolated venv), `gobuster`, `feroxbuster`, `whatweb`, `nikto`, `sqlmap` (non-destructive), `ghauri` (fallback), `wpscan` (vaulted key), `zaproxy` | `worker-web` + Windows `.venv` + Kali WSL |
| **DNS & Recon** | `subfinder`, `dnsx`, `amass` | `worker-web` + Kali WSL |
| **Cloud & Containers** | `trivy` (`v0.77.0`), `cloud_enum`, `lazys3`, `gcloud` (opt-in report sync) | `worker-cloud` + native |
| **External Optional Proxy / REST** | **Burp Suite** (Community & Professional edition detection) | Host loopback (`127.0.0.1:8080` proxy / `127.0.0.1:1337` Pro REST) |
| **Approval-Gated Credential Diagnostics** | `hydra`, `medusa` | Automated brute-force disabled; explicit diagnostics & help only |
