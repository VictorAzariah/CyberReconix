# Tool Inventory & Integration Policy (v1.1.0 — 36 Registered Tools)

Every tool registered in `backend/app/adapters/tool_registry.py` exposes live CLI help (`? Help` modal & `Tool Help & Docs`), version probing, availability badges (Local / Docker / Kali WSL), category filtering, enable/disable toggles, execution telemetry, and last error status.

## Bundled Internal Modules (Included in Repo, Docker & `pip` Wheel)

| Module | Version | License | Purpose |
| --- | --- | --- | --- |
| PathPlunderer | 4.3 | Apache-2.0 | Safe rate-limited directory discovery (`common.txt`), subdomain & vhost enumeration |
| EndpointGalaxy | 4.2.0 | MIT | Passive & approval-gated Red Team subdomain and endpoint discovery |
| CyberReconix Network Probes | 1.1.0 | MIT | Non-destructive 20-protocol posture engine (SSH, FTP, LDAP/LDAPS, SMB2, SNMP explicit, RDP NLA, Telnet, VNC, MySQL, PostgreSQL, MSSQL, Redis, Memcached, MongoDB, SMTP, IMAP/POP3, MQTT, AMQP, SIP, Docker/K8s/WinRM/ES HTTP APIs) on standard and non-standard ports |
| CyberReconix Web & All-Port Detector | 1.1.0 | MIT | All open TCP port HTTP/HTTPS detector, headers, CORS, cookies, redirects, TLS cert/cipher checks, WordPress/Drupal hygiene, and scope-locked crawler fallback |
| CyberReconix Severity Engine | 1.1.0 | MIT | Deterministic CVSS / exposure / evidence / confidence severity & OWASP Top 10 mapping |

## Integrated Security Tools (Docker Workers, Python Venv & Kali WSL)

| Category | Tools & Verified Versions | Execution Location |
| --- | --- | --- |
| **Network & AD / TLS** | `nmap` (`7.95` / `7.991`), `sslscan` (`2.1.5`), `ssh-audit` (`3.9.0` / `3.3.0`), `smbclient` / `rpcclient` (`4.25.2`), `ldapsearch` (`2.6.14`), `snmpwalk` (`5.9.5.2`), `showmount` (`3.2.1`), `rpcinfo`, `testssl.sh` (`3.2.4`), `netexec` (`1.5.1`), `enum4linux-ng` (`1.3.10`) | `worker-network` (`nmap`, `sslscan`, `ssh-audit`, `smbclient`, `rpcclient`, `ldapsearch`, `snmpwalk`, `showmount`, `rpcinfo`) + Kali WSL |
| **Web, API & Crawling** | `nuclei` (`3.11.1`), `katana` (`1.9.0` / `1.8.0`), `httpx` (`1.13.1` / `httpx-toolkit 1.9.0`), `wapiti` (`3.3.6` / `3.2.10`), `offat` (`0.19.4`), `gobuster` (`3.8.2`), `feroxbuster` (`2.14.0`), `whatweb` (`0.6.4`), `nikto` (`2.6.1`), `sqlmap` (`1.10.11`, diagnostic/non-destructive), `wpscan` (optional), `zaproxy` (optional) | `worker-web` (`nuclei`, `katana`, `httpx`, `wapiti`, `offat`, `subfinder`, `dnsx`, `gobuster`) + Windows `.venv` (`offat`, `wapiti`, `ssh-audit`) + Kali WSL |
| **DNS & Recon** | `subfinder` (`2.17.0`), `dnsx` (`1.3.1`), `amass` (optional) | `worker-web` + Kali WSL |
| **Cloud & Containers** | `trivy` (`0.77.0` SHA-256 verified), `cloud_enum` (optional), `lazys3` (optional) | `worker-cloud` (`trivy`) + native |
| **External Optional Proxy / REST** | **Burp Suite** (`2026.11.3` auto-detected on Windows) | Host loopback (`127.0.0.1:8080` proxy / `127.0.0.1:1337` Pro REST `v0.1`) |
| **Approval-Gated Credential Diagnostics** | `hydra` (`9.7`), `medusa` (`2.3`) | **Execution disabled** automatically; help/version inspection & operator-gated diagnostics only |

## Wordlists Policy

69 eligible discovery files from PathPlunderer are bundled in `wordlists/pathplunderer/` (including `common.txt`, `small.txt`, `big.txt`, `api-endpoints.txt`, `swagger.txt`, `vhosts.txt`, `subdomains-top1million-*.txt`, `directory-list-2.3-*.txt`, and `raft-*`). Exploit/LFI traversal payload files remain intentionally excluded.

## Safety & Approval Guardrails

Automated credential guessing (`Hydra`, `Medusa`, password spraying, XML-RPC brute-force), SQLMap state-modifying/exploit tests, Wapiti intrusive/forbidden modules (`exec`, `shellshock`, `buster`, `brute_login_form`), Nuclei DoS/fuzz/exploit/brute tags, and unsolicited off-scope crawling or cloud bucket brute-forcing are disabled or require explicit operator approval.
