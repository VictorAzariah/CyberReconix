# Tool Inventory & Integration Policy

## Bundled Internal Modules (Included in Repo & Docker)

| Module | Version | License | Purpose |
| --- | --- | --- | --- |
| PathPlunderer | 4.3 | Apache-2.0 | Safe rate-limited directory discovery (`common.txt`), subdomain & vhost enumeration |
| EndpointGalaxy | 4.2.0 | MIT | Passive & approval-gated Red Team subdomain and endpoint discovery |
| CyberReconix Network Assessor | 1.0 | MIT | Non-destructive SSH, SMB, LDAP, FTP, SNMP (explicit string), NFS, DNS, HTTP/TLS posture checks |
| CyberReconix Web Assessor | 1.0 | MIT | HTTP headers, CORS, cookies, redirects, TLS ciphers/certs, WordPress/Drupal passive hygiene |
| CyberReconix Severity Engine | 1.0 | MIT | Deterministic CVSS / exposure / evidence / confidence severity & OWASP Top 10 mapping |

## Optional External Tools

| Tool | Pinned Baseline | Execution Location | Notes |
| --- | --- | --- | --- |
| Nmap | 7.95 | `worker-network` / Native | Profile A & Profile B; reviewed non-destructive NSE allowlist |
| Trivy | 0.58.1 | `worker-cloud` / Native | Local repo, container image, and IaC CVE/misconfiguration scanner |
| Nuclei | 3.3.7 | `worker-web` / Native | Strictly allowlisted `misconfig,exposure,ssl,tls,tech` templates |
| Gobuster / Feroxbuster | 3.6.0 / 2.11.0 | `worker-web` / Native | Directory discovery fallbacks |
| httpx / OWASP ZAP / WPScan | 1.6.9 / 2.15.0 / 3.8.27 | Optional CLI | Passive/baseline web reconnaissance |

## Wordlists Policy

68 eligible discovery wordlists from PathPlunderer are bundled in `wordlists/pathplunderer/` (including `common.txt`, `small.txt`, `big.txt`, `api-endpoints.txt`, `swagger.txt`, `vhosts.txt`, `subdomains-top1million-*.txt`, `directory-list-2.3-*.txt`, and `raft-*`). Exploit/LFI traversal payload files (`LFI-Jhaddix.txt`, `LFI-etc-files-of-all-linux-packages.txt`, `LFI-gracefulsecurity-linux.txt`, `Windows-LFI-Payloads_by-adeadfed.txt`, `fuzz-Bo0oM.txt`) are intentionally excluded.

## Excluded Offensive Tools

`Hydra`, `Medusa`, `SQLMap`, `NetExec` attack modules, `PathPlunderer` `xmlrpc` brute-force / `fuzz` / `bypass-403` / `secrets` modes, and blind third-party cloud bucket brute-forcing (`LazyS3` / `CloudEnum` permutation attacks) are excluded by CyberReconix's security safety policy.
