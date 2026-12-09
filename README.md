# AegisScope

**See Your Attack Surface. Understand Your Risk.**

AegisScope is a cross-platform, locally hosted **Automated Attack Surface Discovery & Security Assessment Platform** designed for authorized security assessments, defensive posture reviews, and continuous infrastructure auditing.

> [!IMPORTANT]
> AegisScope is built strictly for **authorized security assessments** of assets you own or have explicit written permission to evaluate. Automated password brute-forcing (Hydra/Medusa), exploitation, denial-of-service, and 403-bypass/fuzzing attacks are intentionally excluded.

## Core Capabilities

- **Deterministic Scope & Safety Engine**: Enforces per-project authorized IP/CIDR/domain allowlists, exclusions, permitted scan categories, optional UTC testing windows, global/per-host rate limits, concurrency limits, global pause, per-task cancellation, and an immediate **Emergency Stop** that terminates running process trees.
- **Three Primary Assessment Entry Modes**:
  - **Mode 1 — IP Address List**: Validates IPv4/IPv6 inputs, deduplicates targets, flags out-of-scope entries, and executes conservative Nmap TCP/UDP/service enumeration (`-sV -sC` excluding `brute/exploit/dos/intrusive`), protocol-aware web detection on all open ports, TLS/header checks, safe Nuclei templates, and rate-limited directory discovery.
  - **Mode 2 — Existing Port Enumeration Results**: Accepts `IP|port1,port2` or TXT/CSV lists, runs targeted service identification, web endpoint discovery on all supplied ports, TLS assessment, safe Nuclei checks, and directory discovery without repeating full port scans.
  - **Mode 3 — Web Application Assessment**: Normalizes domains/URLs and performs DNS/TLS/certificate inspection, security headers & CORS auditing, cookie flag verification, `robots.txt`/`sitemap.xml`/`security.txt` checks, XML-RPC configuration inspection, and rate-limited directory discovery (PathPlunderer safe `-m dir` / Gobuster / Feroxbuster / built-in fallback).
- **Advanced Modules**:
  - **Subdomain & DNS Intelligence**: Passive Certificate Transparency (`crt.sh`), DNS records (`A/AAAA/CNAME/MX/NS/TXT`), wildcard DNS detection, dangling CNAME flagging, and optional passive `EndpointGalaxy` enrichment.
  - **Cloud & Container Security**: AWS/Azure/GCP CNAME correlation, strictly metadata-only checks on explicitly scoped storage URLs, and **Trivy** integration for local repositories, container images, and IaC configurations.
  - **Enterprise Attack Surface Intelligence**: Passive organization-wide asset discovery, `Domain -> Subdomain -> IP / Cloud -> Service -> Web App -> Finding` relationship graph, and an **Unverified Asset Review Queue** blocking active probing until assets are approved into scope.
  - **Authentication Configuration Posture**: Non-intrusive XML-RPC exposure checks, cleartext HTTP Basic auth alerts, login transport checks, and session cookie hardening.
- **AI-Independent Operation (Optional AI Assist)**: All core discovery, scanning, deduplication, and reporting run locally without AI. Optional **Ollama** (local) and **OpenRouter** (OS-vaulted credentials + explicit transmission disclosure) integrations provide read-only explanations and remediation summaries.
- **Professional Reporting**: Export project reports in **HTML**, **DOCX**, and **PDF** formats with automatic secret/credential redaction.

## Quick Start

### Prerequisites
- Python 3.11+
- Node.js 20+ (only needed if rebuilding frontend assets; compiled bundle is served automatically if `frontend/dist` exists)
- Optional external tools (detected automatically via **Tool Manager**): `nmap`, `nuclei`, `trivy`, `PathPlunderer`, `gobuster`, `feroxbuster`, `EndpointGalaxy`

### Installation & Launch

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install backend dependencies
pip install -r requirements.txt

# 3. Build frontend (if modifying UI)
cd frontend
npm.cmd install
npm.cmd run build
cd ..

# 4. Launch AegisScope locally (strictly bound to 127.0.0.1:8742)
python aegisscope.py --open-browser
```

Open `http://127.0.0.1:8742` in your browser.

## Documentation

- [Installation Guide](docs/INSTALLATION.md)
- [Usage Guide](docs/USAGE.md)
- [Architecture Overview](docs/ARCHITECTURE.md)
- [Security Policy](SECURITY.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- [Contributing](CONTRIBUTING.md)

## Interface Preview

![AegisScope Tool Manager Dashboard](docs/screenshots/tool-manager.png)

## License

Original AegisScope source code is licensed under the [MIT License](LICENSE).
