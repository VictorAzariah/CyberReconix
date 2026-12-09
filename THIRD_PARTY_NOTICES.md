# Third-Party Notices and Attribution

AegisScope is original software licensed under the MIT License (`LICENSE`).
Where AegisScope integrates with or references external open-source security tools via command-line adapters or architectural patterns, their respective upstream licenses and attributions are preserved below.

## Referenced & Optional External Tool Integrations

1. **Nmap** — Network Mapper (`https://nmap.org/`)
   - License: Nmap Public Source License (NPSL)
   - Integration: Optional external CLI adapter (`nmap_adapter.py`) executing user-approved conservative port and service inventory scans.

2. **Nuclei** — ProjectDiscovery (`https://github.com/projectdiscovery/nuclei`)
   - License: MIT License
   - Integration: Optional external CLI adapter (`nuclei_adapter.py`) restricted strictly to safe configuration/exposure/TLS/technology detection templates.

3. **PathPlunderer** (`https://github.com/VictorAzariah/PathPlunderer`)
   - License: Apache License 2.0
   - Integration: Optional external CLI adapter (`path_discovery.py`) restricted exclusively to safe, rate-limited `-m dir` mode (`--no-recurse`, `--no-crawl`) with offensive modes (403 bypass, fuzzing, secrets extraction, XML-RPC brute-force) explicitly disabled.

4. **EndpointGalaxy** (`https://github.com/VictorAzariah/EndpointGalaxy`)
   - License: MIT License
   - Integration: Architectural reference for passive attack surface discovery pipelines and optional passive-only CLI adapter (`endpoint_galaxy.py`).

5. **Gobuster** (`https://github.com/OJ/gobuster`)
   - License: Apache License 2.0
   - Integration: Optional fallback directory discovery adapter (`path_discovery.py`).

6. **Feroxbuster** (`https://github.com/epi052/feroxbuster`)
   - License: MIT License
   - Integration: Optional fallback directory discovery adapter (`path_discovery.py`).

7. **Trivy** — Aqua Security (`https://github.com/aquasecurity/trivy`)
   - License: Apache License 2.0
   - Integration: Optional container image, filesystem, and Infrastructure-as-Code vulnerability/misconfiguration scanner adapter (`trivy_adapter.py`).

## Python & Frontend Open-Source Dependencies

- Backend dependencies (FastAPI, Uvicorn, Pydantic, HTTPX, dnspython, python-docx, ReportLab, psutil, pytest) are declared in `requirements.txt`.
- Frontend dependencies (React, TypeScript, Tailwind CSS, Lucide React, Recharts, Vite) are declared in `frontend/package.json`.
