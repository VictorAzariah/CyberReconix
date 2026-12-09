# Usage Guide

## 1. Create a Project and Configure Scope

Open **Projects & Scope** in the sidebar and create a project. Define:
- **Authorized IPs & CIDRs** (e.g., `127.0.0.1`, `192.0.2.0/24`)
- **Authorized Domains** (e.g., `app.example.local`, `*.lab.local`)
- **Excluded IPs & Domains** (always take precedence over inclusions)
- **Permitted Categories**, **UTC Testing Window**, and **Rate Limits**

## 2. Choose an Assessment Mode (New Scan)

- **Mode 1 (IP Address List)**: Paste or upload `.txt` IP targets. Click **Validate Targets** to inspect IPv4/IPv6 counts, duplicates, invalid syntax, and out-of-scope rejections. Download validation JSON if needed before launching.
- **Mode 2 (Existing Port Results)**: Provide `IP|port1,port2` or CSV lines from prior manual Nmap runs to run targeted service ID, web detection across all ports, TLS checks, and directory discovery.
- **Mode 3 (Web Application Assessment)**: Enter domains or HTTP/HTTPS URLs to audit TLS certificates, security headers, CORS, cookie attributes, `robots.txt`/`sitemap.xml`/`security.txt`, and directory discovery.
- **Subdomain & DNS Intelligence**: Queries passive Certificate Transparency (`crt.sh`) and DNS records, checks wildcard DNS, and flags potentially dangling CNAME records.
- **Cloud & Trivy**: Correlates cloud CNAME pointers (AWS/Azure/GCP), runs read-only HEAD metadata checks on explicitly scoped cloud storage URLs, and runs **Trivy** on local paths/IaC/images.
- **Enterprise Intelligence**: Passively maps domains/subdomains/IPs/cloud pointers into an interactive relationship graph and stages unapproved assets in the **Unverified Discovery Review Queue**.

## 3. Monitor & Control Live Scans

Use **Live Scanner** to view real-time task telemetry, stdout/stderr logs, pause/resume individual tasks, cancel jobs, or trigger **Emergency Stop All** to terminate active process trees immediately.

## 4. Triage Findings & Download Reports

- Filter findings in **Vulnerabilities** by severity, project, IP, domain, port, service, tool, CVE, CWE, confidence, or status (`open`, `confirmed`, `false_positive`, `accepted_risk`, `remediated`).
- Export full project reports in **HTML**, **DOCX**, or **PDF** directly from **Projects & Scope**.
