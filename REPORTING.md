# Reporting, Evidence & Historical Diff Guide (`v2.0.0`)

## Module-Scoped & Run-Scoped Reports

Export reports from **Reports**, **Web Assessment**, **API Assessment**, or directly via API:
```text
GET /api/projects/{project_id}/reports/{html|docx|pdf}?module={combined|web|api|network|cloud|redteam}&run_id={optional}
```

## 20 Per-Finding Technical Fields

Every finding exported across HTML, DOCX, and PDF presents structured VAPT metadata:
1. Vulnerability Title (`title`)
2. Severity (`severity`)
3. Confidence Level (`confidence`)
4. Exploit Likelihood (`likelihood`)
5. Affected Asset (`asset`)
6. Port & Protocol (`port` / `service`)
7. URL / Endpoint (`affected_endpoint`)
8. CVE Identifier (`cve`)
9. CWE Identifier (`cwe`)
10. CVSS Score (`cvss`)
11. OWASP Top 10 / API Top 10 Category (`owasp_category`)
12. Technical Summary & Description (`description`, `technical_impact`)
13. Scanner Evidence (`evidence`)
14. Detection Tool & Version (`detection_tool`, `tool_version`)
15. Executed Command / Method (`assessment_method`)
16. HTTP Request Excerpt (`http_request_excerpt`)
17. HTTP Response Excerpt (`http_response_excerpt`)
18. Safe Reproduction Summary (`reproduction_summary`)
19. Recommended Remediation (`recommended_fix`)
20. Advisory References & Evidence Source Distinction (`references`, `evidence_source_type` distinguishing `scanner_detected`, `version_intel`, `js_ts_analysis`, `manual_imported`), plus verification status and optional authentic Playwright endpoint screenshots (`POST /api/projects/{id}/capture-screenshot`).

All vaulted credentials (`openrouter_api_key`, `wpscan_api_key`, `burp_rest_api_key`) and token patterns are automatically scrubbed prior to export.

## Historical Scan Comparison & Scheduled Scans

- **Scan Diff**: `GET /api/projects/{id}/diff?run_a=<id1>&run_b=<id2>` and the Red Team UI diff panel compare two runs across newly discovered findings, resolved findings, persisting findings, open/closed ports, and new assets.
- **Scheduled Scans**: Configure recurring module runs (`GET`/`POST`/`DELETE /api/schedules`, toggle, and `run-now`) under **Settings** → **Scheduled Recurring Assessments**.
