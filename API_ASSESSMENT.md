# Dedicated API Security Assessment Guide (`v2.1.0`)

The **API Assessment** module (`ApiAssessor` + `KiterunnerAdapter` + `ApiAssessmentPage.tsx`) operates independently from Mode 3 Web Assessment.

## 1. API Discovery Capabilities

- **OpenAPI / Swagger (`v2` & `v3`)**: File upload or automatic probing of `/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/swagger/v1/swagger.json`. Extracts paths, HTTP methods, security requirements, and parameter schemas.
- **Postman Collection (`v2.x`)**: Imports folders, HTTP methods, raw/structured URLs, auth metadata, and query parameters.
- **WSDL XML**: Extracts SOAP `<operation>` definitions into assessable endpoints.
- **JavaScript / TypeScript Endpoint Fusion**: Incorporates routes discovered by `js_analyzer.py`.
- **Kiterunner (`kr`) & Built-In Route Scanner**: Runs safe API wordlist discovery using bundled `wordlists/kiterunner/routes.kite` and `routes-small.kite` (`v1.0.2` in Docker/WSL, forbidden brute/unthrottled flags blocked) and seamless fallback to built-in rate-governed API probing when `kr` is absent.
- **Schemathesis & Pynt (`pyntcli`)**: Runs non-destructive OpenAPI property/conformance auditing (`SchemathesisAdapter`: `not_a_server_error,status_code_conformance,content_type_conformance`) and optional Postman security checks (`PyntAdapter`, installed in isolated `.venv_pynt` / `.venv_pynt_wsl` / `/opt/pynt-venv` so `requests==2.31.0` stays isolated).
- **Arjun**: Integrated parameter discovery option with validated command presets (`GET /api/tools/presets`).

## 2. OWASP API Top 10 & Auth Posture Checks

- **Broken Authentication (API2)**: Flags schema-declared authenticated routes returning `HTTP 200` cleanly without credentials (`CWE-306`).
- **Dual-Token BOLA / BFLA Overlap Detection (API1 / API5)**: When the operator provides two explicitly authorized test tokens (`Primary Identity` & `Secondary Identity`), probes protected endpoints with both tokens to identify overlapping HTTP 200 responses requiring object/function ownership isolation (`CWE-639`).
- **JWT Security Inspection**: Decodes header/payload metadata passively (never brute-forces secrets) to detect `alg: none` (`CWE-347`) and missing `exp` expiration claims (`CWE-613`).
- **Excessive Data Exposure & Error Leakage (API3)**: Detects raw stack traces, SQLAlchemy/internal properties, and sensitive JSON fields (`password_hash`, `secret_key`).
- **Rate Limiting Posture (API4)**: Evaluates presence of `X-RateLimit-*` / `RateLimit-*` / `Retry-After` headers.
- **Optional Safe SQLi Check**: Tests discovered query/form parameters with `SQLMap -> Ghauri` in strict `--level=1 --risk=1` mode.

## 3. Separate API Reporting

Every API assessment stores an inventory record (`api_assessments`) and exports dedicated API-filtered reports via `GET /api/projects/{id}/reports/{html|docx|pdf}?module=api` or directly from the **API Assessment** page.
