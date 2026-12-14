# Web Application Assessment Guide (`v2.0.0`)

## Risk-Based Scanning (`LOW` / `MEDIUM` / `HIGH`)

Every Mode 3 Web Assessment respects the selected risk profile (`backend/app/core/risk_profiles.py`):
- **LOW**: Built-in HTTP/TLS/CORS/cookie/header hygiene + JS/TS analyzer + PathPlunderer `common.txt` + Nuclei safe tags (`misconfig,exposure,ssl,tls,tech`, `-rl 1`).
- **MEDIUM**: Runs the full safe-filtered Nuclei suite (`nuclei -u <target> -etags dos,exploit,bruteforce,brute-force,fuzz`), Kiterunner API route discovery, optional non-destructive SQLi checks, and deeper crawling.
- **HIGH**: Requires explicit operator confirmation (`approve_high_risk_intrusive=true`), expanding concurrency (`-rl 6 -c 6`) and intensive non-DoS coverage.

## 6-Stage Web Assessment Pipeline

1. **HTTP Probing & Banner Version Intel**: `httpx` + `WebAssessor` inspect status codes, redirects, headers, TLS certificates, cookies, CMS hygiene (`WordPress`/`Drupal`), login forms, suspicious parameters (`id`, `user`, `account`, `redirect`, `url`, `next`, `file`, `path`, `search`, `query`, `callback`, `token`), and correlate `Server` header versions via `VersionIntelService`.
2. **Nuclei Assessment**: Conservative rate-limited Nuclei execution using risk-level template configuration.
3. **Directory Discovery**: Bundled `PathPlunderer v4.3` with `common.txt` (`Gobuster -> Feroxbuster -> built-in` fallback chain) and automatic rate adaptation.
4. **Scope-Locked Crawling**: `Katana` (`-fs fqdn` + built-in fallback) extracting links, forms, Swagger/OpenAPI references, WebSockets, and `.js`/`.ts` assets.
5. **JS/TS Deep Analyzer & Conditional Scanners**:
   - `js_analyzer.py` inspects referenced `.js`, `.mjs`, `.ts`, minified bundles, and `.js.map` source maps; deduplicates API routes and parameters; detects internal RFC1918 URLs and weak crypto (`MD5`/`SHA1`/`ECB`); and applies Shannon entropy + placeholder suppression to avoid false-positive credential alerts.
   - Conditional `OWASP OFFAT` OpenAPI audit, `Wapiti` safe modules, `WhatWeb`, `Nikto`, `WPScan` (when WordPress detected & API key vaulted), and non-destructive `SQLMap -> Ghauri` parameter verification.
6. **Consolidation & Deduplication**: Normalized fingerprint-based deduplication across tools preserving HTTP request/response excerpts and raw tool evidence.
