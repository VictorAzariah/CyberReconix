# CyberReconix Automated Test Report

- **Generated:** 2026-12-14 02:46:35 UTC
- **Host Platform:** Windows 11 (AMD64)
- **Python Executable:** `C:\Users\user\Downloads\New folder\.venv\Scripts\python.exe`
- **Summary Counts (Observed):** Total `51` | Passed `50` | Failed `0` | Skipped `1`

## Suite Summary

| Suite | Scope | Exit Code | Passed | Failed | Skipped |
|---|---|---:|---:|---:|---:|
| `unit` | Core Safety, Validators, Task Engine, Findings, Reports, Adapters & Tool Modules | `0` | 38 | 0 | 0 |
| `integration` | Local Lab Multi-Service, Non-Standard Web Port, Red Team & AI Graceful Tests | `0` | 1 | 0 | 1 |
| `cli` | Unified CLI, Daemon Start/Stop, Strict Status, Task Restart & Concurrency | `0` | 7 | 0 | 0 |
| `packaging` | Multi-Mode Equivalence (Direct Python, setup.py install, pip install ., pip install -e .) | `0` | 1 | 0 | 0 |
| `docker` | Live Docker Compose Stack, Worker Logs/Restart, Capabilities & PostgreSQL Persistence | `0` | 2 | 0 | 0 |
| `ui` | Playwright Headless UI End-to-End Theme, Workflows, Downloads & DB Persistence | `0` | 1 | 0 | 0 |

## Detailed Test Matrix

| Test name | Feature | Installation mode | Expected result | Actual result | Pass/fail | Error details | Evidence or logs |
|---|---|---|---|---|---|---|---|
| `test_scope_engine_exclusions_and_categories` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.309s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_testing_window_checks` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.192s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_rate_governor_enforces_spacing` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.332s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_ip_validation_ipv4_ipv6_duplicates_invalid` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.296s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_port_records_validation_pipe_and_csv` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.287s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_url_normalization_and_validation` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.279s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_findings_deduplication_and_reports_with_secret_redaction` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.519s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_task_cancellation_and_emergency_stop` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.888s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_shutdown_recovery_marks_stale_tasks_failed` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.170s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_nmap_command_builders_and_xml_parser` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.001s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_nuclei_safe_tags_and_jsonl_parser` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.000s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_pathplunderer_and_endpoint_galaxy_safe_commands` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.001s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_trivy_parser_and_tool_manager` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.001s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_tool_manager_and_wordlist_detection` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 1.417s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_deterministic_severity_and_owasp_mapping_no_ai` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.001s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_network_assessor_protocol_posture_on_non_standard_ports` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 1.957s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_directory_discovery_pathplunderer_and_fallback` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 1.803s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_endpoint_galaxy_and_nmap_profiles` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.004s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_checklist_profiles_bruteforce_gates_redteam_ai_docker_and_cli` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 11.796s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_clean_version_extraction_skips_ascii_art_banners` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.001s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_tool_help_catalog_cache_refresh_subcommands_and_toggle` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 5.023s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_burp_enable_disable_proxy_forwarding_and_rest_correlation` | Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services | Unit / Local Adapter | Assertions succeed with clean exit | Passed in 2.855s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_offat_static_analysis_source_routes_and_approval_gate` | Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services | Unit / Local Adapter | Assertions succeed with clean exit | Passed in 0.044s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_offat_real_cli_execution_against_loopback_api` | Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services | Unit / Local Adapter | Assertions succeed with clean exit | Passed in 4.132s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_wapiti_module_safety_and_live_json_execution` | Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services | Unit / Local Adapter | Assertions succeed with clean exit | Passed in 4.326s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_katana_scope_lock_and_builtin_crawler_boundaries` | Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services | Unit / Local Adapter | Assertions succeed with clean exit | Passed in 2.546s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_additional_tool_parsers_httpx_tls_ssh_dns_web` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.003s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_deep_network_probes_non_standard_loopback_ports` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.793s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_all_port_web_detection_table_verify_web_and_report_export` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 10.492s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_directory_discovery_common_txt_and_gobuster_ferox_fallback` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 1.561s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_risk_profiles_produce_distinct_commands_and_guard_high` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.002s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_js_analyzer_entropy_secrets_and_sourcemap_loopback` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 1.029s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_api_parsers_kiterunner_and_full_api_assessment` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 27.812s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_sqli_non_destructive_flags_and_ghauri_fallback` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.005s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_bloodhound_zip_import_and_wpscan_redaction` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.556s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_version_intel_backport_and_cache` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.172s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_burp_history_and_local_ai_only_privacy_mode` | Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services | Unit / Local Adapter | Assertions succeed with clean exit | Passed in 46.222s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_scan_diff_schedules_pathplunderer_and_endpointgalaxy` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.486s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_end_to_end_local_lab_mode3_mode2_reports_and_failures` | Isolated loopback services, non-standard ports, Red Team & Burp proxy | Local Test Lab | Assertions succeed with clean exit | Passed in 25.572s | **PASS** | None | pytest `integration` JUnit (`backend`) |
| `test_real_nmap_loopback_integration` | Isolated loopback services, non-standard ports, Red Team & Burp proxy | Local Test Lab | Runs when environment dependency is available | Skipped (environment/dependency condition) | **SKIP** | nmap binary is not installed natively on this host | pytest `integration` JUnit (`backend`) |
| `test_cli_flags_read_only_tool_status_backup_restore_and_help` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 12.044s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_updater_safe_guards_and_tool_update_preserves_local_bundles` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 0.269s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_direct_python_and_evidence_overview_tools_api` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 3.739s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_updater_check_and_git_tag_upgrade_guards` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 6.475s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_cli_start_daemon_and_stop_lifecycle` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 3.458s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_cli_strict_status_update_flags_and_stop_safety` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 0.255s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_individual_task_restart_endpoint_and_concurrency` | Individual scan restart & bounded concurrent execution | FastAPI TestClient + Local Lab | Assertions succeed with clean exit | Passed in 50.296s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_installation_modes_equivalence` | Multi-mode package installation & external CWD execution | Direct Python + setup.py + pip + editable | Assertions succeed with clean exit | Passed in 340.108s | **PASS** | None | pytest `packaging` JUnit (`backend`) |
| `test_docker_containers_health_logs_and_worker_restart` | Docker Compose health, worker logs/restart, raw caps & PG persistence | Docker Compose | Assertions succeed with clean exit | Passed in 12.164s | **PASS** | None | pytest `docker` JUnit (`backend`) |
| `test_docker_scanners_raw_capabilities_and_postgres_persistence` | Docker Compose health, worker logs/restart, raw caps & PG persistence | Docker Compose | Assertions succeed with clean exit | Passed in 25.769s | **PASS** | None | pytest `docker` JUnit (`backend`) |
| `test_ui_end_to_end_pitch_black_and_real_backend_flows` | Dark/Light UI workflows, API module, live scan restart, triage, report export | Headless Browser + Local Daemon | Assertions succeed with clean exit | Passed in 45.298s | **PASS** | None | pytest `ui` JUnit (`backend`) |
