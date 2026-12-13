# CyberReconix Automated Test Report

- **Generated:** 2026-12-13 18:27:23 UTC
- **Host Platform:** Windows 11 (AMD64)
- **Python Executable:** `C:\Users\user\Downloads\New folder\.venv\Scripts\python.exe`
- **Summary Counts (Observed):** Total `43` | Passed `42` | Failed `0` | Skipped `1`

## Suite Summary

| Suite | Scope | Exit Code | Passed | Failed | Skipped |
|---|---|---:|---:|---:|---:|
| `unit` | Core Safety, Validators, Task Engine, Findings, Reports, Adapters & Tool Modules | `0` | 30 | 0 | 0 |
| `integration` | Local Lab Multi-Service, Non-Standard Web Port, Red Team & AI Graceful Tests | `0` | 1 | 0 | 1 |
| `cli` | Unified CLI, Daemon Start/Stop, Strict Status, Task Restart & Concurrency | `0` | 7 | 0 | 0 |
| `packaging` | Multi-Mode Equivalence (Direct Python, setup.py install, pip install ., pip install -e .) | `0` | 1 | 0 | 0 |
| `docker` | Live Docker Compose Stack, Worker Logs/Restart, Capabilities & PostgreSQL Persistence | `0` | 2 | 0 | 0 |
| `ui` | Playwright Headless UI End-to-End Theme, Workflows, Downloads & DB Persistence | `0` | 1 | 0 | 0 |

## Detailed Test Matrix

| Test name | Feature | Installation mode | Expected result | Actual result | Pass/fail | Error details | Evidence or logs |
|---|---|---|---|---|---|---|---|
| `test_scope_engine_exclusions_and_categories` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.291s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_testing_window_checks` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.111s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_rate_governor_enforces_spacing` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.328s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_ip_validation_ipv4_ipv6_duplicates_invalid` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.235s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_port_records_validation_pipe_and_csv` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.243s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_url_normalization_and_validation` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.261s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_findings_deduplication_and_reports_with_secret_redaction` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.631s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_task_cancellation_and_emergency_stop` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.851s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_shutdown_recovery_marks_stale_tasks_failed` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.150s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_nmap_command_builders_and_xml_parser` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.002s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_nuclei_safe_tags_and_jsonl_parser` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.001s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_pathplunderer_and_endpoint_galaxy_safe_commands` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.001s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_trivy_parser_and_tool_manager` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.001s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_tool_manager_and_wordlist_detection` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 3.422s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_deterministic_severity_and_owasp_mapping_no_ai` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.001s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_network_assessor_protocol_posture_on_non_standard_ports` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 1.993s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_directory_discovery_pathplunderer_and_fallback` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 1.994s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_endpoint_galaxy_and_nmap_profiles` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.009s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_checklist_profiles_bruteforce_gates_redteam_ai_docker_and_cli` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 31.806s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_clean_version_extraction_skips_ascii_art_banners` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.002s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_tool_help_catalog_cache_refresh_subcommands_and_toggle` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 9.576s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_burp_enable_disable_proxy_forwarding_and_rest_correlation` | Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services | Unit / Local Adapter | Assertions succeed with clean exit | Passed in 5.502s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_offat_static_analysis_source_routes_and_approval_gate` | Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services | Unit / Local Adapter | Assertions succeed with clean exit | Passed in 0.120s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_offat_real_cli_execution_against_loopback_api` | Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services | Unit / Local Adapter | Assertions succeed with clean exit | Passed in 4.091s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_wapiti_module_safety_and_live_json_execution` | Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services | Unit / Local Adapter | Assertions succeed with clean exit | Passed in 7.679s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_katana_scope_lock_and_builtin_crawler_boundaries` | Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services | Unit / Local Adapter | Assertions succeed with clean exit | Passed in 2.573s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_additional_tool_parsers_httpx_tls_ssh_dns_web` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.002s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_deep_network_probes_non_standard_loopback_ports` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 0.687s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_all_port_web_detection_table_verify_web_and_report_export` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 11.290s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_directory_discovery_common_txt_and_gobuster_ferox_fallback` | Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy | Unit | Assertions succeed with clean exit | Passed in 1.545s | **PASS** | None | pytest `unit` JUnit (`backend`) |
| `test_end_to_end_local_lab_mode3_mode2_reports_and_failures` | Isolated loopback services, non-standard ports, Red Team & Burp proxy | Local Test Lab | Assertions succeed with clean exit | Passed in 31.142s | **PASS** | None | pytest `integration` JUnit (`backend`) |
| `test_real_nmap_loopback_integration` | Isolated loopback services, non-standard ports, Red Team & Burp proxy | Local Test Lab | Runs when environment dependency is available | Skipped (environment/dependency condition) | **SKIP** | nmap binary is not installed natively on this host | pytest `integration` JUnit (`backend`) |
| `test_cli_flags_read_only_tool_status_backup_restore_and_help` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 17.855s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_updater_safe_guards_and_tool_update_preserves_local_bundles` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 0.117s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_direct_python_and_evidence_overview_tools_api` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 6.328s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_updater_check_and_git_tag_upgrade_guards` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 12.129s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_cli_start_daemon_and_stop_lifecycle` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 5.276s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_cli_strict_status_update_flags_and_stop_safety` | Unified CLI options, strict exit codes, updater & daemon lifecycle | Direct Python / CLI | Assertions succeed with clean exit | Passed in 0.095s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_individual_task_restart_endpoint_and_concurrency` | Individual scan restart & bounded concurrent execution | FastAPI TestClient + Local Lab | Assertions succeed with clean exit | Passed in 50.128s | **PASS** | None | pytest `cli` JUnit (`backend`) |
| `test_installation_modes_equivalence` | Multi-mode package installation & external CWD execution | Direct Python + setup.py + pip + editable | Assertions succeed with clean exit | Passed in 352.338s | **PASS** | None | pytest `packaging` JUnit (`backend`) |
| `test_docker_containers_health_logs_and_worker_restart` | Docker Compose health, worker logs/restart, raw caps & PG persistence | Docker Compose | Assertions succeed with clean exit | Passed in 10.933s | **PASS** | None | pytest `docker` JUnit (`backend`) |
| `test_docker_scanners_raw_capabilities_and_postgres_persistence` | Docker Compose health, worker logs/restart, raw caps & PG persistence | Docker Compose | Assertions succeed with clean exit | Passed in 24.632s | **PASS** | None | pytest `docker` JUnit (`backend`) |
| `test_ui_end_to_end_pitch_black_and_real_backend_flows` | Pitch-black UI workflows, live scan restart, triage, report export | Headless Browser + Local Daemon | Assertions succeed with clean exit | Passed in 42.810s | **PASS** | None | pytest `ui` JUnit (`backend`) |

## Cross-Platform Kali WSL Execution (Verified After Final Edit)

- **Distro / User:** `kali-linux` (`victor`, passwordless `sudo -n true` verified)
- **Python Environment:** `/mnt/c/Users/user/Downloads/New folder/.venv_wsl/bin/python` (`Python 3.14.10`)
- **Command:** `PYTHONPATH=backend:. .venv_wsl/bin/python -m pytest -v backend/tests/test_scope_and_rate.py backend/tests/test_validators.py backend/tests/test_findings_reports.py backend/tests/test_task_engine.py backend/tests/test_adapters.py backend/tests/test_cyberreconix_modules.py backend/tests/test_advanced_tools_and_burp.py backend/tests/test_integration_lab.py backend/tests/test_cli_and_modes.py`
- **Observed Result:** **39 passed, 0 failed, 0 skipped in 232.12s (0:03:52)** (including real `nmap` TCP & `-sV -sC` loopback execution in `test_real_nmap_loopback_integration`).
- **Environment Notes:** `test_docker_stack.py` and `test_ui_e2e.py` require Docker Desktop Engine and Microsoft Edge headless binary on the Windows host (`42 passed, 1 skipped` in Windows full suite, where native `nmap` is skipped in favor of Docker/Kali WSL).
