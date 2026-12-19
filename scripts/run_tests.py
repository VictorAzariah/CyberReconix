#!/usr/bin/env python3
"""
FlawHawk Unified Test Runner & Evidence-Backed Report Generator.

Provides separate commands requested in TESTING.md:
  python scripts/run_tests.py unit
  python scripts/run_tests.py integration
  python scripts/run_tests.py cli
  python scripts/run_tests.py packaging
  python scripts/run_tests.py docker
  python scripts/run_tests.py ui
  python scripts/run_tests.py all
"""

from __future__ import annotations

import argparse
import os
import platform
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]

SUITES: Dict[str, Tuple[str, List[str]]] = {
    "unit": (
        "Core Safety, Validators, Task Engine, Findings, Reports, Adapters & Tool Modules",
        [
            "backend/tests/test_scope_and_rate.py",
            "backend/tests/test_validators.py",
            "backend/tests/test_findings_reports.py",
            "backend/tests/test_task_engine.py",
            "backend/tests/test_adapters.py",
            "backend/tests/test_flawhawk_modules.py",
            "backend/tests/test_advanced_tools_and_burp.py",
            "backend/tests/test_v2_features.py",
            "backend/tests/test_v2_1_flawhawk.py",
            "backend/tests/test_v2_2_prowler_email_tools.py",
        ],
    ),
    "integration": (
        "Local Lab Multi-Service, Non-Standard Web Port, Red Team & AI Graceful Tests",
        ["backend/tests/test_integration_lab.py"],
    ),
    "cli": (
        "Unified CLI, Daemon Start/Stop, Strict Status, Task Restart & Concurrency",
        ["backend/tests/test_cli_and_modes.py"],
    ),
    "packaging": (
        "Multi-Mode Equivalence (Direct Python, setup.py install, pip install ., pip install -e .)",
        ["backend/tests/test_packaging_equivalence.py"],
    ),
    "docker": (
        "Live Docker Compose Stack, Worker Logs/Restart, Capabilities & PostgreSQL Persistence",
        ["backend/tests/test_docker_stack.py"],
    ),
    "ui": (
        "Playwright Headless UI End-to-End Theme, Workflows, Downloads & DB Persistence",
        ["backend/tests/test_ui_e2e.py"],
    ),
}


def _infer_feature_and_mode(suite_name: str, test_name: str) -> Tuple[str, str]:
    n = test_name.lower()
    if suite_name == "packaging":
        return "Multi-mode package installation & external CWD execution", "Direct Python + setup.py + pip + editable"
    if suite_name == "docker":
        return "Docker Compose health, worker logs/restart, raw caps & PG persistence", "Docker Compose"
    if suite_name == "ui":
        return "Dark/Light UI workflows, API module, live scan restart, triage, report export", "Headless Browser + Local Daemon"
    if suite_name == "cli":
        if "restart" in n or "concurrency" in n:
            return "Individual scan restart & bounded concurrent execution", "FastAPI TestClient + Local Lab"
        return "Unified CLI options, strict exit codes, updater & daemon lifecycle", "Direct Python / CLI"
    if suite_name == "integration":
        return "Isolated loopback services, non-standard ports, Red Team & Burp proxy", "Local Test Lab"
    if "burp" in n or "offat" in n or "wapiti" in n or "katana" in n:
        return "Burp Suite, Help Menu, OFFAT, Wapiti, Katana & DB services", "Unit / Local Adapter"
    return "Core engine, scope/rate safety, validators, PathPlunderer/EndpointGalaxy", "Unit"


def _parse_junit(xml_path: Path) -> List[Dict[str, str]]:
    if not xml_path.is_file():
        return []
    tree = ET.parse(xml_path)
    root = tree.getroot()
    rows: List[Dict[str, str]] = []
    for tc in root.findall(".//testcase"):
        classname = tc.attrib.get("classname", "")
        name = tc.attrib.get("name", "")
        elapsed = tc.attrib.get("time", "0")
        suite_file = classname.split(".")[0] if classname else ""
        failure = tc.find("failure")
        error = tc.find("error")
        skipped = tc.find("skipped")
        if failure is not None:
            status = "FAIL"
            detail = (failure.attrib.get("message", "") or failure.text or "").strip().splitlines()[0][:140]
            actual = f"Failed in {elapsed}s"
        elif error is not None:
            status = "FAIL"
            detail = (error.attrib.get("message", "") or error.text or "").strip().splitlines()[0][:140]
            actual = f"Error in {elapsed}s"
        elif skipped is not None:
            status = "SKIP"
            detail = (skipped.attrib.get("message", "") or skipped.text or "").strip().splitlines()[0][:140]
            actual = "Skipped (environment/dependency condition)"
        else:
            status = "PASS"
            detail = "None"
            actual = f"Passed in {elapsed}s"
        rows.append({
            "suite_file": suite_file,
            "name": name,
            "status": status,
            "actual": actual,
            "detail": detail.replace("|", "\\|"),
        })
    return rows


def _write_test_report(report_path: Path, suite_results: List[Tuple[str, int, List[Dict[str, str]]]]) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    total_pass = sum(1 for _, _, rows in suite_results for r in rows if r["status"] == "PASS")
    total_fail = sum(1 for _, _, rows in suite_results for r in rows if r["status"] == "FAIL")
    total_skip = sum(1 for _, _, rows in suite_results for r in rows if r["status"] == "SKIP")
    total_all = total_pass + total_fail + total_skip

    lines = [
        "# FlawHawk Automated Test Report",
        "",
        f"- **Generated:** {now}",
        f"- **Host Platform:** {platform.system()} {platform.release()} ({platform.machine()})",
        f"- **Python Executable:** `{sys.executable}`",
        f"- **Summary Counts (Observed):** Total `{total_all}` | Passed `{total_pass}` | Failed `{total_fail}` | Skipped `{total_skip}`",
        "",
        "## Suite Summary",
        "",
        "| Suite | Scope | Exit Code | Passed | Failed | Skipped |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for suite_name, rc, rows in suite_results:
        p = sum(1 for r in rows if r["status"] == "PASS")
        f = sum(1 for r in rows if r["status"] == "FAIL")
        s = sum(1 for r in rows if r["status"] == "SKIP")
        desc = SUITES[suite_name][0]
        lines.append(f"| `{suite_name}` | {desc} | `{rc}` | {p} | {f} | {s} |")

    lines.extend([
        "",
        "## Detailed Test Matrix",
        "",
        "| Test name | Feature | Installation mode | Expected result | Actual result | Pass/fail | Error details | Evidence or logs |",
        "|---|---|---|---|---|---|---|---|",
    ])
    for suite_name, _, rows in suite_results:
        for r in rows:
            feat, mode = _infer_feature_and_mode(suite_name, r["name"])
            expected = "Assertions succeed with clean exit" if r["status"] != "SKIP" else "Runs when environment dependency is available"
            evidence = f"pytest `{suite_name}` JUnit (`{r['suite_file']}`)"
            lines.append(
                f"| `{r['name']}` | {feat} | {mode} | {expected} | {r['actual']} | **{r['status']}** | {r['detail']} | {evidence} |"
            )

    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="FlawHawk Automated Test Suite Runner")
    parser.add_argument(
        "suite",
        choices=[*SUITES.keys(), "all"],
        help="Test category to run, or 'all' for full regression suite",
    )
    parser.add_argument(
        "--write-report",
        action="store_true",
        help="Write/overwrite TEST_REPORT.md with observed test matrix results (enabled automatically for 'all')",
    )
    parser.add_argument(
        "--report-path",
        default=str(REPO_ROOT / "TEST_REPORT.md"),
        help="Destination path for markdown test report",
    )
    args, extra = parser.parse_known_args()

    selected = list(SUITES.keys()) if args.suite == "all" else [args.suite]
    suite_results: List[Tuple[str, int, List[Dict[str, str]]]] = []
    worst_rc = 0

    with tempfile.TemporaryDirectory() as tmp_dir:
        for name in selected:
            desc, paths = SUITES[name]
            junit_file = Path(tmp_dir) / f"{name}.xml"
            print(f"\n=== Running [{name}] — {desc} ===")
            cmd = [
                sys.executable,
                "-m",
                "pytest",
                "-v",
                *paths,
                f"--junitxml={junit_file}",
                *extra,
            ]
            proc = subprocess.run(cmd, cwd=str(REPO_ROOT))
            rows = _parse_junit(junit_file)
            suite_results.append((name, proc.returncode, rows))
            if proc.returncode != 0:
                worst_rc = proc.returncode

    if args.suite == "all" or args.write_report:
        out_path = Path(args.report_path)
        _write_test_report(out_path, suite_results)
        print(f"\nWrote observed test report to {out_path}")

    return worst_rc


if __name__ == "__main__":
    raise SystemExit(main())
