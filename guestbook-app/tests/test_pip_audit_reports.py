"""Unit tests for scripts/pip_audit_to_reports.py."""

import importlib.util
import json
import sys
from pathlib import Path

from defusedxml import ElementTree as DefusedET

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "pip_audit_to_reports.py"
spec = importlib.util.spec_from_file_location("pip_audit_to_reports", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec is not None and spec.loader is not None
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def test_clean_pip_audit_report_emits_zero_failures(tmp_path: Path):
    sample = tmp_path / "runtime.json"
    sample.write_text(
        json.dumps(
            {
                "dependencies": [
                    {"name": "flask", "version": "3.1.3", "vulns": []},
                    {"name": "gunicorn", "version": "27.0.1", "vulns": []},
                ],
                "fixes": [],
            }
        ),
        encoding="utf-8",
    )
    junit_out = tmp_path / "pip-audit-junit.xml"
    sarif_out = tmp_path / "pip-audit.sarif"

    rc = mod.convert_pip_audit_reports([("requirements.lock", sample)], junit_out, sarif_out)

    assert rc == 0
    root = DefusedET.parse(junit_out).getroot()
    suite = root.find("testsuite")
    assert suite is not None
    assert suite.attrib["tests"] == "2"
    assert suite.attrib["failures"] == "0"

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "pip-audit"
    assert sarif["runs"][0]["results"] == []


def test_vulnerable_pip_audit_report_emits_junit_failures_and_sarif_errors(tmp_path: Path):
    sample = tmp_path / "dev.json"
    sample.write_text(
        json.dumps(
            {
                "dependencies": [
                    {
                        "name": "pytest",
                        "version": "9.0.1",
                        "vulns": [
                            {
                                "id": "CVE-2025-71176",
                                "fix_versions": ["9.0.3"],
                                "aliases": ["GHSA-test-0001"],
                                "description": "Insecure temporary directory handling on UNIX.",
                            }
                        ],
                    }
                ],
                "fixes": [],
            }
        ),
        encoding="utf-8",
    )
    junit_out = tmp_path / "pip-audit-junit.xml"
    sarif_out = tmp_path / "pip-audit.sarif"

    rc = mod.convert_pip_audit_reports([("requirements-dev.lock", sample)], junit_out, sarif_out)

    assert rc == 1
    root = DefusedET.parse(junit_out).getroot()
    suite = root.find("testsuite")
    assert suite is not None
    assert suite.attrib["failures"] == "1"
    failure = suite.find(".//failure")
    assert failure is not None
    assert "CVE-2025-71176" in failure.attrib["message"]

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["ruleId"] == "CVE-2025-71176"
    assert results[0]["level"] == "error"
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "requirements-dev.lock"
