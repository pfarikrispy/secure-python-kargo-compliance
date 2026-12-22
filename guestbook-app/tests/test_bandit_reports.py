"""Unit tests for scripts/bandit_to_reports.py."""

import importlib.util
import json
import sys
from pathlib import Path

from defusedxml import ElementTree as DefusedET

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "bandit_to_reports.py"
spec = importlib.util.spec_from_file_location("bandit_to_reports", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec is not None and spec.loader is not None
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def test_clean_bandit_report_passes(tmp_path: Path):
    raw = tmp_path / "bandit.json"
    raw.write_text(
        json.dumps(
            {
                "errors": [],
                "results": [],
                "metrics": {"app/main.py": {"loc": 200}, "_totals": {"loc": 200}},
            }
        ),
        encoding="utf-8",
    )
    junit_out = tmp_path / "bandit-junit.xml"
    sarif_out = tmp_path / "bandit.sarif"

    rc = mod.convert_bandit_json(raw, junit_out, sarif_out)
    assert rc == 0
    root = DefusedET.parse(junit_out).getroot()
    assert root.attrib["tests"] == "1"
    assert root.attrib["failures"] == "0"

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "Bandit"
    assert sarif["runs"][0]["results"] == []


def test_bandit_issue_emits_junit_failure_and_sarif_location(tmp_path: Path):
    raw = tmp_path / "bandit.json"
    raw.write_text(
        json.dumps(
            {
                "errors": [],
                "results": [
                    {
                        "test_id": "B602",
                        "test_name": "subprocess_popen_with_shell_equals_true",
                        "issue_severity": "HIGH",
                        "issue_confidence": "HIGH",
                        "issue_cwe": {"id": 78},
                        "issue_text": "subprocess call with shell=True identified.",
                        "filename": "./app/main.py",
                        "line_number": 42,
                        "more_info": "https://bandit.readthedocs.io/en/1.9.4/",
                    }
                ],
                "metrics": {"./app/main.py": {"loc": 100}, "_totals": {"loc": 100}},
            }
        ),
        encoding="utf-8",
    )
    junit_out = tmp_path / "bandit-junit.xml"
    sarif_out = tmp_path / "bandit.sarif"

    rc = mod.convert_bandit_json(raw, junit_out, sarif_out)
    assert rc == 1
    root = DefusedET.parse(junit_out).getroot()
    assert root.attrib["failures"] == "1"

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    res = sarif["runs"][0]["results"][0]
    assert res["ruleId"] == "B602"
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/main.py"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
