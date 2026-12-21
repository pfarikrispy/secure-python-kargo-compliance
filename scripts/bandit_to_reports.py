#!/usr/bin/env python3
"""Convert `bandit -f json` output into JUnit XML and SARIF 2.1.0 using only stdlib."""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET  # nosec B405 # serializes outgoing JUnit XML only; never parses XML
from pathlib import Path

SEVERITY_TO_SARIF = {
    "HIGH": "error",
    "MEDIUM": "error",
    "LOW": "warning",
}


def convert_bandit_json(
    bandit_json_path: Path,
    junit_out: Path,
    sarif_out: Path,
    fail_severities: set[str] | None = None,
) -> int:
    blocking = fail_severities or {"LOW", "MEDIUM", "HIGH"}
    data = json.loads(bandit_json_path.read_text(encoding="utf-8"))
    results = data.get("results") or []
    errors = data.get("errors") or []
    metrics = data.get("metrics") or {}

    scanned_files = [k for k in metrics if k != "_totals"]
    testsuite = ET.Element("testsuite", name="bandit-sast")
    sarif_rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    failures = 0
    error_count = 0

    # Emit passing testcase per clean file so JUnit reflects scan coverage
    files_with_issues = {r.get("filename", "") for r in results}
    for fname in sorted(scanned_files):
        if fname not in files_with_issues:
            ET.SubElement(testsuite, "testcase", classname="bandit", name=fname)

    for err in errors:
        error_count += 1
        fname = err.get("filename", "unknown")
        reason = err.get("reason", "Bandit parse error")
        tc = ET.SubElement(testsuite, "testcase", classname="bandit.error", name=fname)
        err_el = ET.SubElement(tc, "error", type="parse-error", message=reason)
        err_el.text = f"{fname}: {reason}"

    for issue in results:
        rule_id = issue.get("test_id", "B000")
        test_name = issue.get("test_name", "bandit_check")
        severity = (issue.get("issue_severity") or "MEDIUM").upper()
        confidence = (issue.get("issue_confidence") or "MEDIUM").upper()
        text = (issue.get("issue_text") or "Bandit security issue").strip()
        filename = str(issue.get("filename") or "unknown").lstrip("./")
        line = int(issue.get("line_number") or 1)
        more_info = issue.get("more_info") or ""
        cwe = (issue.get("issue_cwe") or {}).get("id")
        cwe_str = f" (CWE-{cwe})" if cwe else ""

        tc = ET.SubElement(
            testsuite,
            "testcase",
            classname=f"bandit.{rule_id}",
            name=f"[{severity}] {rule_id}:{test_name} ({filename}:{line})",
        )
        if severity in blocking:
            failures += 1
            msg = f"{rule_id}{cwe_str} [{severity}/{confidence}]: {text}"
            fail_el = ET.SubElement(tc, "failure", type=severity, message=msg)
            fail_el.text = f"File: {filename}:{line}\nRule: {rule_id} ({test_name}){cwe_str}\nInfo: {more_info}\n{text}"

        if rule_id not in sarif_rules:
            rule_def: dict = {
                "id": rule_id,
                "name": test_name,
                "shortDescription": {"text": f"{test_name}{cwe_str}"},
                "defaultConfiguration": {"level": SEVERITY_TO_SARIF.get(severity, "warning")},
            }
            if more_info:
                rule_def["helpUri"] = more_info
            sarif_rules[rule_id] = rule_def

        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": SEVERITY_TO_SARIF.get(severity, "warning"),
                "message": {"text": f"{text}{cwe_str} (confidence: {confidence})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": filename},
                            "region": {"startLine": line},
                        }
                    }
                ],
            }
        )

    total_tests = len(testsuite.findall("testcase"))
    testsuite.set("tests", str(total_tests))
    testsuite.set("failures", str(failures))
    testsuite.set("errors", str(error_count))
    testsuite.set("skipped", "0")

    junit_out.parent.mkdir(parents=True, exist_ok=True)
    tree = ET.ElementTree(testsuite)
    ET.indent(tree, space="  ")
    tree.write(junit_out, encoding="utf-8", xml_declaration=True)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Bandit",
                        "informationUri": "https://bandit.readthedocs.io/",
                        "rules": list(sarif_rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    sarif_out.parent.mkdir(parents=True, exist_ok=True)
    sarif_out.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")

    print(
        f"[bandit] Scanned {len(scanned_files)} Python file(s): "
        f"{failures} blocking finding(s), {error_count} parse error(s)"
    )
    return 1 if (failures > 0 or error_count > 0) else 0


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) < 3:
        sys.exit("Usage: bandit_to_reports.py <bandit.json> <output-junit.xml> <output.sarif>")
    return convert_bandit_json(Path(args[0]), Path(args[1]), Path(args[2]))


if __name__ == "__main__":
    sys.exit(main())
