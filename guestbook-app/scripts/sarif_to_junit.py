#!/usr/bin/env python3
"""Convert a SARIF 2.1.0 report into JUnit XML using only the Python standard library."""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def convert(sarif_path: Path, junit_path: Path, suite_name: str) -> None:
    data = json.loads(sarif_path.read_text(encoding="utf-8"))
    runs = data.get("runs", [])

    testsuite = ET.Element("testsuite", name=suite_name)
    total = 0
    failures = 0

    for run in runs:
        tool_name = run.get("tool", {}).get("driver", {}).get("name", suite_name)
        results = run.get("results", [])
        if not results:
            total += 1
            ET.SubElement(testsuite, "testcase", classname=tool_name, name="no-findings")
            continue

        for idx, res in enumerate(results, start=1):
            total += 1
            rule_id = res.get("ruleId", f"rule-{idx}")
            level = res.get("level", "warning")
            msg = res.get("message", {}).get("text", "Finding reported")
            locs = res.get("locations", [])
            loc_str = ""
            if locs:
                phys = locs[0].get("physicalLocation", {})
                uri = phys.get("artifactLocation", {}).get("uri", "")
                line = phys.get("region", {}).get("startLine", "")
                loc_str = f"{uri}:{line}" if line else uri

            tc = ET.SubElement(
                testsuite,
                "testcase",
                classname=tool_name,
                name=f"{rule_id} ({loc_str})" if loc_str else rule_id,
            )
            if level in ("error", "warning"):
                failures += 1
                fail = ET.SubElement(tc, "failure", message=msg, type=level)
                fail.text = f"{rule_id} [{level}] {loc_str}: {msg}".strip()

    testsuite.set("tests", str(total))
    testsuite.set("failures", str(failures))
    testsuite.set("errors", "0")

    tree = ET.ElementTree(testsuite)
    ET.indent(tree, space="  ")
    junit_path.parent.mkdir(parents=True, exist_ok=True)
    tree.write(junit_path, encoding="utf-8", xml_declaration=True)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("Usage: sarif_to_junit.py <input.sarif> <output-junit.xml> [suite-name]")
    convert(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else "sarif-scan")
