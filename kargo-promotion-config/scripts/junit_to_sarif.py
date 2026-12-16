#!/usr/bin/env python3
"""Convert a JUnit XML report into SARIF 2.1.0 using only stdlib."""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def convert(junit_path: Path, sarif_path: Path, tool_name: str = "gitlab-compliance") -> None:
    root = ET.parse(junit_path).getroot()
    results = []

    for tc in root.iter("testcase"):
        classname = tc.attrib.get("classname", "")
        name = tc.attrib.get("name", "check")
        for tag, level in (("failure", "error"), ("error", "error")):
            node = tc.find(tag)
            if node is not None:
                results.append(
                    {
                        "ruleId": f"{classname}.{name}".strip("."),
                        "level": level,
                        "message": {"text": node.attrib.get("message") or (node.text or "Compliance check failed").strip()},
                    }
                )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": tool_name, "rules": []}},
                "results": results,
            }
        ],
    }
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("Usage: junit_to_sarif.py <input-junit.xml> <output.sarif> [tool-name]")
    convert(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else "gitlab-compliance")
