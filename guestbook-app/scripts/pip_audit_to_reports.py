#!/usr/bin/env python3
"""Convert one or more `pip-audit --format json` files into JUnit XML and SARIF 2.1.0.

Uses only the Python standard library so CI jobs publish unified GitLab JUnit
test reports and SARIF 2.1.0 security artifacts without additional dependencies.
"""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET  # nosec B405 # serializes outgoing JUnit XML only; never parses XML
from pathlib import Path


def parse_input_arg(arg: str) -> tuple[str, Path]:
    if "=" in arg:
        label, raw_path = arg.split("=", 1)
        return label.strip(), Path(raw_path.strip())
    path = Path(arg)
    return path.name, path


def convert_pip_audit_reports(
    inputs: list[tuple[str, Path]],
    junit_out: Path,
    sarif_out: Path,
) -> int:
    testsuites = ET.Element("testsuites", name="pip-audit")
    sarif_rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    total_packages = 0
    total_vulns = 0

    for label, json_path in inputs:
        raw = json.loads(json_path.read_text(encoding="utf-8"))
        dependencies = raw.get("dependencies", []) if isinstance(raw, dict) else raw

        suite = ET.SubElement(testsuites, "testsuite", name=f"pip-audit ({label})")
        suite_tests = 0
        suite_failures = 0
        suite_skipped = 0

        for dep in dependencies:
            pkg_name = dep.get("name", "unknown")
            pkg_version = dep.get("version", "unknown")
            total_packages += 1

            if "skip_reason" in dep and "vulns" not in dep:
                suite_tests += 1
                suite_skipped += 1
                tc = ET.SubElement(suite, "testcase", classname=label, name=pkg_name)
                ET.SubElement(tc, "skipped", message=str(dep["skip_reason"]))
                continue

            vulns = dep.get("vulns") or []
            if not vulns:
                suite_tests += 1
                ET.SubElement(suite, "testcase", classname=label, name=f"{pkg_name}=={pkg_version}")
                continue

            for vuln in vulns:
                suite_tests += 1
                suite_failures += 1
                total_vulns += 1

                vuln_id = vuln.get("id", "PYSEC-UNKNOWN")
                aliases = vuln.get("aliases") or []
                fix_versions = vuln.get("fix_versions") or []
                description = (vuln.get("description") or "Known vulnerability reported by PyPA/OSV.").strip()

                alias_str = f" ({', '.join(aliases)})" if aliases else ""
                fix_str = ", ".join(fix_versions) if fix_versions else "none available"
                summary = f"{pkg_name}=={pkg_version}: {vuln_id}{alias_str} (fix: {fix_str})"
                detail = (
                    f"Lockfile: {label}\n"
                    f"Package: {pkg_name}=={pkg_version}\n"
                    f"Vulnerability: {vuln_id}{alias_str}\n"
                    f"Fixed Versions: {fix_str}\n"
                    f"Description: {description}"
                )

                tc = ET.SubElement(
                    suite,
                    "testcase",
                    classname=f"{pkg_name}=={pkg_version}",
                    name=f"[{vuln_id}] {pkg_name}=={pkg_version}",
                )
                fail_el = ET.SubElement(tc, "failure", type="vulnerability", message=summary)
                fail_el.text = detail

                if vuln_id not in sarif_rules:
                    sarif_rules[vuln_id] = {
                        "id": vuln_id,
                        "name": f"PythonPackageVulnerability_{vuln_id.replace('-', '_')}",
                        "shortDescription": {"text": f"{vuln_id}{alias_str} in {pkg_name}"},
                        "fullDescription": {"text": description[:1000]},
                        "defaultConfiguration": {"level": "error"},
                    }

                sarif_results.append(
                    {
                        "ruleId": vuln_id,
                        "level": "error",
                        "message": {"text": f"{summary} — {description}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": label},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                )

        suite.set("tests", str(suite_tests))
        suite.set("failures", str(suite_failures))
        suite.set("skipped", str(suite_skipped))
        suite.set("errors", "0")

    junit_out.parent.mkdir(parents=True, exist_ok=True)
    tree = ET.ElementTree(testsuites)
    ET.indent(tree, space="  ")
    tree.write(junit_out, encoding="utf-8", xml_declaration=True)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pip-audit",
                        "informationUri": "https://pypi.org/project/pip-audit/",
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
        f"[pip-audit] Audited {total_packages} package entries across {len(inputs)} lockfile(s): "
        f"{total_vulns} vulnerability finding(s)"
    )
    return 1 if total_vulns > 0 else 0


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) < 3:
        sys.exit(
            "Usage: pip_audit_to_reports.py <output-junit.xml> <output.sarif> "
            "<label=pip-audit.json> [<label2=pip-audit2.json> ...]"
        )
    junit_out = Path(args[0])
    sarif_out = Path(args[1])
    inputs = [parse_input_arg(a) for a in args[2:]]
    return convert_pip_audit_reports(inputs, junit_out, sarif_out)


if __name__ == "__main__":
    sys.exit(main())
