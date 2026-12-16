#!/usr/bin/env python3
"""Check container images in .gitlab-ci.yml (and Dockerfile) against trusted hardened registries.

Emits BOTH JUnit XML and SARIF 2.1.0 reports so dev teams see:
  - PASS: Image comes from a trusted hardened registry (dhi.io/, cgr.dev/, registry.gitlab.com/)
  - WARNING (advisory): Image is a documented fallback in compliance/trusted-registries.yaml
  - ERROR (fail): Image comes from an untrusted or undocumented registry
"""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ImageRef:
    source_file: str
    line: int
    context: str
    image: str


def load_policy(policy_path: Path) -> tuple[list[str], dict[str, str]]:
    trusted: list[str] = []
    fallbacks: dict[str, str] = {}
    section: str | None = None

    for raw in policy_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "trusted_registries:":
            section = "trusted"
            continue
        if line == "approved_fallbacks:":
            section = "fallbacks"
            continue
        if section == "trusted" and line.startswith("- "):
            trusted.append(line[2:].strip().strip("\"'"))
        elif section == "fallbacks" and ":" in line:
            key, val = line.split(":", 1)
            fallbacks[key.strip().strip("\"'")] = val.strip().strip("\"'")

    return trusted, fallbacks


def scan_gitlab_ci(ci_path: Path) -> list[ImageRef]:
    refs: list[ImageRef] = []
    if not ci_path.exists():
        return refs

    current_job = "global"
    in_image_block = False
    lines = ci_path.read_text(encoding="utf-8").splitlines()

    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # Top-level YAML key (job or keyword — preserve colons inside job names like lint:hadolint)
        if not raw.startswith(" ") and not raw.startswith("\t") and stripped.endswith(":"):
            key = stripped[:-1].strip()
            if key not in ("stages", "variables", "default", "workflow", "include"):
                current_job = key
            in_image_block = False
            continue

        # Indented `image: <ref>` or `image:` block
        img_match = re.match(r"^\s{2}image:\s*(.*)$", raw)
        if img_match:
            val = img_match.group(1).strip().strip("\"'")
            if val:
                refs.append(ImageRef(ci_path.name, lineno, f"job:{current_job}", val))
                in_image_block = False
            else:
                in_image_block = True
            continue

        if in_image_block:
            name_match = re.match(r"^\s{4}name:\s*(.+)$", raw)
            if name_match:
                val = name_match.group(1).strip().strip("\"'")
                refs.append(ImageRef(ci_path.name, lineno, f"job:{current_job}", val))
                in_image_block = False
            elif not raw.startswith("    "):
                in_image_block = False

    return refs


def scan_dockerfile(dockerfile_path: Path) -> list[ImageRef]:
    refs: list[ImageRef] = []
    if not dockerfile_path.exists():
        return refs

    for lineno, raw in enumerate(dockerfile_path.read_text(encoding="utf-8").splitlines(), start=1):
        match = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", raw, re.IGNORECASE)
        if match:
            img = match.group(1)
            if img.lower() != "scratch":
                refs.append(ImageRef(dockerfile_path.name, lineno, "Dockerfile:FROM", img))
    return refs


def evaluate(
    refs: list[ImageRef],
    trusted: list[str],
    fallbacks: dict[str, str],
    junit_out: Path,
    sarif_out: Path,
) -> int:
    testsuite = ET.Element("testsuite", name="trusted-container-registries")
    sarif_results: list[dict] = []

    total = 0
    failures = 0
    skipped = 0

    for ref in refs:
        total += 1
        repo_only = ref.image.split("@", 1)[0].split(":", 1)[0]
        tc_name = f"{ref.context} -> {ref.image}"
        tc = ET.SubElement(testsuite, "testcase", classname=ref.source_file, name=tc_name)

        if any(ref.image.startswith(prefix) for prefix in trusted):
            continue

        fallback_reason = next(
            (reason for prefix, reason in fallbacks.items() if repo_only == prefix or ref.image.startswith(prefix + ":")),
            None,
        )

        if fallback_reason is not None:
            skipped += 1
            msg = (
                f"Advisory: '{ref.image}' in {ref.context} uses a fallback registry instead of "
                f"dhi.io/cgr.dev. Approved exception: {fallback_reason}"
            )
            ET.SubElement(tc, "skipped", type="approved-fallback", message=msg)
            sarif_results.append(
                {
                    "ruleId": "TRUSTED-REG-002",
                    "level": "warning",
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": ref.source_file},
                                "region": {"startLine": ref.line},
                            }
                        }
                    ],
                }
            )
        else:
            failures += 1
            msg = (
                f"Untrusted image '{ref.image}' in {ref.context} ({ref.source_file}:{ref.line}). "
                f"Must use a hardened registry ({', '.join(trusted)}) or be explicitly documented "
                f"in compliance/trusted-registries.yaml."
            )
            fail_el = ET.SubElement(tc, "failure", type="untrusted-registry", message=msg)
            fail_el.text = msg
            sarif_results.append(
                {
                    "ruleId": "TRUSTED-REG-001",
                    "level": "error",
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": ref.source_file},
                                "region": {"startLine": ref.line},
                            }
                        }
                    ],
                }
            )

    testsuite.set("tests", str(total))
    testsuite.set("failures", str(failures))
    testsuite.set("skipped", str(skipped))
    testsuite.set("errors", "0")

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
                        "name": "trusted-registry-compliance",
                        "rules": [
                            {
                                "id": "TRUSTED-REG-001",
                                "name": "UntrustedContainerRegistry",
                                "shortDescription": {
                                    "text": "Container image does not originate from a trusted hardened registry (dhi.io or cgr.dev)."
                                },
                                "defaultConfiguration": {"level": "error"},
                            },
                            {
                                "id": "TRUSTED-REG-002",
                                "name": "ApprovedFallbackContainerRegistry",
                                "shortDescription": {
                                    "text": "Container image uses an approved fallback registry pending a free dhi.io or cgr.dev equivalent."
                                },
                                "defaultConfiguration": {"level": "warning"},
                            },
                        ],
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    sarif_out.parent.mkdir(parents=True, exist_ok=True)
    sarif_out.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")

    passed = total - failures - skipped
    print(
        f"[trusted-registries] Checked {total} image(s): "
        f"{passed} hardened (dhi.io/cgr.dev), {skipped} approved fallback(s), {failures} untrusted"
    )
    return 1 if failures > 0 else 0


def main() -> int:
    root = Path(".")
    policy_path = root / "compliance" / "trusted-registries.yaml"
    junit_out = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "reports" / "trusted-registries-junit.xml"
    sarif_out = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "reports" / "trusted-registries.sarif"

    trusted, fallbacks = load_policy(policy_path)
    refs = scan_gitlab_ci(root / ".gitlab-ci.yml") + scan_dockerfile(root / "Dockerfile")
    return evaluate(refs, trusted, fallbacks, junit_out, sarif_out)


if __name__ == "__main__":
    sys.exit(main())
