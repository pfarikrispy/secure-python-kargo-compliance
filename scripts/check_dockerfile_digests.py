#!/usr/bin/env python3
"""Verify that all Dockerfiles (Dockerfile, Dockerfile.*, *.Dockerfile) pin FROM images by @sha256 digest.

Emits BOTH JUnit XML and SARIF 2.1.0 reports and exits with code 1 if any external
FROM image is missing an immutable @sha256:<64-hex> digest.
"""

from __future__ import annotations

import json
import os
import re
import sys
import xml.etree.ElementTree as ET  # nosec B405 # serializes outgoing JUnit XML only; never parses XML
from dataclasses import dataclass
from pathlib import Path

SHA256_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(?P<image>\S+)(?:\s+AS\s+(?P<alias>\S+))?",
    re.IGNORECASE,
)
SKIP_DIRS = {".git", ".venv", "venv", "reports", "__pycache__", ".pytest_cache", "node_modules"}


@dataclass
class FromCheck:
    rel_path: str
    line: int
    image: str
    passed: bool
    message: str


def is_dockerfile(path: Path) -> bool:
    name = path.name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def find_dockerfiles(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            if is_dockerfile(p):
                found.append(p)
    return found


def check_dockerfile(path: Path, root: Path) -> list[FromCheck]:
    rel = path.relative_to(root).as_posix()
    checks: list[FromCheck] = []
    stage_aliases: set[str] = set()

    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        match = FROM_RE.match(raw)
        if not match:
            continue

        image = match.group("image")
        alias = match.group("alias")
        if alias:
            stage_aliases.add(alias.lower())

        # Allow `FROM scratch` and references to earlier build stage aliases
        if image.lower() == "scratch" or image.lower() in stage_aliases:
            continue

        if SHA256_RE.search(image):
            checks.append(FromCheck(rel, lineno, image, True, f"{rel}:{lineno} pins '{image}' by SHA-256 digest"))
        else:
            checks.append(
                FromCheck(
                    rel,
                    lineno,
                    image,
                    False,
                    f"Unpinned base image '{image}' in {rel}:{lineno}. "
                    f"All Dockerfile FROM instructions must pin an immutable @sha256:<64-hex> digest.",
                )
            )
    return checks


def run_check(root: Path, junit_out: Path, sarif_out: Path) -> int:
    dockerfiles = find_dockerfiles(root)
    all_checks: list[FromCheck] = []
    for df in dockerfiles:
        all_checks.extend(check_dockerfile(df, root))

    testsuite = ET.Element("testsuite", name="dockerfile-sha256-digests")
    sarif_results: list[dict] = []
    failures = 0

    for chk in all_checks:
        tc = ET.SubElement(testsuite, "testcase", classname=chk.rel_path, name=f"line:{chk.line} -> {chk.image}")
        if not chk.passed:
            failures += 1
            fail_el = ET.SubElement(tc, "failure", type="missing-sha256-digest", message=chk.message)
            fail_el.text = chk.message
            sarif_results.append(
                {
                    "ruleId": "DOCKERFILE-DIGEST-001",
                    "level": "error",
                    "message": {"text": chk.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": chk.rel_path},
                                "region": {"startLine": chk.line},
                            }
                        }
                    ],
                }
            )

    testsuite.set("tests", str(len(all_checks)))
    testsuite.set("failures", str(failures))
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
                        "name": "dockerfile-digest-check",
                        "rules": [
                            {
                                "id": "DOCKERFILE-DIGEST-001",
                                "name": "RequireSha256ImageDigest",
                                "shortDescription": {
                                    "text": "Dockerfile FROM instruction must pin an immutable @sha256 digest."
                                },
                                "defaultConfiguration": {"level": "error"},
                            }
                        ],
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    sarif_out.parent.mkdir(parents=True, exist_ok=True)
    sarif_out.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")

    print(
        f"[dockerfile-digests] Scanned {len(dockerfiles)} Dockerfile(s), "
        f"{len(all_checks)} FROM instruction(s): {len(all_checks) - failures} pinned, {failures} unpinned"
    )
    return 1 if failures > 0 else 0


def main() -> int:
    root = Path(sys.argv[3]) if len(sys.argv) > 3 else Path(".")
    junit_out = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "reports" / "dockerfile-digests-junit.xml"
    sarif_out = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "reports" / "dockerfile-digests.sarif"
    return run_check(root, junit_out, sarif_out)


if __name__ == "__main__":
    sys.exit(main())
