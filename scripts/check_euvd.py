#!/usr/bin/env python3
"""Query ENISA's European Union Vulnerability Database (EUVD) for runtime Python dependencies.

Uses only the Python standard library (`http.client.HTTPSConnection` pinned to
`euvdservices.enisa.europa.eu`) and emits BOTH JUnit XML and SARIF 2.1.0 artifacts.
Designed as a non-blocking advisory (`allow_failure: true`) complementing Trivy and
`pip-audit` with EU NIS2/CRA vulnerability IDs (`EUVD-*`), EPSS scores, and EU-KEV
(`/api/exploitedvulnerabilities`) correlation.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import ssl
import sys
import urllib.parse
import xml.etree.ElementTree as ET  # nosec B405 # serializes outgoing JUnit XML only; never parses XML
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

DEFAULT_EUVD_HOST = "euvdservices.enisa.europa.eu"
PKG_PIN_RE = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s\\;]+)")


@dataclass
class EuvdFinding:
    package: str
    installed_version: str
    euvd_id: str
    aliases: str
    base_score: float
    epss: float | None
    exploited: bool
    product_version: str
    description: str


def parse_locked_packages(lock_path: Path) -> list[tuple[str, str]]:
    if not lock_path.exists():
        return []
    packages: list[tuple[str, str]] = []
    for raw in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("--"):
            continue
        match = PKG_PIN_RE.match(line)
        if match:
            packages.append((match.group(1).lower(), match.group(2)))
    return packages


def fetch_euvd_json(path_and_query: str, timeout: int = 15) -> dict | list:
    host = os.environ.get("EUVD_API_HOST", DEFAULT_EUVD_HOST).strip() or DEFAULT_EUVD_HOST
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(host, timeout=timeout, context=context)
    try:
        conn.request(
            "GET",
            path_and_query,
            headers={
                "User-Agent": "guestbook-app-euvd-advisory/6.0.0",
                "Accept": "application/json",
            },
        )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        if resp.status != 200:
            raise OSError(f"ENISA EUVD ({host}) returned HTTP {resp.status} for {path_and_query}")
        return json.loads(body)
    finally:
        conn.close()


def make_offline_snapshot_fetcher(snapshot_path: Path) -> Callable[[str], dict | list]:
    """Build an air-gapped fetcher backed by an Artifactory-mirrored EUVD JSON snapshot."""
    data = json.loads(snapshot_path.read_text(encoding="utf-8"))
    exploited = data.get("exploited", [])
    advisories = data.get("advisories", [])

    def _offline_fetcher(path_and_query: str) -> dict | list:
        if path_and_query == "/api/exploitedvulnerabilities":
            return exploited
        parsed = urllib.parse.urlparse(path_and_query)
        params = urllib.parse.parse_qs(parsed.query)
        product = (params.get("product") or [""])[0].lower()
        min_score = float((params.get("fromScore") or ["0.0"])[0])
        matched = [
            item
            for item in advisories
            if isinstance(item, dict)
            and float(item.get("baseScore") or 0.0) >= min_score
            and any(
                product in str((entry.get("product") or {}).get("name") or "").lower()
                for entry in (item.get("enisaIdProduct") or [])
                if isinstance(entry, dict)
            )
        ]
        return {"items": matched, "total": len(matched)}

    return _offline_fetcher


def _extract_exact_product_version(item: dict, pkg_name: str) -> str | None:
    """Return matched product_version string if item explicitly lists `pkg_name` as an exact product."""
    products = item.get("enisaIdProduct") or []
    for entry in products:
        prod = entry.get("product") if isinstance(entry, dict) else None
        name = (prod.get("name") if isinstance(prod, dict) else "") or ""
        if name.strip().lower() == pkg_name.lower():
            return str(entry.get("product_version") or "unspecified")
    return None


def _parse_ver_tuple(ver: str) -> tuple[int, ...] | None:
    match = re.match(r"^v?(\d+(?:\.\d+)+)", ver.strip())
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _version_possibly_affected(installed_version: str, product_version: str) -> bool:
    """Conservative filter: skip advisories whose explicit upper bound is clearly older than installed."""
    pv = product_version.strip().lower()
    if not pv or pv in ("n/a", "unspecified", "unknown", "*"):
        return True
    if installed_version.lower() == pv:
        return True

    inst = _parse_ver_tuple(installed_version)
    if inst is None:
        return True

    # Handle explicit `<= X.Y.Z` upper bounds
    lte_match = re.search(r"<=\s*v?(\d+(?:\.\d+)+)", pv)
    if lte_match:
        bound = _parse_ver_tuple(lte_match.group(1))
        if bound is not None and inst > bound:
            return False
        return True

    # Handle explicit `< X.Y.Z`, `before X.Y.Z`, or `prior to X.Y.Z` bounds
    lt_match = re.search(r"(?:<|before|prior to)\s*v?(\d+(?:\.\d+)+)", pv)
    if lt_match:
        bound = _parse_ver_tuple(lt_match.group(1))
        if bound is not None and inst >= bound:
            return False
        return True

    # Handle single fixed/affected version string (e.g. EUVD-2020-0160 records "5.3.1")
    exact_match = re.fullmatch(r"v?(\d+(?:\.\d+)+)", pv)
    if exact_match:
        bound = _parse_ver_tuple(exact_match.group(1))
        if bound is not None and inst > bound:
            return False

    return True


def run_euvd_check(
    lock_path: Path,
    junit_out: Path,
    sarif_out: Path,
    min_score: float = 7.0,
    fetcher: Callable[[str], dict | list] = fetch_euvd_json,
) -> int:
    packages = parse_locked_packages(lock_path)
    testsuite = ET.Element("testsuite", name="enisa-euvd-advisory")
    sarif_rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    findings: list[EuvdFinding] = []
    api_errors = 0

    exploited_ids: set[str] = set()
    try:
        exploited_raw = fetcher("/api/exploitedvulnerabilities")
        if isinstance(exploited_raw, list):
            for entry in exploited_raw:
                if isinstance(entry, dict) and entry.get("id"):
                    exploited_ids.add(str(entry["id"]))
    except (OSError, json.JSONDecodeError) as exc:
        api_errors += 1
        tc = ET.SubElement(testsuite, "testcase", classname="enisa-euvd", name="exploited-vulnerabilities-feed")
        ET.SubElement(tc, "skipped", type="euvd-unavailable", message=str(exc))

    for pkg_name, pkg_ver in packages:
        query = urllib.parse.urlencode({"product": pkg_name, "fromScore": f"{min_score:.1f}", "size": "20"})
        try:
            payload = fetcher(f"/api/search?{query}")
        except (OSError, json.JSONDecodeError) as exc:
            api_errors += 1
            tc = ET.SubElement(testsuite, "testcase", classname=lock_path.name, name=f"{pkg_name}=={pkg_ver}")
            ET.SubElement(tc, "skipped", type="euvd-unavailable", message=str(exc))
            continue

        items = payload.get("items", []) if isinstance(payload, dict) else []
        pkg_findings: list[EuvdFinding] = []

        for item in items:
            if not isinstance(item, dict):
                continue
            matched_ver = _extract_exact_product_version(item, pkg_name)
            if matched_ver is None:
                continue
            if not _version_possibly_affected(pkg_ver, matched_ver):
                continue

            euvd_id = str(item.get("id") or "EUVD-UNKNOWN")
            aliases = str(item.get("aliases") or "").strip().replace("\n", ", ")
            score = float(item.get("baseScore") or 0.0)
            epss_val = float(item["epss"]) if item.get("epss") is not None else None
            is_exploited = bool(item.get("exploitedSince")) or euvd_id in exploited_ids
            desc = " ".join(str(item.get("description") or "").split())[:300]

            pkg_findings.append(
                EuvdFinding(
                    package=pkg_name,
                    installed_version=pkg_ver,
                    euvd_id=euvd_id,
                    aliases=aliases,
                    base_score=score,
                    epss=epss_val,
                    exploited=is_exploited,
                    product_version=matched_ver,
                    description=desc,
                )
            )

        if not pkg_findings:
            ET.SubElement(testsuite, "testcase", classname=lock_path.name, name=f"{pkg_name}=={pkg_ver}")
            continue

        for f in pkg_findings:
            findings.append(f)
            kev_tag = " [EU-EXPLOITED]" if f.exploited else ""
            epss_str = f", EPSS {f.epss}%" if f.epss is not None else ""
            alias_str = f" ({f.aliases})" if f.aliases else ""
            summary = (
                f"{f.package}=={f.installed_version}: {f.euvd_id}{alias_str} "
                f"[CVSS {f.base_score:.1f}{epss_str}]{kev_tag} — affected range: {f.product_version}"
            )
            tc = ET.SubElement(
                testsuite,
                "testcase",
                classname=f"{f.package}=={f.installed_version}",
                name=f"[{f.euvd_id}] {f.package}=={f.installed_version}",
            )
            fail_el = ET.SubElement(tc, "failure", type="euvd-advisory", message=summary)
            fail_el.text = f"{summary}\n{f.description}"

            level = "error" if f.exploited else "warning"
            if f.euvd_id not in sarif_rules:
                sarif_rules[f.euvd_id] = {
                    "id": f.euvd_id,
                    "name": f"EnisaEuvd_{f.euvd_id.replace('-', '_')}",
                    "shortDescription": {"text": f"ENISA EUVD advisory {f.euvd_id}{alias_str}"},
                    "helpUri": f"https://euvd.enisa.europa.eu/enisa/{f.euvd_id}",
                    "defaultConfiguration": {"level": level},
                }

            sarif_results.append(
                {
                    "ruleId": f.euvd_id,
                    "level": level,
                    "message": {"text": f"{summary} — {f.description}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": lock_path.name},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

    total_tests = len(testsuite.findall("testcase"))
    testsuite.set("tests", str(total_tests))
    testsuite.set("failures", str(len(findings)))
    testsuite.set("skipped", str(api_errors))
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
                        "name": "enisa-euvd-advisory",
                        "informationUri": "https://euvd.enisa.europa.eu/",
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
        f"[enisa-euvd] Checked {len(packages)} runtime package(s) against ENISA EUVD (CVSS >= {min_score:.1f}): "
        f"{len(findings)} advisory finding(s), {api_errors} API skip(s)"
    )
    return 1 if findings else 0


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    junit_out = Path(args[0]) if len(args) > 0 else Path("reports/euvd-junit.xml")
    sarif_out = Path(args[1]) if len(args) > 1 else Path("reports/euvd.sarif")
    lock_path = Path(args[2]) if len(args) > 2 else Path("requirements.lock")
    snapshot_env = os.environ.get("EUVD_OFFLINE_SNAPSHOT", "").strip()
    fetcher = make_offline_snapshot_fetcher(Path(snapshot_env)) if snapshot_env else fetch_euvd_json
    return run_euvd_check(lock_path, junit_out, sarif_out, fetcher=fetcher)


if __name__ == "__main__":
    sys.exit(main())
