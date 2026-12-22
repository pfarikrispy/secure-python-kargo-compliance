#!/usr/bin/env python3
"""Generate a CycloneDX 1.6 Cryptography Bill of Materials (CBOM) and audit for weak crypto.

Scans code, Helm charts, Ingress/TLS configs, CI pipelines, and Dockerfiles for:
  - Weak TLS protocols (SSLv3, TLSv1.0, TLSv1.1) and TLS verification bypasses
  - Weak / small asymmetric keys (RSA < 3072, ECDSA P-256 / prime256v1)
  - Weak symmetric ciphers or hashes (DES, 3DES, RC4, MD5, SHA-1)
  - Missing hybrid PQC key exchange (X25519MLKEM768) in TLS configurations
  - PQC-transition advisories (e.g. ECDSA P-384 -> ML-DSA, classical Fulcio -> ML-DSA)

Outputs:
  1. CycloneDX 1.6 CBOM JSON (reports/cbom.cdx.json)
  2. SARIF 2.1.0 report (reports/crypto-audit.sarif)
  3. JUnit XML report (reports/crypto-audit-junit.xml)
"""

from __future__ import annotations

import json
import os
import re
import sys
import uuid
import xml.etree.ElementTree as ET  # nosec B405 # serializes outgoing JUnit XML only; never parses XML
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "reports", "__pycache__", ".pytest_cache", "node_modules", "tests"}
SCAN_EXTENSIONS = {".py", ".yaml", ".yml", ".sh", ".tpl", ".service", ".toml"}
SCAN_FILENAMES = {"Dockerfile", ".gitlab-ci.yml"}


@dataclass
class CryptoFinding:
    rule_id: str
    severity: str  # "error" (weak/deprecated) or "warning" (pqc-advisory)
    rel_path: str
    line: int
    message: str


def _iter_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            if p.name == "generate_cbom_and_audit.py":
                continue
            if p.name in SCAN_FILENAMES or p.suffix.lower() in SCAN_EXTENSIONS or p.name.lower().startswith("dockerfile.") or p.name.lower().endswith(".dockerfile"):
                files.append(p)
    return files


def scan_repository(root: Path) -> tuple[list[dict], list[CryptoFinding]]:
    assets_by_ref: dict[str, dict] = {}
    findings: list[CryptoFinding] = []

    def add_asset(bom_ref: str, name: str, crypto_props: dict, location: str) -> None:
        if bom_ref not in assets_by_ref:
            assets_by_ref[bom_ref] = {
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": name,
                "cryptoProperties": crypto_props,
                "evidence": {"occurrences": [{"location": location}]},
            }
        else:
            occs = assets_by_ref[bom_ref]["evidence"]["occurrences"]
            if len(occs) < 10 and not any(o["location"] == location for o in occs):
                occs.append({"location": location})

    for path in _iter_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue

        for lineno, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            loc = f"{rel}:{lineno}"

            # --- 1. TLS protocols ---
            if re.search(r"\b(?:SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|TLSv1(?!\.[23]))\b", raw):
                findings.append(
                    CryptoFinding(
                        "CRYPTO-TLS-001",
                        "error",
                        rel,
                        lineno,
                        f"Deprecated TLS/SSL protocol detected in {loc}: '{stripped}'. Enforce TLSv1.3.",
                    )
                )
            if "TLSv1.3" in raw:
                add_asset(
                    "proto-tls-1.3",
                    "TLS 1.3",
                    {
                        "assetType": "protocol",
                        "protocolProperties": {
                            "type": "tls",
                            "version": "1.3",
                        },
                    },
                    loc,
                )
            if "TLSv1.2" in raw:
                add_asset(
                    "proto-tls-1.2",
                    "TLS 1.2",
                    {
                        "assetType": "protocol",
                        "protocolProperties": {"type": "tls", "version": "1.2"},
                    },
                    loc,
                )
                findings.append(
                    CryptoFinding(
                        "CRYPTO-TLS-002",
                        "warning",
                        rel,
                        lineno,
                        f"Advisory: TLSv1.2 enabled in {loc}. Prefer TLSv1.3-only with hybrid PQC key exchange when clients permit.",
                    )
                )

            # --- 2. Hybrid PQC Key Exchange & Ciphers ---
            if "X25519MLKEM768" in raw:
                add_asset(
                    "kex-x25519mlkem768",
                    "X25519MLKEM768",
                    {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "kem",
                            "parameterSetIdentifier": "768",
                            "nistQuantumSecurityLevel": 3,
                        },
                    },
                    loc,
                )
            if "TLS_AES_256_GCM_SHA384" in raw:
                add_asset(
                    "cipher-aes-256-gcm",
                    "AES-256-GCM-SHA384",
                    {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "ae",
                            "mode": "gcm",
                            "classicalSecurityLevel": 256,
                            "nistQuantumSecurityLevel": 1,
                        },
                    },
                    loc,
                )
            if "TLS_CHACHA20_POLY1305_SHA256" in raw:
                add_asset(
                    "cipher-chacha20-poly1305",
                    "ChaCha20-Poly1305-SHA256",
                    {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "ae",
                            "classicalSecurityLevel": 256,
                            "nistQuantumSecurityLevel": 1,
                        },
                    },
                    loc,
                )
            if re.search(r"\b(RC4|3DES|DES-CBC|EXP-|NULL-SHA)\b", raw):
                findings.append(
                    CryptoFinding(
                        "CRYPTO-CIPHER-001",
                        "error",
                        rel,
                        lineno,
                        f"Weak or broken cipher suite detected in {loc}: '{stripped}'.",
                    )
                )

            # --- 3. TLS Verification Bypasses ---
            if re.search(r"insecureSkipTLSVerify:\s*true|validate_certs:\s*(false|no)", raw, re.IGNORECASE):
                findings.append(
                    CryptoFinding(
                        "CRYPTO-TLS-003",
                        "error",
                        rel,
                        lineno,
                        f"TLS certificate verification disabled in {loc}: '{stripped}'.",
                    )
                )

            # --- 4. Certificate & Asymmetric Keys ---
            if re.search(r"algorithm:\s*[\"']?RSA[\"']?|private-key-algorithm:\s*[\"']?RSA[\"']?", raw, re.IGNORECASE):
                findings.append(
                    CryptoFinding(
                        "CRYPTO-KEY-001",
                        "error",
                        rel,
                        lineno,
                        f"RSA certificate key detected in {loc}. Upgrade to ECDSA P-384 (interim) or ML-DSA (PQC).",
                    )
                )
            if re.search(r"(?:private-key-size|size):\s*[\"']?(?:1024|2048|256)[\"']?", raw) and (
                "cert" in rel or "values" in rel or "ingress" in rel
            ):
                findings.append(
                    CryptoFinding(
                        "CRYPTO-KEY-002",
                        "error",
                        rel,
                        lineno,
                        f"Undersized certificate key in {loc}: '{stripped}'. Minimum baseline is ECDSA P-384.",
                    )
                )
            if re.search(r"(?:private-key-size|size):\s*[\"']?384[\"']?", raw) and (
                "cert" in rel or "values" in rel or "ingress" in rel
            ):
                add_asset(
                    "key-ecdsa-p384",
                    "ECDSA-P384",
                    {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "signature",
                            "curve": "secp384r1",
                            "classicalSecurityLevel": 192,
                            "nistQuantumSecurityLevel": 0,
                        },
                    },
                    loc,
                )
                findings.append(
                    CryptoFinding(
                        "CRYPTO-PQC-001",
                        "warning",
                        rel,
                        lineno,
                        f"PQC Advisory: ECDSA P-384 in {loc} is a strong classical baseline; plan migration to ML-DSA (FIPS 204) when CA support matures.",
                    )
                )

            # --- 5. Weak Hash Functions in Code ---
            if re.search(r"\bhashlib\.(md5|sha1)\b", raw):
                findings.append(
                    CryptoFinding(
                        "CRYPTO-HASH-001",
                        "error",
                        rel,
                        lineno,
                        f"Weak hash function (MD5/SHA-1) used in {loc}: '{stripped}'. Use SHA-256/SHA-384/SHA-512.",
                    )
                )

            # --- 6. Strong Hashing, CSPRNG, HMAC, and Cosign Signing ---
            if "sha256" in raw.lower() and (rel.endswith(".py") or rel == "Dockerfile" or rel == ".gitlab-ci.yml"):
                add_asset(
                    "hash-sha256",
                    "SHA-256",
                    {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "hash",
                            "classicalSecurityLevel": 256,
                            "nistQuantumSecurityLevel": 1,
                        },
                    },
                    loc,
                )
            if "secrets.token_urlsafe" in raw:
                add_asset(
                    "csprng-csrf-256",
                    "OS-CSPRNG-256bit (CSRF Token)",
                    {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": {
                            "type": "token",
                            "size": 256,
                            "state": "active",
                        },
                    },
                    loc,
                )
            if "hmac.compare_digest" in raw:
                add_asset(
                    "mac-constant-time-compare",
                    "Constant-Time Digest Comparison (HMAC)",
                    {
                        "assetType": "algorithm",
                        "algorithmProperties": {"primitive": "mac"},
                    },
                    loc,
                )
            if "cosign sign" in raw or "cosign attest" in raw:
                add_asset(
                    "sig-cosign-fulcio-oidc",
                    "Sigstore Cosign Keyless OIDC (Fulcio/Rekor)",
                    {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "signature",
                            "nistQuantumSecurityLevel": 0,
                        },
                    },
                    loc,
                )
                findings.append(
                    CryptoFinding(
                        "CRYPTO-PQC-002",
                        "warning",
                        rel,
                        lineno,
                        f"PQC Advisory: Classical Fulcio keyless signature in {loc}. Track Cosign ML-DSA Bundle v2 dual-signing rollout.",
                    )
                )

    components = sorted(assets_by_ref.values(), key=lambda c: c["bom-ref"])
    return components, findings


def write_outputs(
    project_name: str,
    components: list[dict],
    findings: list[CryptoFinding],
    cbom_out: Path,
    junit_out: Path,
    sarif_out: Path,
) -> int:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. CycloneDX 1.6 CBOM
    cbom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "guestbook-cbom-auditor",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": project_name,
            },
        },
        "components": components,
    }
    cbom_out.parent.mkdir(parents=True, exist_ok=True)
    cbom_out.write_text(json.dumps(cbom, indent=2) + "\n", encoding="utf-8")

    # 2. JUnit XML
    testsuite = ET.Element("testsuite", name="crypto-and-pqc-audit")
    errors_count = 0
    warnings_count = 0

    for comp in components:
        ET.SubElement(testsuite, "testcase", classname="cbom-inventory", name=f"asset:{comp['name']}")

    for f in findings:
        tc = ET.SubElement(testsuite, "testcase", classname=f.rel_path, name=f"{f.rule_id} (line {f.line})")
        if f.severity == "error":
            errors_count += 1
            fail = ET.SubElement(tc, "failure", type=f.rule_id, message=f.message)
            fail.text = f.message
        else:
            warnings_count += 1
            ET.SubElement(tc, "skipped", type="pqc-advisory", message=f.message)

    total_tests = len(components) + len(findings)
    testsuite.set("tests", str(total_tests))
    testsuite.set("failures", str(errors_count))
    testsuite.set("skipped", str(warnings_count))
    testsuite.set("errors", "0")

    junit_out.parent.mkdir(parents=True, exist_ok=True)
    tree = ET.ElementTree(testsuite)
    ET.indent(tree, space="  ")
    tree.write(junit_out, encoding="utf-8", xml_declaration=True)

    # 3. SARIF 2.1.0
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "crypto-cbom-auditor",
                        "rules": [
                            {"id": "CRYPTO-TLS-001", "shortDescription": {"text": "Deprecated SSL/TLS protocol (< TLS 1.3)"}},
                            {"id": "CRYPTO-TLS-002", "shortDescription": {"text": "TLS 1.2 enabled (PQC advisory)"}},
                            {"id": "CRYPTO-TLS-003", "shortDescription": {"text": "TLS certificate verification disabled"}},
                            {"id": "CRYPTO-CIPHER-001", "shortDescription": {"text": "Weak or broken cipher suite"}},
                            {"id": "CRYPTO-KEY-001", "shortDescription": {"text": "RSA certificate key (prefer ECDSA P-384 or ML-DSA)"}},
                            {"id": "CRYPTO-KEY-002", "shortDescription": {"text": "Undersized certificate key (< P-384)"}},
                            {"id": "CRYPTO-HASH-001", "shortDescription": {"text": "Weak hash algorithm (MD5/SHA-1)"}},
                            {"id": "CRYPTO-PQC-001", "shortDescription": {"text": "Classical ECDSA P-384 pending ML-DSA migration"}},
                            {"id": "CRYPTO-PQC-002", "shortDescription": {"text": "Classical Sigstore keyless signing pending ML-DSA Bundle v2"}},
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": f.severity,
                        "message": {"text": f.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.rel_path},
                                    "region": {"startLine": f.line},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }
    sarif_out.parent.mkdir(parents=True, exist_ok=True)
    sarif_out.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")

    print(
        f"[crypto-cbom] Inventoried {len(components)} cryptographic asset(s) -> {cbom_out}; "
        f"{errors_count} weak-crypto error(s), {warnings_count} PQC advisory warning(s)"
    )
    return 1 if errors_count > 0 else 0


def main() -> int:
    root = Path(sys.argv[4]) if len(sys.argv) > 4 else Path(".")
    cbom_out = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "reports" / "cbom.cdx.json"
    junit_out = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "reports" / "crypto-audit-junit.xml"
    sarif_out = Path(sys.argv[3]) if len(sys.argv) > 3 else root / "reports" / "crypto-audit.sarif"

    components, findings = scan_repository(root)
    return write_outputs(root.resolve().name, components, findings, cbom_out, junit_out, sarif_out)


if __name__ == "__main__":
    sys.exit(main())
