"""Unit tests for scripts/generate_cbom_and_audit.py."""

import importlib.util
import json
import sys
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "generate_cbom_and_audit.py"
spec = importlib.util.spec_from_file_location("generate_cbom_and_audit", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec is not None and spec.loader is not None
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def test_real_repo_produces_valid_cbom_with_zero_weak_crypto_errors(tmp_path: Path):
    repo_root = Path(__file__).resolve().parent.parent
    cbom_out = tmp_path / "cbom.cdx.json"
    junit_out = tmp_path / "crypto-junit.xml"
    sarif_out = tmp_path / "crypto.sarif"

    components, findings = mod.scan_repository(repo_root)
    rc = mod.write_outputs("guestbook-app", components, findings, cbom_out, junit_out, sarif_out)

    assert rc == 0
    cbom = json.loads(cbom_out.read_text(encoding="utf-8"))
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    refs = {c["bom-ref"] for c in cbom["components"]}
    assert "kex-x25519mlkem768" in refs
    assert "key-ecdsa-p384" in refs
    assert "proto-tls-1.3" in refs
    assert "csprng-csrf-256" in refs


def test_flags_weak_tls_keys_and_hashes(tmp_path: Path):
    (tmp_path / "ingress.yaml").write_text(
        "ssl-protocols: TLSv1.1\nprivate-key-algorithm: RSA\nprivate-key-size: 2048\ninsecureSkipTLSVerify: true\n",
        encoding="utf-8",
    )
    (tmp_path / "legacy.py").write_text("import hashlib\nh = hashlib.md5(b'x')\n", encoding="utf-8")

    cbom_out = tmp_path / "cbom.cdx.json"
    junit_out = tmp_path / "crypto-junit.xml"
    sarif_out = tmp_path / "crypto.sarif"

    components, findings = mod.scan_repository(tmp_path)
    rc = mod.write_outputs("weak-fixture", components, findings, cbom_out, junit_out, sarif_out)

    assert rc == 1
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert {"CRYPTO-TLS-001", "CRYPTO-TLS-003", "CRYPTO-KEY-001", "CRYPTO-KEY-002", "CRYPTO-HASH-001"}.issubset(rule_ids)
