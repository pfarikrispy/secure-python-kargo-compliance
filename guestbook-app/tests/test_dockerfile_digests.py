"""Unit tests for scripts/check_dockerfile_digests.py."""

import importlib.util
import json
import sys
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "check_dockerfile_digests.py"
spec = importlib.util.spec_from_file_location("check_dockerfile_digests", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec is not None and spec.loader is not None
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def test_matches_all_dockerfile_patterns_and_passes_pinned(tmp_path: Path):
    digest = "sha256:" + "a" * 64
    (tmp_path / "Dockerfile").write_text(f"FROM cgr.dev/chainguard/python@{digest} AS builder\nFROM builder\n", encoding="utf-8")
    (tmp_path / "Dockerfile.dev").write_text(f"FROM cgr.dev/chainguard/python@{digest}\n", encoding="utf-8")
    (tmp_path / "my.Dockerfile").write_text(f"FROM cgr.dev/chainguard/python@{digest}\nFROM scratch\n", encoding="utf-8")

    junit_out = tmp_path / "reports" / "junit.xml"
    sarif_out = tmp_path / "reports" / "out.sarif"
    rc = mod.run_check(tmp_path, junit_out, sarif_out)

    assert rc == 0
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"] == []


def test_fails_unpinned_dockerfile_variants(tmp_path: Path):
    (tmp_path / "my.Dockerfile").write_text("FROM dhi.io/python:3.13\n", encoding="utf-8")
    (tmp_path / "Dockerfile.prod").write_text("FROM python:3.13-slim\n", encoding="utf-8")

    junit_out = tmp_path / "reports" / "junit.xml"
    sarif_out = tmp_path / "reports" / "out.sarif"
    rc = mod.run_check(tmp_path, junit_out, sarif_out)

    assert rc == 1
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
    assert uris == {"my.Dockerfile", "Dockerfile.prod"}
