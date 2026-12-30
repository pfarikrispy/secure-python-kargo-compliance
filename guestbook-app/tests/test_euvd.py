"""Offline unit tests for scripts/check_euvd.py (ENISA EUVD advisory checker)."""

import importlib.util
import json
import sys
from pathlib import Path

from defusedxml import ElementTree as DefusedET

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "check_euvd.py"
spec = importlib.util.spec_from_file_location("check_euvd", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec is not None and spec.loader is not None
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def test_filters_substring_false_positives_and_old_bounds(tmp_path: Path):
    lock = tmp_path / "requirements.lock"
    lock.write_text(
        "flask==3.1.3 \\\n    --hash=sha256:abc\npyyaml==6.0.5 \\\n    --hash=sha256:def\n",
        encoding="utf-8",
    )

    def fake_fetcher(path: str):
        if path == "/api/exploitedvulnerabilities":
            return []
        if "product=pyyaml" in path:
            return {
                "total": 2,
                "items": [
                    {
                        "id": "EUVD-2020-0160",
                        "baseScore": 9.8,
                        "enisaIdProduct": [{"product": {"name": "PyYAML"}, "product_version": "5.3.1"}],
                        "description": "Old PyYAML vulnerability before 5.3.1.",
                    },
                    {
                        "id": "EUVD-2020-0161",
                        "baseScore": 7.5,
                        "enisaIdProduct": [{"product": {"name": "PyYAML"}, "product_version": "<= 5.4.1"}],
                        "description": "Old PyYAML vulnerability <= 5.4.1.",
                    },
                ],
            }
        return {
            "total": 2,
            "items": [
                {
                    "id": "EUVD-2026-151891",
                    "baseScore": 8.8,
                    "enisaIdProduct": [{"product": {"name": "fts-rest-flask"}, "product_version": "< 3.14.5"}],
                    "description": "Unrelated CERN FTS3 package.",
                },
                {
                    "id": "EUVD-2023-0001",
                    "baseScore": 7.5,
                    "enisaIdProduct": [{"product": {"name": "flask"}, "product_version": "0 < 2.3.2"}],
                    "description": "Old Flask vulnerability already fixed before 3.1.3.",
                },
            ],
        }

    junit_out = tmp_path / "euvd-junit.xml"
    sarif_out = tmp_path / "euvd.sarif"
    rc = mod.run_euvd_check(lock, junit_out, sarif_out, fetcher=fake_fetcher)

    assert rc == 0
    root = DefusedET.parse(junit_out).getroot()
    assert root.attrib["tests"] == "2"
    assert root.attrib["failures"] == "0"
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"] == []


def test_reports_matching_eu_exploited_advisory_in_junit_and_sarif(tmp_path: Path):
    lock = tmp_path / "requirements.lock"
    lock.write_text("gunicorn==27.0.1 \\\n    --hash=sha256:def\n", encoding="utf-8")

    def fake_fetcher(path: str):
        if path == "/api/exploitedvulnerabilities":
            return [{"id": "EUVD-2026-99999"}]
        return {
            "total": 1,
            "items": [
                {
                    "id": "EUVD-2026-99999",
                    "aliases": "CVE-2026-99999",
                    "baseScore": 9.1,
                    "epss": 42.5,
                    "enisaIdProduct": [{"product": {"name": "gunicorn"}, "product_version": "< 27.1.0"}],
                    "description": "Simulated exploited vulnerability in Gunicorn.",
                }
            ],
        }

    junit_out = tmp_path / "euvd-junit.xml"
    sarif_out = tmp_path / "euvd.sarif"
    rc = mod.run_euvd_check(lock, junit_out, sarif_out, fetcher=fake_fetcher)

    assert rc == 1
    root = DefusedET.parse(junit_out).getroot()
    assert root.attrib["failures"] == "1"
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    res = sarif["runs"][0]["results"][0]
    assert res["ruleId"] == "EUVD-2026-99999"
    assert res["level"] == "error"
    assert "EU-EXPLOITED" in res["message"]["text"]


def test_offline_snapshot_mode_works_without_network(tmp_path: Path):
    lock = tmp_path / "requirements.lock"
    lock.write_text("flask==3.1.3 \\\n    --hash=sha256:abc\n", encoding="utf-8")
    snapshot = tmp_path / "euvd-snapshot.json"
    snapshot.write_text(
        json.dumps(
            {
                "exploited": [{"id": "EUVD-2026-77777"}],
                "advisories": [
                    {
                        "id": "EUVD-2026-77777",
                        "aliases": "CVE-2026-77777",
                        "baseScore": 8.6,
                        "epss": 12.3,
                        "enisaIdProduct": [{"product": {"name": "flask"}, "product_version": "< 3.2.0"}],
                        "description": "Offline Artifactory-mirrored EUVD advisory.",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    junit_out = tmp_path / "euvd-offline-junit.xml"
    sarif_out = tmp_path / "euvd-offline.sarif"
    rc = mod.run_euvd_check(lock, junit_out, sarif_out, fetcher=mod.make_offline_snapshot_fetcher(snapshot))
    assert rc == 1
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"][0]["ruleId"] == "EUVD-2026-77777"
