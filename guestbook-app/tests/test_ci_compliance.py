"""Unit tests for expanded GitLab CI supply-chain rules in scripts/check_trusted_registries.py."""

import importlib.util
import json
import sys
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "check_trusted_registries.py"
spec = importlib.util.spec_from_file_location("check_trusted_registries", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec is not None and spec.loader is not None
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def test_real_repo_gitlab_ci_passes_all_compliance_rules(tmp_path: Path):
    repo_root = Path(__file__).resolve().parent.parent
    rc = mod.run_compliance_check(repo_root, tmp_path / "junit.xml", tmp_path / "out.sarif")
    assert rc == 0


def test_flags_unpinned_unisolated_pipe_to_shell_and_unhashed_pip(tmp_path: Path):
    (tmp_path / "compliance").mkdir()
    (tmp_path / "compliance" / "trusted-registries.yaml").write_text(
        "trusted_registries:\n  - cgr.dev/\napproved_fallbacks:\n  docker.io/aquasec/trivy: \"approved\"\n",
        encoding="utf-8",
    )
    (tmp_path / ".gitlab-ci.yml").write_text(
        "stages:\n"
        "  - security\n"
        "bad:scan:\n"
        "  stage: security\n"
        "  image:\n"
        "    name: docker.io/aquasec/trivy:0.77.0\n"
        "  script:\n"
        "    - curl -fsSL https://example.com/install.sh | sh\n"
        "    - pip install bandit\n",
        encoding="utf-8",
    )

    junit_out = tmp_path / "junit.xml"
    sarif_out = tmp_path / "out.sarif"
    rc = mod.run_compliance_check(tmp_path, junit_out, sarif_out)
    assert rc == 1

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    error_rules = {r["ruleId"] for r in sarif["runs"][0]["results"] if r["level"] == "error"}
    assert {"CI-PIN-001", "CI-ISOLATE-001", "CI-SCRIPT-001", "CI-SCRIPT-002"} == error_rules


def test_airgap_approved_internal_registry_enforces_single_artifactory_source(tmp_path: Path):
    repo_root = Path(__file__).resolve().parent.parent

    # 1. Selecting NETWORK_PROFILE=airgapped (or hybrid) alone routes ALL images to Artifactory with 0 fallbacks!
    for profile in ("hybrid", "airgapped"):
        rc_pass = mod.run_compliance_check(
            repo_root,
            tmp_path / f"{profile}-pass-junit.xml",
            tmp_path / f"{profile}-pass.sarif",
            env_overrides={"NETWORK_PROFILE": profile},
        )
        assert rc_pass == 0
        sarif_pass = json.loads((tmp_path / f"{profile}-pass.sarif").read_text(encoding="utf-8"))
        assert sarif_pass["runs"][0]["results"] == []

    # 2. If a public registry leaks in while NETWORK_PROFILE=airgapped -> fails TRUSTED-REG-001!
    rc_fail = mod.run_compliance_check(
        repo_root,
        tmp_path / "airgap-fail-junit.xml",
        tmp_path / "airgap-fail.sarif",
        env_overrides={
            "NETWORK_PROFILE": "airgapped",
            "OCI_REGISTRY_DOCKER": "docker.io",
        },
    )
    assert rc_fail == 1
    sarif_fail = json.loads((tmp_path / "airgap-fail.sarif").read_text(encoding="utf-8"))
    assert any(r["ruleId"] == "TRUSTED-REG-001" for r in sarif_fail["runs"][0]["results"])
