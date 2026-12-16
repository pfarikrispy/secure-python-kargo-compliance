"""Unit tests for scripts/generate_slsa_provenance.py."""

import importlib.util
import sys
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "generate_slsa_provenance.py"
spec = importlib.util.spec_from_file_location("generate_slsa_provenance", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec is not None and spec.loader is not None
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def test_generates_slsa_v1_predicate_with_resolved_deps():
    repo_root = Path(__file__).resolve().parent.parent
    predicate = mod.build_slsa_v1_predicate(
        root=repo_root,
        artifact_type="container-image",
        env={
            "CI_PROJECT_URL": "https://gitlab.com/example-group/guestbook-app",
            "CI_COMMIT_SHA": "abcdef1234567890abcdef1234567890abcdef12",
            "CI_COMMIT_TAG": "v3.0.0",
            "CI_PIPELINE_URL": "https://gitlab.com/example-group/guestbook-app/-/pipelines/42",
        },
    )

    bd = predicate["buildDefinition"]
    assert bd["externalParameters"]["ref"] == "v3.0.0"
    assert bd["externalParameters"]["artifactType"] == "container-image"

    uris = [d["uri"] for d in bd["resolvedDependencies"]]
    assert any(u.startswith("pkg:oci/cgr.dev/chainguard/python") for u in uris)
    assert "file:requirements.lock" in uris
    assert "file:charts/guestbook/Chart.yaml" in uris
    assert predicate["runDetails"]["metadata"]["invocationId"].endswith("/pipelines/42")
