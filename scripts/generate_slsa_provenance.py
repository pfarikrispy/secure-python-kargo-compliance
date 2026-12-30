#!/usr/bin/env python3
"""Generate a SLSA v1.0 Provenance predicate (https://slsa.dev/provenance/v1) using stdlib only.

Records the GitLab CI build definition, external parameters (repo, ref, commit, artifact),
and resolved dependencies (Dockerfile @sha256 base images + requirements.lock SHA-256).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

FROM_DIGEST_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(?P<repo>[^\s@]+)@sha256:(?P<digest>[0-9a-f]{64})",
    re.IGNORECASE,
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _expand_dockerfile_vars(value: str, variables: dict[str, str]) -> str:
    def _repl(match: re.Match[str]) -> str:
        key = match.group(1) or match.group(2)
        return variables.get(key, match.group(0))

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _repl, value)


def collect_resolved_dependencies(root: Path, env: dict[str, str] | None = None) -> list[dict]:
    deps: list[dict] = []

    dockerfile = root / "Dockerfile"
    if dockerfile.exists():
        df_args: dict[str, str] = {}
        for raw in dockerfile.read_text(encoding="utf-8").splitlines():
            arg_m = re.match(r"^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(.+)$", raw, re.IGNORECASE)
            if arg_m:
                df_args[arg_m.group(1)] = arg_m.group(2).strip().strip("\"'")
                continue
            m = FROM_DIGEST_RE.match(raw)
            if m:
                effective = {**df_args, **(env or {})}
                resolved_repo = _expand_dockerfile_vars(m.group("repo"), effective)
                deps.append(
                    {
                        "uri": f"pkg:oci/{resolved_repo}",
                        "digest": {"sha256": m.group("digest")},
                    }
                )

    for rel in ("uv.lock", "requirements.lock", "pyproject.toml", "charts/guestbook/Chart.yaml"):
        p = root / rel
        if p.exists():
            deps.append(
                {
                    "uri": f"file:{rel}",
                    "digest": {"sha256": _sha256_file(p)},
                }
            )

    return deps


def build_slsa_v1_predicate(
    root: Path,
    artifact_type: str = "container-image",
    env: dict[str, str] | None = None,
) -> dict:
    e = env if env is not None else dict(os.environ)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    repo_url = e.get("CI_PROJECT_URL", "https://gitlab.com/example-group/guestbook-app")
    commit_sha = e.get("CI_COMMIT_SHA", "0000000000000000000000000000000000000000")
    ref = e.get("CI_COMMIT_TAG") or e.get("CI_COMMIT_REF_NAME", "main")
    pipeline_url = e.get("CI_PIPELINE_URL", f"{repo_url}/-/pipelines/local")
    job_url = e.get("CI_JOB_URL", f"{repo_url}/-/jobs/local")
    runner_id = e.get("CI_RUNNER_ID", "local-runner")

    resolved_deps = [
        {
            "uri": f"git+{repo_url}@refs/{'tags' if e.get('CI_COMMIT_TAG') else 'heads'}/{ref}",
            "digest": {"gitCommit": commit_sha},
        },
        *collect_resolved_dependencies(root, env=e),
    ]

    return {
        "buildDefinition": {
            "buildType": "https://gitlab.com/gitlab-org/gitlab-runner/-/blob/main/PROVENANCE.md",
            "externalParameters": {
                "source": repo_url,
                "ref": ref,
                "entryPoint": ".gitlab-ci.yml",
                "artifactType": artifact_type,
            },
            "internalParameters": {
                "gitlabRunnerId": runner_id,
                "gitlabJobName": e.get("CI_JOB_NAME", "local"),
            },
            "resolvedDependencies": resolved_deps,
        },
        "runDetails": {
            "builder": {
                "id": f"https://gitlab.com/gitlab-org/gitlab-runner@{runner_id}",
            },
            "metadata": {
                "invocationId": pipeline_url,
                "startedOn": e.get("CI_PIPELINE_CREATED_AT", now),
                "finishedOn": now,
            },
            "byproducts": [
                {
                    "name": "ci-job-url",
                    "uri": job_url,
                }
            ],
        },
    }


def main() -> int:
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("reports/slsa-provenance.json")
    artifact_type = sys.argv[2] if len(sys.argv) > 2 else "container-image"
    root = Path(sys.argv[3]) if len(sys.argv) > 3 else Path(".")

    predicate = build_slsa_v1_predicate(root=root, artifact_type=artifact_type)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(predicate, indent=2) + "\n", encoding="utf-8")
    print(f"[slsa-provenance] Wrote SLSA v1.0 predicate ({artifact_type}) to {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
