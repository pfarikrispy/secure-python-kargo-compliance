# Guestbook Python App (Hardened Container + Helm + GitLab CI)

A **Python 3.13 / Flask** Guestbook web application hosted on **GitLab**, packaged as a minimal **Docker Hardened Image** (`dhi.io/python:3.13`), deployed via a hardened **Helm chart** (`charts/guestbook/`), and promoted across `dev`, `staging`, and `prod` by **Akuity Kargo**.

> Legacy cloud VM deployment assets (`deploy/` and `envs/*/{release.yaml,config.yaml,inventory.ini}`) are preserved from the initial VM-based milestone.

## Environment Separation by Folder (Not Branches)

All environments live on `main` in dedicated folders:

```text
envs/
├── dev/values.yaml       # Managed by Kargo (direct commit -> main)
├── staging/values.yaml   # Managed by Kargo (GitLab Merge Request -> main)
└── prod/values.yaml      # Managed by Kargo (approval-gated GitLab MR -> main)
```

## Python 3.13 & Locked Dependencies

Direct dependencies are pinned in `pyproject.toml` (`requires-python = ">=3.13,<3.14"`) and locked with multi-platform SHA-256 hashes:
- `requirements.lock` — Runtime dependencies (used by `Dockerfile` with `pip install --no-deps --require-hashes`)
- `requirements-dev.lock` — Runtime + test dependencies (used by GitLab CI `test:python`)
- `pylock.toml` / `pylock.dev.toml` — PEP 751 lockfiles generated via `python3.13 -m pip lock`

### Running Locally

```bash
python3.13 -m venv .venv
source .venv/bin/activate
pip install --no-deps --require-hashes -r requirements-dev.lock
pip install --no-deps --no-build-isolation -e .
pytest -v
GUESTBOOK_ENV=dev guestbook
```

Endpoints: `GET /`, `GET/POST /api/entries`, `GET /healthz`, `GET /version`.

## Hardened Container Image (`dhi.io`)

`Dockerfile` uses a two-stage build with Docker Hardened Images:
- **Builder**: `dhi.io/python:3.13-dev` (installs hash-verified packages from `requirements.lock`)
- **Runtime**: `dhi.io/python:3.13` (non-root UID `65532`, no shell or package manager, SLSA L3 provenance + SBOM + VEX, Python-native `HEALTHCHECK`)

```bash
docker build -t registry.gitlab.com/example-group/guestbook-app:v1.6.0 .
docker run --rm -p 8080:8080 -e GUESTBOOK_DB_PATH=/tmp/guestbook.db \
  registry.gitlab.com/example-group/guestbook-app:v1.6.0
```

## Hardened Helm Chart

`charts/guestbook/` enforces CKAD & Checkov security controls:
- `runAsNonRoot: true`, `runAsUser/Group/fsGroup: 65532`, `seccompProfile: RuntimeDefault`
- `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`
- `automountServiceAccountToken: false` on both `ServiceAccount` and Pod spec
- `image.pullPolicy: Always`, optional `image.digest`, explicit non-`default` namespaces (`guestbook-{dev,staging,prod}`), and `/healthz` probes

```bash
helm lint charts/guestbook
helm template guestbook-dev charts/guestbook -f envs/dev/values.yaml
helm template guestbook-staging charts/guestbook -f envs/staging/values.yaml
helm template guestbook-prod charts/guestbook -f envs/prod/values.yaml
```

## GitLab CI Pipeline (`.gitlab-ci.yml`)

All lint, security, test, CVE, and compliance jobs publish artifacts (`when: always`, 30-day expiry) in **both JUnit XML (`artifacts.reports.junit`) and SARIF 2.1.0**:

| Stage | Job | Image | Purpose & Artifacts |
| :--- | :--- | :--- | :--- |
| `lint` | `lint:hadolint` | `docker.io/hadolint/hadolint:v2.12.0-debian` *(fallback)* | Lints `Dockerfile` using `.hadolint.yaml` (`trustedRegistries`: `dhi.io`, `cgr.dev`, `registry.gitlab.com`) → `hadolint.{sarif,-junit.xml}` |
| `lint` | `lint:helm` | `cgr.dev/chainguard/helm:latest-dev` | Lints & templates `charts/guestbook` for `dev`, `staging`, `prod` |
| `security` | `iac:checkov` | `docker.io/bridgecrew/checkov:3.2.350` *(fallback)* | Scans Dockerfile, Helm, Ansible, GitLab CI (`.checkov.yaml`) → `checkov.{sarif,-junit.xml}` |
| `security` | `sast:opengrep` | `docker.io/wollomatic/opengrep:latest` *(fallback)* | OSS SAST scan (`opengrep scan --config auto --error`) → `opengrep.{sarif,-junit.xml}` |
| `security` | `secrets:gitleaks` | `cgr.dev/chainguard/gitleaks:latest-dev` | Scans Git history for secrets (`--redact`) → `gitleaks.{sarif,-junit.xml}` |
| `test` | `test:python` | `dhi.io/python:3.13-dev` | Runs `pytest` with hash-locked deps → `pytest.{sarif,-junit.xml}` |
| `package` | `build:distroless-image` | `cgr.dev/chainguard/kaniko:latest-dev` | Rootless build & push of candidate `:$CI_COMMIT_SHORT_SHA` image |
| `container-scan` | `scan:container-cve` | `cgr.dev/chainguard/trivy:latest-dev` | Scans candidate SHA image for `HIGH,CRITICAL` CVEs (`scripts/trivy-junit.tpl`) → `trivy.{sarif,-junit.xml}` |
| `ci-compliance` | `ci:glsec` | `ghcr.io/glsec/glsec:latest` *(fallback)* | Static security scan of `.gitlab-ci.yml` (`.glsec.yml`) → `glsec.{sarif,-junit.xml}` |
| `ci-compliance` | `ci:gitlab-compliance` | `dhi.io/python:3.13-dev` | Runs `gitlab-compliance` (`compliance/gitlab-ci.feature`) + `scripts/check_trusted_registries.py` (`compliance/trusted-registries.yaml`) → `gitlab-compliance.{sarif,-junit.xml}` + `trusted-registries.{sarif,-junit.xml}` |
| `release` | `release:publish-semver-tag` | `cgr.dev/chainguard/crane:latest-dev` | Publishes SemVer `:$CI_COMMIT_TAG` ONLY after Trivy & compliance pass, gating Kargo Freight creation |
| `deploy` | `deploy:helm` | `cgr.dev/chainguard/helm:latest-dev` | Triggered by Kargo via GitLab Pipeline Trigger API (`helm upgrade --install --atomic`) |

### Running Compliance Checks Locally

```bash
checkov --config-file .checkov.yaml
python3.13 scripts/check_trusted_registries.py
```

Untrusted images fail the job (`TRUSTED-REG-001` error); documented fallbacks in `compliance/trusted-registries.yaml` appear as advisory warnings (`TRUSTED-REG-002` / JUnit `skipped`) with their justification.
