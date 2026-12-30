# Kargo Promotion Configuration — Hardened Python Guestbook (GitLab + Helm)

This repository holds the **Akuity Kargo** (`kargo.akuity.io/v1alpha1`) promotion pipeline configuration for `guestbook-app` on **GitLab**, using folder-based environments (`envs/dev`, `envs/staging`, `envs/prod`) on `main` and **Helm** rollouts, along with its own digest-pinned, variable-isolated GitLab CI IaC/security/compliance pipeline. See [CHANGELOG.md](./CHANGELOG.md) for release notes and the multi-stage toolset consolidation roadmap.

## Promotion Pipeline Architecture

```mermaid
flowchart LR
    W["Warehouse<br/>GitLab SemVer tag +<br/>GitLab Registry hardened image"] -->|Auto-promote| D["Stage: dev<br/>verify-ci-passed -> Direct commit (tag + digest)<br/>GitLab Pipeline Trigger -> Helm upgrade<br/>Native HTTP /version + /healthz"]
    D -->|Verified Freight| S["Stage: staging<br/>verify-ci-passed -> GitLab MR (tag + digest)<br/>Wait MR merge -> Helm upgrade<br/>Native HTTP /version + /healthz + /api/entries"]
    S -->|Verified Freight| P["Stage: prod<br/>verify-ci-passed -> Approval MR (tag + digest)<br/>Wait MR merge -> Helm upgrade<br/>Native HTTP /version + /healthz + /api/entries -> Notify"]
```

## What Happens in Each Promotion Stage

Every promotion task begins with a tag-filtered **`verify-ci-passed` HTTP gate** querying GitLab's Pipelines API (`GET /api/v4/projects/<id>/pipelines?sha=<commit>&ref=<tag>&status=success`) to guarantee the full tag + upstream base-image verification + Trivy + `pip-audit` + compliance + Cosign/SLSA release pipeline succeeded before mutating Git or deploying. Each promotion updates **both `image.tag` and immutable `image.digest`** in `envs/<env>/values.yaml`, and the triggered GitLab deploy pipeline verifies Cosign signatures, CycloneDX SBOM, and SLSA v1.0 Provenance for both the container image and the OCI Helm chart (`verify:pre-deploy`) prior to `helm upgrade`.

| Stage | Freight Source | GitLab Strategy (Folder on `main`) | Helm Rollout | Native Kargo HTTP Verification (No Argo Rollouts CRDs) |
| :--- | :--- | :--- | :--- | :--- |
| **`dev`** | `Warehouse` (`direct: true`, auto-promoted) | Direct commit to `envs/dev/values.yaml` (`tag` + `digest`) via `promote-helm-direct` | Triggers GitLab CI `deploy:helm` (`helm upgrade --install --atomic`) | Polls `/version` (`10m`) + `/healthz` (`2m`) |
| **`staging`** | Upstream `dev` stage | Generated branch + **GitLab MR** (`provider: gitlab`) updating `envs/staging/values.yaml` (`tag` + `digest`); waits for merge | Triggers GitLab CI `deploy:helm` | Polls `/version` (`15m`) + `/healthz` (`5m`) + `/api/entries` (`2m`) |
| **`prod`** | Upstream `staging` stage | Generated branch + approval-gated **GitLab MR** (`change-approval-required`) updating `envs/prod/values.yaml` (`tag` + `digest`); waits for merge | Triggers GitLab CI `deploy:helm`, posts release webhook after checks pass | Polls `/version` (`15m`) + `/healthz` (`5m`) + `/api/entries` (`2m`) |

## GitLab CI Pipeline (`.gitlab-ci.yml`) & Network Profiles (`ci/profiles/`)

All registry prefixes, Python indexes, and Trivy DB endpoints are hidden behind **`NETWORK_PROFILE`** (`public` | `hybrid` | `airgapped`) in [`ci/profiles/`](./ci/profiles/). Setting `NETWORK_PROFILE=airgapped` (or `hybrid`) at the GitLab Group/Project level routes all CI images, Trivy DBs, and PyPI installs through a single internal Artifactory host and activates strict single-registry enforcement in `ci:pipeline-compliance`.

All CI job images are pinned to verified `@sha256:...` digests (kept updated via `renovate.json`), prioritizing `cgr.dev` / `dhi.io` hardened images. Every static read-only job enforces **`inherit: { variables: false }`**, pairs **two independent scanner opinions** across Kubernetes/Kargo IaC (`Checkov` + `Trivy misconfig`), Python helper-script SAST (`Bandit` + `Ruff`), secrets (`Gitleaks` + `Trivy secret`), and `.gitlab-ci.yml` compliance (`Checkov gitlab_ci` + `ci:pipeline-compliance`), and publishes all scan results as GitLab CI artifacts (`when: always`) in **both JUnit XML (`artifacts.reports.junit`) and SARIF 2.1.0**:

| Stage | Job | Image (Digest-Pinned) | Purpose & Artifacts |
| :--- | :--- | :--- | :--- |
| `lint` | `lint:kustomize` | `cgr.dev/chainguard/kubectl:latest-dev@sha256:...` | Validates `kubectl kustomize .` across all Kargo resources |
| `lint` | `lint:uv-lock` | `dhi.io/uv:0.14.0-debian13-dev@sha256:...` | Verifies zero drift between `uv.lock` and exported SHA-256 `requirements-dev.lock` (`uv export --frozen`) |
| `security` | `iac:checkov` | `docker.io/bridgecrew/checkov:3.4.15@sha256:...` *(sole fallback)* | **IaC Opinion #1 + GitLab CI Opinion #1**: scans Kubernetes/Kargo manifests, Kustomize, and GitLab CI (`.checkov.yaml`) → `checkov.{sarif,-junit.xml}` |
| `security` | `security:trivy-fs` | `dhi.io/trivy:0.77.0-debian13-dev@sha256:...` | **IaC Opinion #2 + Secrets Opinion #2 + `uv.lock` SCA/Licenses**: scans Kubernetes/Kargo YAML & `uv.lock` (`--scanners vuln,misconfig,secret,license`) → `trivy-fs.{sarif,-junit.xml}` |
| `security` | `sast:bandit` | `cgr.dev/chainguard/python:latest-dev@sha256:...` | **Python SAST Opinion #1**: hash-locked `bandit==1.9.4` AST scan on `scripts/` (`requirements-dev.lock`) → `bandit.{sarif,-junit.xml}` |
| `security` | `sast:ruff` | `cgr.dev/chainguard/python:latest-dev@sha256:...` | **Python SAST Opinion #2**: hash-locked `ruff==0.17.8` (`S,B,F,E9` rules) on `scripts/` → `ruff.{sarif,-junit.xml}` |
| `security` | `secrets:gitleaks` | `dhi.io/gitleaks:8.30.1-debian13-dev@sha256:...` | **Secrets Opinion #1**: scans full Git commit history (`GIT_DEPTH: 0`) → `gitleaks.{sarif,-junit.xml}` |
| `security` | `security:crypto-cbom` *(allow_failure)* | `cgr.dev/chainguard/python:latest-dev@sha256:...` | Audits weak TLS/keys/ciphers/hashes & generates CycloneDX 1.6 CBOM → `cbom.cdx.json`, `crypto-audit.{sarif,-junit.xml}` |
| `ci-compliance` | `policy:conftest` | `docker.io/openpolicyagent/conftest:v0.71.1@sha256:...` | **Central OPA/Rego Policy Bundle**: pulls Cosign-signed OCI bundle (`oci://${POLICY_BUNDLE_REF}`, routed to Artifactory `oci-approved` under `hybrid`/`airgapped`) and enforces `gitlab_ci.rego` alongside Checkov → `conftest-gitlab-ci-junit.xml` |

## Governance (`CODEOWNERS` & Renovate)

- `.gitlab/CODEOWNERS` is pre-filled with sections for Kargo Production & Promotion Governance, Credentials, and CI/CD & Compliance — **currently commented out** until branch protection is enabled.
- `renovate.json` enables automated `@sha256` digest pinning for `.gitlab-ci.yml`.

## Applying to a Kargo Control Plane

1. Update placeholder `gitlab.com/example-group/guestbook-app`, `registry.gitlab.com/example-group/guestbook-app`, and `gitlabProjectID` values.
2. Create the required GitLab Secrets (see `credentials/secrets.example.yaml`).
3. Apply the Kargo resources:

```bash
kubectl apply -k .
```

### Running Local Validation

```bash
kubectl kustomize . >/dev/null
checkov -f .gitlab-ci.yml --framework gitlab_ci
trivy fs --scanners vuln,misconfig,secret,license --severity HIGH,CRITICAL --skip-files credentials/secrets.example.yaml .
bandit -r scripts
ruff check --target-version py313 --select S,B,F,E9 scripts
conftest test -p ../compliance-policies/policy -d ../compliance-policies/data -n gitlab_ci .gitlab-ci.yml
python3.13 scripts/generate_cbom_and_audit.py
```
