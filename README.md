# Kargo Promotion Configuration — Hardened Python Guestbook (GitLab + Helm)

This repository holds the **Akuity Kargo** (`kargo.akuity.io/v1alpha1`) promotion pipeline configuration for `guestbook-app` on **GitLab**, using folder-based environments (`envs/dev`, `envs/staging`, `envs/prod`) on `main` and **Helm** rollouts, along with its own digest-pinned, variable-isolated GitLab CI IaC/security/compliance pipeline. See [CHANGELOG.md](./CHANGELOG.md) for release notes and the multi-stage toolset consolidation roadmap.

## Promotion Pipeline Architecture

```mermaid
flowchart LR
    W["Warehouse<br/>GitLab SemVer tag +<br/>GitLab Registry hardened image"] -->|Auto-promote| D["Stage: dev<br/>verify-ci-passed -> Direct commit (tag + digest)<br/>GitLab Pipeline Trigger -> Helm upgrade<br/>Verify /healthz"]
    D -->|Verified Freight| S["Stage: staging<br/>verify-ci-passed -> GitLab MR (tag + digest)<br/>Wait MR merge -> Helm upgrade<br/>Verify /healthz & /api/entries"]
    S -->|Verified Freight| P["Stage: prod<br/>verify-ci-passed -> Approval MR (tag + digest)<br/>Wait MR merge -> Helm upgrade<br/>Notify + 5m soak verification"]
```

## What Happens in Each Promotion Stage

Every promotion task begins with a tag-filtered **`verify-ci-passed` HTTP gate** querying GitLab's Pipelines API (`GET /api/v4/projects/<id>/pipelines?sha=<commit>&ref=<tag>&status=success`) to guarantee the full tag + upstream base-image verification + Trivy + `pip-audit` + compliance + Cosign/SLSA release pipeline succeeded before mutating Git or deploying. Each promotion updates **both `image.tag` and immutable `image.digest`** in `envs/<env>/values.yaml`, and the triggered GitLab deploy pipeline verifies Cosign signatures, CycloneDX SBOM, and SLSA v1.0 Provenance for both the container image and the OCI Helm chart (`verify:pre-deploy`) prior to `helm upgrade`.

| Stage | Freight Source | GitLab Strategy (Folder on `main`) | Helm Rollout | Post-Promotion Verification |
| :--- | :--- | :--- | :--- | :--- |
| **`dev`** | `Warehouse` (`direct: true`, auto-promoted) | Direct commit to `envs/dev/values.yaml` (`tag` + `digest`) via `promote-helm-direct` | Triggers GitLab CI `deploy:helm` (`helm upgrade --install --atomic`), polls `/version` | `vm-health-check` (3x `/healthz`) |
| **`staging`** | Upstream `dev` stage | Generated branch + **GitLab MR** (`provider: gitlab`) updating `envs/staging/values.yaml` (`tag` + `digest`); waits for merge | Triggers GitLab CI `deploy:helm`, polls `/version` | `vm-smoke-test` (`/healthz` + `/api/entries`) |
| **`prod`** | Upstream `staging` stage | Generated branch + approval-gated **GitLab MR** (`change-approval-required`) updating `envs/prod/values.yaml` (`tag` + `digest`); waits for merge | Triggers GitLab CI `deploy:helm`, polls `/version`, posts release webhook | `vm-prod-verification` (5-minute `/healthz` soak + `/api/entries`) |

## GitLab CI Pipeline (`.gitlab-ci.yml`)

All CI job images are pinned to verified `@sha256:...` digests (kept updated via `renovate.json`), prioritizing `cgr.dev` / `dhi.io` hardened images. Every static read-only job enforces **`inherit: { variables: false }`**, pairs **two independent scanner opinions** for Kubernetes/Kargo IaC (`Checkov` + `Trivy misconfig`) and secrets (`Gitleaks` + `Trivy secret`), and publishes all scan results as GitLab CI artifacts (`when: always`) in **both JUnit XML (`artifacts.reports.junit`) and SARIF 2.1.0**:

| Stage | Job | Image (Digest-Pinned) | Purpose & Artifacts |
| :--- | :--- | :--- | :--- |
| `lint` | `lint:kustomize` | `cgr.dev/chainguard/kubectl:latest-dev@sha256:...` | Validates `kubectl kustomize .` across all Kargo resources |
| `security` | `iac:checkov` | `docker.io/bridgecrew/checkov:3.4.15@sha256:...` *(fallback)* | **IaC Opinion #1**: scans Kubernetes/Kargo manifests, Kustomize, and GitLab CI (`.checkov.yaml`) → `checkov.{sarif,-junit.xml}` |
| `security` | `security:trivy-fs` | `docker.io/aquasec/trivy:0.77.0@sha256:...` *(fallback)* | **IaC Opinion #2 + Secrets Opinion #2**: scans Kubernetes/Kargo YAML & working tree (`--scanners misconfig,secret`) → `trivy-fs.{sarif,-junit.xml}` |
| `security` | `sast:opengrep` | `docker.io/wollomatic/opengrep:latest@sha256:...` *(fallback)* | OSS SAST scan on YAML & CI → `opengrep.{sarif,-junit.xml}` |
| `security` | `secrets:gitleaks` | `docker.io/zricethezav/gitleaks:v8.30.1@sha256:...` *(fallback)* | **Secrets Opinion #1**: scans full Git commit history (`GIT_DEPTH: 0`) → `gitleaks.{sarif,-junit.xml}` |
| `security` | `security:crypto-cbom` *(allow_failure)* | `cgr.dev/chainguard/python:latest-dev@sha256:...` | Audits weak TLS/keys/ciphers/hashes & generates CycloneDX 1.6 CBOM → `cbom.cdx.json`, `crypto-audit.{sarif,-junit.xml}` |
| `ci-compliance` | `ci:glsec` | `ghcr.io/glsec/glsec:latest@sha256:...` *(fallback)* | Static security scan of `.gitlab-ci.yml` (`.glsec.yml`) → `glsec.{sarif,-junit.xml}` |
| `ci-compliance` | `ci:gitlab-compliance` | `cgr.dev/chainguard/python:latest-dev@sha256:...` | Runs `scripts/check_trusted_registries.py` (zero unpinned runtime `pip install`) → `trusted-registries.{sarif,-junit.xml}` |

## Governance (`CODEOWNERS` & Renovate)

- `.gitlab/CODEOWNERS` is pre-filled with sections for Kargo Production & Promotion Governance, Verification & Credentials, and CI/CD & Compliance — **currently commented out** until branch protection is enabled.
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
trivy fs --scanners misconfig,secret --severity HIGH,CRITICAL --skip-files credentials/secrets.example.yaml .
python3.13 scripts/check_trusted_registries.py
python3.13 scripts/generate_cbom_and_audit.py
```
