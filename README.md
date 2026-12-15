# Kargo Promotion Configuration — Hardened Python Guestbook (GitLab + Helm)

This repository holds the **Akuity Kargo** (`kargo.akuity.io/v1alpha1`) promotion pipeline configuration for `guestbook-app` on **GitLab**, using folder-based environments (`envs/dev`, `envs/staging`, `envs/prod`) on `main` and **Helm** rollouts, along with its own GitLab CI IaC/security/compliance pipeline.

## Promotion Pipeline Architecture

```mermaid
flowchart LR
    W["Warehouse<br/>GitLab SemVer tag +<br/>GitLab Registry hardened image"] -->|Auto-promote| D["Stage: dev<br/>Direct commit -> envs/dev/values.yaml<br/>GitLab Pipeline Trigger -> Helm upgrade<br/>Verify /healthz"]
    D -->|Verified Freight| S["Stage: staging<br/>GitLab MR -> envs/staging/values.yaml<br/>Wait MR merge -> Helm upgrade<br/>Verify /healthz & /api/entries"]
    S -->|Verified Freight| P["Stage: prod<br/>Approval MR -> envs/prod/values.yaml<br/>Wait MR merge -> Helm upgrade<br/>Notify + 5m soak verification"]
```

## What Happens in Each Promotion Stage

Every promotion task begins with a **`verify-ci-passed` HTTP gate** querying GitLab's Pipelines API (`GET /api/v4/projects/<id>/pipelines?sha=<commit>&status=success`) to verify that the Freight's commit has a passing CI pipeline before mutating Git or deploying.

| Stage | Freight Source | GitLab Strategy (Folder on `main`) | Helm Rollout | Post-Promotion Verification |
| :--- | :--- | :--- | :--- | :--- |
| **`dev`** | `Warehouse` (`direct: true`, auto-promoted) | Direct commit to `envs/dev/values.yaml` via `promote-helm-direct` | Triggers GitLab CI `deploy:helm` (`helm upgrade --install --atomic`), polls `/version` | `vm-health-check` (3x `/healthz`) |
| **`staging`** | Upstream `dev` stage | Generated branch + **GitLab MR** (`provider: gitlab`) updating `envs/staging/values.yaml`; waits for merge | Triggers GitLab CI `deploy:helm`, polls `/version` | `vm-smoke-test` (`/healthz` + `/api/entries`) |
| **`prod`** | Upstream `staging` stage | Generated branch + approval-gated **GitLab MR** (`change-approval-required`) updating `envs/prod/values.yaml`; waits for merge | Triggers GitLab CI `deploy:helm`, polls `/version`, posts release webhook | `vm-prod-verification` (5-minute `/healthz` soak + `/api/entries`) |

## GitLab CI Pipeline (`.gitlab-ci.yml`)

This repository validates its own Kargo manifests and `.gitlab-ci.yml` using hardened images (`dhi.io` / `cgr.dev` prioritized) and publishes all scan results as GitLab CI artifacts (`when: always`) in **both JUnit XML (`artifacts.reports.junit`) and SARIF 2.1.0**:

| Stage | Job | Image | Purpose & Artifacts |
| :--- | :--- | :--- | :--- |
| `lint` | `lint:kustomize` | `cgr.dev/chainguard/kustomize:latest-dev` | Validates `kustomize build .` across all Kargo resources |
| `security` | `iac:checkov` | `docker.io/bridgecrew/checkov:3.2.350` *(fallback)* | Scans Kubernetes/Kargo manifests, Kustomize, and GitLab CI (`.checkov.yaml`) → `checkov.{sarif,-junit.xml}` |
| `security` | `sast:opengrep` | `docker.io/wollomatic/opengrep:latest` *(fallback)* | OSS SAST scan on YAML & CI → `opengrep.{sarif,-junit.xml}` |
| `security` | `secrets:gitleaks` | `cgr.dev/chainguard/gitleaks:latest-dev` | Scans Git history for leaked tokens/secrets → `gitleaks.{sarif,-junit.xml}` |
| `ci-compliance` | `ci:glsec` | `ghcr.io/glsec/glsec:latest` *(fallback)* | Static security scan of `.gitlab-ci.yml` (`.glsec.yml`) → `glsec.{sarif,-junit.xml}` |
| `ci-compliance` | `ci:gitlab-compliance` | `dhi.io/python:3.13-dev` | Runs `gitlab-compliance` (`compliance/gitlab-ci.feature`) + `scripts/check_trusted_registries.py` (`compliance/trusted-registries.yaml`) → `gitlab-compliance.{sarif,-junit.xml}` + `trusted-registries.{sarif,-junit.xml}` |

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
python3.13 scripts/check_trusted_registries.py
```
