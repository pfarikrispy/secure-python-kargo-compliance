# Changelog

All notable changes to `kargo-promotion-config` are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [6.0.0] - 2026-12-30

### Added
- `policy:conftest` job in `.gitlab-ci.yml` pulling the central Cosign-signed OPA/Rego OCI policy bundle (`oci://${POLICY_BUNDLE_REF}`, routed to Artifactory `oci-approved` under `NETWORK_PROFILE=hybrid|airgapped`).
- `POLICY_BUNDLE_REF` in `ci/profiles/{public,hybrid,airgapped}.yml`.

### Changed *(Breaking: Replaced Repo-Local Policy Script with Central Signed OCI Rego Bundle)*
- Updated `README.md`, `pyproject.toml` (`6.0.0`), and `uv.lock` to align with `guestbook-app` & `compliance-policies` `v6.0.0`.

### Removed
- `scripts/check_trusted_registries.py` and `compliance/trusted-registries.yaml` (superseded by central `compliance-policies/policy/gitlab_ci.rego`).

## [5.0.0] - 2026-12-30

### Added
- `ci/profiles/public.yml`, `ci/profiles/hybrid.yml`, and `ci/profiles/airgapped.yml` hiding all OCI, PyPI, Trivy DB, and internal registry endpoints behind a single `NETWORK_PROFILE` variable (`public` | `hybrid` | `airgapped`).

### Changed
- Updated `.gitlab-ci.yml` to conditionally include `ci/profiles/*.yml` and parameterize all CI container image prefixes (`${OCI_REGISTRY_CGR}`, `${OCI_REGISTRY_DHI}`, `${OCI_REGISTRY_DOCKER}`).
- Updated `scripts/check_trusted_registries.py` to load `ci/profiles/` automatically and enforce strict single-registry mode when `APPROVED_INTERNAL_REGISTRY` is set.
- Added `/ci/profiles/` to `.gitlab/CODEOWNERS` (commented out), updated `README.md`, and bumped `pyproject.toml` (`5.0.0`) & `uv.lock` to align with `guestbook-app` `v5.0.0`.

## [4.0.0] - 2026-12-22

### Added
- `pyproject.toml` (`4.0.0`), cross-platform SHA-256 `uv.lock`, and `lint:uv-lock` CI job (`dhi.io/uv:0.14.0-debian13-dev@sha256:05d3c44c...`) enforcing zero drift against exported `requirements-dev.lock`.
- `--frozen`/`--locked` `uv` command enforcement under `CI-SCRIPT-002` in `scripts/check_trusted_registries.py`.

### Changed
- Upgraded `security:trivy-fs` to `--scanners vuln,misconfig,secret,license` so Trivy natively scans `uv.lock` alongside Kubernetes/Kargo YAML manifests.
- Exported `requirements-dev.lock` directly from `uv.lock` via `uv export --frozen`, updated `README.md`, and aligned major release with `guestbook-app` `v4.0.0` (completing the 6-stage toolset consolidation: **8 of 9** CI images hardened on `cgr.dev`/`dhi.io`, `checkov` sole fallback).

## [3.9.0] - 2026-12-22

### Architectural Explainer: Stage 5 Consolidation — Native Kargo HTTP Verification (Zero Argo Rollouts CRDs)

To avoid installing an extra Kubernetes controller and CRD suite (`argoproj.io/v1alpha1` Argo Rollouts) solely for HTTP `/healthz` and `/api/entries` checks, we migrated all post-deployment verification steps directly into Kargo's native `http` promotion steps inside `promote-helm-direct` and `promote-helm-via-mr`. Production release notifications (`notify-release`) now execute only after `/version`, `/healthz`, and `/api/entries` all succeed.

### Added
- Native Kargo `http` verification steps (`verify-healthz` in `promote-helm-direct.yaml`; `verify-healthz` and `verify-api-entries` in `promote-helm-via-mr.yaml`).

### Changed
- Removed `spec.verification` blocks from `stages/{dev,staging,prod}.yaml` and updated `kustomization.yaml`, `.gitlab/CODEOWNERS`, and `README.md`.

### Removed
- `verification/vm-health-check.yaml`, `verification/vm-smoke-test.yaml`, and `verification/vm-prod-verification.yaml` (`argoproj.io/v1alpha1` `AnalysisTemplate` CRDs).

## [3.8.0] - 2026-12-22

### Changed
- Aligned release version with `guestbook-app` `v3.8.0` (Stage 4 consolidation: removed `crane` / `release:publish-semver-tag` in favor of atomic sign-then-tag via `cosign copy` using BuildKit's `build-metadata.json`, closing the unsigned-tag polling race window for Kargo's `Warehouse`).

## [3.7.1] - 2026-12-22

### Security & Hardening (Stage 3: `dhi.io` CI Migration)
- **Migrated `trivy` and `gitleaks` from `docker.io` fallbacks to digest-pinned Docker Hardened Images (`dhi.io`)**:
  - `dhi.io/trivy:0.77.0-debian13-dev@sha256:2c51d36d...` (`security:trivy-fs`)
  - `dhi.io/gitleaks:8.30.1-debian13-dev@sha256:05f7e23e...` (`secrets:gitleaks`)
- **Hardened Image Ratio:** `kargo-promotion-config` now runs **7 of 8** container image references on hardened `cgr.dev` / `dhi.io` images, leaving `docker.io/bridgecrew/checkov:3.4.15` as the sole documented fallback (`compliance/trusted-registries.yaml`).

### Changed
- Updated `README.md` with `dhi.io` image references and aligned patch release with `guestbook-app` `v3.7.1`.

## [3.7.0] - 2026-12-22

### Architectural Explainer: Stage 2 Consolidation — Replacing `glsec`, `gitlab-compliance`, and Unofficial `opengrep`

Stage 2 removes **two community `:latest` fallback container images** (`docker.io/wollomatic/opengrep:latest` and `ghcr.io/glsec/glsec:latest`) plus the dead `gitlab-compliance` shell block from `kargo-promotion-config`, bringing fallback CI images down from **5 → 3** (`checkov`, `trivy`, `gitleaks`) and eliminating `ghcr.io` entirely while maintaining **two independent opinions** across every domain:

1. **Why We Replaced `glsec` and `gitlab-compliance`:**
   - The `if command -v gitlab-compliance` block in `ci:gitlab-compliance` never executed on `cgr.dev/chainguard/python:latest-dev` (since unpinned runtime `pip install` was banned in `v2.0.0`), leaving `compliance/gitlab-ci.feature`, `scripts/junit_to_sarif.py`, and missing `reports/gitlab-compliance.*` artifact paths as dead code.
   - `ghcr.io/glsec/glsec:latest` overlapped with **Checkov's `gitlab_ci` framework** (13 checks on `kargo-promotion-config`) while adding a community `:latest` GHCR image.
   - Upgrading our stdlib-only `scripts/check_trusted_registries.py` in the renamed `ci:pipeline-compliance` job preserves **2 independent `.gitlab-ci.yml` compliance opinions** (`Checkov gitlab_ci` + `ci:pipeline-compliance`) by enforcing `TRUSTED-REG-001/002` (trusted registries), `CI-PIN-001` (immutable `@sha256:` CI image/service pins, replacing `glsec GL001`), `CI-ISOLATE-001` (`inherit: { variables: false }` on static fallback jobs), `CI-SCRIPT-001` (no `curl|sh`/`wget|bash`), and `CI-SCRIPT-002` (mandatory `--require-hashes` on CI `pip install`).
2. **Why We Replaced Unofficial `wollomatic/opengrep:latest` with Offline `Bandit` + `Ruff`:**
   - Kargo YAML manifests are already covered by two independent IaC scanners (`Checkov` + `Trivy misconfig`).
   - For the repository's Python compliance/CBOM scripts (`scripts/*.py`), replacing `wollomatic/opengrep:latest` (unofficial Docker Hub image fetching `--config auto` rules over the network) with hash-locked `bandit==1.9.4` + `ruff==0.17.8` (`requirements-dev.lock`, 8 SHA-256 hash-locked packages running offline on `cgr.dev/chainguard/python:latest-dev`) upgrades Python SAST from 1 to **2 independent engines** with zero external container images.
3. **Refined Roadmap Outlook (Stages 3–6):**
   - Stage 3 targets `guestbook-app`'s archived `Kaniko` builder (`gcr.io` removal); Stages 5–6 will return to `kargo-promotion-config` to evaluate `Argo Rollouts` `AnalysisTemplate` vs. native Kargo HTTP verification and shared script consolidation.

### Added
- Minimal SHA-256 hash-locked `requirements-dev.lock` (8 packages for `bandit==1.9.4` and `ruff==0.17.8`), `scripts/bandit_to_reports.py`, and CI jobs `sast:bandit` + `sast:ruff` scanning `scripts/` on `cgr.dev/chainguard/python:latest-dev` with JUnit + SARIF artifacts.
- Expanded `.gitlab-ci.yml` supply-chain compliance rules (`CI-PIN-001`, `CI-ISOLATE-001`, `CI-SCRIPT-001`, `CI-SCRIPT-002`) in `scripts/check_trusted_registries.py`.

### Changed
- Renamed `ci:gitlab-compliance` to `ci:pipeline-compliance` and updated `README.md`.

### Removed
- `sast:opengrep`, `ci:glsec`, dead `gitlab-compliance` shell block, `.glsec.yml`, `compliance/gitlab-ci.feature`, `scripts/junit_to_sarif.py`, and `wollomatic/opengrep` + `ghcr.io/glsec/glsec` fallback entries in `compliance/trusted-registries.yaml`.

## [3.6.0] - 2026-12-21

### Architectural Explainer: Multi-Stage Toolset Consolidation & Attack-Surface Reduction (`v3.6.0`+)

Between `v0.1.0` and `v3.5.0`, the combined `guestbook-app` and `kargo-promotion-config` platform accumulated ~35 tools, 12+ CI container images across 5 registries, multiple Kubernetes operators, and overlapping static linters. Starting in `v3.6.0`, both repositories follow a **6-stage consolidation roadmap** designed to shrink supply-chain attack surface and credential exposure without creating single-scanner blindspots (choices are reviewed and refined at each stage):

1. **Two-Scanner Defense-in-Depth (No Single-Tool Monoculture):** Critical security domains maintain **two independent scanner opinions** rather than trusting one tool alone.
2. **Hardened `cgr.dev/chainguard/*` Images & Hash-Locked Packages First:** Favor verified Chainguard images and SHA-256 hash-locked packages over extra third-party fallback containers.
3. **Static CI Variable Isolation (`inherit: { variables: false }`):** All static read-only CI jobs opt out of global pipeline variable inheritance and receive only explicit non-secret variables (`REPORTS_DIR`, `RUNNER_GENERATE_ARTIFACTS_METADATA`).

#### Choices Made & Implemented in Stage 1 (`v3.6.0`)

- **Added 2nd-Opinion Kubernetes/Kargo Misconfiguration & Working-Tree Secret Scanning (`security:trivy-fs`):** Previously, Kargo Kubernetes manifests were scanned for IaC misconfigurations only by `Checkov` and for secrets only by `Gitleaks`. Adding `trivy fs --scanners misconfig,secret` (reusing the exact digest-pinned `docker.io/aquasec/trivy:0.77.0` image already approved in `guestbook-app`) pairs **Checkov + Trivy `misconfig`** for Kubernetes/Kargo YAML and **Gitleaks + Trivy `secret`** for secrets, publishing both JUnit XML (`scripts/trivy-junit.tpl`) and SARIF 2.1.0 artifacts.
- **Enforced Static CI Variable Isolation (`inherit: { variables: false }`):** Applied across all 8 static lint, security, and CI compliance jobs in `.gitlab-ci.yml`, plus enabled `RUNNER_GENERATE_ARTIFACTS_METADATA: "true"`.
- **Aligned with `guestbook-app` `v3.6.0` Stage 1 Consolidation:** Dropped `Hadolint` in `guestbook-app`, switched upstream base-image checks to offline `trivy sbom` against verified Chainguard SPDX DSSE attestations, and added hash-locked `pip-audit==2.10.1` as a 2nd independent Python SCA database opinion.

#### Upcoming Consolidation Roadmap & Implications (Stages 2–6 — Choices Refined After Each Stage)

- **Stage 2 — SAST & `.gitlab-ci.yml` Compliance:** Evaluate replacing community `:latest` fallback images `docker.io/wollomatic/opengrep` (runtime `--config auto` network rule downloads) and `ghcr.io/glsec/glsec` (plus the dead `if command -v gitlab-compliance` block) with hash-locked offline Python SAST (`bandit` + `ruff` `S` rules on Chainguard Python) and 2-opinion `.gitlab-ci.yml` compliance (`Checkov gitlab_ci` + expanded `check_trusted_registries.py` enforcing `@sha256:`, `inherit: variables: false`, and safe `script:` rules). *Implications:* Removes 2 fallback container images in `kargo-promotion-config` (dropping fallback images from 5 → 3: `checkov`, `trivy`, `gitleaks`) while strengthening deterministic `.gitlab-ci.yml` supply-chain checks.
- **Stage 3 — Container Image Builder (`guestbook-app`):** Evaluate replacing archived `gcr.io/kaniko-project/executor` with actively maintained rootless `BuildKit`.
- **Stage 4 — OCI Registry Tagging (`guestbook-app`):** Evaluate consolidating or retaining `cgr.dev/chainguard/crane` for post-scan SemVer promotion gating.
- **Stage 5 — Kubernetes Controllers & Verification (`kargo-promotion-config` + `guestbook-app`):** Evaluate replacing `Argo Rollouts` `AnalysisTemplate` resources (`verification/vm-*.yaml`) with Kargo's native HTTP verification/soak capabilities (removing the `Argo Rollouts` cluster controller dependency when canary rollouts are unused) and deduplicating `cert-manager` Ingress annotations vs. explicit `Certificate` resources.
- **Stage 6 — Legacy Artifact & Script Cleanup:** Evaluate pruning legacy `v1.0.0` VM artifacts from `main` (preserved in `v1.0.0` tag history), deduplicating Python lockfiles (`4 → 2`), and consolidating shared stdlib JUnit/SARIF report helpers in `scripts/`.

### Added
- `security:trivy-fs` CI job (`trivy fs --scanners misconfig,secret --severity HIGH,CRITICAL --skip-files credentials/secrets.example.yaml`) and multi-scanner JUnit template `scripts/trivy-junit.tpl`, providing a 2nd independent IaC and secret-scanning opinion alongside Checkov and Gitleaks.
- Static CI variable isolation (`inherit: { variables: false }`) across all jobs in `.gitlab-ci.yml`, plus `RUNNER_GENERATE_ARTIFACTS_METADATA: "true"`.
- Documented `docker.io/aquasec/trivy` in `compliance/trusted-registries.yaml`.

### Changed
- Updated `README.md` with `security:trivy-fs` and CI variable isolation documentation.

## [3.5.0] - 2026-12-21

### Added
- Non-blocking `security:crypto-cbom` CI job (`allow_failure: true`) running `scripts/generate_cbom_and_audit.py`, publishing CycloneDX 1.6 CBOM (`cbom.cdx.json`), SARIF 2.1.0, and JUnit XML artifacts, plus baseline `compliance/cbom.cdx.json`.

### Changed
- Updated `README.md` with `security:crypto-cbom` documentation.

## [3.4.0] - 2026-12-21

### Changed
- Aligned release version with `guestbook-app` `v3.4.0` (PQC TLS 1.3 `X25519MLKEM768` + ECDSA P-384 `cert-manager` hardening, `compliance/pqc-policy.md`, and Werkzeug `ProxyFix` Secure cookies).

## [3.3.0] - 2026-12-16

### Changed
- Aligned release version with `guestbook-app` `v3.3.0` (`gunicorn 27.0.1` RFC 9110/9112 security upgrade and regenerated lockfiles).

## [3.2.1] - 2026-12-16

### Changed
- Updated digest-pinned CI tooling images in `.gitlab-ci.yml` and `README.md`: Checkov (`3.4.15`) and Gitleaks (`v8.30.1`).

## [3.2.0] - 2026-12-16

### Added
- Categorized, alphabetically sorted Tools, Utilities & Applications inventory in workspace `README.md`.

## [3.1.0] - 2026-12-16

### Added
- Comprehensive end-to-end SDLC Mermaid flowchart in workspace `README.md` documenting Kargo's role across CI gates, SLSA v1.0 provenance, Cosign signing, pre-deploy verification, and Kubernetes admission.

## [3.0.0] - 2026-12-16

### Changed
- Updated `README.md` and aligned release with `guestbook-app` `v3.0.0` (end-to-end upstream Cosign + SBOM verification, SLSA v1.0 Provenance, signed OCI Helm charts, pre-deploy Cosign verification, and Kyverno SLSA enforcement).

## [2.1.0] - 2026-12-15

### Changed
- Aligned release version with `guestbook-app` `v2.1.0` (end-to-end SHA-256 digest pinning across Dockerfiles, CI pipelines, and Kargo promotions).

## [2.0.1] - 2026-12-15

### Changed
- Updated `README.md` with full `v2.0.0` documentation (digest-pinned CI images, Kargo `image.digest` promotion, tag-filtered `verify-ci-passed` gate, commented `CODEOWNERS`, and Renovate).

## [2.0.0] - 2026-12-15

### Added
- Commented-out `.gitlab/CODEOWNERS` and `renovate.json` (`pinDigests: true`).
- Image digest pinning (`image.digest`) in `promote-helm-direct.yaml` and `promote-helm-via-mr.yaml`.
- Tag-filtered `verify-ci-passed` GitLab Pipelines API gate (`ref=${{ commitFrom(vars.appRepoURL).Tag }}`).

### Changed
- Pinned all CI job images in `.gitlab-ci.yml` to live, verified `@sha256:` digests (using public `cgr.dev/chainguard/kubectl` and `cgr.dev/chainguard/python`, with documented digest-pinned fallbacks).
- Removed unpinned runtime `pip install` in `ci:gitlab-compliance`.

### Added
- Explicit `verify-ci-passed` HTTP gate at the start of `promote-helm-direct` and `promote-helm-via-mr` verifying a passing GitLab CI pipeline for the Freight commit via GitLab's Pipelines API before promoting.
- `CHANGELOG.md` tracking all Kargo pipeline and CI compliance changes.
- Automated trusted-registry compliance policy (`compliance/trusted-registries.yaml`) and checker (`scripts/check_trusted_registries.py`) publishing JUnit XML and SARIF 2.1.0 artifacts.
- `ci-compliance` stage in `.gitlab-ci.yml` running `glsec` (`.glsec.yml`) and `gitlab-compliance` (`compliance/gitlab-ci.feature`, `scripts/junit_to_sarif.py`) against `.gitlab-ci.yml`.
- GitLab CI pipeline (`.gitlab-ci.yml`, `.checkov.yaml`, `.gitignore`) running Kustomize validation, Checkov, OpenGrep, and Gitleaks with JUnit and SARIF artifact publishing.

### Changed
- Prioritized hardened container images from `dhi.io` (`dhi.io/python:3.13-dev`) and `cgr.dev` (`cgr.dev/chainguard/kustomize`, `cgr.dev/chainguard/gitleaks`) in `.gitlab-ci.yml`, falling back to `docker.io`/`ghcr.io` only where no free hardened equivalent exists.
- Updated `README.md` with GitLab CI security, hardening, and compliance documentation.

## [0.2.0] - 2026-12-15

### Added
- Helm + GitLab `PromotionTask`s (`promotion-tasks/promote-helm-direct.yaml`, `promotion-tasks/promote-helm-via-mr.yaml`) using `provider: gitlab` for Merge Requests and the GitLab Pipeline Trigger API for `deploy:helm`.
- GitLab Container Registry image subscription (`registry.gitlab.com/example-group/guestbook-app`, `SemVer`) in `warehouse.yaml`.
- GitLab credential templates in `credentials/secrets.example.yaml` (Project Access Token, Container Registry Deploy Token, Pipeline Trigger Token).

### Changed
- Migrated `warehouse.yaml`, `stages/{dev,staging,prod}.yaml`, and `kustomization.yaml` from GitHub/VM releases to GitLab/Helm values (`envs/<env>/values.yaml`).

### Removed
- Legacy VM-specific `PromotionTask`s (`promotion-tasks/promote-vm-direct.yaml`, `promotion-tasks/promote-vm-via-pr.yaml`).

## [0.1.0] - 2026-12-15

### Added
- Initial Akuity Kargo (`kargo.akuity.io/v1alpha1`) promotion pipeline for the VM-deployed Python Guestbook app (`project.yaml`, `warehouse.yaml`, `kustomization.yaml`).
- Reusable VM promotion tasks (`promote-vm-direct.yaml`, `promote-vm-via-pr.yaml`).
- Environment stages (`stages/dev.yaml`, `stages/staging.yaml`, `stages/prod.yaml`) and HTTP verification `AnalysisTemplate`s (`verification/vm-health-check.yaml`, `vm-smoke-test.yaml`, `vm-prod-verification.yaml`).
