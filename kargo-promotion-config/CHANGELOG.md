# Changelog

All notable changes to `kargo-promotion-config` are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
