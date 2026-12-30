# Changelog

All notable changes to `guestbook-app` are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [6.0.0] - 2026-12-30

### Central OPA/Rego Policy Bundle (`compliance-policies/` as a Signed OCI Artifact)
- **Centralized Policy-as-Code (`policy:conftest`):** Migrated Dockerfile digest/registry/non-root rules (`dockerfile.rego`), GitLab CI supply-chain rules (`gitlab_ci.rego`), Post-Quantum Cryptography rules (`pqc.rego`), and CVE thresholds & time-bound waivers (`cve.rego`, `data/cve_policy.yaml`) into a central OPA/Rego repository (`compliance-policies/`).
- **Signed OCI Bundle & Artifactory Integration:** `compliance-policies` runs `conftest verify`, publishes an immutable OCI artifact via `conftest push`, and signs it with Cosign (`keyless` or air-gapped `kms`). Both `guestbook-app` and `kargo-promotion-config` pull `oci://${POLICY_BUNDLE_REF}` — which automatically points to `${ARTIFACTORY_HOST}/oci-approved/compliance-policies:v6.0.0` under `NETWORK_PROFILE=hybrid|airgapped` with zero additional network endpoints.
- **Massive Repo Simplification:** Deleted `scripts/check_dockerfile_digests.py`, `scripts/check_trusted_registries.py`, `compliance/trusted-registries.yaml`, `tests/test_dockerfile_digests.py`, and `tests/test_ci_compliance.py` (~900 lines removed from `guestbook-app` alone).

### Added
- `policy:conftest` and `provenance:slsa` jobs in `.gitlab-ci.yml`, plus `POLICY_BUNDLE_REF` in `ci/profiles/{public,hybrid,airgapped}.yml`.

### Changed *(Breaking: Custom Python Policy Scripts Replaced by Central OCI Rego Bundle)*
- Updated `README.md`, workspace `README.md`, `compliance/airgap-artifactory-guide.md`, `evolution.md`, `pyproject.toml` (`6.0.0`), `uv.lock`, `scripts/check_euvd.py` (`6.0.0`), and `charts/guestbook/Chart.yaml` (`version: 3.0.0`, `appVersion: "6.0.0"`).

### Removed
- `scripts/check_dockerfile_digests.py`, `scripts/check_trusted_registries.py`, `compliance/trusted-registries.yaml`, `tests/test_dockerfile_digests.py`, and `tests/test_ci_compliance.py`.

## [5.0.1] - 2026-12-30

### Changed
- Clarified the `v1.0.0` → `v1.1.0+` origin story in the workspace root `README.md` (VM-based app with Ansible DTAP promotion modernized via CKAD learnings into a hardened containerized app delivered with Akuity Kargo).

## [5.0.0] - 2026-12-30

### Air-Gapped / Private Network Profiles (`NETWORK_PROFILE`: `public` | `hybrid` | `airgapped`)
- **Single-Variable Network Profile Selector (`ci/profiles/`):** Moved all registry prefixes (`OCI_REGISTRY_CGR`, `OCI_REGISTRY_DHI`, `OCI_REGISTRY_DOCKER`), Trivy DB repos (`TRIVY_DB_REPOSITORY`, `TRIVY_CHECKS_BUNDLE_REPOSITORY`), Python indexes (`PIP_INDEX_URL`, `UV_DEFAULT_INDEX`), internal PKI (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`), Cosign signing mode (`COSIGN_MODE`), strict single-registry lock (`APPROVED_INTERNAL_REGISTRY`), and offline EUVD snapshot (`EUVD_OFFLINE_SNAPSHOT`) into three platform-owned profile files (`ci/profiles/public.yml`, `ci/profiles/hybrid.yml`, `ci/profiles/airgapped.yml`) included conditionally in `.gitlab-ci.yml`.
- **Single Internal Artifactory Hub:** Setting `NETWORK_PROFILE=airgapped` (and `ARTIFACTORY_HOST`) routes every container image, Trivy DB, Python wheel, and offline advisory snapshot through one authorized Artifactory instance with zero internet egress.
- **KMS Cosign Signing & Air-Gapped Kyverno:** Added `COSIGN_MODE=kms` (`--tlog-upload=false` / `--insecure-ignore-tlog`) across `verify:base-images`, `release:sign-and-attest`, and `verify:pre-deploy`, paired with `compliance/kyverno-verify-images-airgap.yaml`.
- **Strict Single-Registry Compliance & Offline EUVD:** Updated `scripts/check_trusted_registries.py` to load `ci/profiles/` automatically and reject any public registry (`TRUSTED-REG-001`) when `APPROVED_INTERNAL_REGISTRY` is active; updated `scripts/check_euvd.py` to support `EUVD_OFFLINE_SNAPSHOT` and `EUVD_API_HOST`; updated `scripts/generate_slsa_provenance.py` to resolve parameterized `Dockerfile` registry ARGs.

### Added
- `ci/profiles/public.yml`, `ci/profiles/hybrid.yml`, `ci/profiles/airgapped.yml`
- `compliance/kyverno-verify-images-airgap.yaml` and `compliance/airgap-artifactory-guide.md`
- Unit tests in `tests/test_ci_compliance.py` (`hybrid` & `airgapped` strict enforcement) and `tests/test_euvd.py` (offline snapshot mode).

### Changed *(Breaking for Unparameterized Hardcoded Registry Assumptions)*
- Parameterized `Dockerfile` (`ARG OCI_REGISTRY_CGR=cgr.dev`, `ARG PIP_INDEX_URL=https://pypi.org/simple`) and `.gitlab-ci.yml` (`include: ci/profiles/*.yml`, BuildKit `--opt build-arg:*`, `COSIGN_MODE`).
- Added `/ci/profiles/` to `.gitlab/CODEOWNERS` (commented out), rewrote root `README.md` for clarity, and bumped `pyproject.toml` (`5.0.0`), `uv.lock`, and `charts/guestbook/Chart.yaml` (`version: 2.0.0`, `appVersion: "5.0.0"`).

## [4.1.0] - 2026-12-23

### Security & Multi-Database Vulnerability Intelligence (ENISA EUVD + OSV.dev)
- **Added non-blocking ENISA EUVD Advisory CI Job (`sca:euvd-advisory`):** Complements Trivy (NVD + GHSA + Alpine/Chainguard/Wolfi + OSV/PyPA + CISA KEV) and hash-locked `pip-audit` (PyPA Advisory DB) with **ENISA's European Union Vulnerability Database** (`https://euvdservices.enisa.europa.eu/api/`) and its **EU-KEV** (`/api/exploitedvulnerabilities`) feed for NIS2/CRA `EUVD-*` advisory IDs and EPSS correlation.
- **Zero Added Dependencies (`scripts/check_euvd.py`):** Uses only the Python standard library (`http.client.HTTPSConnection` pinned to `euvdservices.enisa.europa.eu`, avoiding `B310`/`S310`), filters substring product false positives via exact `enisaIdProduct[].product.name` matching and conservative upper-bound version comparison (`<`, `<=`, `before`, `prior to`, single fixed version), and emits both JUnit XML (`reports/euvd-junit.xml`) and SARIF 2.1.0 (`reports/euvd.sarif`).
- **Documented `osv.dev` Multi-Feed Switch in `sca:pip-audit`:** Added an inline comment in `.gitlab-ci.yml` documenting `--vulnerability-service osv` (queries `https://api.osv.dev/v1/query` across PyPI, GHSA, NVD, and Linux distros) along with its `--require-hashes` trade-off (PyPI validates hashes; OSV checks hash presence only).

### Added
- `scripts/check_euvd.py`: stdlib-only ENISA EUVD & EU-KEV advisory checker emitting JUnit XML and SARIF 2.1.0.
- `tests/test_euvd.py`: offline unit tests verifying substring false-positive filtering, `<`/`<=`/exact version bound filtering, and `[EU-EXPLOITED]` JUnit/SARIF reporting.
- `sca:euvd-advisory` job (`allow_failure: true`, `inherit: { variables: false }`) in `.gitlab-ci.yml`.

### Changed
- Documented `--vulnerability-service osv` switch in `sca:pip-audit` (`.gitlab-ci.yml`).
- Updated `README.md`, workspace `README.md`, `evolution.md`, `pyproject.toml` (`4.1.0`), `uv.lock`, and `charts/guestbook/Chart.yaml` (`version: 1.1.0`, `appVersion: "4.1.0"`).

## [4.0.0] - 2026-12-22

### Architectural Explainer: Stage 6 — Consolidation Complete (`v3.5.0` → `v4.0.0`)

`v4.0.0` completes the 6-stage toolset consolidation and attack-surface reduction initiative while breaking cleanly with the legacy `v1.0.0` cloud-VM layout on `main` (which remains permanently preserved in the `v1.0.0` Git tag and `evolution.md`):

- **Legacy VM Pruning:** Removed 12 obsolete VM files (`deploy/ansible`, `deploy/systemd`, `deploy/scripts`, and `envs/*/{config.yaml,release.yaml,inventory.ini}`), dropped `ansible` from `.checkov.yaml`, and updated `app/main.py` to read `envs/<env>/values.yaml` directly as the single source of truth.
- **Migration to `uv` (`uv.lock` + `dhi.io/uv`):** Replaced experimental `pip lock` (`pylock.toml` / `pylock.dev.toml`) with cross-platform SHA-256 `uv.lock`, exported hash-locked `requirements.lock` / `requirements-dev.lock` via `uv export --frozen`, added `lint:uv-lock` (`dhi.io/uv:0.14.0-debian13-dev`) to enforce zero lockfile drift, hashed `uv.lock` in SLSA v1.0 Provenance, and extended `CI-SCRIPT-002` to require `--frozen`/`--locked` on all CI `uv` commands. Trivy `fs` now natively scans `uv.lock` in both repositories.
- **6-Stage Before vs. After (`v3.5.0` → `v4.0.0`):**
  - **Fallback CI Images:** **7** (`hadolint`, `checkov`, `opengrep`, `trivy`, `gitleaks`, `kaniko`, `glsec`) → **1** (`docker.io/bridgecrew/checkov:3.4.15`); **29 of 31** image references across both repos now run on hardened `cgr.dev` / `dhi.io` images (`ghcr.io` and `gcr.io` eliminated).
  - **Defense-in-Depth Coverage:** **2 independent opinions** across IaC/Dockerfile (`Checkov` + `Trivy misconfig`), offline Python SAST (`Bandit` + `Ruff`), Python SCA (`Trivy uv.lock` + `pip-audit` PyPA DB), Secrets (`Gitleaks` + `Trivy secret`), and `.gitlab-ci.yml` compliance (`Checkov gitlab_ci` + stdlib `ci:pipeline-compliance`).
  - **Cluster & Release Hardening:** Zero Argo Rollouts CRDs (native Kargo HTTP checks), single-owner ECDSA P-384 `cert-manager` `Certificate`, atomic Cosign sign-then-tag closing the Kargo unsigned-tag race, offline `trivy sbom` on verified platform SPDX DSSE attestations, and `inherit: { variables: false }` on all static CI jobs.

### Added
- `uv.lock` (cross-platform SHA-256 lockfile) and `lint:uv-lock` CI job (`dhi.io/uv:0.14.0-debian13-dev@sha256:05d3c44c...`) verifying zero drift between `uv.lock` and exported `requirements*.lock`.
- `uv.lock` SHA-256 hashing in `scripts/generate_slsa_provenance.py` and `--frozen`/`--locked` `uv` enforcement under `CI-SCRIPT-002` in `scripts/check_trusted_registries.py`.

### Changed
- Updated `app/main.py` to read `envs/<env>/values.yaml` directly instead of legacy `config.yaml`/`release.yaml`.
- Exported `requirements.lock` and `requirements-dev.lock` directly from `uv.lock` via `uv export --frozen`.
- Updated `README.md`, workspace `README.md`, `evolution.md`, `pyproject.toml` (`4.0.0`), `.dockerignore`, `.gitlab/CODEOWNERS`, `.checkov.yaml`, and `charts/guestbook/Chart.yaml` (`version: 1.0.0`, `appVersion: "4.0.0"`).

### Removed *(Breaking for Legacy VM Workflows — Preserved in `v1.0.0` Tag)*
- Legacy cloud-VM deployment assets: `deploy/ansible/deploy.yml`, `deploy/systemd/guestbook.service`, `deploy/scripts/deploy-vm.sh`, and `envs/{dev,staging,prod}/{config.yaml,release.yaml,inventory.ini}`.
- Experimental `pylock.toml` and `pylock.dev.toml`.

## [3.9.0] - 2026-12-22

### Architectural Explainer: Stage 5 Consolidation — Eliminating Argo Rollouts CRDs & Deduplicating `cert-manager`

In Stage 5 of the consolidation roadmap, we reduced Kubernetes control-plane CRD sprawl and eliminated a latent `cert-manager` reconciliation conflict:

1. **Native Kargo HTTP Verification (Zero Argo Rollouts CRDs):** In `kargo-promotion-config`, the three `argoproj.io/v1alpha1` `AnalysisTemplate` manifests only performed simple HTTP `GET` checks against `/healthz` and `/api/entries` — requiring an entire `Argo Rollouts` controller and CRD suite in the cluster without using canary traffic splitting or Prometheus metrics. Moving those checks into native Kargo `http` steps (`verify-healthz`, `verify-api-entries`) inside `promote-helm-direct` and `promote-helm-via-mr` keeps Kargo 100% self-contained with zero extra CRDs.
2. **Single Source of Truth for ECDSA P-384 Certificates (`guestbook-app`):** `envs/staging/values.yaml` and `envs/prod/values.yaml` previously set `cert-manager.io/*` annotations on the `Ingress` *while* also enabling the explicit `charts/guestbook/templates/certificate.yaml` `Certificate` targeting the same `secretName`. Removing the duplicate `cert-manager.io/*` Ingress annotations prevents `cert-manager`'s `ingress-shim` from competing with the explicit `Certificate` resource over the same TLS `Secret`.

### Changed
- Removed duplicate `cert-manager.io/*` Ingress annotations from `envs/staging/values.yaml` and `envs/prod/values.yaml`, leaving `charts/guestbook/templates/certificate.yaml` (`tls.certManager.*`) as the sole owner of each ECDSA P-384 `Certificate`.
- Updated `README.md`, workspace `README.md`, `evolution.md`, `pyproject.toml` (`3.9.0`), and `charts/guestbook/Chart.yaml` (`version: 0.11.0`, `appVersion: "3.9.0"`).

## [3.8.0] - 2026-12-22

### Architectural Explainer: Stage 4 Consolidation — Removing `crane` & Closing the Unsigned-Tag Race with `cosign`

In Stage 4 of the toolset consolidation roadmap, we evaluated whether `cgr.dev/chainguard/crane` (`release:publish-semver-tag`) should remain a separate CI job or be consolidated into `release:sign-and-attest` (`cgr.dev/chainguard/cosign`). We chose to **remove `crane` from CI** for three concrete security and operational reasons:

1. **Closes a Real Kargo `Warehouse` Unsigned-Tag Race Condition:** Previously, `release:publish-semver-tag` published `${IMAGE_REPO}:${CI_COMMIT_TAG}` in Job 1, while `release:sign-and-attest` ran 15–30 seconds later in Job 2. If Kargo's `Warehouse` polled GitLab Container Registry during that window, it could create Freight for an **unsigned** SemVer tag before Cosign finished attaching signatures and attestations. By extracting the immutable `containerimage.digest` directly from BuildKit's `reports/build-metadata.json` (`build:distroless-image`), `release:sign-and-attest` now **attests (CycloneDX SBOM + SLSA v1.0 Provenance) and keyless-signs `${IMAGE_REPO}@${IMAGE_DIGEST}` FIRST**, and only publishes `${IMAGE_REPO}:${CI_COMMIT_TAG}` via `cosign copy` as its final step. The SemVer tag never exists in the registry without valid signatures and attestations already attached.
2. **Same Underlying OCI Library, Faster Pipeline, Fewer Images:** Both `crane` and `cosign` are built on `google/go-containerregistry`. Within the same repository, `cosign copy` checks existing layer blobs via `HEAD` (zero layer re-uploads) and writes the tag manifest in <1 second — saving 10–25 seconds of separate GitLab Runner container scheduling/clone overhead and removing 1 CI container image (`cgr.dev/chainguard/crane`) from digest maintenance.
3. **Fail-Closed Release Semantics:** Coupling SemVer tag publication after Cosign signing ensures that if Sigstore/Fulcio has a transient outage, no unverified SemVer tag is leaked to Kargo or rejected downstream by `verify:pre-deploy` and Kyverno.

#### Refined Roadmap Outlook (Stages 5–6)
- **Total CI Container Images Consolidated So Far:** Eliminated `hadolint`, `wollomatic/opengrep`, `ghcr.io/glsec`, archived `gcr.io/kaniko`, and `crane` from CI, and migrated `buildkit`, `trivy`, and `gitleaks` to `dhi.io` (**27 of 29** container image references across both repos now run on hardened `cgr.dev` / `dhi.io`; `docker.io/bridgecrew/checkov` is the sole fallback).
- **Upcoming:** Stage 5 (`Argo Rollouts` `AnalysisTemplate` vs. native Kargo HTTP verification + `cert-manager` Ingress annotation deduplication) and Stage 6 (pruning legacy `v1.0.0` VM files from `main`, dropping experimental `pylock*.toml`, and consolidating stdlib report helpers).

### Changed
- Consolidated `release:publish-semver-tag` into `release:sign-and-attest` in `.gitlab-ci.yml`: extracts `containerimage.digest` from BuildKit's `reports/build-metadata.json`, signs & attests by digest first, then publishes `${IMAGE_REPO}:${CI_COMMIT_TAG}` via `cosign copy` (gated on `build:distroless-image`, `scan:container-cve`, `iac:checkov`, `security:trivy-fs`, `ci:pipeline-compliance`, and `release:publish-helm-oci`).
- Updated `README.md`, workspace `README.md`, `evolution.md`, `pyproject.toml` (`3.8.0`), and `charts/guestbook/Chart.yaml` (`version: 0.10.0`, `appVersion: "3.8.0"`).

### Removed
- `release:publish-semver-tag` CI job and `cgr.dev/chainguard/crane` CI container dependency.

## [3.7.1] - 2026-12-22

### Security & Hardening (Stage 3: Archived Kaniko Removal & `dhi.io` CI Migration)
- **Replaced archived `gcr.io/kaniko-project/executor:v1.23.2-debug`** (eliminating `gcr.io` completely) with digest-pinned Docker Hardened Images rootless BuildKit (`dhi.io/buildkit:0.35.2-debian13-dev@sha256:7c86ed58...`) using `buildctl-daemonless.sh`, `BUILDKITD_FLAGS="--oci-worker-no-process-sandbox"`, registry buildcache (`:buildcache`), `chmod 600 ~/.docker/config.json`, and `--metadata-file reports/build-metadata.json`.
- **Migrated `trivy` and `gitleaks` from `docker.io` fallbacks to digest-pinned Docker Hardened Images (`dhi.io`)**:
  - `dhi.io/trivy:0.77.0-debian13-dev@sha256:2c51d36d...` (`scan:base-image-sbom`, `security:trivy-fs`, `scan:container-cve`)
  - `dhi.io/gitleaks:8.30.1-debian13-dev@sha256:05f7e23e...` (`secrets:gitleaks`)
- **Hardened Image Ratio:** `guestbook-app` now runs **21 of 22** container image references on hardened `cgr.dev` / `dhi.io` images, leaving `docker.io/bridgecrew/checkov:3.4.15` as the sole documented fallback (`compliance/trusted-registries.yaml`; `dhi.io/checkov` returns `404 Not Found`). Note: GitLab Runners require `DOCKER_AUTH_CONFIG` with a read-only `dhi.io` Docker Hub PAT.

### Changed
- Updated `README.md`, workspace `README.md`, `evolution.md`, `pyproject.toml` (`3.7.1`), and `charts/guestbook/Chart.yaml` (`version: 0.9.1`, `appVersion: "3.7.1"`).

## [3.7.0] - 2026-12-22

### Architectural Explainer: Stage 2 Consolidation — Replacing `glsec`, `gitlab-compliance`, and Unofficial `opengrep`

Continuing the multi-stage toolset consolidation roadmap introduced in `v3.6.0`, Stage 2 targets `.gitlab-ci.yml` compliance and SAST, removing **two more third-party community `:latest` fallback container images** (`ghcr.io/glsec/glsec:latest` and `docker.io/wollomatic/opengrep:latest`) while **increasing** Python SAST coverage from 1 to 2 independent offline engines and **tightening** `.gitlab-ci.yml` supply-chain enforcement.

#### Why We Replaced `glsec` and `gitlab-compliance`
1. **Dead `gitlab-compliance` Code Path:** After `v2.0.0` removed unpinned runtime `pip install gitlab-compliance` from `ci:gitlab-compliance` (running on `cgr.dev/chainguard/python:latest-dev`), the `if command -v gitlab-compliance` branch never executed in CI. Keeping `compliance/gitlab-ci.feature` and non-existent `reports/gitlab-compliance.{sarif,-junit.xml}` artifact paths created misleading "green" expectations without executing any BDD checks.
2. **Supply-Chain Risk of `ghcr.io/glsec/glsec:latest`:** `glsec` was pulled from a community `:latest` GHCR image (no free `dhi.io` or `cgr.dev` equivalent), yet its primary checks (`GL001` mutable image tags, remote `curl | sh` execution, and pipeline misconfigurations) overlapped heavily with **Checkov's `gitlab_ci` framework** (already running 59 checks on `guestbook-app` and 13 on `kargo-promotion-config`).
3. **Preserving 2 Independent `.gitlab-ci.yml` Opinions (`Checkov gitlab_ci` + `ci:pipeline-compliance`):** Rather than leaving `.gitlab-ci.yml` with only Checkov, we upgraded our stdlib-only `scripts/check_trusted_registries.py` (running on verified `cgr.dev/chainguard/python:latest-dev` in the renamed `ci:pipeline-compliance` job, gated into `release:*`) to enforce deterministic supply-chain invariants covered by unit tests (`tests/test_ci_compliance.py`):
   - **`TRUSTED-REG-001` / `TRUSTED-REG-002`**: Trusted hardened registry enforcement (`dhi.io/`, `cgr.dev/`, `registry.gitlab.com/`) with documented fallback advisories.
   - **`CI-PIN-001`** *(replaces `glsec GL001`)*: Every `image:` and `services:` entry in `.gitlab-ci.yml` must end with an immutable `@sha256:<64-hex>` digest.
   - **`CI-ISOLATE-001`** *(stronger than `glsec`)*: Every static read-only job (`lint`, `security`, `test`, `ci-compliance`) using an external fallback image must enforce `inherit: { variables: false }`.
   - **`CI-SCRIPT-001`** *(replaces `glsec` script-injection checks)*: Bans `curl`/`wget` piped directly into shells or interpreters (`sh`, `bash`, `python`, etc.) across `before_script`, `script`, and `after_script`.
   - **`CI-SCRIPT-002`** *(stronger than `glsec`)*: Bans any `pip install` in CI scripts that omits `--require-hashes` (allowing only local `--no-deps -e .`).

#### Why We Replaced Unofficial `wollomatic/opengrep:latest` with Offline `Bandit` + `Ruff`
- `docker.io/wollomatic/opengrep:latest` was an unofficial personal Docker Hub build and used `--config auto`, which fetched SAST rules over the network at CI runtime (a reproducibility and supply-chain risk), while still providing only **one** Python SAST opinion.
- Pinning and SHA-256 hash-locking **`bandit==1.9.4`** (PyCQA AST engine) and **`ruff==0.17.8`** (independent Rust parser running `flake8-bandit` `S` + `bugbear` `B` + `pyflakes` `F` + `E9` rules) inside `requirements-dev.lock` added only **1** transitive package (`stevedore==5.10.0`), runs 100% offline inside `cgr.dev/chainguard/python:latest-dev`, and immediately caught two real security improvements we remediated directly:
  - **`B104` / `S104`**: Changed the local dev-server default bind in `app/main.py` from `0.0.0.0` to `127.0.0.1` (while `Dockerfile` explicitly sets `ENV GUESTBOOK_HOST=0.0.0.0` for Gunicorn in containers).
  - **`B314` / `S314`**: Switched `scripts/junit_to_sarif.py` from stdlib `xml.etree.ElementTree.parse` to `defusedxml.ElementTree.parse`.

#### Refined Roadmap Outlook (Stages 3–6)
- **Fallback Container Count So Far:** Reduced unique fallback CI images in `guestbook-app` from **7** (`v3.5.0`) → **6** (`v3.6.0`) → **4** (`v3.7.0`: `checkov`, `trivy`, `gitleaks`, `kaniko`), and eliminated `ghcr.io` entirely.
- **Next Up — Stage 3 (`Kaniko` → Rootless `BuildKit`):** Replace archived `gcr.io/kaniko-project/executor:v1.23.2-debug` (eliminating `gcr.io` as well) with actively maintained digest-pinned `docker.io/moby/buildkit` rootless, subject to GitLab Runner unprivileged userns compatibility. Stages 4–6 (`Crane`, `Argo Rollouts`/`cert-manager`, legacy VM/`pylock*.toml` cleanup) remain queued for subsequent review.

### Added
- Hash-locked `bandit==1.9.4` and `ruff==0.17.8` in `pyproject.toml`, `pylock.dev.toml`, and `requirements-dev.lock`, plus `[tool.ruff]` configuration (`S, B, F, E9` rules) in `pyproject.toml`.
- `sast:bandit` and `sast:ruff` CI jobs on `cgr.dev/chainguard/python:latest-dev` (isolated variables, offline hash-verified installs, JUnit + SARIF artifacts), stdlib converter `scripts/bandit_to_reports.py`, and unit tests (`tests/test_bandit_reports.py`).
- Expanded `.gitlab-ci.yml` supply-chain compliance rules (`CI-PIN-001`, `CI-ISOLATE-001`, `CI-SCRIPT-001`, `CI-SCRIPT-002`) in `scripts/check_trusted_registries.py` with unit tests (`tests/test_ci_compliance.py`).

### Security
- Hardened local dev-server default bind in `app/main.py` from `0.0.0.0` to `127.0.0.1` (`B104`/`S104`).
- Switched JUnit XML parsing in `scripts/junit_to_sarif.py` (and XML test assertions) to `defusedxml.ElementTree` (`B314`/`S314`).

### Changed
- Renamed `ci:gitlab-compliance` to `ci:pipeline-compliance` and updated `release:*` `needs:` gates to require both `iac:checkov` and `ci:pipeline-compliance` (and gated `build:distroless-image` on `sast:bandit` and `sast:ruff`).
- Updated `README.md`, workspace `README.md`, `evolution.md`, `pyproject.toml` (`3.7.0`), and `charts/guestbook/Chart.yaml` (`version: 0.9.0`, `appVersion: "3.7.0"`).

### Removed
- `sast:opengrep`, `ci:glsec`, dead `gitlab-compliance` shell block, `.glsec.yml`, `compliance/gitlab-ci.feature`, and `wollomatic/opengrep` + `ghcr.io/glsec/glsec` fallback entries in `compliance/trusted-registries.yaml`.

## [3.6.0] - 2026-12-21

### Architectural Explainer: Multi-Stage Toolset Consolidation & Attack-Surface Reduction (`v3.6.0`+)

Between `v1.0.0` and `v3.5.0`, the project organically grew to ~35 distinct tools, 12+ CI container images spanning 5 registries (`cgr.dev`, `docker.io`, `ghcr.io`, `gcr.io`, `registry.gitlab.com`), 4 Python lockfiles, multiple Kubernetes controllers, and legacy `v1.0.0` VM artifacts. While every addition solved a specific compliance or security requirement, that cumulative sprawl increases our **supply-chain attack surface**, **digest-pinning churn**, and **CI credential blast radius**.

Starting in `v3.6.0`, we are executing a **6-stage consolidation roadmap** governed by three architectural invariants (to be reviewed and refined after each stage):

1. **Two-Scanner Defense-in-Depth (No Single-Tool Monoculture):** Collapsing every static security check into a single tool (e.g., relying solely on Trivy for IaC, Dockerfile, SCA, secrets, and CI checks) would put excessive trust in one parser, one rule engine, and one vulnerability feed. Instead, we require **at least two independent scanner opinions or vulnerability databases per critical security domain**, while eliminating 3rd-tool overlap and single-purpose fallback containers.
2. **Prefer Hash-Locked Packages on Hardened `cgr.dev/chainguard/*` Images over Third-Party Containers:** Adding a SHA-256 hash-locked Python wheel (`--require-hashes`) to our already-verified `cgr.dev/chainguard/python:latest-dev` image introduces far less supply-chain risk than pulling an unverified third-party Docker Hub or GHCR container image.
3. **Least-Privilege CI Variable Isolation (`inherit: { variables: false }`):** Static read-only lint, security, test, and compliance jobs must opt out of global pipeline variable inheritance and declare only minimal non-secret variables (`REPORTS_DIR`, `RUNNER_GENERATE_ARTIFACTS_METADATA`), narrowing the blast radius of any third-party scanner execution.

#### Choices Made & Implemented in Stage 1 (`v3.6.0` — Static IaC, Dockerfile, Secrets, Offline SBOM & Python SCA)

- **Dropped Hadolint (`-1` `docker.io` fallback image) in favor of `Checkov` + `Trivy misconfig`:** Previously, `Dockerfile` was checked by three tools (`Hadolint`, `Checkov`, and `check_dockerfile_digests.py`). Enabling `misconfig` inside our existing `Trivy` filesystem scan pairs **Checkov** (Opinion #1) with **Trivy `misconfig`** (Opinion #2) across all Dockerfiles, Helm templates, and Kubernetes manifests, while `scripts/check_dockerfile_digests.py` continues enforcing `@sha256:` pinning on `Dockerfile`, `Dockerfile.*`, and `*.Dockerfile`.
- **Retained Gitleaks + enabled Trivy `secret` (`+0` images, 2-opinion secret detection across history, tree & image layers):** Rather than replacing Gitleaks, we paired `gitleaks git` (`GIT_DEPTH: 0` full commit history) with `trivy fs --scanners ...,secret` (working tree) and `trivy image --scanners vuln,secret` (compiled container layers).
- **Switched `scan:base-image-sbom` from redundant `trivy image` pulls to offline `trivy sbom` on verified SPDX DSSE attestations:** Multi-arch Chainguard OCI indexes wrap child platform digests inside an index SPDX attestation. `verify:base-images` now verifies both the index and the `linux/amd64` platform Cosign signature + SPDX DSSE attestation (`base-*.spdx.dsse.json`), and `scan:base-image-sbom` scans those verified attestations offline via `trivy sbom` (`attest-spdx-json`) without re-pulling image layers.
- **Added hash-locked `pip-audit==2.10.1` (`+0` images, 2nd independent Python SCA database):** Running on `cgr.dev/chainguard/python:latest-dev` with `--require-hashes --disable-pip --strict --vulnerability-service pypi`, `sca:pip-audit` cryptographically validates all PyPI SHA-256 hashes in `requirements.lock` and `requirements-dev.lock` while querying the PyPA Advisory Database alongside Trivy's vulnerability DB.
- **Isolated CI variable inheritance (`inherit: { variables: false }`):** Applied across all 12 static read-only lint, security, test, and compliance jobs in `.gitlab-ci.yml`.

#### Upcoming Consolidation Roadmap & Implications (Stages 2–6 — Choices Refined After Each Stage)

- **Stage 2 — SAST & `.gitlab-ci.yml` Compliance:** Evaluate replacing the unofficial `docker.io/wollomatic/opengrep:latest` container (which downloads rules at runtime via `--config auto`) and `ghcr.io/glsec/glsec:latest` (plus the dead `if command -v gitlab-compliance` shell block) with **two** hash-locked offline Python SAST engines (`bandit` + `ruff` `S` rules on `cgr.dev/chainguard/python`) and **two** `.gitlab-ci.yml` compliance opinions (`Checkov gitlab_ci` + expanded `check_trusted_registries.py` enforcing `@sha256:`, `inherit: variables: false`, and safe `script:` rules). *Implications:* Eliminates 2 community `:latest` fallback containers and runtime network rule downloads while upgrading Python SAST from 1 to 2 independent engines.
- **Stage 3 — Container Image Builder (`Kaniko` vs. Rootless `BuildKit`):** Evaluate replacing archived `gcr.io/kaniko-project/executor` (archived upstream in 2025 with frozen Go dependencies) with actively maintained rootless `moby/buildkit:rootless` (or Chainguard/Buildah equivalents). *Implications:* Removes an unmaintained GCR build container and unlocks BuildKit cache/OCI exports, subject to unprivileged GitLab Runner `seccomp`/userns compatibility.
- **Stage 4 — OCI Registry Tagging (`Crane` vs. `Cosign` / `BuildKit`):** Evaluate whether `cgr.dev/chainguard/crane` should be consolidated into existing `cosign` / `buildkit` steps or deliberately retained as a minimal zero-CVE Chainguard utility that cleanly promotes candidate SHA manifests to SemVer tags without re-pushing layers. *Implications:* Balances `-1` Chainguard CLI image against explicit post-scan tag gating clarity.
- **Stage 5 — Kubernetes Controllers & Certificate Deduplication:** Evaluate replacing `Argo Rollouts` `AnalysisTemplate` CRDs with Kargo's native `http` verification capabilities (eliminating a full cluster operator if progressive canarying is unused) and deduplicating `cert-manager` Ingress annotations vs. explicit `charts/guestbook/templates/certificate.yaml` so ECDSA P-384 certificate ownership has a single source of truth. *Implications:* Shrinks cluster CRD/controller attack surface and avoids `ingress-shim` vs. explicit `Certificate` drift.
- **Stage 6 — Legacy VM Pruning, Lockfile Deduplication & Script Consolidation:** Evaluate removing legacy `v1.0.0` VM files (`deploy/`, `envs/*/{release.yaml,config.yaml,inventory.ini}`) from `main` (permanently preserved in tag `v1.0.0` and `evolution.md`), dropping experimental `pip lock` `pylock*.toml` files (`4 → 2` lockfiles), and consolidating stdlib JUnit/SARIF converters under `scripts/`. *Implications:* Reduces repository clutter, experimental tooling churn, and script maintenance overhead.

### Added
- Hash-locked `pip-audit==2.10.1` in `pyproject.toml`, `pylock.dev.toml`, and `requirements-dev.lock`, plus `sca:pip-audit` CI job (`--require-hashes --disable-pip --strict --vulnerability-service pypi`), stdlib JUnit XML + SARIF 2.1.0 converter (`scripts/pip_audit_to_reports.py`), and unit tests (`tests/test_pip_audit_reports.py`).
- Static CI variable isolation (`inherit: { variables: false }` via `.isolated_default_job` and explicit non-secret `variables:`) across all read-only lint, security, test, and compliance jobs in `.gitlab-ci.yml`.
- `[tool.pytest.ini_options]` (`pythonpath = ["."]`) in `pyproject.toml`.

### Changed
- Upgraded `scripts/trivy-junit.tpl` to emit JUnit testsuites for `.Vulnerabilities`, `.Misconfigurations`, `.Secrets`, and `.Licenses` with XML escaping.
- Upgraded `sca:trivy-fs` to `security:trivy-fs` (`--scanners vuln,misconfig,secret,license`) and `scan:container-cve` to `--scanners vuln,secret`.
- Updated `verify:base-images` to resolve multi-arch OCI indexes to verified `linux/amd64` platform SPDX DSSE attestations (`base-*.spdx.dsse.json`), and updated `scan:base-image-sbom` to scan them offline via `trivy sbom` instead of re-pulling upstream images.
- Updated `README.md`, workspace `README.md`, `evolution.md`, `pyproject.toml` (`3.6.0`), and `charts/guestbook/Chart.yaml` (`version: 0.8.0`, `appVersion: "3.6.0"`).

### Removed
- `lint:hadolint` CI job, `.hadolint.yaml`, `scripts/sarif_to_junit.py`, and `docker.io/hadolint/hadolint` fallback exception in `compliance/trusted-registries.yaml` (replaced by `Checkov` + `Trivy misconfig` + `lint:dockerfile-digests`).

## [3.5.0] - 2026-12-21

### Added
- Non-blocking `security:crypto-cbom` CI job (`allow_failure: true`) running `scripts/generate_cbom_and_audit.py` to detect weak TLS protocols, small/weak keys, broken ciphers/hashes, and TLS verification bypasses while emitting CycloneDX 1.6 CBOM (`cbom.cdx.json`), SARIF 2.1.0, and JUnit XML artifacts.
- Checked-in baseline CycloneDX 1.6 CBOM (`compliance/cbom.cdx.json`) and unit tests (`tests/test_crypto_cbom.py`).

### Changed
- Updated `README.md`, workspace `README.md`, `evolution.md`, `pyproject.toml` (`3.5.0`), and `charts/guestbook/Chart.yaml` (`version: 0.7.0`, `appVersion: "3.5.0"`).

## [3.4.0] - 2026-12-21

### Added
- **PQC Readiness & Encryption Policy**: Added `compliance/pqc-policy.md` and reference `compliance/ingress-nginx-pqc-configmap.yaml` (TLS 1.3, hybrid `X25519MLKEM768` key exchange, 256-bit ciphers, `$ssl_curve` logging).
- **Crypto-Agile ECDSA P-384 Certificates**: Added `charts/guestbook/templates/certificate.yaml` (`cert-manager.io/v1`) and P-384 `cert-manager` + forced HTTPS redirect annotations in `envs/staging/values.yaml` and `envs/prod/values.yaml`.
- Unit test verifying `Secure; HttpOnly; SameSite=Lax` CSRF cookies behind TLS-terminating Ingress (`test_secure_csrf_cookie_behind_tls_proxy`).

### Security
- Added Werkzeug `ProxyFix` in `app/main.py` so `request.is_secure` enforces `Secure` CSRF cookies behind TLS Ingress, and upgraded HSTS to include `preload`.

### Changed
- Updated `README.md`, workspace `README.md`, `evolution.md`, `pyproject.toml` (`3.4.0`), and `charts/guestbook/Chart.yaml` (`version: 0.6.0`, `appVersion: "3.4.0"`).

## [3.3.0] - 2026-12-16

### Security
- Upgraded and pinned `gunicorn` from `23.0.0` to `27.0.1`, gaining RFC 9110 / RFC 9112 HTTP request smuggling & DoS protections (`CVE-2026-134821` / `CVE-2026-134822`) and graceful `SIGTERM` keep-alive draining (`Connection: close`).

### Changed
- Regenerated `pylock.toml`, `pylock.dev.toml`, `requirements.lock` (reduced from 10 to 9 runtime packages as Gunicorn 26+ dropped `packaging`), and `requirements-dev.lock` with multi-platform SHA-256 hashes.
- Updated `evolution.md`, `pyproject.toml` (`3.3.0`), and `charts/guestbook/Chart.yaml` (`version: 0.5.0`, `appVersion: "3.3.0"`).

## [3.2.1] - 2026-12-16

### Security
- Upgraded and pinned `pytest` from `8.4.2` to `9.0.3` (remediating Dependabot alert for `pytest < 9.0.2`) and regenerated `pylock.dev.toml` and `requirements-dev.lock` with SHA-256 hashes.

### Changed
- Updated digest-pinned CI tooling images: Hadolint (`v2.16.1-debian`), Trivy (`0.77.0`), Gitleaks (`v8.30.1`), and Checkov (`3.4.15`).
- Updated `README.md`, `evolution.md`, `pyproject.toml` (`3.2.1`), and `charts/guestbook/Chart.yaml` (`version: 0.4.3`, `appVersion: "3.2.1"`).

## [3.2.0] - 2026-12-16

### Added
- Categorized, alphabetically sorted Tools, Utilities & Applications inventory in workspace `README.md`.

### Changed
- Updated `evolution.md`, `pyproject.toml` (`3.2.0`), and `charts/guestbook/Chart.yaml` (`version: 0.4.2`, `appVersion: "3.2.0"`).

## [3.1.0] - 2026-12-16

### Added
- Comprehensive end-to-end SDLC Mermaid flowchart in workspace `README.md` mapping Git commit, lint/security/upstream verification, SLSA v1.0 provenance, Cosign signing & attestation, Kargo promotion, pre-deploy verification, and Kyverno runtime admission.

### Changed
- Updated `evolution.md`, `pyproject.toml` (`3.1.0`), and `charts/guestbook/Chart.yaml` (`version: 0.4.1`, `appVersion: "3.1.0"`).

## [3.0.0] - 2026-12-16

### Added
- **Upstream Artifact Verification (`verify:base-images` + `scan:base-image-sbom`)**: Verifies Cosign keyless signatures and signed SPDX SBOM attestations on all `Dockerfile` base images before building, then scans those authentic base images with Trivy (`HIGH,CRITICAL`) publishing JUnit + SARIF reports.
- **SLSA v1.0 Provenance (`scripts/generate_slsa_provenance.py` + `tests/test_slsa_provenance.py`)**: Generates `https://slsa.dev/provenance/v1` predicates recording GitLab CI build parameters and resolved digests (`Dockerfile` base images, `requirements.lock`, `Chart.yaml`), plus `RUNNER_GENERATE_ARTIFACTS_METADATA: "true"`.
- **Signed SBOM & Signed OCI Helm Charts (`release:publish-helm-oci` + `release:sign-and-attest`)**: Packages and pushes `charts/guestbook` as an OCI Helm chart, signs the container image, signs the CycloneDX SBOM blob (`sbom.cdx.json.sigstore.json`), signs the OCI Helm chart, and attaches CycloneDX SBOM + SLSA v1.0 Provenance attestations via GitLab OIDC.
- **Pre-Deploy Verification (`verify:pre-deploy`)**: Verifies container image and OCI Helm chart Cosign signatures, CycloneDX SBOM, and SLSA v1.0 Provenance before `deploy:helm` deploys the verified OCI chart.

### Changed
- Updated `compliance/kyverno-verify-images.yaml` to enforce Cosign signature, CycloneDX SBOM, and SLSA v1.0 Provenance at Kubernetes admission time.
- Updated `README.md`, `evolution.md`, workspace `README.md`, `pyproject.toml` (`3.0.0`), and `charts/guestbook/Chart.yaml` (`version: 0.4.0`, `appVersion: "3.0.0"`).

## [2.1.0] - 2026-12-15

### Added
- `scripts/check_dockerfile_digests.py` and CI job `lint:dockerfile-digests` enforcing immutable `@sha256:` digests across all `Dockerfile`, `Dockerfile.*`, and `*.Dockerfile` files, publishing JUnit XML and SARIF 2.1.0 artifacts.
- Unit tests for Dockerfile digest enforcement in `tests/test_dockerfile_digests.py`.

### Changed
- Pinned `Dockerfile` `FROM` base images to verified Chainguard SHA-256 digests (`cgr.dev/chainguard/python@sha256:...`) with version comments.
- Updated `lint:hadolint` to automatically discover and lint all `Dockerfile`, `Dockerfile.*`, and `*.Dockerfile` files.
- Updated `README.md`, `evolution.md`, and workspace `README.md`.

## [2.0.1] - 2026-12-15

### Changed
- Updated `README.md`, `evolution.md`, and workspace `README.md` with full `v2.0.0` documentation (digest pinning, Cosign/SBOM/Kyverno, SCA/licenses, `NetworkPolicy`/`PDB`/`topologySpreadConstraints`, commented `CODEOWNERS`, Renovate, CSRF, security headers, and rate limiting).

## [2.0.0] - 2026-12-15

### Added
- Keyless Cosign image signing and CycloneDX SBOM attestation (`release:sign-and-attest` via GitLab OIDC) plus Kyverno `ClusterPolicy` (`compliance/kyverno-verify-images.yaml`).
- SCA & OSS license scanning (`sca:trivy-fs`) publishing JUnit and SARIF artifacts.
- `NetworkPolicy` (`charts/guestbook/templates/networkpolicy.yaml`), `PodDisruptionBudget` (`charts/guestbook/templates/pdb.yaml`), and `topologySpreadConstraints` in `deployment.yaml`.
- Commented-out `.gitlab/CODEOWNERS` and `renovate.json` (`pinDigests: true`).
- Application security headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), CSRF double-submit protection on `POST /entries`, `16 KiB` body cap, and sliding-window rate limiting (`429` + `Retry-After`) with unit tests.

### Changed
- Pinned all CI job images to live, verified `@sha256:` digests; removed unpinned runtime `pip install` in `ci:gitlab-compliance`.
- Enabled all Checkov checks with zero skips (including `CKV_K8S_43` image digest pinning).
- Standardized all environments (`dev`, `staging`, `prod`) to `replicaCount: 1` with create-before-destroy rolling updates (`maxSurge: 1`, `maxUnavailable: 0`).

## [1.7.0] - 2026-12-15

### Added
- `release:publish-semver-tag` job (`cgr.dev/chainguard/crane:latest-dev`) that promotes the candidate SHA image to `$CI_COMMIT_TAG` only after `scan:container-cve`, `ci:glsec`, and `ci:gitlab-compliance` pass, gating Kargo Warehouse Freight creation.
- Chronological project evolution file tree in `evolution.md` and `CHANGELOG.md`.

### Changed
- `build:distroless-image` now pushes only the candidate `:$CI_COMMIT_SHORT_SHA` tag; `scan:container-cve` scans the candidate SHA image before SemVer publication.
- Updated `README.md` with full documentation covering Python 3.13, lockfiles, `dhi.io`/`cgr.dev` hardened images, OSS security/linting jobs, compliance checks, and CI release gating.

## [1.6.0] - 2026-12-15

### Added
- Trusted hardened registry policy (`compliance/trusted-registries.yaml`) prioritizing `dhi.io/`, `cgr.dev/`, and `registry.gitlab.com/` with documented fallback exceptions.
- Automated trusted-registry compliance checker (`scripts/check_trusted_registries.py`) emitting JUnit XML (`reports/trusted-registries-junit.xml`) and SARIF 2.1.0 (`reports/trusted-registries.sarif`).
- BDD trusted-registry scenario in `compliance/gitlab-ci.feature`.

### Changed
- Wired trusted-registry compliance checks and artifacts into the `ci:gitlab-compliance` GitLab CI job.

## [1.5.0] - 2026-12-15

### Added
- Portable Trivy JUnit XML template (`scripts/trivy-junit.tpl`) compatible with hardened Trivy container images.

### Changed
- Migrated `Dockerfile` to Docker Hardened Images (`dhi.io/python:3.13-dev` → `dhi.io/python:3.13`, non-root UID `65532`, SLSA L3 provenance + SBOM + VEX).
- Prioritized `dhi.io` and `cgr.dev/chainguard/*` hardened images across `.gitlab-ci.yml` (`python`, `helm`, `kaniko`, `trivy`, `gitleaks`), falling back to `docker.io`/`ghcr.io` only where no free hardened equivalent exists.
- Restricted `.hadolint.yaml` `trustedRegistries` to `dhi.io`, `cgr.dev`, and `registry.gitlab.com`.

## [1.4.0] - 2026-12-15

### Added
- `ci-compliance` stage in `.gitlab-ci.yml` running `glsec` and `gitlab-compliance` against `.gitlab-ci.yml` itself with JUnit and SARIF artifact publishing.
- `.glsec.yml` configuration and `compliance/gitlab-ci.feature` BDD policy definitions.

## [1.3.0] - 2026-12-15

### Added
- OSS linting and security scanning in `.gitlab-ci.yml`: Hadolint, Checkov, OpenGrep, Gitleaks, and Trivy container CVE scanning (`HIGH,CRITICAL`).
- `.checkov.yaml` and `.hadolint.yaml` configurations.
- Stdlib report converters (`scripts/sarif_to_junit.py`, `scripts/junit_to_sarif.py`) so all CI checks publish both JUnit XML and SARIF 2.1.0 artifacts.

### Changed
- Hardened `Dockerfile` with a Python-native `HEALTHCHECK` (`CKV_DOCKER_2`).
- Hardened `charts/guestbook/` templates and `envs/*/values.yaml` (`image.pullPolicy: Always`, `automountServiceAccountToken: false` on Pod spec, explicit non-`default` namespaces, optional `image.digest`).

## [1.2.0] - 2026-12-15

### Added
- Multi-platform SHA-256 hash-locked dependency files (`requirements.lock`, `requirements-dev.lock`) and PEP 751 lockfiles (`pylock.toml`, `pylock.dev.toml`).

### Changed
- Upgraded Python runtime and container base from Python 3.11 to Python 3.13 (`pyproject.toml`, `Dockerfile`, `.gitlab-ci.yml`, `deploy/ansible/deploy.yml`).
- Pinned direct dependencies (`Flask==3.1.3`, `PyYAML==6.0.5`, `gunicorn==23.0.0`, `pytest==8.4.2`) and enforced `--no-deps --require-hashes` installs.

## [1.1.0] - 2026-12-15

### Added
- Multi-stage distroless `Dockerfile` and `.dockerignore`.
- Hardened Helm chart (`charts/guestbook/`) and folder-based Helm values (`envs/dev/values.yaml`, `envs/staging/values.yaml`, `envs/prod/values.yaml`).
- GitLab CI pipeline (`.gitlab-ci.yml`) with `pytest`, `helm lint`/`template`, rootless Kaniko image builds, and triggered `helm upgrade --install --atomic` deployments.

### Removed
- GitHub Actions workflow (`.github/workflows/deploy-vm.yml`) following migration to GitLab.

## [1.0.0] - 2026-12-15

### Added
- Initial Python/Flask Guestbook web application (`app/main.py`, `tests/test_app.py`) with `/`, `/api/entries`, `/healthz`, and `/version` endpoints.
- Folder-based environment separation on `main` (`envs/dev/`, `envs/staging/`, `envs/prod/`).
- Cloud VM deployment assets (`deploy/ansible/deploy.yml`, `deploy/systemd/guestbook.service`, `deploy/scripts/deploy-vm.sh`).
