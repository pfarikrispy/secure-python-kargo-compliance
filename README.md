# Akuity Kargo Use Case: Hardened Python Guestbook App (GitLab + Helm + CI Compliance)

This workspace contains two Git repositories demonstrating how **Akuity Kargo** controls the promotion lifecycle of a Python 3.13 Guestbook application on **GitLab**, using **folder-based environment separation** (`envs/dev`, `envs/staging`, `envs/prod` on `main`).

The project evolved from a cloud-VM deployment (`v1.0.0`, preserved in Git tag history) into a streamlined, CKAD-ready, PQC-prepared, supply-chain-hardened container & Helm workflow (`v4.1.0`) enforcing a **multi-database defense-in-depth** security architecture across IaC/Dockerfile checks, offline Python SAST (`Bandit` + `Ruff`), Python SCA (`Trivy` on `uv.lock` + `pip-audit` on PyPA/OSV + non-blocking **ENISA EUVD / EU-KEV** advisory correlation), secret detection (`Gitleaks` + `Trivy`), `.gitlab-ci.yml` supply-chain compliance (`Checkov` + stdlib pipeline policy), upstream base-image Cosign + offline SPDX SBOM verification, CycloneDX 1.6 CBOM generation, atomic sign-then-tag keyless Cosign signing + signed CycloneDX SBOM + SLSA v1.0 Provenance attestations for both container images and OCI Helm charts, native Kargo HTTP verification (zero Argo Rollouts CRDs), Kyverno admission enforcement, and isolated CI execution (with **30 of 32** container image references running on hardened `cgr.dev` / `dhi.io` images).

## Repositories

1. [`guestbook-app/`](./guestbook-app/) — **Application, Hardened Container, Helm Chart & CI**
   - **Python 3.13 / Flask** Guestbook app (`app/main.py`) with `/`, `/api/entries`, `/healthz`, `/version`, security HTTP headers (`CSP`, `HSTS preload`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), Werkzeug `ProxyFix` enforcing `Secure` CSRF double-submit cookies behind TLS Ingress, `16 KiB` body cap, and sliding-window rate limiting (`429` + `Retry-After`).
   - **Pinned & Hash-Locked Dependencies (`uv`)**: exact pins in `pyproject.toml`, cross-platform SHA-256 `uv.lock`, and `uv export --frozen` hash-locked `requirements.lock` / `requirements-dev.lock` (verified by `lint:uv-lock` on `dhi.io/uv`), audited independently by **Trivy** (native `uv.lock` SCA), hash-locked **`pip-audit`** (PyPA Advisory DB, with documented `osv.dev` switch), and non-blocking **ENISA EUVD** (`sca:euvd-advisory`, EU NIS2/CRA `EUVD-*` IDs, EPSS & EU-KEV).
   - **Hardened Container Image & OCI Helm Chart**: multi-stage `Dockerfile` (`cgr.dev/chainguard/python@sha256:...`, non-root UID `65532`, no shell, Python-native `HEALTHCHECK`) with upstream Cosign + offline SPDX SBOM vulnerability verification (`trivy sbom`) before build; keyless-signed via Cosign + GitLab OIDC with signed CycloneDX SBOM bundle, SLSA v1.0 Provenance attestation (`https://slsa.dev/provenance/v1`), signed OCI Helm chart (`oci://<registry>/charts/guestbook`), pre-deploy Cosign verification, and Kyverno admission policy (`compliance/kyverno-verify-images.yaml`).
   - **Hardened Helm Chart & PQC Readiness** (`charts/guestbook/`): `replicaCount: 1` across all environments with create-before-destroy rolling updates (`maxSurge: 1`, `maxUnavailable: 0`), `NetworkPolicy` (default-deny ingress/egress), `PodDisruptionBudget`, `topologySpreadConstraints`, crypto-agile `cert-manager` **ECDSA P-384** `Certificate` (`rotationPolicy: Always`), reference **TLS 1.3 + `X25519MLKEM768`** `ingress-nginx` ConfigMap (`compliance/ingress-nginx-pqc-configmap.yaml`), PQC policy (`compliance/pqc-policy.md`), CycloneDX 1.6 CBOM (`compliance/cbom.cdx.json`), `runAsNonRoot`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `automountServiceAccountToken: false`, `image.pullPolicy: Always`, digest pinning (`image.digest`), and non-`default` namespaces.
   - **Governance & CI Variable Isolation**: static read-only CI scan jobs enforce `inherit: { variables: false }`, paired with pre-filled commented-out `.gitlab/CODEOWNERS` and `renovate.json` (`pinDigests: true`).

2. [`kargo-promotion-config/`](./kargo-promotion-config/) — **Akuity Kargo Promotion Pipeline**
   - `Project` + `ProjectConfig` (auto-promotion into `dev`).
   - `Warehouse` subscribing to both the **GitLab repo** (SemVer tags) and **GitLab Container Registry** (hardened Python 3.13 SemVer images).
   - Reusable `PromotionTask`s (`promote-helm-direct`, `promote-helm-via-mr`) with a tag-filtered **`verify-ci-passed`** GitLab Pipelines API gate (`sha` + `ref` + `status=success`), updating both `image.tag` and `image.digest` in `envs/<env>/values.yaml`, opening/waiting on **GitLab Merge Requests** (`provider: gitlab`), triggering GitLab CI Helm rollouts, and polling `/version`.
   - `Stage` definitions (`dev` → `staging` → `prod`), native Kargo HTTP `/version`, `/healthz`, and `/api/entries` verification steps (zero Argo Rollouts CRDs), two-scanner IaC & secret CI checks (`Checkov` + `Trivy` + `Gitleaks`), CycloneDX 1.6 CBOM (`compliance/cbom.cdx.json`), commented-out `.gitlab/CODEOWNERS`, and `renovate.json`.

## End-to-End SDLC & Promotion Flow (Git → SLSA/Cosign → Kargo → Kubernetes)

```mermaid
flowchart TD
    DEV(["Developer Commit & SemVer Tag\n(git push v4.1.0 to GitLab)"])

    subgraph CI_LINT["1. Lint Stage (Isolated Vars, JUnit + SARIF)"]
        DFDIG["lint:dockerfile-digests\nRequire @sha256 on all Dockerfiles"]
        HLINT["lint:helm\nLint & template dev/staging/prod"]
        UVLOCK["lint:uv-lock (dhi.io/uv)\nVerify uv.lock == requirements*.lock"]
    end

    subgraph CI_SEC["2. Two-Opinion Security & Upstream Verification Stage (Isolated Vars, JUnit + SARIF)"]
        UPCOS["verify:base-images\nCosign verify Chainguard FROM\n+ extract verified amd64 SPDX DSSE SBOM"]
        UPSBOM["scan:base-image-sbom\nOffline trivy sbom CVE scan\non verified SPDX DSSE attestations"]
        CHKV["iac:checkov (IaC/Dockerfile #1 + CI #1)\nDockerfile, Helm, GitLab CI (0 skips)"]
        TRIVYFS["security:trivy-fs\nIaC/Dockerfile #2 + Secrets #2\n+ Python SCA #1 + OSS Licenses"]
        PIPAUD["sca:pip-audit (Python SCA #2)\nHash-locked pip-audit vs PyPA DB\n(documented --vulnerability-service osv switch)"]
        EUVD["sca:euvd-advisory (allow_failure)\nENISA EUVD + EU-KEV & EPSS correlation"]
        BANDIT["sast:bandit (Python SAST #1)\nHash-locked PyCQA AST scanner"]
        RUFF["sast:ruff (Python SAST #2)\nHash-locked Ruff (S, B, F, E9)"]
        GLEAK["secrets:gitleaks (Secrets #1)\nFull Git history secret scan"]
        CBOM["security:crypto-cbom (allow_failure)\nCrypto audit + CycloneDX 1.6 CBOM"]
    end

    subgraph CI_TEST["3. Test Stage (Isolated Vars, JUnit + SARIF)"]
        PYT["test:python\nPython 3.13 hash-locked deps\npytest (CSRF, headers, rate limits, scripts)"]
    end

    subgraph CI_PKG["4. Package & Container Scan Stages"]
        KAN["build:distroless-image\nDHI BuildKit rootless (dhi.io/buildkit)\nPush candidate :$CI_COMMIT_SHORT_SHA + build-metadata.json"]
        TRIVY["scan:container-cve\nDHI Trivy HIGH/CRITICAL CVE + Secret gate\n+ generate CycloneDX SBOM (sbom.cdx.json)"]
    end

    subgraph CI_COMP["5. CI Compliance & SLSA Generation Stage (Isolated Vars)"]
        TREG["ci:pipeline-compliance (CI #2)\nTrusted registries + @sha256 pins +\ninherit:variables:false + safe scripts\n+ SLSA v1.0 Provenance predicate"]
    end

    subgraph CI_REL["6. Release, Signing & Attestation Stage (GitLab OIDC -> Sigstore/Rekor)"]
        HOCI["release:publish-helm-oci\nhelm package & push OCI chart\noci://registry/charts/guestbook"]
        COSIGN["release:sign-and-attest (Cosign Keyless, Sign-Then-Tag)\n- Extract digest from BuildKit build-metadata.json\n- Attest CycloneDX SBOM & SLSA v1.0 + Sign Image by digest\n- Sign SBOM Blob (sigstore bundle)\n- Attest SLSA v1.0 & Sign OCI Helm Chart\n- cosign copy @digest -> :$CI_COMMIT_TAG (gates Kargo Warehouse)"]
    end

    subgraph KARGO["7. Akuity Kargo Promotion Lifecycle (Folder-Based Envs on main)"]
        WH["Kargo Warehouse\nWatches GitLab SemVer tag + Registry Image\nCreates immutable Freight"]
        KDEV["Stage: dev (auto-promoted)\nverify-ci-passed (GitLab API: sha + ref)\nDirect commit tag+digest -> envs/dev/values.yaml"]
        KSTG["Stage: staging\nverify-ci-passed -> GitLab MR -> merge\nenvs/staging/values.yaml (tag + digest)"]
        KPRD["Stage: prod\nverify-ci-passed -> Approval GitLab MR -> merge\nenvs/prod/values.yaml (tag + digest) + notify"]
    end

    subgraph DEPLOY["8. Pre-Deploy Verification & Helm Rollout"]
        PREDEP["verify:pre-deploy (Cosign)\nVerify Image Signature + CycloneDX + SLSA v1.0\nVerify OCI Helm Chart Signature + SLSA v1.0"]
        HELMUP["deploy:helm\nhelm upgrade --install --atomic\nfrom verified OCI chart + envs/ENV/values.yaml"]
    end

    subgraph K8S["9. Kubernetes Runtime & Kargo Verification"]
        KYV["Kyverno Admission Controller\nEnforces Cosign Signature\n+ CycloneDX SBOM + SLSA v1.0 Provenance"]
        POD["Hardened Guestbook Pod\nNon-root 65532, readOnlyRootFS, NetworkPolicy,\nPDB, topologySpread, P-384 TLS, create-before-destroy"]
        VERIFY["Kargo Native HTTP Verification\n/version + /healthz + /api/entries checks\ninside PromotionTask (zero Argo Rollouts CRDs)"]
    end

    DEV --> DFDIG & HLINT & UVLOCK
    DEV --> UPCOS & CHKV & TRIVYFS & PIPAUD & EUVD & BANDIT & RUFF & GLEAK & CBOM
    DEV --> PYT

    UPCOS --> UPSBOM
    UPSBOM & BANDIT & RUFF & PIPAUD & PYT --> KAN
    KAN --> TRIVY

    DEV --> TREG
    HLINT & CHKV & TRIVYFS & TREG --> HOCI

    HOCI & TRIVY & CHKV & TRIVYFS & TREG --> COSIGN

    COSIGN --> WH
    WH --> KDEV
    KDEV --> PREDEP
    PREDEP --> HELMUP
    HELMUP --> KYV
    KYV --> POD
    POD --> VERIFY
    VERIFY -. "Verified Freight" .-> KSTG
    KSTG -. "Triggers Deploy & Verify" .-> KPRD
```

## Hardened Image, Two-Scanner Defense-in-Depth & CI Isolation Policy

- **Hardened Registries First**: Both repositories prioritize free hardened container images from **Docker Hardened Images (`dhi.io`)** and **Chainguard (`cgr.dev/chainguard/*`)**, falling back to `docker.io` only where no free hardened equivalent exists (`checkov` is the sole remaining fallback across both repos; `ghcr.io` and `gcr.io` are completely eliminated). All CI job images are pinned to live-verified `@sha256:...` digests (managed by Renovate), and every fallback is documented in `compliance/trusted-registries.yaml` and automatically reported in CI artifacts.
- **Two Independent Opinions per Security Domain**: Rather than trusting a single scanner monoculture, critical domains pair two independent engines/databases (`Checkov` + `Trivy misconfig` for Dockerfile/IaC, `Bandit` + `Ruff` for offline Python SAST, `Trivy` + hash-locked `pip-audit` for Python SCA, `Gitleaks` + `Trivy secret` for secrets, and `Checkov gitlab_ci` + stdlib `ci:pipeline-compliance` for `.gitlab-ci.yml`).
- **Static CI Variable Isolation**: All static read-only lint, security, test, and compliance jobs enforce `inherit: { variables: false }` with minimal explicit non-secret variables so third-party scanner images do not inherit global deployment pipeline variables.

## Security, Linting & Compliance Matrix (JUnit + SARIF)

All CI checks publish results as GitLab CI artifacts (`when: always`) in **both JUnit XML (`artifacts.reports.junit`) and SARIF 2.1.0**:

| Check / Tool | Scope | `guestbook-app` | `kargo-promotion-config` | Output Formats |
| :--- | :--- | :---: | :---: | :--- |
| **Dockerfile Digest Check** | Enforces `@sha256:` pinning on all `Dockerfile`, `Dockerfile.*`, `*.Dockerfile` `FROM` lines | Yes | — | JUnit + SARIF |
| **Helm Lint / Template** | Chart syntax & rendering across `envs/{dev,staging,prod}` | Yes | — | CLI |
| **`uv` Lockfile Verification (`dhi.io/uv`)** | Enforces zero drift between `uv.lock` and exported SHA-256 `requirements*.lock` | Yes | Yes | CLI |
| **Kustomize Build** | Kargo manifest validation (`cgr.dev/chainguard/kubectl`) | — | Yes | CLI |
| **Checkov (IaC/Dockerfile #1 + CI #1)** | IaC, Dockerfile & `.gitlab-ci.yml` security (0 skips; includes `CKV_K8S_43` digest pinning & `gitlab_ci`) | Yes | Yes | JUnit + SARIF |
| **Trivy FS (IaC/Dockerfile #2 + Secrets #2 + SCA #1 + Licenses)** | Multi-scanner check (`vuln,misconfig,secret,license`, native `uv.lock` SCA) | Yes | Yes | JUnit + SARIF |
| **`pip-audit` (Python SCA #2)** | Hash-validating Python SCA against PyPA Advisory DB (`requirements*.lock`; optional `osv.dev` switch documented) | Yes | — | JUnit + SARIF |
| **ENISA EUVD Advisory (`allow_failure`)** | EU NIS2/CRA vulnerability correlation (`EUVD-*`, EPSS, EU-KEV `/api/exploitedvulnerabilities`) for runtime `requirements.lock` | Yes | — | JUnit + SARIF |
| **Bandit (Python SAST #1)** | Hash-locked PyCQA Python AST security scanner (`app/`, `scripts/`) | Yes | Yes | JUnit + SARIF |
| **Ruff (Python SAST #2)** | Hash-locked Rust Python security/bug linter (`S`, `B`, `F`, `E9` rules) | Yes | Yes | JUnit + SARIF |
| **Gitleaks (Secrets #1)** | Full Git history secret scanning (`GIT_DEPTH: 0`) | Yes | Yes | JUnit + SARIF |
| **Pytest** | Python 3.13 unit tests (headers, CSRF, rate limits, digest/SLSA/CBOM/pip-audit/Bandit/CI-compliance scripts) | Yes | — | JUnit + SARIF |
| **Trivy Image + CycloneDX** | Built container image CVE + embedded secret scan (`HIGH,CRITICAL`) + CycloneDX SBOM | Yes | — | JUnit + SARIF + CDX |
| **CI Pipeline & Registry Compliance (CI #2)** | `dhi.io`/`cgr.dev` registry trust, CI `@sha256:` pinning, fallback `inherit: variables: false`, safe `script:` rules | Yes | Yes | JUnit + SARIF |
| **Upstream Base-Image Verification** | Cosign signature + verified platform SPDX DSSE attestation + offline `trivy sbom` CVE scan | Yes | — | JUnit + SARIF + SPDX |
| **Crypto Audit & CBOM (`allow_failure`)** | Weak TLS/key/cipher/hash audit + CycloneDX 1.6 CBOM (`compliance/cbom.cdx.json`) | Yes | Yes | JUnit + SARIF + CBOM |
| **Cosign + SLSA v1.0 + Kyverno** | Keyless OIDC signing (image, SBOM blob, OCI Helm chart), SLSA v1.0 & CycloneDX attestations, pre-deploy + Kyverno admission enforcement | Yes | — | Sigstore / Rekor / SLSA |

## Tools, Utilities & Applications Inventory

Organized by functional group and sorted alphabetically within each group:

### Application & Runtime
| Tool / Application | Purpose |
| :--- | :--- |
| **Flask** | Lightweight Python web framework powering the Guestbook UI, JSON API (`/api/entries`), `/healthz`, `/version`, security headers, `ProxyFix` Secure CSRF protection, and rate limiting. |
| **Gunicorn** | Production WSGI HTTP server (`27.0.1`) running `app.main:create_app()` inside the hardened container. |
| **Pytest** | Python test runner (`9.0.3`) executing unit tests for app endpoints, security headers, CSRF, rate limiting, Dockerfile digest checks, `pip-audit` reporting, CBOM auditing, and SLSA provenance generation (outputs JUnit XML + SARIF). |
| **Python 3.13** | Core application runtime (`cgr.dev/chainguard/python`) executing `app/main.py` and stdlib compliance scripts. |
| **PyYAML** | Parses folder-based environment configuration (`envs/<env>/values.yaml`). |
| **SQLite** | Embedded database storing Guestbook entries (backed by `emptyDir` in `dev` and PVC in `staging`/`prod`). |
| **`uv`** (`dhi.io/uv`) | Fast Rust Python package & lockfile manager (`0.14.0`) generating cross-platform SHA-256 `uv.lock`, exporting `requirements*.lock` (`--frozen`), and verifying lockfile integrity in CI (`lint:uv-lock`). |

### Container Build, Hardening & Registry
| Tool / Application | Purpose |
| :--- | :--- |
| **BuildKit** (`dhi.io/buildkit`) | Daemonless, rootless OCI container image builder (`dhi.io/buildkit:0.35.2-debian13-dev`, `buildctl-daemonless.sh`) used inside GitLab CI (`build:distroless-image`) with registry build caching and `--metadata-file` digest export. |
| **Chainguard Images** (`cgr.dev`) | Public, hardened, zero-CVE, non-root (`UID 65532`) base and CI tooling images (`python`, `helm`, `kubectl`, `cosign`), signed keyless via Sigstore. |
| **Docker / BuildKit** | Local container build and runtime engine for building and testing the multi-stage `Dockerfile`. |
| **Docker Hardened Images** (`dhi.io`) | Free Apache 2.0 hardened container catalog (SLSA L3 provenance, SBOM, VEX) powering `dhi.io/buildkit`, `dhi.io/trivy`, `dhi.io/gitleaks`, and `dhi.io/uv` across CI (requires `DOCKER_AUTH_CONFIG` on GitLab Runners). |
| **GitLab Container Registry** | Hosts candidate SHA images, buildcache layers, promoted SemVer container images, OCI Helm charts, and Cosign signatures/attestations. |

### CI/CD, Source Control & Automation
| Tool / Application | Purpose |
| :--- | :--- |
| **Git** | Version control for both repositories (including `git subtree` and SHA-1/SHA-256 `fast-export`/`fast-import` for mirroring). |
| **GitHub** | Secondary mirror remote (`pfarikrispy/secure-python-kargo-compliance`, SHA-256 object format) preserving full commit and tag history. |
| **GitLab & GitLab CI/CD** | Primary Git host, Merge Request governance platform, OIDC identity provider (`id_tokens`), and CI/CD runner executing isolated lint, security, test, build, signing, and deploy stages. |
| **GitLab CODEOWNERS** | Pre-configured (commented-out) ownership rules in `.gitlab/CODEOWNERS` for enforcing Security/SRE/Platform approvals on protected paths. |
| **GitLab Pipeline Trigger API** | Webhook endpoint called by Akuity Kargo's `http` step to launch `verify:pre-deploy` and `deploy:helm` after Git updates/MR merges. |
| **Renovate** | Automated dependency update bot (`renovate.json`) configured with `pinDigests: true` to keep `@sha256:` image pins current. |

### Kubernetes, Helm & GitOps Promotion
| Tool / Application | Purpose |
| :--- | :--- |
| **Akuity Kargo** | Controls the multi-stage promotion lifecycle (`Warehouse` → `Freight` → `dev` → `staging` → `prod`) using folder-based environments on `main`, `PromotionTask`s, GitLab MRs, CI-status gates, and native HTTP `/version`, `/healthz`, and `/api/entries` verification steps. |
| **`cert-manager`** | Automates crypto-agile **ECDSA P-384** X.509 TLS certificate issuance and rotation via explicit `templates/certificate.yaml` (`rotationPolicy: Always`, zero duplicate Ingress annotations). |
| **Helm** | Packages, lints, renders, pushes (as signed OCI artifacts), and deploys `charts/guestbook/` with `helm upgrade --install --atomic` using `envs/<env>/values.yaml`. |
| **Ingress Controller** (`ingress-nginx`) | Terminates TLS 1.3 (configured for hybrid PQC `X25519MLKEM768` via `compliance/ingress-nginx-pqc-configmap.yaml`), routes HTTPS traffic to the Guestbook `Service`, and serves as the sole allowed ingress source in the `NetworkPolicy`. |
| **kubectl** | Kubernetes CLI used for cluster management and validating Kargo manifests (`kubectl kustomize` / `kubectl apply -k`). |
| **Kubernetes** | Target container orchestration platform running hardened single-replica Guestbook workloads (`NetworkPolicy`, `PodDisruptionBudget`, `topologySpreadConstraints`, create-before-destroy rollouts). |
| **Kustomize** | Bundles and validates all Akuity Kargo manifests (`Project`, `ProjectConfig`, `Warehouse`, `PromotionTask`, `Stage`) in `kargo-promotion-config/`. |

### Linting, Security Scanning & Compliance
| Tool / Application | Purpose |
| :--- | :--- |
| **Bandit** | Hash-locked PyCQA Python AST SAST engine (`1.9.4`) running offline on Chainguard Python (`sast:bandit`) as Python SAST Opinion #1 (`scripts/bandit_to_reports.py` → JUnit + SARIF). |
| **Checkov** | Primary IaC, Dockerfile & `.gitlab-ci.yml` security scanner covering `Dockerfile`, Helm charts, Kubernetes/Kargo manifests, and GitLab CI (`gitlab_ci`, 0 skips; outputs JUnit + SARIF). |
| **CI Pipeline Compliance (`check_trusted_registries.py`)** | Stdlib-only `.gitlab-ci.yml` & Dockerfile supply-chain compliance engine (`ci:pipeline-compliance`, CI Opinion #2 alongside Checkov `gitlab_ci`) enforcing trusted registries, `@sha256:` CI pinning, fallback `inherit: variables: false`, and safe `script:` rules (`no curl\|sh`, `--require-hashes` on `pip install`; outputs JUnit + SARIF). |
| **ENISA EUVD Advisory (`check_euvd.py`)** | Stdlib-only non-blocking CI checker (`sca:euvd-advisory`) querying ENISA's European Union Vulnerability Database (`euvdservices.enisa.europa.eu`) and EU-KEV feed for `EUVD-*` IDs and EPSS scores (outputs JUnit + SARIF). |
| **Gitleaks** | Full-history Git secret scanner (`GIT_DEPTH: 0`) inspecting commit history for leaked tokens or credentials (outputs JUnit + SARIF). |
| **`pip-audit`** | Hash-locked PyPA Python dependency vulnerability auditor (`2.10.1`, `--require-hashes --disable-pip --vulnerability-service pypi`, with documented `--vulnerability-service osv` switch) running on Chainguard Python as the 2nd independent Python SCA opinion alongside Trivy (`scripts/pip_audit_to_reports.py` → JUnit + SARIF). |
| **Ruff** | Hash-locked Rust Python security & bug linter (`0.17.8`, `S`/`B`/`F`/`E9` rules) running offline on Chainguard Python (`sast:ruff`) as Python SAST Opinion #2 with native JUnit + SARIF output. |
| **Trivy** | Multi-scanner engine used for 2nd-opinion Dockerfile/Kubernetes/Helm misconfiguration scanning, working-tree & container-layer secret detection, Python lockfile SCA + OSS license checks (`trivy fs`), offline verified SPDX base-image attestation scanning (`trivy sbom`), built image CVE gating (`HIGH,CRITICAL`), and CycloneDX SBOM generation (outputs JUnit + SARIF + CycloneDX). |

### Supply-Chain Integrity, Signing, Cryptography & Admission Control
| Tool / Application | Purpose |
| :--- | :--- |
| **Cosign** (Sigstore) | Verifies upstream Chainguard base-image signatures and platform SPDX SBOM attestations, keyless-signs & attests our container image by immutable BuildKit digest (`build-metadata.json`), signs the SBOM blob and OCI Helm chart, publishes the SemVer tag via `cosign copy` only after signing succeeds, and runs `verify:pre-deploy` checks. |
| **CycloneDX (SBOM & CBOM)** | Standard inventory format used both for our signed container SBOM (`sbom.cdx.json`) and our CycloneDX 1.6 Cryptographic Bill of Materials (`compliance/cbom.cdx.json` via `scripts/generate_cbom_and_audit.py`). |
| **Fulcio & Rekor** (Sigstore) | Short-lived OIDC certificate authority (Fulcio) and immutable transparency log (Rekor) enabling keyless Cosign signing and verification without long-lived private keys. |
| **Kyverno** | Kubernetes admission controller (`compliance/kyverno-verify-images.yaml`) enforcing Cosign signatures, CycloneDX SBOMs, and SLSA v1.0 Provenance before admitting `guestbook` pods. |
| **SLSA v1.0 Provenance** | Tamper-evident build provenance format (`https://slsa.dev/provenance/v1`) generated by `scripts/generate_slsa_provenance.py` + `RUNNER_GENERATE_ARTIFACTS_METADATA`, attested onto both container images and OCI Helm charts. |
| **SPDX** | Upstream SBOM format (`https://spdx.dev/Document`) signed by Chainguard as DSSE attestations, verified in `verify:base-images`, and scanned offline by `trivy sbom`. |

*(Legacy `v1.0.0` cloud-VM Ansible and `systemd` deployment assets were pruned from `main` in `v4.0.0` and remain preserved in the `v1.0.0` Git tag and [`guestbook-app/evolution.md`](./guestbook-app/evolution.md).)*
