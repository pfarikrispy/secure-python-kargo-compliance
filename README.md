# Akuity Kargo Use Case: Hardened Python Guestbook App (GitLab + Helm + CI Compliance)

This workspace contains two Git repositories demonstrating how **Akuity Kargo** controls the promotion lifecycle of a Python 3.13 Guestbook application on **GitLab**, using **folder-based environment separation** (`envs/dev`, `envs/staging`, `envs/prod` on `main`).

The project evolved from a cloud-VM deployment (`v1.0.0`) into a CKAD-ready, supply-chain-hardened container & Helm workflow (`v3.0.0`) with end-to-end OSS linting, SAST, SCA/license scanning, IaC scanning, secret detection, upstream base-image Cosign + SBOM verification, CVE scanning, keyless Cosign signing + signed CycloneDX SBOM + SLSA v1.0 Provenance attestations for both container images and OCI Helm charts, Kyverno admission enforcement, and CI policy compliance.

## Repositories

1. [`guestbook-app/`](./guestbook-app/) — **Application, Hardened Container, Helm Chart & CI**
   - **Python 3.13 / Flask** Guestbook app (`app/main.py`) with `/`, `/api/entries`, `/healthz`, `/version`, security HTTP headers (`CSP`, `HSTS preload`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), Werkzeug `ProxyFix` enforcing `Secure` CSRF double-submit cookies behind TLS Ingress, `16 KiB` body cap, and sliding-window rate limiting (`429` + `Retry-After`).
   - **Pinned & Hash-Locked Dependencies**: exact pins in `pyproject.toml`, multi-platform SHA-256 lockfiles (`requirements.lock`, `requirements-dev.lock`), and PEP 751 lockfiles (`pylock.toml`, `pylock.dev.toml`).
   - **Hardened Container Image & OCI Helm Chart**: multi-stage `Dockerfile` (`cgr.dev/chainguard/python@sha256:...`, non-root UID `65532`, no shell, Python-native `HEALTHCHECK`) with upstream Cosign + SPDX SBOM vulnerability verification before build; keyless-signed via Cosign + GitLab OIDC with signed CycloneDX SBOM bundle, SLSA v1.0 Provenance attestation (`https://slsa.dev/provenance/v1`), signed OCI Helm chart (`oci://<registry>/charts/guestbook`), pre-deploy Cosign verification, and Kyverno admission policy (`compliance/kyverno-verify-images.yaml`).
   - **Hardened Helm Chart & PQC Readiness** (`charts/guestbook/`): `replicaCount: 1` across all environments with create-before-destroy rolling updates (`maxSurge: 1`, `maxUnavailable: 0`), `NetworkPolicy` (default-deny ingress/egress), `PodDisruptionBudget`, `topologySpreadConstraints`, crypto-agile `cert-manager` **ECDSA P-384** `Certificate` (`rotationPolicy: Always`), reference **TLS 1.3 + `X25519MLKEM768`** `ingress-nginx` ConfigMap (`compliance/ingress-nginx-pqc-configmap.yaml`), PQC policy (`compliance/pqc-policy.md`), `runAsNonRoot`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `automountServiceAccountToken: false`, `image.pullPolicy: Always`, digest pinning (`image.digest`), and non-`default` namespaces.
   - **Governance**: pre-filled commented-out `.gitlab/CODEOWNERS` and `renovate.json` (`pinDigests: true`).

2. [`kargo-promotion-config/`](./kargo-promotion-config/) — **Akuity Kargo Promotion Pipeline**
   - `Project` + `ProjectConfig` (auto-promotion into `dev`).
   - `Warehouse` subscribing to both the **GitLab repo** (SemVer tags) and **GitLab Container Registry** (hardened Python 3.13 SemVer images).
   - Reusable `PromotionTask`s (`promote-helm-direct`, `promote-helm-via-mr`) with a tag-filtered **`verify-ci-passed`** GitLab Pipelines API gate (`sha` + `ref` + `status=success`), updating both `image.tag` and `image.digest` in `envs/<env>/values.yaml`, opening/waiting on **GitLab Merge Requests** (`provider: gitlab`), triggering GitLab CI Helm rollouts, and polling `/version`.
   - `Stage` definitions (`dev` → `staging` → `prod`), HTTP `AnalysisTemplate` verifications, commented-out `.gitlab/CODEOWNERS`, and `renovate.json`.

## End-to-End SDLC & Promotion Flow (Git → SLSA/Cosign → Kargo → Kubernetes)

```mermaid
flowchart TD
    DEV(["Developer Commit & SemVer Tag\n(git push v3.1.0 to GitLab)"])

    subgraph CI_LINT["1. Lint Stage (JUnit + SARIF)"]
        HADO["lint:hadolint\nAll Dockerfiles"]
        DFDIG["lint:dockerfile-digests\nRequire @sha256 on FROM"]
        HLINT["lint:helm\nLint & template dev/staging/prod"]
    end

    subgraph CI_SEC["2. Security & Upstream Verification Stage (JUnit + SARIF)"]
        UPCOS["verify:base-images\nCosign verify Chainguard FROM\n+ extract signed SPDX SBOM"]
        UPSBOM["scan:base-image-sbom\nTrivy CVE scan on authentic base images"]
        CHKV["iac:checkov\nDockerfile, Helm, Ansible, CI (0 skips)"]
        OGREP["sast:opengrep\nOSS SAST (Python & YAML)"]
        SCA["sca:trivy-fs\nLockfile CVEs & OSS Licenses"]
        GLEAK["secrets:gitleaks\nFull Git history secret scan"]
    end

    subgraph CI_TEST["3. Test Stage (JUnit + SARIF)"]
        PYT["test:python\nPython 3.13 hash-locked deps\npytest (CSRF, headers, rate limits, scripts)"]
    end

    subgraph CI_PKG["4. Package & Container Scan Stages"]
        KAN["build:distroless-image\nKaniko rootless build\nPush candidate :$CI_COMMIT_SHORT_SHA"]
        TRIVY["scan:container-cve\nTrivy HIGH/CRITICAL CVE gate\n+ generate CycloneDX SBOM (sbom.cdx.json)"]
    end

    subgraph CI_COMP["5. CI Compliance & SLSA Generation Stage"]
        GLSEC["ci:glsec\nStatic security scan of .gitlab-ci.yml"]
        TREG["ci:gitlab-compliance\nTrusted-registry policy (dhi.io / cgr.dev)\n+ generate SLSA v1.0 Provenance predicate\n(slsa-provenance.json + Runner metadata)"]
    end

    subgraph CI_REL["6. Release, Signing & Attestation Stage (GitLab OIDC -> Sigstore/Rekor)"]
        CRANE["release:publish-semver-tag\ncrane tag :$CI_COMMIT_TAG\n(gates Kargo Warehouse visibility)"]
        HOCI["release:publish-helm-oci\nhelm package & push OCI chart\noci://registry/charts/guestbook"]
        COSIGN["release:sign-and-attest (Cosign Keyless)\n- Sign Container Image\n- Sign SBOM Blob (sigstore bundle)\n- Attest CycloneDX SBOM on Image\n- Attest SLSA v1.0 Provenance on Image\n- Sign OCI Helm Chart\n- Attest SLSA v1.0 Provenance on Chart"]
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
        POD["Hardened Guestbook Pod\nNon-root 65532, readOnlyRootFS, NetworkPolicy,\nPDB, topologySpread, create-before-destroy"]
        VERIFY["Kargo AnalysisTemplate\nHTTP /healthz & /api/entries soak checks\n(certifies Freight for next Stage)"]
    end

    DEV --> HADO & DFDIG & HLINT
    DEV --> UPCOS & CHKV & OGREP & SCA & GLEAK
    DEV --> PYT

    UPCOS --> UPSBOM
    UPSBOM --> KAN
    PYT --> KAN
    KAN --> TRIVY

    DEV --> GLSEC & TREG
    TRIVY --> CRANE
    GLSEC & TREG --> CRANE
    HLINT & GLSEC & TREG --> HOCI

    CRANE & HOCI & TRIVY & TREG --> COSIGN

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

## Hardened Image & Digest-Pinning Policy

Both repositories prioritize free hardened container images from **Docker Hardened Images (`dhi.io`)** and **Chainguard (`cgr.dev/chainguard/*`)**, falling back to `docker.io` / `ghcr.io` / `gcr.io` only where no public free hardened equivalent exists. All CI job images are pinned to verified `@sha256:...` digests (managed by Renovate), and every fallback is documented in `compliance/trusted-registries.yaml` and automatically reported in CI artifacts.

## Security, Linting & Compliance Matrix (JUnit + SARIF)

All CI checks publish results as GitLab CI artifacts (`when: always`) in **both JUnit XML (`artifacts.reports.junit`) and SARIF 2.1.0**:

| Check / Tool | Scope | `guestbook-app` | `kargo-promotion-config` | Output Formats |
| :--- | :--- | :---: | :---: | :--- |
| **Hadolint** | All Dockerfiles (`Dockerfile`, `Dockerfile.*`, `*.Dockerfile`) best practices | Yes | — | JUnit + SARIF |
| **Dockerfile Digest Check** | Enforces `@sha256:` pinning on all Dockerfile `FROM` instructions | Yes | — | JUnit + SARIF |
| **Helm Lint / Template** | Chart syntax & rendering across `envs/{dev,staging,prod}` | Yes | — | CLI |
| **Kustomize Build** | Kargo manifest validation (`cgr.dev/chainguard/kubectl`) | — | Yes | CLI |
| **Checkov** | IaC security (0 skips; includes `CKV_K8S_43` digest pinning) | Yes | Yes | JUnit + SARIF |
| **OpenGrep** | OSS SAST (Python, YAML, CI) | Yes | Yes | JUnit + SARIF |
| **Trivy FS (SCA + License)** | Locked Python dependencies CVEs & OSS licenses | Yes | — | JUnit + SARIF |
| **Gitleaks** | Secret scanning across Git history | Yes | Yes | JUnit + SARIF |
| **Pytest** | Python 3.13 unit tests (headers, CSRF, rate limits, API) | Yes | — | JUnit + SARIF |
| **Trivy Image + CycloneDX** | Container image CVE scan (`HIGH,CRITICAL`) + SBOM | Yes | — | JUnit + SARIF + CDX |
| **glsec** | Static security linter for `.gitlab-ci.yml` | Yes | Yes | JUnit + SARIF |
| **Trusted-Registry Compliance** | `dhi.io`/`cgr.dev` registry policy + fallback tracking | Yes | Yes | JUnit + SARIF |
| **Upstream Base-Image Verification** | Cosign signature + SPDX SBOM attestation + Trivy CVE scan on base images | Yes | — | JUnit + SARIF + SPDX |
| **Crypto Audit & CBOM (`allow_failure`)** | Weak TLS/key/cipher/hash audit + CycloneDX 1.6 CBOM (`compliance/cbom.cdx.json`) | Yes | Yes | JUnit + SARIF + CBOM |
| **Cosign + SLSA v1.0 + Kyverno** | Keyless OIDC signing (image, SBOM blob, OCI Helm chart), SLSA v1.0 & CycloneDX attestations, pre-deploy + Kyverno admission enforcement | Yes | — | Sigstore / Rekor / SLSA |

## Tools, Utilities & Applications Inventory

Organized by functional group and sorted alphabetically within each group:

### Application & Runtime
| Tool / Application | Purpose |
| :--- | :--- |
| **Flask** | Lightweight Python web framework powering the Guestbook UI, JSON API (`/api/entries`), `/healthz`, `/version`, security headers, CSRF protection, and rate limiting. |
| **Gunicorn** | Production WSGI HTTP server running `app.main:create_app()` inside the hardened container (and via `systemd` in the legacy VM setup). |
| **Pytest** | Python test runner executing unit tests for app endpoints, security headers, CSRF, rate limiting, Dockerfile digest checks, and SLSA provenance generation (outputs JUnit XML + SARIF). |
| **Python 3.13** (`pip` / `pip lock`) | Core application runtime and package manager used to generate PEP 751 lockfiles (`pylock*.toml`) and enforce `--no-deps --require-hashes` installs. |
| **PyYAML** | Parses folder-based environment configuration and release files (`envs/<env>/*.yaml`). |
| **SQLite** | Embedded database storing Guestbook entries (backed by `emptyDir` in `dev` and PVC in `staging`/`prod`). |

### Container Build, Hardening & Registry
| Tool / Application | Purpose |
| :--- | :--- |
| **Chainguard Images** (`cgr.dev`) | Public, hardened, zero-CVE, non-root (`UID 65532`) base and CI tooling images (`python`, `helm`, `kubectl`, `crane`, `cosign`), signed keyless via Sigstore. |
| **Crane** | OCI registry utility used to resolve immutable `@sha256:` image digests and promote verified candidate SHA images to SemVer release tags (`release:publish-semver-tag`). |
| **Docker / BuildKit** | Local container build and runtime engine for building and testing the multi-stage `Dockerfile`. |
| **Docker Hardened Images** (`dhi.io`) | Free Apache 2.0 hardened container catalog (non-root, SLSA L3 provenance, SBOM, VEX) prioritized alongside `cgr.dev` in our trusted-registry policy. |
| **GitLab Container Registry** | Hosts candidate SHA images, promoted SemVer container images, OCI Helm charts, and Cosign signatures/attestations. |
| **Kaniko** | Daemonless, rootless container image builder used inside GitLab CI (`build:distroless-image`) without privileged Docker-in-Docker. |

### CI/CD, Source Control & Automation
| Tool / Application | Purpose |
| :--- | :--- |
| **Git** | Version control for both repositories (including `git subtree` and SHA-1/SHA-256 `fast-export`/`fast-import` for mirroring). |
| **GitHub** | Secondary mirror remote (`pfarikrispy/secure-python-kargo-compliance`, SHA-256 object format) preserving full commit and tag history. |
| **GitLab & GitLab CI/CD** | Primary Git host, Merge Request governance platform, OIDC identity provider (`id_tokens`), and CI/CD runner executing lint, security, test, build, signing, and deploy stages. |
| **GitLab CODEOWNERS** | Pre-configured (commented-out) ownership rules in `.gitlab/CODEOWNERS` for enforcing Security/SRE/Platform approvals on protected paths. |
| **GitLab Pipeline Trigger API** | Webhook endpoint called by Akuity Kargo's `http` step to launch `verify:pre-deploy` and `deploy:helm` after Git updates/MR merges. |
| **Renovate** | Automated dependency update bot (`renovate.json`) configured with `pinDigests: true` to keep `@sha256:` image pins current. |

### Kubernetes, Helm & GitOps Promotion
| Tool / Application | Purpose |
| :--- | :--- |
| **Akuity Kargo** | Controls the multi-stage promotion lifecycle (`Warehouse` → `Freight` → `dev` → `staging` → `prod`) using folder-based environments on `main`, `PromotionTask`s, GitLab MRs, and CI-status gates. |
| **Argo Rollouts** (`AnalysisTemplate`) | Executes post-promotion HTTP verification checks (`vm-health-check`, `vm-smoke-test`, `vm-prod-verification`) against `/healthz` and `/api/entries` to certify Freight. |
| **Helm** | Packages, lints, renders, pushes (as signed OCI artifacts), and deploys `charts/guestbook/` with `helm upgrade --install --atomic` using `envs/<env>/values.yaml`. |
| **Ingress Controller** (`ingress-nginx`) | Routes external HTTPS traffic to the Guestbook `Service` and serves as the sole allowed ingress source in the `NetworkPolicy`. |
| **kubectl** | Kubernetes CLI used for cluster management and validating Kargo manifests (`kubectl kustomize` / `kubectl apply -k`). |
| **Kubernetes** | Target container orchestration platform running hardened single-replica Guestbook workloads (`NetworkPolicy`, `PodDisruptionBudget`, `topologySpreadConstraints`, create-before-destroy rollouts). |
| **Kustomize** | Bundles and validates all Akuity Kargo manifests (`Project`, `ProjectConfig`, `Warehouse`, `PromotionTask`, `Stage`, `AnalysisTemplate`) in `kargo-promotion-config/`. |

### Linting, Security Scanning & Compliance
| Tool / Application | Purpose |
| :--- | :--- |
| **Checkov** | IaC security and compliance scanner covering `Dockerfile`, Helm charts, Ansible, Kubernetes/Kargo manifests, and `.gitlab-ci.yml` (0 skips; outputs JUnit + SARIF). |
| **`gitlab-compliance`** | BDD/Gherkin policy checker (`compliance/gitlab-ci.feature`) validating `.gitlab-ci.yml` governance rules alongside `scripts/check_trusted_registries.py` and `scripts/check_dockerfile_digests.py`. |
| **Gitleaks** | Secret scanner inspecting full Git commit history (`GIT_DEPTH: 0`) for leaked tokens or credentials (outputs JUnit + SARIF). |
| **`glsec`** | Static security linter tailored specifically to `.gitlab-ci.yml` supply-chain and script-injection risks (outputs JUnit + SARIF). |
| **Hadolint** | Dockerfile linter enforcing best practices and `trustedRegistries` (`.hadolint.yaml`) across all `Dockerfile`, `Dockerfile.*`, and `*.Dockerfile` files (outputs SARIF + JUnit). |
| **OpenGrep** | Open-source SAST engine scanning Python application code, YAML manifests, and CI definitions for security flaws (outputs JUnit + SARIF). |
| **Trivy** | Multi-purpose scanner used for lockfile SCA + OSS license checks (`trivy fs`), upstream base-image vulnerability checks (`scan:base-image-sbom`), built image CVE gating (`HIGH,CRITICAL`), and CycloneDX SBOM generation (outputs JUnit + SARIF + CycloneDX). |

### Supply-Chain Integrity, Signing & Admission Control
| Tool / Application | Purpose |
| :--- | :--- |
| **Cosign** (Sigstore) | Verifies upstream Chainguard base-image signatures/SBOMs, keyless-signs our container image, SBOM blob, and OCI Helm chart, attaches SBOM/SLSA attestations, and runs `verify:pre-deploy` checks. |
| **CycloneDX** | Standard SBOM format (`sbom.cdx.json`) generated for our built container image, signed as a Sigstore bundle, and attested onto the OCI image. |
| **Fulcio & Rekor** (Sigstore) | Short-lived OIDC certificate authority (Fulcio) and immutable transparency log (Rekor) enabling keyless Cosign signing and verification without long-lived private keys. |
| **Kyverno** | Kubernetes admission controller (`compliance/kyverno-verify-images.yaml`) enforcing Cosign signatures, CycloneDX SBOMs, and SLSA v1.0 Provenance before admitting `guestbook` pods. |
| **SLSA v1.0 Provenance** | Tamper-evident build provenance format (`https://slsa.dev/provenance/v1`) generated by `scripts/generate_slsa_provenance.py` + `RUNNER_GENERATE_ARTIFACTS_METADATA`, attested onto both container images and OCI Helm charts. |
| **SPDX** | Upstream SBOM format (`https://spdx.dev/Document`) signed by Chainguard and verified/extracted in `verify:base-images` before building. |

### Legacy Cloud VM Deployment (`v1.0.0` Reference)
| Tool / Application | Purpose |
| :--- | :--- |
| **Ansible** | Configuration management playbook (`deploy/ansible/deploy.yml`) and host inventories (`envs/*/inventory.ini`) from the initial cloud-VM milestone. |
| **systemd** | Linux service manager unit (`deploy/systemd/guestbook.service`) running Gunicorn on cloud compute instances in the `v1.0.0` architecture. |
