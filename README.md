# Akuity Kargo Use Case: Hardened Python Guestbook

This workspace shows how to run **Akuity Kargo** with **GitLab CI** and **Helm** to build, verify, sign, and promote a Python 3.13 web application (`guestbook-app`) across `dev`, `staging`, and `prod` using **folder-based environments on `main`** (`envs/dev`, `envs/staging`, `envs/prod`) instead of environment branches.

It is built to work out of the box in connected environments and switch to a **zero-egress internal Artifactory** setup with a single variable: `NETWORK_PROFILE`.

## Repositories

### 1. [`guestbook-app/`](./guestbook-app/) — App, Container, Helm Chart & CI
- **App (`app/main.py`):** Python 3.13 Flask + Gunicorn (`27.0.1`) guestbook with SQLite storage, security headers (`CSP`, `HSTS preload`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), Werkzeug `ProxyFix` for `Secure` CSRF cookies behind TLS, a `16 KiB` body limit, and per-IP sliding-window rate limiting.
- **Dependencies (`uv`):** Exact pins in `pyproject.toml`, cross-platform SHA-256 `uv.lock`, and `uv export --frozen` hash-locked `requirements.lock` / `requirements-dev.lock` checked for drift on every pipeline run (`lint:uv-lock`).
- **Container & Helm (`Dockerfile`, `charts/guestbook/`):** Multi-stage Chainguard Python 3.13 build (non-root UID `65532`, no shell, `@sha256:` pinned), single-replica Helm deployments with create-before-destroy updates (`maxSurge: 1`, `maxUnavailable: 0`), default-deny `NetworkPolicy`, `PodDisruptionBudget`, `topologySpreadConstraints`, `cert-manager` ECDSA P-384 `Certificate`, hybrid PQC TLS 1.3 (`X25519MLKEM768`) Ingress reference config, and CycloneDX 1.6 CBOM.
- **Supply Chain & CI (`.gitlab-ci.yml`):** Upstream Chainguard Cosign + offline SPDX SBOM scanning, two independent scanners per security domain, BuildKit rootless builds, atomic sign-then-tag Cosign signing (image + CycloneDX SBOM + SLSA v1.0 Provenance + OCI Helm chart), pre-deploy verification, and Kyverno admission policies (`kyverno-verify-images.yaml` and `kyverno-verify-images-airgap.yaml`).

### 2. [`kargo-promotion-config/`](./kargo-promotion-config/) — Kargo Promotion Pipeline
- **Promotion Flow:** `Warehouse` watches GitLab SemVer tags and container registry images; `dev` auto-promotes via direct commit (`tag` + `digest`), while `staging` and `prod` open GitLab Merge Requests (`prod` requires approval).
- **CI Gate & Native Verification:** Every `PromotionTask` queries the GitLab Pipelines API (`verify-ci-passed`) before mutating Git, triggers `verify:pre-deploy` + `deploy:helm`, and runs native Kargo HTTP checks against `/version`, `/healthz`, and `/api/entries` (no Argo Rollouts CRDs required).

### 3. [`compliance-policies/`](./compliance-policies/) — Central OPA/Rego Policy Bundle (Signed OCI Artifact)
- **Single Source of Truth:** Consolidates Dockerfile pinning/registry rules (`dockerfile.rego`), GitLab CI supply-chain rules (`gitlab_ci.rego`), Post-Quantum Cryptography requirements (`pqc.rego`), and central CVE thresholds & time-bound waivers (`cve.rego`, `data/cve_policy.yaml`) out of app repos.
- **Cosign-Signed OCI Bundle & Artifactory Integration:** Tested with `conftest verify`, published as an immutable OCI artifact via `conftest push`, and signed with Cosign (`keyless` OIDC or air-gapped `kms`). Because it uses the standard OCI Distribution spec, it lives inside the **same `oci-approved` Artifactory repository** as container images and Trivy DBs — `NETWORK_PROFILE=airgapped` (or `hybrid`) automatically routes `POLICY_BUNDLE_REF` to Artifactory with zero extra endpoints.

## Network Profiles (`public` | `hybrid` | `airgapped`)

All registry URLs, Python indexes, Trivy DB endpoints, Cosign modes, and offline advisory paths live in `ci/profiles/{public,hybrid,airgapped}.yml` in both repositories. Teams select a mode by setting **one variable** (`NETWORK_PROFILE`) at the GitLab Group, Project, or Pipeline level:

| Profile | OCI Images & Trivy DBs | Python Packages (`pip` / `uv`) | Cosign Signing | Advisory Feeds | Registry Compliance |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`public`** *(default)* | `cgr.dev`, `dhi.io`, `docker.io`, `ghcr.io` | `pypi.org` | Keyless Sigstore OIDC | Live PyPA + Live ENISA EUVD | Hardened-first (`trusted-registries.yaml`) |
| **`hybrid`** | Internal Artifactory (`oci-approved`) | Internal Artifactory (`pypi-approved`) | Keyless Sigstore OIDC | Live PyPA + Live ENISA EUVD | Internal Artifactory enforced |
| **`airgapped`** | Internal Artifactory (`oci-approved`) | Internal Artifactory (`pypi-approved`) | Internal KMS / Vault (`--tlog-upload=false`) | Offline EUVD snapshot | **Strict single-registry lock** (`APPROVED_INTERNAL_REGISTRY`) |

See [`guestbook-app/compliance/airgap-artifactory-guide.md`](./guestbook-app/compliance/airgap-artifactory-guide.md) for the 4 Artifactory repositories to provision and DMZ curation setup.

## Project Evolution (`v1.0.0` → `v6.0.0`)

The project began as a **VM-based Python application promoted across DTAP environments with Ansible** (`v1.0.0`). After the team completed **CKAD training**, we modernized it into a **hardened, distroless containerized app** deployed via Helm and promoted through **Akuity Kargo** on GitLab — iteratively adding supply-chain security, PQC readiness, toolset consolidation, and air-gapped Artifactory network profiles.

The full commit-by-commit file tree is tracked in [`guestbook-app/evolution.md`](./guestbook-app/evolution.md). High-level milestones:

| Version | Milestone | What Changed |
| :--- | :--- | :--- |
| **`v1.0.0`** | VM-Based App & Ansible DTAP | Started as a Python Guestbook deployed to cloud VMs using **Ansible** and `systemd` across folder-based **DTAP** environments on `main` (preserved in tag `v1.0.0`). |
| **`v1.1.0` – `v1.7.0`** | Containerization (CKAD) & Kargo Delivery | Applied **CKAD learnings** to containerize the app into a minimal non-root Chainguard Python 3.13 image with a Helm chart, moved delivery to **Akuity Kargo** on GitLab CI, added Checkov/Gitleaks/Trivy (JUnit + SARIF), prioritized `dhi.io`/`cgr.dev`, and added Kargo's `verify-ci-passed` gate. |
| **`v2.0.0` – `v2.1.0`** | Runtime & Dockerfile Hardening | Added `NetworkPolicy`, PDBs, topology spread, create-before-destroy rollouts, CSRF + rate limiting, commented-out `CODEOWNERS`, Renovate, and mandatory `@sha256:` pinning on all Dockerfiles. |
| **`v3.0.0` – `v3.5.0`** | Supply Chain & PQC Readiness | Added upstream base-image Cosign + SBOM checks, keyless Cosign + SLSA v1.0 Provenance for images and OCI Helm charts, Kyverno admission policy, Gunicorn `27.0.1`, ECDSA P-384 certificates, hybrid PQC TLS 1.3 config, and CycloneDX 1.6 CBOM auditing. |
| **`v3.6.0` – `v4.0.0`** | 6-Stage Toolset Consolidation & `uv` | Cut fallback CI images from 7 down to 1 (`checkov`), kept two independent scanners per domain (`Checkov` + `Trivy`, `Bandit` + `Ruff`, `Trivy` + `pip-audit`, `Gitleaks` + `Trivy`), moved BuildKit/Trivy/Gitleaks to `dhi.io`, removed `crane` (atomic sign-then-tag via `cosign copy`) and Argo Rollouts CRDs, pruned legacy VM files from `main` (preserved in tag `v1.0.0`), and standardized on `uv` / `uv.lock`. |
| **`v4.1.0`** | Multi-Database SCA | Added non-blocking ENISA EUVD + EU-KEV advisory checks (`sca:euvd-advisory`) and documented `--vulnerability-service osv` in `sca:pip-audit`. |
| **`v5.0.0` – `v5.0.1`** | Air-Gap & Artifactory Network Profiles | Hid all endpoints behind `NETWORK_PROFILE` (`public` / `hybrid` / `airgapped`) in `ci/profiles/`, parameterized `Dockerfile` and both CI pipelines, added `COSIGN_MODE=kms`, air-gapped Kyverno policy, offline EUVD snapshot mode, and strict single-registry enforcement. |
| **`v6.0.0`** | Central OPA/Rego Policy Bundle (Signed OCI) | Extracted Dockerfile, GitLab CI, PQC (`pqc.rego`), and CVE threshold/time-bound waiver (`cve.rego`, `data/cve_policy.yaml`) rules into a central Cosign-signed OCI policy bundle (`compliance-policies/`), hosted in Artifactory `oci-approved` in hybrid/air-gapped mode, replacing ~1,400+ lines of repo-local Python scripts with one `policy:conftest` job. |

## End-to-End SDLC & Promotion Flow

```mermaid
flowchart TD
    DEV(["Developer Commit & SemVer Tag\n(git push v6.0.0 to GitLab)\nNETWORK_PROFILE = public | hybrid | airgapped"])

    subgraph CI_LINT["1. Lint Stage (Isolated Vars)"]
        HLINT["lint:helm\nLint & template dev/staging/prod"]
        UVLOCK["lint:uv-lock (dhi.io/uv)\nVerify uv.lock == requirements*.lock"]
    end

    subgraph CI_SEC["2. Two-Opinion Security & Upstream Verification Stage (Isolated Vars, JUnit + SARIF)"]
        UPCOS["verify:base-images\nCosign verify base FROM (keyless or KMS)\n+ extract verified amd64 SPDX DSSE SBOM"]
        UPSBOM["scan:base-image-sbom\nOffline trivy sbom CVE scan\non verified SPDX DSSE attestations"]
        CHKV["iac:checkov (IaC/Dockerfile #1 + CI #1)\nDockerfile, Helm, GitLab CI (0 skips)"]
        TRIVYFS["security:trivy-fs\nIaC/Dockerfile #2 + Secrets #2\n+ Python SCA #1 + OSS Licenses"]
        PIPAUD["sca:pip-audit (Python SCA #2)\nHash-locked pip-audit vs PyPA DB\n(documented --vulnerability-service osv switch)"]
        EUVD["sca:euvd-advisory (allow_failure)\nENISA EUVD + EU-KEV (live or offline snapshot)"]
        BANDIT["sast:bandit (Python SAST #1)\nHash-locked PyCQA AST scanner"]
        RUFF["sast:ruff (Python SAST #2)\nHash-locked Ruff (S, B, F, E9)"]
        GLEAK["secrets:gitleaks (Secrets #1)\nFull Git history secret scan"]
        CBOM["security:crypto-cbom (allow_failure)\nCrypto audit + CycloneDX 1.6 CBOM"]
    end

    subgraph CI_TEST["3. Test Stage (Isolated Vars, JUnit + SARIF)"]
        PYT["test:python\nPython 3.13 hash-locked deps\npytest (app, CSRF, rate limits, CI scripts)"]
    end

    subgraph CI_PKG["4. Package & Container Scan Stages"]
        KAN["build:distroless-image\nDHI BuildKit rootless\nPush candidate :$CI_COMMIT_SHORT_SHA + build-metadata.json"]
        TRIVY["scan:container-cve\nDHI Trivy HIGH/CRITICAL CVE + Secret gate\n+ generate CycloneDX SBOM (sbom.cdx.json)"]
    end

    subgraph CI_COMP["5. Central OPA/Rego Policy & SLSA Stage (Isolated Vars)"]
        TREG["policy:conftest (Signed OCI Bundle from Registry/Artifactory)\nEnforces dockerfile.rego + gitlab_ci.rego +\npqc.rego + cve.rego (thresholds & time-bound waivers)\n+ provenance:slsa (SLSA v1.0 predicate)"]
    end

    subgraph CI_REL["6. Release, Signing & Attestation Stage"]
        HOCI["release:publish-helm-oci\nhelm package & push OCI chart\noci://registry/charts/guestbook"]
        COSIGN["release:sign-and-attest (Cosign Keyless or KMS, Sign-Then-Tag)\n- Extract digest from BuildKit build-metadata.json\n- Attest CycloneDX SBOM & SLSA v1.0 + Sign Image by digest\n- Sign SBOM Blob + Attest & Sign OCI Helm Chart\n- cosign copy @digest -> :$CI_COMMIT_TAG (gates Kargo Warehouse)"]
    end

    subgraph KARGO["7. Akuity Kargo Promotion Lifecycle (Folder-Based Envs on main)"]
        WH["Kargo Warehouse\nWatches GitLab SemVer tag + Registry Image\nCreates immutable Freight"]
        KDEV["Stage: dev (auto-promoted)\nverify-ci-passed -> Direct commit tag+digest"]
        KSTG["Stage: staging\nverify-ci-passed -> GitLab MR -> merge"]
        KPRD["Stage: prod\nverify-ci-passed -> Approval GitLab MR -> merge + notify"]
    end

    subgraph DEPLOY["8. Pre-Deploy Verification & Helm Rollout"]
        PREDEP["verify:pre-deploy (Cosign)\nVerify Image & OCI Helm Chart\nSignatures + CycloneDX + SLSA v1.0"]
        HELMUP["deploy:helm\nhelm upgrade --install --atomic\nfrom verified OCI chart + envs/ENV/values.yaml"]
    end

    subgraph K8S["9. Kubernetes Runtime & Kargo Verification"]
        KYV["Kyverno Admission Controller\nEnforces Cosign Signature (Keyless or KMS)\n+ CycloneDX SBOM + SLSA v1.0 Provenance"]
        POD["Hardened Guestbook Pod\nNon-root 65532, readOnlyRootFS, NetworkPolicy,\nPDB, topologySpread, P-384 TLS, create-before-destroy"]
        VERIFY["Kargo Native HTTP Verification\n/version + /healthz + /api/entries checks\ninside PromotionTask (zero Argo Rollouts CRDs)"]
    end

    DEV --> HLINT & UVLOCK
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

## Security & Compliance Checks (JUnit + SARIF)

Every CI check publishes artifacts (`when: always`) in both **JUnit XML** and **SARIF 2.1.0**, and all static jobs run with `inherit: { variables: false }`:

| Check / Tool | Scope | `guestbook-app` | `kargo-promotion-config` | Output Formats |
| :--- | :--- | :---: | :---: | :--- |
| **Central OPA/Rego Policy (`policy:conftest`)** | Pulls Cosign-signed OCI policy bundle (`compliance-policies`) from GitLab Registry or Artifactory `oci-approved`; enforces `dockerfile.rego`, `gitlab_ci.rego`, `pqc.rego`, and `cve.rego` (thresholds & time-bound waivers) | Yes | Yes | JUnit |
| **Helm Lint / Template** | Validates `charts/guestbook` for `dev`, `staging`, `prod` | Yes | — | CLI |
| **`uv` Lockfile Check (`dhi.io/uv`)** | Verifies zero drift between `uv.lock` and exported `requirements*.lock` | Yes | Yes | CLI |
| **Kustomize Build** | Validates Kargo manifests (`cgr.dev/chainguard/kubectl`) | — | Yes | CLI |
| **Checkov (IaC #1 + CI #1)** | Dockerfile, Helm, Kubernetes/Kargo, and `.gitlab-ci.yml` (0 skips) | Yes | Yes | JUnit + SARIF |
| **Trivy FS (IaC #2 + Secrets #2 + SCA #1 + Licenses)** | Multi-scanner check (`vuln,misconfig,secret,license`) including `uv.lock` | Yes | Yes | JUnit + SARIF |
| **`pip-audit` (Python SCA #2)** | Hash-validating Python SCA against PyPA DB (optional `osv.dev` documented) | Yes | — | JUnit + SARIF |
| **ENISA EUVD Advisory (`allow_failure`)** | EU NIS2/CRA `EUVD-*` IDs, EPSS & EU-KEV (live API or offline snapshot) | Yes | — | JUnit + SARIF |
| **Bandit (Python SAST #1)** | Hash-locked PyCQA Python AST scanner (`app/`, `scripts/`) | Yes | Yes | JUnit + SARIF |
| **Ruff (Python SAST #2)** | Hash-locked Python linter (`S`, `B`, `F`, `E9` rules) | Yes | Yes | JUnit + SARIF |
| **Gitleaks (Secrets #1)** | Full Git history secret scan (`GIT_DEPTH: 0`) | Yes | Yes | JUnit + SARIF |
| **Pytest** | Unit tests for app security controls and CI compliance scripts | Yes | — | JUnit + SARIF |
| **Trivy Image + CycloneDX** | Container CVE + secret gate (`HIGH,CRITICAL`) + CycloneDX SBOM | Yes | — | JUnit + SARIF + CDX |
| **CI Pipeline Compliance (`policy:conftest`)** | Covered by the central signed OCI Rego bundle (`gitlab_ci.rego`) alongside Checkov `gitlab_ci` | Yes | Yes | JUnit |
| **Upstream Base-Image Verification** | Cosign signature + verified platform SPDX DSSE SBOM + offline `trivy sbom` | Yes | — | JUnit + SARIF + SPDX |
| **Crypto Audit & CBOM (`allow_failure`)** | Weak TLS/key/cipher/hash scan + CycloneDX 1.6 CBOM (`compliance/cbom.cdx.json`) | Yes | Yes | JUnit + SARIF + CBOM |
| **Cosign + SLSA v1.0 + Kyverno** | Keyless OIDC or internal KMS signing + attestations + admission enforcement | Yes | — | Sigstore / KMS / SLSA |

## Tools, Utilities & Applications

Grouped by role and sorted alphabetically within each group:

### Application & Runtime
| Tool / Application | Purpose |
| :--- | :--- |
| **Flask** | Python web framework serving the UI, JSON API (`/api/entries`), `/healthz`, `/version`, security headers, CSRF, and rate limiting. |
| **Gunicorn** | WSGI HTTP server (`27.0.1`) running `app.main:create_app()` inside the container. |
| **Pytest** | Unit test runner (`9.0.3`) covering app endpoints, CSRF, rate limits, and CI compliance scripts. |
| **Python 3.13** | Application and script runtime (`cgr.dev/chainguard/python`). |
| **PyYAML** | Reads folder-based environment config (`envs/<env>/values.yaml`). |
| **SQLite** | Embedded database for Guestbook entries (`emptyDir` in `dev`, PVC in `staging`/`prod`). |
| **`uv`** (`dhi.io/uv`) | Lockfile manager (`0.14.0`) maintaining SHA-256 `uv.lock`, exporting `requirements*.lock`, and enforcing lockfile parity in CI. |

### Container Build, Hardening & Registry
| Tool / Application | Purpose |
| :--- | :--- |
| **BuildKit** (`dhi.io/buildkit`) | Rootless OCI image builder (`buildctl-daemonless.sh`) with registry buildcache and `--metadata-file` digest export. |
| **Chainguard Images** (`cgr.dev`) | Hardened, non-root (`UID 65532`) base and CI tooling images (`python`, `helm`, `kubectl`, `cosign`). |
| **Docker / BuildKit** | Local container build and runtime engine. |
| **Docker Hardened Images** (`dhi.io`) | Hardened CI tooling images (`buildkit`, `trivy`, `gitleaks`, `uv`). |
| **GitLab Container Registry** | Stores candidate SHA images, buildcache, SemVer images, OCI Helm charts, and Cosign artifacts (connected mode). |
| **JFrog Artifactory** *(optional)* | Single internal hub for `hybrid` / `airgapped` profiles (Docker Virtual, PyPI Virtual, Trivy DBs, and offline advisory feeds). |

### CI/CD, Source Control & Automation
| Tool / Application | Purpose |
| :--- | :--- |
| **Git** | Source control for both repos (with `git subtree` + SHA-1/SHA-256 `fast-export`/`fast-import` mirroring). |
| **GitHub** | Secondary mirror (`pfarikrispy/secure-python-kargo-compliance`, SHA-256 object format). |
| **GitLab & GitLab CI/CD** | Primary Git host, Merge Requests, OIDC identity provider, and CI/CD runner. |
| **GitLab CODEOWNERS** | Commented-out ownership rules in `.gitlab/CODEOWNERS` covering security, CI profiles, and production paths. |
| **GitLab Pipeline Trigger API** | Webhook used by Kargo to run `verify:pre-deploy` and `deploy:helm`. |
| **Renovate** | Automated dependency updates (`renovate.json`, `pinDigests: true`). |

### Kubernetes, Helm & GitOps Promotion
| Tool / Application | Purpose |
| :--- | :--- |
| **Akuity Kargo** | Drives `Warehouse` → `Freight` → `dev` → `staging` → `prod` promotions with GitLab MRs, CI gates, and native HTTP checks. |
| **`cert-manager`** | Issues and rotates ECDSA P-384 TLS certificates via `templates/certificate.yaml`. |
| **Helm** | Lints, packages, pushes (OCI), and deploys `charts/guestbook/` with `--atomic`. |
| **Ingress Controller** (`ingress-nginx`) | Terminates TLS 1.3 (reference PQC `X25519MLKEM768` ConfigMap) and routes traffic allowed by `NetworkPolicy`. |
| **kubectl** | Cluster CLI and Kustomize validator. |
| **Kubernetes** | Runtime platform enforcing `NetworkPolicy`, PDB, topology spread, and admission policies. |
| **Kustomize** | Bundles and validates Kargo manifests in `kargo-promotion-config/`. |

### Linting, Security Scanning & Compliance
| Tool / Application | Purpose |
| :--- | :--- |
| **Bandit** | Hash-locked Python AST SAST scanner (`1.9.4`, SAST Opinion #1). |
| **Checkov** | IaC, Dockerfile, and `.gitlab-ci.yml` scanner (`3.4.15`, IaC/CI Opinion #1; sole fallback image in `public` mode). |
| **Conftest (OPA / Rego)** | Evaluates `Dockerfile`, `.gitlab-ci.yml`, PQC configs/CBOM, and CVE reports against the central Cosign-signed OCI policy bundle (`compliance-policies/`). |
| **ENISA EUVD Advisory (`check_euvd.py`)** | Stdlib checker querying ENISA EUVD + EU-KEV (live or offline Artifactory snapshot). |
| **Gitleaks** | Full-history Git secret scanner (`8.30.1`, Secrets Opinion #1). |
| **`pip-audit`** | Hash-validating Python SCA (`2.10.1`, PyPA DB + documented `osv.dev` switch, SCA Opinion #2). |
| **Ruff** | Hash-locked Python security & bug linter (`0.17.8`, `S`/`B`/`F`/`E9`, SAST Opinion #2). |
| **Trivy** | Multi-scanner for IaC/Dockerfile (Opinion #2), secrets (Opinion #2), `uv.lock` SCA (Opinion #1), licenses, offline SPDX SBOMs, container CVEs, and CycloneDX SBOMs. |

### Supply-Chain Integrity, Signing, Cryptography & Admission Control
| Tool / Application | Purpose |
| :--- | :--- |
| **Cosign** (Sigstore) | Verifies base images, signs & attests images/SBOMs/OCI Helm charts (keyless OIDC or internal KMS), and copies signed digests to SemVer tags. |
| **CycloneDX (SBOM & CBOM)** | Format for signed container SBOMs (`sbom.cdx.json`) and CycloneDX 1.6 CBOMs (`compliance/cbom.cdx.json`). |
| **Fulcio & Rekor** (Sigstore) | Keyless OIDC CA and transparency log used in `public` / `hybrid` profiles (replaced by internal KMS/Vault in `airgapped`). |
| **Kyverno** | Admission controller enforcing signatures, CycloneDX SBOMs, and SLSA v1.0 Provenance (`kyverno-verify-images*.yaml`). |
| **SLSA v1.0 Provenance** | Build provenance predicate generated by `scripts/generate_slsa_provenance.py` and attested onto images and OCI charts. |
| **SPDX** | Upstream Chainguard SBOM format verified and scanned offline by `trivy sbom`. |
