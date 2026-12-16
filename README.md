# Akuity Kargo Use Case: Hardened Python Guestbook App (GitLab + Helm + CI Compliance)

This workspace contains two Git repositories demonstrating how **Akuity Kargo** controls the promotion lifecycle of a Python 3.13 Guestbook application on **GitLab**, using **folder-based environment separation** (`envs/dev`, `envs/staging`, `envs/prod` on `main`).

The project evolved from a cloud-VM deployment (`v1.0.0`) into a CKAD-ready, supply-chain-hardened container & Helm workflow (`v3.0.0`) with end-to-end OSS linting, SAST, SCA/license scanning, IaC scanning, secret detection, upstream base-image Cosign + SBOM verification, CVE scanning, keyless Cosign signing + signed CycloneDX SBOM + SLSA v1.0 Provenance attestations for both container images and OCI Helm charts, Kyverno admission enforcement, and CI policy compliance.

## Repositories

1. [`guestbook-app/`](./guestbook-app/) — **Application, Hardened Container, Helm Chart & CI**
   - **Python 3.13 / Flask** Guestbook app (`app/main.py`) with `/`, `/api/entries`, `/healthz`, `/version`, security HTTP headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), CSRF double-submit protection on `POST /entries`, `16 KiB` body cap, and sliding-window rate limiting (`429` + `Retry-After`).
   - **Pinned & Hash-Locked Dependencies**: exact pins in `pyproject.toml`, multi-platform SHA-256 lockfiles (`requirements.lock`, `requirements-dev.lock`), and PEP 751 lockfiles (`pylock.toml`, `pylock.dev.toml`).
   - **Hardened Container Image & OCI Helm Chart**: multi-stage `Dockerfile` (`cgr.dev/chainguard/python@sha256:...`, non-root UID `65532`, no shell, Python-native `HEALTHCHECK`) with upstream Cosign + SPDX SBOM vulnerability verification before build; keyless-signed via Cosign + GitLab OIDC with signed CycloneDX SBOM bundle, SLSA v1.0 Provenance attestation (`https://slsa.dev/provenance/v1`), signed OCI Helm chart (`oci://<registry>/charts/guestbook`), pre-deploy Cosign verification, and Kyverno admission policy (`compliance/kyverno-verify-images.yaml`).
   - **Hardened Helm Chart** (`charts/guestbook/`): `replicaCount: 1` across all environments with create-before-destroy rolling updates (`maxSurge: 1`, `maxUnavailable: 0`), `NetworkPolicy` (default-deny ingress/egress), `PodDisruptionBudget`, `topologySpreadConstraints`, `runAsNonRoot`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `automountServiceAccountToken: false`, `image.pullPolicy: Always`, digest pinning (`image.digest`), and non-`default` namespaces.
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
| **Cosign + SLSA v1.0 + Kyverno** | Keyless OIDC signing (image, SBOM blob, OCI Helm chart), SLSA v1.0 & CycloneDX attestations, pre-deploy + Kyverno admission enforcement | Yes | — | Sigstore / Rekor / SLSA |
