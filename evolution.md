# Project Evolution — Chronological File Tree by Iteration

This document tracks the chronological evolution of `guestbook-app` (and its companion Kargo configuration repo `kargo-promotion-config`) across every iteration of the project.

**Legend:**
- `[A]` Added in this iteration
- `[M]` Modified in this iteration
- `[D]` Deleted in this iteration

---

## Iteration 1 — Initial Python Guestbook App on Cloud VMs (`v1.0.0`)

**Goal:** Build the Python/Flask Guestbook app deployed to cloud compute instances/VMs with folder-based environments (`envs/dev`, `envs/staging`, `envs/prod` on `main`) and a companion Kargo promotion repo.

### `guestbook-app/` (`7da8284`, tag `v1.0.0`)
```text
guestbook-app/
├── .github/
│   └── workflows/
│       └── deploy-vm.yml        [A]
├── .gitignore                   [A]
├── README.md                    [A]
├── pyproject.toml               [A]
├── app/
│   ├── __init__.py              [A]
│   └── main.py                  [A]
├── deploy/
│   ├── ansible/
│   │   └── deploy.yml           [A]
│   ├── scripts/
│   │   └── deploy-vm.sh         [A]
│   └── systemd/
│       └── guestbook.service    [A]
├── envs/
│   ├── dev/
│   │   ├── config.yaml          [A]
│   │   ├── inventory.ini        [A]
│   │   └── release.yaml         [A]
│   ├── staging/
│   │   ├── config.yaml          [A]
│   │   ├── inventory.ini        [A]
│   │   └── release.yaml         [A]
│   └── prod/
│       ├── config.yaml          [A]
│       ├── inventory.ini        [A]
│       └── release.yaml         [A]
└── tests/
    └── test_app.py              [A]
```

### Companion `kargo-promotion-config/` (`04f92be`)
```text
kargo-promotion-config/
├── README.md                            [A]
├── kustomization.yaml                   [A]
├── project.yaml                         [A]
├── warehouse.yaml                       [A]
├── credentials/
│   └── secrets.example.yaml             [A]
├── promotion-tasks/
│   ├── promote-vm-direct.yaml           [A]
│   └── promote-vm-via-pr.yaml           [A]
├── stages/
│   ├── dev.yaml                         [A]
│   ├── staging.yaml                     [A]
│   └── prod.yaml                        [A]
└── verification/
    ├── vm-health-check.yaml             [A]
    ├── vm-smoke-test.yaml               [A]
    └── vm-prod-verification.yaml        [A]
```

---

## Iteration 2 — Distroless Containerization, Helm Chart & GitLab Migration (`v1.1.0`)

**Goal:** Containerize the app into a minimal distroless image, add a Helm chart with folder-based `envs/*/values.yaml`, and migrate CI/CD and Kargo from GitHub to GitLab.

### `guestbook-app/` (`34f2d97`, tag `v1.1.0`)
```text
guestbook-app/
├── .dockerignore                        [A]
├── .github/
│   └── workflows/
│       └── deploy-vm.yml                [D]
├── .gitlab-ci.yml                       [A]
├── Dockerfile                           [A]
├── README.md                            [M]
├── charts/
│   └── guestbook/
│       ├── Chart.yaml                   [A]
│       ├── values.yaml                  [A]
│       └── templates/
│           ├── _helpers.tpl             [A]
│           ├── configmap.yaml           [A]
│           ├── deployment.yaml          [A]
│           ├── ingress.yaml             [A]
│           ├── pvc.yaml                 [A]
│           ├── service.yaml             [A]
│           └── serviceaccount.yaml      [A]
└── envs/
    ├── dev/
    │   └── values.yaml                  [A]
    ├── staging/
    │   └── values.yaml                  [A]
    └── prod/
        └── values.yaml                  [A]
```

### Companion `kargo-promotion-config/` (`1812fd7`)
```text
kargo-promotion-config/
├── README.md                            [M]
├── kustomization.yaml                   [M]
├── warehouse.yaml                       [M]
├── credentials/
│   └── secrets.example.yaml             [M]
├── promotion-tasks/
│   ├── promote-helm-direct.yaml         [A]
│   ├── promote-helm-via-mr.yaml         [A]
│   ├── promote-vm-direct.yaml           [D]
│   └── promote-vm-via-pr.yaml           [D]
└── stages/
    ├── dev.yaml                         [M]
    ├── staging.yaml                     [M]
    └── prod.yaml                        [M]
```

---

## Iteration 3 — Python 3.13 Upgrade & Hash-Locked Dependencies (`v1.2.0`)

**Goal:** Upgrade the Python runtime and container base to Python 3.13, pin all direct dependencies, and generate multi-platform SHA-256 and PEP 751 lockfiles.

### `guestbook-app/` (`d937e4e`, tag `v1.2.0`)
```text
guestbook-app/
├── .gitlab-ci.yml                       [M]
├── Dockerfile                           [M]
├── README.md                            [M]
├── pyproject.toml                       [M]
├── pylock.toml                          [A]
├── pylock.dev.toml                      [A]
├── requirements.lock                    [A]
├── requirements-dev.lock                [A]
└── deploy/
    └── ansible/
        └── deploy.yml                   [M]
```

---

## Iteration 4 — OSS Linting, IaC/SAST/Secret/CVE Scanning & JUnit + SARIF Artifacts (`v1.3.0`)

**Goal:** Add Checkov, Hadolint, OpenGrep, Gitleaks, and Trivy CVE scanning to GitLab CI, remediate all Checkov findings in `Dockerfile` and Helm templates, and publish all reports in both JUnit XML and SARIF 2.1.0.

### `guestbook-app/` (`da692d5`, tag `v1.3.0`)
```text
guestbook-app/
├── .checkov.yaml                        [A]
├── .dockerignore                        [M]
├── .gitignore                           [M]
├── .gitlab-ci.yml                       [M]
├── .hadolint.yaml                       [A]
├── Dockerfile                           [M]
├── charts/
│   └── guestbook/
│       ├── values.yaml                  [M]
│       └── templates/
│           ├── configmap.yaml           [M]
│           ├── deployment.yaml          [M]
│           ├── ingress.yaml             [M]
│           ├── pvc.yaml                 [M]
│           ├── service.yaml             [M]
│           └── serviceaccount.yaml      [M]
├── envs/
│   ├── dev/
│   │   └── values.yaml                  [M]
│   ├── staging/
│   │   └── values.yaml                  [M]
│   └── prod/
│       └── values.yaml                  [M]
└── scripts/
    ├── junit_to_sarif.py                [A]
    └── sarif_to_junit.py                [A]
```

### Companion `kargo-promotion-config/` (`f2ab166`)
```text
kargo-promotion-config/
├── .checkov.yaml                        [A]
├── .gitignore                           [A]
└── .gitlab-ci.yml                       [A]
```

---

## Iteration 5 — Pipeline Self-Checks with `glsec` & `gitlab-compliance` (`v1.4.0`)

**Goal:** Add a `ci-compliance` stage validating `.gitlab-ci.yml` itself using `glsec` and `gitlab-compliance`, publishing both JUnit and SARIF artifacts.

### `guestbook-app/` (`33a66a8`, tag `v1.4.0`)
```text
guestbook-app/
├── .dockerignore                        [M]
├── .gitlab-ci.yml                       [M]
├── .glsec.yml                           [A]
└── compliance/
    └── gitlab-ci.feature                [A]
```

### Companion `kargo-promotion-config/` (`b34fa89`)
```text
kargo-promotion-config/
├── .gitlab-ci.yml                       [M]
├── .glsec.yml                           [A]
├── compliance/
│   └── gitlab-ci.feature                [A]
└── scripts/
    └── junit_to_sarif.py                [A]
```

---

## Iteration 6 — Hardened Container Images via `dhi.io` & `cgr.dev` (`v1.5.0`)

**Goal:** Prioritize free hardened container images from Docker Hardened Images (`dhi.io`) and Chainguard (`cgr.dev`), falling back to `docker.io`/`ghcr.io` only when no free hardened equivalent exists.

### `guestbook-app/` (`dc3db44`, tag `v1.5.0`)
```text
guestbook-app/
├── .gitlab-ci.yml                       [M]
├── .hadolint.yaml                       [M]
├── Dockerfile                           [M]
├── README.md                            [M]
└── scripts/
    └── trivy-junit.tpl                  [A]
```

### Companion `kargo-promotion-config/` (`b7bc294`)
```text
kargo-promotion-config/
└── .gitlab-ci.yml                       [M]
```

---

## Iteration 7 — Automated Trusted-Registry Compliance Policy & Reporting (`v1.6.0`)

**Goal:** Automatically flag container images not coming from trusted hardened registries (`dhi.io/`, `cgr.dev/`, `registry.gitlab.com/`), surfacing approved fallbacks as advisory warnings and untrusted images as failures in JUnit and SARIF reports.

### `guestbook-app/` (`5ca00c0`, tag `v1.6.0`)
```text
guestbook-app/
├── .gitlab-ci.yml                       [M]
├── .glsec.yml                           [M]
├── compliance/
│   ├── gitlab-ci.feature                [M]
│   └── trusted-registries.yaml          [A]
└── scripts/
    └── check_trusted_registries.py      [A]
```

### Companion `kargo-promotion-config/` (`b493849`)
```text
kargo-promotion-config/
├── .gitlab-ci.yml                       [M]
├── .glsec.yml                           [M]
├── compliance/
│   ├── gitlab-ci.feature                [M]
│   └── trusted-registries.yaml          [A]
└── scripts/
    └── check_trusted_registries.py      [A]
```

---

## Iteration 8 — Documentation Consolidation

**Goal:** Update all README files across the workspace and add this chronological evolution log (`evolution.md`).

### `guestbook-app/` (`5659c92` + current)
```text
guestbook-app/
├── README.md                            [M]
└── evolution.md                         [A]
```

### Companion `kargo-promotion-config/` (`232efde`) & Workspace Root
```text
kargo-usecase/
├── README.md                            [M]
└── kargo-promotion-config/
    └── README.md                        [M]
```

---

## Iteration 9 — CI-Gated SemVer Release & Kargo CI-Status Promotion Gate (`v1.7.0`)

**Goal:** Require a passing CI pipeline (including Trivy CVE scan and `ci-compliance`) before publishing the SemVer image tag in GitLab CI and explicitly verify GitLab pipeline success in Kargo `PromotionTask`s before promoting.

### `guestbook-app/` (`v1.7.0`)
```text
guestbook-app/
├── .gitlab-ci.yml                       [M]
├── CHANGELOG.md                         [A/M]
├── README.md                            [M]
└── evolution.md                         [M]
```

### Companion `kargo-promotion-config/`
```text
kargo-promotion-config/
├── CHANGELOG.md                         [A/M]
├── README.md                            [M]
└── promotion-tasks/
    ├── promote-helm-direct.yaml         [M]
    └── promote-helm-via-mr.yaml         [M]
```

---

## Iteration 10 — Full Supply-Chain, K8s & App Hardening (`v2.0.0` / `v2.0.1`)

**Goal:** Pin all CI & Helm images by live `@sha256` digest, add Cosign keyless signing + CycloneDX SBOM attestation + Kyverno admission policy, add SCA/license scanning, add `NetworkPolicy`/`PDB`/`topologySpreadConstraints` with single-replica create-before-destroy rollouts, add commented `CODEOWNERS` & `renovate.json`, and harden `app/main.py` with security headers, CSRF protection, and rate limiting.

### `guestbook-app/` (`acb3456` → `v2.0.0` / `v2.0.1`)
```text
guestbook-app/
├── .checkov.yaml                        [M]
├── .gitlab/
│   └── CODEOWNERS                       [A]
├── .gitlab-ci.yml                       [M]
├── CHANGELOG.md                         [M]
├── README.md                            [M]
├── evolution.md                         [M]
├── pyproject.toml                       [M]
├── renovate.json                        [A]
├── app/
│   └── main.py                          [M]
├── charts/
│   └── guestbook/
│       ├── Chart.yaml                   [M]
│       ├── values.yaml                  [M]
│       └── templates/
│           ├── deployment.yaml          [M]
│           ├── networkpolicy.yaml       [A]
│           └── pdb.yaml                 [A]
├── compliance/
│   ├── kyverno-verify-images.yaml       [A]
│   └── trusted-registries.yaml          [M]
├── envs/
│   ├── dev/values.yaml                  [M]
│   ├── staging/values.yaml              [M]
│   └── prod/values.yaml                 [M]
└── tests/
    └── test_app.py                      [M]
```

### Companion `kargo-promotion-config/` (`faf9beb` → `v2.0.0` / `v2.0.1`)
```text
kargo-promotion-config/
├── .gitlab/
│   └── CODEOWNERS                       [A]
├── .gitlab-ci.yml                       [M]
├── CHANGELOG.md                         [M]
├── README.md                            [M]
├── renovate.json                        [A]
├── compliance/
│   └── trusted-registries.yaml          [M]
└── promotion-tasks/
    ├── promote-helm-direct.yaml         [M]
    └── promote-helm-via-mr.yaml         [M]
```

---

## Iteration 11 — Dockerfile SHA-256 Digest Pinning & Multi-Dockerfile CI Enforcement (`v2.1.0`)

**Goal:** Pin all `Dockerfile` `FROM` base images to live `@sha256:` digests with version comments, enforce `@sha256:` pinning across all Dockerfile variants (`Dockerfile`, `Dockerfile.*`, `*.Dockerfile`) in GitLab CI with JUnit + SARIF output, and cover the checker with `pytest` unit tests.

### `guestbook-app/` (`1a2fa50` → `v2.1.0`)
```text
guestbook-app/
├── .gitlab-ci.yml                       [M]
├── CHANGELOG.md                         [M]
├── Dockerfile                           [M]
├── README.md                            [M]
├── evolution.md                         [M]
├── pyproject.toml                       [M]
├── charts/
│   └── guestbook/
│       └── Chart.yaml                   [M]
├── scripts/
│   └── check_dockerfile_digests.py      [A]
└── tests/
    └── test_dockerfile_digests.py       [A]
```

### Companion `kargo-promotion-config/` (`v2.1.0`)
```text
kargo-promotion-config/
└── CHANGELOG.md                         [M]
```

---

## Iteration 12 — Full SLSA v1.0 Provenance, Upstream Base-Image Cosign + SBOM Verification & Signed OCI Helm Charts (`v3.0.0`)

**Goal:** Close the full software supply-chain loop: verify upstream base-image Cosign signatures and scan their signed SPDX SBOMs before building; generate SLSA v1.0 Provenance (`https://slsa.dev/provenance/v1`); keyless-sign the container image, the CycloneDX SBOM blob, and the OCI Helm chart with Cosign; enforce SLSA v1.0 + CycloneDX + Cosign in both `verify:pre-deploy` and Kyverno admission control.

### `guestbook-app/` (`v3.0.0`)
```text
guestbook-app/
├── .gitlab-ci.yml                       [M]
├── CHANGELOG.md                         [M]
├── README.md                            [M]
├── evolution.md                         [M]
├── pyproject.toml                       [M]
├── charts/
│   └── guestbook/
│       └── Chart.yaml                   [M]
├── compliance/
│   └── kyverno-verify-images.yaml       [M]
├── scripts/
│   └── generate_slsa_provenance.py      [A]
└── tests/
    └── test_slsa_provenance.py          [A]
```

### Companion `kargo-promotion-config/` (`v3.0.0`)
```text
kargo-promotion-config/
├── CHANGELOG.md                         [M]
└── README.md                            [M]
```

---

## Iteration 19 — Toolset Consolidation & Attack-Surface Reduction: Stage 1 (`v3.6.0`)

**Goal:** Initiate the 6-stage toolset consolidation & CI attack-surface reduction roadmap while strictly preserving **two independent scanner opinions per critical security domain**: drop Hadolint (pairing Checkov + Trivy `misconfig`), upgrade Trivy multi-scanner checks (`vuln,misconfig,secret,license`) and offline verified SPDX DSSE base-image scanning (`trivy sbom`), add hash-locked `pip-audit==2.10.1` as a 2nd independent Python SCA database opinion, and enforce `inherit: { variables: false }` across all static read-only CI jobs.

### `guestbook-app/` (`v3.6.0`)
```text
guestbook-app/
├── .dockerignore                        [M]
├── .gitlab/
│   └── CODEOWNERS                       [M]
├── .gitlab-ci.yml                       [M]
├── .hadolint.yaml                       [D]
├── CHANGELOG.md                         [M]
├── README.md                            [M]
├── evolution.md                         [M]
├── pylock.dev.toml                      [M]
├── pyproject.toml                       [M]
├── requirements-dev.lock                [M]
├── charts/
│   └── guestbook/
│       └── Chart.yaml                   [M]
├── compliance/
│   └── trusted-registries.yaml          [M]
├── scripts/
│   ├── pip_audit_to_reports.py          [A]
│   ├── sarif_to_junit.py                [D]
│   └── trivy-junit.tpl                  [M]
└── tests/
    └── test_pip_audit_reports.py        [A]
```

### Companion `kargo-promotion-config/` (`v3.6.0`)
```text
kargo-promotion-config/
├── .gitlab-ci.yml                       [M]
├── CHANGELOG.md                         [M]
├── README.md                            [M]
├── compliance/
│   └── trusted-registries.yaml          [M]
└── scripts/
    └── trivy-junit.tpl                  [A]
```

---

## Iteration 20 — Toolset Consolidation Stage 2: Offline 2-Opinion Python SAST & CI Pipeline Compliance (`v3.7.0`)

**Goal:** Eliminate two unofficial community `:latest` fallback container images (`docker.io/wollomatic/opengrep:latest` and `ghcr.io/glsec/glsec:latest`) plus the dead `gitlab-compliance` shell block, upgrade Python SAST from 1 to **2 independent hash-locked offline engines** (`bandit==1.9.4` + `ruff==0.17.8` on `cgr.dev/chainguard/python:latest-dev`), remediate real `B104`/`S104` and `B314`/`S314` findings immediately, and preserve **2 independent `.gitlab-ci.yml` compliance opinions** (`Checkov gitlab_ci` + expanded stdlib `ci:pipeline-compliance`).

### `guestbook-app/` (`v3.7.0`)
```text
guestbook-app/
├── .dockerignore                        [M]
├── .gitlab/
│   └── CODEOWNERS                       [M]
├── .gitlab-ci.yml                       [M]
├── .glsec.yml                           [D]
├── CHANGELOG.md                         [M]
├── README.md                            [M]
├── evolution.md                         [M]
├── pylock.dev.toml                      [M]
├── pyproject.toml                       [M]
├── requirements-dev.lock                [M]
├── app/
│   └── main.py                          [M]
├── charts/
│   └── guestbook/
│       └── Chart.yaml                   [M]
├── compliance/
│   ├── gitlab-ci.feature                [D]
│   └── trusted-registries.yaml          [M]
├── scripts/
│   ├── bandit_to_reports.py             [A]
│   ├── check_dockerfile_digests.py      [M]
│   ├── check_trusted_registries.py      [M]
│   ├── generate_cbom_and_audit.py       [M]
│   ├── junit_to_sarif.py                [M]
│   └── pip_audit_to_reports.py          [M]
└── tests/
    ├── test_bandit_reports.py           [A]
    ├── test_ci_compliance.py            [A]
    └── test_pip_audit_reports.py        [M]
```

### Companion `kargo-promotion-config/` (`v3.7.0`)
```text
kargo-promotion-config/
├── .gitlab/
│   └── CODEOWNERS                       [M]
├── .gitlab-ci.yml                       [M]
├── .glsec.yml                           [D]
├── CHANGELOG.md                         [M]
├── README.md                            [M]
├── requirements-dev.lock                [A]
├── compliance/
│   ├── gitlab-ci.feature                [D]
│   └── trusted-registries.yaml          [M]
└── scripts/
    ├── bandit_to_reports.py             [A]
    ├── check_trusted_registries.py      [M]
    ├── generate_cbom_and_audit.py       [M]
    └── junit_to_sarif.py                [D]
```

---

## Summary Timeline

| Iteration | Tag / Commit (`guestbook-app`) | Milestone | Key New Capabilities |
| :---: | :--- | :--- | :--- |
| 1 | `v1.0.0` (`7da8284`) | VM-deployed Guestbook + Kargo | Flask app, folder-based `envs/`, Ansible/systemd, Kargo VM promotion stages |
| 2 | `v1.1.0` (`34f2d97`) | Distroless + Helm + GitLab | Multi-stage `Dockerfile`, `charts/guestbook/`, `envs/*/values.yaml`, `.gitlab-ci.yml`, GitLab MRs |
| 3 | `v1.2.0` (`d937e4e`) | Python 3.13 + Lockfiles | Python 3.13 runtime, exact pins, SHA-256 `requirements*.lock`, PEP 751 `pylock*.toml` |
| 4 | `v1.3.0` (`da692d5`) | OSS Security & IaC CI | Checkov, Hadolint, OpenGrep, Gitleaks, Trivy CVE scan, JUnit + SARIF artifacts |
| 5 | `v1.4.0` (`33a66a8`) | CI Self-Compliance | `glsec` + `gitlab-compliance` BDD checks on `.gitlab-ci.yml` |
| 6 | `v1.5.0` (`dc3db44`) | Hardened Image Catalogs | `dhi.io/python:3.13`, `cgr.dev/chainguard/*` CI tooling, portable `trivy-junit.tpl` |
| 7 | `v1.6.0` (`5ca00c0`) | Trusted-Registry Enforcement | `compliance/trusted-registries.yaml` + `scripts/check_trusted_registries.py` (JUnit + SARIF) |
| 8 | `main` (`5659c92`+) | Documentation & History | Consolidated READMEs, `evolution.md`, `CHANGELOG.md` |
| 9 | `v1.7.0` (`3b790ee`) | CI-Gated Promotion | `release:publish-semver-tag` (`crane`) + Kargo `verify-ci-passed` GitLab API gate |
| 10 | `v2.0.0` / `v2.0.1` | Full Hardening & Docs | Digest pinning, Cosign/SBOM/Kyverno, SCA, NetworkPolicy/PDB/spread, CODEOWNERS, CSRF & rate limits |
| 11 | `v2.1.0` (`e05eb33`) | Dockerfile Digest Enforcement | SHA-256 `Dockerfile` pinning + `lint:dockerfile-digests` CI check (`Dockerfile`, `Dockerfile.*`, `*.Dockerfile`) |
| 12 | `v3.0.0` (`ea3125c`) | End-to-End SLSA v1.0 & Cosign | Upstream base-image Cosign+SBOM verification, SLSA v1.0 provenance, signed SBOM & OCI Helm chart, pre-deploy + Kyverno enforcement |
| 13 | `v3.1.0` (`f9c580f`) | SDLC Architecture Diagram | Comprehensive end-to-end Mermaid SDLC flowchart in workspace `README.md` + updated changelogs |
| 14 | `v3.2.0` (`fdee9dd`) | Tools & Applications Inventory | Categorized, alphabetized Tools, Utilities & Applications inventory in workspace `README.md` |
| 15 | `v3.2.1` (`bd9c771`) | Security Patch & CI Tooling Update | `pytest==9.0.3` (fixes `<9.0.2` vuln), regenerated lockfiles, digest-pinned Hadolint `v2.16.1`, Trivy `0.77.0`, Gitleaks `v8.30.1`, Checkov `3.4.15` |
| 16 | `v3.3.0` (`81f0f86`) | Gunicorn 27.0.1 Major Security Upgrade | `gunicorn==27.0.1` (RFC 9110/9112 smuggling/DoS fixes + graceful SIGTERM), regenerated lockfiles (9 runtime packages) |
| 17 | `v3.4.0` (`ebd2aab`) | PQC Readiness & P-384 Hardening | `ProxyFix` Secure CSRF cookies + HSTS preload, `cert-manager` ECDSA P-384 `Certificate`, PQC TLS 1.3 `X25519MLKEM768` ConfigMap & `compliance/pqc-policy.md` |
| 18 | `v3.5.0` (`08e4617`) | Crypto Audit & CycloneDX 1.6 CBOM | Non-blocking `security:crypto-cbom` CI job (`allow_failure: true`), `scripts/generate_cbom_and_audit.py`, baseline `compliance/cbom.cdx.json`, `tests/test_crypto_cbom.py` |
| 19 | `v3.6.0` (`f198dd9`) | Toolset Consolidation Stage 1 (2-Opinion Defense-in-Depth) | Dropped Hadolint (`Checkov` + `Trivy misconfig`), offline `trivy sbom` on verified SPDX DSSE attestations, hash-locked `pip-audit==2.10.1` (2nd Python SCA DB), `Trivy secret` + `Gitleaks`, static CI `inherit: variables: false` |
| 20 | `v3.7.0` (`e4dda9a`) | Toolset Consolidation Stage 2 (SAST & CI Compliance) | Dropped `wollomatic/opengrep`, `ghcr.io/glsec`, and dead `gitlab-compliance`; added hash-locked `bandit==1.9.4` + `ruff==0.17.8` (2-opinion offline Python SAST), remediated `B104`/`S104` & `B314`/`S314`, upgraded `ci:pipeline-compliance` (`CI-PIN-001`, `CI-ISOLATE-001`, `CI-SCRIPT-001/002`) |
| 21 | `v3.7.1` (`d27b262`) | Stage 3 Hardening Patch (`dhi.io` BuildKit, Trivy & Gitleaks) | Replaced archived `gcr.io/kaniko-project/executor` with `dhi.io/buildkit:0.35.2-debian13-dev` (`buildctl-daemonless.sh` + buildcache + `build-metadata.json`), migrated `trivy` & `gitleaks` to `dhi.io` across both repos (28/30 images hardened; `checkov` sole fallback; `gcr.io` eliminated) |
| 22 | `v3.8.0` (`92bb13b`) | Stage 4 Release Consolidation (Drop `crane`, Atomic Sign-Then-Tag) | Removed `release:publish-semver-tag` (`cgr.dev/chainguard/crane`); `release:sign-and-attest` extracts `containerimage.digest` from BuildKit `build-metadata.json`, signs & attests by digest first, then publishes `:$CI_COMMIT_TAG` via `cosign copy` (closing the Kargo unsigned-tag polling race) |
| 23 | `v3.9.0` (`89b190d`) | Stage 5 K8s Controller & Certificate Deduplication | Removed Argo Rollouts `AnalysisTemplate` CRDs (`verification/vm-*.yaml`) in favor of native Kargo `http` steps (`verify-healthz`, `verify-api-entries`); removed duplicate `cert-manager.io/*` Ingress annotations in `envs/{staging,prod}/values.yaml` so `templates/certificate.yaml` is the sole ECDSA P-384 certificate owner |
| 24 | `v4.0.0` (`b4566d8`) | Stage 6 Consolidation Complete (`uv` / `uv.lock` + Legacy VM Pruning) | Pruned legacy `v1.0.0` VM files (`deploy/`, `envs/*/{config.yaml,release.yaml,inventory.ini}`) from `main` (preserved in `v1.0.0` tag), updated `app/main.py` to read `envs/<env>/values.yaml`, replaced `pylock*.toml` with `uv.lock` + `lint:uv-lock` (`dhi.io/uv`), hashed `uv.lock` in SLSA v1.0 Provenance, enforced `uv --frozen`/`--locked` in CI compliance |
| 25 | `v4.1.0` (`fe59fe4`) | Multi-Database SCA: ENISA EUVD Advisory & `osv.dev` Switch | Added non-blocking `sca:euvd-advisory` (`scripts/check_euvd.py`, `tests/test_euvd.py`) querying ENISA EUVD + EU-KEV with JUnit + SARIF artifacts, and documented `--vulnerability-service osv` in `sca:pip-audit` |
| 26 | `v5.0.0` / `v5.0.1` | Air-Gapped / Artifactory Network Profiles (`public`, `hybrid`, `airgapped`) | Hid all endpoints behind `NETWORK_PROFILE` (`ci/profiles/{public,hybrid,airgapped}.yml`), parameterized `Dockerfile` & both `.gitlab-ci.yml` pipelines, added `COSIGN_MODE=kms`, `compliance/kyverno-verify-images-airgap.yaml`, `compliance/airgap-artifactory-guide.md`, offline EUVD snapshot mode, and profile-aware strict single-registry compliance |
| 27 | `v6.0.0` | Central OPA/Rego Policy Bundle (`compliance-policies/` Signed OCI) | Extracted Dockerfile, GitLab CI, PQC (`pqc.rego`), and CVE threshold/time-bound waiver (`cve.rego`, `data/cve_policy.yaml`) rules into a central Cosign-signed OCI policy bundle hosted in GitLab Registry / Artifactory `oci-approved`; replaced `lint:dockerfile-digests`, `ci:pipeline-compliance`, and ~1,400+ lines of custom Python policy scripts across both repos with a single `policy:conftest` job |
