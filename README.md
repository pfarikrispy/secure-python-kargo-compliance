# Guestbook Python App (Hardened Container + Helm + GitLab CI)

A **Python 3.13 / Flask** Guestbook web application hosted on **GitLab**, packaged as a minimal **Chainguard hardened image** (`cgr.dev/chainguard/python@sha256:...`), verified upstream and keyless-signed with **Cosign + signed CycloneDX SBOM + SLSA v1.0 Provenance**, deployed via a signed OCI **Helm chart** (`charts/guestbook/`), and promoted across `dev`, `staging`, and `prod` by **Akuity Kargo**.

> Legacy cloud VM deployment assets (`deploy/` and `envs/*/{release.yaml,config.yaml,inventory.ini}`) are preserved from the initial VM-based milestone (`v1.0.0`). See [evolution.md](./evolution.md) for the full chronological file tree and [CHANGELOG.md](./CHANGELOG.md) for release notes and the multi-stage toolset consolidation roadmap.

## Environment Separation by Folder (Not Branches)

All environments live on `main` in dedicated folders (`replicaCount: 1` across all environments with create-before-destroy rolling updates):

```text
envs/
├── dev/values.yaml       # Managed by Kargo (direct commit -> main, tag + digest)
├── staging/values.yaml   # Managed by Kargo (GitLab Merge Request -> main, tag + digest)
└── prod/values.yaml      # Managed by Kargo (approval-gated GitLab MR -> main, tag + digest)
```

## Application Security (`app/main.py`)

- **Security HTTP Headers**: `Content-Security-Policy`, `Strict-Transport-Security` (`preload`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Permissions-Policy`.
- **CSRF Protection & ProxyFix**: Werkzeug `ProxyFix` trusts `X-Forwarded-Proto/For/Host` from TLS-terminating Ingress so the double-submit `HttpOnly` / `SameSite=Lax` cookie (`guestbook_csrf`) always gets `Secure` under HTTPS; verified via `hmac.compare_digest` on `POST /entries` (`403` on missing/invalid token).
- **Rate Limiting & Body Cap**: Thread-safe sliding-window per-client-IP rate limiter on `POST /entries` and `POST /api/entries` (`429 Too Many Requests` + `Retry-After`, configurable via `GUESTBOOK_RATE_LIMIT_PER_MIN`, default `30`), plus `16 KiB` `MAX_CONTENT_LENGTH`.

Endpoints: `GET /`, `POST /entries`, `GET/POST /api/entries`, `GET /healthz`, `GET /version`.

## Python 3.13 & Locked Dependencies

Direct dependencies are pinned in `pyproject.toml` (`requires-python = ">=3.13,<3.14"`) and locked with multi-platform SHA-256 hashes:
- `requirements.lock` — Runtime dependencies (`Flask==3.1.3`, `PyYAML==6.0.5`, `gunicorn==27.0.1`; used by `Dockerfile` with `pip install --no-deps --require-hashes`)
- `requirements-dev.lock` — Runtime + offline SAST/SCA/test dependencies (`bandit==1.9.4`, `pip-audit==2.10.1`, `pytest==9.0.3`, `ruff==0.17.8`; used by GitLab CI `sast:bandit`, `sast:ruff`, `sca:pip-audit`, and `test:python`)
- `pylock.toml` / `pylock.dev.toml` — PEP 751 lockfiles generated via `python3.13 -m pip lock`

### Running Locally

```bash
python3.13 -m venv .venv
source .venv/bin/activate
pip install --no-deps --require-hashes -r requirements-dev.lock
pip install --no-deps --no-build-isolation -e .
pytest -v
GUESTBOOK_ENV=dev guestbook
```

## Hardened Container Image (`cgr.dev` / Digest-Pinned)

`Dockerfile` uses a two-stage build with digest-pinned Chainguard hardened Python images (no mutable tags):
- **Builder**: `cgr.dev/chainguard/python@sha256:debc96ce...` (`latest-dev`, Python 3.13 — installs hash-verified packages from `requirements.lock`)
- **Runtime**: `cgr.dev/chainguard/python@sha256:b91f343e...` (`latest`, Python 3.13 — non-root UID `65532`, no shell or package manager, Python-native `HEALTHCHECK`)

```bash
docker build -t registry.gitlab.com/example-group/guestbook-app:v3.7.1 .
docker run --rm -p 8080:8080 -e GUESTBOOK_DB_PATH=/tmp/guestbook.db \
  registry.gitlab.com/example-group/guestbook-app:v3.7.1
```

## Hardened Helm Chart (`charts/guestbook/`)

Enforces CKAD, Checkov, and Trivy `misconfig` security controls (**0 skipped checks**, including `CKV_K8S_43`):
- `runAsNonRoot: true`, `runAsUser/Group/fsGroup: 65532`, `seccompProfile: RuntimeDefault`
- `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`
- `automountServiceAccountToken: false` on both `ServiceAccount` and Pod spec
- `image.pullPolicy: Always`, immutable `image.digest` pinning, explicit non-`default` namespaces (`guestbook-{dev,staging,prod}`), and `/healthz` probes
- `NetworkPolicy` (default-deny ingress/egress; Ingress controller → `8080` and kube-system DNS `53`), `PodDisruptionBudget` (`maxUnavailable: 1`), `topologySpreadConstraints`, and create-before-destroy rolling updates (`maxSurge: 1`, `maxUnavailable: 0`)
- **PQC & Stronger Encryption**: Crypto-agile `cert-manager` **ECDSA P-384** `Certificate` (`templates/certificate.yaml`, `rotationPolicy: Always`), reference **TLS 1.3 + `X25519MLKEM768`** `ingress-nginx` ConfigMap (`compliance/ingress-nginx-pqc-configmap.yaml`), PQC migration policy (`compliance/pqc-policy.md`), and CycloneDX 1.6 CBOM (`compliance/cbom.cdx.json`)
- Admission-time Cosign signature, CycloneDX SBOM, and SLSA v1.0 Provenance enforcement policy in `compliance/kyverno-verify-images.yaml`

```bash
helm lint charts/guestbook
helm template guestbook-dev charts/guestbook -f envs/dev/values.yaml
helm template guestbook-staging charts/guestbook -f envs/staging/values.yaml
helm template guestbook-prod charts/guestbook -f envs/prod/values.yaml
```

## GitLab CI Pipeline (`.gitlab-ci.yml`)

Every CI job image is pinned to a verified `@sha256:...` digest (kept updated via `renovate.json`). All static read-only lint, security, test, and compliance jobs enforce **`inherit: { variables: false }`** with minimal explicit non-secret variables, enforce **two independent scanner opinions per critical security domain**, and publish artifacts (`when: always`, 30-day expiry) in **both JUnit XML (`artifacts.reports.junit`) and SARIF 2.1.0**:

| Stage | Job | Image (Digest-Pinned) | Purpose & Artifacts |
| :--- | :--- | :--- | :--- |
| `lint` | `lint:dockerfile-digests` | `cgr.dev/chainguard/python:latest-dev@sha256:...` | Fails if any `Dockerfile`, `Dockerfile.*`, or `*.Dockerfile` `FROM` omits `@sha256:` → `dockerfile-digests.{sarif,-junit.xml}` |
| `lint` | `lint:helm` | `cgr.dev/chainguard/helm:latest-dev@sha256:...` | Lints & templates `charts/guestbook` for `dev`, `staging`, `prod` |
| `security` | `verify:base-images` | `cgr.dev/chainguard/cosign:latest-dev@sha256:...` | Verifies Chainguard Cosign signatures & resolves verified `linux/amd64` SPDX DSSE SBOM attestations (`base-*.spdx.dsse.json`) |
| `security` | `scan:base-image-sbom` | `dhi.io/trivy:0.77.0-debian13-dev@sha256:...` | Offline `trivy sbom` `HIGH,CRITICAL` CVE scan on verified upstream SPDX DSSE attestations (zero redundant image pull) → `base-image-sbom-*.{sarif,-junit.xml}` |
| `security` | `iac:checkov` | `docker.io/bridgecrew/checkov:3.4.15@sha256:...` *(sole fallback)* | **IaC/Dockerfile Opinion #1 + GitLab CI Opinion #1**: scans Dockerfile, Helm, Ansible, GitLab CI (`.checkov.yaml`, 0 skips) → `checkov.{sarif,-junit.xml}` |
| `security` | `sast:bandit` | `cgr.dev/chainguard/python:latest-dev@sha256:...` | **Python SAST Opinion #1**: hash-locked PyCQA `bandit==1.9.4` AST scan on `app/` & `scripts/` → `bandit.{sarif,-junit.xml}` |
| `security` | `sast:ruff` | `cgr.dev/chainguard/python:latest-dev@sha256:...` | **Python SAST Opinion #2**: hash-locked `ruff==0.17.8` (`S,B,F,E9` rules) on `app/`, `scripts/`, `tests/` → `ruff.{sarif,-junit.xml}` |
| `security` | `security:trivy-fs` | `dhi.io/trivy:0.77.0-debian13-dev@sha256:...` | **IaC/Dockerfile Opinion #2 + Secrets Opinion #2 + Python SCA Opinion #1 + OSS Licenses** (`--scanners vuln,misconfig,secret,license`) → `trivy-fs.{sarif,-junit.xml}` |
| `security` | `sca:pip-audit` | `cgr.dev/chainguard/python:latest-dev@sha256:...` | **Python SCA Opinion #2**: hash-locked `pip-audit==2.10.1` (`--require-hashes --disable-pip --vulnerability-service pypi`) on `requirements*.lock` → `pip-audit.{sarif,-junit.xml}` |
| `security` | `secrets:gitleaks` | `dhi.io/gitleaks:8.30.1-debian13-dev@sha256:...` | **Secrets Opinion #1**: full Git commit history scan (`GIT_DEPTH: 0`, `--redact`) → `gitleaks.{sarif,-junit.xml}` |
| `security` | `security:crypto-cbom` *(allow_failure)* | `cgr.dev/chainguard/python:latest-dev@sha256:...` | Audits weak TLS/keys/ciphers/hashes & generates CycloneDX 1.6 CBOM → `cbom.cdx.json`, `crypto-audit.{sarif,-junit.xml}` |
| `test` | `test:python` | `cgr.dev/chainguard/python:latest-dev@sha256:...` | Runs `pytest` with hash-locked deps → `pytest.{sarif,-junit.xml}` |
| `package` | `build:distroless-image` | `dhi.io/buildkit:0.35.2-debian13-dev@sha256:...` | Rootless `buildctl-daemonless.sh` build & push of candidate `:$CI_COMMIT_SHORT_SHA` image + registry buildcache + `build-metadata.json` |
| `container-scan` | `scan:container-cve` | `dhi.io/trivy:0.77.0-debian13-dev@sha256:...` | Generates CycloneDX SBOM (`sbom.cdx.json`) & scans candidate SHA image for `HIGH,CRITICAL` CVEs and embedded secrets (`--scanners vuln,secret`) → `trivy.{sarif,-junit.xml}` |
| `ci-compliance` | `ci:pipeline-compliance` | `cgr.dev/chainguard/python:latest-dev@sha256:...` | **GitLab CI Opinion #2**: enforces trusted registries, `@sha256:` CI pins, fallback `inherit: variables: false`, safe `script:` rules (`scripts/check_trusted_registries.py`) + SLSA v1.0 predicate (`scripts/generate_slsa_provenance.py`) → `trusted-registries.{sarif,-junit.xml}`, `slsa-provenance.json` |
| `release` | `release:publish-semver-tag` | `cgr.dev/chainguard/crane:latest-dev@sha256:...` | Publishes SemVer `:$CI_COMMIT_TAG` ONLY after Trivy & compliance pass, gating Kargo Freight creation |
| `release` | `release:publish-helm-oci` | `cgr.dev/chainguard/helm:latest-dev@sha256:...` | Packages & pushes Helm chart as OCI artifact (`oci://<registry>/charts/guestbook`) |
| `release` | `release:sign-and-attest` | `cgr.dev/chainguard/cosign:latest-dev@sha256:...` | Keyless Cosign signing & SLSA v1.0 + CycloneDX SBOM attestation for container image, signed SBOM blob (`sbom.cdx.json.sigstore.json`), and OCI Helm chart |
| `deploy` | `verify:pre-deploy` | `cgr.dev/chainguard/cosign:latest-dev@sha256:...` | Verifies container image & OCI Helm chart Cosign signatures, CycloneDX SBOM, and SLSA v1.0 Provenance before deploy |
| `deploy` | `deploy:helm` | `cgr.dev/chainguard/helm:latest-dev@sha256:...` | Deploys verified OCI Helm chart (`helm upgrade --install --atomic`) triggered by Kargo |

## Governance (`CODEOWNERS` & Renovate)

- `.gitlab/CODEOWNERS` is pre-filled with sections for Security & Compliance, CI/CD, Production Promotions, and Application/Helm — **currently commented out** until branch protection is enabled.
- `renovate.json` enables automated `@sha256` digest pinning for `Dockerfile` and `.gitlab-ci.yml`.

### Running Compliance Checks Locally

```bash
checkov --config-file .checkov.yaml
trivy fs --scanners vuln,misconfig,secret,license --severity HIGH,CRITICAL .
bandit -r app scripts
ruff check app scripts tests
pip-audit --require-hashes --disable-pip --strict --vulnerability-service pypi -r requirements.lock
python3.13 scripts/check_dockerfile_digests.py
python3.13 scripts/check_trusted_registries.py
python3.13 scripts/generate_cbom_and_audit.py
```
