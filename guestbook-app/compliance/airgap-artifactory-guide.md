# Air-Gapped / Private Network Blueprint (Single Internal Artifactory Hub)

This guide defines how to run `guestbook-app` and `kargo-promotion-config` in a **zero-egress / air-gapped** environment where every container image, Python package, vulnerability database, Helm chart, and advisory feed is served from a **single authorized JFrog Artifactory instance** (`ARTIFACTORY_HOST`).

## 1. Artifactory Repositories to Provision (4 Repos, 1 Hostname)

Ask the Artifactory team to provision these repositories under `artifactory.corp.internal` (with JFrog Xray policies gating remote-to-approved promotion):

| Artifactory Repo | Type | Upstream / Purpose |
| :--- | :--- | :--- |
| `oci-approved` | **Docker Virtual** | Aggregates curated, Xray-scanned remote caches for `cgr.dev`, `dhi.io`, `docker.io` (`checkov`, `conftest`), and `ghcr.io/aquasecurity` (`trivy-db` + `trivy-checks` OCI artifacts), plus local promoted app images, OCI Helm charts, and the **Cosign-signed OCI OPA/Rego policy bundle** (`compliance-policies`). |
| `pypi-approved` | **PyPI Virtual** | Curated remote cache of `https://pypi.org/simple` serving exact SHA-256 wheels matching `uv.lock` and `requirements*.lock` (`--require-hashes` works unchanged). |
| `sec-feeds-generic` | **Generic Local** | Receives scheduled DMZ syncs of offline advisory snapshots (e.g. `euvd-snapshot.json` for `sca:euvd-advisory`, optional OSV/PyPA zip for offline SCA). |
| `corp-pki-generic` | **Generic Local** *(optional)* | Hosts the internal root CA PEM (`corp-root-ca.pem`) and internal Cosign public key (`cosign.pub`) if not already baked onto GitLab Runners. |

## 2. Single-Variable Network Profile Selector (`NETWORK_PROFILE`)

All endpoint URLs, registry prefixes, Trivy DB repositories, Cosign modes, and offline advisory paths are hidden behind three platform-owned profile files in [`ci/profiles/`](../ci/profiles/):

| `NETWORK_PROFILE` | Included Profile File | Behavior |
| :--- | :--- | :--- |
| **`public`** *(default)* | [`ci/profiles/public.yml`](../ci/profiles/public.yml) | Connected public registries (`cgr.dev`, `dhi.io`, `docker.io`), public PyPI, keyless Sigstore OIDC, live ENISA EUVD. |
| **`hybrid`** | [`ci/profiles/hybrid.yml`](../ci/profiles/hybrid.yml) | Internal Artifactory for all OCI images, Trivy DBs & PyPI wheels (with `APPROVED_INTERNAL_REGISTRY` enforced), while keeping keyless Sigstore OIDC and live EUVD/PyPA feeds active. |
| **`airgapped`** | [`ci/profiles/airgapped.yml`](../ci/profiles/airgapped.yml) | **100% zero-egress**: internal Artifactory for all OCI/Trivy/PyPI artifacts, strict `APPROVED_INTERNAL_REGISTRY` lock, internal KMS/Vault Cosign signing (`COSIGN_MODE: "kms"`), internal PKI CA (`SSL_CERT_FILE`), and offline EUVD snapshot (`EUVD_OFFLINE_SNAPSHOT`). |

App teams only set **one variable** at the GitLab Group, Project, or Pipeline level (plus `ARTIFACTORY_HOST` if different from `artifactory.corp.internal`):

```bash
NETWORK_PROFILE=airgapped
ARTIFACTORY_HOST=artifactory.corp.internal
```

For local verification of any profile:

```bash
NETWORK_PROFILE=airgapped python3 scripts/check_trusted_registries.py
```

When scaling across many repositories, the Platform team can publish `ci/profiles/` as a central **GitLab CI/CD Component** (`include: - component: ... inputs: { profile: airgapped }`).

- **Air-Gapped Admission Policy:** Pair `NETWORK_PROFILE=airgapped` with [`compliance/kyverno-verify-images-airgap.yaml`](./kyverno-verify-images-airgap.yaml).

## 3. DMZ Curation & Second-Opinion SCA Notes

1. **Upstream Base-Image Verification (`verify:base-images`):**
   - At the **DMZ ingestion boundary**, verify Chainguard/DHI public Cosign signatures and SPDX SBOM attestations *before* promoting images into `oci-approved`, then re-sign the promoted digest (and its SPDX SBOM attestation) with the internal KMS/Vault key. Inside the air-gap, `verify:base-images` verifies that internal KMS signature with zero internet egress.
2. **Replacing Live-API `pip-audit` in Strict Zero-Egress:**
   - `trivy fs` and `trivy image` run 100% air-gapped using `TRIVY_DB_REPOSITORY`.
   - `pip-audit` requires a live PyPI/OSV HTTP API. In a strict zero-egress network, preserve the **two-opinion Python SCA** guarantee by either:
     - Running **JFrog Xray (`jf audit`)** against `${ARTIFACTORY_HOST}` as Python SCA Opinion #2 alongside Trivy, **or**
     - Running **`osv-scanner --offline`** against an OSV/PyPA zip mirrored in `sec-feeds-generic`.
