# Central Compliance Policies (OPA / Rego + Conftest)

This repository is the **single source of truth** for declarative compliance rules shared by `guestbook-app`, `kargo-promotion-config`, and any future service. Policies are unit-tested with `conftest verify` and distributed as a versioned OCI bundle (`oci://<registry>/compliance-policies:<tag>`) so app repos do not duplicate custom Python policy scripts.

## Policy Inventory

| File | Namespace (`-n`) | What It Enforces |
| :--- | :--- | :--- |
| [`policy/dockerfile.rego`](./policy/dockerfile.rego) | `dockerfile` | `@sha256:` pinning on all `FROM` lines (`DOCKERFILE-DIGEST-001`), hardened or internal Artifactory registry enforcement (`DOCKERFILE-REG-001`), non-root final `USER` (`DOCKERFILE-USER-001`). |
| [`policy/gitlab_ci.rego`](./policy/gitlab_ci.rego) | `gitlab_ci` | Trusted/internal registry enforcement (`TRUSTED-REG-001/002`), `@sha256:` CI image pins (`CI-PIN-001`), `inherit: variables: false` on static fallback jobs (`CI-ISOLATE-001`), no remote `curl\|sh` (`CI-SCRIPT-001`), hash-locked `pip`/`uv` commands (`CI-SCRIPT-002`). |
| [`policy/pqc.rego`](./policy/pqc.rego) | `pqc` | `cert-manager` ECDSA P-384+ / Ed25519 + `rotationPolicy: Always` (`PQC-CERT-001/002`), `ingress-nginx` TLS 1.3-only + hybrid `X25519MLKEM768` (`PQC-TLS-001/002`), and CycloneDX 1.6 CBOM weak-crypto bans & PQC readiness warnings (`PQC-CBOM-001/002`). |
| [`policy/cve.rego`](./policy/cve.rego) | `cve` | Central CVE severity/CVSS/MEDIUM-budget thresholds (`CVE-THRESHOLD-001`, `CVE-BUDGET-001`), `pip-audit` blocking (`CVE-PIPAUDIT-001`), strict EU-KEV blocking (`CVE-KEV-001`), and time-bound waiver auditing (`CVE-WAIVED`, `CVE-WAIVER-EXPIRED`). |

## Central CVE Thresholds & Time-Bound Waivers (`data/cve_policy.yaml`)

All vulnerability thresholds and temporary exceptions live in one audited file: [`data/cve_policy.yaml`](./data/cve_policy.yaml).

### Current Thresholds
- **Blocked Severities:** `HIGH`, `CRITICAL`
- **Max CVSS Score:** `7.0`
- **MEDIUM Budget:** `10` unwaived findings max
- **Max EPSS:** `10.0%`
- **Known Exploited (CISA KEV / ENISA EU-KEV):** Always blocked (`block_known_exploited: true`)

### How to Add a Temporary CVE Waiver
1. Open a Merge Request against `compliance-policies` (protected by Security `CODEOWNERS`).
2. Add a time-bound entry under `waivers:` in [`data/cve_policy.yaml`](./data/cve_policy.yaml):
   ```yaml
   waivers:
     - id: "CVE-2026-12345"
       package: "example-lib"      # optional; "*" matches any package
       expires: "2027-03-31"       # mandatory YYYY-MM-DD (max 90 days)
       ticket: "SEC-4042"
       approved_by: "@security-lead"
       reason: "Vulnerable function unreachable; fix tracked upstream."
   ```
3. **Auditability & Automatic Expiry:**
   - While `expires >= policy_date`, `policy/cve.rego` downgrades the `deny` to a **`warn` (`CVE-WAIVED`)** so the exception stays visible in every CI JUnit/SARIF report.
   - Once `expires < policy_date`, `policy/cve.rego` automatically **fails CI (`CVE-WAIVER-EXPIRED`)** until the CVE is patched or explicitly renewed.

## Signed OCI Policy Bundle & Artifactory Integration

Policies and waiver data (`policy/` + `data/`) are packaged as an **immutable, Cosign-signed OCI artifact** (`oci://<registry>/compliance-policies:<tag>`):

- **Signing (`release:sign-oci-bundle`):** After `conftest verify` passes and `conftest push` publishes the OCI bundle, Cosign signs the bundle digest — keyless via GitLab OIDC (`COSIGN_MODE=keyless`) in connected mode, or using an internal KMS/Vault key (`COSIGN_MODE=kms`, `--tlog-upload=false`) in air-gapped environments.
- **Why an OCI Artifact?** Any downstream repository (`guestbook-app`, `kargo-promotion-config`, or future services) pulls the exact same versioned, tamper-evident policy bundle with `conftest pull "oci://${POLICY_BUNDLE_REF}"` — zero duplicated scripts, zero drift between teams, and cryptographic proof that policies and CVE waivers were approved by Security.
- **Private Registry / Artifactory Integration:** Because the bundle uses the standard OCI Distribution spec, it lives inside the **exact same `oci-approved` Artifactory Docker Virtual repository** used for container images and Trivy DBs (`${ARTIFACTORY_HOST}/oci-approved/compliance-policies:v6.0.0`). Setting `NETWORK_PROFILE=airgapped` (or `hybrid`) automatically re-points `POLICY_BUNDLE_REF` to Artifactory with **zero additional network endpoints or firewall rules**.

## Running Locally

```bash
# Run all Rego unit tests
conftest verify --policy policy --data data

# Evaluate guestbook-app files directly
conftest test -p policy -d data -n dockerfile ../guestbook-app/Dockerfile
conftest test -p policy -d data -n gitlab_ci ../guestbook-app/.gitlab-ci.yml
conftest test -p policy -d data -n pqc ../guestbook-app/compliance/cbom.cdx.json ../guestbook-app/compliance/ingress-nginx-pqc-configmap.yaml
```
