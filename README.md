# Kargo Promotion Configuration — Python Guestbook on Cloud VMs

This repository holds the **Akuity Kargo** (`kargo.akuity.io/v1alpha1`) promotion pipeline configuration for the **non-Kubernetes** Python Guestbook application (`guestbook-app`), which is deployed to cloud compute instances / VMs using folder-based environments (`envs/dev`, `envs/staging`, `envs/prod`) on `main`.

## Promotion Pipeline Architecture

```mermaid
flowchart LR
    W["Warehouse<br/>guestbook-app (SemVer tags)"] -->|Auto-promote| D["Stage: dev<br/>Direct commit -> envs/dev/release.yaml<br/>HTTP deploy -> Dev VM<br/>Verify /healthz"]
    D -->|Verified Freight| S["Stage: staging<br/>PR -> envs/staging/release.yaml<br/>Wait PR merge -> Rolling VM deploy<br/>Verify /healthz & /api/entries"]
    S -->|Verified Freight| P["Stage: prod<br/>Approval PR -> envs/prod/release.yaml<br/>Wait PR merge -> Canary-rolling VM deploy<br/>Notify + 5m soak verification"]
```

## What Happens in Each Promotion Stage

| Stage | Freight Source | Git Strategy (Folder on `main`) | Cloud VM Rollout | Post-Promotion Verification |
| :--- | :--- | :--- | :--- | :--- |
| **`dev`** | `Warehouse` (`direct: true`, auto-promoted) | Direct commit to `envs/dev/release.yaml` via `promote-vm-direct` | Immediate deploy to dev VM via `http` webhook, polls `/version` | `vm-health-check` (3x `/healthz` checks) |
| **`staging`** | Upstream `dev` stage | Generated branch + PR to `main` updating `envs/staging/release.yaml` via `promote-vm-via-pr`; waits for merge | Rolling deploy (`serial: 1`) across staging VMs via `http` webhook, polls `/version` | `vm-smoke-test` (`/healthz` + `/api/entries` read check) |
| **`prod`** | Upstream `staging` stage | Generated branch + change-controlled PR (`change-approval-required`) updating `envs/prod/release.yaml`; waits for merge | Canary-rolling deploy across prod VMs via `http` webhook, polls `/version`, sends release webhook | `vm-prod-verification` (5-minute `/healthz` soak + `/api/entries` availability) |

## Repository Layout

- `project.yaml` — `Project` (`guestbook-vm`) and `ProjectConfig` (`autoPromotionPolicies` for `dev`).
- `warehouse.yaml` — `Warehouse` subscribed to `guestbook-app` Git SemVer tags (`>=1.0.0`).
- `promotion-tasks/` — Reusable `PromotionTask` definitions (`promote-vm-direct.yaml`, `promote-vm-via-pr.yaml`).
- `stages/` — Stage definitions for `dev`, `staging`, and `prod`.
- `verification/` — Argo Rollouts `AnalysisTemplate` resources verifying external VM HTTP endpoints.
- `credentials/secrets.example.yaml` — Secret templates for Git credentials, VM deployer token, and notifications.

## Applying to a Kargo Control Plane

1. Update the placeholder `repoURL`, `appURL`, and `deployWebhookURL` values to match your Git host and cloud VM load balancers.
2. Create the required Secrets (see `credentials/secrets.example.yaml`).
3. Apply the Kargo resources:

```bash
kubectl apply -k .
```
