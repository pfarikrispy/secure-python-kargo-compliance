# Kargo Promotion Configuration — Distroless Python Guestbook (GitLab + Helm)

This repository holds the **Akuity Kargo** (`kargo.akuity.io/v1alpha1`) promotion pipeline configuration for the containerized Python Guestbook application (`guestbook-app`), hosted on **GitLab** with folder-based environments (`envs/dev`, `envs/staging`, `envs/prod`) on `main` and deployed via **Helm**.

## Promotion Pipeline Architecture

```mermaid
flowchart LR
    W["Warehouse<br/>GitLab SemVer tag +<br/>GitLab Registry distroless image"] -->|Auto-promote| D["Stage: dev<br/>Direct commit -> envs/dev/values.yaml<br/>GitLab Pipeline Trigger -> Helm upgrade<br/>Verify /healthz"]
    D -->|Verified Freight| S["Stage: staging<br/>GitLab MR -> envs/staging/values.yaml<br/>Wait MR merge -> Helm upgrade<br/>Verify /healthz & /api/entries"]
    S -->|Verified Freight| P["Stage: prod<br/>Approval MR -> envs/prod/values.yaml<br/>Wait MR merge -> Helm upgrade<br/>Notify + 5m soak verification"]
```

## What Happens in Each Promotion Stage

| Stage | Freight Source | GitLab Strategy (Folder on `main`) | Helm Rollout | Post-Promotion Verification |
| :--- | :--- | :--- | :--- | :--- |
| **`dev`** | `Warehouse` (`direct: true`, auto-promoted) | Direct commit to `envs/dev/values.yaml` via `promote-helm-direct` | Triggers GitLab CI `deploy:helm` (`helm upgrade --install --atomic`), polls `/version` | `vm-health-check` (3x `/healthz`) |
| **`staging`** | Upstream `dev` stage | Generated branch + **GitLab MR** (`provider: gitlab`) updating `envs/staging/values.yaml`; waits for merge | Triggers GitLab CI `deploy:helm`, polls `/version` | `vm-smoke-test` (`/healthz` + `/api/entries`) |
| **`prod`** | Upstream `staging` stage | Generated branch + approval-gated **GitLab MR** (`change-approval-required`) updating `envs/prod/values.yaml`; waits for merge | Triggers GitLab CI `deploy:helm`, polls `/version`, posts release webhook | `vm-prod-verification` (5-minute `/healthz` soak + `/api/entries`) |

## Applying to a Kargo Control Plane

1. Update placeholder `gitlab.com/example-group/guestbook-app`, `registry.gitlab.com/example-group/guestbook-app`, and `gitlabProjectID` values.
2. Create the required GitLab Secrets (see `credentials/secrets.example.yaml`).
3. Apply the Kargo resources:

```bash
kubectl apply -k .
```
