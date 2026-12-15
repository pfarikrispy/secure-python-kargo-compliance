# Guestbook Python App (Distroless Container + Helm + GitLab CI)

A Python 3.13 / Flask Guestbook web application hosted on **GitLab**, packaged as a minimal **Docker Hardened Image** (`dhi.io/python:3.13`, non-root, SLSA L3 + SBOM + VEX), deployed via a **Helm chart** (`charts/guestbook/`), and promoted across `dev`, `staging`, and `prod` by **Akuity Kargo**.

> The legacy cloud VM deployment scripts (`deploy/` and `envs/*/release.yaml`, `config.yaml`, `inventory.ini`) are preserved for historical reference from before the team's CKAD containerization milestone.

## Environment Separation by Folder (Not Branches)

All environments live on the `main` branch in dedicated folders:

```text
envs/
├── dev/
│   ├── values.yaml       # Helm values managed by Kargo (direct commit -> main)
│   └── ...               # Legacy VM config
├── staging/
│   ├── values.yaml       # Helm values managed by Kargo (GitLab Merge Request -> main)
│   └── ...
└── prod/
    ├── values.yaml       # Helm values managed by Kargo (approval-gated GitLab MR -> main)
    └── ...
```

## Distroless Container Image

Build and run the multi-stage distroless image locally:

```bash
docker build -t registry.gitlab.com/example-group/guestbook-app:v1.0.0 .
docker run --rm -p 8080:8080 -e GUESTBOOK_DB_PATH=/tmp/guestbook.db \
  registry.gitlab.com/example-group/guestbook-app:v1.0.0
```

Security hardening (CKAD best practices):
- Non-root runtime user (`nonroot`, UID `65532`)
- No shell or package manager in the final image (`dhi.io/python:3.13`, Python 3.13, SLSA L3 provenance + SBOM + VEX)
- Reproducible, hash-verified dependency installs from `requirements.lock` (`pip install --no-deps --require-hashes`)
- PEP 751 lockfiles (`pylock.toml`, `pylock.dev.toml`) and multi-platform hash-locked requirements (`requirements.lock`, `requirements-dev.lock`)
- Read-only root filesystem with `emptyDir` / PVC mounts in Helm (`charts/guestbook/templates/deployment.yaml`)
- Dropped Linux capabilities (`drop: [ALL]`) and `seccompProfile: RuntimeDefault`

## Helm Chart

Lint and render the Helm chart for each environment folder:

```bash
helm lint charts/guestbook
helm template guestbook-dev charts/guestbook -f envs/dev/values.yaml
helm template guestbook-staging charts/guestbook -f envs/staging/values.yaml
helm template guestbook-prod charts/guestbook -f envs/prod/values.yaml
```

## GitLab CI (`.gitlab-ci.yml`)

- **`test:python`** — Runs `pytest` on MRs, `main`, and SemVer tags.
- **`lint:helm`** — Lints `charts/guestbook` and validates rendering against `envs/{dev,staging,prod}/values.yaml`.
- **`build:distroless-image`** — Uses rootless Kaniko on SemVer tags (`vX.Y.Z`) to build and push the distroless image to GitLab Container Registry (`$CI_REGISTRY_IMAGE`).
- **`deploy:helm`** — Triggered by Kargo via the GitLab Pipeline Trigger API to run `helm upgrade --install --atomic` using `envs/$TARGET_ENV/values.yaml`.
