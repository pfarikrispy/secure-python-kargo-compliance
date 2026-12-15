# Guestbook Python App (VM-Deployed, Folder-Based Environments)

A lightweight Python/Flask Guestbook web application deployed to **cloud compute instances / VMs** (not Kubernetes), whose promotion lifecycle across `dev`, `staging`, and `prod` is controlled by **Akuity Kargo**.

## Environment Separation by Folder (Not Branches)

All environments live on the `main` branch in dedicated folders:

```text
envs/
├── dev/
│   ├── release.yaml      # Managed by Kargo (yaml-update): version, commit, package_url
│   ├── config.yaml       # Dev VM sizing, Gunicorn workers, log level, DB path
│   └── inventory.ini     # Dev cloud VM hosts
├── staging/
│   ├── release.yaml      # Updated by Kargo via Pull Request -> main
│   ├── config.yaml       # Staging VM sizing & rolling rollout settings
│   └── inventory.ini     # Staging cloud VM hosts
└── prod/
    ├── release.yaml      # Updated by Kargo via approval-gated PR -> main
    ├── config.yaml       # Prod VM sizing & canary-rolling rollout settings
    └── inventory.ini     # Prod cloud VM hosts
```

## Running Locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
GUESTBOOK_ENV=dev guestbook
```

Endpoints:
- `GET /` — Guestbook web UI
- `GET /api/entries` & `POST /api/entries` — JSON API
- `GET /healthz` — Health check (verifies SQLite storage on the VM)
- `GET /version` — Returns `{environment, version, commit}` (polled by Kargo after VM rollout)
