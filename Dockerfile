# syntax=docker/dockerfile:1
# Air-gap / Artifactory override:
#   --build-arg OCI_REGISTRY_CGR=artifactory.corp.internal/oci-approved
#   --build-arg PIP_INDEX_URL=https://artifactory.corp.internal/artifactory/api/pypi/pypi-approved/simple
ARG OCI_REGISTRY_CGR=cgr.dev
ARG PIP_INDEX_URL=https://pypi.org/simple

# --- Stage 1: Install locked runtime dependencies (Chainguard hardened Python -dev) ---
FROM ${OCI_REGISTRY_CGR}/chainguard/python@sha256:debc96cee31cdff9b5b26fb8cc95c5bf7ebcd3ed13ec8f4f04d010ade64ef4e6 AS builder
# Image version: cgr.dev/chainguard/python:latest-dev (Python 3.13)

ARG PIP_INDEX_URL
WORKDIR /build

# Install pinned, hash-verified dependencies from requirements.lock into an isolated
# target directory compatible with the hardened Python runtime image.
COPY requirements.lock ./
RUN PIP_INDEX_URL="${PIP_INDEX_URL}" pip install --no-cache-dir --no-deps --require-hashes \
    --target=/install -r requirements.lock

# --- Stage 2: Minimal hardened runtime image (Chainguard Python, non-root UID 65532) ---
FROM ${OCI_REGISTRY_CGR}/chainguard/python@sha256:b91f343e7b7d70766c787f70eec6c569cbe41113381e04fe40477ed2afd86632
# Image version: cgr.dev/chainguard/python:latest (Python 3.13)

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/deps:/app \
    GUESTBOOK_HOST=0.0.0.0 \
    GUESTBOOK_PORT=8080 \
    GUESTBOOK_DB_PATH=/var/lib/guestbook/guestbook.db

WORKDIR /app

# Copy installed Python packages and application code owned by nonroot (UID 65532)
COPY --from=builder --chown=65532:65532 /install /app/deps
COPY --chown=65532:65532 app/ /app/app/
COPY --chown=65532:65532 envs/ /app/envs/

USER 65532:65532
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]

# Run Gunicorn via Python module (no shell required in hardened runtime image).
# Splitting ENTRYPOINT and CMD allows Helm/Kubernetes args to tune workers/log-level.
ENTRYPOINT ["python3"]
CMD ["-m", "gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "app.main:create_app()"]
