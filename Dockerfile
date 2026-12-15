# syntax=docker/dockerfile:1

# --- Stage 1: Install locked runtime dependencies ---
FROM python:3.13-slim-trixie AS builder

WORKDIR /build

# Install pinned, hash-verified dependencies from requirements.lock into an isolated
# target directory compatible with Debian 13's Python 3.13 in the distroless image.
COPY requirements.lock ./
RUN pip install --no-cache-dir --no-deps --require-hashes \
    --target=/install -r requirements.lock

# --- Stage 2: Minimal distroless runtime image (Python 3.13, non-root) ---
FROM gcr.io/distroless/python3-debian13:nonroot

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/deps:/app \
    GUESTBOOK_HOST=0.0.0.0 \
    GUESTBOOK_PORT=8080 \
    GUESTBOOK_DB_PATH=/var/lib/guestbook/guestbook.db

WORKDIR /app

# Copy installed Python packages and application code owned by nonroot (UID 65532)
COPY --from=builder --chown=nonroot:nonroot /install /app/deps
COPY --chown=nonroot:nonroot app/ /app/app/
COPY --chown=nonroot:nonroot envs/ /app/envs/

USER nonroot:nonroot
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]

# Run Gunicorn via Python module (no shell required in distroless).
# Splitting ENTRYPOINT and CMD allows Helm/Kubernetes args to tune workers/log-level.
ENTRYPOINT ["python3"]
CMD ["-m", "gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "app.main:create_app()"]
