# syntax=docker/dockerfile:1

# --- Stage 1: Build wheel & install runtime dependencies ---
FROM python:3.11-slim-bookworm AS builder

WORKDIR /build

# Install dependencies into an isolated target directory compatible with
# Debian 12's system Python 3.11 in the distroless runtime image.
COPY pyproject.toml README.md ./
COPY app/ ./app/

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir --target=/install .

# --- Stage 2: Minimal distroless runtime image (non-root) ---
FROM gcr.io/distroless/python3-debian12:nonroot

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

# Run Gunicorn via Python module (no shell required in distroless).
# Splitting ENTRYPOINT and CMD allows Helm/Kubernetes args to tune workers/log-level.
ENTRYPOINT ["python3"]
CMD ["-m", "gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "app.main:create_app()"]
