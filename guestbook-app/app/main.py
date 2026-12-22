"""Guestbook Python web application with security headers, CSRF protection, and rate limiting."""

from __future__ import annotations

import hmac
import os
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from flask import Flask, jsonify, make_response, render_template_string, request
from werkzeug.middleware.proxy_fix import ProxyFix

HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Guestbook ({{ env }})</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 720px; margin: 2rem auto; padding: 0 1rem; color: #1f2937; }
    header { display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid #e5e7eb; padding-bottom: .75rem; }
    .badge { background: #e0f2fe; color: #0369a1; padding: .2rem .6rem; border-radius: 999px; font-size: .85rem; }
    form { display: grid; gap: .5rem; margin: 1.5rem 0; }
    input, textarea, button { font: inherit; padding: .5rem .75rem; }
    button { background: #2563eb; color: #fff; border: none; border-radius: .375rem; cursor: pointer; }
    .entry { border: 1px solid #e5e7eb; border-radius: .5rem; padding: .75rem 1rem; margin-bottom: .75rem; }
    .meta { color: #6b7280; font-size: .85rem; }
  </style>
</head>
<body>
  <header>
    <h1>Guestbook</h1>
    <span class="badge">{{ env }} &middot; {{ version }}</span>
  </header>
  <form method="post" action="/entries">
    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
    <input type="text" name="author" placeholder="Your name" required maxlength="80">
    <textarea name="message" placeholder="Leave a message..." required rows="3" maxlength="500"></textarea>
    <button type="submit">Sign Guestbook</button>
  </form>
  <section>
    {% for entry in entries %}
      <article class="entry">
        <strong>{{ entry.author }}</strong>
        <span class="meta">&middot; {{ entry.created_at }}</span>
        <p>{{ entry.message }}</p>
      </article>
    {% else %}
      <p class="meta">No entries yet. Be the first to sign!</p>
    {% endfor %}
  </section>
</body>
</html>
"""


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-client sliding-window rate limiter."""

    def __init__(self, limit_per_window: int, window_seconds: int = 60) -> None:
        self.limit = max(1, limit_per_window)
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, int, int]:
        now = time.monotonic()
        cutoff = now - self.window
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                retry_after = max(1, int(self.window - (now - bucket[0])) + 1)
                return False, 0, retry_after
            bucket.append(now)
            remaining = max(0, self.limit - len(bucket))
            return True, remaining, 0


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def create_app(env_dir: str | Path | None = None) -> Flask:
    app = Flask(__name__)
    # Trust X-Forwarded-Proto/For/Host from TLS-terminating Ingress so request.is_secure
    # accurately enforces Secure cookies in HTTPS environments.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    base_dir = Path(__file__).resolve().parent.parent
    env_name = os.getenv("GUESTBOOK_ENV", "dev")
    resolved_env_dir = Path(env_dir) if env_dir else base_dir / "envs" / env_name

    env_config = _load_yaml(resolved_env_dir / "config.yaml")
    release_info = _load_yaml(resolved_env_dir / "release.yaml")

    app_cfg = env_config.get("app", {})
    rel_cfg = release_info.get("app", {})

    app.config["ENV_NAME"] = env_config.get("environment", env_name)
    app.config["APP_VERSION"] = os.getenv("GUESTBOOK_VERSION", rel_cfg.get("version", "0.0.0-dev"))
    app.config["APP_COMMIT"] = os.getenv("GUESTBOOK_COMMIT", rel_cfg.get("commit", "unknown"))
    app.config["DB_PATH"] = os.getenv(
        "GUESTBOOK_DB_PATH",
        app_cfg.get("db_path", str(base_dir / f"guestbook-{env_name}.db")),
    )
    app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("GUESTBOOK_MAX_CONTENT_LENGTH", str(16 * 1024)))
    app.config["CSRF_COOKIE_NAME"] = "guestbook_csrf"

    rate_limit = int(os.getenv("GUESTBOOK_RATE_LIMIT_PER_MIN", "30"))
    limiter = SlidingWindowRateLimiter(limit_per_window=rate_limit, window_seconds=60)

    _init_db(app.config["DB_PATH"])

    def _client_key() -> str:
        forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        return forwarded or request.remote_addr or "unknown"

    def _enforce_rate_limit():
        allowed, remaining, retry_after = limiter.check(_client_key())
        if not allowed:
            resp = jsonify({"error": "rate limit exceeded", "retry_after": retry_after})
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            resp.headers["X-RateLimit-Limit"] = str(limiter.limit)
            resp.headers["X-RateLimit-Remaining"] = "0"
            return resp
        return None

    def _get_or_create_csrf_token() -> str:
        existing = request.cookies.get(app.config["CSRF_COOKIE_NAME"])
        if existing and len(existing) >= 32:
            return existing
        return secrets.token_urlsafe(32)

    def _validate_csrf() -> bool:
        cookie_token = request.cookies.get(app.config["CSRF_COOKIE_NAME"], "")
        submitted = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not cookie_token or not submitted:
            return False
        return hmac.compare_digest(cookie_token, submitted)

    @app.after_request
    def _set_security_headers(response):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
        response.headers.setdefault("X-RateLimit-Limit", str(limiter.limit))
        return response

    @app.get("/")
    def index():
        entries = _list_entries(app.config["DB_PATH"])
        csrf_token = _get_or_create_csrf_token()
        html = render_template_string(
            HTML_TEMPLATE,
            env=app.config["ENV_NAME"],
            version=app.config["APP_VERSION"],
            entries=entries,
            csrf_token=csrf_token,
        )
        resp = make_response(html)
        resp.set_cookie(
            app.config["CSRF_COOKIE_NAME"],
            csrf_token,
            httponly=True,
            samesite="Lax",
            secure=request.is_secure,
        )
        return resp

    @app.post("/entries")
    def create_entry_form():
        limited = _enforce_rate_limit()
        if limited is not None:
            return limited
        if not _validate_csrf():
            return jsonify({"error": "invalid or missing CSRF token"}), 403

        author = (request.form.get("author") or "").strip()
        message = (request.form.get("message") or "").strip()
        if not author or not message:
            return jsonify({"error": "author and message are required"}), 400
        _add_entry(app.config["DB_PATH"], author, message)
        entries = _list_entries(app.config["DB_PATH"])
        csrf_token = _get_or_create_csrf_token()
        html = render_template_string(
            HTML_TEMPLATE,
            env=app.config["ENV_NAME"],
            version=app.config["APP_VERSION"],
            entries=entries,
            csrf_token=csrf_token,
        )
        return make_response(html, 201)

    @app.get("/api/entries")
    def api_list_entries():
        return jsonify({"entries": _list_entries(app.config["DB_PATH"])})

    @app.post("/api/entries")
    def api_create_entry():
        limited = _enforce_rate_limit()
        if limited is not None:
            return limited
        payload = request.get_json(silent=True) or {}
        author = str(payload.get("author", "")).strip()
        message = str(payload.get("message", "")).strip()
        if not author or not message:
            return jsonify({"error": "author and message are required"}), 400
        entry = _add_entry(app.config["DB_PATH"], author, message)
        return jsonify(entry), 201

    @app.get("/healthz")
    def healthz():
        try:
            with sqlite3.connect(app.config["DB_PATH"]) as conn:
                conn.execute("SELECT 1")
        except sqlite3.Error as exc:
            return jsonify({"status": "unhealthy", "error": str(exc)}), 503
        return jsonify(
            {
                "status": "ok",
                "environment": app.config["ENV_NAME"],
                "version": app.config["APP_VERSION"],
            }
        )

    @app.get("/version")
    def version():
        return jsonify(
            {
                "environment": app.config["ENV_NAME"],
                "version": app.config["APP_VERSION"],
                "commit": app.config["APP_COMMIT"],
            }
        )

    return app


def _init_db(db_path: str) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                author TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _list_entries(db_path: str) -> list[dict[str, Any]]:
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, author, message, created_at FROM entries ORDER BY id DESC LIMIT 100"
        ).fetchall()
    return [dict(row) for row in rows]


def _add_entry(db_path: str, author: str, message: str) -> dict[str, Any]:
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with sqlite3.connect(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO entries (author, message, created_at) VALUES (?, ?, ?)",
            (author, message, created_at),
        )
        conn.commit()
        entry_id = cur.lastrowid
    return {
        "id": entry_id,
        "author": author,
        "message": message,
        "created_at": created_at,
    }


def main() -> None:
    app = create_app()
    host = os.getenv("GUESTBOOK_HOST", "127.0.0.1")
    port = int(os.getenv("GUESTBOOK_PORT", "8080"))
    app.run(host=host, port=port)


if __name__ == "__main__":
    main()
