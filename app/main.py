"""Guestbook Python web application deployed to cloud VMs."""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from flask import Flask, jsonify, render_template_string, request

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


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def create_app(env_dir: str | Path | None = None) -> Flask:
    app = Flask(__name__)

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

    _init_db(app.config["DB_PATH"])

    @app.get("/")
    def index():
        entries = _list_entries(app.config["DB_PATH"])
        return render_template_string(
            HTML_TEMPLATE,
            env=app.config["ENV_NAME"],
            version=app.config["APP_VERSION"],
            entries=entries,
        )

    @app.post("/entries")
    def create_entry_form():
        author = (request.form.get("author") or "").strip()
        message = (request.form.get("message") or "").strip()
        if not author or not message:
            return jsonify({"error": "author and message are required"}), 400
        _add_entry(app.config["DB_PATH"], author, message)
        entries = _list_entries(app.config["DB_PATH"])
        return render_template_string(
            HTML_TEMPLATE,
            env=app.config["ENV_NAME"],
            version=app.config["APP_VERSION"],
            entries=entries,
        ), 201

    @app.get("/api/entries")
    def api_list_entries():
        return jsonify({"entries": _list_entries(app.config["DB_PATH"])})

    @app.post("/api/entries")
    def api_create_entry():
        payload = request.get_json(silent=True) or {}
        author = str(payload.get("author", "")).strip()
        message = str(payload.get("message", "")).strip()
        if not author or not message:
            return jsonify({"error": "author and message are required"}), 400
        entry = _add_entry(app.config["DB_PATH"], author, message)
        return jsonify(entry), 201

    @app.get("/healthz")
    def healthz():
        # Verify SQLite storage is reachable on the VM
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
    host = os.getenv("GUESTBOOK_HOST", "0.0.0.0")
    port = int(os.getenv("GUESTBOOK_PORT", "8080"))
    app.run(host=host, port=port)


if __name__ == "__main__":
    main()
