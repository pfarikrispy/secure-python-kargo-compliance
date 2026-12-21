"""Unit tests for the Guestbook Python application."""

import re
from pathlib import Path

from app.main import create_app


def test_healthz_version_and_security_headers(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GUESTBOOK_DB_PATH", str(tmp_path / "test.db"))
    app = create_app(env_dir=Path(__file__).resolve().parent.parent / "envs" / "dev")
    client = app.test_client()

    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.get_json()["status"] == "ok"
    assert health.get_json()["environment"] == "dev"
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in health.headers["Content-Security-Policy"]
    assert "Strict-Transport-Security" in health.headers

    ver = client.get("/version")
    assert ver.status_code == 200
    assert ver.get_json()["version"] == "v1.0.0"


def test_guestbook_api_roundtrip(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GUESTBOOK_DB_PATH", str(tmp_path / "test.db"))
    app = create_app(env_dir=Path(__file__).resolve().parent.parent / "envs" / "dev")
    client = app.test_client()

    created = client.post("/api/entries", json={"author": "Ada", "message": "Hello Hardened K8s!"})
    assert created.status_code == 201
    assert created.get_json()["author"] == "Ada"

    listed = client.get("/api/entries")
    assert listed.status_code == 200
    entries = listed.get_json()["entries"]
    assert len(entries) == 1
    assert entries[0]["message"] == "Hello Hardened K8s!"


def test_form_csrf_protection(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GUESTBOOK_DB_PATH", str(tmp_path / "test.db"))
    app = create_app(env_dir=Path(__file__).resolve().parent.parent / "envs" / "dev")
    client = app.test_client()

    # Missing CSRF token -> 403
    rejected = client.post("/entries", data={"author": "Mallory", "message": "No token"})
    assert rejected.status_code == 403

    # Fetch CSRF token from GET / and submit via form -> 201
    page = client.get("/")
    assert page.status_code == 200
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', page.get_data(as_text=True))
    assert match is not None
    token = match.group(1)

    accepted = client.post(
        "/entries",
        data={"author": "Grace", "message": "Valid CSRF", "csrf_token": token},
    )
    assert accepted.status_code == 201
    assert "Valid CSRF" in accepted.get_data(as_text=True)


def test_secure_csrf_cookie_behind_tls_proxy(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GUESTBOOK_DB_PATH", str(tmp_path / "test.db"))
    app = create_app(env_dir=Path(__file__).resolve().parent.parent / "envs" / "dev")
    client = app.test_client()

    page = client.get("/", headers={"X-Forwarded-Proto": "https"})
    assert page.status_code == 200
    set_cookie = page.headers.get("Set-Cookie", "")
    assert "guestbook_csrf=" in set_cookie
    assert "Secure" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie
    assert "preload" in page.headers["Strict-Transport-Security"]


def test_api_rate_limiting(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GUESTBOOK_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("GUESTBOOK_RATE_LIMIT_PER_MIN", "2")
    app = create_app(env_dir=Path(__file__).resolve().parent.parent / "envs" / "dev")
    client = app.test_client()

    assert client.post("/api/entries", json={"author": "A", "message": "1"}).status_code == 201
    assert client.post("/api/entries", json={"author": "A", "message": "2"}).status_code == 201
    throttled = client.post("/api/entries", json={"author": "A", "message": "3"})
    assert throttled.status_code == 429
    assert "Retry-After" in throttled.headers
