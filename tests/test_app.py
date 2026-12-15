"""Unit tests for the Guestbook Python application."""

from pathlib import Path

from app.main import create_app


def test_healthz_and_version(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GUESTBOOK_DB_PATH", str(tmp_path / "test.db"))
    app = create_app(env_dir=Path(__file__).resolve().parent.parent / "envs" / "dev")
    client = app.test_client()

    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.get_json()["status"] == "ok"
    assert health.get_json()["environment"] == "dev"

    ver = client.get("/version")
    assert ver.status_code == 200
    assert ver.get_json()["version"] == "v1.0.0"


def test_guestbook_api_roundtrip(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GUESTBOOK_DB_PATH", str(tmp_path / "test.db"))
    app = create_app(env_dir=Path(__file__).resolve().parent.parent / "envs" / "dev")
    client = app.test_client()

    created = client.post("/api/entries", json={"author": "Ada", "message": "Hello VMs!"})
    assert created.status_code == 201
    assert created.get_json()["author"] == "Ada"

    listed = client.get("/api/entries")
    assert listed.status_code == 200
    entries = listed.get_json()["entries"]
    assert len(entries) == 1
    assert entries[0]["message"] == "Hello VMs!"
