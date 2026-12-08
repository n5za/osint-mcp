"""Tests for the local web console (FastAPI job API + static app)."""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

import osint_mcp
from osint_mcp.webui import server


@pytest.fixture()
def client(monkeypatch, tmp_path):
    """App with its own empty case database and no token gate."""
    monkeypatch.setenv("OSINT_CASES_DB", str(tmp_path / "cases.sqlite3"))
    monkeypatch.setattr(server, "TOKEN", "")
    app = server.create_app()
    with TestClient(app) as test_client:
        yield test_client


def _wait_for_job(client: TestClient, job_id: str, timeout: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] in ("succeeded", "failed", "cancelled"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish in {timeout}s")


def test_meta_catalog_is_complete(client):
    meta = client.get("/api/meta").json()
    assert meta["toolCount"] == 92
    assert meta["version"] == osint_mcp.__version__
    counts = {category["id"]: category["count"] for category in meta["categories"]}
    assert sum(counts.values()) == 92
    assert counts["browser"] == 10
    assert counts["identity"] == 11
    assert set(counts) == {category["id"] for category in server.CATEGORIES}


def test_tool_list_matches_catalog(client):
    tools = client.get("/api/tools").json()
    assert tools["count"] == 92
    by_name = {tool["name"]: tool for tool in tools["tools"]}
    assert "hash_text" in by_name
    assert by_name["hash_text"]["category"] == "utility"
    assert by_name["username_search"]["category"] == "identity"
    assert by_name["username_profile"]["category"] == "identity"
    assert by_name["identity_lookup"]["category"] == "identity"
    assert by_name["email_profile"]["category"] == "identity"
    assert by_name["identity_lookup"]["defaultTimeout"] == 300
    assert by_name["email_accounts"]["category"] == "identity"
    assert by_name["email_accounts"]["defaultTimeout"] == 300
    assert by_name["browser_screenshot"]["returnsImage"] is True
    assert by_name["breach_check"]["requiresAuthorization"] is True
    assert by_name["port_scan"]["mode"] == "active"


def test_index_and_static_assets(client):
    index = client.get("/")
    assert index.status_code == 200
    assert "SIGNAL" in index.text
    assert "/assets/js/core.js" in index.text
    css = client.get("/assets/css/app.css")
    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")
    for name in ("core.js", "runner.js", "cases.js", "palette.js", "boot.js"):
        assert client.get(f"/assets/js/{name}").status_code == 200
    assert client.get("/favicon.svg").status_code == 200
    assert client.get("/healthz").json() == {"ok": True, "tools": 92}


def test_security_headers(client):
    response = client.get("/")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in response.headers["content-security-policy"]


def test_unknown_tool_and_missing_arguments(client):
    assert client.get("/api/tools/not_a_tool").status_code == 404
    response = client.post("/api/tools/dns_lookup/run", json={"arguments": {}})
    assert response.status_code == 422
    assert "domain" in response.json()["detail"]


def test_run_hash_text_job(client):
    response = client.post(
        "/api/tools/hash_text/run",
        json={"arguments": {"text": "signal", "algorithms": "sha256"}, "timeout": 30},
    )
    assert response.status_code == 202
    job = _wait_for_job(client, response.json()["job"]["id"])
    assert job["status"] == "succeeded", job.get("error")
    blocks = job["result"]["blocks"]
    assert blocks and blocks[0]["kind"] == "json"
    data = blocks[0]["data"]
    assert data["ok"] is True
    assert data["hashes"]["sha256"] == "d041924c15885af6d06530a425c6dbffc80520150c4dd264f40b4364b12421a8"


def test_failed_job_records_structured_error(client):
    response = client.post(
        "/api/tools/hash_text/run",
        json={"arguments": {"text": "signal", "algorithms": ["sha256"]}},
    )
    job = _wait_for_job(client, response.json()["job"]["id"])
    assert job["status"] == "failed"
    assert job["error"]["type"] == "ToolError"
    assert "algorithms" in job["error"]["message"]


def test_jobs_history_and_clear(client):
    response = client.post("/api/tools/hash_text/run", json={"arguments": {"text": "x", "algorithms": "md5"}})
    job_id = response.json()["job"]["id"]
    _wait_for_job(client, job_id)
    jobs = client.get("/api/jobs").json()["jobs"]
    assert any(job["id"] == job_id for job in jobs)
    removed = client.delete("/api/jobs").json()["removed"]
    assert removed >= 1
    assert client.get(f"/api/jobs/{job_id}").status_code == 404


def test_cases_are_scoped_to_the_test_database(client):
    data = client.get("/api/cases").json()
    assert data["ok"] is True
    assert data["cases"] == []
    assert client.get("/api/cases/missing/graph").status_code == 404


def test_upload_rejects_unsupported_suffix(client):
    response = client.post(
        "/api/upload?filename=payload.exe",
        content=b"nope",
        headers={"content-type": "application/octet-stream"},
    )
    assert response.status_code == 415


def test_token_gate(monkeypatch, tmp_path):
    monkeypatch.setenv("OSINT_CASES_DB", str(tmp_path / "cases.sqlite3"))
    monkeypatch.setattr(server, "TOKEN", "s3cret")
    with TestClient(server.create_app()) as guarded:
        assert guarded.get("/api/meta").status_code == 401
        assert guarded.get("/api/meta", headers={"x-osint-token": "wrong"}).status_code == 401
        ok = guarded.get("/api/meta", headers={"x-osint-token": "s3cret"})
        assert ok.status_code == 200
        assert ok.json()["toolCount"] == 92
        # Static shell stays public so the gate can be rendered.
        assert guarded.get("/").status_code == 200


def test_screenshot_blocks_are_limited_to_the_shots_directory(monkeypatch, tmp_path):
    from osint_mcp import common

    shots = tmp_path / "shots"
    shots.mkdir()
    image = shots / "capture.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\n")
    monkeypatch.setattr(common, "SHOTS_DIR", str(shots))
    block = server._screenshot_block(str(image))
    assert block is not None
    assert block["kind"] == "image"
    assert block["mime"] == "image/png"
    outside = tmp_path / "secret.png"
    outside.write_bytes(b"\x89PNG\r\n\x1a\n")
    assert server._screenshot_block(str(outside)) is None
    assert server._screenshot_block(str(shots / "notes.txt")) is None
    assert server._screenshot_block("") is None


def test_identity_v1_api(client):
    from unittest.mock import AsyncMock, patch

    accounts = {
        "ok": True,
        "email": "person@example.com",
        "checked": 39,
        "found_count": 1,
        "accounts": [{"source": "spotify", "status": "found"}],
        "blocked": [],
        "errors": [],
    }
    with patch("osint_mcp.email_accounts.email_accounts", AsyncMock(return_value=accounts)):
        response = client.get("/api/v1/identity/accounts", params={"email": "person@example.com"})
    assert response.status_code == 200
    assert response.json()["found_count"] == 1

    profile = {"ok": True, "email": "person@example.com", "accounts": accounts}
    with patch("osint_mcp.identity_tools.email_profile", AsyncMock(return_value=profile)):
        response = client.get("/api/v1/identity/email", params={"email": "person@example.com"})
    assert response.status_code == 200
    assert response.json()["email"] == "person@example.com"

    with patch(
        "osint_mcp.identity_tools.identity_lookup",
        AsyncMock(return_value={"ok": True, "kind": "email"}),
    ):
        response = client.post(
            "/api/v1/identity/batch",
            json={"identifiers": ["a@example.com", "b@example.com"]},
        )
    assert response.status_code == 200
    assert response.json()["count"] == 2


def test_identity_v1_api_validates_input(client):
    response = client.get("/api/v1/identity/accounts", params={"email": "not-an-email"})
    assert response.status_code == 400
    response = client.post("/api/v1/identity/batch", json={"identifiers": ["x"] * 11})
    assert response.status_code == 422
