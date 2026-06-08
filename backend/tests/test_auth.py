import httpx
import respx
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app

client = TestClient(app)


def _register_and_login(username="alice", password="supersecret1"):
    client.post(
        "/api/auth/register",
        json={"username": username, "password": password},
    )
    resp = client.post(
        "/api/auth/login",
        data={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_register_login_and_me():
    token = _register_and_login("bob", "password123")
    resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    assert resp.json()["username"] == "bob"


def test_duplicate_registration_conflicts():
    client.post("/api/auth/register", json={"username": "dup", "password": "password123"})
    resp = client.post(
        "/api/auth/register", json={"username": "dup", "password": "password123"}
    )
    assert resp.status_code == 409


def test_login_with_wrong_password_fails():
    client.post("/api/auth/register", json={"username": "carol", "password": "password123"})
    resp = client.post(
        "/api/auth/login", data={"username": "carol", "password": "wrong"}
    )
    assert resp.status_code == 401


def test_short_password_rejected():
    resp = client.post(
        "/api/auth/register", json={"username": "shorty", "password": "123"}
    )
    assert resp.status_code == 422


@respx.mock
def test_scan_requires_auth_when_enabled():
    settings.auth_required = True
    try:
        # Sin token -> 401.
        resp = client.post("/api/scan", json={"url": "https://example.com"})
        assert resp.status_code == 401

        # Con token válido -> 200.
        token = _register_and_login("dave", "password123")
        respx.get("https://example.com").mock(
            return_value=httpx.Response(200, text="<html>ok</html>")
        )
        respx.route(host="example.com").mock(return_value=httpx.Response(404))
        resp = client.post(
            "/api/scan",
            json={"url": "https://example.com"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
    finally:
        settings.auth_required = False
