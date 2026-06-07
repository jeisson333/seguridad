import httpx
import respx
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_active_scan_without_authorization_is_forbidden():
    resp = client.post(
        "/api/scan",
        json={"url": "https://example.com", "profile": "active", "authorized": False},
    )
    assert resp.status_code == 403


@respx.mock
def test_passive_scan_returns_report():
    respx.get("https://example.com").mock(
        return_value=httpx.Response(
            200,
            headers={"Server": "nginx"},
            text="<html><body>hola</body></html>",
        )
    )
    # Rutas sensibles -> 404
    respx.route(host="example.com").mock(return_value=httpx.Response(404))
    respx.get("https://example.com").mock(
        return_value=httpx.Response(200, headers={"Server": "nginx"}, text="<html>hola</html>")
    )

    resp = client.post(
        "/api/scan",
        json={"url": "https://example.com", "profile": "passive"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["target"].startswith("https://example.com")
    assert "summary" in data
    assert data["profile"] == "passive"
