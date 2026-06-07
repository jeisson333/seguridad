import httpx
import pytest

from app.config import settings
from app.core.context import ScanContext
from app.core.ratelimit import RateLimiter


@pytest.fixture(autouse=True)
def _fast_timeouts():
    """Acelera los tests evitando esperas largas de red (p. ej. TLS)."""
    settings.tls_timeout = 0.3
    settings.request_timeout = 1.0
    settings.max_requests_per_second = 0  # sin rate-limit en tests
    yield


@pytest.fixture
def make_context():
    """Crea un ScanContext con una respuesta base falsa para tests pasivos."""

    def _make(target="https://example.com", *, status=200, headers=None, body=""):
        request = httpx.Request("GET", target)
        response = httpx.Response(
            status, headers=headers or {}, content=body.encode(), request=request
        )
        ctx = ScanContext(
            target=target,
            client=httpx.AsyncClient(),
            rate_limiter=RateLimiter(0),
            active_enabled=False,
            base_response=response,
            base_html=body,
        )
        return ctx

    return _make
