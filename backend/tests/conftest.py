import os
import tempfile

# Configura una BD temporal y secretos ANTES de importar la aplicación, para que
# el motor de SQLAlchemy y los settings los tomen al construirse.
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["SEGURIDAD_DATABASE_URL"] = f"sqlite:///{_tmp_db.name}"
os.environ["SEGURIDAD_JWT_SECRET"] = "test-secret"

import httpx  # noqa: E402
import pytest  # noqa: E402

from app.auth.database import init_db  # noqa: E402
from app.config import settings  # noqa: E402
from app.core.context import ScanContext  # noqa: E402
from app.core.ratelimit import RateLimiter  # noqa: E402

# Crea las tablas una vez para toda la sesión de tests.
init_db()


@pytest.fixture(autouse=True)
def _fast_timeouts():
    """Acelera los tests y deja la auth desactivada por defecto."""
    settings.tls_timeout = 0.3
    settings.request_timeout = 1.0
    settings.max_requests_per_second = 0  # sin rate-limit en tests
    settings.auth_required = False  # los tests de auth lo activan explícitamente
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
