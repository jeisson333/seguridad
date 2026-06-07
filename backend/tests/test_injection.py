import httpx
import respx

from app.core.context import ScanContext
from app.core.ratelimit import RateLimiter
from app.models.schemas import Severity
from app.scanners.injection import XSS_PAYLOAD, InjectionScanner


def _ctx(client, target):
    return ScanContext(
        target=target,
        client=client,
        rate_limiter=RateLimiter(0),
        active_enabled=True,
    )


@respx.mock
async def test_reflected_xss_detected():
    target = "https://victima.test/page?q=hello"
    # El servidor refleja el valor del parámetro sin sanitizar.
    respx.get(url__regex=r"https://victima\.test/page.*").mock(
        side_effect=lambda req: httpx.Response(
            200, text=f"<html>resultado: {req.url.params.get('q')}</html>"
        )
    )
    async with httpx.AsyncClient() as client:
        findings = await InjectionScanner().scan(_ctx(client, target))
    xss = [f for f in findings if f.id == "reflected-xss"]
    assert xss and xss[0].severity is Severity.HIGH
    assert XSS_PAYLOAD  # marcador definido


@respx.mock
async def test_sqli_error_detected():
    target = "https://victima.test/item?id=1"
    respx.get(url__regex=r"https://victima\.test/item.*").mock(
        return_value=httpx.Response(
            500, text="You have an error in your SQL syntax near ''' at line 1"
        )
    )
    async with httpx.AsyncClient() as client:
        findings = await InjectionScanner().scan(_ctx(client, target))
    assert any(f.id == "error-based-sqli" for f in findings)


@respx.mock
async def test_no_params_skips_with_note():
    target = "https://victima.test/static"
    async with httpx.AsyncClient() as client:
        ctx = _ctx(client, target)
        findings = await InjectionScanner().scan(ctx)
    assert findings == []
    assert any("no tiene parámetros" in n for n in ctx.notes)
