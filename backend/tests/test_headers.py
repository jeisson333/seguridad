from app.models.schemas import Severity
from app.scanners.headers import SecurityHeadersScanner


async def test_missing_headers_are_reported(make_context):
    ctx = make_context(headers={})
    findings = await SecurityHeadersScanner().scan(ctx)
    ids = {f.id for f in findings}
    assert "missing-hsts" in ids
    assert "missing-csp" in ids
    assert "missing-x-content-type-options" in ids


async def test_good_headers_have_no_findings(make_context):
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=()",
    }
    ctx = make_context(headers=headers)
    findings = await SecurityHeadersScanner().scan(ctx)
    assert findings == []


async def test_server_header_leak(make_context):
    ctx = make_context(headers={"Server": "Apache/2.4.1 (Ubuntu)"})
    findings = await SecurityHeadersScanner().scan(ctx)
    leak = [f for f in findings if f.id == "info-leak-server"]
    assert leak and leak[0].severity is Severity.INFO


async def test_weak_csp_flagged(make_context):
    ctx = make_context(
        headers={
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }
    )
    findings = await SecurityHeadersScanner().scan(ctx)
    assert any(f.id == "weak-csp" for f in findings)


async def test_http_site_skips_hsts(make_context):
    ctx = make_context(target="http://example.com", headers={})
    findings = await SecurityHeadersScanner().scan(ctx)
    assert not any(f.id == "missing-hsts" for f in findings)
