from app.models.schemas import Severity
from app.scanners.content import MixedContentScanner, SubresourceIntegrityScanner


async def test_active_mixed_content_detected(make_context):
    body = '<html><head><script src="http://cdn.evil/x.js"></script></head></html>'
    ctx = make_context(target="https://example.com", body=body)
    findings = await MixedContentScanner().scan(ctx)
    active = [f for f in findings if f.id == "mixed-content-active"]
    assert active and active[0].severity is Severity.HIGH


async def test_passive_mixed_content_detected(make_context):
    body = '<html><body><img src="http://cdn.example/a.png"></body></html>'
    ctx = make_context(target="https://example.com", body=body)
    findings = await MixedContentScanner().scan(ctx)
    assert any(f.id == "mixed-content-passive" for f in findings)


async def test_no_mixed_content_on_http_site(make_context):
    body = '<script src="http://cdn.evil/x.js"></script>'
    ctx = make_context(target="http://example.com", body=body)
    findings = await MixedContentScanner().scan(ctx)
    assert findings == []


async def test_missing_sri_on_cross_origin_script(make_context):
    body = '<script src="https://cdn.thirdparty.com/lib.js"></script>'
    ctx = make_context(target="https://example.com", body=body)
    findings = await SubresourceIntegrityScanner().scan(ctx)
    assert any(f.id == "missing-sri" for f in findings)


async def test_sri_present_or_same_origin_ok(make_context):
    body = (
        '<script src="https://cdn.thirdparty.com/lib.js" integrity="sha384-abc" '
        'crossorigin="anonymous"></script>'
        '<script src="https://example.com/local.js"></script>'
    )
    ctx = make_context(target="https://example.com", body=body)
    findings = await SubresourceIntegrityScanner().scan(ctx)
    assert findings == []
