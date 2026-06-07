from app.scanners.cookies import CookieScanner


async def test_insecure_session_cookie(make_context):
    ctx = make_context(headers={"Set-Cookie": "sessionid=abc123; Path=/"})
    findings = await CookieScanner().scan(ctx)
    ids = {f.id for f in findings}
    assert "cookie-missing-secure" in ids
    assert "cookie-missing-httponly" in ids
    assert "cookie-missing-samesite" in ids


async def test_hardened_cookie_has_no_findings(make_context):
    ctx = make_context(
        headers={"Set-Cookie": "sessionid=abc; Secure; HttpOnly; SameSite=Strict"}
    )
    findings = await CookieScanner().scan(ctx)
    assert findings == []
