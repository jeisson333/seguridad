from app.models.schemas import Severity
from app.scanners.tech import TechDetectionScanner, parse_version, version_lt


def test_version_helpers():
    assert parse_version("jquery-3.4.1.min.js") == (3, 4, 1)
    assert parse_version("sin version") is None
    assert version_lt((3, 4, 1), (3, 5, 0)) is True
    assert version_lt((3, 5, 0), (3, 5, 0)) is False


async def test_detects_vulnerable_jquery(make_context):
    body = (
        '<html><head>'
        '<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>'
        '</head><body>hola</body></html>'
    )
    ctx = make_context(body=body)
    findings = await TechDetectionScanner().scan(ctx)
    vuln = [f for f in findings if f.id.startswith("vuln-jquery")]
    assert vuln
    assert vuln[0].severity is Severity.MEDIUM
    assert any("CVE-2020-11022" in r for r in vuln[0].references)


async def test_tech_inventory_from_headers(make_context):
    ctx = make_context(headers={"X-Powered-By": "PHP/8.1.2"}, body="<html></html>")
    findings = await TechDetectionScanner().scan(ctx)
    assert any(f.id == "tech-inventory" for f in findings)


async def test_modern_jquery_has_no_cve(make_context):
    body = '<script src="/static/jquery-3.7.1.min.js"></script>'
    ctx = make_context(body=body)
    findings = await TechDetectionScanner().scan(ctx)
    assert not any(f.id.startswith("vuln-jquery") for f in findings)
