"""Análisis de atributos de seguridad de cookies (no intrusivo)."""

from __future__ import annotations

from http.cookies import SimpleCookie

from app.core.context import ScanContext
from app.models.schemas import Finding, Severity
from app.scanners.base import BaseScanner

OWASP_COOKIES = (
    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"
)


class CookieScanner(BaseScanner):
    name = "cookies"
    category = "Cookies"
    intrusive = False

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        resp = ctx.base_response
        if resp is None:
            return []

        # httpx normaliza múltiples Set-Cookie; los recuperamos sin perderlos.
        raw_cookies = resp.headers.get_list("set-cookie")
        if not raw_cookies:
            return []

        findings: list[Finding] = []
        for raw in raw_cookies:
            jar = SimpleCookie()
            try:
                jar.load(raw)
            except Exception:  # noqa: BLE001
                continue
            for name, morsel in jar.items():
                findings.extend(self._check_cookie(ctx, name, morsel, raw))
        return findings

    def _check_cookie(self, ctx, name, morsel, raw) -> list[Finding]:
        findings: list[Finding] = []
        lowered = raw.lower()
        looks_session = any(
            tok in name.lower()
            for tok in ("sess", "sid", "auth", "token", "jwt")
        )

        if ctx.is_https and "secure" not in lowered:
            findings.append(
                self.finding(
                    id="cookie-missing-secure",
                    title=f"Cookie '{name}' sin atributo Secure",
                    severity=Severity.MEDIUM if looks_session else Severity.LOW,
                    description=(
                        "La cookie puede transmitirse por conexiones HTTP no "
                        "cifradas, exponiéndola a interceptación."
                    ),
                    recommendation="Añadir el atributo 'Secure' a la cookie.",
                    evidence=raw[:200],
                    cwe="CWE-614",
                    references=[OWASP_COOKIES],
                )
            )

        if "httponly" not in lowered:
            findings.append(
                self.finding(
                    id="cookie-missing-httponly",
                    title=f"Cookie '{name}' sin atributo HttpOnly",
                    severity=Severity.MEDIUM if looks_session else Severity.LOW,
                    description=(
                        "Sin HttpOnly la cookie es accesible desde JavaScript, "
                        "lo que facilita su robo mediante XSS."
                    ),
                    recommendation="Añadir el atributo 'HttpOnly' a la cookie.",
                    evidence=raw[:200],
                    cwe="CWE-1004",
                    references=[OWASP_COOKIES],
                )
            )

        if "samesite" not in lowered:
            findings.append(
                self.finding(
                    id="cookie-missing-samesite",
                    title=f"Cookie '{name}' sin atributo SameSite",
                    severity=Severity.LOW,
                    description=(
                        "Sin SameSite la cookie se envía en peticiones de origen "
                        "cruzado, facilitando ataques CSRF."
                    ),
                    recommendation="Definir 'SameSite=Lax' o 'SameSite=Strict'.",
                    evidence=raw[:200],
                    cwe="CWE-352",
                    references=[OWASP_COOKIES],
                )
            )
        return findings
