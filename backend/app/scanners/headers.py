"""Análisis de cabeceras de seguridad HTTP (no intrusivo)."""

from __future__ import annotations

from app.core.context import ScanContext
from app.models.schemas import Finding, Severity
from app.scanners.base import BaseScanner

OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"


class SecurityHeadersScanner(BaseScanner):
    name = "security-headers"
    category = "Cabeceras de seguridad"
    intrusive = False

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        resp = ctx.base_response
        if resp is None:
            return []

        headers = {k.lower(): v for k, v in resp.headers.items()}
        findings: list[Finding] = []

        findings.extend(self._check_hsts(ctx, headers))
        findings.extend(self._check_csp(headers))
        findings.extend(self._check_simple_missing(headers))
        findings.extend(self._check_information_leak(headers))
        return findings

    # --- HSTS ----------------------------------------------------------------
    def _check_hsts(self, ctx: ScanContext, headers: dict[str, str]) -> list[Finding]:
        if not ctx.is_https:
            return []
        hsts = headers.get("strict-transport-security")
        if not hsts:
            return [
                self.finding(
                    id="missing-hsts",
                    title="Falta la cabecera Strict-Transport-Security (HSTS)",
                    severity=Severity.MEDIUM,
                    description=(
                        "El sitio se sirve por HTTPS pero no envía la cabecera "
                        "HSTS, lo que permite ataques de downgrade y de "
                        "intermediario (SSL stripping)."
                    ),
                    recommendation=(
                        "Añadir 'Strict-Transport-Security: max-age=31536000; "
                        "includeSubDomains; preload'."
                    ),
                    cwe="CWE-319",
                    references=[OWASP_HEADERS],
                )
            ]
        findings: list[Finding] = []
        max_age = self._parse_max_age(hsts)
        if max_age is not None and max_age < 15552000:  # < 6 meses
            findings.append(
                self.finding(
                    id="weak-hsts",
                    title="HSTS con max-age demasiado bajo",
                    severity=Severity.LOW,
                    description=(
                        f"El valor max-age de HSTS es {max_age}s, inferior a los "
                        "6 meses recomendados."
                    ),
                    recommendation="Usar 'max-age=31536000' (1 año) o superior.",
                    evidence=f"Strict-Transport-Security: {hsts}",
                    references=[OWASP_HEADERS],
                )
            )
        return findings

    @staticmethod
    def _parse_max_age(value: str) -> int | None:
        for part in value.split(";"):
            part = part.strip().lower()
            if part.startswith("max-age"):
                try:
                    return int(part.split("=", 1)[1])
                except (IndexError, ValueError):
                    return None
        return None

    # --- CSP -----------------------------------------------------------------
    def _check_csp(self, headers: dict[str, str]) -> list[Finding]:
        csp = headers.get("content-security-policy")
        if not csp:
            return [
                self.finding(
                    id="missing-csp",
                    title="Falta la cabecera Content-Security-Policy",
                    severity=Severity.MEDIUM,
                    description=(
                        "Sin CSP el navegador no restringe el origen de scripts "
                        "y recursos, ampliando la superficie de ataques XSS e "
                        "inyección de contenido."
                    ),
                    recommendation=(
                        "Definir una CSP restrictiva, p. ej. \"default-src "
                        "'self'; object-src 'none'; frame-ancestors 'none'\"."
                    ),
                    cwe="CWE-1021",
                    references=[OWASP_HEADERS],
                )
            ]
        findings: list[Finding] = []
        lowered = csp.lower()
        if "unsafe-inline" in lowered or "unsafe-eval" in lowered:
            findings.append(
                self.finding(
                    id="weak-csp",
                    title="Content-Security-Policy permisiva",
                    severity=Severity.LOW,
                    description=(
                        "La CSP incluye 'unsafe-inline' o 'unsafe-eval', lo que "
                        "debilita su protección frente a XSS."
                    ),
                    recommendation=(
                        "Eliminar 'unsafe-inline'/'unsafe-eval' y usar nonces o "
                        "hashes para los scripts en línea."
                    ),
                    evidence=f"Content-Security-Policy: {csp[:300]}",
                    references=[OWASP_HEADERS],
                )
            )
        return findings

    # --- Cabeceras simples faltantes ----------------------------------------
    def _check_simple_missing(self, headers: dict[str, str]) -> list[Finding]:
        checks = [
            (
                "x-content-type-options",
                "missing-x-content-type-options",
                "Falta X-Content-Type-Options",
                Severity.LOW,
                "Permite ataques de MIME-sniffing.",
                "Añadir 'X-Content-Type-Options: nosniff'.",
                "CWE-693",
            ),
            (
                "x-frame-options",
                "missing-x-frame-options",
                "Falta protección contra clickjacking",
                Severity.LOW,
                "Sin X-Frame-Options ni 'frame-ancestors' el sitio puede ser "
                "embebido en iframes maliciosos (clickjacking).",
                "Añadir 'X-Frame-Options: DENY' o 'frame-ancestors' en la CSP.",
                "CWE-1021",
            ),
            (
                "referrer-policy",
                "missing-referrer-policy",
                "Falta Referrer-Policy",
                Severity.INFO,
                "Sin Referrer-Policy puede filtrarse información sensible en la "
                "URL hacia terceros.",
                "Añadir 'Referrer-Policy: strict-origin-when-cross-origin'.",
                "CWE-200",
            ),
            (
                "permissions-policy",
                "missing-permissions-policy",
                "Falta Permissions-Policy",
                Severity.INFO,
                "Sin Permissions-Policy no se restringe el acceso a APIs del "
                "navegador (cámara, geolocalización, etc.).",
                "Definir una 'Permissions-Policy' acorde a las necesidades.",
                "CWE-272",
            ),
        ]
        findings: list[Finding] = []
        has_csp_frame = "frame-ancestors" in headers.get(
            "content-security-policy", ""
        ).lower()
        for header, fid, title, sev, desc, rec, cwe in checks:
            if header == "x-frame-options" and has_csp_frame:
                continue
            if header not in headers:
                findings.append(
                    self.finding(
                        id=fid,
                        title=title,
                        severity=sev,
                        description=desc,
                        recommendation=rec,
                        cwe=cwe,
                        references=[OWASP_HEADERS],
                    )
                )
        return findings

    # --- Fuga de información en cabeceras ------------------------------------
    def _check_information_leak(self, headers: dict[str, str]) -> list[Finding]:
        findings: list[Finding] = []
        leaky = {
            "server": "Server",
            "x-powered-by": "X-Powered-By",
            "x-aspnet-version": "X-AspNet-Version",
            "x-aspnetmvc-version": "X-AspNetMvc-Version",
        }
        for key, label in leaky.items():
            if key in headers and headers[key].strip():
                findings.append(
                    self.finding(
                        id=f"info-leak-{key}",
                        title=f"La cabecera {label} revela tecnología/versión",
                        severity=Severity.INFO,
                        description=(
                            "Exponer el software y su versión facilita a un "
                            "atacante buscar exploits conocidos."
                        ),
                        recommendation=f"Eliminar u ofuscar la cabecera {label}.",
                        evidence=f"{label}: {headers[key]}",
                        cwe="CWE-200",
                        references=[OWASP_HEADERS],
                    )
                )
        return findings
