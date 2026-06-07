"""Pruebas activas de inyección: XSS reflejado y SQLi basado en errores.

ESTE ESCÁNER ES INTRUSIVO. Envía payloads al objetivo y solo se ejecuta cuando
el escaneo ha sido autorizado explícitamente. Para mantener un comportamiento
responsable:

* Solo se prueban los parámetros de consulta ya presentes en la URL objetivo.
* Se usa un conjunto reducido de payloads no destructivos.
* Cada petición consume el presupuesto activo del contexto (anti-fuzzing).
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from app.core.context import ScanContext
from app.models.schemas import Finding, Severity
from app.scanners.base import BaseScanner

# Marcador único e inofensivo para detectar reflexión sin ejecutar scripts.
XSS_MARKER = "seg7x1q"
XSS_PAYLOAD = f"<{XSS_MARKER}>\"'"

# Payloads de SQLi: solo provocan errores de sintaxis, no modifican datos.
SQLI_PAYLOADS = ["'", '"', "')"]

# Firmas de errores SQL típicos en la respuesta.
SQL_ERROR_SIGNATURES = [
    re.compile(r"you have an error in your sql syntax", re.I),
    re.compile(r"warning:\s+mysqli?", re.I),
    re.compile(r"unclosed quotation mark after the character string", re.I),
    re.compile(r"pg_query\(\)|pg_exec\(\)", re.I),
    re.compile(r"sqlite3?\.OperationalError", re.I),
    re.compile(r"ORA-\d{5}", re.I),
    re.compile(r"quoted string not properly terminated", re.I),
    re.compile(r"SQLSTATE\[", re.I),
]

OWASP_XSS = "https://owasp.org/www-community/attacks/xss/"
OWASP_SQLI = "https://owasp.org/www-community/attacks/SQL_Injection"


class InjectionScanner(BaseScanner):
    name = "injection"
    category = "Inyección"
    intrusive = True

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        parsed = urlparse(ctx.target)
        params = parse_qs(parsed.query, keep_blank_values=True)
        if not params:
            ctx.notes.append(
                "Inyección: la URL no tiene parámetros de consulta; no se "
                "realizaron pruebas de XSS/SQLi. Proporcione una URL con "
                "parámetros (p. ej. ?id=1) para probarlos."
            )
            return []

        findings: list[Finding] = []
        for param in params:
            xss = await self._test_xss(ctx, parsed, params, param)
            if xss:
                findings.append(xss)
            sqli = await self._test_sqli(ctx, parsed, params, param)
            if sqli:
                findings.append(sqli)
        return findings

    def _build_url(self, parsed, params: dict, param: str, value: str) -> str:
        mutated = {k: v[:] for k, v in params.items()}
        mutated[param] = [value]
        query = urlencode(mutated, doseq=True)
        return urlunparse(parsed._replace(query=query))

    async def _test_xss(self, ctx, parsed, params, param) -> Finding | None:
        url = self._build_url(parsed, params, param, XSS_PAYLOAD)
        resp = await ctx.get(url, active=True)
        if resp is None or not resp.text:
            return None
        # Reflexión sin sanitizar: el payload aparece tal cual en la respuesta.
        if XSS_PAYLOAD in resp.text or f"<{XSS_MARKER}>" in resp.text:
            return self.finding(
                id="reflected-xss",
                title=f"Posible XSS reflejado en el parámetro '{param}'",
                severity=Severity.HIGH,
                description=(
                    "El valor del parámetro se refleja en la respuesta sin "
                    "codificación de salida, lo que podría permitir la ejecución "
                    "de scripts arbitrarios en el navegador de la víctima."
                ),
                recommendation=(
                    "Codificar la salida según el contexto (HTML, atributo, JS) y "
                    "aplicar una Content-Security-Policy restrictiva."
                ),
                evidence=f"Parámetro '{param}' reflejó el marcador {XSS_PAYLOAD!r}.",
                location=url,
                cwe="CWE-79",
                references=[OWASP_XSS],
            )
        return None

    async def _test_sqli(self, ctx, parsed, params, param) -> Finding | None:
        for payload in SQLI_PAYLOADS:
            url = self._build_url(parsed, params, param, payload)
            resp = await ctx.get(url, active=True)
            if resp is None or not resp.text:
                continue
            for sig in SQL_ERROR_SIGNATURES:
                if sig.search(resp.text):
                    return self.finding(
                        id="error-based-sqli",
                        title=f"Posible inyección SQL en el parámetro '{param}'",
                        severity=Severity.CRITICAL,
                        description=(
                            "Al inyectar un carácter de comilla el servidor "
                            "devolvió un mensaje de error de base de datos, lo "
                            "que sugiere que la entrada se concatena directamente "
                            "en una consulta SQL."
                        ),
                        recommendation=(
                            "Usar consultas parametrizadas/preparadas y validar la "
                            "entrada. Nunca concatenar entrada del usuario en SQL."
                        ),
                        evidence=(
                            f"Payload {payload!r} en '{param}' provocó un error SQL "
                            f"({sig.pattern})."
                        ),
                        location=url,
                        cwe="CWE-89",
                        references=[OWASP_SQLI],
                    )
        return None
