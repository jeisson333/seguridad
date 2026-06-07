"""Análisis de configuración CORS (no intrusivo).

Envía una petición con un encabezado ``Origin`` arbitrario para observar cómo
responde el servidor. Es una sola petición GET, sin payloads ofensivos, por lo
que se considera no intrusiva.
"""

from __future__ import annotations

from app.core.context import ScanContext
from app.models.schemas import Finding, Severity
from app.scanners.base import BaseScanner

OWASP_CORS = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Cross-Origin_Resource_Sharing_Cheat_Sheet.html"
)
PROBE_ORIGIN = "https://seguridad-cors-probe.example"


class CorsScanner(BaseScanner):
    name = "cors"
    category = "CORS"
    intrusive = False

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        resp = await ctx.get(ctx.target, headers={"Origin": PROBE_ORIGIN})
        if resp is None:
            return []

        headers = {k.lower(): v for k, v in resp.headers.items()}
        acao = headers.get("access-control-allow-origin")
        acac = headers.get("access-control-allow-credentials", "").lower() == "true"
        if acao is None:
            return []

        findings: list[Finding] = []
        if acao == "*" and acac:
            findings.append(
                self.finding(
                    id="cors-wildcard-with-credentials",
                    title="CORS permite cualquier origen con credenciales",
                    severity=Severity.HIGH,
                    description=(
                        "El servidor combina 'Access-Control-Allow-Origin: *' con "
                        "'Allow-Credentials: true', una configuración inválida y "
                        "peligrosa que puede exponer datos autenticados."
                    ),
                    recommendation=(
                        "No usar comodín con credenciales; reflejar solo orígenes "
                        "de una lista blanca explícita."
                    ),
                    evidence=f"ACAO: {acao}; ACAC: {acac}",
                    cwe="CWE-942",
                    references=[OWASP_CORS],
                )
            )
        elif acao == PROBE_ORIGIN and acac:
            findings.append(
                self.finding(
                    id="cors-reflects-origin-with-credentials",
                    title="CORS refleja orígenes arbitrarios con credenciales",
                    severity=Severity.HIGH,
                    description=(
                        "El servidor reflejó un origen arbitrario en "
                        "'Access-Control-Allow-Origin' junto a 'Allow-Credentials: "
                        "true'. Cualquier sitio puede leer respuestas autenticadas."
                    ),
                    recommendation=(
                        "Validar el Origin contra una lista blanca antes de "
                        "reflejarlo y revisar el uso de credenciales."
                    ),
                    evidence=f"Origin enviado: {PROBE_ORIGIN}; ACAO: {acao}",
                    cwe="CWE-942",
                    references=[OWASP_CORS],
                )
            )
        elif acao == "*":
            findings.append(
                self.finding(
                    id="cors-wildcard",
                    title="CORS abierto a cualquier origen",
                    severity=Severity.LOW,
                    description=(
                        "'Access-Control-Allow-Origin: *' permite que cualquier "
                        "sitio realice peticiones. Aceptable solo para recursos "
                        "públicos sin datos sensibles."
                    ),
                    recommendation=(
                        "Restringir a orígenes concretos si la respuesta contiene "
                        "información sensible."
                    ),
                    evidence=f"ACAO: {acao}",
                    cwe="CWE-942",
                    references=[OWASP_CORS],
                )
            )
        return findings
