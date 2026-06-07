"""Detección de exposición de información y archivos sensibles.

Realiza peticiones GET a rutas comunes (no intrusivas: no envía payloads, solo
comprueba la existencia de recursos sensibles habituales) y analiza el HTML en
busca de comentarios o secretos evidentes.
"""

from __future__ import annotations

import re

from app.core.context import ScanContext
from app.models.schemas import Finding, Severity
from app.scanners.base import BaseScanner

# Rutas sensibles comunes: (ruta, descripción, severidad si se encuentra)
SENSITIVE_PATHS: list[tuple[str, str, Severity]] = [
    ("/.git/config", "Repositorio Git expuesto", Severity.HIGH),
    ("/.env", "Archivo de variables de entorno expuesto", Severity.CRITICAL),
    ("/.env.local", "Archivo de entorno local expuesto", Severity.CRITICAL),
    ("/config.php.bak", "Copia de seguridad de configuración expuesta", Severity.HIGH),
    ("/.DS_Store", "Archivo .DS_Store expuesto", Severity.LOW),
    ("/phpinfo.php", "phpinfo() expuesto", Severity.MEDIUM),
    ("/server-status", "Apache server-status expuesto", Severity.MEDIUM),
    ("/.svn/entries", "Repositorio SVN expuesto", Severity.HIGH),
    ("/backup.zip", "Archivo de respaldo expuesto", Severity.MEDIUM),
    ("/.well-known/security.txt", "security.txt presente", Severity.INFO),
]

# Patrones de posibles secretos en el HTML/JS embebido.
SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "Posible AWS Access Key ID"),
    (re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "Posible Google API Key"),
    (re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"), "Clave privada embebida"),
    (re.compile(r"(?i)(api[_-]?key|secret|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
     "Posible credencial embebida"),
]

OWASP_INFO = "https://owasp.org/www-community/Improper_Error_Handling"


class InfoDisclosureScanner(BaseScanner):
    name = "info-disclosure"
    category = "Exposición de información"
    intrusive = False

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(await self._check_sensitive_paths(ctx))
        findings.extend(self._check_html_secrets(ctx))
        return findings

    async def _check_sensitive_paths(self, ctx: ScanContext) -> list[Finding]:
        base = f"{ctx.parsed.scheme}://{ctx.parsed.netloc}"
        findings: list[Finding] = []
        for path, desc, sev in SENSITIVE_PATHS:
            resp = await ctx.get(base + path)
            if resp is None or resp.status_code != 200:
                continue
            body = resp.text[:500]
            # Evitar falsos positivos por páginas 200 que son realmente "soft 404".
            if self._looks_like_soft_404(body):
                continue
            is_info = sev is Severity.INFO
            findings.append(
                self.finding(
                    id=f"exposed{path.replace('/', '-').replace('.', '')}",
                    title=desc,
                    severity=sev,
                    description=(
                        f"La ruta '{path}' responde con 200, exponiendo un recurso "
                        "que normalmente no debería ser accesible públicamente."
                        if not is_info
                        else f"Se detectó '{path}'."
                    ),
                    recommendation=(
                        "Restringir el acceso o eliminar el recurso del servidor "
                        "público."
                        if not is_info
                        else "Recurso informativo; sin acción requerida."
                    ),
                    evidence=f"GET {path} -> 200",
                    location=base + path,
                    cwe="CWE-538" if not is_info else None,
                    references=[OWASP_INFO],
                )
            )
        return findings

    @staticmethod
    def _looks_like_soft_404(body: str) -> bool:
        markers = ("not found", "404", "no encontrad", "page not found")
        low = body.lower()
        return any(m in low for m in markers)

    def _check_html_secrets(self, ctx: ScanContext) -> list[Finding]:
        html = ctx.base_html
        if not html:
            return []
        findings: list[Finding] = []
        seen: set[str] = set()
        for pattern, label in SECRET_PATTERNS:
            match = pattern.search(html)
            if match and label not in seen:
                seen.add(label)
                findings.append(
                    self.finding(
                        id=f"secret-{label.lower().replace(' ', '-')[:30]}",
                        title=f"{label} en el contenido de la página",
                        severity=Severity.HIGH,
                        description=(
                            "Se detectó un patrón compatible con un secreto/clave "
                            "embebido en el HTML o JavaScript servido al cliente."
                        ),
                        recommendation=(
                            "Eliminar secretos del código entregado al cliente y "
                            "rotar la credencial expuesta."
                        ),
                        evidence=self._redact(match.group(0)),
                        cwe="CWE-200",
                        references=[OWASP_INFO],
                    )
                )
        return findings

    @staticmethod
    def _redact(value: str) -> str:
        value = value[:80]
        if len(value) <= 8:
            return "***"
        return value[:4] + "***" + value[-2:]
