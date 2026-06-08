"""Análisis del contenido HTML: mixed-content y Subresource Integrity (SRI).

Ambos son escáneres pasivos que inspeccionan el HTML base servido al cliente.
"""

from __future__ import annotations

from urllib.parse import urlparse

from app.core.context import ScanContext
from app.models.schemas import Finding, Severity
from app.scanners.base import BaseScanner

MIXED_CONTENT_REF = (
    "https://developer.mozilla.org/es/docs/Web/Security/Mixed_content"
)
SRI_REF = "https://developer.mozilla.org/es/docs/Web/Security/Subresource_Integrity"

# Recursos que ejecutan código o afectan al DOM => mixed content "activo" (grave).
_ACTIVE_TAGS = {
    "script": "src",
    "iframe": "src",
    "object": "data",
}
# Recursos pasivos (imágenes, audio, vídeo) => menor severidad.
_PASSIVE_TAGS = {
    "img": "src",
    "audio": "src",
    "video": "src",
    "source": "src",
}


def _is_http(url: str) -> bool:
    return url.strip().lower().startswith("http://")


class MixedContentScanner(BaseScanner):
    name = "mixed-content"
    category = "Mixed content"
    intrusive = False

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        # Solo aplica a sitios servidos por HTTPS.
        if not ctx.is_https:
            return []
        soup = ctx.soup
        if soup is None:
            return []

        active_urls: list[str] = []
        passive_urls: list[str] = []

        for tag, attr in _ACTIVE_TAGS.items():
            for el in soup.find_all(tag):
                url = el.get(attr, "")
                if _is_http(url):
                    active_urls.append(url)

        # <link rel="stylesheet"> también es activo.
        for el in soup.find_all("link"):
            rel = " ".join(el.get("rel", [])).lower()
            if "stylesheet" in rel and _is_http(el.get("href", "")):
                active_urls.append(el.get("href", ""))

        for tag, attr in _PASSIVE_TAGS.items():
            for el in soup.find_all(tag):
                url = el.get(attr, "")
                if _is_http(url):
                    passive_urls.append(url)

        findings: list[Finding] = []
        if active_urls:
            findings.append(
                self.finding(
                    id="mixed-content-active",
                    title="Mixed content activo (recursos HTTP en página HTTPS)",
                    severity=Severity.HIGH,
                    description=(
                        "La página HTTPS carga scripts, hojas de estilo o iframes "
                        "por HTTP. Estos recursos pueden ser manipulados por un "
                        "atacante en red y comprometer toda la página. Los "
                        "navegadores modernos suelen bloquearlos."
                    ),
                    recommendation=(
                        "Servir todos los recursos por HTTPS y considerar la "
                        "directiva CSP 'upgrade-insecure-requests'."
                    ),
                    evidence="; ".join(active_urls[:5]),
                    cwe="CWE-319",
                    references=[MIXED_CONTENT_REF],
                )
            )
        if passive_urls:
            findings.append(
                self.finding(
                    id="mixed-content-passive",
                    title="Mixed content pasivo (imágenes/medios por HTTP)",
                    severity=Severity.LOW,
                    description=(
                        "La página HTTPS carga imágenes u otros medios por HTTP, "
                        "lo que rompe la garantía de integridad y muestra avisos "
                        "de 'no seguro'."
                    ),
                    recommendation="Servir también los recursos multimedia por HTTPS.",
                    evidence="; ".join(passive_urls[:5]),
                    cwe="CWE-319",
                    references=[MIXED_CONTENT_REF],
                )
            )
        return findings


class SubresourceIntegrityScanner(BaseScanner):
    name = "sri"
    category = "Subresource Integrity"
    intrusive = False

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        soup = ctx.soup
        if soup is None:
            return []

        host = ctx.host
        missing: list[str] = []

        # Scripts externos de origen cruzado sin integrity.
        for el in soup.find_all("script"):
            src = el.get("src", "")
            if src and self._is_cross_origin(src, host) and not el.get("integrity"):
                missing.append(src)

        # Hojas de estilo externas de origen cruzado sin integrity.
        for el in soup.find_all("link"):
            rel = " ".join(el.get("rel", [])).lower()
            href = el.get("href", "")
            if "stylesheet" in rel and href and self._is_cross_origin(href, host) and not el.get(
                "integrity"
            ):
                missing.append(href)

        if not missing:
            return []

        return [
            self.finding(
                id="missing-sri",
                title="Recursos externos sin Subresource Integrity (SRI)",
                severity=Severity.MEDIUM,
                description=(
                    "Se cargan scripts u hojas de estilo desde orígenes externos "
                    "(p. ej. CDNs) sin atributo 'integrity'. Si el origen externo "
                    "se ve comprometido, podría inyectar código malicioso sin que "
                    "el navegador lo detecte."
                ),
                recommendation=(
                    "Añadir el atributo 'integrity' (hash SRI) y 'crossorigin' a "
                    "los recursos servidos desde terceros."
                ),
                evidence="; ".join(missing[:5]),
                cwe="CWE-353",
                references=[SRI_REF],
            )
        ]

    @staticmethod
    def _is_cross_origin(url: str, host: str) -> bool:
        # Solo consideramos URLs absolutas http(s) de un host distinto.
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        return parsed.hostname != host
