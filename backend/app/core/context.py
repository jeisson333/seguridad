"""Contexto compartido durante un escaneo.

Encapsula el cliente HTTP, el limitador de tasa, el presupuesto de peticiones
activas y la respuesta base del objetivo, de modo que cada escáner reutilice
los mismos recursos de forma controlada.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup

from app.config import settings
from app.core.ratelimit import RateLimiter


@dataclass
class ScanContext:
    target: str
    client: httpx.AsyncClient
    rate_limiter: RateLimiter
    active_enabled: bool
    base_response: httpx.Response | None = None
    base_html: str | None = None
    notes: list[str] = field(default_factory=list)

    # Presupuesto de peticiones activas restantes (salvaguarda anti-fuzzing).
    _active_budget: int = settings.max_active_requests
    # Parseo HTML cacheado, compartido por los escáneres de contenido.
    _soup: BeautifulSoup | None = None
    _soup_parsed: bool = False

    @property
    def soup(self) -> BeautifulSoup | None:
        """Devuelve el HTML base parseado (cacheado) o ``None``."""
        if not self._soup_parsed:
            self._soup_parsed = True
            if self.base_html:
                self._soup = BeautifulSoup(self.base_html, "html.parser")
        return self._soup

    @property
    def parsed(self):
        return urlparse(self.target)

    @property
    def host(self) -> str:
        return self.parsed.hostname or ""

    @property
    def is_https(self) -> bool:
        return self.parsed.scheme == "https"

    async def request(
        self, method: str, url: str, *, active: bool = False, **kwargs
    ) -> httpx.Response | None:
        """Realiza una petición HTTP respetando rate-limit y presupuesto.

        Si ``active`` es ``True`` la petición consume presupuesto intrusivo y se
        omite (devuelve ``None``) cuando este se agota.
        """

        if active:
            if self._active_budget <= 0:
                return None
            self._active_budget -= 1

        await self.rate_limiter.acquire()
        try:
            return await self.client.request(method, url, **kwargs)
        except httpx.HTTPError:
            return None

    async def get(self, url: str, *, active: bool = False, **kwargs):
        return await self.request("GET", url, active=active, **kwargs)
