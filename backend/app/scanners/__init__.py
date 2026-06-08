"""Registro de escáneres disponibles.

Cada escáner declara si es intrusivo. El orquestador filtra los intrusivos
cuando el escaneo no está autorizado.
"""

from __future__ import annotations

from app.scanners.base import BaseScanner
from app.scanners.content import MixedContentScanner, SubresourceIntegrityScanner
from app.scanners.cookies import CookieScanner
from app.scanners.cors import CorsScanner
from app.scanners.headers import SecurityHeadersScanner
from app.scanners.info_disclosure import InfoDisclosureScanner
from app.scanners.injection import InjectionScanner
from app.scanners.tech import TechDetectionScanner
from app.scanners.tls import TlsScanner

# Orden de registro = orden de ejecución preferente.
ALL_SCANNERS: list[type[BaseScanner]] = [
    SecurityHeadersScanner,
    TlsScanner,
    CookieScanner,
    CorsScanner,
    InfoDisclosureScanner,
    TechDetectionScanner,
    MixedContentScanner,
    SubresourceIntegrityScanner,
    InjectionScanner,
]

__all__ = ["ALL_SCANNERS", "BaseScanner"]
