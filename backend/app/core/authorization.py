"""Control de autorización para pruebas intrusivas.

La plataforma puede ejecutar pruebas activas (intrusivas) que envían payloads
al objetivo. Para evitar el uso indebido, estas pruebas solo se permiten cuando
el solicitante declara explícitamente que está autorizado a auditar el sitio.
"""

from __future__ import annotations

from app.models.schemas import ScanProfile, ScanRequest


class AuthorizationError(Exception):
    """Se intentó un escaneo activo sin autorización explícita."""


def assert_active_scan_allowed(request: ScanRequest) -> None:
    """Valida que un escaneo activo cuente con autorización.

    Lanza :class:`AuthorizationError` si el perfil es ``active`` pero el
    solicitante no marcó ``authorized``.
    """

    if request.profile is ScanProfile.ACTIVE and not request.authorized:
        raise AuthorizationError(
            "Las pruebas activas/intrusivas requieren confirmar la autorización "
            "explícita sobre el sitio objetivo (campo 'authorized')."
        )


def active_scan_enabled(request: ScanRequest) -> bool:
    """Indica si deben ejecutarse los escáneres intrusivos."""

    return request.profile is ScanProfile.ACTIVE and request.authorized
