"""Análisis de la configuración TLS/SSL (no intrusivo).

Usa la librería estándar (``ssl``/``socket``) para inspeccionar el certificado
y la versión de protocolo negociada, sin enviar payloads al objetivo.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
import warnings
from datetime import datetime, timezone

from app.config import settings
from app.core.context import ScanContext
from app.models.schemas import Finding, Severity
from app.scanners.base import BaseScanner

MOZILLA_TLS = "https://wiki.mozilla.org/Security/Server_Side_TLS"


class TlsScanner(BaseScanner):
    name = "tls"
    category = "TLS/SSL"
    intrusive = False

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        if not ctx.is_https:
            return [
                self.finding(
                    id="no-https",
                    title="El sitio no usa HTTPS",
                    severity=Severity.HIGH,
                    description=(
                        "El objetivo se sirve por HTTP sin cifrado. El tráfico, "
                        "incluidas credenciales y cookies, viaja en texto claro."
                    ),
                    recommendation=(
                        "Habilitar HTTPS con un certificado válido y redirigir "
                        "todo el tráfico HTTP a HTTPS."
                    ),
                    cwe="CWE-319",
                    location=ctx.target,
                    references=[MOZILLA_TLS],
                )
            ]

        port = ctx.parsed.port or 443
        try:
            info = await asyncio.to_thread(self._inspect, ctx.host, port)
        except Exception as exc:  # noqa: BLE001 - reportamos cualquier fallo TLS
            return [
                self.finding(
                    id="tls-handshake-failed",
                    title="No se pudo completar el handshake TLS",
                    severity=Severity.MEDIUM,
                    description=(
                        "Fallo al negociar TLS con el servidor. Puede indicar "
                        "una configuración rota o un certificado inválido."
                    ),
                    recommendation="Revisar la configuración TLS del servidor.",
                    evidence=str(exc),
                    location=f"{ctx.host}:{port}",
                    references=[MOZILLA_TLS],
                )
            ]

        findings: list[Finding] = []
        findings.extend(self._check_protocol(info))
        findings.extend(self._check_expiry(info))
        findings.extend(self._check_legacy_support(ctx.host, port))
        return findings

    # --- Inspección del canal seguro -----------------------------------------
    def _inspect(self, host: str, port: int) -> dict:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=settings.tls_timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                return {
                    "version": ssock.version(),
                    "cipher": ssock.cipher(),
                    "cert": ssock.getpeercert(),
                }

    def _check_protocol(self, info: dict) -> list[Finding]:
        version = info.get("version") or ""
        weak = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}
        if version in weak:
            return [
                self.finding(
                    id="weak-tls-version",
                    title=f"Versión de TLS obsoleta negociada ({version})",
                    severity=Severity.HIGH,
                    description=(
                        f"El servidor negoció {version}, un protocolo obsoleto y "
                        "vulnerable."
                    ),
                    recommendation="Deshabilitar TLS < 1.2 y habilitar TLS 1.2/1.3.",
                    evidence=f"Protocolo: {version}",
                    cwe="CWE-326",
                    references=[MOZILLA_TLS],
                )
            ]
        return []

    def _check_expiry(self, info: dict) -> list[Finding]:
        cert = info.get("cert") or {}
        not_after = cert.get("notAfter")
        if not not_after:
            return []
        try:
            expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            return []
        days = (expires - datetime.now(timezone.utc)).days
        if days < 0:
            return [
                self.finding(
                    id="cert-expired",
                    title="Certificado TLS expirado",
                    severity=Severity.CRITICAL,
                    description="El certificado del servidor ha caducado.",
                    recommendation="Renovar el certificado de inmediato.",
                    evidence=f"notAfter: {not_after}",
                    cwe="CWE-298",
                    references=[MOZILLA_TLS],
                )
            ]
        if days < 21:
            return [
                self.finding(
                    id="cert-expiring-soon",
                    title="El certificado TLS expira pronto",
                    severity=Severity.MEDIUM,
                    description=f"El certificado caduca en {days} días.",
                    recommendation="Renovar el certificado y automatizar la rotación.",
                    evidence=f"notAfter: {not_after}",
                    references=[MOZILLA_TLS],
                )
            ]
        return []

    def _check_legacy_support(self, host: str, port: int) -> list[Finding]:
        """Comprueba si el servidor aún acepta TLS 1.0/1.1."""
        for proto_name, ssl_proto in (
            ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
            ("TLSv1", ssl.TLSVersion.TLSv1),
        ):
            try:
                accepted = self._supports_version(host, port, ssl_proto)
            except Exception:  # noqa: BLE001
                continue
            if accepted:
                return [
                    self.finding(
                        id="legacy-tls-supported",
                        title=f"El servidor todavía admite {proto_name}",
                        severity=Severity.MEDIUM,
                        description=(
                            f"Se pudo establecer una conexión usando {proto_name}, "
                            "un protocolo obsoleto que debería estar deshabilitado."
                        ),
                        recommendation="Deshabilitar TLS 1.0 y 1.1 en el servidor.",
                        cwe="CWE-326",
                        references=[MOZILLA_TLS],
                    )
                ]
        return []

    def _supports_version(self, host: str, port: int, proto: "ssl.TLSVersion") -> bool:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                # Fijar versiones TLS antiguas emite DeprecationWarning; aquí es
                # intencional, ya que comprobamos precisamente su disponibilidad.
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = proto
                ctx.maximum_version = proto
        except ValueError:
            return False
        try:
            with socket.create_connection((host, port), timeout=settings.tls_timeout) as s:
                with ctx.wrap_socket(s, server_hostname=host):
                    return True
        except (ssl.SSLError, OSError):
            return False
