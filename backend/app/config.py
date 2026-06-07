"""Configuración central de la plataforma.

Los valores por defecto están pensados para ser *seguros*: tiempos de espera
cortos, concurrencia limitada y rate-limiting para evitar generar carga
excesiva (o un DoS accidental) sobre el objetivo auditado.
"""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SEGURIDAD_", env_file=".env")

    # Identificación del escáner en las peticiones HTTP.
    user_agent: str = (
        "SeguridadScanner/0.1 (+https://github.com/jeisson333/seguridad) "
        "auditoria-autorizada"
    )

    # Tiempos de espera (segundos).
    request_timeout: float = 10.0
    tls_timeout: float = 8.0

    # Límite global de peticiones por segundo contra un mismo objetivo.
    # Mantiene el escaneo dentro de un comportamiento responsable.
    max_requests_per_second: float = 5.0

    # Número máximo de peticiones concurrentes.
    max_concurrency: int = 5

    # Número máximo de peticiones activas (intrusivas) por escaneo, como
    # salvaguarda contra fuzzing descontrolado.
    max_active_requests: int = 200

    # Seguir redirecciones al obtener la respuesta base.
    follow_redirects: bool = True

    # Verificar certificados TLS al hacer las peticiones HTTP. El módulo TLS
    # realiza su propio análisis del certificado por separado.
    verify_tls: bool = True

    # CORS para el frontend de desarrollo.
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]


settings = Settings()
