"""Modelos de datos (Pydantic) compartidos por la API y los escáneres."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field, HttpUrl, field_validator


class Severity(str, Enum):
    """Nivel de riesgo de un hallazgo, ordenado de menor a mayor."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def weight(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 3,
            Severity.HIGH: 6,
            Severity.CRITICAL: 10,
        }[self]


class ScanProfile(str, Enum):
    """Perfil de escaneo.

    - ``passive``: solo análisis no intrusivo (seguro sobre cualquier sitio).
    - ``active``: incluye pruebas intrusivas; requiere autorización explícita.
    """

    PASSIVE = "passive"
    ACTIVE = "active"


class ScanRequest(BaseModel):
    """Petición de escaneo recibida por la API."""

    url: HttpUrl
    profile: ScanProfile = ScanProfile.PASSIVE

    # Declaración obligatoria de autorización. Las pruebas activas/intrusivas
    # solo se ejecutan si el solicitante confirma que tiene permiso sobre el
    # objetivo. Es la salvaguarda ética/legal principal de la plataforma.
    authorized: bool = Field(
        default=False,
        description=(
            "Confirmo que soy propietario del sitio objetivo o tengo "
            "autorización explícita para auditarlo."
        ),
    )

    @field_validator("url")
    @classmethod
    def _only_http(cls, v: HttpUrl) -> HttpUrl:
        if v.scheme not in ("http", "https"):
            raise ValueError("Solo se admiten URLs http(s).")
        return v


class Finding(BaseModel):
    """Un hallazgo individual de la auditoría."""

    id: str = Field(..., description="Identificador estable del tipo de hallazgo.")
    title: str
    category: str
    severity: Severity
    description: str
    recommendation: str
    evidence: str | None = None
    location: str | None = Field(
        default=None, description="URL o componente afectado."
    )
    cwe: str | None = Field(default=None, description="Ej. 'CWE-79'.")
    references: list[str] = Field(default_factory=list)
    scanner: str = Field(..., description="Módulo que generó el hallazgo.")


class ScanSummary(BaseModel):
    """Resumen agregado de un informe."""

    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    # Puntuación de postura de seguridad (100 = sin hallazgos relevantes).
    score: int = 100
    grade: str = "A"


class ScanReport(BaseModel):
    """Informe completo de una auditoría."""

    target: str
    profile: ScanProfile
    authorized: bool
    started_at: datetime
    finished_at: datetime
    duration_seconds: float
    summary: ScanSummary
    findings: list[Finding]
    scanners_run: list[str]
    notes: list[str] = Field(default_factory=list)
