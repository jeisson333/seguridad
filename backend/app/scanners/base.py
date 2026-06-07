"""Interfaz base para todos los escáneres."""

from __future__ import annotations

from abc import ABC, abstractmethod

from app.core.context import ScanContext
from app.models.schemas import Finding


class BaseScanner(ABC):
    #: Nombre legible y estable del escáner.
    name: str = "base"
    #: Categoría usada para agrupar hallazgos en el informe.
    category: str = "General"
    #: Si es ``True`` el escáner envía payloads activos al objetivo y solo se
    #: ejecuta cuando el escaneo está autorizado.
    intrusive: bool = False

    @abstractmethod
    async def scan(self, ctx: ScanContext) -> list[Finding]:
        """Ejecuta el análisis y devuelve los hallazgos encontrados."""
        raise NotImplementedError

    def finding(self, **kwargs) -> Finding:
        """Atajo para crear un :class:`Finding` con el nombre del escáner."""
        kwargs.setdefault("scanner", self.name)
        kwargs.setdefault("category", self.category)
        return Finding(**kwargs)
