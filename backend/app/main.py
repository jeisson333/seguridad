"""Punto de entrada de la API FastAPI."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.routes import router
from app.config import settings

app = FastAPI(
    title="Seguridad · Auditoría de aplicaciones web",
    description=(
        "Plataforma de auditoría de seguridad para aplicaciones web. "
        "Las pruebas activas/intrusivas requieren autorización explícita sobre "
        "el sitio objetivo."
    ),
    version=__version__,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix="/api")


@app.get("/")
async def root() -> dict[str, str]:
    return {
        "name": "Seguridad API",
        "version": __version__,
        "docs": "/docs",
    }
