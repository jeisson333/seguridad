"""Punto de entrada de la API FastAPI."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.routes import router
from app.auth.database import init_db
from app.auth.router import router as auth_router
from app.config import settings


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Inicializa la base de datos de usuarios al arrancar.
    init_db()
    yield


app = FastAPI(
    title="Seguridad · Auditoría de aplicaciones web",
    description=(
        "Plataforma de auditoría de seguridad para aplicaciones web. "
        "Las pruebas activas/intrusivas requieren autorización explícita sobre "
        "el sitio objetivo."
    ),
    version=__version__,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router, prefix="/api")
app.include_router(router, prefix="/api")


@app.get("/")
async def root() -> dict[str, str]:
    return {
        "name": "Seguridad API",
        "version": __version__,
        "docs": "/docs",
    }
