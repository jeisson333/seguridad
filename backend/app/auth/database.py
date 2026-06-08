"""Configuración de la base de datos (SQLAlchemy) para usuarios."""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import settings

# check_same_thread=False es necesario para usar SQLite con FastAPI.
_connect_args = (
    {"check_same_thread": False}
    if settings.database_url.startswith("sqlite")
    else {}
)
engine = create_engine(settings.database_url, connect_args=_connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


def init_db() -> None:
    """Crea las tablas si no existen."""
    from app.auth import models  # noqa: F401 - registra los modelos

    Base.metadata.create_all(bind=engine)


def get_db() -> Iterator[Session]:
    """Dependencia FastAPI que entrega una sesión de BD por petición."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
