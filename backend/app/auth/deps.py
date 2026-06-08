"""Dependencias de autenticación para los endpoints protegidos."""

from __future__ import annotations

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.auth.database import get_db
from app.auth.models import User
from app.auth.security import decode_token
from app.auth.service import get_user_by_username
from app.config import settings

# auto_error=False permite que los endpoints decidan el comportamiento cuando
# la autenticación es opcional (settings.auth_required = False).
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)

_credentials_exc = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Credenciales inválidas o ausentes.",
    headers={"WWW-Authenticate": "Bearer"},
)


def get_current_user(
    token: str | None = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User | None:
    """Resuelve el usuario autenticado.

    - Si ``auth_required`` es False y no hay token, devuelve ``None`` (acceso
      anónimo permitido).
    - Si hay token, debe ser válido y corresponder a un usuario activo.
    """
    if token is None:
        if settings.auth_required:
            raise _credentials_exc
        return None

    username = decode_token(token)
    if username is None:
        raise _credentials_exc
    user = get_user_by_username(db, username)
    if user is None or not user.is_active:
        raise _credentials_exc
    return user


def require_user(user: User | None = Depends(get_current_user)) -> User:
    """Variante estricta: siempre exige un usuario autenticado."""
    if user is None:
        raise _credentials_exc
    return user
