"""Endpoints de la API de auditoría."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse

from app.auth.deps import get_current_user
from app.auth.models import User
from app.core.authorization import AuthorizationError
from app.core.orchestrator import run_scan
from app.models.schemas import ScanReport, ScanRequest
from app.reporting import render_html_report

router = APIRouter()


@router.post(
    "/scan",
    response_model=ScanReport,
    summary="Ejecuta una auditoría y devuelve el informe en JSON.",
)
async def scan(
    request: ScanRequest,
    _user: User | None = Depends(get_current_user),
) -> ScanReport:
    try:
        return await run_scan(request)
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post(
    "/scan/report.html",
    response_class=HTMLResponse,
    summary="Ejecuta una auditoría y devuelve el informe en HTML.",
)
async def scan_html(
    request: ScanRequest,
    _user: User | None = Depends(get_current_user),
) -> HTMLResponse:
    try:
        report = await run_scan(request)
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return HTMLResponse(content=render_html_report(report))


@router.get("/health", summary="Comprobación de estado del servicio.")
async def health() -> dict[str, str]:
    return {"status": "ok"}
