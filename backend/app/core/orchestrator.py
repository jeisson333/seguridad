"""Orquestador del escaneo: coordina la ejecución de los escáneres."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import httpx

from app.config import settings
from app.core.authorization import active_scan_enabled, assert_active_scan_allowed
from app.core.context import ScanContext
from app.core.ratelimit import RateLimiter
from app.core.severity import build_summary, sort_findings
from app.models.schemas import Finding, ScanReport, ScanRequest
from app.scanners import ALL_SCANNERS


async def run_scan(request: ScanRequest) -> ScanReport:
    """Ejecuta una auditoría completa y devuelve el informe."""

    assert_active_scan_allowed(request)

    target = str(request.url)
    started = datetime.now(timezone.utc)
    active = active_scan_enabled(request)

    rate_limiter = RateLimiter(settings.max_requests_per_second)
    limits = httpx.Limits(max_connections=settings.max_concurrency)
    timeout = httpx.Timeout(settings.request_timeout)

    findings: list[Finding] = []
    scanners_run: list[str] = []

    async with httpx.AsyncClient(
        headers={"User-Agent": settings.user_agent},
        follow_redirects=settings.follow_redirects,
        verify=settings.verify_tls,
        timeout=timeout,
        limits=limits,
    ) as client:
        ctx = ScanContext(
            target=target,
            client=client,
            rate_limiter=rate_limiter,
            active_enabled=active,
        )

        # Petición base reutilizada por varios escáneres pasivos.
        ctx.base_response = await ctx.get(target)
        if ctx.base_response is not None:
            ctx.base_html = ctx.base_response.text
        else:
            ctx.notes.append(
                "No se pudo obtener la respuesta base del objetivo; algunos "
                "análisis pasivos se omitieron."
            )

        scanners = [
            cls() for cls in ALL_SCANNERS if active or not cls.intrusive
        ]
        results = await asyncio.gather(
            *(_safe_scan(s, ctx) for s in scanners), return_exceptions=False
        )
        for scanner, scanner_findings in zip(scanners, results):
            scanners_run.append(scanner.name)
            findings.extend(scanner_findings)

        notes = list(ctx.notes)

    if not active:
        notes.append(
            "Escaneo en modo pasivo: las pruebas intrusivas (XSS/SQLi) no se "
            "ejecutaron. Use el perfil 'active' con autorización para incluirlas."
        )

    findings = sort_findings(findings)
    finished = datetime.now(timezone.utc)
    return ScanReport(
        target=target,
        profile=request.profile,
        authorized=request.authorized,
        started_at=started,
        finished_at=finished,
        duration_seconds=round((finished - started).total_seconds(), 2),
        summary=build_summary(findings),
        findings=findings,
        scanners_run=scanners_run,
        notes=notes,
    )


async def _safe_scan(scanner, ctx: ScanContext) -> list[Finding]:
    """Ejecuta un escáner aislando sus errores para no abortar la auditoría."""
    try:
        return await scanner.scan(ctx)
    except Exception as exc:  # noqa: BLE001
        ctx.notes.append(f"El escáner '{scanner.name}' falló: {exc}")
        return []
