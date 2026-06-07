"""Interfaz de línea de comandos para ejecutar auditorías sin el frontend.

Ejemplo:
    python -m app.cli https://ejemplo.com
    python -m app.cli https://ejemplo.com/p?id=1 --profile active --authorized
    python -m app.cli https://ejemplo.com --html informe.html
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from app.core.authorization import AuthorizationError
from app.core.orchestrator import run_scan
from app.models.schemas import ScanProfile, ScanReport, ScanRequest
from app.reporting import render_html_report

_COLORS = {
    "critical": "\033[97;41m",
    "high": "\033[91m",
    "medium": "\033[93m",
    "low": "\033[33m",
    "info": "\033[94m",
}
_RESET = "\033[0m"


def _print_report(report: ScanReport) -> None:
    s = report.summary
    print(f"\nObjetivo: {report.target}")
    print(f"Perfil: {report.profile.value} · Duración: {report.duration_seconds}s")
    print(f"Puntuación: {s.score}/100 (Grado {s.grade})")
    print(
        f"Críticos: {s.critical} | Altos: {s.high} | Medios: {s.medium} | "
        f"Bajos: {s.low} | Info: {s.info}\n"
    )
    for f in report.findings:
        color = _COLORS.get(f.severity.value, "")
        print(f"{color}[{f.severity.value.upper()}]{_RESET} {f.title}")
        print(f"    {f.description}")
        if f.evidence:
            print(f"    Evidencia: {f.evidence}")
        print(f"    ✔ {f.recommendation}\n")
    for note in report.notes:
        print(f"  · {note}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Auditoría de seguridad web.")
    parser.add_argument("url", help="URL del sitio a auditar (http/https).")
    parser.add_argument(
        "--profile",
        choices=[p.value for p in ScanProfile],
        default=ScanProfile.PASSIVE.value,
        help="Perfil de escaneo (passive por defecto).",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirma autorización para pruebas activas/intrusivas.",
    )
    parser.add_argument("--html", metavar="ARCHIVO", help="Guarda el informe HTML.")
    args = parser.parse_args(argv)

    request = ScanRequest(
        url=args.url, profile=ScanProfile(args.profile), authorized=args.authorized
    )
    try:
        report = asyncio.run(run_scan(request))
    except AuthorizationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    _print_report(report)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html_report(report))
        print(f"Informe HTML guardado en {args.html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
