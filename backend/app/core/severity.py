"""Cálculo del resumen y la puntuación de postura de seguridad."""

from __future__ import annotations

from app.models.schemas import Finding, ScanSummary, Severity


def _grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def build_summary(findings: list[Finding]) -> ScanSummary:
    """Agrega los hallazgos y calcula una puntuación de 0 a 100.

    La puntuación parte de 100 y resta puntos según el peso de cada hallazgo.
    Los hallazgos informativos no penalizan.
    """

    counts = {sev: 0 for sev in Severity}
    penalty = 0
    for f in findings:
        counts[f.severity] += 1
        penalty += f.severity.weight

    score = max(0, 100 - penalty)
    return ScanSummary(
        total=len(findings),
        critical=counts[Severity.CRITICAL],
        high=counts[Severity.HIGH],
        medium=counts[Severity.MEDIUM],
        low=counts[Severity.LOW],
        info=counts[Severity.INFO],
        score=score,
        grade=_grade_for_score(score),
    )


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Ordena los hallazgos por severidad descendente y luego por categoría."""

    return sorted(
        findings,
        key=lambda f: (-f.severity.weight, f.category, f.title),
    )
