"""Generación de un informe HTML autocontenido a partir de un ScanReport."""

from __future__ import annotations

from jinja2 import Environment, select_autoescape

from app.models.schemas import ScanReport, Severity

_SEVERITY_COLORS = {
    Severity.CRITICAL: "#7c1f1f",
    Severity.HIGH: "#c0392b",
    Severity.MEDIUM: "#e67e22",
    Severity.LOW: "#f1c40f",
    Severity.INFO: "#3498db",
}

_TEMPLATE = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Informe de auditoría · {{ report.target }}</title>
<style>
  body { font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 0;
         background: #0f1419; color: #e6e6e6; }
  .wrap { max-width: 960px; margin: 0 auto; padding: 32px 20px; }
  h1 { font-size: 22px; } h2 { font-size: 18px; margin-top: 32px; }
  .muted { color: #8a94a6; font-size: 13px; }
  .score { display: inline-block; font-size: 40px; font-weight: 700; }
  .grade { font-size: 16px; padding: 4px 12px; border-radius: 6px;
           background: #1f2933; margin-left: 8px; }
  .summary { display: flex; gap: 10px; flex-wrap: wrap; margin: 16px 0; }
  .chip { padding: 6px 12px; border-radius: 6px; font-size: 13px; color: #fff; }
  .finding { background: #1a212b; border-left: 4px solid #555; border-radius: 6px;
             padding: 16px; margin: 12px 0; }
  .finding h3 { margin: 0 0 6px; font-size: 15px; }
  .badge { font-size: 11px; text-transform: uppercase; padding: 2px 8px;
           border-radius: 4px; color: #fff; margin-right: 8px; }
  .meta { font-size: 12px; color: #8a94a6; margin: 6px 0; }
  pre { background: #0b0f14; padding: 10px; border-radius: 4px; overflow-x: auto;
        font-size: 12px; white-space: pre-wrap; word-break: break-all; }
  a { color: #5aa9e6; }
  .rec { color: #9ad29a; font-size: 13px; }
</style>
</head>
<body><div class="wrap">
  <h1>Informe de auditoría de seguridad</h1>
  <p class="muted">Objetivo: <strong>{{ report.target }}</strong><br>
     Perfil: {{ report.profile.value }} ·
     Generado: {{ report.finished_at.strftime('%Y-%m-%d %H:%M UTC') }} ·
     Duración: {{ report.duration_seconds }}s</p>

  <div>
    <span class="score" style="color:{{ score_color }}">{{ report.summary.score }}</span>
    <span class="muted">/100</span>
    <span class="grade">Grado {{ report.summary.grade }}</span>
  </div>

  <div class="summary">
    <span class="chip" style="background:{{ colors['critical'] }}">Críticos: {{ report.summary.critical }}</span>
    <span class="chip" style="background:{{ colors['high'] }}">Altos: {{ report.summary.high }}</span>
    <span class="chip" style="background:{{ colors['medium'] }}">Medios: {{ report.summary.medium }}</span>
    <span class="chip" style="background:{{ colors['low'] }}">Bajos: {{ report.summary.low }}</span>
    <span class="chip" style="background:{{ colors['info'] }}">Info: {{ report.summary.info }}</span>
  </div>

  {% if report.notes %}
  <div class="meta">
    <strong>Notas:</strong>
    <ul>{% for n in report.notes %}<li>{{ n }}</li>{% endfor %}</ul>
  </div>
  {% endif %}

  <h2>Hallazgos ({{ report.findings|length }})</h2>
  {% if not report.findings %}
    <p class="muted">No se encontraron hallazgos. </p>
  {% endif %}
  {% for f in report.findings %}
    <div class="finding" style="border-left-color:{{ colors[f.severity.value] }}">
      <h3>
        <span class="badge" style="background:{{ colors[f.severity.value] }}">{{ f.severity.value }}</span>
        {{ f.title }}
      </h3>
      <div class="meta">{{ f.category }}{% if f.cwe %} · {{ f.cwe }}{% endif %}
        {% if f.location %} · {{ f.location }}{% endif %}</div>
      <p>{{ f.description }}</p>
      {% if f.evidence %}<pre>{{ f.evidence }}</pre>{% endif %}
      <p class="rec">✔ Recomendación: {{ f.recommendation }}</p>
      {% if f.references %}
      <div class="meta">Referencias:
        {% for r in f.references %}<a href="{{ r }}">{{ r }}</a>{% if not loop.last %}, {% endif %}{% endfor %}
      </div>
      {% endif %}
    </div>
  {% endfor %}

  <p class="muted" style="margin-top:40px">
    Generado por SeguridadScanner · Usar únicamente sobre sistemas propios o con
    autorización explícita.</p>
</div></body></html>"""


def render_html_report(report: ScanReport) -> str:
    env = Environment(autoescape=select_autoescape(["html", "xml"]))
    template = env.from_string(_TEMPLATE)
    colors = {sev.value: color for sev, color in _SEVERITY_COLORS.items()}
    score = report.summary.score
    score_color = "#2ecc71" if score >= 75 else "#e67e22" if score >= 50 else "#c0392b"
    return template.render(report=report, colors=colors, score_color=score_color)
