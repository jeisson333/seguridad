"""Detección de tecnologías y vulnerabilidades conocidas (CVEs).

Identifica el software/librerías del objetivo a partir de cabeceras, cookies,
meta-generadores y rutas de scripts, y contrasta las versiones detectadas
contra una base de conocimiento de versiones afectadas por CVEs conocidos.

Es un escáner pasivo (solo analiza la respuesta base ya obtenida).
"""

from __future__ import annotations

import re

from app.core.context import ScanContext
from app.models.schemas import Finding, Severity
from app.scanners.base import BaseScanner


def parse_version(text: str) -> tuple[int, ...] | None:
    """Extrae una versión numérica (ej. '3.4.1') como tupla comparable."""
    match = re.search(r"(\d+(?:\.\d+){1,3})", text)
    if not match:
        return None
    return tuple(int(p) for p in match.group(1).split("."))


def version_lt(version: tuple[int, ...], bound: tuple[int, ...]) -> bool:
    """Comparación de versiones rellenando con ceros la más corta."""
    length = max(len(version), len(bound))
    v = version + (0,) * (length - len(version))
    b = bound + (0,) * (length - len(bound))
    return v < b


# Base de conocimiento de versiones vulnerables conocidas.
# Cada entrada: librería, versión corregida, severidad, CVEs, descripción.
VULN_DB: dict[str, list[dict]] = {
    "jquery": [
        {
            "fixed_in": (3, 5, 0),
            "severity": Severity.MEDIUM,
            "cves": ["CVE-2020-11022", "CVE-2020-11023"],
            "summary": "XSS al pasar HTML de fuentes no confiables a métodos de manipulación del DOM de jQuery.",
        },
        {
            "fixed_in": (3, 4, 0),
            "severity": Severity.MEDIUM,
            "cves": ["CVE-2019-11358"],
            "summary": "Contaminación de prototipos (prototype pollution) en jQuery.extend.",
        },
    ],
    "bootstrap": [
        {
            "fixed_in": (3, 4, 1),
            "severity": Severity.MEDIUM,
            "cves": ["CVE-2019-8331"],
            "summary": "XSS en componentes de Bootstrap (tooltip/popover) vía atributos data.",
        },
    ],
    "lodash": [
        {
            "fixed_in": (4, 17, 12),
            "severity": Severity.HIGH,
            "cves": ["CVE-2019-10744"],
            "summary": "Contaminación de prototipos en lodash (defaultsDeep).",
        },
    ],
    "angular": [  # AngularJS 1.x
        {
            "fixed_in": (1, 8, 0),
            "severity": Severity.MEDIUM,
            "cves": ["CVE-2020-7676"],
            "summary": "AngularJS 1.x: sanitización insuficiente que puede derivar en XSS.",
        },
    ],
    "vue": [
        {
            "fixed_in": (2, 6, 11),
            "severity": Severity.LOW,
            "cves": ["CVE-2019-XXXX"],
            "summary": "Versiones antiguas de Vue 2 con correcciones de seguridad pendientes.",
        },
    ],
}

# Firmas para detectar la tecnología y, si es posible, su versión.
_LIB_PATTERNS = [
    ("jquery", re.compile(r"jquery[-.]?(\d+\.\d+\.\d+)?", re.I)),
    ("bootstrap", re.compile(r"bootstrap[-.]?(\d+\.\d+\.\d+)?", re.I)),
    ("lodash", re.compile(r"lodash[-.]?(\d+\.\d+\.\d+)?", re.I)),
    ("angular", re.compile(r"angular[-.]?(\d+\.\d+\.\d+)?", re.I)),
    ("vue", re.compile(r"vue[@-]?(\d+\.\d+\.\d+)?", re.I)),
    ("react", re.compile(r"react[-.@]?(\d+\.\d+\.\d+)?", re.I)),
]

_COOKIE_TECH = {
    "phpsessid": "PHP",
    "jsessionid": "Java (JSP/Servlet)",
    "asp.net_sessionid": "ASP.NET",
    "laravel_session": "Laravel (PHP)",
    "csrftoken": "Django (Python)",
    "_rails_session": "Ruby on Rails",
}

NVD_BASE = "https://nvd.nist.gov/vuln/detail/"


class TechDetectionScanner(BaseScanner):
    name = "tech-cve"
    category = "Tecnologías / CVEs"
    intrusive = False

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        resp = ctx.base_response
        if resp is None:
            return []

        headers = {k.lower(): v for k, v in resp.headers.items()}
        detected: dict[str, str | None] = {}

        self._detect_from_headers(headers, detected)
        self._detect_from_cookies(resp, detected)
        self._detect_from_html(ctx, detected)

        findings: list[Finding] = []
        # Hallazgo informativo con el inventario de tecnologías.
        if detected:
            inventory = ", ".join(
                f"{tech}{f' {ver}' if ver else ''}" for tech, ver in detected.items()
            )
            findings.append(
                self.finding(
                    id="tech-inventory",
                    title="Tecnologías detectadas en el objetivo",
                    severity=Severity.INFO,
                    description=(
                        "Inventario de tecnologías/librerías identificadas. Conocer "
                        "el stack ayuda a evaluar la superficie de ataque."
                    ),
                    recommendation=(
                        "Mantener todas las dependencias actualizadas y reducir la "
                        "información de versión expuesta públicamente."
                    ),
                    evidence=inventory,
                )
            )

        # Contraste con la base de CVEs conocidos.
        findings.extend(self._match_known_cves(detected))
        return findings

    # --- Detección -----------------------------------------------------------
    def _detect_from_headers(self, headers: dict[str, str], detected: dict) -> None:
        for key in ("server", "x-powered-by", "x-generator", "via"):
            if key in headers and headers[key].strip():
                value = headers[key]
                ver = parse_version(value)
                detected.setdefault(
                    value.split("/")[0].split(" ")[0].strip() or key,
                    ".".join(map(str, ver)) if ver else None,
                )

    def _detect_from_cookies(self, resp, detected: dict) -> None:
        for raw in resp.headers.get_list("set-cookie"):
            name = raw.split("=", 1)[0].strip().lower()
            for cookie_name, tech in _COOKIE_TECH.items():
                if name == cookie_name:
                    detected.setdefault(tech, None)

    def _detect_from_html(self, ctx: ScanContext, detected: dict) -> None:
        soup = ctx.soup
        if soup is None:
            return

        generator = soup.find("meta", attrs={"name": "generator"})
        if generator and generator.get("content"):
            content = generator["content"]
            ver = parse_version(content)
            detected.setdefault(
                content.split(" ")[0], ".".join(map(str, ver)) if ver else None
            )

        # WordPress por rutas típicas.
        if ctx.base_html and ("/wp-content/" in ctx.base_html or "/wp-includes/" in ctx.base_html):
            detected.setdefault("WordPress", None)

        # Librerías JS a partir del atributo src.
        srcs = [s.get("src", "") for s in soup.find_all("script") if s.get("src")]
        links = [l.get("href", "") for l in soup.find_all("link") if l.get("href")]
        for url in srcs + links:
            for lib, pattern in _LIB_PATTERNS:
                # Una misma URL puede contener la firma varias veces (p. ej.
                # 'code.jquery.com/jquery-3.4.1'); preferimos la que trae versión.
                version: str | None = None
                found = False
                for m in pattern.finditer(url):
                    found = True
                    if m.group(1):
                        version = m.group(1)
                        break
                if found and (lib not in detected or (version and not detected.get(lib))):
                    detected[lib] = version

    # --- Correlación con CVEs -------------------------------------------------
    def _match_known_cves(self, detected: dict) -> list[Finding]:
        findings: list[Finding] = []
        for tech, version_str in detected.items():
            key = tech.lower()
            if key not in VULN_DB or not version_str:
                continue
            version = parse_version(version_str)
            if version is None:
                continue
            for entry in VULN_DB[key]:
                if version_lt(version, entry["fixed_in"]):
                    cves = [c for c in entry["cves"] if "XXXX" not in c]
                    fixed = ".".join(map(str, entry["fixed_in"]))
                    findings.append(
                        self.finding(
                            id=f"vuln-{key}-{version_str}",
                            title=(
                                f"{tech} {version_str} tiene vulnerabilidades conocidas"
                            ),
                            severity=entry["severity"],
                            description=(
                                f"{entry['summary']} La versión detectada "
                                f"({version_str}) es anterior a la corregida "
                                f"({fixed})."
                            ),
                            recommendation=(
                                f"Actualizar {tech} a la versión {fixed} o superior."
                            ),
                            evidence=(
                                f"{tech} {version_str}"
                                + (f" · {', '.join(cves)}" if cves else "")
                            ),
                            cwe="CWE-1035",
                            references=[NVD_BASE + c for c in cves]
                            or ["https://owasp.org/www-project-dependency-check/"],
                        )
                    )
                    break  # solo el CVE más relevante por librería
        return findings
