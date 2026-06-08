# 🛡️ Seguridad — Plataforma de auditoría de seguridad web

Plataforma para auditar la seguridad de aplicaciones web. El usuario introduce
la URL de un sitio y la herramienta realiza un análisis automático en busca de
vulnerabilidades, configuraciones inseguras y riesgos de seguridad, generando
un informe detallado con el nivel de riesgo de cada hallazgo y recomendaciones
de corrección.

Está especialmente pensada para ayudar a desarrolladores y empresas a detectar
problemas de seguridad de forma temprana, sobre todo en aplicaciones creadas o
aceleradas con herramientas de inteligencia artificial.

> ⚠️ **Uso responsable.** Esta herramienta solo debe utilizarse sobre sistemas
> propios o sobre los que se tenga **autorización explícita**. Las pruebas
> activas/intrusivas (XSS, SQLi) **requieren confirmar la autorización** y solo
> se ejecutan en ese caso. Escanear sistemas de terceros sin permiso puede ser
> ilegal.

## Arquitectura

```
seguridad/
├── backend/            API FastAPI + motor de escaneo (Python)
│   ├── app/
│   │   ├── api/         Endpoints REST
│   │   ├── core/        Orquestador, autorización, scoring, rate-limit
│   │   ├── scanners/    Módulos de análisis (uno por categoría)
│   │   ├── reporting/   Generación del informe HTML
│   │   ├── models/      Esquemas Pydantic
│   │   └── cli.py       Interfaz de línea de comandos
│   └── tests/          Suite de pruebas (pytest)
└── frontend/           SPA en React (Vite)
```

## Análisis incluidos

| Módulo | Categoría | Intrusivo | Detecta |
|--------|-----------|-----------|---------|
| `headers` | Cabeceras de seguridad | No | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, fugas de versión, etc. |
| `tls` | TLS/SSL | No | Ausencia de HTTPS, protocolos obsoletos, certificados caducados/por caducar |
| `cookies` | Cookies | No | Falta de `Secure`, `HttpOnly`, `SameSite` |
| `cors` | CORS | No | Comodín con credenciales, reflexión de orígenes arbitrarios |
| `info-disclosure` | Exposición de información | No | Archivos sensibles (`.git`, `.env`, backups…), secretos embebidos |
| `tech-cve` | Tecnologías / CVEs | No | Inventario de tecnologías y librerías con versiones vulnerables conocidas (CVEs) |
| `mixed-content` | Mixed content | No | Recursos HTTP cargados en páginas HTTPS (activos y pasivos) |
| `sri` | Subresource Integrity | No | Scripts/estilos de terceros sin atributo `integrity` |
| `injection` | Inyección | **Sí** | XSS reflejado y SQLi basado en errores (parámetros de la URL) |

La puntuación de postura de seguridad va de 0 a 100 (grados A–F), penalizando
según la severidad de los hallazgos.

### Detección de CVEs

El módulo `tech-cve` identifica librerías (jQuery, Bootstrap, lodash,
AngularJS…) y su versión, y las contrasta con una base de conocimiento de
versiones afectadas por CVEs conocidos, enlazando a la ficha del NVD. Es
ampliable añadiendo entradas a `VULN_DB` en `backend/app/scanners/tech.py`.

## Autenticación de usuarios

La plataforma incluye autenticación basada en **JWT** con contraseñas hasheadas
con **bcrypt** y persistencia en **SQLite** (vía SQLAlchemy). Por defecto, los
endpoints de escaneo exigen un usuario autenticado (`SEGURIDAD_AUTH_REQUIRED`).

| Método | Ruta | Descripción |
|--------|------|-------------|
| `POST` | `/api/auth/register` | Crea un usuario (`username`, `password`, `email?`) |
| `POST` | `/api/auth/login` | Login (OAuth2 password flow) → devuelve `access_token` |
| `GET`  | `/api/auth/me` | Devuelve el usuario autenticado |

El frontend gestiona registro/login y envía el token en la cabecera
`Authorization: Bearer <token>` en cada escaneo.

> 🔐 **Producción:** define `SEGURIDAD_JWT_SECRET` con un valor aleatorio y
> secreto. El valor por defecto es solo para desarrollo.

## Puesta en marcha

### Backend (API)

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload      # http://localhost:8000  (docs en /docs)
```

### Frontend

```bash
cd frontend
npm install
npm run dev                        # http://localhost:5173
```

El frontend hace proxy de `/api` hacia el backend en el puerto 8000.

### Uso por línea de comandos

```bash
cd backend && source .venv/bin/activate

# Escaneo pasivo (seguro sobre cualquier sitio)
python -m app.cli https://ejemplo.com

# Escaneo activo (requiere autorización) y exportar informe HTML
python -m app.cli "https://ejemplo.com/p?id=1" --profile active --authorized --html informe.html
```

## API

| Método | Ruta | Descripción |
|--------|------|-------------|
| `POST` | `/api/scan` | Ejecuta una auditoría y devuelve el informe en JSON (requiere auth) |
| `POST` | `/api/scan/report.html` | Igual, pero devuelve el informe en HTML (requiere auth) |
| `GET`  | `/api/health` | Comprobación de estado |
| `POST` | `/api/auth/register` · `/api/auth/login` · `GET /api/auth/me` | Autenticación |

Cuerpo de la petición:

```json
{
  "url": "https://ejemplo.com/pagina?id=1",
  "profile": "passive",   // o "active"
  "authorized": false       // obligatorio true para perfil "active"
}
```

## Pruebas

```bash
cd backend && source .venv/bin/activate
pytest -q
```

## Extender la plataforma

Para añadir un nuevo análisis, crea una clase que herede de `BaseScanner` en
`backend/app/scanners/`, implementa `scan(ctx)` devolviendo una lista de
`Finding`, marca `intrusive = True` si envía payloads, y regístrala en
`ALL_SCANNERS` (`backend/app/scanners/__init__.py`).
