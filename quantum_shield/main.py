"""API web de LCA Quantum Shield.

Variables de entorno (todas opcionales):
  LCA_PUBLIC=1          versión pública: solo dominios, solo puerto 443, sin sonda SSH,
                        límite de uso y sin documentación de la API.
  LCA_TRUST_PROXY=1     tomar la IP del visitante de CF-Connecting-IP (detrás de Cloudflare).
                        Usarlo SOLO si la app escucha únicamente para el túnel.
  LCA_RATE_LIMIT=8/600  análisis por IP por ventana (cantidad/segundos).
  LCA_MAX_CONCURRENT=4  análisis simultáneos como máximo.
  LCA_CACHE_TTL=600     segundos que se reutiliza el resultado de un mismo dominio.
  LCA_CONTACT=correo    contacto que aparece en la política de privacidad.
  LCA_CORS_ORIGINS=...  orígenes (separados por coma) que pueden llamar a la API desde
                        el navegador; por ejemplo https://quantum.lcaitech.com (GitHub Pages).
  LCA_ALLOW_PRIVATE=1   permitir IP privadas (auditorías internas; nunca en la versión pública).
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .certificate import MAX_BYTES, CertificateError, analyze_pem
from .engine import ScanError, parse_target, run_scan, validate_public
from .protection import Busy, ConcurrencyGate, RateLimiter, ResultCache
from .scoring import METHODOLOGY

WEB = Path(__file__).parent / "web"


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip() in ("1", "true", "yes", "si", "sí")


PUBLIC = _env_flag("LCA_PUBLIC")
TRUST_PROXY = _env_flag("LCA_TRUST_PROXY")
CONTACT = os.environ.get("LCA_CONTACT", "").strip()
_limit, _window = (os.environ.get("LCA_RATE_LIMIT") or "8/600").split("/")
LIMITER = RateLimiter(int(_limit), float(_window))
GATE = ConcurrencyGate(int(os.environ.get("LCA_MAX_CONCURRENT") or 4))
CACHE = ResultCache(float(os.environ.get("LCA_CACHE_TTL") or 600))
# Revisar un certificado no abre conexiones, pero igual tiene tope por persona.
CERT_LIMITER = RateLimiter(20, 600)

if PUBLIC and os.environ.get("LCA_ALLOW_PRIVATE") == "1":
    raise RuntimeError("LCA_ALLOW_PRIVATE no se puede usar en la versión pública.")

app = FastAPI(
    title="LCA Quantum Shield",
    version=__version__,
    docs_url=None if PUBLIC else "/docs",
    redoc_url=None if PUBLIC else "/redoc",
    openapi_url=None if PUBLIC else "/openapi.json",
)
app.mount("/static", StaticFiles(directory=WEB), name="static")

CORS_ORIGINS = [o.strip().rstrip("/") for o in os.environ.get("LCA_CORS_ORIGINS", "").split(",") if o.strip()]
if CORS_ORIGINS:
    # Sin cookies ni credenciales. GET para analizar dominios y POST para revisar un certificado: nada se guarda.
    app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_methods=["GET", "POST"], allow_credentials=False)

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if PUBLIC:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


def client_ip(request: Request) -> str:
    if TRUST_PROXY:
        ip = request.headers.get("cf-connecting-ip") or request.headers.get("x-forwarded-for", "").split(",")[0]
        if ip.strip():
            return ip.strip()
    return request.client.host if request.client else "desconocido"


@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(WEB / "index.html")


SECTIONS = ("certificado", "por-que", "explicado-simple", "casos", "metodologia", "privacidad")


@app.get("/{section}/", include_in_schema=False)
async def section_page(section: str):
    """Cada sección tiene su dirección; la interfaz elige qué mostrar según la ruta."""
    if section not in SECTIONS:
        raise HTTPException(status_code=404)
    return FileResponse(WEB / "index.html")


@app.get("/api/health")
async def health():
    return {"status": "ok", "version": __version__, "public": PUBLIC, "contact": CONTACT or None}


@app.get("/api/methodology")
async def methodology():
    return METHODOLOGY


@app.post("/api/certificate")
async def certificate(request: Request):
    """Revisa un certificado pegado a mano. No se conecta a ningún lado ni guarda nada."""
    if CERT_LIMITER.check(client_ip(request)):
        raise HTTPException(status_code=429, detail="Demasiadas revisiones seguidas. Probá de nuevo en unos minutos.")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BYTES:  # se corta apenas se pasa, sin leer el resto
            raise HTTPException(status_code=413, detail="Es demasiado grande para ser un certificado.")
    try:
        return analyze_pem(body.decode("utf-8", errors="replace"))
    except CertificateError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


class Refused(Exception):
    """Pedido rechazado antes de escanear (formato, límite de uso, saturación)."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def _prepare(request: Request, raw: str) -> tuple[str, dict | None]:
    """Valida el objetivo y aplica límite de uso. Devuelve (clave, resultado en caché o None)."""
    try:
        target = parse_target(raw)
        if PUBLIC:
            validate_public(target)
    except ScanError as exc:
        raise Refused(422, str(exc)) from exc
    key = f"{target.host}:{target.port}"
    cached = CACHE.get(key)
    if cached is not None:
        return key, cached
    wait = LIMITER.check(client_ip(request))
    if wait:
        minutes = max(1, round(wait / 60))
        raise Refused(429, f"Alcanzaste el límite de análisis gratuitos. Probá de nuevo en {minutes} minuto(s).")
    return key, None


async def _scan(key: str, raw: str, emit=None) -> dict:
    kwargs = {"ssh": not PUBLIC, "public": PUBLIC}
    try:
        async with GATE:
            result = await (run_scan(raw, emit, **kwargs) if emit else run_scan(raw, **kwargs))
    except Busy as exc:
        raise Refused(503, "Hay muchos análisis en curso en este momento. Probá de nuevo en un minuto.") from exc
    CACHE.put(key, result)
    return result


@app.get("/api/scan")
async def scan(request: Request, target: str = Query(..., max_length=300, description="Dominio")):
    try:
        key, cached = _prepare(request, target)
        return cached if cached is not None else await _scan(key, target)
    except Refused as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc
    except ScanError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _sse(event: str, data) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


STEPS = ("resolve", "protocols", "pq", "cert", "ssh", "score")


@app.get("/api/scan/stream")
async def scan_stream(request: Request, target: str = Query(..., max_length=300)):
    """Escaneo con progreso en vivo (Server-Sent Events)."""
    queue: asyncio.Queue[str | None] = asyncio.Queue()

    async def emit(step: str, status: str, detail: str):
        await queue.put(_sse("step", {"step": step, "status": status, "detail": detail}))

    async def worker():
        try:
            key, cached = _prepare(request, target)
            if cached is not None:
                for step in STEPS:
                    await emit(step, "done", "resultado reciente")
                await queue.put(_sse("result", cached))
                return
            result = await _scan(key, target, emit)
            await queue.put(_sse("result", result))
        except Refused as exc:
            await queue.put(_sse("failure", {"message": exc.message}))
        except ScanError as exc:
            await queue.put(_sse("failure", {"message": str(exc), "suggestion": exc.suggestion, "certificate": exc.certificate}))
        except Exception:  # noqa: BLE001 - nunca mostrar detalles internos al visitante
            await queue.put(_sse("failure", {"message": "Error inesperado durante el análisis. Probá de nuevo."}))
        finally:
            await queue.put(None)

    async def stream():
        task = asyncio.create_task(worker())
        try:
            while (item := await queue.get()) is not None:
                yield item
        finally:
            task.cancel()

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.exception_handler(404)
async def not_found(request: Request, exc):
    return JSONResponse({"detail": "No encontrado"}, status_code=404)
