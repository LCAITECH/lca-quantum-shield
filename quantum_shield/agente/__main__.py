"""Agente interno de LCA Quantum Shield.

Uso:
    python3 lca-agente.pyz                    # análisis completo (recomendado: con sudo)
    python3 lca-agente.pyz --salida /tmp/x    # carpeta de salida
    python3 lca-agente.pyz --sin-puertos      # solo archivos y versiones, sin conectarse a servicios
    python3 lca-agente.pyz --certificado /ruta/cert.pem   # agregar certificados (repetible)

Genera una carpeta con informe.html, resultado.json y registro.log. No envía nada.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from datetime import datetime

from . import AGENT_VERSION


def _escribir(path: str, contenido: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(contenido)


def _entregar_a_quien_invoco_sudo(carpeta: str) -> str | None:
    """Con sudo, la salida queda a nombre de quien ejecutó sudo (y sigue cerrada para el resto).

    Sin esto, el informe queda solo para root y el técnico necesita sudo hasta para abrirlo.
    """
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not (hasattr(os, "geteuid") and os.geteuid() == 0 and uid and gid and uid.isdigit() and gid.isdigit()):
        return None
    for path in [carpeta] + [os.path.join(carpeta, f) for f in os.listdir(carpeta)]:
        os.chown(path, int(uid), int(gid))
    return os.environ.get("SUDO_USER") or uid


def main(argv: list[str] | None = None) -> int:
    if sys.version_info < (3, 9):
        print("LCA Quantum Shield necesita Python 3.9 o superior.", file=sys.stderr)
        return 2
    if not sys.platform.startswith("linux"):
        print("Esta versión del agente es solo para Linux.", file=sys.stderr)
        return 2
    try:
        import cryptography  # noqa: F401
    except ImportError:
        print("Falta la librería 'cryptography'. En Debian/Ubuntu: sudo apt install python3-cryptography", file=sys.stderr)
        return 2

    from .analisis import analizar
    from .informe import generar_html
    from .registro import Registro

    ap = argparse.ArgumentParser(prog="lca-agente", description="Inventario criptográfico interno (solo lectura).")
    ap.add_argument("--salida", help="carpeta donde guardar el informe")
    ap.add_argument("--sin-puertos", action="store_true", help="no conectarse a los servicios locales")
    ap.add_argument("--max-puertos", type=int, default=100, help="máximo de puertos a analizar (100)")
    ap.add_argument("--certificado", action="append", default=[], help="ruta adicional de certificado (repetible)")
    ap.add_argument("--version", action="version", version=f"LCA Quantum Shield agente {AGENT_VERSION}")
    args = ap.parse_args(argv)

    host = socket.gethostname()
    salida = args.salida or f"lca-agente-{host}-{datetime.now():%Y%m%d-%H%M}"
    print(f"LCA Quantum Shield · agente interno v{AGENT_VERSION}")
    print("Solo lectura: no modifica nada, no envía nada y no analiza claves privadas.")
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("Aviso: sin sudo algunos archivos y procesos no van a estar visibles.\n")

    reg = Registro()
    resultado = analizar(
        reg,
        max_puertos=args.max_puertos,
        rutas_extra=args.certificado,
        escanear_puertos=not args.sin_puertos,
        avisar=lambda m: print(f"  · {m}"),
    )

    os.makedirs(salida, mode=0o700, exist_ok=True)
    _escribir(os.path.join(salida, "registro.log"), reg.texto())
    _escribir(os.path.join(salida, "resultado.json"), json.dumps(resultado, ensure_ascii=False, indent=2, default=str))
    _escribir(os.path.join(salida, "informe.html"), generar_html(resultado, reg.resumen()))
    dueno = _entregar_a_quien_invoco_sudo(salida)

    p = resultado["puntaje"]
    c = resultado["conteos"]
    print()
    if p:
        print(f"Nota del servidor: {p['nota']} ({p['total']}/100) · servicio más débil: {p['servicio_mas_debil']}")
    print(f"Hallazgos: {c['critical']} críticos, {c['high']} altos, {c['medium']} medios, {c['low']} bajos")
    print(f"Algoritmos inventariados: {len(resultado['inventario']['rows'])}")
    print(f"\nInforme: {os.path.abspath(os.path.join(salida, 'informe.html'))}")
    if dueno:
        print(f"La carpeta quedó a nombre de {dueno} (quien ejecutó sudo), con acceso solo para ese usuario.")
    print("La carpeta contiene información de la infraestructura: compartila solo por un canal seguro.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
