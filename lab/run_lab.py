"""Ejecuta el escáner contra el laboratorio Docker y compara con lo esperado.

Uso (desde la carpeta del proyecto):
    python lab/run_lab.py --host 192.168.1.50
    python lab/run_lab.py --host 192.168.1.50 --solo viejo
    python lab/run_lab.py --host 192.168.1.50 --guardar   (guarda los resultados en lab/resultados/)

Sale con código 0 si todo coincide y 1 si algo no.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB.parent))

from quantum_shield.engine import ScanError, run_scan  # noqa: E402


def cargar_esperado() -> dict:
    return json.loads((LAB / "esperado.json").read_text(encoding="utf-8"))


def comparar(esperado: dict, r: dict) -> list[tuple[bool, str]]:
    """Devuelve una lista de (ok, descripción) para cada verificación."""
    checks: list[tuple[bool, str]] = []
    total, nota = r["score"]["total"], r["score"]["grade"]

    if "nota" in esperado:
        checks.append((nota == esperado["nota"], f"nota {nota} (esperada {esperado['nota']})"))
    if "puntaje_min" in esperado:
        checks.append((total >= esperado["puntaje_min"], f"puntaje {total} >= {esperado['puntaje_min']}"))
    if "puntaje_max" in esperado:
        checks.append((total <= esperado["puntaje_max"], f"puntaje {total} <= {esperado['puntaje_max']}"))

    versiones = r["details"]["protocols"]["versions"]
    for v, on in esperado.get("versiones", {}).items():
        checks.append((versiones.get(v) == on, f"{v} {'habilitado' if on else 'deshabilitado'}"))

    hallados = {f["id"]: f["severity"] for f in r["findings"]}
    for fid, sev in esperado.get("hallazgos", {}).items():
        got = hallados.get(fid)
        checks.append((got == sev, f"hallazgo {fid} = {sev}" + ("" if got == sev else f" (obtenido: {got})")))
    for fid in esperado.get("no_deben_aparecer", []):
        checks.append((fid not in hallados, f"sin hallazgo {fid}"))

    inventario = {row["algorithm"]: row["family"] for row in r["inventory"]["rows"]}
    for alg, fam in esperado.get("inventario", {}).items():
        got = inventario.get(alg)
        checks.append((got == fam, f"inventario {alg} = {fam}" + ("" if got == fam else f" (obtenido: {got})")))
    for alg in esperado.get("inventario_ausente", []):
        checks.append((alg not in inventario, f"inventario sin {alg}"))
    return checks


async def escanear(host: str, esc: dict) -> dict:
    return await run_scan(f"{esc['nombre']}:{esc['puerto_tls']}", address=host, ssh_port=esc["puerto_ssh"])


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Laboratorio de LCA Quantum Shield")
    ap.add_argument("--host", required=True, help="IP de la VM donde corre el laboratorio")
    ap.add_argument("--solo", help="correr un solo escenario (viejo, actual, poscuantico)")
    ap.add_argument("--guardar", action="store_true", help="guardar los resultados completos en lab/resultados/")
    args = ap.parse_args()

    os.environ["LCA_ALLOW_PRIVATE"] = "1"  # el laboratorio vive en la red local
    escenarios = cargar_esperado()
    if args.solo:
        escenarios = {args.solo: escenarios[args.solo]}

    fallas = 0
    for nombre, esc in escenarios.items():
        print(f"\n== {nombre}: {esc['descripcion']}")
        try:
            r = asyncio.run(escanear(args.host, esc))
        except ScanError as exc:
            print(f"   ✗ no se pudo escanear: {exc}")
            print("     ¿Está levantado el laboratorio? (docker compose up -d --build)")
            fallas += 1
            continue
        print(f"   puntaje {r['score']['total']}/100 · {r['score']['grade']} · {r['duration_ms']} ms")
        for ok, texto in comparar(esc, r):
            print(f"   {'✓' if ok else '✗'} {texto}")
            fallas += 0 if ok else 1
        if args.guardar:
            destino = LAB / "resultados"
            destino.mkdir(exist_ok=True)
            (destino / f"{nombre}.json").write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n" + ("TODO COINCIDE" if not fallas else f"{fallas} VERIFICACIONES FALLARON"))
    return 0 if not fallas else 1


if __name__ == "__main__":
    sys.exit(main())
