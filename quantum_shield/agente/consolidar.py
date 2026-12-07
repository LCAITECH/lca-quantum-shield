"""Consolidador: un solo informe de la organización a partir de varios resultado.json.

Uso (en la máquina de quien arma el informe, no en los servidores):
    python -m quantum_shield.agente.consolidar CARPETA [CARPETA o resultado.json ...]
        --organizacion "Nombre del cliente" --salida CARPETA_DE_SALIDA

Si se le pasa una carpeta, busca todos los resultado.json que haya adentro.
No se conecta a nada ni envía nada. Los archivos vienen de otros equipos: se validan
antes de usarlos y todo su texto se escapa en el informe.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from ..inventory import FAMILIES
from ..scoring import SEVERITY_ORDER, grade_for
from . import AGENT_VERSION

MAX_BYTES = 20_000_000

# Hallazgos cuyo título trae datos de un servidor: al juntarlos se usa un título general.
TITULOS = {
    "legacy-tls": "Protocolos obsoletos habilitados (TLS 1.0 o 1.1)",
    "cert-classic-signature": "Firma del certificado vulnerable a largo plazo",
    "cert-weak-key": "Clave de certificado débil",
    "cert-weak-hash": "Certificado firmado con SHA-1 o MD5",
    "cert-expiring": "Certificado por vencer",
    "cert-manual": "Certificado de larga duración",
    "openssl-sin-mlkem": "OpenSSL sin soporte de ML-KEM",
    "openssl-con-mlkem": "OpenSSL con soporte de ML-KEM",
    "openssh-sin-pq": "OpenSSH sin intercambio poscuántico",
    "openssh-solo-ntru": "OpenSSH con NTRU Prime, sin ML-KEM",
    "disco-cert-vencido": "Certificados vencidos en disco",
    "disco-cert-por-vencer": "Certificados en disco que vencen en menos de 15 días",
    "disco-cert-clave-debil": "Certificados en disco con clave débil",
    "disco-cert-sha1": "Certificados en disco firmados con SHA-1 o MD5",
    "disco-cert-clasico": "Certificados en disco con firma clásica",
    "disco-cert-larga-duracion": "Certificados en disco de larga duración",
    "servicios-sin-tls": "Servicios accesibles en la red sin TLS directo",
}

PLAN_ESTRATEGICO = {
    "corto": [
        "Completar el inventario con lo que el agente no cubre: aplicaciones, bases de datos, backups y proveedores",
        "Clasificar los datos por vida útil: lo que debe seguir secreto más de 10 años va primero",
        "Exigir a los proveedores críticos su hoja de ruta poscuántica",
    ],
    "mediano": [
        "Migrar la PKI interna y las firmas de código a ML-DSA o SLH-DSA",
        "Incorporar agilidad criptográfica: poder cambiar algoritmos sin reescribir sistemas",
        "Avanzar la transición antes de 2030: después de ese año el NIST considera obsoletos RSA y ECC (IR 8547)",
    ],
}


class ResultadoInvalido(Exception):
    """El archivo no tiene la forma de un resultado del agente."""


# ------------------------------------------------------------------- lectura


def _exigir(condicion: bool, motivo: str) -> None:
    if not condicion:
        raise ResultadoInvalido(motivo)


def _texto(v) -> str:
    return "" if v is None else str(v)


def _lista_de_texto(v) -> list[str]:
    _exigir(isinstance(v, list), "se esperaba una lista")
    return [_texto(x) for x in v]


def _diccionarios(datos: dict, clave: str) -> list[dict]:
    v = datos.get(clave)
    _exigir(isinstance(v, list) and all(isinstance(x, dict) for x in v), f"falta la lista «{clave}»")
    return v


def _entero(v, minimo: int, maximo: int, campo: str) -> int:
    _exigir(isinstance(v, int) and not isinstance(v, bool) and minimo <= v <= maximo, f"valor inválido en «{campo}»")
    return v


def normalizar(datos) -> dict:
    """Valida un resultado del agente y se queda solo con lo que usa el consolidado."""
    _exigir(isinstance(datos, dict), "no es un resultado del agente")
    for clave in ("agente", "sistema", "inventario", "versiones"):
        _exigir(isinstance(datos.get(clave), dict), f"falta «{clave}»: no es un resultado del agente")
    sistema, agente = datos["sistema"], datos["agente"]
    host = _texto(sistema.get("host")).strip()
    _exigir(bool(host), "el resultado no dice de qué servidor es")

    servicios = []
    for s in _diccionarios(datos, "servicios"):
        puntaje = s.get("puntaje")
        servicios.append({
            "puerto": _entero(s.get("puerto"), 0, 65535, "puerto"),
            "proceso": _texto(s.get("proceso")),
            "puntaje": None if puntaje is None else _entero(puntaje, 0, 100, "puntaje"),
            "poscuantico": s.get("poscuantico") is True,
        })

    hallazgos = []
    for f in _diccionarios(datos, "hallazgos"):
        _exigir(isinstance(f.get("severity"), str) and f["severity"] in SEVERITY_ORDER, "hallazgo con gravedad desconocida")
        _exigir(bool(f.get("id")) and bool(f.get("title")), "hallazgo sin identificador o sin título")
        hallazgos.append({
            **{k: _texto(f.get(k)) for k in ("id", "title", "plain", "summary", "why", "action")},
            "severity": f["severity"],
            "where": _lista_de_texto(f.get("where", [])),
        })

    inventario = []
    for r in _diccionarios(datos["inventario"], "rows"):
        _exigir(isinstance(r.get("family"), str) and r["family"] in FAMILIES, "algoritmo con familia desconocida")
        _exigir(bool(r.get("algorithm")), "algoritmo sin nombre")
        inventario.append({
            "algorithm": _texto(r["algorithm"]),
            "function": _texto(r.get("function")),
            "family": r["family"],
            "note": _texto(r.get("note")),
        })

    certificados = []
    for c in _diccionarios(datos, "certificados"):
        archivo = _texto(c.get("archivo"))
        certificados.append({
            "archivo": archivo,
            "sujeto": _texto(c.get("subject")),
            "emisor": _texto(c.get("issuer")),
            "clave": f"{_texto(c.get('key_type'))} {_texto(c.get('curve') or c.get('key_bits'))}".strip(),
            "firma": _texto(c.get("signature_algorithm")),
            "vence": _texto(c.get("not_after"))[:10],
            "huella": _texto(c.get("huella_sha256")),
        })

    return {
        "host": host,
        "sistema": _texto(sistema.get("sistema")),
        "root": sistema.get("root") is True,
        "inicio": _texto(agente.get("inicio")),
        "agente": _texto(agente.get("version")),
        "versiones": {_texto(k): _texto(v) for k, v in datos["versiones"].items()},
        "servicios": servicios,
        "hallazgos": hallazgos,
        "inventario": inventario,
        "certificados": certificados,
        "limitaciones": _lista_de_texto(datos.get("limitaciones", [])),
    }


def buscar_archivos(entradas: list[str]) -> list[Path]:
    archivos: list[Path] = []
    for entrada in entradas:
        p = Path(entrada)
        archivos += sorted(p.rglob("resultado.json")) if p.is_dir() else [p]
    return list(dict.fromkeys(a.resolve() for a in archivos))


def cargar(entradas: list[str]) -> tuple[list[dict], list[dict], list[str]]:
    """Devuelve (servidores válidos, archivos rechazados, avisos)."""
    servidores, rechazados, avisos, vistos = [], [], [], set()
    for archivo in buscar_archivos(entradas):
        try:
            _exigir(archivo.is_file(), "el archivo no existe")
            _exigir(archivo.stat().st_size <= MAX_BYTES, "el archivo es demasiado grande")
            crudo = archivo.read_bytes()
            srv = normalizar(json.loads(crudo.decode("utf-8-sig")))
        except ResultadoInvalido as exc:
            rechazados.append({"archivo": str(archivo), "motivo": str(exc)})
            continue
        except (OSError, UnicodeError, ValueError, RecursionError) as exc:
            rechazados.append({"archivo": str(archivo), "motivo": f"no se pudo leer como JSON ({type(exc).__name__})"})
            continue
        huella = hashlib.sha256(crudo).hexdigest()
        if huella in vistos:
            avisos.append(f"{archivo} es una copia exacta de otro resultado: se contó una sola vez.")
            continue
        vistos.add(huella)
        servidores.append({**srv, "archivo": str(archivo)})

    # Dos resultados con el mismo nombre pueden ser dos equipos o dos corridas del mismo:
    # no se descarta ninguno en silencio; se numeran y se avisa.
    servidores.sort(key=lambda s: (s["host"], s["inicio"]))
    cuantos: dict[str, int] = {}
    for s in servidores:
        cuantos[s["host"]] = cuantos.get(s["host"], 0) + 1
    numero: dict[str, int] = {}
    for s in servidores:
        if cuantos[s["host"]] > 1:
            numero[s["host"]] = numero.get(s["host"], 0) + 1
            s["nombre"] = f"{s['host']} ({numero[s['host']]})"
        else:
            s["nombre"] = s["host"]
    for host, n in cuantos.items():
        if n > 1:
            avisos.append(
                f"Hay {n} resultados con el nombre «{host}». Si son corridas del mismo servidor, dejá solo la más "
                "nueva y volvé a consolidar: así como está, se cuentan por separado."
            )
    return servidores, rechazados, avisos


# --------------------------------------------------------------- agregación


def _resumen_servidor(s: dict) -> dict:
    evaluados = [x for x in s["servicios"] if x["puntaje"] is not None]
    peor = min(evaluados, key=lambda x: x["puntaje"]) if evaluados else None
    conteos = {k: sum(1 for f in s["hallazgos"] if f["severity"] == k) for k in SEVERITY_ORDER}
    return {
        "nombre": s["nombre"],
        "sistema": s["sistema"],
        "puntaje": peor["puntaje"] if peor else None,
        "nota": grade_for(peor["puntaje"])[0] if peor else None,
        "servicio_mas_debil": f"puerto {peor['puerto']} ({peor['proceso'] or 'proceso no visible'})" if peor else "",
        "servicios": len(evaluados),
        "con_poscuantico": sum(1 for x in evaluados if x["poscuantico"]),
        "conteos": conteos,
        "openssl": s["versiones"].get("openssl", ""),
        "versiones": s["versiones"],
        "root": s["root"],
        "fecha": s["inicio"],
        "agente": s["agente"],
    }


def _hallazgos(servidores: list[dict]) -> list[dict]:
    grupos: dict[str, dict] = {}
    for s in servidores:
        for f in s["hallazgos"]:
            g = grupos.get(f["id"])
            if g is None or SEVERITY_ORDER[f["severity"]] < SEVERITY_ORDER[g["severity"]]:
                # el texto explicativo es el del caso más grave
                g = grupos[f["id"]] = {
                    "id": f["id"],
                    "severity": f["severity"],
                    "title": TITULOS.get(f["id"], f["title"]),
                    "plain": f["plain"],
                    "why": f["why"],
                    "action": f["action"],
                    "servidores": g["servidores"] if g else [],
                }
            g["servidores"].append({"nombre": s["nombre"], "resumen": f["summary"], "donde": f["where"]})
    return sorted(grupos.values(), key=lambda g: (SEVERITY_ORDER[g["severity"]], -len(g["servidores"]), g["title"]))


def _inventario(servidores: list[dict]) -> dict:
    filas: dict[tuple[str, str], dict] = {}
    for s in servidores:
        for r in s["inventario"]:
            fila = filas.setdefault((r["algorithm"], r["family"]), {**r, "servidores": []})
            if s["nombre"] not in fila["servidores"]:
                fila["servidores"].append(s["nombre"])
    for fila in filas.values():
        fila["status"] = FAMILIES[fila["family"]]["label"]
        fila["priority"] = FAMILIES[fila["family"]]["priority"]
    rows = sorted(filas.values(), key=lambda r: (FAMILIES[r["family"]]["order"], -len(r["servidores"]), r["algorithm"]))
    return {"rows": rows, "counts": {f: sum(1 for r in rows if r["family"] == f) for f in FAMILIES}}


def _certificados(servidores: list[dict]) -> list[dict]:
    """Un renglón por certificado distinto, con todos los lugares donde está."""
    por_huella: dict[str, dict] = {}
    for s in servidores:
        for c in s["certificados"]:
            clave = c["huella"] or f"{s['nombre']}:{c['archivo']}"
            item = por_huella.setdefault(
                clave, {**{k: c[k] for k in ("sujeto", "emisor", "clave", "firma", "vence", "huella")}, "lugares": []}
            )
            item["lugares"].append({"servidor": s["nombre"], "archivo": c["archivo"]})
    for item in por_huella.values():
        item["compartido"] = len({x["servidor"] for x in item["lugares"]}) > 1
    return sorted(por_huella.values(), key=lambda c: (c["vence"] or "9999", c["sujeto"]))


def _plan(hallazgos: list[dict]) -> list[dict]:
    def items(severidades):
        return [
            f"{g['title']} ({len(g['servidores'])} servidor{'es' if len(g['servidores']) != 1 else ''})"
            for g in hallazgos
            if g["severity"] in severidades and g["id"] not in ("cert-classic-signature", "disco-cert-clasico")
        ]

    return [
        {"fase": "Inmediato", "plazo": "0 a 3 meses",
         "items": items(("critical", "high")) or ["Mantener la configuración actual y volver a medir periódicamente"]},
        {"fase": "Corto plazo", "plazo": "3 a 12 meses", "items": items(("medium", "low")) + PLAN_ESTRATEGICO["corto"]},
        {"fase": "Mediano plazo", "plazo": "1 a 3 años", "items": PLAN_ESTRATEGICO["mediano"]},
    ]


def _puntaje(resumenes: list[dict]) -> dict | None:
    evaluados = [r for r in resumenes if r["puntaje"] is not None]
    if not evaluados:
        return None
    peor = min(evaluados, key=lambda r: r["puntaje"])
    letra, etiqueta, frase = grade_for(peor["puntaje"])
    return {
        "total": peor["puntaje"],
        "nota": letra,
        "etiqueta": etiqueta,
        "frase": frase,
        "promedio": round(sum(r["puntaje"] for r in evaluados) / len(evaluados)),
        "servidor_mas_debil": peor["nombre"],
        "por_nota": {n: sum(1 for r in evaluados if r["nota"] == n) for n in "ABCDE"},
        "evaluados": len(evaluados),
        "criterio": "La nota de la organización es la de su servidor más débil, y la de cada servidor, la de su "
                    "servicio más débil.",
    }


def consolidar(servidores: list[dict], organizacion: str, rechazados: list[dict] | None = None,
               avisos: list[str] | None = None) -> dict:
    resumenes = [_resumen_servidor(s) for s in servidores]
    # Primero lo peor; los que no tienen nota, al final.
    resumenes.sort(key=lambda r: (r["puntaje"] is None, r["puntaje"] or 0, -r["conteos"]["critical"], r["nombre"]))
    hallazgos = _hallazgos(servidores)

    avisos = list(avisos or [])
    sin_sudo = [s["nombre"] for s in servidores if not s["root"]]
    if sin_sudo:
        avisos.append(
            f"Sin privilegios de administrador en: {', '.join(sin_sudo)}. Ahí puede faltar información: conviene "
            "repetir con sudo."
        )
    sin_nota = [r["nombre"] for r in resumenes if r["puntaje"] is None]
    if sin_nota:
        avisos.append(f"Sin servicios evaluados (no entran en la nota): {', '.join(sin_nota)}.")
    versiones = sorted({s["agente"] for s in servidores})
    if len(versiones) > 1:
        avisos.append(f"Se usaron distintas versiones del agente ({', '.join(versiones)}): comparar con cuidado.")

    limitaciones = list(dict.fromkeys(
        x for s in servidores for x in s["limitaciones"] if not x.startswith("Se ejecutó sin privilegios")
    ))
    fechas = sorted(s["inicio"] for s in servidores if s["inicio"])
    return {
        "consolidador": {"version": AGENT_VERSION, "generado": datetime.now(timezone.utc).isoformat(timespec="seconds")},
        "organizacion": organizacion,
        "periodo": {"desde": fechas[0], "hasta": fechas[-1]} if fechas else None,
        "puntaje": _puntaje(resumenes),
        "servidores": resumenes,
        "hallazgos": hallazgos,
        "plan": _plan(hallazgos),
        "inventario": _inventario(servidores),
        "certificados": _certificados(servidores),
        "avisos": avisos,
        "limitaciones": limitaciones,
        "rechazados": list(rechazados or []),
    }


# ---------------------------------------------------------------------- CLI


def _escribir(path: Path, contenido: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(contenido)


def main(argv: list[str] | None = None) -> int:
    from .informe_consolidado import generar_html

    for flujo in (sys.stdout, sys.stderr):
        if hasattr(flujo, "reconfigure"):
            flujo.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(
        prog="consolidar", description="Informe de organización a partir de varios resultado.json del agente."
    )
    ap.add_argument("entradas", nargs="+", help="carpetas o archivos resultado.json")
    ap.add_argument("--organizacion", default="Organización", help="nombre que figura en el informe")
    ap.add_argument("--salida", help="carpeta donde guardar el informe consolidado")
    args = ap.parse_args(argv)

    servidores, rechazados, avisos = cargar(args.entradas)
    for r in rechazados:
        print(f"Rechazado: {r['archivo']}: {r['motivo']}", file=sys.stderr)
    if not servidores:
        print("No hay ningún resultado válido para consolidar.", file=sys.stderr)
        return 2

    datos = consolidar(servidores, args.organizacion, rechazados, avisos)
    salida = Path(args.salida or f"lca-consolidado-{datetime.now():%Y%m%d-%H%M}")
    salida.mkdir(mode=0o700, parents=True, exist_ok=True)
    _escribir(salida / "consolidado.json", json.dumps(datos, ensure_ascii=False, indent=2))
    _escribir(salida / "informe-consolidado.html", generar_html(datos))

    p = datos["puntaje"]
    print(f"Servidores consolidados: {len(servidores)}")
    if p:
        print(f"Nota de la organización: {p['nota']} ({p['total']}/100) · servidor más débil: {p['servidor_mas_debil']}")
    for aviso in datos["avisos"]:
        print(f"Aviso: {aviso}")
    print(f"\nInforme: {(salida / 'informe-consolidado.html').resolve()}")
    print("Contiene información de la infraestructura: compartilo solo por un canal seguro.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
