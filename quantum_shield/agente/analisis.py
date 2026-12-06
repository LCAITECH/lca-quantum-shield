"""Orquestador del agente: recolecta, analiza cada servicio con el motor externo y arma el resultado."""

from __future__ import annotations

import glob
import hashlib
import os
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from ..inventory import FAMILIES, _Inventory, build_inventory
from ..scanner import pq_probe, ssh_probe, tls_probe
from ..scoring import SEVERITY_ORDER, evaluate, evaluate_ssh, grade_for
from . import AGENT_VERSION
from .configs import leer_configs, rutas_de_certificados
from .recolectar import (
    agrupar_servicios,
    claves_host_ssh,
    detectar_todos,
    interfaces_wireguard,
    paquetes,
    procesos_por_inode,
    puertos,
    sistema,
    versiones,
)
from .registro import Registro, es_ruta_de_clave
from .reglas import (
    reglas_certificados,
    reglas_claves_host,
    reglas_configs,
    reglas_versiones,
    reglas_wireguard,
    servicios_sin_tls,
)

NO_SSH = {"reachable": False}


# ------------------------------------------------------------ certificados


def certificados_en_disco(reg: Registro, rutas: list[str]) -> list[dict]:
    archivos: list[str] = []
    for r in rutas:
        if os.path.isdir(r):  # HAProxy acepta un directorio de certificados
            archivos += sorted(glob.glob(os.path.join(r, "*.pem")) + glob.glob(os.path.join(r, "*.crt")))
        else:
            archivos.append(r)
    vistos, out = set(), []
    for path in dict.fromkeys(archivos):
        if es_ruta_de_clave(path):
            reg.add("archivo", path, "omitido: posible clave privada, no se abre")
            continue
        bloques = reg.leer_certificados(path)
        if not bloques:
            continue
        try:
            der = ssl.PEM_cert_to_DER_cert(bloques[0])
            info = tls_probe.analyze_certificate(der)
        except (ValueError, TypeError) as exc:
            reg.add("certificado", path, f"no se pudo interpretar: {exc}")
            continue
        huella = hashlib.sha256(der).hexdigest()
        if huella in vistos:
            continue
        vistos.add(huella)
        out.append({**info, "archivo": path, "cadena": len(bloques), "huella_sha256": huella})
    return out


# --------------------------------------------------------------- servicios


def _etiqueta(s: dict) -> str:
    return f"puerto {s['puerto']} ({s.get('proceso') or 'proceso no visible'})"


def _analizar_servicio(reg: Registro, s: dict) -> None:
    ip, port = s["conectar_a"], s["puerto"]
    if s["protocolo"] == "tls":
        reg.conexion(f"{ip}:{port}", "sondas TLS: versiones, cifrados, poscuántico y certificado")
        detalles = {
            "protocols": tls_probe.probe_protocols(ip, port, None),
            "pq": pq_probe.scan_pq(ip, port, None),
            "cert": tls_probe.probe_certificate(ip, port, None),
        }
        ev = evaluate(detalles["protocols"], detalles["pq"], detalles["cert"], NO_SSH)
        s.update(
            detalles=detalles,
            puntaje=ev["score"]["total"],
            nota=ev["score"]["grade"],
            poscuantico=detalles["pq"]["hybrid_supported"],
            hallazgos=ev["findings"],
        )
    elif s["protocolo"] == "ssh":
        reg.conexion(f"{ip}:{port}", "lectura del anuncio de algoritmos SSH (sin autenticarse)")
        ssh = ssh_probe.probe_ssh(ip, port)
        score, findings = evaluate_ssh(ssh)
        total = round(100 * score / 15) if score is not None else None
        s.update(
            detalles={"ssh": ssh},
            puntaje=total,
            nota=grade_for(total)[0] if total is not None else None,
            poscuantico=bool(ssh.get("pq_kex")),
            hallazgos=findings,
        )


def analizar_servicios(reg: Registro, servicios: list[dict]) -> None:
    candidatos = [s for s in servicios if s.get("protocolo") in ("tls", "ssh")]
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda s: _analizar_servicio(reg, s), candidatos))


# ----------------------------------------------------------- agregaciones


def agrupar_hallazgos(servicios: list[dict], otros: list[dict]) -> list[dict]:
    """Une hallazgos iguales de distintos servicios en uno solo, con todas sus ubicaciones."""
    por_id: dict[str, dict] = {}
    for s in servicios:
        for f in s.get("hallazgos", []):
            f = {**f, "where": [_etiqueta(s)], "plain": f.get("plain", "")}
            actual = por_id.get(f["id"])
            if actual is None:
                por_id[f["id"]] = f
            else:
                actual["where"] += f["where"]
                if SEVERITY_ORDER[f["severity"]] < SEVERITY_ORDER[actual["severity"]]:
                    actual["severity"] = f["severity"]
    for f in por_id.values():
        if len(f["where"]) > 1:
            f["summary"] = f"{f['summary']} (y en {len(f['where']) - 1} servicio(s) más)"
    todos = list(por_id.values()) + otros
    todos.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["title"]))
    return todos


def inventario_total(servicios: list[dict], certs: list[dict], claves: list[dict]) -> dict:
    inv = _Inventory()

    def volcar(parcial: dict, prefijo: str) -> None:
        for row in parcial["rows"]:
            for w in row["where"]:
                inv.add(row["algorithm"], row["function"], row["family"], f"{prefijo} · {w}", row["note"])

    for s in servicios:
        d = s.get("detalles")
        if not d:
            continue
        if "ssh" in d:
            volcar(build_inventory({}, {}, {}, d["ssh"]), f"puerto {s['puerto']}")
        else:
            volcar(build_inventory(d["protocols"], d["pq"], d["cert"], NO_SSH), f"puerto {s['puerto']}")
    for c in certs:
        volcar(build_inventory({}, {}, {**c, "available": True}, NO_SSH), os.path.basename(c["archivo"]))
    nombres = {"ssh-ed25519": "Ed25519", "ecdsa-sha2-nistp256": "ECDSA P-256", "ecdsa-sha2-nistp384": "ECDSA P-384",
               "ecdsa-sha2-nistp521": "ECDSA P-521", "ssh-dss": "DSA"}
    for k in claves:
        if k["tipo"] == "ssh-rsa":
            nombre = f"RSA {k['bits']}" if k["bits"] else "RSA (SSH)"
            fam = "broken" if (k["bits"] or 2048) < 2048 else "classic"
        else:
            nombre, fam = nombres.get(k["tipo"], k["tipo"]), "broken" if k["tipo"] == "ssh-dss" else "classic"
        inv.add(nombre, "Firma / identidad", fam, "clave de host SSH")
    rows = inv.result()
    return {"rows": rows, "counts": {f: sum(1 for r in rows if r["family"] == f) for f in FAMILIES}}


def puntaje_global(servicios: list[dict]) -> dict | None:
    evaluados = [s for s in servicios if s.get("puntaje") is not None]
    if not evaluados:
        return None
    peor = min(evaluados, key=lambda s: s["puntaje"])
    letra, etiqueta, frase = grade_for(peor["puntaje"])
    return {
        "total": peor["puntaje"],
        "nota": letra,
        "etiqueta": etiqueta,
        "frase": frase,
        "promedio": round(sum(s["puntaje"] for s in evaluados) / len(evaluados)),
        "servicio_mas_debil": _etiqueta(peor),
        "criterio": "La nota del servidor es la de su servicio más débil: una cadena es tan fuerte como su eslabón más débil.",
    }


def limitaciones(sis: dict, reg: Registro) -> list[str]:
    out = []
    resumen = reg.resumen()
    if not sis["root"]:
        out.append(
            f"Se ejecutó sin privilegios de administrador: {len(resumen['sin_permiso'])} archivo(s) no se pudieron leer y "
            "los procesos de otros usuarios no se identificaron. Para un inventario completo, ejecutar con sudo."
        )
    out += [
        "Los contenedores se analizan por sus puertos publicados, no por dentro.",
        "Los servicios que negocian TLS después de conectarse (STARTTLS: SMTP, IMAP, PostgreSQL) se listan pero no se analizan.",
        "No cubre todavía: bases de datos, aplicaciones Java o .NET y sus almacenes de claves, firmas de código ni backups.",
        "Los certificados de servicios sin nombre de host no se validan contra una autoridad certificante.",
    ]
    return out


# ------------------------------------------------------------------- todo


def analizar(reg: Registro, *, max_puertos: int = 100, rutas_extra: list[str] | None = None,
             escanear_puertos: bool = True, avisar=lambda msg: None) -> dict:
    t0 = time.monotonic()
    avisar("Sistema y versiones de software")
    sis, ver, paq = sistema(reg), versiones(reg), paquetes(reg)

    avisar("Configuraciones (nginx, Apache, HAProxy, SSH, OpenVPN)")
    configs = leer_configs(reg)

    avisar("Certificados en disco y claves públicas de SSH")
    rutas = rutas_de_certificados(configs) + sorted(glob.glob("/etc/letsencrypt/live/*/cert.pem")) + list(rutas_extra or [])
    certs = certificados_en_disco(reg, rutas)
    claves = claves_host_ssh(reg)
    wg = interfaces_wireguard(reg)

    servicios: list[dict] = []
    if escanear_puertos:
        avisar("Servicios en escucha")
        listen = puertos(reg)
        procs = procesos_por_inode(reg, {s["inode"] for s in listen})
        servicios = agrupar_servicios(listen, procs)
        detectar_todos(reg, servicios, max_puertos)
        avisar(f"Analizando {sum(1 for s in servicios if s.get('protocolo') in ('tls', 'ssh'))} servicio(s) con TLS o SSH")
        analizar_servicios(reg, servicios)

    avisar("Armando hallazgos e inventario")
    otros = (
        reglas_versiones(ver)
        + reglas_configs(configs, ver)
        + reglas_certificados(certs)
        + reglas_claves_host(claves)
        + reglas_wireguard(wg)
        + servicios_sin_tls(servicios)
    )
    hallazgos = agrupar_hallazgos(servicios, otros)
    for s in servicios:  # los hallazgos ya quedaron agrupados; no se repiten por servicio
        s.pop("hallazgos", None)

    return {
        "agente": {
            "version": AGENT_VERSION,
            "inicio": reg.inicio.isoformat(timespec="seconds"),
            "fin": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "duracion_s": round(time.monotonic() - t0, 1),
        },
        "sistema": sis,
        "versiones": ver,
        "paquetes": paq,
        "puntaje": puntaje_global(servicios),
        "servicios": servicios,
        "hallazgos": hallazgos,
        "conteos": {k: sum(1 for f in hallazgos if f["severity"] == k) for k in SEVERITY_ORDER},
        "inventario": inventario_total(servicios, certs, claves),
        "certificados": certs,
        "claves_host_ssh": claves,
        "wireguard": wg,
        "configs": configs,
        "limitaciones": limitaciones(sis, reg),
        "registro": reg.resumen(),
    }
