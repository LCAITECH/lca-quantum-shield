"""Orquestador del escaneo: valida el objetivo, corre las sondas en paralelo y puntúa."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Awaitable, Callable

from . import __version__
from .inventory import build_inventory
from .scanner import pq_probe, ssh_probe, tls_probe
from .scoring import evaluate

Emit = Callable[[str, str, str], Awaitable[None]]

HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


class ScanError(Exception):
    """Error mostrable al usuario.

    suggestion: otro dominio que sí se puede analizar.
    certificate: tiene sentido ofrecer la revisión del certificado a mano.
    """

    def __init__(self, message: str, suggestion: str | None = None, certificate: bool = False):
        super().__init__(message)
        self.suggestion, self.certificate = suggestion, certificate


@dataclass
class Target:
    host: str
    port: int
    is_ip: bool


def parse_target(raw: str) -> Target:
    s = (raw or "").strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    s = s.split("/")[0].split("?")[0].split("#")[0].split("@")[-1]
    port = 443
    if s.startswith("["):  # [ipv6]:puerto
        host, _, rest = s[1:].partition("]")
        if rest.startswith(":"):
            port = int(rest[1:] or 443)
    elif s.count(":") == 1:
        host, p = s.split(":")
        if not p.isdigit():
            raise ScanError("El puerto no es válido.")
        port = int(p)
    else:
        host = s
    host = host.rstrip(".")
    if not 0 < port < 65536:
        raise ScanError("El puerto no es válido.")
    try:
        ipaddress.ip_address(host)
        return Target(host, port, True)
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScanError("El dominio no es válido.") from exc
    if not HOST_RE.match(host):
        raise ScanError("Ingresá un dominio válido, por ejemplo: ejemplo.com.ar")
    return Target(host, port, False)


# Segundos niveles que no son de una organización: nunca se sugiere "org.ar" o "co.uk".
_SECOND_LEVEL = {"ac", "co", "com", "coop", "edu", "gob", "gov", "int", "mil", "mutual", "ne", "net", "or", "org", "seg", "tur"}


def _is_suffix(name: str) -> bool:
    labels = name.split(".")
    return len(labels) < 2 or (len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _SECOND_LEVEL)


def _lookup(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ips = list(dict.fromkeys(i[4][0] for i in infos))
    return sorted(ips, key=lambda ip: ":" in ip)  # IPv4 primero


def _published_parent(host: str) -> str | None:
    """El dominio superior más cercano que sí está publicado en internet."""
    labels = host.split(".")
    for i in range(1, len(labels) - 1):
        candidate = ".".join(labels[i:])
        if _is_suffix(candidate):
            break
        try:
            ips = _lookup(candidate)
        except (OSError, UnicodeError):
            continue
        if any(ipaddress.ip_address(ip).is_global for ip in ips):
            return candidate
    return None


def _resolve(host: str) -> list[str]:
    try:
        return _lookup(host)
    except socket.gaierror as exc:
        if exc.errno == getattr(socket, "EAI_AGAIN", None):
            raise ScanError("No pudimos consultar el DNS en este momento. Probá de nuevo en unos minutos.") from exc
        parent = _published_parent(host)
        message = (
            f"{host} no está publicado en internet. Puede estar mal escrito o funcionar solo dentro de una red, "
            "como los portales de Wi-Fi: eso no se puede analizar desde afuera."
        )
        raise ScanError(message, parent, certificate=True) from exc


def _check_public(ip: str, host: str | None = None, public: bool = False) -> None:
    if os.environ.get("LCA_ALLOW_PRIVATE") == "1":
        return
    if ipaddress.ip_address(ip).is_global:
        return
    message = f"{host or ip} apunta a una dirección interna o reservada: solo se puede analizar desde adentro de esa red, y con autorización."
    if not public:
        message += " Para auditorías internas, iniciá el servidor con LCA_ALLOW_PRIVATE=1."
    raise ScanError(message, _published_parent(host) if host else None, certificate=True)


def _step_detail(key: str, res: dict) -> str:
    if key == "protocols":
        on = [v for v, ok in res["versions"].items() if ok]
        return ", ".join(reversed(on)) if on else "Sin TLS"
    if key == "pq":
        if res["hybrid_supported"]:
            return next(n for n in res["supported_names"] if "Draft" not in n) + " aceptado"
        return "Solo intercambio clásico" if not res["inconclusive"] else "No concluyente"
    if key == "cert":
        if not res.get("available"):
            return "No disponible"
        kt = res["key_type"] + (f" {res['key_bits']}" if res["key_type"] == "RSA" else f" {res.get('curve') or ''}")
        return f"{kt.strip()} · vence en {res['days_left']} días"
    if key == "ssh":
        if not res.get("is_ssh"):
            return res.get("status", "No expuesto")
        return "Poscuántico: " + res["pq_kex"][0] if res.get("pq_kex") else "Solo intercambio clásico"
    return ""


async def _noop(*_):
    return None


PUBLIC_SSH_STATUS = "No se analiza en la versión pública"


def validate_public(target: Target) -> None:
    """Reglas extra cuando la herramienta está abierta a internet.

    Solo dominios y solo el puerto 443: así no se la puede usar para recorrer
    puertos ni direcciones de terceros.
    """
    if target.is_ip:
        raise ScanError("En la versión pública solo se pueden analizar dominios, no direcciones IP.")
    if target.port != 443:
        raise ScanError("En la versión pública solo se analiza el puerto 443 (HTTPS).")


async def run_scan(
    raw_target: str,
    emit: Emit = _noop,
    *,
    address: str | None = None,
    ssh_port: int = 22,
    ssh: bool = True,
    public: bool = False,
) -> dict:
    """Escanea un objetivo.

    address: conecta a esta IP en lugar de resolver el DNS, manteniendo el nombre
             para SNI y validación (laboratorio y entornos de prueba).
    ssh_port: puerto donde buscar SSH (22 por defecto).
    ssh: si es False no se toca el puerto SSH (versión pública).
    public: aplica las reglas de la versión pública (solo dominios, solo 443).
    """
    started = time.perf_counter()
    target = parse_target(raw_target)
    if public:
        validate_public(target)

    await emit("resolve", "running", f"Resolviendo {target.host}")
    if address:
        ips = [address]
    else:
        ips = [target.host] if target.is_ip else await asyncio.to_thread(_resolve, target.host)
    ip = ips[0]
    _check_public(ip, target.host, public)
    await emit("resolve", "done", ", ".join(ips[:3]))

    sni = None if target.is_ip else target.host
    jobs = {
        "protocols": lambda: tls_probe.probe_protocols(ip, target.port, sni),
        "pq": lambda: pq_probe.scan_pq(ip, target.port, sni),
        "cert": lambda: tls_probe.probe_certificate(ip, target.port, sni),
        "ssh": (lambda: ssh_probe.probe_ssh(ip, ssh_port))
        if ssh
        else (lambda: {"port": ssh_port, "reachable": False, "status": PUBLIC_SSH_STATUS}),
    }

    async def run(key):
        await emit(key, "running", "")
        return key, await asyncio.to_thread(jobs[key])

    results: dict[str, dict] = {}
    for fut in asyncio.as_completed([run(k) for k in jobs]):
        key, res = await fut
        results[key] = res
        await emit(key, "done", _step_detail(key, res))

    if not results["protocols"]["any_supported"]:
        err = results["cert"].get("error") or "sin respuesta"
        raise ScanError(f"No se pudo establecer una conexión TLS con {target.host}:{target.port} ({err}).")

    await emit("score", "running", "")
    evaluation = evaluate(results["protocols"], results["pq"], results["cert"], results["ssh"])
    await emit("score", "done", f"{evaluation['score']['total']}/100 · {evaluation['score']['label']}")

    return {
        "target": {"host": target.host, "port": target.port, "ip": ip, "ips": ips[:4]},
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "duration_ms": round((time.perf_counter() - started) * 1000),
        "version": __version__,
        "public": public,
        **evaluation,
        "inventory": build_inventory(results["protocols"], results["pq"], results["cert"], results["ssh"]),
        "details": results,
    }
