"""Recolección de solo lectura: sistema, versiones, puertos, servicios y claves públicas SSH."""

from __future__ import annotations

import base64
import glob
import ipaddress
import os
import platform
import re
import socket
import ssl
import struct
import warnings
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .registro import Registro

# --------------------------------------------------------------------- sistema


def sistema(reg: Registro) -> dict:
    os_name = None
    texto = reg.leer_texto("/etc/os-release", "sistema operativo")
    if texto:
        m = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', texto, re.MULTILINE)
        os_name = m.group(1) if m else None
    return {
        "host": socket.gethostname(),
        "sistema": os_name or platform.system(),
        "kernel": platform.release(),
        "arquitectura": platform.machine(),
        "root": hasattr(os, "geteuid") and os.geteuid() == 0,
        "python": platform.python_version(),
        "openssl_del_agente": ssl.OPENSSL_VERSION,
    }


# -------------------------------------------------------------------- versiones

_VERSION_CMDS = {
    "openssl": (["openssl", "version"], r"OpenSSL (\d+\.\d+\.\d+)"),
    "openssh": (["ssh", "-V"], r"OpenSSH_(\d+\.\d+)(?:p\d+)?"),
    "nginx": (["nginx", "-v"], r"nginx/(\d+\.\d+\.\d+)"),
    "apache": (["apache2", "-v"], r"Apache/(\d+\.\d+\.\d+)"),
    "apache_httpd": (["httpd", "-v"], r"Apache/(\d+\.\d+\.\d+)"),
    "haproxy": (["haproxy", "-v"], r"HA-?Proxy version (\d+\.\d+\.\d+)"),
    "openvpn": (["openvpn", "--version"], r"OpenVPN (\d+\.\d+\.\d+)"),
}

_PAQUETES = [
    "openssl", "libssl3", "libssl3t64", "libssl1.1", "openssh-server", "openssh-client", "libgnutls30",
    "libgnutls30t64", "libgcrypt20", "nginx", "apache2", "haproxy", "openvpn", "wireguard-tools", "libnss3",
]


def version_tuple(v: str | None) -> tuple[int, ...] | None:
    if not v:
        return None
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return None


def versiones(reg: Registro) -> dict:
    out: dict[str, str] = {}
    for nombre, (cmd, patron) in _VERSION_CMDS.items():
        texto = reg.comando(cmd)
        if texto:
            m = re.search(patron, texto)
            if m:
                out["apache" if nombre == "apache_httpd" else nombre] = m.group(1)
    return out


def paquetes(reg: Registro) -> dict[str, str]:
    texto = reg.comando(["dpkg-query", "-W", "-f=${Package} ${Version}\\n", *_PAQUETES])
    if texto is None:
        texto = reg.comando(["rpm", "-q", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\\n", "openssl", "openssh-server",
                             "nginx", "httpd", "haproxy", "openvpn", "gnutls", "nss"])
    found = {}
    for line in (texto or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and not line.startswith(("dpkg-query", "package ")):
            found[parts[0]] = parts[1]
    return found


# ---------------------------------------------------------------------- puertos


def _hex_ip(h: str) -> str:
    raw = bytes.fromhex(h)
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, raw[::-1])
    # IPv6: cuatro palabras de 32 bits en orden del host (little-endian)
    words = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
    return socket.inet_ntop(socket.AF_INET6, words)


def parse_proc_net(texto: str) -> list[dict]:
    """Sockets en estado LISTEN (0A) de /proc/net/tcp o tcp6."""
    out = []
    for line in texto.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 10 or cols[3] != "0A":
            continue
        ip_hex, port_hex = cols[1].split(":")
        out.append({"ip": _hex_ip(ip_hex), "puerto": int(port_hex, 16), "inode": cols[9]})
    return out


def puertos(reg: Registro) -> list[dict]:
    listen = []
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        texto = reg.leer_texto(f, "puertos en escucha")
        if texto:
            listen += parse_proc_net(texto)
    return listen


def procesos_por_inode(reg: Registro, inodes: set[str]) -> dict[str, str]:
    """inode de socket -> nombre del proceso (solo los procesos visibles para el usuario)."""
    out: dict[str, str] = {}
    visibles = 0
    for pid_dir in glob.glob("/proc/[0-9]*"):
        try:
            fds = os.listdir(f"{pid_dir}/fd")
        except OSError:
            continue
        visibles += 1
        for fd in fds:
            try:
                link = os.readlink(f"{pid_dir}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:[") and link[8:-1] in inodes:
                try:
                    with open(f"{pid_dir}/comm") as f:
                        out[link[8:-1]] = f.read().strip()
                except OSError:
                    pass
    reg.add("procesos", "/proc/*/fd", f"{visibles} procesos visibles, {len(out)} sockets identificados")
    return out


def destino(ip: str) -> str:
    """A qué dirección conectarse para llegar a un socket que escucha en `ip`."""
    if ip == "0.0.0.0":
        return "127.0.0.1"
    if ip == "::":
        return "::1"
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return ip


def agrupar_servicios(listen: list[dict], procesos: dict[str, str]) -> list[dict]:
    """Un servicio por puerto; si escucha en varias direcciones, se elige la más accesible."""
    por_puerto: dict[int, dict] = {}
    for s in listen:
        item = por_puerto.setdefault(
            s["puerto"], {"puerto": s["puerto"], "direcciones": [], "proceso": procesos.get(s["inode"])}
        )
        if s["ip"] not in item["direcciones"]:
            item["direcciones"].append(s["ip"])
        item["proceso"] = item["proceso"] or procesos.get(s["inode"])
    for item in por_puerto.values():
        dirs = item["direcciones"]
        preferida = next((d for d in dirs if d in ("0.0.0.0", "::")), dirs[0])
        item["conectar_a"] = destino(preferida)
        # 0.0.0.0 / :: = todas las interfaces: es lo más expuesto, aunque para analizarlo
        # el agente se conecte por 127.0.0.1.
        item["expuesto"] = any(
            d in ("0.0.0.0", "::") or not ipaddress.ip_address(destino(d)).is_loopback for d in dirs
        )
    return sorted(por_puerto.values(), key=lambda x: x["puerto"])


# --------------------------------------------------------- detección de protocolo


def detectar_protocolo(ip: str, port: int, timeout: float = 2.5) -> str:
    """'ssh', 'tls' u 'otro'. Primero escucha (SSH habla primero), después intenta TLS."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(1.2)
            try:
                first = s.recv(64)
            except (socket.timeout, TimeoutError):
                first = b""
            if first.startswith(b"SSH-"):
                return "ssh"
            if first:  # el servidor habló primero y no es SSH (SMTP, FTP, base de datos...)
                return "otro"
    except OSError:
        return "cerrado"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:COMPLEMENTOFDEFAULT:@SECLEVEL=0")
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            with ctx.wrap_socket(raw):
                return "tls"
    except (ssl.SSLError, OSError):
        return "otro"


def detectar_todos(reg: Registro, servicios: list[dict], max_puertos: int) -> None:
    objetivo = servicios[:max_puertos]
    with ThreadPoolExecutor(max_workers=12) as pool:
        tipos = list(pool.map(lambda s: detectar_protocolo(s["conectar_a"], s["puerto"]), objetivo))
    for s, t in zip(objetivo, tipos):
        s["protocolo"] = t
        reg.conexion(f"{s['conectar_a']}:{s['puerto']}", f"detección de protocolo: {t}")
    for s in servicios[max_puertos:]:
        s["protocolo"] = "no analizado"


# ------------------------------------------------------------ claves de host SSH


def _ssh_pub_bits(tipo: str, blob_b64: str) -> int | None:
    try:
        blob = base64.b64decode(blob_b64)
    except ValueError:
        return None
    if tipo == "ssh-rsa":
        p = 0
        parts = []
        for _ in range(3):  # nombre, e, n
            n = struct.unpack("!I", blob[p : p + 4])[0]
            parts.append(blob[p + 4 : p + 4 + n])
            p += 4 + n
        return int.from_bytes(parts[2], "big").bit_length()
    return {"ssh-ed25519": 256, "ecdsa-sha2-nistp256": 256, "ecdsa-sha2-nistp384": 384,
            "ecdsa-sha2-nistp521": 521, "ssh-dss": 1024}.get(tipo)


def claves_host_ssh(reg: Registro) -> list[dict]:
    """Tipo y tamaño de las claves de host SSH, leyendo SOLO los archivos .pub."""
    out = []
    for path in sorted(glob.glob("/etc/ssh/ssh_host_*_key.pub")):
        texto = reg.leer_texto(path, "clave pública de host SSH")
        if not texto:
            continue
        parts = texto.split()
        if len(parts) >= 2:
            out.append({"archivo": path, "tipo": parts[0], "bits": _ssh_pub_bits(parts[0], parts[1])})
    return out


# ------------------------------------------------------------------- WireGuard


def interfaces_wireguard(reg: Registro) -> list[str]:
    """Detecta interfaces WireGuard sin leer su configuración (que contiene la clave privada)."""
    out = []
    for uevent in glob.glob("/sys/class/net/*/uevent"):
        try:
            if "DEVTYPE=wireguard" in Path(uevent).read_text():
                out.append(Path(uevent).parent.name)
        except OSError:
            continue
    reg.add("sistema", "/sys/class/net/*/uevent", f"interfaces WireGuard: {', '.join(out) or 'ninguna'}")
    return out
