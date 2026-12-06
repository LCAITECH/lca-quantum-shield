"""Lectura de configuraciones criptográficas: nginx, Apache, HAProxy, SSH y OpenVPN.

Solo se extraen las directivas que importan para el inventario. Cada directiva
guarda archivo y línea, para que el informe diga exactamente dónde cambiar algo.
"""

from __future__ import annotations

import glob
import re

from .registro import Registro

RUTAS = {
    "nginx": ["/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*",
              "/etc/nginx/snippets/*.conf"],
    "apache": ["/etc/apache2/apache2.conf", "/etc/apache2/sites-enabled/*", "/etc/apache2/mods-enabled/ssl.conf",
               "/etc/apache2/conf-enabled/*.conf", "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf"],
    "haproxy": ["/etc/haproxy/haproxy.cfg"],
    "sshd": ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf"],
    "openvpn": ["/etc/openvpn/*.conf", "/etc/openvpn/server/*.conf", "/etc/openvpn/client/*.conf"],
}

_NGINX = re.compile(r"(?<![\w-])(ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_certificate|ssl_conf_command)\s+([^;]+);")
_APACHE = re.compile(
    r"^\s*(SSLProtocol|SSLCipherSuite|SSLOpenSSLConfCmd|SSLCertificateFile)\s+(.+?)\s*$", re.IGNORECASE | re.MULTILINE
)
_HAPROXY = re.compile(
    r"^\s*(ssl-default-bind-options|ssl-default-bind-ciphers|ssl-default-bind-ciphersuites|ssl-default-bind-curves|bind)\s+(.+?)\s*$",
    re.MULTILINE,
)
_SSHD = re.compile(
    r"^\s*(KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|HostKey)\s+(.+?)\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_OPENVPN = re.compile(
    r"^\s*(cipher|data-ciphers|data-ciphers-fallback|tls-version-min|tls-cipher|auth|ecdh-curve)\s+(.+?)\s*$",
    re.MULTILINE,
)
_CANON = {k.lower(): k for k in ("KexAlgorithms", "Ciphers", "MACs", "HostKeyAlgorithms", "PubkeyAcceptedAlgorithms",
                                  "HostKey", "SSLProtocol", "SSLCipherSuite", "SSLOpenSSLConfCmd", "SSLCertificateFile")}


def _sin_comentarios(texto: str) -> str:
    # conserva la cantidad de líneas para poder informar el número de línea
    return "\n".join(line.split("#", 1)[0] for line in texto.split("\n"))


def _directivas(patron: re.Pattern, texto: str) -> list[dict]:
    limpio = _sin_comentarios(texto)
    out = []
    for m in patron.finditer(limpio):
        nombre = _CANON.get(m.group(1).lower(), m.group(1))
        valor = " ".join(m.group(2).split())
        out.append({"nombre": nombre, "valor": valor, "linea": limpio.count("\n", 0, m.start(1)) + 1})
    return out


PARSERS = {"nginx": _NGINX, "apache": _APACHE, "haproxy": _HAPROXY, "sshd": _SSHD, "openvpn": _OPENVPN}


def parse(servicio: str, texto: str) -> list[dict]:
    dirs = _directivas(PARSERS[servicio], texto)
    if servicio == "haproxy":
        # de las líneas "bind" solo interesan las que usan TLS
        dirs = [d for d in dirs if d["nombre"] != "bind" or " ssl" in f" {d['valor']}"]
    return dirs


def leer_configs(reg: Registro) -> list[dict]:
    out = []
    for servicio, patrones in RUTAS.items():
        vistos = set()
        for patron in patrones:
            for path in sorted(glob.glob(patron)):
                if path in vistos:
                    continue
                vistos.add(path)
                texto = reg.leer_config(path)
                if texto is None:
                    continue
                dirs = parse(servicio, texto)
                if dirs:
                    out.append({"servicio": servicio, "archivo": path, "directivas": dirs})
    return out


def rutas_de_certificados(configs: list[dict]) -> list[str]:
    """Certificados referenciados por las configuraciones (nunca las claves)."""
    rutas: list[str] = []
    for c in configs:
        for d in c["directivas"]:
            if d["nombre"] in ("ssl_certificate", "SSLCertificateFile"):
                rutas.append(d["valor"].strip("\"'"))
            elif c["servicio"] == "haproxy" and d["nombre"] == "bind":
                m = re.search(r"\bcrt\s+(\S+)", d["valor"])
                if m:
                    rutas.append(m.group(1))
    return [r for r in dict.fromkeys(rutas) if not r.startswith("$")]  # sin variables de nginx
