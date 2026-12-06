"""Sonda TLS 1.2 de bajo nivel para cifrados rotos (3DES, RC4, NULL).

Muchas compilaciones modernas de OpenSSL (por ejemplo, la de Python en Windows) ya
no incluyen 3DES ni RC4: con ellas no se puede *pedir* esos cifrados y un servidor
que los acepta pasaría desapercibido. Por eso el ClientHello se arma a mano y se
mira qué suite elige el servidor en su ServerHello. No se completa el handshake.
"""

from __future__ import annotations

import os
import socket
import struct

from .pq_probe import ALERTS, _ext, _read_first_handshake, _vec16

# codepoint -> nombre al estilo OpenSSL (lo entiende inventory._parse_openssl_cipher)
WEAK_SUITES = {
    0x000A: "DES-CBC3-SHA",
    0x0016: "DHE-RSA-DES-CBC3-SHA",
    0xC012: "ECDHE-RSA-DES-CBC3-SHA",
    0xC008: "ECDHE-ECDSA-DES-CBC3-SHA",
    0x0005: "RC4-SHA",
    0x0004: "RC4-MD5",
    0xC011: "ECDHE-RSA-RC4-SHA",
    0xC007: "ECDHE-ECDSA-RC4-SHA",
    0x0002: "NULL-SHA",
    0x003B: "NULL-SHA256",
    0x0001: "NULL-MD5",
}


def build_tls12_client_hello(sni: str | None, suites: list[int]) -> bytes:
    exts = b""
    if sni:
        exts += _ext(0x0000, _vec16(b"\x00" + _vec16(sni.encode("idna"))))
    exts += _ext(0x000A, _vec16(b"".join(struct.pack("!H", g) for g in (0x001D, 0x0017, 0x0018, 0x0019))))
    exts += _ext(0x000B, b"\x01\x00")  # ec_point_formats: uncompressed
    sig_algs = [0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0201, 0x0203, 0x0804, 0x0805, 0x0806]
    exts += _ext(0x000D, _vec16(b"".join(struct.pack("!H", s) for s in sig_algs)))
    exts += _ext(0xFF01, b"\x00")  # renegotiation_info
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x00"
        + _vec16(b"".join(struct.pack("!H", s) for s in suites))
        + b"\x01\x00"
        + _vec16(exts)
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _vec16(handshake)


def _selected_suite(msg: bytes) -> int:
    if msg[0] != 2:
        raise ValueError("se esperaba un ServerHello")
    body = msg[4:]
    p = 2 + 32
    p += 1 + body[p]
    return struct.unpack("!H", body[p : p + 2])[0]


def probe_weak_ciphers(ip: str, port: int, sni: str | None, timeout: float = 6.0) -> dict:
    """Devuelve {'supported': bool, 'cipher': nombre | None, 'detail': str}."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(build_tls12_client_hello(sni, list(WEAK_SUITES)))
            kind, data = _read_first_handshake(s)
    except (socket.timeout, TimeoutError):
        return {"supported": False, "cipher": None, "detail": "tiempo de espera agotado"}
    except ConnectionError as exc:
        return {"supported": False, "cipher": None, "detail": str(exc)}
    except (OSError, ValueError, struct.error) as exc:
        return {"supported": False, "cipher": None, "detail": f"error: {exc}"}

    if kind == "alert":
        code = data[1] if len(data) > 1 else -1
        return {"supported": False, "cipher": None, "detail": f"alerta {ALERTS.get(code, code)}"}
    try:
        suite = _selected_suite(data)
    except (ValueError, IndexError, struct.error) as exc:
        return {"supported": False, "cipher": None, "detail": f"respuesta no interpretable: {exc}"}
    if suite in WEAK_SUITES:
        return {"supported": True, "cipher": WEAK_SUITES[suite], "detail": "aceptado"}
    return {"supported": False, "cipher": None, "detail": f"el servidor eligió otra suite (0x{suite:04X})"}
