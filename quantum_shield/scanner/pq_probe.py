"""Sonda TLS 1.3 de bajo nivel para detectar intercambio de claves poscuántico.

El OpenSSL que trae Python todavía no expone ML-KEM, así que el ClientHello se
arma a mano. La técnica: se ofrece un único grupo con la lista de key_share
vacía (RFC 8446 §4.2.8). Si el servidor soporta ese grupo responde con un
HelloRetryRequest que lo selecciona; si no, corta con una alerta.

No se completa el handshake ni se envía material criptográfico: es tan
inofensivo como el primer mensaje de cualquier navegador.
"""

from __future__ import annotations

import os
import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass

HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

# codepoint -> (nombre, familia)
GROUPS: dict[int, tuple[str, str]] = {
    0x11EC: ("X25519MLKEM768", "hybrid"),
    0x11EB: ("SecP256r1MLKEM768", "hybrid"),
    0x11ED: ("SecP384r1MLKEM1024", "hybrid"),
    0x0200: ("MLKEM512", "pq"),
    0x0201: ("MLKEM768", "pq"),
    0x0202: ("MLKEM1024", "pq"),
    0x6399: ("X25519Kyber768Draft00", "draft"),
    0x001D: ("x25519", "classic"),
    0x001E: ("x448", "classic"),
    0x0017: ("secp256r1", "classic"),
    0x0018: ("secp384r1", "classic"),
    0x0019: ("secp521r1", "classic"),
    0x0100: ("ffdhe2048", "classic"),
    0x0101: ("ffdhe3072", "classic"),
}

PQ_CANDIDATES = [0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x6399]
CLASSIC_OFFER = [0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x0100, 0x0101]
# Orden parecido al de un navegador moderno: híbrido primero, después clásicos.
MODERN_CLIENT_OFFER = [0x11EC, 0x001D, 0x0017, 0x0018]

ALERTS = {
    10: "unexpected_message",
    40: "handshake_failure",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    80: "internal_error",
    109: "missing_extension",
    112: "unrecognized_name",
}


@dataclass
class GroupProbe:
    outcome: str  # "selected" | "rejected" | "error"
    selected: str | None
    detail: str


def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def _vec16(data: bytes) -> bytes:
    return struct.pack("!H", len(data)) + data


def build_client_hello(sni: str | None, groups: list[int]) -> bytes:
    exts = b""
    if sni:
        name = sni.encode("idna")
        exts += _ext(0x0000, _vec16(b"\x00" + _vec16(name)))
    exts += _ext(0x000A, _vec16(b"".join(struct.pack("!H", g) for g in groups)))
    sig_algs = [0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]
    exts += _ext(0x000D, _vec16(b"".join(struct.pack("!H", s) for s in sig_algs)))
    exts += _ext(0x0010, _vec16(b"\x08http/1.1"))  # ALPN
    exts += _ext(0x002B, b"\x02\x03\x04")  # supported_versions: solo TLS 1.3
    exts += _ext(0x002D, b"\x01\x01")  # psk_key_exchange_modes
    exts += _ext(0x0033, _vec16(b""))  # key_share vacío -> fuerza HelloRetryRequest

    ciphers = b"".join(struct.pack("!H", c) for c in (0x1301, 0x1302, 0x1303))
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x20" + os.urandom(32)
        + _vec16(ciphers)
        + b"\x01\x00"
        + _vec16(exts)
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _vec16(handshake)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("el servidor cerró la conexión")
        buf += chunk
    return buf


def _read_first_handshake(sock: socket.socket) -> tuple[str, bytes]:
    hs = b""
    while True:
        ctype, _ver, length = struct.unpack("!BHH", _recv_exact(sock, 5))
        payload = _recv_exact(sock, length)
        if ctype == 21:
            return "alert", payload
        if ctype != 22:
            raise ValueError(f"registro TLS inesperado (tipo {ctype})")
        hs += payload
        if len(hs) >= 4:
            msg_len = int.from_bytes(hs[1:4], "big")
            if len(hs) >= 4 + msg_len:
                return "handshake", hs[: 4 + msg_len]


def _parse_server_hello(msg: bytes) -> tuple[bool, int, int | None]:
    if msg[0] != 2:
        raise ValueError("se esperaba un ServerHello")
    body = msg[4:]
    p = 2
    rnd = body[p : p + 32]
    p += 32
    p += 1 + body[p]  # session id
    p += 2 + 1  # cipher suite + compresión
    exts: dict[int, bytes] = {}
    if p + 2 <= len(body):
        end = p + 2 + struct.unpack("!H", body[p : p + 2])[0]
        p += 2
        while p + 4 <= end:
            t, ln = struct.unpack("!HH", body[p : p + 4])
            p += 4
            exts[t] = body[p : p + ln]
            p += ln
    version = 0x0303
    if len(exts.get(0x002B, b"")) >= 2:
        version = struct.unpack("!H", exts[0x002B][:2])[0]
    group = None
    if len(exts.get(0x0033, b"")) >= 2:
        group = struct.unpack("!H", exts[0x0033][:2])[0]
    return rnd == HRR_RANDOM, version, group


def probe_groups(ip: str, port: int, sni: str | None, groups: list[int], timeout: float = 6.0) -> GroupProbe:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(build_client_hello(sni, groups))
            kind, data = _read_first_handshake(s)
    except (socket.timeout, TimeoutError):
        return GroupProbe("error", None, "tiempo de espera agotado")
    except ConnectionError as exc:
        return GroupProbe("rejected", None, str(exc))
    except (OSError, ValueError, struct.error) as exc:
        return GroupProbe("error", None, str(exc))

    if kind == "alert":
        code = data[1] if len(data) > 1 else -1
        return GroupProbe("rejected", None, f"alerta {ALERTS.get(code, code)}")
    try:
        _is_hrr, version, group = _parse_server_hello(data)
    except (ValueError, IndexError, struct.error) as exc:
        return GroupProbe("error", None, f"respuesta no interpretable: {exc}")
    if version != 0x0304:
        return GroupProbe("rejected", None, "el servidor no negoció TLS 1.3")
    if group in groups:
        return GroupProbe("selected", GROUPS.get(group, (hex(group), ""))[0], "aceptado")
    return GroupProbe("rejected", None, "grupo no seleccionado")


def scan_pq(ip: str, port: int, sni: str | None) -> dict:
    """Prueba cada grupo poscuántico por separado y la preferencia del servidor."""
    with ThreadPoolExecutor(max_workers=8) as pool:
        pq_futures = {g: pool.submit(probe_groups, ip, port, sni, [g]) for g in PQ_CANDIDATES}
        classic_f = pool.submit(probe_groups, ip, port, sni, CLASSIC_OFFER)
        modern_f = pool.submit(probe_groups, ip, port, sni, MODERN_CLIENT_OFFER)

        groups = []
        for code, fut in pq_futures.items():
            name, family = GROUPS[code]
            res = fut.result()
            groups.append(
                {
                    "code": f"0x{code:04X}",
                    "name": name,
                    "family": family,
                    "supported": res.outcome == "selected",
                    "outcome": res.outcome,
                    "detail": res.detail,
                }
            )
        classic = classic_f.result()
        modern = modern_f.result()

    supported = [g for g in groups if g["supported"]]
    errors = [g for g in groups if g["outcome"] == "error"]
    return {
        "groups": groups,
        "hybrid_supported": any(g["family"] in ("hybrid", "pq") for g in supported),
        "draft_only": bool(supported) and all(g["family"] == "draft" for g in supported),
        "supported_names": [g["name"] for g in supported],
        "preferred_classic": classic.selected,
        "modern_client_choice": modern.selected,
        "inconclusive": len(errors) == len(groups),
        "classic_probe": asdict(classic),
    }
