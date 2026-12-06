"""ClientHello armado a mano y lectura del ServerHello / HelloRetryRequest."""

import struct

from quantum_shield.scanner.pq_probe import HRR_RANDOM, _parse_server_hello, build_client_hello


def _extensions(hello: bytes) -> dict[int, bytes]:
    body = hello[5 + 4 :]  # registro + encabezado de handshake
    p = 2 + 32
    p += 1 + body[p]
    p += 2 + struct.unpack("!H", body[p : p + 2])[0]
    p += 1 + body[p]
    end = p + 2 + struct.unpack("!H", body[p : p + 2])[0]
    p += 2
    exts = {}
    while p < end:
        t, ln = struct.unpack("!HH", body[p : p + 4])
        exts[t] = body[p + 4 : p + 4 + ln]
        p += 4 + ln
    return exts


def test_client_hello_ofrece_solo_el_grupo_pedido_y_key_share_vacio():
    hello = build_client_hello("ejemplo.com", [0x11EC])
    assert hello[0] == 0x16 and hello[5] == 0x01
    exts = _extensions(hello)
    assert exts[0x000A] == b"\x00\x02\x11\xec"  # supported_groups
    assert exts[0x0033] == b"\x00\x00"  # key_share vacío
    assert exts[0x002B] == b"\x02\x03\x04"  # solo TLS 1.3
    assert b"ejemplo.com" in exts[0x0000]  # SNI


def test_client_hello_sin_sni_para_ip():
    assert 0x0000 not in _extensions(build_client_hello(None, [0x001D]))


def _server_hello(random: bytes, group: int | None, version=0x0304) -> bytes:
    exts = struct.pack("!HHH", 0x002B, 2, version)
    if group is not None:
        exts += struct.pack("!HHH", 0x0033, 2, group)
    body = b"\x03\x03" + random + b"\x20" + b"\x00" * 32 + b"\x13\x01" + b"\x00" + struct.pack("!H", len(exts)) + exts
    return b"\x02" + len(body).to_bytes(3, "big") + body


def test_lee_hello_retry_request_que_elige_mlkem():
    assert _parse_server_hello(_server_hello(HRR_RANDOM, 0x11EC)) == (True, 0x0304, 0x11EC)


def test_lee_server_hello_tls12():
    is_hrr, version, group = _parse_server_hello(_server_hello(b"\x01" * 32, None, version=0x0303))
    assert (is_hrr, version, group) == (False, 0x0303, None)
