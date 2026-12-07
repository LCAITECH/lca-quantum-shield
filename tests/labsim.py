"""Laboratorio simulado: servidores locales con configuraciones conocidas.

- TLSServer: servidor TLS real (OpenSSL de Python) con la configuración que se le pida.
- FakeSSHServer: anuncia un banner y un KEXINIT con los algoritmos que se le pidan.
- FakePQResponder: simula un servidor TLS 1.3 que acepta ML-KEM híbrido. Python todavía
  no trae ML-KEM, así que responde el HelloRetryRequest a mano.

Todo escucha en 127.0.0.1 en puertos aleatorios y se apaga al terminar la prueba.
"""

from __future__ import annotations

import datetime as dt
import os
import socket
import ssl
import struct
import threading
import warnings
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from quantum_shield.scanner.pq_probe import HRR_RANDOM


def make_cert(folder: Path, name: str, kind: str, days: int, hash_alg=hashes.SHA256) -> tuple[str, str]:
    """Certificado autofirmado. kind: 'rsa1024', 'rsa2048' o 'ecdsa'."""
    if kind.startswith("rsa"):
        key = rsa.generate_private_key(public_exponent=65537, key_size=int(kind[3:]))
    else:
        key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=days - 1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .sign(key, hash_alg())
    )
    cert_path, key_path = folder / f"{name}.crt", folder / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return str(cert_path), str(key_path)


class _Server:
    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._safe, args=(conn,), daemon=True).start()

    def _safe(self, conn):
        try:
            conn.settimeout(5)
            self.handle(conn)
        except Exception:  # noqa: BLE001 - un servidor de prueba no debe caerse por un cliente
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def handle(self, conn):  # pragma: no cover - se redefine
        raise NotImplementedError

    def close(self):
        self._stop = True
        self.sock.close()


class TLSServer(_Server):
    def __init__(self, cert: tuple[str, str], min_v, max_v, ciphers: str, server_preference=True, extra_cert=None):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.set_ciphers(ciphers)  # antes de cargar la clave: fija el nivel de seguridad
            ctx.minimum_version, ctx.maximum_version = min_v, max_v
            if server_preference:
                ctx.options |= ssl.OP_CIPHER_SERVER_PREFERENCE
            # Solo grupos clásicos: con OpenSSL 3.5+ el servidor aceptaría ML-KEM por
            # defecto y los escenarios "viejo" y "actual" dependerían de la máquina.
            ctx.set_ecdh_curve("prime256v1")
            ctx.load_cert_chain(*cert)
            if extra_cert:  # segundo certificado de otro tipo (ECDSA + RSA), como hacen nginx y las CDN
                ctx.load_cert_chain(*extra_cert)
        self.ctx = ctx
        super().__init__()

    def handle(self, conn):
        with self.ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(1)


class FakeSSHServer(_Server):
    def __init__(self, banner: str, kex, hostkeys, ciphers):
        self.banner = banner
        lists = [kex, hostkeys, ciphers, ciphers, ["hmac-sha2-256"], ["hmac-sha2-256"], ["none"], ["none"], [], []]
        payload = bytes([20]) + os.urandom(16)
        for items in lists:
            data = ",".join(items).encode()
            payload += struct.pack("!I", len(data)) + data
        payload += b"\x00" + b"\x00\x00\x00\x00"
        padding = 8 - ((len(payload) + 5) % 8) or 8
        padding += 8 if padding < 4 else 0
        self.packet = struct.pack("!IB", len(payload) + padding + 1, padding) + payload + b"\x00" * padding
        super().__init__()

    def handle(self, conn):
        conn.sendall(f"{self.banner}\r\n".encode())
        conn.recv(256)  # banner del cliente
        conn.sendall(self.packet)


class FakePQResponder(_Server):
    """Responde a un ClientHello TLS 1.3 como lo haría un servidor con ML-KEM híbrido."""

    def __init__(self, accepted_groups: list[int]):
        self.accepted = accepted_groups
        super().__init__()

    def handle(self, conn):
        header = conn.recv(5)
        length = struct.unpack("!H", header[3:5])[0]
        body = b""
        while len(body) < length:
            body += conn.recv(length - len(body))
        offered = self._offered_groups(body)
        chosen = next((g for g in self.accepted if g in offered), None)
        if chosen is None:
            conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")  # alerta handshake_failure
            return
        exts = struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHH", 0x0033, 2, chosen)
        hello = b"\x03\x03" + HRR_RANDOM + b"\x20" + b"\x00" * 32 + b"\x13\x01\x00" + struct.pack("!H", len(exts)) + exts
        msg = b"\x02" + len(hello).to_bytes(3, "big") + hello
        conn.sendall(b"\x16\x03\x03" + struct.pack("!H", len(msg)) + msg)

    @staticmethod
    def _offered_groups(handshake: bytes) -> list[int]:
        groups = _client_hello(handshake)["extensions"].get(0x000A, b"")[2:]
        return [struct.unpack("!H", groups[i : i + 2])[0] for i in range(0, len(groups), 2)]


class FakeTLS12Responder(_Server):
    """Simula un servidor TLS 1.2 que acepta ciertas suites (por ejemplo 3DES)."""

    def __init__(self, accepted_suites: list[int]):
        self.accepted = accepted_suites
        super().__init__()

    def handle(self, conn):
        header = conn.recv(5)
        length = struct.unpack("!H", header[3:5])[0]
        body = b""
        while len(body) < length:
            body += conn.recv(length - len(body))
        offered = _client_hello(body)["suites"]
        chosen = next((s for s in self.accepted if s in offered), None)
        if chosen is None:
            conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
            return
        hello = b"\x03\x03" + os.urandom(32) + b"\x00" + struct.pack("!H", chosen) + b"\x00"
        msg = b"\x02" + len(hello).to_bytes(3, "big") + hello
        conn.sendall(b"\x16\x03\x03" + struct.pack("!H", len(msg)) + msg)


def _client_hello(handshake: bytes) -> dict:
    """Separa un ClientHello (sin el encabezado de registro) en suites y extensiones."""
    p = 4 + 2 + 32
    p += 1 + handshake[p]  # session id
    n = struct.unpack("!H", handshake[p : p + 2])[0]
    suites = [struct.unpack("!H", handshake[p + 2 + i : p + 4 + i])[0] for i in range(0, n, 2)]
    p += 2 + n
    p += 1 + handshake[p]  # compresión
    end = p + 2 + struct.unpack("!H", handshake[p : p + 2])[0]
    p += 2
    exts = {}
    while p < end:
        t, ln = struct.unpack("!HH", handshake[p : p + 4])
        exts[t] = handshake[p + 4 : p + 4 + ln]
        p += 4 + ln
    return {"suites": suites, "extensions": exts}
