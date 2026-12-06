"""Sonda SSH: lee el banner y el KEXINIT del servidor (sin autenticarse).

El servidor anuncia sus algoritmos en el primer paquete después del
intercambio de versiones, así que alcanza con leer ese mensaje.
"""

from __future__ import annotations

import socket
import struct

PQ_KEX = {
    "mlkem768x25519-sha256": "ML-KEM-768 + X25519 (estándar, OpenSSH 9.9+)",
    "mlkem768nistp256-sha256": "ML-KEM-768 + P-256",
    "mlkem1024nistp384-sha384": "ML-KEM-1024 + P-384",
    "sntrup761x25519-sha512@openssh.com": "NTRU Prime + X25519 (OpenSSH 9.0+)",
    "sntrup761x25519-sha512": "NTRU Prime + X25519",
}

WEAK_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}
WEAK_HOSTKEY = {"ssh-dss", "ssh-rsa"}  # ssh-rsa = firma RSA con SHA-1
WEAK_CIPHERS = {"3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc"}


def probe_ssh(ip: str, port: int = 22, timeout: float = 4.0) -> dict:
    base = {"port": port, "reachable": False}
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            f = s.makefile("rb")
            banner = None
            for _ in range(20):
                line = f.readline(512)
                if not line:
                    break
                if line.startswith(b"SSH-"):
                    banner = line.strip().decode(errors="replace")
                    break
            if not banner:
                return {**base, "reachable": True, "is_ssh": False, "status": "El puerto responde pero no es SSH"}

            s.sendall(b"SSH-2.0-LCA_QuantumShield_0.1\r\n")
            packet_len, padding = struct.unpack("!IB", f.read(5))
            payload = f.read(packet_len - 1)[: packet_len - 1 - padding]
            if not payload or payload[0] != 20:
                return {**base, "reachable": True, "is_ssh": True, "banner": banner, "status": "KEXINIT no recibido"}

            p, lists = 17, []
            for _ in range(10):
                n = struct.unpack("!I", payload[p : p + 4])[0]
                p += 4
                lists.append([x for x in payload[p : p + n].decode(errors="replace").split(",") if x])
                p += n
    except ConnectionRefusedError:
        return {**base, "status": "Puerto cerrado"}
    except (socket.timeout, TimeoutError):
        return {**base, "status": "Sin respuesta (filtrado)"}
    except (OSError, struct.error, ValueError) as exc:
        return {**base, "status": f"Error: {exc}"[:160]}

    kex, hostkeys, ciphers = lists[0], lists[1], sorted(set(lists[2]) | set(lists[3]))
    kex_real = [k for k in kex if not k.startswith(("ext-info", "kex-strict"))]
    return {
        **base,
        "reachable": True,
        "is_ssh": True,
        "status": "SSH expuesto",
        "banner": banner,
        "kex": kex_real,
        "hostkeys": hostkeys,
        "ciphers": ciphers,
        "pq_kex": [k for k in kex_real if k in PQ_KEX],
        "pq_preferred": bool(kex_real) and kex_real[0] in PQ_KEX,
        "weak_kex": [k for k in kex_real if k in WEAK_KEX],
        "weak_hostkeys": [h for h in hostkeys if h in WEAK_HOSTKEY],
        "weak_ciphers": [c for c in ciphers if c in WEAK_CIPHERS],
    }
