"""Resultados de sondas armados a mano, para probar el motor sin red."""

from __future__ import annotations


def protocols(
    tls13=True,
    tls12=True,
    tls11=False,
    tls10=False,
    tls13_cipher="TLS_AES_256_GCM_SHA384",
    tls12_cipher="ECDHE-ECDSA-AES128-GCM-SHA256",
    rsa_key_transport=False,
    weak_cipher=None,
):
    best = tls13_cipher if tls13 else (tls12_cipher if tls12 else None)
    bits = 256 if best and any(k in best for k in ("AES_256", "AES256", "CHACHA")) else 128
    return {
        "versions": {"TLS 1.0": tls10, "TLS 1.1": tls11, "TLS 1.2": tls12, "TLS 1.3": tls13},
        "any_supported": any([tls10, tls11, tls12, tls13]),
        "tls13_cipher": tls13_cipher if tls13 else None,
        "tls12_cipher": tls12_cipher if tls12 else None,
        "tls12_forward_secrecy": None if not tls12 else tls12_cipher.startswith(("ECDHE", "DHE")),
        "rsa_key_transport": rsa_key_transport,
        "rsa_key_transport_cipher": "AES128-GCM-SHA256" if rsa_key_transport else None,
        "weak_ciphers": weak_cipher is not None,
        "weak_cipher": weak_cipher,
        "best_cipher": best,
        "best_bits": bits if best else None,
        "errors": {},
    }


def pq(supported=("X25519MLKEM768",), preferred_classic="x25519", modern_choice=None, inconclusive=False):
    names = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024", "X25519Kyber768Draft00"]
    family = {"MLKEM768": "pq", "MLKEM1024": "pq", "X25519Kyber768Draft00": "draft"}
    groups = [
        {
            "code": "0x0000",
            "name": n,
            "family": family.get(n, "hybrid"),
            "supported": n in supported,
            "outcome": "error" if inconclusive else ("selected" if n in supported else "rejected"),
            "detail": "",
        }
        for n in names
    ]
    sup = [g for g in groups if g["supported"]]
    if modern_choice is None:
        modern_choice = "X25519MLKEM768" if "X25519MLKEM768" in supported else preferred_classic
    return {
        "groups": groups,
        "hybrid_supported": any(g["family"] in ("hybrid", "pq") for g in sup),
        "draft_only": bool(sup) and all(g["family"] == "draft" for g in sup),
        "supported_names": [g["name"] for g in sup],
        "preferred_classic": preferred_classic,
        "modern_client_choice": modern_choice,
        "inconclusive": inconclusive,
    }


def cert(key_type="ECDSA", key_bits=256, curve="P-256", hash_="sha256", validity=90, days_left=60, trusted=True):
    return {
        "available": True,
        "subject": "ejemplo.com",
        "issuer": "CA de prueba",
        "key_type": key_type,
        "key_bits": key_bits,
        "curve": curve,
        "signature_algorithm": f"{'ecdsa' if key_type == 'ECDSA' else 'rsa'}-with-{hash_}",
        "signature_hash": hash_,
        "validity_days": validity,
        "days_left": days_left,
        "trusted": trusted,
        "trust_error": None if trusted else "self-signed certificate",
    }


def no_ssh():
    return {"port": 22, "reachable": False, "status": "Puerto cerrado"}


def ssh(
    kex=("mlkem768x25519-sha256", "curve25519-sha256"),
    hostkeys=("ssh-ed25519", "rsa-sha2-512"),
    ciphers=("chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"),
):
    from quantum_shield.scanner.ssh_probe import PQ_KEX, WEAK_CIPHERS, WEAK_HOSTKEY, WEAK_KEX

    kex, hostkeys, ciphers = list(kex), list(hostkeys), list(ciphers)
    return {
        "port": 22,
        "reachable": True,
        "is_ssh": True,
        "status": "SSH expuesto",
        "banner": "SSH-2.0-OpenSSH_test",
        "kex": kex,
        "hostkeys": hostkeys,
        "ciphers": ciphers,
        "pq_kex": [k for k in kex if k in PQ_KEX],
        "pq_preferred": bool(kex) and kex[0] in PQ_KEX,
        "weak_kex": [k for k in kex if k in WEAK_KEX],
        "weak_hostkeys": [h for h in hostkeys if h in WEAK_HOSTKEY],
        "weak_ciphers": [c for c in ciphers if c in WEAK_CIPHERS],
    }


def pem(name="portal.ejemplo.com", desde=-1, hasta=90, *, ca=False, firmante=None, key=None, sans=True):
    """Certificado real en PEM para la revisión a mano. desde/hasta: días respecto de hoy.

    firmante: (nombre, clave) de quien lo firma; sin firmante queda autofirmado.
    """
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = key or ec.generate_private_key(ec.SECP256R1())
    sujeto = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    emisor = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, firmante[0])]) if firmante else sujeto
    ahora = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(sujeto).issuer_name(emisor).public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(ahora + dt.timedelta(days=desde)).not_valid_after(ahora + dt.timedelta(days=hasta))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
    cert = b.sign(firmante[1] if firmante else key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM).decode()
