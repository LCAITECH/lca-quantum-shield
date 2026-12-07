"""Sondas TLS clásicas: versiones de protocolo, suites de cifrado y certificado."""

from __future__ import annotations

import socket
import ssl
import warnings
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from .legacy_probe import probe_weak_ciphers

TIMEOUT = 6.0

VERSIONS = [
    ("TLS 1.0", ssl.TLSVersion.TLSv1),
    ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
    ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
]


def _context(version: ssl.TLSVersion | None = None, ciphers: str | None = None) -> ssl.SSLContext:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if version is not None:
            ctx.minimum_version = version
            ctx.maximum_version = version
        if ciphers:
            ctx.set_ciphers(ciphers)
        elif version != ssl.TLSVersion.TLSv1_3:
            # Para saber si el servidor acepta una versión hay que ofrecerle todo lo que
            # podría hablar, incluidos cifrados débiles: si no, un servidor viejo que solo
            # tiene suites con SHA-1 parece "sin TLS 1.2" y sale mejor de lo que está.
            ctx.set_ciphers(LEGACY_CIPHERS)
    return ctx


LEGACY_CIPHERS = "ALL:COMPLEMENTOFDEFAULT:@SECLEVEL=0"


def _handshake(ip: str, port: int, sni: str | None, ctx: ssl.SSLContext):
    with socket.create_connection((ip, port), timeout=TIMEOUT) as raw:
        raw.settimeout(TIMEOUT)
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            return tls.version(), tls.cipher(), tls.getpeercert(binary_form=True)


def _try(ip, port, sni, ctx) -> dict:
    try:
        version, cipher, _ = _handshake(ip, port, sni, ctx)
        return {"supported": True, "version": version, "cipher": cipher[0], "bits": cipher[2]}
    except (ssl.SSLError, ConnectionError, socket.timeout, TimeoutError, OSError) as exc:
        return {"supported": False, "error": str(exc)[:160]}


def _forward_secret(cipher: str | None) -> bool | None:
    if not cipher:
        return None
    return cipher.startswith(("TLS_", "ECDHE", "DHE"))


def probe_protocols(ip: str, port: int, sni: str | None) -> dict:
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {name: pool.submit(_try, ip, port, sni, _context(v)) for name, v in VERSIONS}
        # TLS 1.2 con transporte de clave RSA (sin secreto perfecto hacia adelante).
        rsa_kex_f = pool.submit(_try, ip, port, sni, _context(ssl.TLSVersion.TLSv1_2, "kRSA:@SECLEVEL=0"))
        # 3DES/RC4/NULL con un saludo armado a mano: el OpenSSL local puede no tenerlos.
        weak_f = pool.submit(probe_weak_ciphers, ip, port, sni)
        versions = {name: f.result() for name, f in futures.items()}
        rsa_kex = rsa_kex_f.result()
        weak = weak_f.result()

    tls12 = versions["TLS 1.2"]
    tls13 = versions["TLS 1.3"]
    return {
        "versions": {k: v["supported"] for k, v in versions.items()},
        "any_supported": any(v["supported"] for v in versions.values()),
        "tls13_cipher": tls13.get("cipher"),
        "tls12_cipher": tls12.get("cipher"),
        "tls12_forward_secrecy": _forward_secret(tls12.get("cipher")),
        "rsa_key_transport": rsa_kex["supported"],
        "rsa_key_transport_cipher": rsa_kex.get("cipher"),
        "weak_ciphers": weak["supported"],
        "weak_cipher": weak.get("cipher"),
        "best_cipher": tls13.get("cipher") or tls12.get("cipher"),
        "best_bits": tls13.get("bits") or tls12.get("bits"),
        "errors": {k: v.get("error") for k, v in versions.items() if not v["supported"]},
    }


def _name_attr(name: x509.Name, oid) -> str | None:
    attrs = name.get_attributes_for_oid(oid)
    return str(attrs[0].value) if attrs else None


def analyze_certificate(der: bytes) -> dict:
    cert = x509.load_der_x509_certificate(der)
    key_type, key_bits, curve = "Desconocido", None, None
    try:
        pk = cert.public_key()
        if isinstance(pk, rsa.RSAPublicKey):
            key_type, key_bits = "RSA", pk.key_size
        elif isinstance(pk, ec.EllipticCurvePublicKey):
            curve = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(pk.curve.name, pk.curve.name)
            key_type, key_bits = "ECDSA", pk.key_size
        elif isinstance(pk, ed25519.Ed25519PublicKey):
            key_type, key_bits = "Ed25519", 256
        elif isinstance(pk, ed448.Ed448PublicKey):
            key_type, key_bits = "Ed448", 456
        elif isinstance(pk, dsa.DSAPublicKey):
            key_type, key_bits = "DSA", pk.key_size
    except (UnsupportedAlgorithm, ValueError):
        oid = getattr(cert, "public_key_algorithm_oid", None)
        key_type = (oid._name or oid.dotted_string) if oid else "Desconocido"

    try:
        hash_alg = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:  # firmas que la librería no conoce (por ejemplo, ML-DSA)
        hash_alg = None
    # cryptography < 42 no tiene las variantes *_utc (servidores con paquetes viejos)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)

    sans: list[str] = []
    try:
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(
            x509.DNSName
        )
    except x509.ExtensionNotFound:
        pass

    return {
        "subject": _name_attr(cert.subject, NameOID.COMMON_NAME) or (sans[0] if sans else None),
        "issuer": _name_attr(cert.issuer, NameOID.ORGANIZATION_NAME) or _name_attr(cert.issuer, NameOID.COMMON_NAME),
        "issuer_cn": _name_attr(cert.issuer, NameOID.COMMON_NAME),
        "key_type": key_type,
        "key_bits": key_bits,
        "curve": curve,
        "signature_algorithm": cert.signature_algorithm_oid._name,
        "signature_hash": hash_alg.name if hash_alg else None,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": (not_after - now).days,
        "validity_days": (not_after - not_before).days,
        "san_count": len(sans),
        "sans": sans[:8],
    }


def _legacy_any_version() -> ssl.SSLContext:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx = _context(ciphers=LEGACY_CIPHERS)
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    return ctx


def _alternate_certificate(ip: str, port: int, sni: str | None, main_der: bytes, key_type: str) -> dict | None:
    """El otro certificado del servidor, si presenta uno distinto a quien solo admite el otro tipo de firma.

    Muchos servidores y CDN tienen uno ECDSA y otro RSA. Se fuerza con TLS 1.2, donde las
    suites dicen qué firma admite el cliente: en un servidor solo TLS 1.3 no se puede forzar.
    """
    auth = "aECDSA" if key_type == "RSA" else "aRSA"
    try:
        _, _, der = _handshake(ip, port, sni, _context(ssl.TLSVersion.TLSv1_2, f"{auth}:@SECLEVEL=0"))
        return None if der is None or der == main_der else analyze_certificate(der)
    except (ssl.SSLError, OSError, ValueError):
        return None


def probe_certificate(ip: str, port: int, sni: str | None) -> dict:
    der, error = None, None
    # Primero como un cliente moderno; si el servidor solo habla cifrados o versiones
    # viejas, se reintenta aceptando todo para poder leer igual su certificado.
    for ctx in (_context(), _legacy_any_version()):
        try:
            _, _, der = _handshake(ip, port, sni, ctx)
            break
        except (ssl.SSLError, OSError) as exc:
            error = str(exc)[:200]
    if der is None:
        return {"available": False, "error": error}
    info = analyze_certificate(der)
    info["available"] = True
    alternate = _alternate_certificate(ip, port, sni, der, info["key_type"])
    if alternate:
        info["alternate"] = alternate

    # Validación real de la cadena contra el almacén del sistema.
    trusted, trust_error = False, None
    if sni:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((ip, port), timeout=TIMEOUT) as raw:
                with ctx.wrap_socket(raw, server_hostname=sni):
                    trusted = True
        except ssl.SSLCertVerificationError as exc:
            trust_error = exc.verify_message or str(exc)
        except (ssl.SSLError, OSError) as exc:
            trust_error = str(exc)[:160]
    else:
        # Sin nombre no se puede validar: queda "sin verificar" (None), no "no confiable".
        trusted, trust_error = None, "no verificado: objetivo sin nombre de host"
    info["trusted"] = trusted
    info["trust_error"] = trust_error
    return info
