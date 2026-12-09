"""Revisión de un certificado pegado a mano, para lo que no se alcanza desde internet.

No se conecta a ningún lado ni guarda nada: solo lee bloques de certificado. Si el texto
trae una clave privada, no se procesa nada. La interfaz aplica el mismo filtro antes de
enviar; acá se repite porque la API se puede llamar directamente.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .inventory import build_inventory
from .scanner.tls_probe import analyze_certificate
from .scoring import SEVERITY_ORDER, _finding, certificate_findings

MAX_BYTES = 64_000
MAX_CERTS = 10
_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
_SECRET = re.compile(r"PRIVATE KEY|BEGIN OPENSSH|BEGIN PGP", re.IGNORECASE)


class CertificateError(Exception):
    """Error mostrable a quien pegó el certificado."""


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _read(text: str) -> tuple[dict, bool, bool, int]:
    """(datos del certificado, autofirmado, es una autoridad certificante, cuántos venían)."""
    if _SECRET.search(text):
        raise CertificateError(
            "Eso incluye una clave privada: no la procesamos ni la guardamos. Como ya viajó por la red, conviene "
            "reemplazarla. Para revisar, pegá solo el certificado."
        )
    blocks = _PEM_CERT.findall(text)
    if not blocks:
        raise CertificateError(
            "No encontramos un certificado. Pegá el bloque completo, desde -----BEGIN CERTIFICATE----- "
            "hasta -----END CERTIFICATE-----."
        )
    try:
        certs = [x509.load_pem_x509_certificate(b.encode("ascii")) for b in blocks[:MAX_CERTS]]
        leaf = next((c for c in certs if not _is_ca(c)), certs[0])  # si viene la cadena, el del sitio
        info = analyze_certificate(leaf.public_bytes(serialization.Encoding.DER))
        return info, leaf.issuer == leaf.subject, _is_ca(leaf), len(blocks)
    except Exception as exc:  # noqa: BLE001 - datos de cualquiera: nunca mostrar el detalle interno
        raise CertificateError("No pudimos leer ese certificado: puede estar incompleto o dañado.") from exc


def analyze_pem(text: str) -> dict:
    info, self_signed, is_ca, count = _read(text)
    info.update(available=True, trusted=None)  # la cadena no se puede comprobar sin conectarse

    findings = certificate_findings(info)
    now = datetime.now(timezone.utc)
    not_before = datetime.fromisoformat(info["not_before"])
    if not_before > now:
        findings.append(_finding(
            "cert-not-yet-valid", "high", "cert", "El certificado todavía no es válido",
            f"Empieza a valer el {not_before:%d/%m/%Y}.",
            "Los dispositivos lo rechazan hasta esa fecha. También pasa si el reloj de un equipo está mal.",
            "Revisar la fecha del certificado y la hora del equipo.",
        ))
    if self_signed and not is_ca:
        findings.append(_finding(
            "cert-self-signed", "high", "cert", "Certificado autofirmado",
            "Se firmó a sí mismo: no lo respalda ninguna autoridad certificante.",
            "Los navegadores y celulares muestran una advertencia, y la gente se acostumbra a aceptarla.",
            "Reemplazarlo por uno emitido por una autoridad reconocida, o por una autoridad interna instalada en los equipos.",
        ))
    findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])

    days = info["days_left"]
    if days < 0:
        status, headline = "expired", f"Venció hace {-days} día{'s' if days != -1 else ''}"
    elif not_before > now:
        status, headline = "future", "Todavía no es válido"
    elif days < 15:
        status, headline = "expiring", f"Vence en {days} día{'s' if days != 1 else ''}"
    else:
        status, headline = "valid", f"En fecha: vence en {days} días"

    return {
        "status": status,
        "headline": headline,
        "certificate": info,
        "self_signed": self_signed,
        "is_ca": is_ca,
        "certificates_in_text": count,
        "findings": findings,
        "inventory": build_inventory({}, {}, info, {"reachable": False}),
    }
