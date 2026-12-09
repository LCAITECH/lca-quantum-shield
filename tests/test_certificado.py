"""Revisión de un certificado a mano: qué informa, qué rechaza y qué sale del navegador."""

import base64
import importlib
import json
import shutil
import socket
import subprocess
from pathlib import Path

import builders as b
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from fastapi.testclient import TestClient

from quantum_shield.certificate import CertificateError, analyze_pem

APP_JS = Path(__file__).resolve().parent.parent / "quantum_shield" / "web" / "app.js"
CLAVE_PEM = "-----BEGIN PRIVATE KEY-----\nMIIBVAIBADANBg\n-----END PRIVATE KEY-----\n"


def _ids(r):
    return {f["id"]: f["severity"] for f in r["findings"]}


def _autoridad():
    clave = ec.generate_private_key(ec.SECP256R1())
    return ("Autoridad de prueba", clave)


def test_certificado_vencido():
    r = analyze_pem(b.pem(desde=-100, hasta=-10, firmante=_autoridad()))
    assert r["status"] == "expired" and r["headline"] in ("Venció hace 10 días", "Venció hace 11 días")
    assert _ids(r)["cert-expired"] == "critical" and "cert-self-signed" not in _ids(r)
    assert r["certificate"]["sans"] == ["portal.ejemplo.com"]
    assert {fila["algorithm"] for fila in r["inventory"]["rows"]} >= {"ECDSA P-256", "SHA-256"}
    assert r["certificate"]["trusted"] is None and "cert-untrusted" not in _ids(r)


def test_autofirmado_futuro_y_por_vencer():
    assert _ids(analyze_pem(b.pem()))["cert-self-signed"] == "high"
    futuro = analyze_pem(b.pem(desde=5, hasta=90))
    assert futuro["status"] == "future" and _ids(futuro)["cert-not-yet-valid"] == "high"
    assert analyze_pem(b.pem(hasta=6))["status"] == "expiring"


def test_clave_corta():
    chica = rsa.generate_private_key(65537, 1024)
    assert _ids(analyze_pem(b.pem(key=chica)))["cert-weak-key"] == "critical"


def test_con_la_cadena_pegada_elige_el_del_sitio():
    nombre, clave = _autoridad()
    raiz = b.pem(nombre, key=clave, ca=True, sans=False, hasta=3000)
    hoja = b.pem(firmante=(nombre, clave))
    r = analyze_pem(raiz + "\ntexto suelto\n" + hoja)
    assert r["certificate"]["subject"] == "portal.ejemplo.com" and not r["is_ca"] and r["certificates_in_text"] == 2
    sola = analyze_pem(raiz)
    assert sola["is_ca"] and "cert-self-signed" not in _ids(sola)  # una raíz es autofirmada por definición


@pytest.mark.parametrize("secreto", [CLAVE_PEM, "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n", "-----BEGIN RSA PRIVATE KEY-----\n"])
def test_con_una_clave_privada_no_se_procesa_nada(secreto):
    with pytest.raises(CertificateError, match="clave privada"):
        analyze_pem(b.pem() + secreto)


@pytest.mark.parametrize(
    "texto",
    ["", "hola", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", "-----BEGIN CERTIFICATE-----\nsin cierre"],
)
def test_basura_da_un_mensaje_claro(texto):
    with pytest.raises(CertificateError) as exc:
        analyze_pem(texto)
    assert "certificado" in str(exc.value) and "Error" not in str(exc.value)


def test_no_abre_conexiones(monkeypatch):
    def prohibido(*a, **k):
        raise AssertionError("la revisión a mano no debe conectarse")

    monkeypatch.setattr(socket, "create_connection", prohibido)
    monkeypatch.setattr(socket, "getaddrinfo", prohibido)
    assert analyze_pem(b.pem())["certificate"]["key_type"] == "ECDSA"


# ------------------------------------------------------------------------ API


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("LCA_PUBLIC", "1")
    monkeypatch.setenv("LCA_CORS_ORIGINS", "https://quantum.lcaitech.com")
    import quantum_shield.main as main

    yield TestClient(importlib.reload(main).app)
    monkeypatch.delenv("LCA_PUBLIC")
    monkeypatch.delenv("LCA_CORS_ORIGINS")
    importlib.reload(main)


def _post(api, cuerpo, **headers):
    return api.post("/api/certificate", content=cuerpo, headers={"Content-Type": "text/plain", **headers})


def test_api_revisa_y_permite_solo_al_sitio(api):
    r = _post(api, b.pem(), Origin="https://quantum.lcaitech.com")
    assert r.status_code == 200 and r.json()["certificate"]["subject"] == "portal.ejemplo.com"
    assert r.headers["access-control-allow-origin"] == "https://quantum.lcaitech.com"
    assert "access-control-allow-origin" not in _post(api, b.pem(), Origin="https://sitio-ajeno.com").headers


def test_api_rechaza_claves_y_textos_enormes(api):
    r = _post(api, CLAVE_PEM)
    assert r.status_code == 422 and "clave privada" in r.json()["detail"]
    assert _post(api, "x" * 70_000).status_code == 413


def test_api_tiene_tope_por_persona(api):
    for _ in range(20):
        assert _post(api, "nada").status_code == 422
    assert _post(api, "nada").status_code == 429


# ------------------------------------------------- lo que sale del navegador

SCRIPT = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const app = fs.readFileSync(process.argv[1], "utf8");
const casos = JSON.parse(fs.readFileSync(0, "utf8"));
const sandbox = {TextDecoder, btoa};
vm.createContext(sandbox);
vm.runInContext(app.slice(app.indexOf("const SECRET_RE"), app.indexOf("function certError(")), sandbox);
const {certificateBlocks, textFromFile} = sandbox;
const bytes = (nombre) => new Uint8Array(Buffer.from(casos[nombre], "base64"));

// Del texto pegado solo salen los bloques de certificado.
const enviado = certificateBlocks("password=secreto123\n" + casos.pem + "\ntoken: abc");
assert.ok(enviado.startsWith("-----BEGIN CERTIFICATE-----"));
assert.ok(!enviado.includes("secreto123") && !enviado.includes("abc"));
assert.throws(() => certificateBlocks(casos.pem + casos.clavePem), /clave privada/);
assert.throws(() => certificateBlocks("nada"), /No encontramos/);

// Archivos con claves: ni por el nombre ni por el contenido.
assert.throws(() => textFromFile("equipo.pfx", bytes("cert")), /claves privadas/);
for (const nombre of ["clave", "claveCifrada", "claveRsa", "claveEc", "pfx", "publica"]) {
  assert.throws(() => textFromFile("renombrado.cer", bytes(nombre)), /no parece un certificado/, nombre);
}
process.stdout.write(certificateBlocks(textFromFile("portal.cer", bytes("cert"))));
"""


def test_el_navegador_no_envia_claves(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node no está disponible para la prueba de comportamiento JS")
    der, pem_f = serialization.Encoding.DER, serialization.Encoding.PEM
    pkcs8, tradicional = serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.TraditionalOpenSSL
    sin = serialization.NoEncryption()
    clave_ec = ec.generate_private_key(ec.SECP256R1())
    clave_rsa = rsa.generate_private_key(65537, 2048)
    certificado = x509.load_pem_x509_certificate(b.pem(key=clave_ec).encode())
    crudos = {
        "cert": certificado.public_bytes(der),
        "clave": clave_ec.private_bytes(der, pkcs8, sin),
        "claveCifrada": clave_rsa.private_bytes(der, pkcs8, serialization.BestAvailableEncryption(b"clave")),
        "claveRsa": clave_rsa.private_bytes(der, tradicional, sin),
        "claveEc": clave_ec.private_bytes(der, tradicional, sin),
        "pfx": pkcs12.serialize_key_and_certificates(b"portal", clave_ec, certificado, None, sin),
        "publica": clave_rsa.public_key().public_bytes(der, serialization.PublicFormat.SubjectPublicKeyInfo),
    }
    casos = {k: base64.b64encode(v).decode() for k, v in crudos.items()}
    casos["pem"] = b.pem()
    casos["clavePem"] = clave_ec.private_bytes(pem_f, pkcs8, sin).decode()
    r = subprocess.run([node, "-e", SCRIPT, str(APP_JS)], input=json.dumps(casos), capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert analyze_pem(r.stdout)["certificate"]["subject"] == "portal.ejemplo.com"  # el DER convertido se entiende
