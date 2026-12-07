"""Laboratorio simulado: el motor completo contra servidores locales conocidos.

Escenarios:
  viejo  -> TLS 1.0 a 1.2, RSA-1024 con SHA-1, transporte RSA preferido, 3DES, SSH con SHA-1
  actual -> TLS 1.2 y 1.3, ECDSA P-256, sin poscuántico, SSH con NTRU Prime
Más la sonda poscuántica contra un respondedor que acepta X25519MLKEM768.
"""

import asyncio
import ssl

import pytest
from labsim import FakePQResponder, FakeSSHServer, FakeTLS12Responder, TLSServer, make_cert

from quantum_shield.engine import run_scan
from quantum_shield.scanner.legacy_probe import probe_weak_ciphers
from quantum_shield.scanner.pq_probe import scan_pq
from quantum_shield.scanner.tls_probe import probe_certificate


def _scan(host, tls, ssh):
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("LCA_ALLOW_PRIVATE", "1")  # el laboratorio vive en 127.0.0.1
        return asyncio.run(run_scan(f"{host}:{tls.port}", address="127.0.0.1", ssh_port=ssh.port))


def _ids(r):
    return {f["id"]: f["severity"] for f in r["findings"]}


def _inv(r):
    return {row["algorithm"]: row["family"] for row in r["inventory"]["rows"]}


@pytest.fixture(scope="module")
def viejo(tmp_path_factory):
    folder = tmp_path_factory.mktemp("viejo")
    # cryptography ya no firma con SHA-1; esa variante la cubre el laboratorio Docker.
    cert = make_cert(folder, "viejo.lab.test", "rsa1024", days=825)
    tls = TLSServer(
        cert, ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_2, "AES128-SHA:DES-CBC3-SHA:ECDHE-RSA-AES128-SHA:@SECLEVEL=0"
    )
    ssh = FakeSSHServer(
        "SSH-2.0-OpenSSH_7.4",
        ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "curve25519-sha256"],
        ["ssh-rsa", "rsa-sha2-256"],
        ["3des-cbc", "aes128-ctr"],
    )
    yield _scan("viejo.lab.test", tls, ssh)
    tls.close()
    ssh.close()


@pytest.fixture(scope="module")
def actual(tmp_path_factory):
    folder = tmp_path_factory.mktemp("actual")
    cert = make_cert(folder, "actual.lab.test", "ecdsa", days=90)
    tls = TLSServer(
        cert,
        ssl.TLSVersion.TLSv1_2,
        ssl.TLSVersion.TLSv1_3,
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305",
    )
    ssh = FakeSSHServer(
        "SSH-2.0-OpenSSH_9.2",
        ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256"],
        ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"],
        ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
    )
    yield _scan("actual.lab.test", tls, ssh)
    tls.close()
    ssh.close()


# --------------------------------------------------------------- viejo


def test_viejo_detecta_versiones_reales(viejo):
    v = viejo["details"]["protocols"]["versions"]
    assert v == {"TLS 1.0": True, "TLS 1.1": True, "TLS 1.2": True, "TLS 1.3": False}


def test_viejo_lee_el_certificado_aunque_sea_debil(viejo):
    c = viejo["details"]["cert"]
    assert c["available"], c.get("error")
    assert (c["key_type"], c["key_bits"]) == ("RSA", 1024)


def test_viejo_hallazgos(viejo):
    f = _ids(viejo)
    assert f["no-tls13"] == "critical"
    assert f["rsa-kex-preferred"] == "critical"
    assert f["cert-weak-key"] == "critical"
    assert f["legacy-tls"] == "high"
    # El OpenSSL de Python no puede servir 3DES: ese caso se prueba con el respondedor
    # falso (más abajo) y con el laboratorio Docker.
    assert f["ssh-pq-missing"] == "high"
    assert f["ssh-weak"] == "medium"
    assert f["cert-manual"] == "low"


def test_viejo_nota_e(viejo):
    assert viejo["score"]["grade"] == "E"
    assert viejo["score"]["total"] < 30


def test_viejo_inventario(viejo):
    inv = _inv(viejo)
    for name in ("RSA 1024", "SHA-1", "RSA con SHA-1", "DH con SHA-1"):
        assert inv.get(name) == "broken", name
    assert inv["3DES"] == "broken"  # anunciado por el SSH del escenario
    assert inv["Transporte de clave RSA"] == "classic"


# -------------------------------------------------------------- actual


def test_actual_detecta_versiones(actual):
    v = actual["details"]["protocols"]["versions"]
    assert v == {"TLS 1.0": False, "TLS 1.1": False, "TLS 1.2": True, "TLS 1.3": True}


def test_actual_hallazgos(actual):
    f = _ids(actual)
    assert f["pq-kex-missing"] == "high"  # tiene TLS 1.3 pero no híbrido
    assert f["cert-untrusted"] == "high"  # autofirmado
    assert f["cert-classic-signature"] == "medium"
    assert f["ssh-pq-ok"] == "ok"
    for ausente in ("no-tls13", "legacy-tls", "rsa-kex", "rsa-kex-preferred", "weak-ciphers", "cert-weak-key"):
        assert ausente not in f, ausente


def test_actual_puntaje(actual):
    cats = {c["id"]: c["score"] for c in actual["score"]["categories"]}
    assert cats == {"kex": 0, "protocols": 15, "pfs": 10, "cert": 17, "symmetric": 5, "ssh": 15}
    assert actual["score"]["total"] == 62
    assert actual["score"]["grade"] == "C"


def test_actual_inventario(actual):
    inv = _inv(actual)
    assert inv["ECDSA P-256"] == "classic"
    assert inv["NTRU Prime + X25519"] == "pq"
    assert "3DES" not in inv


def test_comparador_del_laboratorio(actual):
    import sys
    from pathlib import Path

    lab = Path(__file__).resolve().parent.parent / "lab"
    if not (lab / "run_lab.py").exists():
        pytest.skip("la carpeta lab/ no está disponible (por ejemplo, dentro del contenedor)")
    sys.path.insert(0, str(lab))
    import run_lab

    esperado = {
        "nota": "C",
        "versiones": {"TLS 1.3": True, "TLS 1.0": False},
        "hallazgos": {"pq-kex-missing": "high", "ssh-pq-ok": "ok"},
        "no_deben_aparecer": ["legacy-tls"],
        "inventario": {"ECDSA P-256": "classic"},
        "inventario_ausente": ["3DES"],
    }
    assert all(ok for ok, _ in run_lab.comparar(esperado, actual))

    # y tiene que detectar cuando algo NO coincide
    mal = {"nota": "A", "hallazgos": {"legacy-tls": "high"}, "inventario_ausente": ["ECDSA P-256"]}
    assert [ok for ok, _ in run_lab.comparar(mal, actual)] == [False, False, False]


# ---------------------------------------------------- cifrados rotos


@pytest.mark.parametrize(
    "suite,name",
    [(0x000A, "DES-CBC3-SHA"), (0xC012, "ECDHE-RSA-DES-CBC3-SHA"), (0x0005, "RC4-SHA"), (0x0002, "NULL-SHA")],
)
def test_sonda_detecta_cifrados_rotos(suite, name):
    srv = FakeTLS12Responder([suite])
    try:
        r = probe_weak_ciphers("127.0.0.1", srv.port, "viejo.lab.test")
    finally:
        srv.close()
    assert r == {"supported": True, "cipher": name, "detail": "aceptado"}


def test_sonda_de_cifrados_rotos_contra_servidor_sano():
    srv = FakeTLS12Responder([0xC02F])  # solo ECDHE-RSA-AES128-GCM-SHA256
    try:
        r = probe_weak_ciphers("127.0.0.1", srv.port, "actual.lab.test")
    finally:
        srv.close()
    assert not r["supported"]


def test_servidor_viejo_real_sin_3des_no_se_marca(viejo):
    # el servidor Python del escenario no tiene 3DES: no debe haber falso positivo
    assert not viejo["details"]["protocols"]["weak_ciphers"]


# --------------------------------------------------------- poscuántico


def test_sonda_poscuantica_detecta_hibrido():
    srv = FakePQResponder([0x11EC])
    try:
        r = scan_pq("127.0.0.1", srv.port, "pq.lab.test")
    finally:
        srv.close()
    assert r["hybrid_supported"]
    assert r["supported_names"] == ["X25519MLKEM768"]
    assert r["modern_client_choice"] == "X25519MLKEM768"
    assert r["preferred_classic"] is None  # el respondedor solo acepta el híbrido


def test_sonda_poscuantica_contra_servidor_sin_mlkem(actual):
    # el servidor "actual" es OpenSSL 3.0: rechaza todos los grupos poscuánticos
    groups = actual["details"]["pq"]["groups"]
    assert not any(g["supported"] for g in groups)
    assert all(g["outcome"] == "rejected" for g in groups)


# ----------------------------------------------------- certificados duales


@pytest.mark.parametrize("maxima", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_detecta_el_segundo_certificado(tmp_path, maxima):
    ecdsa = make_cert(tmp_path, "dual.lab.test", "ecdsa", days=90)
    (tmp_path / "rsa").mkdir()
    rsa = make_cert(tmp_path / "rsa", "dual.lab.test", "rsa2048", days=90)
    srv = TLSServer(ecdsa, ssl.TLSVersion.TLSv1_2, maxima,
                    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256", extra_cert=rsa)
    try:
        c = probe_certificate("127.0.0.1", srv.port, "dual.lab.test")
    finally:
        srv.close()
    assert {c["key_type"], c["alternate"]["key_type"]} == {"ECDSA", "RSA"}


@pytest.mark.parametrize("tipo,suite", [("ecdsa", "ECDHE-ECDSA-AES128-GCM-SHA256"), ("rsa2048", "ECDHE-RSA-AES128-GCM-SHA256")])
def test_con_un_solo_certificado_no_inventa_otro(tmp_path, tipo, suite):
    srv = TLSServer(make_cert(tmp_path, "uno.lab.test", tipo, days=90), ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3, suite)
    try:
        c = probe_certificate("127.0.0.1", srv.port, "uno.lab.test")
    finally:
        srv.close()
    assert c["available"] and "alternate" not in c
