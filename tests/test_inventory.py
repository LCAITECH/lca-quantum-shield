"""Clasificación de algoritmos: cada uno en su familia de riesgo."""

import builders as b
import pytest

from quantum_shield.inventory import _parse_openssl_cipher, build_inventory


def rows(inv):
    return {r["algorithm"]: r for r in inv["rows"]}


@pytest.mark.parametrize(
    "suite,kex,cipher,mac",
    [
        ("TLS_AES_256_GCM_SHA384", None, "AES-256-GCM", "SHA384"),
        ("TLS_CHACHA20_POLY1305_SHA256", None, "ChaCha20-Poly1305", "SHA256"),
        ("ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE", "AES-128-GCM", "SHA256"),
        ("ECDHE-RSA-CHACHA20-POLY1305", "ECDHE", "ChaCha20-Poly1305", None),
        ("DHE-RSA-AES256-GCM-SHA384", "DHE", "AES-256-GCM", "SHA384"),
        ("AES128-GCM-SHA256", "RSA", "AES-128-GCM", "SHA256"),
        ("AES128-SHA", "RSA", "AES-128-CBC", "SHA"),
        ("DES-CBC3-SHA", "RSA", "3DES", "SHA"),
    ],
)
def test_separa_suites_tls(suite, kex, cipher, mac):
    assert _parse_openssl_cipher(suite) == {"kex": kex, "cipher": cipher, "mac": mac}


def test_sitio_poscuantico_con_ssh():
    inv = build_inventory(b.protocols(), b.pq(), b.cert(), b.ssh())
    r = rows(inv)
    assert r["ML-KEM-768 + X25519"]["family"] == "pq"
    assert set(r["ML-KEM-768 + X25519"]["where"]) == {"TLS 1.3", "SSH"}
    assert r["X25519 (ECDH)"]["family"] == "classic"
    assert r["ECDSA P-256"]["family"] == "classic"
    assert r["AES-256-GCM"]["family"] == "symmetric"
    assert r["SHA-256"]["family"] == "hash"
    assert r["Ed25519"]["family"] == "classic"


def test_un_algoritmo_aparece_una_sola_vez_con_todos_sus_lugares():
    inv = build_inventory(b.protocols(), b.pq(), b.cert(), b.ssh(kex=("curve25519-sha256",)))
    x = [r for r in inv["rows"] if r["algorithm"] == "X25519 (ECDH)"]
    assert len(x) == 1
    assert set(x[0]["where"]) == {"TLS 1.3", "TLS 1.2", "SSH"}


def test_aes128_tiene_margen_reducido():
    inv = build_inventory(b.protocols(tls13_cipher="TLS_AES_128_GCM_SHA256"), b.pq(), b.cert(), b.no_ssh())
    assert rows(inv)["AES-128-GCM"]["status"] == "Resistente (margen reducido)"


def test_servidor_viejo_tiene_algoritmos_rotos():
    inv = build_inventory(
        b.protocols(tls13=False, tls12_cipher="AES128-SHA", weak_cipher="DES-CBC3-SHA"),
        b.pq(supported=()),
        b.cert("RSA", 1024, None, "sha1"),
        b.ssh(kex=("diffie-hellman-group1-sha1",), hostkeys=("ssh-rsa",), ciphers=("3des-cbc",)),
    )
    r = rows(inv)
    for name in ("3DES", "SHA-1", "RSA 1024", "RSA con SHA-1", "DH con SHA-1"):
        assert r[name]["family"] == "broken", name
        assert r[name]["priority"] == "Inmediata"
    assert r["Transporte de clave RSA"]["family"] == "classic"


def test_ntru_prime_es_poscuantico_pero_se_aclara():
    inv = build_inventory(b.protocols(), b.pq(), b.cert(), b.ssh(kex=("sntrup761x25519-sha512@openssh.com",)))
    r = rows(inv)["NTRU Prime + X25519"]
    assert r["family"] == "pq"
    assert "NIST" in r["note"]


def test_orden_de_urgencia():
    inv = build_inventory(
        b.protocols(weak_cipher="DES-CBC3-SHA"), b.pq(), b.cert(), b.ssh(kex=("mlkem768x25519-sha256", "curve25519-sha256"))
    )
    order = {"broken": 0, "classic": 1, "symmetric": 2, "hash": 3, "pq": 4}
    fams = [order[r["family"]] for r in inv["rows"]]
    assert fams == sorted(fams)


def test_contadores_coinciden_con_filas():
    inv = build_inventory(b.protocols(), b.pq(), b.cert(), b.ssh())
    assert sum(inv["counts"].values()) == len(inv["rows"])


@pytest.mark.parametrize("hash_,nombre", [("sha1", "SHA-1"), ("md5", "MD5")])
def test_firma_rota_del_certificado_nunca_figura_como_resistente(hash_, nombre):
    """El certificado nombra el hash en minúsculas ("sha1"): antes quedaba como «Resistente»."""
    inv = build_inventory(b.protocols(), b.pq(), b.cert(hash_=hash_), b.no_ssh())
    filas = {r["algorithm"]: r for r in inv["rows"]}
    assert filas[nombre]["family"] == "broken"
    assert hash_ not in filas


def test_el_borrador_kyber_no_figura_como_destino():
    inv = build_inventory(b.protocols(), b.pq(supported=("X25519MLKEM768", "X25519Kyber768Draft00")), b.cert(), b.no_ssh())
    filas = {r["algorithm"]: r for r in inv["rows"]}
    borrador = filas["Kyber-768 + X25519 (borrador)"]
    assert (borrador["status"], borrador["priority"]) == ("Borrador retirado", "Reemplazar")
    assert filas["ML-KEM-768 + X25519"]["priority"] == "Destino"


def test_el_segundo_certificado_entra_al_inventario():
    cert = {**b.cert(), "alternate": b.cert("RSA", 2048, None)}
    filas = {r["algorithm"]: r for r in build_inventory(b.protocols(), b.pq(), cert, b.no_ssh())["rows"]}
    assert filas["ECDSA P-256"]["where"] == ["Certificado"]
    assert filas["RSA 2048"]["where"] == ["Segundo certificado"]
    assert "Firma del segundo certificado" in filas["SHA-256"]["where"]
