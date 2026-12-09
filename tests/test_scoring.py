"""Puntaje y hallazgos: cada regla de la metodología, con escenarios exactos."""

import builders as b
import pytest

from quantum_shield.scoring import PLAIN, SNIPPETS, evaluate


def ids(result):
    return {f["id"] for f in result["findings"]}


def sev(result, fid):
    return next(f["severity"] for f in result["findings"] if f["id"] == fid)


def cat(result, cid):
    return next(c for c in result["score"]["categories"] if c["id"] == cid)


def test_sitio_poscuantico_sin_ssh_saca_a():
    r = evaluate(b.protocols(), b.pq(), b.cert(), b.no_ssh())
    assert r["score"]["grade"] == "A"
    assert cat(r, "kex")["score"] == 35
    assert not cat(r, "ssh")["applicable"]
    assert "pq-kex-ok" in ids(r)
    assert r["counts"]["critical"] == 0


def test_sin_ssh_se_normaliza_sobre_85_puntos():
    r = evaluate(b.protocols(), b.pq(), b.cert(), b.no_ssh())
    applicable = [c for c in r["score"]["categories"] if c["applicable"]]
    got = sum(c["score"] for c in applicable)
    assert sum(c["max"] for c in applicable) == 85
    assert r["score"]["total"] == round(100 * got / 85)


def test_sin_hibrido_con_tls13_es_alto():
    r = evaluate(b.protocols(), b.pq(supported=()), b.cert(), b.no_ssh())
    assert sev(r, "pq-kex-missing") == "high"
    assert cat(r, "kex")["score"] == 0


def test_sin_tls13_es_critico_y_limita_a_49():
    r = evaluate(b.protocols(tls13=False), b.pq(supported=()), b.cert(), b.no_ssh())
    assert sev(r, "no-tls13") == "critical"
    assert sev(r, "pq-kex-missing") == "critical"
    assert r["score"]["total"] <= 49


def test_borrador_kyber_solo_da_10_puntos():
    r = evaluate(b.protocols(), b.pq(supported=("X25519Kyber768Draft00",)), b.cert(), b.no_ssh())
    assert cat(r, "kex")["score"] == 10
    assert sev(r, "pq-draft") == "high"


def test_sondas_sin_respuesta_no_penalizan():
    r = evaluate(b.protocols(), b.pq(supported=(), inconclusive=True), b.cert(), b.no_ssh())
    assert not cat(r, "kex")["applicable"]
    assert "pq-inconclusive" in ids(r)


def test_sin_comprobar_lo_poscuantico_nunca_dice_preparado():
    r = evaluate(b.protocols(), b.pq(supported=(), inconclusive=True), b.cert(), b.no_ssh())
    assert (r["score"]["total"], r["score"]["grade"], r["score"]["label"]) == (69, "C", "Sin comprobar")
    assert "No se pudo comprobar" in r["score"]["headline"]
    assert r["summary"].startswith("No pudimos comprobar")


@pytest.mark.parametrize("hash_", ["sha1", "md5"])
def test_certificado_con_firma_rota_es_hallazgo(hash_):
    r = evaluate(b.protocols(), b.pq(), b.cert(hash_=hash_), b.no_ssh())
    assert sev(r, "cert-weak-hash") == "high"


def test_clave_dsa_corta_es_critica():
    r = evaluate(b.protocols(), b.pq(), b.cert("DSA", 1024, None), b.no_ssh())
    assert sev(r, "cert-weak-key") == "critical"
    assert r["score"]["total"] <= 49


def test_servidor_que_prefiere_clasico_teniendo_hibrido():
    r = evaluate(b.protocols(), b.pq(modern_choice="x25519"), b.cert(), b.no_ssh())
    assert sev(r, "pq-not-preferred") == "low"


@pytest.mark.parametrize("legacy,expected", [((False, False), 15), ((True, False), 12), ((True, True), 9)])
def test_protocolos_viejos_restan_3_cada_uno(legacy, expected):
    r = evaluate(b.protocols(tls10=legacy[0], tls11=legacy[1]), b.pq(), b.cert(), b.no_ssh())
    assert cat(r, "protocols")["score"] == expected
    assert ("legacy-tls" in ids(r)) == any(legacy)


def test_transporte_rsa_preferido_es_critico():
    r = evaluate(b.protocols(tls12_cipher="AES128-SHA"), b.pq(), b.cert(), b.no_ssh())
    assert cat(r, "pfs")["score"] == 0
    assert sev(r, "rsa-kex-preferred") == "critical"


def test_transporte_rsa_opcional_es_medio():
    r = evaluate(b.protocols(rsa_key_transport=True), b.pq(), b.cert(), b.no_ssh())
    assert cat(r, "pfs")["score"] == 5
    assert sev(r, "rsa-kex") == "medium"


def test_cifrados_rotos_anulan_simetrico():
    r = evaluate(b.protocols(weak_cipher="DES-CBC3-SHA"), b.pq(), b.cert(), b.no_ssh())
    assert cat(r, "symmetric")["score"] == 0
    assert sev(r, "weak-ciphers") == "high"


def test_aes128_resta_un_punto_de_simetrico():
    r = evaluate(b.protocols(tls13_cipher="TLS_AES_128_GCM_SHA256"), b.pq(), b.cert(), b.no_ssh())
    assert cat(r, "symmetric")["score"] == 4


def test_certificado_rsa_1024_es_critico():
    r = evaluate(b.protocols(), b.pq(), b.cert("RSA", 1024, None, "sha1", 825), b.no_ssh())
    assert sev(r, "cert-weak-key") == "critical"
    assert cat(r, "cert")["score"] == 3  # solo suma por ser de confianza


def test_certificado_ideal_suma_20():
    r = evaluate(b.protocols(), b.pq(), b.cert(), b.no_ssh())
    assert cat(r, "cert")["score"] == 20


def test_certificado_que_vence_pronto_y_vencido():
    soon = evaluate(b.protocols(), b.pq(), b.cert(days_left=5), b.no_ssh())
    gone = evaluate(b.protocols(), b.pq(), b.cert(days_left=-3), b.no_ssh())
    assert sev(soon, "cert-expiring") == "high"
    assert sev(gone, "cert-expired") == "critical"


def test_certificado_autofirmado():
    r = evaluate(b.protocols(), b.pq(), b.cert(trusted=False), b.no_ssh())
    assert sev(r, "cert-untrusted") == "high"


def test_certificado_de_larga_duracion_sugiere_automatizar():
    r = evaluate(b.protocols(), b.pq(), b.cert(validity=397), b.no_ssh())
    assert sev(r, "cert-manual") == "low"


def test_firma_clasica_siempre_se_informa():
    r = evaluate(b.protocols(), b.pq(), b.cert(), b.no_ssh())
    assert sev(r, "cert-classic-signature") == "medium"


def test_ssh_poscuantico_limpio_suma_15():
    r = evaluate(b.protocols(), b.pq(), b.cert(), b.ssh())
    assert cat(r, "ssh")["score"] == 15
    assert "ssh-pq-ok" in ids(r)


def test_ssh_clasico_con_ssh_rsa():
    r = evaluate(
        b.protocols(), b.pq(), b.cert(), b.ssh(kex=("curve25519-sha256",), hostkeys=("ssh-rsa", "ssh-ed25519"))
    )
    assert cat(r, "ssh")["score"] == 0
    assert sev(r, "ssh-pq-missing") == "high"
    assert sev(r, "ssh-weak") == "medium"


def test_hallazgos_ordenados_por_gravedad():
    r = evaluate(b.protocols(tls13=False, tls10=True), b.pq(supported=()), b.cert(trusted=False), b.no_ssh())
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "ok": 4}
    sevs = [order[f["severity"]] for f in r["findings"]]
    assert sevs == sorted(sevs)


def test_todo_hallazgo_posible_tiene_explicacion_simple():
    """Ningún cliente debería ver un hallazgo sin la versión en palabras simples."""
    escenarios = [
        evaluate(b.protocols(), b.pq(), b.cert(), b.ssh()),
        evaluate(b.protocols(), b.pq(modern_choice="x25519"), b.cert(validity=397), b.no_ssh()),
        evaluate(b.protocols(), b.pq(supported=("X25519Kyber768Draft00",)), b.cert(days_left=5), b.no_ssh()),
        evaluate(b.protocols(), b.pq(supported=(), inconclusive=True), b.cert(days_left=-1), b.no_ssh()),
        evaluate(
            b.protocols(tls13=False, tls10=True, tls12_cipher="AES128-SHA", weak_cipher="DES-CBC3-SHA"),
            b.pq(supported=()),
            b.cert("RSA", 1024, None, "sha1", 825, trusted=False),
            b.ssh(kex=("diffie-hellman-group1-sha1",), hostkeys=("ssh-rsa",)),
        ),
        evaluate(b.protocols(rsa_key_transport=True), b.pq(), b.cert(), b.no_ssh()),
    ]
    from quantum_shield.certificate import analyze_pem

    escenarios.append(analyze_pem(b.pem(desde=5)))  # revisión a mano: autofirmado y todavía no válido
    vistos = {f["id"] for r in escenarios for f in r["findings"]}
    assert vistos == set(PLAIN), f"sin cubrir: {set(PLAIN) - vistos}, sin texto: {vistos - set(PLAIN)}"
    for r in escenarios:
        for f in r["findings"]:
            assert f["plain"], f["id"]


def test_las_configuraciones_sugeridas_existen():
    for group in SNIPPETS.values():
        for s in group:
            assert s["label"] and s["code"] and s["lang"]


def test_segundo_certificado_sano_no_cambia_el_puntaje():
    sin = evaluate(b.protocols(), b.pq(), b.cert(), b.no_ssh())
    con = evaluate(b.protocols(), b.pq(), {**b.cert(), "alternate": b.cert("RSA", 2048, None)}, b.no_ssh())
    assert con["score"]["total"] == sin["score"]["total"] and ids(con) == ids(sin)
    titulo = next(f["title"] for f in con["findings"] if f["id"] == "cert-classic-signature")
    assert "ECDSA P-256 y RSA 2048 bits" in titulo


@pytest.mark.parametrize(
    "alternate,fid,severidad",
    [
        (dict(key_type="RSA", key_bits=1024, curve=None), "cert-weak-key", "critical"),
        (dict(hash_="sha1"), "cert-weak-hash", "high"),
        (dict(days_left=-3), "cert-expired", "critical"),
        (dict(days_left=5), "cert-expiring", "high"),
    ],
)
def test_problemas_del_segundo_certificado_no_quedan_ocultos(alternate, fid, severidad):
    cert = {**b.cert(), "alternate": b.cert(**alternate)}
    r = evaluate(b.protocols(), b.pq(), cert, b.no_ssh())
    assert sev(r, fid) == severidad
    assert [f["id"] for f in r["findings"]].count(fid) == 1
    assert all(f["plain"] for f in r["findings"])
