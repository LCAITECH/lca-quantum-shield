"""Consolidador: junta varios resultado.json en un informe de organización."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from quantum_shield.agente import consolidar as c
from quantum_shield.agente.analisis import analizar
from quantum_shield.agente.informe_consolidado import generar_html
from quantum_shield.agente.registro import Registro

MALICIOSO = "<script>alert(1)</script>"


def hallazgo(fid, severity="high", title=None, where=("puerto 443 (nginx)",), summary="algo"):
    return {"id": fid, "severity": severity, "title": title or fid, "plain": "simple", "summary": summary,
            "why": "porque sí", "action": "hacer algo", "where": list(where)}


def resultado(host="srv01", puntajes=(90,), hallazgos=(), algoritmos=(("ECDSA P-256", "classic"),), certs=(),
              inicio="2026-12-01T10:00:00+00:00", root=True):
    return {
        "agente": {"version": "1.0.0", "inicio": inicio},
        "sistema": {"host": host, "sistema": "Debian 13", "root": root},
        "versiones": {"openssl": "3.5.0"},
        "servicios": [{"puerto": 443 + i, "proceso": "nginx", "puntaje": p, "poscuantico": p >= 85}
                      for i, p in enumerate(puntajes)],
        "hallazgos": list(hallazgos),
        "inventario": {"rows": [{"algorithm": a, "function": "Firma / identidad", "family": f, "note": None}
                                for a, f in algoritmos]},
        "certificados": list(certs),
        "limitaciones": ["No cubre bases de datos."],
    }


def guardar(carpeta, nombre, datos):
    destino = carpeta / nombre
    destino.mkdir(parents=True)
    (destino / "resultado.json").write_text(
        datos if isinstance(datos, str) else json.dumps(datos), encoding="utf-8"
    )


def consolidado(tmp_path, *resultados):
    for i, r in enumerate(resultados):
        guardar(tmp_path, f"s{i}", r)
    servidores, rechazados, avisos = c.cargar([str(tmp_path)])
    return c.consolidar(servidores, "ACME", rechazados, avisos)


def test_la_nota_es_la_del_servidor_mas_debil(tmp_path):
    d = consolidado(tmp_path, resultado("bueno", (97, 96)), resultado("malo", (90, 20)), resultado("medio", (60,)))
    p = d["puntaje"]
    assert (p["total"], p["nota"], p["servidor_mas_debil"], p["promedio"]) == (20, "E", "malo", 59)
    assert p["por_nota"] == {"A": 1, "B": 0, "C": 1, "D": 0, "E": 1}
    assert [s["nombre"] for s in d["servidores"]] == ["malo", "medio", "bueno"]


def test_servidor_sin_servicios_no_entra_en_la_nota(tmp_path):
    d = consolidado(tmp_path, resultado("web", (70,)), resultado("archivos", ()))
    assert d["puntaje"]["total"] == 70 and d["puntaje"]["evaluados"] == 1
    assert d["servidores"][-1]["nombre"] == "archivos" and d["servidores"][-1]["nota"] is None
    assert any("archivos" in a for a in d["avisos"])


def test_hallazgos_iguales_se_juntan_con_la_gravedad_mayor_y_titulo_general(tmp_path):
    d = consolidado(
        tmp_path,
        resultado("a", hallazgos=[hallazgo("openssl-sin-mlkem", "high", "OpenSSL 3.0.13 no soporta ML-KEM")]),
        resultado("b", hallazgos=[hallazgo("openssl-sin-mlkem", "critical", "OpenSSL 1.1.1 no soporta ML-KEM"),
                                  hallazgo("ssh-weak", "medium")]),
    )
    primero = d["hallazgos"][0]
    assert primero["title"] == "OpenSSL sin soporte de ML-KEM" and primero["severity"] == "critical"
    assert [s["nombre"] for s in primero["servidores"]] == ["a", "b"]
    assert d["plan"][0]["items"] == ["OpenSSL sin soporte de ML-KEM (2 servidores)"]
    assert "ssh-weak (1 servidor)" in d["plan"][1]["items"]


def test_inventario_y_certificados_compartidos(tmp_path):
    cert = {"archivo": "/etc/ssl/certs/w.crt", "subject": "*.acme.com", "key_type": "RSA", "key_bits": 2048,
            "not_after": "2027-05-01T00:00:00+00:00", "huella_sha256": "abc"}
    d = consolidado(
        tmp_path,
        resultado("a", certs=[cert], algoritmos=(("RSA 2048", "classic"), ("3DES", "broken"))),
        resultado("b", certs=[cert], algoritmos=(("RSA 2048", "classic"),)),
    )
    filas = {r["algorithm"]: r for r in d["inventario"]["rows"]}
    assert filas["RSA 2048"]["servidores"] == ["a", "b"] and filas["3DES"]["priority"] == "Inmediata"
    assert d["inventario"]["rows"][0]["algorithm"] == "3DES"  # lo roto, primero
    assert len(d["certificados"]) == 1 and d["certificados"][0]["compartido"]
    assert "compartido" in generar_html(d)


def test_copia_exacta_cuenta_una_vez_y_nombres_repetidos_se_avisan(tmp_path):
    viejo = resultado("web", (30,), inicio="2026-11-01T10:00:00+00:00")
    nuevo = resultado("web", (90,), inicio="2026-12-01T10:00:00+00:00")
    d = consolidado(tmp_path, viejo, viejo, nuevo)
    assert sorted(s["nombre"] for s in d["servidores"]) == ["web (1)", "web (2)"]
    assert d["puntaje"]["total"] == 30  # ante la duda, no se descarta el resultado peor
    assert any("copia exacta" in a for a in d["avisos"])
    assert any("2 resultados con el nombre «web»" in a for a in d["avisos"])


def _con(clave, valor):
    r = resultado()
    r[clave] = valor
    return r


@pytest.mark.parametrize(
    "contenido",
    [
        "esto no es json",
        "[1, 2, 3]",
        "{}",
        _con("sistema", {"host": ""}),
        _con("hallazgos", [hallazgo("x", "urgentísimo")]),
        _con("hallazgos", [hallazgo("x", ["high"])]),
        _con("hallazgos", "ninguno"),
        _con("inventario", {"rows": [{"algorithm": "X", "family": {"a": 1}}]}),
        _con("servicios", [{"puerto": 443, "puntaje": 500}]),
        _con("servicios", [{"puerto": "443"}]),
    ],
)
def test_archivos_invalidos_se_rechazan_sin_frenar_al_resto(tmp_path, contenido):
    d = consolidado(tmp_path, resultado("bueno"), contenido)
    assert [s["nombre"] for s in d["servidores"]] == ["bueno"]
    assert len(d["rechazados"]) == 1 and d["rechazados"][0]["motivo"]


def test_el_informe_escapa_todo_lo_que_viene_de_los_servidores(tmp_path):
    r = resultado(
        MALICIOSO,
        hallazgos=[hallazgo(MALICIOSO, where=[MALICIOSO], summary=MALICIOSO, title=MALICIOSO)],
        algoritmos=((MALICIOSO, "classic"),),
        certs=[{"archivo": MALICIOSO, "subject": MALICIOSO, "issuer": MALICIOSO, "key_type": MALICIOSO,
                "curve": MALICIOSO, "signature_algorithm": MALICIOSO, "not_after": MALICIOSO}],
        inicio=MALICIOSO,
    )
    r["hallazgos"][0].update(plain=MALICIOSO, why=MALICIOSO, action=MALICIOSO)
    r["inventario"]["rows"][0].update(function=MALICIOSO, note=MALICIOSO)
    r["sistema"]["sistema"] = MALICIOSO
    r["versiones"] = {"openssl": MALICIOSO}
    r["servicios"][0]["proceso"] = MALICIOSO
    r["limitaciones"] = [MALICIOSO]
    r["agente"]["version"] = MALICIOSO
    d = consolidado(tmp_path, r, "{}")
    d["organizacion"] = MALICIOSO
    html = generar_html(d)
    assert "<script" not in html and "&lt;script" in html


def test_cli_escribe_el_informe_y_falla_si_no_hay_nada_valido(tmp_path, capsys):
    guardar(tmp_path / "datos", "a", resultado("a", (52,)))
    salida = tmp_path / "salida"
    assert c.main([str(tmp_path / "datos"), "--organizacion", "ACME", "--salida", str(salida)]) == 0
    assert "Informe consolidado" in (salida / "informe-consolidado.html").read_text(encoding="utf-8")
    assert json.loads((salida / "consolidado.json").read_text(encoding="utf-8"))["puntaje"]["nota"] == "C"
    assert "Nota de la organización: C (52/100)" in capsys.readouterr().out

    guardar(tmp_path / "malos", "a", "{}")
    assert c.main([str(tmp_path / "malos"), "--salida", str(tmp_path / "otra")]) == 2
    assert not (tmp_path / "otra").exists()


def test_consolida_lo_que_el_agente_genera_de_verdad(tmp_path):
    """Si el agente cambia la forma de resultado.json, esta prueba lo detecta."""
    clave = ec.generate_private_key(ec.SECP256R1())
    nombre = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "interno.acme.test")])
    ahora = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(nombre).issuer_name(nombre).public_key(clave.public_key())
            .serial_number(1).not_valid_before(ahora).not_valid_after(ahora + timedelta(days=90))
            .sign(clave, hashes.SHA256()))
    pem = tmp_path / "interno.crt"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    real = analizar(Registro(), escanear_puertos=False, rutas_extra=[str(pem)])
    guardar(tmp_path / "datos", "real", json.dumps(real, default=str))
    servidores, rechazados, avisos = c.cargar([str(tmp_path / "datos")])
    assert not rechazados, rechazados
    d = c.consolidar(servidores, "ACME", rechazados, avisos)
    assert any(x["sujeto"] == "interno.acme.test" for x in d["certificados"])
    assert any(g["id"] == "disco-cert-clasico" for g in d["hallazgos"])
    assert "interno.acme.test" in generar_html(d)
