"""Qué se le dice a quien pide un nombre que no se puede analizar desde internet."""

import importlib
import json
import socket

import pytest
from fastapi.testclient import TestClient

from quantum_shield import engine

PUBLICA, INTERNA = "93.184.216.34", "10.0.0.5"


@pytest.fixture
def dns(monkeypatch):
    """DNS de mentira: solo existen los nombres que la prueba anota."""
    nombres: dict[str, str] = {}

    def falso(host, port, *args, **kwargs):
        if host not in nombres:
            raise socket.gaierror(socket.EAI_NONAME, "no existe")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (nombres[host], 0))]

    monkeypatch.setattr(engine.socket, "getaddrinfo", falso)
    monkeypatch.delenv("LCA_ALLOW_PRIVATE", raising=False)
    return nombres


def _error(host):
    with pytest.raises(engine.ScanError) as exc:
        engine._resolve(host)
    return exc.value


def test_subdominio_interno_sugiere_el_principal(dns):
    dns["ejemplo.org.ar"] = PUBLICA
    e = _error("wifi.ejemplo.org.ar")
    assert e.suggestion == "ejemplo.org.ar"
    assert "dentro de una red" in str(e) and "portales de Wi-Fi" in str(e)
    assert "no existe" not in str(e)  # no sabemos si existe adentro


def test_sube_hasta_el_primer_nombre_publicado(dns):
    dns["empresa.com"] = PUBLICA
    assert _error("a.b.empresa.com").suggestion == "empresa.com"


@pytest.mark.parametrize("host", ["noexiste.org.ar", "portal.noexiste.com.ar", "algo.co.uk", "noexiste.com"])
def test_nunca_sugiere_un_sufijo_publico(dns, host):
    dns.update({"org.ar": PUBLICA, "com.ar": PUBLICA, "co.uk": PUBLICA, "com": PUBLICA})
    assert _error(host).suggestion is None


def test_no_sugiere_un_principal_que_tambien_es_interno(dns):
    dns["empresa.com"] = INTERNA
    assert _error("wifi.empresa.com").suggestion is None


def test_falla_pasajera_del_dns_no_dice_que_no_existe(monkeypatch):
    def caido(*args, **kwargs):
        raise socket.gaierror(socket.EAI_AGAIN, "temporal")

    monkeypatch.setattr(engine.socket, "getaddrinfo", caido)
    e = _error("ejemplo.com")
    assert "Probá de nuevo" in str(e) and e.suggestion is None


def test_direccion_interna_no_le_habla_de_variables_al_publico(dns):
    dns["empresa.com"] = PUBLICA
    with pytest.raises(engine.ScanError) as publico:
        engine._check_public(INTERNA, "wifi.empresa.com", public=True)
    assert "dirección interna" in str(publico.value) and "LCA_ALLOW_PRIVATE" not in str(publico.value)
    assert publico.value.suggestion == "empresa.com"
    with pytest.raises(engine.ScanError) as local:
        engine._check_public(INTERNA, "wifi.empresa.com", public=False)
    assert "LCA_ALLOW_PRIVATE" in str(local.value)


def test_la_api_publica_envia_la_sugerencia(dns, monkeypatch):
    dns["empresa.com"] = PUBLICA
    monkeypatch.setenv("LCA_PUBLIC", "1")
    import quantum_shield.main as main

    try:
        r = TestClient(importlib.reload(main).app).get("/api/scan/stream", params={"target": "wifi.empresa.com"})
        fallo = r.text.split("event: failure\ndata: ")[1].split("\n")[0]
        assert json.loads(fallo)["suggestion"] == "empresa.com"
    finally:
        monkeypatch.delenv("LCA_PUBLIC")
        importlib.reload(main)
