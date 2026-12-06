"""Validación de lo que escribe el usuario y bloqueo de direcciones privadas."""

import pytest

from quantum_shield.engine import ScanError, _check_public, parse_target


@pytest.mark.parametrize(
    "raw,host,port",
    [
        ("ejemplo.com.ar", "ejemplo.com.ar", 443),
        ("https://Ejemplo.com.ar/personas?x=1", "ejemplo.com.ar", 443),
        ("  www.ejemplo.com.  ", "www.ejemplo.com", 443),
        ("ejemplo.com:8443", "ejemplo.com", 8443),
        ("usuario@ejemplo.com", "ejemplo.com", 443),
        ("ñandú.com.ar", "xn--and-6ma2c.com.ar", 443),
        ("203.0.113.7:444", "203.0.113.7", 444),
        ("[2001:db8::1]:8443", "2001:db8::1", 8443),
    ],
)
def test_normaliza_objetivos(raw, host, port):
    t = parse_target(raw)
    assert (t.host, t.port) == (host, port)


@pytest.mark.parametrize("raw", ["", "localhost", "no es un dominio", "ejemplo.com:0", "ejemplo.com:99999", "ejemplo.com:abc"])
def test_rechaza_objetivos_invalidos(raw):
    with pytest.raises((ScanError, ValueError)):
        parse_target(raw)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "169.254.1.1", "::1"])
def test_bloquea_direcciones_privadas(ip, monkeypatch):
    monkeypatch.delenv("LCA_ALLOW_PRIVATE", raising=False)
    with pytest.raises(ScanError):
        _check_public(ip)


def test_permite_privadas_en_modo_interno(monkeypatch):
    monkeypatch.setenv("LCA_ALLOW_PRIVATE", "1")
    _check_public("192.168.1.1")


def test_permite_publicas(monkeypatch):
    monkeypatch.delenv("LCA_ALLOW_PRIVATE", raising=False)
    _check_public("8.8.8.8")
