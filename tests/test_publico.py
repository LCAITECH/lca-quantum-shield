"""Versión pública: reglas de seguridad de la API."""

import importlib

import pytest
from fastapi.testclient import TestClient

from quantum_shield.protection import RateLimiter, ResultCache

FAKE = {"score": {"total": 80}, "public": True, "target": {"host": "ejemplo.com"}}


@pytest.fixture
def publica(monkeypatch):
    """Recarga la app con LCA_PUBLIC=1 y un escaneo falso (no sale a internet)."""
    monkeypatch.setenv("LCA_PUBLIC", "1")
    monkeypatch.setenv("LCA_TRUST_PROXY", "1")
    monkeypatch.setenv("LCA_RATE_LIMIT", "2/600")
    monkeypatch.setenv("LCA_CONTACT", "hola@ejemplo.com")
    monkeypatch.delenv("LCA_ALLOW_PRIVATE", raising=False)
    import quantum_shield.main as main

    main = importlib.reload(main)
    llamadas = []

    async def fake_scan(raw, emit=None, **kw):
        llamadas.append((raw, kw))
        return {**FAKE, "target": {"host": raw}}

    monkeypatch.setattr(main, "run_scan", fake_scan)
    yield TestClient(main.app), llamadas
    monkeypatch.delenv("LCA_PUBLIC")
    importlib.reload(main)


def test_solo_dominios(publica):
    client, llamadas = publica
    r = client.get("/api/scan", params={"target": "8.8.8.8"})
    assert r.status_code == 422 and "solo se pueden analizar dominios" in r.json()["detail"]
    assert not llamadas


def test_solo_puerto_443(publica):
    client, llamadas = publica
    r = client.get("/api/scan", params={"target": "ejemplo.com:8443"})
    assert r.status_code == 422 and "puerto 443" in r.json()["detail"]
    assert not llamadas


def test_sin_sonda_ssh_y_con_reglas_publicas(publica):
    client, llamadas = publica
    assert client.get("/api/scan", params={"target": "ejemplo.com"}).status_code == 200
    assert llamadas[0][1] == {"ssh": False, "public": True}


def test_limite_por_ip_detras_de_cloudflare(publica):
    client, _ = publica
    ip_a = {"CF-Connecting-IP": "203.0.113.10"}
    assert client.get("/api/scan", params={"target": "uno.com"}, headers=ip_a).status_code == 200
    assert client.get("/api/scan", params={"target": "dos.com"}, headers=ip_a).status_code == 200
    r = client.get("/api/scan", params={"target": "tres.com"}, headers=ip_a)
    assert r.status_code == 429 and "límite" in r.json()["detail"]
    # otra persona no se ve afectada
    assert client.get("/api/scan", params={"target": "tres.com"}, headers={"CF-Connecting-IP": "203.0.113.99"}).status_code == 200


def test_resultado_reciente_no_vuelve_a_conectarse_ni_consume_limite(publica):
    client, llamadas = publica
    ip = {"CF-Connecting-IP": "203.0.113.20"}
    for _ in range(5):
        assert client.get("/api/scan", params={"target": "https://Ejemplo.com/"}, headers=ip).status_code == 200
    assert len(llamadas) == 1


def test_stream_informa_el_rechazo(publica):
    client, _ = publica
    r = client.get("/api/scan/stream", params={"target": "10.0.0.1"})
    assert "event: failure" in r.text and "dominios" in r.text


def test_cabeceras_de_seguridad_y_sin_documentacion(publica):
    client, _ = publica
    r = client.get("/")
    for h in ("Content-Security-Policy", "X-Content-Type-Options", "Strict-Transport-Security", "X-Frame-Options"):
        assert h in r.headers, h
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_health_informa_modo_y_contacto(publica):
    client, _ = publica
    assert client.get("/api/health").json() == {
        "status": "ok", "version": client.get("/api/health").json()["version"], "public": True, "contact": "hola@ejemplo.com"
    }


def test_cors_solo_para_el_sitio_autorizado(monkeypatch):
    monkeypatch.setenv("LCA_CORS_ORIGINS", "https://quantum.lcaitech.com")
    import quantum_shield.main as main

    client = TestClient(importlib.reload(main).app)
    ok = client.get("/api/health", headers={"Origin": "https://quantum.lcaitech.com"})
    otro = client.get("/api/health", headers={"Origin": "https://sitio-ajeno.com"})
    assert ok.headers.get("access-control-allow-origin") == "https://quantum.lcaitech.com"
    assert "access-control-allow-origin" not in otro.headers
    assert "access-control-allow-credentials" not in ok.headers
    monkeypatch.delenv("LCA_CORS_ORIGINS")
    importlib.reload(main)


def test_no_permite_ip_privadas_en_modo_publico(monkeypatch):
    monkeypatch.setenv("LCA_PUBLIC", "1")
    monkeypatch.setenv("LCA_ALLOW_PRIVATE", "1")
    import quantum_shield.main as main

    with pytest.raises(RuntimeError):
        importlib.reload(main)
    monkeypatch.delenv("LCA_PUBLIC")
    monkeypatch.delenv("LCA_ALLOW_PRIVATE")
    importlib.reload(main)


# ------------------------------------------------------------- piezas sueltas


def test_limitador_ventana_deslizante():
    rl = RateLimiter(limit=2, window=60)
    assert rl.check("a", now=0) == 0
    assert rl.check("a", now=1) == 0
    assert rl.check("a", now=2) == 58
    assert rl.check("a", now=61) == 0  # el primero ya salió de la ventana


def test_cache_vence():
    c = ResultCache(ttl=10)
    c.put("k", {"x": 1}, now=0)
    assert c.get("k", now=5) == {"x": 1}
    assert c.get("k", now=11) is None
