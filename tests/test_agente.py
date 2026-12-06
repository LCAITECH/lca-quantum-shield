"""Agente interno: garantías de seguridad, lectura de configuraciones, reglas e informe."""

import json

import builders as b
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from quantum_shield.agente import configs, reglas
from quantum_shield.agente.analisis import agrupar_hallazgos, inventario_total, puntaje_global
from quantum_shield.agente.informe import generar_html
from quantum_shield.agente.recolectar import _ssh_pub_bits, agrupar_servicios, destino, parse_proc_net, version_tuple
from quantum_shield.agente.registro import Registro, es_ruta_de_clave

# ------------------------------------------------------- garantías de seguridad


@pytest.mark.parametrize(
    "ruta",
    [
        "/etc/ssl/private/server.key",
        "/etc/letsencrypt/live/ejemplo.com/privkey.pem",
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/wireguard/wg0.conf",
        "/opt/app/keystore.jks",
        "/etc/shadow",
    ],
)
def test_nunca_abre_rutas_de_claves(ruta):
    assert es_ruta_de_clave(ruta)


@pytest.mark.parametrize("ruta", ["/etc/ssh/ssh_host_ed25519_key.pub", "/etc/nginx/nginx.conf", "/etc/ssl/certs/server.crt"])
def test_permite_rutas_publicas(ruta):
    assert not es_ruta_de_clave(ruta)


def test_rutas_de_clave_no_se_abren_aunque_existan(tmp_path):
    key = tmp_path / "server.key"
    key.write_text("-----BEGIN PRIVATE KEY-----\nSECRETO\n-----END PRIVATE KEY-----\n")
    reg = Registro()
    assert reg.leer_texto(key) is None
    assert reg.leer_certificados(key) == []
    assert all("omitido" in e["resultado"] for e in reg.eventos)


CERT = "-----BEGIN CERTIFICATE-----\nMIIBcert\n-----END CERTIFICATE-----"
KEY = "-----BEGIN PRIVATE KEY-----\nSECRETO-NO-DEBE-SALIR\n-----END PRIVATE KEY-----"


def test_archivo_combinado_devuelve_solo_certificados(tmp_path):
    pem = tmp_path / "haproxy.pem"
    pem.write_text(f"{CERT}\n{KEY}\n")
    reg = Registro()
    bloques = reg.leer_certificados(pem)
    assert bloques == [CERT]
    assert "SECRETO" not in json.dumps(reg.eventos)
    assert "se descartó sin analizarla" in reg.eventos[-1]["resultado"]


def test_config_descarta_secretos_embebidos(tmp_path):
    ovpn = tmp_path / "cliente.conf"
    ovpn.write_text(f"cipher AES-256-GCM\n<key>\nSECRETO-1\n</key>\n<tls-crypt>\nSECRETO-2\n</tls-crypt>\n{KEY}\nauth SHA256\n")
    reg = Registro()
    texto = reg.leer_config(ovpn)
    assert "SECRETO" not in texto
    assert "cipher AES-256-GCM" in texto and "auth SHA256" in texto
    assert "3 bloque(s) secreto(s) descartado(s)" in reg.eventos[-1]["resultado"]


def test_registro_anota_archivos_sin_permiso(tmp_path, monkeypatch):
    f = tmp_path / "x.conf"
    f.write_text("x")

    def sin_permiso(*a, **k):
        raise PermissionError

    monkeypatch.setattr("builtins.open", sin_permiso)
    reg = Registro()
    assert reg.leer_texto(f) is None
    assert reg.resumen()["sin_permiso"] == [str(f)]


def test_con_sudo_la_salida_queda_para_quien_lo_ejecuto(tmp_path, monkeypatch):
    from quantum_shield.agente import __main__ as cli

    (tmp_path / "informe.html").write_text("x")
    cambios = []
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(cli.os, "chown", lambda p, u, g: cambios.append((p, u, g)), raising=False)
    monkeypatch.setenv("SUDO_UID", "1000")
    monkeypatch.setenv("SUDO_GID", "1000")
    monkeypatch.setenv("SUDO_USER", "tecnico")
    assert cli._entregar_a_quien_invoco_sudo(str(tmp_path)) == "tecnico"
    assert {c[0] for c in cambios} == {str(tmp_path), str(tmp_path / "informe.html")}
    assert all(c[1:] == (1000, 1000) for c in cambios)


def test_sin_sudo_no_cambia_el_dueno(tmp_path, monkeypatch):
    from quantum_shield.agente import __main__ as cli

    monkeypatch.delenv("SUDO_UID", raising=False)
    assert cli._entregar_a_quien_invoco_sudo(str(tmp_path)) is None


# --------------------------------------------------------------- recolección


PROC_TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1
   1: 0100007F:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2222 1
   2: 281E140A:20F9 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3333 1
   3: 0100007F:B0AA 0100007F:1F40 01 00000000:00000000 00:00000000 00000000  1000        0 4444 1
"""
PROC_TCP6 = """  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5555 1
   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 6666 1
"""


def test_lee_puertos_en_escucha():
    v4 = parse_proc_net(PROC_TCP)
    assert [(s["ip"], s["puerto"]) for s in v4] == [("0.0.0.0", 22), ("127.0.0.1", 8000), ("10.20.30.40", 8441)]
    v6 = parse_proc_net(PROC_TCP6)
    assert [(s["ip"], s["puerto"]) for s in v6] == [("::", 22), ("::1", 631)]


def test_agrupa_por_puerto_y_elige_destino():
    listen = parse_proc_net(PROC_TCP) + parse_proc_net(PROC_TCP6)
    servs = agrupar_servicios(listen, {"1111": "sshd", "2222": "python3"})
    por = {s["puerto"]: s for s in servs}
    assert por[22]["direcciones"] == ["0.0.0.0", "::"] and por[22]["proceso"] == "sshd"
    assert por[22]["conectar_a"] == "127.0.0.1" and por[22]["expuesto"]
    assert por[8000]["conectar_a"] == "127.0.0.1" and not por[8000]["expuesto"]
    assert por[8441]["conectar_a"] == "10.20.30.40" and por[8441]["expuesto"]
    assert destino("::ffff:10.0.0.1") == "10.0.0.1"


def _openssh_pub(key):
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


@pytest.mark.parametrize(
    "key,bits",
    [(rsa.generate_private_key(65537, 3072), 3072), (ed25519.Ed25519PrivateKey.generate(), 256),
     (ec.generate_private_key(ec.SECP384R1()), 384)],
)
def test_tamano_de_claves_publicas_ssh(key, bits):
    tipo, blob = _openssh_pub(key).split()[:2]
    assert _ssh_pub_bits(tipo, blob) == bits


def test_versiones():
    assert version_tuple("3.0.13") == (3, 0, 13) and version_tuple("9.6") == (9, 6) and version_tuple(None) is None


# ------------------------------------------------------------- configuraciones

NGINX = """
server {
    listen 443 ssl;
    ssl_certificate     /etc/ssl/certs/web.crt;
    ssl_certificate_key /etc/ssl/private/web.key;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;   # heredado
    ssl_ciphers HIGH:!aNULL:!MD5:DES-CBC3-SHA;
    ssl_ecdh_curve X25519:prime256v1;
    # ssl_protocols TLSv1.3;
}
"""
APACHE = """
<VirtualHost *:443>
  SSLEngine on
  SSLProtocol all -SSLv3
  SSLCipherSuite HIGH:!aNULL
  SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519
  SSLCertificateFile /etc/ssl/certs/apache.pem
  SSLCertificateKeyFile /etc/ssl/private/apache.key
</VirtualHost>
"""
SSHD = """
Include /etc/ssh/sshd_config.d/*.conf
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1
Ciphers aes256-gcm@openssh.com,3des-cbc
MACs hmac-sha2-256,hmac-sha1
HostKey /etc/ssh/ssh_host_ed25519_key
"""
HAPROXY = """
global
    ssl-default-bind-curves X25519:P-256
frontend web
    bind :443 ssl crt /etc/haproxy/certs/ ssl-min-ver TLSv1.0 ciphers RC4-SHA:AES128-SHA
    bind :80
"""
OPENVPN = "dev tun\ncipher BF-CBC\ntls-version-min 1.0\ndata-ciphers AES-256-GCM\n"


def _cfg(servicio, texto, archivo):
    return {"servicio": servicio, "archivo": archivo, "directivas": configs.parse(servicio, texto)}


def test_nginx_directivas_con_linea_y_sin_claves():
    dirs = configs.parse("nginx", NGINX)
    nombres = [(d["nombre"], d["linea"]) for d in dirs]
    assert ("ssl_certificate", 4) in nombres
    assert ("ssl_protocols", 6) in nombres
    assert all(d["nombre"] != "ssl_certificate_key" for d in dirs)
    assert len([d for d in dirs if d["nombre"] == "ssl_protocols"]) == 1  # la comentada no cuenta


def test_rutas_de_certificados_nunca_incluye_claves():
    cfgs = [_cfg("nginx", NGINX, "n"), _cfg("apache", APACHE, "a"), _cfg("haproxy", HAPROXY, "h")]
    assert configs.rutas_de_certificados(cfgs) == ["/etc/ssl/certs/web.crt", "/etc/ssl/certs/apache.pem", "/etc/haproxy/certs/"]


def test_apache_protocolos():
    assert reglas.protocolos_apache("all -SSLv3") >= {"TLSv1", "TLSv1.1"}
    assert not reglas.protocolos_apache("all -SSLv3 -TLSv1 -TLSv1.1") & {"TLSv1", "TLSv1.1"}
    assert reglas.protocolos_apache("-all +TLSv1.2 +TLSv1.3") == {"TLSv1.2", "TLSv1.3"}


def test_cifrados_debiles_ignora_exclusiones():
    assert reglas.cifrados_debiles("HIGH:!aNULL:!MD5:!RC4") == []
    assert reglas.cifrados_debiles("HIGH:DES-CBC3-SHA:RC4-SHA") == ["DES-CBC3-SHA", "RC4-SHA"]


def test_reglas_de_configuracion():
    cfgs = [
        _cfg("nginx", NGINX, "/etc/nginx/sites-enabled/web"),
        _cfg("apache", APACHE, "/etc/apache2/sites-enabled/ssl.conf"),
        _cfg("sshd", SSHD, "/etc/ssh/sshd_config"),
        _cfg("haproxy", HAPROXY, "/etc/haproxy/haproxy.cfg"),
        _cfg("openvpn", OPENVPN, "/etc/openvpn/server.conf"),
    ]
    out = {f["id"]: f for f in reglas.reglas_configs(cfgs, {"openssl": "3.5.1"})}
    viejos = " ".join(out["cfg-tls-viejo"]["where"])
    assert "/etc/nginx/sites-enabled/web:6" in viejos and "ssl.conf" in viejos and "haproxy.cfg" in viejos
    assert len(out["cfg-cifrados-debiles"]["where"]) == 2  # nginx (3DES) y bind de haproxy (RC4)
    grupos = " ".join(out["cfg-grupos-clasicos"]["where"])
    assert "web:" in grupos and "haproxy.cfg" in grupos and "ssl.conf" not in grupos  # apache ya tiene MLKEM
    assert out["cfg-grupos-clasicos"]["severity"] == "medium"  # OpenSSL 3.5: es solo configuración
    assert "sshd_config:3" in out["cfg-ssh-kex-clasico"]["where"][0]
    assert len(out["cfg-ssh-debil"]["where"]) == 3
    assert len(out["cfg-openvpn-debil"]["where"]) == 2
    for f in out.values():
        assert f["plain"], f["id"]


def test_ssh_con_mas_no_fija_la_lista():
    cfg = _cfg("sshd", "KexAlgorithms +diffie-hellman-group-exchange-sha256\n", "s")
    assert not reglas.reglas_configs([cfg], {})


@pytest.mark.parametrize(
    "ver,esperado",
    [({"openssl": "3.0.13"}, "openssl-sin-mlkem"), ({"openssl": "3.5.0"}, "openssl-con-mlkem"),
     ({"openssh": "8.9"}, "openssh-sin-pq"), ({"openssh": "9.6"}, "openssh-solo-ntru")],
)
def test_reglas_de_versiones(ver, esperado):
    assert [f["id"] for f in reglas.reglas_versiones(ver)] == [esperado]


def test_openssh_moderno_no_genera_hallazgo():
    assert reglas.reglas_versiones({"openssh": "10.0"}) == []


def test_reglas_de_certificados_en_disco():
    certs = [
        {**b.cert(), "archivo": "/a.crt", "days_left": -2},
        {**b.cert("RSA", 1024, None, "sha1", 825), "archivo": "/b.crt"},
        {**b.cert(), "archivo": "/c.crt"},
    ]
    ids = {f["id"]: f for f in reglas.reglas_certificados(certs)}
    assert ids["disco-cert-vencido"]["severity"] == "critical"
    assert ids["disco-cert-clave-debil"]["where"] == ["/b.crt (ejemplo.com)"]
    assert ids["disco-cert-sha1"]["severity"] == "high"
    assert "3 certificado(s)" in ids["disco-cert-clasico"]["title"]


def test_wireguard_no_lee_la_configuracion():
    f = reglas.reglas_wireguard(["wg0"])[0]
    assert f["id"] == "wireguard-clasico" and "PresharedKey" in f["action"]


# --------------------------------------------------------------- agregaciones


def _servicio(puerto, proceso, puntaje, nota, hallazgos):
    return {"puerto": puerto, "proceso": proceso, "direcciones": ["0.0.0.0"], "protocolo": "tls",
            "puntaje": puntaje, "nota": nota, "hallazgos": hallazgos}


def test_hallazgos_iguales_se_unen_con_todas_sus_ubicaciones():
    f = lambda sev: {"id": "x", "severity": sev, "title": "t", "summary": "s", "plain": "p", "why": "", "action": ""}  # noqa: E731
    out = agrupar_hallazgos([_servicio(443, "nginx", 50, "C", [f("medium")]), _servicio(8443, "java", 20, "E", [f("high")])], [])
    assert len(out) == 1
    assert out[0]["severity"] == "high"
    assert out[0]["where"] == ["puerto 443 (nginx)", "puerto 8443 (java)"]


def test_nota_del_servidor_es_la_del_servicio_mas_debil():
    p = puntaje_global([_servicio(443, "nginx", 90, "A", []), _servicio(22, "sshd", 33, "D", [])])
    assert (p["total"], p["nota"], p["promedio"]) == (33, "D", 62)
    assert "22" in p["servicio_mas_debil"]
    assert puntaje_global([]) is None


def test_inventario_une_servicios_certificados_y_claves():
    servs = [
        {"puerto": 443, "detalles": {"protocols": b.protocols(), "pq": b.pq(), "cert": b.cert()}},
        {"puerto": 22, "detalles": {"ssh": b.ssh(kex=("curve25519-sha256",))}},
    ]
    inv = inventario_total(servs, [{**b.cert(), "archivo": "/etc/ssl/certs/web.crt"}],
                           [{"tipo": "ssh-ed25519", "bits": 256, "archivo": "/etc/ssh/x.pub"}])
    rows = {r["algorithm"]: r for r in inv["rows"]}
    assert any(w.startswith("puerto 443") for w in rows["X25519 (ECDH)"]["where"])
    assert any(w.startswith("puerto 22") for w in rows["X25519 (ECDH)"]["where"])
    assert any(w.startswith("web.crt") for w in rows["ECDSA P-256"]["where"])
    assert "clave de host SSH" in rows["Ed25519"]["where"]


# -------------------------------------------------------------------- informe


def _resultado_minimo(**extra):
    r = {
        "agente": {"version": "1.0.0", "inicio": "2026-12-03T12:00:00+00:00", "duracion_s": 3.2},
        "sistema": {"host": "srv01", "sistema": "Ubuntu 24.04", "kernel": "6.8", "root": False},
        "versiones": {"openssl": "3.0.13"},
        "paquetes": {},
        "puntaje": None,
        "servicios": [],
        "hallazgos": [],
        "conteos": {"critical": 0, "high": 0, "medium": 0, "low": 0, "ok": 0},
        "inventario": {"rows": [], "counts": {"broken": 0, "classic": 0, "symmetric": 0, "hash": 0, "pq": 0}},
        "certificados": [],
        "configs": [],
        "limitaciones": ["x"],
    }
    r.update(extra)
    return r


def test_informe_tiene_los_avisos_obligatorios():
    html = generar_html(_resultado_minimo(), Registro().resumen())
    assert "Informe orientativo" in html
    assert "ninguna recomendación se aplica automáticamente" in html
    assert "No analizó claves privadas" in html
    assert "ejecutado sin sudo" in html


def test_informe_escapa_contenido_del_servidor():
    """Nombres de procesos, banners o configs vienen del servidor: nunca se insertan como HTML."""
    malicioso = "<script>alert(1)</script>"
    serv = {"puerto": 80, "proceso": malicioso, "direcciones": ["0.0.0.0"], "protocolo": "otro"}
    cfg = {"servicio": "nginx", "archivo": "/x", "directivas": [{"nombre": "ssl_ciphers", "valor": malicioso, "linea": 1}]}
    html = generar_html(_resultado_minimo(servicios=[serv], configs=[cfg]), Registro().resumen())
    assert malicioso not in html
    assert "&lt;script&gt;" in html
