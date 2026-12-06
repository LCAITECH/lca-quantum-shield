"""Reglas del agente: de lo recolectado a hallazgos con ubicación exacta.

Cada hallazgo dice dónde está (archivo y línea, o puerto y proceso) y trae una
explicación en palabras simples, igual que el análisis externo.
"""

from __future__ import annotations

import re

from .recolectar import version_tuple


def hallazgo(fid, sev, cat, titulo, simple, resumen, por_que, accion, donde=None) -> dict:
    return {
        "id": fid,
        "severity": sev,
        "category": cat,
        "title": titulo,
        "plain": simple,
        "summary": resumen,
        "why": por_que,
        "action": accion,
        "where": list(donde or []),
        "snippets": [],
    }


def _loc(cfg: dict, d: dict) -> str:
    return f"{cfg['archivo']}:{d['linea']}"


# ----------------------------------------------------------------- versiones


def reglas_versiones(v: dict) -> list[dict]:
    out = []
    ossl = version_tuple(v.get("openssl"))
    if ossl and ossl < (3, 5):
        out.append(
            hallazgo(
                "openssl-sin-mlkem", "high", "software",
                f"OpenSSL {v['openssl']} no soporta ML-KEM",
                "La librería de cifrado del servidor todavía no conoce los algoritmos poscuánticos. Mientras no se "
                "actualice, ningún servicio que dependa de ella puede usarlos.",
                "El soporte de ML-KEM (FIPS 203) llegó con OpenSSL 3.5.",
                "Es la base de todo lo demás: nginx, Apache, HAProxy y OpenVPN usan esta librería para negociar las claves.",
                "Planificar la actualización a OpenSSL 3.5 o superior (Debian 13 ya la trae), o poner delante de los "
                "servicios un proxy o una CDN que ya lo soporte.",
                ["openssl version"],
            )
        )
    elif ossl:
        out.append(
            hallazgo(
                "openssl-con-mlkem", "ok", "software", f"OpenSSL {v['openssl']} soporta ML-KEM",
                "La librería de cifrado ya conoce los algoritmos poscuánticos: los servicios pueden habilitarlos.",
                "OpenSSL 3.5 o superior incluye ML-KEM, ML-DSA y SLH-DSA.",
                "Es el requisito previo para el intercambio híbrido en TLS.",
                "Verificar que cada servicio lo tenga habilitado (ver hallazgos por servicio).",
                ["openssl version"],
            )
        )
    ssh = version_tuple(v.get("openssh"))
    if ssh and ssh < (9, 0):
        out.append(
            hallazgo(
                "openssh-sin-pq", "high", "software", f"OpenSSH {v['openssh']} no tiene intercambio poscuántico",
                "El programa de acceso remoto de los técnicos es anterior a la protección poscuántica.",
                "OpenSSH incorporó intercambio poscuántico en la versión 9.0 (NTRU Prime) y el estándar ML-KEM en la 9.9.",
                "Por SSH viajan credenciales y datos de administración.",
                "Actualizar OpenSSH a 9.9 o superior (10.0 usa mlkem768x25519-sha256 por defecto).",
                ["ssh -V"],
            )
        )
    elif ssh and ssh < (9, 9):
        out.append(
            hallazgo(
                "openssh-solo-ntru", "low", "software", f"OpenSSH {v['openssh']}: poscuántico con NTRU Prime, sin ML-KEM",
                "El acceso remoto ya tiene protección poscuántica, pero con un algoritmo anterior al estándar del NIST.",
                "Esta versión ofrece sntrup761x25519 (poscuántico) pero todavía no mlkem768x25519, el estándar.",
                "NTRU Prime es seguro según lo que se sabe hoy; ML-KEM es el algoritmo estandarizado por el NIST (FIPS 203).",
                "Actualizar a OpenSSH 9.9 o superior cuando se actualice el sistema.",
                ["ssh -V"],
            )
        )
    return out


# ------------------------------------------------------------ configuraciones

_WEAK_TOKENS = ("RC4", "3DES", "DES-CBC3", "NULL", "EXPORT", "EXP-", "MD5")
_SSH_WEAK = re.compile(r"(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|group-exchange-sha1|3des-cbc|arcfour"
                       r"|blowfish-cbc|cast128-cbc|hmac-md5|hmac-sha1(?![-\w])|ssh-dss|^ssh-rsa$)")
_SSH_PQ = ("mlkem", "sntrup")


def protocolos_apache(valor: str) -> set[str]:
    activos: set[str] = set()
    for tok in valor.split():
        t = tok.lstrip("+")
        if tok.lower() == "all":
            activos |= {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
        elif tok.startswith("-"):
            activos.discard(tok[1:])
        else:
            activos.add(t)
    return activos


def cifrados_debiles(valor: str) -> list[str]:
    out = []
    for tok in re.split(r"[:\s,]+", valor):
        if not tok or tok[0] in "!-":
            continue
        if any(w in tok.upper() for w in _WEAK_TOKENS):
            out.append(tok)
    return out


def reglas_configs(configs: list[dict], versiones: dict) -> list[dict]:
    viejos, debiles, grupos_clasicos, ssh_kex, ssh_weak, vpn_weak = [], [], [], [], [], []
    ossl = version_tuple(versiones.get("openssl"))
    for cfg in configs:
        srv = cfg["servicio"]
        for d in cfg["directivas"]:
            n, val = d["nombre"], d["valor"]
            if (srv == "nginx" and n == "ssl_protocols") and re.search(r"\bTLSv1(\.1)?\b(?!\.[23])", val):
                viejos.append(_loc(cfg, d) + f" ({val})")
            if srv == "apache" and n == "SSLProtocol" and protocolos_apache(val) & {"TLSv1", "TLSv1.1"}:
                viejos.append(_loc(cfg, d) + f" ({val})")
            if srv == "haproxy" and re.search(r"ssl-min-ver\s+TLSv1\.[01]\b", val):
                viejos.append(_loc(cfg, d) + f" ({val})")
            malos = []
            if n in ("ssl_ciphers", "SSLCipherSuite", "ssl-default-bind-ciphers"):
                malos = cifrados_debiles(val)
            elif srv == "haproxy" and n == "bind":
                m = re.search(r"\bciphers\s+(\S+)", val)
                malos = cifrados_debiles(m.group(1)) if m else []
            if malos:
                debiles.append(_loc(cfg, d) + f" ({', '.join(malos[:4])})")
            es_grupos = (
                (srv == "nginx" and n == "ssl_ecdh_curve")
                or (srv == "apache" and n == "SSLOpenSSLConfCmd" and re.match(r"(Groups|Curves)\b", val, re.I))
                or (srv == "haproxy" and (n == "ssl-default-bind-curves" or (n == "bind" and " curves " in f" {val} ")))
            )
            if es_grupos and "mlkem" not in val.lower() and val.strip().lower() != "auto":
                grupos_clasicos.append(_loc(cfg, d) + f" ({val})")
            if srv == "sshd" and n == "KexAlgorithms":
                quita_pq = val.startswith("-") and any(p in val for p in _SSH_PQ)
                fija_sin_pq = val[0] not in "+-^" and not any(p in val for p in _SSH_PQ)
                if quita_pq or fija_sin_pq:
                    ssh_kex.append(_loc(cfg, d) + f" ({val})")
            if srv == "sshd" and n in ("KexAlgorithms", "Ciphers", "MACs", "HostKeyAlgorithms") and not val.startswith("-"):
                malos = [a for a in val.lstrip("+^").split(",") if _SSH_WEAK.search(a)]
                if malos:
                    ssh_weak.append(_loc(cfg, d) + f" ({n}: {', '.join(malos)})")
            if srv == "openvpn":
                if n in ("cipher", "data-ciphers", "data-ciphers-fallback") and re.search(r"BF-|DES|RC2|CAST", val, re.I):
                    vpn_weak.append(_loc(cfg, d) + f" ({n} {val})")
                if n == "tls-version-min" and re.match(r"1\.[01]\b", val):
                    vpn_weak.append(_loc(cfg, d) + f" ({n} {val})")

    out = []
    if viejos:
        out.append(hallazgo(
            "cfg-tls-viejo", "high", "configuracion", "Configuraciones que habilitan TLS 1.0 o 1.1",
            "Hay servicios configurados para aceptar versiones viejas del protocolo de seguridad, retiradas hace años.",
            f"{len(viejos)} directiva(s) habilitan protocolos obsoletos (RFC 8996).",
            "No es un riesgo cuántico, pero la configuración heredada suele ser lo que frena la migración.",
            "Dejar solo TLSv1.2 y TLSv1.3 en esas directivas, después de verificar que ningún cliente antiguo dependa de ellos.",
            viejos))
    if debiles:
        out.append(hallazgo(
            "cfg-cifrados-debiles", "high", "configuracion", "Configuraciones que incluyen cifrados rotos",
            "Hay servicios configurados para aceptar métodos de cifrado que ya se pueden romper hoy.",
            f"{len(debiles)} directiva(s) incluyen RC4, 3DES, NULL, EXPORT o MD5.",
            "Aunque la librería no los soporte, dejarlos en la configuración es un riesgo si se actualiza o se cambia de librería.",
            "Quitarlos de la lista de cifrados; dejar AES-GCM y ChaCha20-Poly1305.",
            debiles))
    if grupos_clasicos:
        listo = ossl and ossl >= (3, 5)
        out.append(hallazgo(
            "cfg-grupos-clasicos", "medium" if listo else "low", "configuracion",
            "La configuración fija grupos de intercambio solo clásicos",
            "La configuración elige a mano los métodos para acordar claves y no incluye el poscuántico."
            + (" La librería ya lo soporta: es un cambio de configuración." if listo else " Cuando se actualice OpenSSL, habrá que agregarlo acá."),
            f"{len(grupos_clasicos)} directiva(s) sin X25519MLKEM768.",
            "Si la lista de grupos está fijada, una actualización de OpenSSL no alcanza: el híbrido no se ofrece hasta agregarlo.",
            "Agregar X25519MLKEM768 al principio de la lista (requiere OpenSSL 3.5+), o quitar la directiva para usar los valores por defecto.",
            grupos_clasicos))
    if ssh_kex:
        out.append(hallazgo(
            "cfg-ssh-kex-clasico", "high", "configuracion", "La configuración de SSH deja afuera el intercambio poscuántico",
            "La configuración del acceso remoto elige a mano los métodos para acordar claves y excluye los poscuánticos, "
            "aunque el programa podría usarlos.",
            f"{len(ssh_kex)} línea(s) de KexAlgorithms sin mlkem768x25519 ni sntrup761x25519.",
            "Una lista fija anula los valores por defecto de OpenSSH, que en versiones recientes ya son poscuánticos.",
            "Agregar mlkem768x25519-sha256 (OpenSSH 9.9+) o sntrup761x25519-sha512@openssh.com al principio, o quitar la línea.",
            ssh_kex))
    if ssh_weak:
        out.append(hallazgo(
            "cfg-ssh-debil", "medium", "configuracion", "La configuración de SSH habilita algoritmos obsoletos",
            "La puerta de servicio de los técnicos está configurada para aceptar métodos viejos.",
            f"{len(ssh_weak)} línea(s) con SHA-1, MD5, 3DES u otros algoritmos retirados.",
            "Permiten ataques de degradación y SHA-1 ya tiene colisiones prácticas.",
            "Quitar esos algoritmos de la configuración de sshd.",
            ssh_weak))
    if vpn_weak:
        out.append(hallazgo(
            "cfg-openvpn-debil", "high", "configuracion", "OpenVPN configurado con cifrados o versiones obsoletas",
            "La VPN acepta métodos de cifrado o versiones del protocolo que ya no son seguros.",
            f"{len(vpn_weak)} directiva(s) de OpenVPN con Blowfish, DES, RC2 o TLS 1.0/1.1.",
            "Por la VPN suele pasar el tráfico interno más sensible.",
            "Usar AES-256-GCM o ChaCha20-Poly1305 en data-ciphers y tls-version-min 1.2.",
            vpn_weak))
    return out


# ---------------------------------------------------------- certificados en disco


def reglas_certificados(certs: list[dict]) -> list[dict]:
    out = []
    vencidos = [c for c in certs if c["days_left"] < 0]
    por_vencer = [c for c in certs if 0 <= c["days_left"] < 15]
    debiles = [c for c in certs if c["key_type"] in ("RSA", "DSA") and (c["key_bits"] or 0) < 2048]
    sha1 = [c for c in certs if (c.get("signature_hash") or "") in ("sha1", "md5")]
    largos = [c for c in certs if c["validity_days"] > 200]
    nombre = lambda c: f"{c['archivo']} ({c.get('subject') or 'sin nombre'})"  # noqa: E731

    if vencidos:
        out.append(hallazgo("disco-cert-vencido", "critical", "certificados", f"{len(vencidos)} certificado(s) vencido(s)",
                            "Hay certificados vencidos: los servicios que los usan muestran errores o dejan de funcionar.",
                            "Certificados con fecha de vencimiento pasada.", "Un certificado vencido rompe la confianza en el servicio.",
                            "Renovarlos o, si ya no se usan, retirarlos de la configuración.", [nombre(c) for c in vencidos]))
    if por_vencer:
        out.append(hallazgo("disco-cert-por-vencer", "high", "certificados", f"{len(por_vencer)} certificado(s) vencen en menos de 15 días",
                            "Hay certificados a punto de vencer.", "Vencen en menos de 15 días.",
                            "Si la renovación es manual, hay riesgo de corte del servicio.",
                            "Renovarlos ahora y automatizar la renovación.", [nombre(c) for c in por_vencer]))
    if debiles:
        out.append(hallazgo("disco-cert-clave-debil", "critical", "certificados", f"{len(debiles)} certificado(s) con clave débil",
                            "Hay certificados con claves demasiado cortas incluso para las computadoras actuales.",
                            "Claves RSA o DSA de menos de 2048 bits.", "Son atacables hoy, sin computación cuántica.",
                            "Reemitirlos con ECDSA P-256 o RSA 3072.", [nombre(c) for c in debiles]))
    if sha1:
        out.append(hallazgo("disco-cert-sha1", "high", "certificados", f"{len(sha1)} certificado(s) firmados con SHA-1 o MD5",
                            "Hay certificados firmados con métodos que ya se pueden falsificar.",
                            "Firma con SHA-1 o MD5.", "SHA-1 y MD5 tienen colisiones prácticas.",
                            "Reemitirlos con SHA-256 o superior.", [nombre(c) for c in sha1]))
    if certs:
        out.append(hallazgo("disco-cert-clasico", "medium", "certificados",
                            f"{len(certs)} certificado(s) en disco con firma clásica",
                            "Los «documentos de identidad digitales» de los servicios usan firmas que las futuras computadoras "
                            "cuánticas podrían falsificar. Lo importante hoy es tenerlos inventariados y poder cambiarlos rápido.",
                            "Todos usan RSA o curvas elípticas (vulnerables al algoritmo de Shor).",
                            "El NIST IR 8547 los considera obsoletos después de 2030 y no permitidos después de 2035.",
                            "Mantener este inventario actualizado, automatizar la renovación y, en la PKI interna, empezar a probar ML-DSA.",
                            [f"{nombre(c)}: {c['key_type']} {c.get('curve') or c.get('key_bits') or ''}".strip() for c in certs]))
    if largos:
        out.append(hallazgo("disco-cert-larga-duracion", "low", "certificados",
                            f"{len(largos)} certificado(s) de larga duración",
                            "Algunos certificados duran más de 200 días, lo que suele indicar renovación manual.",
                            "Vigencia mayor a 200 días.",
                            "La agilidad criptográfica depende de poder reemplazar certificados rápido.",
                            "Automatizar la emisión y renovación (ACME o el gestor de certificados de la organización).",
                            [f"{nombre(c)}: {c['validity_days']} días" for c in largos]))
    return out


# ------------------------------------------------------------ SSH y WireGuard


def reglas_claves_host(claves: list[dict]) -> list[dict]:
    out = []
    dsa = [k for k in claves if k["tipo"] == "ssh-dss"]
    rsa_chica = [k for k in claves if k["tipo"] == "ssh-rsa" and (k["bits"] or 0) < 2048]
    if dsa or rsa_chica:
        out.append(hallazgo("ssh-hostkey-debil", "high", "ssh", "Claves de host SSH débiles",
                            "El servidor se identifica ante los técnicos con claves demasiado débiles.",
                            "Claves DSA o RSA de menos de 2048 bits.", "Son atacables con computación clásica.",
                            "Regenerar las claves de host (Ed25519) y retirar las débiles de sshd_config.",
                            [k["archivo"] for k in dsa + rsa_chica]))
    if claves:
        out.append(hallazgo("ssh-hostkey-clasica", "low", "ssh", "Claves de host SSH con firma clásica",
                            "El servidor se identifica con firmas clásicas. Todavía no hay una alternativa poscuántica "
                            "estándar en OpenSSH: alcanza con tenerlas inventariadas.",
                            ", ".join(f"{k['tipo']} {k['bits'] or ''}".strip() for k in claves) + ".",
                            "RSA, ECDSA y Ed25519 son vulnerables al algoritmo de Shor, como toda firma clásica.",
                            "Seguir la evolución de OpenSSH hacia firmas poscuánticas y mantener este inventario.",
                            [k["archivo"] for k in claves]))
    return out


def reglas_wireguard(interfaces: list[str]) -> list[dict]:
    if not interfaces:
        return []
    return [hallazgo(
        "wireguard-clasico", "medium", "vpn", "VPN WireGuard con intercambio de claves clásico",
        "La VPN usa un método para acordar claves (Curve25519) que una computadora cuántica podría romper. "
        "WireGuard permite agregar una clave compartida extra que la protege.",
        f"Interfaces WireGuard activas: {', '.join(interfaces)}.",
        "Curve25519 es vulnerable a Shor. WireGuard admite una PresharedKey (clave simétrica adicional) que, según su "
        "propio diseño, agrega resistencia poscuántica.",
        "Verificar que cada peer tenga PresharedKey configurada (el agente no lee esa configuración porque contiene la "
        "clave privada).",
        [f"interfaz {i}" for i in interfaces],
    )]


def servicios_sin_tls(servicios: list[dict]) -> list[dict]:
    expuestos = [s for s in servicios if s.get("protocolo") == "otro" and s.get("expuesto")]
    if not expuestos:
        return []
    return [hallazgo(
        "servicios-sin-tls", "low", "servicios", f"{len(expuestos)} servicio(s) accesibles en la red sin TLS directo",
        "Hay programas que reciben conexiones desde la red sin cifrado propio. Puede estar bien si van detrás de un "
        "proxy o usan STARTTLS, pero conviene revisarlos.",
        "Puertos abiertos a la red que no respondieron con TLS ni SSH.",
        "Lo que viaja sin cifrar se puede leer hoy, sin esperar a la computación cuántica.",
        "Confirmar que cada uno sea solo de red interna, que esté detrás de un proxy con TLS o que use STARTTLS.",
        [f"puerto {s['puerto']} ({s.get('proceso') or 'proceso no visible'}) en {', '.join(s['direcciones'])}" for s in expuestos],
    )]
