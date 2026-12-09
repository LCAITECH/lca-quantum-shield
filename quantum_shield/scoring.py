"""Quantum Readiness Score: puntaje, hallazgos y plan de migración.

La metodología es pública a propósito (ver METHODOLOGY): el puntaje es un
indicador propio de LCA ITECH, no una certificación oficial.
"""

from __future__ import annotations

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "ok": 4}

METHODOLOGY = [
    {
        "id": "kex",
        "name": "Intercambio de claves poscuántico",
        "max": 35,
        "what": "Si el servidor negocia ML-KEM híbrido (X25519MLKEM768) en TLS 1.3.",
    },
    {
        "id": "protocols",
        "name": "Protocolos",
        "max": 15,
        "what": "TLS 1.3 habilitado (requisito para el híbrido) y TLS 1.0/1.1 deshabilitados.",
    },
    {
        "id": "pfs",
        "name": "Secreto perfecto hacia adelante",
        "max": 10,
        "what": "Que ninguna conexión dependa de transportar la clave con RSA.",
    },
    {
        "id": "cert",
        "name": "Certificado y agilidad",
        "max": 20,
        "what": "Fortaleza de la clave, hash de firma, confianza y renovación automática.",
    },
    {
        "id": "symmetric",
        "name": "Cifrado simétrico",
        "max": 5,
        "what": "AES-256 o ChaCha20 frente al algoritmo de Grover; sin 3DES ni RC4.",
    },
    {
        "id": "ssh",
        "name": "SSH",
        "max": 15,
        "what": "Intercambio poscuántico en SSH. No aplica si el puerto 22 no está expuesto ni en la versión pública del análisis.",
    },
]

# Tope cuando no se pudo comprobar el intercambio poscuántico: como máximo, nota C.
INCONCLUSIVE_CAP = 69

GRADES = [
    (85, "A", "Preparado", "Tu superficie externa ya negocia criptografía poscuántica."),
    (70, "B", "En buen camino", "La base es sólida; faltan pasos puntuales para la transición."),
    (50, "C", "Expuesto", "Hay brechas que dejan tráfico expuesto a «cosechar ahora, descifrar después»."),
    (30, "D", "Vulnerable", "La infraestructura depende de criptografía vulnerable a la computación cuántica."),
    (0, "E", "Crítico", "Además del riesgo cuántico hay problemas de seguridad actuales."),
]

SNIPPETS = {
    "tls_pq": [
        {
            "label": "Nginx (con OpenSSL 3.5+)",
            "lang": "nginx",
            "code": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;",
        },
        {
            "label": "Apache httpd (con OpenSSL 3.5+)",
            "lang": "apache",
            "code": "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1",
        },
        {
            "label": "HAProxy (con OpenSSL 3.5+)",
            "lang": "haproxy",
            "code": "global\n    ssl-default-bind-options ssl-min-ver TLSv1.2\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384",
        },
    ],
    "legacy_tls": [
        {"label": "Nginx", "lang": "nginx", "code": "ssl_protocols TLSv1.2 TLSv1.3;"},
        {"label": "Apache httpd", "lang": "apache", "code": "SSLProtocol -all +TLSv1.2 +TLSv1.3"},
    ],
    "rsa_kex": [
        {
            "label": "Nginx",
            "lang": "nginx",
            "code": "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;\nssl_prefer_server_ciphers off;",
        }
    ],
    "ssh_pq": [
        {
            "label": "/etc/ssh/sshd_config (OpenSSH 9.9+)",
            "lang": "sshd",
            "code": "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
        }
    ],
    "acme": [
        {
            "label": "Renovación automática con Certbot",
            "lang": "bash",
            "code": "certbot certonly --nginx -d ejemplo.com --key-type ecdsa\nsystemctl enable --now certbot.timer",
        }
    ],
}


# Explicación para quien no tiene formación técnica (gerencia, dirección, área legal).
PLAIN = {
    "pq-kex-ok": "Las conexiones con su sitio ya usan un «doble candado»: uno tradicional y otro resistente a las futuras "
    "computadoras cuánticas. Si uno falla, el otro sigue protegiendo.",
    "pq-not-preferred": "El candado nuevo está instalado, pero el servidor sigue eligiendo el viejo incluso cuando el visitante "
    "podría usar el nuevo.",
    "pq-draft": "Se instaló una versión de prueba del candado nuevo que ya nadie usa. En la práctica, las conexiones siguen "
    "usando el candado viejo.",
    "pq-inconclusive": "No pudimos comprobar este punto desde afuera. Puede haber un firewall que lo impide; conviene verificarlo "
    "con su equipo técnico.",
    "pq-kex-missing": "La información que viaja hoy entre sus clientes y su sitio está protegida, pero alguien podría guardarla "
    "y abrirla dentro de unos años con una computadora cuántica. Es como mandar cartas en sobres que hoy nadie puede abrir, "
    "pero que mañana sí.",
    "no-tls13": "Su sitio no usa la versión más moderna del protocolo de seguridad de internet, que es la única que admite "
    "la protección poscuántica. Es el primer paso que bloquea a todos los demás.",
    "legacy-tls": "Su sitio todavía acepta versiones viejas del protocolo de seguridad, retiradas hace años. Es como mantener "
    "abierta una puerta trasera antigua por si alguien la necesita.",
    "rsa-kex-preferred": "Con este método, si algún día alguien obtiene la llave maestra del servidor, podría abrir de una sola "
    "vez todas las conversaciones que haya guardado.",
    "rsa-kex": "El servidor todavía acepta, si alguien lo pide, un método en el que una sola llave maestra abre todas las "
    "conversaciones guardadas.",
    "cert-classic-signature": "El «documento de identidad digital» de su sitio usa una firma que las futuras computadoras "
    "cuánticas podrían falsificar. Hoy no existe un reemplazo disponible en internet: lo importante es estar en condiciones "
    "de cambiarlo rápido cuando exista.",
    "cert-weak-key": "La firma del certificado es demasiado débil incluso para las computadoras actuales.",
    "cert-weak-hash": "El certificado está firmado con un método antiguo que hoy ya se puede falsificar.",
    "cert-untrusted": "Los navegadores no confían en el certificado del sitio: sus visitantes pueden ver advertencias de "
    "seguridad.",
    "cert-expired": "El certificado del sitio venció: los visitantes ven advertencias o no pueden entrar.",
    "cert-not-yet-valid": "El certificado tiene fecha de inicio futura: por ahora los equipos no lo aceptan.",
    "cert-self-signed": "Es como un documento de identidad hecho por uno mismo: nadie más lo respalda.",
    "cert-expiring": "El certificado vence en pocos días. Si no se renueva a tiempo, el sitio va a mostrar advertencias.",
    "cert-manual": "El certificado se renueva con poca frecuencia, probablemente a mano. Las reglas de la industria van a "
    "exigir renovarlo cada vez más seguido; automatizarlo también facilita cualquier cambio futuro.",
    "weak-ciphers": "El servidor acepta métodos de cifrado antiguos que ya se pueden romper hoy, sin computadoras cuánticas.",
    "ssh-pq-ok": "La «puerta de servicio» que usan los técnicos para administrar sus servidores ya tiene protección poscuántica.",
    "ssh-pq-missing": "La «puerta de servicio» que usan los técnicos para administrar sus servidores todavía tiene solo el "
    "candado tradicional.",
    "ssh-weak": "La puerta de servicio de los técnicos acepta métodos viejos que conviene retirar.",
}


def _finding(fid, severity, category, title, summary, why, action, snippets=None):
    return {
        "id": fid,
        "severity": severity,
        "category": category,
        "title": title,
        "plain": PLAIN.get(fid, ""),
        "summary": summary,
        "why": why,
        "action": action,
        "snippets": SNIPPETS.get(snippets, []) if snippets else [],
    }


def evaluate_ssh(ssh: dict) -> tuple[int | None, list[dict]]:
    """Puntaje SSH (sobre 15) y hallazgos. Devuelve (None, []) si no hay SSH que evaluar."""
    if not (ssh.get("is_ssh") and ssh.get("kex")):
        return None, []
    score, findings = 0, []
    if ssh.get("pq_kex"):
        score += 10
        findings.append(
            _finding(
                "ssh-pq-ok",
                "ok",
                "ssh",
                "SSH con intercambio de claves poscuántico",
                f"El servidor ofrece {', '.join(ssh['pq_kex'][:2])}.",
                "Las sesiones de administración quedan protegidas contra «cosechar ahora, descifrar después».",
                "Mantener OpenSSH actualizado (10.0+ usa mlkem768x25519-sha256 por defecto).",
            )
        )
    else:
        findings.append(
            _finding(
                "ssh-pq-missing",
                "high",
                "ssh",
                "SSH sin intercambio de claves poscuántico",
                f"Banner: {ssh.get('banner')}. Solo ofrece intercambio clásico.",
                "Por SSH pasan credenciales, configuraciones y datos de administración: justo lo que un atacante querría grabar.",
                "Actualizar a OpenSSH 9.9+ (10.0 lo trae por defecto) y priorizar mlkem768x25519-sha256.",
                "ssh_pq",
            )
        )
    weak = ssh.get("weak_kex", []) + ssh.get("weak_ciphers", []) + ssh.get("weak_hostkeys", [])
    if not weak:
        score += 5
    else:
        findings.append(
            _finding(
                "ssh-weak",
                "medium",
                "ssh",
                "SSH acepta algoritmos obsoletos",
                f"Se ofrecen: {', '.join(weak[:5])}.",
                "SHA-1 ya tiene ataques de colisión prácticos (por eso OpenSSH deshabilitó ssh-rsa por defecto en la versión 8.8) "
                "y los cifrados débiles permiten ataques de degradación.",
                "Quitar los algoritmos obsoletos de KexAlgorithms, Ciphers y HostKeyAlgorithms.",
                "ssh_pq",
            )
        )
    return score, findings


def _key_desc(cert: dict) -> str:
    kt = cert.get("key_type")
    return f"{kt} {cert.get('key_bits') or 0} bits" if kt == "RSA" else f"{kt} {cert.get('curve') or ''}".strip()


def _alternate_findings(alt: dict) -> list[dict]:
    """Problemas graves del segundo certificado.

    No cambia los puntos (se calculan con el que recibe un cliente moderno), pero quien
    solo admite ese certificado queda expuesto: tiene que aparecer.
    """
    kt, bits, days = alt.get("key_type"), alt.get("key_bits") or 0, alt.get("days_left", 999)
    quien = "Lo reciben los clientes que no admiten el certificado principal."
    out = []
    if kt in ("RSA", "DSA") and bits < 2048:
        out.append(_finding("cert-weak-key", "critical", "cert", f"Segundo certificado con clave {kt} débil ({bits} bits)",
                            "La clave está por debajo del mínimo aceptado.", f"{quien} Es atacable con computación clásica.",
                            "Reemitir ese certificado con ECDSA P-256 o RSA 3072, o retirarlo."))
    if alt.get("signature_hash") in ("sha1", "md5"):
        name = "SHA-1" if alt["signature_hash"] == "sha1" else "MD5"
        out.append(_finding("cert-weak-hash", "high", "cert", f"Segundo certificado firmado con {name}",
                            f"La firma de ese certificado usa {name}.", f"{quien} {name} se puede falsificar hoy.",
                            "Reemitirlo con una firma SHA-256 o superior, o retirarlo."))
    if days < 0:
        out.append(_finding("cert-expired", "critical", "cert", "Segundo certificado vencido", f"Venció hace {-days} días.",
                            f"{quien} Sus conexiones fallan o muestran advertencias.",
                            "Renovarlo o retirarlo de la configuración.", "acme"))
    elif days < 15:
        out.append(_finding("cert-expiring", "high", "cert", f"El segundo certificado vence en {days} días",
                            "La renovación es inminente.", f"{quien} Si no se renueva, sus conexiones van a fallar.",
                            "Renovarlo ahora y automatizar la renovación.", "acme"))
    return out


def grade_for(total: int) -> tuple[str, str, str]:
    """(letra, etiqueta, frase) para un puntaje de 0 a 100."""
    g = next(g for g in GRADES if total >= g[0])
    return g[1], g[2], g[3]


def certificate_findings(cert: dict) -> list[dict]:
    """Hallazgos de un certificado: los usan el análisis de un servidor y la revisión a mano."""
    kt, bits = cert.get("key_type"), cert.get("key_bits") or 0
    validity = cert.get("validity_days") or 9999
    findings: list[dict] = []
    alt = cert.get("alternate")
    key_desc = _key_desc(cert) + (f" y {_key_desc(alt)}" if alt else "")
    findings.append(
        _finding(
            "cert-classic-signature",
            "medium",
            "cert",
            f"Firma del certificado vulnerable a largo plazo ({key_desc})",
            "La identidad del sitio se prueba con criptografía de clave pública clásica.",
            "El algoritmo de Shor rompe RSA y ECDSA. El NIST IR 8547 (versión final, octubre de 2026) los declara obsoletos después de 2030 "
            "y no permitidos bajo sus estándares después de 2035. "
            "En la Web pública todavía no hay certificados poscuánticos: lo que corresponde hoy es estar listo para cambiarlos rápido.",
            "Inventariar todos los certificados, automatizar su renovación y exigir a la autoridad certificante una hoja de ruta hacia ML-DSA. "
            "En la PKI interna ya se puede empezar a probar ML-DSA.",
        )
    )
    if kt in ("RSA", "DSA") and bits < 2048:
        findings.append(
            _finding(
                "cert-weak-key",
                "critical",
                "cert",
                f"Clave {kt} débil ({bits} bits)",
                "La clave del certificado está por debajo del mínimo aceptado.",
                "Es atacable con computación clásica, no hace falta esperar a la cuántica.",
                "Reemitir el certificado con ECDSA P-256 o RSA 3072.",
            )
        )
    if cert.get("signature_hash") in ("sha1", "md5"):
        name = "SHA-1" if cert["signature_hash"] == "sha1" else "MD5"
        findings.append(
            _finding(
                "cert-weak-hash",
                "high",
                "cert",
                f"Certificado firmado con {name}",
                f"La firma del certificado usa {name}.",
                f"{name} tiene colisiones prácticas: se puede falsificar hoy, sin computadora cuántica.",
                "Reemitir el certificado con una firma SHA-256 o superior.",
            )
        )
    if cert.get("trusted") is False:  # None = no se pudo verificar (sin nombre de host)
        findings.append(
            _finding(
                "cert-untrusted",
                "high",
                "cert",
                "El certificado no es de confianza",
                f"La validación falló: {cert.get('trust_error')}.",
                "Los usuarios ven advertencias y la cadena de confianza no garantiza la identidad del servidor.",
                "Reemitir con una autoridad certificante reconocida e incluir la cadena intermedia completa.",
            )
        )
    days = cert.get("days_left", 999)
    if days < 0:
        findings.append(
            _finding("cert-expired", "critical", "cert", "Certificado vencido", f"Venció hace {-days} días.",
                     "Las conexiones fallan o muestran advertencias.", "Renovar inmediatamente y automatizar la renovación.", "acme")
        )
    elif days < 15:
        findings.append(
            _finding("cert-expiring", "high", "cert", f"El certificado vence en {days} días",
                     "La renovación es inminente.", "Si la renovación es manual, hay riesgo de corte.",
                     "Renovar ahora y automatizar con ACME.", "acme")
        )
    if validity > 200:
        findings.append(
            _finding(
                "cert-manual",
                "low",
                "cert",
                f"Certificado de larga duración ({validity} días)",
                "Sugiere renovación manual.",
                "La agilidad criptográfica depende de poder reemplazar certificados rápido. Además el CA/Browser Forum baja la vigencia máxima "
                "a 100 días en marzo de 2027 y a 47 días en 2029: la renovación manual deja de ser viable.",
                "Automatizar la emisión con ACME (Let's Encrypt, Certbot o el gestor de la nube).",
                "acme",
            )
        )
    if alt:
        present = {f["id"] for f in findings}
        findings += [f for f in _alternate_findings(alt) if f["id"] not in present]
    return findings


def evaluate(protocols: dict, pq: dict, cert: dict, ssh: dict) -> dict:
    cats: dict[str, dict] = {m["id"]: {**m, "score": 0, "applicable": True} for m in METHODOLOGY}
    findings: list[dict] = []
    versions = protocols.get("versions", {})
    tls13 = versions.get("TLS 1.3", False)

    # 1. Intercambio de claves poscuántico ---------------------------------
    if pq.get("hybrid_supported"):
        cats["kex"]["score"] = 35
        names = ", ".join(n for n in pq["supported_names"] if "Draft" not in n)
        findings.append(
            _finding(
                "pq-kex-ok",
                "ok",
                "kex",
                "Intercambio de claves poscuántico activo",
                f"El servidor negocia {names}. Los navegadores modernos ya se conectan con protección poscuántica.",
                "Este es el control más importante hoy: protege el tráfico contra quien lo graba ahora para descifrarlo cuando exista una computadora cuántica capaz.",
                "Mantener la configuración y verificar que todos los servicios (APIs, subdominios, balanceadores) la hereden.",
            )
        )
        if pq.get("modern_client_choice") and pq["modern_client_choice"] not in pq["supported_names"]:
            findings.append(
                _finding(
                    "pq-not-preferred",
                    "low",
                    "kex",
                    "El servidor prefiere el grupo clásico",
                    f"Cuando un cliente ofrece ambos, el servidor elige {pq['modern_client_choice']} en lugar del híbrido.",
                    "El soporte existe pero no se usa con los clientes que lo ofrecen.",
                    "Poner X25519MLKEM768 primero en la lista de grupos del servidor.",
                    "tls_pq",
                )
            )
    elif pq.get("draft_only"):
        cats["kex"]["score"] = 10
        findings.append(
            _finding(
                "pq-draft",
                "high",
                "kex",
                "Solo soporta un borrador obsoleto (Kyber draft)",
                "El servidor acepta X25519Kyber768Draft00, la versión experimental previa al estándar FIPS 203.",
                "Los navegadores ya retiraron el borrador: en la práctica las conexiones caen al intercambio clásico.",
                "Actualizar la librería TLS (OpenSSL 3.5+, BoringSSL o Go 1.24+) y habilitar X25519MLKEM768.",
                "tls_pq",
            )
        )
    elif pq.get("inconclusive"):
        cats["kex"]["applicable"] = False
        findings.append(
            _finding(
                "pq-inconclusive",
                "medium",
                "kex",
                "No se pudo determinar el soporte poscuántico",
                "Las sondas TLS 1.3 no obtuvieron respuesta interpretable.",
                "Puede haber un firewall o balanceador que filtra saludos TLS no estándar.",
                "Repetir el escaneo o verificar manualmente con OpenSSL 3.5: openssl s_client -groups X25519MLKEM768.",
            )
        )
    else:
        findings.append(
            _finding(
                "pq-kex-missing",
                "critical" if not tls13 else "high",
                "kex",
                "Sin intercambio de claves poscuántico",
                "El servidor solo negocia intercambio de claves clásico (" + (pq.get("preferred_classic") or "ECDHE") + ").",
                "Un atacante puede grabar hoy el tráfico cifrado y descifrarlo cuando exista una computadora cuántica capaz "
                "(«cosechar ahora, descifrar después»). Los datos con vida útil larga ya están en riesgo.",
                "Actualizar la terminación TLS a OpenSSL 3.5+ (o usar una CDN que ya lo soporte) y habilitar el grupo híbrido X25519MLKEM768, "
                "que es compatible con clientes viejos porque cae al intercambio clásico si hace falta.",
                "tls_pq",
            )
        )

    # 2. Protocolos -----------------------------------------------------------
    legacy = [v for v in ("TLS 1.0", "TLS 1.1") if versions.get(v)]
    cats["protocols"]["score"] = (9 if tls13 else 0) + (6 - 3 * len(legacy))
    if not tls13:
        findings.append(
            _finding(
                "no-tls13",
                "critical",
                "protocols",
                "TLS 1.3 no está habilitado",
                "El servidor no acepta TLS 1.3.",
                "El intercambio de claves poscuántico solo existe en TLS 1.3: sin él, la migración está bloqueada.",
                "Habilitar TLS 1.3 en el servidor o balanceador. Suele requerir actualizar el sistema operativo o la librería TLS.",
                "legacy_tls",
            )
        )
    if legacy:
        findings.append(
            _finding(
                "legacy-tls",
                "high",
                "protocols",
                f"Protocolos obsoletos habilitados: {' y '.join(legacy)}",
                f"El servidor todavía acepta {', '.join(legacy)}, retirados oficialmente en 2021 (RFC 8996).",
                "No es un riesgo cuántico, pero indica configuración heredada: lo viejo suele ser lo que frena la migración.",
                "Deshabilitar TLS 1.0 y 1.1. Verificar antes si algún cliente o integración antigua depende de ellos.",
                "legacy_tls",
            )
        )

    # 3. Secreto perfecto hacia adelante -------------------------------------
    cats["pfs"]["score"] = 10
    if protocols.get("tls12_forward_secrecy") is False:
        cats["pfs"]["score"] = 0
        findings.append(
            _finding(
                "rsa-kex-preferred",
                "critical",
                "pfs",
                "La conexión TLS 1.2 preferida no tiene secreto perfecto",
                f"El servidor elige {protocols.get('tls12_cipher')}, que transporta la clave de sesión cifrada con RSA.",
                "Con transporte RSA, romper una sola clave privada (hoy por robo, mañana con una computadora cuántica) descifra todo el tráfico grabado.",
                "Priorizar suites ECDHE y retirar las suites de transporte RSA.",
                "rsa_kex",
            )
        )
    elif protocols.get("rsa_key_transport"):
        cats["pfs"]["score"] = 5
        findings.append(
            _finding(
                "rsa-kex",
                "medium",
                "pfs",
                "Acepta transporte de clave RSA (sin secreto perfecto)",
                f"Un cliente que lo pida puede negociar {protocols.get('rsa_key_transport_cipher')}.",
                "Las sesiones con esas suites quedan expuestas en bloque si la clave privada del servidor se compromete, ahora o en la era cuántica.",
                "Retirar las suites sin ECDHE/DHE de la configuración de TLS 1.2.",
                "rsa_kex",
            )
        )

    # 4. Certificado ----------------------------------------------------------
    if cert.get("available"):
        score = 0
        kt, bits = cert.get("key_type"), cert.get("key_bits") or 0
        if (kt == "RSA" and bits >= 3072) or kt in ("ECDSA", "Ed25519", "Ed448"):
            score += 8
        elif kt == "RSA" and bits >= 2048:
            score += 5
        if (cert.get("signature_hash") or "sha256") not in ("sha1", "md5"):
            score += 4
        validity = cert.get("validity_days") or 9999
        score += 5 if validity <= 100 else 3 if validity <= 200 else 0
        if cert.get("trusted"):
            score += 3
        cats["cert"]["score"] = score

        findings += certificate_findings(cert)
    else:
        cats["cert"]["applicable"] = False

    # 5. Simétrico ------------------------------------------------------------
    bits = protocols.get("best_bits") or 0
    cats["symmetric"]["score"] = 5 if bits >= 256 else 4 if bits >= 128 else 0
    if protocols.get("weak_ciphers"):
        cats["symmetric"]["score"] = 0
        findings.append(
            _finding(
                "weak-ciphers",
                "high",
                "symmetric",
                "Acepta cifrados simétricos rotos",
                f"El servidor negocia {protocols.get('weak_cipher')}.",
                "3DES y RC4 tienen ataques prácticos hoy (Sweet32, sesgos de RC4); las suites NULL directamente no cifran.",
                "Retirar 3DES, RC4 y NULL; dejar solo AES-GCM y ChaCha20-Poly1305.",
                "rsa_kex",
            )
        )

    # 6. SSH ------------------------------------------------------------------
    ssh_score, ssh_findings = evaluate_ssh(ssh)
    findings += ssh_findings
    if ssh_score is None:
        cats["ssh"]["applicable"] = False
    else:
        cats["ssh"]["score"] = ssh_score

    # Total ---------------------------------------------------------------------
    applicable = [c for c in cats.values() if c["applicable"]]
    got = sum(max(0, c["score"]) for c in applicable)
    maximum = sum(c["max"] for c in applicable) or 1
    total = round(100 * got / maximum)
    if any(f["severity"] == "critical" for f in findings):
        total = min(total, 49)  # un problema crítico no puede quedar en zona verde
    unverified = bool(pq.get("inconclusive"))
    if unverified:
        total = min(total, INCONCLUSIVE_CAP)  # sin comprobar el control principal no hay «preparado»

    grade = next(g for g in GRADES if total >= g[0])
    label, headline = grade[2], grade[3]
    if unverified:
        label = "Sin comprobar" if total >= 50 else label
        headline = (
            "No se pudo comprobar el intercambio de claves poscuántico, que es el punto más importante: "
            "el puntaje cubre solo el resto."
        )
    findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])

    return {
        "score": {
            "total": total,
            "grade": grade[1],
            "label": label,
            "headline": headline,
            "categories": [
                {k: c[k] for k in ("id", "name", "score", "max", "applicable", "what")} for c in cats.values()
            ],
        },
        "summary": _summary(pq, findings, ssh),
        "findings": findings,
        "plan": _plan(findings),
        "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER},
    }


def _summary(pq: dict, findings: list[dict], ssh: dict) -> str:
    if pq.get("inconclusive"):
        first = "No pudimos comprobar si el servidor ofrece intercambio de claves poscuántico: conviene verificarlo con el equipo técnico."
    elif pq.get("hybrid_supported"):
        first = "El servidor ya negocia intercambio de claves híbrido poscuántico: el tráfico con navegadores modernos está protegido contra «cosechar ahora, descifrar después»."
    else:
        first = "El servidor todavía no ofrece intercambio de claves poscuántico: el tráfico cifrado de hoy podría almacenarse y descifrarse cuando existan computadoras cuánticas capaces."
    issues = [f for f in findings if f["severity"] in ("critical", "high")]
    if issues:
        second = f" Detectamos {len(issues)} punto{'s' if len(issues) != 1 else ''} de atención prioritaria."
    else:
        second = " No detectamos problemas de prioridad alta en la superficie externa."
    third = (
        " Este resultado cubre solo los servicios expuestos a internet; la infraestructura interna"
        " (bases de datos, backups, VPN, aplicaciones) requiere una auditoría autorizada."
    )
    return first + second + third


def _plan(findings: list[dict]) -> list[dict]:
    immediate = [f["title"] for f in findings if f["severity"] in ("critical", "high")]
    short = [f["title"] for f in findings if f["severity"] in ("medium", "low") and f["id"] != "cert-classic-signature"]
    return [
        {
            "phase": "Inmediato",
            "horizon": "0 a 3 meses",
            "items": immediate
            or ["Mantener la configuración actual y monitorear cambios"],
        },
        {
            "phase": "Corto plazo",
            "horizon": "3 a 12 meses",
            "items": short
            + [
                "Inventario criptográfico interno (CBOM): aplicaciones, VPN, bases de datos, librerías",
                "Clasificar datos por vida útil: lo que debe seguir secreto más de 10 años va primero",
                "Exigir a proveedores críticos su hoja de ruta poscuántica",
            ],
        },
        {
            "phase": "Mediano plazo",
            "horizon": "1 a 3 años",
            "items": [
                "Migrar PKI interna y firmas de código a ML-DSA / SLH-DSA",
                "Incorporar agilidad criptográfica: poder cambiar algoritmos sin reescribir sistemas",
                "Avanzar la transición antes de 2030: después de ese año el NIST considera obsoletos RSA y ECC (IR 8547)",
            ],
        },
    ]
