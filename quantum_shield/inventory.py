"""Inventario criptográfico: cada algoritmo detectado, su función y su riesgo cuántico.

Clasifica en las familias de docs/ALGORITMOS.md:
  broken    -> roto hoy, sin computación cuántica
  classic   -> clave pública clásica, vulnerable al algoritmo de Shor
  symmetric -> cifrado simétrico, resistente (Grover reduce el margen)
  hash      -> funciones hash, resistentes
  pq        -> poscuántico, diseñado para resistir
"""

from __future__ import annotations

FAMILIES = {
    "broken": {"label": "Roto hoy", "priority": "Inmediata", "order": 0},
    "classic": {"label": "Vulnerable (Shor)", "priority": "Alta", "order": 1},
    "symmetric": {"label": "Resistente", "priority": "Baja", "order": 2},
    "hash": {"label": "Resistente", "priority": "Baja", "order": 3},
    "pq": {"label": "Poscuántico", "priority": "Destino", "order": 4},
}

KEX, SIG, ENC, HASH = "Intercambio de claves", "Firma / identidad", "Cifrado de datos", "Hash / integridad"

CLASSIC_GROUPS = {
    "x25519": "X25519 (ECDH)",
    "x448": "X448 (ECDH)",
    "secp256r1": "ECDH P-256",
    "secp384r1": "ECDH P-384",
    "secp521r1": "ECDH P-521",
    "ffdhe2048": "DH finito 2048",
    "ffdhe3072": "DH finito 3072",
}

PQ_GROUPS = {
    "X25519MLKEM768": ("ML-KEM-768 + X25519", "Híbrido: ML-KEM (FIPS 203) combinado con X25519."),
    "SecP256r1MLKEM768": ("ML-KEM-768 + P-256", "Híbrido: ML-KEM (FIPS 203) combinado con P-256."),
    "SecP384r1MLKEM1024": ("ML-KEM-1024 + P-384", "Híbrido: ML-KEM (FIPS 203) combinado con P-384."),
    "MLKEM768": ("ML-KEM-768", "ML-KEM puro (FIPS 203)."),
    "MLKEM1024": ("ML-KEM-1024", "ML-KEM puro (FIPS 203)."),
    "X25519Kyber768Draft00": ("Kyber-768 + X25519 (borrador)", "Borrador previo al estándar; los navegadores ya lo retiraron."),
}

DRAFT_ALGORITHM = PQ_GROUPS["X25519Kyber768Draft00"][0]
DRAFT_STATUS = "Borrador retirado"

SYMMETRIC = {
    "AES_128_GCM": "AES-128-GCM", "AES_256_GCM": "AES-256-GCM", "AES_128_CCM": "AES-128-CCM",
    "CHACHA20_POLY1305": "ChaCha20-Poly1305",
    "AES128-GCM": "AES-128-GCM", "AES256-GCM": "AES-256-GCM", "CHACHA20-POLY1305": "ChaCha20-Poly1305",
    "AES128": "AES-128-CBC", "AES256": "AES-256-CBC", "DES-CBC3": "3DES", "RC4": "RC4",
}

HASHES = {"SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA": "SHA-1", "MD5": "MD5"}

SSH_KEX = {
    "mlkem768x25519-sha256": ("ML-KEM-768 + X25519", "pq", "Híbrido estándar de OpenSSH (9.9+, por defecto desde 10.0)."),
    "mlkem768nistp256-sha256": ("ML-KEM-768 + P-256", "pq", None),
    "mlkem1024nistp384-sha384": ("ML-KEM-1024 + P-384", "pq", None),
    "sntrup761x25519-sha512@openssh.com": ("NTRU Prime + X25519", "pq", "Poscuántico, aunque no es estándar del NIST. OpenSSH lo usa desde 9.0."),
    "sntrup761x25519-sha512": ("NTRU Prime + X25519", "pq", "Poscuántico, aunque no es estándar del NIST. OpenSSH lo usa desde 9.0."),
    "curve25519-sha256": ("X25519 (ECDH)", "classic", None),
    "curve25519-sha256@libssh.org": ("X25519 (ECDH)", "classic", None),
    "ecdh-sha2-nistp256": ("ECDH P-256", "classic", None),
    "ecdh-sha2-nistp384": ("ECDH P-384", "classic", None),
    "ecdh-sha2-nistp521": ("ECDH P-521", "classic", None),
    "diffie-hellman-group14-sha256": ("DH finito (SSH)", "classic", None),
    "diffie-hellman-group16-sha512": ("DH finito (SSH)", "classic", None),
    "diffie-hellman-group18-sha512": ("DH finito (SSH)", "classic", None),
    "diffie-hellman-group-exchange-sha256": ("DH finito (SSH)", "classic", None),
    "diffie-hellman-group1-sha1": ("DH con SHA-1", "broken", "Grupo de 1024 bits con SHA-1: inseguro hoy."),
    "diffie-hellman-group14-sha1": ("DH con SHA-1", "broken", "Usa SHA-1, obsoleto."),
    "diffie-hellman-group-exchange-sha1": ("DH con SHA-1", "broken", "Usa SHA-1, obsoleto."),
}

SSH_HOSTKEY = {
    "ssh-ed25519": ("Ed25519", "classic"),
    "sk-ssh-ed25519@openssh.com": ("Ed25519", "classic"),
    "ecdsa-sha2-nistp256": ("ECDSA P-256", "classic"),
    "ecdsa-sha2-nistp384": ("ECDSA P-384", "classic"),
    "ecdsa-sha2-nistp521": ("ECDSA P-521", "classic"),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("ECDSA P-256", "classic"),
    "rsa-sha2-256": ("RSA (SSH)", "classic"),
    "rsa-sha2-512": ("RSA (SSH)", "classic"),
    "ssh-rsa": ("RSA con SHA-1", "broken"),
    "ssh-dss": ("DSA", "broken"),
}

SSH_CIPHERS = {
    "chacha20-poly1305@openssh.com": "ChaCha20-Poly1305",
    "aes128-gcm@openssh.com": "AES-128-GCM",
    "aes256-gcm@openssh.com": "AES-256-GCM",
    "aes128-ctr": "AES-128-CTR",
    "aes192-ctr": "AES-192-CTR",
    "aes256-ctr": "AES-256-CTR",
    "aes128-cbc": "AES-128-CBC",
    "aes256-cbc": "AES-256-CBC",
    "3des-cbc": "3DES",
    "arcfour": "RC4",
    "arcfour128": "RC4",
    "arcfour256": "RC4",
    "blowfish-cbc": "Blowfish",
}


def describe(algorithm: str, family: str) -> tuple[str, str]:
    """(estado, prioridad) que se muestran para un algoritmo."""
    if algorithm == DRAFT_ALGORITHM:  # es poscuántico, pero no es el estándar: no es a donde hay que llegar
        return DRAFT_STATUS, "Reemplazar"
    if family == "symmetric" and "128" in algorithm:
        return "Resistente (margen reducido)", FAMILIES[family]["priority"]
    return FAMILIES[family]["label"], FAMILIES[family]["priority"]


class _Inventory:
    def __init__(self):
        self.rows: dict[str, dict] = {}

    def add(self, name: str, function: str, family: str, where: str, note: str | None = None):
        row = self.rows.get(name)
        if row is None:
            row = self.rows[name] = {"algorithm": name, "function": function, "family": family, "where": [], "note": note}
        if where not in row["where"]:
            row["where"].append(where)
        if note and not row["note"]:
            row["note"] = note

    def symmetric(self, name: str, where: str):
        if name == "NULL":
            self.add("Sin cifrado (NULL)", ENC, "broken", where, "La información viaja sin cifrar.")
        elif name in ("3DES", "RC4", "Blowfish"):
            self.add(name, ENC, "broken", where, "Tiene ataques prácticos hoy.")
        elif "128" in name:
            self.add(name, ENC, "symmetric", where, "Grover reduce el margen; el NIST lo sigue aceptando.")
        else:
            self.add(name, ENC, "symmetric", where)

    def hash(self, raw: str, where: str):
        name = HASHES.get(raw.upper().replace("-", ""), raw)
        if name in ("SHA-1", "MD5"):
            self.add(name, HASH, "broken", where, "Obsoleto. Dentro de un HMAC el riesgo es menor, pero conviene retirarlo.")
        else:
            self.add(name, HASH, "hash", where)

    def result(self) -> list[dict]:
        rows = list(self.rows.values())
        for r in rows:
            r["status"], r["priority"] = describe(r["algorithm"], r["family"])
        rows.sort(key=lambda r: (FAMILIES[r["family"]]["order"], r["function"], r["algorithm"]))
        return rows


def _parse_openssl_cipher(name: str) -> dict:
    """Separa una suite TLS en intercambio, cifrado y hash."""
    if name.startswith("TLS_"):  # TLS 1.3: TLS_AES_256_GCM_SHA384
        cipher, _, mac = name[4:].rpartition("_")
        return {"kex": None, "cipher": SYMMETRIC.get(cipher, cipher), "mac": mac}
    parts = name.split("-")
    kex = "RSA"
    if parts[0] in ("ECDHE", "DHE"):
        kex = parts.pop(0)
        if parts and parts[0] in ("RSA", "ECDSA"):
            parts.pop(0)
    mac = parts.pop() if parts and parts[-1] in HASHES else None
    cipher = "-".join(parts)
    return {"kex": kex, "cipher": SYMMETRIC.get(cipher, cipher), "mac": mac}


def build_inventory(protocols: dict, pq: dict, cert: dict, ssh: dict) -> dict:
    inv = _Inventory()
    classic_group = CLASSIC_GROUPS.get(pq.get("preferred_classic") or "", None)
    versions = protocols.get("versions", {})

    # Intercambio de claves en TLS
    for g in pq.get("groups", []):
        if g["supported"] and g["name"] in PQ_GROUPS:
            name, note = PQ_GROUPS[g["name"]]
            inv.add(name, KEX, "pq", "TLS 1.3", note)
    if classic_group and versions.get("TLS 1.3"):
        inv.add(classic_group, KEX, "classic", "TLS 1.3")

    # Suites TLS
    for label, key in (("TLS 1.3", "tls13_cipher"), ("TLS 1.2", "tls12_cipher")):
        suite = protocols.get(key)
        if not suite:
            continue
        p = _parse_openssl_cipher(suite)
        if p["kex"] == "ECDHE":
            inv.add(classic_group or "ECDHE", KEX, "classic", label)
        elif p["kex"] == "DHE":
            inv.add("DH finito (DHE)", KEX, "classic", label)
        elif p["kex"] == "RSA":
            inv.add("Transporte de clave RSA", KEX, "classic", label, "Sin secreto perfecto hacia adelante.")
        if p["cipher"]:
            inv.symmetric(p["cipher"], label)
        if p["mac"]:
            inv.hash(p["mac"], label)

    if protocols.get("rsa_key_transport"):
        inv.add("Transporte de clave RSA", KEX, "classic", "TLS 1.2 (si el cliente lo pide)", "Sin secreto perfecto hacia adelante.")
    if protocols.get("weak_ciphers") and protocols.get("weak_cipher"):
        p = _parse_openssl_cipher(protocols["weak_cipher"])
        inv.symmetric(p["cipher"], "TLS 1.2 (si el cliente lo pide)")

    # Certificado
    if cert.get("available"):
        certs = [(cert, "Certificado", "Firma del certificado")]
        if cert.get("alternate"):
            certs.append((cert["alternate"], "Segundo certificado", "Firma del segundo certificado"))
        for c, where, where_hash in certs:
            kt, bits, curve = c.get("key_type"), c.get("key_bits"), c.get("curve")
            name = f"RSA {bits}" if kt == "RSA" else f"{kt} {curve or ''}".strip()
            fam = "broken" if kt in ("RSA", "DSA") and (bits or 0) < 2048 else "classic"
            inv.add(name, SIG, fam, where)
            if c.get("signature_hash"):
                inv.hash(c["signature_hash"], where_hash)

    # SSH
    if ssh.get("is_ssh"):
        for k in ssh.get("kex", []):
            if k in SSH_KEX:
                name, fam, note = SSH_KEX[k]
                inv.add(name, KEX, fam, "SSH", note)
        for h in ssh.get("hostkeys", []):
            base = h.replace("-cert-v01@openssh.com", "")
            if base in SSH_HOSTKEY:
                name, fam = SSH_HOSTKEY[base]
                inv.add(name, SIG, fam, "SSH", "Firma con SHA-1, obsoleta." if base == "ssh-rsa" else None)
        for c in ssh.get("ciphers", []):
            if c in SSH_CIPHERS:
                inv.symmetric(SSH_CIPHERS[c], "SSH")

    rows = inv.result()
    counts = {f: sum(1 for r in rows if r["family"] == f) for f in FAMILIES}
    return {"rows": rows, "counts": counts}
