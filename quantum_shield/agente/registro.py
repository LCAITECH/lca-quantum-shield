"""Registro de actividad: todo lo que el agente lee, ejecuta o consulta queda anotado.

Toda lectura de archivos y ejecución de comandos del agente pasa por acá, así el
registro es completo por construcción y las reglas de seguridad se aplican en un
solo lugar.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

MAX_BYTES = 2_000_000

# Rutas que el agente nunca abre: claves privadas y secretos.
_KEY_PATH = re.compile(
    r"(/private/|privkey|\.key$|_key$|\.p12$|\.pfx$|\.jks$|\.keystore$|/etc/wireguard/|/etc/shadow|/etc/gshadow)",
    re.IGNORECASE,
)
_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)
_SECRETOS = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"
    r"|<(key|tls-auth|tls-crypt|tls-crypt-v2|secret|pkcs12)>.*?</\1>",
    re.DOTALL | re.IGNORECASE,
)


def es_ruta_de_clave(path: str) -> bool:
    return bool(_KEY_PATH.search(str(path)))


class Registro:
    def __init__(self):
        self.t0 = time.monotonic()
        self.inicio = datetime.now(timezone.utc)
        self.eventos: list[dict] = []

    def add(self, tipo: str, detalle: str, resultado: str = "ok") -> None:
        self.eventos.append(
            {"t": round(time.monotonic() - self.t0, 3), "tipo": tipo, "detalle": detalle, "resultado": resultado}
        )

    # ------------------------------------------------------------- archivos

    def leer_texto(self, path: str | Path, motivo: str = "") -> str | None:
        """Lee un archivo de texto. Nunca abre rutas de claves privadas."""
        path = str(path)
        if es_ruta_de_clave(path):
            self.add("archivo", path, "omitido: posible clave privada, no se abre")
            return None
        try:
            size = os.path.getsize(path)
            if size > MAX_BYTES:
                self.add("archivo", path, f"omitido: {size} bytes, demasiado grande")
                return None
            with open(path, encoding="utf-8", errors="replace") as f:
                data = f.read()
        except FileNotFoundError:
            return None
        except PermissionError:
            self.add("archivo", path, "sin permiso (correr con sudo para incluirlo)")
            return None
        except OSError as exc:
            self.add("archivo", path, f"error: {exc}")
            return None
        self.add("archivo", path, f"leído{f' ({motivo})' if motivo else ''}")
        return data

    def leer_certificados(self, path: str | Path) -> list[str]:
        """Devuelve solo los bloques PEM de certificado de un archivo.

        Si el archivo combina certificado y clave (habitual en HAProxy), la clave se
        descarta en el acto: no se analiza, no se guarda y no sale del archivo.
        """
        path = str(path)
        if es_ruta_de_clave(path):
            self.add("archivo", path, "omitido: posible clave privada, no se abre")
            return []
        texto = self.leer_texto_silencioso(path)
        if texto is None:
            return []
        bloques = _PEM_CERT.findall(texto)
        combinado = "PRIVATE KEY" in texto
        del texto  # no conservar nada más que los certificados
        nota = f"{len(bloques)} certificado(s)"
        if combinado:
            nota += "; el archivo también contiene una clave privada: se descartó sin analizarla"
        self.add("archivo", path, f"leído: solo bloques de certificado ({nota})")
        return bloques

    def leer_config(self, path: str | Path) -> str | None:
        """Lee un archivo de configuración y descarta en el acto cualquier secreto embebido.

        Quita bloques PEM de clave privada y los bloques en línea de OpenVPN
        (<key>, <tls-auth>, <tls-crypt>, <secret>, <pkcs12>). Lo descartado no se
        analiza ni se guarda.
        """
        path = str(path)
        if es_ruta_de_clave(path):
            self.add("archivo", path, "omitido: posible clave privada, no se abre")
            return None
        texto = self.leer_texto_silencioso(path)
        if texto is None:
            return None
        limpio, n = _SECRETOS.subn("[secreto descartado]", texto)
        del texto
        self.add("archivo", path, "leído (configuración)" + (f"; {n} bloque(s) secreto(s) descartado(s) sin analizar" if n else ""))
        return limpio

    def leer_texto_silencioso(self, path: str) -> str | None:
        """Como leer_texto, pero el resultado lo anota quien llama (leer_certificados)."""
        try:
            if os.path.getsize(path) > MAX_BYTES:
                self.add("archivo", path, "omitido: demasiado grande")
                return None
            with open(path, encoding="utf-8", errors="replace") as f:
                return f.read()
        except FileNotFoundError:
            return None
        except PermissionError:
            self.add("archivo", path, "sin permiso (correr con sudo para incluirlo)")
            return None
        except OSError as exc:
            self.add("archivo", path, f"error: {exc}")
            return None

    # ------------------------------------------------------------- comandos

    def comando(self, args: list[str], timeout: int = 10) -> str | None:
        """Ejecuta un comando de solo consulta, sin shell. Devuelve stdout+stderr."""
        if not shutil.which(args[0]):
            return None
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C", "LC_ALL": "C"}
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL)
        except (subprocess.TimeoutExpired, OSError) as exc:
            self.add("comando", " ".join(args), f"error: {exc}")
            return None
        self.add("comando", " ".join(args), f"código {r.returncode}")
        return (r.stdout or "") + (r.stderr or "")

    # ----------------------------------------------------------- conexiones

    def conexion(self, destino: str, detalle: str) -> None:
        self.add("conexión local", destino, detalle)

    # --------------------------------------------------------------- salida

    def texto(self) -> str:
        lineas = [
            "LCA Quantum Shield - Agente interno - Registro de actividad",
            f"Inicio (UTC): {self.inicio.isoformat(timespec='seconds')}",
            "Formato: segundos desde el inicio | tipo | detalle | resultado",
            "",
        ]
        for e in self.eventos:
            lineas.append(f"{e['t']:>8.3f}s | {e['tipo']} | {e['detalle']} | {e['resultado']}")
        return "\n".join(lineas) + "\n"

    def resumen(self) -> dict:
        por_tipo: dict[str, int] = {}
        for e in self.eventos:
            por_tipo[e["tipo"]] = por_tipo.get(e["tipo"], 0) + 1
        sin_permiso = [e["detalle"] for e in self.eventos if e["resultado"].startswith("sin permiso")]
        omitidos = [e["detalle"] for e in self.eventos if e["resultado"].startswith("omitido")]
        return {"por_tipo": por_tipo, "sin_permiso": sin_permiso, "omitidos": omitidos, "total": len(self.eventos)}
