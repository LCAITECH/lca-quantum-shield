"""Empaqueta el agente en un solo archivo ejecutable: dist/lca-agente.pyz

    python tools/build_agente.py

Incluye solo el motor de análisis y el agente (sin la interfaz web ni el servidor).
Genera además dist/lca-agente.pyz.sha256 para que el cliente verifique el archivo.
"""

from __future__ import annotations

import hashlib
import shutil
import sys
import tempfile
import zipapp
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "quantum_shield"
INCLUIR = [
    "__init__.py",
    "inventory.py",
    "scoring.py",
    "scanner/__init__.py",
    "scanner/legacy_probe.py",
    "scanner/pq_probe.py",
    "scanner/ssh_probe.py",
    "scanner/tls_probe.py",
    "agente/__init__.py",
    "agente/__main__.py",
    "agente/analisis.py",
    "agente/configs.py",
    "agente/informe.py",
    "agente/recolectar.py",
    "agente/registro.py",
    "agente/reglas.py",
]


def main() -> int:
    sys.path.insert(0, str(ROOT))
    from quantum_shield.agente import AGENT_VERSION

    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    destino = dist / "lca-agente.pyz"
    with tempfile.TemporaryDirectory() as tmp:
        for rel in INCLUIR:
            dst = Path(tmp) / "quantum_shield" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(PKG / rel, dst)
        zipapp.create_archive(
            tmp, destino, interpreter="/usr/bin/env python3", main="quantum_shield.agente.__main__:main", compressed=True
        )
    digest = hashlib.sha256(destino.read_bytes()).hexdigest()
    (dist / "lca-agente.pyz.sha256").write_text(f"{digest}  lca-agente.pyz\n", encoding="utf-8")
    print(f"{destino}  ({destino.stat().st_size // 1024} KB, agente v{AGENT_VERSION})")
    print(f"sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
