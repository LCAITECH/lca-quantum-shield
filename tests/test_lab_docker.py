"""El laboratorio Docker dentro de la suite de pruebas.

Se saltea si no hay laboratorio. Para correrlo:
    $env:LCA_LAB_HOST = "192.168.1.50"; python -m pytest tests/test_lab_docker.py -v
"""

import asyncio
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lab"))
import run_lab  # noqa: E402

HOST = os.environ.get("LCA_LAB_HOST")
ESCENARIOS = run_lab.cargar_esperado()

pytestmark = pytest.mark.skipif(not HOST, reason="definí LCA_LAB_HOST con la IP de la VM del laboratorio")


@pytest.mark.parametrize("nombre", list(ESCENARIOS))
def test_escenario(nombre, monkeypatch):
    monkeypatch.setenv("LCA_ALLOW_PRIVATE", "1")
    r = asyncio.run(run_lab.escanear(HOST, ESCENARIOS[nombre]))
    fallas = [texto for ok, texto in run_lab.comparar(ESCENARIOS[nombre], r) if not ok]
    assert not fallas, "\n".join(fallas)
