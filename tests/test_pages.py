"""Sitio estático para GitHub Pages."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import build_pages  # noqa: E402


def test_genera_el_sitio_apuntando_a_la_api(tmp_path):
    out = tmp_path / "site"
    assert build_pages.main(["--api", "https://quantum-api.ejemplo.com/", "--dominio", "q.ejemplo.com",
                             "--salida", str(out)]) == 0
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in html and "connect-src 'self' https://quantum-api.ejemplo.com;" in html
    assert 'src="/static/config.js"' in html and 'src="/static/app.js"' in html
    assert (out / "static" / "config.js").read_text(encoding="utf-8").strip().endswith('"https://quantum-api.ejemplo.com";')
    info = json.loads((out / "static" / "site.json").read_text(encoding="utf-8"))
    assert info["public"] and len(info["methodology"]) == 6
    assert (out / "CNAME").read_text().strip() == "q.ejemplo.com"
    for f in ("app.js", "styles.css", "favicon.svg"):
        assert (out / "static" / f).exists()


def test_exige_https(tmp_path):
    assert build_pages.main(["--api", "http://inseguro.com", "--salida", str(tmp_path / "s")]) == 2
