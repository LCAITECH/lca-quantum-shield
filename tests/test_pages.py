"""Sitio estático para GitHub Pages: páginas, buscadores y redes."""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import build_pages  # noqa: E402

API = "https://quantum-api.ejemplo.com"
BASE = "https://q.ejemplo.com"


@pytest.fixture(scope="module")
def sitio(tmp_path_factory):
    out = tmp_path_factory.mktemp("site")
    assert build_pages.main(["--api", API + "/", "--dominio", "q.ejemplo.com", "--salida", str(out)]) == 0
    return out


def _html(sitio, ruta):
    return (sitio / ruta.strip("/") / "index.html" if ruta != "/" else sitio / "index.html").read_text(encoding="utf-8")


def _visibles(html):
    return re.findall(r'<div class="view" data-view="([\w-]+)">', html)


@pytest.mark.parametrize("vista,ruta,titulo,_desc", build_pages.PAGES)
def test_cada_seccion_es_una_pagina_propia(sitio, vista, ruta, titulo, _desc):
    html = _html(sitio, ruta)
    assert f'<link rel="canonical" href="{BASE}{ruta}">' in html
    assert f"<title>{titulo}</title>" in html.replace("&#x27;", "'")
    assert html.count('<meta name="description"') == 1
    assert _visibles(html) == [vista]
    assert re.findall(r'<div class="view" data-view="([\w-]+)"', html) == [vista]
    assert len(re.findall(r"<h1\b", html)) == 1
    assert 'href="https://software.lcaitech.com/"' in html
    assert 'href="https://github.com/LCAITECH/lca-quantum-shield"' in html
    assert ('id="scan-form"' in html) == (ruta == "/")
    assert f'data-nav="{vista}" class="active"' in html or vista == "legal"
    assert f'<meta property="og:image" content="{BASE}/static/og.png">' in html
    assert "noindex" not in html and "nofollow" not in html  # las secciones siempre indexables
    ld = json.loads(re.search(r'<script type="application/ld\+json">(.*?)</script>', html, re.S).group(1))
    tipos = {n["@type"] for n in ld["@graph"]}
    assert ("WebApplication" in tipos) if ruta == "/" else ("WebPage" in tipos)


def test_titulos_y_descripciones_unicos():
    assert len({p[2] for p in build_pages.PAGES}) == len(build_pages.PAGES)
    assert len({p[3] for p in build_pages.PAGES}) == len(build_pages.PAGES)
    for _, _, titulo, desc in build_pages.PAGES:
        assert len(titulo) <= 90 and 70 <= len(desc) <= 230, titulo


def test_csp_y_api(sitio):
    html = _html(sitio, "/")
    assert f"connect-src 'self' {API};" in html
    assert 'src="/static/config.js"' in html and 'src="/static/app.js"' in html
    assert (sitio / "static" / "config.js").read_text(encoding="utf-8").strip().endswith(f'"{API}";')
    info = json.loads((sitio / "static" / "site.json").read_text(encoding="utf-8"))
    assert info["public"] and len(info["methodology"]) == 6
    for f in ("app.js", "styles.css", "favicon.svg", "og.png"):
        assert (sitio / "static" / f).exists()


def test_sitemap_robots_404_y_dominio(sitio):
    sitemap = (sitio / "sitemap.xml").read_text(encoding="utf-8")
    assert sitemap.count("<url>") == len(build_pages.PAGES)
    assert "<lastmod>" not in sitemap  # no confundir la fecha de build con modificación real
    for _, ruta, _, _ in build_pages.PAGES:
        assert f"<loc>{BASE}{ruta}</loc>" in sitemap
    robots = (sitio / "robots.txt").read_text(encoding="utf-8")
    assert f"Sitemap: {BASE}/sitemap.xml" in robots and "Allow: /" in robots
    assert "Disallow" not in robots and "noindex" not in robots.lower()
    pagina_404 = (sitio / "404.html").read_text(encoding="utf-8")
    assert 'name="robots" content="noindex"' in pagina_404 and 'href="/casos/"' in pagina_404
    assert (sitio / "CNAME").read_text().strip() == "q.ejemplo.com"


def test_rutas_coinciden_con_la_interfaz():
    """Las rutas del generador y las de app.js tienen que ser las mismas."""
    app = (build_pages.WEB / "app.js").read_text(encoding="utf-8")
    for vista, ruta, _, _ in build_pages.PAGES:
        assert re.search(rf'"?{re.escape(vista)}"?:\s*"{re.escape(ruta)}"', app), vista


def test_exige_https(tmp_path):
    assert build_pages.main(["--api", "http://inseguro.com", "--salida", str(tmp_path / "s")]) == 2


def test_metodologia_disponible_en_html(sitio):
    html = _html(sitio, "/metodologia/")
    info = json.loads((sitio / "static" / "site.json").read_text(encoding="utf-8"))
    assert html.count('class="m-row"') == len(info["methodology"])
    for fila in info["methodology"]:
        assert build_pages.escape(fila["name"]) in html
        assert build_pages.escape(fila["what"]) in html


def test_enlace_con_dominio_no_inicia_analisis(sitio):
    app = (sitio / "static" / "app.js").read_text(encoding="utf-8")
    assert 'if (initial) startScan(initial)' not in app
    assert 'if (initial && currentView() === "analizar" && $("#target")) $("#target").value = initial;' in app
    assert '$("#scan-form")?.addEventListener("submit"' in app


def test_aviso_previo_solo_en_analizador(sitio):
    for _, ruta, _, _ in build_pages.PAGES:
        html = _html(sitio, ruta)
        assert ('id="scan-consent"' in html) == (ruta == "/")
        if ruta == "/":
            assert 'id="scan-consent-accept" type="checkbox" required' in html
            assert 'id="scan-consent-confirm" class="btn primary" disabled' in html
            assert 'autorización expresa' in html
            assert 'no constituye una certificación oficial' in html
            assert 'href="/privacidad/"' in html
            assert 'data-example=' not in html


def test_consentimiento_bloquea_solicitud_real(sitio):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node no está disponible para la prueba de comportamiento JS")
    script = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const app = fs.readFileSync(process.argv[1], "utf8");
const nodes = {};
const get = (selector) => nodes[selector] ||= {
  value: "", checked: false, disabled: false, open: false, style: {},
  classList: {add() {}, remove() {}}, focus() {},
  showModal() { this.open = true; }, close() { this.open = false; },
  listeners: {}, addEventListener(name, fn) { this.listeners[name] = fn; }
};
let calls = 0;
const sandbox = {
  $: get, STEPS: [], reduceMotion: true, API: "https://api.example",
  document: {body: {classList: {add() {}}}},
  window: {scrollTo() {}}, history: {replaceState() {}},
  EventSource: class { constructor() { calls++; } addEventListener() {} close() {} },
};
vm.createContext(sandbox);
const scan = app.slice(app.indexOf("let source = null;"), app.indexOf("function updateStep("));
const handlers = app.slice(app.indexOf('$("#scan-form")?.addEventListener("submit"'),
                           app.indexOf('$$(\"[data-focus-scan]\")'));
vm.runInContext(scan + "\n" + handlers, sandbox);
const event = {preventDefault() {}};
const run = (code) => vm.runInContext(code, sandbox);
const open = (target) => {
  get("#target").value = target;
  get("#scan-form").listeners.submit(event);
};
const dialog = get("#scan-consent"), accept = get("#scan-consent-accept");
open("example.com");
assert.equal(dialog.open, true);
assert.equal(accept.checked, false);
assert.equal(get("#scan-consent-confirm").disabled, true);
get("#scan-consent-form").listeners.submit(event);
assert.equal(calls, 0);
get("#scan-consent-cancel").listeners.click();
assert.equal(dialog.open, false);
run('startScan("example.com")');
assert.equal(calls, 0);
open("example.com");
accept.checked = true;
get("#scan-consent-accept").listeners.change({target: accept});
assert.equal(get("#scan-consent-confirm").disabled, false);
run('startScan("other.example")');
assert.equal(calls, 0);
get("#scan-consent-form").listeners.submit(event);
assert.equal(calls, 1);
assert.equal(dialog.open, false);
assert.equal(accept.checked, false);
get("#scan-btn").disabled = false;
open("second.example");
assert.equal(accept.checked, false);
get("#scan-consent-form").listeners.submit(event);
assert.equal(calls, 1);
"""
    subprocess.run([node, "-e", script, str(sitio / "static" / "app.js")], check=True, timeout=15)
