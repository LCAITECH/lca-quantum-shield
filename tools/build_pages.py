"""Genera el sitio estático para GitHub Pages en site/.

    python tools/build_pages.py
    python tools/build_pages.py --api https://quantum-api.lcaitech.com --dominio quantum.lcaitech.com

El sitio es la misma interfaz de quantum_shield/web/, pero:
  - cada sección es una página propia (/por-que/, /casos/...) con su título, descripción,
    dirección canónica, vista previa para redes y datos estructurados para buscadores;
  - el contenido de cada sección ya está visible en el HTML (los buscadores no dependen de JS);
  - static/config.js apunta a la API pública (que corre aparte, detrás de Cloudflare);
  - static/site.json trae versión, contacto y metodología, para que la página funcione
    aunque la API esté caída;
  - incluye sitemap.xml, robots.txt y una página 404.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "quantum_shield" / "web"
ESTATICOS = ["app.js", "styles.css", "favicon.svg", "og.png"]
REPO = "https://github.com/LCAITECH/lca-quantum-shield"

# vista, ruta, título, descripción
PAGES = [
    (
        "analizar",
        "/",
        "Analizador de criptografía poscuántica · LCA Quantum Shield",
        "Analizá gratis la preparación poscuántica de tu dominio. Verificá TLS y ML-KEM, consultá el inventario "
        "criptográfico y obtené un informe orientativo en español.",
    ),
    (
        "certificado",
        "/certificado/",
        "Revisar un certificado TLS a mano · LCA Quantum Shield",
        "Revisá el certificado de un portal Wi-Fi, una intranet o un equipo: si venció, para qué nombres vale, quién "
        "lo emitió y qué algoritmos usa. Sin conectarse a esa red.",
    ),
    (
        "por-que",
        "/por-que/",
        "Migración a criptografía poscuántica: NIST IR 8547",
        "Cosechar ahora, descifrar después: qué dice el NIST IR 8547, la línea de tiempo oficial de 2030 y 2035, "
        "a quién afecta y qué no significan esas fechas. Con fuentes verificables.",
    ),
    (
        "simple",
        "/explicado-simple/",
        "Qué es la criptografía poscuántica · LCA Quantum Shield",
        "Qué es el cifrado, la clave pública, ML-KEM, el certificado digital y el intercambio híbrido, con "
        "analogías de la vida cotidiana y respuestas a las preguntas más frecuentes.",
    ),
    (
        "casos",
        "/casos/",
        "Criptografía poscuántica: 3 casos de laboratorio · LCA Quantum Shield",
        "Tres servidores de laboratorio con notas E, C y A: qué tiene cada uno, qué encontró el análisis y qué "
        "hace falta para pasar de un servidor bien configurado a uno preparado para la era cuántica.",
    ),
    (
        "metodologia",
        "/metodologia/",
        "Quantum Readiness Score: metodología · LCA Quantum Shield",
        "Cómo funciona el análisis de preparación poscuántica y cómo se calcula el puntaje: qué se mide, cuánto "
        "pesa cada categoría y por qué. Metodología abierta y auditable.",
    ),
    (
        "legal",
        "/privacidad/",
        "Privacidad y términos de uso · LCA Quantum Shield",
        "Qué datos usa LCA Quantum Shield, cuáles no guarda y las reglas para usar la herramienta.",
    ),
]

# La plantilla usa secciones de primer nivel, delimitadas por una sangría de cuatro espacios.
_VIEW_DIV = re.compile(
    r'^    <div class="view" data-view="([\w-]+)"(?: hidden)?>(.*?)^    </div>',
    re.M | re.S,
)


def con_vista(html: str, vista: str) -> str:
    """Publica solo el contenido de la URL, sin duplicar las demás secciones."""
    secciones = list(_VIEW_DIV.finditer(html))
    if [m.group(1) for m in secciones] != [p[0] for p in PAGES]:
        raise ValueError("Las secciones de la plantilla no coinciden con PAGES")
    elegida = next(m for m in secciones if m.group(1) == vista)
    contenido = f'    <div class="view" data-view="{vista}">{elegida.group(2)}    </div>'
    html = html[:secciones[0].start()] + contenido + html[secciones[-1].end():]
    return html.replace(f'data-nav="{vista}">', f'data-nav="{vista}" class="active" aria-current="page">', 1)


def metodologia_html(filas: list[dict]) -> str:
    """Mismos datos y clases que el cliente, disponibles sin JavaScript."""
    return "".join(
        '<div class="m-row">'
        f'<div><b>{escape(m["name"])}</b><small>{escape(m["what"])}</small></div>'
        f'<div class="m-bar"><span style="width:{m["max"] / 35 * 100}%"></span></div>'
        f'<div class="m-pts">{m["max"]}</div></div>'
        for m in filas
    )


def datos_estructurados(base: str, ruta: str, titulo: str, descripcion: str) -> dict:
    org = {"@type": "Organization", "@id": f"{base}/#lca-itech", "name": "LCA ITECH", "url": base, "sameAs": [REPO]}
    sitio = {"@type": "WebSite", "@id": f"{base}/#sitio", "url": f"{base}/", "name": "LCA Quantum Shield",
             "inLanguage": "es", "publisher": {"@id": org["@id"]}}
    if ruta == "/":
        app = {
            "@type": "WebApplication",
            "name": "LCA Quantum Shield",
            "url": f"{base}/",
            "description": descripcion,
            "applicationCategory": "SecurityApplication",
            "operatingSystem": "Web",
            "inLanguage": "es",
            "isAccessibleForFree": True,
            "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
            "publisher": {"@id": org["@id"]},
        }
        grafo = [org, sitio, app]
    else:
        pagina = {
            "@type": "WebPage",
            "url": f"{base}{ruta}",
            "name": titulo,
            "description": descripcion,
            "inLanguage": "es",
            "isPartOf": {"@id": sitio["@id"]},
            "breadcrumb": {
                "@type": "BreadcrumbList",
                "itemListElement": [
                    {"@type": "ListItem", "position": 1, "name": "Inicio", "item": f"{base}/"},
                    {"@type": "ListItem", "position": 2, "name": titulo.split(" · ")[0], "item": f"{base}{ruta}"},
                ],
            },
        }
        grafo = [org, sitio, pagina]
    return {"@context": "https://schema.org", "@graph": grafo}


def cabecera(base: str, api: str, ruta: str, titulo: str, descripcion: str) -> str:
    csp = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        f"font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' {api}; "
        "base-uri 'self'; form-action 'self'"
    )
    url = f"{base}{ruta}"
    imagen = f"{base}/static/og.png"
    t, d = escape(titulo), escape(descripcion)
    ld = json.dumps(datos_estructurados(base, ruta, titulo, descripcion), ensure_ascii=False).replace("</", "<\\/")
    return f"""<meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="{csp}">
  <meta name="referrer" content="strict-origin-when-cross-origin">
  <link rel="canonical" href="{url}">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="LCA Quantum Shield">
  <meta property="og:locale" content="es_AR">
  <meta property="og:title" content="{t}">
  <meta property="og:description" content="{d}">
  <meta property="og:url" content="{url}">
  <meta property="og:image" content="{imagen}">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="LCA Quantum Shield: ¿tu cifrado sobrevive a la era cuántica?">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="{t}">
  <meta name="twitter:description" content="{d}">
  <meta name="twitter:image" content="{imagen}">
  <script type="application/ld+json">{ld}</script>"""


def pagina(plantilla: str, base: str, api: str, vista: str, ruta: str, titulo: str, descripcion: str) -> str:
    html = plantilla.replace('<meta charset="utf-8">', cabecera(base, api, ruta, titulo, descripcion), 1)
    html = re.sub(r"<title>.*?</title>", f"<title>{escape(titulo)}</title>", html, count=1, flags=re.S)
    html = re.sub(r'<meta name="description" content="[^"]*">', f'<meta name="description" content="{escape(descripcion)}">', html, count=1)
    return con_vista(html, vista)


def pagina_404(base: str) -> str:
    enlaces = "".join(f'<li><a href="{ruta}">{escape(titulo.split(" · ")[0])}</a></li>' for _, ruta, titulo, _ in PAGES)
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>Página no encontrada · LCA Quantum Shield</title>
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/static/styles.css"></head>
<body><main><section class="page-head"><p class="kicker">Error 404</p><h1>Esta página no existe</h1>
<p class="lead">Puede que el enlace esté mal escrito o que la página se haya movido.</p></section>
<section class="card"><h2 class="card-title">Secciones de LCA Quantum Shield</h2><ul class="checks">{enlaces}</ul>
<p><a class="btn primary" href="/">Analizar mi dominio</a></p></section></main></body></html>
"""


def main(argv: list[str] | None = None) -> int:
    sys.path.insert(0, str(ROOT))
    from quantum_shield import __version__
    from quantum_shield.scoring import METHODOLOGY

    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default=os.environ.get("LCA_API_URL") or "https://quantum-api.lcaitech.com")
    ap.add_argument("--dominio", default=os.environ.get("LCA_SITE_DOMAIN") or "quantum.lcaitech.com")
    ap.add_argument("--contacto", default=os.environ.get("LCA_CONTACT") or None)
    ap.add_argument("--salida", default=str(ROOT / "site"))
    args = ap.parse_args(argv)

    api = args.api.rstrip("/")
    if not api.startswith("https://"):
        print("La API pública tiene que usar https://", file=sys.stderr)
        return 2
    base = f"https://{args.dominio}"

    out = Path(args.salida)
    if out.exists():
        shutil.rmtree(out)
    (out / "static").mkdir(parents=True)

    plantilla = (WEB / "index.html").read_text(encoding="utf-8")
    plantilla = plantilla.replace(
        '<div id="method-rows" class="method-rows"></div>',
        f'<div id="method-rows" class="method-rows">{metodologia_html(METHODOLOGY)}</div>',
        1,
    )
    plantilla = plantilla.replace(
        '<a href="/privacidad/">Privacidad y términos de uso</a>',
        '<a href="/privacidad/">Privacidad y términos de uso</a> · '
        '<a href="https://software.lcaitech.com/">LCA ITECH Software Solutions</a> · '
        f'<a href="{REPO}">Código y documentación en GitHub</a>',
        1,
    )
    for vista, ruta, titulo, descripcion in PAGES:
        destino = out / ruta.strip("/") / "index.html" if ruta != "/" else out / "index.html"
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_text(pagina(plantilla, base, api, vista, ruta, titulo, descripcion), encoding="utf-8")

    for nombre in ESTATICOS:
        shutil.copy2(WEB / nombre, out / "static" / nombre)
    (out / "static" / "config.js").write_text(
        f"// Generado por tools/build_pages.py\nwindow.LCA_API = {json.dumps(api)};\n", encoding="utf-8"
    )
    info = {"version": __version__, "public": True, "contact": args.contacto, "methodology": METHODOLOGY}
    (out / "static" / "site.json").write_text(json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")

    # Sin lastmod: no hay fechas fiables por página; la fecha de build no equivale a un cambio de contenido.
    urls = "".join(
        f"  <url><loc>{base}{ruta}</loc></url>\n"
        for _, ruta, _, _ in PAGES
    )
    (out / "sitemap.xml").write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{urls}</urlset>\n',
        encoding="utf-8",
    )
    (out / "robots.txt").write_text(f"User-agent: *\nAllow: /\n\nSitemap: {base}/sitemap.xml\n", encoding="utf-8")
    (out / "404.html").write_text(pagina_404(base), encoding="utf-8")
    (out / "CNAME").write_text(args.dominio + "\n", encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")

    print(f"Sitio generado en {out}: {len(PAGES)} páginas (API: {api}, dominio: {args.dominio})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
