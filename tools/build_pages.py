"""Genera el sitio estático para GitHub Pages en site/.

    python tools/build_pages.py
    python tools/build_pages.py --api https://quantum-api.lcaitech.com --dominio quantum.lcaitech.com

El sitio es la misma interfaz de quantum_shield/web/, pero:
  - static/config.js apunta a la API pública (que corre aparte, detrás de Cloudflare);
  - static/site.json trae versión, contacto y metodología, para que la página funcione
    aunque la API esté caída;
  - index.html lleva la política de seguridad (CSP) como etiqueta meta.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "quantum_shield" / "web"
ESTATICOS = ["app.js", "styles.css", "favicon.svg"]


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

    out = Path(args.salida)
    if out.exists():
        shutil.rmtree(out)
    (out / "static").mkdir(parents=True)

    csp = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        f"font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' {api}; "
        "base-uri 'self'; form-action 'self'"
    )
    html = (WEB / "index.html").read_text(encoding="utf-8")
    meta = f'<meta http-equiv="Content-Security-Policy" content="{csp}">\n  <meta name="referrer" content="strict-origin-when-cross-origin">'
    html = html.replace('<meta charset="utf-8">', f'<meta charset="utf-8">\n  {meta}', 1)
    (out / "index.html").write_text(html, encoding="utf-8")

    for nombre in ESTATICOS:
        shutil.copy2(WEB / nombre, out / "static" / nombre)
    (out / "static" / "config.js").write_text(
        f"// Generado por tools/build_pages.py\nwindow.LCA_API = {json.dumps(api)};\n", encoding="utf-8"
    )
    info = {"version": __version__, "public": True, "contact": args.contacto, "methodology": METHODOLOGY}
    (out / "static" / "site.json").write_text(json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "CNAME").write_text(args.dominio + "\n", encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")

    print(f"Sitio generado en {out}  (API: {api}, dominio: {args.dominio})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
