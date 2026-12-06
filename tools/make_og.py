"""Genera la imagen para compartir en redes (1200x630): quantum_shield/web/og.png

    python tools/make_og.py

Requiere Pillow y las fuentes Segoe UI (Windows) o DejaVu (Linux).
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "quantum_shield" / "web" / "og.png"
W, H = 1200, 630
BG = (6, 10, 20)
TEAL, INDIGO, VIOLET = (94, 234, 212), (129, 140, 248), (192, 132, 252)
TEXT, TEXT2, MUTED = (232, 236, 251), (182, 191, 220), (127, 138, 174)

FUENTES = {
    "bold": ["C:/Windows/Fonts/segoeuib.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"],
    "semi": ["C:/Windows/Fonts/seguisb.ttf", "C:/Windows/Fonts/segoeuib.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"],
    "regular": ["C:/Windows/Fonts/segoeui.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"],
}


def fuente(tipo: str, size: int) -> ImageFont.FreeTypeFont:
    for path in FUENTES[tipo]:
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    raise SystemExit(f"No encontré una fuente {tipo}")


def mezcla(a, b, t):
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))


def gradiente(w: int, h: int) -> Image.Image:
    img = Image.new("RGB", (w, h))
    px = img.load()
    for x in range(w):
        t = x / max(1, w - 1)
        c = mezcla(TEAL, INDIGO, t / 0.55) if t < 0.55 else mezcla(INDIGO, VIOLET, (t - 0.55) / 0.45)
        for y in range(h):
            px[x, y] = c
    return img


def texto_gradiente(base: Image.Image, xy, texto: str, font) -> None:
    caja = font.getbbox(texto)
    w, h = caja[2], caja[3]
    mascara = Image.new("L", (w, h), 0)
    ImageDraw.Draw(mascara).text((0, 0), texto, font=font, fill=255)
    base.paste(gradiente(w, h), xy, mascara)


def main() -> int:
    img = Image.new("RGB", (W, H), BG)

    # Resplandores de fondo
    glow = Image.new("RGB", (W, H), BG)
    g = ImageDraw.Draw(glow)
    g.ellipse((-200, 180, 420, 800), fill=(20, 60, 64))
    g.ellipse((760, -260, 1460, 420), fill=(40, 42, 92))
    img = Image.blend(img, glow.filter(ImageFilter.GaussianBlur(120)), 0.9)

    # Retícula (guiño a la criptografía basada en retículos, como ML-KEM)
    d = ImageDraw.Draw(img, "RGBA")
    gap = 46
    puntos = []
    for r in range(-1, H // int(gap * 0.866) + 2):
        for q in range(-1, W // gap + 2):
            x = q * gap + (gap / 2 if r % 2 else 0) + math.sin(r * 0.7) * 4
            y = r * gap * 0.866 + math.cos(q * 0.5) * 4
            puntos.append((x, y, r, q))
    idx = {(p[2], p[3]): p for p in puntos}
    for x, y, r, q in puntos:
        for vecino in ((r, q + 1), (r + 1, q - (0 if r % 2 else 1)), (r + 1, q + (1 if r % 2 else 0))):
            if vecino in idx:
                vx, vy = idx[vecino][0], idx[vecino][1]
                d.line((x, y, vx, vy), fill=(129, 140, 248, 18), width=1)
    for x, y, r, q in puntos:
        brillo = max(0.0, math.sin((x + y) * 0.006 - 2.2)) ** 10
        a = int(50 + 160 * brillo)
        color = (94, 234, 212, a) if brillo > 0.05 else (129, 140, 248, 60)
        d.ellipse((x - 1.6, y - 1.6, x + 1.6, y + 1.6), fill=color)

    # Velo para que el texto se lea
    velo = Image.new("RGBA", (W, H), (6, 10, 20, 0))
    vd = ImageDraw.Draw(velo)
    for i in range(W):
        vd.line((i, 0, i, H), fill=(6, 10, 20, int(200 * max(0.0, 1 - i / 900))))
    img.paste(velo, (0, 0), velo)
    d = ImageDraw.Draw(img, "RGBA")

    # Escudo
    cx, cy, s = 118, 128, 2.4
    escudo = [(16, 3.5), (6.5, 7.2), (6.5, 14.2), (8.2, 20.5), (12, 25), (16, 27.3), (20, 25), (23.8, 20.5),
              (25.5, 14.2), (25.5, 7.2)]
    pts = [(cx + (x - 16) * s, cy + (y - 15.2) * s) for x, y in escudo]
    d.polygon(pts, fill=(94, 234, 212, 20), outline=TEAL, width=4)
    for ang in (35, -35):
        elipse = []
        for k in range(60):
            t = 2 * math.pi * k / 60
            ex, ey = 6 * math.cos(t), 2.3 * math.sin(t)
            a = math.radians(ang)
            elipse.append((cx + (ex * math.cos(a) - ey * math.sin(a)) * s, cy + (ex * math.sin(a) + ey * math.cos(a)) * s))
        d.line(elipse + [elipse[0]], fill=INDIGO, width=3)
    d.ellipse((cx - 5, cy - 5, cx + 5, cy + 5), fill=TEAL)

    marca = fuente("bold", 34)
    texto_gradiente(img, (172, 108), "LCA", marca)
    d.text((172 + marca.getlength("LCA ") , 108), "Quantum Shield", font=marca, fill=TEXT)

    # Título
    titulo = fuente("bold", 70)
    d.text((80, 222), "¿Tu cifrado sobrevive", font=titulo, fill=TEXT)
    d.text((80, 306), "a la ", font=titulo, fill=TEXT)
    texto_gradiente(img, (80 + int(titulo.getlength("a la ")), 306), "era cuántica", titulo)
    d.text((80 + int(titulo.getlength("a la era cuántica")), 306), "?", font=titulo, fill=TEXT)

    sub = fuente("regular", 30)
    d.text((82, 414), "Análisis gratuito de preparación poscuántica de tu dominio.", font=sub, fill=TEXT2)
    d.text((82, 456), "En español · Sin instalar nada · En segundos.", font=sub, fill=TEXT2)

    # Pie
    chip = fuente("semi", 24)
    x = 82
    for etiqueta in ("ML-KEM", "NIST IR 8547", "Código abierto"):
        w = chip.getlength(etiqueta) + 36
        d.rounded_rectangle((x, 530, x + w, 576), radius=23, outline=(148, 163, 230, 90), width=2, fill=(14, 21, 40, 200))
        d.text((x + 18, 538), etiqueta, font=chip, fill=TEXT2)
        x += w + 14
    url = fuente("semi", 28)
    d.text((W - 80 - url.getlength("quantum.lcaitech.com"), 540), "quantum.lcaitech.com", font=url, fill=TEAL)

    # Barra inferior con el degradé de la marca
    img.paste(gradiente(W, 8), (0, H - 8))

    img.save(OUT, "PNG", optimize=True)
    print(f"{OUT} ({OUT.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
