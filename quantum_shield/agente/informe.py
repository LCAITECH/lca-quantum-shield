"""Informe HTML del agente: un solo archivo, sin dependencias externas, listo para imprimir."""

from __future__ import annotations

from datetime import datetime
from html import escape

from ..inventory import DRAFT_ALGORITHM

SEV = {"critical": "Crítico", "high": "Alto", "medium": "Medio", "low": "Bajo", "ok": "Correcto"}
FAM = {"broken": ("Roto hoy", "critical"), "classic": ("Vulnerable (Shor)", "high"), "symmetric": ("Resistente", "low"),
       "hash": ("Resistente", "low"), "pq": ("Poscuántico", "ok")}
NOTA_COLOR = {"A": "#0f9f6e", "B": "#0d9488", "C": "#ca8a04", "D": "#ea580c", "E": "#e11d48"}

LOGO = """<svg viewBox="0 0 32 32" width="40" height="40" aria-hidden="true"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#14b8a6"/><stop offset="1" stop-color="#7c3aed"/></linearGradient></defs>
<path d="M16 3.5 6.5 7.2v7c0 5.9 4 11.2 9.5 13.1 5.5-1.9 9.5-7.2 9.5-13.1v-7z" fill="none" stroke="url(#g)" stroke-width="2" stroke-linejoin="round"/>
<ellipse cx="16" cy="15.2" rx="6" ry="2.3" fill="none" stroke="url(#g)" stroke-width="1.2" transform="rotate(35 16 15.2)"/>
<ellipse cx="16" cy="15.2" rx="6" ry="2.3" fill="none" stroke="url(#g)" stroke-width="1.2" transform="rotate(-35 16 15.2)"/>
<circle cx="16" cy="15.2" r="1.7" fill="#14b8a6"/></svg>"""

CSS = """
:root{--ink:#0f172a;--ink2:#334155;--muted:#64748b;--line:#e2e8f0;--soft:#f8fafc;--brand:linear-gradient(100deg,#14b8a6,#6366f1 55%,#a855f7);
--critical:#e11d48;--high:#ea580c;--medium:#ca8a04;--low:#2563eb;--ok:#059669}
*{box-sizing:border-box}body{margin:0;background:#eef2f7;color:var(--ink);font:14px/1.55 "Segoe UI",system-ui,-apple-system,Roboto,sans-serif}
main{max-width:1040px;margin:0 auto;padding:28px 20px 60px}
.sheet{background:#fff;border-radius:18px;box-shadow:0 10px 40px -20px rgba(15,23,42,.35);overflow:hidden}
header{padding:30px 34px 26px;color:#fff;background:#0b1224;position:relative}
header:after{content:"";position:absolute;left:0;right:0;bottom:0;height:4px;background:var(--brand)}
.brand{display:flex;align-items:center;gap:12px;font-weight:700;font-size:17px}.brand b{background:var(--brand);-webkit-background-clip:text;background-clip:text;color:transparent}
header h1{margin:18px 0 6px;font-size:26px;letter-spacing:-.02em}header .meta{color:#94a3b8;font-size:13px}
.body{padding:26px 34px 34px}
h2{font-size:19px;margin:34px 0 12px;letter-spacing:-.01em;display:flex;align-items:center;gap:10px}
h2:before{content:"";width:6px;height:20px;border-radius:3px;background:var(--brand)}
.notice{border:1px solid #f1d78a;background:#fffbeb;border-radius:12px;padding:12px 16px;color:#713f12;font-size:13.5px}
.notice b{color:#422006}
.summary{display:grid;grid-template-columns:220px 1fr;gap:22px;align-items:center;margin-top:20px}
.ring{width:200px;height:200px;border-radius:50%;display:grid;place-items:center;margin:auto;
background:conic-gradient(var(--c) calc(var(--p)*1%),#e5e7eb 0)}
.ring>div{width:160px;height:160px;border-radius:50%;background:#fff;display:grid;place-content:center;text-align:center}
.ring .n{font-size:52px;font-weight:800;line-height:1;letter-spacing:-.04em}.ring .of{color:var(--muted);font-size:12px}
.grade{display:inline-block;margin-top:6px;padding:3px 12px;border-radius:999px;color:#fff;font-weight:700;font-size:13px;background:var(--c)}
.kpis{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.kpi{border:1px solid var(--line);border-radius:12px;padding:12px 14px;background:var(--soft)}
.kpi small{display:block;color:var(--muted);font-size:12px}.kpi b{font-size:17px}
.lead{color:var(--ink2);margin:0 0 12px}
.guar{display:grid;grid-template-columns:repeat(2,1fr);gap:8px 18px;list-style:none;padding:0;margin:0}
.guar li{padding-left:24px;position:relative;color:var(--ink2)}.guar li:before{content:"✓";position:absolute;left:2px;color:var(--ok);font-weight:800}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);padding:9px 10px;border-bottom:2px solid var(--line);background:var(--soft)}
td{padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
code,.mono{font-family:Consolas,"Cascadia Code",ui-monospace,monospace;font-size:12.5px}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11.5px;font-weight:700;white-space:nowrap;color:var(--c);
background:color-mix(in srgb,var(--c) 12%,#fff);border:1px solid color-mix(in srgb,var(--c) 35%,#fff)}
.s-critical{--c:var(--critical)}.s-high{--c:var(--high)}.s-medium{--c:var(--medium)}.s-low{--c:var(--low)}.s-ok{--c:var(--ok)}
.f{border:1px solid var(--line);border-left:5px solid var(--c);border-radius:12px;padding:14px 18px;margin:10px 0;break-inside:avoid}
.f h3{margin:0 0 4px;font-size:15px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.f .sum{color:var(--muted);margin:0 0 10px}
.plain{background:#ecfdf5;border-radius:10px;padding:10px 14px;margin:8px 0;color:#064e3b}
.f h4{margin:10px 0 2px;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}.f p{margin:0}
.where{margin:4px 0 0;padding-left:18px;color:var(--ink2)}.where li{font-family:Consolas,ui-monospace,monospace;font-size:12px}
pre{background:#0f172a;color:#d1fae5;border-radius:10px;padding:12px 14px;overflow-x:auto;font-size:12.5px;margin:6px 0 0;white-space:pre-wrap}
.snipnote{font-size:12px;color:#92400e;margin-top:8px}
.counts{display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 12px}
.muted{color:var(--muted)}ul.plainlist{margin:0;padding-left:18px;color:var(--ink2)}
footer{padding:18px 34px 26px;color:var(--muted);font-size:12px;border-top:1px solid var(--line)}
td{overflow-wrap:anywhere}
@media(max-width:760px){.summary{grid-template-columns:1fr}.kpis,.guar{grid-template-columns:1fr}
.body,header{padding-left:18px;padding-right:18px}table{display:block;overflow-x:auto}td{overflow-wrap:normal;white-space:nowrap}}
@media print{body{background:#fff}main{padding:0}.sheet{box-shadow:none;border-radius:0}*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
h2{break-after:avoid}tr{break-inside:avoid}}
"""


def _e(v) -> str:
    return escape("" if v is None else str(v))


def _fecha(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return iso


def _hallazgo(f: dict) -> str:
    where = "".join(f"<li>{_e(w)}</li>" for w in f.get("where", [])[:25])
    if len(f.get("where", [])) > 25:
        where += f"<li>… y {len(f['where']) - 25} más</li>"
    snips = ""
    if f.get("snippets"):
        snips = '<p class="snipnote">Configuración de referencia, no se aplica sola: validarla con el equipo técnico y probarla antes de usarla.</p>'
        snips += "".join(f"<h4>{_e(s['label'])}</h4><pre>{_e(s['code'])}</pre>" for s in f["snippets"][:2])
    titulo_accion = "Para mantenerlo" if f["severity"] == "ok" else "Qué recomendamos evaluar"
    return f"""
    <div class="f s-{f['severity']}">
      <h3><span class="pill s-{f['severity']}">{SEV[f['severity']]}</span>{_e(f['title'])}</h3>
      <p class="sum">{_e(f['summary'])}</p>
      {f'<div class="plain"><b>En palabras simples:</b> {_e(f["plain"])}</div>' if f.get('plain') else ''}
      <h4>Por qué importa</h4><p>{_e(f['why'])}</p>
      <h4>{titulo_accion}</h4><p>{_e(f['action'])}</p>
      {f'<h4>Dónde</h4><ul class="where">{where}</ul>' if where else ''}
      {snips}
    </div>"""


def _fila_servicio(s: dict) -> str:
    evaluado = s.get("puntaje") is not None
    if s.get("poscuantico"):
        pq = '<span class="pill s-ok">sí</span>'
    elif evaluado:
        pq = '<span class="pill s-high">no</span>'
    else:
        pq = "—"
    nota = "—"
    if evaluado:
        nota = f'<b style="color:{NOTA_COLOR[s["nota"]]}">{s["nota"]}</b> · {s["puntaje"]}'
    return (
        f"<tr><td class='mono'>{s['puerto']}</td><td>{_e(s.get('proceso') or '—')}</td>"
        f"<td class='mono'>{_e(', '.join(s['direcciones']))}</td><td>{_e(s.get('protocolo', '—')).upper()}</td>"
        f"<td>{pq}</td><td>{nota}</td></tr>"
    )


def _tono(fila: dict) -> str:
    return "medium" if fila["algorithm"] == DRAFT_ALGORITHM else FAM[fila["family"]][1]


def _fila_inventario(x: dict) -> str:
    nota = f"<br><span class='muted'>{_e(x['note'])}</span>" if x.get("note") else ""
    donde = _e("; ".join(x["where"][:6])) + (" …" if len(x["where"]) > 6 else "")
    return (
        f"<tr><td class='mono'>{_e(x['algorithm'])}{nota}</td><td>{_e(x['function'])}</td>"
        f"<td class='mono'>{donde}</td>"
        f"<td><span class='pill s-{_tono(x)}'>{_e(x['status'])}</span></td><td>{_e(x['priority'])}</td></tr>"
    )


def generar_html(r: dict, registro_resumen: dict) -> str:
    sis, pts = r["sistema"], r["puntaje"]
    servicios = r["servicios"]
    analizados = [s for s in servicios if s.get("puntaje") is not None]
    con_pq = sum(1 for s in analizados if s.get("poscuantico"))
    ossl = r["versiones"].get("openssl", "—")
    ossl_pq = "sí" if any(f["id"] == "openssl-con-mlkem" for f in r["hallazgos"]) else "no"

    if pts:
        color = NOTA_COLOR[pts["nota"]]
        anillo = f"""<div class="ring" style="--p:{pts['total']};--c:{color}"><div><span class="n">{pts['total']}</span>
          <span class="of">de 100</span><span class="grade" style="--c:{color}">{pts['nota']} · {_e(pts['etiqueta'])}</span></div></div>"""
        frase = f"<p class='lead'><b>{_e(pts['frase'])}</b> {_e(pts['criterio'])} Servicio más débil: <b>{_e(pts['servicio_mas_debil'])}</b>. Promedio de los servicios: {pts['promedio']}/100.</p>"
    else:
        anillo = '<div class="ring" style="--p:0;--c:#94a3b8"><div><span class="n">—</span><span class="of">sin servicios</span></div></div>'
        frase = "<p class='lead'>No se encontraron servicios TLS o SSH para puntuar. El resto del informe sigue siendo válido.</p>"

    c = r["conteos"]
    counts = "".join(
        f'<span class="pill s-{k}">{n} {SEV[k].lower()}</span>' for k, n in c.items() if n
    )

    filas_serv = "".join(_fila_servicio(s) for s in servicios) or (
        "<tr><td colspan='6' class='muted'>No se analizaron puertos.</td></tr>"
    )

    inv = r["inventario"]
    fam_counts = "".join(
        f'<span class="pill s-{FAM[f][1]}">{n} {FAM[f][0].lower()}</span>' for f, n in inv["counts"].items() if n
    )
    filas_inv = "".join(_fila_inventario(x) for x in inv["rows"])

    filas_cert = "".join(
        f"<tr><td class='mono'>{_e(c['archivo'])}</td><td>{_e(c.get('subject'))}</td><td>{_e(c.get('issuer'))}</td>"
        f"<td>{_e(c['key_type'])} {_e(c.get('curve') or c.get('key_bits') or '')}</td><td class='mono'>{_e(c.get('signature_algorithm'))}</td>"
        f"<td>{c['days_left']} días</td></tr>"
        for c in r["certificados"]
    ) or "<tr><td colspan='6' class='muted'>No se encontraron certificados en las configuraciones ni en /etc/letsencrypt.</td></tr>"

    filas_sw = "".join(f"<tr><td>{_e(k)}</td><td class='mono'>{_e(v)}</td></tr>" for k, v in r["versiones"].items())
    filas_sw += "".join(f"<tr><td class='muted'>paquete {_e(k)}</td><td class='mono'>{_e(v)}</td></tr>" for k, v in r["paquetes"].items())

    cfgs = "".join(
        f"<tr><td class='mono'>{_e(cfg['archivo'])}:{d['linea']}</td><td>{_e(cfg['servicio'])}</td><td class='mono'>{_e(d['nombre'])} {_e(d['valor'])}</td></tr>"
        for cfg in r["configs"] for d in cfg["directivas"]
    ) or "<tr><td colspan='3' class='muted'>No se encontraron directivas criptográficas en las configuraciones conocidas.</td></tr>"

    rr = registro_resumen
    tipos = ", ".join(f"{n} {t}" for t, n in rr["por_tipo"].items())
    sin_perm = "".join(f"<li class='mono'>{_e(p)}</li>" for p in rr["sin_permiso"][:30])
    omit = "".join(f"<li class='mono'>{_e(p)}</li>" for p in rr["omitidos"][:30])
    sin_perm_html = f'<h4>Archivos que no se pudieron leer por permisos</h4><ul class="plainlist">{sin_perm}</ul>' if sin_perm else ""
    omit_html = f'<h4>Archivos omitidos a propósito</h4><ul class="plainlist">{omit}</ul>' if omit else ""
    sin_sudo = "" if sis["root"] else ' · <span style="color:#fbbf24">ejecutado sin sudo</span>'
    hallazgos_html = "".join(_hallazgo(f) for f in r["hallazgos"])
    limit_html = "".join(f"<li>{_e(x)}</li>" for x in r["limitaciones"])

    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Auditoría interna · {_e(sis['host'])} · LCA Quantum Shield</title><style>{CSS}</style></head>
<body><main><div class="sheet">
<header>
  <div class="brand">{LOGO}<span><b>LCA</b> Quantum Shield</span></div>
  <h1>Informe de auditoría interna · Preparación poscuántica</h1>
  <div class="meta">Servidor <b style="color:#fff">{_e(sis['host'])}</b> · {_e(sis['sistema'])} · kernel {_e(sis['kernel'])} ·
  {_fecha(r['agente']['inicio'])} · agente v{_e(r['agente']['version'])} · {r['agente']['duracion_s']} s{sin_sudo}</div>
</header>
<div class="body">

<div class="notice"><b>Informe orientativo.</b> Los resultados requieren validación técnica y legal por parte de su organización.
El agente solo leyó información: <b>no modificó nada, no envió nada y ninguna recomendación se aplica automáticamente.</b>
La decisión de aplicar, descartar o postergar cada recomendación es siempre de ustedes.</div>

<div class="summary">
  {anillo}
  <div>
    {frase}
    <div class="kpis">
      <div class="kpi"><small>Servicios analizados</small><b>{len(analizados)}</b> <span class="muted">de {len(servicios)} en escucha</span></div>
      <div class="kpi"><small>Con intercambio poscuántico</small><b>{con_pq} de {len(analizados)}</b></div>
      <div class="kpi"><small>OpenSSL del sistema</small><b>{_e(ossl)}</b> <span class="muted">ML-KEM: {ossl_pq}</span></div>
      <div class="kpi"><small>Certificados en disco</small><b>{len(r['certificados'])}</b></div>
      <div class="kpi"><small>Algoritmos inventariados</small><b>{len(inv['rows'])}</b></div>
      <div class="kpi"><small>Hallazgos prioritarios</small><b>{c['critical'] + c['high']}</b> <span class="muted">críticos y altos</span></div>
    </div>
  </div>
</div>

<h2>Qué hizo y qué no hizo el agente</h2>
<ul class="guar">
  <li>Solo leyó configuraciones, certificados y claves <b>públicas</b>.</li>
  <li>No envió nada: este informe quedó solo en el servidor.</li>
  <li>No modificó ningún archivo, servicio ni configuración.</li>
  <li>No analizó claves privadas: los archivos de clave no se abren y los secretos embebidos se descartan al leer.</li>
  <li>Solo se conectó a servicios de este mismo servidor.</li>
  <li>Registró cada acción en <code>registro.log</code> ({rr['total']} eventos: {_e(tipos)}).</li>
</ul>

<h2>Servicios en escucha</h2>
<table><thead><tr><th>Puerto</th><th>Proceso</th><th>Escucha en</th><th>Protocolo</th><th>Poscuántico</th><th>Nota</th></tr></thead>
<tbody>{filas_serv}</tbody></table>

<h2>Hallazgos</h2>
<div class="counts">{counts}</div>
{hallazgos_html}

<h2>Inventario criptográfico</h2>
<p class="lead">Cada algoritmo encontrado en el servidor, clasificado por su riesgo frente a la computación cuántica.
Vulnerable no significa que pueda romperse hoy.</p>
<div class="counts">{fam_counts}</div>
<table><thead><tr><th>Algoritmo</th><th>Función</th><th>Dónde</th><th>Frente a la computación cuántica</th><th>Prioridad</th></tr></thead>
<tbody>{filas_inv}</tbody></table>

<h2>Certificados en disco</h2>
<table><thead><tr><th>Archivo</th><th>Sujeto</th><th>Emisor</th><th>Clave</th><th>Firma</th><th>Vence en</th></tr></thead>
<tbody>{filas_cert}</tbody></table>

<h2>Software criptográfico</h2>
<table><thead><tr><th>Componente</th><th>Versión</th></tr></thead><tbody>{filas_sw}</tbody></table>

<h2>Configuraciones revisadas</h2>
<table><thead><tr><th>Archivo y línea</th><th>Servicio</th><th>Directiva</th></tr></thead><tbody>{cfgs}</tbody></table>

<h2>Alcance y limitaciones</h2>
<ul class="plainlist">{limit_html}</ul>
{sin_perm_html}
{omit_html}

<div class="notice" style="margin-top:26px"><b>Antes de aplicar cualquier recomendación:</b> validarla con el equipo técnico y, si corresponde,
con el área legal; probarla en un entorno de prueba y comprobar que no afecte a sistemas o clientes antiguos.</div>
</div>
<footer>LCA ITECH · Quantum Shield · Indicador propio basado en publicaciones públicas del NIST (FIPS 203, 204, 205 e IR 8547);
no es una certificación oficial ni implica certificación del NIST. Que un algoritmo sea vulnerable a la computación cuántica
no significa que pueda romperse hoy.</footer>
</div></main></body></html>"""
