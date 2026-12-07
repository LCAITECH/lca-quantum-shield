"""Informe HTML consolidado de la organización: un solo archivo, sin dependencias externas.

Todo texto que venga de los resultados pasa por _e(): son datos de otros equipos.
"""

from __future__ import annotations

from .informe import CSS, FAM, LOGO, NOTA_COLOR, SEV, _e

MAX_SERVIDORES_POR_HALLAZGO = 40
MAX_LUGARES = 4

CSS_EXTRA = """
.dist{display:flex;gap:8px;margin:12px 0 0;flex-wrap:wrap}
.dist div{flex:1;min-width:74px;border:1px solid var(--line);border-top:4px solid var(--c);border-radius:10px;padding:8px 10px;text-align:center}
.dist b{display:block;font-size:22px;line-height:1.1;color:var(--c)}.dist small{color:var(--muted)}
.phases{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
.phase{border:1px solid var(--line);border-radius:12px;padding:12px 16px;background:var(--soft)}
.phase h3{margin:0;font-size:15px}.phase small{color:var(--muted)}
.phase ul{margin:8px 0 0;padding-left:18px;color:var(--ink2);font-size:13px}.phase li{margin-bottom:4px}
.f table{margin-top:4px;font-size:12.5px}
.warn{border:1px solid #fdba74;background:#fff7ed;border-radius:12px;padding:10px 16px;color:#7c2d12;margin-top:14px}
.warn ul{margin:4px 0 0;padding-left:18px}
.tag{display:inline-block;margin-left:6px;padding:1px 8px;border-radius:999px;background:#ede9fe;color:#5b21b6;font-size:11px;font-weight:700}
@media(max-width:760px){.phases{grid-template-columns:1fr}}
@media print{@page{size:A4 landscape;margin:10mm}.phase,.dist{break-inside:avoid}}
"""


def _nota(letra: str | None, puntaje: int | None) -> str:
    if letra is None:
        return "—"
    return f'<b style="color:{NOTA_COLOR[letra]}">{letra}</b> · {puntaje}'


def _recortar(valores: list[str], maximo: int, separador: str = "; ") -> str:
    texto = separador.join(_e(v) for v in valores[:maximo])
    if len(valores) > maximo:
        texto += f" <span class='muted'>y {len(valores) - maximo} más</span>"
    return texto


def _fila_servidor(s: dict) -> str:
    pq = f"{s['con_poscuantico']} de {s['servicios']}" if s["servicios"] else "—"
    admin = "sí" if s["root"] else '<span class="pill s-medium">no</span>'
    return (
        f"<tr><td class='mono'><b>{_e(s['nombre'])}</b><br><span class='muted'>{_e(s['sistema'])}</span></td>"
        f"<td>{_nota(s['nota'], s['puntaje'])}</td><td>{_e(s['servicio_mas_debil']) or '—'}</td>"
        f"<td>{s['conteos']['critical']}</td><td>{s['conteos']['high']}</td><td>{pq}</td>"
        f"<td class='mono'>{_e(s['openssl']) or '—'}</td><td>{admin}</td><td>{_e(_fecha_corta(s['fecha']))}</td></tr>"
    )


def _hallazgo(g: dict) -> str:
    n = len(g["servidores"])
    filas = "".join(
        f"<tr><td class='mono'>{_e(s['nombre'])}</td><td>{_e(s['resumen'])}</td>"
        f"<td class='mono'>{_recortar(s['donde'], MAX_LUGARES)}</td></tr>"
        for s in g["servidores"][:MAX_SERVIDORES_POR_HALLAZGO]
    )
    if n > MAX_SERVIDORES_POR_HALLAZGO:
        filas += (f"<tr><td colspan='3' class='muted'>… y {n - MAX_SERVIDORES_POR_HALLAZGO} servidores más "
                  "(la lista completa está en consolidado.json)</td></tr>")
    accion = "Para mantenerlo" if g["severity"] == "ok" else "Qué recomendamos evaluar"
    simple = f'<div class="plain"><b>En palabras simples:</b> {_e(g["plain"])}</div>' if g["plain"] else ""
    return f"""
    <div class="f s-{g['severity']}">
      <h3><span class="pill s-{g['severity']}">{SEV[g['severity']]}</span>{_e(g['title'])}
        <span class="muted">· {n} servidor{'es' if n != 1 else ''}</span></h3>
      {simple}
      <h4>Por qué importa</h4><p>{_e(g['why'])}</p>
      <h4>{accion}</h4><p>{_e(g['action'])}</p>
      <h4>Dónde</h4>
      <table><thead><tr><th>Servidor</th><th>Qué se encontró</th><th>Ubicación</th></tr></thead><tbody>{filas}</tbody></table>
    </div>"""


def _fila_inventario(r: dict) -> str:
    nota = f"<br><span class='muted'>{_e(r['note'])}</span>" if r["note"] else ""
    return (
        f"<tr><td class='mono'>{_e(r['algorithm'])}{nota}</td><td>{_e(r['function'])}</td>"
        f"<td><span class='pill s-{FAM[r['family']][1]}'>{_e(r['status'])}</span></td><td>{_e(r['priority'])}</td>"
        f"<td><b>{len(r['servidores'])}</b></td><td class='mono'>{_recortar(r['servidores'], 8, ', ')}</td></tr>"
    )


def _fecha_corta(iso: str) -> str:
    """AAAA-MM-DD... -> DD/MM/AAAA. Si no tiene esa forma, se deja como vino (quien llama escapa)."""
    partes = iso[:10].split("-")
    return "/".join(reversed(partes)) if len(partes) == 3 else iso


def _fila_certificado(c: dict) -> str:
    lugares = [f"{x['servidor']}: {x['archivo']}" for x in c["lugares"]]
    compartido = '<span class="tag">compartido</span>' if c["compartido"] else ""
    return (
        f"<tr><td>{_e(c['sujeto']) or '—'}{compartido}<br><span class='muted'>{_e(c['emisor'])}</span></td>"
        f"<td>{_e(c['clave'])}</td><td class='mono'>{_e(c['firma'])}</td><td>{_e(_fecha_corta(c['vence']))}</td>"
        f"<td class='mono'>{_recortar(lugares, 6)}</td></tr>"
    )


def generar_html(d: dict) -> str:
    pts, servidores = d["puntaje"], d["servidores"]
    total_servicios = sum(s["servicios"] for s in servidores)
    con_pq = sum(s["con_poscuantico"] for s in servidores)
    sin_mlkem = next((len(g["servidores"]) for g in d["hallazgos"] if g["id"] == "openssl-sin-mlkem"), 0)
    prioritarios = sum(1 for g in d["hallazgos"] if g["severity"] in ("critical", "high"))

    if pts:
        color = NOTA_COLOR[pts["nota"]]
        anillo = f"""<div class="ring" style="--p:{pts['total']};--c:{color}"><div><span class="n">{pts['total']}</span>
          <span class="of">de 100</span><span class="grade" style="--c:{color}">{pts['nota']} · {_e(pts['etiqueta'])}</span></div></div>"""
        frase = (f"<p class='lead'><b>{_e(pts['criterio'])}</b> Servidor más débil: <b>{_e(pts['servidor_mas_debil'])}</b>. "
                 f"Promedio de los servidores: {pts['promedio']}/100.</p>")
        distribucion = "".join(
            f'<div style="--c:{NOTA_COLOR[n]}"><b>{c}</b><small>nota {n}</small></div>' for n, c in pts["por_nota"].items()
        )
        frase += f'<div class="dist">{distribucion}</div>'
    else:
        anillo = '<div class="ring" style="--p:0;--c:#94a3b8"><div><span class="n">—</span><span class="of">sin servicios</span></div></div>'
        frase = "<p class='lead'>Ningún servidor tiene servicios TLS o SSH evaluados. El resto del informe sigue siendo válido.</p>"

    avisos = "".join(f"<li>{_e(a)}</li>" for a in d["avisos"])
    avisos += "".join(f"<li>Archivo rechazado {_e(r['archivo'])}: {_e(r['motivo'])}</li>" for r in d["rechazados"])
    avisos_html = f'<div class="warn"><b>Antes de leer el informe:</b><ul>{avisos}</ul></div>' if avisos else ""

    fases = "".join(
        f"<div class='phase'><h3>{_e(f['fase'])}</h3><small>{_e(f['plazo'])}</small>"
        f"<ul>{''.join(f'<li>{_e(i)}</li>' for i in f['items'])}</ul></div>"
        for f in d["plan"]
    )
    inv = d["inventario"]
    fam_counts = "".join(
        f'<span class="pill s-{FAM[f][1]}">{n} {FAM[f][0].lower()}</span>' for f, n in inv["counts"].items() if n
    )
    certs = "".join(_fila_certificado(c) for c in d["certificados"]) or (
        "<tr><td colspan='5' class='muted'>No se encontraron certificados en disco.</td></tr>"
    )
    programas = ["openssl", "openssh", "nginx", "apache", "haproxy", "openvpn"]
    programas = [p for p in programas if any(p in s["versiones"] for s in servidores)]
    sw_head = "".join(f"<th>{p}</th>" for p in programas)
    sw_rows = "".join(
        f"<tr><td class='mono'>{_e(s['nombre'])}</td>"
        + "".join(f"<td class='mono'>{_e(s['versiones'].get(p, '—'))}</td>" for p in programas)
        + "</tr>"
        for s in servidores
    )
    periodo = ""
    if d["periodo"]:
        desde, hasta = _e(_fecha_corta(d["periodo"]["desde"])), _e(_fecha_corta(d["periodo"]["hasta"]))
        periodo = f"relevado el {desde}" if desde == hasta else f"relevado entre el {desde} y el {hasta}"
    limitaciones = "".join(f"<li>{_e(x)}</li>" for x in d["limitaciones"])
    n = len(servidores)

    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Informe consolidado · {_e(d['organizacion'])} · LCA Quantum Shield</title><style>{CSS}{CSS_EXTRA}</style></head>
<body><main><div class="sheet">
<header>
  <div class="brand">{LOGO}<span><b>LCA</b> Quantum Shield</span></div>
  <h1>Informe consolidado de auditoría interna · Preparación poscuántica</h1>
  <div class="meta"><b style="color:#fff">{_e(d['organizacion'])}</b> · {n} servidor{'es' if n != 1 else ''} · {periodo}</div>
</header>
<div class="body">

<div class="notice"><b>Informe orientativo.</b> Los resultados requieren validación técnica y legal por parte de su organización.
Cubre solo los servidores listados. <b>Ninguna recomendación se aplica automáticamente:</b> la decisión de aplicar,
descartar o postergar cada una es siempre de ustedes.</div>
{avisos_html}

<div class="summary">
  {anillo}
  <div>
    {frase}
  </div>
</div>
<div class="kpis" style="margin-top:14px">
  <div class="kpi"><small>Servidores relevados</small><b>{n}</b></div>
  <div class="kpi"><small>Servicios con intercambio poscuántico</small><b>{con_pq} de {total_servicios}</b></div>
  <div class="kpi"><small>Servidores con OpenSSL sin ML-KEM</small><b>{sin_mlkem} de {n}</b></div>
  <div class="kpi"><small>Temas prioritarios</small><b>{prioritarios}</b> <span class="muted">críticos y altos</span></div>
  <div class="kpi"><small>Algoritmos distintos</small><b>{len(inv['rows'])}</b></div>
  <div class="kpi"><small>Certificados distintos</small><b>{len(d['certificados'])}</b></div>
</div>

<h2>Estado por servidor</h2>
<p class="lead">Ordenados del más débil al más preparado: conviene empezar por arriba.</p>
<table><thead><tr><th>Servidor</th><th>Nota</th><th>Servicio más débil</th><th>Críticos</th><th>Altos</th>
<th>Poscuántico</th><th>OpenSSL</th><th>Con sudo</th><th>Fecha</th></tr></thead>
<tbody>{''.join(_fila_servidor(s) for s in servidores)}</tbody></table>

<h2>Plan de migración</h2>
<div class="phases">{fases}</div>

<h2>Hallazgos</h2>
{''.join(_hallazgo(g) for g in d['hallazgos'])}

<h2>Inventario criptográfico de la organización</h2>
<p class="lead">Cada algoritmo encontrado y en cuántos servidores aparece. Vulnerable no significa que pueda romperse hoy.</p>
<div class="counts">{fam_counts}</div>
<table><thead><tr><th>Algoritmo</th><th>Función</th><th>Frente a la computación cuántica</th><th>Prioridad</th>
<th>Servidores</th><th>Cuáles</th></tr></thead>
<tbody>{''.join(_fila_inventario(r) for r in inv['rows'])}</tbody></table>

<h2>Certificados</h2>
<p class="lead">Ordenados por vencimiento. «Compartido» significa que el mismo certificado está en más de un servidor:
al reemplazarlo hay que actualizar todos.</p>
<table><thead><tr><th>Sujeto y emisor</th><th>Clave</th><th>Firma</th><th>Vence</th><th>Dónde está</th></tr></thead>
<tbody>{certs}</tbody></table>

<h2>Software criptográfico</h2>
<table><thead><tr><th>Servidor</th>{sw_head}</tr></thead><tbody>{sw_rows}</tbody></table>

<h2>Alcance y limitaciones</h2>
<ul class="plainlist">{limitaciones}<li>El detalle completo de cada servidor está en su propio informe.</li></ul>

<div class="notice" style="margin-top:26px"><b>Antes de aplicar cualquier recomendación:</b> validarla con el equipo técnico y, si corresponde,
con el área legal; probarla en un entorno de prueba y comprobar que no afecte a sistemas o clientes antiguos.</div>
</div>
<footer>LCA ITECH · Quantum Shield · Indicador propio basado en publicaciones públicas del NIST (FIPS 203, 204, 205 e IR 8547);
no es una certificación oficial ni implica certificación del NIST. Que un algoritmo sea vulnerable a la computación cuántica
no significa que pueda romperse hoy.</footer>
</div></main></body></html>"""
