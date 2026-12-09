// LCA Quantum Shield — lógica de la interfaz

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
const esc = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
// Dónde está la API: vacío = mismo servidor (desarrollo); en GitHub Pages lo define static/config.js.
const API = String(window.LCA_API || "").replace(/\/$/, "");

const STEPS = [
  ["resolve", "Resolución DNS"],
  ["protocols", "Versiones de TLS y suites de cifrado"],
  ["pq", "Intercambio de claves poscuántico (ML-KEM)"],
  ["cert", "Certificado y cadena de confianza"],
  ["ssh", "Servicio SSH (puerto 22)"],
  ["score", "Cálculo del Quantum Readiness Score"],
];

const SEV = {
  critical: "Crítico",
  high: "Alto",
  medium: "Medio",
  low: "Bajo",
  ok: "Correcto",
};

const GRADE_COLORS = { A: "#34d399", B: "#5eead4", C: "#facc15", D: "#fb923c", E: "#fb5a78" };

const ICONS = {
  check: '<svg viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
  chev: '<svg class="chev" viewBox="0 0 24 24"><path d="M6 9l6 6 6-6"/></svg>',
  atom: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="1.8"/><ellipse cx="12" cy="12" rx="9.5" ry="3.8" transform="rotate(35 12 12)"/><ellipse cx="12" cy="12" rx="9.5" ry="3.8" transform="rotate(-35 12 12)"/></svg>',
  layers: '<svg viewBox="0 0 24 24"><path d="M12 3 3 8l9 5 9-5z"/><path d="M3 13l9 5 9-5"/></svg>',
  cert: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><circle cx="12" cy="17" r="3"/><path d="M10.5 19.5 10 22l2-1 2 1-.5-2.5M7 8h10M7 11h6"/></svg>',
  term: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/></svg>',
  print: '<svg viewBox="0 0 24 24"><path d="M7 9V3h10v6M7 17H5a2 2 0 0 1-2-2v-4a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2h-2"/><rect x="7" y="14" width="10" height="7" rx="1"/></svg>',
  refresh: '<svg viewBox="0 0 24 24"><path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/></svg>',
  key: '<svg viewBox="0 0 24 24"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M15 8l2 2"/></svg>',
};

let source = null;
let pendingScan = null;

// ---------------------------------------------------------------- escaneo

function requestScan(raw) {
  const target = (raw || "").trim();
  const box = $("#scan-form");
  const dialog = $("#scan-consent");
  if (!box || !dialog || dialog.open || $("#scan-btn").disabled) return;
  if (!target) {
    box.classList.remove("shake");
    void box.offsetWidth;
    box.classList.add("shake");
    $("#target").focus();
    return;
  }
  pendingScan = target;
  $("#scan-consent-target").textContent = target;
  $("#scan-consent-accept").checked = false;
  $("#scan-consent-confirm").disabled = true;
  dialog.showModal();
}

function startScan(raw) {
  const target = (raw || "").trim();
  const dialog = $("#scan-consent");
  // Todas las solicitudes de análisis de la interfaz pasan por esta comprobación.
  if (!target || target !== pendingScan || !dialog?.open || !$("#scan-consent-accept").checked) return;
  pendingScan = null;
  $("#scan-consent-accept").checked = false;
  $("#scan-consent-confirm").disabled = true;
  dialog.close();
  if (source) source.close();
  $("#target").value = target;
  $("#scan-btn").disabled = true;
  document.body.classList.add("scanning");
  $("#results").hidden = true;
  $("#cert-result").hidden = true;
  $("#cert-tool").open = false;
  $("#error").hidden = true;
  $("#progress").hidden = false;
  $("#p-host").textContent = target.replace(/^https?:\/\//, "").split("/")[0];
  $("#p-bar").style.width = "4%";
  $("#steps").innerHTML = STEPS.map(
    ([id, label]) =>
      `<li class="step pending" data-step="${id}"><span class="step-icon"></span><span>${label}</span><span class="step-detail"></span></li>`
  ).join("");
  window.scrollTo({ top: 0, behavior: reduceMotion ? "auto" : "smooth" });
  history.replaceState(null, "", `/?d=${encodeURIComponent(target)}`);

  let finished = false;
  source = new EventSource(`${API}/api/scan/stream?target=${encodeURIComponent(target)}`);
  source.addEventListener("step", (e) => updateStep(JSON.parse(e.data)));
  source.addEventListener("result", (e) => {
    finished = true;
    source.close();
    $("#p-bar").style.width = "100%";
    const data = JSON.parse(e.data);
    setTimeout(() => showResults(data), reduceMotion ? 0 : 650);
  });
  source.addEventListener("failure", (e) => {
    finished = true;
    source.close();
    const failure = JSON.parse(e.data);
    showError(failure.message, failure.suggestion, failure.certificate);
  });
  source.onerror = () => {
    if (finished) return;
    source.close();
    showError(
      "El servicio de análisis no está disponible en este momento. Probá de nuevo en unos minutos; " +
        "mientras tanto, el resto del sitio sigue funcionando."
    );
  };
}

function updateStep({ step, status, detail }) {
  const li = $(`.step[data-step="${step}"]`);
  if (!li) return;
  li.className = `step ${status}`;
  if (status === "done") {
    $(".step-icon", li).innerHTML = ICONS.check;
    $(".step-detail", li).textContent = detail || "";
    $(".step-detail", li).title = detail || "";
  }
  const done = $$(".step.done").length;
  $("#p-bar").style.width = `${Math.max(4, (done / STEPS.length) * 100)}%`;
}

function showError(msg, suggestion, offerCertificate) {
  $("#scan-btn").disabled = false;
  $("#progress").hidden = true;
  $("#error-msg").textContent = msg;
  const other = $("#error-suggest");
  other.hidden = !suggestion;
  other.dataset.target = suggestion || "";
  other.textContent = suggestion ? `Analizar ${suggestion}` : "";
  $("#error-cert").hidden = !offerCertificate;
  $("#error").hidden = false;
}

// ------------------------------------------------------------- resultados

function showResults(r) {
  $("#scan-btn").disabled = false;
  $("#progress").hidden = true;
  const el = $("#results");
  el.innerHTML = renderResults(r);
  el.hidden = false;
  wireResults(el, r);
  requestAnimationFrame(() => requestAnimationFrame(() => animateResults(el, r)));
  el.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
}

const fmtDate = (iso, opts = { dateStyle: "long", timeStyle: "short" }) =>
  new Date(iso).toLocaleString("es-AR", opts);
const curveName = (c) => ({ secp256r1: "P-256", secp384r1: "P-384", secp521r1: "P-521" })[c] || c || "";
const keyDesc = (c) => (c.key_type === "RSA" ? `RSA ${c.key_bits}` : `${c.key_type} ${curveName(c.curve)}`.trim());

function renderResults(r) {
  const s = r.score;
  const color = GRADE_COLORS[s.grade];
  const d = r.details;
  return `
    <div class="print-only report-head">
      <span class="brand-text"><span class="brand-lca">LCA</span> Quantum Shield</span>
      <span class="rh-title">Informe de preparación cuántica</span>
    </div>

    ${notice("top")}

    <div class="results-bar">
      <div>
        <p class="kicker">Diagnóstico de superficie externa</p>
        <h2>${esc(r.target.host)}${r.target.port !== 443 ? `:${r.target.port}` : ""}</h2>
        <div class="meta">${esc(r.target.ip)} · ${esc(fmtDate(r.scanned_at))} · ${(r.duration_ms / 1000).toFixed(1)} s</div>
      </div>
      <div class="actions">
        <button class="btn" data-action="new">${ICONS.refresh}Nuevo análisis</button>
        <button class="btn primary" data-action="print">${ICONS.print}Descargar informe PDF</button>
      </div>
    </div>

    <nav class="tabs no-print" role="tablist" aria-label="Secciones del informe">
      ${[
        ["resumen", "Resumen", ""],
        ["inventario", "Inventario", r.inventory?.rows.length],
        ["hallazgos", "Hallazgos", r.findings.filter((f) => f.severity !== "ok").length],
        ["plan", "Plan de migración", ""],
        ["tecnico", "Detalle técnico", ""],
      ]
        .map(
          ([id, label, n], i) =>
            `<button type="button" role="tab" class="tab${i === 0 ? " active" : ""}" data-tab="${id}" aria-selected="${i === 0}">${label}${
              n ? `<span class="tab-n">${n}</span>` : ""
            }</button>`
        )
        .join("")}
    </nav>

    <section class="pane active" data-pane="resumen">
    <h2 class="print-only pane-title">Resumen</h2>
    <div class="grid-top" style="--grade-color:${color};--grade-glow:${color}2e">
      <div class="card score-card">
        ${gauge(color)}
        <span class="grade-chip"><span class="grade-letter">${esc(s.grade)}</span>${esc(s.label)}</span>
        <p class="score-headline">${esc(s.headline)}</p>
        <div class="score-label">Quantum Readiness Score<br><span>Superficie externa</span></div>
      </div>
      <div class="card summary-card">
        <div>
          <p class="kicker">Resumen ejecutivo</p>
          <p>${esc(r.summary)}</p>
        </div>
        <div class="kpis">${kpis(d)}</div>
        <div class="sev-counts">
          ${Object.entries(r.counts)
            .filter(([, n]) => n > 0)
            .map(
              ([k, n]) =>
                `<button type="button" class="pill sev-${k}" data-goto="hallazgos">${n} ${SEV[k].toLowerCase()}${n > 1 && k !== "ok" ? "s" : ""}</button>`
            )
            .join("")}
          <button type="button" class="link-btn" data-goto="hallazgos">Ver hallazgos →</button>
        </div>
      </div>
    </div>

    <div class="card scope">
      <div class="section-head"><h3>Alcance de este análisis</h3><p>El puntaje evalúa solo lo que está expuesto a internet.</p></div>
      <div class="scope-grid">
        <div class="scope-col seen">
          <h4>Lo que analizamos</h4>
          <ul>
            <li>Certificado digital del sitio y su cadena de confianza</li>
            <li>Versiones de TLS y suites de cifrado</li>
            <li>Intercambio de claves poscuántico o híbrido</li>
            ${r.public ? "" : "<li>Algoritmos del servicio SSH, si está expuesto</li>"}
          </ul>
        </div>
        <div class="scope-col unseen">
          <h4>Lo que este análisis no revisa</h4>
          <ul>
            ${r.public ? "<li>SSH: el sitio público no se conecta a ese puerto; se revisa en la auditoría interna</li>" : ""}
            <li>Bases de datos y servidores internos</li>
            <li>Cifrado de backups y discos</li>
            <li>VPN y comunicaciones entre sistemas</li>
            <li>Aplicaciones, librerías y firmas de código</li>
          </ul>
        </div>
      </div>
      <p class="scope-note">Un <b>${s.total}/100</b> significa que los servicios externos analizados obtuvieron ese puntaje según esta metodología, <b>no</b> que toda la organización esté preparada en ese porcentaje. Evaluar la infraestructura interna requiere una auditoría con autorización escrita del cliente.</p>
    </div>

    <div class="card">
      <div class="section-head"><h3>Desglose del puntaje</h3><p>Cada categoría pondera según su impacto en la transición poscuántica.</p></div>
      <div class="bars">
        ${s.categories
          .map(
            (c) => `
          <div class="bar-row ${c.applicable ? "" : "na"}">
            <div><div class="bar-name">${esc(c.name)}</div><div class="bar-what">${esc(c.what)}</div></div>
            <div class="bar-track"><div class="bar-fill" data-w="${c.applicable ? (100 * Math.max(0, c.score)) / c.max : 0}"></div></div>
            <div class="bar-val">${c.applicable ? `${Math.max(0, c.score)}/${c.max}` : "N/A"}</div>
          </div>`
          )
          .join("")}
      </div>
    </div>

    </section>

    <section class="pane" data-pane="inventario">
      <h2 class="print-only pane-title">Inventario criptográfico</h2>
      ${r.inventory ? inventory(r.inventory) : ""}
    </section>

    <section class="pane" data-pane="hallazgos">
    <h2 class="print-only pane-title">Hallazgos</h2>
    <div class="card">
      <div class="section-head"><h3>Hallazgos</h3><p>Ordenados por prioridad.<span class="no-print"> Tocá cada uno para ver la explicación simple, por qué importa y qué recomendamos evaluar.</span></p></div>
      <div class="findings">${r.findings.map(finding).join("")}</div>
    </div>
    </section>

    <section class="pane" data-pane="plan">
    <h2 class="print-only pane-title">Plan de migración</h2>
    <div class="card">
      <div class="section-head"><h3>Plan de migración sugerido</h3><p>Una propuesta para discutir con su equipo, no una orden: ustedes deciden qué se hace, cuándo y qué se posterga.</p></div>
      <div class="plan">
        ${r.plan
          .map(
            (p) => `
          <div class="phase">
            <div class="phase-h"><h4>${esc(p.phase)}</h4><span>${esc(p.horizon)}</span></div>
            <ul>${p.items.map((i) => `<li>${esc(i)}</li>`).join("")}</ul>
          </div>`
          )
          .join("")}
      </div>
    </div>

    <div class="card">
      <div class="section-head"><h3>Reloj cuántico</h3><p>Hitos del NIST IR 8547. Nadie sabe cuándo llegará una computadora cuántica capaz; las migraciones llevan años.</p></div>
      ${timeline()}
      <p class="fine">Las fechas del NIST rigen bajo sus estándares y guías; no son una prohibición legal mundial ni una predicción de cuándo llegará la computadora cuántica. <a href="/por-que/">Ver fuentes oficiales</a>.</p>
    </div>
    </section>

    <section class="pane" data-pane="tecnico">
    <h2 class="print-only pane-title">Detalle técnico</h2>
    <div class="card">
      <div class="section-head"><h3>Detalle técnico</h3><p>Evidencia recolectada en el análisis, para su equipo técnico.</p></div>
      <div class="tech">${tech(d)}</div>
    </div>
    </section>

    ${notice("bottom")}

    <div class="card cta no-print">
      <div>
        <h3>El siguiente paso: la auditoría interna</h3>
        <p>El riesgo más grande suele estar adentro: bases de datos, backups, VPN, aplicaciones y proveedores. Con autorización escrita y acceso de solo lectura, LCA ITECH realiza el inventario criptográfico interno completo y el plan de migración detallado.</p>
      </div>
      <button class="btn primary" data-action="print">${ICONS.print}Descargar informe</button>
    </div>

    <p class="disclaimer">El Quantum Readiness Score es un indicador propio de LCA ITECH basado en publicaciones públicas del NIST (FIPS 203, 204, 205 e IR 8547). No constituye una certificación oficial ni implica certificación del NIST. El análisis es pasivo, se limita a los servicios expuestos públicamente al momento del escaneo y no evalúa la infraestructura interna. Que un algoritmo sea vulnerable a la computación cuántica no significa que pueda romperse hoy.</p>
  `;
}

function notice(where) {
  const info =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/></svg>';
  if (where === "top") {
    return `
    <div class="notice">
      ${info}
      <div><b>Informe orientativo.</b> Los resultados requieren validación técnica y legal por parte de su organización. LCA Quantum Shield solo observa e informa: <b>ninguna acción se implementa automáticamente</b> ni sin la aprobación expresa de su equipo. La última palabra es siempre de ustedes.</div>
    </div>`;
  }
  return `
    <div class="notice notice-bottom">
      ${info}
      <div><b>Antes de aplicar cualquier recomendación:</b> verifiquen si la configuración pertenece a su propio servidor o a un proveedor (CDN, nube, hosting), comprueben que el cambio no afecte a clientes o sistemas antiguos, y consulten con su equipo técnico y legal. Pueden aplicar una recomendación, descartarla o dejarla para más adelante: la decisión es de su organización.</div>
    </div>`;
}

function gauge(color) {
  const r = 95;
  const C = 2 * Math.PI * r;
  const arc = C * 0.75;
  const ticks = Array.from({ length: 11 }, (_, i) => {
    const a = ((135 + i * 27) * Math.PI) / 180;
    const [r1, r2] = i % 5 === 0 ? [107, 115] : [109, 113];
    return `<line x1="${120 + r1 * Math.cos(a)}" y1="${120 + r1 * Math.sin(a)}" x2="${120 + r2 * Math.cos(a)}" y2="${120 + r2 * Math.sin(a)}"/>`;
  }).join("");
  return `
    <div class="gauge">
      <svg viewBox="0 0 240 240" style="transform:none">
        <defs>
          <linearGradient id="gg" x1="0" y1="1" x2="1" y2="0">
            <stop offset="0" stop-color="#818cf8"/>
            <stop offset="1" stop-color="${color}"/>
          </linearGradient>
        </defs>
        <g class="ticks">${ticks}</g>
        <g transform="rotate(135 120 120)">
          <circle class="track" cx="120" cy="120" r="${r}" stroke-dasharray="${arc} ${C}"/>
          <circle class="value" cx="120" cy="120" r="${r}" stroke="url(#gg)"
            stroke-dasharray="${arc} ${C}" stroke-dashoffset="${arc}" data-arc="${arc}"/>
        </g>
      </svg>
      <div class="gauge-center"><div class="gauge-num" data-num>0</div><div class="gauge-of">de 100</div></div>
    </div>`;
}

function kpis(d) {
  const pq = d.pq;
  const p = d.protocols;
  const c = d.cert;
  const ssh = d.ssh;
  const items = [];
  const pqName = (pq.supported_names || []).find((n) => !n.includes("Draft"));
  items.push(
    pq.hybrid_supported
      ? ["good", ICONS.atom, "Intercambio poscuántico", "Activo", pqName]
      : ["bad", ICONS.atom, "Intercambio poscuántico", "Ausente", `Solo ${pq.preferred_classic || "clásico"}`]
  );
  items.push(
    p.versions["TLS 1.3"]
      ? [
          p.versions["TLS 1.0"] || p.versions["TLS 1.1"] ? "warn" : "good",
          ICONS.layers,
          "TLS 1.3",
          "Habilitado",
          p.versions["TLS 1.0"] || p.versions["TLS 1.1"] ? "Con protocolos obsoletos activos" : "Sin protocolos obsoletos",
        ]
      : ["bad", ICONS.layers, "TLS 1.3", "No habilitado", "Bloquea la migración"]
  );
  if (c.available) {
    const days = Math.min(c.days_left, c.alternate?.days_left ?? c.days_left);
    const cls = days < 15 || c.trusted === false ? "bad" : "warn";
    const keys = keyDesc(c) + (c.alternate ? ` + ${keyDesc(c.alternate)}` : "");
    items.push([cls, ICONS.cert, c.alternate ? "Certificados" : "Certificado", keys, `Vence en ${days} días · firma clásica`]);
  } else {
    items.push(["neutral", ICONS.cert, "Certificado", "No disponible", ""]);
  }
  if (ssh.is_ssh) {
    items.push(
      ssh.pq_kex?.length
        ? ["good", ICONS.term, "SSH", "Poscuántico", ssh.pq_kex[0]]
        : ["bad", ICONS.term, "SSH", "Solo clásico", ssh.banner]
    );
  } else {
    items.push(
      sshNotAnalyzed(ssh)
        ? ["neutral", ICONS.term, "SSH", "No analizado", "Se revisa en la auditoría interna"]
        : ["neutral", ICONS.term, "SSH", "No expuesto", ssh.status]
    );
  }
  return items
    .map(
      ([cls, icon, label, value, sub]) => `
      <div class="kpi ${cls}">
        <div class="kpi-icon">${icon}</div>
        <div><div class="kpi-label">${esc(label)}</div><div class="kpi-value">${esc(value)}</div>${sub ? `<div class="kpi-sub">${esc(sub)}</div>` : ""}</div>
      </div>`
    )
    .join("");
}

function timeline() {
  const start = 2023.8;
  const end = 2036.4;
  const now = new Date();
  const today = now.getFullYear() + (now - new Date(now.getFullYear(), 0, 1)) / 31557600000;
  const pos = (y) => `${(((y - start) / (end - start)) * 100).toFixed(2)}%`;
  const marks = [
    [2024.6, "up", "", "2024", "NIST publica FIPS 203, 204 y 205"],
    [2025.3, "down", "", "2025", "OpenSSL 3.5 y OpenSSH 10 adoptan ML-KEM"],
    [today, "up", "today", "Hoy", "IR 8547 definitivo: inventariar y planificar"],
    [2030, "up", "danger", "Después de 2030", "RSA y ECC obsoletos (NIST IR 8547)"],
    [2035, "down", "danger", "Después de 2035", "RSA y ECC no permitidos bajo estándares NIST"],
  ];
  return `
    <div class="timeline">
      <div class="tl-fog" style="left:${pos(2029.6)}"><span>Q-Day · fecha incierta</span></div>
      <div class="tl-axis">
        ${marks
          .map(
            ([y, side, cls, title, text]) => `
          <div class="tl-mark ${side} ${cls}" style="left:${pos(y)}">
            <div class="tl-dot"></div>
            <div class="tl-label"><b>${title}</b>${text}</div>
          </div>`
          )
          .join("")}
      </div>
    </div>`;
}

const FAMILY_UI = {
  broken: { cls: "sev-critical", label: "Rotos hoy", hint: "inseguros sin computación cuántica" },
  classic: { cls: "sev-high", label: "Vulnerables", hint: "clave pública clásica, algoritmo de Shor" },
  symmetric: { cls: "sev-low", label: "Resistentes", hint: "cifrado simétrico" },
  hash: { cls: "sev-low", label: "Resistentes", hint: "funciones hash" },
  pq: { cls: "sev-ok", label: "Poscuánticos", hint: "diseñados para resistir" },
};

function inventory(inv, seen = "Cada algoritmo visto desde afuera") {
  const c = inv.counts;
  const resistant = (c.symmetric || 0) + (c.hash || 0);
  const chips = [
    ["broken", c.broken],
    ["classic", c.classic],
    ["symmetric", resistant],
    ["pq", c.pq],
  ]
    .filter(([, n]) => n > 0)
    .map(
      ([fam, n]) =>
        `<div class="inv-chip ${FAMILY_UI[fam].cls}"><b>${n}</b><span>${FAMILY_UI[fam].label}</span><small>${
          fam === "symmetric" ? "cifrado simétrico y hash" : FAMILY_UI[fam].hint
        }</small></div>`
    )
    .join("");
  const draft = (r) => r.status === "Borrador retirado";
  const rows = inv.rows
    .map(
      (r) => `
      <tr>
        <td><span class="mono inv-alg">${esc(r.algorithm)}</span>${r.note ? `<small>${esc(r.note)}</small>` : ""}</td>
        <td>${esc(r.function)}</td>
        <td><div class="inv-where">${r.where.map((w) => `<span class="chip">${esc(w)}</span>`).join("")}</div></td>
        <td><span class="pill ${draft(r) ? "sev-medium" : FAMILY_UI[r.family].cls}">${esc(r.status)}</span></td>
        <td class="inv-prio inv-${draft(r) ? "draft" : r.family}">${esc(r.priority)}</td>
      </tr>`
    )
    .join("");
  return `
    <div class="card">
      <div class="section-head"><h3>Inventario criptográfico detectado</h3><p>${seen}, clasificado por su riesgo frente a la computación cuántica.</p></div>
      <div class="inv-chips">${chips}</div>
      <div class="inv-table-wrap">
        <table class="inv-table">
          <thead><tr><th>Algoritmo</th><th>Función</th><th>Dónde</th><th>Frente a la computación cuántica</th><th>Prioridad</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
      <p class="fine inv-foot">Vulnerable no significa que pueda romperse hoy: significa que una computadora cuántica suficientemente grande, que todavía no existe, podría romperlo. La prioridad de migración es mayor para la clave pública (RSA, ECC) que para AES o SHA-256. La infraestructura interna puede usar otros algoritmos que este análisis no ve.</p>
    </div>`;
}

function finding(f, i) {
  const open = i === 0 && f.severity !== "ok" ? " open" : "";
  const snips = f.snippets?.length
    ? `<div class="snips">
        <div class="snip-notice">Configuración de referencia, no se aplica sola. Antes de usarla: confirmen si este servicio lo administra su servidor o un proveedor, pruébenla en un entorno de prueba y consulten con su equipo técnico y legal.</div>
        <div class="snip-tabs">${f.snippets
          .map((s, j) => `<button type="button" class="snip-tab${j === 0 ? " active" : ""}" data-snip="${j}">${esc(s.label)}</button>`)
          .join("")}</div>
        ${f.snippets
          .map(
            (s, j) => `<div class="snip-pane" data-snip-pane="${j}" data-label="${esc(s.label)}"${j === 0 ? "" : " hidden"}>
              <button type="button" class="copy">Copiar</button><pre><code>${esc(s.code)}</code></pre></div>`
          )
          .join("")}
      </div>`
    : "";
  return `
    <details class="finding sev-${f.severity}"${open}>
      <summary>
        <span class="sev-rail"></span>
        <div>
          <div class="finding-title"><span class="pill sev-${f.severity}">${SEV[f.severity]}</span>${esc(f.title)}</div>
          <div class="finding-sum">${esc(f.summary)}</div>
        </div>
        ${ICONS.chev}
      </summary>
      <div class="finding-body">
        ${f.plain ? `<div class="plain"><h4>En palabras simples</h4><p>${esc(f.plain)}</p></div>` : ""}
        <div><h4>Por qué importa</h4><p>${esc(f.why)}</p></div>
        <div><h4>${f.severity === "ok" ? "Para mantenerlo" : "Qué recomendamos evaluar"}</h4><p>${esc(f.action)}</p></div>
        ${snips}
      </div>
    </details>`;
}

function tech(d) {
  const p = d.protocols;
  const pq = d.pq;
  const c = d.cert;
  const ssh = d.ssh;
  const verChip = (v) => {
    const on = p.versions[v];
    const legacy = v === "TLS 1.0" || v === "TLS 1.1";
    const cls = on ? (legacy ? "bad" : "good") : legacy ? "off" : "bad";
    return `<span class="chip ${cls}" title="${on ? "Habilitado" : "Deshabilitado"}">${v}</span>`;
  };
  const family = { hybrid: "Híbrido", pq: "ML-KEM puro", draft: "Borrador" };

  const tls = `
    <div class="tech-box">
      <h4>${ICONS.layers}Protocolos y cifrados</h4>
      <div class="chips">${["TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"].map(verChip).join("")}</div>
      <dl class="kv">
        <dt>Suite TLS 1.3</dt><dd>${esc(p.tls13_cipher || "—")}</dd>
        <dt>Suite TLS 1.2</dt><dd>${esc(p.tls12_cipher || "—")}</dd>
        <dt>Transporte RSA</dt><dd>${p.rsa_key_transport ? `Aceptado (${esc(p.rsa_key_transport_cipher)})` : "Rechazado"}</dd>
        <dt>3DES / RC4</dt><dd>${p.weak_ciphers ? `Aceptado (${esc(p.weak_cipher)})` : "Rechazado"}</dd>
      </dl>
    </div>`;

  const kex = `
    <div class="tech-box">
      <h4>${ICONS.atom}Grupos de intercambio de claves</h4>
      ${pq.groups
        .map(
          (g) => `
        <div class="grp">
          <span class="${g.supported ? "yes" : "no"}">${g.supported ? "✓" : "✕"}</span>
          <span><span class="mono">${esc(g.name)}</span> <span class="muted mono">${esc(g.code)}</span></span>
          <span class="tag">${family[g.family] || g.family}</span>
        </div>`
        )
        .join("")}
      <dl class="kv" style="margin-top:12px">
        <dt>Clásico preferido</dt><dd>${esc(pq.preferred_classic || "—")}</dd>
        <dt>Con navegador moderno</dt><dd>${esc(pq.modern_client_choice || "—")}</dd>
      </dl>
    </div>`;

  const cert = c.available
    ? `
    <div class="tech-box">
      <h4>${ICONS.cert}Certificado</h4>
      <dl class="kv">
        <dt>Sujeto</dt><dd>${esc(c.subject)}</dd>
        <dt>Emisor</dt><dd>${esc(c.issuer)}${c.issuer_cn && c.issuer_cn !== c.issuer ? ` · ${esc(c.issuer_cn)}` : ""}</dd>
        <dt>Clave pública</dt><dd>${esc(keyDesc(c))}</dd>
        <dt>Firma</dt><dd>${esc(c.signature_algorithm)}</dd>
        <dt>Vigencia</dt><dd>${esc(fmtDate(c.not_before, { dateStyle: "medium" }))} → ${esc(fmtDate(c.not_after, { dateStyle: "medium" }))} (${c.validity_days} días)</dd>
        <dt>Confianza</dt><dd>${c.trusted ? "Cadena válida" : esc(c.trust_error || "No verificada")}</dd>
        <dt>Nombres (SAN)</dt><dd>${c.san_count} ${c.sans?.length ? `· ${esc(c.sans.slice(0, 4).join(", "))}${c.san_count > 4 ? "…" : ""}` : ""}</dd>
        ${
          c.alternate
            ? `<dt>Segundo certificado</dt><dd>${esc(keyDesc(c.alternate))} · ${esc(c.alternate.signature_algorithm)} · vence en ${c.alternate.days_left} días. Lo reciben los clientes que no admiten el primero.</dd>`
            : ""
        }
      </dl>
    </div>`
    : `<div class="tech-box"><h4>${ICONS.cert}Certificado</h4><p class="muted">${esc(c.error || "No disponible")}</p></div>`;

  const sshBox = ssh.is_ssh
    ? `
    <div class="tech-box">
      <h4>${ICONS.term}SSH · puerto ${ssh.port}</h4>
      <dl class="kv">
        <dt>Banner</dt><dd>${esc(ssh.banner)}</dd>
        <dt>KEX poscuántico</dt><dd>${ssh.pq_kex?.length ? esc(ssh.pq_kex.join(", ")) : "Ninguno"}</dd>
        <dt>KEX ofrecidos</dt><dd>${esc((ssh.kex || []).slice(0, 6).join(", "))}${(ssh.kex || []).length > 6 ? "…" : ""}</dd>
        <dt>Claves de host</dt><dd>${esc((ssh.hostkeys || []).join(", "))}</dd>
      </dl>
    </div>`
    : `
    <div class="tech-box">
      <h4>${ICONS.term}SSH · puerto ${ssh.port}</h4>
      <p class="muted" style="margin:0">${
        sshNotAnalyzed(ssh)
          ? "La versión pública no se conecta al puerto SSH de terceros. SSH se analiza en la auditoría interna, con autorización; la categoría se excluye del puntaje."
          : `${esc(ssh.status || "No expuesto")}. No exponer SSH a internet es una buena práctica; la categoría se excluye del puntaje.`
      }</p>
    </div>`;

  return tls + kex + cert + sshBox;
}

function wireResults(el, r) {
  el.addEventListener("click", (e) => {
    const action = e.target.closest("[data-action]")?.dataset.action;
    if (action === "print") printReport(r);
    if (action === "new") {
      document.body.classList.remove("scanning");
      el.hidden = true;
      history.replaceState(null, "", "/");
      $("#target").value = "";
      window.scrollTo({ top: 0, behavior: "smooth" });
      $("#target").focus();
    }
    const goto = e.target.closest("[data-goto]")?.dataset.goto;
    const reportTab = e.target.closest(".tab")?.dataset.tab;
    if (goto || reportTab) showTab(el, goto || reportTab, Boolean(goto));
    const snipTab = e.target.closest(".snip-tab");
    if (snipTab) {
      const box = snipTab.closest(".snips");
      $$(".snip-tab", box).forEach((t) => t.classList.toggle("active", t === snipTab));
      $$(".snip-pane", box).forEach((p) => (p.hidden = p.dataset.snipPane !== snipTab.dataset.snip));
    }
    const copy = e.target.closest(".copy");
    if (copy) {
      const code = $("code", copy.parentElement).textContent;
      navigator.clipboard.writeText(code).then(
        () => toast("Configuración copiada. Recuerden validarla antes de aplicarla."),
        () => toast("No se pudo copiar")
      );
    }
  });
}

function showTab(el, id, scroll) {
  $$(".tab", el).forEach((t) => {
    const on = t.dataset.tab === id;
    t.classList.toggle("active", on);
    t.setAttribute("aria-selected", on);
  });
  $$(".pane", el).forEach((p) => p.classList.toggle("active", p.dataset.pane === id));
  const tabs = $(".tabs", el);
  if (scroll || tabs.getBoundingClientRect().top < 70) {
    window.scrollTo({ top: tabs.getBoundingClientRect().top + scrollY - 76, behavior: reduceMotion ? "auto" : "smooth" });
  }
}

// ---------------------------------------------------- certificado a mano

const SECRET_RE = /PRIVATE KEY|BEGIN OPENSSH|BEGIN PGP/i;
const CERT_MAX_BYTES = 64000;

// Del texto solo salen los bloques de certificado: nada más se envía.
function certificateBlocks(text) {
  if (SECRET_RE.test(text)) throw new Error("Eso incluye una clave privada. No se envió nada: dejá solo el bloque del certificado.");
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g);
  if (!blocks) {
    throw new Error("No encontramos un certificado. Pegá el bloque completo, desde -----BEGIN CERTIFICATE----- hasta -----END CERTIFICATE-----.");
  }
  return blocks.slice(0, 10).join("\n");
}

// Un archivo binario solo se acepta si por dentro tiene forma de certificado:
// las claves privadas y los .pfx empiezan distinto.
function looksLikeDerCertificate(b) {
  const inside = (i) => (b[i] === 0x30 ? i + 2 + (b[i + 1] > 0x80 ? b[i + 1] & 0x7f : 0) : -1);
  const body = inside(0);
  const first = body < 0 ? -1 : inside(body);
  return first >= 0 && (b[first] === 0xa0 || b[first] === 0x02);
}

function textFromFile(name, bytes) {
  if (/\.(pfx|p12|key|jks|keystore)$/i.test(name)) {
    throw new Error("Ese tipo de archivo suele traer claves privadas. No se envió. Exportá solo el certificado (.cer, .crt o .pem).");
  }
  const text = new TextDecoder().decode(bytes);
  if (text.includes("-----BEGIN")) return text;
  if (!looksLikeDerCertificate(bytes)) throw new Error("Ese archivo no parece un certificado. No se envió.");
  const lines = btoa(String.fromCharCode(...bytes)).match(/.{1,64}/g);
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
}

function certError(message) {
  $("#cert-error").textContent = message;
  $("#cert-error").hidden = false;
}

async function checkCertificate() {
  const out = $("#cert-result");
  const button = $("#cert-check");
  $("#cert-error").hidden = true;
  out.hidden = true;
  try {
    const body = certificateBlocks($("#cert-text").value);
    button.disabled = true;
    const response = await fetch(`${API}/api/certificate`, { method: "POST", headers: { "Content-Type": "text/plain" }, body });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "El servicio no pudo revisar el certificado.");
    $("#error").hidden = true;
    $("#results").hidden = true;
    out.innerHTML = renderCertificate(data);
    out.hidden = false;
    out.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
  } catch (e) {
    // fetch falla con TypeError cuando no hay conexión con el servicio
    certError(e instanceof TypeError ? "El servicio no está disponible en este momento. Probá de nuevo en unos minutos." : e.message);
  } finally {
    button.disabled = false;
  }
}

function renderCertificate(r) {
  const c = r.certificate;
  const serious = r.findings.some((f) => f.severity === "critical" || f.severity === "high");
  // Nunca verde: que esté en fecha no dice nada sobre la confianza, que acá no se comprueba.
  const problem = r.status !== "valid" || serious;
  const tone = r.status === "expired" ? "critical" : problem ? "high" : "low";
  const day = (iso) => esc(fmtDate(iso, { dateStyle: "medium" }));
  const names = c.san_count
    ? esc(c.sans.join(", ")) + (c.san_count > c.sans.length ? ` y ${c.san_count - c.sans.length} más` : "")
    : "Ningún nombre: los navegadores actuales lo rechazan";
  return `
    <div class="card">
      <p class="kicker">Revisión del certificado</p>
      <p class="cert-headline"><span class="pill sev-${tone}">${esc(r.headline)}</span></p>
      <dl class="kv">
        <dt>Nombre</dt><dd>${esc(c.subject || "—")}</dd>
        <dt>Vale para</dt><dd>${names}</dd>
        <dt>Emisor</dt><dd>${esc(c.issuer || "—")}${r.self_signed ? " (autofirmado)" : ""}</dd>
        <dt>Clave pública</dt><dd>${esc(keyDesc(c))}</dd>
        <dt>Firma</dt><dd>${esc(c.signature_algorithm)}</dd>
        <dt>Vigencia</dt><dd>${day(c.not_before)} → ${day(c.not_after)} (${c.validity_days} días)</dd>
      </dl>
      ${r.is_ca ? '<p class="cert-hint">Es el certificado de una autoridad certificante, no el de un sitio o equipo.</p>' : ""}
      ${r.status === "expired" ? '<p class="cert-hint">Si ya se emitió un certificado nuevo, falta instalarlo en el equipo que presentó este.</p>' : ""}
      ${
        problem
          ? '<p class="cert-hint"><b>Si estás de visita en esa red:</b> no escribas contraseñas ni datos personales en una página que muestra un aviso de certificado, y avisale a la organización.</p>'
          : '<p class="cert-hint">Que esté en fecha no quiere decir que sea de confianza: eso no lo comprobamos.</p>'
      }
      <p class="fine">Se revisó solo el certificado: no comprobamos la cadena de confianza ni qué equipo lo tiene instalado. No es el Quantum Readiness Score. Resultado orientativo.</p>
    </div>
    <div class="card">
      <div class="section-head"><h3>Hallazgos</h3><p>Ordenados por prioridad.</p></div>
      <div class="findings">${r.findings.map((f, i) => finding({ ...f, snippets: [] }, i)).join("")}</div>
    </div>
    ${inventory(r.inventory, "Cada algoritmo del certificado")}`;
}

// ------------------------------------------------------------- secciones

// Sección -> dirección real. Cada sección es una página propia (mejor para Google y para compartir).
const PATHS = {
  analizar: "/",
  "por-que": "/por-que/",
  simple: "/explicado-simple/",
  casos: "/casos/",
  metodologia: "/metodologia/",
  legal: "/privacidad/",
};
const VIEWS = Object.keys(PATHS);
let PUBLIC_MODE = false;
const sshNotAnalyzed = (ssh) => (ssh?.status || "").startsWith("No se analiza en la versión pública");

function currentView() {
  const path = location.pathname.replace(/\/?$/, "/");
  return VIEWS.find((v) => PATHS[v] === path) || "analizar";
}

function route() {
  // Enlaces viejos con #/seccion (antes de tener páginas propias): llevar a la dirección real.
  const legacy = (location.hash.match(/^#\/([\w-]+)/) || [])[1];
  if (legacy && VIEWS.includes(legacy) && PATHS[legacy] !== location.pathname) {
    location.replace(PATHS[legacy] + location.search);
    return;
  }
  const view = currentView();
  $$("[data-view]").forEach((v) => (v.hidden = v.dataset.view !== view));
  $$("[data-nav]").forEach((a) => a.classList.toggle("active", a.dataset.nav === view));
}

function animateResults(el, r) {
  const value = $(".gauge .value", el);
  const arc = parseFloat(value.dataset.arc);
  const total = r.score.total;
  value.style.strokeDashoffset = arc * (1 - total / 100);
  $$(".bar-fill", el).forEach((b) => (b.style.width = `${b.dataset.w}%`));
  const num = $("[data-num]", el);
  if (reduceMotion) {
    num.textContent = total;
    return;
  }
  const t0 = performance.now();
  const dur = 1600;
  const tick = (t) => {
    const k = Math.min(1, (t - t0) / dur);
    num.textContent = Math.round(total * (1 - Math.pow(1 - k, 3)));
    if (k < 1) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}

function printReport(r) {
  const details = $$("#results details");
  const wasOpen = details.map((d) => d.open);
  details.forEach((d) => (d.open = true));
  const prevTitle = document.title;
  document.title = `Informe Quantum Shield - ${r.target.host} - ${r.scanned_at.slice(0, 10)}`;
  // El medidor y las barras quedan en su estado final para la impresión.
  window.addEventListener(
    "afterprint",
    () => {
      details.forEach((d, i) => (d.open = wasOpen[i]));
      document.title = prevTitle;
    },
    { once: true }
  );
  window.print();
}

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.remove("show"), 1800);
}

// ------------------------------------------------------------ metodología

const getJSON = (url) =>
  fetch(url).then((r) => {
    if (!r.ok) throw new Error(r.status);
    return r.json();
  });

async function loadMethodology() {
  // Primero el archivo del propio sitio (GitHub Pages): así la página funciona aunque la API esté caída.
  const local = await getJSON("/static/site.json").catch(() => null);
  const health = await getJSON(`${API}/api/health`).catch(() => null);
  const info = { ...(local || {}), ...(health || {}) };
  const rows = local?.methodology || (await getJSON(`${API}/api/methodology`).catch(() => []));

  if (info.version) $("#version").textContent = `v${info.version}`;
  PUBLIC_MODE = Boolean(info.public);
  if (PUBLIC_MODE) STEPS.find((s) => s[0] === "ssh")[1] = "Servicio SSH (no se analiza en la versión pública)";
  const contact = $("#legal-contact");
  if (contact && info.contact) {
    contact.textContent = "";
    const a = document.createElement("a");
    a.href = `mailto:${info.contact}`;
    a.textContent = info.contact;
    contact.append("Contacto: ", a);
  } else if (contact) {
    contact.textContent = "Contacto: a través de los canales de LCA ITECH.";
  }
  const methodRows = $("#method-rows");
  if (!methodRows || !rows.length) return;
  try {
    methodRows.innerHTML = rows
      .map(
        (m) => `
      <div class="m-row">
        <div><b>${esc(m.name)}</b><small>${esc(m.what)}</small></div>
        <div class="m-bar"><span style="width:${(m.max / 35) * 100}%"></span></div>
        <div class="m-pts">${m.max}</div>
      </div>`
      )
      .join("");
  } catch {
    /* sin metodología disponible: la sección queda vacía */
  }
}

// ------------------------------------------------- fondo: retícula viva

function lattice() {
  const canvas = $("#lattice");
  const ctx = canvas.getContext("2d");
  const gap = 46;
  const mouse = { x: -9999, y: -9999 };
  let w, h, cols, rows;

  function resize() {
    const dpr = Math.min(devicePixelRatio || 1, 2);
    w = innerWidth;
    h = innerHeight;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cols = Math.ceil(w / gap) + 3;
    rows = Math.ceil(h / (gap * 0.866)) + 3;
  }

  function frame(time) {
    const t = time * 0.00035;
    ctx.clearRect(0, 0, w, h);
    const P = new Float32Array(cols * rows * 3);
    for (let r = 0; r < rows; r++) {
      for (let q = 0; q < cols; q++) {
        const x0 = (q - 1) * gap + (r % 2 ? gap / 2 : 0);
        const y0 = (r - 1) * gap * 0.866;
        let x = x0 + Math.sin(t * 2 + y0 * 0.012 + q * 0.35) * 5;
        let y = y0 + Math.cos(t * 1.6 + x0 * 0.01 + r * 0.2) * 5;
        const dx = x - mouse.x;
        const dy = y - mouse.y;
        const dist = Math.hypot(dx, dy);
        let glow = 0;
        if (dist < 170) {
          const f = (1 - dist / 170) ** 2;
          x += (dx / (dist || 1)) * f * 14;
          y += (dy / (dist || 1)) * f * 14;
          glow = f;
        }
        // onda que recorre la retícula en diagonal
        const wave = Math.max(0, Math.sin((x0 + y0) * 0.006 - t * 5)) ** 12;
        const i = (r * cols + q) * 3;
        P[i] = x;
        P[i + 1] = y;
        P[i + 2] = Math.max(glow, wave * 0.6);
      }
    }
    ctx.lineWidth = 1;
    ctx.strokeStyle = "rgba(129,140,248,0.075)";
    ctx.beginPath();
    for (let r = 0; r < rows; r++) {
      for (let q = 0; q < cols; q++) {
        const i = (r * cols + q) * 3;
        const link = (j) => {
          ctx.moveTo(P[i], P[i + 1]);
          ctx.lineTo(P[j], P[j + 1]);
        };
        if (q + 1 < cols) link(i + 3);
        if (r + 1 < rows) {
          const off = r % 2 ? 0 : -1;
          if (q + off >= 0) link(((r + 1) * cols + q + off) * 3);
          if (q + off + 1 < cols) link(((r + 1) * cols + q + off + 1) * 3);
        }
      }
    }
    ctx.stroke();
    for (let k = 0; k < P.length; k += 3) {
      const g = P[k + 2];
      ctx.fillStyle = g > 0.02 ? `rgba(94,234,212,${0.25 + g * 0.75})` : "rgba(129,140,248,0.28)";
      ctx.beginPath();
      ctx.arc(P[k], P[k + 1], 1.1 + g * 1.8, 0, Math.PI * 2);
      ctx.fill();
    }
    if (!reduceMotion) requestAnimationFrame(frame);
  }

  addEventListener("resize", resize);
  addEventListener("pointermove", (e) => {
    mouse.x = e.clientX;
    mouse.y = e.clientY;
  });
  addEventListener("pointerleave", () => {
    mouse.x = mouse.y = -9999;
  });
  resize();
  requestAnimationFrame(frame);
}

// ---------------------------------------------------------------- inicio

$("#scan-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  requestScan($("#target").value);
});
// El otro dominio pasa por el mismo aviso: hay que confirmar la autorización para ese nombre.
$("#error-suggest")?.addEventListener("click", (e) => requestScan(e.currentTarget.dataset.target));
$("#scan-consent-accept")?.addEventListener("change", (e) => {
  $("#scan-consent-confirm").disabled = !e.target.checked;
});
$("#scan-consent-cancel")?.addEventListener("click", () => {
  pendingScan = null;
  $("#scan-consent").close();
});
$("#scan-consent-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  startScan(pendingScan);
});
$$("[data-focus-scan]").forEach((a) =>
  a.addEventListener("click", (e) => {
    if (currentView() !== "analizar") return; // desde otra sección, navega a la portada
    e.preventDefault();
    window.scrollTo({ top: 0, behavior: reduceMotion ? "auto" : "smooth" });
    setTimeout(() => $("#target").focus(), 250);
  })
);

$("#cert-check")?.addEventListener("click", checkCertificate);
$("#cert-file")?.addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  $("#cert-error").hidden = true;
  try {
    if (file.size > CERT_MAX_BYTES) throw new Error("Es demasiado grande para ser un certificado. No se envió.");
    $("#cert-text").value = certificateBlocks(textFromFile(file.name, new Uint8Array(await file.arrayBuffer())));
    checkCertificate();
  } catch (err) {
    $("#cert-text").value = "";
    $("#cert-result").hidden = true;
    certError(err.message);
  } finally {
    e.target.value = "";
  }
});
$("#error-cert")?.addEventListener("click", () => {
  $("#cert-tool").open = true;
  $("#cert-tool").scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "center" });
  $("#cert-text").focus({ preventScroll: true });
});

route();
lattice();
loadMethodology();

const initial = new URLSearchParams(location.search).get("d");
// Un enlace puede precargar un dominio, pero nunca iniciar un análisis sin acción del usuario.
if (initial && currentView() === "analizar" && $("#target")) $("#target").value = initial;
