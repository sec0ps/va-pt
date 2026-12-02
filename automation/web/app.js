/* =============================================================================
   Latchkey Engine web console - app.js
   Red Cell Security, LLC - MIT License
   Vanilla JS single-page app. Talks to webgui.py over fetch + Server-Sent
   Events. The session cookie carries the token, so fetch/EventSource are
   same-origin and need no extra header.
   ========================================================================== */
"use strict";

const S = {
  selectedIp: null,
  selectedModule: null,     // {fullname, type}
  moduleInfo: null,         // cached /api/module/info
  hosts: [],
  consoleSid: null,
  consoleType: "",
  consoleTimer: null,
  refreshTimer: null,
  lastRefresh: 0,
};

/* ---- fetch helpers ---- */
async function api(path, opts) {
  const r = await fetch(path, Object.assign({ headers: { "Content-Type": "application/json" } }, opts || {}));
  let body = null;
  try { body = await r.json(); } catch (e) { body = null; }
  if (!r.ok) {
    const msg = (body && (body.error || body.message)) || (r.status + " " + r.statusText);
    throw new Error(msg);
  }
  return body;
}
const post = (p, data) => api(p, { method: "POST", body: JSON.stringify(data || {}) });
const get = (p) => api(p);

function toast(msg, kind) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.className = "toast " + (kind || "");
  setTimeout(() => { t.className = "toast hidden"; }, kind === "err" ? 6000 : 3500);
}
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, c =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const clock = (ts) => { const d = new Date(ts * 1000); return d.toTimeString().slice(0, 8); };

/* ====================================================================== */
/* live stream                                                            */
/* ====================================================================== */
function startStream() {
  const es = new EventSource("/api/stream");
  es.addEventListener("tick", scheduleRefresh);
  es.addEventListener("activity", (e) => {
    try { appendFeed(JSON.parse(e.data)); } catch (x) {}
    scheduleRefresh();
  });
  es.addEventListener("ping", () => {});
  es.onerror = () => { /* browser auto-reconnects */ };
}

function scheduleRefresh() {
  const now = Date.now();
  if (now - S.lastRefresh > 700) { S.lastRefresh = now; refreshAll(); return; }
  if (S.refreshTimer) return;
  S.refreshTimer = setTimeout(() => { S.refreshTimer = null; S.lastRefresh = Date.now(); refreshAll(); }, 700);
}

async function refreshAll() {
  try {
    const st = await get("/api/status");
    renderStatus(st);
  } catch (e) {}
  try {
    const h = await get("/api/hosts");
    S.hosts = h.hosts;
    renderHosts(h.hosts, h.stats);
    if (S.selectedIp) renderDetail(S.hosts.find(x => x.ip === S.selectedIp));
  } catch (e) {}
  try { renderSessions((await get("/api/sessions")).sessions || []); } catch (e) {}
  try { renderJobs((await get("/api/jobs")).jobs || []); } catch (e) {}
}

/* ====================================================================== */
/* top bar                                                                */
/* ====================================================================== */
function renderStatus(st) {
  document.getElementById("ver").textContent = st.version || "";
  const dot = document.getElementById("engineDot");
  dot.className = "dot " + (st.connected ? "on" : (st.engine_error ? "err" : ""));
  document.getElementById("btnConnect").textContent = st.connected ? "Connected" : "Connect engine";
  document.getElementById("btnConnect").disabled = st.connected;
  document.getElementById("msfAddr").textContent = st.msf.host + ":" + st.msf.port;
  document.getElementById("sessCount").textContent = st.msf.live_sessions;
  const fw = st.firewall || {};
  document.getElementById("fwState").textContent =
    fw.backend === "none" ? "none" : (fw.disabled ? "disabled" : (fw.backend || "-"));
  document.getElementById("phase").textContent = (st.stats && st.stats.phase) || "-";
  // autopwn buttons
  document.getElementById("btnAutopwn").disabled = !st.connected || st.autopwn_running;
  document.getElementById("btnAutopwnStop").disabled = !st.autopwn_running;
  renderCounts(st.stats || {});
  if (st.engine_error && !st.connected) toastOnce(st.engine_error);
}
let _lastErr = "";
function toastOnce(msg) { if (msg !== _lastErr) { _lastErr = msg; toast(msg, "err"); } }

function renderCounts(s) {
  const segs = [
    ["live", s.live, "ok"], ["down", s.down, ""], ["scan", s.scanning, "info"],
    ["atk", s.attacking, "amber"], ["pwn", s.compromised, "ok"],
    ["sess", s.sessions, "info"], ["cred", s.credentials, "amber"],
    ["acc", s.access, "accent"], ["cve", s.cves, ""],
  ];
  document.getElementById("counts").innerHTML = segs.map(([l, v]) =>
    `<span class="seg"><label>${l}</label><b>${v == null ? 0 : v}</b></span>`).join("");
}

/* ====================================================================== */
/* hosts                                                                  */
/* ====================================================================== */
const OS_GLYPH = (os) => {
  os = (os || "").toLowerCase();
  if (os.includes("windows")) return "⊞";
  if (os.includes("linux")) return "🐧";
  if (os.includes("bsd") || os.includes("osx") || os.includes("mac")) return "";
  if (os.includes("solaris") || os.includes("aix")) return "☼";
  return "▣";
};
function renderHosts(hosts, stats) {
  document.getElementById("hostCount").textContent =
    hosts.length ? `${hosts.length} (${(stats && stats.compromised) || 0} pwn)` : "";
  const list = document.getElementById("hostList");
  list.innerHTML = hosts.map(h => {
    const badges = [`<span class="chip state-${h.state}">${h.state}</span>`,
      `<span class="chip port">${h.open_ports}p</span>`];
    if (h.session_count) badges.push(`<span class="chip sess">${h.session_count} sess</span>`);
    if (h.credential_count) badges.push(`<span class="chip cred">${h.credential_count} cred</span>`);
    if (h.access_count) badges.push(`<span class="chip acc">${h.access_count} acc</span>`);
    return `<div class="host ${h.ip === S.selectedIp ? "sel" : ""}" data-ip="${esc(h.ip)}">
      <span class="os">${OS_GLYPH(h.os_match)}</span>
      <div class="hmain">
        <div class="hip">${esc(h.ip)}</div>
        ${h.hostname ? `<div class="hname">${esc(h.hostname)}</div>` : ""}
        <div class="hbadges">${badges.join("")}</div>
      </div></div>`;
  }).join("") || `<p class="muted pad">No hosts yet.</p>`;
  list.querySelectorAll(".host").forEach(el => {
    el.onclick = () => selectHost(el.dataset.ip);
    el.oncontextmenu = (e) => { e.preventDefault(); hostMenu(el.dataset.ip, e.clientX, e.clientY); };
    longPress(el, (x, y) => hostMenu(el.dataset.ip, x, y));
  });
}

function selectHost(ip) {
  S.selectedIp = ip;
  document.getElementById("btnFindAttacks").disabled = false;
  document.querySelectorAll(".host").forEach(el =>
    el.classList.toggle("sel", el.dataset.ip === ip));
  renderDetail(S.hosts.find(h => h.ip === ip));
}

/* ====================================================================== */
/* host detail                                                            */
/* ====================================================================== */
function renderDetail(h) {
  document.getElementById("detailIp").textContent = h ? h.ip : "";
  const body = document.getElementById("detailBody");
  if (!h) { body.innerHTML = `<p class="muted pad">Select a host.</p>`; return; }

  let html = `<div class="detail-head">
    <span class="ip">${esc(h.ip)}</span>
    <span class="chip state-${h.state}" style="margin-left:8px">${h.state}</span>
    <div class="meta">${esc(h.hostname || "")}${h.os_match ? " · " + esc(h.os_match) : ""}
      ${h.last_op ? " · " + esc(h.last_op) : ""}</div></div>`;

  // services
  html += `<div class="sect"><h4>Services (${h.services.length})</h4><table>
    <tr><th>port</th><th>svc</th><th>product / version</th><th>cve</th><th></th></tr>`;
  for (const s of h.services) {
    html += `<tr class="svc" data-port="${s.port}" data-name="${esc(s.name || "")}">
      <td class="mono">${s.port}/${esc(s.protocol)}</td>
      <td>${esc(s.name || "-")}</td>
      <td>${esc((s.product || "") + " " + (s.version || "")).trim() || "-"}</td>
      <td>${s.cve_count ? `<span class="cvecount">${s.cve_count}${s.exploit_cves ? "/" + s.exploit_cves : ""}</span>` : "-"}</td>
      <td><button class="btn xs" onclick="event.stopPropagation();serviceMenuAt(this,'${esc(h.ip)}',${s.port},'${esc(s.name || "")}')">actions ▾</button></td>
    </tr>`;
  }
  html += `</table></div>`;

  // candidates (suggested attacks)
  html += `<div class="sect"><h4>Suggested attacks (${h.candidates.length})</h4>`;
  if (!h.candidates.length) {
    html += `<p class="muted">none yet — hit “find attacks”.</p>`;
  } else {
    for (const c of h.candidates) {
      const fs = c.fire_status ? `<span class="fs fs-${c.fire_status}" title="${esc(c.fire_detail)}">${c.fire_status}</span>` : "";
      html += `<div class="cand">
        <span class="cmod src-${c.source}" title="${esc(c.source)}${c.cve_id ? " · " + esc(c.cve_id) : ""}">${esc(c.module)}</span>
        <span class="crank">${esc(c.rank || c.source)}</span>${fs}
        <button class="btn xs" onclick="quickFire('${esc(h.ip)}','${esc(c.module)}',${c.port || 0},'${esc(c.rank)}')">fire</button>
      </div>`;
    }
  }
  html += `</div>`;

  // findings
  const findings = [];
  for (const s of h.sessions) findings.push(`<div class="finding"><span class="k k-session">session</span>
    <span class="linklike" onclick="openConsole('${esc(s.session_id)}')">#${esc(s.session_id)}</span>
    ${esc(s.module)} ${esc(s.payload)}</div>`);
  for (const a of h.access) findings.push(`<div class="finding"><span class="k k-access">access</span>
    ${esc(a.module)} — ${esc(a.proof)}</div>`);
  for (const c of h.credentials) findings.push(`<div class="finding"><span class="k k-cred">cred</span>
    ${esc(c.service || "")}:${c.port} ${esc(c.username)}:${esc(c.password || "(blank)")}</div>`);
  if (findings.length) html += `<div class="sect"><h4>Findings</h4>${findings.join("")}</div>`;

  body.innerHTML = html;

  // right-click / long-press a service row for its action menu
  body.querySelectorAll("tr.svc").forEach(tr => {
    const port = parseInt(tr.dataset.port, 10);
    const name = tr.dataset.name || "";
    tr.oncontextmenu = (e) => { e.preventDefault(); serviceMenu(h.ip, port, name, e.clientX, e.clientY); };
    longPress(tr, (x, y) => serviceMenu(h.ip, port, name, x, y));
  });
}

/* ====================================================================== */
/* scan / autopwn                                                         */
/* ====================================================================== */
async function doScan() {
  const scope = document.getElementById("scanScope").value.trim();
  if (!scope) return toast("enter a scope", "err");
  try {
    const r = await post("/api/scan", { scope, full_ports: document.getElementById("scanFull").checked });
    toast(`scanning ${r.targets} host(s)…`, "ok");
  } catch (e) { toast(e.message, "err"); }
}
async function doAutopwn() {
  const scope = document.getElementById("apScope").value.trim();
  if (!scope) return toast("enter a scope", "err");
  if (!confirm(`Launch autopwn against:\n${scope}\n\nThis fires exploits automatically. Authorized targets only.`)) return;
  try {
    const r = await post("/api/autopwn/start", {
      scope,
      min_rank: document.getElementById("apRank").value,
      stop_at_first_session: document.getElementById("apStopFirst").checked,
      full_ports: document.getElementById("apFull").checked,
    });
    toast(`autopwn launched on ${r.targets} host(s)`, "ok");
  } catch (e) { toast(e.message, "err"); }
}
async function stopAutopwn() {
  try { const r = await post("/api/autopwn/stop"); toast(r.message || "stop requested"); }
  catch (e) { toast(e.message, "err"); }
}

/* ====================================================================== */
/* modules                                                                */
/* ====================================================================== */
async function searchModules() {
  const q = document.getElementById("modSearch").value.trim();
  if (!q) return;
  const box = document.getElementById("modResults");
  box.innerHTML = `<p class="muted pad">searching…</p>`;
  try {
    const r = await get("/api/modules/search?q=" + encodeURIComponent(q));
    if (!r.results.length) { box.innerHTML = `<p class="muted pad">no modules.</p>`; return; }
    box.innerHTML = r.results.map(m => `<div class="modrow" data-m="${esc(m.fullname)}">
      <span class="mt mt-${m.type}">${m.type.slice(0, 4)}</span>
      <span class="mf">${esc(m.fullname)}</span>
      <span class="mn">${esc(m.name)}${m.rank ? " · " + esc(m.rank) : ""}${m.cve && m.cve.length ? " · " + esc(m.cve.join(" ")) : ""}</span>
    </div>`).join("");
    box.querySelectorAll(".modrow").forEach(el =>
      el.onclick = () => { box.querySelectorAll(".modrow").forEach(x => x.classList.remove("sel"));
        el.classList.add("sel"); loadModule(el.dataset.m); });
  } catch (e) { box.innerHTML = `<p class="muted pad">${esc(e.message)}</p>`; }
}

async function loadModule(fullname) {
  const d = document.getElementById("modDetail");
  d.innerHTML = `<p class="muted">loading ${esc(fullname)}…</p>`;
  try {
    const info = await get("/api/module/info?fullname=" + encodeURIComponent(fullname));
    S.selectedModule = { fullname: info.fullname, type: info.type };
    S.moduleInfo = info;
    let html = `<div class="mf mono">${esc(info.fullname)}</div>`;
    if (info.name) html += `<div><b>${esc(info.name)}</b> ${info.rank ? "· " + esc(info.rank) : ""}</div>`;
    if (info.references && info.references.length)
      html += `<div class="muted" style="font-size:11px">${esc(info.references.join("  "))}</div>`;
    if (info.description) html += `<div class="desc">${esc(info.description)}</div>`;
    html += `<button class="btn accent sm" onclick="openFireDialog()">Fire at ${S.selectedIp ? esc(S.selectedIp) : "host…"}</button>`;
    d.innerHTML = html;
  } catch (e) { d.innerHTML = `<p class="muted">${esc(e.message)}</p>`; }
}

/* ====================================================================== */
/* fire                                                                   */
/* ====================================================================== */
async function quickFire(ip, module, port, rank) {
  try {
    await post("/api/fire", { ip, module, port, rank });
    toast(`firing ${module.split("/").pop()} @ ${ip}:${port}…`, "ok");
  } catch (e) { toast(e.message, "err"); }
}

/* Build the fire form (target, port, payload, TARGET, and ALL auto-populated
   options) into `container` and record the module in S.fireCtx so submitFire
   knows what to fire. Shared by the module browser and the per-port Attack
   dialog. opts.fixedTarget omits the host/port fields (the Attack dialog pins
   them via hidden inputs it owns). */
function renderFireForm(container, modObj, info, ip, port, opts) {
  opts = opts || {};
  info = info || {};
  S.fireCtx = { module: modObj.fullname, type: modObj.type };
  let html = "";
  if (!opts.fixedTarget) {
    const host = S.hosts.find(h => h.ip === ip);
    const ports = host ? host.services.map(s => s.port) : [];
    html += `<div class="fld"><label>target host</label>
      <input id="f_ip" type="text" value="${esc(ip || "")}"></div>`;
    html += `<div class="fld"><label>port (RPORT)</label>`;
    if (ports.length) {
      html += `<select id="f_port">${ports.map(p => `<option value="${p}" ${p === port ? "selected" : ""}>${p}</option>`).join("")}
        <option value="0">(module default)</option></select>`;
    } else {
      html += `<input id="f_port" type="text" value="${port || 0}">`;
    }
    html += `</div>`;
  }
  if (modObj.type === "exploit") {
    const pls = info.payloads || [];
    html += `<div class="fld"><label>payload</label><select id="f_payload">
      <option value="">(auto — engine picks best reverse shell)</option>
      ${pls.map(p => `<option value="${esc(p)}">${esc(p)}</option>`).join("")}</select></div>`;
    if (info.targets && Object.keys(info.targets).length) {
      html += `<div class="fld"><label>TARGET</label><select id="f_target">
        <option value="">(auto)</option>
        ${Object.entries(info.targets).map(([i, n]) => `<option value="${i}">${i}: ${esc(n)}</option>`).join("")}
        </select></div>`;
    }
  }
  // every option the module exposes, pre-filled with its default. RHOST/RPORT/
  // LHOST/LPORT/SRVHOST are set automatically by the engine, so they're hidden.
  const auto = new Set(["RHOSTS", "RHOST", "RPORT", "LHOST", "LPORT", "SRVHOST"]);
  const all = (info.options || []).filter(o => !auto.has(o.name));
  const main = all.filter(o => !o.advanced);
  const adv = all.filter(o => o.advanced);
  const row = o => {
    const val = o.default == null ? "" : o.default;
    let field;
    if (o.enums && o.enums.length) {
      field = `<select data-opt="${esc(o.name)}">${o.enums.map(e =>
        `<option value="${esc(e)}" ${String(e) === String(val) ? "selected" : ""}>${esc(e)}</option>`).join("")}</select>`;
    } else {
      field = `<input data-opt="${esc(o.name)}" type="text" value="${esc(val)}"
        placeholder="${o.required ? "required — no default" : esc(o.desc || "")}">`;
    }
    const bits = [];
    if (o.desc) bits.push(esc(o.desc));
    if (o.type) bits.push(`<span class="otype">${esc(o.type)}</span>`);
    if (o.required) bits.push(`<span class="oreq">required</span>`);
    const hint = bits.length ? `<div class="opthint">${bits.join(" · ")}</div>` : "";
    return `<div class="opt"><label class="${o.required ? "req" : ""}">${esc(o.name)}${o.required ? " *" : ""}</label>${field}</div>${hint}`;
  };
  if (main.length) html += `<div class="fld"><label>options</label></div>` + main.map(row).join("");
  if (adv.length) html += `<details class="advopts"><summary>advanced options (${adv.length})</summary>${adv.map(row).join("")}</details>`;
  if (!all.length && modObj.type !== "exploit")
    html += `<p class="muted">no settable options.</p>`;
  container.innerHTML = html;
}

function openFireDialog() {
  if (!S.selectedModule) return;
  if (!S.selectedIp) return toast("select a host first", "err");
  const host = S.hosts.find(h => h.ip === S.selectedIp);
  const defPort = host && host.services[0] ? host.services[0].port : 0;
  document.getElementById("fireTitle").textContent = "Fire " + S.selectedModule.fullname;
  document.getElementById("fireBody").innerHTML = `<div id="fireForm"></div>`;
  renderFireForm(document.getElementById("fireForm"), S.selectedModule,
                 S.moduleInfo, S.selectedIp, defPort, {});
  showModal("fireModal");
}

async function submitFire() {
  if (!S.fireCtx || !S.fireCtx.module) return toast("select a module first", "err");
  const ip = (document.getElementById("f_ip").value || "").trim();
  const port = parseInt(document.getElementById("f_port").value || "0", 10) || 0;
  const payloadEl = document.getElementById("f_payload");
  const payload = payloadEl ? payloadEl.value : "";
  const options = {};
  document.querySelectorAll("#fireBody [data-opt]").forEach(el => {
    if (el.value !== "") options[el.dataset.opt] = el.value;
  });
  const tEl = document.getElementById("f_target");
  if (tEl && tEl.value !== "") options.TARGET = tEl.value;
  try {
    await post("/api/fire", { ip, module: S.fireCtx.module, port, payload, options });
    hideModal("fireModal");
    toast(`firing ${S.fireCtx.module.split("/").pop()} @ ${ip}:${port}…`, "ok");
  } catch (e) { toast(e.message, "err"); }
}

/* ====================================================================== */
/* context menus + per-host / per-port actions (Armitage-style)           */
/* ====================================================================== */
function hideCtx() { const e = document.getElementById("ctxmenu"); if (e) e.remove(); }
function showCtx(x, y, items) {
  hideCtx();
  S.ctxAt = Date.now();
  const m = document.createElement("div");
  m.className = "ctxmenu"; m.id = "ctxmenu";
  for (const it of items) {
    if (it.sep) { const s = document.createElement("div"); s.className = "ctxsep"; m.appendChild(s); continue; }
    const b = document.createElement("div");
    b.className = "ctxitem" + (it.danger ? " danger" : "");
    b.textContent = it.label;
    b.onclick = (e) => { e.stopPropagation(); hideCtx(); it.onClick && it.onClick(); };
    m.appendChild(b);
  }
  document.body.appendChild(m);
  const r = m.getBoundingClientRect();
  m.style.left = Math.max(4, Math.min(x, window.innerWidth - r.width - 8)) + "px";
  m.style.top = Math.max(4, Math.min(y, window.innerHeight - r.height - 8)) + "px";
}
document.addEventListener("click", () => { if (Date.now() - (S.ctxAt || 0) > 250) hideCtx(); });
document.addEventListener("scroll", hideCtx, true);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") hideCtx(); });

/* long-press (touch) -> same menu as right-click, for tablet use */
function longPress(el, fn) {
  let t = null;
  el.addEventListener("touchstart", (e) => {
    const p = e.touches[0];
    t = setTimeout(() => { t = null; fn(p.clientX, p.clientY); }, 500);
  }, { passive: true });
  ["touchend", "touchmove", "touchcancel"].forEach(ev =>
    el.addEventListener(ev, () => { if (t) { clearTimeout(t); t = null; } }, { passive: true }));
}

function serviceMenuAt(btn, ip, port, name) {
  const r = btn.getBoundingClientRect();
  serviceMenu(ip, port, name, r.left, r.bottom);
}
function hostMenu(ip, x, y) {
  selectHost(ip);
  showCtx(x, y, [
    { label: "Find attacks", onClick: () => findAttacks(ip) },
    { label: "Autopwn this host", onClick: () => autopwnHost(ip) },
    { label: "Re-scan (all ports)", onClick: () => rescanHost(ip) },
    { sep: true },
    { label: "Brute login services", onClick: () => bruteAll(ip) },
  ]);
}
function serviceMenu(ip, port, name, x, y) {
  selectHost(ip);
  showCtx(x, y, [
    { label: `Attack ${port}${name ? "/" + name : ""}…`, onClick: () => openAttackDialog(ip, port, name) },
    { label: "Brute force", onClick: () => bruteSvc(ip, port, name) },
    { label: "Run auxiliary…", onClick: () => openAuxDialog(ip, port, name, x, y) },
    { sep: true },
    { label: `Re-check attacks for :${port}`, onClick: () => findAttacksPort(ip, port) },
    { label: "Find attacks (whole host)", onClick: () => findAttacks(ip) },
  ]);
}

async function findAttacks(ip) {
  try { await post(`/api/host/${ip}/analyze`); toast(`finding attacks on ${ip}…`, "ok"); }
  catch (e) { toast(e.message, "err"); }
}
async function findAttacksPort(ip, port) {
  try { await post(`/api/host/${ip}/analyze`, { port }); toast(`re-checking attacks on ${ip}:${port}…`, "ok"); }
  catch (e) { toast(e.message, "err"); }
}
async function autopwnHost(ip) {
  if (!confirm(`Autopwn ${ip}? Fires exploits automatically. Authorized targets only.`)) return;
  try {
    await post("/api/autopwn/start", {
      scope: ip, min_rank: document.getElementById("apRank").value,
      stop_at_first_session: document.getElementById("apStopFirst").checked, full_ports: true,
    });
    toast(`autopwn launched on ${ip}`, "ok");
  } catch (e) { toast(e.message, "err"); }
}
async function rescanHost(ip) {
  try { await post("/api/scan", { scope: ip, full_ports: true }); toast(`re-scanning ${ip}…`, "ok"); }
  catch (e) { toast(e.message, "err"); }
}
function bruteAll(ip) {
  const host = S.hosts.find(h => h.ip === ip);
  if (!host) return;
  const loginable = /^(ssh|ftp|telnet|mysql|postgres|postgresql|ms-sql-s|mssql|microsoft-ds|netbios-ssn|smb|vnc|redis)$/i;
  const svcs = host.services.filter(s => loginable.test(s.name || ""));
  if (!svcs.length) return toast("no brute-forceable login services on this host", "err");
  svcs.forEach(s => bruteSvc(ip, s.port, s.name));
  toast(`brute ${svcs.length} service(s) on ${ip}…`, "ok");
}

/* Attack dialog: every candidate exploit for the port, each showing its
   auto-populated options when selected. */
async function openAttackDialog(ip, port, name) {
  const host = S.hosts.find(h => h.ip === ip);
  S.fireCtx = { module: null, type: null };
  document.getElementById("fireTitle").textContent = `Attack ${port}${name ? "/" + name : ""} on ${ip}`;
  const cands = (host ? host.candidates : [])
    .filter(c => (c.port === port || c.port === 0) &&
                 (c.module.startsWith("exploit/") || c.source === "msf"));
  let html = `<div class="atk-cands">`;
  if (!cands.length) {
    html += `<p class="muted pad">No mapped exploit candidates for this port.
      <button class="btn xs" onclick="findAttacksPort('${esc(ip)}',${port})">find attacks for :${port}</button>
      or use the Module browser.</p>`;
  } else {
    html += cands.map(c => `<div class="atk-cand" data-mod="${esc(c.module)}">
      <span class="mf mono">${esc(c.module)}</span>
      <span class="crank">${esc(c.rank || c.source)}</span>
      ${c.fire_status ? `<span class="fs fs-${c.fire_status}" title="${esc(c.fire_detail)}">${c.fire_status}</span>` : ""}
    </div>`).join("");
  }
  html += `</div>
    <input type="hidden" id="f_ip" value="${esc(ip)}">
    <input type="hidden" id="f_port" value="${port}">
    <div id="fireForm" class="muted pad">Select a module above to see and edit its options.</div>`;
  document.getElementById("fireBody").innerHTML = html;
  document.querySelectorAll(".atk-cand").forEach(el => el.onclick = async () => {
    document.querySelectorAll(".atk-cand").forEach(x => x.classList.remove("sel"));
    el.classList.add("sel");
    await selectAttackModule(el.dataset.mod, ip, port);
  });
  if (cands.length === 1) {
    document.querySelector(".atk-cand").classList.add("sel");
    await selectAttackModule(cands[0].module, ip, port);
  }
  showModal("fireModal");
}
async function selectAttackModule(module, ip, port) {
  const form = document.getElementById("fireForm");
  form.className = ""; form.innerHTML = `<p class="muted">loading options…</p>`;
  try {
    const info = await get("/api/module/info?fullname=" + encodeURIComponent(module));
    renderFireForm(form, { fullname: module, type: info.type || "exploit" }, info, ip, port, { fixedTarget: true });
  } catch (e) { form.innerHTML = `<p class="muted">${esc(e.message)}</p>`; }
}

/* Auxiliary picker: list aux/unauth candidates for the port in a submenu. */
function openAuxDialog(ip, port, name, x, y) {
  const host = S.hosts.find(h => h.ip === ip);
  const cands = (host ? host.candidates : [])
    .filter(c => (c.port === port || c.port === 0) &&
                 (c.module.startsWith("auxiliary/") || c.source === "unauth" || c.source === "auxiliary"));
  if (!cands.length) return toast("no auxiliary candidates for this port — run find attacks", "err");
  showCtx(x || 120, y || 120, cands.map(c => ({
    label: c.module.replace(/^auxiliary\//, ""),
    onClick: () => runAux(ip, c.module, port),
  })));
}
async function runAux(ip, module, port) {
  try { await post("/api/fire", { ip, module, port }); toast(`running ${module.split("/").pop()} @ ${ip}:${port}…`, "ok"); }
  catch (e) { toast(e.message, "err"); }
}

async function bruteSvc(ip, port, service) {
  try {
    await post("/api/brute", { ip, port, service });
    toast(`brute ${service || port} @ ${ip}…`, "ok");
  } catch (e) { toast(e.message, "err"); }
}

/* ====================================================================== */
/* sessions + console                                                     */
/* ====================================================================== */
function renderSessions(sessions) {
  document.getElementById("sessTabN").textContent = sessions.length;
  const b = document.getElementById("sessionsBody");
  if (!sessions.length) { b.innerHTML = `<p class="muted">no open sessions.</p>`; return; }
  b.innerHTML = `<table><tr><th>id</th><th>type</th><th>host</th><th>module</th><th>payload</th><th></th></tr>` +
    sessions.map(s => `<tr><td class="mono">${esc(s.session_id)}</td><td>${esc(s.type)}</td>
      <td class="mono">${esc(s.ip)}</td><td class="mono" style="font-size:11px">${esc(s.module)}</td>
      <td class="mono" style="font-size:11px">${esc(s.payload)}</td>
      <td><button class="btn xs" onclick="openConsole('${esc(s.session_id)}')">console</button>
          <button class="btn xs danger" onclick="killSession('${esc(s.session_id)}')">kill</button></td></tr>`).join("") +
    `</table>`;
}

async function openConsole(sid) {
  S.consoleSid = sid;
  document.getElementById("consoleTitle").textContent = "session #" + sid;
  document.getElementById("consoleOut").textContent = "";
  showModal("consoleModal");
  document.getElementById("consoleCmd").focus();
  await readConsole();
  // poll for shell output (meterpreter is request/response, no async output)
  if (S.consoleTimer) clearInterval(S.consoleTimer);
  S.consoleTimer = setInterval(() => {
    if (S.consoleType && S.consoleType !== "meterpreter") readConsole();
  }, 1500);
}
function closeConsole() {
  if (S.consoleTimer) { clearInterval(S.consoleTimer); S.consoleTimer = null; }
  S.consoleSid = null;
  hideModal("consoleModal");
}
async function readConsole() {
  if (!S.consoleSid) return;
  try {
    const r = await post(`/api/session/${S.consoleSid}/read`);
    S.consoleType = r.type || S.consoleType;
    if (r.data) appendConsole(r.data);
  } catch (e) { /* type may be non-interactive */ appendConsole("\n[" + e.message + "]\n"); closeConsole(); }
}
async function sendConsole() {
  const inp = document.getElementById("consoleCmd");
  const cmd = inp.value;
  if (!S.consoleSid || cmd === "") return;
  inp.value = "";
  appendConsole("> " + cmd + "\n");
  try {
    const r = await post(`/api/session/${S.consoleSid}/write`, { cmd });
    S.consoleType = r.type || S.consoleType;
    if (r.data) appendConsole(r.data);
  } catch (e) { appendConsole("[" + e.message + "]\n"); }
}
function appendConsole(txt) {
  const out = document.getElementById("consoleOut");
  out.textContent += txt;
  out.scrollTop = out.scrollHeight;
}
async function killSession(sid) {
  if (!confirm("Kill session #" + sid + "?")) return;
  try { await post(`/api/session/${sid}/stop`); toast("session " + sid + " killed"); if (S.consoleSid === sid) closeConsole(); }
  catch (e) { toast(e.message, "err"); }
}

/* ====================================================================== */
/* jobs + feed                                                            */
/* ====================================================================== */
function renderJobs(jobs) {
  const b = document.getElementById("jobsBody");
  if (!jobs.length) { b.innerHTML = `<p class="muted">no jobs yet.</p>`; return; }
  b.innerHTML = `<table><tr><th>#</th><th>kind</th><th>label</th><th>state</th><th>detail</th></tr>` +
    jobs.map(j => `<tr><td>${j.id}</td><td>${esc(j.kind)}</td><td>${esc(j.label)}</td>
      <td><span class="fs fs-${j.state === "done" ? "session" : (j.state === "error" ? "error" : "deferred")}">${esc(j.state)}</span></td>
      <td>${esc(j.detail)}</td></tr>`).join("") + `</table>`;
}

const FEED_MAX = 300;
function appendFeed(ev) {
  const feed = document.getElementById("feed");
  const line = document.createElement("div");
  line.innerHTML = `<span class="t">${clock(ev.ts)}</span><span class="${esc(ev.source)}">${esc(ev.text)}</span>`;
  feed.appendChild(line);
  while (feed.childNodes.length > FEED_MAX) feed.removeChild(feed.firstChild);
  feed.scrollTop = feed.scrollHeight;
}
async function loadFeed() {
  try {
    const r = await get("/api/activity");
    const feed = document.getElementById("feed");
    feed.innerHTML = "";
    (r.activity || []).forEach(appendFeed);
  } catch (e) {}
}

/* ====================================================================== */
/* modal + tabs + wiring                                                  */
/* ====================================================================== */
function showModal(id) { document.getElementById(id).classList.remove("hidden"); }
function hideModal(id) { document.getElementById(id).classList.add("hidden"); }

function wire() {
  document.getElementById("btnConnect").onclick = async () => {
    try { const r = await post("/api/engine/connect"); toast(r.message, r.ok ? "ok" : "err"); refreshAll(); }
    catch (e) { toast(e.message, "err"); }
  };
  document.getElementById("btnFw").onclick = async () => {
    const st = await get("/api/status");
    const action = st.firewall && st.firewall.disabled ? "restore" : "disable";
    if (action === "disable" && !confirm("Disable the host firewall? Needed for reverse-payload callbacks; restored on demand.")) return;
    try { await post("/api/firewall/" + action); toast("firewall " + action + "d", "ok"); refreshAll(); }
    catch (e) { toast(e.message, "err"); }
  };
  document.getElementById("btnScan").onclick = doScan;
  document.getElementById("scanScope").onkeydown = (e) => { if (e.key === "Enter") doScan(); };
  document.getElementById("btnAutopwn").onclick = doAutopwn;
  document.getElementById("btnAutopwnStop").onclick = stopAutopwn;
  document.getElementById("btnModSearch").onclick = searchModules;
  document.getElementById("modSearch").onkeydown = (e) => { if (e.key === "Enter") searchModules(); };
  document.getElementById("btnFindAttacks").onclick = async () => {
    if (!S.selectedIp) return;
    try { await post(`/api/host/${S.selectedIp}/analyze`); toast("finding attacks…", "ok"); }
    catch (e) { toast(e.message, "err"); }
  };
  document.getElementById("fireClose").onclick = () => hideModal("fireModal");
  document.getElementById("fireCancel").onclick = () => hideModal("fireModal");
  document.getElementById("fireGo").onclick = submitFire;
  document.getElementById("consoleClose").onclick = closeConsole;
  document.getElementById("consoleStop").onclick = () => { if (S.consoleSid) killSession(S.consoleSid); };
  document.getElementById("consoleCmd").onkeydown = (e) => { if (e.key === "Enter") sendConsole(); };
  document.querySelectorAll(".tab").forEach(t => t.onclick = () => {
    document.querySelectorAll(".tab").forEach(x => x.classList.remove("active"));
    document.querySelectorAll(".tabpane").forEach(x => x.classList.remove("active"));
    t.classList.add("active");
    document.getElementById("tab-" + t.dataset.tab).classList.add("active");
  });
}

// expose inline-handler functions
Object.assign(window, { quickFire, bruteSvc, openConsole, killSession, openFireDialog,
  serviceMenuAt, findAttacks, findAttacksPort, openAttackDialog });

wire();
loadFeed();
refreshAll();
startStream();
