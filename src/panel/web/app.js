
"use strict";
// TITAN TUNNEL web panel. No framework: pages are built as elements and merged into
// the document, so that only what changed is touched and focus and motion survive.

// ---------------------------------------------------------------- elements
const EVENTS = ["onclick", "onchange", "oninput", "onsubmit", "onkeydown"];
function h(tag, props, ...kids) {
  const svg = ["svg", "path", "line", "circle", "text", "g", "rect", "defs", "clipPath"].includes(tag);
  const e = svg ? document.createElementNS("http://www.w3.org/2000/svg", tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (EVENTS.includes(k)) e[k] = v;
    else if (k === "style") for (const [a, b] of Object.entries(v)) e.style.setProperty(a, b);
    else if (k === "value") { e.value = v; e.setAttribute("value", v); }
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(9)) if (c != null && c !== false) e.append(c.nodeType ? c : String(c));
  if (tag === "select" && props?.value != null) e.value = props.value;
  return e;
}
function morph(old, now) {
  if (old.nodeType !== now.nodeType || old.nodeName !== now.nodeName || old.dataset?.key !== now.dataset?.key) { old.replaceWith(now); return; }
  if (now.nodeType === 1 && now.dataset.keep === "2") return;
  if (old.nodeType === 3) { if (old.data !== now.data) old.data = now.data; return; }
  for (const a of [...old.attributes]) if (!now.hasAttribute(a.name) && !(a.name === "open" && old.nodeName === "DETAILS")) old.removeAttribute(a.name);
  for (const a of now.attributes) if (a.name === "style") { if (old.style.cssText !== now.style.cssText) old.style.cssText = now.style.cssText; } else if (old.getAttribute(a.name) !== a.value) old.setAttribute(a.name, a.value);
  for (const k of EVENTS) old[k] = now[k];
  if (old.type === "checkbox" || old.type === "radio") old.checked = now.checked;
  else if ("value" in old && old !== document.activeElement && old.value !== now.value && old.nodeName !== "BUTTON" && old.nodeName !== "LI") old.value = now.value;
  if (now.dataset.keep) return;
  children(old, [...now.childNodes]);
  if (old.nodeName === "SELECT" && old !== document.activeElement) old.value = now.value;
}
function children(old, now) {
  const keyed = new Map([...old.children].filter(c => c.dataset.key).map(c => [c.dataset.key, c]));
  now.forEach((n, i) => {
    const same = n.dataset?.key && keyed.get(n.dataset.key), here = old.childNodes[i];
    if (same && same !== here) old.insertBefore(same, here || null);
    const at = old.childNodes[i];
    if (at) morph(at, n); else old.append(n);
  });
  while (old.childNodes.length > now.length) old.lastChild.remove();
}
// ---------------------------------------------------------------- words and numbers
const n = v => Number(v) || 0;
const fix = (v, d) => v == null ? "–" : Number(v).toFixed(d);
function mbps(bytes) {
  const b = n(bytes) * 8;
  if (b >= 1e9) return [(b / 1e9).toFixed(b >= 1e10 ? 1 : 2), "Gb/s"];
  if (b >= 1e6) return [(b / 1e6).toFixed(b >= 1e8 ? 0 : 1), "Mb/s"];
  return [(b / 1e3).toFixed(b && b < 1e4 ? 1 : 0), "Kb/s"];
}
const rate = v => mbps(v).join(" ");
function size(v) {
  let i = 0, x = n(v);
  while (x >= 1000 && i < 5) { x /= 1000; i++; }
  return `${i && x < 100 ? x.toFixed(1) : Math.round(x)} ${["B", "kB", "MB", "GB", "TB", "PB"][i]}`;
}
const clock = t => new Date(t * 1000).toLocaleTimeString("en-GB");
const stamp = t => new Date(t * 1000).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
function span(s) {
  s = Math.max(0, Math.round(s));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min`;
  return `${Math.floor(s / 86400)} d ${Math.floor(s % 86400 / 3600)} h`;
}
const ago = t => t ? (S.at - t < 15 ? "just now" : `${span(S.at - t)} ago`) : "never";
const plural = (k, w) => `${k} ${w}${k === 1 ? "" : "s"}`;
const TIMES = ["5", "10", "30", "60"], timeName = v => v < 60 ? `${v} s` : `${v / 60} min`;
const MODE = { normal: ["Normal", "One link per user connection. Lightest on processor and memory."], strong: ["Strong", "Large transfers run over up to 4 links at once. More bandwidth on lossy or throttled paths."], max: ["Very strong", "Up to 8 links per transfer, four times as many kept ready. The most bandwidth, and the most processor, memory and overhead."] };
const STATE = { connected: ["good", "Connected"], waiting: ["warn", "Waiting for peer"], starting: ["", "Preparing"], disconnected: ["warn", "Reconnecting"], error: ["bad", "Failed"], stopped: ["", "Stopped"], unknown: ["", "Unknown"], preparing: ["warn", "Preparing"], verifying: ["warn", "Verifying"], degraded: ["warn", "Degraded"], reconnecting: ["warn", "Reconnecting"], failed: ["bad", "Failed"] };
const LIGHT = { good: "g", warn: "a", bad: "r", ice: "i" };
const lamp = kind => h("i", { class: `dot ${LIGHT[kind] || ""}` });
const dot = (kind, text) => h("span", { class: "state" }, lamp(kind), text);
const chipOf = ([kind, text]) => h("span", { class: `st ${{ good: "", warn: "a", bad: "r" }[kind] ?? "n"}` }, text);
const stateOf = t => (t.state === "unknown" ? STATE.unknown : STATE[t.phase] || STATE[t.state]) || ["", t.state];
const day = t => new Date(t * 1000).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
const cap1 = s => s ? s[0].toUpperCase() + s.slice(1) : "";
const familyOf = t => methodOf(t.transport)?.family === "vip" ? "vip" : t.direct ? "direct" : "reverse", kindOf = t => ({ vip: "VIP", direct: "Direct", reverse: "Reverse" })[familyOf(t)];
const ACCEL = { ACTIVE: "good", SUPPORTED: "good", "AVAILABLE BUT DISABLED": "warn", FALLBACK: "warn", UNSUPPORTED: "", ERROR: "bad" };
const accelWord = s => s ? s[0] + s.slice(1).toLowerCase() : "Unknown";
const accelDot = s => dot(ACCEL[s] ?? "", accelWord(s));
function control(c) {
  const e = Object.entries(c || {}).sort((a, b) => b[1] - a[1]);
  return e.length ? e.map(([k, v]) => `${k === "hekaton" ? "HEKATON accelerator" : k.toUpperCase()} (${plural(v, "link")})`).join(", ") : "–";
}
// ---------------------------------------------------------------- server
let S = null, me = null, stream = null, came = 0;
class Failed extends Error { constructor(r, d) { super(d.error || "The panel did not answer."); this.code = r; this.confirm = d.confirm; this.plan = d.plan; } }
async function api(path, body, idle, secs) {
  let r, d = {};
  const head = { ...(body !== undefined && { "content-type": "application/json", "x-titan-csrf": me?.csrf || "" }), ...(idle && { "x-titan-idle": "1" }) };
  // A question to a server must never spin for ever: callers that ask one say how long.
  const stop = secs && typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = stop && setTimeout(() => stop.abort(), secs * 1000);
  try {
    r = await fetch("api/" + path, { method: body !== undefined ? "POST" : "GET", headers: head, body: body !== undefined ? JSON.stringify(body) : undefined, cache: "no-store", signal: stop?.signal });
  } catch (e) {
    throw new Failed(0, { error: e?.name === "AbortError" ? "The servers did not answer in time. Check that both are online, then try again." : "The panel cannot be reached. Tunnels keep running without it." });
  } finally { if (timer) clearTimeout(timer); }
  try { d = await r.json(); } catch { }
  if (r.status === 401 && path !== "login") { signedOut(); }
  if (!r.ok) throw new Failed(r.status, d);
  return d;
}
let lost = false;
function listen() {
  stream?.close?.();
  const take = v => {
    if (v.loading) return;
    const was = S?.job, first = !S; if (S) arrivals(S, v); S = v; came = performance.now(); lost = false; remember(); countPackets(); draw();
    if (first) load();
    if (was && v.job?.id !== was.id) { get("tests", "tests"); if (was.kind === "compare" && !v.job) { C.run = was.run; if (page !== "tests") toast("The comparison has ended. See Connection Tests.", "good"); } }
  };
  stream = new EventSource("api/live");
  stream.onmessage = m => take(JSON.parse(m.data));
  stream.onerror = () => {
    lost = true; draw();
    if (stream.readyState === 2) setTimeout(() => { if (me) api("me", undefined, true).then(listen, () => me && setTimeout(listen, 3000)); }, 1500);
  };
}
document.addEventListener("visibilitychange", () => {
  if (!me) return;
  if (document.hidden) { stream?.close(); stream = null; } else { draw(); if (!stream) listen(); }
});
// ---------------------------------------------------------------- messages and dialogs
function toast(text, kind = "") {
  const box = document.getElementById("toasts"), t = h("div", { class: `to ${kind}` }, icon(kind === "bad" ? "warn" : "check", 16, kind === "bad" ? "rose" : "mint"), h("span", {}, text));
  box.append(t);
  // Above an open dialog, too.
  try { box.hidePopover(); } catch { } try { box.showPopover(); } catch { }
  play(t, [{ transform: "translate3d(0,-34px,0) scale(.86)" }, { transform: "none" }], 800, { easing: SPB }); play(t, [{ opacity: 0 }, { opacity: 1 }], 260);
  const leave = () => { const next = [...box.children].slice([...box.children].indexOf(t) + 1), gap = t.offsetHeight + 8; t.remove(); for (const x of next) play(x, [{ transform: `translate3d(0,${gap}px,0)` }, { transform: "none" }], 600); };
  setTimeout(() => { const a = play(t, [{ opacity: 1, transform: "none" }, { opacity: 0, transform: "translate3d(0,-16px,0) scale(.95)" }], 280, { easing: "ease-in", fill: "forwards" }); a ? a.onfinish = leave : leave(); }, kind === "bad" ? 7000 : 3600);
}
function dialog(kind, build) {
  const d = h("dialog", { class: `dlg ${kind}` }), had = document.activeElement;
  const back = () => { if (had?.isConnected && !document.querySelector("dialog[open]")) had.focus({ preventScroll: true }); };
  const shut = () => { if (d.classList.contains("closing")) return; d.classList.add("closing"); lockPage(); setTimeout(() => { d.close(); d.remove(); back(); }, calm.matches ? 0 : 250); };
  d.addEventListener("cancel", e => { e.preventDefault(); if (!d.dataset.busy) shut(); });
  let down; d.addEventListener("pointerdown", e => down = e.target === d);
  d.addEventListener("click", e => { if (e.target === d && down && !d.dataset.busy && !d.dataset.stay) shut(); });
  d.fill = (...k) => { const tall = d.open ? d.offsetHeight : 0; d.replaceChildren(...k.flat(9).filter(Boolean));
    // Everything above the buttons scrolls together.
    const host = d.querySelector(":scope > form") || d, all = [...host.children].filter(x => !x.matches(".df")); if (all.length && !all[0].matches(".done")) host.prepend(h("div", { class: "db" }, all));
    if (!kind.includes("sm")) d.append(handle(d, shut));
    d.append(h("button", { type: "button", class: "x ib", "aria-label": "Close", onclick: () => { if (!d.dataset.busy) shut(); } }, icon("x", 17))); if (d.open) (d.querySelector("[autofocus]") || d.querySelector(".d-body input:checked:not([type=checkbox])") || (!small.matches && d.querySelector(".d-body input, .d-body select")) || d.querySelector(".df .btn"))?.focus();
    // The window grows or shrinks to what it shows now.
    const now = d.offsetHeight; if (tall && Math.abs(now - tall) > 2) play(d, [{ height: `${tall}px` }, { height: `${now}px` }], 640); slide(); };
  document.body.append(d); build(d, shut); d.showModal(); lockPage(); slide(); (d.querySelector("[autofocus]") || d.querySelector(".d-body input:checked") || d.querySelector(".d-body input, .d-body select"))?.focus();
  return d;
}
/// On a phone the window follows the finger and goes when it is thrown down.
function handle(d, shut) {
  const g = h("div", { class: "grab", "aria-hidden": "true" }); let y0 = null, y = 0, v = 0, t0 = 0;
  g.addEventListener("pointerdown", e => { y0 = e.clientY - y; v = 0; t0 = e.timeStamp; g.setPointerCapture(e.pointerId); d.back?.cancel(); });
  g.addEventListener("pointermove", e => { if (y0 == null) return; const to = e.clientY - y0, held = d.dataset.busy, next = to < 0 || held ? Math.sign(to) * 9 * Math.log1p(Math.abs(to) / 9) : to, dt = Math.max(1, e.timeStamp - t0); v = v * .6 + (next - y) / dt * .4; t0 = e.timeStamp; y = next; d.style.transform = `translateY(${y}px)`; });
  const up = e => { if (y0 == null) return; y0 = null; if (e.timeStamp - t0 > 90) v = 0;
    if (!d.dataset.busy && (v > .55 || y > d.offsetHeight * .38 && v > -.2)) return shut();
    const from = y; y = 0; d.style.transform = ""; d.back = play(d, [{ transform: `translateY(${from}px)` }, { transform: "none" }], 640); };
  g.addEventListener("pointerup", up); g.addEventListener("pointercancel", up); return g;
}
const tick = text => h("div", { class: "done", role: "status" }, h("svg", { viewBox: "0 0 54 54", fill: "none", "stroke-width": 2.5, "stroke-linecap": "round", "stroke-linejoin": "round" }, h("circle", { cx: 27, cy: 27, r: 24 }), h("path", { d: "M17 28l7 7 13-15" })), h("h2", {}, text));
function finish(d, shut, text) { delete d.dataset.busy; d.fill(tick(text)); setTimeout(shut, 1000); }
/// Runs `work`; asks again if the server wants a confirmation.
async function run(d, button, work) {
  if (d.dataset.busy) return;
  const err = d.querySelector(".error"); if (err) err.remove();
  d.dataset.busy = 1; button.classList.add("busy");
  try { return [await work(false)]; }
  catch (e) {
    if (e.confirm && await sure({ title: "Please confirm", text: e.message, yes: "Continue", danger: true })) {
      try { return [await work(true)]; } catch (x) { e = x; }
    } else if (e.confirm) return;
    d.querySelector(".d-body").append(h("p", { class: "error", role: "alert" }, e.message));
    d.querySelector(".error").scrollIntoView({ block: "nearest" });
  } finally { delete d.dataset.busy; button.classList.remove("busy"); }
}
const foot = (...k) => h("div", { class: "df" }, k);
const headOf = (t, p) => h("div", { class: "d-head" }, h("h2", { class: "dt" }, t), p && h("p", { class: "lead" }, p));
const btn = (text, onclick, kind = "", more = {}) => h("button", { type: "button", class: `btn ${kind}`, onclick, ...more }, text);
function sure({ title, text, yes = "Confirm", danger }) {
  return new Promise(res => {
    let answer = false;
    const d = dialog("sm cf", (d, shut) => d.fill(headOf(title), h("div", { class: "d-body t2" }, text), foot(btn("Cancel", shut, "", { autofocus: true }), btn(yes, () => { answer = true; shut(); }, danger ? "solid-d" : "p"))));
    d.addEventListener("close", () => res(answer));
  });
}
/// Question, work, check mark.
function confirmDo({ title, text, yes, danger, done, work }) {
  const d = dialog("sm cf", (d, shut) => {
    const go = btn(yes, async () => { const r = await run(d, go, work); if (r) { note(r[0]); finish(d, shut, done); } }, danger ? "solid-d" : "p");
    d.fill(headOf(title), h("div", { class: "d-body t2" }, text), foot(btn("Cancel", shut, "", { autofocus: true }), go));
  });
  return d;
}
const note = r => r?.note && toast(r.note);
/// For buttons on a page.
async function act(button, work, good) {
  if (button.classList.contains("busy")) return;
  button.classList.add("busy");
  try { const r = await work(); note(r); if (good) toast(good, "good"); } catch (e) { toast(e.message, "bad"); }
  finally { button.classList.remove("busy"); }
}
function copy(text, b) {
  const done = () => { b.textContent = "Copied"; setTimeout(() => b.textContent = "Copy", 1600); };
  if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, () => toast("Select the text and copy it by hand.", "bad"));
}
const command = text => h("div", {}, h("div", { class: "cmd" }, text), h("div", { class: "flex", style: { "margin-top": "8px" } }, btn("Copy", e => copy(text, e.currentTarget), "s")));
const field = (label, input, hint) => h("label", { class: "field" }, h("span", {}, label), input, hint && h("small", {}, hint));
const input = (name, value = "", more = {}) => h("input", { class: "inp", name, value, autocomplete: "off", ...more });
const choose = (name, value, options, more = {}) => h("span", { class: `selw ${more.auto ? "auto" : ""}` }, h("select", { class: "inp", name, value, ...more, auto: null }, options.map(([v, t]) => h("option", { value: v }, t))), icon("ud", 15));
const val = (d, name) => { const e = d.querySelector(`[name="${name}"]:checked`) || d.querySelector(`[name="${name}"]:not([type=radio])`); return e ? e.type === "checkbox" ? e.checked : e.value.trim() : ""; };
// ---------------------------------------------------------------- charts
/// Lines over time with one scale, a crosshair and a readout.
function chart({ points, series, format, from, to, height = 170, label, top }) {
  const W = widths.get(label) || 640, L = 76, R = 6, B = 22, T = 8, box = h("div", { class: "chart", "data-chart": label });
  const vals = points.flatMap(p => series.map(s => p[s.key])).filter(v => v != null);
  let max = Math.max(top || 0, ...vals, 0) * 1.08 || 1;
  if (series[0].bits) { const s = nice(max * 8 / 3) / 8; max = s * 3; } else if (top === 100) max = 100; else max = nice(max / 3) * 3;
  const x = t => L + (W - L - R) * (t - from) / (to - from), y = v => T + (height - T - B) * (1 - v / max);
  const svg = h("svg", { viewBox: `0 0 ${W} ${height}`, height, role: "img", "aria-label": `${label}. Values are in the table view.` });
  for (let i = 0; i < 5; i++) {
    const rows = top === 100 ? 4 : 3, v = max * i / rows; if (i > rows) break; if (i && i !== rows) continue;
    svg.append(h("line", { class: "rule", x1: L, x2: W - R, y1: y(v), y2: y(v) }), h("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, format(v, true)));
  }
  const ticks = W < 480 ? 2 : 4;
  for (let i = 0; i <= ticks; i++) {
    const t = from + (to - from) * i / ticks, d = new Date(t * 1000);
    svg.append(h("text", { x: x(t), y: height - 4, "text-anchor": i === 0 ? "start" : i === ticks ? "end" : "middle" }, d.toLocaleTimeString("en-GB", to - from < 600 ? {} : { hour: "2-digit", minute: "2-digit" })));
  }
  const gap = points.gap || Infinity, id = "clip-" + label.replace(/\W/g, "");
  svg.append(h("defs", {}, h("clipPath", { id }, h("rect", { x: L, y: 0, width: W - L - R, height }))));
  const moving = h("g", {}); svg.append(h("g", { "clip-path": `url(#${id})` }, moving));
  series.forEach((s, i) => {
    let d = "", area = "", run = [];
    const flush = () => { if (run.length) { const p = run.map(([a, b]) => `${a.toFixed(1)} ${b.toFixed(1)}`); d += run.length > 1 ? "M" + p.join("L") : `M${p[0]}h.1`; area += `M${run[0][0].toFixed(1)} ${y(0)}L${p.join("L")}L${run.at(-1)[0].toFixed(1)} ${y(0)}Z`; } run = []; };
    let last = -Infinity;
    for (const p of points) {
      if (p[s.key] == null || p.at - last > gap) flush();
      if (p[s.key] != null) { run.push([x(p.at), y(p[s.key])]); last = p.at; }
    }
    flush();
    if (s.area !== false) moving.append(h("path", { class: `ar f${i}`, d: area }));
    moving.append(h("path", { class: `ln s${i}`, d, pathLength: 1 }));
  });
  box.append(svg);
  if (!vals.length) svg.append(h("text", { x: (W + L) / 2, y: height / 2 - 6, "text-anchor": "middle" }, "Nothing recorded in this time yet"));
  box.info = { points, series, format, x, W, L, R, T, height, B, y };
  charts.set(label, box.info);
  return box;
}
const charts = new Map();
const widths = new Map();
/// Charts are drawn for the width they really have.
function fit() {
  let again = false;
  for (const b of document.querySelectorAll(".chart")) { const w = Math.round(b.clientWidth); if (w && Math.abs((widths.get(b.dataset.chart) || 640) - w) > 1) { widths.set(b.dataset.chart, w); again = true; } }
  if (again) return draw(); if (pointer) hover(pointer);
}
addEventListener("resize", () => me && fit());
const nice = v => { const p = 10 ** Math.floor(Math.log10(v)); return [1, 2, 2.5, 5, 10].find(k => k * p >= v) * p; };
let pointer = null;
document.addEventListener("pointermove", e => { pointer = e.target.closest?.(".chart") ? { target: e.target, clientX: e.clientX } : null; hover(e); });
function hover(e) {
  const box = e.target.closest?.(".chart");
  document.querySelectorAll(".chart .tip, .chart .cross, .chart .spot").forEach(t => { if (t.closest(".chart") !== box || t.classList.contains("spot")) t.remove(); });
  if (!box) return;
  const c = charts.get(box.dataset.chart), svg = box.querySelector("svg"), r = svg.getBoundingClientRect();
  if (!c?.points.length) return;
  const k = r.width / c.W, px = (e.clientX - r.left) / k;
  const p = c.points.reduce((a, b) => Math.abs(c.x(b.at) - px) < Math.abs(c.x(a.at) - px) ? b : a), X = c.x(p.at);
  let line = box.querySelector(".cross"); if (!line) svg.append(line = h("line", { class: "cross", y1: c.T, y2: c.height - c.B }));
  line.setAttribute("x1", X); line.setAttribute("x2", X);
  c.series.forEach((s, i) => p[s.key] != null && svg.append(h("circle", { class: `spot f${i}`, cx: X, cy: c.y(p[s.key]), r: 4, stroke: "rgb(var(--q17))", "stroke-width": 2 })));
  let tip = box.querySelector(".tip"); if (!tip) box.append(tip = h("div", { class: "tip" }));
  tip.replaceChildren(h("div", { class: "t3" }, clock(p.at)), ...c.series.map((s, i) => h("div", { class: `key ${i ? "b" : ""}` }, h("b", {}, p[s.key] == null ? "–" : c.format(p[s.key])), " ", h("span", { class: "t2" }, s.name))));
  tip.style.left = `${Math.min(Math.max(X * k + 12 + (X * k > r.width * .6 ? -tip.offsetWidth - 24 : 0), 0), r.width - tip.offsetWidth)}px`;
}
const legend = s => s.length > 1 && h("div", { class: "legend" }, s.map((x, i) => h("span", { class: `key ${i ? "b" : ""}` }, x.name)));
const points = r => { const p = r.points.map(v => Object.fromEntries(r.columns.map((c, i) => [c, v[i]]))); p.gap = r.step * 3.5; return p; };
// ---------------------------------------------------------------- icons
const ICON = {
dash: '<rect x="3.5" y="3.5" width="7" height="9" rx="1.8"/><rect x="13.5" y="3.5" width="7" height="5" rx="1.8"/><rect x="13.5" y="11.5" width="7" height="9" rx="1.8"/><rect x="3.5" y="15.5" width="7" height="5" rx="1.8"/>',
  node: '<rect x="3" y="3.5" width="18" height="7" rx="2.2"/><rect x="3" y="13.5" width="18" height="7" rx="2.2"/><path d="M7 7h.01M7 17h.01"/>',
  globe: '<circle cx="12" cy="12" r="8.8"/><path d="M3.4 12h17.2M12 3.2c2.6 2.5 3.9 5.4 3.9 8.8s-1.3 6.3-3.9 8.800c-2.6-2.5-3.9-5.4-3.9-8.800S9.4 5.7 12 3.200z"/>',
  pulse: '<path d="M2.5 12.500h4l3-8.5 5 16 3-7.500h4"/>',
  tun: '<circle cx="12" cy="5" r="2"/><circle cx="4.5" cy="12" r="2"/><circle cx="19.5" cy="12" r="2"/><circle cx="12" cy="19" r="2"/><path d="M10.5 6.4 6 10.600M6.5 12h11M18 13.400l-4.5 4.2"/>',
  port: '<path d="M20.5 7.500h-17M7 4 3.5 7.5 7 11M3.5 16.500h17M17 13l3.5 3.500L17 20"/>',
  panel: '<rect x="3.5" y="3.5" width="17" height="17" rx="3"/><path d="M9 3.500v17"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
  ud: '<path d="m8 9.5 4-4 4 4M8 14.500l4 4 4-4"/>',
  right: '<path d="m9.5 6 6 6-6 6"/>',
  down: '<path d="m6 9.5 6 6 6-6"/>',
  left: '<path d="m14.5 6-6 6 6 6"/>',
  up2: '<path d="M12 19V5M6 11l6-6 6 6"/>',
  dn2: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  lr: '<path d="M3 12h18M7.5 7.5 3 12l4.5 4.500M16.5 7.5 21 12l-4.5 4.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  check: '<path d="m5 12.5 4.5 4.500L19 7.5"/>',
  x: '<path d="M6.5 6.500l11 11M17.5 6.500l-11 11"/>',
  play: '<path d="M7 5.200v13.600a.8.8 0 0 0 1.2.7l11-6.800a.8.8 0 0 0 0-1.400l-11-6.800a.8.8 0 0 0-1.2.7z"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="2" fill="currentColor"/>',
  redo: '<path d="M20 11.500a8 8 0 1 0-2 5.800M20.5 5v6h-6"/>',
  edit: '<path d="M4 20l1-4.500L16.3 4.200a1.8 1.8 0 0 1 2.6 0l.9.9a1.8 1.8 0 0 1 0 2.600L8.5 19z"/>',
  bin: '<path d="M4 6.500h16M9 6.500V4.200h6v2.300M6 6.500l.8 13.300h10.400L18 6.500M10 10.500v5.500M14 10.500v5.5"/>',
  lock: '<rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/><path d="M8 10.500V7.500a4 4 0 0 1 8 0v3"/>',
  gauge: '<path d="M4.5 18.500a9.3 9.3 0 1 1 15 0M12 14l4-4.5"/>',
  copy: '<rect x="8.5" y="8.5" width="12" height="12" rx="2.5"/><path d="M15.5 5.500a2 2 0 0 0-2-2h-8a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2"/>',
  tune: '<path d="M4 7h9M17.5 7H20M4 17h3M11.5 17H20"/><circle cx="15.3" cy="7" r="2.2"/><circle cx="9.3" cy="17" r="2.2"/>',
  bal: '<circle cx="4.8" cy="12" r="2.3"/><circle cx="19.2" cy="5" r="2.3"/><circle cx="19.2" cy="12" r="2.3"/><circle cx="19.2" cy="19" r="2.3"/><path d="M7.1 12h9.8M6.8 10.800C11 8.500 11.500 5 16.900 5M6.800 13.200C11 15.500 11.500 19 16.900 19"/>',
  bolt: '<path d="M13 2.800 5 13.500h6l-1 7.700 8-10.700h-6z"/>',
  share: '<circle cx="18" cy="5.5" r="2.5"/><circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="18.5" r="2.5"/><path d="m8.2 10.8 7.6-4.100M8.2 13.200l7.6 4.1"/>',
  dots: '<path d="M5.5 12h.01M12 12h.01M18.5 12h.01" stroke-width="2.8"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.8 19.500c.4-3.5 2.8-5.5 6.2-5.500s5.8 2 6.2 5.500M15.5 4.800a3.5 3.5 0 0 1 0 6.400M18 14.500c1.9.9 3 2.6 3.2 5"/>',
  reset: '<path d="M4 11.500a8 8 0 1 1 2 5.800M3.5 5v6h6"/>',
  more: '<circle cx="12" cy="12" r="8.5"/><path d="M12 8v4.500l3 1.8"/>',
  warn: '<path d="M12 8.500v4.500M12 16.500h.01M10.5 4.3 2.8 17.600a1.7 1.7 0 0 0 1.5 2.600h15.400a1.7 1.7 0 0 0 1.5-2.600L13.5 4.300a1.7 1.7 0 0 0-3 0z"/>',
  moon: '<path d="M20 14.500A8.3 8.3 0 0 1 9.5 4a8.3 8.3 0 1 0 10.5 10.500z"/>',
  tests: '<path d="M2.5 12.5h4l3-8.5 5 16 3-7.5h4"/>', traffic: '<path d="M4 20V10M9.5 20V4M15 20v-7M20.5 20V8"/>', logs: '<path d="M6 3.5h8.5L19 8v12.5H6zM9.5 12h6M9.5 16h6M14 3.5V8.5h5"/>',
  diagnostics: '<path d="M7 3.5v5a4 4 0 0 0 8 0v-5M11 12.5V15a4.5 4.5 0 0 0 9 0v-1.5"/><circle cx="20" cy="11.5" r="1.8"/>', out: '<path d="M14 4h5v16h-5M4 12h10M10.5 8.5 14 12l-3.5 3.5"/>',
};
const icon = (name, size = 18, cls = "") => { const e = h("svg", { class: `i ${cls}`, width: size, height: size, viewBox: "0 0 24 24", "aria-hidden": "true" }); e.innerHTML = ICON[name]; return e; };
const chev = (size = 17) => icon("down", size, "chev t2");

// ---------------------------------------------------------------- frame
const mark = (size = 35) => { const e = h("svg", { width: size, height: size, viewBox: "0 0 42 42", "aria-hidden": "true" }); e.innerHTML = '<path fill="#f4f4f1" d="M1 30 18 2 23 10 11 30Z"/><path fill="#a3a3a8" d="M14 30 25 12 40 36 31 36 25 26 22 30Z"/><path fill="#ff4036" d="M5 33H27L22 40H10Z"/>'; return e; };
/// Address, title, name in the bar, icon, and the page it is reached from if it is in no menu.
const PAGES = [["dashboard", "Network overview", "Overview", "dash"], ["tunnels", "Tunnels", "Tunnels", "tun"], ["ports", "Forwarded Ports", "Ports", "port"], ["balancers", "Balancers", null, "bal", "ports"], ["nodes", "Nodes", "Nodes", "node"], ["tests", "Connection Tests", "Tests", "tests"],
  ["traffic", "Bandwidth & Traffic", null, "traffic"], ["logs", "Logs", null, "logs"], ["services", "System", null, "panel"], ["diagnostics", "Network Diagnostics", null, "diagnostics", "services"], ["settings", "Settings", null, "tune"], ["license", "License", null, "lock", "settings"]];
/// The entry of a menu that a page belongs to.
const entry = id => { const p = PAGES.find(p => p[0] === id); return p[4] || p[0]; };
let page = "dashboard", child = "", from_ = "";
const open = new Set(), ending = new Set(), selected = new Set(), V = { server: "" };
const small = matchMedia("(max-width: 900px)"), calm = matchMedia("(prefers-reduced-motion: reduce)");
function lockPage() {
  const on = !!document.querySelector("dialog[open]:not(.closing)"), root = document.documentElement;
  if (on === root.classList.contains("locked")) return;
  // The page keeps its width when the scroll bar goes.
  document.body.style.paddingRight = on && innerWidth > root.clientWidth ? `${innerWidth - root.clientWidth}px` : "";
  root.classList.toggle("locked", on);
}
const places = new Map(), place = () => page + "/" + child;
history.scrollRestoration = "manual";
addEventListener("scroll", () => { if (menuOf && Math.abs(scrollY - menuOf.y) > 40) closeMenu(); if (me) places.set(place(), scrollY); }, { passive: true });
const hashOf = (p, c) => "#" + p + (c ? "/" + encodeURIComponent(c) : "");
function go(p, c = "") {
  if (location.hash !== hashOf(p, c)) history.pushState(null, "", hashOf(p, c));
  show(p, String(c), true);
}
/// `fresh`: chosen here. Otherwise the browser went back or forward, and the page returns to its place.
function show(p, c, fresh) {
  if (!PAGES.some(x => x[0] === p)) [p, c] = ["dashboard", ""];
  const same = p === page && c === child, y = fresh ? 0 : places.get(p + "/" + c) || 0;
  if (p === "tunnels" && c && !same) from_ = page === "tests" ? "tests" : page === "tunnels" && child ? from_ : "";
  page = p; child = c; closeMenu();
  if (p === "nodes" && c) open.add("n:" + c);
  if (p === "ports") { P.tunnel = c; P.mode = "all"; }
  // What was asked for is shown, whatever the view was limited to.
  if (S && c && V.server !== "") { const t = p !== "nodes" && S.tunnels.find(t => t.id === c); if (p === "nodes" ? c !== V.server : t && !inView(t)) V.server = ""; }
  draw(); if (same) return;
  const far = Math.abs(scrollY - y) > 140; scrollTo(0, y); if (far && !calm.matches) document.body.animate([{ opacity: 0 }, {}], { duration: 700, easing: "ease-out", pseudoElement: "::after" }); load();
  arriveLate();
  if (c && p === "nodes") { const e = document.querySelector(`[data-key="n:${CSS.escape(c)}"]`); if (e) { jump(e, "center"); flash(e, "hitc"); } }
}
/// The place on the page is known only after scrolling.
function arriveLate() { const p = document.querySelector("#main > .page"); if (p && !calm.matches && scrollY > 0) for (const e of pieces(p)) { const b = e.getBoundingClientRect(); if (b.bottom < 0) for (const a of e.getAnimations()) a.finish(); } }
const jump = (e, block = "start") => e?.scrollIntoView({ block, behavior: calm.matches ? "auto" : "smooth" });
const marked = new Map();
/// Marks an element for a moment; kept outside of the document, which is drawn anew meanwhile.
function flash(e, cls) { const k = e.dataset.key; marked.set(k, cls); draw(); setTimeout(() => { marked.delete(k); draw(); }, 1300); }
const here = () => { const [p, c] = location.hash.slice(1).split("/"); let k = ""; try { k = decodeURIComponent(c || ""); } catch { } return [p, k]; };
let clicked = false;
document.addEventListener("click", e => { if (e.target.closest?.('a[href^="#"]')) { clicked = true; setTimeout(() => clicked = false, 300); } });
addEventListener("hashchange", () => { if (me) show(...here(), clicked); clicked = false; });

/// A small menu below its button.
let menuOf = null;
function menu(button, items) {
  if (menuOf) { const same = menuOf.button === button; closeMenu(); if (same) return; }
  const m = h("div", { class: "menu", role: "menu" }, items.filter(Boolean).map(([ic, text, f, kind, now]) => h("button", { role: "menuitem", class: kind || null, "aria-current": now && "page", onclick: () => { closeMenu(true); f(button); } }, icon(ic, 17), text)));
  document.body.append(m);
  const b = button.getBoundingClientRect(), low = small.matches ? 90 : 12;
  m.style.left = `${Math.max(8, Math.min(b.right - m.offsetWidth, innerWidth - m.offsetWidth - 8))}px`;
  m.style.top = `${b.bottom + m.offsetHeight + low > innerHeight ? Math.max(8, b.top - m.offsetHeight - 8) : b.bottom + 8}px`;
  m.style.transformOrigin = `${b.left + b.width / 2 - m.offsetLeft}px ${m.offsetTop < b.top ? m.offsetHeight : 0}px`;
  button.setAttribute("aria-expanded", "true"); menuOf = { m, button, y: scrollY }; m.firstChild.focus({ preventScroll: true });
}
function closeMenu(focus) {
  if (!menuOf) return; const { m, button } = menuOf; menuOf = null; m.inert = true; m.classList.add("out"); setTimeout(() => m.remove(), calm.matches ? 0 : 170); button.removeAttribute("aria-expanded"); if (focus && button.isConnected) button.focus({ preventScroll: true });
}
document.addEventListener("pointerdown", e => { if (menuOf && !menuOf.m.contains(e.target) && !menuOf.button.contains(e.target)) closeMenu(); });
addEventListener("keydown", e => {
  if (!menuOf) return;
  if (e.key === "Escape") { e.preventDefault(); closeMenu(true); }
  if (e.key === "Tab") closeMenu();
  const all = [...menuOf?.m.children || []], i = all.indexOf(document.activeElement), k = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: -1 }[e.key];
  if (k != null && all.length) { e.preventDefault(); all.at(k % all.length).focus(); }
});
const more = e => menu(e.currentTarget, [...PAGES.filter(p => !p[2] && !p[4]).map(([id, name, , ic]) => [ic, name, () => go(id), "", entry(page) === id]), ["out", `Sign out ${me.user}`, signOut, "d"]]);

let drawn = false;
/// How two pages lie to each other: beside, inside or above.
function between(a, b) {
  const [p, c] = [a.split("/")[0], b.split("/")[0]], at = k => PAGES.findIndex(x => x[0] === k);
  return p === c ? b.length > a.length ? 2 : -2 : Math.sign(at(c) - at(p)) || 1;
}
// ---------------------------------------------------------------- the cord
/// The cord of abolbolbol.site: how far it is pulled is how light the panel becomes. Surfaces
/// change with the pull; ink turns over in the middle, where the other ink reads better.
const Tone = (() => {
  const root = document.documentElement, FULL = 150, SEG = 8, WHITE = [255, 255, 255], BLACK = [0, 0, 0];
  const GREY = [5, 6, 10, 11, 17, 18, 19, 20, 21, 22, 23, 24, 25, 27, 28, 30, 31, 32, 34, 35, 36, 37, 38, 39, 44, 52, 55, 74, 97, 98, 108, 132, 135, 139, 140, 145, 149, 152, 163, 167, 168, 176, 178, 181, 185, 186, 194, 195, 196, 198, 202, 203, 205, 209, 211, 212, 216, 217, 218, 219, 221, 223, 227, 229, 232, 235, 237, 242, 243, 244, 247], WARM = [["--w0", [255, 188, 84], [110, 66, 0]], ["--w1", [255, 113, 140], [190, 24, 16]], ["--w2", [255, 220, 168], [110, 66, 0]], ["--w3", [255, 192, 204], [110, 66, 0]], ["--w4", [255, 157, 176], [160, 56, 6]], ["--w5", [255, 139, 161], [160, 56, 6]], ["--w6", [242, 180, 92], [110, 66, 0]], ["--w7", [255, 154, 82], [160, 56, 6]], ["--w8", [255, 138, 61], [160, 56, 6]], ["--w9", [255, 106, 97], [190, 24, 16]], ["--w10", [255, 208, 171], [110, 66, 0]], ["--w11", [255, 179, 127], [110, 66, 0]], ["--w12", [255, 217, 213], [110, 66, 0]]];
  const store = { get: k => { try { return localStorage.getItem("titan:" + k); } catch { return null; } }, set: (k, v) => { try { localStorage.setItem("titan:" + k, v); } catch { } } };
  const lin = v => { v /= 255; return v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; }, lum = c => .2126 * lin(c[0]) + .7152 * lin(c[1]) + .0722 * lin(c[2]);
  const con = (a, b) => { const p = lum(a), q = lum(b); return (Math.max(p, q) + .05) / (Math.min(p, q) + .05); }, blend = (a, b, t) => a.map((v, i) => Math.round(v + (b[i] - v) * t));
  const light = g => g <= 17 ? 240 + (g - 5) / 12 * 15 : g <= 26 ? 255 : 255 - (g - 20) * 2;
  let tone = Math.min(1, Math.max(0, Number(store.get("tone")) || 0)), dir = store.get("dir") === "-1" ? -1 : 1, flip = { p: 0, v: 0 }, to = 0;
  function paint() {
    const bg = blend([5, 5, 6], [240, 239, 235], tone), keep = 1 - .94 * Math.exp(-(((tone - .46) / .13) ** 2));
    const face = g => { const d = [g, g, g + 1], l = light(Math.max(5, g)); return blend(bg, blend(d, [l, l, Math.min(255, l + 0)], tone), keep); }, card = face(17), sel = face(36), mid = blend(bg, card, .5);
    to = con(WHITE, mid) >= con(BLACK, mid) ? 0 : 1; const f = Math.min(1, Math.max(0, flip.p)), ink = blend([244, 244, 241], [8, 8, 9], f), strong = blend(WHITE, BLACK, f), set = (k, v) => root.style.setProperty(k, v);
    for (const g of GREY) {
      if (g <= 60) { set("--q" + g, face(g).join()); continue; }
      let w = Math.min(1, (g - 17) / 227), c = blend(card, w > .97 ? ink : strong, w > .97 ? 1 : w);
      // small text stays readable at every tone
      if (g > 125) while (w < 1 && Math.min(con(c, bg), con(c, card), con(c, sel)) < 4.6) { w = Math.min(1, w + .04); c = blend(card, strong, w); }
      set("--q" + g, c.join());
    }
    set("--o", blend(card, strong, keep).join());
    for (const [k, a, b] of WARM) { let c = blend(a, b, f), w = 0; while (w < 1 && Math.min(con(c, bg), con(c, card), con(c, sel)) < 4.8) c = blend(blend(a, b, f), strong, w += .06); set(k, c.join()); }
    [INK, CARD, PACK].forEach((x, i) => x.splice(0, 3, ...[ink, card, blend([255, 170, 160], [96, 6, 2], f)][i])); Tone.dim = `rgb(${root.style.getPropertyValue("--q139")})`; Tone.bg = `rgb(${bg})`;
    root.style.colorScheme = to ? "light" : "dark"; document.querySelector("meta[name=theme-color]").content = `rgb(${bg})`;
  }
  /* the rope */
  const rope = h("path"), svg = h("svg", { id: "cord", "aria-hidden": "true" }, rope), word = h("div", { id: "tone", "aria-hidden": "true" }), knob = h("div", { id: "pull", role: "slider", tabindex: 0, "aria-label": "Brightness of the panel. Pull the cord, or use the arrow keys", "aria-valuemin": 0, "aria-valuemax": 100 }, h("i"));
  document.body.append(svg, word, knob);
  const top = () => document.querySelector(".top")?.offsetHeight || 0, ax = () => { const m = document.getElementById("main"), W = root.clientWidth; if (!m) return W - 42; const s = getComputedStyle(m), b = m.getBoundingClientRect(); return Math.round(b.right - parseFloat(s.paddingRight) - 17); }, REST = 24;
  let pts = null, L = { p: REST, v: 0 }, x0 = 0, y0 = 0, grab = null, auto = null, idle = 0;
  const say = () => { knob.setAttribute("aria-valuenow", Math.round(tone * 100)); knob.setAttribute("aria-valuetext", `${Math.round(tone * 100)}% light`); };
  function hang() { x0 = ax(); y0 = top() - 6; L = { p: REST, v: 0 }; pts = Array.from({ length: SEG + 1 }, (_, i) => { const y = y0 + i / SEG * REST; return { x: x0, y, ox: x0, oy: y }; }); draw1(); }
  function draw1() {
    const e = pts[SEG], b = pts[SEG - 1], an = Math.atan2(e.y - b.y, e.x - b.x) - Math.PI / 2; let d = `M${pts[0].x} ${pts[0].y}`; for (let i = 1; i < SEG; i++) d += `Q${pts[i].x.toFixed(1)} ${pts[i].y.toFixed(1)} ${((pts[i].x + pts[i + 1].x) / 2).toFixed(1)} ${((pts[i].y + pts[i + 1].y) / 2).toFixed(1)}`;
    rope.setAttribute("d", d + `L${e.x.toFixed(1)} ${e.y.toFixed(1)}`); knob.style.transform = `translate(${e.x.toFixed(2)}px,${e.y.toFixed(2)}px) rotate(${an.toFixed(3)}rad)`; word.style.transform = `translate(${e.x.toFixed(1)}px,${(e.y + 15).toFixed(1)}px)`;
  }
  function swing(dt) {
    if (auto) { auto.t += dt; const q = auto.t / .34, k = q < 1 ? 1 - (1 - q) ** 3 : Math.max(0, 1 - (q - 1) / .5); auto.len = REST + 58 * k; tone = auto.from + (auto.to - auto.from) * ss(0, 1, auto.t / .75); if (auto.t >= .75) { tone = auto.to; done(auto.to ? 1 : -1); auto = null; } paint(); }
    for (let left = dt; left > 1e-4;) {
      const q = Math.min(left, 1 / 120); left -= q; const goal = grab ? grab.len : auto ? auto.len : REST; L.v += ((goal - L.p) * (grab ? 900 : 190) - L.v * (grab ? 60 : 13)) * q; L.p += L.v * q;
      for (let i = 1; i <= SEG; i++) { const p = pts[i], vx = (p.x - p.ox) * .985, vy = (p.y - p.oy) * .98; p.ox = p.x; p.oy = p.y; p.x += vx; p.y += vy + 1900 * q * q; if (!grab && p.y < y0 + 3 * i) { p.y = y0 + 3 * i; p.oy = p.y; } }
      for (let k = 0; k < 12; k++) { if (grab) { pts[SEG].x = grab.x; pts[SEG].y = grab.y; } for (let i = 1; i <= SEG; i++) { const p = pts[i - 1], e = pts[i], dx = e.x - p.x, dy = e.y - p.y, l = Math.hypot(dx, dy) || 1, m = (l - L.p / SEG) / l, w = i === 1 ? 0 : .5; p.x += dx * m * w; p.y += dy * m * w; e.x -= dx * m * (1 - w); e.y -= dy * m * (1 - w); } }
    }
    draw1(); const e = pts[SEG], move = Math.hypot(e.x - e.ox, e.y - e.oy) + Math.abs(L.v) * .01 + Math.abs(e.x - x0) * .02; idle = !grab && !auto && move < .03 ? idle + 1 : 0; if (idle >= 20) hang(); return idle < 20;
  }
  function turn(dt) { spring1(dt); paint(); if (Math.abs(to - flip.p) < .004 && Math.abs(flip.v) < .02) { flip.p = to; flip.v = 0; paint(); if (!grab && !auto) root.classList.remove("toning"); return false; } return true; }
  const spring1 = dt => pull(flip, to, 190, 27, dt);
  function change() { root.classList.add("toning"); paint(); if (calm.matches) { flip.p = to; flip.v = 0; paint(); root.classList.remove("toning"); } else wake(turn); say(); }
  function done(d) { dir = tone >= .999 ? -1 : tone <= .001 ? 1 : d; store.set("tone", tone.toFixed(3)); store.set("dir", dir); change(); }
  const go = () => { if (!pts) hang(); if (!calm.matches) { idle = 0; wake(swing); } };
  function whole() { const t = tone < .5 ? 1 : 0; if (calm.matches) { tone = t; return done(t ? 1 : -1); } root.classList.add("toning"); auto = { t: 0, from: tone, to: t, len: REST }; wake(turn); go(); }
  let skip = false;
  knob.addEventListener("pointerdown", e => { if (e.button) return; if (!pts) hang(); auto = null; const p = pts[SEG]; grab = { id: e.pointerId, gx: e.pageX - p.x, gy: e.pageY - p.y, sx: e.pageX, sy: e.pageY, x: p.x, y: p.y, len: L.p, tone, dir, far: 0 }; knob.setPointerCapture(e.pointerId); go(); });
  knob.addEventListener("pointermove", e => {
    if (!grab || e.pointerId !== grab.id) return; const dy0 = e.pageY - grab.sy, f = cl(dy0 / FULL), over = Math.max(0, dy0 - FULL); grab.far = Math.max(grab.far, Math.hypot(e.pageX - grab.sx, dy0));
    grab.x = x0 + (e.pageX - grab.gx - x0) * .72; grab.y = Math.max(y0 + 6, grab.sy - grab.gy + Math.min(dy0, FULL) + 40 * (1 - Math.exp(-over / 70))); grab.len = Math.max(10, Math.hypot(grab.x - x0, grab.y - y0));
    if (grab.far > 5) { const was = tone; tone = cl(grab.tone + grab.dir * f); if (f >= .985) tone = grab.dir > 0 ? 1 : 0; if ((tone === 1 || tone === 0) && was !== tone) try { navigator.vibrate?.(9); } catch { } word.textContent = `${Math.round(tone * 100)}%`; word.style.opacity = 1; change(); }
    go();
  });
  const drop = e => { if (!grab || e.pointerId !== grab.id) return; const g = grab; grab = null; word.style.opacity = 0; if (g.far > 5) { skip = true; setTimeout(() => skip = false, 60); done(g.dir); if (calm.matches) hang(); } go(); };
  knob.addEventListener("pointerup", drop); knob.addEventListener("pointercancel", drop);
  knob.addEventListener("click", () => { if (skip) { skip = false; return; } whole(); });
  knob.addEventListener("keydown", e => { const k = { ArrowUp: .1, ArrowRight: .1, ArrowDown: -.1, ArrowLeft: -.1 }[e.key]; if (k) tone = cl(Math.round((tone + k) * 10) / 10); else if (e.key === "Home" || e.key === "End") tone = e.key === "End" ? 1 : 0; else if (e.key === "Enter" || e.key === " ") { e.preventDefault(); return whole(); } else return; e.preventDefault(); done(dir); });
  addEventListener("resize", hang);
  const T0 = { dim: "", bg: "", hang: () => { const x = ax(), y = top() - 6; if (!pts || !grab && (Math.abs(x - x0) > 1 || Math.abs(y - y0) > 1)) hang(); }, first() { paint(); flip.p = to; paint(); say(); } };
  return T0;
})();
function draw() {
  const root = document.getElementById("app");
  if (!me || document.hidden) return;
  const name = PAGES.find(p => p[0] === page)[1], t = page === "tunnels" && child && S?.tunnels.find(t => t.id === child);
  document.title = `${t ? t.name : name} · TITAN TUNNEL`;
  if (S && V.server !== "" && !server(V.server)) V.server = "";
  const now = h("div", { "data-key": "shell" }, h("a", { class: "skip", href: "#main", onclick: e => { e.preventDefault(); document.querySelector("main h1")?.focus(); } }, "Skip to content"),
    h("header", { class: "top" }, h("a", { class: "north", href: "#dashboard", "aria-label": "TITAN, overview" }, mark(), "TITAN"),
      h("nav", { class: "dock", "aria-label": "Sections" }, h("i", { class: "ind", "aria-hidden": "true", "data-keep": 2 }), PAGES.filter(p => p[2]).map(([id, , text, ic]) => h("a", { href: "#" + id, class: id === entry(page) ? "picked" : null, "aria-current": id === entry(page) && "page" }, icon(ic), text))),
      h("button", { class: `ib admin2 ${PAGES.find(p => p[0] === entry(page))[2] ? "" : "picked"}`, "aria-label": "More", "aria-haspopup": "menu", onclick: more }, icon("dots")),
      h("div", { class: "view" }, icon("eye", 17), h("span", { class: "lb" }, "View as"), S ? h("select", { "aria-label": "View as node", value: V.server, onchange: e => { V.server = e.target.value; loadRecent(); if (page === "tunnels" && child) go("tunnels"); draw(); } }, [["", "All nodes"], ...servers().map(s => [String(s.id), s.name + (s.online ? "" : ", offline")])].map(([v, t]) => h("option", { value: v }, t))) : h("select", { disabled: true, "aria-label": "View as node" }, h("option", {}, "All nodes")), icon("ud", 15))),
    h("main", { id: "main" }, lost && h("div", { class: "note warn", "data-key": "lost", role: "status", style: { "margin-bottom": "14px" } }, `The connection to the panel is interrupted; trying again.${S ? ` Values are from ${clock(S.at)}.` : ""} Tunnels keep running.`),
      h("div", { class: "page", "data-key": t ? page + "/" + child : page }, S ? VIEW[page]() : skeleton())));
  const have = root.firstElementChild, page0 = root.querySelector("#main > .page"), key0 = page0?.dataset.key, r0 = page0?.getBoundingClientRect(), old = calm.matches || !S ? new Map() : where(root);
  for (const [e, o] of old) o.r = e.getBoundingClientRect();
  if (have?.dataset.key === "shell") morph(have, now); else root.replaceChildren(now);
  const page1 = root.querySelector("#main > .page"), turned = page1?.dataset.key !== key0 || !page0 || (S && !drawn);
  if (turned) {
    const way = drawn && key0 ? between(key0, page1.dataset.key) : 0, side = Math.abs(way) === 1;
    if (page0 && !page0.isConnected) ghost(page0, r0, [{ opacity: 1, transform: "none" }, { opacity: 0, transform: side ? `translate3d(${way * -26}px,0,0)` : way === 2 ? "scale(.97)" : way === -2 ? "translate3d(0,24px,0) scale(.985)" : "none" }], 240);
    drawn = !!S; arrive(way);
  } else { glide(old, root); if (S) arrive(null); }
  slide(); counts(); printer(); Tone.hang();
  for (const [k, cls] of marked) document.querySelector(`[data-key="${CSS.escape(k)}"]`)?.classList.add(cls);
  fit();
}
const skeleton = () => [h("div", { class: "skel", style: { height: "44px", width: "300px", "max-width": "80%", margin: "40px 0 60px" } }), h("div", { class: "skel", style: { height: "86px", "margin-bottom": "16px" } }), h("div", { class: "skel", style: { height: "280px" } })];
const title = (t, p, ...actions) => h("div", { class: "ph" }, h("div", {}, h("h1", { tabindex: -1 }, t), p && h("p", {}, p)), actions.some(Boolean) && h("div", { class: "acts" }, actions));
const strip = list => h("dl", { class: "strip card" }, list.filter(Boolean).map(([k, v, unit, sub]) => h("div", {}, h("dt", {}, k), h("dd", {}, v, unit && h("small", {}, " " + unit)), sub && h("div", { class: "sub" }, sub))));
const facts = list => h("dl", { class: "facts" }, list.filter(Boolean).map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, v ?? "Not available"))));
const kv = list => list.filter(Boolean).map(([k, v]) => h("div", { class: "kv" }, h("span", {}, k), h("span", {}, v ?? "Not available")));
const mono = v => h("span", { class: "mono" }, v);
const empty = (t, p, b, ic = "tun") => h("div", { class: "empty" }, icon(ic, 26), h("h2", {}, t), h("p", {}, p), b);
const seg = (now, options, f, label) => h("div", { class: "seg", role: "group", "aria-label": label }, h("i", { class: "ind", "aria-hidden": "true", "data-keep": 2 }), options.map(([v, t]) => h("button", { type: "button", "aria-pressed": String(now === v), onclick: () => f(v) }, t)));
const sw = (on, label, f, off) => h("button", { type: "button", class: "sw", role: "switch", "aria-checked": String(!!on), "aria-label": label, disabled: off, onclick: f });
const ibtn = (name, text, f, kind = "", extra) => { const b = btn("", f, kind, extra); b.append(icon(name, 16, kind.includes("p") ? "" : kind.includes("d") ? "" : "ac"), text); return b; };
// The content of a closing fold stays until its motion is over.
const toggle = k => { if (open.has(k)) { open.delete(k); ending.add(k); setTimeout(() => { ending.delete(k); draw(); }, 640); } else open.add(k); draw(); };
const acc = (on, ...inner) => h("div", { class: `acc ${on ? "o" : ""}` }, h("div", {}, inner));
const within = (key, inner) => acc(open.has(key), (open.has(key) || ending.has(key)) && inner());
const fold = (key, cls, line, inner) => h("div", { class: "item", "data-key": key }, h("button", { type: "button", class: `line ${cls}`, "aria-expanded": String(open.has(key)), onclick: () => toggle(key) }, line, chev()), within(key, () => h("div", { class: "inner" }, inner())));
/// A card that is one line until it is opened.
const foldCard = (key, name, say, inner) => h("section", { class: "card nc", "data-key": key, "aria-label": name }, h("button", { type: "button", class: "nch rh", "aria-expanded": String(open.has(key)), onclick: () => toggle(key) }, h("span", { class: "bd" }, h("h2", {}, name), say && h("p", { class: "sub1" }, say)), chev()), within(key, () => h("div", { class: "ncb" }, inner())));
/// The rest of something, one step further.
const further = (key, text, inner) => [h("button", { type: "button", class: "txt more1", "aria-expanded": String(open.has(key)), "data-key": "m:" + key, onclick: () => toggle(key) }, open.has(key) ? "Less " : text + " ", chev(14)), within(key, () => h("div", { style: { "padding-top": "10px" } }, inner()))];
const portTabs = () => h("div", { style: { "margin-bottom": "16px" }, "data-key": "ptabs" }, seg(page, [["ports", "Ports"], ["balancers", "Balancers"]], v => go(v), "Ports or balancers"));
const plus = (text, f, kind = "p", more) => ibtn("plus", text, f, kind, more);

// Data that pages fetch by themselves.
const D = {};
async function get(key, path, data) {
  D["busy:" + key] = true;
  try { D[key] = await api(path, data, true); delete D["err:" + key]; } catch (e) { D["err:" + key] = e.message; }
  D["busy:" + key] = false; draw();
}
function load() {
  if (!me) return;
  if (page === "dashboard") loadRecent();
  if (page !== "settings" && !D.settings) get("settings", "settings");
  if (page === "tunnels" && child) get("tests", "tests");
  if (page === "traffic") { get("history", `history?scope=${encodeURIComponent(T.scope)}&minutes=${T.minutes}`); get("observations", "observations"); }
  if (page === "diagnostics") { get("compat", "compat" + (G.node ? `?node=${G.node}` : "")); get("tests", "tests"); }
  if (page === "tests") { get("tests", "tests"); dries.clear(); if (S) loadDry(); }
  if (page === "logs") loadLogs();
  if (page === "settings") get("settings", "settings");
  if (page === "services") loadServer();
  if (page === "license") get("license", "license");
}
setInterval(() => {
  if (!me || document.hidden) return;
  if (page === "traffic") load();
  if (page === "logs" && O.follow) loadLogs();
  if (page === "services" && !document.querySelector("dialog[open]")) loadServer();
  if (page === "diagnostics" && D.tests?.some(t => t.state === "running")) get("tests", "tests");
}, 5000);

// ---------------------------------------------------------------- motion
// Everything that moves follows a spring: it starts from where it is, keeps its speed when the
// goal changes, and settles without a stop. The two curves are in the styles as --sp and --spb.
const curve = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const SP = curve("--sp") || "ease-out", SPB = curve("--spb") || SP;
const play = (e, frames, ms, more = {}) => calm.matches || !e.animate ? null : e.animate(frames, { duration: ms, easing: SP, ...more });
/// Something that has left the document fades away where it was.
function ghost(e, r, frames, ms) {
  if (calm.matches || !r?.width || r.bottom < 0 || r.top > innerHeight) return;
  for (const x of [e, ...e.querySelectorAll("[id],[data-v],[data-key]")]) { x.removeAttribute("id"); x.removeAttribute("data-v"); x.removeAttribute("data-key"); }
  const g = h("div", { class: "ghost", "aria-hidden": "true", style: { left: `${r.left}px`, top: `${r.top}px`, width: `${r.width}px`, height: `${r.height}px` } }, e);
  g.inert = true; document.body.append(g); const a = play(g, frames, ms, { easing: "cubic-bezier(.3,0,.6,1)", fill: "forwards" }); a ? a.onfinish = () => g.remove() : g.remove();
}
/// The parts of a page that arrive one after the other.
const pieces = p => [...p.children].flatMap(e => e.matches(".stack,.grid:not(.card),.paths") ? pieces(e) : e);
const met = new WeakSet(), coming = new IntersectionObserver(list => {
  let k = 0; for (const x of list) if (x.isIntersecting) { coming.unobserve(x.target); enter(x.target, k++, "translate3d(0,34px,0) scale(.982)"); }
}, { rootMargin: "0px 0px 60px 0px" });
function enter(e, k, from) {
  const delay = Math.min(k, 9) * 48;
  play(e, [{ transform: from }, { transform: "none" }], 980, { delay, fill: "backwards" });
  play(e, [{ opacity: 0 }, { opacity: 1 }], 460, { delay, fill: "backwards", easing: "cubic-bezier(.3,.1,.4,1)" });
}
/// `way`: -1 or 1 for a neighbour in the menu, 2 for something inside, -2 for the way back, 0 for the first page.
function arrive(way) {
  const p = document.querySelector("#main > .page"); if (!p) return;
  const from = Math.abs(way) === 1 ? `translate3d(${way * 30}px,10px,0)` : way === 2 ? "translate3d(0,30px,0) scale(.965)" : way === -2 ? "translate3d(0,-14px,0) scale(1.018)" : "translate3d(0,26px,0) scale(.985)";
  let k = 0;
  for (const e of pieces(p)) {
    if (met.has(e)) continue; met.add(e);
    if (way == null) { enter(e, 0, "translate3d(0,18px,0) scale(.96)"); continue; }
    if (e.getBoundingClientRect().top < innerHeight) enter(e, k++, from); else coming.observe(e);
  }
}
/// What stays on the page glides to its new place; what was removed fades away.
const MOVES = ".card[data-key],.row-w[data-key],.mem[data-key],.at[data-key]";
const where = root => new Map([...root.querySelectorAll(MOVES)].map(e => [e, { x: e.offsetLeft, y: e.offsetTop, r: null }]));
function glide(old, root) {
  for (const [e, o] of old) {
    if (!e.isConnected) { if (e.matches(".card")) ghost(e, o.r, [{ opacity: 1 }, { opacity: 0, transform: "scale(.94)" }], 300); continue; }
    if (Math.abs(e.offsetLeft - o.x) < 1 && Math.abs(e.offsetTop - o.y) < 1) continue;
    e.gliding?.cancel(); const r = e.getBoundingClientRect(), x = o.r.left - r.left, y = o.r.top - r.top;
    if (Math.abs(y) < 1400) e.gliding = play(e, [{ transform: `translate3d(${x}px,${y}px,0)` }, { transform: "none" }], 760);
  }
}

/// One clock for all springs.
const springs = new Set(); let beat = 0;
function spin(time) {
  const dt = Math.min((time - beat) / 1000, .05); beat = time;
  for (const s of springs) if (!s(dt)) springs.delete(s);
  if (springs.size) requestAnimationFrame(spin);
}
function wake(s) { if (!springs.size) { beat = performance.now(); requestAnimationFrame(spin); } springs.add(s); }
/// Moves `s.p` toward `to`; `s.v` is its speed.
function pull(s, to, k, c, dt) { for (let left = dt; left > 0; left -= 1 / 240) { const q = Math.min(left, 1 / 240); s.v += ((to - s.p) * k - s.v * c) * q; s.p += s.v * q; } }

/// Tunnels that came up a moment ago; their pages and cards show it.
const joined = new Set();
function join(id) { if (joined.has(id)) return; joined.add(id); setTimeout(() => { joined.delete(id); draw(); }, 3400); }
function arrivals(old, now) {
  if (now.at - old.at > 30) return;
  for (const t of now.tunnels) {
    const was = old.tunnels.find(x => x.id === t.id); if (t.state !== "connected" || was?.state === "connected" || was?.state === "unknown") continue;
    join(t.id); if (!(page === "tunnels" && child === t.id) && !document.querySelector(".launch")) toast(`${t.name} is connected`, "good");
  }
  const up = j => { const x = j?.transports?.find(x => x.status === "running"); return x && ["connected", "testing"].includes(x.stage) ? x.transport : null; };
  if (up(now.job) && up(now.job) !== up(old.job)) { joined.delete("job"); join("job"); }
}
/// The way between the two servers of a tunnel. It draws itself together when the tunnel comes up.
const bridge = ({ phase, moves, joined: on, word, a, b, say, only = "", tx, rx }) => { const end = ([role, addr, sub]) => h("div", {}, role, h("b", {}, addr), sub && h("small", {}, sub));
  return h("section", { class: `card path ${phase}`, "aria-label": "Connection path" },
    h("div", { class: "flow", "data-phase": phase || "up", "data-word": word, "data-met": on && !phase ? 1 : null, "data-tx": !moves || only === "downs" ? 0 : tx ?? 2e6, "data-rx": !moves || only === "ups" ? 0 : rx ?? 2e6 }, h("canvas", { class: "fib", "data-keep": 2, "aria-hidden": "true" })),
    h("div", { class: "sides" }, end(a), h("div", { class: "dur", role: "status" }, say), end(b))); };
/// Numbers run to their new value with the speed they have.
const FMT = { rate: v => mbps(v), line: v => [rate(v)], pct: v => [`${Math.round(v)}%`], mb: v => Mb(v).split(" ") };
const shown = (e, v) => { const [a, b] = FMT[e.dataset.f](v), s = a + "|" + b; if (e.said === s) return; e.said = s; e.replaceChildren(a, b ? h("small", {}, " " + b) : ""); };
const num = (v, f) => { if (v == null) return "–"; const e = h("span", { class: "num", "data-v": v, "data-f": f, "data-keep": 1 }); shown(e, v); return e; };
function counts() {
  for (const e of document.querySelectorAll("[data-v]")) {
    const to = Number(e.dataset.v), s = e.spring; if (s && s.to === to) continue;
    if (!s || calm.matches) { e.spring = { p: to, v: 0, to }; if (s) shown(e, to); continue; }
    s.to = to; s.run ||= dt => { pull(s, s.to, 30, 11, dt); const near = Math.abs(s.to - s.p) <= Math.abs(s.to) * 4e-4 + 1e-3; if (near) { s.p = s.to; s.v = 0; } if (e.isConnected) shown(e, Math.max(0, s.p)); return !near && e.isConnected; };
    wake(s.run);
  }
}
/// The mark behind a chosen button. Its front edge leaves first and the other one follows, like a drop.
function flowTo(i, p) {
  i.style.opacity = p ? 1 : 0; if (!p) return;
  const l = p.offsetLeft, r = l + p.offsetWidth, t = p.offsetTop; let s = i.drop; if (!r) return;
  const put = () => { i.style.transform = `translate3d(${s.l.p}px,${s.t.p}px,0)`; i.style.width = `${Math.max(8, s.r.p - s.l.p)}px`; };
  i.style.height = `${p.offsetHeight}px`;
  if (!s || calm.matches || s.host !== i.parentNode.clientWidth) { s = i.drop = { l: { p: l, v: 0 }, r: { p: r, v: 0 }, t: { p: t, v: 0 }, to: [l, r, t], host: i.parentNode.clientWidth }; put(); return; }
  if (s.to[0] === l && s.to[1] === r && s.to[2] === t) return;
  s.right = l > s.to[0]; s.to = [l, r, t];
  s.run ||= dt => { const [a, b, y] = s.to, lead = [430, 35], tail = [170, 23]; pull(s.l, a, ...(s.right ? tail : lead), dt); pull(s.r, b, ...(s.right ? lead : tail), dt); pull(s.t, y, 300, 34, dt);
    const go = Math.abs(a - s.l.p) + Math.abs(b - s.r.p) + Math.abs(y - s.t.p) > .15 || Math.abs(s.l.v) + Math.abs(s.r.v) > 4; if (!go) { s.l.p = a; s.r.p = b; s.t.p = y; } put(); return go && i.isConnected; };
  wake(s.run);
}
function slide() { for (const i of document.querySelectorAll(".dock .ind,.seg .ind")) flowTo(i, i.parentNode.querySelector(".picked,[aria-pressed=true]")); }
addEventListener("resize", () => me && slide());
document.addEventListener("click", () => requestAnimationFrame(slide));
// Phones show the pressed state of a button only when somebody listens for touches.
document.addEventListener("touchstart", () => { }, { passive: true });
/// The small bars of a port move on like paper in a recorder.
let printed = 0;
function printer() {
  if (!S || S.at === printed) return; const step = Math.min(S.at - printed, 3); printed = S.at;
  for (const e of document.querySelectorAll(".sparkin")) { const w = e.children[1] ? e.children[1].offsetLeft - e.children[0].offsetLeft : 0; if (w) { e.paper?.cancel(); e.paper = play(e, [{ transform: `translate3d(${w}px,0,0)` }, { transform: "none" }], 1000 * step, { easing: "linear" }); } }
}

/// The way between the two servers, the same drawing as on abolbolbol.site: threads leave Iran,
/// gather into one tunnel, reach the other server, and the seal confirms them. `p` is the moment
/// of that story. It waits before the seal until the server really reports the connection, and it
/// runs backwards when the connection is lost.
const SHY = [255, 154, 82], PACK = [255, 170, 160], TAU = Math.PI * 2, INK = [244, 244, 241], CARD = [17, 17, 19], AC = [255, 64, 54];
const rgba = (c, a) => `rgba(${c[0]},${c[1]},${c[2]},${Math.max(0, Math.min(1, a)).toFixed(3)})`;
const cl = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v)), mx = (a, b, t) => a + (b - a) * t;
const ss = (a, b, v) => { const t = cl((v - a) / (b - a)); return t * t * t * (t * (t * 6 - 15) + 10); };
const pop = t => t <= 0 ? 0 : 1 - Math.exp(-6.5 * t) * Math.cos(10 * t);
const disc = (x, a, b, r) => { x.beginPath(); x.arc(a, b, Math.max(0, r), 0, TAU); };
const crowd = v => v > 0 ? Math.min(1, .25 + .75 * Math.max(0, Math.log10(v / 1e4)) / 4.2) : 0;
function light(x, w0, w1, at, len, col, a, wd, back) {
  if (a < .01 || at < -.02 || at > 1 + len) return;
  const g = x.createLinearGradient(w0, 0, w1, 0), s = back ? -1 : 1, S = [[at - s * len, 0], [at - s * len * .45, a * .28], [at, a], [at + s * .034, 0]]; if (back) S.reverse();
  for (const [p, v] of S) g.addColorStop(cl(p), rgba(col, p < 0 || p > 1 ? 0 : v));
  x.strokeStyle = g; x.globalAlpha = .16; x.lineWidth = wd * 3.6; x.stroke(); x.globalAlpha = 1; x.lineWidth = wd; x.stroke();
}
const HOLD = 3, LOOSE = 1.9;
function threads(cv, time) {
  const box = cv.parentNode, w = cv.clientWidth, h = cv.clientHeight, see = box.getBoundingClientRect(); if (!w || see.bottom < -20 || see.top > innerHeight + 20) return;
  const phase = box.dataset.phase, word = (box.dataset.word || "").toUpperCase(), up = phase === "up", down = phase === "down"; let s = cv.sim;
  if (!s) s = cv.sim = { at: time, p: up && !box.dataset.met ? 40 : down ? LOOSE : 0, full: down ? 1 : 0, dim: down ? 1 : 0, load: [0, 0], word };
  const dt = Math.min((time - s.at) / 1000, .05), dpr = Math.min(devicePixelRatio || 1, 2.5), still = calm.matches, near = k => 1 - Math.exp(-dt * k); s.at = time;
  if (s.word !== word) { if (!up) { s.p = 0; s.full = 0; } s.word = word; }
  if (still) s.p = up ? 40 : down ? LOOSE : HOLD;
  else if (up) s.p += dt * (s.p < HOLD ? 1.7 : 1);
  else { const to = down ? LOOSE : HOLD; if (s.p > to + .01) s.p = Math.max(to, Math.min(s.p, 7.6) - dt * 5); else s.p = Math.min(to, s.p + dt * 1.25); }
  if (down) s.full = 1; s.dim += ((down ? 1 : 0) - s.dim) * near(4);
  [box.dataset.tx, box.dataset.rx].forEach((v, k) => s.load[k] += (crowd(Number(v)) - s.load[k]) * near(1.6));
  if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) { cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr); }
  const x = cv.getContext("2d"); x.setTransform(dpr, 0, 0, dpr, 0, 0); x.clearRect(0, 0, w, h); x.lineCap = x.lineJoin = "round";
  const p = s.p, t = still ? 4 : time / 1000, narrow = w < 620, N = narrow ? 11 : 13, spread = Math.min(h * .33, narrow ? 72 : 96), cy = spread + 22, x0 = narrow ? 32 : Math.max(60, w * .085), x1 = w - x0, R = narrow ? 9 : 12, pale = 1 - .55 * s.dim;
  const tight = ss(1.5, 3.7, p), sheath = ss(3.3, 4.6, p), c = p - 4.75, flow = ss(5.6, 7, p), a0 = narrow ? .34 : .37, P = 64, turns = narrow ? 13 : 20;
  const mid = u => ss(a0 - .25, a0 + .01, u) * (1 - ss(1 - a0 - .01, 1 - a0 + .25, u)), eye = u => { const v = (u < .5 ? u : 1 - u) / (a0 + .015); return v >= 1 ? 0 : Math.sin(Math.PI * v ** .92) ** 1.7; };
  for (let i = 0; i < N; i++) {
    const q = (i - (N - 1) / 2) / ((N - 1) / 2), front = Math.max(s.full, ss(.05 + Math.abs(q) * .35, 2.7 + Math.abs(q) * .3, p)), ph = i * TAU / N; if (front <= .001) continue;
    const pts = [];
    for (let k = 0; k <= P; k++) {
      const u = front * k / P, M = mid(u), E = eye(u), free = (1 - tight) * (q * spread * .62 + Math.sin(u * 7 + t * 1.25 + i * .9) * 13), braid = tight * R * Math.sin(ph + (u - .5) * turns - t * 1.1);
      const sway = Math.sin(t * .85 + i * 1.15 + u * 5) * 5 * E, tip = (1 - s.full) * (1 - ss(2.4, 3, p)) * Math.exp(-(front - u) * 7) * Math.sin(t * 2.3 + i * 1.7) * 11 * ss(0, .3, front);
      const d = Math.abs(u - .5) - c * .3, hit = c > 0 && c < 6 ? Math.exp(-c * 1.15) * Math.exp(-((d / .055) ** 2)) * 24 * (q || .12) : 0;
      pts.push(mx(x0, x1, u), cy + q * spread * E + M * (free + braid) + sway + tip + hit);
    }
    x.beginPath(); x.moveTo(pts[0], pts[1]); for (let k = 2; k < pts.length - 2; k += 2) x.quadraticCurveTo(pts[k], pts[k + 1], (pts[k] + pts[k + 2]) / 2, (pts[k + 1] + pts[k + 3]) / 2); x.lineTo(pts.at(-2), pts.at(-1));
    const met = ss(0, .7, c), wire = INK.map((v, k) => Math.round(mx(v, AC[k], met))), g = x.createLinearGradient(x0, 0, x1, 0), G = narrow ? 20 : 30;
    for (let k = 0; k <= G; k++) { const u = k / G, z = Math.cos(ph + (u - .5) * turns - t * 1.1); g.addColorStop(u, rgba(wire, pale * mx(.5, 1, met) * mx(1, .6 + .5 * z, mid(u) * tight))); }
    x.strokeStyle = g; x.lineWidth = 2 - Math.abs(q) * .3; x.stroke(); if (still) continue;
    const go = (...a) => light(x, x0, x1, ...a);
    if (p < 3.3 && !s.full) go(front, .16, INK, .95 * (1 - ss(2.7, 3.2, p)), 2.3);
    // nobody has answered yet: calls go out again and again
    const ask = phase === "connecting" ? ss(2.4, 3, p) * (1 - ss(3.05, 3.4, p)) : 0; if (ask > .01) go((t * .5 + i * .37) % 1.7, .3, i % 3 ? INK : AC, ask * .85, 2.2);
    const back = (p - 3.05 - Math.abs(q) * .12) / .85; if (back > 0 && back < 1.3) go(1 - back, .3, AC, .95, 2.4, true);
    if (c > 0 && c < 1.9) for (const bk of [false, true]) go(.5 + (bk ? -1 : 1) * c * .42, .2, INK, (1 - ss(.9, 1.7, c)) * .95, 3, bk);
    if (flow > .01) { const own = (i * 5 % N) / N, out = cl((s.load[0] - own) * 4) * flow, inn = cl((s.load[1] - own) * 4) * flow, v = .24 + (i % 3) * .035; go((t * v + i * .37) % 1.35 - .05, .22, PACK, out, 2.6); if (i % 2) go(1.05 - (t * v * .86 + i * .61) % 1.35, .22, INK, inn, 2.6, true); }
  }
  // the wall of the tunnel closes from both ends
  const ta = mx(x0, x1, a0), tb = mx(x0, x1, 1 - a0), H = R + (narrow ? 13 : 17);
  if (sheath > .001) {
    x.save(); x.lineCap = "butt"; x.lineWidth = 1.8; x.strokeStyle = rgba(INK, .8); const full = (tb - ta) / 2 - H + H * Math.PI / 2; x.setLineDash([full * sheath, full * 3]);
    for (const [e, k] of [[ta, 1], [tb, -1]]) for (const v of [-1, 1]) { x.beginPath(); x.moveTo(e, cy); x.arcTo(e, cy + v * H, e + k * H, cy + v * H, H); x.lineTo((ta + tb) / 2, cy + v * H); x.stroke(); }
    x.setLineDash([]); x.fillStyle = rgba(INK, .045 * sheath); x.beginPath(); x.roundRect(ta, cy - H, tb - ta, H * 2, H); x.fill(); x.restore();
  }
  // the servers
  for (const [ex, k] of [[x0, pop(p * 1.4 + s.full)], [x1, pop(p * 1.4 - .5 + s.full)]]) {
    if (k <= 0) continue; const b = (t * .5 + (ex === x0 ? 0 : .5)) % 1, call = Math.max(flow * .8, phase === "connecting" ? 1 : 0);
    if (!still) { x.strokeStyle = rgba(AC, (1 - b) ** 2 * .5 * call); x.lineWidth = 1.5; disc(x, ex, cy, 9 + b * 16); x.stroke(); }
    x.fillStyle = rgba(CARD, 1); x.strokeStyle = rgba(INK, pale); x.lineWidth = 2; disc(x, ex, cy, 8 * k); x.fill(); x.stroke(); x.fillStyle = down ? rgba([92, 92, 98], 1) : rgba(AC, 1); disc(x, ex, cy, 3.6 * k); x.fill();
  }
  // the seal
  const cx = w / 2, fs = narrow ? 25 : 32;
  if (c > 0) {
    const RR = narrow ? 25 : 31, small = ss(2.4, 3.3, c), r = RR * mx(1, .5, small) * pop(c);
    for (const d of [.05, .3]) { const q = (c - d) / 1.5; if (q > 0 && q < 1) { x.strokeStyle = rgba(AC, (1 - q) ** 2 * .8); x.lineWidth = 2.4 * (1 - q) + .4; disc(x, cx, cy, RR + (1 - (1 - q) ** 3) * spread * .95); x.stroke(); } }
    const fd = 1 - ss(.5, 1.05, c); if (fd > 0) { x.strokeStyle = rgba(AC, fd); x.lineWidth = 2.6; x.beginPath(); x.arc(cx, cy, RR + 9 + (1 - fd) * 16, -Math.PI / 2, -Math.PI / 2 + TAU * ss(0, .5, c)); x.stroke(); }
    for (let i = 0; i < 26; i++) { const q = (c - .2 - (i % 4) * .035) / (.75 + (i % 3) * .22); if (q <= 0 || q >= 1) continue; const an = i / 26 * TAU + (i % 2) * .09, d0 = RR + 10 + (1 - (1 - q) ** 3) * (34 + i * 37 % 40), ln = 12 * (1 - q); x.strokeStyle = rgba(i % 3 ? AC : INK, (1 - q) * .95); x.lineWidth = 2; x.beginPath(); x.moveTo(cx + Math.cos(an) * d0, cy + Math.sin(an) * d0); x.lineTo(cx + Math.cos(an) * (d0 + ln), cy + Math.sin(an) * (d0 + ln)); x.stroke(); }
    { const gl = x.createRadialGradient(cx, cy, 0, cx, cy, RR * 3.2); gl.addColorStop(0, rgba(AC, .3 * Math.exp(-c * 1.1) + .035 * (1 + Math.sin(t * 2.4)) * flow)); gl.addColorStop(1, rgba(AC, 0)); x.fillStyle = gl; disc(x, cx, cy, RR * 3.2); x.fill(); }
    x.fillStyle = rgba(CARD, 1); disc(x, cx, cy, r + 4.5 * cl(r / 10)); x.fill(); x.fillStyle = rgba(AC, 1); disc(x, cx, cy, r); x.fill();
    if (flow > .02 && !still) { x.strokeStyle = rgba(INK, .7 * flow * (.35 + .65 * Math.max(...s.load))); x.lineWidth = 1.6; for (const k of [0, Math.PI]) { x.beginPath(); x.arc(cx, cy, r + 8, t * 1.1 + k, t * 1.1 + k + 1.05); x.stroke(); } }
    const m = ss(.22, .72, c), A = [cx - r * .42, cy + r * .04], B = [cx - r * .1, cy + r * .36], C1 = [cx + r * .46, cy - r * .32], q = cl((m - .36) / .64); x.strokeStyle = "#050506"; x.lineWidth = r * .13; if (m > 0) { x.beginPath(); x.moveTo(...A); const f = cl(m / .36); x.lineTo(mx(A[0], B[0], f), mx(A[1], B[1], f)); if (q > 0) x.lineTo(mx(B[0], C1[0], q), mx(B[1], C1[1], q)); x.stroke(); }
  }
  // the name of the protocol: faint while it is only wanted, bright when it holds
  if (word) {
    x.font = `560 ${fs}px "Onest Variable", system-ui, sans-serif`; x.textAlign = "left"; x.textBaseline = "alphabetic";
    let gap = fs * mx(.05, .13, ss(.3, 1.9, c)), ws = [...word].map(l => x.measureText(l).width), tw = ws.reduce((a, b) => a + b, 0) + gap * (word.length - 1); const k = Math.min(1, (w - 44) / tw); let px = cx - tw * k / 2;
    const wait = mx(.45, .3, s.dim) * ss(.3, 1.4, p + s.full * 2); x.save(); x.translate(0, h - 12);
    [...word].forEach((l, i) => { const f = ss(0, .55, c - .42 - i * .055), sh = c > 1.3 && !still && c < 7 ? Math.exp(-((((c * .55 - .75) % 2.2) * 7 - i) ** 2) * .7) : 0; x.fillStyle = rgba(INK.map((v, j) => Math.round(mx(v, AC[j], sh))), Math.max(wait, f)); x.save(); x.translate(px, -7 * Math.sin(Math.PI * f)); x.scale(k, k); x.fillText(l, 0, 0); x.restore(); px += (ws[i] + gap) * k; });
    x.restore();
  }
}
addEventListener("resize", () => me && slide());
// ---------------------------------------------------------------- servers
/// The server of this panel is an Iran server like the others; its number is 0.
const NEED = 5, fits = x => x.online && x.api >= NEED;
const local = () => ({ id: 0, name: S.hostname, role: "iran", online: true, api: NEED, load: S.server, address: D.settings?.address || "This server", accel: S.accel.state, info: { kernel: S.accel.kernel, version: S.version } });
const servers = role => [local(), ...S.nodes.filter(x => !x.revoked)].filter(x => !role || x.role === role);
const server = id => servers().find(x => String(x.id) === String(id));
const late = l => !l?.at || S.at - l.at > 45;
const inView = t => V.server === "" || String(t.iran?.id) === V.server || String(t.node?.id) === V.server;
const tunnels = () => S.tunnels.filter(inView);
const inViewServers = () => servers().filter(x => V.server === "" || String(x.id) === V.server);
/// Name, percent or null, and what it means. A missing or old report has no value.
function resources(x) {
  const l = x.load || {}, old = !x.online || late(l), when = l.at || x.seen, away = when ? `Last report ${stamp(when)}` : "No report yet";
  const part = (name, used, total, zero) => old || total == null ? [name, null, away] : total ? [name, 100 * used / total, `${size(used)} of ${size(total)}`] : [name, null, zero];
  return [["CPU", old || l.cpu_percent == null ? null : l.cpu_percent, old || l.cpu_percent == null ? away : plural(l.cpus || 1, "core")], part("RAM", l.memory_used, l.memory_total), part("Disk", l.disk_used, l.disk_total), part("Swap", l.swap_used, l.swap_total, "None on this server")];
}
const mini = x => h("div", { class: "mini" }, resources(x).map(([name, v, sub]) => h("div", { class: "r" }, h("span", {}, name), h("span", { class: "bar", role: "meter", "aria-label": `${name} of ${x.name}`, "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": v == null ? null : Math.round(v), "aria-valuetext": v == null ? "not available" : null }, h("i", { style: { width: `${v == null ? 0 : Math.min(v, 100)}%` } })), h("span", { class: "mono" }, v == null ? "–" : `${Math.round(v)}%`), h("small", {}, sub))));

const VIEW = {};
// ---------------------------------------------------------------- overview
const recents = new Map();
const scopeKey = id => id === "" ? "fleet" : id === "0" ? "server" : "node:" + id;
/// What the live report said in the last minutes; for the chart and the small bars of the ports.
/// Packets per second of every IP tunnel, from two samples of its own interface. A counter
/// that went back (the interface was made anew) starts over instead of showing a jump.
const PPS = new Map(), num0 = x => Math.round(x).toLocaleString("en-US");
function countPackets() {
  for (const t of S.tunnels) { const c = t.counters, was = PPS.get(t.id); if (!t.direct || c?.rx_packets == null || !t.sampled || was?.at === t.sampled) continue;
    const s = t.sampled - (was?.at ?? 0), ok = was && s > 0 && s < 60 && c.rx_packets >= was.rx && c.tx_packets >= was.tx, rx = ok ? (c.rx_packets - was.rx) / s : null, tx = ok ? (c.tx_packets - was.tx) / s : null;
    PPS.set(t.id, { at: t.sampled, rx: c.rx_packets, tx: c.tx_packets, now: ok ? [rx, tx] : null, top: ok ? [Math.max(rx, was.top?.[0] || 0), Math.max(tx, was.top?.[1] || 0)] : was?.top }); }
}
function remember() {
  const put = (k, x, most) => { const l = recents.get(k) || []; if (l.at(-1)?.at === S.at) l.pop(); l.push({ at: S.at, rx: x.rx_rate, tx: x.tx_rate }); while (l.length > most) l.shift(); recents.set(k, l); };
  put("fleet", S, 330); put("server", S.host, 330); for (const x of S.nodes) if (x.online) put("node:" + x.id, x, 330);
  for (const t of S.tunnels) for (const r of t.rules || []) put(`rule:${t.id}/${r.id}`, r, 24);
}
const loaded = new Set();
async function loadRecent() {
  const k = scopeKey(V.server); if (loaded.has(k)) return; loaded.add(k);
  try { const r = await api(`history?scope=${k}&minutes=5`, undefined, true), l = recents.get(k) || [], first = l[0]?.at ?? Infinity; recents.set(k, [...points(r).filter(p => p.at < first - 1).map(p => ({ at: p.at, rx: p.rx, tx: p.tx })), ...l]); draw(); } catch { loaded.delete(k); }
}
const ends = t => `${t.iran?.name || "?"} – ${t.node?.name || "other server"}`;
const originWord = t => t.origin === "cli" ? "Made by CLI" : t.origin === "panel" ? "Made in panel" : null;
const rtt = v => v == null ? "–" : `${fix(v, v < 10 ? 1 : 0)} ms`;
const streams = t => n(t.tcp) + n(t.udp);
/// Kernel settings that hold connections back on long paths. TITAN never changes them by itself.
const slow = x => { const l = x.load || {}; return [l.congestion && !/^bbr/.test(l.congestion) && ["Speed control of TCP", `${l.congestion}: every lost packet slows a connection down for a while`], l.rmem_max != null && l.rmem_max < 4194304 && ["Largest receive buffer", `${size(l.rmem_max)}: too small for fast connections over a long way`], l.wmem_max != null && l.wmem_max < 4194304 && ["Largest send buffer", `${size(l.wmem_max)}: too small for fast connections over a long way`]].filter(Boolean); };
const hushKey = x => "titan-hush-" + x.id, hushed = x => { try { return localStorage.getItem(hushKey(x)) === slow(x).map(s => s[1].split(":")[0]).join(); } catch { return false; } };
const fixSlow = x => dialog("", async (d, shut) => {
  const why = kv(slow(x)), later = btn("Leave it", () => { try { localStorage.setItem(hushKey(x), slow(x).map(s => s[1].split(":")[0]).join()); } catch { } shut(); draw(); });
  const show = p => { const rows = p?.rows.filter(r => r.change) || [], go1 = btn("Fix it", async () => { const r = await run(d, go1, () => api(`servers/${x.id}/system`, { do: "apply", profile: "fast" })); if (r) finish(d, shut, r[0].left_out?.length ? `Done. Not possible on this kernel: ${r[0].left_out.map(l => l.key).join(", ")}` : "Done. It can be taken back under System"); }, "p", { disabled: !p });
    d.fill(headOf(`Settings of ${x.name}`, "They matter for every program that sends to users or between the servers."), h("div", { class: "d-body" }, why, h("p", { class: "note", style: { margin: "14px 0" } }, "The profile Fast changes them for the whole server. The present values are kept, and one click under System brings them back."), p ? h("details", {}, h("summary", {}, `What changes: ${plural(rows.length, "setting")}`), h("div", { class: "stack", style: { gap: "4px", "padding-top": "8px" } }, rows.map(r => h("div", { class: "mono sm brk" }, `${r.key}: ${r.current ?? "–"} → ${r.proposed}`)))) : h("div", { class: "skel", style: { height: "40px" } })), foot(later, go1)); };
  show(); try { const p = await api(`servers/${x.id}/system`, { do: "preview", profile: "fast" }); if (d.isConnected) show(p); } catch (e) { toast(e.message, "bad"); }
});
/// What is not as it should be, with the page that explains it.
function attention() {
  const out = [];
  for (const t of tunnels()) if (t.state !== "connected") out.push(["Tunnel", t.name, stateOf(t)[1], stateOf(t)[0], () => go("tunnels", t.id), "t" + t.id]);
  for (const r of rules()) if (inView(r.t) && ["bad", "warn"].includes(HEALTH[r.health]?.[0])) out.push(["Port", `${parts(r.ports).listen}/${protoOf(r)}`, HEALTH[r.health][1], HEALTH[r.health][0], () => go("ports", r.t.id), "p" + r.key]);
  for (const x of inViewServers()) if (!x.online) out.push(["Node", x.name, `Offline, seen ${ago(x.seen)}`, "bad", () => go("nodes", x.id), "n" + x.id]);
  const held = inViewServers().filter(x => x.online && slow(x).length && !hushed(x)); if (held.length) out.push(["System", held[0].name + (held.length > 1 ? ` and ${held.length - 1} more` : ""), "Kernel settings hold the speed back", "warn", () => fixSlow(held[0]), "kern"]);
  for (const g of S.balancers || []) if (fallNow(g) && (V.server === "" || String(g.iran?.id) === V.server || g.members.some(m => String(m.node?.id) === V.server))) out.push(["Fallback", fallNow(g).replace(/\.$/, ""), "", "warn", () => go("balancers"), "fall" + g.id]);
  for (const a of S.attention) if (a.page === "logs" || (a.page === "nodes" && !a.text.includes(" is offline"))) out.push(["System", a.text, "", a.level, () => go(a.page), a.text]);
  return out;
}
VIEW.dashboard = () => {
  const all = V.server === "", x = all ? local() : server(V.server), sum = all ? S : x.id === 0 ? S.host : x, mine = tunnels(), off = !x.online, ns = inViewServers(), rl = rules().filter(r => inView(r.t));
  const up = mine.filter(t => t.state === "connected"), on = ns.filter(s => s.online).length, good = rl.filter(r => ["working", "ready"].includes(r.health)).length;
  const known = sum.rx != null, total = known ? size(n(sum.rx) + n(sum.tx)).split(" ") : ["–", ""], flat = !n(sum.rx_rate) && !n(sum.tx_rate) && !(recents.get(scopeKey(V.server)) || []).some(p => p.at > S.at - 120 && (n(p.rx) || n(p.tx))), at = attention();
  const pulse = (id, ic, name, k, of, word) => h("a", { href: "#" + id }, h("span", {}, icon(ic), name), h("b", {}, k, h("small", {}, ` / ${of}`)), h("em", {}, word));
  const speeds = up.map(t => t.rtt).filter(v => v != null), links = up.map(t => t.links).filter(v => v != null);
  const big = (name, c, v) => h("span", { class: "lgd", style: { "--c": c } }, h("span", { class: "nm1" }, name), mono(off ? "–" : num(v, "line")));
  return [
    h("div", { class: "summit", "data-key": "summit" }, h("div", {}, h("h1", { tabindex: -1 }, "Overview"), h("p", {}, !at.length && lamp("good"), at.length ? `${plural(at.length, "thing")} ${at.length === 1 ? "needs" : "need"} attention` : "Everything is up")),
      h("div", { class: "quick" }, servers("foreign").length > 0 && btn("Find the best tunnel", () => findTunnel()), plus("New tunnel", () => newTunnel()))),
    h("div", { class: "stack", "data-key": "stack" },
      at.length > 0 && h("section", { class: "card", "data-key": "attention", "aria-label": "Needs attention" }, h("div", { class: "rows" }, at.slice(0, 12).map(([type, name, text, kind, f, key]) => h("button", { class: "at", "data-key": key, onclick: f }, lamp(kind), h("span", { class: "ty" }, type), h("span", { class: "brk" }, name), h("span", { class: "s" }, text))))),
      !servers("foreign").length && h("section", { class: "card", "data-key": "first" }, empty("Connect a foreign server", "A tunnel links one Iran server with one foreign server. One command on the foreign server pairs it with this panel.", plus("Add node", () => addNode("foreign")), "globe")),
      h("div", { class: "pulse", "data-key": "pulse" }, pulse("tunnels", "tun", "Tunnels", up.length, mine.length, "active"), pulse("nodes", "node", "Nodes", on, ns.length, "online"), pulse("ports", "port", "Ports", good, rl.length, "open")),
      h("div", { class: "polar", "data-key": "polar" }, h("section", { class: "card live", "aria-label": "Live throughput" }, h("div", { class: "lh" }, big("Up", "#ff4036", sum.tx_rate), big("Down", "#85858c", sum.rx_rate)),
        h("div", { class: "cv" }, h("canvas", { id: "chart", "data-keep": 1, tabindex: 0, role: "img", "aria-label": "Throughput over the last two minutes. Use the left and right arrow keys to inspect. The page Bandwidth & Traffic has a table." }), h("div", { class: `idle ${flat ? "on" : ""}` }, off ? "No report: this server is offline." : "Nothing is passing through the tunnels right now."), h("div", { class: "tip", id: "tip", "data-keep": 1 })))),
      h("div", { class: "grid two1", "data-key": "lists" },
        h("section", { class: "card sumc", "data-key": "traffic", "aria-label": "All-time traffic" }, h("div", { class: "cap" }, "All-time traffic"), h("div", { class: "big", style: { margin: "6px 0 14px" }, title: all && S.since ? `Counted since ${day(S.since)}. Every tunnel counts once, at its Iran end.` : null }, total[0], h("small", {}, total[1])),
          kv([["Sent", known ? size(sum.tx) : "–"], ["Received", known ? size(sum.rx) : "–"], ["Round trip", speeds.length ? rtt(speeds.reduce((a, b) => a + b, 0) / speeds.length) : "–"], ["Users connected", off || (!up.length && mine.some(t => t.state === "unknown")) ? "–" : up.reduce((a, t) => a + streams(t), 0)]])),
        h("section", { class: "card", "data-key": "host", "aria-label": `Resources of ${x.name}` }, h("h2", {}, x.name), mini(x),
          h("button", { type: "button", class: "txt more1", "aria-expanded": String(open.has("host")), onclick: () => toggle("host") }, "Details ", chev(14)),
          within("host", () => h("div", { style: { "padding-top": "6px" } }, kv([["Uptime", off || late(x.load) || x.load?.uptime == null ? "–" : span(x.load.uptime)], ["Links between servers", links.length ? links.reduce((a, b) => a + b, 0) : "–"], ["Address", mono(x.address)], ["Role", x.role === "iran" ? "Iran" : "Foreign"], x.info?.os && ["System", x.info.os], ["Kernel", x.info?.kernel && mono(x.info.kernel)], ["Accelerator", accelDot(x.accel)], ["TITAN", x.info?.version && mono(x.info.version)]])))))),
  ];
};
const flow = t => t.rx_rate == null ? "–" : `↓ ${rate(t.rx_rate)}  ↑ ${rate(t.tx_rate)}`;

/// The live chart. The paper moves with the clock, not with the reports: it runs about one report
/// behind, so the next value is known when the line gets there. The curve never leaves the range
/// between two values, so that it shows no peak that was not measured.
const L1 = { max: 0, at: null, last: 0, end: 0, hx: null, sets: new Map() };
function smooth(r) {
  const d = [], m = [];
  for (let i = 0; i < r.length - 1; i++) d.push((r[i + 1][1] - r[i][1]) / Math.max(1e-6, r[i + 1][0] - r[i][0]));
  for (let i = 0; i < r.length; i++) { const a = d[i - 1], b = d[i]; m.push(a == null ? b || 0 : b == null ? a : a * b <= 0 ? 0 : 2 * a * b / (a + b)); }
  return m;
}
function heightAt(r, m, x) {
  let i = r.findIndex(p => p[0] >= x); if (i < 0) return r.at(-1)[1]; if (i === 0) return r[0][1];
  const [x0, y0] = r[i - 1], [x1, y1] = r[i], w = x1 - x0 || 1, t = (x - x0) / w, u = t * t, c = u * t;
  return (2 * c - 3 * u + 1) * y0 + (c - 2 * u + t) * w * m[i - 1] + (3 * u - 2 * c) * y1 + (c - u) * w * m[i];
}
function live(time) {
  requestAnimationFrame(live); if (document.hidden) return;
  const door = document.querySelector(".login .fib"); if (door) { threads(door, time); slingAt?.frame(time); }
  if (!S) return;
  for (const c of document.querySelectorAll("#app .fib, .launch .fib")) threads(c, time);
  const cv = document.getElementById("chart"); if (!cv) return;
  const dt = Math.min((time - L1.last) / 1000, .1); L1.last = time;
  const w = cv.clientWidth, hh = cv.clientHeight, dpr = Math.min(devicePixelRatio || 1, 2.5), box = cv.getBoundingClientRect(); if (!w || box.bottom < 0 || box.top > innerHeight) return;
  if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(hh * dpr)) { cv.width = Math.round(w * dpr); cv.height = Math.round(hh * dpr); }
  const g = cv.getContext("2d"); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, w, hh);
  const all = recents.get(scopeKey(V.server)) || [], last = all.at(-1), before = all.at(-2);
  const step = last && before ? Math.min(last.at - before.at, 5) : 1, fresh = last && S.at - last.at < 15;
  const goal = !fresh ? S.at : calm.matches ? last.at : Math.min(last.at, last.at - step * 1.15 + (time - came) / 1000);
  if (calm.matches || Math.abs(goal - L1.end) > 4) L1.end = goal; else { L1.end += dt; L1.end += (goal - L1.end) * (1 - Math.exp(-dt * 2.2)); if (fresh) L1.end = Math.min(L1.end, last.at); }
  const end = L1.end, from = end - 120, list = all.filter(p => p.at > from - 15);
  const peak = Math.max(0, ...list.flatMap(p => [n(p.rx), n(p.tx)])) * 8 / 1e6, most = peak > 0 ? nice(peak * 1.12 / 2) * 2 : .1;
  L1.max = L1.max && peak > 0 && !calm.matches ? L1.max + (most - L1.max) * (1 - Math.exp(-dt * 4.5)) : most; if (Math.abs(L1.max - most) < most * .002) L1.max = most;
  const L = 0, R = w - 9, T = 22, B = hh - 24, X = t => L + (t - from) / 120 * (R - L), Y = v => B - Math.min(n(v) * 8 / 1e6 / L1.max, 1.02) * (B - T);
  g.font = '12px "Onest Variable", system-ui, sans-serif'; g.lineWidth = 1; g.textBaseline = "alphabetic"; g.textAlign = "left";
  // The scale stretches: old steps leave with it while the new ones appear.
  if (!L1.sets.has(most)) L1.sets.set(most, L1.sets.size && !calm.matches ? 0 : 1);
  const rule = (y, a, text) => { g.strokeStyle = rgba(INK, a * .1); g.beginPath(); g.moveTo(L, y); g.lineTo(R, y); g.stroke(); g.globalAlpha = a; g.fillStyle = Tone.dim; g.fillText(text, L, y - 7); g.globalAlpha = 1; };
  for (const [m, a] of L1.sets) {
    const now = a + ((m === most ? 1 : 0) - a) * (calm.matches ? 1 : 1 - Math.exp(-dt * (m === most ? 5 : 9))); if (m !== most && now < .02) { L1.sets.delete(m); continue; } L1.sets.set(m, now);
    for (const q of [1]) { const v = m * q, y = B - v / L1.max * (B - T); if (y > T - 3) rule(y, now, v < 1 ? `${+(v * 1000).toFixed(1)} Kb/s` : v >= 1000 ? `${+(v / 1000).toFixed(2)} Gb/s` : `${+v.toFixed(1)} Mb/s`); }
  }
  g.strokeStyle = rgba(INK, .12); g.beginPath(); g.moveTo(L, B + .5); g.lineTo(R, B + .5); g.stroke();
  g.fillStyle = Tone.dim; g.textBaseline = "alphabetic"; g.textAlign = "left"; g.fillText("2 min ago", L, hh - 6); g.textAlign = "right"; g.fillText("now", R, hh - 6);
  if (cv.born == null) cv.born = time; const shown0 = calm.matches ? 1 : 1 - (1 - Math.min(1, Math.max(0, (time - cv.born - 200) / 1900))) ** 3.2, run0 = calm.matches || shown0 < 1 ? -1 : ((time - cv.born) / 1000 % 6.5) / 2.6;
  const LINES = [["rx", "#85858c", "rgba(133,133,140,.12)", "rgba(133,133,140,0)"], ["tx", "#ff4036", "rgba(255,64,54,.16)", "rgba(255,64,54,0)"]], known = {};
  for (const [k, color, a, b] of LINES) {
    // A gap in the records stays a gap.
    const runs = known[k] = []; let run = null, was = -Infinity;
    for (const p of list) { if (p[k] == null) { run = null; continue; } if (!run || p.at - was > 25) runs.push(run = []); run.push([X(p.at), Y(p[k])]); was = p.at; }
    g.save(); g.beginPath(); g.rect(L, 0, (R - L) * shown0, hh); g.clip();
    for (const r of runs) {
      const m = r.slope = smooth(r); g.beginPath(); g.moveTo(...r[0]);
      for (let i = 1; i < r.length; i++) { const q = (r[i][0] - r[i - 1][0]) / 3; g.bezierCurveTo(r[i - 1][0] + q, r[i - 1][1] + q * m[i - 1], r[i][0] - q, r[i][1] - q * m[i], ...r[i]); }
      if (r.length === 1) g.lineTo(r[0][0] + 1, r[0][1]); g.strokeStyle = color; g.lineWidth = 1.8; g.lineJoin = "round"; g.stroke();
      if (k === "tx" && (shown0 < 1 || run0 >= 0 && run0 < 1.15)) { const X1 = shown0 < 1 ? (R - L) * shown0 : (R - L) * run0, q = g.createLinearGradient(X1 - 120, 0, X1 + 8, 0); q.addColorStop(0, rgba(INK, 0)); q.addColorStop(.92, rgba(INK, shown0 < 1 ? .95 : .8)); q.addColorStop(1, rgba(INK, 0)); g.strokeStyle = q; g.lineWidth = 2.4; g.stroke(); g.globalAlpha = .16; g.lineWidth = 8; g.stroke(); g.globalAlpha = 1; }
      g.lineTo(r.at(-1)[0], B); g.lineTo(r[0][0], B); const fill = g.createLinearGradient(0, T, 0, B); fill.addColorStop(0, a); fill.addColorStop(1, b); g.fillStyle = fill; g.fill();
    }
    g.restore();
    const r = runs.at(-1); if (r && last?.[k] != null && r.at(-1)[0] >= R - 1 && shown0 > .97) { const y = heightAt(r, r.slope, R), q = calm.matches ? .5 : .5 + .5 * Math.sin(time / 620 + (k === "rx" ? 1.6 : 0)); g.beginPath(); g.arc(R, y, 6, 0, 7); g.fillStyle = Tone.bg; g.fill(); g.globalAlpha = .1 + .1 * q; g.beginPath(); g.arc(R, y, 5 + 2 * q, 0, 7); g.fillStyle = color; g.fill(); g.globalAlpha = 1; g.beginPath(); g.arc(R, y, 3.3, 0, 7); g.fill(); }
  }
  const tip = document.getElementById("tip"); if (L1.at == null || !list.length) { tip.style.opacity = 0; L1.hx = null; return; }
  const t = from + L1.at * 120, p = list.reduce((a, b) => Math.abs(b.at - t) < Math.abs(a.at - t) ? b : a), goalX = Math.max(L, Math.min(X(p.at), R));
  L1.hx = L1.hx == null || calm.matches ? goalX : L1.hx + (goalX - L1.hx) * (1 - Math.exp(-dt * 20)); const x = L1.hx;
  g.strokeStyle = rgba(INK, .4); g.lineWidth = 1; g.beginPath(); g.moveTo(x, T); g.lineTo(x, B); g.stroke();
  for (const [k, color] of LINES) if (p[k] != null) { const r = known[k].find(r => r[0][0] <= x + .5 && r.at(-1)[0] >= x - .5); g.beginPath(); g.arc(x, r ? heightAt(r, r.slope, x) : Y(p[k]), 4, 0, 7); g.fillStyle = color; g.fill(); g.strokeStyle = Tone.bg; g.lineWidth = 2; g.stroke(); }
  const say = `${clock(p.at)}|${p.tx == null ? "–" : rate(p.tx)}|${p.rx == null ? "–" : rate(p.rx)}`;
  if (tip.dataset.say !== say) { tip.dataset.say = say; const [a, b, c] = say.split("|"); tip.replaceChildren(h("span", { class: "t2" }, a), h("div", {}, h("span", { class: "ice" }, "Up"), h("b", {}, b)), h("div", {}, h("span", { class: "mint" }, "Down"), h("b", {}, c))); }
  const tw = tip.offsetWidth, side = L1.side = x > w * .55 ? 1 : x < w * .45 ? 0 : L1.side ?? 0, lean = L1.lean == null || tip.style.opacity === "0" ? side : L1.lean + (side - L1.lean) * (1 - Math.exp(-dt * 12)); L1.lean = lean;
  tip.style.opacity = 1; tip.style.transform = `translate3d(${Math.max(0, Math.min(x + 12 - lean * (tw + 24), w - tw))}px,6px,0)`;
}
requestAnimationFrame(live);
const point = e => { const b = e.target.getBoundingClientRect(); L1.at = Math.max(0, Math.min(1, (e.clientX - b.left) / (b.width - 9))); };
document.addEventListener("pointermove", e => { if (e.target.id === "chart") point(e); else if (document.activeElement?.id !== "chart") L1.at = null; });
document.addEventListener("pointerdown", e => { if (e.target.id === "chart") point(e); else L1.at = null; });
document.addEventListener("focusout", e => { if (e.target.id === "chart") L1.at = null; });
document.addEventListener("keydown", e => { if (e.target.id === "chart" && ["ArrowLeft", "ArrowRight"].includes(e.key)) { e.preventDefault(); L1.at = Math.max(0, Math.min(1, (L1.at ?? 1) + (e.key === "ArrowLeft" ? -1 : 1) / 60)); } });

// ---------------------------------------------------------------- tunnels
const at = (t, what) => `tunnels/${encodeURIComponent(t.id)}/${what}`;
const kick = (t, what, b, body = {}) => act(b, () => api(at(t, what), body), { start: "Tunnel started" }[what]);
const GROUP = t => t.state === "connected" ? "connected" : ["waiting", "starting"].includes(t.state) || ["reconnecting", "preparing", "verifying"].includes(t.phase) && t.state !== "unknown" ? "connecting" : "down";
const Q = { filter: "all", seconds: "5", tab: "overview" };
/// The mode or profile, unless it is the usual one.
/// What a VIP tunnel really is set to.
const vipSeal = t => { if (!isVip(methodOf(t.transport))) return null; const g = k => (t.settings || []).find(s => s[0] === k)?.[1]; return g("enable_encryption") === "false" ? "Off; packets are authenticated" : `${settingWord(t, "algorithm", g("algorithm") || "")}, keys renewed`; };
const modeWord = t => ["normal", "throughput", "balanced"].includes(t.mode) ? null : modeName(t);
VIEW.tunnels = () => {
  if (child) return tunnelPage();
  const all = tunnels(), list = all.filter(t => Q.filter === "all" || GROUP(t) === Q.filter), add = plus("Add tunnel", () => newTunnel());
  return [title("Tunnels", `${all.filter(t => t.state === "connected").length} of ${all.length} connected`, add),
    all.length > 0 && h("div", { style: { "margin-bottom": "16px" } }, seg(Q.filter, [["all", "All"], ["connected", "Connected"], ["connecting", "Connecting"], ["down", "Down"]], v => { Q.filter = v; draw(); }, "Filter tunnels")),
    list.length ? h("div", { class: "grid g3 tl3" }, list.map(t => h("a", { class: `card tn ${joined.has(t.id) ? "joined" : ""}`, href: hashOf("tunnels", t.id), "data-key": "t:" + t.id }, h("div", { class: "hd" }, h("div", { style: { "min-width": 0 } }, h("h2", {}, t.name), h("p", { class: "sub1" }, t.half_only ? `${t.iran?.name} · ${t.role} half only` : `${t.iran?.name} to ${t.node?.name || "other server"}`), h("p", { class: "sub1" }, [nameOf(t) || "Unknown", originWord(t), t.legacy && "Legacy", t.transport && !t.encrypted && "Not encrypted", modeWord(t), t.balancers?.length > 0 && `Balancer ${t.balancers.join(", ")}`, t.rules?.length > 0 && plural(t.rules.length, "port")].filter(Boolean).join(", "))), chipOf(stateOf(t))),
      h("div", { class: "tri" }, [["Up", num(t.tx_rate, "rate")], ["Down", num(t.rx_rate, "rate")], ["Round trip", t.state === "connected" ? rtt(t.rtt) : "–"]].map(([a, b]) => h("div", {}, h("div", { class: "cap" }, a), h("b", {}, b)))))))
      : h("section", { class: "card" }, all.length ? empty("No tunnels in this state", "Choose another filter to see the rest.", btn("Show all", () => { Q.filter = "all"; draw(); })) : servers("foreign").length ? empty("No tunnels here", "Add one, or let the two servers find out which one suits them.", h("div", { class: "flex center" }, plus("Add tunnel", () => newTunnel()), btn("Find the best tunnel", () => findTunnel()))) : empty("No tunnels here", "A tunnel needs a foreign server. Add one first.", plus("Add node", () => addNode("foreign"))))];
};
function tunnelPage() {
  const t = S.tunnels.find(t => t.id === child);
  if (!t) return title("Tunnel not found", "It may have been removed.", btn("Back to tunnels", () => go("tunnels")));
  const away = t.state === "unknown", on = t.state === "connected", old = t.replaced && S.tunnels.find(x => x.id === t.replaced), next = S.tunnels.find(x => x.replaced === t.id);
  const ask = (what, once) => () => ({
    stop: () => confirmDo({ title: `Stop ${t.name}?`, text: `Everybody who uses ${t.name} (${ends(t)}) is disconnected until you start it again.${once ? " It still starts with the server." : " It does not start with the server any more."}`, yes: "Stop tunnel", danger: true, done: "Tunnel stopped", work: () => api(at(t, "stop"), { once }) }),
    restart: () => confirmDo({ title: `Restart ${t.name}?`, text: `Open connections through ${t.name} (${ends(t)}) end and have to be made again.`, yes: "Restart tunnel", done: "Tunnel restarted", work: () => api(at(t, "restart"), {}) }) })[what]();
  const runs = t.state !== "stopped", tab = ["overview", "ports", "settings", "checks"].includes(Q.tab) ? Q.tab : "overview";
  return [
    h("a", { class: "back", href: from_ === "tests" ? "#tests" : "#tunnels" }, icon("left", 17), from_ === "tests" ? "Back to comparison" : "All tunnels"),
    h("div", { class: "dh" }, h("h1", { tabindex: -1 }, h("span", {}, t.iran?.name), icon("lr", 24), h("span", {}, t.node?.name || "Other server")),
      h("p", { class: "sub1", style: { "font-size": "15px", "margin-top": "12px" } }, dot(...stateOf(t)), `, ${[t.name, nameOf(t), kindOf(t), modeWord(t), t.encrypted ? "Encrypted" : t.transport && "Not encrypted", t.legacy && "Legacy", originWord(t), t.half_only ? "Other half not in this panel" : !t.node && "Foreign server not linked"].filter(Boolean).join(", ")}`),
      !away && h("div", { class: "chiprow", style: { "margin-top": "20px" } }, btn("Edit", () => editTunnel(t)),
        runs ? btn("Stop", ask("stop", false)) : btn("Start", e => kick(t, "start", e.currentTarget), "p"),
        (() => { const b = btn("", e => menu(e.currentTarget, [runs && ["redo", "Restart", ask("restart")], ["logs", "Logs", () => { O.source = "tunnel:" + t.id; D.logs = null; go("logs"); }], ["traffic", "Traffic", () => { T.scope = "tunnel:" + t.id; go("traffic"); }], runs && ["stop", "Stop for now only", ask("stop", true)], !runs && ["play", "Start for now only", () => kick(t, "start", b, { once: true })],
          !t.direct && t.role === "iran" && !t.paired && ["lock", "Pairing token", () => tokenFor(t)], t.direct && !t.far && !t.half_only && on && ["tun", "Link node", () => linkNode(t)], t.role === "iran" && t.node && t.method && !t.balancers?.length && ["bal", "Add fallback", () => addFallback(t)], fallOf(t) && ["bal", "Remove fallback", () => dropFallback(t)], t.legacy && t.node && ["right", "Move to a new protocol", () => moveTunnel(t)], old && ["left", `Go back to ${old.name}`, () => goBack(t)], ["bin", "Delete", () => deleteTunnel(t), "d"]]), "o", { "aria-haspopup": "menu", "aria-label": `More actions for ${t.name}` }); b.append(icon("dots", 18)); return b; })())),
    h("div", { style: { "margin-bottom": "16px" }, "data-key": "tabs" }, seg(tab, [["overview", "Overview"], ["ports", `Ports ${t.rules?.length || ""}`.trim()], ["settings", "Settings"], ["checks", "Checks"]], v => { Q.tab = v; draw(); }, "Part of the page")),
    h("div", { class: "stack", "data-key": "tab-" + tab },
      away && h("div", { class: "note warn" }, `${t.iran.name} is offline, so the present state is unknown.${t.stale ? ` The last report is from ${stamp(t.stale)}.` : ""} The tunnel itself does not need the panel.`),
      t.message && !["connected", "unknown", "stopped"].includes(t.state) && h("div", { class: "note warn" }, h("b", {}, "Iran: "), t.message, t.far?.message && t.far.message !== t.message && h("div", {}, h("b", {}, "Foreign: "), t.far.message)),
      t.legacy && !next && tab === "overview" && h("div", { class: "note" }, `${nameOf(t)} belongs to an older version. It keeps working and can be stopped, started and changed, but no new ones are made. `, t.node && btn("Move to a new protocol", () => moveTunnel(t), "s")),
      next && h("div", { class: "note" }, `Its ports have moved to `, h("a", { class: "ice", href: hashOf("tunnels", next.id) }, next.name), ". It is kept so that you can go back."),
      { overview: overviewTab, ports: portsTab, settings: settingsTab, checks: checksTab }[tab](t, away)),
  ];
}
function overviewTab(t, away) {
  const on = t.state === "connected", hek = t.transport === "hekaton", addr = x => x && (x.id === 0 ? local().address : S.nodes.find(k => k.id === x.id)?.address), moves = on && n(t.rx_rate) + n(t.tx_rate) > 0;
  const metric = (name, v, p, sub) => h("div", { title: p }, h("div", { class: "cap" }, name), h("div", { class: "mid" }, v), sub && h("small", {}, sub)), redo = t.loss == null && !t.direct;
  const side = s => s ? s === "server" ? "Server, waits" : "Client, calls" : "", c = t.counters || {}, f = t.far?.counters, two = (a, b) => `${n(a)}${f ? ` / ${n(b)}` : ""}`;
  return [
    bridge({ phase: on ? "" : GROUP(t) === "connecting" ? "connecting" : "down", moves, tx: n(t.tx_rate), rx: n(t.rx_rate), joined: joined.has(t.id), word: nameOf(t) || "Unknown",
      a: ["Iran", addr(t.iran) || "–", t.direct ? [t.address, side(t.side)].filter(Boolean).join(" · ") : `Port ${t.port ?? "–"}`], b: ["Foreign", addr(t.node) || t.remote || "–", t.direct ? [t.peer_address, side(t.far?.side)].filter(Boolean).join(" · ") : t.peer ? t.peer === (addr(t.node) || t.remote) ? null : `From ${t.peer}` : "Not connected yet"],
      say: on ? t.since ? `${stateOf(t)[1]} for ${span(S.at - t.since)}` : stateOf(t)[1] : `${stateOf(t)[1]}${t.since && !away ? `, since ${stamp(t.since)}` : ""}` }),
    h("section", { class: "card nums", "data-key": "nums", "aria-label": "Quality of the connection" }, metric("Round trip", on ? rtt(t.rtt) : "–", "Between the two servers, there and back, as measured"), metric("Jitter", on && t.jitter != null ? `${fix(t.jitter, 1)} ms` : "–", "How much the round trip wobbles"), redo ? metric("Sent again", on && t.retrans != null ? `${fix(t.retrans, 2)}%` : "–", t.retrans == null ? "Not available yet: too little traffic to say" : "Part of the data that had to be repeated") : metric("Packet loss", on && t.loss != null ? `${fix(t.loss, 2)}%` : "–", t.loss == null ? "Not available yet" : "Probes or packets that never arrived"), !t.direct && metric("Links", on && t.links != null ? t.links : "–", t.direct ? "IP tunnels have no connections of their own" : "Connections between the servers"), metric("Users", away ? "–" : streams(t), "User connections carried now", !away && streams(t) > 0 && `${n(t.tcp)} TCP, ${n(t.udp)} UDP`)),
    fallOf(t) && fallCard(t, fallOf(t)), speedCard(t, on), t.role === "iran" && !away && limitCard(t, on),
    h("section", { class: "card nc", "aria-label": "Details", "data-key": "details" }, h("button", { type: "button", class: "nch rh", "aria-expanded": String(open.has("td")), onclick: () => toggle("td") }, h("h2", { class: "grow" }, "Details"), chev()), within("td", () => h("div", { class: "ncb" }, h("div", { class: "kvs" }, kv([
      ["Received", size(t.rx)], ["Sent", size(t.tx)], !away && ["Interruptions", `${n(t.disconnects)}${t.last_outage_ms != null ? `, last one ${span(t.last_outage_ms / 1000)}` : ""}`],
      t.direct && c.rx_packets != null && ["Packets received, Iran / foreign", two(c.rx_packets, f?.rx_packets)], t.direct && c.rx_packets != null && ["Packets sent, Iran / foreign", two(c.tx_packets, f?.tx_packets)], t.direct && ["Packets per second, in / out", PPS.get(t.id)?.now && on ? PPS.get(t.id).now.map(x => num0(x)).join(" / ") : null], t.direct && PPS.get(t.id)?.top && ["Highest while this page is open", PPS.get(t.id).top.map(x => num0(x)).join(" / ")], c.dropped != null && ["Dropped, Iran / foreign", two(n(c.dropped) + n(c.rx_dropped) + n(c.tx_dropped), n(f?.dropped) + n(f?.rx_dropped) + n(f?.tx_dropped))],
      fecWord(t) && ["Error correction", fecWord(t)], pathWord(t) && ["Paths", pathWord(t)], t.direct && ["Interface", t.interface && `${t.interface}, MTU ${t.mtu ?? "?"}`], t.direct && t.address && ["Inside", mono(`${t.address} – ${t.peer_address}`)],
      !t.direct && !away && ["Speed control, Iran", control(t.control)], !t.direct && t.far && ["Speed control, foreign", control(t.far.control)], hek && ["Fast lane", t.express],
      ["Encryption", vipSeal(t) || SEAL[methodOf(t.transport)?.security] || (t.encrypted ? t.transport === "wireguard" ? "WireGuard" : "TLS 1.3" : "None")], [t.direct && isVip(methodOf(t.transport)) ? "Made for" : "Mode", modeName(t)], t.far && ["Foreign end", (STATE[t.far.phase] || STATE[t.far.state] || ["", t.far.state])[1]], t.sampled && ["Last sample", stamp(t.sampled)]])),
      !away && h("label", { class: "swl", style: { "margin-top": "12px" } }, h("span", {}, "Starts with the server", h("small", {}, `${t.state === "stopped" ? "It is stopped now" : "It runs now"}; this decides what happens after a restart of the server.`)), sw(t.enabled, "Starts with the server", e => act(e.currentTarget, () => api(at(t, "boot"), { on: !t.enabled }), "Saved")))))),
  ];
}
/// FUSION: each way between the servers.
function pathWord(t) {
  const l = t.active?.paths?.list; if (!l) return null;
  return l.map(p => `${p.name} ${p.state}${p.rtt_ms != null ? ` ${fix(p.rtt_ms, 0)} ms` : ""}${p.state !== "down" && p.loss > 0 ? ` (${p.loss}% lost)` : ""}`).join(", ");
}
/// What the repair of lost packets does now: what this end adds, and what gets lost without it.
function fecWord(t) {
  const e = t.active?.error_correction; if (!e) return null;
  if (e.mode === "off") return "Off";
  if (!e.peer_able) return "Waiting: the other server needs 0.1.4 or newer";
  const worst = [e.loss_in, e.loss_out].filter(v => v != null), lost = worst.length ? `${fix(Math.max(...worst), 1)}% lost before repair` : null, back = n(t.counters?.fec_recovered) + n(t.far?.counters?.fec_recovered);
  return [e.adds ? `Adds ${e.adds.replace(" for ", " packets for every ")}` : "Ready, the line is clean", lost, back > 0 && `${num0(back)} repaired`].filter(Boolean).join(", ");
}
function portsTab(t, away) {
  const e = t.engine, use = t.rules || [];
  return [t.direct && t.method && h("section", { class: "card", "data-key": "engine" }, h("div", { class: "toolbar" }, h("div", {}, h("h2", {}, `Forwarded by ${ENGINE[e]?.[0] || "TITAN"}`), h("p", { class: "t2" }, ENGINE[e]?.[1])), !away && btn("Change", () => engineOf(t)))),
    h("section", { class: "card", "data-key": "rules" }, h("div", { class: "toolbar" }, h("h2", {}, "Forwarded ports"), !away && h("span", { class: "flex" }, use.length > 0 && btn("Manage", () => go("ports", t.id)), plus("Add port", () => editPort(), ""))),
      h("div", { class: "rows", style: { "margin-top": "10px" } }, use.length ? use.map(r => { const p = parts(r.ports), hl = HEALTH[r.health] || ["", r.health]; return h("button", { class: "at wide", "data-key": "x" + r.id, onclick: () => go("ports", t.id) }, lamp(hl[0]), h("span", { class: "ty mono" }, p.listen), h("span", { class: "brk" }, r.name || `Port ${p.listen}`), h("span", { class: "s" }, `${n(r.use?.active)} now · ${size(n(r.rx) + n(r.tx))} · ${hl[1]}`)); }) : h("p", { class: "t2", style: { padding: "10px 0" } }, "No service uses this tunnel yet."))),
    (t.far?.allow_ports ?? t.allow_ports) != null && h("section", { class: "card", "data-key": "allow" }, h("h2", {}, "Access on the foreign server"), h("p", { class: "t2", style: { margin: "4px 0 10px" } }, "Users of this tunnel reach only these ports there, whichever engine forwards. The list follows the ports above."), h("p", { class: "mono brk" }, (t.far?.allow_ports ?? t.allow_ports) === "none" ? "None" : (t.far?.allow_ports ?? t.allow_ports)))];
}
/// Another forwarding engine for all ports of a tunnel, on both ends.
function engineOf(t) {
  let v = t.engine || "titan", caps = null, flow = (t.settings.find(s => s[0] === "flow_offload") || [])[1] === "true";
  dialog("", (d, shut) => {
    const paint = () => { const why = k => [[t.iran, caps?.[0]], [t.node, k === "nftables" && caps?.[1]]].map(([x, c]) => { const e = c && c.engines.find(e => e.id === k && !e.ok); return e && { x, why: e.reason }; }).find(Boolean), udp = (t.rules || []).some(r => ["udp", "both"].includes(parts(r.ports).proto));
      const save = btn("Change engine", async () => { const ch = [["engine", v]]; if (v === "nftables") ch.push(["flow_offload", String(flow)]); const r = await run(d, save, () => api(at(t, "edit"), { here: ch })); if (r) { note(r[0]); finish(d, shut, "Changed"); } }, "p", { disabled: !caps || !!why(v) || (v === "haproxy" && udp) });
      d.fill(headOf("Forwarding engine", `For all ports of ${t.name}. Open connections through them end once. If the new engine cannot start, the present one stays.`), h("div", { class: "d-body" }, !caps ? h("div", { class: "skel", style: { height: "220px" } }) : h("div", { class: "pick" }, Object.entries(ENGINE).map(([k, [n, p]]) => { const no = why(k), u = k === "haproxy" && udp; return h("div", {}, h("label", {}, h("span", { class: "tile" }, icon("port", 19)), h("input", { type: "radio", name: "engine", value: k, checked: v === k, disabled: !!no || u, onchange: () => { v = k; paint(); } }), h("span", { class: "bd" }, h("b", {}, n), h("small", {}, no ? `${no.x.name}: ${no.why}` : u ? "This tunnel has UDP ports, and HAProxy carries TCP only" : p)), t.engine === k ? h("span", { class: "bdg ice" }, "In use") : h("span")), no && /forwarding is off/i.test(no.why || "") && forwardingOn(no.x.id, ask)); })),
        v === "nftables" && h("label", { class: "swl", style: { "margin-top": "14px" } }, h("span", {}, "Flow offload", h("small", {}, "Established connections skip most of the network stack. Not every kernel has it; then the engine refuses and says so.")), h("input", { type: "checkbox", role: "switch", class: "switch", checked: flow, onchange: e => flow = e.target.checked }))), foot(btn("Cancel", shut), save)); };
    const ask = async () => { try { caps = await Promise.all([t.iran, t.node].map(x => x ? api(`servers/${x.id}/capabilities`) : { engines: [] })); } catch (e) { toast(e.message, "bad"); } if (d.isConnected) paint(); };
    paint(); ask();
  });
}
/// Speed of a connected tunnel: the same four numbers while it runs and afterwards.
function speedCard(t, on) {
  const j = S.job?.kind === "speed" && S.job.subject === t.id ? S.job : null, all = (D.tests || []).filter(x => x.kind === "speed" && x.subject === t.id && x.state !== "running"), old = all.find(x => x.state === "done"), last = all[0], r = old?.result, l = j?.live;
  const tile = (ic, name, v, p) => { const [a, b] = v?.nodeType ? [v] : String(v).split(" "); return h("div", { class: "tl" }, h("div", { class: "cap" }, name), h("div", { class: "mid" }, a, b && h("small", {}, b)), p && h("p", {}, p)); };
  const now = (k, x) => tile(k === "download" ? "dn2" : "up2", cap1(k), num(j ? l?.[k]?.mbps : x?.mbps, "mb"), j ? l?.phase === k ? "Measuring now" : l?.[k] ? "Measured" : "Waiting" : x ? "Measured" : "Not measured");
  const one = j ? l?.single : r?.single, bytes = j ? n(l?.download?.bytes) + n(l?.upload?.bytes) + n(l?.single?.bytes) : r?.payload_bytes, ping = j ? l?.rtt_ms : r?.idle?.rtt_p50_ms, lost = t.direct && !t.far && !t.half_only && on, canSpeed = on && !t.half_only && (t.far || t.fits?.length);
  const word = j ? ["ice", l?.phase === "latency" || !l?.phase ? "Connecting" : "Testing"] : !last ? null : last.state === "done" ? r.flaw ? ["bad", "Failed"] : ["good", "Completed"] : last.state === "cancelled" ? ["", "Cancelled"] : ["bad", "Failed"], why = !j && last && (last.state === "failed" ? last.result?.error : last === old && r?.flaw), key = "sp:" + t.id;
  return h("section", { class: "card", "aria-label": "Speed test", "data-key": "speed" }, h("div", { class: "sth" }, icon("gauge", 19, "t2"), h("h2", { class: "grow" }, "Speed test"), word && h("span", { role: "status" }, chipOf(word))),
    h("div", { class: "ctl" }, h("span", { class: "selw" }, h("select", { class: "inp", name: "seconds", value: Q.seconds, disabled: !!j, "aria-label": "Seconds per direction", onchange: e => { Q.seconds = e.target.value; } }, TIMES.map(v => h("option", { value: v }, timeName(v)))), icon("ud", 15)),
      j ? ibtn("x", "Cancel test", e => act(e.currentTarget, () => api("tests/cancel", {}))) : ibtn("play", "Run speed test", e => act(e.currentTarget, async () => { await api("speed", { tunnel: t.id, seconds: Number(Q.seconds) }); await get("tests", "tests"); }), "p", { disabled: !canSpeed || !!S.job }), lost && ibtn("tun", "Link node", () => linkNode(t))),
    (j || last) && h("div", { class: "bar thin", "aria-hidden": "true", style: { visibility: j ? "visible" : "hidden" } }, h("i", { style: { width: `${100 * done(j)}%` } })),
    (j || last) && h("div", { class: "tiles four" }, now("download", r?.download), now("upload", r?.upload), tile("users", "One connection", num(one?.mbps, "mb"), j ? l?.phase === "single" ? "Measuring now" : one ? "Measured" : "Waiting" : one ? "Measured" : "Not measured"), tile("pulse", "Round trip", ping == null ? "–" : `${fix(ping, ping < 10 ? 2 : 1)} ms`)),
    h("div", { class: "spf" }, h("span", { class: "cap grow" }, j ? `${span(S.at - j.started)} of about ${span(j.plan.seconds)}` : old ? `Last completed ${stamp(old.at)}` : t.half_only ? "Needs both ends in the panel" : on && !canSpeed ? "The other end is not linked yet" : on ? "Not tested yet" : "The tunnel is not connected"),
      !j && (why || r) && h("button", { type: "button", class: "txt", "aria-expanded": String(open.has(key)), onclick: () => toggle(key) }, "Details ", chev(14)),
      !j && r && !r.flaw && t.node && t.method && ibtn("copy", "Create with tested settings", () => newTunnel({ iran: String(t.iran.id), node: String(t.node.id), method: t.method, mode: t.mode || "", ...(t.direct && { engine: t.engine || "titan", server: t.side === "server" ? "iran" : "foreign" }) }), "s")),
    !j && within(key, () => h("div", { class: "stack", style: { "padding-top": "14px" } }, why && h("div", { class: "note warn" }, cap1(why)), r && speedResult(r, true))));
}
/// Direct tunnels carry no certificates. If the panel cannot find the far end by itself, the
/// administrator names it; the servers prove it through the tunnel where they can.
const linkNode = t => dialog("narrow", (d, shut) => {
  const can = servers("foreign").filter(x => x.online), fits = can.find(x => t.fits?.includes(x.id)), sel = choose("node", String((fits || can[0])?.id ?? ""), can.map(x => [String(x.id), x.name]));
  const go = btn("Link node", () => run(d, go, confirm => api(at(t, "link"), { node: Number(sel.querySelector("select").value), confirm: !!confirm }).then(r => { shut(); toast(r.verified ? "Linked and verified through the tunnel" : "Linked, not verified yet", "good"); })), "p", { disabled: !can.length });
  d.fill(headOf("Link node", `Which node is the foreign server of ${t.name}? The tunnel itself is not changed.`), h("div", { class: "d-body" }, can.length ? field("Foreign node", sel) : h("p", { class: "note" }, "No foreign node is online.")), foot(btn("Cancel", shut), go));
});
const deleteTunnel = t => confirmDo({ title: `Delete ${t.name}?`, text: `The ${nameOf(t)} tunnel${t.rules?.length ? ` and its ${plural(t.rules.length, "forwarded port")}` : ""} will be removed from ${t.iran.name}${t.node ? ` and from ${t.node.name}` : ""}. Its users are disconnected. This cannot be undone.`, yes: "Delete tunnel", danger: true, done: "Tunnel deleted", work: force => api(at(t, "delete"), { force }) });
async function tokenFor(t) {
  if (!await sure({ title: "Make a pairing token?", text: "For a foreign server that is set up by hand with the command line. A new token replaces the one before and works once.", yes: "Make token" })) return;
  try { const r = await api(at(t, "token"), {}); dialog("", (d, shut) => d.fill(headOf("Pairing token", `Works once, until ${stamp(r.expires || S.at + 86400)}. It is not shown again.`), h("div", { class: "d-body" }, command(r.token)), foot(btn("Done", shut, "p")))); } catch (e) { toast(e.message, "bad"); }
}
// ---------------------------------------------------------------- what holds users back
const LIM = new Map();
const pct = v => v == null ? null : `${fix(v, v < 10 ? 1 : 0)}%`;
/// One sentence about the slowest part, from what the kernels of both servers say about real transfers.
function limitOf(r, t) {
  const u = r.iran.users, l = r.foreign?.links;
  if (!u?.transfers) return ["", "No large transfer right now", "Start a download through a config of this tunnel and check again while it runs."];
  const hot = [t.iran, t.node].map(x => S.nodes.find(k => k.id === x?.id)).find(x => x?.load?.cpu_percent >= 92);
  if (hot) return ["bad", `The processor of ${hot.name} is fully busy`, "It limits everything on that server. Lighter: the TCP protocol, HEKATON with its accelerator, or the mode Normal."];
  if (u.reader_percent >= 40) return ["warn", "The users' devices are the limit", "They take the data more slowly than it arrives. Neither the tunnel nor the servers hold it back."];
  if (u.full_percent >= 60) return ["warn", "The line between the Iran server and the users is the limit", `More data waits on the Iran server than this line takes${u.sent_again_percent >= 1 ? `, and ${pct(u.sent_again_percent)} of it is lost on the way` : ""}. The tunnel delivers faster than that. More connections at once, another port or another Iran server can help; another tunnel cannot.`];
  if (!l?.transfers) return ["", "The data comes in more slowly than users could take it", "The limit is the way between the two servers or the service on the foreign server. A speed test of this tunnel tells them apart: if it is much faster, look at the service."];
  if (l.reader_percent >= 40) return ["bad", "The Iran server is the limit", "It takes the data of the tunnel more slowly than it arrives, usually because the processor is busy."];
  if (l.full_percent >= 60) return ["warn", "The way between the two servers is the limit", `The foreign server has more data ready than this way takes${l.sent_again_percent >= 1 ? `, and ${pct(l.sent_again_percent)} of it is lost` : ""}. Set the mode of this tunnel to Strong or Very strong, or compare protocols in Connection Tests.`];
  return ["warn", "Most likely the service on the foreign server is the limit", "Neither the tunnel nor the line of the users was full. Check the speed settings of the config, the processor of that server and the site the download comes from."];
}
function limitCard(t, on) {
  const x = LIM.get(t.id) || {}, r = x.r, v = r && limitOf(r, t), u = r?.iran.users, l = r?.foreign?.links, cc = c => Object.keys(c || {}).map(k => k.toUpperCase()).join(", ") || null;
  const go = async () => { LIM.set(t.id, { ...x, busy: true, error: null }); draw(); try { LIM.set(t.id, { r: await api(at(t, "users")), at: S.at }); } catch (e) { LIM.set(t.id, { error: e.message }); } draw(); };
  return h("section", { class: "card", "aria-label": "Limit of real users", "data-key": "limit" }, h("div", { class: "sth" }, icon("users", 19, "t2"), h("h2", { class: "grow" }, "What limits real users"), btn(r ? "Check again" : "Check now", go, `s ${x.busy ? "busy" : ""}`, { disabled: !on || x.busy })),
    (x.busy || !v) && h("p", { class: "sub1" }, x.busy ? "Watching the connections on both servers for two seconds…" : "Finds the slowest part of the way while users download."),
    x.error && h("p", { class: "error", role: "alert" }, x.error),
    v && h("div", { class: "step stack", style: { "margin-top": "16px" } }, h("div", { class: `note ${v[0]}`, role: "status" }, h("b", {}, v[1]), h("p", { style: { "margin-top": "3px" } }, v[2])),
      u?.connections > 0 && facts([["User connections, large ones", `${u.connections}, ${u.transfers}`], ["To users now", Mb(u.mbps)], ["Fastest single connection", u.transfers ? Mb(u.fastest_mbps) : null], ["Line of the users full", pct(u.full_percent)], ["Sent again to users", pct(u.sent_again_percent)], ["Round trip to users", u.rtt_ms == null ? null : `${fix(u.rtt_ms, 0)} ms`], ["Speed control to users", cc(u.congestion_control)], l && ["Way between the servers full", pct(l.full_percent)], l && ["Sent again between the servers", pct(l.sent_again_percent)], l && ["Speed control, foreign", cc(l.congestion_control)]].filter(f => f && f[1] != null))));
}
// ---------------------------------------------------------------- tests of one tunnel
/// How much of a job is done: finished steps, and within a step the time measured so far.
const within1 = (l, w) => !l ? 0 : l.phase === "latency" || !l.phase ? .1 : Math.min(.97, .06 + .92 * (n(l.download?.seconds) + n(l.upload?.seconds) + n(l.single?.seconds) + n(l.single_upload?.seconds)) / Math.max(w, 1));
const done = j => { if (!j?.plan?.steps) return 0; if (j.live || j.transports) { const l = j.live || j.transports?.find(x => x.status === "running")?.live, w = 2 * (n(j.plan.window) + n(j.plan.warm_up)) + (j.plan.single ? (j.kind === "compare" ? 2 : 1) * (j.plan.single + n(j.plan.warm_up)) : 0) || n(j.plan.seconds); return Math.min(1, (n(j.done) + within1(l, w)) / j.plan.steps); } return Math.min(1, (n(j.done) + (j.plan.steps === 1 ? Math.min(.95, (S.at - j.started) / Math.max(j.plan.seconds, 1)) : 0)) / j.plan.steps); };
/// Shows a job of the server until it ends; closing the window does not end it.
async function follow(d, shut, id, name, show) {
  const bar = h("i"), text = h("p", { class: "t2", role: "status" });
  const stop = btn("Cancel test", () => act(stop, () => api("tests/cancel", {})), "d");
  d.fill(headOf(name, "You can close this window; the test goes on and its result is kept in Tests."), h("div", { class: "d-body" }, h("div", { class: "bar" }, bar), h("div", { style: { margin: "12px 0" } }, text)), foot(btn("Close", shut), stop));
  await new Promise(res => { const t = setInterval(() => { const j = S?.job; if (!d.isConnected || !me) { clearInterval(t); return; } if (j?.id === id) { d.seen = true; bar.style.width = `${100 * done(j)}%`; text.textContent = `Running for ${span(S.at - j.started)} of about ${span(j.plan.seconds)}`; } else if (d.seen || Date.now() > start + 6000) { clearInterval(t); res(); } }, 300), start = Date.now(); });
  try {
    const t = await api("tests/" + id); get("tests", "tests"); if (!d.isConnected) return;
    d.fill(headOf(name, t.state === "done" ? stamp(t.at) : null), h("div", { class: "d-body" }, h("div", { class: "step stack", style: { "padding-bottom": "8px" } }, t.state === "done" ? show(t.result, d, shut) : h("p", { class: "error" }, t.state === "cancelled" ? "The test was cancelled." : t.result?.error || "The test failed."))), foot(btn("Done", shut, "p")));
  } catch (e) { toast(e.message, "bad"); }
}
const lat = v => v?.rtt_p50_ms == null ? null : `${fix(v.rtt_p50_ms, 1)} / ${fix(v.rtt_p95_ms, 1)} ms`;
const Mb = v => v == null ? "–" : v >= 1000 ? `${(v / 1000).toFixed(2)} Gb/s` : `${fix(v, v < 10 ? 1 : 0)} Mb/s`;
const roundFacts = r => facts([["Download, foreign to Iran", Mb(r.download?.mbps)], ["Upload, Iran to foreign", Mb(r.upload?.mbps)], ["Latency idle, p50 / p95", lat(r.idle)], ["Jitter", r.idle?.jitter_ms == null ? null : `${fix(r.idle.jitter_ms, 2)} ms`], ["Lost probes", r.idle?.loss_percent == null ? null : `${fix(r.idle.loss_percent, 1)} % of ${n(r.idle.sent)}`],
  ["Latency during download", lat(r.download?.loaded)], ["Latency during upload", lat(r.upload?.loaded)], ["One connection alone", r.single ? `↓ ${Mb(r.single.mbps)}${r.single_upload ? `  ↑ ${Mb(r.single_upload.mbps)}` : ""}` : null], ["Best half second", r.download?.peak_mbps == null ? null : `↓ ${Mb(r.download.peak_mbps)}  ↑ ${Mb(r.upload?.peak_mbps)}`], ["Measured", `${fix(r.download?.window_seconds, 1)} s and ${fix(r.upload?.window_seconds, 1)} s`], ["Parallel streams", r.download?.streams], ["Transferred", size(r.payload_bytes)], ["Counted inside the tunnel, Iran", r.proof ? `↓ ${size(r.proof.tunnel_received)}  ↑ ${size(r.proof.tunnel_sent)}` : null], ["Counted inside the tunnel, foreign", r.proof?.foreign_sent != null ? `↓ ${size(r.proof.foreign_sent)}  ↑ ${size(r.proof.foreign_received)}` : null]].filter(x => x[1] != null));
const speedResult = (r, said) => [!said && r.flaw && h("div", { class: "note warn" }, `This does not count as a measurement: ${r.flaw}.`), roundFacts(r), [r.download, r.upload, r.single].map(x => x?.note && h("div", { class: "note warn" }, `${cap1(x.note)}.`))];
async function mtuCheck(t) {
  dialog("", (d, shut) => {
    const go = btn("Start check", async () => { const r = await run(d, go, () => api("mtu", { tunnel: t.id })); if (r) follow(d, shut, r[0].id, `MTU of ${t.name}`, r => mtuResult(r, t, shut)); }, "p");
    d.fill(headOf(`MTU of ${t.name}`, `${nameOf(t)}, ${ends(t)}`), h("div", { class: "d-body" }, h("p", { class: "note" }, "Sends echo requests of different sizes from both servers: once beside the tunnel, once through it. It takes about half a minute and less than 1 MB, and changes nothing.")), foot(btn("Cancel", shut), go));
  });
}
function mtuResult(r, t, shut) {
  const one = (name, x) => h("div", {}, h("h3", { style: { "margin-bottom": "8px" } }, `From ${name}`), x?.error ? h("p", { class: "rose" }, x.error) : facts([["Path MTU, outside", x?.path_mtu == null ? "Inconclusive: no answer" : `${x.path_mtu} bytes`], !r.below && ["Overhead", x?.tunnel?.overhead == null ? null : `${x.tunnel.overhead} bytes`], !r.below && ["Largest through the tunnel", x?.tunnel?.largest_verified == null ? null : `${x.tunnel.largest_verified} bytes`], !r.below && ["Set now", x?.tunnel?.mtu == null ? null : `${x.tunnel.mtu} bytes`], r.below && ["Echo beside every tunnel", x?.latency ? lat(x.latency) : x?.answered === false ? "No answer" : null]]));
  const p = r.pair || {}, a = t?.iran.name || p.iran?.name || "Iran", b = t?.node?.name || p.foreign?.name || "foreign";
  return [r.text && h("div", { class: `note ${r.conclusive ? "good" : ""}` }, r.text), one(a, r.iran), one(b, r.foreign), r.below && h("p", { class: "t3 sm" }, "This is the path below the tunnels. It never counts as the result of a protocol."),
    t && r.recommended && r.recommended !== r.current && h("div", {}, btn(`Set MTU to ${r.recommended}`, () => { shut(); confirmDo({ title: `Set the MTU of ${t.name} to ${r.recommended}?`, text: `Both servers (${ends(t)}) change it from ${r.current} at once. Then packets of that size are sent through the tunnel from both sides; if they do not pass, the present value comes back.`, yes: "Set and verify", done: `MTU ${r.recommended} verified`, work: () => api(at(t, "mtu"), { mtu: r.recommended }) }); }, "s p"))];
}
// ---------------------------------------------------------------- nodes
const addrOf = x => x && (x.id === 0 ? local().address : S.nodes.find(k => k.id === x.id)?.address);
VIEW.nodes = () => {
  const list = [...inViewServers(), ...S.nodes.filter(x => x.revoked && V.server === "")], live = list.filter(x => !x.revoked);
  return [title("Nodes", `${live.filter(x => x.online).length} of ${live.length} online`, plus("Add node", () => addNode("foreign"))),
    [["iran", "Iran", "Users connect here."], ["foreign", "Foreign", "The services your users want to reach."]].map(([role, name, text]) => { const a = list.filter(x => x.role === role); return (a.length > 0 || V.server === "") && h("div", { "data-key": "g:" + role }, h("div", { class: "gt" }, h("h2", {}, name), h("span", {}, a.length), h("small", { class: "t2" }, text)),
      a.length ? h("div", { class: "grid nodeg" }, a.map(nodeCard)) : h("section", { class: "card" }, empty("No foreign server yet", "Connect one with a single command. It is paired by a one-time code and then managed from here.", plus("Add foreign server", () => addNode("foreign")), "globe"))); })];
};
function nodeCard(x) {
  const key = "n:" + x.id, off = !x.online;
  return h("section", { class: "card nc", "data-key": key }, h("button", { type: "button", class: "nch rh", "aria-expanded": String(open.has(key)), onclick: () => toggle(key) }, h("span", { class: `tile lg ${off ? "" : "on"}` }, icon(x.role === "iran" ? "node" : "globe", 21)),
    h("span", { class: "bd" }, h("span", { class: "nm" }, x.name, x.id === 0 && h("span", { class: "bdg" }, "Main")), h("span", { class: "ln" }, x.revoked ? dot("bad", "Revoked") : dot(off ? "bad" : "good", off ? "Offline" : "Online"), mono(x.address))), chev()),
    within(key, () => h("div", { class: "ncb" }, x.id ? nodeDetail(x) : localDetail(x))));
}
const usesOf = x => S.tunnels.filter(t => t.iran?.id === x.id || t.node?.id === x.id);
const viewTunnels = x => btn("View tunnels", () => { Q.filter = "all"; V.server = String(x.id); loadRecent(); go("tunnels"); });
const localDetail = x => [mini(x), h("div", { style: { height: "10px" } }), kv([["Tunnels", usesOf(x).length], ["Traffic now", mono(flow(S.host))], ["Uptime", x.load?.uptime == null ? null : span(x.load.uptime)], ["TITAN", mono(S.version)]]),
  h("div", { class: "chiprow" }, viewTunnels(x), btn("Services and system", () => go("services"))),
  further("nm:" + x.id, "More", () => [kv([["Load average", (x.load?.load_average || []).map(l => fix(l, 2)).join("  ") || null], ["Traffic in total", size(S.host.rx + S.host.tx)], ["Engine", S.engine.up ? `${fix(S.engine.cpu_percent, 1)}% of one core, ${size(S.engine.rss)}` : h("span", { class: "rose" }, "Not running")], ["Panel", `${fix(S.panel.cpu_percent, 1)}% of one core, ${size(S.panel.rss)}`], ["Accelerator", accelDot(S.accel.state)], ["Kernel", mono(S.accel.kernel)]]),
    h("div", { class: "chiprow" }, btn("Kernel check", () => { G.node = ""; D.compat = null; go("diagnostics"); }), btn("Traffic", () => { T.scope = "server"; go("traffic"); }), btn("Logs", () => { O.source = "engine"; D.logs = null; go("logs"); }))])];
function nodeDetail(x) {
  const uses = usesOf(x).map(t => t.name);
  return [
    x.online ? mini(x) : h("div", { class: "mini" }, h("p", { class: "t2" }, x.revoked ? "The panel refuses this node. Remove it and pair it again to undo this." : x.reconnecting ? `Reconnecting… last seen ${ago(x.seen)}. Short disruptions heal by themselves; its tunnels keep running.` : `Last seen ${ago(x.seen)}. Check that the server is on and its TITAN agent is running. Its tunnels do not need the panel.`)),
    x.online && !fits(x) && h("div", { class: "note warn" }, "Upgrade required: this node runs an older version. Its tunnels work; new tunnels, tests and system settings need the update."),
    h("div", { style: { height: "10px" } }), kv([["Tunnels", uses.length], ["Traffic now", x.online ? mono(flow(x)) : null], ["Uptime", x.online && x.load?.uptime != null ? span(x.load.uptime) : null], ["TITAN", x.info.version && mono(x.info.version)]]),
    h("div", { class: "chiprow" }, viewTunnels(x), x.online && btn("Services and system", () => go("services", String(x.id))), btn("Update", () => updateNode(x)),
      x.online && x.accel === "AVAILABLE BUT DISABLED" && btn("Turn accelerator on", e => act(e.currentTarget, () => api(`nodes/${x.id}/accel`, { on: true }), "Accelerator on"))),
    further("nm:" + x.id, "More", () => [kv([["Load average", x.online && x.load?.load_average ? x.load.load_average.map(l => fix(l, 2)).join("  ") : null], ["Last seen", ago(x.seen)], ["Traffic in total", size(x.rx + x.tx)], ["System", x.info.os && `${x.info.os} (${x.info.arch || "?"})`], ["Kernel", x.info.kernel && mono(x.info.kernel)], ["Accelerator", x.online ? accelDot(x.accel) : null], x.online && ["Memory of TITAN", `engine ${size(x.engine?.rss)}, agent ${size(x.agent_rss)}`]]),
    h("div", { class: "chiprow" }, x.online && btn("Kernel check", () => { G.node = x.id; D.compat = null; go("diagnostics"); }), btn("Traffic", () => { T.scope = "node:" + x.id; go("traffic"); }), x.online && btn("Logs", () => { O.source = "node:" + x.id; D.logs = null; go("logs"); }),
      ibtn("edit", "Rename", () => renameNode(x)),
      !x.revoked && btn("Revoke", () => confirmDo({ title: `Revoke ${x.name}?`, text: `The panel refuses ${x.name} from now on.${uses.length ? ` Its tunnels (${uses.join(", ")}) keep running until you delete them.` : ""} To undo this, remove the node and pair it again.`, yes: "Revoke node", danger: true, done: "Node revoked", work: () => api(`nodes/${x.id}/revoke`, {}) }), "d"),
      ibtn("bin", "Remove", () => confirmDo({ title: `Remove ${x.name}?`, text: `The panel forgets ${x.name}${uses.length ? ` and can no longer manage its ends of ${uses.join(", ")}` : ""}. Nothing is uninstalled on the server itself.`, yes: "Remove node", danger: true, done: "Node removed", work: force => api(`nodes/${x.id}/remove`, { force }) }), "d"))]),
    x.orphans?.length > 0 && h("div", { style: { "margin-top": "16px" } }, h("h3", {}, "Tunnel halves on this node that belong to nothing here"), x.orphans.map(o => h("div", { class: "flex between", style: { padding: "5px 0" } }, h("span", {}, o.name, " ", h("span", { class: "t2" }, tname(o.transport))), h("span", { class: "flex" }, o.id && btn("Open in Tunnels", () => go("tunnels", o.id), "s"), btn("Delete on node", () => confirmDo({ title: `Delete ${o.name} on ${x.name}?`, text: "If this half belongs to another server, that tunnel ends.", yes: "Delete half", danger: true, done: "Deleted", work: () => api(`nodes/${x.id}/delete-tunnel`, { name: o.name }) }), "s d"))))),
  ];
}
const renameNode = x => dialog("narrow", (d, shut) => { const go = btn("Save", async () => { const r = await run(d, go, () => api(`nodes/${x.id}/rename`, { name: val(d, "name") })); if (r) finish(d, shut, "Renamed"); }, "p"); d.fill(h("form", { style: { display: "contents" }, onsubmit: e => { e.preventDefault(); go.click(); } }, headOf(`Rename ${x.name}`), h("div", { class: "d-body" }, field("Name", input("name", x.name, { maxlength: 32 }))), foot(btn("Cancel", shut), go))); });
const lack = r => !r.packages.length && h("p", { class: "note warn", style: { "margin-top": "14px" } }, "This server holds no node package, so the command cannot install anything. Install TITAN on the node from the archive, then use the join code.");
function addNode(role = "foreign") {
  let iran = role === "iran";
  dialog("", (d, shut) => {
    d.dataset.stay = 1;
    const go2 = btn("Make command", async () => {
      const name = val(d, "name"), before = new Set(S.nodes.map(x => x.id));
      const r = await run(d, go2, () => api("nodes", { name, role: iran ? "iran" : "foreign" })); if (!r) return;
      const c = r[0], left = h("span", { class: "fig" });
      d.fill(headOf(`Set up ${c.name}`, `Run this on the ${iran ? "additional Iran" : "foreign"} server as root. It downloads the node package from this panel, checks it and pairs the server.`),
        h("div", { class: "d-body" }, h("div", { class: "step" }, command(c.command), lack(c),
          h("details", { style: { margin: "14px 0" } }, h("summary", {}, "TITAN is installed there already"), h("div", { style: { "margin-top": "10px" } }, command(`titan node join ${c.code}`))),
          h("p", { class: "note" }, dot("warn", "Waiting for the server"), h("span", { class: "t3" }, "  The code works once, for another "), left))),
        foot(btn("Close", shut)));
      const timer = setInterval(() => {
        if (!d.isConnected || !S) return clearInterval(timer);
        const got = S.nodes.find(x => !before.has(x.id) && x.name === c.name);
        if (got) { clearInterval(timer); open.add("n:" + got.id); go("nodes", String(got.id)); return finish(d, shut, `${got.name} is connected`); }
        const s = c.expires - Date.now() / 1000; left.textContent = s > 0 ? span(s) + "." : "0 s. Make a new command.";
      }, 500);
    }, "p");
    d.fill(h("form", { style: { display: "contents" }, onsubmit: e => { e.preventDefault(); go2.click(); } }, headOf("Add node", "One command sets it up: engine and a small agent, no web page."), h("div", { class: "d-body" }, h("div", { class: "field" }, h("span", {}, "Role"), h("div", { class: "seg w", role: "group", "aria-label": "Role" }, [["iran", "Iran"], ["foreign", "Foreign"]].map(([k, t]) => h("button", { type: "button", "aria-pressed": String(iran === (k === "iran")), onclick: e => { iran = k === "iran"; for (const x of e.currentTarget.parentNode.children) x.setAttribute("aria-pressed", String(x === e.currentTarget)); } }, t))), h("small", {}, "Iran: users connect there. Foreign: the services they reach.")), field("Name", input("name", "", { placeholder: "Frankfurt 1", maxlength: 32, autofocus: true }), "Only for you, to tell your servers apart.")), foot(btn("Cancel", shut), go2)));
  });
}
async function updateNode(x) {
  try { const r = await api(`nodes/${x.id}/command`); dialog("", (d, shut) => d.fill(headOf(`Update ${x.name}`, `Installs version ${S.version} on the node. Pairing and tunnels are kept; its tunnels reconnect once.`), h("div", { class: "d-body" }, command(r.command), lack(r)), foot(btn("Done", shut, "p")))); } catch (e) { toast(e.message, "bad"); }
}
// ---------------------------------------------------------------- forwarded ports
const P = { tunnel: "", find: "", mode: "all", engine: "" };
const engineName = t => ENGINE[t.engine || "titan"]?.[0] || "TITAN";
const portError = s => {
  const m = /^\s*(\d{1,5})(?:-(\d{1,5}))?(?:=(\d{1,5})(?:-(\d{1,5}))?)?(?:\/(tcp|udp|both))?\s*$/.exec(s);
  if (!m) return `"${s.trim()}" is not a port. Examples: 443, 8080=80, 5000-5010/udp`;
  const [a, b, c, e] = m.slice(1, 5).map(x => x && Number(x));
  if ([a, b, c, e].some(x => x != null && (x < 1 || x > 65535))) return "Ports are numbers from 1 to 65535.";
  if (b < a || e < c) return "A range goes from the smaller to the larger port.";
  if (c != null && (b ?? a) - a !== (e ?? c) - c) return "Both ranges need the same length.";
};
/// "443", "8080=80/tcp", "5000-5010=6000-6010/udp" -> parts
function parts(spec) { const [p, proto] = spec.split("/"), [listen, target] = p.split("="); return { listen, target: target || listen, proto: proto || "" }; }
const PROTO = { tcp: "TCP", udp: "UDP", both: "TCP + UDP" };
const HEALTH = { working: ["good", "Working"], ready: ["good", "Ready"], off: ["", "Disabled"], unknown: ["", "Unknown"], "tunnel stopped": ["", "Tunnel stopped"], "tunnel down": ["bad", "Tunnel down"], "blocked by node": ["warn", "Blocked by node"], "target not answering": ["warn", "Service not answering"] };
const rules = () => S.tunnels.flatMap(t => (t.rules || []).map(r => ({ ...r, t, key: `${t.id}/${r.id}` })));
const change = (t, changes, confirm) => api("ports", { tunnel: t, changes, confirm: !!confirm });
const protoOf = (r) => parts(r.ports).proto || (["raptor", "hekaton"].includes(r.t.transport) ? "both" : "tcp");
const able = () => S.tunnels.filter(t => t.role === "iran" && t.state !== "unknown");
const tone = r => ({ working: "var(--mint)", ready: "var(--mint)", "tunnel down": "var(--rose)", "blocked by node": "var(--amber)", "target not answering": "var(--amber)" }[r.health] || "#50627B");
VIEW.ports = () => {
  const every = rules(), all = every.filter(r => inView(r.t)), f = P.find.toLowerCase(), one = S.tunnels.find(t => t.id === P.tunnel);
  const list = all.filter(r => (P.mode === "all" || familyOf(r.t) === P.mode) && (!P.engine || (r.t.engine || "titan") === P.engine) && (!P.tunnel || r.t.id === P.tunnel) && (!f || [r.name, r.description, r.ports, r.t.name, r.t.node?.name, r.t.iran?.name].join(" ").toLowerCase().includes(f)));
  for (const k of [...selected]) if (!every.some(r => r.key === k)) selected.delete(k);
  const chosen = every.filter(r => selected.has(r.key)), good = all.filter(r => ["working", "ready"].includes(r.health)).length, now = all.reduce((a, r) => a + n(r.use?.active), 0);
  const bulk = async (b, make, done) => { const by = chosen.reduce((m, r) => m.set(r.t.id, [...(m.get(r.t.id) || []), r]), new Map()); await act(b, async () => { for (const [t, rs] of by) try { await change(t, rs.map(make)); } catch (e) { if (!e.confirm) throw e; if (await sure({ title: "Please confirm", text: e.message, yes: "Continue", danger: true })) await change(t, rs.map(make), true); } selected.clear(); P.pick = false; }, done); draw(); };
  const add = kind => able().length ? plus("Add port", () => editPort(), kind) : plus("Add tunnel", () => newTunnel(), kind);
  return [
    title("Ports", `${good} of ${all.length} open, ${plural(now, "connection")} now`, add("p")), portTabs(),
    all.length > 0 && h("div", { class: "flex filters" }, (all.length > 8 || P.mode !== "all") && seg(P.mode, [["all", "All"], ["reverse", "Reverse"], ["direct", "Direct"], ["vip", "VIP"]], v => { P.mode = v; draw(); }, "Filter by tunnel mode"),
      h("input", { class: "inp auto", type: "search", placeholder: "Search", "aria-label": "Search ports", value: P.find, oninput: e => { P.find = e.target.value; draw(); } }),
      (all.length > 8 || P.tunnel) && choose("", P.tunnel, [["", "All tunnels"], ...S.tunnels.map(t => [t.id, `${t.name} (${t.iran?.name})`])], { auto: true, "aria-label": "Tunnel", onchange: e => go("ports", e.target.value) }),
      (all.length > 8 || P.engine) && choose("", P.engine, [["", "All engines"], ...Object.entries(ENGINE).map(([k, x]) => [k, x[0]])], { auto: true, "aria-label": "Forwarding engine", onchange: e => { P.engine = e.target.value; draw(); } }),
      btn(P.pick ? "Done" : "Select", () => { P.pick = !P.pick; selected.clear(); draw(); }, "", { "aria-pressed": String(!!P.pick) })),
    list.length ? h("div", { class: "grid portg" }, list.map(portCard)) : h("section", { class: "card" }, all.length ? empty("Nothing found", one && !f ? `${one.name} forwards no ports of this kind yet.` : "No port matches the search and the filters.", h("div", { class: "flex center" }, one && !f && plus("Add port", () => editPort(), ""), btn("Show all", () => { P.find = ""; P.mode = "all"; P.engine = ""; go("ports"); draw(); })), "port")
      : empty("No forwarded ports here", able().length ? "Add a port so users can reach a service through a tunnel." : "A forwarded port needs a tunnel.", add("p"), "port")),
    P.pick && h("div", { class: "selbar", "data-key": "bulk" }, h("span", {}, `${chosen.length} selected`), btn("Select all shown", () => { list.filter(r => r.t.state !== "unknown").forEach(r => selected.add(r.key)); draw(); }), btn("Enable", e => bulk(e.currentTarget, r => ({ do: "edit", id: r.id, enabled: true }), "Ports enabled"), "", { disabled: !chosen.length }), btn("Disable", e => bulk(e.currentTarget, r => ({ do: "edit", id: r.id, enabled: false }), "Ports disabled"), "", { disabled: !chosen.length }),
      btn("Delete", async e => { const b = e.currentTarget; if (await sure({ title: `Delete ${plural(chosen.length, "forwarded port")}?`, text: `${chosen.map(r => r.name || parts(r.ports).listen).join(", ")}: they close at once and their users are disconnected.`, yes: "Delete ports", danger: true })) bulk(b, r => ({ do: "delete", id: r.id }), "Ports deleted"); }, "d", { disabled: !chosen.length })),
  ];
};
function portCard(r) {
  const p = parts(r.ports), hl = HEALTH[r.health] || ["", r.health], off = r.t.state === "unknown", t = r.t, C = 2 * Math.PI * 44, host = t.far?.target_host && t.far.target_host !== "auto" ? t.far.target_host : "127.0.0.1", name = r.name || `Port ${p.listen}`;
  const past = (recents.get(`rule:${t.id}/${r.id}`) || []).map(x => n(x.rx) + n(x.tx)), most = Math.max(1, ...past), bars = [...Array(24 - past.length).fill(null), ...past], target = `${host}:${p.target}`;
  const share = () => { const a = addrOf(t.iran), full = `${a && a.includes(":") ? `[${a}]` : a}:${p.listen}`, shown = () => dialog("sm", (d, shut) => d.fill(headOf("Address for users", `${PROTO[protoOf(r)]}, through ${t.name}.`), h("div", { class: "d-body" }, command(full)), foot(btn("Done", shut, "p")))); navigator.clipboard?.writeText ? navigator.clipboard.writeText(full).then(() => toast(`${full} copied`, "good"), shown) : shown(); };
  return h("section", { class: "card pc", "data-key": "p:" + r.key, style: { "--c": tone(r) } },
    h("div", { class: "hd" }, h("div", { class: "nmx" }, h("h2", { class: "pn" }, p.listen, h("small", {}, protoOf(r) === "both" ? "TCP and UDP" : PROTO[protoOf(r)])), h("p", { class: "sub1", title: target }, dot(...hl), `, ${r.name && r.name !== "Port " + p.listen ? r.name + ", " : ""}to ${t.node?.name || t.name}`)), P.pick ? h("button", { type: "button", class: "cb", role: "checkbox", "aria-checked": String(selected.has(r.key)), "aria-label": `Select port ${p.listen}`, disabled: off, onclick: () => { selected.has(r.key) ? selected.delete(r.key) : selected.add(r.key); draw(); } }, h("span", { class: "bx" }, icon("check", 13))) : sw(r.enabled, `Port ${p.listen} enabled`, e => flip(r, e.currentTarget), off)),
    h("div", { class: "tri" }, h("div", {}, h("div", { class: "cap" }, "Up"), h("b", {}, icon("up2", 14, "ice"), r.tx_rate == null ? "–" : num(r.tx_rate, "line"))), h("div", {}, h("div", { class: "cap" }, "Down"), h("b", {}, icon("dn2", 14, "mint"), r.rx_rate == null ? "–" : num(r.rx_rate, "line"))), h("div", {}, h("div", { class: "cap" }, "Users"), h("b", {}, off ? "–" : n(r.use?.active)))),
    off && h("p", { class: "note warn" }, `${t.iran.name} is offline; ports can be changed once it is back.`),
    r.health === "target not answering" && h("p", { class: "note warn" }, `Users reach port ${p.listen}, but nothing answers on port ${p.target} of ${t.node?.name || "the foreign server"}. Is the service running there?`),
    r.health === "blocked by node" && h("div", { class: "note warn" }, h("p", { style: { "margin-bottom": "8px" } }, `${t.node?.name} does not allow port ${p.target} yet, because this port was opened with the command line.`), !off && btn("Allow on node", e => act(e.currentTarget, () => api("ports/sync", { tunnel: t.id }), "The node allows it now"), "s")),
    h("div", { class: "pcf" }, h("button", { type: "button", class: "txt", "aria-expanded": String(open.has("pd:" + r.key)), onclick: () => toggle("pd:" + r.key) }, "Details ", chev(14)),
      (() => { const b = btn("", e => menu(e.currentTarget, [!off && ["tune", "Settings", () => editPort(r)], ["share", "Share", share], ["tun", "Open tunnel", () => go("tunnels", t.id)], !off && ["copy", "Duplicate", () => editPort(null, r)], !off && ["bin", "Delete", () => confirmDo({ title: `Delete port ${p.listen}?`, text: `${PROTO[protoOf(r)]} port ${p.listen} on ${t.iran.name} closes at once${n(r.use?.active) ? ` and ${plural(r.use.active, "connection")} will end` : ""}. The tunnel ${t.name} and its other ports stay.`, yes: "Delete port", danger: true, done: "Port deleted", work: () => change(t.id, [{ do: "delete", id: r.id }]) }), "d"]]), "o", { "aria-haspopup": "menu", "aria-label": `More actions for port ${p.listen}` }); b.append(icon("dots", 18)); return b; })()),
    within("pd:" + r.key, () => h("div", { class: "kvs1" }, kv([["Goes to", target], ["Listens on", mono(`${t.iran?.name || "Iran"}, ${(t.settings || []).find(s => s[0] === "bind")?.[1]?.replace("auto", "all addresses") || "all addresses"}`)], ["Engine", engineName(t)], ["Carried", h("span", {}, mono(size(n(r.rx) + n(r.tx))))], ["Connections in all", off ? null : `${n(r.use?.total)}${n(r.use?.failed) ? `, ${n(r.use.failed)} failed` : ""}`], ["Through", `${t.name}, ${nameOf(t) || "unknown"}`], r.description && ["Description", r.description]]))));
}
async function flip(r, button) {
  const on = !r.enabled, c = [{ do: "edit", id: r.id, enabled: on }], live = S.tunnels.find(t => t.id === r.t.id)?.rules?.find(x => x.id === r.id) || r, was = live.enabled;
  if (button.disabled) return; live.enabled = on; draw(); button.disabled = true;
  const back = () => { const x = S?.tunnels.find(t => t.id === r.t.id)?.rules?.find(x => x.id === r.id); if (x) x.enabled = was; };
  try {
    try { note(await change(r.t.id, c)); } catch (e) { if (!e.confirm) throw e; if (!await sure({ title: "Please confirm", text: e.message, yes: "Enable port", danger: true })) return back(); note(await change(r.t.id, c, true)); }
    toast(on ? "Port enabled" : "Port disabled", "good");
  } catch (e) { back(); toast(e.message, "bad"); } finally { button.disabled = false; draw(); }
}
/// A copy starts at the wanted tunnel, without the port that is taken.
/// `like`: a port whose entries are the start of a new one.
function editPort(r, like) {
  const list = able(), p = r || like ? parts((r || like).ports) : { listen: "", target: "" }; if (like) p.listen = ""; if (!list.length) return newTunnel();
  dialog("", (d, shut) => {
    d.dataset.stay = 1; let timer, asked = 0;
    const now = () => S.tunnels.find(t => t.id === val(d, "tunnel")) || list[0];
    const read = () => { const proto = "/" + val(d, "proto"), target = val(d, "target"), listen = val(d, "listen").split(",").map(x => x.trim()).filter(Boolean); return { listen, target, specs: listen.map(l => (l.includes("=") || !target || target === l ? l : `${l}=${target}`) + (l.includes("/") ? "" : proto)) }; };
    const says = h("div", { class: "says", hidden: true }), tell = (...k) => { says.hidden = !k.length; says.replaceChildren(...k); };
    const check = async () => {
      const { listen, specs } = read(), my = ++asked; if (!listen.length || specs.map(portError).some(Boolean) || (r && specs.join() === `${r.ports.includes("/") ? r.ports : r.ports + "/" + protoOf(r)}`)) return tell();
      try {
        const v = await api("ports/check", { tunnel: now().id, ports: specs.join(",") }); if (my !== asked || !d.isConnected) return;
        const own = r ? parts(r.ports).listen : "", busy = v.ports.filter(x => !x.free && String(x.port) !== own), silent = (v.services || []).filter(x => !x.listening), out = [];
        if (busy.length) out.push(h("p", { class: "rose" }, `${v.server}: ${busy[0].protocol.toUpperCase()} port ${busy[0].port} is ${busy[0].reason || "in use"}`), v.alternatives?.length > 0 && listen.length === 1 && h("div", { class: "alts" }, h("span", { class: "t2" }, "Free there:"), v.alternatives.map(a => h("button", { type: "button", class: "btn", onclick: () => { const l = d.querySelector("[name=listen]"), t = d.querySelector("[name=target]"); if (!t.value) t.value = l.value; l.value = a; check(); } }, a))));
        else out.push(h("p", { class: "mint okt" }, `Free on ${v.server}`));
        if (v.services == null) out.push(h("p", { class: "t2" }, "The foreign server is offline; whether a service answers is unknown.")); else if (silent.length) out.push(h("p", { class: "amber" }, `Nothing listens on ${silent[0].protocol?.toUpperCase() || ""} port ${silent[0].port} of ${now().node?.name} yet.`));
        tell(...out.filter(Boolean));
      } catch { tell(); }
    };
    const soon = () => { clearTimeout(timer); timer = setTimeout(check, 450); };
    const go = btn(r ? "Save" : "Add port", async () => {
      d.querySelector(".error")?.remove();
      const bad = e => d.querySelector(".d-body").append(h("p", { class: "error", role: "alert" }, e)), { listen, target, specs } = read();
      if (!listen.length) return bad("Enter the port your users connect to.");
      if (target && listen.length > 1) return bad("With several ports, leave the destination empty or add them one by one.");
      const e = specs.map(portError).find(Boolean); if (e) return bad(e);
      if (r && specs.length > 1) return bad("An entry holds one port or one range.");
      const name = val(d, "name"), description = val(d, "description"), changes = r ? [{ do: "edit", id: r.id, name, description, ports: specs[0] }] : specs.map(ports => ({ do: "add", name, description, ports }));
      const out = await run(d, go, confirm => change(r ? r.t.id : val(d, "tunnel"), changes, confirm)); if (out) { note(out[0]); finish(d, shut, r ? "Port saved" : specs.length > 1 ? "Ports added" : "Port added"); }
    }, "p");
    const num = { inputmode: "text", autocapitalize: "none", spellcheck: "false", oninput: soon };
    d.fill(h("form", { style: { display: "contents" }, onsubmit: e => { e.preventDefault(); go.click(); } }, headOf(r ? "Port settings" : "Add port", r ? "Users of this port reconnect if the port or destination changes. Other ports are not touched." : "Users connect to a port on the Iran server. The tunnel carries them to your service on the foreign side."),
      h("div", { class: "d-body" }, field("Tunnel", choose("tunnel", (r || like)?.t.id || (list.some(t => t.id === P.tunnel) ? P.tunnel : page === "tunnels" && list.some(t => t.id === child) ? child : "") || list[0].id, list.map(t => [t.id, `${t.name}: ${ends(t)}, ${nameOf(t)}`]), { disabled: !!r, onchange: check })),
        h("div", { class: "two" }, field("Listen port", input("listen", p.listen, { placeholder: "443 or 5000-5010", autofocus: true, ...num }), r ? "One port or a range, on the Iran server." : "One port, a range, or several with commas."), field("Destination port", input("target", p.target === p.listen ? "" : p.target, { placeholder: "Same as listen port", ...num }), "Port of the service on the foreign server.")), says,
        h("div", { class: "two" }, field("Protocol", choose("proto", r || like ? protoOf(r || like) : "tcp", Object.entries(PROTO), { onchange: check })), field("Name", input("name", r?.name || (like?.name ? `${like.name} copy`.slice(0, 40) : ""), { placeholder: "Optional", maxlength: 40 }))),
        field("Description", input("description", r?.description, { placeholder: "Optional", maxlength: 200 }))), foot(btn("Cancel", shut), go)));
  });
}

// ---------------------------------------------------------------- balancers
const STRAT = { least: ["Fewest users", "A new user goes to the tunnel that has the fewest for its weight. Right for most."], quality: ["Best quality", "The tunnel with the best round trip, jitter and packet loss together gets new users. Right for games and calls."], speed: ["Most speed per user", "Watches how much each tunnel really carries, without test traffic, and sends new users where each gets the most."], loss: ["Least packet loss", "The tunnel that loses the fewest packets gets new users."], latency: ["Lowest round trip", "The tunnel with the lowest round trip gets new users; nearly equal ones share."], failover: ["Fallback", "Everybody uses the first tunnel. If it is cut off, or loses more packets than allowed, new users go over the next one until it is good again."], round: ["In turn", "New users go to the tunnels one after the other, by weight."], source: ["Same user, same tunnel", "A user address always gets the same tunnel while that is up."] };
const BSTATE = { ready: ["good", "Active"], degraded: ["warn", "Partly down"], down: ["bad", "All tunnels down"], error: ["bad", "Error"], stopped: ["", "Stopped"], unknown: ["", "Unknown"] };
const specOf = g => ({ name: g.name, enabled: g.enabled, listen: g.listen, ...(g.bind && { bind: g.bind }), strategy: g.strategy, ...(g.max_loss && { max_loss: g.max_loss }), members: g.members.map(m => ({ tunnel: m.tunnel, weight: m.weight })) });
const saveBalancer = (iran, spec, fresh, confirm) => api("balancers", { iran, spec, new: !!fresh, confirm: !!confirm });
const canBalance = () => S.tunnels.filter(t => t.role === "iran" && t.state !== "unknown");
VIEW.balancers = () => {
  const all = (S.balancers || []).filter(g => V.server === "" || String(g.iran?.id) === V.server || g.members.some(m => String(m.node?.id) === V.server)), add = plus("Add balancer", () => editBalancer(), "p", { disabled: !canBalance().length });
  return [title("Balancers", "One port, several tunnels behind it.", add), portTabs(),
    all.length ? h("div", { class: "stack" }, all.map(balancerCard)) : h("section", { class: "card" }, canBalance().length ? empty("No balancers yet", "Choose a port and the tunnels that serve it together, also with different protocols or foreign servers. Each connection stays on one tunnel; many connections share them all.", plus("Add balancer", () => editBalancer()), "bal") : empty("No balancers yet", "A balancer needs tunnels to choose from. Add one first.", plus("Add tunnel", () => newTunnel()), "bal"))];
};
function balancerCard(g) {
  const R = 66, G = 10, H = g.members.length * (R + G) - G, y = i => i * (R + G) + R / 2, off = g.state === "unknown", iran = g.iran?.id ?? 0, live = g.members.reduce((a, m) => a + n(m.users), 0), most = Math.max(live, 1), key = "b:" + g.id, ports = g.listen.split(",").map(s => s.trim());
  const flip = b => act(b, () => saveBalancer(iran, { ...specOf(g), enabled: !g.enabled }), g.enabled ? "Balancer stopped" : "Balancer started");
  return h("section", { class: "card blc", "data-key": key }, h("div", { class: "hd" }, h("span", { class: `tile lg ${g.state === "ready" ? "on" : ""}` }, icon("bal", 21)), h("div", { class: "grow" }, h("h2", {}, g.name), h("p", { class: "cap" }, `${g.iran?.name || "Iran"} · ${STRAT[g.strategy]?.[0] || g.strategy}${g.max_loss ? `, also above ${g.max_loss}% packet loss` : ""}`)), chipOf(BSTATE[g.state] || ["", g.state]), sw(g.enabled, `Balancer ${g.name} enabled`, e => flip(e.currentTarget), off)),
    fallNow(g) && h("div", { class: "note warn", "data-key": "now", style: { "margin-top": "14px" } }, fallNow(g)),
    g.error && g.enabled && h("div", { class: "note bad", style: { "margin-top": "14px" } }, g.error),
    h("div", { class: "fan", style: { "min-height": `${134 + 38 * Math.min(ports.length, 4)}px` } }, h("div", { class: "hub" }, h("div", { class: "srv" }, icon("users", 26)), h("p", {}, h("b", { class: "mono brk", title: ports.join(", ") }, ports.slice(0, ports.length > 4 ? 3 : 4).map(p => h("div", {}, p)), ports.length > 4 && h("div", {}, `and ${ports.length - 3} more`)), h("small", {}, off ? "–" : plural(live, "user")))),
      h("svg", { class: "wires", viewBox: `0 0 100 ${H}`, preserveAspectRatio: "none", style: { height: `${H}px` }, "aria-hidden": "true" }, g.members.flatMap((m, i) => { const d = `M0 ${H / 2}C55 ${H / 2} 45 ${y(i)} 100 ${y(i)}`, c = m.state === "connected" && g.enabled ? "" : "off"; return [h("path", { class: `wr ${c}`, d }), h("path", { class: `wv ${c} ${n(m.rx_rate) + n(m.tx_rate) > 0 ? "go" : ""}`, d, pathLength: 100 })]; })),
      h("div", { class: "mems" }, g.members.map((m, i) => h("button", { type: "button", class: `mem ${joined.has(m.id) ? "joined" : ""}`, "data-key": "m" + m.id, onclick: () => go("tunnels", m.id) }, lamp((STATE[m.state] || [""])[0]), h("span", { class: "bd" }, h("span", { class: "nm" }, h("span", { class: "cut" }, m.tunnel), g.strategy === "failover" && h("span", { class: `bdg ${g.serving === m.tunnel ? "ice" : ""}` }, g.serving === m.tunnel ? "In use" : i ? `Spare ${i}` : "Main"), h("span", { class: `bdg ${g.strategy === "failover" ? "wide" : ""}` }, tname(m.transport))), h("span", { class: "ln" }, `${m.node?.name || "Foreign server not linked"}${m.state === "connected" ? `, ${rtt(m.rtt_ms)}${n(m.loss_percent) >= .1 ? `, ${fix(m.loss_percent, 1)}% lost` : ""}` : `, ${(STATE[m.state] || ["", m.state])[1].toLowerCase()}`}${m.blocked ? ", ports not allowed there yet" : ""}${m.avoided && m.state === "connected" ? `, back after ${span(Math.max(n(m.back_in), 1))} of quiet` : ""}`), h("span", { class: "bar thin" }, h("i", { style: { width: `${100 * n(m.users) / most}%` } }))),
        h("span", { class: "mr" }, h("b", {}, m.users == null ? "–" : m.users, h("small", {}, m.users === 1 ? " user" : " users")), h("small", {}, m.rx_rate == null ? "–" : num(n(m.rx_rate) + n(m.tx_rate), "rate"))))))),
    h("div", { class: "toolbar bft" }, h("span", { class: "t2 sm" }, `Now ${flow(g)}`, g.turned_away > 0 && `, ${plural(g.turned_away, "user")} turned away because no tunnel was up`), h("span", { class: "flex" }, ibtn("edit", "Edit", () => editBalancer(g), "", { disabled: off }), ibtn("bin", "Delete", () => confirmDo({ title: `Delete balancer ${g.name}?`, text: `Its ports close and ${live ? plural(live, "user") + " lose" + (live === 1 ? "s" : "") + " the connection" : "nobody can use them any more"}. The tunnels stay as they are.`, yes: "Delete balancer", danger: true, done: "Balancer deleted", work: () => api(`balancers/${encodeURIComponent(g.id)}/delete`, {}) }), "d", { disabled: off }))));
}
function editBalancer(g) {
  const irans = servers("iran").filter(x => canBalance().some(t => t.iran.id === x.id)), v = { iran: g ? g.iran?.id ?? 0 : irans.some(x => String(x.id) === V.server) ? Number(V.server) : irans[0].id, strategy: g?.strategy || "least", loss: String(g ? g.max_loss ?? 0 : 5), list: new Map(g?.members.map(m => [m.tunnel, m.weight]) || []) };
  const free = () => { for (let i = 1; ; i++) if (!(S.balancers || []).some(x => x.name === `balance-${i}`)) return `balance-${i}`; };
  dialog("", (d, shut) => {
    d.dataset.stay = 1; d.addEventListener("input", () => d.querySelector(".d-body > .error")?.remove());
    const mine = () => canBalance().filter(t => t.iran.id === v.iran);
    const pick = t => { v.list.has(t) ? v.list.delete(t) : v.list.set(t, 1); paint(); };
    const up = t => { const a = [...v.list], i = a.findIndex(x => x[0] === t); if (i > 0) [a[i - 1], a[i]] = [a[i], a[i - 1]]; v.list = new Map(a); paint(); };
    const row = t => { const on = v.list.has(t.name), i = [...v.list.keys()].indexOf(t.name); return h("div", { class: "brow", "data-key": t.id }, h("button", { type: "button", class: "chip grow", role: "checkbox", "aria-checked": String(on), onclick: () => pick(t.name) }, h("span", { class: "bx" }, icon("check", 13)), h("span", {}, t.name, h("small", {}, `${nameOf(t)}, ${t.node?.name || "other server"}, ${stateOf(t)[1].toLowerCase()}`))),
      on && (v.strategy === "failover" ? h("span", { class: "flex nowrap" }, h("span", { class: "bdg ice" }, i ? `Spare ${i}` : "Main"), h("button", { type: "button", class: "ib", "aria-label": `Move ${t.name} up`, disabled: !i, onclick: () => up(t.name) }, icon("up2", 16))) : h("label", { class: "wgt" }, h("span", {}, "Weight"), h("input", { class: "inp", type: "number", min: 1, max: 100, inputmode: "numeric", value: v.list.get(t.name), oninput: e => v.list.set(t.name, Math.max(1, Math.min(100, Number(e.target.value) || 1))) })))); };
    const box = h("div", { class: "stack", style: { gap: "8px" } });
    const paint = () => { const all = mine(), order = v.strategy === "failover" ? [...[...v.list.keys()].map(k => all.find(t => t.name === k)).filter(Boolean), ...all.filter(t => !v.list.has(t.name))] : all; children(box, order.map(row)); };
    const go2 = btn(g ? "Save" : "Create balancer", async () => {
      d.querySelector(".d-body > .error")?.remove();
      const bad = e => d.querySelector(".d-body").append(h("p", { class: "error", role: "alert" }, e)), listen = val(d, "listen"), bind = val(d, "bind");
      const e = !listen ? "Enter at least one port." : listen.split(",").map(portError).find(Boolean) || (!v.list.size && "Choose at least one tunnel."); if (e) { bad(e); return d.querySelector(".error").scrollIntoView({ block: "nearest" }); }
      const spec = { name: g?.name || val(d, "name").toLowerCase(), enabled: g?.enabled ?? true, listen, ...(bind && bind !== "auto" && { bind }), strategy: v.strategy, ...(v.strategy === "failover" && Number(v.loss) && { max_loss: Number(v.loss) }), members: [...v.list].map(([tunnel, weight]) => ({ tunnel, weight })) };
      const r = await run(d, go2, c => saveBalancer(v.iran, spec, !g, c)); if (r) { note(r[0]); go("balancers"); finish(d, shut, g ? "Balancer saved" : "Balancer created"); }
    }, "p");
    d.fill(headOf(g ? `Edit ${g.name}` : "New balancer", "Users connect to these ports on the Iran server; the chosen tunnels carry them."), h("div", { class: "d-body" },
      !g && irans.length > 1 && field("Iran server", choose("iran", String(v.iran), irans.map(x => [String(x.id), x.name]), { onchange: e => { v.iran = Number(e.target.value); v.list.clear(); paint(); } })),
      h("div", { class: "two" }, field("Ports", input("listen", g?.listen || "", { placeholder: "443, 8080=80, 5000/udp", autofocus: !g }), "Like in Ports. TCP and UDP unless you say otherwise."), g ? field("Name", input("name", g.name, { disabled: true })) : field("Name", input("name", free(), { maxlength: 12 }), "1 to 12 characters: a-z, 0-9, -")),
      h("div", { class: "field" }, h("span", {}, "Tunnels"), box),
      h("div", { class: "field" }, h("span", {}, "Who gets a new user"), choose("strategy", v.strategy, Object.entries(STRAT).map(([k, x]) => [k, x[0]]), { onchange: e => { v.strategy = e.target.value; d.querySelector("[data-say=strat]").textContent = STRAT[v.strategy][1]; d.querySelector("[data-loss]").hidden = v.strategy !== "failover"; paint(); } }), h("small", { "data-say": "strat", class: "t2" }, STRAT[v.strategy][1])),
      h("div", { "data-loss": true, hidden: v.strategy !== "failover" }, lossField(v)),
      h("details", { class: "adv" }, h("summary", {}, "Advanced", g?.bind && h("span", { class: "bdg" }, "set")), h("div", { style: { "padding-top": "10px" } }, field("Listen address", input("bind", g?.bind || ""), "Empty = all addresses of the Iran server.")))), foot(btn("Cancel", shut, "k"), go2));
    paint();
  });
}
// ---------------------------------------------------------------- connection tests
/// What is chosen: null means the usual start, this server and the first foreign one.
const C = { iran: null, foreign: null, all: true, only: new Set(), full: false, secs: "5", mode: "normal", profile: "throughput", engine: "titan", port: "", limits: false, run: null, sort: "score" };
const MOST = 24;
function chosenEnds(side) {
  const can = servers(side).filter(fits);
  if (!C[side]) return can.slice(0, 1);
  return can.filter(x => C[side].has(x.id));
}
const testPaths = () => chosenEnds("iran").flatMap(a => chosenEnds("foreign").map(b => ({ a, b, key: `${a.id}/${b.id}` })));
/// What the servers answer about each path; asked again when the page opens or a choice changes.
const dries = new Map();
const limitsOf = () => ({ full: C.full, seconds: Number(C.secs), mode: C.mode, profile: C.profile, engine: C.engine, ...(C.port && { port: Number(C.port) }) });
const dryKey = p => p.key + JSON.stringify(limitsOf());
let asking = false;
async function loadDry() {
  if (asking || !S || !me) return; asking = true;
  try {
    for (;;) {
      const todo = testPaths().slice(0, MOST).filter(p => !dries.has(dryKey(p))).slice(0, 4); if (!todo.length || page !== "tests") break;
      await Promise.all(todo.map(async p => { const k = dryKey(p); try { dries.set(k, await api("compare", { iran: p.a.id, node: p.b.id, ...limitsOf(), dry: true }, true)); } catch (e) { dries.set(k, { error: e.message }); } }));
      if (!me) return; draw();
    }
  } finally { asking = false; }
}
const wanted = id => C.all || C.only.has(id);
/// Protocols of a path that will really be measured.
const runs = d => (d?.transports || []).filter(t => t.status !== "unavailable" && wanted(t.id));
const WORD = { ok: ["good", "Completed"], partial: ["warn", "Incomplete"], measured: ["", "Waiting"], failed: ["bad", "Failed"], unavailable: ["", "Unavailable"], waiting: ["", "Waiting"], building: ["warn", "Building"], connecting: ["warn", "Connecting"], connected: ["good", "Connected"], removing: ["", "Removing"], testing: ["ice", "Testing"], cancelled: ["", "Cancelled"] };
const stateWord = x => WORD[x.status === "running" ? x.stage || "connecting" : x.status] || ["", cap1(x.status)];
/// What was chosen for a comparison. Older results also list the rest.
const picked = r => (r?.transports || []).filter(x => !["skipped", "unavailable"].includes(x.status));
const missing = r => r?.unavailable || (r?.transports || []).filter(x => x.status === "unavailable");
const SORT = { score: ["Best balanced", x => x.score, v => `score ${fix(v, 1)}`, "overall"], down: ["Download", x => x.summary?.download_mbps, Mb, "download"], up: ["Upload", x => x.summary?.upload_mbps, Mb, "upload"], ping: ["Round trip", x => x.summary?.rtt_p50_ms, v => `${fix(v, v < 10 ? 2 : 1)} ms`, "ping"] };
const nodeRow = (x, on, f, off) => h("button", { type: "button", class: "nr", role: "checkbox", "aria-checked": String(on), "data-key": "nr" + x.id, disabled: off || !fits(x), onclick: f }, h("span", { class: "tile" }, icon(x.role === "iran" ? "node" : "globe", 19)), h("span", { class: "bd" }, h("span", { class: "nm" }, x.name, x.id === 0 && h("small", {}, "Main")), h("span", { class: "ln" }, dot(x.online ? "good" : "bad", !x.online ? "Offline" : fits(x) ? "Online" : "Upgrade required"), mono(x.address))), h("span", { class: "ck" }, icon("check", 13)));
const optRow = (name, control, hint) => h("div", { class: "opt" }, h("div", { class: "ol" }, name), h("div", { class: "oc" }, control, hint && h("p", { class: "hint" }, hint)));

VIEW.tests = () => {
  const busy = S.job?.kind === "compare", other = S.job && !busy, paths = testPaths(), known = paths.map(p => ({ ...p, d: dries.get(dryKey(p)) })), ready = known.every(p => p.d), can = known.filter(p => runs(p.d).length);
  const steps = can.reduce((a, p) => a + runs(p.d).length * p.d.plan.rounds, 0), secs = can.reduce((a, p) => a + (p.d.plan.steps ? p.d.plan.seconds / p.d.plan.steps : 0) * runs(p.d).length * p.d.plan.rounds, 0);
  const set = (k, v) => { C[k] = v; loadDry(); draw(); }, now = side => new Set(chosenEnds(side).map(x => x.id));
  // What the chosen paths say about a method: ready somewhere, or why nowhere.
  const says = m => { const rows = known.map(p => p.d?.transports?.find(x => x.id === m.id)).filter(Boolean), no = rows.filter(x => x.status === "unavailable"), never = !!m.blocked || (rows.length > 0 && no.length === rows.length); return { never, why: no[0]?.reason, some: no.length && !never ? `${rows.length - no.length} of ${rows.length} paths` : null }; };
  const usable = M.filter(m => !says(m).never), names = usable.filter(m => wanted(m.id)), ip = names.some(isIp), rev = names.some(m => !isIp(m));
  const flipEnd = (side, id) => { const s = now(side); s.has(id) ? s.delete(id) : s.add(id); set(side, s); };
  const group = (name, side, kind) => { const all = servers(side), s = now(side); return h("div", { "data-key": side }, h("div", { class: "gh" }, lamp(kind), h("span", {}, name), h("span", { class: "mono" }, `${s.size}/${all.length}`), h("button", { type: "button", class: "txt", "aria-label": `Select all ${name} nodes`, onclick: () => set(side, new Set(all.filter(fits).map(x => x.id))) }, "All"), h("button", { type: "button", class: "txt", "aria-label": `Select no ${name} nodes`, onclick: () => set(side, new Set()) }, "None")),
    all.length ? h("div", { class: "nl" }, all.map(x => nodeRow(x, s.has(x.id), () => flipEnd(side, x.id)))) : h("div", { class: "note" }, "A test runs between one Iran server and one foreign server. ", plus("Add foreign server", () => addNode("foreign"), "s"))); };
  const start = e => act(e.currentTarget, async () => {
    const [p, ...more] = can, r = await api("compare", { iran: p.a.id, node: p.b.id, ...limitsOf(), ...(!C.all && { transports: names.map(m => m.id) }), also: more.map(x => [x.a.id, x.b.id]) });
    if (r.queued) return toast(`Added to the queue: ${plural(r.queued, "comparison")} waiting`, "good");
    C.run = r.id; open.add(`g:${r.id}:${p.key}`); await get("tests", "tests"); await new Promise(r => setTimeout(r, 300)); jump(document.getElementById("run"));
  });
  const shown = D.tests && runOf(), found = !!(shown?.live ? S.job.find : shown?.paths.some(p => p.r?.find));
  const wrong = known.find(p => p.d?.error)?.d.error, tooMany = paths.length > MOST, gone = known.length - can.length;
  const say = tooMany ? `Choose at most ${MOST} paths for one run.` : wrong || (!paths.length ? "Choose at least one Iran and one foreign server." : other ? "Another test is running; two at once would disturb each other." : !names.length ? "Choose at least one protocol." : ready && !can.length ? "None of the chosen protocols can run on these paths." : "");
  return [
    title("Tests", "Finds the fastest protocol between two servers. Tunnels in use are not touched.", servers("foreign").length > 0 && btn("Find the best tunnel", () => findTunnel({ iran: String(chosenEnds("iran")[0]?.id ?? 0), node: String((chosenEnds("foreign")[0] || servers("foreign")[0]).id) }), "p")),
    // Whoever looks for the best tunnel wants the answer, not the settings of other tests.
    found && h("div", { id: "run", class: "stack", "data-key": "run", style: { "margin-bottom": "28px" } }, results()),
    h("div", { class: "stack lab0", "data-key": "setup" },
      h("section", { class: "card" }, h("div", { class: "sec" }, h("span", { class: "no" }, "A"), h("div", {}, h("h2", {}, "Servers"), h("p", {}, "Every Iran server is tested with every foreign server you choose."))), h("div", { class: "paths" }, group("Iran", "iran", "ice"), group("Foreign", "foreign", ""))),
      h("section", { class: "card" }, h("div", { class: "sec" }, h("span", { class: "no" }, "B"), h("div", {}, h("h2", {}, "Protocols"), h("p", {}, C.all ? "All that are ready on these paths. Tap one to test only that." : "Only the chosen ones are tested and shown."))), h("div", { class: "swrow" }, h("span", {}, "All ready protocols"), sw(C.all, "All ready protocols", () => { C.all = !C.all; C.only = new Set(); if (!C.all) open.add("protos"); draw(); }), h("span", { class: "cap", role: "status" }, `${names.length} of ${M.length}`)),
        !C.all && !open.has("protos") && h("p", { class: "t2 sm", style: { "margin-top": "8px" } }, names.map(m => m.name).join(", ") || "None chosen"),
        further("protos", "Choose protocols", () => methodGrid("checkbox", m => { const s = says(m); return { on: !s.never && wanted(m.id), off: s.never, why: s.why, note: s.some }; }, m => { if (C.all) { C.all = false; C.only = new Set([m.id]); } else C.only.has(m.id) ? C.only.delete(m.id) : C.only.add(m.id); draw(); }))),
      h("section", { class: "card nc opt1", "data-key": "opt" }, h("button", { type: "button", class: "nch rh", "aria-expanded": String(open.has("opt")), onclick: () => toggle("opt") }, h("span", { class: "bd" }, h("h2", {}, "Options"), h("p", { class: "sub1" }, `${timeName(Number(C.secs))} each way, ${C.full ? "three rounds" : "one round"}`)), chev()), within("opt", () => h("div", { class: "ncb opts" },
        optRow("Time per direction", seg(C.secs, TIMES.map(v => [v, timeName(v)]), v => set("secs", v), "Seconds per direction")),
        optRow("Rounds", seg(C.full ? "3" : "1", [["1", "One"], ["3", "Three"]], v => set("full", v === "3"), "Rounds"), C.full ? "Three times in random order; shows how much the values vary." : "Quick. Use three before you decide."),
        ip && optRow("Profile of IP tunnels", seg(C.profile, Object.entries(PROFILE).map(([k, x]) => [k, x[0]]), v => set("profile", v), "Profile of the IP tunnels"), PROFILE[C.profile][1]),
        ip && optRow("Forwarding engine", seg(C.engine, Object.entries(ENGINE).map(([k, x]) => [k, x[0]]), v => set("engine", v), "Forwarding engine of the IP tunnels"), "The test port goes through the same engine as your users later."),
        rev && optRow("Mode of Reverse tunnels", seg(C.mode, Object.entries(MODE).map(([k, x]) => [k, x[0]]), v => set("mode", v), "Mode of the reverse tunnels"), MODE[C.mode][1]),
        rev && optRow("Tunnel port of Reverse", h("input", { class: "inp auto", name: "port", value: C.port, inputmode: "numeric", placeholder: "A free one", "aria-label": "Tunnel port of Reverse", onchange: e => set("port", e.target.value.trim()) }), "Only if a firewall lets just some ports through.")))),
      h("section", { class: "card flush" }, h("div", { class: "plan", style: { padding: "24px" } }, h("span", { class: "cnt" }, paths.length), h("div", { class: "bd" }, h("h2", {}, `${plural(paths.length, "path")} to test`), h("p", {}, `${chosenEnds("iran").length} Iran × ${chosenEnds("foreign").length} foreign, ${names.length === 1 ? names[0].name : plural(names.length, "protocol")}`),
          h("p", { class: "cap", role: "status", style: { "margin-top": "3px" } }, !paths.length ? "" : !ready ? "Asking the servers what they support…" : `${plural(steps, "test")} planned, about ${span(secs)}${gone && can.length ? `, ${plural(gone, "path")} will be skipped` : ""}`)),
        h("span", { class: "flex" }, btn("Check path only", e => act(e.currentTarget, async () => { const p = paths[0], r = await api("mtu", { iran: p.a.id, node: p.b.id }); dialog("", (d, shut) => follow(d, shut, r.id, `Path ${p.a.name} – ${p.b.name}`, r => mtuResult(r))); }), "", { disabled: paths.length !== 1 || !!S.job, title: paths.length === 1 ? null : "Choose exactly one path" }),
          busy && ibtn("x", "Cancel tests", e => act(e.currentTarget, () => api("tests/cancel", {}), "Cancelled; what was measured is kept"), "lg"), ibtn(busy ? "plus" : "play", busy ? "Add to queue" : "Start tests", start, "p lg start", { disabled: !can.length || !ready || !names.length || tooMany || !!other }))),
        say && h("p", { class: `hint ${wrong || tooMany ? "rose" : ""}`, style: { padding: "0 24px 18px", margin: 0 } }, say), S.job?.queued > 0 && h("p", { class: "hint", role: "status", style: { padding: "0 24px 18px", margin: 0 } }, `${plural(S.job.queued, "comparison")} waiting. They start one after another, so they do not disturb each other.`))),
    !found && h("div", { id: "run", class: "stack", "data-key": "run", style: { "margin-top": "16px" } }, results()),
    pastTests(),
  ];
};
/// All paths of the run that is shown, each with its state and what was measured.
function runOf() {
  const j = S.job?.kind === "compare" ? S.job : null, rows = (D.tests || []).filter(t => t.kind === "compare"), idOf = t => t.result?.run ?? t.id;
  const id = j ? j.run : C.run ?? (rows[0] && idOf(rows[0])); if (id == null) return null;
  const mine = rows.filter(t => idOf(t) === id), list = j?.paths || mine.find(t => t.result?.paths)?.result.paths || [mine.find(t => t.result?.pair)?.result.pair].filter(Boolean);
  if (!list.length && !j) return mine.length ? { id, live: false, paths: [], mine } : null;
  const same = (a, b) => a?.iran.id === b?.iran.id && a?.foreign.id === b?.foreign.id;
  return { id, live: !!j, mine, paths: list.map(p => {
    const key = `${p.iran.id}/${p.foreign.id}`, t = mine.find(t => t.state !== "running" && same(t.result?.pair, p)), r = t?.result;
    if (j && same(j.pair, p)) return { ...p, key, st: "run", j };
    if (!t) return { ...p, key, st: j ? "wait" : "stop" };
    return { ...p, key, t, r, st: r.transports ? t.state === "cancelled" || r.cancelled ? "part" : "done" : t.state === "cancelled" ? "stop" : "fail" };
  }) };
}
function results() {
  if (!D.tests) return h("div", { class: "skel", style: { height: "220px" } });
  const run = runOf(); if (!run) return null;
  const j = S.job, ended = run.paths.filter(p => ["done", "part"].includes(p.st)), show = run.paths.filter(p => V.server === "" || [p.iran.id, p.foreign.id].some(id => String(id) === V.server)), at = run.paths.findIndex(p => p.st === "run"), count = st => run.paths.filter(p => p.st === st).length;
  const part = run.live ? (Math.max(at, 0) + done(j)) / run.paths.length : run.paths.length ? run.paths.filter(p => p.st !== "stop").length / run.paths.length : 1, stopped = !run.live && run.paths.some(p => ["stop", "part"].includes(p.st)), first = run.mine.at(-1), used = ended.reduce((a, p) => a + n(p.r.used_bytes), 0) + (run.live ? n(j.used_bytes) + (l => n(l?.download?.bytes) + n(l?.upload?.bytes) + n(l?.single?.bytes))(j.transports?.find(x => x.status === "running")?.live) : 0);
  const ring = 2 * Math.PI * 23;
  return [
    h("section", { class: "card flush", "data-key": run.live ? "running" : "ended" }, h("div", { class: "plan ran" },
      h("div", { class: "ring", role: "progressbar", "aria-label": "Progress", "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": Math.round(100 * part) }, h("svg", { viewBox: "0 0 52 52", "aria-hidden": "true" }, h("circle", { cx: 26, cy: 26, r: 23 }), h("circle", { cx: 26, cy: 26, r: 23, "stroke-dasharray": ring, "stroke-dashoffset": ring * (1 - part), style: { stroke: run.live ? "var(--ice)" : stopped ? "var(--amber)" : "var(--mint)" } })), `${Math.round(100 * part)}%`),
      h("div", { class: "bd" }, h("h2", {}, run.live ? j.find ? `Finding the best tunnel for ${goalWord(j.find.goal).toLowerCase()}` : "Testing paths" : stopped ? "Test run cancelled" : "Test run complete"), h("p", { role: "status" }, `${count("done")} of ${plural(run.paths.length, "path")} finished${count("fail") ? `, ${count("fail")} without a result` : ""}${count("stop") + count("part") ? `, ${count("stop") + count("part")} cancelled` : ""}`), h("p", { class: "cap" }, run.live ? `${size(used)} received so far` : `${first ? stamp(first.at) + ", " : ""}${ended[0]?.r.find ? "all once, the best again" : ended[0]?.r.plan.full ? "three rounds" : "one round"}${ended[0]?.r.plan.window && !ended[0].r.find ? ` of ${span(ended[0].r.plan.window)} each way` : ""}${MODE[ended[0]?.r.plan.mode] && ended[0].r.plan.mode !== "normal" ? `, ${MODE[ended[0].r.plan.mode][0].toLowerCase()} mode` : ""}, ${size(used)} received`)),
      run.live ? ibtn("x", "Cancel", e => act(e.currentTarget, () => api("tests/cancel", {}), "Cancelled; what was measured is kept"), "s") : null)),
    run.live && stage(j), !run.live && ended.map(p => adviceCard(p.r)),
    h("div", { class: "toolbar", "data-key": "sortbar" }, h("h2", {}, run.paths.some(p => picked(p.r || p.j).length > 1) ? "Results" : "Result"), run.paths.some(p => picked(p.r || p.j).length > 1) && seg(C.sort, Object.entries(SORT).map(([k, v]) => [k, v[0]]), v => { C.sort = v; draw(); }, "Sort results by")),
    show.length ? show.map(p => pathGroup(p, run)) : run.paths.length ? h("section", { class: "card t2" }, "No tested path includes this node. Choose All nodes in the header to see every result.") : h("section", { class: "card t2" }, run.mine[0]?.result?.error ? `This comparison has no result: ${run.mine[0].result.error}.` : "This comparison has no result."),
  ];
}
/// The protocol a comparison works on right now: its tunnel is real, so it is shown as one.
const STAGES = [["building", "Build"], ["connecting", "Connect"], ["testing", "Measure"], ["removing", "Remove"]];
function stage(j) {
  const x = j.transports?.find(x => x.status === "running"), l = x?.live, st = x ? x.stage || "building" : null, at = STAGES.findIndex(s => s[0] === (st === "connected" ? "connecting" : st)), up = ["connected", "testing"].includes(st), dir = st === "testing" ? l?.phase : null;
  const v = dir && l[dir]?.mbps, what = { download: "Download, 8 connections", upload: "Upload, 8 connections", single: "Download, one connection alone", single_upload: "Upload, one connection alone", latency: "Round trip without load" }[dir];
  const say = !x ? j.phase ? cap1(j.phase) : "Preparing the next protocol" : { building: "Making both ends", connecting: "Both servers are connecting", connected: "Connected", testing: what || "Measuring", removing: "Removing the tunnel, nothing stays behind" }[st];
  const addr = id => servers().find(k => k.id === id)?.address || "";
  return h("div", { class: "stage", "data-key": "stage" }, bridge({ phase: up ? "" : st === "connecting" ? "connecting" : "down", moves: up, ...(v && { tx: v * 125000, rx: v * 125000 }), joined: up && joined.has("job"), word: x ? rname(x) : "Next", only: dir === "upload" ? "ups" : ["download", "single"].includes(dir) ? "downs" : dir === "single_upload" ? "ups" : "",
      a: ["Iran", j.pair.iran.name, addr(j.pair.iran.id)], b: ["Foreign", j.pair.foreign.name, addr(j.pair.foreign.id)], say }),
    h("div", { class: "stg" }, h("ol", { class: "sts", "aria-label": "Steps" }, STAGES.map(([k, t], i) => h("li", { class: i < at ? "ok" : i === at ? "on" : null, "aria-current": i === at && "step" }, h("i"), t))), h("div", { class: "big live1" }, dir === "latency" && l?.rtt_ms ? rtt(l.rtt_ms) : num(v || 0, "mb"))));
}
const MARK = { done: ["", "check", "", "Done", ""], part: ["n", "x", "n", "Cancelled", "n"], fail: ["r", "x", "r", "Failed", "r"], stop: ["n", "x", "n", "Cancelled", "n"], run: ["a", "tests", "a", "", "a"], wait: ["n", "more", "n", "Waiting", "n"] };
function pathGroup(p, run) {
  const key = `g:${run.id}:${p.key}`, src = p.st === "run" ? p.j : p.r, [, get_, show] = SORT[C.sort], good = picked(src).filter(x => x.score != null).sort((a, b) => (C.sort === "score" && !!b.finalist - !!a.finalist) || (get_(b) - get_(a)) * (C.sort === "ping" ? -1 : 1)), w = good[0], m = MARK[p.st === "done" && !w ? "fail" : p.st];
  // The only path of a run is open from the start, and so is the one that is running.
  const solo = run.paths.length === 1 || p.st === "run", on = solo ? !open.has(key + ":shut") : open.has(key), j = p.j, exp = p.st === "run" || ["done", "part", "fail"].includes(p.st), s = w?.summary;
  const line = p.st === "run" ? h("span", {}, j.current ? `${tname(j.current)}${j.plan.rounds > 1 ? `, round ${j.round} of ${j.plan.rounds}` : ""}` : j.phase ? cap1(j.phase) : "Preparing the next protocol") : w ? [h("span", {}, `${C.sort === "score" ? "Best: " : ""}${rname(w)}, ${show(get_(w))}`), h("span", { class: "mono" }, `↓ ${Mb(s.download_mbps)}`), h("span", { class: "mono" }, `↑ ${Mb(s.upload_mbps)}`), h("span", { class: "mono" }, `${fix(s.rtt_p50_ms, 1)} ms`)] : h("span", { style: { "white-space": "normal" } }, { fail: "It could not be tested", stop: "Stopped before its turn", part: "Nothing was measured in both directions", done: "No valid measurement", wait: "Waiting for its turn" }[p.st]);
  const head = [h("span", { class: `okc ${m[0]}` }, icon(m[1], 16)), h("span", { class: "bd" }, h("span", { class: "ends" }, h("span", {}, p.iran.name), h("i", { class: `lnk ${m[2]}` }), h("span", {}, p.foreign.name)), h("span", { class: "sm1" }, line)), h("span", { class: `st ${m[4]}` }, p.st === "run" ? `${n(j.done)} of ${j.plan.steps}` : m[3])];
  return h("section", { class: "card flush", "data-key": key }, exp ? h("button", { type: "button", class: "rh", "aria-expanded": String(on), onclick: () => { if (solo) { open.has(key + ":shut") ? open.delete(key + ":shut") : open.add(key + ":shut"); draw(); } else toggle(key); } }, head, chev()) : h("div", { class: "rh" }, head),
    exp && acc(on, src?.transports ? pathBody(p, src, good) : h("div", { class: "pad" }, h("p", { class: "t2" }, src?.error || "It could not be tested."))));
}
/// The protocols of one path. The same rows while they are tested and afterwards.
function pathBody(p, src, good) {
  const live = p.st === "run", id = live ? src.id : p.t.id, get_ = SORT[C.sort][1], low = C.sort === "ping", can = [src.pair.iran.id, src.pair.foreign.id].every(id => server(id) && fits(server(id))), gone = missing(src), gk = `u:${id}`;
  const order = x => x.score != null ? 0 : x.status === "running" ? 1 : ["waiting", "measured"].includes(x.status) ? 2 : 3, rest = picked(src).filter(x => x.score == null).sort((a, b) => order(a) - order(b)), rows = [...good, ...rest].map(x => {
    const s = x.summary || {}, l = x.status === "running" ? x.live : null, fresh = l && (l.download || l.upload);
    return { x, down: fresh ? l.download?.mbps : s.download_mbps, up: fresh ? l.upload?.mbps : s.upload_mbps, ping: l?.rtt_ms ?? s.rtt_p50_ms, one: fresh ? l.single?.mbps : s.single_mbps, oneUp: fresh ? l.single_upload?.mbps : s.single_upload_mbps, peak: fresh ? Math.max(n(l.download?.peak_mbps), n(l.upload?.peak_mbps)) : Math.max(n(s.peak_download_mbps), n(s.peak_upload_mbps)), samples: fresh ? n(l.download?.samples) + n(l.upload?.samples) : s.samples, bytes: fresh ? n(l.download?.bytes) + n(l.upload?.bytes) : s.bytes };
  });
  const most = k => Math.max(...rows.map(r => n(r[k])), 1e-9), D1 = most("down"), U1 = most("up"), P1 = Math.min(...rows.map(r => r.ping || Infinity)), part = r => C.sort === "down" ? n(r.down) / D1 : C.sort === "up" ? n(r.up) / U1 : low ? r.ping ? P1 / r.ping : 0 : (n(r.down) / D1 + n(r.up) / U1) / 2;
  return [
    !live && !src.advice && good.length > 1 && winners(src),
    h("div", { class: "rlist" }, rows.map((r, i) => protoRow(r, i, { p, src, id, live, can, part: part(r), top: !i && good.length > 0 }))),
    gone.length > 0 && h("div", { class: "pf" }, h("button", { type: "button", class: "pfb", "aria-expanded": String(open.has(gk)), onclick: () => toggle(gk) }, h("span", {}, `${plural(gone.length, "protocol")} not available on this path`), chev(16)), within(gk, () => h("div", { class: "pad" }, facts(gone.map(x => [rname(x), x.reason]))))),
  ];
}
/// The four winners of one path. Ties are named together; whoever is incomplete is not among them.
function winners(src) {
  const a = src.awards; if (!a) return null;
  const name = k => { const x = src.transports.find(x => x.transport === k); return x ? rname(x) : tname(k); }, val_ = { download: Mb, upload: Mb, ping: v => `${fix(v, v < 10 ? 2 : 1)} ms`, overall: v => `${fix(v, 1)} of 100` };
  return h("div", { class: "wins", "aria-label": "Winners" }, [["download", "dn2", "Best download"], ["upload", "up2", "Best upload"], ["ping", "pulse", "Lowest round trip"], ["overall", "bal", "Best balanced"]].map(([k, ic, t]) => h("div", { class: `win ${k === "overall" ? "wbest" : ""}` }, h("div", { class: "cap" }, icon(ic, 15), t), h("b", {}, a[k].winners.length ? a[k].winners.map(name).join(", ") : "None"), h("span", { class: "mono" }, a[k].winners.length ? val_[k](a[k].value) : "–"), a[k].close?.length > 0 && h("small", {}, `Close: ${a[k].close.map(name).join(", ")}`))));
}
function protoRow(r, i, { p, src, id, live, can, part, top }) {
  const { x } = r, s = x.summary || {}, mk = x.id || x.transport, key = `x:${id}:${mk}`, dk = `d:${src.run || id}:${p.key}:${mk}`, word = stateWord(x), busy = x.status === "running", ok = x.score != null, got = r.down != null || r.up != null;
  const full = !live && open.has(dk) ? D["full:" + id]?.result.transports.find(y => y.transport === x.transport) : null;
  const meta = [`${r.ping == null ? "–" : fix(r.ping, r.ping < 10 ? 2 : 0)} ms`, `score ${ok ? fix(x.score, 0) : "–"}`, r.one != null && `one connection ↓ ${Mb(r.one)}${r.oneUp != null ? ` ↑ ${Mb(r.oneUp)}` : ""}`, `peak ${r.peak ? Mb(r.peak) : "–"}`].filter(Boolean).join(" · ");
  const seen = busy ? got ? `Receiving verified traffic · ${n(r.samples)} samples` : ({ testing: "Measuring latency", connecting: "Both servers are connecting", connected: "The tunnel is up", removing: "Removing the tunnel" }[x.stage] || "Building the tunnel") : ok ? `Received traffic verified${r.samples ? ` · ${r.samples} samples` : ""}` : { waiting: "Waiting for its turn", failed: "No valid measurement", cancelled: "Not measured" }[x.status] || "\u00a0";
  return h("div", { class: `row-w ${top ? "lead1" : ""} ${busy ? "now" : ""}`, "data-key": key, "data-t": x.transport }, h("div", { class: "row" }, h("span", { class: `rk ${top ? "p1" : ok && i < 3 ? "p2" : ""}` }, i + 1),
    h("span", { class: "rn" }, h("b", {}, rname(x)), h("span", { class: "bdg" }, isVip(methodOf(x.transport)) ? "VIP" : x.direct ? "Direct" : "Reverse")), h("span", { class: "rv" }, h("span", { class: "cut" }, x.variant || ((x.encrypted ?? !(x.direct && x.transport !== "wireguard")) ? "Encrypted" : "Not encrypted")), chipOf(word)),
    h("span", { class: "rr" }, h("span", {}, icon("dn2", 13, "mint"), Mb(r.down)), h("span", {}, icon("up2", 13, "ice"), Mb(r.up))),
    h("span", { class: "rb" }, h("span", { class: "bar thin" }, h("i", { style: { width: `${(100 * part).toFixed(1)}%` } }))), h("span", { class: "rm" }, meta), h("span", { class: "rq" }, seen),
    h("span", { class: "ra" }, ibtn("plus", "Create tunnel", () => newTunnel({ iran: String(src.pair.iran.id), node: String(src.pair.foreign.id), method: x.id, mode: (x.used?.mode ?? (x.direct ? src.plan.profile : src.plan.mode)) || "", ...(x.direct && { engine: x.used?.engine || src.plan.engine || "titan", server: x.used?.server || "foreign" }) }), "s", { disabled: !can || !ok || !methodOf(x.id), title: !methodOf(x.id) ? "This protocol belongs to older versions" : can ? null : "One of the two servers is offline or needs the upgrade" }),
      h("button", { type: "button", class: "txt", "aria-expanded": String(open.has(dk)), "aria-label": `Details of ${rname(x)}`, disabled: !ok && !x.reason, onclick: () => { if (!live && !D["full:" + id]) get("full:" + id, "tests/" + id); toggle(dk); } }, "Details ", chev(14)))),
    within(dk, () => h("div", { class: "pad stack" }, x.reason && h("div", { class: "note warn" }, `${cap1(x.reason)}.`),
      ok && facts([["Ping p50 / p95", `${fix(s.rtt_p50_ms, 2)} / ${fix(s.rtt_p95_ms, 2)} ms`], ["Jitter", s.jitter_ms == null ? null : `${fix(s.jitter_ms, 2)} ms`], ["Lost probes", s.loss_percent == null ? null : `${fix(s.loss_percent, 1)}%`], ["Ping during download", s.loaded_download_rtt_ms == null ? null : `${fix(s.loaded_download_rtt_ms, 1)} ms`], ["Ping during upload", s.loaded_upload_rtt_ms == null ? null : `${fix(s.loaded_upload_rtt_ms, 1)} ms`], s.valid_rounds > 1 && ["Download, range", s.download_range.map(Mb).join(" to ")], s.valid_rounds > 1 && ["Upload, range", s.upload_range.map(Mb).join(" to ")], ["Valid rounds", `${s.valid_rounds} of ${src.find && !x.finalist ? 1 : src.plan.rounds}`], r.bytes > 0 && ["Transferred", size(r.bytes)], s.cpu_percent && ["CPU of the busier server", `${fix(s.cpu_percent, 0)}%, with everything else that ran there`], ["One connection, download / upload", `${Mb(s.single_mbps)} / ${Mb(s.single_upload_mbps)}`], x.used?.engine && x.direct && ["Forwarded by", ENGINE[x.used.engine]?.[0]], x.used && ["Mode", (x.direct ? PROFILE : MODE)[x.used.mode || (x.direct ? "throughput" : "normal")]?.[0]], ["Balance score", src.find ? `${fix(x.score, 1)} of 100 for ${goalWord(src.find.goal).toLowerCase()}, each value against the best` : `${fix(x.score, 1)} of 100: 35 for download, 35 for upload, 30 for the round trip, each against the best`]]),
      full?.rounds?.some(k => k.through_existing) && h("p", { class: "note" }, `Only one tunnel of this kind fits between two servers, so it was measured through ${full.rounds.find(k => k.through_existing).through_existing}, next to its users.`),
      full?.rounds?.length > 0 && h("details", {}, h("summary", {}, "Single rounds"), full.rounds.map((k, i) => h("div", { style: { "margin-top": "14px" } }, h("h3", { style: { "margin-bottom": "8px" } }, `Round ${i + 1}`), k.error ? h("p", { class: "rose" }, k.error) : roundFacts(k)))))));
}
const KIND = { compare: "Comparison", speed: "Speed test", mtu: "MTU check", path: "Path check", bench: "Bandwidth test", diagnose: "Load check" };
const tunnelName = s => { const t = S.tunnels.find(t => t.id === s); return t ? t.name : s.replace(/@\d+$/, ""); };
function pastTests() {
  const past = (D.tests || []).filter(t => t.state !== "running");
  return past.length > 0 && h("section", { class: "card flush", "data-key": "history", style: { "margin-top": "16px" } }, h("button", { type: "button", class: "pfb", "aria-expanded": String(open.has("history")), onclick: () => toggle("history") }, h("h2", {}, "History"), h("span", { class: "flex nowrap" }, plural(past.length, "test"), chev())), within("history", () => past.map(t => fold("r:" + t.id, "", h("span", { class: "flex between grow" }, h("span", { class: "cut" }, KIND[t.kind] || t.kind, " ", h("span", { class: "t2" }, `${tunnelName(t.subject)}, ${stamp(t.at)}`)), t.state === "failed" ? dot("bad", "Failed") : t.state === "cancelled" ? dot("warn", "Cancelled") : dot("good", brief(t))), () => result(t)))));
}
// ---------------------------------------------------------------- traffic
const T = { scope: "fleet", minutes: 60, table: false };
const RANGES = [[5, "5 m"], [15, "15 m"], [60, "1 h"], [360, "6 h"], [720, "12 h"], [1440, "24 h"]];
VIEW.traffic = () => {
  const scopes = [["fleet", "All tunnels"], ["server", `Server ${S.hostname} (this one)`], ...S.nodes.map(x => ["node:" + x.id, `Server ${x.name}`]), ...S.tunnels.map(t => ["tunnel:" + t.id, `Tunnel ${t.name}`])];
  const r = D.history, p = r ? points(r) : [], ok = r && r.scope === T.scope;
  const sum = k => p.reduce((a, x) => a + n(x[k]), 0), max = k => Math.max(0, ...p.map(x => n(x[k]))), avg = k => { const v = p.map(x => x[k]).filter(x => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
  const pct = (v, a) => `${v < 10 && v % 1 ? v.toFixed(v < 1 ? 2 : 1) : Math.round(v)} %`, ms = v => `${v < 10 && v % 1 ? v.toFixed(1) : Math.round(v)} ms`;
  const c = (label, series, format, top) => h("section", { class: "card" }, h("div", { class: "toolbar" }, h("h2", {}, label), legend(series)), chart({ points: p, series, format, from: r.from, to: r.to, label, top }));
  const kind = T.scope.split(":")[0], set = (k, v) => { T[k] = v; load(); draw(); };
  const quic = ["quic", "raptor"].includes(S.tunnels.find(t => "tunnel:" + t.id === T.scope)?.transport), direct = S.tunnels.find(t => "tunnel:" + t.id === T.scope)?.direct;
  const cols = [["Time", x => stamp(x.at)], ["Received", x => rate(x.rx)], ["Sent", x => rate(x.tx)], ["Peak received", x => rate(x.peak_rx)], ["Peak sent", x => rate(x.peak_tx)], ...(kind === "tunnel" ? [["Latency", x => x.rtt == null ? "–" : ms(x.rtt)], ["Jitter", x => x.jitter == null ? "–" : ms(x.jitter)], ["Loss", x => x.loss == null ? "–" : pct(x.loss)], ["Retransmitted", x => x.retrans == null ? "–" : pct(x.retrans)]] : kind === "fleet" ? [] : [["CPU", x => x.cpu == null ? "–" : pct(x.cpu)], ["Memory", x => x.mem == null ? "–" : pct(x.mem)]]), ["Connections", x => x.conns == null ? "–" : Math.round(x.conns)]];
  return [
    title("Bandwidth & Traffic", "What your tunnels really carried, seen from the Iran end. Nothing is sent to measure this.", h("a", { class: "btn", href: `api/export?format=csv&hours=24`, download: true }, "Export CSV"), h("a", { class: "btn", href: `api/export?format=json&hours=24`, download: true }, "Export JSON")),
    h("div", { class: "flex", style: { "margin-bottom": "16px" } }, seg(T.minutes, RANGES, v => set("minutes", v), "Time range"),
      choose("", T.scope, scopes, { class: "inp auto", "aria-label": "What to show", onchange: e => set("scope", e.target.value) }), h("div", { class: "grow" }), btn(T.table ? "Show charts" : "Show table", () => { T.table = !T.table; draw(); }, "txt2")),
    !ok ? h("div", { class: "skel", style: { height: "300px" }, "data-key": "wait" }) : h("div", { class: "stack", "data-key": "data", style: { opacity: D["busy:history"] && r.minutes !== T.minutes ? .6 : 1 } },
      strip([["Received", ...size(sum("rx_bytes")).split(" ")], ["Sent", ...size(sum("tx_bytes")).split(" ")], ["Average received", ...mbps(sum("rx_bytes") / Math.max(r.to - r.from, 1))], ["Peak received", ...mbps(max("peak_rx"))], ["Peak sent", ...mbps(max("peak_tx"))], avg("up") != null && ["Available", fix(100 * avg("up"), avg("up") === 1 ? 0 : 2), "%", "of the recorded time"]]),
      T.table ? h("section", { class: "card flush scroll", style: { "max-height": "560px", overflow: "auto" } }, h("table", {}, h("thead", {}, h("tr", {}, cols.map(x => h("th", {}, x[0])))), h("tbody", {}, [...p].reverse().map(x => h("tr", {}, cols.map(k => h("td", { class: "fig" }, k[1](x)))))))) : [
        c("Throughput", [{ key: "tx", name: "Sent", bits: true }, { key: "rx", name: "Received", bits: true }], (b, a) => a && !b ? "0" : rate(b), 1e6 / 8),
        h("div", { class: "grid g2" },
          kind === "tunnel" ? [c("Latency", [{ key: "rtt", name: "Round trip", area: false }, { key: "jitter", name: "Jitter", area: false }], ms, 5), quic || direct ? c("Packet loss", [{ key: "loss", name: "Lost" }], pct, 1) : c("Retransmitted data", [{ key: "retrans", name: "Sent again" }], pct, 1)] : kind === "fleet" ? [] : [c("CPU", kind === "server" ? [{ key: "cpu", name: "Whole server", area: false }, { key: "engine_cpu", name: "Engine, of one core", area: false }] : [{ key: "cpu", name: "Whole server" }], pct, 20), c("Memory", [{ key: "mem", name: "In use" }], pct, 100)],
          kind !== "node" && c("Connections", [{ key: "conns", name: "Open" }], v => String(Math.round(v)), 3))]),
    observationBox(),
  ];
};
function observationBox() {
  const o = S.observation, list = D.observations || [];
  return h("section", { class: "card", style: { "margin-top": "16px" }, "data-key": "obs" }, h("div", { class: "toolbar" }, h("div", {}, h("h2", {}, "24-hour observation"), h("p", { class: "t2" }, "Keeps detailed records of a day of real use, for a report. It sends no test traffic.")),
    o ? btn("End now", () => confirmDo({ title: "End the observation?", text: "The report covers the time up to now.", yes: "End observation", done: "Observation ended", work: () => api("observations", { stop: true }).then(load) }), "s") : btn("Start observation", () => dialog("sm", (d, shut) => { const go = btn("Start", async () => { const r = await run(d, go, () => api("observations", { hours: Number(val(d, "hours")), note: val(d, "note") })); if (r) { load(); finish(d, shut, "Observation started"); } }, "p"); d.fill(headOf("Start observation", "Recording goes on without this page. A restart of the panel does not end it."), h("div", { class: "d-body" }, field("Length", choose("hours", "24", [["1", "1 hour"], ["6", "6 hours"], ["12", "12 hours"], ["24", "24 hours"]])), field("Note", input("note", "", { placeholder: "Optional", maxlength: 100 }))), foot(btn("Cancel", shut), go)); }), "s p")),
    o && h("div", {}, h("div", { class: "flex between t2" }, h("span", {}, `Running for ${span(S.at - o.started)}`), h("span", {}, `ends ${stamp(o.ends)}`)), h("div", { class: "bar" }, h("i", { style: { width: `${100 * Math.min(1, (S.at - o.started) / (o.ends - o.started))}%` } }))),
    list.length > 0 && h("div", { style: { "margin-top": "14px" } }, list.map(x => fold("o:" + x.id, "o-line", h("span", { class: "flex between" }, h("span", {}, `${stamp(x.started)} to ${stamp(x.stopped || x.ends)}`, " ", h("span", { class: "t3" }, x.note)), x.running && dot("good", "Running", true)), () => report(x)))));
}
function report(x) {
  if (!x.summary) return h("p", { class: "t2" }, "Only the three latest observations keep their report.");
  const name = s => s === "server" ? "This server" : s === "fleet" ? "All tunnels" : s.startsWith("node:") ? S.nodes.find(k => "node:" + k.id === s)?.name || s : tunnelName(s.slice(7)), ev = k => x.events.filter(e => e.kind === k).length;
  const cols = [["", s => name(s.scope)], ["Available", s => s.available_percent == null ? "–" : fix(s.available_percent, 2) + " %"], ["Received", s => size(s.received_bytes)], ["Sent", s => size(s.sent_bytes)], ["Peak received", s => fix(s.peak_received_mbps, 1) + " Mb/s"], ["Peak sent", s => fix(s.peak_sent_mbps, 1) + " Mb/s"], ["Latency", s => s.latency_ms == null ? "–" : `${fix(s.latency_ms, 1)}, worst ${fix(s.worst_latency_ms, 1)} ms`], ["Loss", s => s.loss_percent == null ? "–" : fix(s.loss_percent, 2) + " %"], ["Retransmitted", s => s.retransmitted_percent == null ? "–" : fix(s.retransmitted_percent, 2) + " %"], ["CPU", s => s.cpu_percent == null ? "–" : `${fix(s.cpu_percent, 0)}, worst ${fix(s.worst_cpu_percent, 0)} %`]];
  return [h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, cols.map(c => h("th", {}, c[0])))), h("tbody", {}, x.summary.map(s => h("tr", {}, cols.map(c => h("td", { class: "fig" }, c[1](s)))))))),
    h("p", { class: "t2" }, `${plural(ev("tunnel disconnected"), "tunnel interruption")}, ${plural(ev("node offline"), "node outage")}, ${plural(ev("tunnel error"), "tunnel error")} in this time.`),
    h("div", { class: "flex" }, h("a", { class: "btn s", href: `api/export?format=csv&observation=${x.id}`, download: true }, "Export CSV"), h("a", { class: "btn s", href: `api/export?format=json&observation=${x.id}`, download: true }, "Export JSON"))];
}

// ----------------------------------------------------------------
const G = { node: "" };
VIEW.diagnostics = () => {
  const c = D.compat, up = c?.upgrade, online = S.nodes.filter(x => x.online), where = G.node ? S.nodes.find(x => x.id === G.node)?.name : "this server";
  const pick = v => { G.node = v ? Number(v) : ""; D.compat = null; load(); draw(); };
  const accel = c?.accelerator || {};
  return [
    title("System", "What the kernel of a server supports."), h("div", { style: { "margin-bottom": "16px" }, "data-key": "filters" }, systemTabs("kernel")),
    h("div", { class: "flex", style: { "margin-bottom": "16px" } }, choose("", String(G.node), [["", `This server (${S.hostname})`], ...online.map(x => [String(x.id), `Node ${x.name}`])], { class: "inp auto", "aria-label": "Server", onchange: e => pick(e.target.value) })),
    h("div", { class: "stack" },
      D["err:compat"] && !c ? h("div", { class: "note bad" }, D["err:compat"]) : !c?.items ? h("div", { class: "skel", style: { height: "320px" }, "data-key": "wait" }) : h("section", { class: "card flush", "data-key": "compat" },
        h("div", { class: "toolbar" }, h("div", {}, h("h2", {}, "Kernel compatibility"), h("div", { style: { margin: "4px 0" } }, accelDot(c.state))),
          accel.possible && accel.installed && (accel.loaded ? btn("Turn accelerator off", () => confirmDo({ title: "Turn the accelerator off?", text: "New connections use BBR instead. Open connections keep their speed control until they end.", yes: "Turn off", done: "Accelerator off", work: () => api(G.node ? `nodes/${G.node}/accel` : "accel", { on: false }).then(later) }), "s") : btn("Turn accelerator on", () => confirmDo({ title: "Turn the accelerator on?", text: "Loads the HEKATON speed control into the kernel, now and after every start. Only HEKATON tunnels use it. The system's own setting stays as it is.", yes: "Turn on", done: "Accelerator on", work: () => api(G.node ? `nodes/${G.node}/accel` : "accel", { on: true }).then(later) }), "s p"))),
        h("div", { class: "scroll" }, h("table", { class: "cards" }, h("tbody", {}, c.items.map(i => h("tr", { "data-key": i.id }, h("td", { class: "full" }, h("b", {}, i.label)), h("td", { "data-l": "State" }, accelDot(i.state)), h("td", { class: "t2", "data-l": "Detail" }, i.detail))))))),
      up && h("section", { class: "card flush" }, fold("upgrade", "o-line", h("span", { class: "flex between" }, h("b", {}, "Kernel upgrade, optional"), h("span", { class: "t2" }, up.needed ? "Would allow the accelerator" : "Not needed")), () => [
        h("p", {}, up.advice), facts([["Running now", c.kernel], ["Recommended", up.needed && up.expected || "No change"], ["Space on /boot", up.disk.boot_free_mb == null ? "–" : `${up.disk.boot_free_mb} MB free, ${up.disk.enough ? "enough" : "not enough"}`], ["Space on /", up.disk.root_free_mb == null ? "–" : `${up.disk.root_free_mb} MB free`]]),
        h("dl", { class: "sum" }, [["Benefit", up.benefits], ["Risk", up.risks], ["Reboot", up.reboot], ["Way back", up.rollback]].flatMap(([a, b]) => [h("dt", {}, a), h("dd", {}, b)])),
        up.needed && up.command && h("div", {}, h("p", { class: "t2", style: { "margin-bottom": "8px" } }, `Run this on ${where} yourself, when a reboot suits you. The panel never installs a kernel.`), command("titan kernel upgrade"))])),
      h("div", { class: "grid g2" },
        h("section", { class: "card" }, h("h2", {}, "Load check"), h("p", { class: "t2", style: { margin: "4px 0 14px" } }, `Watches CPU, queues, drops and retransmissions on ${where} for five seconds. Sends nothing; best while users are busy.`), btn("Check load", e => act(e.currentTarget, async () => { await api("diagnose", G.node ? { node: G.node } : {}); await get("tests", "tests"); }), "s")),
        h("section", { class: "card" }, h("h2", {}, "Speed and protocols"), h("p", { class: "t2", style: { margin: "4px 0 14px" } }, "Comparing protocols, the speed of a tunnel and its MTU have a page of their own."), btn("Tests", () => go("tests"), "s"))),
      D.tests?.some(t => t.kind === "diagnose") && h("section", { class: "card flush" }, h("div", { class: "toolbar" }, h("h2", {}, "Load checks")), D.tests.filter(t => t.kind === "diagnose").map(t => fold("r:" + t.id, "o-line", h("span", { class: "flex between" }, h("span", { class: "t3" }, `${t.subject}, ${stamp(t.at)}`), t.state === "running" ? dot("ice", "Running") : t.state === "failed" ? dot("bad", "Failed") : dot("good", brief(t))), () => result(t))))),
  ];
};
const later = r => { setTimeout(load, 2500); return r; };
const brief = t => { const r = t.result || {}; return t.kind === "compare" ? r.awards?.overall.winners.length ? `${r.awards.overall.winners.length && picked(r).length > 1 ? "Best: " : ""}${r.awards.overall.winners.map(k => rname((r.transports || []).find(x => x.transport === k) || { transport: k })).join(", ")}` : "No winner" : t.kind === "speed" ? `↓ ${Mb(r.download?.mbps)}  ↑ ${Mb(r.upload?.mbps)}` : t.kind === "mtu" ? r.conclusive ? `${r.recommended} fits` : "Checked" : t.kind === "path" ? r.iran?.path_mtu ? `Path MTU ${r.iran.path_mtu}` : "Inconclusive" : t.kind === "bench" ? r.to_foreign ? `${fix(r.to_foreign.mbps, 0)} / ${fix(r.from_foreign.mbps, 0)} Mb/s` : "Done" : r.findings?.length ? plural(r.findings.length, "finding") : "Nothing found"; };
function result(t) {
  const r = t.result || {};
  if (t.state === "running") return h("p", { class: "t2" }, "Still running.");
  if (r.error) return h("p", { class: "rose" }, r.error);
  if (t.kind === "compare") return btn("Show this comparison", () => { C.run = r.run || t.id; draw(); jump(document.getElementById("run")); }, "s");
  if (t.kind === "speed") return speedResult(r);
  if (t.kind === "mtu" || t.kind === "path") return mtuResult(r, S.tunnels.find(x => x.id === t.subject && x.state !== "unknown"), () => { });
  const lat = v => v ? `${fix(v.rtt_p50_ms, 1)} / ${fix(v.rtt_p95_ms, 1)} / ${fix(v.rtt_p99_ms, 1)} ms` : "–";
  if (t.kind === "bench") {
    const way = (k, v) => h("div", {}, h("h3", { style: { "margin-bottom": "8px" } }, k), facts([["Received by the far end", `${fix(v.mbps, 1)} Mb/s`], ["Best second", `${fix(v.peak_mbps, 1)} Mb/s`], ["Sustained", v.sustained_mbps == null ? "Too short to say" : `${fix(v.sustained_mbps, 1)} Mb/s`], ["Warm-up, not counted", `${fix(v.warm_up_seconds, 1)} s`], ["Measured", `${fix(v.measured_seconds, 1)} s`], ["Under load p50 / p95 / p99", lat(v.loaded)], ["Retransmitted", `${fix(v.retransmit_percent, 2)} %`], ["Ended because", v.ended]]));
    return [facts([["Latency p50 / p95 / p99", lat(r)], ["Jitter", `${fix(r.jitter_ms, 2)} ms`], ["Lost probes", `${fix(r.loss_percent, 1)} %`], r.wire_bytes && ["Transferred", `${size(r.wire_bytes)}${r.wire_measured === false ? ", upper estimate" : ""}`], r.health?.busiest_cpu != null && ["Busiest CPU here", `${fix(r.health.busiest_cpu, 0)} %`]]),
      r.to_foreign && way("To the node", r.to_foreign), r.from_foreign && way("From the node", r.from_foreign), h("p", { class: "note" }, r.latency_only ? "Direct tunnels: speed is measured between two command lines, see titan bench." : "A snapshot of a few seconds, not a guaranteed capacity.")];
  }
  return [r.idle && h("p", { class: "note" }, "There was hardly any traffic, so a bottleneck could not show. Repeat this while users are busy."), r.findings?.length ? r.findings.map(f => h("div", {}, h("b", {}, f.what), h("p", { class: "t2" }, f.advice))) : h("p", {}, "No bottleneck was seen."),
    facts([["CPU cores", (r.cpus || []).map(c => `${fix(c.busy, 0)} %`).join(", ")], ["Engine", `${fix(r.engine_cpu_percent, 1)} % of one core`], ["Packets dropped by the kernel", n(r.softnet_drops)], ["Kernel queue out of time", `${n(r.softnet_squeezed)} times`], ["TCP segments sent again", `${n(r.tcp?.retransmitted)} of ${n(r.tcp?.segments_sent)}`]])];
}

// ----------------------------------------------------------------
const O = { source: "events", find: "", follow: true };
function loadLogs() {
  const [k, id] = O.source.split(/:(.*)/s), q = { events: "source=events", audit: "source=audit", engine: "source=engine", tunnel: `source=tunnel&name=${encodeURIComponent(id)}`, node: `source=node&name=${id}`, "node-tunnel": `source=node-tunnel&name=${encodeURIComponent(id)}` }[k];
  get("logs", "logs?" + q);
}
VIEW.logs = () => {
  const src = [["events", "Events"], ["audit", "Audit log"], ["engine", "Engine of this server"], ...S.tunnels.filter(t => t.state !== "unknown").map(t => ["tunnel:" + t.id, `Tunnel ${t.name}, Iran end`]), ...S.tunnels.filter(t => t.far && t.state !== "unknown").map(t => ["node-tunnel:" + t.id, `Tunnel ${t.name}, foreign end`]), ...S.nodes.filter(x => x.online).map(x => ["node:" + x.id, `Engine of node ${x.name}`])];
  const f = O.find.toLowerCase(), v = D.logs, list = (Array.isArray(v) ? v : Array.isArray(v?.lines) ? v.lines : []).filter(x => JSON.stringify(x).toLowerCase().includes(f)), table = list.length && typeof list[0] === "object";
  const show = l => typeof l === "string" ? l : JSON.stringify(l);
  return [
    title("Logs", "Secrets and passwords are never written here."),
    h("div", { class: "flex", style: { "margin-bottom": "14px" } }, choose("", O.source, src, { class: "inp auto", "aria-label": "Source", onchange: e => { O.source = e.target.value; D.logs = null; loadLogs(); draw(); } }), h("input", { class: "inp auto", type: "search", placeholder: "Filter", "aria-label": "Filter", value: O.find, oninput: e => { O.find = e.target.value; draw(); } }), h("label", { class: "flex t2" }, h("input", { type: "checkbox", role: "switch", class: "switch", checked: O.follow, onchange: e => O.follow = e.target.checked }), "Refresh")),
    D["err:logs"] ? h("div", { class: "note bad" }, D["err:logs"]) : !v ? h("div", { class: "skel", style: { height: "300px" }, "data-key": "wait" }) : h("section", { class: "card flush", "data-key": O.source }, !list.length ? empty("Nothing here", f ? "No line contains this text." : "Lines appear as soon as something happens.")
      : table ? h("div", { class: "scroll" }, h("table", { class: "cards" }, h("thead", {}, h("tr", {}, (O.source === "audit" ? ["Time", "Who", "Address", "Action", "Result"] : ["Time", "Event", "Subject", "Detail"]).map(x => h("th", {}, x)))), h("tbody", {}, list.map(x => h("tr", {}, (O.source === "audit" ? [["Time", stamp(x.at)], ["Who", x.who], ["Address", x.ip || "–"], ["Action", x.target ? `${x.action}: ${x.target}` : x.action], ["Result", x.result]] : [["Time", stamp(x.at)], ["Event", x.kind[0].toUpperCase() + x.kind.slice(1)], ["Subject", x.subject || "–"], ["Detail", x.detail || "–"]]).map(([l, c], i) => h("td", { class: i ? "" : "fig t2", "data-l": l }, c)))))))
        : h("div", { class: "logs", tabindex: 0 }, list.slice(-600).map(show).reverse().join("\n"))),
  ];
};

// ----------------------------------------------------------------
VIEW.settings = () => {
  const s = D.settings;
  if (!s) return [title("Settings", "Access, sign-in and software."), h("div", { class: "skel", style: { height: "300px" }, "data-key": "wait" })];
  const save = (e, body, good) => { e.preventDefault(); act(e.submitter || e.target.querySelector("button"), async () => { await api("settings", body); await get("settings", "settings"); }, good); };
  return [title("Settings", "Access, sign-in and software of this panel."), h("div", { class: "stack", "data-key": "ok" },
    foldCard("s:addr", "Address", s.address, () => [h("form", { onsubmit: e => save(e, { address: e.target.address.value }, "Address saved") }, field("Address of this server", input("address", s.address), "Nodes and join commands use it. Paired nodes keep the address they know."), btn("Save address", null, "s", { type: "submit" })),
      h("div", { style: { "margin-top": "18px" } }, facts([["Panel port", s.port], ["Secret path", h("code", {}, `/${s.path}/`)], ["Certificate", s.certificate === "own" ? "Your own files" : "Made by the panel"], ["Listens on", s.bind || "All addresses"]])), h("p", { class: "t3 sm", style: { "margin-top": "12px" } }, "Port, path and certificate are changed on the server: ", h("code", {}, "titan panel setup"))]),
    foldCard("s:pass", "Password", `User ${s.user}`, () => [h("form", { onsubmit: async e => { e.preventDefault(); const f = e.target; if (f.new.value !== f.again.value) return toast("The two new passwords are different.", "bad"); await act(f.querySelector("button"), async () => { await api("password", { old: f.old.value, new: f.new.value }); toast("Password changed. Please sign in again."); signedOut(); }); } },
      h("input", { type: "text", name: "username", autocomplete: "username", value: s.user, hidden: true }), field("Present password", input("old", "", { type: "password", autocomplete: "current-password", required: true })), h("div", { class: "two" }, field("New password", input("new", "", { type: "password", autocomplete: "new-password", required: true })), field("The same again", input("again", "", { type: "password", autocomplete: "new-password", required: true }))), h("p", { class: "t3 sm", style: { "margin-bottom": "12px" } }, "10 or more characters, with letters and a digit or symbol. All sessions end."), btn("Change password", null, "s", { type: "submit" }))]),
    foldCard("s:who", "Signed in", plural(s.sessions.length, "session"), () => [s.sessions.length > 1 && btn("Sign out the others", e => act(e.currentTarget, async () => { await api("sessions/end-others", {}); await get("settings", "settings"); }, "The other sessions ended"), "s"),
      s.sessions.map(x => h("div", { style: { padding: "6px 0" } }, h("div", { class: "flex" }, x.ip, x.current && h("span", { class: "bdg ice" }, "This one")), h("div", { class: "t3 sm cut" }, `${ago(x.seen)}, ${x.agent}`))),
      h("form", { style: { "margin-top": "14px" }, onsubmit: e => save(e, { idle_minutes: Number(e.target.idle.value) }, "Saved") }, field("Sign out after idle time", choose("idle", String(s.idle_minutes), [...new Set([15, 30, 60, 120, 240, 720, s.idle_minutes])].sort((a, b) => a - b).map(m => [String(m), m < 60 ? `${m} minutes` : plural(m / 60, "hour")])), "Every session ends after 24 hours."), btn("Save", null, "s", { type: "submit" }))]),
    foldCard("s:soft", "Software", `TITAN ${s.version}. How to update and back up`, () => [facts([["Version", s.version], ["HEKATON", S.hekaton], ["Engine", S.engine.version || "–"], ["Panel memory", size(S.panel.rss)], ["Records", size(s.database_bytes)], ["Node packages", s.packages.length ? s.packages.join(", ") : "None stored"]]),
      h("p", { class: "t2", style: { margin: "16px 0 8px" } }, "To update, run this on the server of the panel. It makes a backup first and keeps tunnels, ports, nodes and records."), command("bash <(curl -fsSL https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/install.sh)"), h("p", { class: "t2", style: { margin: "16px 0 8px" } }, "Back to the version before, backup and restore:"), h("div", { class: "cmd" }, "titan update --rollback\ntitan backup FILE.tar.gz\ntitan restore FILE.tar.gz".split("\n").map(x => h("div", {}, x)))]),
    h("p", { class: "t3 sm" }, "TITAN needs no license. ", h("a", { class: "ice", href: "#license" }, "About licenses")))];
};

// ---------------------------------------------------------------- sign-in
function signedOut() { me = null; S = null; stream?.close?.(); stream = null; recents.clear(); loaded.clear(); closeMenu(); V.server = ""; document.documentElement.classList.remove("locked"); Object.assign(C, { run: null, iran: null, foreign: null, all: true, only: new Set() }); dries.clear(); for (const k in D) delete D[k]; document.querySelectorAll("dialog").forEach(d => d.remove()); login(); }
async function signOut() { try { await api("logout", {}); } catch { } signedOut(); }
/// The lower edge of the password field is a thread. What is typed lies on it and weighs it down;
/// on "Sign in" it is drawn back while the server decides, and then it throws: out of the page, or
/// into the tunnel. Only the picture is drawn here. The field stays an ordinary password field, so
/// password managers and screen readers find what they know.
let slingAt = null;
function sling(pw, input, way, edgeR = 72) {
  const back = h("canvas", { class: "cloth", "aria-hidden": "true" }), front = h("canvas", { class: "sky", "aria-hidden": "true" }), M = 30, y = new Float32Array(M), v = new Float32Array(M);
  pw.prepend(back); pw.closest(".login").append(front); pw.classList.add("slung"); let was = 0, seen = "", list = [], draw0 = 0, hold = false, bad = 0, fly = [], off = 0, blink = 0, glow = 0;
  const font = '450 17px "Onest Variable", system-ui, sans-serif', dpr = () => Math.min(devicePixelRatio || 1, 2.5), kick = (at, by) => { const k = Math.round(at * (M - 1)); for (let i = Math.max(1, k - 2); i <= Math.min(M - 2, k + 2); i++) v[i] += by * (1 - Math.abs(i - k) / 3.2); };
  const size = (c, w, h0) => { const d = dpr(); if (c.width !== Math.round(w * d) || c.height !== Math.round(h0 * d)) { c.width = Math.round(w * d); c.height = Math.round(h0 * d); } const g = c.getContext("2d"); g.setTransform(d, 0, 0, d, 0, 0); g.clearRect(0, 0, w, h0); return g; };
  function frame(time) {
    const dt = Math.min((time - (was || time)) / 1000, .05), w = pw.clientWidth, H = 56, r = 18; was = time; if (!w) return;
    const g = size(back, w, H + 60), plain = input.type !== "password", on = document.activeElement === input; let filled = false; try { filled = !input.value && input.matches(":autofill"); } catch { }
    // a password manager shows its text to the page only after a touch
    const text = hold ? seen : filled ? "\u2022".repeat(9) : input.value; g.font = font;
    const at = x => { const q = Math.max(0, Math.min(.9999, (x - r) / (w - 2 * r))) * (M - 1), k = q | 0; return y[k] * (1 - q + k) + y[k + 1] * (q - k); };
    if (text !== seen) { let same = 0; while (same < text.length && same < seen.length && text[same] === seen[same]) same++; if (text.length < list.length) kick(.3, -46); const add = text.length - list.length; list.length = Math.min(list.length, text.length); for (let i = 0; i < add; i++) list.push({ o: -20 - Math.min(i, 14) * 5, v: 0, down: false }); seen = text; blink = time; bad = 0; }
    let x = 20; for (let i = 0; i < list.length; i++) { const cw = plain ? g.measureText(text[i]).width : 15; list[i].x = x + cw / 2; list[i].w = cw; list[i].c = text[i]; x += cw; } const s0 = on ? input.selectionStart ?? text.length : text.length, s1 = on ? input.selectionEnd ?? s0 : s0, edge = i => i >= list.length ? x : list[i].x - list[i].w / 2;
    const room = w - edgeR, caret = edge(s1); off += (Math.max(0, Math.min(Math.max(0, x - room), caret - room * .8)) - off) * (1 - Math.exp(-dt * 16));
    // the thread
    glow += ((on ? 1 : 0) - glow) * (1 - Math.exp(-dt * 12)); bad = Math.max(0, bad - dt / 3.2); draw0 += ((hold ? 1 : 0) - draw0) * (1 - Math.exp(-dt * 9));
    const load = new Float32Array(M), W = 9800 * Math.min(1, 9 / Math.max(1, list.length)) * (plain ? .8 : 1); for (const d of list) if (d.down) { const q = (Math.max(r, Math.min(w - r, d.x - off)) - r) / (w - 2 * r) * (M - 1), k = Math.min(M - 2, q | 0); load[k] += W * (1 - q + k); load[k + 1] += W * (q - k); }
    for (let left = dt; left > 1e-5;) { const q = Math.min(left, 1 / 480); left -= q; for (let k = 1; k < M - 1; k++) v[k] += (26000 * (y[k - 1] - 2 * y[k] + y[k + 1]) + load[k] + (hold ? (38 * Math.sin(Math.PI * k / (M - 1)) - y[k]) * 1500 : 0) - (hold ? 34 : 7) * v[k]) * q; for (let k = 1; k < M - 1; k++) y[k] += v[k] * q;
      for (const d of list) { d.v += (-d.o * 620 - d.v * 27) * q; d.o += d.v * q; if (!d.down && d.o > -3) { d.down = true; kick((d.x - off) / w, 95); } } }
    const tone = bad > 0 ? SHY : AC, pts = Array.from({ length: M }, (_, k) => [r + (w - 2 * r) * k / (M - 1), H - 1 + Math.max(-30, y[k])]);
    const lower = () => { g.lineTo(...pts[0]); for (let k = 1; k < M - 1; k++) g.quadraticCurveTo(...pts[k], (pts[k][0] + pts[k + 1][0]) / 2, (pts[k][1] + pts[k + 1][1]) / 2); g.lineTo(...pts[M - 1]); };
    g.beginPath(); g.moveTo(1, H - 1 - r); g.lineTo(1, 1 + r); g.arcTo(1, 1, 1 + r, 1, r); g.lineTo(w - 1 - r, 1); g.arcTo(w - 1, 1, w - 1, 1 + r, r); g.lineTo(w - 1, H - 1 - r); g.arcTo(w - 1, H - 1, w - 1 - r, H - 1, r); for (let k = M - 2; k > 0; k--) g.quadraticCurveTo(...pts[k], (pts[k][0] + pts[k - 1][0]) / 2, (pts[k][1] + pts[k - 1][1]) / 2); g.lineTo(...pts[0]); g.arcTo(1, H - 1, 1, H - 1 - r, r); g.closePath(); g.fillStyle = rgba(CARD, 1); g.fill(); g.strokeStyle = rgba(tone, Math.max(glow * .45, bad)); g.lineWidth = 1.5; g.stroke();
    const tension = Math.min(1, draw0 + bad); g.beginPath(); g.moveTo(...pts[0]); lower(); g.lineCap = "round"; g.strokeStyle = rgba(INK, .26 * (1 - Math.max(glow, bad))); g.lineWidth = 1.8; g.stroke(); g.strokeStyle = rgba(tone, Math.max(glow, bad, draw0)); g.lineWidth = 2 + tension * .8; g.stroke();
    // what lies on it
    g.save(); g.beginPath(); g.rect(10, -4, w - edgeR + 6, H + 60); g.clip(); g.translate(-off, 0);
    if (on && s1 > s0) { g.fillStyle = rgba(AC, .3); g.beginPath(); g.roundRect(edge(s0) - 2, H / 2 - 13 + at(edge((s0 + s1) >> 1) - off), edge(s1) - edge(s0) + 4, 26, 6); g.fill(); }
    g.textAlign = "center"; g.textBaseline = "middle"; g.fillStyle = rgba(INK, 1); for (const d of list) { d.y = H / 2 + d.o + at(d.x - off); g.globalAlpha = Math.max(0, Math.min(1, 1 + d.o / 24)); if (plain) g.fillText(d.c, d.x, d.y + 1); else { disc(g, d.x, d.y, 4.3); g.fill(); } } g.globalAlpha = 1;
    if (on && s0 === s1 && !hold && ((time - blink) % 1100 < 600)) { g.fillStyle = rgba(AC, 1); g.fillRect(caret + .5, H / 2 - 11 + at(caret - off), 2, 22); } g.restore();
    // what was thrown
    if (!fly.length) { if (front.width > 1) front.width = front.height = 1; return; }
    const f = size(front, innerWidth, innerHeight); f.lineCap = "round"; f.textAlign = "center"; f.textBaseline = "middle"; f.font = font;
    fly = fly.filter(d => { d.t += dt; if (d.t < 0) { d.X = d.x0; d.Y = d.y0; } else if (d.to) { const q = Math.min(1, d.t / d.d), e = q * q * (3 - 2 * q), a = 1 - e; d.X = a * a * d.x0 + 2 * a * e * d.cx + e * e * d.to[0]; d.Y = a * a * d.y0 + 2 * a * e * d.cy + e * e * d.to[1]; if (q >= 1) return false; } else { d.vy += 1900 * dt; d.X += d.vx * dt; d.Y += d.vy * dt; if (d.Y > innerHeight + 40) return false; }
      d.path.push([d.X, d.Y]); if (d.path.length > 9) d.path.shift(); const c = d.to ? AC : SHY; for (let i = 1; i < d.path.length; i++) { f.strokeStyle = rgba(c, i / d.path.length * .5); f.lineWidth = 7 * i / d.path.length; f.beginPath(); f.moveTo(...d.path[i - 1]); f.lineTo(...d.path[i]); f.stroke(); }
      f.fillStyle = rgba(d.to ? INK : SHY, 1); if (d.c) { f.save(); f.translate(d.X, d.Y); f.rotate(d.t * d.spin); f.fillText(d.c, 0, 0); f.restore(); } else { disc(f, d.X, d.Y, 4.3); f.fill(); } return true; });
  }
  return { frame, load() { hold = true; seen = input.value; },
    /// Lets go. Into the tunnel, or out of the page.
    fire(ok) {
      const b = pw.getBoundingClientRect(), c = way.firstChild.getBoundingClientRect(), narrow = c.width < 620, to = [c.left + (narrow ? 32 : Math.max(60, c.width * .085)), c.top + Math.min(c.height * .33, narrow ? 72 : 96) + 22], shown = input.type !== "password";
      fly = list.filter(d => d.x - off > 6 && d.x - off < b.width - 50).slice(0, 40).map((d, i, all) => { const x0 = b.left + d.x - off, y0 = b.top + (d.y ?? 28), base = { x0, y0, X: x0, Y: y0, path: [], c: shown ? d.c : "", spin: (Math.random() - .5) * 14, t: ok ? -i * Math.min(.03, .28 / all.length) : 0 }; return ok ? { ...base, to, d: .56, cx: (x0 + to[0]) / 2 + 60, cy: Math.min(y0, to[1]) - 90 } : { ...base, vx: (Math.random() - .5) * 460 + (x0 - innerWidth / 2) * .12, vy: -(980 + Math.random() * 560) }; });
      hold = false; list = []; seen = ""; input.value = ""; off = 0; for (let k = 1; k < M - 1; k++) v[k] -= 420 * Math.sin(Math.PI * k / (M - 1)); if (!ok) bad = 1;
    } };
}
/// Signing in is told by the same drawing as a tunnel: the threads call and wait, a wrong password
/// lets them go loose, and the right one brings the seal before the panel opens.
function login(why) {
  document.title = "Sign in · TITAN TUNNEL";
  const go = btn("Sign in", null, "p", { type: "submit" }), way = h("div", { class: "flow", "data-phase": "connecting", "data-word": "TITAN" }, h("canvas", { class: "fib", "aria-hidden": "true" }));
  const user = input("user", "", { placeholder: "User name", "aria-label": "User name", autocomplete: "username", autocapitalize: "none", autocorrect: "off", spellcheck: "false", enterkeyhint: "next", required: true });
  const pass = input("password", "", { type: "password", placeholder: "Password", "aria-label": "Password", autocomplete: "current-password", enterkeyhint: "go", required: true });
  const show = h("button", { type: "button", class: "peek", "aria-label": "Show password", "aria-pressed": "false", onclick: () => { const on = pass.type === "password"; pass.type = on ? "text" : "password"; show.setAttribute("aria-pressed", String(on)); pass.focus(); } }, icon("eye", 20));
  const uw = h("div", { class: "pw" }, user), pw = h("div", { class: "pw" }, pass, show), say = h("p", { class: "say", role: "alert" }); let ease = 0;
  const tell = (text, bad) => { say.textContent = text; say.classList.toggle("bad", !!bad); };
  pass.addEventListener("input", () => { if (say.classList.contains("bad")) tell(""); });
  pass.addEventListener("keyup", e => { const caps = e.getModifierState?.("CapsLock"); if (!say.classList.contains("bad")) tell(caps ? "Caps Lock is on" : ""); });
  const f = h("form", { onsubmit: async e => {
    e.preventDefault(); if (go.classList.contains("busy")) return; tell(""); go.classList.add("busy"); clearTimeout(ease); way.dataset.phase = "connecting"; const name = user.value, secret = pass.value, wait = ms => new Promise(r => setTimeout(r, ms)), drawn = wait(calm.matches ? 0 : 420); slingAt?.load();
    let who; try { who = await api("login", { user: name, password: secret }); await drawn; }
    catch (x) { await drawn; go.classList.remove("busy"); slingAt ? slingAt.fire(false) : pass.select(); tell(x.message, true); way.dataset.phase = "down"; ease = setTimeout(() => { way.dataset.phase = "connecting"; }, 1500);
      return; }
    slingAt?.fire(true); document.activeElement?.blur(); pass.value = ""; f.inert = true; box.classList.add("in"); if (slingAt) await wait(520); way.dataset.phase = "up"; way.dataset.met = "1"; way.dataset.tx = way.dataset.rx = 2e8;
    // the seal needs a moment; a touch or a key skips it, and nobody waits who asked for less motion
    if (!calm.matches) { const s = way.firstChild.sim; if (s) s.p = Math.max(s.p, 4.25); await Promise.race([wait(1750), new Promise(r => { for (const e of ["pointerdown", "keydown"]) addEventListener(e, r, { once: true }); })]); }
    // signed in only now: a tab that comes back meanwhile must not draw a panel without data
    slingAt = null; if (!box.isConnected) return; me = who;
    try { await start(); } catch (x) { if (me) login(x.message); }
  } }, h("h1", {}, "Sign in"), uw, pw, say, go);
  const box = h("main", { class: "login" }, way, f); document.getElementById("app").replaceChildren(box); Tone.hang(); if (calm.matches) slingAt = null; else { const a = sling(uw, user, way, 26), b = sling(pw, pass, way); slingAt = { ...b, frame(t) { a.frame(t); b.frame(t); } }; }
  if (why) tell(why, true);
  if (matchMedia("(hover:hover)").matches) user.focus();
}
async function start() {
  [page, child] = here(); if (!PAGES.some(p => p[0] === page)) [page, child] = ["dashboard", ""];
  if (page === "nodes" && child) open.add("n:" + child); if (page === "ports") P.tunnel = child;
  M = (await api("catalog", undefined, true)).methods;
  draw(); listen(); load();
}
Tone.first();
// The keyboard of a phone covers a part of the window; dialogs stay above it.
if (window.visualViewport) {
  const fitDialog = () => { const v = visualViewport, root = document.documentElement; root.style.setProperty("--vvh", v.height + "px"); root.style.setProperty("--vvb", Math.max(0, root.clientHeight - v.height - v.offsetTop) + "px"); };
  visualViewport.addEventListener("resize", () => { fitDialog(); const a = document.activeElement; if (a?.matches?.("dialog .inp")) a.scrollIntoView({ block: "center" }); });
  visualViewport.addEventListener("scroll", fitDialog); fitDialog();
}

