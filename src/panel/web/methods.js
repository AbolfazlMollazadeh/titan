"use strict";
// The protocols, a new tunnel, moving an old one, and the settings of both halves.
// The list itself comes from the server; the page only draws it.

let M = [];
const methodOf = k => M.find(m => m.id === k || (m.transport && m.transport === k));
/// Names of kinds from older versions, for tunnels and results that still have them.
const OLD = { tcpmux: "TCPMux", raptor: "UDP (RAPTOR)", quic: "QUIC", wss: "WSS", wsspool: "WSS Pool", h2: "HTTP/2", grpc: "gRPC", httpup: "HTTP Upgrade", wireguard: "WireGuard", vxlan: "VXLAN", geneve: "GENEVE", gre6: "GREv6", ip4ip6: "IPv4 over IPv6", ip6ip4: "IPv6 over IPv4", ip6ip6: "IPv6 over IPv6", eoip: "EoIP" };
const tname = t => methodOf(t)?.display || methodOf(t)?.name || OLD[t] || t || "";
/// A stored result keeps the name it had when it was measured.
const rname = x => x.display || x.name || OLD[x.transport] || tname(x.transport);
const nameOf = t => t?.display || tname(t?.transport);
/// An IP network between the servers: the families Direct and VIP.
const isIp = m => ["ip", "vip"].includes(m?.family), isVip = m => m?.family === "vip";
const FAMILY = {
  reverse: ["Reverse", "The foreign server calls Iran. Works behind NAT."],
  ip: ["Direct", "Both servers reach each other. Known IP tunnels."],
  vip: ["VIP", "One TITAN engine, six ways through a network. Repairs lost packets."],
};
/// TITAN UDP behind the header of another IP protocol: the same settings.
const SHAPED = ["ah", "etherip", "l2tp", "6in4", "sctp", "dccp", "ipcomp", "udplite", "hip", "mpls", "fusion"];
const twoNumbers = m => String(m.slot).padStart(2, "0");
const sealWord = m => m.encrypted ? "Encrypted" : m.security === "unknown" ? "Not available" : "Not encrypted";
const SEAL = { "noise-ikpsk2-vip": "Noise handshake and the chosen cipher; keys renewed", "noise-ikpsk2-aes256gcm": "AES-256-GCM, keys made for this tunnel and renewed", "esp-aes256gcm": "IPsec ESP with AES-256-GCM, keys renewed", "tls1.3-pinned": "TLS 1.3, both certificates pinned", none: "None: use encrypted services inside" };
const PROFILE = { throughput: ["Throughput", "Large buffers and a worker for every CPU. The usual choice."], gaming: ["Gaming", "One worker, no batching, short queues. Lowest delay, less bandwidth."], "throughput-gaming": ["Throughput-Gaming", "A worker for every CPU, shorter queues. For downloads and games together."] };
/// GRE, IPIP and ESP have no workers of TITAN: there a mode only concerns what TITAN itself does around them.
const KERNEL_PROFILE = { throughput: "The kernel does the work. Large buffers for forwarded ports.", gaming: "Forwarded ports of the TITAN engine: small buffers, first place in this server's queue. A rate limit gets a short queue. Nothing else changes.", "throughput-gaming": "A rate limit gets a shorter queue. Nothing else changes." };
const TUNE = { balanced: ["Everyday", "Speed and delay in balance. Right for most."], fast: ["Full power", "Downloads first: uses all the server has."], latency: ["Quick", "Games and calls: every packet leaves at once."], resource: ["Light", "For small servers: one worker, little memory."] };
const CIPHER = [["aes-256-gcm", "AES-256-GCM"], ["chacha20-poly1305", "ChaCha20-Poly1305"], ["aes-128-gcm", "AES-128-GCM"]], LEVELS = ["panic", "fatal", "error", "warn", "info", "debug", "trace"].map(x => [x, cap1(x)]);
/// The mode of any tunnel in words.
const modeName = t => isVip(methodOf(t.transport)) ? TUNE[t.mode]?.[0] || t.mode : (t.direct ? PROFILE : MODE)[t.mode]?.[0] || t.mode;
const ENGINE = { titan: ["TITAN", "TCP and UDP. Counts every connection and needs nothing else."], nftables: ["nftables", "TCP and UDP inside the kernel. Needs IP forwarding on both servers."], haproxy: ["HAProxy", "TCP only. Uses the HAProxy installed on the Iran server."] };

/// The shapes a Spoof tunnel's packets can take, as in the panel of the screenshots:
/// a grouped card list, one line each, the chosen one checked.
const SHAPES = [
  ["udp", "UDP", "The default."],
  ["tcp", "TCP", "Looks like a connection."],
  ["icmp", "ICMP", "Looks like ping."],
  ["ipip", "IP-in-IP", "Looks like an IPIP tunnel."],
  ["gre", "GRE", "Looks like a GRE session."],
  ["esp", "ESP", "Looks like IPsec ESP."],
];
const shapeCards = (now, pick) => h("div", { class: "pick shapes", role: "radiogroup", "aria-label": "Packet shape" },
  SHAPES.map(([k, t, p]) => h("label", {}, h("input", { type: "radio", name: "spoof_shape", value: k, checked: now === k, onchange: () => pick(k) }),
    h("span", { class: "bd" }, h("b", {}, t), h("small", {}, p)))));
/// One method as a card. `kind`: radio or checkbox.
function methodCard(m, { on, off, why, kind = "radio", pick, note }) {
  const reason = m.blocked || why;
  return h("button", { type: "button", class: `mc ${off ? "off" : ""}`, role: kind, "aria-checked": String(!!on), disabled: off, "data-m": m.id, "data-key": "mc" + m.id, onclick: pick },
    h("span", { class: "mn" }, twoNumbers(m)), h("span", { class: "bd" }, h("b", {}, m.name), h("span", { class: "mt" }, m.security !== "unknown" && h("span", { class: `bdg ${m.encrypted ? "ice" : ""}` }, m.encrypted && icon("lock", 11), sealWord(m)), m.experimental && !off && h("span", { class: "bdg" }, "Experimental"), note && h("span", { class: "bdg" }, note)), h("small", {}, off && reason ? shortWhy(reason) : m.summary)),
    h("span", { class: "ck" }, icon("check", 13)));
}
const shortWhy = s => { s = cap1(s); if (s.length <= 150) return s; const l = s.split(". "); let t = l.shift(); while (l.length && t.length < 40) t += ". " + l.shift(); return t.length > 150 ? t.slice(0, 147) + "…" : t + "."; };
/// All of them, always in the same order. `state(m)` -> { on, off, why }.
const methodGrid = (kind, state, pick, only) => [["vip", "VIP tunnels", "Six profiles of one engine."], ["ip", "Direct tunnels", "Both servers exchange network packets with each other."], ["reverse", "Reverse tunnels", "The foreign server calls Iran. Works behind NAT."]].filter(x => !only || x[0] === only).map(([f, t, p]) => h("div", { class: "mg", "data-key": "mg" + f }, !only && h("div", { class: "gh" }, h("b", {}, t), h("span", { class: "cut" }, p)),
  h("div", { class: "mcs", role: kind === "radio" ? "radiogroup" : "group", "aria-label": t }, M.filter(m => m.family === f).map(m => methodCard(m, { kind, ...state(m), pick: () => pick(m) })))));
const whole = m => m?.blocked && h("details", { class: "why" }, h("summary", {}, `Why ${m.name} is not available`), h("p", { class: "t2" }, m.blocked));

// ---------------------------------------------------------------- a new tunnel
const endOf = (x, role) => h("div", {}, h("div", { class: `srv ${x ? "pk" : "no1"}` }, icon(x && role === "Foreign" ? "globe" : "node", 26)), h("div", { class: "cap" }, role), h("div", { class: `mono ${x ? "" : "t2"}` }, x?.name || "not chosen"));
const route = (a, b, how, dir) => h("div", { class: "wp" }, endOf(a, "Iran"), h("div", { class: `dash ${dir || ""}` }, how && h("span", { class: "capsule" }, how)), endOf(b, "Foreign"));
/// Settings of one half. `for`: which methods, and which end of the connection.
const HALF = [
  ["workers", "Workers", "0 or auto = fits the CPUs. Up to 128.", { of: ["udp", "rawtcp", "icmp", "spoof", ...SHAPED], ph: "Auto", num: true, eff: "workers" }],
  ["busy_poll_us", "Busy polling (µs)", "Waits actively for packets: less delay, more CPU, also while idle.", { of: ["udp", "rawtcp", "icmp", "spoof", ...SHAPED], ph: "Off", num: true, eff: "busy_poll_us" }],
  ["error_correction", "Error correction", "auto, strong or off. Repairs lost packets.", { of: ["udp", "spoof", ...SHAPED], ph: "Auto" }],
  ["spoof_port", "Forged source port", "Empty = the tunnel port. 443 is a common choice. Without ports it still seeds the shape.", { of: ["spoof"], ph: "Auto", num: true }],
  ["nic", "Network interface", "Towards the other server.", { ph: "Auto", list: "nics", eff: "nic" }],
  ["tun_name", "Tunnel interface name", "1 to 15 characters.", { ph: "Auto", eff: "interface" }],
  ["ip_pool", "Source addresses", "Own addresses of this server, separated by commas.", { not: ["spoof"], ph: "Decided by the route", list: "ips" }],
  ["gaming_src_idx", "Fixed source", "1 = the first address above. Empty = they take turns when the tunnel starts.", { not: ["spoof"], ph: "Not fixed", num: true, eff: "source" }],
  ["socks_proxy", "SOCKS5 proxy", "ADDRESS:PORT of a proxy that relays UDP.", { of: ["udp"], side: "client", ph: "None" }],
  ["socks_auth", "Proxy login", "USER:PASSWORD. It is stored on that server and never shown again.", { of: ["udp"], side: "client", ph: "None", secret: true }],
  ["learn_peer", "Follow the other server to a new address", null, { of: ["udp", "rawtcp", "esp", ...SHAPED], side: "server", yes: true }],
  ["offload", "Large packet offload", null, { of: ["udp", "rawtcp", "icmp", "spoof", ...SHAPED], yes: true, on: true }],
  ["flow_offload", "Flow offload in the kernel", null, { iran: true, engine: "nftables", yes: true }],
  ["rate_limit", "Rate limit (Mbit/s)", "Empty = no limit.", { ph: "None", num: true, eff: "rate_limit" }],
  ["proto_override", "IP protocol number", "Empty = the shape's own. Another number keeps the shape, only the number changes; both ends alike.", { of: ["spoof"], ph: "Auto", num: true, eff: "protocol" }],
];
/// Settings of VIP that are the same on both ends, by what they are about.
/// Third: null = a number, a list = a choice, true = a switch, "secret" = hidden.
const VIPS = {
  "Lost packets and reconnecting": [["error_correction", "Repair lost packets", [["auto", "As much as the line needs"], ["strong", "Always strong"], ["off", "Off"]], "auto"], ["auto_reconnect", "Connect again by itself", true, "true"],
    ["heartbeat_interval", "Ask the other server every (s)", null, "10"], ["heartbeat_timeout", "Count it as lost after (s)", null, "25"]],
  "Protection": [["psk", "Extra secret", "secret", "", null, "16 to 256 characters, on top of the keys of this tunnel"], ["kdf_iterations", "Rounds to harden the secret", null, "100000"]],
  "Fine tuning": [["auto_tuning", "Adapt to the server", true, "true"], ["workers", "Workers", null, "0", null, "0 = one for every CPU"], ["batch_size", "Packets per batch", null, "2048"], ["so_sndbuf", "Send buffer (bytes)", null, "0", null, "0 = auto"], ["so_rcvbuf", "Receive buffer (bytes)", null, "0", null, "0 = auto"],
    ["icmp_type", "Message type", null, "0", ["vipicmp"], "0 = ping and its answer"], ["icmp_code", "Message code", null, "0", ["vipicmp"]], ["log_level", "Write to the log", LEVELS, "info"]],
};
const token = () => [...crypto.getRandomValues(new Uint8Array(12))].map(x => x.toString(16).padStart(2, "0")).join("");
/// `from`: what is decided already, for example by a comparison. Nothing is created before the last button.
function newTunnel(from = {}) {
  const v = { iran: "0", node: "", method: "", name: "", port: "", ports: "", local: "", remote: "", address: "", peer_address: "", mtu: "", key: "", mode: "", shape: "udp", srcI: "", srcF: "", server: isVip(methodOf(from.method)) ? "iran" : "foreign", engine: "titan", I: {}, F: {}, P: {}, start: true, boot: true, fall: { on: false, own: "", list: [], loss: "5" }, ...from, family: methodOf(from.method)?.family || "" };
  // The same intent under the names of VIP.
  if (v.family === "vip" && v.mode) { const x = { throughput: "balanced", gaming: "latency", "throughput-gaming": "fast" }[v.mode] || v.mode; if (x !== "balanced") v.P.tuning_profile = x; v.mode = ""; }
  if (!servers("foreign").length) return addNode("foreign");
  const online = servers("foreign").filter(fits); if (!v.node && online.length === 1) v.node = String(online[0].id);
  if (!fits(server(v.iran) || {}) && servers("iran").some(fits)) v.iran = String(servers("iran").find(fits).id);
  dialog("wide", (d, shut) => {
    d.dataset.stay = 1;
    let i = v.ready ? 5 - (v.family === "vip") : methodOf(v.method) ? 3 : 0, can = null, plan = null, timer, ask = 0, shown = false, caps = {}, state = ["", "Draft"], operation = token();
    const A = () => server(v.iran), B = () => server(v.node), m = () => methodOf(v.method), ip = () => isIp(m()), vip = () => v.family === "vip", roles = () => vip() || ["udp", "rawtcp", "esp", "icmp", "spoof", ...SHAPED].includes(m()?.transport), kind = () => m()?.transport;
    const sideOf = half => (half === "I") === (v.server === "iran") ? "server" : "client";
    const fitsHalf = (f, half) => { const o = f[3]; return (!o.of || o.of.includes(kind())) && (!o.not || !o.not.includes(kind())) && (!o.side || o.side === sideOf(half)) && (!o.iran || half === "I") && (!o.engine || v.engine === o.engine); };
    const settings = half => HALF.filter(f => fitsHalf(f, half) && (!vip() || ["nic", "tun_name"].includes(f[0]))).map(([k, , , o]) => [k, v[half][k]]).filter(([k, x]) => x !== undefined && x !== "" && !(HALF.find(f => f[0] === k)[3].yes && x === String(!!HALF.find(f => f[0] === k)[3].on)));
    const body = () => { const b = { iran: Number(v.iran), node: Number(v.node), transport: v.method, name: v.name, ports: v.ports.split(",").map(x => x.trim()).filter(Boolean), start: v.start, boot: v.boot };
      if (v.mode && !vip()) b.mode = v.mode; if (m()?.ports && v.port) b.port = Number(v.port);
      for (const k of ["local", "remote", ...(ip() ? ["address", "peer_address"] : [])]) if (v[k]) b[k] = v[k];
      if (ip()) { b.engine = v.engine; if (roles()) b.server = v.server; if (v.mtu) b.mtu = Number(v.mtu); if (v.key && m().keyed) b.key = Number(v.key); b.iran_settings = settings("I"); b.foreign_settings = settings("F"); }
      if (vip()) { const p = Object.entries(v.P).filter(([, x]) => x !== "" && x != null); for (const s of [b.iran_settings, b.foreign_settings]) s.push(...p); }
      if (kind() === "spoof") {
        // One shape for both ends, and what one end claims the other expects.
        const put = (list, k, x) => { if (x) list.push([k, x]); };
        put(b.iran_settings, "spoof_ips", v.srcI); put(b.iran_settings, "peer_spoof_ips", v.srcF);
        put(b.foreign_settings, "spoof_ips", v.srcF); put(b.foreign_settings, "peer_spoof_ips", v.srcI);
        if (v.shape && v.shape !== "udp") for (const list of [b.iran_settings, b.foreign_settings]) list.push(["spoof_method", v.shape]);
      }
      return b; };
    const say = (k, t) => { state = [k, t]; const e = d.querySelector("[data-st]"); if (e) e.replaceChildren(chipOf(state)); };
    const choice = (name, value, t, small, tag, off, tile) => h("label", {}, tile && h("span", { class: "tile" }, icon(tile, 19)), h("input", { type: "radio", name, value, checked: String(v[name]) === String(value), disabled: off, onchange: () => { v[name] = String(value); if (["iran", "node"].includes(name)) { can = null; caps = {}; } if (name === "family") { v.method = ""; v.mode = ""; v.port = ""; v.engine = "titan"; v.server = value === "vip" ? "iran" : "foreign"; [v.I, v.F, v.P] = [{}, {}, {}]; } plan = null; say("", "Draft"); head(); } }), h("span", { class: "bd" }, h("b", {}, t), small && h("small", {}, small)), tag ? h("span", { class: "bdg ice" }, tag) : h("span"));
    const machine = (name, role, title_, more) => h("div", {}, h("h3", { class: "lab2" }, title_), h("div", { class: "pick" }, servers(role).map(x => choice(name, x.id, x.name, !x.online ? "Offline: both servers must be reachable" : !fits(x) ? "Upgrade required: this node runs an older version" : x.id ? `${x.address}${x.info?.os ? ", " + x.info.os : ""}` : "The server of this panel", x.id === 0 && "Main", !fits(x), role === "iran" ? "node" : "globe"))), h("div", { style: { "margin-top": "10px" } }, btn(more, () => { shut(); addNode(role); }, "txt2 s")));
    /// What the servers say about the present entries, under the field it belongs to.
    const says = name => {
      const box = d.querySelector(`[data-says="${name}"]`); if (!box) return;
      const known = ["port", "ports", "address", "name", "settings"].filter(k => d.querySelector(`[data-says="${k}"]`));
      const p = (plan?.problems || []).filter(x => x.field === name || (name === known.at(-1) && !known.includes(x.field)));
      box.hidden = !p.length; d.querySelector(`[name="${name}"]`)?.classList.toggle("wrong", p.length > 0);
      box.replaceChildren(...p.map(x => h("div", {}, h("p", { class: "rose" }, `${x.server}: ${x.text}`), /forwarding is off/i.test(x.text) && forwardingOn(x.node, check), x.alternatives?.length > 0 && h("div", { class: "alts" }, h("span", { class: "t2" }, name === "name" ? "Free:" : "Free there:"), x.alternatives.map(a => h("button", { type: "button", class: "btn", onclick: () => { const f = d.querySelector(`[name="${name}"]`); if (name === "ports") { const was = /port (\d+)/.exec(x.text)?.[1]; f.value = f.value.split(",").map(s => s.trim().split(/[=/-]/)[0] === was ? s.trim().replace(was, a + (s.includes("=") ? "" : "=" + was)) : s.trim()).join(", "); } else f.value = a; v[name] = f.value; check(); } }, a))))));
    };
    const words = x => x === 0 ? "off" : x == null ? "route" : String(x);
    const check = async () => {
      const my = ++ask, st = d.querySelector("[data-state]"); say("ice", "Validating");
      if (st) { st.textContent = "Asking both servers…"; st.className = "t2 sm"; }
      try {
        const p = await api("plan", body(), false, 30); if (my !== ask || !d.isConnected) return; plan = p;
        const f = k => d.querySelector(`[name="${k}"]`);
        if (f("name") && !v.name) f("name").placeholder = p.name; if (f("port") && !v.port && p.port) f("port").placeholder = String(p.port);
        for (const k of ["address", "peer_address"]) if (f(k)) f(k).placeholder = p[k] || ""; if (f("local")) { f("local").placeholder = p.iran.address; f("remote").placeholder = p.foreign.address; }
        if (f("mtu")) f("mtu").placeholder = vip() ? String(p.effective?.iran?.mtu ?? 1320) : `Auto → ${p.effective?.iran?.mtu ?? "?"}`;
        for (const [half, e] of [["I", p.effective?.iran], ["F", p.effective?.foreign]]) for (const [k, , , o] of HALF) if (o.eff && f(`${half}.${k}`)) { const x = e?.effective?.[o.eff]; f(`${half}.${k}`).placeholder = x == null ? o.ph : k === "tun_name" || k === "nic" ? `Auto → ${x}` : `${o.ph} → ${words(x)}`.replace("Off → off", "Off"); }
        say(p.ok ? "good" : "bad", p.ok ? "Checked" : "Needs a change");
        if (st) { st.textContent = p.ok ? `Checked on ${p.iran.name} and ${p.foreign.name}: everything is free.${p.silent_services ? ` ${plural(p.silent_services, "destination port")} on ${p.foreign.name} ${p.silent_services === 1 ? "has" : "have"} no service yet.` : ""}` : ""; st.className = "mint okt sm"; }
      } catch (e) { if (my !== ask || !d.isConnected) return; plan = { ok: false, problems: [{ field: "other", server: "Check", text: e.message }] }; say("bad", "Needs a change"); if (st) st.textContent = ""; }
      for (const k of ["name", "port", "ports", "address", "settings"]) says(k); return plan;
    };
    const later1 = () => { say("", "Draft"); d.querySelector(".error")?.remove(); clearTimeout(timer); timer = setTimeout(check, 450); };
    const plain = { autocapitalize: "none", autocorrect: "off", spellcheck: "false" };
    const F = (k, more) => input(k, v[k], { ...plain, ...more, oninput: e => { v[k] = e.target.value.trim(); later1(); } }), said = k => h("div", { class: "says", "data-says": k, hidden: true });
    const half = (H, x) => { const c = caps[x.id] || {}; return h("fieldset", { class: "half" }, h("legend", {}, icon(H === "I" ? "node" : "globe", 15), x.name, roles() && h("span", { class: "bdg" }, sideOf(H) === "server" ? "Server, waits" : "Client, calls")), HALF.filter(f => fitsHalf(f, H)).map(([k, t, hint, o]) => { const name = `${H}.${k}`, was = v[H][k];
      if (o.yes) return h("label", { class: "swl" }, h("span", {}, t), h("input", { type: "checkbox", role: "switch", class: "switch", name, checked: (was ?? String(!!o.on)) === "true", onchange: e => { v[H][k] = String(e.target.checked); later1(); } }));
      const lst = o.list && `l-${name}`, opts = o.list === "nics" ? c.nics : o.list === "ips" ? c.addresses?.map(a => a[1]) : null;
      return field(t, h("span", {}, input(name, was || "", { ...plain, type: o.secret ? "password" : "text", autocomplete: o.secret ? "new-password" : "off", placeholder: o.ph, inputmode: o.num ? "numeric" : null, list: lst, oninput: e => { v[H][k] = e.target.value.trim(); later1(); } }), lst && h("datalist", { id: lst }, (opts || []).map(a => h("option", { value: a })))), hint); })); };
    const engines = () => { const list = caps[v.iran]?.engines, far = caps[v.node]?.engines; return h("div", { class: "pick" }, Object.entries(ENGINE).map(([k, [t, p]]) => { const no = [[A(), list], [B(), k === "nftables" && far]].map(([x, l]) => l && l.find(e => e.id === k && !e.ok) && [x, l.find(e => e.id === k)]).find(Boolean); const soft = no && /forwarding is off/i.test(no[1].reason || ""); return h("div", {}, choice("engine", k, t, no ? `${no[0].name}: ${no[1].reason}` : p, null, !!no, "port"), soft && forwardingOn(no[0].id, async () => { await ready(); repaint(); })); })); };
    /// What the two servers have: interfaces, addresses, forwarding engines.
    const ready = async () => { await Promise.all([v.iran, v.node].map(async id => { try { caps[id] = await api(`servers/${id}/capabilities`, undefined, false, 15); } catch { caps[id] = {}; } })); };
    /// One setting of VIP for both ends.
    const vipField = ([k, t, kind_, def, only, hint]) => { if (only && !only.includes(kind())) return null; const name = `P.${k}`, now = k === "port" ? v.port : v.P[k], put = x => { if (k === "port") v.port = x; else if (x === def) delete v.P[k]; else v.P[k] = x; later1(); };
      if (k === "port") return h("div", {}, field("Tunnel port", input("port", now, { ...plain, inputmode: "numeric", placeholder: "Auto", oninput: e => put(e.target.value.trim()) }), `${kind() === "viptcp" ? "TCP" : "UDP"}. The firewall of both servers must let it through.`), said("port"));
      if (kind_ === true) return h("label", { class: "swl" }, h("span", {}, t), h("input", { type: "checkbox", role: "switch", class: "switch", name, checked: (now ?? def) === "true", onchange: e => put(String(e.target.checked)) }));
      if (Array.isArray(kind_)) return field(t, choose(name, now ?? def, kind_, { onchange: e => put(e.target.value) }), hint);
      return field(t, input(name, now ?? "", { ...plain, type: kind_ === "secret" ? "password" : "text", autocomplete: kind_ === "secret" ? "new-password" : "off", inputmode: kind_ === "secret" ? null : "numeric", placeholder: def || "Auto", oninput: e => put(e.target.value.trim()) }), hint); };
    const nicOf = (H, x) => { const id = `l-${H}.nic`; return field(`Network card of ${x.name}`, h("span", {}, input(`${H}.nic`, v[H].nic || "", { ...plain, placeholder: "Auto", list: id, oninput: e => { v[H].nic = e.target.value.trim(); later1(); } }), h("datalist", { id }, (caps[x.id]?.nics || []).map(a => h("option", { value: a }))))); };
    const tunOf = (H, x) => field(`Tunnel interface on ${x.name}`, input(`${H}.tun_name`, v[H].tun_name || "", { ...plain, placeholder: "Auto", oninput: e => { v[H].tun_name = e.target.value.trim(); later1(); } }));
    const crypt = () => (v.P.enable_encryption ?? "true") === "true";
    /// One choice for the seal: a cipher, or only authenticated.
    const seal = x => { if (x === "off") v.P.enable_encryption = "false"; else { delete v.P.enable_encryption; v.P.algorithm = x; } repaint(); later1(); };
    const vipForm = () => [
      h("div", { class: "pick tune", role: "radiogroup", "aria-label": "Made for" }, Object.entries(TUNE).map(([k, [t, p]]) => h("label", {}, h("input", { type: "radio", name: "tune", value: k, checked: (v.P.tuning_profile || "balanced") === k, onchange: () => { if (k === "balanced") delete v.P.tuning_profile; else v.P.tuning_profile = k; later1(); } }), h("span", {}, h("b", {}, t), h("small", {}, p))))),
      h("div", { class: "two" }, h("div", {}, field("Name", F("name", { maxlength: 32, placeholder: "Finding a free name" })), said("name")), ["vipudp", "viptcp"].includes(kind()) && vipField(["port"]),
        field("Encryption", choose("seal", crypt() ? v.P.algorithm ?? CIPHER[0][0] : "off", [...CIPHER, ["off", "Off"]], { onchange: e => seal(e.target.value) })), field("Who starts the connection", choose("server", v.server, [["iran", `${B()?.name} calls ${A()?.name}`], ["foreign", `${A()?.name} calls ${B()?.name}`]], { onchange: e => { v.server = e.target.value; later1(); head(); } }))),
      !crypt() && h("p", { class: "note warn", "data-key": "open", style: { "margin-bottom": "14px" } }, "Content can be read on the way. Both servers still prove who they are, and changed packets are refused."), said("address"),
      h("details", { class: "adv", "data-key": "adv" }, h("summary", {}, "More settings"),
        Object.entries(VIPS).map(([t, l]) => [h("h3", { class: "lab2" }, t), h("div", { class: "two" }, l.map(vipField))]),
        h("h3", { class: "lab2" }, "Addresses"), h("div", { class: "two" }, field(`Inside address of ${A()?.name}`, F("address"), "With its prefix"), field(`Inside address of ${B()?.name}`, F("peer_address")), field(`Address of ${A()?.name}`, F("local"), "As the other server reaches it."), field(`Address of ${B()?.name}`, F("remote"), "As the other server reaches it."),
          field("Largest packet (MTU)", F("mtu", { inputmode: "numeric", placeholder: "Auto" })), field("Check port inside the tunnel", input("P.health_port", v.P.health_port || "", { ...plain, inputmode: "numeric", placeholder: "Auto", oninput: e => { v.P.health_port = e.target.value.trim(); later1(); } })),
          nicOf("I", A()), nicOf("F", B()), tunOf("I", A()), tunOf("F", B()))), said("settings"),
      h("p", { class: "t2 sm", "data-state": true, role: "status", style: { "min-height": "20px", margin: "6px 0 10px" } })];
    const familyCard = ([k, [t, p]]) => { const list = M.filter(m => m.family === k); return h("button", { type: "button", class: "mc fam", role: "radio", "aria-checked": String(v.family === k), "data-f": k, "data-key": "f" + k, onclick: () => { if (v.family !== k) { Object.assign(v, { family: k, method: "", mode: "", port: "", engine: "titan", server: k === "vip" ? "iran" : "foreign", I: {}, F: {}, P: {} }); plan = null; say("", "Draft"); } repaint(); } }, h("span", { class: "bd" }, h("b", {}, t), h("small", {}, p), h("small", { class: "mono" }, list.map(m => m.name).join(" · "))), h("span", { class: "ck" }, icon("check", 13))); };
    const canUse = m => can?.find(c => c.id === m?.id);
    const all = {
      cat: ["Category", "Choose how the two servers are connected.", () => [h("div", { class: "mcs fams", role: "radiogroup", "aria-label": "Category" }, Object.entries(FAMILY).map(familyCard)), h("div", { class: "alt1 unsure" }, h("span", { class: "bd" }, h("b", {}, "Not sure?"), h("small", { class: "t2" }, "Let the two servers find out what suits them.")), btn("Find the best tunnel", () => { shut(); findTunnel(); }, "s"))]],
      proto: ["Protocol", () => FAMILY[v.family][1], () => [methodGrid("radio", m => { const x = canUse(m); return { on: v.method === m.id, off: x?.status === "unavailable", why: x?.reason }; }, m => { if (v.method !== m.id) { v.method = m.id; v.mode = ""; v.port = ""; v.engine = "titan"; plan = null; } repaint(); }, v.family), can && h("p", { class: "t2 sm", style: { "margin-top": "14px" } }, `Checked for ${A()?.name} and ${B()?.name}.`)]],
      servers: ["Servers", "Users connect to the Iran server. Their traffic comes out of the foreign one.", () => h("div", { class: "two" }, machine("iran", "iran", "Iran", "Add an Iran server"), machine("node", "foreign", "Foreign", "Add a foreign server"))],
      vip: ["Made for what?", "The servers fill in the rest.", vipForm],
      how: ["How it runs", () => ip() ? roles() ? "Which end waits, and what the tunnel is tuned for." : "What the tunnel is tuned for." : "How much this tunnel may spend. It can be changed later.", () => [
        ip() ? roles() ? [h("h3", { class: "lab2" }, "Who starts the connection"), h("div", { class: "pick" }, choice("server", "foreign", `${A()?.name} calls ${B()?.name}`, "Iran is the client (sender), the foreign server waits (receiver). The usual choice.", null, false, "right"), choice("server", "iran", `${B()?.name} calls ${A()?.name}`, "The foreign server is the client. For foreign servers whose address changes or that are behind NAT.", null, false, "left"))]
          : h("p", { class: "note" }, `${m().name} has no server and client: both ends send as soon as they exist. That is why it cannot tell who is there, and the panel proves the connection from inside the tunnel.`) : h("p", { class: "note" }, `${B()?.name} (client) calls ${A()?.name} (server). Reverse tunnels always start there.`),
        h("h3", { class: "lab2" }, ip() ? "Profile" : "Mode"), h("div", { class: "pick modes" }, Object.entries(ip() ? PROFILE : MODE).map(([k, [t, p]], n) => { const e = choice("mode", k, t, ip() && m().place === "kernel" ? KERNEL_PROFILE[k] : p); if (!v.mode && !n) e.querySelector("input").checked = true; if (!ip()) e.prepend(h("span", { class: `lvl l${n + 1}`, "aria-hidden": "true" }, h("i"), h("i"), h("i"))); return e; })),
        kind() === "wss" && h("p", { class: "note", style: { "margin-top": "14px" } }, icon("lock", 13), " ", m().plain_reason), !m().encrypted && h("p", { class: "note warn", style: { "margin-top": "14px" } }, `${m().name} does not encrypt. Whoever sits on the way can read and change packets; run encrypted services inside.`)]],
      conf: ["Addresses and settings", "Empty fields are filled in by the servers. Both are asked while you type.", () => [
        h("div", { class: "two" }, h("div", {}, field("Name", F("name", { maxlength: 32, placeholder: "Finding a free name" }), "1 to 32 characters: letters, digits, - _"), said("name")), m().ports && h("div", {}, field(ip() ? `Tunnel port (${kind() === "rawtcp" ? "TCP" : "UDP"})` : "Tunnel port", F("port", { inputmode: "numeric", placeholder: "Finding a free port" }), kind() === "spoof" ? "Opened on both servers; both firewalls must let the chosen shape through to it, and both providers must let forged packets out." : ip() ? `Opened on ${sideOf("I") === "server" ? A()?.name : B()?.name}; its firewall must let it through.` : `Opened on ${A()?.name}; its firewall must let it through.`), said("port"))),
        ip() && said("address"),
        kind() === "spoof" && [h("h3", { class: "lab2" }, "Packet shape"), shapeCards(v.shape, k => { v.shape = k; later1(); }),
          h("div", { class: "two", style: { "margin-top": "12px" } },
            field(`${A()?.name} sources`, input("srcI", v.srcI, { ...plain, placeholder: "198.51.100.1", oninput: e => { v.srcI = e.target.value.trim(); later1(); } }), "Forged source addresses of the Iran server, comma separated."),
            field(`${B()?.name} sources`, input("srcF", v.srcF, { ...plain, placeholder: "203.0.113.9", oninput: e => { v.srcF = e.target.value.trim(); later1(); } }), "Forged source addresses of the foreign server. Only packets from these are taken.")),
          h("p", { class: "t2 sm" }, "Forge the source address of this tunnel's crafted packets, for a path that treats some sources differently. Both providers must let forged packets out, and the chosen shape through.")],
        h("details", { class: "adv" }, h("summary", {}, "Advanced", (() => { const n = settings("I").length + settings("F").length + ["local", "remote", "address", "peer_address", "mtu", "key"].filter(k => v[k]).length; return n > 0 && h("span", { class: "bdg" }, `${n} set`); })()), ip() && [h("div", { class: "two" }, field(`Inner address of ${A()?.name}`, F("address"), "With its prefix, like 10.0.0.1/30"), field(`Inner address of ${B()?.name}`, F("peer_address"), "Fill in both or none.")), h("div", { class: "two" }, field("MTU", F("mtu", { inputmode: "numeric", placeholder: "Auto" }), "576 to 9000. Auto fits the path."), m().keyed && field("Key", F("key", { inputmode: "numeric", placeholder: kind() === "icmp" ? "1" : "None" }), "A number both ends must have. It is no password."))], h("div", { class: "two" }, field(`Address of ${A()?.name}`, F("local"), "As the other server reaches it."), field(`Address of ${B()?.name}`, F("remote"), "As the other server reaches it.")), ip() && h("div", { class: "halves" }, half("I", A()), half("F", B()))), said("settings"),
        h("p", { class: "t2 sm", "data-state": true, role: "status", style: { "min-height": "20px", margin: "6px 0 10px" } })]],
      ports: ["Forwarded ports", () => `Ports on ${A()?.name} that lead to services on ${B()?.name}. You can add them later.`, () => [
        field("Ports", F("ports", { placeholder: "443, 8080=80, 5000-5010/udp" }), "8080=80 delivers port 8080 to port 80. TCP unless you add /udp or /both."), said("ports"),
        h("label", { class: "swl", "data-key": "fallsw" }, h("span", {}, "Fallback", h("small", { class: "t2" }, `If ${m().name} is cut off or loses packets, users go over another protocol by themselves.`)), h("input", { type: "checkbox", role: "switch", class: "switch", name: "fallback", checked: v.fall.on, onchange: e => { v.fall.on = e.target.checked; if (v.fall.on && v.fall.own !== v.method) Object.assign(v.fall, { own: v.method, list: fallStart(v.method, can || []) }); repaint(); } })),
        v.fall.on && h("div", { class: "fallbox", "data-key": "fallbox" }, h("h3", { class: "lab2" }, `After ${m().name}, in this order`), fallPick(v.fall, v.method, can || [], repaint)),
        ip() && [h("h3", { class: "lab2" }, "Forwarding engine"), engines()], h("p", { class: "t2 sm", "data-state": true, role: "status", style: { "min-height": "20px", margin: "10px 0" } })]],
      review: ["Review", "Nothing has been created yet.", () => { const e = [plan.effective?.iran, plan.effective?.foreign], both = f => { const [a, b] = e.map(x => f(x?.effective || {}, x || {})); return a == null && b == null ? null : a === b ? String(a) : `${a ?? "–"} / ${b ?? "–"}`; };
        return [h("dl", { class: "sum" }, [["Iran server", `${plan.iran.name} (${plan.iran.address})`], ["Foreign server", `${plan.foreign.name} (${plan.foreign.address})`], ["Category", FAMILY[v.family][0]], ["Protocol", m().name], kind() === "spoof" && ["Packet shape", SHAPES.find(x => x[0] === v.shape)?.[1] || v.shape], ["Starts from", ip() ? roles() ? `${v.server === "iran" ? plan.foreign.name : plan.iran.name} (client)` : "Both ends" : `${plan.foreign.name} (client)`], vip() ? ["Made for", TUNE[v.P.tuning_profile || "balanced"][0]] : [ip() ? "Profile" : "Mode", (ip() ? PROFILE : MODE)[v.mode || (ip() ? "throughput" : "normal")][0]], ["Name", plan.name], plan.port && plan.protocols.length > 0 && ["Tunnel port", `${plan.port} (${plan.protocols.join(" and ").toUpperCase()})`],
          ip() && ["Inner addresses", `${plan.address} – ${plan.peer_address}`], ip() && ["Interface, Iran / foreign", both((_, x) => x.tunnel_interface)], ip() && ["MTU", both((_, x) => x.mtu)], both(x => x.workers) && ["Workers", both(x => x.workers)], both(x => x.busy_poll_us) && ["Busy polling", both(x => x.busy_poll_us ? `${x.busy_poll_us} µs` : "off")], ["Ports", v.ports || "None yet"], v.fall.on && ["Fallback", `${fallText(v.fall)}${Number(v.fall.loss) ? `, above ${v.fall.loss}% loss` : ""}`], ip() && ["Forwarding engine", ENGINE[v.engine][0]], ["Encryption", vip() ? crypt() ? CIPHER.find(c => c[0] === (v.P.algorithm || CIPHER[0][0]))[1] : "Off; packets are authenticated" : SEAL[m().security] || m().security]].filter(Boolean).flatMap(([a, b]) => [h("dt", {}, a), h("dd", {}, b)])),
          h("label", { class: "swl" }, h("span", {}, "Start now"), h("input", { type: "checkbox", role: "switch", class: "switch", name: "start", checked: v.start, onchange: x => v.start = x.target.checked })), h("label", { class: "swl" }, h("span", {}, "Start with the servers"), h("input", { type: "checkbox", role: "switch", class: "switch", name: "boot", checked: v.boot, onchange: x => v.boot = x.target.checked })),
          plan.silent_services > 0 && h("p", { class: "note warn", style: { "margin-top": "14px" } }, `No service listens on ${plural(plan.silent_services, "destination port")} of ${plan.foreign.name} yet. The ports open anyway.`)]; }],
    };
    const line = () => ["cat", "proto", "servers", ...(vip() ? ["vip"] : ["how", "conf"]), "ports", "review"], at_ = () => line()[i], asks = () => ["vip", "conf", "ports"].includes(at_());
    const gap = () => { const k = at_(), x = canUse(m()); return k === "cat" && !v.family ? "Choose a category." : k === "proto" && !v.method ? "Choose a protocol." : k === "servers" ? !fits(A() || {}) ? "Choose an Iran server that is online." : !fits(B() || {}) ? "Choose a foreign server that is online." : x?.status === "unavailable" ? `${tname(v.method)} cannot run between these servers: ${x.reason}` : null : null; };
    /// What the two chosen servers can use together.
    const learn = async () => { if (can || !fits(A() || {}) || !fits(B() || {})) return; const key = v.iran + "/" + v.node, r = await api("compare", { iran: Number(v.iran), node: Number(v.node), dry: true }, false, 15); if (key === v.iran + "/" + v.node) can = r.transports; };
    const how = () => m() ? tname(v.method) : v.family ? FAMILY[v.family][0] : "", dir = () => !m() ? "" : ip() ? roles() ? v.server === "iran" ? "in" : "out" : "both" : "in";
    const head = () => { const r = d.querySelector(".wp"); if (r) morph(r, route(A(), B(), how(), dir())); };
    const repaint = () => { const s = d.querySelector(".step"); if (s && d.isConnected) { const open = s.querySelector("details.adv")?.open; children(s, [...h("div", {}, all[at_()][2]()).childNodes]); const x = s.querySelector("details.adv"); if (x && open) x.open = true; } head(); };
    const show = back => {
      const steps = line(), key = at_(), [t, p, inner] = all[key], last = i === steps.length - 1;
      const next = btn(last ? "Create tunnel" : "Continue", async () => {
        d.querySelector(".d-body > .error, .step > .error")?.remove();
        const bad = e => { d.querySelector(".error")?.remove(); d.querySelector(".step").append(h("p", { class: "error", role: "alert", style: { "margin-top": "10px" } }, e)); };
        if (key === "servers" && !can) {
          next.classList.add("busy");
          // Only advice about which protocols fit: if a server does not answer,
          // go on anyway. The check on the settings step asks both again and
          // says plainly what is wrong; waiting here helps nobody.
          try { await learn(); } catch { } finally { next.classList.remove("busy"); }
          if (!d.isConnected) return;
        }
        const e = gap() || (key === "ports" && (v.ports ? v.ports.split(",").map(portError).find(Boolean) : v.fall.on && "Fallback needs at least one port.")); if (e) return bad(e);
        if (asks()) { clearTimeout(timer); next.classList.add("busy"); let p; try { p = await check(); } finally { next.classList.remove("busy"); } if (!d.isConnected) return; if (!p?.ok) { const box = d.querySelector(".says:not([hidden])"); if (!box) bad((p?.problems || []).map(x => `${x.server}: ${x.text}`).join(" ") || "The check did not finish."); return box?.scrollIntoView({ block: "center" }); } }
        if (!last) { i++; return show(); }
        const r = await run(d, next, confirm => api("tunnels", { ...body(), name: plan.name, ...(plan.port && { port: plan.port }), operation, generation: v.name === plan.name && String(v.port) === String(plan.port || "") ? plan.generation : "", confirm }));
        if (r) { if (!v.start) { if (v.fall.on) note(`Not started, so no fallback yet. Add it in the menu of ${r[0].name}.`); go("tunnels", r[0].id); return finish(d, shut, "Created, not started"); } const src = page; go("tunnels", r[0].id); from_ = src === "tests" ? "tests" : ""; draw(); launch(d, shut, r[0].id, r[0].name, A(), B(), how(), v.fall.on && v.fall); }
        else if (d.querySelector(".error")) { operation = token(); d.querySelector(".error").append(" ", btn("Check again", () => { i = line().indexOf(vip() ? "vip" : "conf"); plan = null; show(true); }, "s")); }
      }, "p");
      const had = d.querySelector(".steps"), old = had?.children.length === steps.length ? had : null, bars = old || h("div", { class: "steps", role: "progressbar", "aria-label": "Steps", "aria-valuemin": 1, "aria-valuemax": steps.length }, steps.map(() => h("i")));
      d.fill(h("form", { onsubmit: e => { e.preventDefault(); if (!next.classList.contains("busy")) next.click(); }, style: { display: "contents" } }, h("div", { class: "d-head" }, h("div", { class: "cap flex" }, `New tunnel, step ${i + 1} of ${steps.length}`, h("span", { "data-st": true, role: "status" }, chipOf(state))), h("h2", { class: "dt" }, t), h("p", { class: "lead" }, typeof p === "function" ? p() : p), bars, route(A(), B(), how(), dir())), h("div", { class: "d-body" }, h("div", { class: `step ${back ? "back" : ""}` }, inner())), foot(i > 0 ? btn("Back", () => { clearTimeout(timer); i--; show(true); }, "k") : btn("Cancel", shut, "k"), next)));
      const scroller = d.querySelector(".db"); if (scroller) scroller.scrollTop = 0;
      bars.setAttribute("aria-valuenow", i + 1); requestAnimationFrame(() => [...bars.children].forEach((x, k) => x.classList.toggle("on", k <= i)));
      // With one server of each kind the answer is there before anybody asks.
      if (["proto", "ports"].includes(key) && !can) learn().then(() => at_() === key && repaint(), () => { });
      if (asks()) { check(); if (!shown || !caps[v.iran] || !caps[v.node]) { shown = true; const at = i; ready().then(() => { if (i === at && ip()) { const f = document.activeElement?.name; repaint(); if (f) d.querySelector(`[name="${f}"]`)?.focus(); check(); } }); } }
    };
    show();
  });
}
/// Kernel forwarding is a setting of the whole server: only on request, and with what it means.
const forwardingOn = (id, then) => btn("Switch on IP forwarding…", () => confirmDo({ title: `Switch on IP forwarding on ${server(id)?.name}?`, text: "The kernel of this server then passes packets between its network interfaces. This is a setting of the whole server and affects other programs too. Check its firewall rules for forwarded traffic. It can be taken back under Services, System.", yes: "Switch on", done: "IP forwarding is on", work: () => api(`servers/${id}/system`, { do: "forwarding", on: true }).then(r => { then?.(); return r; }) }), "s");

/// Which tunnel suits two servers: they are looked at, everything is tried, one is recommended.
const GOAL = { everyday: ["Everyday", "Browsing, video, messengers. Right for most."], download: ["Downloads", "As much speed as the line and the servers give."], gaming: ["Games and calls", "Short and steady delay, also while others download."], light: ["Small server", "As little CPU as possible for the speed."] };
const goalWord = g => GOAL[g]?.[0] || "Everyday";
/// One server as far as it matters for a tunnel.
const factRow = f => h("div", { class: "fact", "data-key": "fact" + f.name }, h("b", {}, f.name), h("span", { class: "t2" }, [plural(n(f.cpus), "CPU"), f.memory_total && `${size(f.memory_total)} memory, ${size(f.memory_free)} free`, f.load != null && `load ${fix(f.load, 1)}`, f.aes != null && (f.aes ? "AES in hardware" : "no AES in hardware"), f.congestion && f.congestion.toUpperCase(), f.nat && "behind NAT", f.kernel && `Linux ${f.kernel.split("-")[0]}`].filter(Boolean).join(" · ")));
function findTunnel(from = {}) {
  if (!servers("foreign").length) return addNode("foreign");
  const first = r => String((servers(r).find(fits) || servers(r)[0])?.id ?? "0"), v = { iran: first("iran"), node: first("foreign"), goal: "everyday", open: false, ...from };
  dialog("", (d, shut) => {
    let look = null, asked = 0;
    const ask = () => ({ iran: Number(v.iran), node: Number(v.node), goal: v.goal, open: v.open });
    const load = async () => { const my = ++asked; look = null; paint(); let r; try { r = await api("compare", { ...ask(), dry: true }); } catch (e) { r = { error: e.message }; } if (my !== asked || !d.isConnected) return; look = r; paint(); };
    const set = (k, x) => { v[k] = x; load(); }, able = () => look?.transports?.filter(t => t.status === "waiting").length || 0;
    const go1 = btn("Start", async () => { const r = await run(d, go1, () => api("compare", ask())); if (!r) return; C.run = r[0].queued ? null : r[0].id; C.sort = "score"; go("tests"); finish(d, shut, r[0].queued ? "Added to the queue" : "Looking for the best tunnel"); get("tests", "tests"); }, "p");
    const box = h("div", { class: "stack", style: { gap: "10px" } }), list = role => servers(role).map(x => [String(x.id), fits(x) ? x.name : `${x.name} (${x.online ? "needs the update" : "offline"})`]);
    const paint = () => {
      go1.disabled = !able(); const p = look?.plan; go1.textContent = able() ? `Start, about ${span(p.seconds)}` : "Start"; const gb = p && p.load_seconds * 12.5e6;
      children(box, (!look ? [h("div", { class: "skel", "data-key": "wait", style: { height: "150px" } })] : look.error ? [h("p", { class: "note bad", "data-key": "err" }, look.error)] : [
        h("div", { class: "facts2", "data-key": "facts" }, look.find.facts.map(factRow)), look.find.hardware.map((x, i) => h("p", { class: "t2 sm", "data-key": "hw" + i }, x)), look.find.tips.map((x, i) => h("p", { class: "note", "data-key": "tip" + i }, x)),
        able() ? h("p", { class: "note", "data-key": "plan" }, `Tries ${plural(able(), "protocol")} one after another, then the best three again: about ${span(p.seconds)}. It really fills the line: every 100 Mbit/s of speed uses about ${size(gb)} of traffic. Tunnels in use stay, but their users notice the load.`) : h("p", { class: "note bad", "data-key": "plan" }, "None of the protocols can be used between these two servers.")]).flat().filter(Boolean));
    };
    d.fill(headOf("Find the best tunnel", "TITAN looks at both servers, tries the protocols on your own line and recommends one."), h("div", { class: "d-body" },
      h("div", { class: "two" }, field("Iran server", choose("iran", v.iran, list("iran"), { onchange: e => set("iran", e.target.value) })), field("Foreign server", choose("node", v.node, list("foreign"), { onchange: e => set("node", e.target.value) }))),
      h("h3", { class: "lab2" }, "What is it for?"), h("div", { class: "pick tune", role: "radiogroup", "aria-label": "What is it for?" }, Object.entries(GOAL).map(([k, [t, p]]) => h("label", {}, h("input", { type: "radio", name: "goal", value: k, checked: v.goal === k, onchange: () => set("goal", k) }), h("span", {}, h("b", {}, t), h("small", {}, p))))),
      box, h("label", { class: "swl" }, h("span", {}, "Also try tunnels without encryption", h("small", { class: "t2" }, "GRE, IPIP and ICMP. Content can be read on the way.")), h("input", { type: "checkbox", role: "switch", class: "switch", name: "open", checked: v.open, onchange: e => set("open", e.target.checked) }))), foot(btn("Cancel", shut), go1));
    load();
  });
}
/// The recommendation, with its reasons and the button that makes this very tunnel.
function adviceCard(r) {
  const a = r?.advice; if (!a) return null;
  const pair = r.pair, can = [pair.iran.id, pair.foreign.id].every(id => server(id) && fits(server(id)));
  const make = (x, spare) => newTunnel({ iran: String(pair.iran.id), node: String(pair.foreign.id), method: x.id, mode: x.install.mode || "", P: { ...x.install.settings }, ...(x.install.server && { server: x.install.server }), ...(x.install.engine && { engine: x.install.engine }), fall: { on: spare.length > 0, own: x.id, list: spare, loss: "5" }, ready: true });
  const spares = id => [...new Set([...a.fallback, a.best.id, ...a.others.map(o => o.id)])].filter(x => x !== id).slice(0, 2);
  if (!a.best) return h("section", { class: "card advice", "data-key": "advice" }, h("div", { class: "cap" }, `Best tunnel for ${goalWord(a.goal).toLowerCase()}`), h("h2", {}, "Nothing got through"), h("p", { class: "t2" }, a.text), a.tips.map(t => h("p", { class: "note" }, t)));
  const how = x => { const i = x.install, m = methodOf(x.id); return isVip(m) ? TUNE[i.settings.tuning_profile || "balanced"]?.[0] : (isIp(m) ? PROFILE : MODE)[i.mode]?.[0]; };
  return h("section", { class: "card advice", "data-key": "advice" }, h("div", { class: "cap" }, `Best tunnel for ${goalWord(a.goal).toLowerCase()}, ${pair.iran.name} to ${pair.foreign.name}`),
    h("div", { class: "adv1" }, h("div", {}, h("h2", { class: "advn" }, a.best.name), h("p", { class: "t2" }, `${FAMILY[methodOf(a.best.id)?.family]?.[0] || ""}, ${how(a.best)}`)), btn("Install this tunnel", () => make(a.best, a.fallback), "p", { disabled: !can, title: can ? null : "One of the two servers is offline or needs the upgrade" })),
    h("ul", { class: "why1" }, a.reasons.map(x => h("li", {}, x))),
    a.others.length > 0 && h("div", { class: "alts1" }, h("h3", { class: "lab2" }, "Also good"), a.others.map(x => h("div", { class: "alt1", "data-key": "alt" + x.id }, h("span", { class: "bd" }, h("b", {}, x.name), h("small", { class: "t2" }, x.numbers)), btn("Install", () => make(x, spares(x.id)), "s", { disabled: !can, "aria-label": `Install ${x.name}` })))),
    a.tips.map(t => h("p", { class: "note" }, t)));
}

/// A new tunnel, from the first packet to the connection.
const PHASE = { preparing: "Both servers build their end.", waiting: "Both ends exist. The servers are looking for each other.", verifying: "Test data passes in both directions now.", reconnecting: "The connection was lost; trying again." };
function launch(d, shut, id, name, iran, far, kind, fall) {
  delete d.dataset.busy; const start = performance.now(), box = h("div", { class: "launch" }, h("div")), close = btn("Done", shut, "p"); let up = 0, extra = fall && "work";
  // Goes on at the server if this window is closed.
  if (fall) api(`tunnels/${encodeURIComponent(id)}/backup`, fallBody(fall)).then(() => { extra = "ok"; }, e => { extra = e.message; if (!d.isConnected) toast(`No fallback for ${name}: ${e.message}`, "bad"); });
  const LINE = ["preparing", "waiting", "verifying", "connected"];
  const paint = () => {
    if (!d.isConnected) return clearInterval(timer); if (!S) return;
    const t = S.tunnels.find(t => t.id === id), age = performance.now() - start, link = t?.state === "connected" && age > 1500, sim = box.querySelector(".fib")?.sim, on = link && (calm.matches || sim?.p > 4.9); if (link && !up) up = performance.now();
    const ph = on ? "connected" : ["connected", "degraded"].includes(t?.phase) ? "verifying" : t?.phase || "preparing", failed = t?.phase === "failed", k = LINE.indexOf(ph === "reconnecting" ? "waiting" : ph);
    const fresh = link, slow = !link && age > 20000, addr = x => x && (x.id === 0 ? local().address : S.nodes.find(k => k.id === x.id)?.address);
    morph(box.firstChild, h("div", {}, h("div", { class: "d-head", "data-key": on ? "on" : "off", role: "status" }, h("h2", { class: "dt" }, on ? "Connected" : failed ? "Failed" : "Connecting"), h("p", { class: "lead" }, on ? `${name} is up: data passed in both directions.` : failed ? t.message : slow ? t?.message || "The two servers have not found each other yet. You can close this window; they keep trying." : PHASE[ph] || PHASE.preparing)),
      bridge({ phase: link ? "" : failed ? "down" : "connecting", moves: link, tx: t?.tx_rate || 1e5, rx: t?.rx_rate || 1e5, joined: fresh, word: kind, a: ["Iran", iran.name, addr(iran) || ""], b: ["Foreign", far.name, addr(far) || ""], say: on ? t.rtt == null ? "Connected" : rtt(t.rtt) : slow ? "Still trying" : "" }),
      h("ol", { class: "sts lsts", "aria-label": "Steps" }, [["Prepare"], ["Find each other"], ["Verify"], ["Connected"]].map(([t], n) => h("li", { class: n < k || on ? "ok" : n === k ? "on" : null, "aria-current": n === k && !on && "step" }, h("i"), t))),
      extra && h("p", { class: `note ${["work", "ok"].includes(extra) ? "" : "warn"}`, "data-key": "fallsay", role: "status", style: { "margin-top": "14px" } }, extra === "work" ? `Setting up the fallback: ${fallText(fall)}…` : extra === "ok" ? `Fallback is ready: ${fallText(fall)}.` : `The tunnel is there, but without fallback: ${extra}`),
      slow && h("p", { class: "note", style: { "margin-top": "14px" } }, t?.direct ? "If this stays, a firewall between the servers may drop this kind of packet. Tests shows which protocols get through." : `If this stays, a firewall may block port ${t?.port ?? ""} of ${t?.iran?.name || "the Iran server"}.`)));
  };
  if (S) paint(); d.fill(box, foot(close));
  const timer = setInterval(paint, 200);
}

// ---------------------------------------------------------------- from an old kind to a new one
function moveTunnel(t) {
  const v = { to: "", name: "", engine: "titan" }; let can = null, p = null;
  const node = t.node?.id;
  dialog("wide", (d, shut) => {
    d.dataset.stay = 1;
    const paint = () => {
      const next = btn("Preview", async () => { if (!v.to) return; const r = await run(d, next, () => api(at(t, "migrate"), { to: v.to, name: v.name, dry: true })); if (r) { p = r[0]; review(); } }, "p", { disabled: !v.to });
      d.fill(headOf(`Move ${t.name} to a new protocol`, `${nameOf(t)} belongs to an older version. It keeps working; moving is your choice. A new tunnel is built next to it and tested. Only then the ports move.`),
        h("div", { class: "d-body" }, !can ? h("div", { class: "skel", style: { height: "360px" } }) : methodGrid("radio", m => { const x = can.find(c => c.id === m.id); return { on: v.to === m.id, off: x?.status === "unavailable", why: x?.reason }; }, m => { v.to = m.id; paint(); })), foot(btn("Cancel", shut), next));
    };
    const review = () => {
      const x = p.migration, bad = p.problems || [], go1 = btn("Move ports", async () => { const r = await run(d, go1, () => api(at(t, "migrate"), { to: v.to, name: v.name })); if (r) { finish(d, shut, "Moved"); go("tunnels", r[0].id); } }, "p", { disabled: bad.length > 0 });
      d.fill(headOf(`${nameOf(t)} → ${tname(v.to)}`, "This is what will happen. Nothing has changed yet."), h("div", { class: "d-body stack" }, bad.map(b => h("p", { class: "note bad" }, `${b.server}: ${b.text}`)),
        h("dl", { class: "sum" }, [["New tunnel", `${x.to.name}, ${tname(v.to)}`], ["Between", `${p.iran.name} – ${p.foreign.name}`], p.port && ["Tunnel port", p.port], ["Ports that move", x.rules.length ? x.rules.map(r => r.ports + (r.enabled ? "" : " (off)")).join(", ") : "None"], ["Encryption", SEAL[methodOf(v.to).security]]].filter(Boolean).flatMap(([a, b]) => [h("dt", {}, a), h("dd", {}, b)])), x.notes.map(n => h("p", { class: "note" }, n)), h("p", { class: "note" }, `If the new tunnel does not carry data within 30 seconds, it is removed and ${t.name} goes on as before.`)),
        foot(btn("Back", paint, "k"), go1));
    };
    paint(); api("compare", { iran: t.iran.id, node, dry: true }).then(r => { can = r.transports; if (d.isConnected) paint(); }, e => { if (d.isConnected) d.querySelector(".d-body").replaceChildren(h("p", { class: "error" }, e.message)); });
  });
}
const goBack = t => { const old = S.tunnels.find(x => x.id === t.replaced); confirmDo({ title: `Go back to ${old?.name || "the old tunnel"}?`, text: `${t.name} is stopped and ${old?.name || "the old tunnel"} (${nameOf(old)}) starts again with its ports. Open connections end. ${t.name} is kept.`, yes: "Go back", done: "The old tunnel runs again", work: async () => { const r = await api(at(t, "go-back"), {}); go("tunnels", r.id); return r; } }); };

// ---------------------------------------------------------------- settings of both halves
const LABEL = {
  mode: ["Mode"], role: ["Role", "The other end always gets the other role"], port: ["Tunnel port"], bind: ["Listen address", "auto = all addresses"], fec: ["Error correction"], server: ["Iran server address"], target_host: ["Destination host", "Where forwarded ports are delivered, usually 127.0.0.1"],
  connections: ["Links kept ready", "auto fits most servers"], max_connections: ["Connection limit"], max_udp_flows: ["UDP flow limit"], udp_idle_secs: ["Forget idle UDP after (s)"], engine: ["Forwarding engine", "Changed on both ends"],
  remote: ["Peer address"], local: ["Local address", "auto = found by the route"], address: ["Inner address"], peer_address: ["Inner address of the peer"], mtu: ["MTU", "576 to 9000, or auto"], ttl: ["TTL"], key: ["Key", "Both ends"], mss_clamp: ["Adjust TCP segment size"], routes: ["Networks behind the peer"], rate_limit: ["Rate limit (Mbit/s)"],
  enable_encryption: ["Encryption", "Off: packets are only authenticated. Changed on both ends"], algorithm: ["Algorithm", "Changed on both ends"], psk: ["Extra secret", "auto = only the keys of the pairing. Changed on both ends"], kdf_iterations: ["Rounds to harden the secret", "Changed on both ends"], icmp_type: ["Message type", "0 = ping and its answer. Changed on both ends"], icmp_code: ["Message code", "Changed on both ends"], error_correction: ["Repair lost packets", "Repairs lost packets. Auto adds only what the line loses. Changed on both ends"], health_port: ["Check port inside the tunnel", "Changed on both ends"], heartbeat_interval: ["Ask the other server every (s)"], heartbeat_timeout: ["Count it as lost after (s)"], auto_reconnect: ["Connect again by itself"], auto_tuning: ["Adapt to the server"], tuning_profile: ["Made for"], batch_size: ["Packets per batch"], so_sndbuf: ["Send buffer (bytes)", "0 = auto"], so_rcvbuf: ["Receive buffer (bytes)", "0 = auto"], log_level: ["Logging level"],
  tun_name: ["Interface name", "auto = made from the name"], nic: ["Network interface", "auto = decided by the route"], ip_pool: ["Source addresses"], gaming_src_idx: ["Fixed source", "Number in the list, or none"], proto_override: ["IP protocol number", "auto = the method's own"], workers: ["Workers", "auto, or 1 to 128"], busy_poll_us: ["Busy polling (µs)", "off, or up to 100000. Costs CPU"], offload: ["Large packet offload"], learn_peer: ["Follow a new peer address", "Only after it has proven itself"], socks_proxy: ["SOCKS5 proxy", "ADDRESS:PORT or none"], socks_auth: ["Proxy login", "USER:PASSWORD; never shown"], flow_offload: ["Flow offload"], spoof_ips: ["This end's sources", "Comma separated; the other end lists them as its peer addresses"], peer_spoof_ips: ["Other end's sources", "Comma separated; only packets from these are taken"], spoof_port: ["Forged source port", "auto = the tunnel port. Changed on both ends"], spoof_method: ["Packet shape", "Changed on both ends"],
};
/// Which value really is in force for a setting.
const ACTIVE = { workers: (e, a) => a?.queues ?? e.workers, offload: (e, a) => a && (a.offload === "off" ? "Off" : `On (${a.offload})`), local: e => e.source, rate_limit: e => e.rate_limit, busy_poll_us: e => e.busy_poll_us === 0 ? "off" : e.busy_poll_us == null ? null : `${e.busy_poll_us} µs`, tun_name: e => e.interface, nic: e => e.nic, proto_override: e => e.protocol,  mode: e => PROFILE[e.mode]?.[0], so_sndbuf: e => e.send_buffer, so_rcvbuf: e => e.buffer, batch_size: (e, a) => a?.batch ?? e.batch, role: e => cap1(e.role || ""), engine: e => ENGINE[e.engine]?.[0] };
const HIDDEN = ["forward", "allow_ports", "ip_pool"], SAME = ["port", "key", "engine", "enable_encryption", "algorithm", "psk", "kdf_iterations", "icmp_type", "icmp_code", "health_port", "error_correction", "spoof_method", "proto_override", "spoof_port"];
const FEC = [["auto", "As much as needed"], ["strong", "Strong"], ["off", "Off"]];
const PICK = { spoof_method: SHAPES.map(([k, t]) => [k, t]), error_correction: FEC, algorithm: CIPHER, tuning_profile: Object.entries(TUNE).map(([k, x]) => [k, x[0]]), log_level: LEVELS }, SECRET = ["socks_auth", "psk"];
const settingWord = (t, k, v) => k === "mode" ? (t.direct ? PROFILE : MODE)[v]?.[0] || v : k === "engine" ? ENGINE[v]?.[0] || v : PICK[k] ? PICK[k].find(x => x[0] === v)?.[1] || v : v === "true" ? "On" : v === "false" ? "Off" : cap1(String(v));
/// Settings nobody has touched say nothing new; they are one step further.
const USUAL = { auto_tuning: "true", auto_reconnect: "true", heartbeat_interval: "10", heartbeat_timeout: "25", icmp_type: "0", icmp_code: "0", kdf_iterations: "100000", batch_size: "2048", tuning_profile: "balanced", log_level: "info", health_port: "1234", offload: "true", learn_peer: "false", flow_offload: "false", ttl: "64", mode: "throughput", engine: "titan", target_host: "127.0.0.1", workers: "0", so_sndbuf: "0", so_rcvbuf: "0", spoof_method: "udp" };
const usual = (k, v) => k === "mss_clamp" || ["auto", "none", "off", "", "unlimited"].includes(String(v)) || USUAL[k] === String(v);
const touched = list => list.filter(([k, v]) => !HIDDEN.includes(k) && (open.has("allset") || !usual(k, v))), rest = list => list.filter(([k, v]) => !HIDDEN.includes(k) && usual(k, v)).length;
// ---------------------------------------------------------------- fallback
/// What is proposed behind a protocol. It stays in its category; never from an encrypted to an open one.
const FALL = { "reverse.tcp": ["reverse.hekaton", "reverse.ws"], "reverse.ws": ["reverse.hekaton", "reverse.tcp"], "reverse.hekaton": ["reverse.tcp", "reverse.ws"], "ip.udp": ["ip.rawtcp", "ip.esp"], "ip.rawtcp": ["ip.udp", "ip.esp"], "ip.esp": ["ip.udp", "ip.rawtcp"], "vip.udp": ["vip.tcp", "vip.icmp"], "vip.tcp": ["vip.udp", "vip.icmp"], "ip.spoof": ["ip.udp", "ip.rawtcp"] };
const fallFor = id => FALL[id] || (id?.startsWith("vip.") ? ["vip.udp", "vip.tcp"] : ["ip.udp", "ip.rawtcp"]);
const LOSS = [["3", "3%"], ["5", "5%"], ["10", "10%"], ["20", "20%"], ["0", "Never, only when it is cut off"]];
const lossField = v => field("Leave a tunnel that loses more than", choose("loss", v.loss, LOSS.some(x => x[0] === v.loss) ? LOSS : [[v.loss, `${v.loss}%`], ...LOSS], { onchange: e => { v.loss = e.target.value; } }), "Of its packets, for some seconds. It is used again after a quiet minute, later if that happens often.");
const famWord = m => ({ vip: "VIP", ip: "Direct", reverse: "Reverse" })[m.family];
/// Protocols in the order in which they step in. `can`: what the two servers can do, `own`: the first one.
function fallPick(v, own, can, paint) {
  const name = id => { const m = methodOf(id); return m ? `${m.name}, ${famWord(m)}` : id; }, fit = can.filter(c => c.status !== "unavailable" && c.id !== own && c.id !== "ip.spoof" && !v.list.includes(c.id)), last = v.list.length - 1;
  const open = v.list.map(methodOf).filter(m => m && !m.encrypted);
  return [h("ol", { class: "fall" }, v.list.map((id, i) => h("li", { class: "brow", "data-key": "f" + id }, h("span", { class: "mono t2" }, i + 1), h("span", { class: "grow" }, name(id)),
    h("button", { type: "button", class: "ib", "aria-label": `Move ${name(id)} up`, disabled: !i, onclick: () => { [v.list[i - 1], v.list[i]] = [v.list[i], v.list[i - 1]]; paint(); } }, icon("up2", 16)), h("button", { type: "button", class: "ib", "aria-label": `Remove ${name(id)}`, disabled: !last, onclick: () => { v.list.splice(i, 1); paint(); } }, icon("x", 16))))),
    v.list.length < 4 && fit.length > 0 && choose("morefall", "", [["", "Add another protocol"], ...fit.map(c => [c.id, name(c.id)])], { "aria-label": "Add another protocol", onchange: e => { if (e.target.value) { v.list.push(e.target.value); paint(); } } }),
    open.length > 0 && h("p", { class: "note warn", style: { "margin-top": "12px" } }, `${open.map(m => m.name).join(" and ")} ${open.length > 1 ? "do" : "does"} not encrypt.`),
    h("div", { style: { "margin-top": "16px" } }, lossField(v))];
}
const fallBody = v => ({ transports: v.list, ...(Number(v.loss) && { max_loss: Number(v.loss) }) });
const fallStart = (own, can) => { const ok = id => id !== own && can.some(c => c.id === id && c.status !== "unavailable"), first = fallFor(own).filter(ok); return first.length ? first : can.filter(c => ok(c.id)).slice(0, 1).map(c => c.id); };
const fallText = v => v.list.map(id => methodOf(id)?.name || id).join(", then ");
/// The balancer that holds the ports of this tunnel and of those that step in for it.
const fallOf = t => (S.balancers || []).find(g => g.strategy === "failover" && g.members.length > 1 && g.members[0].id === t.id);
const fallNow = g => { const [a] = g.members; return g.strategy !== "failover" || !g.enabled || !g.serving || g.serving === a.tunnel ? null : `${a.tunnel} ${a.state === "connected" ? n(a.loss_percent) >= 1 ? `loses ${fix(a.loss_percent, 0)}% of its packets` : "was in trouble" : a.state === "stopped" ? "is stopped" : "is cut off"}. New users go over ${g.serving}.`; };
function fallCard(t, g) {
  const now = fallNow(g);
  return h("section", { class: "card", "data-key": "fall" }, h("div", { class: "toolbar" }, h("h2", {}, "Fallback"), btn("Change", () => editBalancer(g), "s")), now && h("div", { class: "note warn", style: { margin: "10px 0 4px" } }, now),
    h("ol", { class: "fall" }, g.members.map((m, i) => h("li", { class: "brow", "data-key": m.id }, lamp((STATE[m.state] || [""])[0]), h("a", { class: "grow", href: hashOf("tunnels", m.id) }, tname(m.transport), h("small", { class: "t2" }, ` ${m.tunnel}`)), h("span", { class: "t2 sm" }, g.serving === m.tunnel ? "In use" : m.avoided ? "In trouble" : m.state === "connected" ? "Ready" : (STATE[m.state] || ["", m.state])[1])))),
    h("p", { class: "t2 sm", style: { "margin-top": "10px" } }, g.max_loss ? `Steps in when the tunnel before is cut off or loses more than ${g.max_loss}% of its packets.` : "Steps in when the tunnel before is cut off."));
}
function addFallback(t) {
  let can = null; const v = { list: [], loss: "5" };
  dialog("", (d, shut) => {
    const paint = () => { const go1 = btn("Add fallback", async () => { const r = await run(d, go1, () => api(at(t, "backup"), fallBody(v))); if (r) finish(d, shut, "Fallback added"); }, "p", { disabled: !v.list.length });
      d.fill(headOf(`Fallback for ${t.name}`, `If ${nameOf(t)} is cut off or loses packets, new users go over the next protocol by themselves.`), h("div", { class: "d-body" }, !can ? h("div", { class: "skel", style: { height: "160px" } }) : [h("h3", { class: "lab2" }, `After ${nameOf(t)}, in this order`), fallPick(v, t.method, can, paint),
        h("p", { class: "note", style: { "margin-top": "14px" } }, "Each one is a tunnel of its own that stays connected. The ports move into a balancer for this, so connections that are open now end once.")]), foot(btn("Cancel", shut), go1)); };
    paint(); api("compare", { iran: t.iran.id, node: t.node.id, dry: true }).then(r => { can = r.transports; v.list = fallStart(t.method, can); if (d.isConnected) paint(); }, e => { if (d.isConnected) d.querySelector(".d-body").replaceChildren(h("p", { class: "error" }, e.message)); });
  });
}
const dropFallback = t => confirmDo({ title: `Remove the fallback of ${t.name}?`, text: `The ports go back to ${t.name}, and ${plural(fallOf(t).members.length - 1, "spare tunnel")} ${fallOf(t).members.length > 2 ? "are" : "is"} deleted. Open connections end once.`, yes: "Remove fallback", danger: true, done: "Fallback removed", work: () => api(at(t, "backup"), { remove: true }) });
function settingsTab(t) {
  const side = (name, list, eff, x, mtu, act) => h("section", { class: "card", "data-key": "set" + name }, h("div", { class: "toolbar" }, h("h2", {}, `${name}: ${x?.name || "other server"}`), eff?.role && h("span", { class: "bdg" }, eff.role === "server" ? "Server, waits" : "Client, calls")),
    list ? [h("table", { class: "sett" }, h("thead", {}, h("tr", {}, h("th", {}, "Setting"), h("th", {}, "Saved"), h("th", {}, "In use"))), h("tbody", {}, touched(list).map(([k, v]) => { const a = k === "mtu" ? mtu : ACTIVE[k]?.(eff || {}, act); return h("tr", {}, h("td", {}, LABEL[k]?.[0] || k), h("td", { class: "mono brk" }, settingWord(t, k, v)), h("td", { class: "mono brk" }, t.state === "stopped" || t.state === "unknown" ? "–" : a == null ? "As saved" : String(a))); }))), rest(list) > 0 && h("button", { type: "button", class: "txt more1", onclick: () => toggle("allset") }, open.has("allset") ? "Only what differs from the usual" : `Show ${plural(rest(list), "more setting")} on automatic`)] : h("p", { class: "note" }, "The settings of this server appear here while it is connected."), act?.notes?.length > 0 && h("div", { class: "note warn", style: { "margin-top": "12px" } }, h("b", {}, "Not everything that was asked for is there:"), act.notes.map(n => h("p", {}, cap1(n)))));
  return [h("div", { class: "toolbar", "data-key": "settop" }, h("p", { class: "t2" }, "Saved is what you asked for; In use is what the engines really run with."), ibtn("edit", "Edit settings", () => editTunnel(t), "", { disabled: t.state === "unknown" })),
    h("div", { class: "grid g2", "data-key": "sets" }, side(t.half_only || t.role === "foreign" ? cap1(t.role) : "Iran", t.settings, t.effective, t.iran, t.mtu, t.active), !t.half_only && side("Foreign", t.far?.settings, t.far?.effective, t.node, t.far?.mtu, t.far?.active)), t.method && t.direct && poolCard(t)];
}
function editTunnel(t) {
  const online = t.node?.online && t.far;
  const one = (side, k, v) => { const name = `${side}.${k}`; return k === "mode" ? choose(name, v, Object.entries(t.direct ? PROFILE : MODE).map(([m, x]) => [m, x[0]])) : k === "engine" ? choose(name, v, Object.entries(ENGINE).map(([m, x]) => [m, x[0]])) : PICK[k] ? choose(name, v, PICK[k]) : k === "role" ? choose(name, v, [["client", "Client, calls"], ["server", "Server, waits"]]) : v === "true" || v === "false" ? choose(name, v, [["true", "On"], ["false", "Off"]]) : input(name, v, { autocapitalize: "none", spellcheck: "false", type: SECRET.includes(k) ? "password" : "text", autocomplete: SECRET.includes(k) ? "new-password" : "off" }); };
  const keep = (side, k) => !HIDDEN.includes(k) && !(side === "node" && (SAME.includes(k) || k === "role"));
  const set = (side, list) => (list || []).filter(([k]) => keep(side, k) && k !== "spoof_method").map(([k, v]) => field(LABEL[k]?.[0] || k, one(side, k, v), LABEL[k]?.[1]));
  const shapeNow = (t.settings || []).find(s => s[0] === "spoof_method")?.[1] || "udp";
  dialog("wide", (d, shut) => {
    d.dataset.stay = 1;
    const go = btn("Save", async () => {
      const diff = (side, list) => (list || []).filter(([k, v]) => d.querySelector(`[name="${side}.${k}"]`) && val(d, `${side}.${k}`) !== v).map(([k]) => [k, val(d, `${side}.${k}`)]);
      const body = { here: diff("here", t.settings), node: online ? diff("node", t.far.settings) : [] };
      if (!body.here.length && !body.node.length) return shut();
      const r = await run(d, go, () => api(at(t, "edit"), body)); if (r) { note(r[0]); finish(d, shut, "Saved"); }
    }, "p");
    d.fill(headOf(`Edit ${t.name}`, "Most changes reconnect the tunnel; MTU and rate limit do not. If a server refuses a value, nothing is changed there."),
      h("div", { class: "d-body" }, (t.settings || []).some(s => s[0] === "spoof_method") && [h("h3", { class: "lab2" }, "Packet shape"),
        input("here.spoof_method", shapeNow, { type: "hidden" }),
        shapeCards(shapeNow, k => { const f = d.querySelector('[name="here.spoof_method"]'); if (f) f.value = k; })],
        h("h3", { class: "lab2" }, t.half_only || t.role === "foreign" ? `${cap1(t.role)}: ${t.iran.name}` : `Iran: ${t.iran.name}`), h("div", { class: "two" }, set("here", t.settings)),
        online ? [h("h3", { class: "lab2" }, `Foreign: ${t.node.name}`), h("div", { class: "two" }, set("node", t.far.settings))] : h("p", { class: "note" }, t.half_only ? "Only this half is known to the panel; the other end keeps its own settings." : "The settings of the foreign server appear here while it is connected.")),
      foot(btn("Cancel", shut), go));
  });
}
/// Own addresses of a server that may be the source of the tunnel.
function poolCard(t) {
  const send = (end, body, b, good) => act(b, () => api(at(t, "pool"), { end, ...body }).then(r => { if (r.choice_removed) toast("The fixed source was removed with its address."); }), good);
  const half = (end, x, list, settings) => { const src = Number((settings || []).find(s => s[0] === "gaming_src_idx")?.[1]) || 0, off = !settings || t.state === "unknown", key = `${t.id}/${end}`;
    const add = b => dialog("sm", (d, shut) => { const go1 = btn("Add", async () => { const r = await run(d, go1, () => api(at(t, "pool"), { end, add: val(d, "ips") })); if (r) finish(d, shut, "Added"); }, "p"); d.fill(headOf(`Source addresses of ${x.name}`, "Addresses this server really has. One per line, or separated by commas."), h("div", { class: "d-body" }, h("textarea", { class: "inp", name: "ips", rows: 5, spellcheck: "false", placeholder: "192.0.2.10\n192.0.2.11" }), h("p", { class: "hint", "data-own": true })), foot(btn("Cancel", shut), go1));
      api(`servers/${x.id}/capabilities`).then(c => { const e = d.querySelector("[data-own]"); if (!e) return; const free = c.addresses.map(a => a[1]).filter(a => !(list || []).includes(a) && !a.includes(":")); e.replaceChildren("On this server: ", ...(free.length ? free.map(a => h("button", { type: "button", class: "btn s", onclick: () => { const f = d.querySelector("textarea"); f.value = [f.value.trim(), a].filter(Boolean).join("\n"); } }, a)) : ["no other address"])); }, () => { }); });
    const change1 = a => dialog("sm", (d, shut) => { const go1 = btn("Save", async () => { const r = await run(d, go1, () => api(at(t, "pool"), { end, replace: [[a, val(d, "ip")]] })); if (r) finish(d, shut, "Changed"); }, "p"); d.fill(headOf(`Change ${a}`), h("div", { class: "d-body" }, field("New address", input("ip", a))), foot(btn("Cancel", shut), go1)); });
    const picked_ = [...selected].filter(k => k.startsWith("ip:" + key + ":")).map(k => k.slice(4 + key.length));
    return h("div", { "data-key": "pool" + end }, h("div", { class: "toolbar" }, h("h3", {}, `${cap1(end)}: ${x?.name || "other server"}`), h("span", { class: "flex" }, picked_.length > 0 && btn(`Delete ${picked_.length}`, e => send(end, { remove: picked_ }, e.currentTarget, "Deleted").then(() => { for (const p of picked_) selected.delete(`ip:${key}:${p}`); draw(); }), "s d"), plus("Add", add, "s", { disabled: off }))),
      list?.length ? h("div", { class: "rows" }, list.map((a, i) => { const k = `ip:${key}:${a}`; return h("div", { class: "iprow", "data-key": k }, h("button", { type: "button", class: "cb", role: "checkbox", "aria-checked": String(selected.has(k)), "aria-label": `Select ${a}`, onclick: () => { selected.has(k) ? selected.delete(k) : selected.add(k); draw(); } }, h("span", { class: "bx" }, icon("check", 13))), mono(a), src === i + 1 && h("span", { class: "bdg ice" }, "Fixed source"), h("span", { class: "grow" }),
        btn(src === i + 1 ? "Release" : "Always use", e => act(e.currentTarget, () => api(at(t, "edit"), { [end === "iran" ? "here" : "node"]: [["gaming_src_idx", src === i + 1 ? "none" : String(i + 1)]] }), "Saved"), "s", { disabled: off }), h("button", { type: "button", class: "ib", "aria-label": `Change ${a}`, disabled: off, onclick: () => change1(a) }, icon("edit", 16))); })) : h("p", { class: "t2 sm" }, "Empty: the route decides which address is used.")); };
  return h("section", { class: "card stack", "data-key": "pool" }, h("div", {}, h("h2", {}, "Source addresses"), h("p", { class: "t2" }, "If a server has several addresses, choose which of them this tunnel may send from. Changes reconnect the tunnel.")), h("div", { class: "grid g2" }, half("iran", t.iran, t.pool, t.settings), half("foreign", t.node, t.far?.pool, t.far?.settings)));
}

// ---------------------------------------------------------------- checks of one tunnel
const CHK = new Map();
const pingFacts = p => p.error && !p.received ? h("p", { class: "note bad" }, `The check could not run: ${p.error}. This says nothing about the path.`) : facts([["Answered", `${p.received} of ${p.sent}`], ["Loss", p.loss_percent == null ? null : `${fix(p.loss_percent, 1)}%`], ["Fastest / average / slowest", p.avg_ms == null ? null : `${fix(p.min_ms, 1)} / ${fix(p.avg_ms, 1)} / ${fix(p.max_ms, 1)} ms`], ["Deviation (mdev)", p.mdev_ms == null ? null : `${fix(p.mdev_ms, 2)} ms`], p.at && ["Checked", ago(p.at)]]);
function checksTab(t) {
  const x = CHK.get(t.id) || {}, on = t.state === "connected", put = o => { CHK.set(t.id, { ...CHK.get(t.id), ...o }); draw(); };
  const go1 = (k, path, body) => async () => { put({ [k + "ing"]: true, [k + "Err"]: null }); try { put({ [k]: await api(at(t, path), body()) }); } catch (e) { put({ [k + "Err"]: e.message }); } put({ [k + "ing"]: false }); };
  const box = (k, ic, name, text, extra, button, out) => h("section", { class: "card", "data-key": "chk" + k }, h("div", { class: "sth" }, icon(ic, 19, "t2"), h("h2", { class: "grow" }, name)), h("p", { class: "t2", style: { margin: "6px 0 14px" } }, text), h("div", { class: "flex" }, extra, button), x[k + "Err"] && h("p", { class: "error", role: "alert" }, x[k + "Err"]), out && h("div", { style: { "margin-top": "16px" } }, out));
  const sel = (name, value, list, f) => choose(name, value, list, { auto: true, "aria-label": name, onchange: e => { put({ [f]: e.target.value }); } });
  return h("div", { class: "grid g2", "data-key": "checks" },
    t.direct && box("ping", "pulse", "Ping through the tunnel", "Echo requests to the inner address of the other end.", sel("Count", x.count || "10", [["4", "4 packets"], ["10", "10 packets"], ["50", "50 packets"], ["100", "100 packets"]], "count"), btn("Ping", go1("ping", "ping", () => ({ count: Number(x.count || 10) })), `p ${x.pinging ? "busy" : ""}`, { disabled: t.state === "stopped" || t.state === "unknown" }), x.ping && pingFacts(x.ping)),
    t.direct && box("iperf", "gauge", "iperf3 between the ends", "Starts an iperf3 server on the foreign end for this one run, inside the tunnel. Both servers need iperf3.", [sel("Direction", x.dir || "down", [["down", "Download"], ["up", "Upload"]], "dir"), sel("Protocol", x.proto || "tcp", [["tcp", "TCP"], ["udp", "UDP"]], "proto"), sel("Streams", x.par || "1", [["1", "1 stream"], ["8", "8 streams"]], "par")], btn("Run", go1("iperf", "iperf", () => ({ seconds: 5, streams: Number(x.par || 1), udp: x.proto === "udp", down: (x.dir || "down") === "down" })), `p ${x.iperfing ? "busy" : ""}`, { disabled: !on || !!S.job }), x.iperf && facts([["Received", Mb(x.iperf.mbps)], ["Direction", cap1(x.iperf.direction)], ["Seconds", fix(x.iperf.seconds, 1)], x.iperf.udp ? ["Lost", `${fix(x.iperf.loss_percent, 2)}%`] : ["Sent again", x.iperf.retransmits]])),
    h("section", { class: "card", "data-key": "chkmtu" }, h("div", { class: "sth" }, icon("tune", 19, "t2"), h("h2", { class: "grow" }, "MTU")), h("p", { class: "t2", style: { margin: "6px 0 14px" } }, "Finds the largest packet that passes, beside the tunnel and through it."), btn("Check MTU", () => mtuCheck(t), "", { disabled: !t.enabled || !t.far })),
    t.direct && h("section", { class: "card", "data-key": "chkmon" }, h("div", { class: "sth" }, icon("more", 19, "t2"), h("h2", { class: "grow" }, "Regular check")), h("p", { class: "t2", style: { margin: "6px 0 14px" } }, "100 echo requests every ten minutes, if it is switched on for the server under Services, System. Lost echoes alone do not mean that the tunnel is down."), t.check ? pingFacts(t.check) : h("p", { class: "note" }, "No result yet. ", btn("System settings", () => go("services", String(t.iran.id)), "s")), t.far?.check && [h("h3", { class: "lab2" }, "Seen from the foreign end"), pingFacts(t.far.check)]));
}
