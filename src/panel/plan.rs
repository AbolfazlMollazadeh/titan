//! Setting a tunnel up between two chosen servers. First everything is checked on both of
//! them, without changing anything; the same checks run again right before the change.
use super::api::{Refusal, check_forward, node_name};
use super::app::{App, End, lock};
use super::db::Result;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::Arc;
use titan_core::catalog::{Method, display};
use titan_core::config::{Cidr, NAME_RULE, Power, Role, Secret, Transport, valid_name};
use titan_core::discover::{allocate, allocate_vip, is_private};
use titan_core::mgmt::{self, Op};
use titan_core::options::{Profile, Side};
use titan_core::{pki, ports};

/// What somebody wants; everything but the servers and the transport can be left open.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Want {
    /// Iran server: 0 = the server of this panel.
    #[serde(default)]
    pub iran: i64,
    /// Foreign server.
    pub node: i64,
    pub transport: String,
    #[serde(default)]
    pub name: String,
    pub port: Option<u16>,
    /// First port rules, one entry of `forward` each.
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub confirm: bool,
    /// Address the public ports listen on.
    pub bind: Option<IpAddr>,
    /// Where the foreign server delivers forwarded traffic.
    pub target_host: Option<IpAddr>,
    // Addresses of the two servers, if they cannot be found out.
    pub local: Option<IpAddr>,
    pub remote: Option<IpAddr>,
    // Inside of a direct tunnel.
    pub address: Option<Cidr>,
    pub peer_address: Option<IpAddr>,
    pub key: Option<u32>,
    pub mtu: Option<u32>,
    /// Reverse tunnels: `normal`, `strong` or `max`. IP tunnels: `throughput`, `gaming` or
    /// `throughput-gaming`. Empty = the usual one.
    #[serde(default)]
    pub mode: String,
    /// IP tunnels: which end waits for the other one, `iran` or `foreign`.
    #[serde(default)]
    pub server: String,
    /// Who forwards the ports: `titan`, `nftables` or `haproxy`.
    #[serde(default)]
    pub engine: String,
    /// More settings of each half, as in `set`.
    #[serde(default)]
    pub iran_settings: Vec<(String, String)>,
    #[serde(default)]
    pub foreign_settings: Vec<(String, String)>,
    #[serde(default = "yes")]
    pub start: bool,
    #[serde(default = "yes")]
    pub boot: bool,
    /// One attempt of the page: sending it twice does not make two tunnels.
    #[serde(default)]
    pub operation: String,
    /// What the administrator has seen last, see `report`. Anything else is shown again first.
    #[serde(default)]
    pub generation: String,
}
fn yes() -> bool {
    true
}

/// Everything decided and checked.
pub struct Plan {
    pub transport: Transport,
    pub iran: End,
    pub foreign: End,
    pub name: String,
    pub port: Option<u16>,
    pub iran_ip: IpAddr,
    pub foreign_ip: IpAddr,
    /// What is sent to the two engines; the foreign half still lacks what Iran makes for it.
    pub halves: (Value, Value),
    pub problems: Vec<Value>,
    pub report: Value,
}

pub fn end_name(app: &App, e: End) -> String {
    match e {
        End::Here => crate::system::hostname(),
        End::Node(id) => node_name(&app.db(), id),
    }
}
/// Address of this panel's server as others reach it.
fn own_address(app: &App) -> Option<IpAddr> {
    let a = app.config().address;
    if let Ok(ip) = a.parse() {
        return Some(ip);
    }
    use std::net::ToSocketAddrs;
    let all: Vec<IpAddr> = (a.as_str(), 0).to_socket_addrs().ok()?.map(|s| s.ip()).collect();
    all.iter().find(|x| x.is_ipv4()).or(all.first()).copied()
}
/// The address of a server in one family: the one it is reached at, else one it has.
fn address(app: &App, e: End, v6: bool, caps: &Value) -> Option<IpAddr> {
    let known = match e {
        End::Here => own_address(app),
        End::Node(id) => app.hub.get(id).map(|o| o.address),
    };
    if let Some(a) = known.filter(|a| a.is_ipv6() == v6) {
        return Some(a);
    }
    let all: Vec<IpAddr> = caps["addresses"].as_array()?.iter().filter_map(|a| a[1].as_str()?.parse().ok()).collect();
    let fit = |private: bool| all.iter().copied().find(|a| a.is_ipv6() == v6 && is_private(*a) == private);
    fit(false).or_else(|| fit(true))
}
pub fn random_u16() -> u16 {
    let mut b = [0u8; 2];
    pki::random(&mut b);
    u16::from_be_bytes(b)
}

/// Both servers, or why they cannot be used for something new.
pub fn ends(app: &App, iran: i64, foreign: i64) -> Result<(End, End)> {
    ends_from(app, iran, foreign, mgmt::API)
}
/// The same for what older nodes can do as well: tunnels that exist.
pub fn ends_from(app: &App, iran: i64, foreign: i64, api: u32) -> Result<(End, End)> {
    let (i, f) = (End::of(iran), End::of(foreign));
    for (e, role, what) in [(i, Role::Iran, "an Iran"), (f, Role::Foreign, "a foreign")] {
        let End::Node(id) = e else {
            if role == Role::Foreign {
                return Err("choose a foreign server".into());
            }
            continue;
        };
        let Some(o) = app.hub.get(id) else {
            return Err(format!("{} is offline, so nothing about it can be checked", end_name(app, e)));
        };
        if o.role != role {
            return Err(format!("{} is not {what} server", end_name(app, e)));
        }
        if o.api < api {
            return Err(format!(
                "Upgrade required: {} runs an older version of TITAN. Its tunnels keep working; for new ones and for \
                 tests update it first (Nodes, Update)",
                end_name(app, e)
            ));
        }
    }
    Ok((i, f))
}

/// Tunnels a server has, as its engine reported them last.
fn existing(app: &App, e: End) -> Vec<Value> {
    match e {
        End::Here => lock(&app.local).as_array().cloned().unwrap_or_default(),
        End::Node(id) => {
            app.hub.get(id).and_then(|o| lock(&o.engine)["tunnels"].as_array().cloned()).unwrap_or_default()
        }
    }
}

/// An existing direct tunnel of this kind between the same two addresses.
pub fn twin(app: &App, iran: End, t: Transport, foreign_ip: IpAddr) -> Option<Value> {
    existing(app, iran)
        .into_iter()
        .find(|x| x["transport"] == t.name() && x["remote"] == json!(foreign_ip) && x["temporary"] != true)
}

pub async fn plan(app: &Arc<App>, w: &Want) -> std::result::Result<Plan, Refusal> {
    let method = Method::find(&w.transport)?;
    let t = method.transport.ok_or_else(|| method.blocked.unwrap_or("not available").to_string())?;
    let (iran, foreign) = ends(app, w.iran, w.node)?;
    let waits = side(w, t)?;
    let mut problems: Vec<Value> = Vec::new();
    let mut problem = |field: &str, end: End, text: String, alternatives: Value| {
        problems.push(
            json!({ "field": field, "node": end.id(), "server": end_name(app, end), "text": text, "alternatives": alternatives }),
        );
    };
    let (ci, cf) = tokio::join!(app.at(iran, Op::Capabilities), app.at(foreign, Op::Capabilities));
    let (ci, cf) = (ci?, cf?);
    let mut able = json!({});
    for (e, c, k) in [(iran, &ci, "iran"), (foreign, &cf, "foreign")] {
        let x = c["transports"].as_array().and_then(|l| l.iter().find(|x| x["transport"] == t.name()));
        able[k] =
            x.cloned().unwrap_or_else(|| json!({ "ok": false, "reason": "this version does not know the protocol" }));
        if able[k]["ok"] != true {
            problem("transport", e, able[k]["reason"].as_str().unwrap_or("not available").into(), Value::Null);
        }
    }
    let known = match w.mode.as_str() {
        "" => Ok(()),
        _ if t.is_vip() => Err("a VIP tunnel is tuned with tuning_profile".into()),
        m if t.is_direct() => m.parse::<Profile>().map(drop),
        m => m.parse::<Power>().map(drop),
    };
    if let Err(e) = known {
        problem("mode", iran, e, Value::Null);
    }
    let v6 = t.outer_v6();
    // Reverse tunnels run over either family: the one the panel knows the servers by.
    let family = |given: Option<IpAddr>, e: End, c: &Value| {
        given.or_else(|| address(app, e, v6, c)).or_else(|| if t.is_direct() { None } else { address(app, e, !v6, c) })
    };
    let (a, b) = (family(w.local, iran, &ci), family(w.remote, foreign, &cf));
    let fam = if v6 { "IPv6" } else { "IPv4" };
    let (Some(a), Some(b)) = (a, b) else {
        let e = if a.is_none() { iran } else { foreign };
        return Err(format!("{} has no {fam} address for {}", end_name(app, e), t.name()).into());
    };
    if t.is_direct() && (a.is_ipv6() != v6 || b.is_ipv6() != v6) {
        problem("address", iran, format!("{} needs {fam} addresses on both servers", t.name()), Value::Null);
    }
    if a == b {
        problem("address", foreign, "both ends have the same address".into(), Value::Null);
    }

    // Ports. The tunnel's own port and the public ones are bound on Iran; services on the
    // foreign server are expected to listen.
    let forward = w.ports.iter().map(|p| p.trim()).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(",");
    let maps = if forward.is_empty() { vec![] } else { ports::parse(&forward, t.both())? };
    let keys = t.paired();
    let (has_port, usual) = (t.has_port(), if keys { 51820 } else { 7000 });
    let uses = move |udp: bool| if t.is_direct() { t.holds(udp) } else { t.occupies(udp) };
    // The end that waits needs the port; the other one takes any.
    let binds = if t.is_direct() && waits == End::Node(0) { foreign } else { iran };
    let occupied = |p: u16| [false, true].into_iter().filter(move |u| uses(*u)).map(move |u| (u, p));
    let mut port = w.port.filter(|_| has_port);
    if has_port && port.is_none() {
        let ask = json!({ "ports": occupied(usual).collect::<Vec<_>>(), "alternatives": 5 });
        let v = app.at(binds, Op::Probe { ask }).await?;
        let free = v["ports"].as_array().is_some_and(|p| p.iter().all(|p| p["free"] == true));
        let taken = |p: u64| binds == iran && maps.iter().any(|m| u64::from(m.listen) == p);
        // Profiles without ports tell tunnels apart by this number.
        let number = |p: u64| {
            let p = p.to_string();
            let has = |x: &Value| {
                let l = x["settings"].as_array().into_iter().flatten().any(|s| s[0] == "port" && s[1] == p.as_str());
                x["transport"] == t.name() && l
            };
            t.numbered() && [iran, foreign].iter().any(|e| existing(app, *e).iter().any(has))
        };
        let taken = |p: u64| taken(p) || number(p);
        port = std::iter::once(u64::from(usual))
            .filter(|p| free && !taken(*p))
            .chain(v["alternatives"].as_array().into_iter().flatten().filter_map(Value::as_u64).filter(|p| !taken(*p)))
            .chain((usual + 1..=u16::MAX).map(u64::from).filter(|p| t.numbered() && !taken(*p)))
            .next()
            .map(|p| p as u16);
    }
    let services: Vec<(bool, u16)> = maps.iter().map(|m| (m.udp, m.target)).take(64).collect();
    let own: Vec<(bool, u16)> = port.into_iter().flat_map(occupied).collect();
    let public: Vec<(bool, u16)> = maps.iter().map(|m| (m.udp, m.listen)).take(60).collect();
    if binds == iran && own.iter().any(|p| public.contains(p)) {
        problem("ports", iran, format!("port {} is the tunnel's own port", port.unwrap_or(0)), Value::Null);
    }

    // The inside: a small network that neither server uses.
    let given = match (w.address, w.peer_address) {
        (Some(a), Some(p)) => Some((a, p)),
        (None, None) => None,
        _ => return Err("address and peer address must be given together".into()),
    };
    let mut same = existing(app, iran);
    same.extend(existing(app, foreign));
    let keyed = t.keyed();
    let again = same.iter().any(|x| x["transport"] == t.name() && x["temporary"] != true);
    let key = match (w.key, t) {
        (Some(k), _) => Some(k),
        // Tunnels of one kind between the same servers are told apart by their key.
        _ if keyed && again => {
            let used = |k: u32| {
                let k = k.to_string();
                let set = |x: &&Value| {
                    x["settings"].as_array().is_some_and(|s| s.iter().any(|s| s[0] == "key" && s[1] == k.as_str()))
                };
                same.iter().any(|x| set(&x))
            };
            (2..60_000).find(|k| !used(*k))
        }
        (None, Transport::Icmp | Transport::Eoip | Transport::Vxlan | Transport::Geneve) => Some(1),
        _ => None,
    };
    let nets: Vec<(Cidr, IpAddr)> = match given {
        Some(g) => vec![g],
        None if t.is_vip() => (0..12).map(|i| allocate_vip(Role::Iran, i)).collect(),
        None if t.is_direct() => (0..8)
            .map(|i| allocate(t, Role::Iran, a, b, if i == 0 { key } else { Some(1000 + i * 7919 + key.unwrap_or(0)) }))
            .collect(),
        None => vec![],
    };
    let plain: Vec<&Cidr> = nets.iter().map(|n| &n.0).collect();
    let bound: Vec<(bool, u16)> = public.to_vec();
    let on_iran = Op::Probe { ask: json!({ "ports": bound, "bind": w.bind, "nets": plain, "toward": b }) };
    let on_foreign = Op::Probe { ask: json!({ "services": services, "nets": plain, "toward": a }) };
    let tunnel_port = Op::Probe { ask: json!({ "ports": own, "alternatives": 5 }) };
    let (pi, pf, pt) = tokio::join!(app.at(iran, on_iran), app.at(foreign, on_foreign), app.at(binds, tunnel_port));
    let (pi, pf, pt) = (pi?, pf?, pt?);
    for (e, p) in [(iran, &pi), (foreign, &pf)] {
        if let Some(why) = p["route"]["error"].as_str() {
            problem("address", e, format!("cannot reach the other server: {why}"), Value::Null);
        }
    }
    let taken = |p: &Value| p["free"] != true;
    if let Some(p) = pt["ports"].as_array().into_iter().flatten().find(|p| taken(p)) {
        let proto = p["protocol"].as_str().unwrap_or("").to_uppercase();
        let text = format!("{proto} port {} is {}", p["port"], p["reason"].as_str().unwrap_or("in use"));
        let free: Vec<&Value> = pt["alternatives"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| !maps.iter().any(|m| a.as_u64() == Some(m.listen.into())))
            .collect();
        problem("port", binds, text, json!(free));
    }
    for p in pi["ports"].as_array().into_iter().flatten().filter(|p| taken(p)).take(4) {
        let udp = p["protocol"] == "udp";
        let number = p["port"].as_u64().unwrap_or(0) as u16;
        // Free for all protocols of this entry.
        let kinds: Vec<(bool, u16)> = bound.iter().filter(|x| x.1 == number).copied().collect();
        let ask = json!({ "ports": kinds, "bind": w.bind, "alternatives": 5 });
        let free = app.at(iran, Op::Probe { ask }).await.map(|v| v["alternatives"].clone()).unwrap_or_default();
        let proto = if udp { "UDP" } else { "TCP" };
        problem("ports", iran, format!("{proto} port {number} is {}", p["reason"].as_str().unwrap_or("in use")), free);
    }
    let clash = |i: usize| {
        [(iran, &pi), (foreign, &pf)]
            .into_iter()
            .find_map(|(e, p)| Some((e, p["nets"][i]["reason"].as_str()?.to_string())))
    };
    let mut inner = (0..nets.len()).find(|i| clash(*i).is_none()).map(|i| nets[i]);
    if let (None, Some(first)) = (inner, nets.first()) {
        if let Some((e, why)) = clash(0) {
            problem("address", e, why, Value::Null);
        }
        inner = Some(*first);
    }

    let wanted = w.name.trim().to_string();
    let used = |n: &str| [&pi, &pf].iter().any(|p| p["names"].as_array().is_some_and(|l| l.iter().any(|x| x == n)));
    let mut name = wanted.clone();
    if name.is_empty() {
        name = (1..1000)
            .map(|i| format!("{}-{i}", display(t).to_lowercase().replace(' ', "-")))
            .find(|n| !used(n))
            .ok_or("too many tunnels")?;
    } else if !valid_name(&name) {
        problem("name", iran, NAME_RULE.into(), Value::Null);
    } else if used(&name) {
        let base: String = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-').chars().take(28).collect();
        let free: Vec<String> = (2..100).map(|i| format!("{base}-{i}")).filter(|n| !used(n)).take(3).collect();
        let e =
            if pi["names"].as_array().is_some_and(|l| l.iter().any(|x| x == name.as_str())) { iran } else { foreign };
        problem("name", e, format!("a tunnel named {name} exists there already"), json!(free));
    }
    if t.single()
        && let Some(x) = twin(app, iran, t, b)
    {
        let n = x["name"].as_str().unwrap_or("?");
        let text = format!(
            "tunnel {n} of this kind connects the same two addresses already, and {} allows only one",
            t.name()
        );
        problem("transport", iran, text, Value::Null);
    }
    if t == Transport::Spoof {
        // What one end claims, the other must expect, or no packet is ever taken.
        let list = |settings: &[(String, String)], key: &str| {
            settings.iter().find(|(k, _)| k == key).and_then(|(_, v)| titan_core::options::parse_spoof_ips(v).ok()).map(
                |mut v| {
                    v.sort();
                    v
                },
            )
        };
        let (is, ip) = (list(&w.iran_settings, "spoof_ips"), list(&w.iran_settings, "peer_spoof_ips"));
        let (fs, fp) = (list(&w.foreign_settings, "spoof_ips"), list(&w.foreign_settings, "peer_spoof_ips"));
        if is.is_some() && fp.is_some() && is != fp {
            problem(
                "settings",
                iran,
                "the forged addresses of the Iran server are not the peer addresses of the foreign server".into(),
                Value::Null,
            );
        }
        if fs.is_some() && ip.is_some() && fs != ip {
            problem(
                "settings",
                foreign,
                "the forged addresses of the foreign server are not the peer addresses of the Iran server".into(),
                Value::Null,
            );
        }
        // The shape and its number must be the same at both ends, or no packet is taken.
        let word = |settings: &[(String, String)], key: &str, usual: &str| {
            settings.iter().find(|(k, _)| k == key).map_or(usual.to_string(), |(_, v)| v.clone())
        };
        if word(&w.iran_settings, "spoof_method", "udp") != word(&w.foreign_settings, "spoof_method", "udp") {
            problem("settings", iran, "both servers must use the same packet shape".into(), Value::Null);
        }
        if word(&w.iran_settings, "spoof_port", "auto") != word(&w.foreign_settings, "spoof_port", "auto") {
            problem("settings", iran, "both servers must use the same forged source port".into(), Value::Null);
        }
        if word(&w.iran_settings, "proto_override", "auto") != word(&w.foreign_settings, "proto_override", "auto") {
            problem("settings", iran, "both servers must use the same IP protocol number".into(), Value::Null);
        }
    }
    let halves = halves(w, t, &name, port, (a, b), key, inner, waits, [&pi["route"]["local"], &pf["route"]["local"]])?;
    // The engines have the last word: they say what each half would really use.
    let mut effective = json!({});
    if problems.is_empty() {
        let (one, two) = dry(app, (iran, foreign), t, &halves, "").await;
        for (e, k, r) in [(iran, "iran", one), (foreign, "foreign", two)] {
            match r {
                Ok(v) => effective[k] = v,
                Err(x) => problems.push(
                    json!({ "field": "settings", "node": e.id(), "server": end_name(app, e), "text": x, "alternatives": null }),
                ),
            }
        }
    }
    let missing: Vec<&Value> =
        pf["services"].as_array().into_iter().flatten().filter(|s| s["listening"] != true).collect();
    let protocols: Vec<&str> = [(false, "tcp"), (true, "udp")].into_iter().filter(|x| uses(x.0)).map(|x| x.1).collect();
    let mut report = json!({
        "ok": problems.is_empty(), "problems": problems, "name": name, "port": port, "transport": t.name(), "direct": t.is_direct(),
        "iran": { "id": iran.id(), "name": end_name(app, iran), "address": a, "private": is_private(a), "interface": pi["route"]["interface"], "source": pi["route"]["local"] },
        "foreign": { "id": foreign.id(), "name": end_name(app, foreign), "address": b, "private": is_private(b), "interface": pf["route"]["interface"], "source": pf["route"]["local"] },
        "protocols": protocols,
        "capability": able, "key": key, "address": inner.map(|i| i.0), "peer_address": inner.map(|i| i.1),
        "services": pf["services"], "silent_services": missing.len(), "checked_ports": public.len(), "public_ports": maps.len(),
        "bind": w.bind, "mode": w.mode, "method": method.describe(), "effective": effective,
        "server": if t.is_direct() { json!(if binds == iran { "iran" } else { "foreign" }) } else { Value::Null },
        "start": w.start, "boot": w.boot,
    });
    // The time a token would expire at is another one in every second.
    let mut lasting = effective.clone();
    for k in ["iran", "foreign"] {
        lasting[k].as_object_mut().map(|o| o.remove("expires"));
    }
    let seen = json!([
        t.name(),
        iran.id(),
        foreign.id(),
        name,
        port,
        a,
        b,
        key,
        report["address"],
        report["peer_address"],
        lasting,
        maps.len()
    ]);
    report["generation"] = pki::encode(&pki::fingerprint(seen.to_string().as_bytes())[..12]).into();
    Ok(Plan {
        transport: t,
        iran,
        foreign,
        name,
        port,
        iran_ip: a,
        foreign_ip: b,
        halves,
        problems: report["problems"].as_array().cloned().unwrap_or_default(),
        report,
    })
}

/// The end that waits, as `End::Here` for Iran and `End::Node(0)` for the foreign one.
fn side(w: &Want, t: Transport) -> Result<End> {
    match w.server.as_str() {
        "iran" => Ok(End::Here),
        "" if t.is_vip() => Ok(End::Here),
        "" | "foreign" => Ok(End::Node(0)),
        _ => Err("the server end is iran or foreign".into()),
    }
}

/// The requests for the two engines.
#[allow(clippy::too_many_arguments, reason = "everything a plan has decided")]
fn halves(
    w: &Want,
    t: Transport,
    name: &str,
    port: Option<u16>,
    (a, b): (IpAddr, IpAddr),
    key: Option<u32>,
    inner: Option<(Cidr, IpAddr)>,
    waits: End,
    sources: [&Value; 2],
) -> Result<(Value, Value)> {
    let forward = w.ports.iter().map(|p| p.trim()).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(",");
    let mut here = json!({ "role": "iran", "transport": t.name(), "name": name });
    let mut far = json!({ "role": "foreign", "transport": t.name(), "name": name });
    let targets = if forward.is_empty() { String::new() } else { ports::targets(&ports::parse(&forward, t.both())?) };
    let mut si: Vec<(String, String)> = vec![];
    let mut sf = si.clone();
    if t.is_direct() {
        let (cidr, peer) = inner.ok_or("no free address range for the inside of the tunnel")?;
        (here["remote"], far["remote"]) = (json!(b), json!(a));
        (here["address"], here["peer_address"]) = (json!(cidr), json!(peer));
        (far["address"], far["peer_address"]) = (json!(Cidr { ip: peer, prefix: cidr.prefix }), json!(cidr.ip));
        if t.paired() {
            here["port"] = json!(port.ok_or("no free tunnel port was found")?);
        }
        if let Some(k) = key {
            (here["key"], far["key"]) = (k.into(), k.into());
        }
        if let Some(m) = w.mtu {
            (here["mtu"], far["mtu"]) = (m.into(), m.into());
        }
        if !w.mode.is_empty() {
            (here["mode"], far["mode"]) = (json!(w.mode), json!(w.mode));
        }
        if !forward.is_empty() {
            here["forward"] = forward.into();
            far["allow_ports"] = targets.into();
        }
        // An address that was chosen is used, if the server really has it: behind NAT the
        // one others see is not one of its own.
        for (s, chosen, source) in [(&mut here, w.local, sources[0]), (&mut far, w.remote, sources[1])] {
            if let Some(a) = chosen.filter(|a| *source == json!(a)) {
                s["local"] = json!(a);
            }
        }
        let name = |s: Side| s.name().to_string();
        let (i, f) = if waits == End::Here { (Side::Server, Side::Client) } else { (Side::Client, Side::Server) };
        // GRE and IPIP have two equal ends.
        if t.paired() || t == Transport::Icmp {
            si.push(("role".into(), name(i)));
            sf.push(("role".into(), name(f)));
        }
        if !w.engine.is_empty() {
            // The foreign end needs to know: who guards its ports depends on it.
            si.push(("engine".into(), w.engine.clone()));
            sf.push(("engine".into(), w.engine.clone()));
        }
    } else {
        if !matches!(w.engine.as_str(), "" | "titan") {
            return Err("reverse tunnels forward their ports themselves; other engines belong to IP tunnels".into());
        }
        here["port"] = json!(port.ok_or("no free tunnel port was found")?);
        if !w.mode.is_empty() {
            here["mode"] = json!(w.mode);
        }
        here["forward"] = if forward.is_empty() { "none".into() } else { forward.into() };
        (far["server"], far["port"]) = (json!(a), json!(port));
    }
    if let Some(b) = w.bind {
        si.push(("bind".into(), b.to_string()));
    }
    if let Some(h) = w.target_host {
        sf.push(("target_host".into(), h.to_string()));
    }
    si.extend(w.iran_settings.iter().cloned());
    sf.extend(w.foreign_settings.iter().cloned());
    (here["settings"], far["settings"]) = (json!(si), json!(sf));
    for s in [&mut here, &mut far] {
        s["no_boot"] = (!w.boot).into();
    }
    Ok((here, far))
}

/// Ask both engines what they would make of it. With an `operation`, name, ports and
/// interface stay reserved there.
async fn dry(
    app: &App,
    (iran, foreign): (End, End),
    t: Transport,
    (here, far): &(Value, Value),
    operation: &str,
) -> (Result<Value>, Result<Value>) {
    let (mut here, mut far) = (here.clone(), far.clone());
    // What Iran will make for the other end does not exist yet; anything of that form does
    // for a check.
    if t.paired() {
        let k = [7; 32];
        let port = here["port"].as_u64().unwrap_or(1) as u16;
        let token = pki::WgToken { private: k, peer: k, psk: k, port, inner: None };
        far["token"] = token.encode(t == Transport::Wireguard).into();
    } else if !t.is_direct() {
        far["token"] = pki::Token { fingerprint: [7; 32], secret: [7; 32], ports: String::new() }.encode().into();
    }
    for s in [&mut here, &mut far] {
        s["dry"] = true.into();
        if !operation.is_empty() {
            s["operation"] = operation.into();
        }
    }
    tokio::join!(app.at(iran, Op::Create { spec: here }), app.at(foreign, Op::Create { spec: far }))
}

/// Create both halves, or neither.
///
/// Both engines reserve what they need first. Then the end that waits is started, and only
/// when its sockets and interface are there the one that calls. Users get in later still:
/// an engine opens the way for them once data has passed in both directions.
pub async fn build(app: &App, p: &Plan, temporary: Option<u64>, start: bool, operation: &str) -> Result<()> {
    let (t, name) = (p.transport, &p.name);
    let op = if operation.is_empty() { pki::encode(&lab_key().0.as_bytes()[..12]) } else { operation.to_string() };
    let both = (p.iran, p.foreign);
    let release = || async {
        let r = |e| app.at(e, Op::Release { operation: op.clone() });
        let _ = tokio::join!(r(p.iran), r(p.foreign));
    };
    if temporary.is_none() {
        let (a, b) = dry(app, both, t, &p.halves, &op).await;
        for (e, r) in [(p.iran, a), (p.foreign, b)] {
            if let Err(x) = r {
                release().await;
                return Err(format!("{}: {x}; nothing was changed", end_name(app, e)));
            }
        }
    }
    let (mut here, mut far) = p.halves.clone();
    for s in [&mut here, &mut far] {
        s["operation"] = op.clone().into();
        if let Some(ttl) = temporary {
            s["temporary"] = ttl.into();
        }
    }
    // Iran makes the keys for both, so its half is made first; as a client it begins later.
    let iran_waits = !t.is_direct() || p.report["server"] == "iran";
    here["stopped"] = (!start || !iran_waits).into();
    far["stopped"] = (!start).into();
    let undo = |e: String, there: bool| async move {
        // Half a tunnel helps nobody.
        if there {
            let _ = app.at(p.foreign, Op::Delete { name: name.clone() }).await;
        }
        let back = app.at(p.iran, Op::Delete { name: name.clone() }).await;
        let clean = back.is_ok() || back.is_err_and(|e| e.starts_with("no tunnel named"));
        let note = if clean { "nothing was left behind" } else { "the Iran half could not be removed" };
        Err(format!("{e}; {note}"))
    };
    let created = match app.at(p.iran, Op::Create { spec: here }).await {
        Ok(v) => v,
        Err(e) => {
            release().await;
            return Err(format!("{}: {e}", end_name(app, p.iran)));
        }
    };
    if !created["token"].is_null() {
        far["token"] = created["token"].clone();
    }
    if !t.is_direct() {
        far["allow_ports"] = created["allow_ports"].clone();
    }
    if let Err(e) = app.at(p.foreign, Op::Create { spec: far }).await {
        release().await;
        return undo(format!("the foreign server could not create its half: {e}"), false).await;
    }
    if start
        && !iran_waits
        && let Err(e) = app.at(p.iran, Op::Start { name: name.clone(), once: true }).await
    {
        return undo(format!("the Iran half did not start: {e}"), true).await;
    }
    Ok(())
}

/// The confirmed creation. Everything is checked again: minutes may have passed.
pub async fn create(app: &Arc<App>, w: Want) -> std::result::Result<Value, Refusal> {
    let _one = app.change.lock().await;
    if w.operation.len() > 60 || !w.operation.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("invalid operation number".into());
    }
    if !w.operation.is_empty()
        && let Some(v) = lock(&app.made).iter().find(|m| m.0 == w.operation).map(|m| m.1.clone())
    {
        return Ok(v);
    }
    let forward = w.ports.join(",");
    let p = plan(app, &w).await?;
    if let Some(x) = p.problems.first() {
        let text = format!("{}: {}", x["server"].as_str().unwrap_or(""), x["text"].as_str().unwrap_or(""));
        return Err(Refusal { code: 400, text, confirm: None, plan: Some(p.report) });
    }
    if !w.generation.is_empty() && p.report["generation"] != w.generation.as_str() {
        let text = "Something has changed on the servers since you looked. Check the plan again".to_string();
        return Err(Refusal { code: 400, text, confirm: None, plan: Some(p.report) });
    }
    check_forward(app, p.iran, forward.trim_matches(','), p.transport, w.confirm)?;
    build(app, &p, None, w.start, &w.operation).await?;
    let key = p.iran.key(&p.name);
    remember(app, &key, w.node)?;
    let v = json!({ "id": key, "name": p.name });
    if !w.operation.is_empty() {
        let mut m = lock(&app.made);
        m.push_back((w.operation, v.clone()));
        while m.len() > 50 {
            m.pop_front();
        }
    }
    Ok(v)
}
/// Where the other half of a new tunnel is.
pub fn remember(app: &App, key: &str, node: i64) -> Result<()> {
    app.db().run(
        "INSERT INTO links(tunnel, node) VALUES(?1, ?2) ON CONFLICT(tunnel) DO UPDATE SET node = ?2, sync = 0",
        params![key, node],
    )?;
    // A tunnel of this name that is gone may have had a half of another name.
    app.db().run("DELETE FROM settings WHERE key = ?1", [super::relink::far_key(key)])?;
    // Made here: the list tells panel tunnels from CLI/menu ones by this.
    app.db().set_setting(&format!("origin:{key}"), "panel")?;
    Ok(())
}

/// A key for one measurement.
pub fn lab_key() -> Secret {
    let mut b = [0u8; 32];
    pki::random(&mut b);
    Secret(pki::encode(&b))
}
impl Want {
    /// Only the servers and the protocol; everything else is decided by `plan`.
    pub fn between(iran: i64, node: i64, transport: &str) -> Self {
        Self {
            iran,
            node,
            transport: transport.into(),
            name: String::new(),
            port: None,
            ports: vec![],
            confirm: false,
            bind: None,
            target_host: None,
            local: None,
            remote: None,
            address: None,
            peer_address: None,
            key: None,
            mtu: None,
            mode: String::new(),
            server: String::new(),
            engine: String::new(),
            iran_settings: vec![],
            foreign_settings: vec![],
            start: true,
            boot: true,
            operation: String::new(),
            generation: String::new(),
        }
    }
}
