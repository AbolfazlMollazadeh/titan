//! Looks at the engine and the nodes, keeps the present state for the pages, and writes
//! a bounded history. It only observes: no traffic is generated here.
use super::app::{App, End, lock};
use super::db::{Db, Result};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use titan_core::{ports, status::now, system};

/// Seconds between two looks without and with somebody watching.
const SLOW: u64 = 10;
const FAST: u64 = 2;
/// Tunnels and nodes with a history of their own.
const SCOPES: usize = 64;

pub fn pace(app: &App) -> u32 {
    if app.viewers.load(Relaxed) > 0 { FAST as u32 } else { SLOW as u32 }
}

#[derive(Default, Clone)]
struct Mean(f64, u32);
impl Mean {
    fn add(&mut self, v: Option<f64>) {
        if let Some(v) = v.filter(|v| v.is_finite()) {
            (self.0, self.1) = (self.0 + v, self.1 + 1);
        }
    }
    fn get(&self) -> Option<f64> {
        (self.1 > 0).then(|| self.0 / f64::from(self.1))
    }
}
/// One scope since the last row was written.
#[derive(Default, Clone)]
struct Bucket {
    rx: u64,
    tx: u64,
    peak: (f64, f64),
    /// up, rtt, jitter, loss, retransmitted, cpu, memory, engine cpu, engine memory, connections, accelerated
    means: [Mean; 11],
}
impl Bucket {
    fn traffic(&mut self, rx: u64, tx: u64, secs: f64) {
        self.rx += rx;
        self.tx += tx;
        self.peak = (self.peak.0.max(rx as f64 / secs), self.peak.1.max(tx as f64 / secs));
    }
    fn write(&self, db: &Db, scope: &str, at: u64) -> Result<()> {
        let m = |i: usize| self.means[i].get();
        db.run(
            "INSERT OR REPLACE INTO samples VALUES(?1, 10, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![scope, at, m(0), self.rx, self.tx, self.peak.0, self.peak.1, m(1), m(2), m(3), m(4), m(5), m(6), m(7), m(8), m(9), m(10)],
        )
        .map(drop)
    }
}

/// Counters seen last, to turn them into differences.
#[derive(Default, Serialize, Deserialize)]
struct Before {
    /// Start time of the engine: its counters begin at zero with it.
    epoch: u64,
    values: HashMap<String, u64>,
}
impl Before {
    fn delta(&mut self, key: String, value: u64) -> u64 {
        match self.values.insert(key, value) {
            Some(old) if value >= old => value - old,
            // Smaller than before: the counter was started anew.
            Some(_) => value,
            None => 0,
        }
    }
}

#[derive(Default)]
pub struct Watcher {
    engine: Before,
    nodes: HashMap<i64, Before>,
    load: system::Load,
    ticks: (u64, u64),
    buckets: BTreeMap<String, Bucket>,
    states: HashMap<String, String>,
    /// Totals that survive restarts of the engine: received, sent.
    totals: HashMap<String, (u64, u64)>,
    dirty: HashMap<String, (u64, u64)>,
    last: Option<Instant>,
    wrote: u64,
    pruned: u64,
    /// Tunnels whose Iran end is a node, as they were seen last.
    /// Balancers of Iran nodes, as they were seen last.
    balancers: std::collections::BTreeMap<String, Value>,
    remote: HashMap<String, Value>,
}

fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}
/// Nothing is known about a balancer while its server cannot be reached.
fn unknown(g: &mut Value) {
    (g["state"], g["iran"]["online"]) = ("unknown".into(), false.into());
    (g["rx_rate"], g["tx_rate"]) = (Value::Null, Value::Null);
    for m in g["members"].as_array_mut().into_iter().flatten() {
        (m["state"], m["users"], m["rx_rate"], m["tx_rate"]) =
            ("unknown".into(), Value::Null, Value::Null, Value::Null);
    }
}
fn covered(allow: &str, targets: &str) -> bool {
    if allow == "any" {
        return true;
    }
    let (a, t) = (ports::parse_allow(allow).unwrap_or_default(), ports::parse_allow(targets).unwrap_or_default());
    t.iter().all(|(lo, hi)| (*lo..=*hi).all(|p| a.iter().any(|(x, y)| (*x..=*y).contains(&p))))
}

impl Watcher {
    fn new(app: &App) -> Self {
        let mut w = Self::default();
        w.load.read();
        let rows = app.db().all("SELECT scope, rx, tx FROM totals", [], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))));
        w.totals = rows.unwrap_or_default().into_iter().collect();
        // Traffic carried while the panel was down is counted as well.
        let seen = app.db().setting("counters").and_then(|s| serde_json::from_str(&s).ok());
        (w.engine, w.nodes) = seen.unwrap_or_default();
        w
    }
    fn total(&mut self, scope: &str, rx: u64, tx: u64) -> (u64, u64) {
        let t = self.totals.entry(scope.into()).or_default();
        *t = (t.0 + rx, t.1 + tx);
        if rx + tx > 0 {
            self.dirty.insert(scope.into(), *t);
        }
        *t
    }
    fn changed(&mut self, db: &Db, name: &str, state: &str, detail: &str) {
        let old = self.states.insert(name.into(), state.into());
        if old.as_deref() != Some(state)
            && let Some(old) = old
        {
            // Passing through "starting" is not worth a line.
            let kind = match state {
                "connected" => "tunnel connected",
                "disconnected" => "tunnel disconnected",
                "error" => "tunnel error",
                "stopped" => "tunnel stopped",
                _ if old == "connected" => "tunnel disconnected",
                _ => return,
            };
            db.event(kind, name, detail);
        }
    }

    #[allow(clippy::too_many_lines, reason = "one pass over everything that is shown")]
    fn look(&mut self, app: &App, engine: std::result::Result<Value, String>, compat: &Value) -> Result<Value> {
        let secs = self.last.replace(Instant::now()).map_or(1.0, |t| t.elapsed().as_secs_f64().max(0.2));
        let mut nodes = super::hub::list(app)?;
        let load = self.load.read();
        let (engine, error) = match engine {
            Ok(v) => (v, Value::Null),
            Err(e) => (Value::Null, e.into()),
        };
        // Counters of another run of the engine start at zero.
        let started = num(&engine["started"]);
        if self.engine.epoch != started {
            if self.engine.epoch != 0 {
                self.engine.values.values_mut().for_each(|v| *v = 0);
            }
            self.engine.epoch = started;
        }
        for n in &nodes {
            let before = self.nodes.entry(n["id"].as_i64().unwrap_or(0)).or_default();
            let started = num(&n["engine"]["started"]);
            if before.epoch != started && started != 0 {
                if before.epoch != 0 {
                    before.values.values_mut().for_each(|v| *v = 0);
                }
                before.epoch = started;
            }
        }
        // Every tunnel once: as its Iran end sees it, wherever that is. The other half
        // counts the same bytes again and only adds what it knows about itself.
        let mut list: Vec<(End, Value)> = Vec::new();
        for t in engine["tunnels"].as_array().into_iter().flatten() {
            list.push((End::Here, t.clone()));
        }
        for n in nodes.iter().filter(|n| n["role"] == "iran") {
            for t in n["tunnels"].as_array().into_iter().flatten().filter(|t| t["role"] == "iran") {
                list.push((End::Node(n["id"].as_i64().unwrap_or(0)), t.clone()));
            }
        }
        // Those of a comparison come and go; they are no tunnels of the operator.
        list.retain(|(_, t)| t["temporary"] != true);
        let db = app.db();
        let links: HashMap<String, (i64, bool)> = db
            .all("SELECT tunnel, node, sync FROM links", [], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
            .into_iter()
            .collect();
        let fars: HashMap<String, String> = db
            .all("SELECT substr(key, 5), value FROM settings WHERE key LIKE 'far:%'", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .into_iter()
            .collect();
        let origins: HashMap<String, String> = db
            .all("SELECT substr(key, 8), value FROM settings WHERE key LIKE 'origin:%'", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .into_iter()
            .collect();
        let replaced: HashMap<String, String> = db
            .all("SELECT substr(key, 10), value FROM settings WHERE key LIKE 'migrated:%'", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .into_iter()
            .collect();
        let (mut out, mut attention) = (Vec::new(), Vec::new());
        let (mut all, mut local, mut conns, mut own_conns) = ((0, 0), (0, 0), 0, 0);
        let (mut up, mut rules_on, mut rules_n) = (0, 0, 0);
        let mut seen: Vec<String> = Vec::new();
        let mut far_known: Vec<(i64, String)> = Vec::new();
        for (end, t) in &list {
            let short = t["name"].as_str().unwrap_or_default().to_string();
            // Names are unique on one server only.
            let name = end.key(&short);
            seen.push(name.clone());
            let mut counters = match end {
                End::Here => std::mem::take(&mut self.engine),
                End::Node(id) => std::mem::take(self.nodes.entry(*id).or_default()),
            };
            let (st, c) = (&t["status"], &t["counters"]);
            let state = st["state"].as_str().unwrap_or("error").to_string();
            let scope = format!("tunnel:{name}");
            let mut d = |k: &str, v: u64| counters.delta(format!("{name}/{k}"), v);
            let (rx, tx) = (d("rx", num(&c["rx_bytes"])), d("tx", num(&c["tx_bytes"])));
            // Sent again: bytes of the TCP links, or packets of QUIC.
            let quic = num(&c["link_packets_sent"]) > 0;
            let (sent, again) = if quic {
                (d("sent", num(&c["link_packets_sent"])), d("lost", num(&c["link_packets_lost"])))
            } else {
                let (b, r) = (num(&t["links"]["bytes_sent"]), num(&t["links"]["bytes_retransmitted"]));
                let was = counters.values.get(&format!("{name}/sent")).copied().unwrap_or(0);
                let mut d = |k: &str, v: u64| counters.delta(format!("{name}/{k}"), v);
                let (s, a) = (d("sent", b), d("lost", r));
                // Links that ended took their counters along: no statement for this interval.
                if b < was { (0, 0) } else { (s, a) }
            };
            let ratio = (sent > 1000 || quic && sent > 20).then(|| 100.0 * again as f64 / sent as f64);
            let loss = st["loss_percent"].as_f64().or(if quic { ratio } else { None });
            let retrans = if quic { None } else { ratio };
            all = (all.0 + rx, all.1 + tx);
            let users = num(&c["tcp_active"]) + num(&c["udp_active"]);
            conns += users;
            if *end == End::Here {
                local = (local.0 + rx, local.1 + tx);
                own_conns += users;
            }
            let connected = state == "connected";
            up += u32::from(connected);
            let on = t["enabled"] == true;
            let cc = &t["links"]["congestion_control"];
            let fast = cc["hekaton"].as_f64().unwrap_or(0.0);
            let n_links = t["links"]["links"].as_f64().unwrap_or(0.0);
            let b = self.buckets.entry(scope.clone()).or_default();
            b.traffic(rx, tx, secs);
            if on {
                b.means[0].add(Some(f64::from(u8::from(connected))));
            }
            for (i, v) in [
                (1, st["rtt_ms"].as_f64()),
                (2, st["jitter_ms"].as_f64()),
                (3, loss),
                (4, retrans),
                (9, Some(users as f64)),
                (10, (n_links > 0.0 && t["transport"] == "hekaton").then(|| fast / n_links)),
            ] {
                b.means[i].add(v);
            }
            let total = self.total(&scope, rx, tx);
            let detail = if state == "connected" {
                st["last_outage_ms"].as_u64().map_or(String::new(), |ms| format!("after {:.1} s", ms as f64 / 1e3))
            } else {
                st["message"].as_str().unwrap_or_default().into()
            };
            self.changed(&db, &name, &state, &detail);

            // The other half: recognised by the certificates, not by the name.
            let mine = t["fingerprint"].as_str().unwrap_or("-");
            let far = nodes.iter().find_map(|n| {
                let same = |x: &&Value| {
                    let pinned = x["peer_fingerprint"] == mine && x["role"] == "foreign";
                    pinned
                        || (t["fingerprint"].is_null()
                            && x["fingerprint"].is_null()
                            && x["name"].as_str() == Some(fars.get(&name).unwrap_or(&short).as_str())
                            && x["role"] == "foreign"
                            && x["transport"] == t["transport"]
                            && links.get(&name).is_some_and(|l| n["id"] == l.0))
                };
                let f = n["tunnels"].as_array()?.iter().find(same)?;
                Some((n["id"].as_i64()?, f.clone()))
            });
            let link = links.get(&name).copied();
            // Halves that look as if they belong to it; see `relink`.
            let fits: Vec<i64> = if far.is_none() && t["fingerprint"].is_null() {
                let has = |n: &&Value| {
                    n["role"] == "foreign"
                        && !super::relink::candidates(t, n["tunnels"].as_array().into_iter().flatten()).is_empty()
                };
                nodes.iter().filter(has).filter_map(|n| n["id"].as_i64()).collect()
            } else {
                vec![]
            };
            if let Some((id, f)) = &far {
                far_known.push((*id, f["name"].as_str().unwrap_or_default().into()));
                if link.map(|l| l.0) != Some(*id) {
                    db.run(
                        "INSERT INTO links(tunnel, node) VALUES(?1, ?2) ON CONFLICT(tunnel) DO UPDATE SET node = ?2",
                        params![name, id],
                    )?;
                    // Recognised only now, and the panel records its own at creation:
                    // this pair was made outside it (CLI/menu).
                    if !origins.contains_key(&name) {
                        db.run("INSERT OR IGNORE INTO settings VALUES(?1, 'cli')", [format!("origin:{name}")])?;
                    }
                }
            }
            let node_id = far.as_ref().map(|f| f.0).or(link.map(|l| l.0));
            let node = node_id.and_then(|id| nodes.iter().find(|n| n["id"] == id));
            let node = node.map(|n| json!({ "id": n["id"], "name": n["name"], "online": n["online"] }));
            let allow = far.as_ref().and_then(|f| f.1["allow_ports"].as_str().map(String::from));
            let waiting = link.is_some_and(|l| l.1);

            let rules: Vec<Value> = t["rules"].as_array().into_iter().flatten().map(|r| {
                let mut r = r.clone();
                let id = num(&r["id"]);
                let (rrx, rtx) = {
                    let mut d = |k: &str, v: u64| counters.delta(format!("{name}/r{id}/{k}"), v);
                    (d("rx", num(&r["use"]["rx"])), d("tx", num(&r["use"]["tx"])))
                };
                let sum = self.total(&format!("rule:{name}:{id}"), rrx, rtx);
                r["rx_rate"] = (rrx as f64 / secs).into();
                r["tx_rate"] = (rtx as f64 / secs).into();
                (r["rx"], r["tx"]) = (sum.0.into(), sum.1.into());
                let both = matches!(t["transport"].as_str(), Some("raptor" | "hekaton"));
                let targets = ports::parse(r["ports"].as_str().unwrap_or(""), both).map(|m| ports::targets(&m)).unwrap_or_default();
                let health = if r["enabled"] != true { "off" }
                    else if !on { "tunnel stopped" }
                    else if !connected { "tunnel down" }
                    else if allow.as_deref().is_some_and(|a| !covered(a, &targets)) { "blocked by node" }
                    else if num(&r["use"]["failed"]) > 0 { "target not answering" }
                    else if num(&r["use"]["total"]) > 0 { "working" }
                    else { "ready" };
                rules_n += 1;
                rules_on += u32::from(r["enabled"] == true);
                if matches!(health, "blocked by node" | "target not answering") {
                    attention.push(json!({ "level": "warn", "page": "ports", "text": format!("Port rule {} on {name}: {health}", r["name"].as_str().unwrap_or("")) }));
                }
                r["health"] = health.into();
                r["target_list"] = targets.into();
                r
            }).collect();
            match end {
                End::Here => self.engine = counters,
                End::Node(id) => drop(self.nodes.insert(*id, counters)),
            }
            if on && !connected && state != "starting" {
                attention.push(json!({ "level": if state == "error" { "bad" } else { "warn" }, "page": "tunnels", "text": format!("Tunnel {name} is {}", if state == "waiting" { "waiting for its peer".into() } else { format!("{state}{}", if detail.is_empty() { String::new() } else { format!(": {detail}") }) }) }));
            }
            let iran = match end {
                End::Here => json!({ "id": 0, "name": system::hostname(), "online": true }),
                End::Node(id) => nodes
                    .iter()
                    .find(|n| n["id"] == *id)
                    .map(|n| json!({ "id": id, "name": n["name"], "online": true }))
                    .unwrap_or_default(),
            };
            let direct = t["transport"]
                .as_str()
                .and_then(|t| t.parse().ok())
                .is_some_and(titan_core::config::Transport::is_direct);
            out.push(json!({
                "id": name, "name": short, "iran": iran, "direct": direct, "stale": Value::Null, "remote": t["remote"], "address": t["address"],
                "peer_address": t["peer_address"], "role": t["role"], "transport": t["transport"], "enabled": on, "state": state, "since": st["since"],
                "message": st["message"], "peer": st["peer"], "node": node, "rtt": st["rtt_ms"], "jitter": st["jitter_ms"], "loss": loss,
                "retrans": retrans, "mtu": st["mtu"], "express": st["express"], "controller": st["controller"], "links": t["links"]["links"],
                "control": cc, "rx_rate": rx as f64 / secs, "tx_rate": tx as f64 / secs, "rx": total.0, "tx": total.1,
                "tcp": c["tcp_active"], "udp": c["udp_active"], "reconnects": c["reconnects"], "disconnects": c["disconnects"],
                "auth_failures": c["auth_failures"], "last_outage_ms": st["last_outage_ms"], "paired": t["paired"], "pairing_expires": t["pairing_expires"],
                "port": t["port"], "interface": t["interface"], "mode": t["mode"], "phase": t["phase"], "display": t["display"], "method": t["method"],
                "legacy": t["legacy"], "encrypted": t["encrypted"], "effective": t["effective"], "active": st["active"], "side": t["side"], "engine": t["engine"], "pool": t["pool"],
                "check": t["check"], "counters": c, "sampled": t["at"], "far_at": far.as_ref().map(|f| f.1["at"].clone()), "balancers": t["balancers"], "settings": t["settings"], "rules": rules, "targets": t["targets"],
                "far": far.map(|(_, f)| json!({ "name": f["name"], "state": f["status"]["state"], "message": f["status"]["message"], "enabled": f["enabled"], "settings": f["settings"], "effective": f["effective"], "active": f["status"]["active"], "mtu": f["status"]["mtu"], "interface": f["interface"], "side": f["side"], "phase": f["phase"], "pool": f["pool"], "counters": f["counters"], "check": f["check"], "allow_ports": f["allow_ports"], "target_host": f["target_host"], "control": f["links"]["congestion_control"] })),
                "sync": waiting, "fits": fits, "replaced": replaced.get(&name),
                "origin": origin_of(&origins, &name, link.is_some()), "half_only": false,
            }));
        }
        // Balancers belong to one Iran server, like the tunnels in them.
        let mut groups = Vec::new();
        let own = engine["balancers"].as_array().into_iter().flatten().map(|g| (End::Here, g.clone()));
        let away = nodes.iter().filter(|n| n["role"] == "iran").flat_map(|n| {
            let id = n["id"].as_i64().unwrap_or(0);
            n["balancers"].as_array().into_iter().flatten().map(move |g| (End::Node(id), g.clone()))
        });
        for (end, mut g) in own.chain(away) {
            let key = end.key(g["name"].as_str().unwrap_or_default());
            let mut sum = (0, 0);
            let targets = g["targets"].as_str().unwrap_or_default().to_string();
            for m in g["members"].as_array_mut().into_iter().flatten() {
                let id = end.key(m["tunnel"].as_str().unwrap_or_default());
                let counters = match end {
                    End::Here => &mut self.engine,
                    End::Node(n) => self.nodes.entry(n).or_default(),
                };
                let mut d = |k: &str| counters.delta(format!("{key}/b/{id}/{k}"), num(&m["use"][k]));
                let (rx, tx) = (d("rx"), d("tx"));
                sum = (sum.0 + rx, sum.1 + tx);
                let t = out.iter().find(|t: &&Value| t["id"] == id.as_str());
                let allow = t.and_then(|t| t["far"]["allow_ports"].as_str());
                m["blocked"] = allow.is_some_and(|a| !covered(a, &targets)).into();
                m["node"] = t.map_or(Value::Null, |t| t["node"].clone());
                (m["id"], m["rx_rate"], m["tx_rate"]) =
                    (id.into(), (rx as f64 / secs).into(), (tx as f64 / secs).into());
            }
            let iran = out.iter().find(|t| t["id"] == g["members"][0]["id"]).map_or(Value::Null, |t| t["iran"].clone());
            (g["id"], g["iran"]) = (key.into(), iran);
            (g["rx_rate"], g["tx_rate"]) = ((sum.0 as f64 / secs).into(), (sum.1 as f64 / secs).into());
            let first = g["members"][0]["tunnel"].clone();
            if g["strategy"] == "failover" && g["enabled"] == true && !g["serving"].is_null() && g["serving"] != first {
                let word = |v: &Value| v.as_str().unwrap_or_default().to_string();
                let lost = g["members"][0]["loss_percent"].as_f64().filter(|_| g["members"][0]["state"] == "connected");
                let why = lost.map_or("is cut off".into(), |l| format!("loses packets ({l:.0}%)"));
                attention.push(json!({ "level": "warn", "page": "balancers", "text": format!("{} {why}: new users go over {}", word(&first), word(&g["serving"])) }));
            } else if matches!(g["state"].as_str(), Some("down" | "error" | "degraded")) {
                let bad = g["state"] != "degraded";
                attention.push(json!({ "level": if bad { "bad" } else { "warn" }, "page": "balancers", "text": format!("Balancer {} is {}", g["name"].as_str().unwrap_or_default(), g["state"].as_str().unwrap_or_default()) }));
            }
            if end != End::Here {
                self.balancers.insert(g["id"].as_str().unwrap_or_default().into(), g.clone());
            }
            groups.push(g);
        }
        // Those of Iran nodes that are away: what was known last.
        self.balancers.retain(|key, _| {
            let (End::Node(id), _) = End::split(key) else { return false };
            let known = nodes.iter().find(|n| n["id"] == id);
            known.is_some_and(|n| n["online"] != true) || groups.iter().any(|g| g["id"] == key.as_str())
        });
        let away = |(key, _): &(&String, &Value)| !groups.iter().any(|g| g["id"] == key.as_str());
        let mut away: Vec<Value> = self.balancers.iter().filter(away).map(|(_, g)| g.clone()).collect();
        away.iter_mut().for_each(unknown);
        groups.extend(away);
        // Tunnels of Iran nodes that are away: what was known last, marked as such.
        for row in out.iter().filter(|r| r["iran"]["id"] != 0) {
            self.remote.insert(row["id"].as_str().unwrap_or_default().into(), row.clone());
        }
        for (key, link) in &links {
            let (End::Node(id), short) = End::split(key) else { continue };
            if seen.contains(key) {
                continue;
            }
            let Some(n) = nodes.iter().find(|n| n["id"] == id) else { continue };
            if n["online"] == true {
                // Deleted on the node itself.
                if n["engine"]["error"].is_null() && n["engine"]["started"].as_u64().is_some() {
                    db.run("DELETE FROM links WHERE tunnel = ?1", [key])?;
                    self.remote.remove(key);
                }
                continue;
            }
            let mut row = self.remote.get(key).cloned().unwrap_or_else(|| {
                let far = nodes.iter().find(|n| n["id"] == link.0).map(|n| json!({ "id": n["id"], "name": n["name"], "online": n["online"] }));
                json!({ "id": key, "name": short, "transport": Value::Null, "enabled": true, "rules": [], "node": far, "settings": [] })
            });
            row["iran"] = json!({ "id": id, "name": n["name"], "online": false });
            (row["state"], row["stale"]) = ("unknown".into(), n["seen"].clone());
            for k in ["rx_rate", "tx_rate", "rtt", "jitter", "loss", "retrans", "tcp", "udp"] {
                row[k] = Value::Null;
            }
            for r in row["rules"].as_array_mut().into_iter().flatten() {
                (r["health"], r["rx_rate"], r["tx_rate"]) = ("unknown".into(), Value::Null, Value::Null);
            }
            if let Some(t) = self.totals.get(&format!("tunnel:{key}")) {
                (row["rx"], row["tx"]) = (t.0.into(), t.1.into());
            }
            self.states.insert(key.clone(), "unknown".into());
            out.push(row);
        }
        for b in engine["broken"].as_array().into_iter().flatten() {
            attention.push(json!({ "level": "bad", "page": "logs", "text": format!("Damaged configuration {}: {}", b[0].as_str().unwrap_or(""), b[1].as_str().unwrap_or("")) }));
        }

        // This server as a whole.
        let engine_cpu =
            num(&engine["cpu_ticks"]).checked_sub(self.ticks.0).filter(|_| self.ticks.0 > 0).map(|d| d as f64 / secs); // 100 ticks a second: percent of one CPU
        self.ticks.0 = num(&engine["cpu_ticks"]);
        let (rss, own) = system::process(std::process::id()).unwrap_or_default();
        let panel_cpu = own.checked_sub(self.ticks.1).filter(|_| self.ticks.1 > 0).map(|d| d as f64 / secs);
        self.ticks.1 = own;
        let host = self.total("server", local.0, local.1);
        let total = self.total("fleet", all.0, all.1);
        let b = self.buckets.entry("fleet".into()).or_default();
        b.traffic(all.0, all.1, secs);
        b.means[0].add(Some(f64::from(u8::from(error.is_null()))));
        b.means[9].add(Some(conns as f64));
        let b = self.buckets.entry("server".into()).or_default();
        b.traffic(local.0, local.1, secs);
        let mem = load["memory_used"].as_f64().zip(load["memory_total"].as_f64()).map(|(a, b)| 100.0 * a / b.max(1.0));
        for (i, v) in [
            (0, Some(f64::from(u8::from(error.is_null())))),
            (5, load["cpu_percent"].as_f64()),
            (6, mem),
            (7, engine_cpu),
            (8, engine["rss"].as_f64()),
            (9, Some(own_conns as f64)),
        ] {
            b.means[i].add(v);
        }
        if let Some(e) = error.as_str() {
            attention.insert(0, json!({ "level": "bad", "page": "logs", "text": e }));
        }

        // Nodes, and halves of tunnels on them that nothing here belongs to. Such a
        // half (made by CLI/menu on that node, its peer elsewhere or not joined) is
        // still a tunnel of the operator: it joins the list as a half-only row, so
        // it can be edited, started, stopped and deleted from here like any other.
        let mut halves: Vec<Value> = Vec::new();
        for n in &mut nodes {
            let id = n["id"].as_i64().unwrap_or(0);
            let online = n["online"] == true;
            let before = self.nodes.entry(id).or_default();
            let (mut rx, mut tx, mut active, mut orphans) = (0, 0, 0, Vec::new());
            for t in n["tunnels"].as_array().into_iter().flatten().filter(|t| t["temporary"] != true) {
                let name = t["name"].as_str().unwrap_or_default();
                let (drx, dtx) = (
                    before.delta(format!("{name}/rx"), num(&t["counters"]["rx_bytes"])),
                    before.delta(format!("{name}/tx"), num(&t["counters"]["tx_bytes"])),
                );
                rx += drx;
                tx += dtx;
                active += u32::from(t["status"]["state"] == "connected");
                // Already shown: the Iran end of a tunnel above, or the far half of one.
                let shown = (n["role"] == "iran" && t["role"] == "iran")
                    || far_known.iter().any(|(i, x)| *i == id && x == name);
                if !shown && error.is_null() {
                    if t["role"] == "foreign" {
                        orphans.push(json!({ "id": format!("{name}@{id}"), "name": name, "transport": t["transport"], "state": t["status"]["state"], "direct": t["port"].is_null() }));
                    }
                    halves.push(half_row(n, t, drx as f64 / secs, dtx as f64 / secs, &origins));
                }
            }
            let scope = format!("node:{id}");
            let cpu = num(&n["engine"]["cpu_ticks"]);
            let ecpu = online.then(|| before.delta("cpu".into(), cpu) as f64 / secs);
            let total = self.total(&scope, rx, tx);
            let mem = n["load"]["memory_used"]
                .as_f64()
                .zip(n["load"]["memory_total"].as_f64())
                .map(|(a, b)| 100.0 * a / b.max(1.0));
            let b = self.buckets.entry(scope).or_default();
            b.traffic(rx, tx, secs);
            if n["revoked"] != true {
                b.means[0].add(Some(f64::from(u8::from(online))));
            }
            for (i, v) in
                [(5, n["load"]["cpu_percent"].as_f64()), (6, mem), (7, ecpu), (8, n["engine"]["rss"].as_f64())]
            {
                b.means[i].add(v);
            }
            if !online && n["revoked"] != true {
                attention.push(json!({ "level": "warn", "page": "nodes", "text": format!("Node {} is offline. Its tunnels keep running without the panel.", n["name"].as_str().unwrap_or("")) }));
            }
            if online && let Some(e) = n["engine"]["error"].as_str() {
                attention.push(json!({ "level": "bad", "page": "nodes", "text": format!("Node {}: {e}", n["name"].as_str().unwrap_or("")) }));
            }
            n["orphans"] = orphans.into();
            n["active_tunnels"] = active.into();
            n["tunnel_count"] = n["tunnels"].as_array().map_or(0, Vec::len).into();
            (n["rx_rate"], n["tx_rate"]) = ((rx as f64 / secs).into(), (tx as f64 / secs).into());
            (n["rx"], n["tx"]) = (total.0.into(), total.1.into());
            if let Some(o) = n.as_object_mut() {
                o.remove("tunnels");
            }
        }
        out.extend(halves);
        let observation = current_observation(&db);
        let since: Option<u64> = db.one("SELECT since FROM totals WHERE scope = 'fleet'", [], |r| r.get(0))?;
        Ok(json!({
            "at": now(), "version": env!("CARGO_PKG_VERSION"), "hekaton": titan_core::reverse::hekaton::VERSION,
            "server": load, "hostname": system::hostname(),
            "engine": { "up": error.is_null(), "error": error, "version": engine["version"], "started": engine["started"], "rss": engine["rss"], "cpu_percent": engine_cpu },
            "panel": { "rss": rss, "cpu_percent": panel_cpu },
            "accel": { "state": compat["state"], "kernel": compat["kernel"] },
            "rx_rate": all.0 as f64 / secs, "tx_rate": all.1 as f64 / secs, "rx": total.0, "tx": total.1, "since": since,
            "host": { "rx_rate": local.0 as f64 / secs, "tx_rate": local.1 as f64 / secs, "rx": host.0, "tx": host.1, "connections": own_conns },
            "job": lock(&app.job).clone(), "every": pace(app),
            "connections": conns, "tunnels_up": up, "rules_on": rules_on, "rules": rules_n,
            "tunnels": out, "balancers": groups, "nodes": nodes, "attention": attention, "observation": observation,
        }))
    }

    /// Every ten seconds: one row per scope; every minute their summary.
    fn write(&mut self, app: &App) -> Result<()> {
        let at = now() / SLOW * SLOW;
        if at == self.wrote {
            return Ok(());
        }
        let db = app.db();
        db.run("BEGIN", [])?;
        let work = || -> Result<()> {
            for (scope, b) in self.buckets.iter().take(SCOPES) {
                b.write(&db, scope, at)?;
            }
            for (scope, (rx, tx)) in &self.dirty {
                db.run(
                    "INSERT INTO totals VALUES(?1, ?2, ?3, ?4) ON CONFLICT(scope) DO UPDATE SET rx = ?2, tx = ?3",
                    params![scope, rx, tx, now()],
                )?;
            }
            if !self.dirty.is_empty() {
                let seen = serde_json::to_string(&(&self.engine, &self.nodes)).map_err(|e| e.to_string())?;
                db.set_setting("counters", &seen)?;
            }
            if at / 60 != self.wrote / 60 && self.wrote > 0 {
                let from = self.wrote / 60 * 60;
                db.run(
                    "INSERT OR REPLACE INTO samples SELECT scope, 60, at / 60 * 60, AVG(up), SUM(rx), SUM(tx), MAX(peak_rx), MAX(peak_tx),
                     AVG(rtt), AVG(jitter), AVG(loss), AVG(retrans), AVG(cpu), AVG(mem), AVG(engine_cpu), AVG(engine_mem), AVG(conns), AVG(accel)
                     FROM samples WHERE res = 10 AND at >= ?1 AND at < ?2 GROUP BY scope, at / 60",
                    params![from, at / 60 * 60],
                )?;
            }
            Ok(())
        };
        let r = work();
        db.run(if r.is_ok() { "COMMIT" } else { "ROLLBACK" }, [])?;
        r?;
        self.dirty.clear();
        self.buckets.clear();
        self.wrote = at;
        if at > self.pruned + 600 {
            self.pruned = at;
            let keep =
                db.one("SELECT started FROM observations ORDER BY id DESC LIMIT 1", [], |r| r.get::<_, u64>(0))?;
            // The latest observation keeps its fine samples for a week after it began.
            db.prune(keep.filter(|s| *s > at.saturating_sub(7 * 86400)))?;
        }
        Ok(())
    }
}

/// The observation that is running, if one is.
pub fn current_observation(db: &Db) -> Value {
    let r = db.one(
        "SELECT id, started, ends, note FROM observations WHERE stopped IS NULL AND ends > ?1 ORDER BY id DESC LIMIT 1",
        [now()],
        |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "started": r.get::<_, u64>(1)?, "ends": r.get::<_, u64>(2)?, "note": r.get::<_, String>(3)? })),
    );
    r.ok().flatten().unwrap_or(Value::Null)
}

pub async fn run(app: Arc<App>) {
    let mut w = Watcher::new(&app);
    let mut pace_was = 0;
    loop {
        let engine = app.engine(json!({ "op": "overview" })).await;
        let compat = app.compat().await;
        if let Ok(e) = &engine {
            *lock(&app.local) = e["tunnels"].clone();
        }
        match w.look(&app, engine, &compat) {
            Ok(v) => {
                let open = v["tunnels"].as_array().into_iter().flatten();
                let open = open.filter(|t| {
                    t["far"].is_null()
                        && t["state"] == "connected"
                        && t["fits"].as_array().is_some_and(|f| !f.is_empty())
                });
                super::relink::heal(&app, open.filter_map(|t| t["id"].as_str().map(String::from)).collect());
                app.live.send_replace(Arc::new(v));
            }
            Err(e) => eprintln!("{e}"),
        }
        if let Err(e) = w.write(&app) {
            eprintln!("{e}");
        }
        let p = pace(&app);
        if p != pace_was {
            app.hub.pace(p);
            pace_was = p;
        }
        // On whole multiples, so that idle rows are ten seconds apart exactly.
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let step = u128::from(p) * 1000;
        let wait = Duration::from_millis((step - t.as_millis() % step) as u64);
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = app.poke.notified() => tokio::time::sleep(Duration::from_millis(150)).await,
        }
    }
}

/// Who made a tunnel: recorded by the panel at creation (`origin:<key>`); a tunnel
/// with a link from before that recording was the panel's, anything else came from
/// the engines alone — CLI or menu — and is adopted as it is.
fn origin_of(origins: &HashMap<String, String>, key: &str, linked: bool) -> String {
    origins.get(key).cloned().unwrap_or_else(|| if linked { "panel" } else { "cli" }.into())
}

/// A tunnel half on a node whose other end is not part of a tunnel shown above:
/// made there by CLI/menu, or its peer never joined this panel. The row carries the
/// same fields as a whole tunnel, with `half_only` set and no far half, so the
/// pages and the tunnel actions (edit/start/stop/delete on that node) work as-is.
/// Its key is `name@node`, which the actions already read as "on that node".
fn half_row(node: &Value, t: &Value, rx_rate: f64, tx_rate: f64, origins: &HashMap<String, String>) -> Value {
    let (id, name) = (node["id"].as_i64().unwrap_or(0), t["name"].as_str().unwrap_or_default());
    let key = format!("{name}@{id}");
    let st = &t["status"];
    let direct =
        t["transport"].as_str().and_then(|x| x.parse().ok()).is_some_and(titan_core::config::Transport::is_direct);
    json!({
        "id": key, "name": name, "half_only": true,
        "origin": origin_of(origins, &key, false),
        "iran": { "id": id, "name": node["name"], "online": true },
        "node": Value::Null, "far": Value::Null, "fits": [], "sync": false,
        "direct": direct, "stale": Value::Null, "remote": t["remote"], "address": t["address"],
        "peer_address": t["peer_address"], "role": t["role"], "transport": t["transport"],
        "enabled": t["enabled"] == true, "state": st["state"], "since": st["since"],
        "message": st["message"], "peer": st["peer"], "rtt": st["rtt_ms"], "jitter": st["jitter_ms"],
        "loss": st["loss_percent"], "retrans": Value::Null, "mtu": st["mtu"],
        "express": st["express"], "controller": st["controller"], "links": t["links"]["links"],
        "control": t["links"]["congestion_control"], "rx_rate": rx_rate, "tx_rate": tx_rate,
        "rx": num(&t["counters"]["rx_bytes"]), "tx": num(&t["counters"]["tx_bytes"]),
        "tcp": t["counters"]["tcp_active"], "udp": t["counters"]["udp_active"],
        "reconnects": t["counters"]["reconnects"], "disconnects": t["counters"]["disconnects"],
        "auth_failures": t["counters"]["auth_failures"], "last_outage_ms": st["last_outage_ms"],
        "paired": t["paired"], "pairing_expires": t["pairing_expires"], "port": t["port"],
        "interface": t["interface"], "mode": t["mode"], "phase": t["phase"], "display": t["display"],
        "method": t["method"], "legacy": t["legacy"], "encrypted": t["encrypted"],
        "effective": t["effective"], "active": st["active"], "side": t["side"], "engine": t["engine"],
        "pool": t["pool"], "check": t["check"], "counters": t["counters"], "sampled": t["at"],
        "far_at": Value::Null, "balancers": t["balancers"], "settings": t["settings"],
        "rules": t["rules"].as_array().cloned().unwrap_or_default(), "targets": t["targets"],
        "allow_ports": t["allow_ports"], "replaced": Value::Null,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_is_recorded_or_inferred() {
        let origins = HashMap::from([("a".to_string(), "panel".to_string()), ("b@2".to_string(), "cli".to_string())]);
        assert_eq!(origin_of(&origins, "a", false), "panel");
        assert_eq!(origin_of(&origins, "b@2", true), "cli");
        // From before the recording: a linked tunnel was the panel's, an unlinked
        // one came from the command line.
        assert_eq!(origin_of(&origins, "old-panel", true), "panel");
        assert_eq!(origin_of(&origins, "old-cli", false), "cli");
    }

    #[test]
    fn a_cli_spoof_half_becomes_a_manageable_row() {
        let node = json!({ "id": 3, "name": "Frankfurt", "role": "foreign" });
        let t = json!({
            "name": "sp1", "role": "foreign", "transport": "spoof", "enabled": true,
            "status": { "state": "connected", "rtt_ms": 40.0 },
            "counters": { "rx_bytes": 100, "tx_bytes": 200 },
            "settings": [["spoof_method", "tcp"], ["spoof_ips", "203.0.113.9"],
                         ["peer_spoof_ips", "198.51.100.1"], ["spoof_port", "443"]],
            "address": "10.9.0.2/30", "peer_address": "10.9.0.1", "remote": "198.51.100.1",
        });
        let row = half_row(&node, &t, 1.5, 2.5, &HashMap::new());
        assert_eq!(row["id"], "sp1@3");
        assert_eq!((row["origin"].as_str(), row["half_only"].as_bool()), (Some("cli"), Some(true)));
        assert_eq!(row["iran"]["name"], "Frankfurt");
        assert!(row["node"].is_null() && row["far"].is_null());
        // The spoof settings ride along, so the edit form shows and changes them.
        assert_eq!(row["settings"][0], json!(["spoof_method", "tcp"]));
        assert_eq!(row["settings"][1], json!(["spoof_ips", "203.0.113.9"]));
        assert_eq!((row["rx_rate"].as_f64(), row["state"].as_str()), (Some(1.5), Some("connected")));
    }
}
