//! What pages and the local CLI can ask of the panel. Every change goes through the
//! engine's own checks; nothing here passes text to a shell.
use super::app::{App, End, check_path, host_in_url, lock};
use super::auth::{self, Session};
use super::db::{Db, Result};
use super::hub::check_node_name;
use super::live::current_observation;
use super::{admin, backup, compare, plan, relink};
use rusqlite::params;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use titan_core::config::{Role, Transport};
use titan_core::mgmt::Op;
use titan_core::options::Vip;
use titan_core::{bench, ctl, diagnose, pki, ports, status::now, system};

pub struct Caller {
    pub who: String,
    pub ip: String,
    pub session: Option<Session>,
}
pub enum Reply {
    Json(Value),
    File { name: String, kind: &'static str, body: Vec<u8> },
}
#[derive(Debug)]
pub struct Refusal {
    pub code: u16,
    pub text: String,
    /// The page asks for a confirmation and sends the request again.
    pub confirm: Option<Value>,
    /// What a check of a new tunnel found, with alternatives.
    pub plan: Option<Value>,
}
impl From<String> for Refusal {
    fn from(text: String) -> Self {
        Self { code: 400, text, confirm: None, plan: None }
    }
}
impl From<&str> for Refusal {
    fn from(t: &str) -> Self {
        t.to_string().into()
    }
}
fn missing() -> Refusal {
    Refusal { code: 404, text: "not found".into(), confirm: None, plan: None }
}
pub type Answer = std::result::Result<Reply, Refusal>;
pub fn done(v: Value) -> Answer {
    Ok(Reply::Json(v))
}
fn body<T: DeserializeOwned>(v: Value) -> std::result::Result<T, Refusal> {
    serde_json::from_value(v).map_err(|e| format!("invalid request: {e}").into())
}

const JOIN_MINUTES: u64 = 30;

/// Services that should not become reachable from the internet by accident.
const SENSITIVE: [(u16, &str); 24] = [
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (25, "mail (SMTP)"),
    (111, "RPC"),
    (135, "Windows RPC"),
    (139, "NetBIOS"),
    (389, "LDAP"),
    (445, "Windows file sharing"),
    (1433, "SQL Server"),
    (2049, "NFS"),
    (2375, "Docker without authentication"),
    (2376, "Docker"),
    (2379, "etcd"),
    (3306, "MySQL"),
    (3389, "Remote Desktop"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (6379, "Redis"),
    (6443, "Kubernetes"),
    (9200, "Elasticsearch"),
    (10250, "Kubernetes node"),
    (11211, "memcached"),
    (27017, "MongoDB"),
];
fn sensitive(maps: &[ports::Mapping]) -> Vec<String> {
    let mut v: Vec<_> = SENSITIVE
        .iter()
        .filter(|(p, _)| maps.iter().any(|m| m.target == *p))
        .map(|(p, n)| format!("{p} ({n})"))
        .collect();
    v.dedup();
    v
}

fn node_dir() -> PathBuf {
    std::env::var_os("TITAN_NODES").map_or_else(|| "/usr/local/lib/titan/nodes".into(), PathBuf::from)
}
pub fn package(arch: &str) -> PathBuf {
    node_dir().join(format!("titan-node-linux-{arch}.tar.gz"))
}
fn packages() -> Vec<&'static str> {
    ["amd64", "arm64"].into_iter().filter(|a| package(a).exists()).collect()
}

/// One route. `m` is GET or POST.
pub async fn route(app: &Arc<App>, who: &Caller, m: &str, path: &[&str], query: &str, data: Value) -> Answer {
    let q = |k: &str| query.split('&').find_map(|p| p.strip_prefix(k)?.strip_prefix('=')).map(decode);
    let about = ["tunnel", "name", "transport"].iter().find_map(|k| data[k].as_str()).unwrap_or("").to_string();
    let r = match (m, path) {
        // What a program needs to manage this panel.
        ("GET", ["info"]) => return done(admin::info(app)),
        ("GET", ["health"]) => return done(admin::health(app)),
        ("GET", ["catalog"]) => return done(admin::catalog()),
        ("GET", ["license"]) => return done(admin::license()),
        ("GET", ["operations"]) => return done(admin::operations(app)),
        ("GET", ["tunnels"]) => return done(app.snapshot()["tunnels"].clone()),
        ("GET", ["tunnels", key]) => {
            let (key, s) = (decode(key), app.snapshot());
            let t = s["tunnels"].as_array().and_then(|l| l.iter().find(|t| t["id"] == key.as_str()));
            return done(t.cloned().ok_or_else(missing)?);
        }
        ("GET", ["servers", id, "capabilities"]) => return admin::capabilities(app, number(id)?).await,
        ("GET", ["servers", id, "system"]) => return admin::system(app, number(id)?, Value::Null).await,
        ("GET", ["servers", id, "audit"]) => return admin::audit(app, number(id)?).await,
        ("POST", ["servers", id, "system"]) if matches!(data["do"].as_str(), Some("look" | "preview")) => {
            return admin::system(app, number(id)?, data).await;
        }
        ("POST", ["servers", id, "system"]) => admin::system(app, number(id)?, data).await,
        ("POST", ["tunnels", name, "migrate"]) if data["dry"] == true => {
            return admin::migrate(app, &decode(name), data).await;
        }
        ("POST", ["tunnels", name, "ping"]) => return admin::ping(app, &decode(name), data).await,
        ("GET", ["state"]) => return done((*app.snapshot()).clone()),
        ("GET", ["history"]) => {
            return history(
                app,
                q("scope").as_deref().unwrap_or("fleet"),
                q("minutes").and_then(|v| v.parse().ok()).unwrap_or(15),
            );
        }
        ("GET", ["export"]) => {
            return export(
                app,
                q("format").as_deref().unwrap_or("csv"),
                q("hours").and_then(|v| v.parse().ok()),
                q("observation").and_then(|v| v.parse().ok()),
            );
        }
        ("GET", ["events"]) => return done(app.db().events(0, now(), 300)?.into()),
        ("GET", ["logs"]) => return logs(app, q("source").as_deref().unwrap_or("engine"), q("name").as_deref()).await,
        ("GET", ["compat"]) => return compat(app, q("node").and_then(|n| n.parse().ok())).await,
        ("GET", ["tests"]) => return tests(&app.db()),
        ("GET", ["tests", id]) => return one_test(&app.db(), number(id)?),
        // These two only look.
        ("POST", ["plan"]) => return done(plan::plan(app, &body(data)?).await?.report),
        ("POST", ["ports", "check"]) => return check_ports(app, data).await,
        ("POST", ["compare"]) if data["dry"] == true => return compare::compare(app, body(data)?).await,
        ("POST", ["compare"]) => compare::compare(app, body(data)?).await,
        ("POST", ["tests", "cancel"]) => compare::cancel(app),
        ("POST", ["speed"]) => compare::speed(app, body(data)?).await,
        ("POST", ["mtu"]) => compare::mtu(app, &data).await,
        ("GET", ["settings"]) => return settings(app, who),
        ("GET", ["observations"]) => return observations(&app.db()),
        ("GET", ["nodes", id, "command"]) => return update_command(app, number(id)?),
        ("POST", ["tunnels"]) => plan::create(app, body(data)?).await.map(Reply::Json),
        ("POST", ["tunnels", name, "backup"]) => backup::add(app, &decode(name), &data).await,
        ("POST", ["tunnels", name, what]) => tunnel(app, &decode(name), what, data).await,
        ("POST", ["balancers"]) => balance(app, data).await,
        ("POST", ["balancers", key, "delete"]) => unbalance(app, &decode(key)).await,
        ("GET", ["tunnels", key, "users"]) => return users(app, &decode(key)).await,
        ("POST", ["ports"]) => change_ports(app, data).await,
        ("POST", ["ports", "sync"]) => sync_ports(app, data).await,
        ("POST", ["nodes"]) => enroll(app, data),
        ("POST", ["nodes", id, what]) => node(app, number(id)?, what, data).await,
        ("POST", ["accel"]) => accel(app, &data).await,
        ("POST", ["diagnose"]) => run_diagnose(app, data),
        ("POST", ["bench"]) => run_bench(app, data),
        ("POST", ["observations"]) => observe(app, &data),
        ("POST", ["settings"]) => change_settings(app, data),
        ("POST", ["password"]) => return password(app, who, data).await,
        ("POST", ["sessions", "end-others"]) => end_others(app, who),
        _ => return Err(missing()),
    };
    // Everything that changes something is written down, with its outcome.
    let result = match &r {
        Ok(_) => "ok".to_string(),
        Err(e) if e.confirm.is_some() => return r,
        Err(e) => e.text.clone(),
    };
    app.db().audit(&who.who, &who.ip, &decode(&path.join("/")), &about, &result);
    app.poke.notify_one();
    r
}

fn number(s: &str) -> std::result::Result<i64, Refusal> {
    s.parse().map_err(|_| missing())
}
fn decode(s: &str) -> String {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
        out.push(hex.unwrap_or(if b[i] == b'+' { b' ' } else { b[i] }));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn link(db: &Db, tunnel: &str) -> Option<i64> {
    db.one("SELECT node FROM links WHERE tunnel = ?1", [tunnel], |r| r.get(0)).ok().flatten()
}
pub fn node_name(db: &Db, id: i64) -> String {
    db.one("SELECT name FROM nodes WHERE id = ?1", [id], |r| r.get(0)).ok().flatten().unwrap_or_else(|| "?".into())
}
/// A tunnel as the engine of its Iran end describes it.
pub async fn describe(app: &App, key: &str) -> Result<Value> {
    let (end, name) = End::split(key);
    app.at(end, Op::Status { name: name.into() }).await
}

// ---------------------------------------------------------------- tunnels

pub fn check_forward(
    app: &App,
    end: End,
    forward: &str,
    t: Transport,
    confirmed: bool,
) -> std::result::Result<(), Refusal> {
    if forward.is_empty() {
        return Ok(());
    }
    let maps = ports::parse(forward, t.both())?;
    let own = app.config().port;
    if end == End::Here && maps.iter().any(|m| m.listen == own && !m.udp) {
        return Err(format!("listen port {own} belongs to this panel").into());
    }
    let risky = sensitive(&maps);
    if !risky.is_empty() && !confirmed {
        return Err(Refusal {
            code: 409,
            text: format!(
                "This makes a sensitive service of the node reachable for everyone: port {}.",
                risky.join(", ")
            ),
            confirm: Some(json!(risky)),
            plan: None,
        });
    }
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct TunnelChange {
    /// Settings of the two halves.
    here: Vec<(String, String)>,
    node: Vec<(String, String)>,
    /// Delete although the node is offline and keeps its half.
    force: bool,
    /// Start or stop now without changing what happens at the next boot of the server.
    once: bool,
    /// Start with the server?
    on: Option<bool>,
}

pub async fn tunnel(app: &Arc<App>, key: &str, what: &str, data: Value) -> Answer {
    if what == "mtu" {
        let mtu = data["mtu"].as_u64().and_then(|m| u32::try_from(m).ok()).ok_or("the MTU is missing")?;
        let _one = app.change.lock().await;
        return done(compare::apply_mtu(app, key, mtu).await?);
    }
    match what {
        "pool" => return admin::pool(app, key, data).await,
        "boot" => return admin::boot(app, key, data).await,
        "iperf" => return admin::iperf(app, key, data).await,
        "migrate" => return admin::migrate(app, key, data).await,
        "go-back" => return admin::go_back(app, key).await,
        _ => {}
    }
    if what == "link" {
        return relink::answer(app, key, data).await;
    }
    let (end, name) = End::split(key);
    let own = |op: Op| app.at(end, op);
    let here = if end == End::Here { "this server" } else { "the Iran server" };
    let c: TunnelChange = if data.is_null() { TunnelChange::default() } else { body(data)? };
    let _one = app.change.lock().await;
    let t = describe(app, key).await?;
    let far = lock_far(app, key);
    let node = link(&app.db(), key);
    match what {
        "start" | "restart" | "stop" => {
            let op = |name: String| match what {
                "start" => Op::Start { name, once: c.once },
                "stop" => Op::Stop { name, once: c.once },
                _ => Op::Restart { name },
            };
            own(op(name.into())).await?;
            // The node's half follows if it can be reached; it would wait otherwise.
            let mut note = Value::Null;
            if let Some((id, far)) = far
                && let Err(e) = app.hub.ask(id, op(far)).await
            {
                note = format!("on the node: {e}").into();
            }
            done(json!({ "note": note }))
        }
        "delete" => {
            // Asked before the far half is gone; the engine here would refuse only then.
            let in_use: Vec<&str> = t["balancers"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            if !in_use.is_empty() {
                return Err(format!("{name} belongs to balancer {}; take it out there first", in_use.join(", ")).into());
            }
            match (&far, node) {
                (Some((id, far)), _) => {
                    app.hub
                        .ask(*id, Op::Delete { name: far.clone() })
                        .await
                        .map_err(|e| format!("the node could not delete its half: {e}; nothing was deleted here"))?;
                }
                (None, Some(id)) if !c.force && app.hub.get(id).is_none() => {
                    return Err(Refusal {
                        code: 409,
                        text: format!(
                            "Node {} is offline. Its half of the tunnel stays there and can be removed once it is back.",
                            node_name(&app.db(), id)
                        ),
                        confirm: Some(json!(["offline"])),
                        plan: None,
                    });
                }
                _ => {}
            }
            own(Op::Delete { name: name.into() }).await?;
            let db = app.db();
            db.run("DELETE FROM links WHERE tunnel = ?1", [key])?;
            db.run(
                "DELETE FROM settings WHERE key IN (?1, ?2)",
                params![format!("origin:{key}"), format!("far:{key}")],
            )?;
            db.run(
                "DELETE FROM totals WHERE scope = ?1 OR scope LIKE ?2",
                params![format!("tunnel:{key}"), format!("rule:{key}:%")],
            )?;
            done(json!({}))
        }
        "token" => {
            let v = own(Op::Token { name: name.into() }).await?;
            done(json!({ "token": v["token"], "expires": v["expires"] }))
        }
        "edit" => {
            if t["role"] != "iran" && !c.node.is_empty() {
                return Err("this tunnel has no half on a node".into());
            }
            for (k, v) in &c.here {
                if k == "forward" {
                    return Err("ports are changed in Forwarded Ports".into());
                }
                if end == End::Here && k == "port" && v.trim() == app.config().port.to_string() {
                    return Err(format!("port {v} belongs to this panel").into());
                }
            }
            let mut node_changes = c.node.clone();
            // The tunnel port and the key exist on both ends.
            for (k, v) in &c.here {
                if (matches!(
                    k.as_str(),
                    "port" | "key" | "engine" | "error_correction" | "spoof_method" | "proto_override" | "spoof_port"
                ) || Vip::SHARED.contains(&k.as_str()))
                    && !node_changes.iter().any(|(x, _)| x == k)
                {
                    node_changes.push((k.clone(), v.clone()));
                }
                // One end waits, the other one calls.
                if k == "role" && !node_changes.iter().any(|(x, _)| x == k) {
                    let other = if v.trim() == "server" { "client" } else { "server" };
                    node_changes.push((k.clone(), other.into()));
                }
            }
            if !node_changes.is_empty() && far.is_none() && !c.node.is_empty() {
                return Err("the node is offline; its half cannot be changed now".into());
            }
            // A setting both ends share (spoof shape, port, key, ...) changed on
            // one end alone breaks the tunnel. If the far half is known but cannot
            // be reached, refuse; if it is not known to the panel at all (a CLI
            // pair whose other server never joined), change this end and say so.
            let shared_alone = far.is_none() && node_changes.len() > c.node.len();
            if shared_alone && node.is_some() {
                return Err(
                    "the foreign server is offline; a setting both ends share cannot be changed on one end alone"
                        .into(),
                );
            }
            let old: Vec<(String, String)> =
                c.here.iter().filter_map(|(k, _)| Some((k.clone(), setting(&t, k)?))).collect();
            if !c.here.is_empty() {
                own(Op::Set { name: name.into(), changes: c.here.clone() }).await?;
            }
            if let (Some((id, far)), false) = (&far, node_changes.is_empty())
                && let Err(e) = app.hub.ask(*id, Op::Set { name: far.clone(), changes: node_changes }).await
            {
                let back = old.is_empty() || own(Op::Set { name: name.into(), changes: old }).await.is_ok();
                let note = if back { "was set back" } else { "could not be set back" };
                return Err(format!("the node refused: {e}; the half on {here} {note}").into());
            }
            done(
                json!({ "note": shared_alone.then_some("changed on this server only; the other end is not known to the panel, so set it there too") }),
            )
        }
        _ => Err(missing()),
    }
}
pub fn setting(t: &Value, k: &str) -> Option<String> {
    t["settings"].as_array()?.iter().find(|s| s[0] == k)?[1].as_str().map(String::from)
}
pub fn far_name(app: &App, key: &str) -> Option<(i64, String)> {
    lock_far(app, key)
}
/// Node and name of the half that is connected right now, from the live state.
fn lock_far(app: &App, key: &str) -> Option<(i64, String)> {
    let s = app.snapshot();
    let t = s["tunnels"].as_array()?.iter().find(|t| t["id"] == key)?.clone();
    let (_, name) = End::split(key);
    let id = t["node"]["id"].as_i64()?;
    let fresh = app.hub.get(id)?;
    // Just created: the state may be older than the tunnel.
    let far = t["far"]["name"].as_str().map(String::from).or_else(|| {
        let e = lock(&fresh.engine);
        e["tunnels"].as_array()?.iter().find(|t| t["name"] == name)?;
        Some(name.to_string())
    })?;
    Some((id, far))
}

// ---------------------------------------------------------------- port forwarding

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortChange {
    tunnel: String,
    changes: Vec<Value>,
    #[serde(default)]
    confirm: bool,
}

/// A setting of a half on a node.
pub fn far_setting(app: &App, id: i64, far: &str, k: &str) -> Option<String> {
    let o = app.hub.get(id)?;
    let e = lock(&o.engine);
    setting(e["tunnels"].as_array()?.iter().find(|t| t["name"] == far)?, k)
}

/// What the node allows now, and which half of the tunnel that is.
fn far_allow(app: &App, name: &str) -> Option<(i64, String, String)> {
    let (id, far) = lock_far(app, name)?;
    let o = app.hub.get(id)?;
    let e = lock(&o.engine);
    let t = e["tunnels"].as_array()?.iter().find(|t| t["name"] == far.as_str())?;
    Some((id, far, t["allow_ports"].as_str().unwrap_or("none").into()))
}
/// Whether the panel has seen both halves of a tunnel. Right after it was made it has not, and
/// the foreign server could not be told about ports yet.
pub fn both_seen(app: &App, key: &str) -> bool {
    far_allow(app, key).is_some()
}
fn union(a: &str, b: &str) -> String {
    let list = |s: &str| if s == "none" { String::new() } else { s.to_string() };
    let all: Vec<_> = [list(a), list(b)].into_iter().filter(|s| !s.is_empty()).collect();
    all.join(",")
}

/// Changes on both servers so that every step leaves a working state: the node allows the
/// new ports first, then they are opened here, then the node forgets the old ones.
pub async fn change_ports(app: &Arc<App>, data: Value) -> Answer {
    let c: PortChange = body(data)?;
    let _one = app.change.lock().await;
    let t = describe(app, &c.tunnel).await?;
    let (end, own_name) = End::split(&c.tunnel);
    let transport: Transport = t["transport"].as_str().unwrap_or_default().parse()?;
    let new: Vec<&str> = c
        .changes
        .iter()
        .filter(|x| x["do"] != "delete")
        .filter_map(|x| {
            x["ports"].as_str().or_else(|| {
                // Switching a rule on opens its port as well.
                let id = x["id"].as_u64().filter(|_| x["enabled"] == true)?;
                t["rules"].as_array()?.iter().find(|r| r["id"] == id)?["ports"].as_str()
            })
        })
        .collect();
    for p in new {
        check_forward(app, end, p, transport, c.confirm)?;
    }
    let ask = |dry: bool| Op::Rules { name: own_name.into(), changes: c.changes.clone(), dry };
    let plan = app.at(end, ask(true)).await?;
    let targets = plan["targets"].as_str().unwrap_or_default().to_string();
    let far = far_allow(app, &c.tunnel).filter(|f| f.2 != "any");
    let set = |id: i64, far: &str, list: &str| {
        let v = if list.is_empty() { "none" } else { list };
        app.hub.ask(id, Op::Set { name: far.into(), changes: vec![("allow_ports".into(), v.into())] })
    };
    if let Some((id, name, allow)) = &far {
        set(*id, name, &union(allow, &targets))
            .await
            .map_err(|e| format!("the node did not accept the ports: {e}; nothing was changed"))?;
    }
    if let Err(e) = app.at(end, ask(false)).await {
        if let Some((id, name, allow)) = &far {
            let _ = set(*id, name, allow).await;
        }
        return Err(e.into());
    }
    // Taken here: a guard inside the condition below would still be held in its body.
    let away = link(&app.db(), &c.tunnel).filter(|id| app.hub.get(*id).is_none());
    let mut note = Value::Null;
    if let Some((id, name, _)) = &far {
        if let Err(e) = set(*id, name, &targets).await {
            note = format!("the node still allows ports that are no longer used: {e}").into();
        }
    } else if let Some(id) = away {
        app.db().run("UPDATE links SET sync = 1 WHERE tunnel = ?1", [&c.tunnel])?;
        note = format!(
            "Node {} is offline. It learns about the new ports as soon as it is back.",
            node_name(&app.db(), id)
        )
        .into();
    }
    done(json!({ "note": note }))
}

/// Hand a node the exact port list a tunnel needs now, or remember to do so later.
/// Returns what the administrator should know.
async fn hand_ports(app: &App, key: &str) -> Result<Option<String>> {
    let t = describe(app, key).await?;
    let targets = t["targets"].as_str().filter(|l| !l.is_empty()).unwrap_or("none").to_string();
    if let Some((id, far, allow)) = far_allow(app, key) {
        if allow == "any" || allow == targets {
            return Ok(None);
        }
        let set = Op::Set { name: far, changes: vec![("allow_ports".into(), targets)] };
        return Ok(app.hub.ask(id, set).await.err().map(|e| format!("{key}: the node refused the ports: {e}")));
    }
    let Some(id) = link(&app.db(), key) else {
        return Ok(Some(format!("{key}: allow the ports on its foreign server by hand: {targets}")));
    };
    app.db().run("UPDATE links SET sync = 1 WHERE tunnel = ?1", [key])?;
    Ok(Some(format!("Node {} is offline. It learns about the ports as soon as it is back.", node_name(&app.db(), id))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BalancerChange {
    /// Iran server: 0 = the server of this panel.
    #[serde(default)]
    iran: i64,
    /// Name, ports, strategy and members, as the engine takes them.
    spec: titan_core::balance::Config,
    #[serde(default)]
    confirm: bool,
    /// The name must not be taken.
    #[serde(default)]
    new: bool,
}
/// Members a balancer has now, as tunnel keys.
async fn members_now(app: &App, end: End, name: &str) -> Result<Option<Vec<String>>> {
    let all = app.at(end, Op::Balancers).await?;
    let g = all.as_array().into_iter().flatten().find(|g| g["name"] == name);
    let keys = |g: &Value| {
        let m = g["members"].as_array().into_iter().flatten();
        m.filter_map(|m| Some(end.key(m["tunnel"].as_str()?))).collect()
    };
    Ok(g.map(keys))
}
/// Create or change a balancer: first every foreign server allows the ports, then they open.
pub async fn balance(app: &Arc<App>, data: Value) -> Answer {
    let c: BalancerChange = body(data)?;
    let end = End::of(c.iran);
    let _one = app.change.lock().await;
    let before = members_now(app, end, &c.spec.name).await?;
    if c.new && before.is_some() {
        return Err(format!("a balancer named {} exists already", c.spec.name).into());
    }
    check_forward(app, end, &c.spec.listen, Transport::Hekaton, c.confirm)?;
    let spec = json!(c.spec);
    let plan = app.at(end, Op::Balance { spec: spec.clone(), dry: true }).await?;
    let targets = plan["targets"].as_str().unwrap_or_default();
    let mut keys: Vec<String> = c.spec.members.iter().map(|m| end.key(&m.tunnel)).collect();
    let mut failed = None;
    for k in &keys {
        if let Some((id, far, allow)) = far_allow(app, k).filter(|f| f.2 != "any") {
            let set = Op::Set { name: far, changes: vec![("allow_ports".into(), union(&allow, targets))] };
            if let Err(e) = app.hub.ask(id, set).await {
                failed = Some(format!("the foreign server of {k} did not accept the ports: {e}; nothing was changed"));
                break;
            }
        }
    }
    let r = match failed {
        Some(e) => Err(e),
        None => app.at(end, Op::Balance { spec, dry: false }).await,
    };
    // Also after a refusal: every node then gets back exactly what its tunnel needs.
    for k in before.into_iter().flatten() {
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    let mut notes = Vec::new();
    for k in &keys {
        notes.extend(hand_ports(app, k).await?);
    }
    notes.dedup();
    r?;
    app.poke.notify_one();
    let note = if notes.is_empty() { Value::Null } else { notes.join(" ").into() };
    done(json!({ "id": end.key(&c.spec.name), "note": note }))
}
pub async fn unbalance(app: &Arc<App>, key: &str) -> Answer {
    let (end, name) = End::split(key);
    let _one = app.change.lock().await;
    let members = members_now(app, end, name).await?.ok_or_else(|| format!("no balancer named {name}"))?;
    app.at(end, Op::Unbalance { name: name.into() }).await?;
    let mut notes = Vec::new();
    for k in &members {
        notes.extend(hand_ports(app, k).await?);
    }
    app.poke.notify_one();
    done(json!({ "note": if notes.is_empty() { Value::Null } else { notes.join(" ").into() } }))
}

/// Where the users of a tunnel are held back: their own line, the way between the servers,
/// or the service behind. Watched for two seconds at both ends.
async fn users(app: &Arc<App>, key: &str) -> Answer {
    let (end, name) = End::split(key);
    let ask = |name: &str| Op::Users { name: name.into() };
    let far = lock_far(app, key);
    let there = async {
        match &far {
            Some((id, far)) => app.hub.ask(*id, ask(far)).await.ok(),
            None => None,
        }
    };
    let (here, there) = tokio::join!(app.at(end, ask(name)), there);
    done(json!({ "iran": here?, "foreign": there }))
}

/// "Allow on node" for ports that were opened with the CLI.
async fn sync_ports(app: &Arc<App>, data: Value) -> Answer {
    let name = data["tunnel"].as_str().ok_or("the tunnel is missing")?;
    let _one = app.change.lock().await;
    let t = describe(app, name).await?;
    let (id, far, allow) = far_allow(app, name).ok_or("the node is offline")?;
    let list = union(&allow, t["targets"].as_str().unwrap_or_default());
    app.hub
        .ask(
            id,
            Op::Set {
                name: far,
                changes: vec![("allow_ports".into(), if list.is_empty() { "none".into() } else { list })],
            },
        )
        .await?;
    done(json!({}))
}

/// A node is back: hand over the port changes it missed.
pub async fn catch_up(app: &Arc<App>, node: i64) {
    let waiting = app
        .db()
        .all("SELECT tunnel FROM links WHERE node = ?1 AND sync = 1", [node], |r| r.get::<_, String>(0))
        .unwrap_or_default();
    if waiting.is_empty() {
        return;
    }
    // The live state must know the node first.
    tokio::time::sleep(Duration::from_secs(3)).await;
    for name in waiting {
        let _one = app.change.lock().await;
        let r = async {
            let t = describe(app, &name).await?;
            let (id, far, _) = far_allow(app, &name).ok_or("the node is offline")?;
            let list = t["targets"].as_str().filter(|l| !l.is_empty()).unwrap_or("none").to_string();
            app.hub.ask(id, Op::Set { name: far, changes: vec![("allow_ports".into(), list)] }).await
        }
        .await;
        let db = app.db();
        if r.is_ok() {
            let _ = db.run("UPDATE links SET sync = 0 WHERE tunnel = ?1", [&name]);
        }
        db.audit("panel", "", "ports handed to node", &name, r.as_ref().err().map_or("ok", String::as_str));
    }
    app.poke.notify_one();
}

// ---------------------------------------------------------------- nodes

fn command(app: &App, id: &str) -> Result<String> {
    let c = app.config();
    let pin = app.pin.read().map_err(|_| "certificate not loaded")?.clone();
    let url = format!("https://{}:{}/join/{id}", host_in_url(&c.address), c.port);
    // -k accepts the panel's own certificate; the pinned key makes that safe.
    Ok(format!("curl -fsSk --pinnedpubkey 'sha256//{pin}' {url} | sudo bash"))
}

fn enrollment(app: &App, name: &str, purpose: &str, role: Role) -> std::result::Result<Value, Refusal> {
    let role_name = if role == Role::Iran { "iran" } else { "foreign" };
    let mut secret = [0u8; 32];
    pki::random(&mut secret);
    let (id, code) = (auth::random_text(18), app.code(secret, role)?);
    let expires = now() + JOIN_MINUTES * 60;
    let key = pki::encode(&titan_core::mgmt::secret_key(&secret));
    let db = app.db();
    // Only the newest code of a name is valid.
    db.run("DELETE FROM enrollments WHERE name = ?1 AND node IS NULL", [name])?;
    let (key, stored) = if purpose == "join" { (key.as_str(), code.as_str()) } else { ("", "") };
    db.run(
        "INSERT INTO enrollments(id, key, name, code, created, expires, node, purpose, role) VALUES(?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8)",
        params![id, key, name, stored, now(), expires, purpose, role_name],
    )?;
    drop(db);
    Ok(
        json!({ "command": command(app, &id)?, "code": if purpose == "join" { json!(code) } else { Value::Null }, "expires": expires, "packages": packages(), "name": name, "role": role_name }),
    )
}

fn enroll(app: &App, data: Value) -> Answer {
    let name = data["name"].as_str().unwrap_or_default().trim().to_string();
    check_node_name(&name)?;
    if app.db().one("SELECT 1 FROM nodes WHERE name = ?1", [&name], |_| Ok(()))?.is_some() {
        return Err("a node with this name exists already".into());
    }
    let role = match data["role"].as_str() {
        None | Some("foreign") => Role::Foreign,
        Some("iran") => Role::Iran,
        Some(_) => return Err("the role is iran or foreign".into()),
    };
    done(enrollment(app, &name, "join", role)?)
}
fn update_command(app: &App, id: i64) -> Answer {
    let name: String = app.db().one("SELECT name FROM nodes WHERE id = ?1", [id], |r| r.get(0))?.ok_or_else(missing)?;
    done(enrollment(app, &name, "update", Role::Foreign)?)
}

async fn node(app: &Arc<App>, id: i64, what: &str, data: Value) -> Answer {
    let name: String = app.db().one("SELECT name FROM nodes WHERE id = ?1", [id], |r| r.get(0))?.ok_or_else(missing)?;
    match what {
        "rename" => {
            let n = data["name"].as_str().unwrap_or_default().trim().to_string();
            check_node_name(&n)?;
            app.db()
                .run("UPDATE nodes SET name = ?2 WHERE id = ?1", params![id, n])
                .map_err(|_| "a node with this name exists already")?;
            done(json!({}))
        }
        "revoke" => {
            app.db().run("UPDATE nodes SET revoked = 1 WHERE id = ?1", [id])?;
            app.hub.drop_node(id);
            app.db().event("node revoked", &name, "");
            done(json!({}))
        }
        "remove" => {
            let here: Vec<String> =
                app.db()
                    .all("SELECT tunnel FROM links WHERE node = ?1 OR tunnel LIKE '%@' || ?1", [id], |r| r.get(0))?;
            let live = app.snapshot();
            let used: Vec<&String> = here
                .iter()
                .filter(|n| live["tunnels"].as_array().is_some_and(|t| t.iter().any(|t| t["id"] == n.as_str())))
                .collect();
            if !used.is_empty() && data["force"] != true {
                let list = used.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ");
                return Err(Refusal {
                    code: 409,
                    text: format!(
                        "Tunnels end at this node: {list}. They keep running, but the panel can no longer manage the node's halves."
                    ),
                    confirm: Some(json!(used)),
                    plan: None,
                });
            }
            app.hub.drop_node(id);
            let db = app.db();
            db.run("DELETE FROM links WHERE node = ?1 OR tunnel LIKE '%@' || ?1", [id])?;
            db.run("DELETE FROM nodes WHERE id = ?1", [id])?;
            db.run("DELETE FROM totals WHERE scope = ?1", [format!("node:{id}")])?;
            done(json!({}))
        }
        "accel" => {
            app.hub.ask(id, Op::Accel { on: data["on"] == true }).await?;
            done(json!({}))
        }
        "delete-tunnel" => {
            let t = data["name"].as_str().unwrap_or_default().to_string();
            // Only halves that nothing on this server belongs to.
            let live = app.snapshot();
            let n =
                live["nodes"].as_array().and_then(|n| n.iter().find(|n| n["id"] == id)).cloned().unwrap_or_default();
            if !n["orphans"].as_array().is_some_and(|o| o.iter().any(|x| x["name"] == t.as_str())) {
                return Err("this tunnel is in use; delete it in Tunnels".into());
            }
            app.hub.ask(id, Op::Delete { name: t }).await?;
            done(json!({}))
        }
        _ => Err(missing()),
    }
}

async fn accel(app: &Arc<App>, data: &Value) -> Answer {
    let on = data["on"] == true;
    let args = [if on { "enable" } else { "disable" }, "--now", "--quiet", "titan-accel"];
    let o = tokio::process::Command::new("systemctl").args(args).output().await.map_err(|e| e.to_string())?;
    lock(&app.compat).0 = 0;
    if o.status.success() {
        done(json!({}))
    } else {
        Err("the accelerator could not be switched: see 'journalctl -u titan-accel'".into())
    }
}

/// Script behind the join command. `None`: unknown, used or expired.
pub fn join_script(app: &App, id: &str) -> Option<String> {
    let (code, purpose): (String, String) = app
        .db()
        .one(
            "SELECT code, purpose FROM enrollments WHERE id = ?1 AND node IS NULL AND expires >= ?2",
            params![id, now()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()??;
    let c = app.config();
    let pin = app.pin.read().ok()?.clone();
    let url = format!("https://{}:{}/join/{id}", host_in_url(&c.address), c.port);
    let mut sums = String::new();
    for a in packages() {
        let sum = pki::fingerprint(&std::fs::read(package(a)).ok()?);
        let hex = sum.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
        let _ = writeln!(sums, "  {a}) SUM={hex};;");
    }
    // Every value below is of a fixed alphabet: base64, hex, digits, or a checked host name.
    Some(
        include_str!("join.sh")
            .replace("@URL@", &url)
            .replace("@PIN@", &pin)
            .replace("@SUMS@", sums.trim_end())
            .replace("@CODE@", if purpose == "join" { &code } else { "" })
            .replace("@VERSION@", env!("CARGO_PKG_VERSION")),
    )
}
pub fn join_open(app: &App, id: &str) -> bool {
    app.db()
        .one("SELECT 1 FROM enrollments WHERE id = ?1 AND node IS NULL AND expires >= ?2", params![id, now()], |_| {
            Ok(())
        })
        .ok()
        .flatten()
        .is_some()
}

// ---------------------------------------------------------------- history

const COLUMNS: [&str; 17] = [
    "scope",
    "time",
    "available",
    "received_bytes",
    "sent_bytes",
    "peak_received_bytes_per_s",
    "peak_sent_bytes_per_s",
    "latency_ms",
    "jitter_ms",
    "loss_percent",
    "retransmitted_percent",
    "cpu_percent",
    "memory_percent",
    "engine_cpu_percent",
    "engine_memory_bytes",
    "connections",
    "accelerated_share",
];
const FIELDS: &str = "scope, at, up, rx, tx, peak_rx, peak_tx, rtt, jitter, loss, retrans, cpu, mem, engine_cpu, engine_mem, conns, accel";

fn history(app: &App, scope: &str, minutes: u64) -> Answer {
    let minutes = minutes.clamp(1, 7 * 1440);
    let (to, res) = (now(), if minutes <= 60 { 10 } else { 60 });
    let from = to - minutes * 60;
    let step = (minutes * 60 / 300).max(res).next_multiple_of(res);
    let rows = app.db().all(
        "SELECT at / ?4 * ?4, SUM(rx) * 1.0 / (COUNT(*) * ?2), SUM(tx) * 1.0 / (COUNT(*) * ?2), MAX(peak_rx), MAX(peak_tx), AVG(rtt), AVG(jitter), AVG(loss),
         AVG(retrans), AVG(cpu), AVG(mem), AVG(engine_cpu), AVG(engine_mem), AVG(conns), AVG(up), AVG(accel), SUM(rx), SUM(tx)
         FROM samples WHERE scope = ?1 AND res = ?2 AND at >= ?3 GROUP BY at / ?4 ORDER BY at",
        params![scope, res, from, step],
        |r| (0..18).map(|i| r.get::<_, Option<f64>>(i).map(|v| json!(v))).collect::<rusqlite::Result<Vec<Value>>>(),
    )?;
    done(json!({ "scope": scope, "from": from, "to": to, "step": step, "points": rows,
        "columns": ["at", "rx", "tx", "peak_rx", "peak_tx", "rtt", "jitter", "loss", "retrans", "cpu", "mem", "engine_cpu", "engine_mem", "conns", "up", "accel", "rx_bytes", "tx_bytes"] }))
}

/// One statement per scope about a span of time.
fn summary(db: &Db, res: u64, from: u64, to: u64) -> Result<Vec<Value>> {
    db.all(
        "SELECT scope, COUNT(*), AVG(up), SUM(rx), SUM(tx), MAX(peak_rx), MAX(peak_tx), AVG(rtt), MAX(rtt), AVG(jitter), AVG(loss), MAX(loss), AVG(retrans), MAX(retrans),
         AVG(cpu), MAX(cpu), AVG(mem), MAX(engine_mem), MAX(conns), AVG(accel), MIN(at), MAX(at) FROM samples WHERE res = ?1 AND at BETWEEN ?2 AND ?3 GROUP BY scope",
        params![res, from, to],
        |r| {
            let f = |i: usize| r.get::<_, Option<f64>>(i);
            let covered = f(1)?.unwrap_or(0.0) * res as f64;
            Ok(json!({
                "scope": r.get::<_, String>(0)?, "covered_seconds": covered, "available_percent": f(2)?.map(|v| v * 100.0),
                "received_bytes": f(3)?, "sent_bytes": f(4)?,
                "average_received_mbps": f(3)?.map(|v| v * 8.0 / covered.max(1.0) / 1e6), "average_sent_mbps": f(4)?.map(|v| v * 8.0 / covered.max(1.0) / 1e6),
                "peak_received_mbps": f(5)?.map(|v| v * 8.0 / 1e6), "peak_sent_mbps": f(6)?.map(|v| v * 8.0 / 1e6),
                "latency_ms": f(7)?, "worst_latency_ms": f(8)?, "jitter_ms": f(9)?, "loss_percent": f(10)?, "worst_loss_percent": f(11)?,
                "retransmitted_percent": f(12)?, "worst_retransmitted_percent": f(13)?, "cpu_percent": f(14)?, "worst_cpu_percent": f(15)?,
                "memory_percent": f(16)?, "engine_memory_bytes": f(17)?, "most_connections": f(18)?, "accelerated_share": f(19)?,
                "first": r.get::<_, u64>(20)?, "last": r.get::<_, u64>(21)?,
            }))
        },
    )
}

fn export(app: &App, format: &str, hours: Option<u64>, observation: Option<i64>) -> Answer {
    let db = app.db();
    let (from, to, label) = match observation {
        Some(id) => {
            let (a, b): (u64, u64) = db
                .one("SELECT started, MIN(ends, COALESCE(stopped, ends)) FROM observations WHERE id = ?1", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?
                .ok_or_else(missing)?;
            (a, b.min(now()), format!("observation-{id}"))
        }
        None => {
            let h = hours.unwrap_or(24).clamp(1, 168);
            (now() - h * 3600, now(), format!("{h}h"))
        }
    };
    let oldest = |res: u64| -> Result<u64> {
        Ok(db.one("SELECT COALESCE(MIN(at), 0) FROM samples WHERE res = ?1", [res], |r| r.get(0))?.unwrap_or(0))
    };
    let (fine, coarse) = (oldest(10)?, oldest(60)?);
    // Ten-second rows where they are still there for the whole span, else minutes.
    let res = if fine > 0 && fine <= from.max(coarse) + 60 { 10 } else { 60 };
    let sql = format!("SELECT {FIELDS} FROM samples WHERE res = ?1 AND at BETWEEN ?2 AND ?3 ORDER BY at, scope");
    let row = |r: &rusqlite::Row<'_>| {
        let mut v = vec![json!(r.get::<_, String>(0)?), json!(titan_core::status::timestamp(r.get(1)?))];
        for i in 2..17 {
            v.push(r.get::<_, Option<f64>>(i)?.map_or(Value::Null, |x| {
                if x.fract() == 0.0 && x.abs() < 9e15 { json!(x as i64) } else { json!((x * 1000.0).round() / 1000.0) }
            }));
        }
        Ok(v)
    };
    let rows = db.all(&sql, params![res, from, to], row)?;
    let events = db.events(from, to, 5000)?;
    let names: std::collections::BTreeMap<String, String> = db
        .all("SELECT id, name FROM nodes", [], |r| Ok((format!("node:{}", r.get::<_, i64>(0)?), r.get(1)?)))?
        .into_iter()
        .collect();
    match format {
        "json" => {
            let v = json!({
                "program": "TITAN TUNNEL", "version": env!("CARGO_PKG_VERSION"), "from": titan_core::status::timestamp(from), "to": titan_core::status::timestamp(to),
                "seconds_per_row": res, "note": "Observed passively. Rates are those of real use, not the capacity of the path.",
                "nodes": names, "summary": summary(&db, res, from, to)?, "events": events, "columns": COLUMNS, "rows": rows,
            });
            Ok(Reply::File {
                name: format!("titan-{label}.json"),
                kind: "application/json",
                body: serde_json::to_vec(&v).map_err(|e| e.to_string())?,
            })
        }
        "csv" => {
            let mut out = COLUMNS.join(",") + "\n";
            for r in rows {
                let cells: Vec<_> = r
                    .iter()
                    .map(|v| {
                        v.as_str().map_or_else(|| if v.is_null() { String::new() } else { v.to_string() }, String::from)
                    })
                    .collect();
                out.push_str(&cells.join(","));
                out.push('\n');
            }
            Ok(Reply::File {
                name: format!("titan-{label}.csv"),
                kind: "text/csv; charset=utf-8",
                body: out.into_bytes(),
            })
        }
        _ => Err("the format is csv or json".into()),
    }
}

fn observations(db: &Db) -> Answer {
    let rows =
        db.all("SELECT id, started, ends, stopped, note FROM observations ORDER BY id DESC LIMIT 20", [], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, u64>(1)?,
                r.get::<_, u64>(2)?,
                r.get::<_, Option<u64>>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
    let mut out = Vec::new();
    for (i, (id, a, b, stopped, note)) in rows.into_iter().enumerate() {
        let end = stopped.unwrap_or(b).min(now());
        let mut v = json!({ "id": id, "started": a, "ends": b, "stopped": stopped, "note": note, "running": stopped.is_none() && b > now() });
        if i < 3 {
            v["summary"] = summary(db, 60, a / 60 * 60, end)?.into();
            v["events"] = db.events(a, end, 200)?.into();
        }
        out.push(v);
    }
    done(out.into())
}
fn observe(app: &App, data: &Value) -> Answer {
    let db = app.db();
    if data["stop"] == true {
        db.run("UPDATE observations SET stopped = ?1 WHERE stopped IS NULL AND ends > ?1", [now()])?;
        return done(json!({}));
    }
    if !current_observation(&db).is_null() {
        return Err("an observation is running already".into());
    }
    let h = data["hours"].as_u64().unwrap_or(24);
    if !(1..=24).contains(&h) {
        return Err("an observation takes 1-24 hours".into());
    }
    let note: String =
        data["note"].as_str().unwrap_or_default().chars().filter(|c| !c.is_control()).take(100).collect();
    db.run("INSERT INTO observations(started, ends, note) VALUES(?1, ?2, ?3)", params![now(), now() + h * 3600, note])?;
    db.event("observation started", "", &format!("{h} hours"));
    done(json!({}))
}

// ---------------------------------------------------------------- diagnostics

async fn compat(app: &Arc<App>, node: Option<i64>) -> Answer {
    match node {
        None => {
            lock(&app.compat).0 = 0;
            done(app.compat().await)
        }
        Some(id) => {
            let o = app.hub.get(id).ok_or("the node is offline")?;
            let v = lock(&o.compat).clone();
            done(v)
        }
    }
}
/// Without the single rounds, which only the page of one test shows.
fn brief(mut v: Value) -> Value {
    for t in v["transports"].as_array_mut().into_iter().flatten() {
        t["rounds"] = Value::Null;
    }
    v
}
fn tests(db: &Db) -> Answer {
    let v = db.all("SELECT id, at, kind, subject, state, result FROM tests ORDER BY id DESC LIMIT 60", [], |r| {
        Ok(json!({ "id": r.get::<_, i64>(0)?, "at": r.get::<_, u64>(1)?, "kind": r.get::<_, String>(2)?, "subject": r.get::<_, String>(3)?,
            "state": r.get::<_, String>(4)?, "result": brief(serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default()) }))
    })?;
    done(v.into())
}
fn one_test(db: &Db, id: i64) -> Answer {
    let v = db.one("SELECT id, at, kind, subject, state, result FROM tests WHERE id = ?1", [id], |r| {
        Ok(json!({ "id": r.get::<_, i64>(0)?, "at": r.get::<_, u64>(1)?, "kind": r.get::<_, String>(2)?, "subject": r.get::<_, String>(3)?,
            "state": r.get::<_, String>(4)?, "result": serde_json::from_str::<Value>(&r.get::<_, String>(5)?).unwrap_or_default() }))
    })?;
    done(v.ok_or_else(missing)?)
}
/// Are these public ports free where they would listen, and does a service answer to
/// them on the other server?
async fn check_ports(app: &Arc<App>, data: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Check {
        tunnel: String,
        ports: String,
        bind: Option<IpAddr>,
    }
    let c: Check = body(data)?;
    let t = describe(app, &c.tunnel).await?;
    let transport: Transport = t["transport"].as_str().unwrap_or_default().parse()?;
    let maps = ports::parse(&c.ports, transport.both())?;
    let (end, _) = End::split(&c.tunnel);
    let listen: Vec<(bool, u16)> = maps.iter().map(|m| (m.udp, m.listen)).take(64).collect();
    let services: Vec<(bool, u16)> = maps.iter().map(|m| (m.udp, m.target)).take(64).collect();
    let bind = c.bind.or_else(|| t["bind"].as_str().and_then(|b| b.parse().ok()));
    let mut v = app.at(end, Op::Probe { ask: json!({ "ports": listen, "bind": bind, "alternatives": 5 }) }).await?;
    v["server"] = plan::end_name(app, end).into();
    if end == End::Here {
        let own = app.config().port;
        for p in v["ports"].as_array_mut().into_iter().flatten().filter(|p| p["port"] == own && p["protocol"] == "tcp")
        {
            (p["free"], p["reason"]) = (false.into(), "used by this panel".into());
        }
    }
    let far = match lock_far(app, &c.tunnel) {
        Some((id, _)) => app.hub.ask(id, Op::Probe { ask: json!({ "services": services }) }).await.ok(),
        None => None,
    };
    // Unknown is not the same as silent.
    v["services"] = far.map_or(Value::Null, |f| f["services"].clone());
    done(v)
}
/// Run a test in the background; its row in `tests` tells how it went.
fn start_test(
    app: &Arc<App>,
    kind: &str,
    subject: &str,
    work: impl Future<Output = Result<Value>> + Send + 'static,
) -> Answer {
    if app.tests.compare_exchange(0, 1, Relaxed, Relaxed).is_err() {
        return Err("another test is running".into());
    }
    let r = app.db().run(
        "INSERT INTO tests(at, kind, subject, state, result) VALUES(?1, ?2, ?3, 'running', 'null')",
        params![now(), kind, subject],
    );
    if let Err(e) = r {
        app.tests.store(0, Relaxed);
        return Err(e.into());
    }
    let id = app.db().0.last_insert_rowid();
    let app = app.clone();
    tokio::spawn(async move {
        let (state, v) = work.await.map_or_else(|e| ("failed", json!({ "error": e })), |v| ("done", v));
        let _ =
            app.db().run("UPDATE tests SET state = ?2, result = ?3 WHERE id = ?1", params![id, state, v.to_string()]);
        app.tests.store(0, Relaxed);
    });
    done(json!({ "id": id }))
}
fn run_diagnose(app: &Arc<App>, data: Value) -> Answer {
    let me = app.clone();
    match data["node"].as_i64() {
        Some(id) => {
            let name = node_name(&app.db(), id);
            start_test(app, "diagnose", &name, async move { me.hub.ask(id, Op::Diagnose).await })
        }
        None => start_test(app, "diagnose", "this server", async {
            tokio::task::spawn_blocking(|| diagnose::run(None, 5)).await.map_err(|e| e.to_string())?
        }),
    }
}
fn run_bench(app: &Arc<App>, data: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Bench {
        tunnel: String,
        /// Pages and scripts of older versions send a limit; there is none any more.
        #[serde(default, rename = "megabytes")]
        _megabytes: Option<u64>,
        seconds: u32,
    }
    let b: Bench = body(data)?;
    if !(1..=bench::MAX_SECS).contains(&b.seconds) {
        return Err(format!("choose 1-{} seconds", bench::MAX_SECS).into());
    }
    let req = json!({ "op": "bench", "name": b.tunnel, "seconds": b.seconds });
    start_test(app, "bench", &b.tunnel, async move {
        let v = ctl::call(&req, Duration::from_secs(400)).await?;
        if v["target"].is_object() {
            // Measured between two command lines, because both kernels carry the test.
            return Ok(
                json!({ "latency_only": true, "rtt_p50_ms": v["rtt_p50_ms"], "rtt_p95_ms": v["rtt_p95_ms"], "rtt_p99_ms": v["rtt_p99_ms"], "jitter_ms": v["jitter_ms"], "loss_percent": v["loss_percent"] }),
            );
        }
        Ok(v)
    })
}

async fn logs(app: &App, source: &str, name: Option<&str>) -> Answer {
    match source {
        "engine" => done(app.engine(json!({ "op": "logs", "name": null })).await?),
        "tunnel" => {
            let (end, name) = End::split(name.unwrap_or_default());
            done(app.at(end, Op::Logs { name: Some(name.into()) }).await?)
        }
        "node" => {
            let id = name.and_then(|n| n.parse().ok()).ok_or("the node is missing")?;
            done(app.hub.ask(id, Op::Logs { name: None }).await?)
        }
        "node-tunnel" => {
            let (id, far) = lock_far(app, name.unwrap_or_default()).ok_or("the node is offline")?;
            done(app.hub.ask(id, Op::Logs { name: Some(far) }).await?)
        }
        "events" => done(app.db().events(0, now(), 500)?.into()),
        "audit" => done(app.db().audit_log(500)?.into()),
        _ => Err(missing()),
    }
}

// ---------------------------------------------------------------- settings

fn settings(app: &App, who: &Caller) -> Answer {
    let c = app.config();
    let db = app.db();
    let mine = who.session.as_ref().map(|s| s.hash.clone()).unwrap_or_default();
    let sessions = db.all("SELECT hash, created, seen, ip, agent FROM sessions ORDER BY seen DESC", [], |r| {
        Ok(json!({ "current": r.get::<_, String>(0)? == mine, "created": r.get::<_, u64>(1)?, "seen": r.get::<_, u64>(2)?, "ip": r.get::<_, String>(3)?, "agent": r.get::<_, String>(4)? }))
    })?;
    let size = std::fs::metadata(super::db::path()).map_or(0, |m| m.len());
    done(json!({
        "user": who.who, "address": c.address, "port": c.port, "bind": c.bind, "path": c.path,
        "certificate": if c.cert.is_some() { "own" } else { "made by the panel" },
        "certificate_file": c.cert, "idle_minutes": db.idle_limit() / 60, "sessions": sessions, "database_bytes": size,
        "packages": packages(), "version": env!("CARGO_PKG_VERSION"), "arch": system::arch(), "schema": super::db::SCHEMA,
    }))
}
fn change_settings(app: &App, data: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct New {
        address: Option<String>,
        idle_minutes: Option<u64>,
    }
    let n: New = body(data)?;
    if let Some(m) = n.idle_minutes {
        if !(5..=720).contains(&m) {
            return Err("sign out after 5-720 idle minutes".into());
        }
        app.db().set_setting("idle_minutes", &m.to_string())?;
    }
    if let Some(a) = n.address {
        let a = a.trim().to_string();
        if !titan_core::mgmt::valid_host(&a) {
            return Err("this is neither an IP address nor a host name".into());
        }
        let mut c = app.config.write().map_err(|_| "configuration unavailable")?;
        let mut new = c.clone();
        new.address = a;
        check_path(&new.path)?;
        new.save()?;
        *c = new;
    }
    done(json!({}))
}
async fn password(app: &App, who: &Caller, data: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct New {
        old: String,
        new: String,
    }
    let n: New = body(data)?;
    auth::check_password_rules(&n.new)?;
    let account = app.db().account()?;
    let name = account.as_ref().map(|a| a.0.clone()).unwrap_or_default();
    let _slot = app.checking.acquire().await.map_err(|_| "busy")?;
    let (user, old, new) = (name.clone(), n.old, n.new);
    let hash = tokio::task::spawn_blocking(move || {
        if auth::verify(account, &user, &old) { auth::hash(&new).map(Some) } else { Ok(None) }
    })
    .await
    .map_err(|e| e.to_string())??;
    let Some(hash) = hash else {
        app.db().audit(&who.who, &who.ip, "password", "", "wrong password");
        return Err("the present password is wrong".into());
    };
    let db = app.db();
    db.set_account(&name, &hash)?;
    db.audit(&who.who, &who.ip, "password", "", "ok");
    done(json!({ "signed_out": true }))
}
fn end_others(app: &App, who: &Caller) -> Answer {
    let mine = who.session.as_ref().map(|s| s.hash.as_str()).unwrap_or_default();
    app.db().run("DELETE FROM sessions WHERE hash != ?1", [mine])?;
    done(json!({}))
}

#[cfg(test)]
mod tests_ {
    use super::*;
    #[test]
    fn sensitive_targets_are_named() {
        let m = ports::parse("8000=22,443,20000-20010=3300-3310/both", false).unwrap();
        assert_eq!(sensitive(&m), ["22 (SSH)", "3306 (MySQL)"]);
        assert!(sensitive(&ports::parse("22=8022", false).unwrap()).is_empty());
    }
    #[test]
    fn helpers() {
        assert_eq!(decode("tunnel%3Ahek-1+x%zz%"), "tunnel:hek-1 x%zz%");
        assert_eq!(
            (union("none", "").as_str(), union("443", "80").as_str(), union("none", "80").as_str()),
            ("", "443,80", "80")
        );
    }
}
