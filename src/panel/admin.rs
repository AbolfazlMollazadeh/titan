//! What the panel offers beyond tunnels and ports: settings and services of a server,
//! source addresses, checks of a tunnel, and the way from an old kind of tunnel to a new one.
use super::api::{Refusal, Reply, check_forward, far_name};
use super::app::{App, End, lock};
use super::plan::{self, Want, build, remember};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use titan_core::catalog;
use titan_core::config::Transport;
use titan_core::mgmt::{self, Op};
use titan_core::{host, ports};

type Answer = std::result::Result<Reply, Refusal>;
fn done(v: Value) -> Answer {
    Ok(Reply::Json(v))
}
fn body<T: serde::de::DeserializeOwned>(v: Value) -> std::result::Result<T, Refusal> {
    serde_json::from_value(v).map_err(|e| format!("invalid request: {e}").into())
}

/// The nine methods, also while no node is online.
pub fn catalog() -> Value {
    json!({
        "methods": catalog::all().map(catalog::Method::describe).collect::<Vec<_>>(),
        "profiles": ["throughput", "gaming", "throughput-gaming"], "modes": ["normal", "strong", "max"],
        "engines": ["titan", "nftables", "haproxy"],
    })
}
/// For programs that manage this panel.
pub fn info(app: &App) -> Value {
    let s = app.snapshot();
    json!({ "program": "TITAN TUNNEL", "version": env!("CARGO_PKG_VERSION"), "api": mgmt::API, "hostname": s["hostname"],
        "engine": s["engine"]["version"], "uptime": s["server"]["uptime"] })
}
pub fn health(app: &App) -> Value {
    let s = app.snapshot();
    let count = |k: &str, f: &dyn Fn(&Value) -> bool| s[k].as_array().map_or(0, |a| a.iter().filter(|x| f(x)).count());
    json!({
        "ok": s["engine"]["up"] == true, "engine": s["engine"]["up"], "at": s["at"],
        "tunnels": { "all": count("tunnels", &|_| true), "enabled": count("tunnels", &|t| t["enabled"] == true),
            "connected": count("tunnels", &|t| t["state"] == "connected") },
        "nodes": { "all": count("nodes", &|_| true), "online": count("nodes", &|n| n["online"] == true) },
        "attention": s["attention"],
    })
}
/// The license page: nothing here needs one, and no program of others is attached.
pub fn license() -> Value {
    json!({ "required": false, "adapter": Value::Null, "state": "Not needed",
        "text": "TITAN is complete without a license. No official engine of another vendor is attached to it." })
}

/// Settings and services of one server; 0 is this one.
pub async fn system(app: &App, id: i64, data: Value) -> Answer {
    let ask = if data.is_null() { json!({ "do": "look" }) } else { data };
    // Checked here as well: a node would only say that it does not understand.
    let _: host::Ask = body(ask.clone())?;
    done(app.at(End::of(id), Op::System { ask }).await?)
}
pub async fn capabilities(app: &App, id: i64) -> Answer {
    done(app.at(End::of(id), Op::Capabilities).await?)
}
pub async fn audit(app: &App, id: i64) -> Answer {
    done(app.at(End::of(id), Op::Audit).await?)
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Half {
    Iran,
    Foreign,
}
fn end_of(app: &App, key: &str, h: &Half) -> std::result::Result<(End, String), Refusal> {
    let (iran, name) = End::split(key);
    Ok(match h {
        Half::Iran => (iran, name.into()),
        Half::Foreign => far_name(app, key).map(|(id, n)| (End::Node(id), n)).ok_or("the foreign server is offline")?,
    })
}
pub async fn pool(app: &Arc<App>, key: &str, data: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pool {
        end: Half,
        #[serde(default)]
        add: String,
        #[serde(default)]
        remove: Vec<IpAddr>,
        #[serde(default)]
        replace: Vec<(IpAddr, IpAddr)>,
    }
    let p: Pool = body(data)?;
    let _one = app.change.lock().await;
    let (end, name) = end_of(app, key, &p.end)?;
    done(app.at(end, Op::Pool { name, add: p.add, remove: p.remove, replace: p.replace }).await?)
}
pub async fn ping(app: &App, key: &str, data: Value) -> Answer {
    let (end, name) = End::split(key);
    let count = data["count"].as_u64().unwrap_or(10).min(100) as u32;
    done(app.at(end, Op::Ping { name: name.into(), count }).await?)
}
pub async fn boot(app: &App, key: &str, data: Value) -> Answer {
    let on = data["on"].as_bool().ok_or("on or off?")?;
    let (end, name) = End::split(key);
    app.at(end, Op::Boot { name: name.into(), on }).await?;
    let far = match far_name(app, key) {
        Some((id, name)) => app.hub.ask(id, Op::Boot { name, on }).await.err(),
        None => Some("it is offline; its half keeps its setting".into()),
    };
    done(json!({ "note": far.map(|e| format!("on the node: {e}")) }))
}
/// iperf3 between the two ends, each for this one test only.
pub async fn iperf(app: &App, key: &str, data: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Test {
        #[serde(default = "five")]
        seconds: u32,
        #[serde(default = "one")]
        streams: u8,
        #[serde(default)]
        udp: bool,
        #[serde(default)]
        down: bool,
    }
    fn five() -> u32 {
        5
    }
    fn one() -> u8 {
        1
    }
    let t: Test = body(data)?;
    if app.tests.load(std::sync::atomic::Ordering::Relaxed) != 0 {
        return Err("another test is running; two at once would disturb each other".into());
    }
    let (iran, name) = End::split(key);
    let (id, far) = far_name(app, key).ok_or("the foreign server is offline")?;
    let op = |name: String, serve| Op::Iperf {
        name,
        serve,
        seconds: t.seconds,
        streams: t.streams,
        udp: t.udp,
        down: t.down,
    };
    app.hub.ask(id, op(far, true)).await.map_err(|e| format!("on the foreign server: {e}"))?;
    done(app.at(iran, op(name.into(), false)).await?)
}

/// From one kind of tunnel to another. The old one is only stopped, never converted.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Move {
    to: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    engine: String,
    /// Only say what would happen.
    #[serde(default)]
    dry: bool,
}
fn origin(new: &str) -> String {
    format!("migrated:{new}")
}
/// Rules of `t` as they have to be written for a tunnel of kind `to`: with their protocol.
fn carried(t: &Value, from: Transport) -> std::result::Result<Vec<Value>, Refusal> {
    let mut out = Vec::new();
    for r in t["rules"].as_array().into_iter().flatten() {
        let ports = titan_core::rules::normal(r["ports"].as_str().unwrap_or_default(), from.both())?;
        out.push(json!({ "do": "add", "name": r["name"], "description": r["description"].as_str().unwrap_or_default(),
            "ports": ports, "enabled": r["enabled"] }));
    }
    Ok(out)
}
fn setting(t: &Value, k: &str) -> Option<String> {
    let v = t["settings"].as_array()?.iter().find(|s| s[0] == k)?[1].as_str()?;
    (!v.is_empty() && v != "auto" && v != "none").then(|| v.to_string())
}
async fn wait_up(app: &App, ends: [(End, &str); 2], limit: Duration) -> std::result::Result<(), String> {
    let t = Instant::now();
    loop {
        let ask = |n: &str| Op::Status { name: n.into() };
        let (a, b) = tokio::join!(app.at(ends[0].0, ask(ends[0].1)), app.at(ends[1].0, ask(ends[1].1)));
        let (a, b) = (a?, b?);
        if a["status"]["state"] == "connected" && b["status"]["state"] == "connected" {
            return Ok(());
        }
        if t.elapsed() > limit {
            let m = [&a, &b].iter().find_map(|v| v["status"]["message"].as_str().filter(|m| !m.is_empty()));
            return Err(format!(
                "no connection within {} seconds{}",
                limit.as_secs(),
                m.map(|m| format!(": {m}")).unwrap_or_default()
            ));
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
}

pub async fn migrate(app: &Arc<App>, key: &str, data: Value) -> Answer {
    let m: Move = body(data)?;
    let _one = app.change.lock().await;
    let (iran, name) = End::split(key);
    let t = app.at(iran, Op::Status { name: name.into() }).await?;
    if t["role"] != "iran" {
        return Err("only tunnels whose Iran end this panel manages can be moved".into());
    }
    let from: Transport = t["transport"].as_str().unwrap_or_default().parse()?;
    if let Some(b) = t["balancers"].as_array().and_then(|b| b.first()).and_then(Value::as_str) {
        return Err(format!("{name} belongs to balancer {b}; take it out there first").into());
    }
    let (node, far) = far_name(app, key).ok_or("the foreign server of this tunnel is offline")?;
    let foreign = End::Node(node);
    let there = app.at(foreign, Op::Status { name: far.clone() }).await?;
    let rules = carried(&t, from)?;
    let mut w = Want::between(iran.id(), node, &m.to);
    let label: String = name.chars().take(28).collect();
    (w.mode, w.engine) = (m.mode, m.engine);
    w.name = if m.name.is_empty() { format!("{label}-new") } else { m.name };
    w.bind = setting(&t, "bind").and_then(|b| b.parse().ok());
    w.target_host = setting(&there, "target_host").and_then(|b| b.parse().ok());
    if catalog::Method::find(&m.to).ok().and_then(|m| m.transport).is_some_and(Transport::is_vip) {
        w.mode.clear();
    }
    let p = plan::plan(app, &w).await?;
    let to = p.transport;
    let mut notes = vec![
        "Connections of users that are open now end when the ports move; new ones use the new tunnel.".to_string(),
        format!("{name} is stopped, not deleted. Going back starts it again with its ports."),
    ];
    if to.is_direct() && !from.is_direct() {
        notes.push(
            "The new tunnel needs both servers to reach each other directly; the old one needed only the way to Iran."
                .into(),
        );
    }
    let encrypted = p.report["method"]["encrypted"] == true;
    if !encrypted && t["encrypted"] != false {
        notes.push("The new method does not encrypt. Only traffic that is encrypted itself is protected.".into());
    }
    let have =
        rules.iter().filter(|r| r["enabled"] == true).filter_map(|r| r["ports"].as_str()).collect::<Vec<_>>().join(",");
    let mut report = p.report.clone();
    report["migration"] = json!({ "from": { "id": key, "name": name, "transport": from.name(), "display": t["display"] },
        "to": { "name": p.name, "transport": to.name() }, "rules": rules, "notes": notes });
    if w.engine == "haproxy" && ports::parse(&have, false).is_ok_and(|l| l.iter().any(|m| m.udp)) {
        return Err("HAProxy carries TCP only, and this tunnel has UDP ports".into());
    }
    if m.dry {
        return done(report);
    }
    if let Some(x) = p.problems.first() {
        let text = format!("{}: {}", x["server"].as_str().unwrap_or(""), x["text"].as_str().unwrap_or(""));
        return Err(Refusal { code: 400, text, confirm: None, plan: Some(report) });
    }
    check_forward(app, iran, &have, to, true)?;
    // First the new way, next to the old one. Until it carries data, nothing else happens.
    build(app, &p, None, true, "").await?;
    let new = iran.key(&p.name);
    let drop_new = || async {
        let del = |e| app.at(e, Op::Delete { name: p.name.clone() });
        let (a, b) = tokio::join!(del(iran), del(foreign));
        a.is_ok() && b.is_ok()
    };
    if let Err(e) = wait_up(app, [(iran, &p.name), (foreign, &p.name)], Duration::from_secs(30)).await {
        let clean = drop_new().await;
        let note = if clean { "it was removed again" } else { "a part of it could not be removed" };
        return Err(format!("the new tunnel: {e}; {note}, and {name} was not touched").into());
    }
    remember(app, &new, node)?;
    // Now the ports. The old tunnel must let go of them first.
    let stop = |e: End, n: &str| app.at(e, Op::Stop { name: n.into(), once: false });
    let start = |e: End, n: &str| app.at(e, Op::Start { name: n.into(), once: false });
    let was_on = t["enabled"] == true || t["status"]["state"] != "stopped";
    let work = async {
        if let Some(targets) = ports::parse(&have, false).ok().map(|m| ports::targets(&m)) {
            let changes = vec![("allow_ports".to_string(), targets)];
            app.at(foreign, Op::Set { name: p.name.clone(), changes }).await?;
        }
        stop(iran, name).await?;
        if !rules.is_empty() {
            app.at(iran, Op::Rules { name: p.name.clone(), changes: rules.clone(), dry: false }).await?;
        }
        wait_up(app, [(iran, &p.name), (foreign, &p.name)], Duration::from_secs(15)).await
    };
    if let Err(e) = work.await {
        let clean = drop_new().await;
        let back = !was_on || start(iran, name).await.is_ok();
        app.db().run("DELETE FROM links WHERE tunnel = ?1", [&new])?;
        let note = match (clean, back) {
            (true, true) => format!("the new tunnel was removed and {name} runs as before"),
            (false, true) => format!("{name} runs as before; a part of the new tunnel could not be removed"),
            _ => format!("{name} could not be started again; start it in Tunnels"),
        };
        return Err(format!("{e}; {note}").into());
    }
    let _ = stop(foreign, &far).await;
    app.db().set_setting(&origin(&new), key)?;
    done(json!({ "id": new, "name": p.name, "from": key }))
}

/// Back to the tunnel that `migrate` has stopped.
pub async fn go_back(app: &Arc<App>, key: &str) -> Answer {
    let old: String = app
        .db()
        .one("SELECT value FROM settings WHERE key = ?1", [origin(key)], |r| r.get(0))?
        .ok_or("this tunnel did not replace another one")?;
    let _one = app.change.lock().await;
    let ((iran, name), (_, was)) = (End::split(key), End::split(&old));
    let (node, far) = far_name(app, key).ok_or("the foreign server of this tunnel is offline")?;
    app.at(iran, Op::Status { name: was.into() }).await.map_err(|_| format!("{was} does not exist any more"))?;
    let far_old = far_name(app, &old).map_or_else(|| was.to_string(), |f| f.1);
    let set = |e: End, n: &str, on: bool| {
        let name = n.to_string();
        app.at(e, if on { Op::Start { name, once: false } } else { Op::Stop { name, once: false } })
    };
    set(iran, name, false).await?;
    let there = set(End::Node(node), &far_old, true).await;
    if let Err(e) = match there {
        Ok(_) => set(iran, was, true).await,
        Err(e) => Err(e),
    } {
        let _ = set(iran, name, true).await;
        return Err(format!("{was} could not be started: {e}; {name} runs again").into());
    }
    let _ = set(End::Node(node), &far, false).await;
    app.db().run("DELETE FROM settings WHERE key = ?1", [origin(key)])?;
    done(json!({ "id": old, "stopped": key }))
}
pub fn operations(app: &App) -> Value {
    let made: Vec<Value> = lock(&app.made).iter().map(|(o, v)| json!({ "operation": o, "result": v })).collect();
    json!({ "created": made, "test": lock(&app.job).clone(), "log": app.db().audit_log(50).unwrap_or_default() })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rules_keep_their_protocol() {
        let t = json!({ "rules": [{ "id": 1, "name": "web", "ports": "443", "enabled": true }, { "id": 2, "name": "", "ports": "53=5353/udp", "enabled": false }] });
        let r = carried(&t, Transport::Hekaton).unwrap();
        assert_eq!(
            (&r[0]["ports"], &r[1]["ports"], &r[1]["enabled"]),
            (&json!("443/both"), &json!("53=5353/udp"), &json!(false))
        );
        assert_eq!(carried(&t, Transport::Tcpmux).unwrap()[0]["ports"], "443/tcp");
    }
    #[test]
    fn the_list_is_complete_without_any_server() {
        let c = catalog();
        assert_eq!(c["methods"].as_array().unwrap().len(), 15);
        assert!(license()["required"] == false);
    }
}
