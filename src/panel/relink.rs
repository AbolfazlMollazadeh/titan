//! Which node holds the other half of a tunnel.
//!
//! Halves of a reverse tunnel know each other's certificate, so the panel recognises them
//! by that alone. GRE and its relatives have none: a tunnel of that kind that was not made
//! in this panel (by hand, by an older version, or before its server joined again) has
//! nothing but addresses to go by, and those prove nothing. So the node, whose identity its
//! certificate has shown, gets a fresh key over its own connection to the panel and offers
//! it inside its half of the tunnel. If the Iran server finds that key at the far end, the
//! two belong together.
use super::api::{Refusal, Reply};
use super::app::{App, End, lock};
use super::db::Result;
use super::plan::{end_name, lab_key, random_u16};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use titan_core::config::{Cidr, Role};
use titan_core::mgmt::Op;

/// Name of the far half where it differs from the near one, by key of the tunnel.
pub fn far_key(tunnel: &str) -> String {
    format!("far:{tunnel}")
}
/// Between two attempts of the panel itself for one tunnel.
const AGAIN: Duration = Duration::from_secs(180);

/// Halves that could belong to `t`: same protocol, the same two inner addresses the other
/// way round. A reason to ask, not an answer.
pub fn candidates<'a>(t: &Value, tunnels: impl Iterator<Item = &'a Value>) -> Vec<String> {
    let ip = |v: &Value| v.as_str().and_then(|a| a.parse::<Cidr>().map(|c| c.ip).or_else(|_| a.parse()).ok());
    let ends = |t: &Value| ip(&t["address"]).zip(ip(&t["peer_address"]));
    let Some((own, peer)): Option<(IpAddr, IpAddr)> = ends(t) else { return vec![] };
    tunnels
        .filter(|x| x["role"] == "foreign" && x["temporary"] != true && x["transport"] == t["transport"])
        .filter(|x| ends(x) == Some((peer, own)))
        .filter_map(|x| x["name"].as_str().map(String::from))
        .collect()
}
fn on_node(app: &App, node: i64, t: &Value) -> Vec<String> {
    let Some(o) = app.hub.get(node).filter(|o| o.role == Role::Foreign) else { return vec![] };
    let e = lock(&o.engine);
    candidates(t, e["tunnels"].as_array().into_iter().flatten())
}

/// Does the tunnel really lead to this half? `Err` = it does not, or that could not be seen.
async fn prove(app: &App, iran: End, name: &str, node: i64, far: &str) -> Result<()> {
    if let End::Node(id) = iran
        && app.hub.get(id).is_none_or(|o| o.api < 3)
    {
        return Err(format!("{} runs an older version of TITAN, which cannot check it", end_name(app, iran)));
    }
    let (key, id) = (lab_key(), format!("link-{node}-{}-{}", random_u16(), random_u16()));
    let foreign = End::Node(node);
    let s = app.at(foreign, Op::LabServe { name: far.into(), key: key.clone(), id: id.clone(), ttl: 30 }).await?;
    let port = s["port"].as_u64().and_then(|p| u16::try_from(p).ok()).ok_or("the check could not start")?;
    let r = app.at(iran, Op::LabProve { name: name.into(), port, key, id }).await;
    let _ = app.at(foreign, Op::LabStop { name: far.into() }).await;
    r.map(drop)
}

fn save(app: &App, key: &str, node: i64, far: &str) -> Result<()> {
    let db = app.db();
    db.run(
        "INSERT INTO links(tunnel, node) VALUES(?1, ?2) ON CONFLICT(tunnel) DO UPDATE SET node = ?2, sync = 0",
        params![key, node],
    )?;
    // Linked only now: it was made outside the panel (CLI/menu), which records
    // its own tunnels at creation.
    db.run("INSERT OR IGNORE INTO settings VALUES(?1, 'cli')", [format!("origin:{key}")])?;
    if far == End::split(key).1 {
        db.run("DELETE FROM settings WHERE key = ?1", [far_key(key)])?;
    } else {
        db.set_setting(&far_key(key), far)?;
    }
    drop(db);
    app.poke.notify_one();
    Ok(())
}
fn row(app: &App, key: &str) -> Option<Value> {
    app.snapshot()["tunnels"].as_array()?.iter().find(|t| t["id"] == key).cloned()
}

/// Find the far half of a tunnel that has none in the live state. Returns node and name.
pub async fn find(app: &Arc<App>, key: &str) -> Result<(i64, String)> {
    let t = row(app, key).ok_or("no such tunnel")?;
    if t["direct"] != true {
        // The certificates decide, and no node online has the matching one.
        return Err(match t["node"]["name"].as_str() {
            Some(n) if t["node"]["online"] != true => format!("the foreign server {n} is offline"),
            Some(n) => format!("{n} does not have its half of this tunnel any more"),
            None => "the foreign server of this tunnel has not joined this panel, or is offline".into(),
        });
    }
    if t["state"] != "connected" {
        return Err("the tunnel is not connected, so its foreign server cannot be checked".into());
    }
    let mut last = None;
    for id in app.hub.all().into_keys() {
        for far in on_node(app, id, &t) {
            let (iran, name) = End::split(key);
            match prove(app, iran, name, id, &far).await {
                Ok(()) => {
                    save(app, key, id, &far)?;
                    // The name first: it needs the database, too.
                    let who = end_name(app, End::Node(id));
                    app.db().event("tunnel linked", key, &format!("{who}, verified"));
                    return Ok((id, far));
                }
                Err(e) => last = Some(format!("{}: {e}", end_name(app, End::Node(id)))),
            }
        }
    }
    Err(match last {
        Some(e) => format!("the foreign server of this tunnel could not be verified ({e}); choose it with Link node"),
        None => "no node that is online has the other half of this tunnel; join its foreign server, or choose it with \
                 Link node"
            .into(),
    })
}

/// Repairs what can be repaired without anybody: called with the tunnels that lack their
/// other half although a node has one that fits.
pub fn heal(app: &Arc<App>, open: Vec<String>) {
    let due: Vec<String> = {
        let mut m = lock(&app.relinks);
        m.retain(|_, t| t.elapsed() < AGAIN);
        open.into_iter().filter(|k| !m.contains_key(k)).collect()
    };
    if due.is_empty() || app.tests.load(Relaxed) != 0 {
        return;
    }
    lock(&app.relinks).extend(due.iter().map(|k| (k.clone(), Instant::now())));
    let app = app.clone();
    tokio::spawn(async move {
        for k in due {
            // Shares the test service of the tunnel with tests; these come first.
            if app.tests.load(Relaxed) == 0 {
                let _one = app.change.lock().await;
                let _ = find(&app, &k).await;
            }
        }
    });
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    node: i64,
    /// Name on the node; needed only if several fit.
    tunnel: Option<String>,
    #[serde(default)]
    confirm: bool,
}
/// The administrator says which node it is. What can be verified is verified; the rest
/// needs an explicit confirmation.
pub async fn link(app: &Arc<App>, key: &str, l: Link) -> std::result::Result<Value, Refusal> {
    let t = row(app, key).ok_or("no such tunnel")?;
    if t["direct"] != true {
        return Err("the two halves of this protocol recognise each other by their certificates; nothing can be \
                    chosen. If the foreign server lost its half, make a new pairing token"
            .into());
    }
    let o = app.hub.get(l.node).ok_or("this node is offline; it must be connected to be linked")?;
    let who = end_name(app, End::Node(l.node));
    if o.role != Role::Foreign {
        return Err(format!("{who} is not a foreign server").into());
    }
    let fit = on_node(app, l.node, &t);
    let far = match (&l.tunnel, &fit[..]) {
        (Some(n), _) if fit.contains(n) => n.clone(),
        (None, [one]) => one.clone(),
        (None, [_, _, ..]) => return Err(format!("several tunnels on {who} fit: {}; name one", fit.join(", ")).into()),
        _ => {
            return Err(format!(
                "{who} has no {} tunnel between {} and {}",
                t["transport"].as_str().unwrap_or("such"),
                t["peer_address"].as_str().unwrap_or("?"),
                t["address"].as_str().unwrap_or("?")
            )
            .into());
        }
    };
    if app.tests.load(Relaxed) != 0 {
        return Err("a test is running; wait for its end".into());
    }
    let (iran, name) = End::split(key);
    let old = matches!(iran, End::Node(id) if app.hub.get(id).is_some_and(|o| o.api < 3));
    let _one = app.change.lock().await;
    let verified = if t["state"] == "connected" && !old {
        prove(app, iran, name, l.node, &far)
            .await
            .map_err(|e| Refusal::from(format!("the tunnel does not lead to {who} ({e}); nothing was changed")))?;
        true
    } else if l.confirm {
        false
    } else {
        let why = if old { "its Iran server runs an older version" } else { "the tunnel is not connected" };
        return Err(Refusal {
            code: 409,
            text: format!("{who} cannot be verified now, because {why}"),
            confirm: Some(json!({ "node": who, "tunnel": far })),
            plan: None,
        });
    };
    save(app, key, l.node, &far)?;
    Ok(json!({ "node": l.node, "tunnel": far, "verified": verified }))
}
/// For requests of the pages.
pub async fn answer(app: &Arc<App>, key: &str, data: Value) -> std::result::Result<Reply, Refusal> {
    let l = serde_json::from_value(data).map_err(|e| format!("invalid request: {e}"))?;
    Ok(Reply::Json(link(app, key, l).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_mirrored_half_is_a_candidate() {
        let t = json!({ "transport": "gre", "address": "10.9.0.1/30", "peer_address": "10.9.0.2" });
        let half = |n: &str, tr: &str, a: &str, p: &str, role: &str| json!({ "name": n, "transport": tr, "address": a, "peer_address": p, "role": role });
        let all = [
            half("yes", "gre", "10.9.0.2/30", "10.9.0.1", "foreign"),
            half("other", "gre", "10.9.0.6/30", "10.9.0.5", "foreign"),
            half("kind", "ipip", "10.9.0.2/30", "10.9.0.1", "foreign"),
            half("same", "gre", "10.9.0.1/30", "10.9.0.2", "foreign"),
            half("iran", "gre", "10.9.0.2/30", "10.9.0.1", "iran"),
        ];
        assert_eq!(candidates(&t, all.iter()), ["yes"]);
        assert!(candidates(&json!({ "transport": "gre" }), all.iter()).is_empty());
    }
}
