//! Nodes: who may connect, who is connected, and questions to them.
use super::app::{App, lock};
use super::db::Result;
use rusqlite::params;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use titan_core::config::Role;
use titan_core::mgmt::{self, FromNode, Hello, Op, ToNode, Welcome};
use titan_core::{pki, status::now};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

type Waiting = HashMap<u64, oneshot::Sender<Result<Value>>>;

pub struct Online {
    tx: mpsc::Sender<ToNode>,
    waiting: Mutex<Waiting>,
    pub address: IpAddr,
    pub role: Role,
    /// `mgmt::API` of the node.
    pub api: u32,
    pub since: u64,
    pub seen: AtomicU64,
    /// Load, engine overview, compatibility report, memory of the agent.
    pub load: Mutex<Value>,
    pub engine: Mutex<Value>,
    pub compat: Mutex<Value>,
    pub rss: AtomicU64,
    end: CancellationToken,
}

#[derive(Default)]
pub struct Hub {
    online: Mutex<HashMap<i64, Arc<Online>>>,
    next: AtomicU64,
}
impl Hub {
    pub fn get(&self, id: i64) -> Option<Arc<Online>> {
        lock(&self.online).get(&id).cloned()
    }
    pub fn all(&self) -> HashMap<i64, Arc<Online>> {
        lock(&self.online).clone()
    }
    pub fn pace(&self, secs: u32) {
        for o in self.all().values() {
            let _ = o.tx.try_send(ToNode::Pace { secs });
        }
    }
    pub async fn ask(&self, id: i64, op: Op) -> Result<Value> {
        let limit = op.limit().as_secs() + 5;
        let o = self.get(id).ok_or("the node is offline")?;
        // An older node would end the connection over a request it does not know.
        if o.api < op.needs() {
            return Err("Upgrade required: this server runs an older version of TITAN (Nodes, Update)".into());
        }
        let n = self.next.fetch_add(1, Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&o.waiting).insert(n, tx);
        // Sending counts too: a full queue to a stuck node must not wait for ever.
        let r = tokio::time::timeout(Duration::from_secs(limit), async {
            o.tx.send(ToNode::Ask { id: n, op }).await.map_err(|_| "the node is offline".to_string())?;
            rx.await.map_err(|_| "the node disconnected".to_string())?
        })
        .await
        .map_err(|_| "the node did not answer in time".to_string())?;
        lock(&o.waiting).remove(&n);
        r
    }
    /// End the connection of a node that was revoked or removed.
    pub fn drop_node(&self, id: i64) {
        if let Some(o) = lock(&self.online).remove(&id) {
            o.end.cancel();
        }
    }
}

/// Names of tunnels are short; names of nodes may be a little longer.
pub fn check_node_name(n: &str) -> Result<()> {
    let ok = (1..=32).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b" -_.".contains(&b))
        && n.trim() == n;
    if ok { Ok(()) } else { Err("a node name has 1-32 characters: letters, digits, space, - _ .".into()) }
}

/// Decide who this is. Registers a node that shows a valid one-time secret.
fn recognise(app: &App, h: &Hello, fp: [u8; 32], exporter: &[u8; 32], ip: IpAddr) -> Result<(i64, String, Role)> {
    if h.version != mgmt::VERSION {
        return Err("the node runs an incompatible version of TITAN".into());
    }
    let (db, f) = (app.db(), pki::encode(&fp));
    let known = db.one("SELECT id, name, revoked, role FROM nodes WHERE fingerprint = ?1", [&f], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?, r.get::<_, String>(3)?))
    })?;
    let info = serde_json::to_string(&h.info).unwrap_or_default();
    match known {
        Some((_, _, true, _)) => return Err("this node was revoked in the panel".into()),
        Some((id, name, false, role)) => {
            // Both sides must agree: what a node may be asked depends on it.
            if (role == "iran") != (h.info.role == "iran") {
                return Err("the role of this node has changed; remove it in the panel and join it again".into());
            }
            db.run(
                "UPDATE nodes SET seen = ?2, address = ?3, info = ?4 WHERE id = ?1",
                params![id, now(), ip.to_string(), info],
            )?;
            return Ok((id, name, role_of(&role)));
        }
        None => {}
    }
    let proof = h.proof.as_ref().ok_or("this node is not known to the panel; join it with a new code")?;
    let open = db.all(
        "SELECT id, key, name, role FROM enrollments WHERE node IS NULL AND purpose = 'join' AND expires >= ?1",
        [now()],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)),
    )?;
    let hit = open
        .into_iter()
        .find(|(_, key, _, _)| pki::decode(key).is_ok_and(|k| pki::check_proof(&k, exporter, &fp, proof)));
    let (eid, _, name, role) = hit.ok_or("the join code is wrong, used or expired; make a new one in the panel")?;
    if (role == "iran") != (h.info.role == "iran") {
        return Err("this code was made for the other group of servers".into());
    }
    db.run(
        "INSERT INTO nodes(name, fingerprint, created, seen, address, info, role) VALUES(?1, ?2, ?3, ?3, ?4, ?5, ?6)",
        params![name, f, now(), ip.to_string(), info, role],
    )
    .map_err(|_| "a node with this name exists already; make a new code with another name".to_string())?;
    let id = db.0.last_insert_rowid();
    // The secret is used up; what was stored of it is overwritten.
    db.run("UPDATE enrollments SET node = ?2, key = '', code = '' WHERE id = ?1", params![eid, id])?;
    db.audit(&name, &ip.to_string(), "node joined", &h.info.hostname, "ok");
    Ok((id, name, role_of(&role)))
}
fn role_of(s: &str) -> Role {
    if s == "iran" { Role::Iran } else { Role::Foreign }
}

/// Serve one connection of a node, from the TLS handshake on.
pub async fn serve(app: Arc<App>, s: tokio_rustls::server::TlsStream<TcpStream>, addr: SocketAddr) {
    let ip = addr.ip().to_canonical();
    let mut s = s;
    let greeting = async {
        let c = s.get_ref().1;
        let x = c.export_keying_material([0; 32], pki::EXPORTER_LABEL, None).ok()?;
        let fp = pki::fingerprint(c.peer_certificates()?.first()?);
        let h: Hello = mgmt::read(&mut s, mgmt::SMALL).await.ok()?;
        let r = recognise(&app, &h, fp, &x, ip);
        // Not counted as a failed attempt: nobody guesses a key of 256 bits, but a node that was
        // removed keeps calling, and would lock its server out of joining again.
        if r.is_ok() {
            lock(&app.gate).good(ip);
        }
        if let Err(e) = &r {
            eprintln!("Node refused from {ip}: {e}");
        }
        let (ok, error, name) = match &r {
            Ok((_, n, _)) => (true, String::new(), n.clone()),
            Err(e) => (false, e.clone(), String::new()),
        };
        mgmt::write(&mut s, &Welcome { ok, error, name }).await.ok()?;
        r.ok().map(|r| (r, h.info.api))
    };
    let Ok(Some(((id, name, role), api))) = tokio::time::timeout(Duration::from_secs(15), greeting).await else {
        return;
    };
    let (tx, mut rx) = mpsc::channel(32);
    let me = Arc::new(Online {
        tx,
        waiting: Mutex::default(),
        address: ip,
        role,
        api,
        since: now(),
        seen: AtomicU64::new(now()),
        load: Mutex::default(),
        engine: Mutex::default(),
        compat: Mutex::default(),
        rss: AtomicU64::new(0),
        end: CancellationToken::new(),
    });
    if let Some(old) = lock(&app.hub.online).insert(id, me.clone()) {
        old.end.cancel();
    } else {
        app.db().event("node online", &name, &ip.to_string());
    }
    let (mut r, mut w) = tokio::io::split(s);
    let writer = async {
        loop {
            // Also a sign of life for the node.
            let m = match tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
                Ok(Some(m)) => m,
                Ok(None) => return,
                Err(_) => ToNode::Pace { secs: super::live::pace(&app) },
            };
            match tokio::time::timeout(mgmt::SILENCE, mgmt::write(&mut w, &m)).await {
                Ok(Ok(())) => {}
                _ => return,
            }
        }
    };
    let reader = async {
        let mut first = true;
        while let Ok(Ok(m)) = tokio::time::timeout(mgmt::SILENCE, mgmt::read::<FromNode>(&mut r, mgmt::LARGE)).await {
            me.seen.store(now(), Relaxed);
            match m {
                FromNode::Report { load, engine, rss } => {
                    if !load.is_null() {
                        *lock(&me.load) = load;
                    }
                    *lock(&me.engine) = engine;
                    me.rss.store(rss, Relaxed);
                    if std::mem::take(&mut first) {
                        app.poke.notify_one();
                        let app = app.clone();
                        tokio::spawn(async move { super::api::catch_up(&app, id).await });
                    }
                }
                FromNode::Compat { report } => *lock(&me.compat) = report,
                FromNode::Answer { id, ok, data } => {
                    if let Some(tx) = lock(&me.waiting).remove(&id) {
                        let _ =
                            tx.send(if ok { Ok(data) } else { Err(data.as_str().unwrap_or("unknown error").into()) });
                    }
                }
            }
        }
    };
    let _ = me.tx.try_send(ToNode::Pace { secs: super::live::pace(&app) });
    tokio::select! { () = writer => {}, () = reader => {}, () = me.end.cancelled() => {} }
    lock(&me.waiting).clear();
    let gone = {
        let mut o = lock(&app.hub.online);
        let mine = o.get(&id).is_some_and(|x| Arc::ptr_eq(x, &me));
        if mine {
            o.remove(&id);
        }
        mine
    };
    if gone {
        let db = app.db();
        let _ = db.run("UPDATE nodes SET seen = ?2 WHERE id = ?1", params![id, now()]);
        db.event("node offline", &name, "tunnels do not depend on this connection");
        drop(db);
        app.poke.notify_one();
    }
}

/// Everything known about the nodes, for the page and the CLI.
pub fn list(app: &App) -> Result<Vec<Value>> {
    let rows = app.db().all(
        "SELECT id, name, created, seen, address, info, revoked, role FROM nodes ORDER BY name",
        [],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                json!({
                    "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "created": r.get::<_, u64>(2)?,
                    "seen": r.get::<_, u64>(3)?, "address": r.get::<_, String>(4)?,
                    "info": serde_json::from_str::<Value>(&r.get::<_, String>(5)?).unwrap_or_default(),
                    "revoked": r.get::<_, bool>(6)?, "role": r.get::<_, String>(7)?, "online": false,
                }),
            ))
        },
    )?;
    let on = app.hub.all();
    let add = |(id, mut v): (i64, Value)| {
        // Seen recently but not connected: a disruption, not a dead node.
        v["reconnecting"] = (now().saturating_sub(v["seen"].as_u64().unwrap_or(0)) < 180).into();
        if let Some(o) = on.get(&id) {
            v["reconnecting"] = false.into();
            let e = lock(&o.engine);
            v["online"] = true.into();
            v["since"] = o.since.into();
            v["seen"] = o.seen.load(Relaxed).into();
            v["address"] = o.address.to_string().into();
            v["api"] = o.api.into();
            v["load"] = lock(&o.load).clone();
            v["agent_rss"] = o.rss.load(Relaxed).into();
            v["engine"] = json!({ "error": e["error"], "version": e["version"], "rss": e["rss"], "started": e["started"], "cpu_ticks": e["cpu_ticks"] });
            v["tunnels"] = e["tunnels"].as_array().cloned().unwrap_or_default().into();
            v["balancers"] = e["balancers"].clone();
            v["accel"] = lock(&o.compat)["state"].clone();
        }
        v
    };
    Ok(rows.into_iter().map(add).collect())
}
