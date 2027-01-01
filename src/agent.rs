//! `titan-agent`: the management end of a node, in Iran or abroad. It calls the web panel, reports
//! what the engine on this server says, and carries out the few requests in
//! `mgmt::Op`. It has no listener, no web page and no database, and tunnels do not
//! depend on it.
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use titan_core::config::{Identity, Role, Secret};
use titan_core::mgmt::{self, Code, FromNode, Hello, Info, NodeConfig, Op, ToNode, Welcome};
use titan_core::{compat, ctl, diagnose, pki, reverse, sys, system};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};

const USAGE: &str = "\
Usage: titan node COMMAND

  join CODE [--force] [--no-start]
                 connect this server to the web panel that made the code;
                 refused if already joined to another panel or as another
                 role (--force moves it deliberately, tunnels keep running)
  status         is this node connected to its panel
  leave          forget the panel; tunnels keep running
  test           try the connection to the panel once
  run            the agent itself (started by systemd)";

fn path() -> PathBuf {
    ctl::config_dir().join("node.toml")
}
/// Beside `node.toml`, which older versions read as well and must understand.
fn role_path() -> PathBuf {
    ctl::config_dir().join("node.role")
}
/// Decided when this server joined; no request can change it.
fn role() -> Role {
    if system::file(role_path()) == "iran" { Role::Iran } else { Role::Foreign }
}
fn state_path() -> PathBuf {
    ctl::run_dir().join("node.state")
}
fn load() -> Result<NodeConfig, String> {
    let p = path();
    let s = std::fs::read_to_string(&p).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "this server is not joined to a panel (titan node join CODE)".to_string(),
        _ => format!("{}: {e}", p.display()),
    })?;
    toml::from_str(&s).map_err(|_| format!("{} is damaged", p.display()))
}
fn save(c: &NodeConfig) -> Result<(), String> {
    let (p, tmp) = (path(), path().with_extension("tmp"));
    let text = toml::to_string(c).map_err(|e| e.to_string())?;
    let write = || {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &p)
    };
    write().map_err(|e: std::io::Error| format!("{}: {e}", p.display()))
}
/// What is already on this server when `join` runs.
#[derive(Debug)]
enum Existing {
    None,
    Joined(NodeConfig, Role),
    /// `node.toml` is there but unusable; the text says what is wrong with it.
    Damaged(String),
}
fn existing() -> Existing {
    let p = path();
    let s = match std::fs::read_to_string(&p) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Existing::None,
        Err(e) => return Existing::Damaged(format!("{} cannot be read ({e})", p.display())),
    };
    match toml::from_str::<NodeConfig>(&s) {
        // A config whose pinned panel or own identity cannot even be decoded
        // is damaged too, however tidy the TOML looks.
        Ok(c)
            if pki::decode(&c.panel_fingerprint).is_ok_and(|fp| fp.len() == 32)
                && pki::decode(&c.identity.cert).is_ok()
                && pki::decode(&c.identity.key.0).is_ok() =>
        {
            Existing::Joined(c, role())
        }
        _ => Existing::Damaged(format!("{} is damaged", p.display())),
    }
}

/// What `join` may do, decided before anything on disk is touched. A server
/// belongs to one panel in one role: joining a second panel must not quietly
/// steal the agent (and break the first panel's tunnels), so that is refused
/// unless the move is deliberate (`--force`).
#[derive(Debug, PartialEq)]
enum JoinPlan {
    /// New identity, secret from the code: a first join, or a forced move.
    Fresh,
    /// The same panel in the same role: keep the identity the panel knows.
    /// `paired` nodes also keep having no secret; unpaired ones take the
    /// code's secret so pairing can finish.
    Keep { identity: Identity, paired: bool },
}
fn plan_join(existing: &Existing, code: &Code, force: bool) -> Result<JoinPlan, String> {
    let (old, old_role) = match existing {
        Existing::None => return Ok(JoinPlan::Fresh),
        Existing::Damaged(_) if force => return Ok(JoinPlan::Fresh),
        Existing::Damaged(what) => {
            return Err(format!(
                "{what}, so which panel this server belongs to is unknown; nothing was changed and tunnels keep \
                 running. Run 'titan node leave' first, or re-run with --force to join the new panel anyway"
            ));
        }
        Existing::Joined(c, r) => (c, *r),
    };
    let same_panel = pki::decode(&old.panel_fingerprint).is_ok_and(|fp| fp == code.fingerprint);
    let same_address = old.panel == code.host && old.port == code.port;
    if same_panel && old_role == code.role && (same_address || force) {
        // Re-joining the same panel (a repair, or its address changed and
        // --force confirmed it) keeps the identity, so the panel recognises
        // the same node and its tunnels are untouched.
        return Ok(JoinPlan::Keep { identity: old.identity.clone(), paired: old.secret.is_none() });
    }
    if force {
        return Ok(JoinPlan::Fresh);
    }
    let role = if old_role == Role::Iran { "additional Iran" } else { "foreign" };
    if same_panel && old_role == code.role {
        return Err(format!(
            "this server is already joined to this panel at {}:{} ({role} server), but the code points to {}:{}; \
             nothing was changed and tunnels keep running. If the panel has moved, re-run with --force to update \
             its address; this node keeps its identity",
            old.panel, old.port, code.host, code.port
        ));
    }
    Err(format!(
        "this server is already joined to the panel at {}:{} ({role} server); nothing was changed and its tunnels \
         keep running. A server can belong to only one panel. If it really has to move, run 'titan node leave' \
         first, or re-run with --force to move it deliberately",
        old.panel, old.port
    ))
}
/// For `status`; also tells the installer that pairing has worked.
fn note(state: &str, detail: &str) {
    let _ = std::fs::write(state_path(), json!({ "state": state, "detail": detail, "since": now() }).to_string());
}
fn now() -> u64 {
    titan_core::status::now()
}

fn info() -> Info {
    Info {
        hostname: system::hostname(),
        os: system::os().pretty,
        kernel: system::kernel(),
        arch: system::arch().into(),
        version: env!("CARGO_PKG_VERSION").into(),
        api: mgmt::API,
        role: if role() == Role::Iran { "iran" } else { "foreign" }.into(),
    }
}

enum End {
    /// Try again soon.
    Lost(String),
    /// The panel does not want this node; keep the noise low.
    Refused(String),
}

type Stream = tokio_rustls::client::TlsStream<TcpStream>;

/// Connect and be recognised.
async fn connect(c: &mut NodeConfig) -> Result<(Stream, String), End> {
    let lost = |e: String| End::Lost(e);
    let fp: [u8; 32] = pki::decode(&c.panel_fingerprint)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| End::Refused("the stored identity of the panel is damaged".into()))?;
    let tls = pki::client_tls(&c.identity, fp, mgmt::ALPN).map_err(lost)?;
    let work = async {
        let s = TcpStream::connect((c.panel.as_str(), c.port))
            .await
            .map_err(|e| lost(format!("cannot reach the panel at {}:{} ({e})", c.panel, c.port)))?;
        let _ = s.set_nodelay(true);
        reverse::tune_link(&s);
        let name = rustls::pki_types::ServerName::try_from("titan").map_err(|e| lost(e.to_string()))?;
        let mut s = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name, s)
            .await
            .map_err(|e| lost(format!("the server at {}:{} is not the panel of this node ({e})", c.panel, c.port)))?;
        let proof = match &c.secret {
            Some(secret) => {
                let own = pki::fingerprint(&pki::decode(&c.identity.cert).map_err(lost)?);
                let x = s
                    .get_ref()
                    .1
                    .export_keying_material([0; 32], pki::EXPORTER_LABEL, None)
                    .map_err(|e| lost(e.to_string()))?;
                Some(pki::prove(&mgmt::secret_key(&pki::decode(&secret.0).map_err(lost)?), &x, &own))
            }
            None => None,
        };
        mgmt::write(&mut s, &Hello { version: mgmt::VERSION, proof, info: info() })
            .await
            .map_err(|e| lost(e.to_string()))?;
        let w: Welcome = mgmt::read(&mut s, mgmt::SMALL).await.map_err(|e| lost(e.to_string()))?;
        if !w.ok {
            return Err(End::Refused(w.error));
        }
        Ok((s, w.name))
    };
    let r = tokio::time::timeout(Duration::from_secs(10), work)
        .await
        .map_err(|_| lost("the panel did not answer in time".into()))??;
    if c.secret.take().is_some() {
        save(c).map_err(lost)?;
    }
    Ok(r)
}

async fn overview() -> Value {
    match ctl::call(&json!({ "op": "overview" }), Duration::from_secs(10)).await {
        Ok(v) => v,
        Err(e) => json!({ "error": e }),
    }
}

async fn carry_out(op: Op) -> Result<Value, String> {
    if let Some(req) = op.request(role())? {
        return ctl::call(&req, op.limit()).await;
    }
    match op {
        Op::Accel { on } => {
            // A fixed program with fixed arguments; its unit has the rights this process lacks.
            let args = [if on { "enable" } else { "disable" }, "--now", "--quiet", "titan-accel"];
            let o = tokio::process::Command::new("systemctl").args(args).output().await.map_err(|e| e.to_string())?;
            if o.status.success() {
                Ok(json!({}))
            } else {
                Err("the accelerator could not be switched: see 'journalctl -u titan-accel' on the node".into())
            }
        }
        Op::Diagnose => tokio::task::spawn_blocking(|| diagnose::run(None, 5)).await.map_err(|e| e.to_string())?,
        _ => Err("not supported by this node".into()),
    }
}

/// Serve one connection until it ends.
async fn session(s: Stream) -> String {
    let (mut r, mut w) = tokio::io::split(s);
    let (tx, mut rx) = mpsc::channel::<FromNode>(16);
    let (pace_tx, mut pace) = tokio::sync::watch::channel(10u32);
    let writer = async {
        while let Some(m) = rx.recv().await {
            match tokio::time::timeout(mgmt::SILENCE, mgmt::write(&mut w, &m)).await {
                Ok(Ok(())) => {}
                _ => return "the connection to the panel broke".to_string(),
            }
        }
        String::new()
    };
    let reports = async {
        let mut load = system::Load::default();
        load.read();
        let mut round = 0u32;
        let mut accel = None;
        loop {
            let engine = overview().await;
            let present = system::file("/proc/sys/net/ipv4/tcp_available_congestion_control");
            // The full check is needed when something changed, and now and then.
            if round.is_multiple_of(60) || accel.as_ref() != Some(&present) {
                let e = engine.clone();
                let report = tokio::task::spawn_blocking(move || compat::report(Some(&e))).await.unwrap_or_default();
                accel = Some(present);
                if tx.send(FromNode::Compat { report }).await.is_err() {
                    break;
                }
            }
            round = round.wrapping_add(1);
            let rss = system::process(std::process::id()).map_or(0, |p| p.0);
            if tx.send(FromNode::Report { load: load.read(), engine, rss }).await.is_err() {
                break;
            }
            let secs = u64::from(*pace.borrow_and_update()).clamp(1, 10);
            tokio::select! { () = tokio::time::sleep(Duration::from_secs(secs)) => {}, _ = pace.changed() => {} }
        }
        "stopped".to_string()
    };
    let slots = Arc::new(Semaphore::new(8));
    let reader = async {
        loop {
            // The panel is heard at least once per half minute.
            match tokio::time::timeout(mgmt::SILENCE, mgmt::read::<ToNode>(&mut r, mgmt::LARGE)).await {
                Err(_) => return "the panel went silent".to_string(),
                Ok(Err(e)) => return format!("the connection to the panel ended ({})", e.kind()),
                Ok(Ok(ToNode::Pace { secs })) => {
                    pace_tx.send_if_modified(|p| std::mem::replace(p, secs) != secs);
                }
                Ok(Ok(ToNode::Ask { id, op })) => {
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        let _ = tx.try_send(FromNode::Answer { id, ok: false, data: "the node is busy".into() });
                        continue;
                    };
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let _slot = slot;
                        let change = op.changes();
                        let r = carry_out(op).await;
                        // The panel sees the new state before it hears that all went well.
                        if change {
                            let rss = system::process(std::process::id()).map_or(0, |p| p.0);
                            let _ =
                                tx.send(FromNode::Report { load: Value::Null, engine: overview().await, rss }).await;
                        }
                        let (ok, data) = r.map_or_else(|e| (false, e.into()), |v| (true, v));
                        let _ = tx.send(FromNode::Answer { id, ok, data }).await;
                    });
                }
            }
        }
    };
    tokio::select! { e = writer => e, e = reports => e, e = reader => e }
}

async fn run() -> Result<(), String> {
    let mut term =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
    let work = async {
        let mut attempt = 0;
        loop {
            let mut c = load()?;
            let t = std::time::Instant::now();
            let mut was_connected = false;
            let (state, why) = match connect(&mut c).await {
                Ok((s, name)) => {
                    was_connected = true;
                    note("reconnecting", &name);
                    note("connected", &name);
                    eprintln!("Connected to the panel at {}:{} as {name}", c.panel, c.port);
                    ("reconnecting", session(s).await)
                }
                Err(End::Lost(e)) => ("disconnected", e),
                Err(End::Refused(e)) => ("refused", e),
            };
            note(state, &why);
            eprintln!("{why}");
            // A connection that worked resets the delay: after a short
            // disruption the node is back in about a second, not after the
            // long wait a run of failures had built up. Tunnels never
            // depended on this connection and keep running throughout.
            if was_connected || t.elapsed() > Duration::from_secs(60) {
                attempt = 0;
            }
            let wait = if state == "refused" {
                Duration::from_secs(60)
            } else {
                reverse::backoff(attempt).min(Duration::from_secs(15))
            };
            attempt += 1;
            tokio::time::sleep(wait).await;
        }
    };
    tokio::select! { r = work => r, _ = term.recv() => { let _ = std::fs::remove_file(state_path()); Ok(()) } }
}

fn systemctl(args: &[&str]) -> bool {
    std::process::Command::new("systemctl").args(args).status().is_ok_and(|s| s.success())
}

fn command(a: &[&str]) -> Result<(), String> {
    let rt = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(2)
            .build()
            .map_err(|e| e.to_string())
    };
    match a {
        ["run"] => {
            if !sys::is_root() {
                return Err("the agent must run as root".into());
            }
            rt()?.block_on(run())
        }
        ["join", code, rest @ ..] if rest.len() <= 2 && rest.iter().all(|f| matches!(*f, "--force" | "--no-start")) => {
            let (force, no_start) = (rest.contains(&"--force"), rest.contains(&"--no-start"));
            let mut code = (*code).to_string();
            if code == "-" {
                code.clear();
                std::io::stdin().read_line(&mut code).map_err(|e| e.to_string())?;
            }
            let c = Code::decode(&code)?;
            let iran = c.role == Role::Iran;
            if iran && ctl::config_dir().join("panel.toml").exists() {
                return Err("this server runs the web panel and is an Iran server already".into());
            }
            // Decide before touching disk: a second panel must not steal a
            // node that already belongs to one (see `plan_join`).
            let before = existing();
            let plan = plan_join(&before, &c, force)?;
            let (identity, secret) = match &plan {
                JoinPlan::Fresh => (pki::generate_identity()?, Some(Secret(pki::encode(&c.secret)))),
                JoinPlan::Keep { identity, paired } => {
                    (identity.clone(), (!paired).then(|| Secret(pki::encode(&c.secret))))
                }
            };
            std::fs::create_dir_all(ctl::config_dir()).map_err(|e| e.to_string())?;
            save(&NodeConfig {
                panel: c.host.clone(),
                port: c.port,
                panel_fingerprint: pki::encode(&c.fingerprint),
                secret,
                identity,
            })?;
            std::fs::write(role_path(), if iran { "iran\n" } else { "foreign\n" }).map_err(|e| e.to_string())?;
            println!("Role   : {} server", if iran { "additional Iran" } else { "foreign" });
            println!("This node will call the panel at {}:{}.", c.host, c.port);
            match &plan {
                JoinPlan::Keep { .. } => println!("Already joined to this panel; keeping this node's identity."),
                JoinPlan::Fresh if force && !matches!(before, Existing::None) => {
                    println!("Moved from the previous panel (--force). Remove the node in that panel as well.");
                }
                JoinPlan::Fresh => {}
            }
            if !no_start {
                let _ = std::fs::remove_file(state_path());
                if !systemctl(&["enable", "--quiet", "titan-agent"]) || !systemctl(&["restart", "titan-agent"]) {
                    return Err("the agent could not be started: see 'journalctl -u titan-agent'".into());
                }
                for _ in 0..60 {
                    std::thread::sleep(Duration::from_millis(500));
                    let s: Value = serde_json::from_str(&system::file(state_path())).unwrap_or_default();
                    match s["state"].as_str() {
                        Some("connected") => {
                            println!("Connected to the panel as {}.", s["detail"].as_str().unwrap_or_default());
                            return Ok(());
                        }
                        Some("refused") => {
                            return Err(format!(
                                "the panel refused this node: {}",
                                s["detail"].as_str().unwrap_or_default()
                            ));
                        }
                        _ => {}
                    }
                }
                let s: Value = serde_json::from_str(&system::file(state_path())).unwrap_or_default();
                return Err(format!(
                    "no connection yet: {}. The agent keeps trying. If this node was refused repeatedly, the \
                     panel may ignore this server for up to 15 minutes; restarting the panel on the Iran server \
                     (systemctl restart titan-panel) clears that at once. See: titan node status",
                    s["detail"].as_str().unwrap_or("no answer")
                ));
            }
            Ok(())
        }
        [] | ["status"] => {
            let c = load()?;
            let s: Value = serde_json::from_str(&system::file(state_path())).unwrap_or_default();
            println!("Role   : {}", if role() == Role::Iran { "additional Iran server" } else { "foreign server" });
            println!("Panel  : {}:{}", c.panel, c.port);
            println!("Paired : {}", if c.secret.is_none() { "yes" } else { "not yet" });
            println!(
                "State  : {}",
                s["state"].as_str().unwrap_or("the agent is not running (systemctl start titan-agent)")
            );
            if let Some(d) = s["detail"].as_str().filter(|d| !d.is_empty()) {
                println!("Detail : {d}");
            }
            println!("Tunnels do not depend on this connection: titan list");
            Ok(())
        }
        ["test"] => {
            let c = load()?;
            if c.secret.is_some() {
                return Err("this node is not paired yet; see: titan node status".into());
            }
            match rt()?.block_on(connect(&mut c.clone())) {
                Ok((_, name)) => {
                    println!("The panel answers and knows this node as {name}.");
                    Ok(())
                }
                Err(End::Lost(e) | End::Refused(e)) => Err(e),
            }
        }
        ["leave"] => {
            systemctl(&["disable", "--now", "--quiet", "titan-agent"]);
            std::fs::remove_file(path()).map_err(|_| "this server is not joined to a panel".to_string())?;
            let _ = std::fs::remove_file(state_path());
            let _ = std::fs::remove_file(role_path());
            println!("The panel is forgotten. Tunnels keep running and are managed here again (titan).");
            println!("Remove the node in the panel as well.");
            Ok(())
        }
        ["version"] => {
            println!("titan-agent {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["help" | "--help"] => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match command(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> Identity {
        Identity { cert: "Y2VydA==".into(), key: Secret("a2V5".into()) }
    }
    /// A code from the panel whose fingerprint byte is `fp`.
    fn code(host: &str, port: u16, role: Role, fp: u8) -> Code {
        Code { fingerprint: [fp; 32], secret: [7; 32], port, host: host.into(), role }
    }
    fn joined(host: &str, port: u16, role: Role, fp: u8, paired: bool) -> Existing {
        Existing::Joined(
            NodeConfig {
                panel: host.into(),
                port,
                panel_fingerprint: pki::encode(&[fp; 32]),
                secret: (!paired).then(|| Secret(pki::encode(&[9; 32]))),
                identity: identity(),
            },
            role,
        )
    }

    #[test]
    fn fresh_join_is_ok() {
        let c = code("panel.example", 8443, Role::Foreign, 1);
        assert_eq!(plan_join(&Existing::None, &c, false).unwrap(), JoinPlan::Fresh);
        assert_eq!(plan_join(&Existing::None, &c, true).unwrap(), JoinPlan::Fresh);
    }

    #[test]
    fn same_panel_rejoin_preserves_identity() {
        let c = code("panel.example", 8443, Role::Foreign, 1);
        let paired = joined("panel.example", 8443, Role::Foreign, 1, true);
        assert_eq!(plan_join(&paired, &c, false).unwrap(), JoinPlan::Keep { identity: identity(), paired: true });
        // Not paired yet: same identity, but the plan says to take the
        // code's secret so pairing can finish.
        let unpaired = joined("panel.example", 8443, Role::Foreign, 1, false);
        assert_eq!(plan_join(&unpaired, &c, false).unwrap(), JoinPlan::Keep { identity: identity(), paired: false });
    }

    #[test]
    fn different_panel_is_refused() {
        let old = joined("one.example", 8443, Role::Foreign, 1, true);
        // Another panel entirely.
        let e = plan_join(&old, &code("two.example", 8443, Role::Foreign, 2), false).unwrap_err();
        assert!(e.contains("one.example:8443"), "{e}");
        assert!(e.contains("titan node leave") && e.contains("--force"), "{e}");
        // Same address, but a different panel identity behind it.
        assert!(plan_join(&old, &code("one.example", 8443, Role::Foreign, 2), false).is_err());
        // Same panel identity at a new address: refused until confirmed.
        let e = plan_join(&old, &code("moved.example", 8443, Role::Foreign, 1), false).unwrap_err();
        assert!(e.contains("one.example:8443") && e.contains("moved.example:8443"), "{e}");
        assert!(e.contains("--force"), "{e}");
        // A different port counts as a different address too.
        assert!(plan_join(&old, &code("one.example", 9443, Role::Foreign, 1), false).is_err());
    }

    #[test]
    fn different_role_is_refused() {
        let old = joined("panel.example", 8443, Role::Foreign, 1, true);
        let e = plan_join(&old, &code("panel.example", 8443, Role::Iran, 1), false).unwrap_err();
        assert!(e.contains("foreign server"), "{e}");
        assert!(e.contains("titan node leave") && e.contains("--force"), "{e}");
        let old = joined("panel.example", 8443, Role::Iran, 1, true);
        assert!(plan_join(&old, &code("panel.example", 8443, Role::Foreign, 1), false).is_err());
    }

    #[test]
    fn force_overrides() {
        let old = joined("one.example", 8443, Role::Foreign, 1, true);
        // Deliberate move to another panel, or to another role: fresh start.
        assert_eq!(plan_join(&old, &code("two.example", 8443, Role::Foreign, 2), true).unwrap(), JoinPlan::Fresh);
        assert_eq!(plan_join(&old, &code("one.example", 8443, Role::Iran, 1), true).unwrap(), JoinPlan::Fresh);
        // The same panel at a new address: identity (and pairing) survive.
        assert_eq!(
            plan_join(&old, &code("moved.example", 9443, Role::Foreign, 1), true).unwrap(),
            JoinPlan::Keep { identity: identity(), paired: true }
        );
    }

    #[test]
    fn damaged_is_refused_without_force() {
        let old = Existing::Damaged("/etc/titan/node.toml is damaged".into());
        let c = code("panel.example", 8443, Role::Foreign, 1);
        let e = plan_join(&old, &c, false).unwrap_err();
        assert!(e.contains("damaged"), "{e}");
        assert!(e.contains("titan node leave") && e.contains("--force"), "{e}");
        assert_eq!(plan_join(&old, &c, true).unwrap(), JoinPlan::Fresh);
    }
}
