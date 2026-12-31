//! `titan-panel`: the web panel. Runs on one Iran server, beside the engine and
//! not inside it: tunnels carry on when the panel stops, restarts or fails.
#![recursion_limit = "256"]

mod admin;
mod advise;
mod api;
mod app;
mod auth;
mod backup;
mod compare;
mod db;
mod http;
mod hub;
mod live;
mod plan;
mod relink;
mod score;
mod tests;

use app::{App, Config, check_path};
use db::{Db, Result};
use serde_json::{Value, json};
use std::io::{BufRead, IsTerminal, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use titan_core::status::timestamp;
use titan_core::{ctl, discover, mgmt, pki, sys, system};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::{Notify, Semaphore, watch};

const USAGE: &str = "\
Usage: titan panel COMMAND

  setup [OPTIONS]        set the panel up, or change it (asks for what is missing)
        --port N --user NAME --password-stdin --path TEXT --address HOST
        --bind IP --cert FILE --key FILE --yes
  status                 address, certificate, memory
  password               new password; signs everybody out
  start | stop | restart tunnels are not affected
  tunnels                all tunnels of the panel with their servers
  tunnel add IRAN FOREIGN PROTOCOL [--name N] [--port N] [--ports 443,8080=80]
                         create a tunnel on both servers (IRAN 0 = this server)
  test IRAN FOREIGN [--full] [--protocols LIST] [--seconds N] [--port N] [--dry]
                         compare the protocols between two servers; --dry only plans
  speed TUNNEL [--seconds N]
  link TUNNEL NODE [--yes]
                         say which node is the foreign server of a direct tunnel
  mtu TUNNEL [--set N]   check the MTU; --set changes it on both ends and verifies
  tests [cancel]         test results, or stop the running test
  observe [start [HOURS] | stop]
  export FILE.csv|FILE.json [HOURS]
  remove                 stop the panel and delete its data; tunnels stay

Usage: titan node COMMAND        (on the server with the panel)

  list                   nodes and whether they are connected
  add NAME [--iran]      one-time command that sets up a foreign, or an additional Iran server
  update NAME            command that updates the software of a node
  revoke NAME            refuse this node from now on
  remove NAME            forget it (--force: although tunnels lead to it)";

fn socket() -> PathBuf {
    std::env::var_os("TITAN_PANEL_RUN").map_or_else(|| "/run/titan-panel".into(), PathBuf::from).join("panel.sock")
}

// ---------------------------------------------------------------- service

/// Bytes in one TCP segment of the panel: fits paths of 1280 bytes, and IPv6.
const SEGMENT: u32 = 1200;

async fn listen(c: &Config) -> Result<TcpListener> {
    let any = |v6| if v6 { "::".parse().expect("constant") } else { std::net::IpAddr::from([0, 0, 0, 0]) };
    let first = c.bind.unwrap_or(any(true));
    let bind = |a: std::net::IpAddr| {
        let s = socket2::Socket::new(
            socket2::Domain::for_address((a, c.port).into()),
            socket2::Type::STREAM.nonblocking().cloexec(),
            None,
        )?;
        if a.is_ipv6() {
            s.set_only_v6(c.bind.is_some())?;
        }
        s.set_reuse_address(true)?;
        // On some long paths large packets vanish without a word: a node looks online and
        // no long answer ever arrives. Small segments, both ways, cost next to nothing here.
        let _ = s.set_tcp_mss(SEGMENT);
        s.bind(&std::net::SocketAddr::new(a, c.port).into())?;
        s.listen(256)?;
        TcpListener::from_std(s.into())
    };
    let r = match bind(first) {
        Err(e) if c.bind.is_none() && matches!(e.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)) => {
            bind(any(false))
        }
        r => r,
    };
    r.map_err(|e| format!("port {}: {e}", c.port))
}

async fn serve() -> Result<()> {
    if !sys::is_root() {
        return Err("the panel must run as root".into());
    }
    let c = Config::load()?;
    check_path(&c.path)?;
    let db = Db::open(&db::path())?;
    // A test that was running when the panel stopped has no result.
    db.run("UPDATE tests SET state = 'failed', result = '{\"error\":\"interrupted\"}' WHERE state = 'running'", [])?;
    let (tls, pin) = http::web_tls(&c)?;
    let l = listen(&c).await?;
    let app = Arc::new(App {
        node_tls: Arc::new(http::node_tls(&c)?),
        web_tls: RwLock::new(Arc::new(tls)),
        pin: RwLock::new(pin),
        config: RwLock::new(c.clone()),
        db: Mutex::new(db),
        gate: Mutex::default(),
        checking: Semaphore::new(1),
        hub: hub::Hub::default(),
        local: std::sync::Mutex::default(),
        job: std::sync::Mutex::default(),
        job_stop: std::sync::Mutex::default(),
        made: std::sync::Mutex::default(),
        queue: std::sync::Mutex::default(),
        live: watch::Sender::new(Arc::new(json!({ "loading": true }))),
        viewers: 0.into(),
        poke: Notify::new(),
        compat: Mutex::default(),
        tests: 0.into(),
        relinks: Mutex::default(),
        change: tokio::sync::Mutex::new(()),
    });
    let path = socket();
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
    }
    let _ = std::fs::remove_file(&path);
    let local = UnixListener::bind(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    tokio::spawn(live::run(app.clone()));
    tokio::spawn(http::serve(app.clone(), l));
    tokio::spawn(renew(app.clone()));
    if let Some(p) = std::env::var_os("NOTIFY_SOCKET")
        && let Ok(s) = std::os::unix::net::UnixDatagram::unbound()
    {
        let _ = s.send_to(b"READY=1", p);
    }
    eprintln!("Panel {} listening on port {}", env!("CARGO_PKG_VERSION"), c.port);
    let mut term =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
    loop {
        tokio::select! {
            s = local.accept() => if let Ok((s, _)) = s { tokio::spawn(answer_local(app.clone(), s)); },
            _ = term.recv() => break,
        }
    }
    let _ = std::fs::remove_file(&path);
    let _ = app.db().0.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    Ok(())
}

/// Certificates change while the panel runs: yours when your tool renews it, the
/// panel's own a month before it ends.
async fn renew(app: Arc<App>) {
    let stamp = |c: &Config| c.cert.as_ref().and_then(|p| std::fs::metadata(p).ok()?.modified().ok());
    let mut seen = stamp(&app.config());
    loop {
        tokio::time::sleep(Duration::from_secs(600)).await;
        let c = app.config();
        let t = stamp(&c);
        if t == seen {
            continue;
        }
        seen = t;
        match http::web_tls(&c) {
            Ok((tls, pin)) => {
                if let (Ok(mut a), Ok(mut b)) = (app.web_tls.write(), app.pin.write()) {
                    (*a, *b) = (Arc::new(tls), pin);
                }
                eprintln!("New certificate loaded");
            }
            Err(e) => eprintln!("The new certificate cannot be used: {e}"),
        }
    }
}

/// The command line of root on this server uses the same requests as the pages.
async fn answer_local(app: Arc<App>, s: UnixStream) {
    if !s.peer_cred().is_ok_and(|c| c.uid() == 0) {
        return;
    }
    let (r, mut w) = s.into_split();
    let mut line = String::new();
    if BufReader::new(r.take(64 << 10)).read_line(&mut line).await.is_err() {
        return;
    }
    let v: Value = serde_json::from_str(&line).unwrap_or_default();
    let who = api::Caller { who: "root (command line)".into(), ip: String::new(), session: None };
    let path = v["path"].as_str().unwrap_or_default();
    let segments: Vec<&str> = path.split('/').collect();
    let (m, q) = (v["method"].as_str().unwrap_or("GET"), v["query"].as_str().unwrap_or_default());
    let out = match api::route(&app, &who, m, &segments, q, v["body"].clone()).await {
        Ok(api::Reply::Json(d)) => json!({ "ok": true, "data": d }),
        Ok(api::Reply::File { body, .. }) => json!({ "ok": true, "data": String::from_utf8_lossy(&body) }),
        Err(e) => json!({ "ok": false, "error": e.text }),
    };
    let _ = w.write_all(format!("{out}\n").as_bytes()).await;
}

fn ask(method: &str, path: &str, query: &str, body: Value) -> Result<Value> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let s = UnixStream::connect(socket()).await.map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => "root privileges required".to_string(),
            _ => "the panel is not running (titan panel start)".into(),
        })?;
        let (r, mut w) = s.into_split();
        let q = json!({ "method": method, "path": path, "query": query, "body": body });
        w.write_all(format!("{q}\n").as_bytes()).await.map_err(|e| e.to_string())?;
        let mut line = String::new();
        BufReader::new(r).read_line(&mut line).await.map_err(|e| e.to_string())?;
        ctl::answer(&line).map_err(|e| e.replace("engine", "panel"))
    })
}

// ---------------------------------------------------------------- command line

fn color(code: &str, s: &str) -> String {
    let on = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    if on { format!("\x1b[{code}m{s}\x1b[0m") } else { s.into() }
}
fn good(s: &str) {
    println!("  {} {s}", color("32", "✓"));
}
fn warn(s: &str) {
    println!("  {} {s}", color("33", "!"));
}
fn prompt(label: &str, default: &str) -> Result<String> {
    if default.is_empty() {
        print!("  {} {label}: ", color("38;5;117", "›"));
    } else {
        print!("  {} {label} [{default}]: ", color("38;5;117", "›"));
    }
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut s = String::new();
    if std::io::stdin().lock().read_line(&mut s).map_err(|e| e.to_string())? == 0 {
        println!();
        return Err("cancelled; nothing was changed".into());
    }
    let s = s.trim();
    Ok(if s.is_empty() { default.into() } else { s.into() })
}
/// Ask until the answer is acceptable.
fn until(label: &str, default: &str, check: impl Fn(&str) -> Result<()>) -> Result<String> {
    loop {
        let v = prompt(label, default)?;
        match check(&v) {
            Ok(()) => return Ok(v),
            Err(e) => println!("  {} {e}", color("31", "✗")),
        }
    }
}
/// Without showing it, if this is a terminal.
fn secret(label: &str) -> Result<String> {
    let tty = std::io::stdin().is_terminal();
    let stty = |a: &str| tty && Command::new("stty").arg(a).status().is_ok_and(|s| s.success());
    let hidden = stty("-echo");
    let r = prompt(label, "");
    if hidden {
        stty("echo");
        println!();
    }
    r
}
fn free_port(p: u16, own: Option<u16>) -> Result<()> {
    if Some(p) == own {
        return Ok(());
    }
    if p == 0 {
        return Err("a port is a number from 1 to 65535".into());
    }
    match std::net::TcpListener::bind(("::", p)).or_else(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse { Err(e) } else { std::net::TcpListener::bind(("0.0.0.0", p)) }
    }) {
        Ok(_) => Ok(()),
        Err(_) => {
            Err(format!("port {p} is in use by another program of this server; it is left alone. Choose another port"))
        }
    }
}
fn random_port() -> u16 {
    loop {
        let mut b = [0u8; 2];
        pki::random(&mut b);
        let p = 20000 + u16::from_ne_bytes(b) % 40000;
        if free_port(p, None).is_ok() {
            return p;
        }
    }
}

#[derive(Default)]
struct Options {
    port: Option<u16>,
    user: Option<String>,
    password: Option<String>,
    path: Option<String>,
    address: Option<String>,
    bind: Option<std::net::IpAddr>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    yes: bool,
}
fn options(a: &[&str]) -> Result<Options> {
    let mut o = Options::default();
    let mut it = a.iter();
    while let Some(k) = it.next() {
        if *k == "--yes" {
            o.yes = true;
            continue;
        }
        if *k == "--password-stdin" {
            let mut s = String::new();
            std::io::stdin().read_line(&mut s).map_err(|e| e.to_string())?;
            o.password = Some(s.trim_end_matches(['\r', '\n']).into());
            continue;
        }
        let v = it.next().ok_or_else(|| format!("{k} needs a value"))?.to_string();
        let bad = |_| format!("invalid value for {k}");
        match *k {
            "--port" => o.port = Some(v.parse().map_err(|_| "a port is a number from 1 to 65535")?),
            "--user" => o.user = Some(v),
            "--path" => o.path = Some(v),
            "--address" => o.address = Some(v),
            "--bind" => o.bind = Some(v.parse().map_err(bad)?),
            "--cert" => o.cert = Some(v.into()),
            "--key" => o.key = Some(v.into()),
            _ => return Err(format!("unknown option {k}")),
        }
    }
    Ok(o)
}

#[allow(clippy::too_many_lines, reason = "one conversation from top to bottom")]
fn setup(a: &[&str]) -> Result<()> {
    if !sys::is_root() {
        return Err("run as root".into());
    }
    let o = options(a)?;
    let old = Config::load().ok();
    let ask = !o.yes && std::io::stdin().is_terminal() || std::env::var_os("TITAN_ASK").is_some();
    println!("\n{}", color("38;5;117", "WEB PANEL"));
    let found = discover::default_endpoint(false).or_else(|_| discover::default_endpoint(true)).ok();
    let detected = found.as_ref().map(|e| e.local.to_string()).unwrap_or_default();
    if o.address.is_none() && found.is_some_and(|e| e.private) {
        warn("this server has a private address; enter its public one if browsers and nodes come from outside");
    }
    let host =
        |h: &str| if mgmt::valid_host(h) { Ok(()) } else { Err("enter an IP address or a domain name".to_string()) };
    let address = match (&o.address, &old) {
        (Some(a), _) => a.clone(),
        (None, c) => {
            let d = c.as_ref().map_or(detected, |c| c.address.clone());
            if ask { until("Address of this server (IP or domain)", &d, host)? } else { d }
        }
    };
    host(&address)?;
    let own = old.as_ref().map(|c| c.port);
    let check = |p: &str| {
        p.parse().map_err(|_| "a port is a number from 1 to 65535".to_string()).and_then(|p| free_port(p, own))
    };
    let port = match o.port {
        Some(p) => p,
        None => {
            let d = own.unwrap_or_else(random_port).to_string();
            let v = if ask { until("Panel port", &d, check)? } else { d };
            v.parse().map_err(|_| "invalid port")?
        }
    };
    check(&port.to_string())?;
    let mut data = Db::open(&db::path())?;
    let account = data.account()?;
    let user = match (&o.user, &account) {
        (Some(u), _) => u.clone(),
        (None, a) => {
            let d = a.as_ref().map_or("admin".to_string(), |a| a.0.clone());
            if ask { until("User name", &d, auth::check_name)? } else { d }
        }
    };
    auth::check_name(&user)?;
    let mut made = None;
    let password = match (&o.password, &account) {
        (Some(p), _) => Some(p.clone()),
        (None, a) if ask => loop {
            let hint = if a.is_some() {
                "Password (Enter keeps the present one)"
            } else {
                "Password (Enter makes a strong one)"
            };
            let p = secret(hint)?;
            if p.is_empty() {
                break if a.is_some() {
                    None
                } else {
                    made = Some(auth::random_text(15));
                    made.clone()
                };
            }
            if let Err(e) = auth::check_password_rules(&p) {
                println!("  {} {e}", color("31", "✗"));
                continue;
            }
            if secret("The same again")? == p {
                break Some(p);
            }
            println!("  {} the two are different", color("31", "✗"));
        },
        (None, Some(_)) => None,
        (None, None) => {
            made = Some(auth::random_text(15));
            made.clone()
        }
    };
    if let Some(p) = password.as_ref().filter(|_| made.is_none()) {
        auth::check_password_rules(p)?;
    }
    let path = match (&o.path, &old) {
        (Some(p), _) => p.trim_matches('/').to_string(),
        (None, c) => {
            let d = c.as_ref().map_or_else(|| auth::random_text(9), |c| c.path.clone());
            if ask {
                until("Secret path", &d, |p| check_path(p.trim_matches('/')))?.trim_matches('/').into()
            } else {
                d
            }
        }
    };
    check_path(&path)?;
    // Certificate: the panel's own unless you name files.
    let (mut cert, mut key) = match (&o.cert, &o.key) {
        (Some(c), Some(k)) => (Some(c.clone()), Some(k.clone())),
        (None, None) => old.as_ref().map_or((None, None), |c| (c.cert.clone(), c.key.clone())),
        _ => return Err("--cert and --key belong together".into()),
    };
    if ask && o.cert.is_none() {
        println!("  Certificate:");
        println!("    1. Made by the panel (browsers show a warning once)");
        println!("    2. Files of your own, for example from certbot");
        let d = if cert.is_some() { "2" } else { "1" };
        let c = until("Certificate", d, |v| if v == "1" || v == "2" { Ok(()) } else { Err("enter 1 or 2".into()) })?;
        if c == "2" {
            let exists =
                |p: &str| if std::path::Path::new(p).is_file() { Ok(()) } else { Err(format!("{p} does not exist")) };
            let guess = |f: &str| {
                let p = format!("/etc/letsencrypt/live/{address}/{f}");
                if exists(&p).is_ok() { p } else { String::new() }
            };
            let old = |p: &Option<PathBuf>, f: &str| p.as_ref().map_or_else(|| guess(f), |p| p.display().to_string());
            cert = Some(until("Certificate file (full chain, PEM)", &old(&cert, "fullchain.pem"), exists)?.into());
            key = Some(until("Key file (PEM)", &old(&key, "privkey.pem"), exists)?.into());
        } else {
            (cert, key) = (None, None);
        }
    }
    if ask {
        println!("\n  Address  : https://{}:{port}/{path}/", app::host_in_url(&address));
        println!("  User     : {user}");
        println!("  Cert.    : {}", cert.as_ref().map_or("made by the panel".into(), |c| c.display().to_string()));
        let a = prompt("Apply this? (Y/n)", "")?;
        if !matches!(a.to_lowercase().as_str(), "" | "y" | "yes") {
            return Err("cancelled; nothing was changed".into());
        }
    }
    let c = Config {
        port,
        bind: o.bind.or(old.as_ref().and_then(|c| c.bind)),
        path,
        address: address.clone(),
        cert,
        key,
        // Nodes know the panel by this; it never changes by itself.
        identity: old.as_ref().map_or_else(pki::generate_identity, |c| Ok(c.identity.clone()))?,
    };
    if c.cert.is_none()
        && (old.as_ref().is_none_or(|o| o.address != address || o.cert.is_some()) || http::web_tls(&c).is_err())
    {
        http::make_certificate(&address)?;
        good("certificate made");
    }
    http::web_tls(&c)?;
    c.save()?;
    if let Some(p) = &password {
        data.set_account(&user, &auth::hash(p)?)?;
    } else if account.as_ref().is_some_and(|a| a.0 != user) {
        let hash = account.map(|a| a.1).unwrap_or_default();
        data.set_account(&user, &hash)?;
    }
    data.audit("root (command line)", "", "panel set up", "", "ok");
    data.0.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").map_err(|e| e.to_string())?;
    drop(std::mem::replace(&mut data.0, rusqlite::Connection::open_in_memory().map_err(|e| e.to_string())?));
    good("configuration saved");
    if std::env::var_os("TITAN_NO_START").is_none() {
        systemctl(&["enable", "--quiet", "titan-panel"])?;
        systemctl(&["restart", "titan-panel"])?;
        ask_state()?;
        good("panel is running and answers");
    }
    println!("\n  {}", color("38;5;117", "OPEN THE PANEL"));
    println!("  Address  : {}", c.url());
    println!("  User     : {user}");
    match (&made, &password) {
        (Some(p), _) => {
            println!("  Password : {p}");
            warn("write the password down now; it is not shown again");
        }
        (None, Some(_)) => println!("  Password : the one you entered"),
        _ => println!("  Password : unchanged"),
    }
    if c.cert.is_none() {
        warn("the browser warns once, because the certificate is the panel's own. Its SHA-256 fingerprint:");
        println!("    {}", fingerprint(&c)?);
    }
    println!("  If a firewall is active on this server, open TCP port {port}. TITAN does not change it.");
    Ok(())
}
fn fingerprint(c: &Config) -> Result<String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let f = c.cert.clone().unwrap_or_else(|| ctl::config_dir().join("panel/cert.pem"));
    let der = CertificateDer::from_pem_file(&f).map_err(|e| format!("{}: {e}", f.display()))?;
    Ok(pki::fingerprint(&der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}
fn ask_state() -> Result<()> {
    for _ in 0..50 {
        if ask("GET", "state", "", Value::Null).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err("the panel does not answer: see 'journalctl -u titan-panel'".into())
}
fn systemctl(a: &[&str]) -> Result<()> {
    if Command::new("systemctl").args(a).status().is_ok_and(|s| s.success()) {
        Ok(())
    } else {
        Err(format!("systemctl {} failed: see 'journalctl -u titan-panel'", a[0]))
    }
}

fn status() -> Result<()> {
    let c = Config::load()?;
    println!("Address     : {}", c.url());
    println!("Certificate : {}", c.cert.as_ref().map_or("made by the panel".into(), |p| p.display().to_string()));
    println!("Fingerprint : {}", fingerprint(&c)?);
    match ask("GET", "state", "", Value::Null) {
        Ok(s) => {
            println!("State       : {}", color("32", "running"));
            println!("Memory      : {:.1} MB", s["panel"]["rss"].as_f64().unwrap_or(0.0) / 1e6);
            let on = s["nodes"].as_array().map_or(0, |n| n.iter().filter(|n| n["online"] == true).count());
            println!("Nodes       : {on} of {} connected", s["nodes"].as_array().map_or(0, Vec::len));
            if !s["observation"].is_null() {
                println!("Observation : until {}", timestamp(s["observation"]["ends"].as_u64().unwrap_or(0)));
            }
        }
        Err(e) => println!("State       : {}", color("31", &e)),
    }
    Ok(())
}

fn node_id(name: &str) -> Result<i64> {
    let s = ask("GET", "state", "", Value::Null)?;
    let n = s["nodes"]
        .as_array()
        .and_then(|n| n.iter().find(|n| n["name"] == name || n["id"].as_i64() == name.parse().ok()));
    n.and_then(|n| n["id"].as_i64()).ok_or_else(|| format!("no node named {name}"))
}
fn show_command(v: &Value, what: &str) {
    println!("\nRun this on that server, as root, within 30 minutes{what}:\n");
    println!("  {}\n", v["command"].as_str().unwrap_or_default());
    let have: Vec<_> = v["packages"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if have.is_empty() {
        warn(
            "no node package is stored on this server, so the command cannot install anything; use the archive on the node instead",
        );
    }
    if let Some(c) = v["code"].as_str() {
        println!("If TITAN is installed there already: titan node join {c}\n");
    }
}

fn node(a: &[&str], json_out: bool) -> Result<()> {
    match a {
        [] | ["list"] => {
            let s = ask("GET", "state", "", Value::Null)?;
            if json_out {
                println!("{}", s["nodes"]);
                return Ok(());
            }
            let n = s["nodes"].as_array().cloned().unwrap_or_default();
            if n.is_empty() {
                println!("No nodes. Add one: titan node add NAME");
                return Ok(());
            }
            println!(
                "{:<5}{:<20}{:<9}{:<11}{:<18}{:<9}{:<26}Kernel",
                "No.", "Name", "Role", "State", "Address", "Tunnels", "Accelerator"
            );
            for n in n {
                let t = |v: &Value| v.as_str().unwrap_or("-").to_string();
                let state = if n["revoked"] == true {
                    "revoked"
                } else if n["online"] == true {
                    "connected"
                } else {
                    "offline"
                };
                println!(
                    "{:<5}{:<20}{:<9}{state:<11}{:<18}{:<9}{:<26}{}",
                    n["id"].to_string(),
                    t(&n["name"]),
                    t(&n["role"]),
                    t(&n["address"]),
                    n["tunnel_count"].to_string(),
                    t(&n["accel"]),
                    t(&n["info"]["kernel"])
                );
            }
            Ok(())
        }
        ["add", name @ ..] if !name.is_empty() => {
            // --iran: an additional Iran server; without it a foreign one.
            let role = if name.contains(&"--iran") { "iran" } else { "foreign" };
            let name: Vec<&str> = name.iter().copied().filter(|a| !matches!(*a, "--iran" | "--foreign")).collect();
            let v = ask("POST", "nodes", "", json!({ "name": name.join(" "), "role": role }))?;
            if json_out {
                println!("{v}");
            } else {
                show_command(&v, "; it works once");
            }
            Ok(())
        }
        ["update", name] => {
            let v = ask("GET", &format!("nodes/{}/command", node_id(name)?), "", Value::Null)?;
            show_command(&v, "; the pairing and all tunnels are kept");
            Ok(())
        }
        ["revoke", name] => {
            ask("POST", &format!("nodes/{}/revoke", node_id(name)?), "", Value::Null)?;
            println!("The panel refuses {name} from now on. Tunnels to it keep running until you delete them.");
            Ok(())
        }
        ["remove", name, rest @ ..] => {
            let force = rest == ["--force"];
            ask("POST", &format!("nodes/{}/remove", node_id(name)?), "", json!({ "force": force }))?;
            println!("{name} removed.");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn command(a: &[&str], json_out: bool) -> Result<()> {
    match a {
        ["serve"] => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads(4)
                .thread_keep_alive(Duration::from_secs(5))
                .build()
                .map_err(|e| e.to_string())?;
            let r = rt.block_on(serve());
            rt.shutdown_timeout(Duration::from_secs(1));
            r
        }
        ["setup", rest @ ..] => setup(rest),
        ["status"] => status(),
        ["password"] => {
            let d = Db::open(&db::path())?;
            let (user, _) = d.account()?.ok_or("the web panel is not set up (titan panel setup)")?;
            let p = secret("New password")?;
            auth::check_password_rules(&p)?;
            if std::io::stdin().is_terminal() && secret("The same again")? != p {
                return Err("the two are different; nothing was changed".into());
            }
            d.set_account(&user, &auth::hash(&p)?)?;
            d.audit("root (command line)", "", "password", "", "ok");
            println!("Password changed. Everybody is signed out.");
            Ok(())
        }
        [x @ ("start" | "stop" | "restart")] => {
            systemctl(&[x, "titan-panel"])?;
            if *x != "stop" {
                ask_state()?;
            }
            println!("Panel: {x} done. Tunnels were not touched.");
            Ok(())
        }
        [x @ ("tunnels" | "tunnel" | "test" | "speed" | "link" | "mtu" | "tests"), rest @ ..] => {
            tests::command(x, rest, json_out)
        }
        ["observe"] => {
            let s = ask("GET", "state", "", Value::Null)?;
            let o = &s["observation"];
            if o.is_null() {
                println!("No observation is running. Start one: titan panel observe start 24");
            } else {
                println!(
                    "Running since {}, until {}.",
                    timestamp(o["started"].as_u64().unwrap_or(0)),
                    timestamp(o["ends"].as_u64().unwrap_or(0))
                );
            }
            Ok(())
        }
        ["observe", "start", h @ ..] if h.len() <= 1 => {
            let h: u64 = h.first().map_or(Ok(24), |h| h.parse()).map_err(|_| "hours: 1-24")?;
            ask("POST", "observations", "", json!({ "hours": h }))?;
            println!("Observing for {h} hours. Nothing is sent for it: only real traffic is recorded.");
            Ok(())
        }
        ["observe", "stop"] => {
            ask("POST", "observations", "", json!({ "stop": true }))?;
            println!("Observation ended. Export it: titan panel export FILE.json");
            Ok(())
        }
        ["export", file, h @ ..] if h.len() <= 1 => {
            let format = if file.ends_with(".json") {
                "json"
            } else if file.ends_with(".csv") {
                "csv"
            } else {
                return Err("the file name must end in .csv or .json".into());
            };
            let h = h.first().unwrap_or(&"24");
            let v = ask("GET", "export", &format!("format={format}&hours={h}"), Value::Null)?;
            let text = v.as_str().unwrap_or_default();
            app::write_private(&PathBuf::from(file), text.as_bytes())?;
            println!("{file}: {} bytes", text.len());
            Ok(())
        }
        // A consistent copy for backups, also while the panel runs.
        ["copy", file] => db::copy(&db::connect(&db::path())?, &PathBuf::from(file)),
        ["schema"] => {
            println!("{}", db::SCHEMA);
            Ok(())
        }
        // For a return to an older version, whose program does not know newer data.
        ["migrate", v] => {
            let want = v.parse().map_err(|_| "a version is a number")?;
            let f = db::path();
            if !f.exists() {
                return Ok(());
            }
            db::migrate(&mut db::connect(&f)?, &f, want)?;
            println!("The panel database has version {want}. A copy of the one before is beside it.");
            Ok(())
        }
        ["remove"] => {
            let _ = systemctl(&["disable", "--now", "--quiet", "titan-panel"]);
            for p in [Config::file(), ctl::config_dir().join("panel/cert.pem"), ctl::config_dir().join("panel/key.pem")]
            {
                let _ = std::fs::remove_file(p);
            }
            let _ = std::fs::remove_dir(ctl::config_dir().join("panel"));
            let copies = (1..=db::SCHEMA).map(|v| format!(".v{v}.bak"));
            for s in ["", "-wal", "-shm"].map(String::from).into_iter().chain(copies) {
                let _ = std::fs::remove_file(format!("{}{s}", db::path().display()));
            }
            println!("The panel and its data are gone. Tunnels keep running (titan list).");
            Ok(())
        }
        ["node", rest @ ..] => node(rest, json_out),
        ["version"] => {
            println!("titan-panel {} on {}", env!("CARGO_PKG_VERSION"), system::arch());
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
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let n = args.len();
    args.retain(|a| a != "--json");
    let json_out = args.len() != n;
    match command(&args.iter().map(String::as_str).collect::<Vec<_>>(), json_out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", color("31", &format!("Error: {e}")));
            ExitCode::FAILURE
        }
    }
}
