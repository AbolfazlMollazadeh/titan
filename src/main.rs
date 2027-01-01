#![deny(unsafe_code)]
//! TITAN TUNNEL - single executable: engine, management CLI and menu launcher.
mod more;
use titan_core::ctl::{config_dir, run_dir};
use titan_core::options::{SpoofMethod, parse_spoof_ips};
use titan_core::*;

use serde_json::{Map, Value, json};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const USAGE: &str = "\
Usage: titan [COMMAND]

  (no command)                 interactive menu
  list | status NAME           show tunnels (--json for machine output)
  methods                      all protocols (Reverse, Direct, VIP), and which of them work on this server
  create OPTIONS               create a tunnel (see docs/CLI.md); --dry only shows what would be used
                               Spoof: titan create --transport ip.spoof --role iran --remote PEER_IP --forward 443 \\
                                 --set spoof_ips=IP --set peer_spoof_ips=IP [--set spoof_method=udp|tcp|icmp|ipip|gre|esp]
                                 (prints the command for the foreign server, with the two lists swapped)
  set NAME KEY=VALUE...        edit; restores the old settings on failure
  settings NAME                editable settings
  config NAME                  stored settings and what is in effect, without keys
  start|stop NAME [--once]     --once: now only, the next boot of the server is not affected
  restart NAME
  boot NAME on|off             start it with the server or not
  delete NAME
  token NAME                   new pairing token (Iran server)
  bench NAME [--seconds N]     measure the tunnel for N seconds in each direction (10)
             [--serve]         direct tunnel: answer one benchmark of the peer
             [--cc NAME]       direct tunnel: TCP congestion control of the test
  monitor [NAME]               live view of traffic, latency and load
  ping NAME [COUNT]            echo requests through the tunnel (10, at most 100)
  iperf NAME serve | iperf NAME [--seconds N] [--streams N] [--udp] [--down]
  pool NAME [add|remove|replace]  source addresses of an IP tunnel
  system [preview|apply PROFILE] [restore] [forwarding on|off] [monitor on|off]
  services [ACTION NAME]       HAProxy and SOCKS5 servers of this machine
  audit                        who changed what
  last-error                   tunnels that report a problem, and why
  license                      not needed; says so
  diagnose [PEER_IP] [--seconds N]  find bottlenecks: CPU, SoftIRQ, NIC, drops (read-only)
  conntest PEER_IP [--wait N]  which protocols the line lets through; run it on both servers at the same time
  protoscan PEER_IP [--routing] [--wait N]  the same for 24 IP protocol numbers, 30 with --routing
  logs [NAME]                  recent engine or tunnel log
  discover [PEER_IP]           interface, source address and MTU
  port [list]                  port forwarding rules (docs/CLI.md: add, edit, enable, disable, delete)
  balancer [list]              one port over several tunnels (docs/CLI.md: save, start, stop, delete)
  kernel [upgrade]             is this kernel fit for the accelerator; optional newer kernel
  accel [status|enable|disable]  optional kernel accelerator of HEKATON tunnels
  panel ... | node ...         web panel and foreign nodes (titan panel help, titan node help)
  update ARCHIVE | --rollback  install a newer release archive, or go back
  backup FILE | restore FILE   configuration, keys, nodes and records in one file
  uninstall                    remove TITAN from this server
  check-config [DIR]           validate configuration files
  purge                        remove all TITAN-owned interfaces
  engine [--config DIR] [--run DIR]
  version";

/// Load the accelerator now and at every boot, or neither. Never done without being asked.
fn accel(what: &str) -> Result<(), String> {
    const HELPER: &str = "/usr/local/lib/titan/titan-accel";
    let run = |cmd: &str, args: &[&str]| {
        let o = Command::new(cmd).args(args).output().map_err(|e| format!("cannot run {cmd}: {e}"))?;
        Ok::<_, String>((
            o.status.success(),
            String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).trim().to_string(),
        ))
    };
    if !Path::new(HELPER).exists() {
        return Err("the accelerator is not installed".into());
    }
    if what == "status" {
        let boot = run("systemctl", &["is-enabled", "titan-accel"])?.0;
        field("Accelerator", run(HELPER, &["status"])?.1);
        field("At boot", if boot { "enabled" } else { "disabled" });
        return Ok(());
    }
    if what == "enable" {
        // Tried directly first, for a readable reason if the kernel refuses it.
        let (ok, why) = run(HELPER, &["load"])?;
        if !ok {
            return Err(why.trim_start_matches("Error: ").into());
        }
    }
    let (ok, why) = run("systemctl", &[what, "--now", "--quiet", "titan-accel"])?;
    if !ok {
        return Err(why);
    }
    if what == "disable" {
        run(HELPER, &["unload"])?;
    }
    println!("Accelerator {what}d. New connections of HEKATON tunnels follow; no other program is affected.");
    Ok(())
}

fn call(req: &Value) -> Result<Value, String> {
    let path = run_dir().join("control.sock");
    let mut s = UnixStream::connect(&path).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => "root privileges required".to_string(),
        _ => ctl::DOWN.to_string(),
    })?;
    let e = |e: std::io::Error| format!("engine communication failed: {e}");
    s.write_all(format!("{req}\n").as_bytes()).map_err(e)?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).map_err(e)?;
    ctl::answer(&line)
}

fn paint(code: &str, s: &str) -> String {
    if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.into()
    }
}
fn state_text(s: &str) -> String {
    let mut label = s.to_string();
    if let Some(c) = label.get_mut(0..1) {
        c.make_ascii_uppercase();
    }
    match s {
        "connected" => paint("32", &label),
        "error" | "failed" | "disconnected" | "reconnecting" => paint("31", &label),
        "stopped" => paint("90", &label),
        _ => paint("33", &label),
    }
}
fn human(n: f64) -> String {
    let (mut n, mut u) = (n, 0);
    while n >= 1024.0 && u < 5 {
        n /= 1024.0;
        u += 1;
    }
    format!("{n:.*} {}", usize::from(u > 0), ["B", "KiB", "MiB", "GiB", "TiB", "PiB"][u])
}
fn field(k: &str, v: impl std::fmt::Display) {
    println!("{k:<16}: {v}");
}
fn text(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), String::from)
}

fn print_status(t: &Value) {
    let (s, c) = (&t["status"], &t["counters"]);
    field("Tunnel", text(&t["name"]));
    let old = if t["legacy"] == true { ", made by an older version" } else { "" };
    field("Transport", format!("{} ({}, {}{old})", text(&t["transport"]), text(&t["display"]), text(&t["role"])));
    field("Status", state_text(&text(t.get("phase").unwrap_or(&s["state"]))));
    if let Some(m) = s["message"].as_str().filter(|m| !m.is_empty()) {
        field("Detail", m);
    }
    if let Some(p) = s["peer"].as_str().filter(|m| !m.is_empty()) {
        field("Peer", p);
    }
    if let Some(i) = t["interface"].as_str() {
        field("Interface", i);
    }
    if let Some(m) = s["mtu"].as_u64() {
        field("MTU", m);
    }
    if let Some(r) = s["rtt_ms"].as_f64() {
        field("Latency", format!("{r:.2} ms"));
    }
    if let Some(l) = s["loss_percent"].as_f64() {
        field("Probe loss", format!("{l:.0} %"));
    }
    if let Some(c) = s["controller"].as_str() {
        let how = match c {
            "hekaton" => "accelerator (one path model for all links)",
            "bbr" => "BBR (accelerator not loaded)",
            c => c,
        };
        field("Link control", how);
    }
    if let Some(x) = s["express"].as_str() {
        field("Express lane", x);
    }
    // FUSION: each way between the servers, as seen from here.
    for (i, p) in s["active"]["paths"]["list"].as_array().into_iter().flatten().enumerate() {
        let mut what = format!("{:<5} {}", p["name"].as_str().unwrap_or("?"), p["state"].as_str().unwrap_or("?"));
        if let Some(r) = p["rtt_ms"].as_f64() {
            what += &format!(", {r:.1} ms");
        }
        if p["state"] != "down" && p["loss"].as_f64().is_some_and(|l| l > 0.0) {
            what += &format!(", {} % lost", p["loss"]);
        }
        field(if i == 0 { "Paths" } else { "" }, what);
    }
    let n = |k: &str| c[k].as_u64().unwrap_or(0);
    field("Received", human(n("rx_bytes") as f64));
    field("Sent", human(n("tx_bytes") as f64));
    if t["interface"].is_null() {
        field("Connections", format!("{} TCP, {} UDP", n("tcp_active"), n("udp_active")));
        field("Paired", if t["paired"] == true { "yes" } else { "no" });
        print_ports(t);
    }
    for (k, label) in [
        ("auth_failures", "Auth failures"),
        ("udp_dropped", "UDP dropped"),
        ("udp_congested", "UDP over limit"),
        ("link_packets_lost", "Link pkts lost"),
        ("fec_recovered", "FEC recovered"),
        ("reconnects", "Reconnects"),
    ] {
        if n(k) > 0 {
            field(label, n(k));
        }
    }
    field("Since", status::timestamp(s["since"].as_u64().unwrap_or(0)));
}

/// Target port authorization of a reverse tunnel.
fn print_ports(t: &Value) {
    let join = |v: &Value| v.as_array().into_iter().flatten().map(text).collect::<Vec<_>>().join(",");
    let (name, used, denied) = (text(&t["name"]), join(&t["ports"]["used"]), join(&t["ports"]["denied"]));
    if let Some(a) = t["allow_ports"].as_str() {
        field("Allowed ports", a);
        if a == "any" {
            let list = if used.is_empty() { "443,8443" } else { &used };
            println!("{}", paint("33", &format!("  Unrestricted. To limit it: titan set {name} allow_ports={list}")));
        }
        if !used.is_empty() {
            field("Used ports", used);
        }
    }
    if !denied.is_empty() {
        field("Denied ports", paint("31", &denied));
        let place = if t["role"] == "iran" { "on the foreign server" } else { "here" };
        println!("  To allow them, set the full list {place}: titan set NAME allow_ports=LIST");
    }
}

fn list(json_out: bool) -> Result<(), String> {
    let v = call(&json!({ "op": "list" }))?;
    if json_out {
        println!("{v}");
        return Ok(());
    }
    for b in v["broken"].as_array().into_iter().flatten() {
        println!("{}", paint("31", &format!("Damaged configuration {}: {}", text(&b[0]), text(&b[1]))));
    }
    let t = v["tunnels"].as_array().cloned().unwrap_or_default();
    if t.is_empty() {
        println!("No tunnels.");
    }
    for (i, t) in t.iter().enumerate() {
        let s = &t["status"];
        let rtt = s["rtt_ms"].as_f64().map(|r| format!("  {r:.1} ms")).unwrap_or_default();
        let (name, peer) = (text(&t["name"]), text(&s["peer"]));
        println!("{}. {name:<13}{peer:<17}{}{rtt}", i + 1, state_text(&text(&s["state"])));
    }
    Ok(())
}

/// `--key value` options into a JSON object; numbers stay numbers.
fn options(args: &[String]) -> Result<Map<String, Value>, String> {
    let mut m = Map::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let k = k.strip_prefix("--").ok_or_else(|| format!("unexpected argument '{k}'"))?.replace('-', "_");
        if matches!(k.as_str(), "dry" | "stopped" | "no_boot") {
            m.insert(k, true.into());
            continue;
        }
        let v = it.next().ok_or_else(|| format!("--{k} needs a value"))?;
        // `--set KEY=VALUE` works for every setting.
        let one =
            if k == "set" { v.split_once('=').ok_or_else(|| format!("'{v}' is not KEY=VALUE"))? } else { ("", "") };
        if k == "set" && more::setting(one.0).is_some_and(|x| x == one.0) && more::into_settings(&mut m, one.0, one.1)?
            || k != "set" && more::into_settings(&mut m, &k, v)?
        {
            continue;
        }
        if k == "set" {
            return Err(format!("unknown setting {}", one.0));
        }
        let v = match k.as_str() {
            "port" | "key" | "mtu" => {
                v.parse::<u32>().map(Value::from).map_err(|_| format!("invalid value '{v}' for --{k}"))?
            }
            // Never on the command line of scripts: visible in `ps`.
            "token" if v == "-" => {
                let mut s = String::new();
                std::io::stdin().take(4096).read_to_string(&mut s).map_err(|e| e.to_string())?;
                s.trim().into()
            }
            "role" | "transport" | "name" | "remote" | "local" | "address" | "peer_address" | "forward" | "server"
            | "token" | "allow_ports" | "mode" | "operation" => v.trim().into(),
            _ => return Err(format!("unknown option --{k}")),
        };
        m.insert(k, v);
    }
    Ok(m)
}

/// The Spoof settings of a `create`, checked here so a typo is answered at once,
/// without involving the engine. `None` port/protocol: `auto`, the usual one.
#[derive(Debug, PartialEq)]
struct SpoofCreate {
    source_ips: Vec<std::net::Ipv4Addr>,
    peer_ips: Vec<std::net::Ipv4Addr>,
    source_port: Option<u16>,
    method: SpoofMethod,
    proto_override: Option<u8>,
}
impl SpoofCreate {
    /// What the other end must be given: the two lists swapped, the rest the same.
    fn peer_settings(&self) -> Vec<(&'static str, String)> {
        let list = |ips: &[std::net::Ipv4Addr]| ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
        let mut v = vec![
            ("spoof_ips", list(&self.peer_ips)),
            ("peer_spoof_ips", list(&self.source_ips)),
            ("spoof_method", self.method.name().into()),
            ("spoof_port", self.source_port.map_or_else(|| "auto".into(), |p| p.to_string())),
        ];
        if let Some(n) = self.proto_override {
            v.push(("proto_override", n.to_string()));
        }
        v
    }
    /// The ready-to-run command for the foreign server. The pairing token is read
    /// from standard input (`--token -`), never written into the command itself.
    fn foreign_command(&self, peer_ip: &str) -> String {
        let sets: Vec<String> = self.peer_settings().iter().map(|(k, v)| format!("--set {k}={v}")).collect();
        format!("titan create --transport ip.spoof --role foreign --remote {peer_ip} --token - {}", sets.join(" "))
    }
}

/// Spoof settings belong to `ip.spoof` alone, and there both lists are required.
/// Every given value is checked, also one a later `--set` would replace, as the
/// engine applies them in order.
fn check_spoof(t: config::Transport, spec: &Map<String, Value>) -> Result<Option<SpoofCreate>, String> {
    let (mut source_ips, mut peer_ips) = (Vec::new(), Vec::new());
    let (mut source_port, mut method, mut proto_override) = (None, SpoofMethod::default(), None);
    let mut given: Vec<&str> = Vec::new();
    for pair in spec.get("settings").and_then(Value::as_array).into_iter().flatten() {
        let (Some(k), Some(v)) = (pair[0].as_str(), pair[1].as_str()) else { continue };
        let v = v.trim();
        let auto = v.is_empty() || v == "auto";
        match k {
            "spoof_ips" => source_ips = parse_spoof_ips(v).map_err(|e| format!("spoof_ips: {e}"))?,
            "peer_spoof_ips" => peer_ips = parse_spoof_ips(v).map_err(|e| format!("peer_spoof_ips: {e}"))?,
            "spoof_port" => {
                source_port = match v.parse::<u32>() {
                    _ if auto => None,
                    Ok(0) => None,
                    Ok(p @ 1..=65535) => Some(p as u16),
                    _ => return Err(format!("spoof_port must be auto or 1-65535, not '{v}'")),
                }
            }
            "spoof_method" => method = if auto { SpoofMethod::default() } else { v.parse()? },
            "proto_override" => {
                proto_override = match v.parse::<u32>() {
                    _ if auto => None,
                    Ok(0) => None,
                    Ok(n @ 1..=255) => Some(n as u8),
                    _ => return Err(format!("proto_override must be auto or 0-255, not '{v}'")),
                }
            }
            _ => continue,
        }
        if k != "proto_override" && !given.contains(&k) {
            given.push(k);
        }
    }
    if t != config::Transport::Spoof {
        return if given.is_empty() {
            Ok(None)
        } else {
            Err(format!(
                "{} belong{} to ip.spoof tunnels only; remove {} or use --transport ip.spoof",
                given.join(", "),
                if given.len() == 1 { "s" } else { "" },
                if given.len() == 1 { "it" } else { "them" }
            ))
        };
    }
    match spec.get("role").and_then(Value::as_str) {
        Some("iran" | "foreign") => {}
        _ => return Err("ip.spoof needs --role iran or --role foreign".into()),
    }
    match spec.get("remote").and_then(Value::as_str) {
        Some(r) if r.parse::<std::net::Ipv4Addr>().is_ok() => {}
        _ => return Err("ip.spoof needs --remote with the real IPv4 address of the other server".into()),
    }
    if source_ips.is_empty() || peer_ips.is_empty() {
        let missing = match (source_ips.is_empty(), peer_ips.is_empty()) {
            (true, true) => "spoof_ips and peer_spoof_ips",
            (true, false) => "spoof_ips",
            _ => "peer_spoof_ips",
        };
        return Err(format!(
            "ip.spoof needs {missing}: --set spoof_ips=IP[,IP...] is what this end claims as its source, \
             --set peer_spoof_ips=IP[,IP...] what the other end claims; the other end swaps the two"
        ));
    }
    Ok(Some(SpoofCreate { source_ips, peer_ips, source_port, method, proto_override }))
}

/// The mirrored Spoof settings for the other end, and on the Iran server the
/// command to run on the foreign one.
fn print_spoof_peer(role: Option<&str>, spoof: &SpoofCreate, peer_ip: &str) {
    for (k, v) in spoof.peer_settings() {
        field(k, v);
    }
    if role == Some("iran") {
        println!("\nOn the foreign server (it asks for the pairing token on standard input):");
        println!("  {}", spoof.foreign_command(peer_ip));
    } else {
        println!("\nThe Iran server must have exactly these settings, with spoof_ips and peer_spoof_ips swapped.");
    }
}

fn create(args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let json_out = take_flag(&mut args, "--json");
    let spec = options(&args)?;
    // Parse locally for precise messages before involving the engine.
    for k in ["remote", "server", "local", "peer_address"] {
        if let Some(v) = spec.get(k).and_then(Value::as_str) {
            v.parse::<std::net::IpAddr>().map_err(|_| format!("'{v}' is not a valid IP address"))?;
        }
    }
    if spec.get("port").and_then(Value::as_u64).is_some_and(|p| !(1..=65535).contains(&p)) {
        return Err("tunnel port must be between 1 and 65535".into());
    }
    let mut spec = spec;
    let kind = spec.get("transport").and_then(Value::as_str).ok_or("--transport is required (see: titan methods)")?;
    // By id, by the name it is stored under, or one of an older version, which gets its reason.
    let t = match catalog::Method::find(kind) {
        Ok(m) => m.transport.ok_or(m.blocked.unwrap_or("not available"))?,
        Err(e) => kind.parse().map_err(|_| e)?,
    };
    spec.insert("transport".into(), t.name().into());
    let spoof = check_spoof(t, &spec)?;
    serde_json::from_value::<engine::Create>(Value::Object(spec.clone())).map_err(|e| e.to_string())?;
    let v = call(&json!({ "op": "create", "spec": spec }))?;
    if json_out {
        println!("{v}");
        return Ok(());
    }
    if spec.get("dry") == Some(&Value::Bool(true)) {
        for (k, x) in v.as_object().into_iter().flatten().filter(|x| !x.1.is_null() && !x.1.is_object()) {
            field(k, text(x));
        }
        for (k, x) in v["effective"].as_object().into_iter().flatten().filter(|x| !x.1.is_null()) {
            field(&format!("  {k}"), text(x));
        }
        if let Some(spoof) = &spoof {
            println!("\n{}", paint("38;5;117", "PEER CONFIGURATION"));
            let peer_ip = if v["private"] == true { "<public IP of this server>".into() } else { text(&v["local"]) };
            print_spoof_peer(spec.get("role").and_then(Value::as_str), spoof, &peer_ip);
        }
        println!("\nNothing was created.");
        return Ok(());
    }
    field("Tunnel", text(&v["name"]));
    if v["interface"].is_string() {
        let nat = if v["private"] == true { "  (private, behind NAT)" } else { "" };
        field("Interface", text(&v["interface"]));
        field("Local address", format!("{}{nat}", text(&v["local"])));
    }
    if t.is_direct() {
        field("Tunnel address", text(&v["address"]));
        if let Some(m) = v["mtu"].as_u64() {
            field("MTU", m);
        }
        println!("\n{}", paint("38;5;117", "PEER CONFIGURATION"));
        field("Transport", if spoof.is_some() { "ip.spoof" } else { t.name() });
        let peer_ip = if v["private"] == true { "public IP of this server".into() } else { text(&v["local"]) };
        field("Peer IP", &peer_ip);
        field("Tunnel address", text(&v["peer_cidr"]));
        if !v["key"].is_null() {
            field("Key / ID", text(&v["key"]));
        }
        if let Some(spoof) = &spoof {
            let peer_ip = if v["private"] == true { "<public IP of this server>".into() } else { peer_ip };
            print_spoof_peer(spec.get("role").and_then(Value::as_str), spoof, &peer_ip);
        }
        if t == config::Transport::Eoip && v["private"] == true {
            println!("\nNote: Linux-based NAT does not translate EoIP (GRE version 1).");
            println!("If the tunnel stays in Waiting, use ICMP, GRE or a reverse tunnel.");
        }
    }
    if let Some(tok) = v["token"].as_str() {
        field("Pairing token", tok);
        match v["expires"].as_u64() {
            Some(t) => field("Token expires", status::timestamp(t)),
            // It holds the keys of the other end.
            None => println!("Give it to the foreign server only: whoever has it can take the place of that server."),
        }
    }
    if let (Some(a), false) = (v["allow_ports"].as_str(), v["token"].is_string()) {
        field("Allowed ports", if a.is_empty() { "none" } else { a });
        if a.is_empty() {
            println!(
                "The token names no target ports. Allow them: titan set {} allow_ports=443,8443",
                text(&v["name"])
            );
        }
    }
    println!("\n{}", paint("32", "Tunnel created."));
    Ok(())
}

fn take_flag(args: &mut Vec<String>, f: &str) -> bool {
    let n = args.len();
    args.retain(|a| a != f);
    args.len() != n
}

fn follow_log(name: Option<&str>) -> Result<(), String> {
    let v = call(&json!({ "op": "logs", "name": name }))?;
    let lines = v.as_array().cloned().unwrap_or_default();
    if lines.is_empty() {
        println!("No log entries.");
    }
    lines.iter().for_each(|l| println!("{}", text(l)));
    Ok(())
}

fn engine_main(args: &[String]) -> Result<(), String> {
    let (mut c, mut r) = (config_dir(), run_dir());
    for p in args.chunks(2) {
        match p {
            [k, v] if k == "--config" => c = v.into(),
            [k, v] if k == "--run" => r = v.into(),
            _ => return Err(USAGE.into()),
        }
    }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    let res = rt.block_on(engine::main(&c, &r));
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    res
}

fn run_protoscan(ip: &str, opts: &[&str], json_out: bool) -> Result<(), String> {
    let peer = ip.parse().map_err(|_| format!("'{ip}' is not a valid IPv4 address"))?;
    let (mut wait, mut routing, mut rest) = (600, false, opts);
    loop {
        rest = match rest {
            [] => break,
            ["--routing", r @ ..] => {
                routing = true;
                r
            }
            ["--wait", n, r @ ..] => {
                wait = n.parse().map_err(|_| format!("'{n}' is not a number of seconds"))?;
                r
            }
            _ => return Err("usage: titan protoscan PEER_IP [--routing] [--wait SECONDS]".into()),
        };
    }
    let v = protoscan::run(peer, routing, std::time::Duration::from_secs(wait), |s| {
        if !json_out {
            println!("{s}");
        }
    })?;
    if json_out {
        println!("{v}");
        return Ok(());
    }
    let rows = v["protocols"].as_array().cloned().unwrap_or_default();
    println!("\n{:>3}  {:<11}{:>6}{:>7}   {:<14}TUNNEL", "NO", "PROTOCOL", "SENT", "RECV", "RESULT");
    for r in &rows {
        let word = text(&r["result"]);
        let color = match word.as_str() {
            "GOOD" => "32",
            "WEAK" => "33",
            _ => "31",
        };
        let share = |k: &str| format!("{:.0}%", r[k].as_f64().unwrap_or(0.0));
        println!(
            "{:>3}  {:<11}{:>6}{:>7}   {}{}{}",
            text(&r["number"]),
            text(&r["name"]),
            share("to_other"),
            share("from_other"),
            paint(color, &format!("{word:<14}")),
            r["method"].as_str().unwrap_or("-"),
            r["fault"].as_str().map_or(String::new(), |f| format!("  ({f})")),
        );
    }
    println!(
        "\nSENT: arrived at the other server. RECV: arrived here. TUNNEL: the method with this number, - = TITAN has none yet."
    );
    if let Some(n) = v["note"].as_str() {
        println!("Note: {n}.");
    }
    let good: Vec<_> = rows.iter().filter(|r| r["passes"] == true).map(|r| text(&r["number"])).collect();
    if good.is_empty() {
        println!("No number passes well in both directions. A firewall on one of the servers may be in the way.");
    } else {
        println!("Pass both ways: {}", good.join(" "));
    }
    Ok(())
}

fn run_conntest(ip: &str, opts: &[&str], json_out: bool) -> Result<(), String> {
    let peer = ip.parse().map_err(|_| format!("'{ip}' is not a valid IPv4 address"))?;
    let wait = match opts {
        [] => 600,
        ["--wait", n] => n.parse().map_err(|_| format!("'{n}' is not a number of seconds"))?,
        _ => return Err("usage: titan conntest PEER_IP [--wait SECONDS]".into()),
    };
    let v = conntest::run(peer, std::time::Duration::from_secs(wait), |s| {
        if !json_out {
            println!("{s}");
        }
    })?;
    if json_out {
        println!("{v}");
        return Ok(());
    }
    let rows = v["lines"].as_array().cloned().unwrap_or_default();
    let ms = |x: &Value| x.as_f64().map_or("-".into(), |x| format!("{x:.0} ms"));
    println!(
        "\n{:<11}{:>6}{:>7}{:>9}{:>9}{:>11}{:>11}   RESULT",
        "LINE", "SENT", "RECV", "PING", "JITTER", "DOWN Mbps", "UP Mbps"
    );
    for r in &rows {
        let word = text(&r["result"]);
        let color = match word.as_str() {
            "GOOD" => "32",
            "WEAK" => "33",
            _ => "31",
        };
        let share = |k: &str| format!("{:.0}%", r[k].as_f64().unwrap_or(0.0));
        let mbps = |k: &str| r[k].as_f64().map_or("-".into(), |x| format!("{x:.1}"));
        println!(
            "{:<11}{:>6}{:>7}{:>9}{:>9}{:>11}{:>11}   {}{}",
            text(&r["line"]),
            share("to_other"),
            share("from_other"),
            ms(&r["rtt_ms"]),
            ms(&r["jitter_ms"]),
            mbps("down_mbps"),
            mbps("up_mbps"),
            paint(color, &word),
            r["fault"].as_str().map_or(String::new(), |f| format!("  ({f})")),
        );
    }
    println!("\nSENT: arrived at the other server. RECV: arrived here.");
    println!("DOWN/UP: short 1.6 s bandwidth probe per protocol, both ways at once; a guide, not a promise.");
    for r in rows.iter().filter(|r| r["down_mbps"].is_null() && r["bandwidth_note"].is_string()) {
        println!("{}: no bandwidth number - {}.", text(&r["line"]), text(&r["bandwidth_note"]));
    }
    for r in rows.iter().filter(|r| r["note"].is_string() && r["result"] == "GOOD") {
        println!("{} passes, but cannot be used: {}.", text(&r["line"]), text(&r["note"]));
    }
    let mut good = rows.iter().filter(|r| r["usable"] == true).peekable();
    if good.peek().is_none() {
        println!("No protocol passes well in both directions. A firewall on one of the servers may be in the way.");
        return Ok(());
    }
    println!("\n{}", paint("38;5;117", "These work on this line, best first:"));
    for (i, r) in good.enumerate() {
        println!("  {}. {:<20} ({})", i + 1, text(&r["menu"]), text(&r["method"]));
    }
    Ok(())
}

fn run_bench(name: &str, opts: &[&str], json_out: bool) -> Result<(), String> {
    let (mut serve, mut cc) = (false, None);
    let mut seconds = bench::MEASURE_SECS;
    let mut it = opts.iter();
    while let Some(o) = it.next() {
        match *o {
            "--serve" => serve = true,
            // Scripts written for older versions still name a limit.
            "--budget" => {
                it.next().ok_or("--budget needs a value")?;
                eprintln!("Note: --budget has no effect; a benchmark ends by time only (--seconds).");
            }
            "--seconds" => {
                let v = it.next().and_then(|v| v.parse().ok()).filter(|n| (1..=bench::MAX_SECS).contains(n));
                seconds = v.ok_or_else(|| format!("--seconds must be 1-{}", bench::MAX_SECS))?;
            }
            "--cc" => cc = Some(*it.next().ok_or("--cc needs a name, e.g. bbr")?),
            _ => return Err(format!("unknown option {o}")),
        }
    }
    let mut v = call(&json!({ "op": "bench", "name": name, "seconds": seconds }))?;
    let direct = v["target"].is_object();
    if (serve || cc.is_some()) && !direct {
        return Err("--serve and --cc are for direct tunnels; reverse tunnels need neither".into());
    }
    let mut hint = None;
    if direct {
        let t = v["target"].take();
        let ip = |k: &str| text(&t[k]).parse().map_err(|_| "unexpected engine answer".to_string());
        let t = bench::Target {
            interface: text(&t["interface"]),
            local: ip("local")?,
            peer: ip("peer")?,
            mtu: t["mtu"].as_u64().unwrap_or(1280),
            overhead: t["overhead"].as_u64().unwrap_or(60),
            icmp: t["icmp"] == true,
            iran: v["role"] == "iran",
        };
        if serve {
            println!("Waiting for 'titan bench' on the peer (up to 10 minutes, Ctrl-C to stop) ...");
            let r = bench::serve(&t)?;
            println!("Benchmark answered.");
            print_health("This server", &r["health"]);
            return Ok(());
        }
        match bench::direct(&t, seconds, v["rtt_p50_ms"].as_f64().unwrap_or(0.0), cc) {
            Ok(r) => {
                for (k, x) in r.as_object().into_iter().flatten() {
                    v[k] = x.clone();
                }
            }
            Err(e) if cc.is_none() && e.contains("--serve") => hint = Some(e.replace("NAME", name)),
            Err(e) => return Err(e),
        }
    }
    if json_out {
        println!("{v}");
        return Ok(());
    }
    let f = |v: &Value, k: &str| v[k].as_f64().unwrap_or(0.0);
    for (label, k) in [("p50", "rtt_p50_ms"), ("p95", "rtt_p95_ms"), ("p99", "rtt_p99_ms")] {
        field(&format!("Latency {label}"), format!("{:.2} ms", f(&v, k)));
    }
    field("Jitter", format!("{:.2} ms", f(&v, "jitter_ms")));
    field("Loss", format!("{:.1} %", f(&v, "loss_percent")));
    let mut ramping = false;
    if !v["to_foreign_mbps"].is_null() {
        for (label, k) in [("To Foreign", "to_foreign"), ("From Foreign", "from_foreign")] {
            let r = &v[k];
            field(label, format!("{:.1} Mbit/s received, best second {:.1}", f(r, "mbps"), f(r, "peak_mbps")));
            let long = if r["sustained_mbps"].is_null() { "too short to call it sustained" } else { "sustained" };
            field(
                "  Time",
                format!(
                    "{:.1} s warm-up (not counted), {:.1} s measured, {long}",
                    f(r, "warm_up_seconds"),
                    f(r, "measured_seconds")
                ),
            );
            if r["loaded"].is_object() {
                let l = &r["loaded"];
                let q = (f(l, "rtt_p50_ms"), f(l, "rtt_p95_ms"), f(l, "rtt_p99_ms"));
                field("  Under load", format!("latency p50 {:.1}, p95 {:.1}, p99 {:.1} ms", q.0, q.1, q.2));
            }
            field("  Retransmitted", format!("{:.2} %", f(r, "retransmit_percent")));
            field("  Ended", text(&r["ended"]));
            ramping |= r["steady"] == false;
        }
    }
    for (label, k) in [("TCP to peer", "tcp_to_peer"), ("TCP from peer", "tcp_from_peer")] {
        let r = &v[k];
        if let Some(e) = r["error"].as_str() {
            field(label, e);
        } else if r.is_object() {
            ramping |= r["steady"] == false;
            field(
                label,
                format!(
                    "{:.1} Mbit/s, peak {:.1}, retransmitted {:.2} % ({})",
                    f(r, "mbps"),
                    f(r, "peak_mbps"),
                    f(r, "retransmit_percent"),
                    text(&r["congestion_control"])
                ),
            );
        }
    }
    for (label, k) in [("UDP to peer", "udp_to_peer"), ("UDP from peer", "udp_from_peer")] {
        let r = &v[k];
        if let Some(e) = r["error"].as_str() {
            field(label, e);
        } else if r.is_object() {
            let (net, sock) = (f(r, "network_loss_percent"), r["receiver_socket_drops"].as_u64().unwrap_or(0));
            field(
                label,
                format!(
                    "{:.1} Mbit/s offered, {net:.2} % lost on the way, {sock} in the receiving socket",
                    f(r, "offered_mbps")
                ),
            );
        }
    }
    if let Some(w) = v["wire_bytes"].as_f64() {
        let how = match v["wire_measured"].as_bool() {
            Some(false) => "calculated upper estimate",
            Some(true) => "counted by both servers, with lost packets",
            None => "headers and retransmissions included",
        };
        field("Transferred", format!("{:.1} MB ({how})", w / 1e6));
    }
    print_health("This server", &v["health"]);
    print_health("Peer server", &v["peer_health"]);
    if ramping {
        println!("Note: the speed had not levelled off yet. The averages include the warm-up and are lower than");
        println!("a longer transfer would reach: use more --seconds.");
    }
    if v["to_foreign"].is_object() {
        println!("This is a snapshot of a few seconds with {} streams, not a guaranteed capacity.", v["streams"]);
    }
    if let Some(h) = hint {
        println!("Throughput: {h}");
    }
    Ok(())
}
/// Load and packet loss inside a server while the benchmark ran.
fn print_health(who: &str, h: &Value) {
    let Some(cpus) = h["cpu_percent"].as_array().filter(|c| !c.is_empty()) else { return };
    let max = |k: &str| cpus.iter().filter_map(|c| c[k].as_f64()).fold(0.0, f64::max);
    let events: Vec<_> = h["events"].as_object().into_iter().flatten().map(|(k, v)| format!("{k} {v}")).collect();
    let events = if events.is_empty() { "no drops".into() } else { events.join(", ") };
    field(who, format!("busiest CPU {:.0} %, SoftIRQ up to {:.0} %; {events}", max("busy"), max("softirq")));
}

fn run_diagnose(opts: &[&str], json_out: bool) -> Result<(), String> {
    let (mut peer, mut secs) = (None, 5);
    let mut it = opts.iter();
    while let Some(o) = it.next() {
        if *o == "--seconds" {
            let v = it.next().and_then(|v| v.parse().ok()).filter(|n| (1..=60).contains(n));
            secs = v.ok_or("--seconds must be 1-60")?;
        } else {
            peer = Some(o.parse().map_err(|_| format!("'{o}' is not a valid IP address"))?);
        }
    }
    let v = diagnose::run(peer, secs)?;
    if json_out {
        println!("{v}");
        return Ok(());
    }
    let n = |v: &Value| v.as_f64().unwrap_or(0.0);
    println!("Measured {:.0} s. Nothing was changed.\n", n(&v["seconds"]));
    println!("{:<5}{:>7}{:>9}{:>7}{:>14}", "CPU", "busy", "SoftIRQ", "steal", "net RX runs");
    for (i, c) in v["cpus"].as_array().into_iter().flatten().enumerate() {
        let (b, s, st) = (n(&c["busy"]), n(&c["softirq"]), n(&c["steal"]));
        println!("{i:<5}{b:>5.0} %{s:>7.0} %{st:>5.0} %{:>14}", text(&v["received_packets_per_cpu"][i]));
    }
    println!();
    field("TITAN engine", format!("{:.0} % of one CPU", n(&v["engine_cpu_percent"])));
    let t = &v["tcp"];
    let (seg, re) = (n(&t["segments_sent"]), n(&t["retransmitted"]));
    let pct = 100.0 * re / seg.max(1.0);
    field("TCP", format!("{seg:.0} segments sent, {re:.0} retransmitted ({pct:.2} %), {} timeouts", t["timeouts"]));
    let u = &v["udp"];
    field("UDP", format!("{} received, {} dropped at full sockets", u["received"], u["receive_buffer_drops"]));
    field("Kernel backlog", format!("{} drops, {} times over budget", v["softnet_drops"], v["softnet_squeezed"]));
    for d in v["interfaces"].as_array().into_iter().flatten() {
        println!("\n{}", paint("38;5;117", &format!("{} ({})", text(&d["interface"]), text(&d["driver"]))));
        let speed = d["speed_mbps"].as_u64().filter(|s| *s > 0).map(|s| format!(" of {s} Mbit/s")).unwrap_or_default();
        field("Load", format!("rx {:.0}, tx {:.0} Mbit/s{speed}", n(&d["rx_mbps"]), n(&d["tx_mbps"])));
        let pps = (n(&d["rx_packets_per_s"]), n(&d["tx_packets_per_s"]));
        field("Packets", format!("rx {:.0}, tx {:.0} per second", pps.0, pps.1));
        let more = d["queues_possible"].as_u64().map(|m| format!(", {m} pairs possible")).unwrap_or_default();
        let rps = if d["rps_queues"] == 0 { "off" } else { "on" };
        field("Queues", format!("{} rx, {} tx{more}; RPS {rps}", d["rx_queues"], d["tx_queues"]));
        if let Some(r) = d["rx_ring"].as_u64() {
            field("Receive ring", format!("{r} of {} entries", d["rx_ring_possible"]));
        }
        let irq: Vec<_> = d["interrupts_per_cpu"].as_array().into_iter().flatten().map(text).collect();
        if irq.iter().any(|x| x != "0") {
            field("Interrupts", format!("{} (per CPU)", irq.join(" ")));
        }
        let o = d["offloads"].as_object().into_iter().flatten();
        let o: Vec<_> = o.filter(|(_, v)| **v == true).map(|(k, _)| k.as_str()).collect();
        field("Offloads on", if o.is_empty() { "none".into() } else { o.join(", ") });
        if let Some(k) = d["qdisc"]["kind"].as_str() {
            field("Queueing", format!("{k}, {} packets waiting", d["qdisc"]["waiting"]));
        }
        let e: Vec<_> = d["drops"].as_object().into_iter().flatten().map(|(k, v)| format!("{k} {v}")).collect();
        field("Drops", if e.is_empty() { "none".into() } else { e.join(", ") });
    }
    println!("\n{}", paint("38;5;117", "FINDINGS"));
    let found = v["findings"].as_array().cloned().unwrap_or_default();
    for f in &found {
        println!("- {}\n  {}", text(&f["what"]), text(&f["advice"]));
    }
    if v["idle"] == true {
        println!("There was almost no traffic. Run this while the tunnel is under load.");
    } else if found.is_empty() {
        println!("No bottleneck visible on this server. Check the other server and the path between them.");
    }
    Ok(())
}

/// Compatibility of this server with the accelerator.
fn kernel(json_out: bool) -> Result<(), String> {
    let v = compat::report(call(&json!({ "op": "overview" })).ok().as_ref());
    if json_out {
        println!("{v}");
        return Ok(());
    }
    for i in v["items"].as_array().into_iter().flatten() {
        let s = text(&i["state"]);
        let color = match s.as_str() {
            "SUPPORTED" | "ACTIVE" => "32",
            "ERROR" | "UNSUPPORTED" => "31",
            _ => "33",
        };
        println!("{:<24} {}  {}", text(&i["label"]), paint(color, &format!("{s:<22}")), text(&i["detail"]));
    }
    println!("\n{}", text(&v["upgrade"]["advice"]));
    if v["upgrade"]["needed"] == true && v["upgrade"]["command"].is_string() {
        println!("Details and optional installation of a newer kernel: titan kernel upgrade");
    }
    Ok(())
}
/// Shows what a newer kernel means and installs one, only after an explicit yes.
fn kernel_upgrade() -> Result<(), String> {
    let v = compat::report(None);
    let u = &v["upgrade"];
    field("Running kernel", text(&v["kernel"]));
    let installed: Vec<_> = u["installed_kernels"].as_array().into_iter().flatten().map(text).collect();
    field("Installed", if installed.is_empty() { "unknown".into() } else { installed.join(", ") });
    println!("{}", text(&u["advice"]));
    let Some(package) = u["package"].as_str() else { return Ok(()) };
    field("Recommended", text(&u["expected"]));
    field("Command", text(&u["command"]));
    field("Benefit", text(&u["benefits"]));
    field("Risk", text(&u["risks"]));
    let d = &u["disk"];
    field(
        "Disk space",
        format!(
            "{} MB free on /boot, {} MB on /; needed: {}",
            d["boot_free_mb"],
            d["root_free_mb"],
            text(&d["needed"])
        ),
    );
    field("Reboot", text(&u["reboot"]));
    field("Way back", text(&u["rollback"]));
    if d["enough"] != true {
        return Err("there is not enough free disk space for another kernel; nothing was changed".into());
    }
    if !std::io::stdin().is_terminal() {
        println!("Nothing was changed. Run this in a terminal to install the kernel.");
        return Ok(());
    }
    print!("\nInstall {package} now? Your present kernel stays installed. Type INSTALL to go on: ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut a = String::new();
    std::io::stdin().read_line(&mut a).map_err(|e| e.to_string())?;
    if a.trim() != "INSTALL" {
        println!("Cancelled. Nothing was changed.");
        return Ok(());
    }
    for args in [&["update"][..], &["install", "--install-recommends", package]] {
        // Without it Ubuntu may offer to restart other services, or do so.
        let apt = Command::new("apt-get").args(args).env("NEEDRESTART_SUSPEND", "1").status();
        if !apt.is_ok_and(|s| s.success()) {
            return Err(format!("apt-get {} failed; the running kernel is untouched", args[0]));
        }
    }
    println!("{}", paint("32", "Installed. It runs after the next reboot, which is up to you."));
    println!("After it: titan kernel, then titan accel enable");
    Ok(())
}

/// `titan port ...`: rules of one tunnel.
fn port(a: &[&str], json_out: bool) -> Result<(), String> {
    let change = |tunnel: &str, c: Value, done: &str| {
        let v = call(&json!({ "op": "rules", "name": tunnel, "changes": [c] }))?;
        println!("{}", paint("32", done));
        println!(
            "The foreign server must allow these target ports: {}",
            match v["targets"].as_str() {
                Some("") | None => "none",
                Some(t) => t,
            }
        );
        Ok(())
    };
    let id = |s: &str| s.parse::<u32>().map_err(|_| format!("'{s}' is not a rule number (see: titan port list)"));
    let options = |rest: &[&str]| {
        let mut m = Map::new();
        let mut it = rest.iter();
        while let Some(k) = it.next() {
            let v = it.next().ok_or_else(|| format!("{k} needs a value"))?;
            match *k {
                "--name" => m.insert("name".into(), (*v).into()),
                "--description" => m.insert("description".into(), (*v).into()),
                "--ports" => m.insert("ports".into(), (*v).into()),
                _ => return Err(format!("unknown option {k}")),
            };
        }
        Ok(m)
    };
    match a {
        [] | ["list"] => {
            let v = call(&json!({ "op": "list" }))?;
            let mut out = Vec::new();
            for t in v["tunnels"].as_array().into_iter().flatten() {
                for r in t["rules"].as_array().into_iter().flatten() {
                    let mut r = r.clone();
                    r["tunnel"] = t["name"].clone();
                    r["target_host"] = t["target_host"].clone();
                    out.push(r);
                }
            }
            if json_out {
                println!("{}", Value::Array(out));
                return Ok(());
            }
            if out.is_empty() {
                println!("No port forwarding rules.");
                return Ok(());
            }
            println!("{:<13}{:<5}{:<20}{:<28}{:<10}{:<8}Traffic", "Tunnel", "No.", "Name", "Ports", "State", "Users");
            for r in out {
                let u = |k: &str| r["use"][k].as_u64().unwrap_or(0);
                let on = if r["enabled"] == true { "on" } else { "off" };
                let traffic = human((u("rx") + u("tx")) as f64);
                println!(
                    "{:<13}{:<5}{:<20}{:<28}{on:<10}{:<8}{traffic}",
                    text(&r["tunnel"]),
                    r["id"].to_string(),
                    text(&r["name"]),
                    text(&r["ports"]),
                    u("active")
                );
            }
            Ok(())
        }
        ["add", t, ports, rest @ ..] => {
            let mut m = options(rest)?;
            m.insert("do".into(), "add".into());
            m.insert("ports".into(), (*ports).into());
            change(t, Value::Object(m), "Rule added.")
        }
        ["edit", t, n, rest @ ..] if !rest.is_empty() => {
            let mut m = options(rest)?;
            m.insert("do".into(), "edit".into());
            m.insert("id".into(), id(n)?.into());
            change(t, Value::Object(m), "Rule changed.")
        }
        [what @ ("enable" | "disable"), t, n] => {
            change(t, json!({ "do": "edit", "id": id(n)?, "enabled": *what == "enable" }), &format!("Rule {what}d."))
        }
        ["delete", t, n] => change(t, json!({ "do": "delete", "id": id(n)? }), "Rule deleted."),
        _ => Err("usage: titan port [list | add TUNNEL PORTS | edit TUNNEL NO | enable|disable|delete TUNNEL NO] \
                  [--name TEXT] [--description TEXT] [--ports PORTS]"
            .into()),
    }
}

/// `titan balancer ...`: public ports that several tunnels serve together.
fn balancer(a: &[&str], json_out: bool) -> Result<(), String> {
    let all = || call(&json!({ "op": "balancers" }));
    let spec = |v: &Value| {
        let mut m = Map::new();
        for k in ["name", "enabled", "listen", "bind", "strategy", "max_loss"] {
            m.insert(k.into(), v[k].clone());
        }
        let members = v["members"].as_array().into_iter().flatten();
        let members = members.map(|x| json!({ "tunnel": x["tunnel"], "weight": x["weight"] })).collect();
        m.insert("members".into(), Value::Array(members));
        m
    };
    let find = |n: &str| {
        let v = all()?;
        let g = v.as_array().into_iter().flatten().find(|g| g["name"] == n).map(spec);
        Ok::<_, String>(g)
    };
    let missing = |n: &str| format!("no balancer named {n}");
    match a {
        [] | ["list"] => {
            let v = all()?;
            if json_out {
                println!("{v}");
                return Ok(());
            }
            if v.as_array().is_none_or(Vec::is_empty) {
                println!("No balancers.");
            }
            for g in v.as_array().into_iter().flatten() {
                let state = text(&g["state"]);
                let paint_as = match state.as_str() {
                    "ready" => "32",
                    "stopped" => "90",
                    "degraded" => "33",
                    _ => "31",
                };
                let what = format!("{:<13}{:<28}{:<10}", text(&g["name"]), text(&g["listen"]), text(&g["strategy"]));
                println!("{what}{} {}", paint(paint_as, &state), text(&g["error"]));
                for m in g["members"].as_array().into_iter().flatten() {
                    let rtt = m["rtt_ms"].as_f64().map(|r| format!("  {r:.1} ms")).unwrap_or_default();
                    let u = |k: &str| m["use"][k].as_u64().unwrap_or(0);
                    println!(
                        "  {:<13}weight {:<4}{:<13}users {:<7}total {:<9}{}{rtt}",
                        text(&m["tunnel"]),
                        m["weight"].to_string(),
                        text(&m["state"]),
                        m["users"].to_string(),
                        m["total"].to_string(),
                        human((u("rx") + u("tx")) as f64),
                    );
                }
            }
            Ok(())
        }
        ["save", n, rest @ ..] => {
            let old = find(n)?;
            let mut m = old.clone().unwrap_or_default();
            m.insert("name".into(), (*n).into());
            let mut it = rest.iter();
            while let Some(k) = it.next() {
                let v = it.next().ok_or_else(|| format!("{k} needs a value"))?;
                match *k {
                    "--ports" => m.insert("listen".into(), (*v).into()),
                    "--strategy" => m.insert("strategy".into(), (*v).into()),
                    "--max-loss" => m.insert(
                        "max_loss".into(),
                        match *v {
                            "off" => Value::Null,
                            n => n.parse::<u8>().map_err(|_| "--max-loss is 1-50 or off")?.into(),
                        },
                    ),
                    "--bind" => m.insert("bind".into(), if *v == "auto" { Value::Null } else { (*v).into() }),
                    "--tunnels" => {
                        let mut list = Vec::new();
                        for x in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                            let (t, w) = x.split_once(':').unwrap_or((x, "1"));
                            let w: u32 = w.parse().map_err(|_| format!("'{w}' is not a weight"))?;
                            list.push(json!({ "tunnel": t, "weight": w }));
                        }
                        m.insert("members".into(), Value::Array(list))
                    }
                    _ => return Err(format!("unknown option {k}")),
                };
            }
            if !m.contains_key("listen") || !m.contains_key("members") {
                return Err("a new balancer needs --ports and --tunnels".into());
            }
            let c: titan_core::balance::Config = serde_json::from_value(Value::Object(m)).map_err(|e| e.to_string())?;
            let v = call(&json!({ "op": "balance", "spec": c }))?;
            println!("{}", paint("32", if old.is_some() { "Balancer changed." } else { "Balancer created." }));
            println!("The foreign server of every tunnel in it must allow these target ports: {}", text(&v["targets"]));
            Ok(())
        }
        [what @ ("start" | "stop"), n] => {
            let mut m = find(n)?.ok_or_else(|| missing(n))?;
            m.insert("enabled".into(), (*what == "start").into());
            call(&json!({ "op": "balance", "spec": m }))?;
            println!("{n}: {}", if *what == "start" { "started" } else { "stopped" });
            Ok(())
        }
        ["delete", n] => {
            call(&json!({ "op": "unbalance", "name": n }))?;
            println!("{n}: deleted");
            Ok(())
        }
        _ => Err("usage: titan balancer [list | save NAME --ports PORTS --tunnels NAME[:WEIGHT],... \
                  [--strategy least|round|latency|loss|quality|speed|failover|source] [--max-loss PERCENT|off] [--bind IP] | start|stop|delete NAME]"
            .into()),
    }
}

/// The panel and the node agent are programs of their own, installed only where needed.
fn companion(name: &str, args: &[String]) -> Result<(), String> {
    let path = Path::new("/usr/local/bin").join(name);
    let path = std::env::var_os("TITAN_COMPANIONS").map_or(path, |d| Path::new(&d).join(name));
    if !path.exists() {
        return Err(format!("{name} is not installed on this server"));
    }
    Err(format!("cannot start {name}: {}", Command::new(path).args(args).exec()))
}

fn run(mut args: Vec<String>) -> Result<(), String> {
    let json_out = args.first().is_some_and(|c| c != "create") && take_flag(&mut args, "--json");
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    if a.first() != Some(&"engine") {
        sys::default_sigpipe();
    }
    let simple = |op: &str, name: &str, done: &str| {
        call(&json!({ "op": op, "name": name }))?;
        println!("{}", paint("32", &format!("{name} {done}.")));
        Ok(())
    };
    match a[..] {
        [] => {
            let menu = std::env::var_os("TITAN_MENU").unwrap_or_else(|| "/usr/local/lib/titan/menu.sh".into());
            if !Path::new(&menu).exists() {
                return Err(USAGE.into());
            }
            Err(format!("cannot start the menu: {}", Command::new("bash").arg(menu).exec()))
        }
        ["version" | "--version" | "-V"] => {
            println!("titan {} (HEKATON {}, EXPERIMENTAL)", env!("CARGO_PKG_VERSION"), reverse::hekaton::VERSION);
            Ok(())
        }
        ["help" | "--help" | "-h"] => {
            println!("{USAGE}");
            Ok(())
        }
        ["engine", ..] => engine_main(&args[1..]),
        ["create", ..] => create(&args[1..]),
        ["list"] => list(json_out),
        ["status", n] => {
            let v = call(&json!({ "op": "status", "name": n }))?;
            if json_out {
                println!("{v}");
            } else {
                print_status(&v);
            }
            Ok(())
        }
        ["settings", n] => {
            let v = call(&json!({ "op": "status", "name": n }))?;
            for s in v["settings"].as_array().into_iter().flatten() {
                println!("{}={}", text(&s[0]), text(&s[1]));
            }
            Ok(())
        }
        ["set", n, ref kv @ ..] if !kv.is_empty() => {
            let ch: Vec<_> = kv
                .iter()
                .map(|s| {
                    let (k, v) = s.split_once('=').ok_or_else(|| format!("'{s}' is not KEY=VALUE"))?;
                    more::pair(k, v)
                })
                .collect::<Result<_, _>>()?;
            let v = call(&json!({ "op": "set", "name": n, "changes": ch }))?;
            println!("{}", if v["changed"] == true { paint("32", "Settings applied.") } else { "No change.".into() });
            if v["changed"] == true && ch.iter().any(|(k, _)| k == "forward") {
                println!("New target ports must also be allowed on the foreign server (setting allow_ports).");
            }
            Ok(())
        }
        ["methods"] => more::methods(json_out),
        // Deliberately not in USAGE, the panel or the docs.
        ["spoof-check", ref rest @ ..] => spoofcheck::run(rest),
        ["config", n] => more::show_config(n),
        ["start" | "stop", n, "--once"] => {
            call(&json!({ "op": a[0], "name": n, "once": true }))?;
            println!(
                "{}",
                paint(
                    "32",
                    &format!(
                        "{n} {}, until the server starts again.",
                        if a[0] == "start" { "started" } else { "stopped" }
                    )
                )
            );
            Ok(())
        }
        ["boot", n, what @ ("on" | "off")] => {
            call(&json!({ "op": "boot", "name": n, "on": what == "on" }))?;
            println!("{n} {} with the server.", if what == "on" { "starts" } else { "does not start" });
            Ok(())
        }
        ["monitor"] => more::monitor(None),
        ["monitor", n] => more::monitor(Some(n)),
        ["ping", n] => more::ping(n, 10, json_out),
        ["ping", n, c] => more::ping(n, c.parse().map_err(|_| format!("'{c}' is not a number"))?, json_out),
        ["iperf", ref rest @ ..] => more::iperf(rest, json_out),
        ["pool", ref rest @ ..] => more::pool(rest, json_out),
        ["system", ref rest @ ..] => more::system(rest, json_out),
        ["services" | "service", ref rest @ ..] => more::services(rest, json_out),
        ["audit"] => more::audit(json_out),
        ["last-error"] => more::last_error(json_out),
        ["license"] => {
            println!("Not needed. TITAN is complete without a license, and no engine of another vendor is attached.");
            Ok(())
        }
        ["start", n] => simple("start", n, "started"),
        ["stop", n] => simple("stop", n, "stopped"),
        ["restart", n] => simple("restart", n, "restarted"),
        ["delete", n] => simple("delete", n, "deleted"),
        ["token", n] => {
            let v = call(&json!({ "op": "token", "name": n }))?;
            field("Pairing token", text(&v["token"]));
            field("Token expires", status::timestamp(v["expires"].as_u64().unwrap_or(0)));
            Ok(())
        }
        ["bench", n, ref opts @ ..] => run_bench(n, opts, json_out),
        ["diagnose", ref opts @ ..] => run_diagnose(opts, json_out),
        ["protoscan", ip, ref opts @ ..] => run_protoscan(ip, opts, json_out),
        ["conntest", ip, ref opts @ ..] => run_conntest(ip, opts, json_out),
        ["logs"] => follow_log(None),
        ["logs", n] => follow_log(Some(n)),
        ["discover", ref rest @ ..] if rest.len() <= 1 => {
            let eps = match rest.first() {
                Some(p) => vec![discover::toward(p.parse().map_err(|_| format!("'{p}' is not a valid IP address"))?)?],
                None => [false, true].into_iter().filter_map(|v6| discover::default_endpoint(v6).ok()).collect(),
            };
            if json_out {
                println!("{}", json!({ "endpoints": eps, "addresses": discover::addresses()? }));
                return Ok(());
            }
            for e in &eps {
                field("Interface", &e.interface);
                field(if e.local.is_ipv4() { "Local IPv4" } else { "Local IPv6" }, e.local);
                field("Link MTU", e.link_mtu);
                field("Behind NAT", if e.private { "likely (private address)" } else { "no" });
            }
            if eps.is_empty() { Err("no default route found".into()) } else { Ok(()) }
        }
        ["check-config", ref rest @ ..] if rest.len() <= 1 => {
            let root = rest.first().map_or_else(config_dir, PathBuf::from);
            let dir = root.join("tunnels");
            let mut bad = 0;
            for (f, e) in titan_core::balance::Files(root.join("balance")).load().into_iter().filter_map(Result::err) {
                bad += 1;
                eprintln!("{f}: {e}");
            }
            for r in (config::Store { dir }).load()? {
                match r {
                    Ok(t) => println!("{}: valid", t.name),
                    Err((f, e)) => {
                        bad += 1;
                        eprintln!("{f}: {e}");
                    }
                }
            }
            if bad > 0 { Err(format!("{bad} invalid configuration file(s)")) } else { Ok(()) }
        }
        // Used by the installer when it replaces 0.1.0-alpha.1.
        ["migrate-config", dir] => {
            let store = config::Store { dir: Path::new(dir).join("tunnels") };
            for mut t in store.load()?.into_iter().flatten() {
                if t.keep_open_ports() {
                    store.save(&t)?;
                    println!("{}: the peer may still use every target port of this server, as before.", t.name);
                    println!("  Restrict it with: titan set {} allow_ports=443,8443", t.name);
                }
            }
            Ok(())
        }
        ["kernel"] => kernel(json_out),
        ["kernel", "upgrade"] => kernel_upgrade(),
        ["port", ref rest @ ..] => port(rest, json_out),
        ["balancer", ref rest @ ..] => balancer(rest, json_out),
        ["panel", ..] => companion("titan-panel", &args[1..]),
        // One word for both sides: a node talks about itself, the panel about its nodes.
        ["node", ref rest @ ..] => {
            let own = matches!(rest.first(), Some(&("join" | "leave" | "test" | "run")));
            if own || config_dir().join("node.toml").exists() || !config_dir().join("panel.toml").exists() {
                companion("titan-agent", &args[1..])
            } else {
                companion("titan-panel", &args)
            }
        }
        [what @ ("update" | "backup" | "restore" | "uninstall"), ref rest @ ..] => {
            let lib = std::env::var_os("TITAN_LIB").map_or_else(|| "/usr/local/lib/titan".into(), PathBuf::from);
            let mut c = Command::new("bash");
            match what {
                "backup" | "restore" => c.arg(lib.join("backup.sh")).arg(what),
                _ => c.arg(lib.join(format!("{what}.sh"))),
            };
            Err(format!("cannot run bash: {}", c.args(rest).exec()))
        }
        ["accel"] | ["accel", "status"] => accel("status"),
        ["accel", what @ ("enable" | "disable")] => accel(what),
        ["purge"] => {
            for n in direct::owned()? {
                direct::teardown(&n)?;
                println!("Removed interface of {n}");
            }
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let red = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
            if red {
                eprintln!("\x1b[31mError: {e}\x1b[0m")
            } else {
                eprintln!("Error: {e}")
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(settings: &[(&str, &str)]) -> Map<String, Value> {
        let settings: Vec<Value> = settings.iter().map(|(k, v)| json!([k, v])).collect();
        let mut m = Map::new();
        m.insert("role".into(), "iran".into());
        m.insert("remote".into(), "203.0.113.2".into());
        m.insert("settings".into(), Value::Array(settings));
        m
    }
    fn spoof(settings: &[(&str, &str)]) -> Result<Option<SpoofCreate>, String> {
        check_spoof(config::Transport::Spoof, &spec(settings))
    }
    const BOTH: [(&str, &str); 2] = [("spoof_ips", "198.51.100.1,198.51.100.2"), ("peer_spoof_ips", "203.0.113.9")];

    #[test]
    fn spoof_create_is_checked_and_mirrored() {
        let mut settings = BOTH.to_vec();
        settings.extend([("spoof_method", "tcp"), ("spoof_port", "443"), ("proto_override", "58")]);
        let s = spoof(&settings).unwrap().unwrap();
        assert_eq!(s.method, SpoofMethod::Tcp);
        assert_eq!(
            s.foreign_command("198.51.100.10"),
            "titan create --transport ip.spoof --role foreign --remote 198.51.100.10 --token - \
             --set spoof_ips=203.0.113.9 --set peer_spoof_ips=198.51.100.1,198.51.100.2 \
             --set spoof_method=tcp --set spoof_port=443 --set proto_override=58"
        );
        // Defaults: the UDP shape, the tunnel port, the shape's own protocol number.
        let s = spoof(&BOTH).unwrap().unwrap();
        assert_eq!((s.method, s.source_port, s.proto_override), (SpoofMethod::Udp, None, None));
        assert!(s.foreign_command("198.51.100.10").ends_with("--set spoof_method=udp --set spoof_port=auto"));
    }

    #[test]
    fn spoof_create_refuses_what_cannot_work() {
        for (settings, want) in [
            (vec![], "spoof_ips and peer_spoof_ips"),
            (vec![("spoof_ips", "198.51.100.1")], "needs peer_spoof_ips"),
            (vec![("peer_spoof_ips", "203.0.113.9")], "needs spoof_ips"),
            (vec![("spoof_ips", "none"), ("peer_spoof_ips", "203.0.113.9")], "needs spoof_ips"),
            (vec![("spoof_ips", "198.51.100.999"), ("peer_spoof_ips", "203.0.113.9")], "spoof_ips:"),
            (vec![("spoof_ips", "2001:db8::1"), ("peer_spoof_ips", "203.0.113.9")], "not an IPv4 address"),
        ] {
            assert!(spoof(&settings).unwrap_err().contains(want), "{settings:?}");
        }
        for (k, v, want) in [
            ("spoof_method", "dns", "spoof_method must be one of: udp, tcp, icmp, ipip, gre, esp"),
            ("spoof_port", "70000", "spoof_port must be auto or 1-65535"),
            ("proto_override", "256", "proto_override must be auto or 0-255"),
            ("proto_override", "-1", "proto_override must be auto or 0-255"),
        ] {
            let mut settings = BOTH.to_vec();
            settings.push((k, v));
            assert!(spoof(&settings).unwrap_err().contains(want), "{k}={v}");
        }
        // The real address of the other server, and a role, are part of it.
        let mut m = spec(&BOTH);
        m.remove("remote");
        assert!(check_spoof(config::Transport::Spoof, &m).unwrap_err().contains("--remote"));
        let mut m = spec(&BOTH);
        m.insert("remote".into(), "2001:db8::2".into());
        assert!(check_spoof(config::Transport::Spoof, &m).unwrap_err().contains("IPv4"));
    }

    #[test]
    fn spoof_settings_belong_to_spoof_alone() {
        for settings in [vec![("spoof_ips", "198.51.100.1")], vec![("spoof_method", "tcp")]] {
            let e = check_spoof(config::Transport::Udp, &spec(&settings)).unwrap_err();
            assert!(e.contains("ip.spoof tunnels only"), "{e}");
        }
        // proto_override is a setting of other methods too; only its range is checked here.
        assert_eq!(check_spoof(config::Transport::Udp, &spec(&[("proto_override", "17")])).unwrap(), None);
        assert!(check_spoof(config::Transport::Udp, &spec(&[("proto_override", "256")])).is_err());
        assert_eq!(check_spoof(config::Transport::Udp, &spec(&[])).unwrap(), None);
    }
}
