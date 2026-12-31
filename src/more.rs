//! Commands for the server itself and for watching tunnels.
use super::{call, field, human, paint, state_text, text};
use serde_json::{Map, Value, json};
use std::io::{IsTerminal, Read, Write};
use std::process::{Command, Stdio};
use titan_core::options::Vip;
use titan_core::{probe, status, system};

/// Settings that `create` takes as options of their own, with the name `set` knows them by.
/// Those of the VIP family have the same name in both places.
const OPTIONS: [(&str, &str); 30] = [
    ("side", "role"),
    ("tun_name", "tun_name"),
    ("tun_ip", "tun_ip"),
    ("tun_peer_ip", "tun_peer_ip"),
    ("peer_ip", "peer_ip"),
    ("ip_pool", "ip_pool"),
    ("workers", "workers"),
    ("busy_poll_us", "busy_poll_us"),
    ("gaming_src_idx", "gaming_src_idx"),
    ("socks_proxy", "socks_proxy"),
    ("socks_auth", "socks_auth"),
    ("proto_override", "proto_override"),
    ("nic", "nic"),
    ("error_correction", "error_correction"),
    ("learn_peer", "learn_peer"),
    ("offload", "offload"),
    ("engine", "engine"),
    ("flow_offload", "flow_offload"),
    ("bind", "bind"),
    ("target_host", "target_host"),
    ("ttl", "ttl"),
    ("rate_limit", "rate_limit"),
    ("mss_clamp", "mss_clamp"),
    ("routes", "routes"),
    ("max_connections", "max_connections"),
    ("connections", "connections"),
    ("spoof_ips", "spoof_ips"),
    ("peer_spoof_ips", "peer_spoof_ips"),
    ("spoof_port", "spoof_port"),
    ("spoof_method", "spoof_method"),
];
pub fn setting(option: &str) -> Option<&'static str> {
    let vip = || Vip::KEYS.into_iter().find(|k| *k == option);
    OPTIONS.iter().find(|x| x.0 == option).map(|x| x.1).or_else(vip)
}

/// A line from standard input, for values that must not be seen in the process list.
pub fn secret(what: &str) -> Result<String, String> {
    let mut s = String::new();
    if std::io::stdin().is_terminal() {
        eprint!("{what}: ");
        let echo = |on: &str| Command::new("stty").arg(on).stdin(Stdio::inherit()).status();
        let _ = echo("-echo");
        let r = std::io::stdin().read_line(&mut s);
        let _ = echo("echo");
        eprintln!();
        r.map_err(|e| e.to_string())?;
    } else {
        std::io::stdin().take(4096).read_to_string(&mut s).map_err(|e| e.to_string())?;
    }
    Ok(s.trim().into())
}
/// One `KEY=VALUE`. A login and a shared secret are read from standard input.
pub fn pair(k: &str, v: &str) -> Result<(String, String), String> {
    if k == "socks_auth" && !matches!(v, "" | "none" | "set") {
        if v != "-" {
            return Err("a login on the command line can be seen by every user of this server; use socks_auth=- and \
                        give USER:PASSWORD on standard input"
                .into());
        }
        return Ok((k.into(), secret("Proxy login (USER:PASSWORD)")?));
    }
    if k == "psk" && !matches!(v, "" | "auto" | "set") {
        if v != "-" {
            return Err(
                "a secret on the command line can be seen by every user of this server; use psk=- and give it \
                        on standard input"
                    .into(),
            );
        }
        return Ok((k.into(), secret("PSK")?));
    }
    Ok((k.into(), v.into()))
}

pub fn methods(json_out: bool) -> Result<(), String> {
    let v = probe::capabilities();
    if json_out {
        println!("{v}");
        return Ok(());
    }
    let mut family = String::new();
    for m in v["methods"].as_array().into_iter().flatten() {
        let f = text(&m["family"]);
        if f != family {
            println!(
                "{}",
                paint(
                    "38;5;117",
                    match &*f {
                        "ip" => "DIRECT TUNNELS",
                        "vip" => "VIP TUNNELS",
                        _ => "REVERSE TUNNELS",
                    }
                )
            );
            family = f;
        }
        let safe = match (m["encrypted"] == true, m["security"].as_str()) {
            (true, _) => "encrypted",
            (_, Some("unknown")) => "unknown",
            _ => "not encrypted",
        };
        let state = m["reason"].as_str().map_or_else(|| paint("32", "ready"), |r| paint("33", r));
        println!(" {:<2} {:<11}{:<18}{safe:<15}{state}", text(&m["slot"]), text(&m["name"]), text(&m["id"]));
    }
    println!("{}", paint("38;5;117", "FORWARDING ENGINES OF DIRECT AND VIP TUNNELS"));
    for e in v["engines"].as_array().into_iter().flatten() {
        let state = e["reason"].as_str().map_or_else(|| paint("32", "ready"), |r| paint("33", r));
        println!("    {:<11}{:<18}{state}", text(&e["id"]), text(&e["protocols"]));
    }
    Ok(())
}

fn ask(v: Value) -> Result<Value, String> {
    call(&json!({ "op": "system", "ask": v }))
}
fn sure(what: &str, yes: bool) -> Result<bool, String> {
    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        return Err(format!("{what} Add --yes to confirm"));
    }
    print!("{what} Type yes to go on: ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut a = String::new();
    std::io::stdin().read_line(&mut a).map_err(|e| e.to_string())?;
    let ok = a.trim() == "yes";
    if !ok {
        println!("Nothing was changed.");
    }
    Ok(ok)
}
fn show_preview(v: &Value) {
    println!("{}", text(&v["note"]));
    println!("{:<36}{:<26}{:<26}Effect", "Setting", "Now", "Proposed");
    for r in v["rows"].as_array().into_iter().flatten() {
        let line =
            format!("{:<36}{:<26}{:<26}", text(&r["key"]), r["current"].as_str().unwrap_or("-"), text(&r["proposed"]));
        println!("{}{}", if r["change"] == true { paint("33", &line) } else { line }, text(&r["effect"]));
        if !text(&r["requirement"]).starts_with("None") {
            println!("{:<36}{}", "", text(&r["requirement"]));
        }
    }
    for r in v["given_back"].as_array().into_iter().flatten() {
        println!(
            "{:<36}{:<26}{:<26}Goes back to what it was",
            text(&r["key"]),
            text(&r["current"]),
            text(&r["proposed"])
        );
    }
    println!("{}", text(&v["scope"]));
}
pub fn system(a: &[&str], json_out: bool) -> Result<(), String> {
    let yes = a.contains(&"--yes");
    let a: Vec<&str> = a.iter().copied().filter(|x| *x != "--yes").collect();
    let on = |s: &str| match s {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("on or off?".to_string()),
    };
    match a[..] {
        [] => {
            let v = ask(json!({ "do": "look" }))?;
            if json_out {
                println!("{v}");
                return Ok(());
            }
            field("Profile", v["profile"].as_str().unwrap_or("none; the server's own settings"));
            field("Changed", format!("{} settings, {} still as TITAN set them", v["changed"], v["still_set"]));
            field("IP forwarding", if v["forwarding"] == true { "on" } else { "off" });
            field("TCP control", text(&v["congestion"]));
            field(
                "Connection check",
                if v["monitor"] == true { "100 echo requests every 10 minutes" } else { "light only" },
            );
            for (k, l) in [("nftables", "nftables"), ("haproxy", "HAProxy"), ("iperf3", "iperf3")] {
                let p = &v["programs"][k];
                field(l, p.as_str().map_or(if *p == true { "installed" } else { "not installed" }, |s| s));
            }
            println!("\nProfiles: fast, balance, latency. See what one changes: titan system preview fast");
            Ok(())
        }
        ["preview", p] => {
            let v = ask(json!({ "do": "preview", "profile": p }))?;
            if json_out {
                println!("{v}")
            } else {
                show_preview(&v)
            }
            Ok(())
        }
        ["apply", p] => {
            show_preview(&ask(json!({ "do": "preview", "profile": p }))?);
            if sure("This changes the kernel settings above for every program on this server.", yes)? {
                let v = ask(json!({ "do": "apply", "profile": p }))?;
                println!("{}", paint("32", &format!("Profile {p} is active.")));
                for l in v["left_out"].as_array().into_iter().flatten() {
                    println!("Left out: {} ({})", text(&l["key"]), text(&l["reason"]));
                }
                println!("The values from before are kept: titan system restore");
            }
            Ok(())
        }
        ["restore"] => {
            let v = ask(json!({ "do": "restore" }))?;
            if json_out {
                println!("{v}");
                return Ok(());
            }
            println!("{}", paint("32", "The settings from before are back."));
            for k in v["kept"].as_array().into_iter().flatten() {
                println!(
                    "Not touched, because somebody else has changed it since: {}",
                    text(k.get("key").unwrap_or(k))
                );
            }
            Ok(())
        }
        ["forwarding", s] => {
            let s = on(s)?;
            if sure("IP forwarding is a setting of the whole server.", yes)? {
                ask(json!({ "do": "forwarding", "on": s }))?;
                println!("IP forwarding is {}.", if s { "on" } else { "off, unless it was on before TITAN" });
            }
            Ok(())
        }
        ["monitor", s] => {
            let s = on(s)?;
            ask(json!({ "do": "monitor", "on": s }))?;
            println!("The thorough connection check is {}.", if s { "on" } else { "off" });
            Ok(())
        }
        _ => Err("usage: titan system [preview|apply fast|balance|latency] [restore] [forwarding on|off] \
                  [monitor on|off] [--yes]"
            .into()),
    }
}
pub fn services(a: &[&str], json_out: bool) -> Result<(), String> {
    match a {
        [] => {
            let v = ask(json!({ "do": "look" }))?;
            let v = &v["services"];
            if json_out {
                println!("{v}");
                return Ok(());
            }
            for s in v.as_array().into_iter().flatten() {
                let state = match (s["installed"] == true, s["state"].as_str()) {
                    (false, _) => paint("90", "not installed"),
                    (_, Some("active")) => paint("32", "running"),
                    (_, Some("failed")) => paint("31", "failed"),
                    (_, x) => paint("33", x.unwrap_or("unknown")),
                };
                let boot = if s["at_boot"] == true { "starts at boot" } else { "" };
                println!("{:<10}{state:<24}{boot:<16}{}", text(&s["unit"]), text(&s["about"]));
            }
            println!("\ntitan services start|stop|restart|reload|enable|disable NAME");
            Ok(())
        }
        [action, unit] => {
            let v = ask(json!({ "do": "service", "unit": unit, "action": action }))?;
            println!("{unit}: {}", text(&v["state"]));
            Ok(())
        }
        _ => Err("usage: titan services [start|stop|restart|reload|enable|disable haproxy|danted|sockd]".into()),
    }
}
/// Source addresses of one end of an IP tunnel.
pub fn pool(a: &[&str], json_out: bool) -> Result<(), String> {
    let send = |n: &str, more: Value| {
        let mut v = json!({ "op": "pool", "name": n });
        for (k, x) in more.as_object().into_iter().flatten() {
            v[k] = x.clone();
        }
        let v = call(&v)?;
        if v["choice_removed"] == true {
            println!("The address chosen with gaming_src_idx is gone; the usual one is used now.");
        }
        println!("{}", paint("32", "Address list changed."));
        Ok(())
    };
    match a {
        [n] => {
            let v = call(&json!({ "op": "status", "name": n }))?;
            let p = v["pool"].as_array().ok_or("only IP tunnels have a list of source addresses")?;
            if json_out {
                println!("{}", v["pool"]);
            } else if p.is_empty() {
                println!("No list: the address of the route is used ({}).", text(&v["effective"]["source"]));
            } else {
                for (i, a) in p.iter().enumerate() {
                    println!("{:<4}{}{}", i + 1, text(a), if v["effective"]["source"] == *a { "  in use" } else { "" });
                }
            }
            Ok(())
        }
        [n, "add", list @ ..] if !list.is_empty() => send(n, json!({ "add": list.join(",") })),
        [n, "remove", list @ ..] if !list.is_empty() => send(n, json!({ "remove": list })),
        [n, "replace", old, new] => send(n, json!({ "replace": [[old, new]] })),
        _ => Err("usage: titan pool TUNNEL [add ADDRESS... | remove ADDRESS... | replace OLD NEW]".into()),
    }
}
pub fn ping(n: &str, count: u32, json_out: bool) -> Result<(), String> {
    let v = call(&json!({ "op": "ping", "name": n, "count": count }))?;
    if json_out {
        println!("{v}");
        return Ok(());
    }
    if let Some(e) = v["error"].as_str() {
        return Err(format!("the check could not be made: {e}"));
    }
    field("Sent / received", format!("{} / {}", v["sent"], v["received"]));
    field("Loss", format!("{:.1} %", v["loss_percent"].as_f64().unwrap_or(0.0)));
    if v["avg_ms"].is_number() {
        let f = |k: &str| v[k].as_f64().unwrap_or(0.0);
        field(
            "Round trip",
            format!(
                "min {:.2}, average {:.2}, max {:.2}, deviation {:.2} ms",
                f("min_ms"),
                f("avg_ms"),
                f("max_ms"),
                f("mdev_ms")
            ),
        );
    }
    if v["received"] == 0 {
        println!(
            "Echo requests may be filtered on the other server; this alone does not mean that the tunnel is down."
        );
    }
    Ok(())
}
pub fn iperf(a: &[&str], json_out: bool) -> Result<(), String> {
    let usage = "usage: titan iperf TUNNEL serve | titan iperf TUNNEL [--seconds N] [--streams N] [--udp] [--down]";
    let [n, rest @ ..] = a else { return Err(usage.into()) };
    let mut m =
        json!({ "op": "iperf", "name": n, "serve": false, "seconds": 5, "streams": 1, "udp": false, "down": false });
    let mut it = rest.iter();
    while let Some(k) = it.next() {
        match *k {
            "serve" => m["serve"] = true.into(),
            "--udp" => m["udp"] = true.into(),
            "--down" => m["down"] = true.into(),
            "--seconds" | "--streams" => {
                let v: u32 = it.next().and_then(|v| v.parse().ok()).ok_or(usage)?;
                m[&k[2..]] = v.into();
            }
            _ => return Err(usage.into()),
        }
    }
    let v = call(&m)?;
    if json_out {
        println!("{v}");
    } else if m["serve"] == true {
        println!("Waiting for one test on {}:{} for a minute.", text(&v["address"]), v["port"]);
    } else {
        field(&text(&v["direction"]), format!("{:.1} Mbit/s received", v["mbps"].as_f64().unwrap_or(0.0)));
        if v["udp"] == true {
            field("Loss", format!("{:.2} %", v["loss_percent"].as_f64().unwrap_or(0.0)));
        }
    }
    Ok(())
}
pub fn audit(json_out: bool) -> Result<(), String> {
    let v = call(&json!({ "op": "audit" }))?;
    if json_out {
        println!("{v}");
        return Ok(());
    }
    for x in v.as_array().into_iter().flatten() {
        println!(
            "{}  {:<13}{:<9}{:<20}{:<26}{}",
            status::timestamp(x["at"].as_u64().unwrap_or(0)),
            text(&x["by"]),
            text(&x["op"]),
            x["name"].as_str().unwrap_or(""),
            x["what"].as_str().unwrap_or(""),
            x["error"].as_str().unwrap_or(if x["ok"] == true { "ok" } else { "refused" })
        );
    }
    Ok(())
}
pub fn last_error(json_out: bool) -> Result<(), String> {
    let v = call(&json!({ "op": "list" }))?;
    let mut out = Vec::new();
    for t in v["tunnels"].as_array().into_iter().flatten() {
        let s = &t["status"];
        let why = s["message"].as_str().filter(|m| !m.is_empty());
        if let Some(m) = why.or(s["degraded"].as_str()) {
            out.push(json!({ "tunnel": t["name"], "phase": t["phase"], "message": m, "since": s["since"] }));
        }
    }
    if json_out {
        println!("{}", json!(out));
    } else if out.is_empty() {
        println!("No tunnel reports a problem.");
    } else {
        for x in out {
            println!("{:<20}{:<14}{}", text(&x["tunnel"]), text(&x["phase"]), text(&x["message"]));
        }
    }
    Ok(())
}
/// The settings of a tunnel as it is stored, and what the engine makes of them. No keys.
pub fn show_config(n: &str) -> Result<(), String> {
    let v = call(&json!({ "op": "status", "name": n }))?;
    println!("# {n}: {} ({}); keys and logins are never shown", text(&v["display"]), text(&v["role"]));
    if v["legacy"] == true {
        println!("# made by an older version; it keeps working, but no new ones of this kind are made");
    }
    for s in v["settings"].as_array().into_iter().flatten() {
        println!("{} = {}", text(&s[0]), text(&s[1]));
    }
    println!("start_at_boot = {}", v["enabled"]);
    println!("\n# in effect now");
    for (k, x) in v["effective"].as_object().into_iter().flatten().filter(|x| !x.1.is_null()) {
        println!("{k} = {}", text(x));
    }
    Ok(())
}

// ---------------------------------------------------------------- live view

struct Screen(Option<String>);
impl Screen {
    fn stty(args: &[&str]) -> Option<String> {
        let o = Command::new("stty").args(args).stdin(Stdio::inherit()).output().ok()?;
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
    }
    fn open() -> Self {
        let old = Self::stty(&["-g"]);
        // Reads wait for a second at most; Ctrl-C arrives as a key, so that the screen is restored.
        Self::stty(&["-icanon", "-echo", "-isig", "min", "0", "time", "10"]);
        print!("\x1b[?1049h\x1b[?25l");
        Self(old)
    }
}
impl Drop for Screen {
    fn drop(&mut self) {
        print!("\x1b[?25h\x1b[?1049l");
        let _ = std::io::stdout().flush();
        if let Some(o) = &self.0 {
            Self::stty(&[o]);
        }
    }
}
/// Counters of one tunnel between two looks.
#[derive(Default, Clone)]
struct Seen {
    at: f64,
    started: u64,
    rx: u64,
    tx: u64,
    rxp: u64,
    txp: u64,
    peak: (f64, f64),
    sum: (f64, f64),
    n: f64,
}
fn bits(b: f64) -> String {
    let (mut n, mut u) = (b * 8.0, 0);
    while n >= 1000.0 && u < 4 {
        n /= 1000.0;
        u += 1;
    }
    format!("{n:.*} {}bit/s", usize::from(u > 1), ["", "k", "M", "G", "T"][u])
}
/// `titan monitor`: refreshed every second until q.
pub fn monitor(only: Option<&str>) -> Result<(), String> {
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        return Err("this needs a terminal; for programs there is: titan list --json".into());
    }
    let _screen = Screen::open();
    let (mut load, mut seen) = (system::Load::default(), std::collections::HashMap::<String, Seen>::new());
    let t0 = std::time::Instant::now();
    loop {
        let (l, v) = (load.read(), call(&json!({ "op": "list" })));
        let mut o = String::from("\x1b[H");
        let mut line = |s: String| {
            o.push_str(&s);
            o.push_str("\x1b[K\r\n");
        };
        let f = |k: &str| l[k].as_f64().unwrap_or(0.0);
        let up = l["uptime"].as_u64().unwrap_or(0);
        line(format!(
            "{}  {} · {}",
            paint("1;38;5;117", "TITAN TUNNEL"),
            env!("CARGO_PKG_VERSION"),
            system::hostname()
        ));
        line(format!(
            "CPU {:>3.0} %   memory {} of {}   load {}   up {}d {:02}:{:02}",
            f("cpu_percent"),
            human(f("memory_used")),
            human(f("memory_total")),
            l["load_average"]
                .as_array()
                .map(|a| a.iter().map(|x| format!("{:.2}", x.as_f64().unwrap_or(0.0))).collect::<Vec<_>>().join(" "))
                .unwrap_or_default(),
            up / 86400,
            up / 3600 % 24,
            up / 60 % 60
        ));
        line(String::new());
        match v {
            Err(e) => line(paint("31", &e)),
            Ok(v) => {
                let now = t0.elapsed().as_secs_f64();
                let started = v["started"].as_u64().unwrap_or(0);
                for t in v["tunnels"].as_array().into_iter().flatten() {
                    let name = text(&t["name"]);
                    if t["temporary"] == true || only.is_some_and(|n| n != name) {
                        continue;
                    }
                    let (s, c) = (&t["status"], &t["counters"]);
                    let n = |k: &str| c[k].as_u64().unwrap_or(0);
                    let e = seen.entry(name.clone()).or_default();
                    let secs = now - e.at;
                    let new = (n("rx_bytes"), n("tx_bytes"), n("rx_packets"), n("tx_packets"));
                    // First look, or counters that began again: no rate for this second.
                    let fresh = e.at == 0.0 || e.started != started || new.0 < e.rx || new.1 < e.tx;
                    let per = |a: u64, b: u64| if fresh { 0.0 } else { a.saturating_sub(b) as f64 / secs.max(0.1) };
                    let r = (per(new.0, e.rx), per(new.1, e.tx), per(new.2, e.rxp), per(new.3, e.txp));
                    if !fresh {
                        e.peak = (e.peak.0.max(r.0), e.peak.1.max(r.1));
                        e.sum = (e.sum.0 + r.0, e.sum.1 + r.1);
                        e.n += 1.0;
                    }
                    (e.at, e.started, e.rx, e.tx, e.rxp, e.txp) = (now, started, new.0, new.1, new.2, new.3);
                    let ms = |k: &str| s[k].as_f64().map_or("-".into(), |x| format!("{x:.1} ms"));
                    line(format!("{}  {}  {}", paint("1", &name), text(&t["display"]), state_text(&text(&t["phase"]))));
                    line(format!(
                        "  in  {:>14}  average {:>14}  peak {:>14}  {:>9.0} pkt/s  total {}",
                        bits(r.0),
                        bits(e.sum.0 / e.n.max(1.0)),
                        bits(e.peak.0),
                        r.2,
                        human(new.0 as f64)
                    ));
                    line(format!(
                        "  out {:>14}  average {:>14}  peak {:>14}  {:>9.0} pkt/s  total {}",
                        bits(r.1),
                        bits(e.sum.1 / e.n.max(1.0)),
                        bits(e.peak.1),
                        r.3,
                        human(new.1 as f64)
                    ));
                    let loss = s["loss_percent"].as_f64().map_or("-".into(), |x| format!("{x:.1} %"));
                    let drops = n("rx_dropped") + n("tx_dropped") + n("udp_dropped") + n("dropped");
                    line(format!(
                        "  round trip {}   jitter {}   loss {loss}   dropped {drops}",
                        ms("rtt_ms"),
                        ms("jitter_ms")
                    ));
                    if let Some(m) = s["message"].as_str().filter(|m| !m.is_empty()) {
                        line(format!("  {m}"));
                    }
                    line(String::new());
                }
                if v["tunnels"].as_array().is_none_or(Vec::is_empty) {
                    line("No tunnels.".into());
                }
            }
        }
        line(paint("90", "q: leave"));
        print!("{o}\x1b[J");
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        let mut b = [0u8; 8];
        let n = std::io::stdin().read(&mut b).map_err(|e| e.to_string())?;
        if b[..n].iter().any(|k| matches!(k, b'q' | b'Q' | 3 | 27)) {
            return Ok(());
        }
    }
}

/// Options that go into `settings` of the request for a new tunnel.
pub fn into_settings(m: &mut Map<String, Value>, k: &str, v: &str) -> Result<bool, String> {
    let Some(key) = setting(k) else { return Ok(false) };
    let (k, v) = pair(key, v)?;
    let list = m.entry("settings").or_insert_with(|| json!([]));
    if let Some(l) = list.as_array_mut() {
        l.push(json!([k, v]));
    }
    Ok(true)
}
