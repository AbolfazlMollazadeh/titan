//! `titan panel tunnel|test|speed|mtu`: what the pages offer, for the command line.
use crate::db::Result;
use crate::{ask, color, node_id};
use serde_json::{Value, json};
use std::io::{IsTerminal, Write};
use std::time::Duration;
use titan_core::status::timestamp;

/// `--key value` options; `flags` take no value.
fn options<'a>(a: &[&'a str], known: &[&str], flags: &[&str]) -> Result<(Vec<&'a str>, Value)> {
    let (mut plain, mut o, mut it) = (Vec::new(), json!({}), a.iter());
    while let Some(x) = it.next() {
        match x.strip_prefix("--") {
            Some(k) if flags.contains(&k) => o[k] = true.into(),
            Some(k) if known.contains(&k) => {
                let v = *it.next().ok_or_else(|| format!("--{k} needs a value"))?;
                o[k] = match k {
                    "protocols" | "ports" => v.split(',').map(str::trim).filter(|x| !x.is_empty()).collect(),
                    "name" => v.into(),
                    _ => v.parse::<u64>().map(Value::from).map_err(|_| format!("--{k} needs a number"))?,
                };
            }
            Some(_) => return Err(format!("unknown option {x}")),
            None => plain.push(*x),
        }
    }
    Ok((plain, o))
}
fn server(name: &str) -> Result<i64> {
    if name == "0" { Ok(0) } else { node_id(name) }
}
fn tunnel(name: &str) -> Result<Value> {
    let s = ask("GET", "state", "", Value::Null)?;
    let t: Vec<&Value> =
        s["tunnels"].as_array().into_iter().flatten().filter(|t| t["id"] == name || t["name"] == name).collect();
    match t[..] {
        [t] => Ok(t.clone()),
        [] => Err(format!("no tunnel named {name}")),
        _ => Err(format!("{name} exists on more than one server; use its key from 'titan panel tunnels'")),
    }
}
/// Scripts written for older versions still name a traffic limit.
fn older(o: &mut Value) {
    if o.as_object_mut().is_some_and(|o| o.remove("megabytes").is_some()) {
        eprintln!("Note: --megabytes has no effect; a test ends by time only (--seconds).");
    }
}
fn num(v: &Value, digits: usize) -> String {
    v.as_f64().map_or("-".into(), |v| format!("{v:.digits$}"))
}
fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("-")
}
/// Wait for a test and return its result. Ctrl-C leaves the test running.
fn finish(id: &Value) -> Result<Value> {
    let live = std::io::stderr().is_terminal();
    loop {
        std::thread::sleep(Duration::from_millis(700));
        let s = ask("GET", "state", "", Value::Null)?;
        let j = &s["job"];
        if j["id"] != *id {
            break;
        }
        if live {
            let what = j["current"].as_str().or(j["phase"].as_str()).unwrap_or("measuring");
            eprint!("\r  {} of {}: {what:<24}", j["done"].as_u64().unwrap_or(0), j["plan"]["steps"]);
            let _ = std::io::stderr().flush();
        }
    }
    if live {
        eprint!("\r{:50}\r", "");
    }
    let t = ask("GET", &format!("tests/{id}"), "", Value::Null)?;
    match t["state"].as_str() {
        Some("done") => Ok(t),
        // What was measured before the end is worth showing.
        Some(_) if t["result"]["transports"].is_array() => Ok(t),
        s => Err(t["result"]["error"]
            .as_str()
            .map_or_else(|| format!("the test ended: {}", s.unwrap_or("?")), String::from)),
    }
}

pub fn command(what: &str, rest: &[&str], json_out: bool) -> Result<()> {
    match (what, rest) {
        ("tunnels", []) => {
            let s = ask("GET", "state", "", Value::Null)?;
            if json_out {
                println!("{}", s["tunnels"]);
                return Ok(());
            }
            println!("{:<18}{:<11}{:<16}{:<16}{:<14}Latency", "Key", "Protocol", "Iran", "Foreign", "State");
            for t in s["tunnels"].as_array().into_iter().flatten() {
                let (i, f) = (text(&t["iran"]["name"]), text(&t["node"]["name"]));
                let ms = t["rtt"].as_f64().map_or("-".into(), |r| format!("{r:.1} ms"));
                println!(
                    "{:<18}{:<11}{i:<16}{f:<16}{:<14}{ms}",
                    text(&t["id"]),
                    text(&t["transport"]),
                    text(&t["state"])
                );
            }
            Ok(())
        }
        ("tunnel", ["add", rest @ ..]) => {
            let (p, mut o) = options(rest, &["name", "port", "ports", "mtu"], &["yes"])?;
            let [iran, foreign, transport] = p[..] else {
                return Err(
                    "usage: titan panel tunnel add IRAN FOREIGN PROTOCOL [--name N] [--port N] [--ports LIST]".into()
                );
            };
            (o["iran"], o["node"], o["transport"]) = (server(iran)?.into(), server(foreign)?.into(), transport.into());
            o["confirm"] = o["yes"].take().as_bool().unwrap_or(false).into();
            o.as_object_mut().expect("object").remove("yes");
            let plan = ask("POST", "plan", "", o.clone())?;
            for x in plan["problems"].as_array().into_iter().flatten() {
                let free: Vec<_> = x["alternatives"].as_array().into_iter().flatten().map(Value::to_string).collect();
                let free = if free.is_empty() { String::new() } else { format!(" (free: {})", free.join(", ")) };
                eprintln!("  {}: {}{free}", text(&x["server"]), text(&x["text"]));
            }
            if plan["ok"] != true {
                return Err("nothing was created".into());
            }
            let r = ask("POST", "tunnels", "", o).map_err(|e| format!("{e} (--yes confirms sensitive ports)"))?;
            println!("Tunnel {} created on both servers. State: titan panel tunnels", text(&r["name"]));
            Ok(())
        }
        ("test", rest) => {
            let (p, mut o) = options(rest, &["protocols", "megabytes", "seconds", "port"], &["full", "dry"])?;
            let [iran, foreign] = p[..] else {
                return Err(
                    "usage: titan panel test IRAN FOREIGN [--full] [--protocols LIST] [--seconds N] [--dry]".into()
                );
            };
            (o["iran"], o["node"]) = (server(iran)?.into(), server(foreign)?.into());
            older(&mut o);
            let list = o["protocols"].take();
            o.as_object_mut().expect("object").remove("protocols");
            if list.is_array() {
                o["transports"] = list;
            }
            let dry = o["dry"] == true;
            o["dry"] = true.into();
            let plan = ask("POST", "compare", "", o.clone())?;
            if !json_out {
                let p = &plan["plan"];
                println!(
                    "{} - {}: {} measurements, about {} s",
                    text(&plan["pair"]["iran"]["name"]),
                    text(&plan["pair"]["foreign"]["name"]),
                    p["steps"],
                    p["seconds"]
                );
            }
            if dry {
                if json_out {
                    println!("{plan}");
                    return Ok(());
                }
                for t in plan["transports"].as_array().into_iter().flatten() {
                    let why = t["reason"].as_str().filter(|r| !r.is_empty()).unwrap_or("can be tested");
                    println!("  {:<9}{why}", text(&t["transport"]));
                }
                return Ok(());
            }
            o["dry"] = false.into();
            let id = ask("POST", "compare", "", o)?["id"].clone();
            let t = finish(&id)?;
            if json_out {
                println!("{t}");
            } else {
                comparison(&t["result"]);
            }
            Ok(())
        }
        ("speed", rest) => {
            let (p, mut o) = options(rest, &["megabytes", "seconds"], &[])?;
            let [name] = p[..] else {
                return Err("usage: titan panel speed TUNNEL [--seconds N]".into());
            };
            older(&mut o);
            if o["seconds"].is_null() {
                o["seconds"] = 5.into();
            }
            o["tunnel"] = tunnel(name)?["id"].clone();
            let t = finish(&ask("POST", "speed", "", o)?["id"])?;
            let r = &t["result"];
            if json_out {
                println!("{t}");
                return Ok(());
            }
            println!("Download    : {} Mbit/s (foreign to Iran)", num(&r["download"]["mbps"], 1));
            println!("Upload      : {} Mbit/s (Iran to foreign)", num(&r["upload"]["mbps"], 1));
            println!(
                "Latency     : p50 {} ms, p95 {} ms",
                num(&r["idle"]["rtt_p50_ms"], 2),
                num(&r["idle"]["rtt_p95_ms"], 2)
            );
            println!(
                "Under load  : {} ms down, {} ms up",
                num(&r["download"]["loaded"]["rtt_p50_ms"], 2),
                num(&r["upload"]["loaded"]["rtt_p50_ms"], 2)
            );
            println!("Jitter, loss: {} ms, {} %", num(&r["idle"]["jitter_ms"], 2), num(&r["idle"]["loss_percent"], 1));
            if let Some(f) = r["flaw"].as_str() {
                println!("{}", color("33", &format!("Not a valid measurement: {f}")));
            }
            Ok(())
        }
        ("link", rest) => {
            let (p, o) = options(rest, &[], &["yes"])?;
            let [name, node] = p[..] else { return Err("usage: titan panel link TUNNEL NODE [--yes]".into()) };
            let id = text(&tunnel(name)?["id"]).to_string();
            let v = json!({ "node": node_id(node)?, "confirm": o["yes"] == true });
            let r = ask("POST", &format!("tunnels/{id}/link"), "", v)
                .map_err(|e| format!("{e} (if the panel cannot verify it now, --yes links it all the same)"))?;
            let how = if r["verified"] == true { "verified through the tunnel" } else { "not verified" };
            println!("{name} is linked to {} on {node} ({how}).", text(&r["tunnel"]));
            Ok(())
        }
        ("mtu", rest) => {
            let (p, o) = options(rest, &["set"], &[])?;
            let [name] = p[..] else { return Err("usage: titan panel mtu TUNNEL [--set N]".into()) };
            let id = text(&tunnel(name)?["id"]).to_string();
            if !o["set"].is_null() {
                ask("POST", &format!("tunnels/{id}/mtu"), "", json!({ "mtu": o["set"] }))?;
                println!("MTU {} set on both ends and verified.", o["set"]);
                return Ok(());
            }
            let t = finish(&ask("POST", "mtu", "", json!({ "tunnel": id }))?["id"])?;
            let r = &t["result"];
            if json_out {
                println!("{t}");
                return Ok(());
            }
            for (label, k) in [("Iran", "iran"), ("Foreign", "foreign")] {
                let path = r[k]["path_mtu"].as_u64().map_or("inconclusive, no answer".into(), |m| m.to_string());
                println!(
                    "{label:<8}: path MTU {path}, largest through the tunnel {}",
                    r[k]["tunnel"]["largest_verified"]
                );
            }
            println!("{}", text(&r["text"]));
            if r["recommended"].is_u64() && r["recommended"] != r["current"] {
                println!("Change it: titan panel mtu {name} --set {}", r["recommended"]);
            }
            Ok(())
        }
        ("tests", ["cancel"]) => {
            ask("POST", "tests/cancel", "", json!({}))?;
            println!("The test is being cancelled.");
            Ok(())
        }
        ("tests", []) => {
            let t = ask("GET", "tests", "", Value::Null)?;
            if json_out {
                println!("{t}");
                return Ok(());
            }
            for t in t.as_array().into_iter().flatten() {
                println!(
                    "{:<5}{}  {:<9}{:<10}{}",
                    t["id"].to_string(),
                    timestamp(t["at"].as_u64().unwrap_or(0)),
                    text(&t["kind"]),
                    text(&t["state"]),
                    text(&t["subject"])
                );
            }
            Ok(())
        }
        _ => Err(crate::USAGE.into()),
    }
}

fn comparison(r: &Value) {
    println!(
        "\n{:<10}{:>11}{:>11}{:>10}{:>10}{:>8}{:>8}  State",
        "Protocol", "Down Mbit", "Up Mbit", "Ping ms", "p95 ms", "Loss %", "Score"
    );
    let mut rows: Vec<&Value> = r["transports"].as_array().into_iter().flatten().collect();
    rows.sort_by(|a, b| b["score"].as_f64().unwrap_or(-1.0).total_cmp(&a["score"].as_f64().unwrap_or(-1.0)));
    for t in rows {
        let (s, why) = (&t["summary"], t["reason"].as_str().unwrap_or_default());
        println!(
            "{:<10}{:>11}{:>11}{:>10}{:>10}{:>8}{:>8}  {}{}{why}",
            text(&t["transport"]),
            num(&s["download_mbps"], 1),
            num(&s["upload_mbps"], 1),
            num(&s["rtt_p50_ms"], 2),
            num(&s["rtt_p95_ms"], 2),
            num(&s["loss_percent"], 1),
            num(&t["score"], 1),
            text(&t["status"]),
            if why.is_empty() { "" } else { ": " },
        );
    }
    println!();
    for (label, k) in [("Best overall", "overall"), ("Download", "download"), ("Upload", "upload"), ("Ping", "ping")] {
        let w: Vec<_> = r["awards"][k]["winners"].as_array().into_iter().flatten().map(text).collect();
        println!("{label:<13}: {}", if w.is_empty() { "no valid measurement".into() } else { w.join(", ") });
    }
    println!(
        "Measured {} of {} selected protocols. Valid for these two servers at this time only.",
        r["coverage"]["measured"], r["coverage"]["all"]
    );
    for x in r["unavailable"].as_array().into_iter().flatten() {
        println!("Not available: {}, {}", text(&x["transport"]), text(&x["reason"]));
    }
}
