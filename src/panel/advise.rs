//! Which tunnel suits two servers. Their hardware decides how a tunnel is set up and what is
//! left out; which protocol is best is only ever decided by what was measured on their line.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use titan_core::config::{Power, Transport};
use titan_core::options::{Profile, TuningProfile};

/// What the tunnel is for, in the words of the one who asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Goal {
    Everyday,
    Download,
    Gaming,
    Light,
}
/// Protocols that are measured again before one is recommended.
pub const FINALISTS: usize = 3;
/// Rounds of a finalist: the first one of all, and two more.
pub const ROUNDS: u32 = 3;
/// Scores this close (of 100) are the same for users.
const SAME: f64 = 3.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Size {
    Small,
    Medium,
    Big,
}
/// How the tunnels of the test are set up: the same as the one that is installed later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setup {
    pub power: Power,
    pub profile: Profile,
    pub vip: TuningProfile,
    /// Neither end should do AES in software.
    pub chacha: bool,
    size: Size,
}

/// What matters here of one server. Nodes of older versions do not tell everything: null.
pub fn facts(name: &str, caps: &Value, nat: bool) -> Value {
    let h = &caps["hardware"];
    json!({
        "name": name, "cpus": caps["cpus"], "kernel": caps["kernel"], "model": h["model"], "aes": h["aes"], "memory_total": h["memory_total"],
        "memory_free": h["memory_free"], "load": h["load"], "congestion": h["congestion"], "bbr": h["bbr"], "nat": nat,
    })
}

const MB: f64 = 1_048_576.0;
fn size(f: &Value) -> Size {
    let cpus = f["cpus"].as_f64().unwrap_or(1.0).max(1.0);
    let mem = f["memory_total"].as_f64().map_or(1500.0, |m| m / MB);
    // What other programs already use is not there for a tunnel.
    let spare = cpus - f["load"].as_f64().unwrap_or(0.0).clamp(0.0, cpus);
    if cpus < 2.0 || spare < 0.7 || mem < 900.0 {
        Size::Small
    } else if cpus >= 4.0 && spare >= 2.5 && mem >= 3500.0 {
        Size::Big
    } else {
        Size::Medium
    }
}

/// The weaker server decides.
pub fn setup(goal: Goal, a: &Value, b: &Value) -> Setup {
    let size = size(a).min(size(b));
    let (power, profile, vip) = match (goal, size) {
        (Goal::Light, _) => (Power::Normal, Profile::Throughput, TuningProfile::Resource),
        (Goal::Gaming, _) => (Power::Normal, Profile::Gaming, TuningProfile::Latency),
        (_, Size::Small) => (Power::Normal, Profile::Throughput, TuningProfile::Balanced),
        (Goal::Download, Size::Big) => (Power::Max, Profile::Throughput, TuningProfile::Fast),
        (Goal::Download, Size::Medium) => (Power::Strong, Profile::Throughput, TuningProfile::Fast),
        (Goal::Everyday, _) => (Power::Strong, Profile::Throughput, TuningProfile::Balanced),
    };
    Setup { power, profile, vip, chacha: a["aes"] == false || b["aes"] == false, size }
}

/// What the hardware led to, in sentences.
pub fn hardware(goal: Goal, s: &Setup, a: &Value, b: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let weak = if size(a) <= size(b) { a } else { b };
    let name = weak["name"].as_str().unwrap_or("One server");
    let cpus = weak["cpus"].as_u64().unwrap_or(1);
    let what = match goal {
        Goal::Gaming => "Set up for short queues, so that packets do not wait.".to_string(),
        Goal::Light => "Set up to use little CPU and memory.".into(),
        _ => match s.size {
            Size::Small => format!(
                "{name} has little to spare ({cpus} CPU{}), so each user connection gets one link.",
                if cpus == 1 { "" } else { "s" }
            ),
            _ => {
                let who = if a["cpus"] == b["cpus"] {
                    "each server".to_string()
                } else {
                    format!("{name}, the smaller one,")
                };
                format!("Up to {} links for one large download: {who} has {cpus} CPUs.", s.power.links())
            }
        },
    };
    out.push(what);
    if s.chacha {
        let who: Vec<&str> = [a, b].iter().filter(|f| f["aes"] == false).filter_map(|f| f["name"].as_str()).collect();
        out.push(format!(
            "{} cannot do AES in hardware: VIP tunnels use ChaCha20, which costs less there.",
            who.join(" and ")
        ));
    }
    out
}

/// Things to know that have nothing to do with the choice of a protocol.
pub fn tips(facts: &[&Value]) -> Vec<String> {
    let mut out = Vec::new();
    for f in facts {
        let name = f["name"].as_str().unwrap_or("A server");
        if f["hardware_known"] == false {
            out.push(format!("{name} runs an older version and does not tell its hardware. Update it under Nodes."));
        }
        if f["bbr"] == true && f["congestion"].as_str().is_some_and(|c| !c.starts_with("bbr")) {
            out.push(format!(
                "{name} uses {} for TCP. BBR usually holds the speed better on long paths: System, Tuning.",
                f["congestion"].as_str().unwrap_or("?")
            ));
        }
        if f["nat"] == true {
            out.push(format!("{name} is behind NAT. Some Direct tunnels may not reach it; the test shows which do."));
        }
    }
    out
}

/// What the packets travel in. A network that stops one of these stops all of its kind.
fn carrier(t: Transport) -> &'static str {
    match t {
        Transport::Udp | Transport::VipUdp => "udp",
        Transport::Rawtcp | Transport::VipTcp => "tcp",
        t if !t.is_direct() => "tcp",
        t => t.name(),
    }
}

struct Measure {
    get: fn(&Value) -> Option<f64>,
    low: bool,
    weight: f64,
}
fn field(r: &Value, k: &str) -> Option<f64> {
    r["summary"][k].as_f64().filter(|x| x.is_finite() && *x > 0.0)
}
fn busy_rtt(r: &Value) -> Option<f64> {
    Some(f64::midpoint(field(r, "loaded_download_rtt_ms")?, field(r, "loaded_upload_rtt_ms")?))
}
fn measures(goal: Goal) -> Vec<Measure> {
    let m = |get, low, weight| Measure { get, low, weight };
    let down: fn(&Value) -> Option<f64> = |r| field(r, "download_mbps");
    let up: fn(&Value) -> Option<f64> = |r| field(r, "upload_mbps");
    let one: fn(&Value) -> Option<f64> = |r| field(r, "single_mbps");
    let rtt: fn(&Value) -> Option<f64> = |r| field(r, "rtt_p50_ms");
    let worst: fn(&Value) -> Option<f64> = |r| field(r, "rtt_p95_ms");
    match goal {
        Goal::Everyday => vec![
            m(down, false, 0.25),
            m(one, false, 0.25),
            m(up, false, 0.15),
            m(rtt, true, 0.2),
            m(busy_rtt, true, 0.15),
        ],
        Goal::Download => vec![m(down, false, 0.4), m(one, false, 0.4), m(up, false, 0.2)],
        Goal::Gaming => vec![m(rtt, true, 0.3), m(worst, true, 0.3), m(busy_rtt, true, 0.4)],
        Goal::Light => {
            vec![
                m(|r| field(r, "mbit_per_cpu_second"), false, 0.5),
                m(down, false, 0.2),
                m(up, false, 0.1),
                m(rtt, true, 0.2),
            ]
        }
    }
}

/// Scores of 100 for everything that was measured whole; each value against the best one.
/// A value that is missing anywhere counts for nobody.
pub fn score(goal: Goal, rows: &mut [Value]) {
    let whole = |r: &Value| {
        !matches!(r["status"].as_str(), Some("failed" | "partial" | "cancelled" | "unavailable"))
            && ["download_mbps", "upload_mbps", "rtt_p50_ms"].iter().all(|k| field(r, k).is_some())
    };
    let list: Vec<usize> = (0..rows.len()).filter(|i| whole(&rows[*i])).collect();
    let mut sums = vec![0.0; rows.len()];
    let mut weights = 0.0;
    for m in measures(goal) {
        let Some(v) = list.iter().map(|i| (m.get)(&rows[*i])).collect::<Option<Vec<f64>>>() else { continue };
        let best =
            if m.low { v.iter().copied().fold(f64::INFINITY, f64::min) } else { v.iter().copied().fold(0.0, f64::max) };
        weights += m.weight;
        for (i, v) in list.iter().zip(v) {
            sums[*i] += m.weight * if m.low { best / v } else { v / best };
        }
    }
    for (i, r) in rows.iter_mut().enumerate() {
        r["score"] = if list.contains(&i) && weights > 0.0 {
            let mut s = 100.0 * sums[i] / weights;
            if goal == Goal::Gaming {
                // A lost packet is felt at once in a game: each percent costs five points of a hundred.
                let lost = r["summary"]["loss_percent"].as_f64().unwrap_or(0.0).clamp(0.0, 20.0);
                s *= 1.0 - lost / 20.0;
            }
            ((s * 10.0).round() / 10.0).into()
        } else {
            Value::Null
        };
    }
}

/// Places in `rows`, the best first.
pub fn order(rows: &[Value]) -> Vec<usize> {
    let mut v: Vec<usize> = (0..rows.len()).filter(|i| rows[*i]["score"].is_number()).collect();
    let s = |i: usize| rows[i]["score"].as_f64().unwrap_or(0.0);
    v.sort_by(|a, b| s(*b).total_cmp(&s(*a)));
    v
}

fn mbps(v: f64) -> String {
    if v >= 1000.0 { format!("{:.1} Gbit/s", v / 1000.0) } else { format!("{v:.0} Mbit/s") }
}
fn ms(v: f64) -> String {
    if v < 10.0 { format!("{v:.1} ms") } else { format!("{v:.0} ms") }
}
fn name(r: &Value) -> &str {
    r["display"].as_str().or(r["name"].as_str()).unwrap_or("?")
}

/// The numbers that decided, of one protocol.
fn numbers(goal: Goal, r: &Value) -> String {
    let get = |k: &str| field(r, k);
    let speed = |k: &str| get(k).map_or("?".into(), mbps);
    let (down, one, up) = (speed("download_mbps"), speed("single_mbps"), speed("upload_mbps"));
    let rtt = get("rtt_p50_ms").map_or("?".into(), ms);
    let busy = busy_rtt(r).map(|v| format!(", {} while the line is busy", ms(v))).unwrap_or_default();
    match goal {
        Goal::Gaming => {
            let lost = r["summary"]["loss_percent"].as_f64().unwrap_or(0.0);
            let lost = if lost > 0.0 { format!(", {lost:.1}% of the probes lost") } else { String::new() };
            format!("{rtt} round trip{busy}{lost}.")
        }
        Goal::Light => match get("mbit_per_cpu_second") {
            Some(v) => format!("One second of a CPU carries {v:.0} Mbit. Download {down}, round trip {rtt}."),
            None => format!("Download {down}, upload {up}, round trip {rtt}. The CPU use could not be measured."),
        },
        Goal::Download => format!("Download {down}, one connection alone {one}, upload {up}."),
        Goal::Everyday => format!("Download {down}, one connection alone {one}, round trip {rtt}{busy}."),
    }
}

/// What a new tunnel needs to run exactly as it was tested.
fn install(r: &Value, s: &Setup) -> Value {
    let t = r["transport"].as_str().and_then(|t| t.parse::<Transport>().ok());
    let (direct, vip) = (t.is_some_and(Transport::is_direct), t.is_some_and(Transport::is_vip));
    let mode = if vip {
        ""
    } else if direct {
        s.profile.name()
    } else {
        s.power.name()
    };
    let mut p = json!({});
    if vip {
        if s.vip != TuningProfile::Balanced {
            p["tuning_profile"] = s.vip.name().into();
        }
        if s.chacha {
            p["algorithm"] = "chacha20-poly1305".into();
        }
    }
    json!({ "method": r["id"], "mode": mode, "settings": p, "server": r["used"]["server"], "engine": if direct { "titan" } else { "" } })
}

/// The end of the test in words. `rows` have their scores; finalists are marked.
pub fn verdict(goal: Goal, s: &Setup, rows: &[Value], a: &Value, b: &Value) -> Value {
    let tips = tips(&[a, b]);
    let failed: Vec<&str> = rows.iter().filter(|r| r["status"] == "failed").map(name).collect();
    let line = |r: &Value| json!({ "id": r["id"], "transport": r["transport"], "name": name(r), "score": r["score"], "numbers": numbers(goal, r), "install": install(r, s) });
    let all = order(rows);
    let finals: Vec<usize> = all.iter().copied().filter(|i| rows[*i]["finalist"] == true).collect();
    // Without a finalist that held all its rounds, the first look has to do, and it is said.
    let sure = !finals.is_empty();
    let list = if sure { &finals } else { &all };
    let Some(&best) = list.first() else {
        return json!({
            "goal": goal, "best": null, "others": [], "fallback": [], "reasons": [], "tips": tips, "facts": [a, b],
            "text": "None of the protocols could carry data between these two servers. Look at the reasons below: most often a firewall of a server or its provider is in the way.",
        });
    };
    let w = &rows[best];
    let points = |i: usize| rows[i]["score"].as_f64().unwrap_or(0.0);
    let mut why = vec![numbers(goal, w)];
    if let Some(&next) = list.get(1) {
        let d = points(best) - points(next);
        why.push(if d <= SAME {
            format!("{} came out practically the same; another day it could be first.", name(&rows[next]))
        } else {
            format!("{d:.0} points of 100 ahead of {}, the next one.", name(&rows[next]))
        });
    }
    why.extend(hardware(goal, s, a, b));
    if !failed.is_empty() {
        why.push(format!("No valid measurement on this line: {}.", failed.join(", ")));
    }
    if !sure {
        why.push(
            "No protocol held through all rounds, so this rests on one short measurement. Test again later.".into(),
        );
    }
    // A filter stops a kind of packet: the first spare travels in another one, if there is one.
    let kind = |i: usize| rows[i]["transport"].as_str().and_then(|t| t.parse().ok()).map(carrier);
    let mut rest: Vec<usize> = all.iter().copied().filter(|i| *i != best).collect();
    if let Some(p) = rest.iter().position(|i| kind(*i) != kind(best)) {
        let x = rest.remove(p);
        rest.insert(0, x);
    }
    let others: Vec<Value> = all
        .iter()
        .filter(|i| **i != best && points(**i) >= 0.6 * points(best))
        .take(2)
        .map(|i| line(&rows[*i]))
        .collect();
    let spare: Vec<&Value> = rest.iter().take(2).map(|i| &rows[*i]["id"]).collect();
    if rows[best]["encrypted"] == false {
        why.push("It does not encrypt: run encrypted services inside.".into());
    }
    json!({
        "goal": goal, "sure": sure, "best": line(w), "others": others, "fallback": spare, "reasons": why, "tips": tips, "facts": [a, b],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn host(name: &str, cpus: u64, mb: u64, aes: bool, load: f64) -> Value {
        json!({ "name": name, "cpus": cpus, "memory_total": mb * 1_048_576, "aes": aes, "load": load })
    }
    fn row(id: &str, d: f64, one: f64, rtt: f64, busy: f64, per_cpu: f64) -> Value {
        let t = titan_core::catalog::Method::by_id(id).unwrap();
        json!({ "id": id, "transport": t.transport.unwrap().name(), "display": t.name, "status": "ok", "finalist": true, "summary": {
            "download_mbps": d, "upload_mbps": d, "single_mbps": one, "rtt_p50_ms": rtt, "rtt_p95_ms": rtt * 1.2, "loss_percent": 0.0,
            "loaded_download_rtt_ms": busy, "loaded_upload_rtt_ms": busy, "mbit_per_cpu_second": per_cpu } })
    }
    fn rows() -> Vec<Value> {
        vec![
            row("reverse.hekaton", 900.0, 400.0, 80.0, 200.0, 800.0),
            row("ip.udp", 500.0, 300.0, 78.0, 85.0, 900.0),
            row("ip.esp", 600.0, 250.0, 79.0, 150.0, 4000.0),
        ]
    }
    fn best(goal: Goal, mut r: Vec<Value>) -> Value {
        let (a, b) = (host("A", 2, 2000, true, 0.1), host("B", 4, 8000, true, 0.1));
        score(goal, &mut r);
        verdict(goal, &setup(goal, &a, &b), &r, &a, &b)
    }
    #[test]
    fn the_purpose_decides() {
        assert_eq!(best(Goal::Download, rows())["best"]["id"], "reverse.hekaton");
        assert_eq!(best(Goal::Gaming, rows())["best"]["id"], "ip.udp");
        assert_eq!(best(Goal::Light, rows())["best"]["id"], "ip.esp");
    }
    #[test]
    fn the_weaker_server_sets_the_mode() {
        let big = host("Big", 8, 16000, true, 0.2);
        let mode = |g, x: &Value| setup(g, &big, x).power;
        assert_eq!(mode(Goal::Download, &big), Power::Max);
        assert_eq!(mode(Goal::Download, &host("s", 2, 2000, true, 0.1)), Power::Strong);
        assert_eq!(mode(Goal::Download, &host("s", 1, 2000, true, 0.1)), Power::Normal);
        assert_eq!(mode(Goal::Everyday, &host("s", 2, 500, true, 0.1)), Power::Normal);
        // Enough CPUs, but others need them.
        assert_eq!(mode(Goal::Download, &host("s", 4, 8000, true, 3.9)), Power::Normal);
        // A node that tells nothing but its CPUs.
        assert_eq!(mode(Goal::Download, &json!({ "cpus": 8 })), Power::Strong);
        assert!(!setup(Goal::Light, &big, &json!({ "cpus": 8 })).chacha);
        assert!(setup(Goal::Light, &big, &host("s", 8, 8000, false, 0.0)).chacha);
    }
    #[test]
    fn nothing_that_failed_is_recommended() {
        let mut r = rows();
        r[0]["status"] = "failed".into();
        r[2]["status"] = "partial".into();
        let v = best(Goal::Download, r);
        assert_eq!(v["best"]["id"], "ip.udp");
        assert!(v["others"].as_array().unwrap().is_empty());
        assert!(v["reasons"].to_string().contains("HEKATON"));
        let mut r = rows();
        r.iter_mut().for_each(|r| r["status"] = "failed".into());
        let v = best(Goal::Everyday, r);
        assert!(v["best"].is_null() && v["text"].as_str().unwrap().contains("firewall"));
    }
    #[test]
    fn a_first_look_does_not_beat_a_finalist() {
        let mut r = rows();
        r[0]["finalist"] = false.into();
        let v = best(Goal::Download, r.clone());
        assert!(v["best"]["id"] != "reverse.hekaton" && v["sure"] == true);
        r.iter_mut().for_each(|r| r["finalist"] = false.into());
        assert_eq!(best(Goal::Download, r)["sure"], false);
    }
    #[test]
    fn the_first_spare_travels_differently() {
        let mut r = rows();
        r.push(row("reverse.tcp", 890.0, 395.0, 80.0, 200.0, 800.0));
        let v = best(Goal::Download, r);
        assert_eq!(v["best"]["id"], "reverse.hekaton");
        assert_eq!(v["others"][0]["id"], "reverse.tcp");
        assert!(v["fallback"][0].as_str().unwrap().starts_with("ip."), "{v}");
        assert!(v["reasons"][1].as_str().unwrap().contains("practically the same"));
    }
    #[test]
    fn a_missing_value_counts_for_nobody() {
        let mut r = rows();
        r[1]["summary"]["mbit_per_cpu_second"] = Value::Null;
        score(Goal::Light, &mut r);
        assert!(r.iter().all(|r| r["score"].as_f64().is_some_and(|s| s > 0.0 && s <= 100.0)));
        let mut r = rows();
        r[1]["summary"]["loss_percent"] = 4.0.into();
        score(Goal::Gaming, &mut r);
        assert!(r[1]["score"].as_f64() < Some(81.0));
    }
    #[test]
    fn it_is_installed_as_it_was_tested() {
        let slow = host("Slow", 1, 900, false, 0.0);
        let s = setup(Goal::Gaming, &slow, &slow);
        let vip = install(&row("vip.udp", 1.0, 1.0, 1.0, 1.0, 1.0), &s);
        assert_eq!(vip["settings"], json!({ "tuning_profile": "latency", "algorithm": "chacha20-poly1305" }));
        assert_eq!(vip["mode"], "");
        assert_eq!(install(&row("ip.esp", 1.0, 1.0, 1.0, 1.0, 1.0), &s)["mode"], "gaming");
        assert_eq!(install(&row("reverse.ws", 1.0, 1.0, 1.0, 1.0, 1.0), &s)["mode"], "normal");
    }
}
