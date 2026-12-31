//! `titan diagnose`: where is the bottleneck? Reads kernel counters twice and
//! compares. It never changes anything; advice is printed for the administrator.
use crate::netlink::Netlink;
use crate::{discover, sys};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::time::{Duration, Instant};

fn read(p: &str) -> String {
    fs::read_to_string(p).unwrap_or_default()
}
fn number(p: &str) -> u64 {
    read(p).trim().parse().unwrap_or(0)
}

/// CPU time of one CPU in ticks.
#[derive(Clone, Copy, Default)]
struct Cpu {
    busy: u64,
    softirq: u64,
    steal: u64,
    total: u64,
}
fn cpus(stat: &str) -> Vec<Cpu> {
    let lines = stat.lines().filter(|l| l.starts_with("cpu") && !l.starts_with("cpu "));
    lines
        .filter_map(|l| {
            let v: Vec<u64> = l.split_whitespace().skip(1).take(8).filter_map(|x| x.parse().ok()).collect();
            let total = v.iter().sum();
            // user nice system idle iowait irq softirq steal
            (v.len() == 8).then(|| Cpu { busy: total - v[3] - v[4] - v[7], softirq: v[6], steal: v[7], total })
        })
        .collect()
}
/// Values of the row named `row` in tables like /proc/softirqs, one per CPU.
fn per_cpu(table: &str, row: &str) -> Vec<u64> {
    let line = table.lines().find_map(|l| l.trim_start().strip_prefix(row)?.strip_prefix(':'));
    line.unwrap_or("").split_whitespace().map_while(|x| x.parse().ok()).collect()
}
/// Header/value line pairs of /proc/net/snmp and /proc/net/netstat.
fn pairs(text: &str, into: &mut BTreeMap<String, u64>) {
    let lines: Vec<_> = text.lines().collect();
    for p in lines.chunks_exact(2) {
        let (Some((proto, names)), Some((_, values))) = (p[0].split_once(':'), p[1].split_once(':')) else { continue };
        for (k, v) in names.split_whitespace().zip(values.split_whitespace()) {
            into.insert(format!("{proto}.{k}"), v.parse().unwrap_or(0));
        }
    }
}

/// Standard counters, driver counters, interrupts per CPU.
type DevSample = (BTreeMap<String, u64>, Vec<(String, u64)>, Vec<u64>);

#[derive(Default)]
struct Sample {
    cpu: Vec<Cpu>,
    net_rx: Vec<u64>,
    /// Kernel-wide counters by name.
    proto: BTreeMap<String, u64>,
    backlog_drops: u64,
    squeezed: u64,
    dev: Vec<DevSample>,
    engine: u64,
    at: Option<Instant>,
}

struct Device {
    name: String,
    index: i32,
    irqs: Vec<String>,
}
impl Device {
    fn new(name: &str, index: i32) -> Self {
        let mut irqs = Vec::new();
        // virtio devices are children of the PCI device that owns the vectors.
        for d in ["device/msi_irqs", "device/../msi_irqs"] {
            let list = fs::read_dir(format!("/sys/class/net/{name}/{d}"));
            irqs.extend(list.into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()));
            if !irqs.is_empty() {
                break;
            }
        }
        Self { name: name.into(), index, irqs }
    }
    fn queues(&self, kind: &str) -> Vec<String> {
        let list = fs::read_dir(format!("/sys/class/net/{}/queues", self.name));
        let names = list.into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned());
        names.filter(|n| n.starts_with(kind)).collect()
    }
    /// Receive queues whose packets the kernel spreads over CPUs (RPS).
    fn spread(&self) -> usize {
        let on = |q: &String| {
            let mask = read(&format!("/sys/class/net/{}/queues/{q}/rps_cpus", self.name));
            mask.trim().chars().any(|c| c != '0' && c != ',')
        };
        self.queues("rx-").iter().filter(|q| on(q)).count()
    }
}

/// CPU ticks used by the engine process.
fn engine_ticks() -> u64 {
    let dirs = fs::read_dir("/proc").into_iter().flatten().flatten();
    let pids = dirs.filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok());
    let engines = pids.filter(|p| {
        read(&format!("/proc/{p}/comm")).trim() == "titan"
            && read(&format!("/proc/{p}/cmdline")).split('\0').nth(1) == Some("engine")
    });
    engines
        .map(|p| {
            let s = read(&format!("/proc/{p}/stat"));
            let v: Vec<u64> = s.rsplit(')').next().unwrap_or("").split_whitespace().skip(11).take(2).map(num).collect();
            v.iter().sum::<u64>()
        })
        .sum()
}
/// Most memory the kernel gives to all TCP connections together, in bytes.
fn tcp_mem_max() -> u64 {
    read("/proc/sys/net/ipv4/tcp_mem").split_whitespace().nth(2).map_or(0, num) * 4096
}
fn num(s: &str) -> u64 {
    s.parse().unwrap_or(0)
}

fn sample(devs: &[Device]) -> Sample {
    let mut s = Sample { cpu: cpus(&read("/proc/stat")), at: Some(Instant::now()), ..Sample::default() };
    s.net_rx = per_cpu(&read("/proc/softirqs"), "NET_RX");
    pairs(&read("/proc/net/snmp"), &mut s.proto);
    pairs(&read("/proc/net/netstat"), &mut s.proto);
    for l in read("/proc/net/softnet_stat").lines() {
        let v: Vec<u64> = l.split_whitespace().take(3).map(|x| u64::from_str_radix(x, 16).unwrap_or(0)).collect();
        s.backlog_drops += v.get(1).unwrap_or(&0);
        s.squeezed += v.get(2).unwrap_or(&0);
    }
    let interrupts = if devs.iter().any(|d| !d.irqs.is_empty()) { read("/proc/interrupts") } else { String::new() };
    for d in devs {
        let mut std = BTreeMap::new();
        for e in fs::read_dir(format!("/sys/class/net/{}/statistics", d.name)).into_iter().flatten().flatten() {
            std.insert(e.file_name().to_string_lossy().into_owned(), number(&e.path().to_string_lossy()));
        }
        let q = Netlink::new().and_then(|mut n| n.qdisc_stats(d.index)).ok().flatten();
        if let Some((_, [drops, requeues, _])) = q {
            std.insert("qdisc_drops".into(), drops.into());
            std.insert("qdisc_requeues".into(), requeues.into());
        }
        let bad = |k: &str| {
            let k = k.to_ascii_lowercase();
            ["drop", "discard", "miss", "err", "fail", "no_buf", "nobuf", "exceeded", "overrun"]
                .iter()
                .any(|w| k.contains(w))
        };
        let drv = sys::ethtool_stats(&d.name).unwrap_or_default().into_iter().filter(|(k, _)| bad(k)).collect();
        let mut irq = vec![0; s.cpu.len()];
        for i in &d.irqs {
            irq.iter_mut().zip(per_cpu(&interrupts, i)).for_each(|(a, b)| *a += b);
        }
        s.dev.push((std, drv, irq));
    }
    s.engine = engine_ticks();
    s
}

/// What was observed, why it matters, what the administrator can do.
struct Finding {
    what: String,
    advice: String,
}

/// Rates and shares that the rules look at.
#[derive(Default)]
struct Facts {
    /// Busy, SoftIRQ, steal in percent per CPU.
    cpu: Vec<[f64; 3]>,
    net_rx_share: f64,
    backlog_drops: u64,
    squeezed_per_s: f64,
    retransmit_percent: f64,
    segments: u64,
    udp_rcvbuf: u64,
    udp_sndbuf: u64,
    fragments: u64,
    conntrack: (u64, u64),
    /// Times the kernel began to save TCP memory, and its limit for all sockets in MB.
    tcp_memory: (u64, u64),
    dev: Vec<DevFacts>,
}
#[derive(Default)]
struct DevFacts {
    name: String,
    physical: bool,
    rx_mbps: f64,
    tx_mbps: f64,
    speed: u64,
    rx_queues: usize,
    spread: usize,
    /// Queue pairs in use and possible.
    channels: Option<(u32, u32)>,
    /// Receive ring size in use and possible.
    ring: Option<(u32, u32)>,
    off: Vec<&'static str>,
    drops: Vec<(String, u64)>,
}

fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |what: String, advice: &str| out.push(Finding { what, advice: advice.into() });
    let n = f.cpu.len().max(1) as f64;
    let busy = f.cpu.iter().map(|c| c[0]).sum::<f64>() / n;
    let steal = f.cpu.iter().map(|c| c[2]).sum::<f64>() / n;
    let (hot, top) = f.cpu.iter().enumerate().max_by(|a, b| a.1[0].total_cmp(&b.1[0])).unwrap_or((0, &[0.0; 3]));
    if steal >= 5.0 {
        add(
            format!("The hypervisor takes {steal:.0} % of the CPU time (steal)"),
            "The host of this virtual server is overloaded; only the provider can change that.",
        );
    }
    if busy >= 85.0 {
        add(
            format!("All CPUs are busy ({busy:.0} % on average)"),
            "The server itself is the limit: more or faster CPUs, or fewer other services.",
        );
    } else if top[0] >= 85.0 && top[1] >= 30.0 {
        add(
            format!(
                "CPU {hot} is at its limit ({:.0} % busy, {:.0} % SoftIRQ) while the average is {busy:.0} %",
                top[0], top[1]
            ),
            "Packet processing is not spread over the CPUs. More receive queues or RPS can help; a single TCP or \
             GRE flow always stays on one queue.",
        );
    } else if f.cpu.len() > 1 && f.net_rx_share >= 80.0 && top[1] >= 30.0 {
        add(
            format!("One CPU handles {:.0} % of all received packets", f.net_rx_share),
            "It will become the limit first. See receive queues and RPS.",
        );
    }
    if f.backlog_drops > 0 {
        add(
            format!("The kernel dropped {} packets because a CPU's backlog was full", f.backlog_drops),
            "net.core.netdev_max_backlog, or a better spread over the CPUs.",
        );
    }
    if f.squeezed_per_s >= 10.0 {
        add(
            format!("SoftIRQ ran out of its budget {:.0} times per second", f.squeezed_per_s),
            "Harmless without drops; otherwise see net.core.netdev_budget and netdev_budget_usecs.",
        );
    }
    let local: u64 = f.dev.iter().flat_map(|d| &d.drops).map(|x| x.1).sum::<u64>() + f.backlog_drops;
    if f.segments > 1000 && f.retransmit_percent >= 0.5 {
        let place = if local == 0 {
            "This server dropped nothing, so packets are lost on the path or at the peer. If the path is slower than \
             BBR's bursts, rate_limit slightly below its capacity avoids the loss."
        } else {
            "This server dropped packets as well, see the other findings."
        };
        add(format!("{:.1} % of the TCP segments sent were retransmissions", f.retransmit_percent), place);
    }
    if f.udp_rcvbuf > 0 {
        add(
            format!("Applications were too slow to read {} UDP datagrams", f.udp_rcvbuf),
            "Larger socket buffer of the application (limit: net.core.rmem_max) or more CPU for it.",
        );
    }
    if f.udp_sndbuf > 0 {
        add(format!("{} UDP datagrams did not fit the send buffer", f.udp_sndbuf), "See net.core.wmem_max.");
    }
    if f.fragments > 1000 {
        add(
            format!("{} IP fragments were created or reassembled", f.fragments),
            "Packets are larger than the path allows: check the tunnel MTU, or enable mss_clamp.",
        );
    }
    if f.tcp_memory.0 > 0 {
        let page = |part: u64| crate::sys::memory() / part / 4096;
        add(
            format!("TCP ran into the kernel's memory limit for all its connections ({} MB)", f.tcp_memory.1),
            &format!(
                "Connections are then slowed down. 5 Gbit/s over 93 ms keep about 60 MB under way in each direction. \
                 To allow a quarter of the memory until the next boot: sysctl -w net.ipv4.tcp_mem=\"{} {} {}\"",
                page(8),
                page(6),
                page(4)
            ),
        );
    }
    let (used, max) = f.conntrack;
    if max > 0 && used * 10 >= max * 8 {
        add(
            format!("The connection tracking table is {} % full", used * 100 / max),
            "New connections are dropped when it is full: net.netfilter.nf_conntrack_max.",
        );
    }
    for d in &f.dev {
        let name = &d.name;
        if !d.drops.is_empty() {
            let list: Vec<_> = d.drops.iter().take(5).map(|(k, v)| format!("{k} {v}")).collect();
            let advice = match d.ring {
                Some((now, max)) if now < max && d.drops.iter().any(|(k, _)| k.starts_with("rx")) => format!(
                    "The receive ring has {now} of {max} possible entries: ethtool -G {name} rx {max} (briefly \
                     interrupts the link)."
                ),
                _ => "A qdisc or tx drop means more was sent than the interface takes; rx means it was not \
                      emptied fast enough."
                    .into(),
            };
            add(format!("{name} dropped packets: {}", list.join(", ")), &advice);
        }
        let rate = d.rx_mbps.max(d.tx_mbps);
        if d.speed > 0 && rate >= d.speed as f64 * 0.85 {
            add(format!("{name} runs at {rate:.0} of {} Mbit/s", d.speed), "The link is full.");
        }
        let hot_softirq = top[1] >= 30.0;
        if let Some((now, max)) = d.channels
            && hot_softirq
            && now < max
            && (now as usize) < f.cpu.len()
        {
            add(
                format!("{name} uses {now} of {max} possible queues"),
                &format!("ethtool -L {name} combined {} (briefly interrupts the link).", (f.cpu.len() as u32).min(max)),
            );
        } else if d.physical && hot_softirq && d.rx_queues < f.cpu.len() && d.spread == 0 {
            add(
                format!("{name} has {} receive queue(s) for {} CPUs and RPS is off", d.rx_queues, f.cpu.len()),
                &format!(
                    "RPS spreads flows over CPUs: echo {:x} > /sys/class/net/{name}/queues/rx-0/rps_cpus. It costs \
                     some CPU time and does not help a single flow.",
                    (1u128 << f.cpu.len().min(32)) - 1
                ),
            );
        }
        if d.physical && !d.off.is_empty() {
            add(
                format!("{name}: offloads are off: {}", d.off.join(", ")),
                "Every packet then costs CPU time of its own. Some virtual NICs do not offer them.",
            );
        }
    }
    out
}

const OFFLOADS: [(&str, &str); 5] = [
    ("rx-gro", "generic receive offload"),
    ("tx-generic-segmentation", "generic segmentation offload"),
    ("tx-tcp-segmentation", "TCP segmentation offload"),
    ("rx-checksum", "receive checksum"),
    ("tx-gre-segmentation", "GRE segmentation offload"),
];

fn device_facts(d: &Device, a: &Sample, b: &Sample, i: usize, secs: f64) -> (DevFacts, Value) {
    let (x, y) = (&a.dev[i], &b.dev[i]);
    let diff = |k: &str| y.0.get(k).unwrap_or(&0).saturating_sub(*x.0.get(k).unwrap_or(&0));
    let mut f = DevFacts {
        name: d.name.clone(),
        physical: fs::exists(format!("/sys/class/net/{}/device", d.name)).unwrap_or(false),
        rx_mbps: diff("rx_bytes") as f64 * 8.0 / secs / 1e6,
        tx_mbps: diff("tx_bytes") as f64 * 8.0 / secs / 1e6,
        speed: number(&format!("/sys/class/net/{}/speed", d.name)),
        rx_queues: d.queues("rx-").len(),
        spread: d.spread(),
        ..DevFacts::default()
    };
    // Words: command, maximum rx/tx/other/combined, current rx/tx/other/combined.
    if let Ok(c) = sys::ethtool_fixed(&d.name, 0x3c)
        && c[4] > 0
    {
        f.channels = Some((c[8], c[4]));
    }
    if let Ok(r) = sys::ethtool_fixed(&d.name, 0x10)
        && r[1] > 0
    {
        f.ring = Some((r[5], r[1]));
    }
    let features = sys::ethtool_features(&d.name).unwrap_or_default();
    let on = |k: &str| features.iter().find(|(n, _)| n == k).map(|(_, v)| *v);
    // GRE segmentation in hardware is rare; its absence is shown but not judged.
    f.off = OFFLOADS[..4].iter().filter(|(k, _)| on(k) == Some(false)).map(|(_, t)| *t).collect();
    for k in [
        "rx_dropped",
        "rx_missed_errors",
        "rx_fifo_errors",
        "rx_over_errors",
        "rx_crc_errors",
        "tx_dropped",
        "tx_errors",
        "tx_fifo_errors",
        "qdisc_drops",
    ] {
        if diff(k) > 0 {
            f.drops.push((k.into(), diff(k)));
        }
    }
    for ((k, v0), (_, v1)) in x.1.iter().zip(&y.1) {
        if v1 > v0 {
            f.drops.push((format!("driver {k}"), v1 - v0));
        }
    }
    let driver: Vec<u8> = sys::ethtool_fixed(&d.name, 0x03)
        .map(|w| w[1..9].iter().flat_map(|x| x.to_ne_bytes()).take_while(|c| *c != 0).collect())
        .unwrap_or_default();
    let irq: Vec<u64> = y.2.iter().zip(&x.2).map(|(b, a)| b.saturating_sub(*a)).collect();
    let v = json!({
        "interface": d.name, "driver": String::from_utf8_lossy(&driver), "physical": f.physical,
        "rx_mbps": f.rx_mbps, "tx_mbps": f.tx_mbps,
        "rx_packets_per_s": diff("rx_packets") as f64 / secs, "tx_packets_per_s": diff("tx_packets") as f64 / secs,
        "speed_mbps": f.speed, "rx_queues": f.rx_queues, "tx_queues": d.queues("tx-").len(),
        "rps_queues": f.spread, "queues_in_use": f.channels.map(|c| c.0), "queues_possible": f.channels.map(|c| c.1),
        "rx_ring": f.ring.map(|r| r.0), "rx_ring_possible": f.ring.map(|r| r.1),
        "interrupts_per_cpu": irq,
        "offloads": OFFLOADS.iter().map(|(k, _)| ((*k).to_string(), json!(on(k)))).collect::<serde_json::Map<_, _>>(),
        "qdisc": Netlink::new().and_then(|mut n| n.qdisc_stats(d.index)).ok().flatten()
            .map(|(k, [drops, _, waiting])| json!({ "kind": k, "drops_since_boot": drops, "waiting": waiting })),
        "qdisc_requeues": diff("qdisc_requeues"),
        "drops": f.drops.iter().map(|(k, v)| (k.clone(), json!(v))).collect::<serde_json::Map<_, _>>(),
    });
    (f, v)
}

/// Interfaces worth looking at: towards the peer (or the default routes) and TITAN's own.
fn devices(peer: Option<IpAddr>) -> Result<Vec<Device>, String> {
    let mut names: Vec<String> = match peer {
        Some(p) => vec![discover::toward(p)?.interface],
        None => [false, true].iter().filter_map(|v6| Some(discover::default_endpoint(*v6).ok()?.interface)).collect(),
    };
    let links = Netlink::new().and_then(|mut n| n.links()).map_err(|e| e.to_string())?;
    names.extend(links.iter().filter(|l| l.alias.starts_with("titan:")).map(|l| l.name.clone()));
    names.sort();
    names.dedup();
    Ok(names
        .iter()
        .filter_map(|n| links.iter().find(|l| l.name == *n))
        .map(|l| Device::new(&l.name, l.index))
        .collect())
}

pub fn run(peer: Option<IpAddr>, seconds: u64) -> Result<Value, String> {
    let devs = devices(peer)?;
    let a = sample(&devs);
    std::thread::sleep(Duration::from_secs(seconds));
    let b = sample(&devs);
    let secs = match (a.at, b.at) {
        (Some(x), Some(y)) => (y - x).as_secs_f64(),
        _ => seconds as f64,
    };
    let p = |k: &str| b.proto.get(k).unwrap_or(&0).saturating_sub(*a.proto.get(k).unwrap_or(&0));
    let share = |x: &Cpu, y: &Cpu, f: fn(&Cpu) -> u64| {
        100.0 * f(y).saturating_sub(f(x)) as f64 / y.total.saturating_sub(x.total).max(1) as f64
    };
    let rx: Vec<u64> = b.net_rx.iter().zip(&a.net_rx).map(|(y, x)| y.saturating_sub(*x)).collect();
    let mut f = Facts {
        cpu: (a.cpu.iter().zip(&b.cpu))
            .map(|(x, y)| [share(x, y, |c| c.busy), share(x, y, |c| c.softirq), share(x, y, |c| c.steal)])
            .collect(),
        net_rx_share: 100.0 * rx.iter().max().copied().unwrap_or(0) as f64 / rx.iter().sum::<u64>().max(1) as f64,
        backlog_drops: b.backlog_drops.saturating_sub(a.backlog_drops),
        squeezed_per_s: b.squeezed.saturating_sub(a.squeezed) as f64 / secs,
        retransmit_percent: 100.0 * p("Tcp.RetransSegs") as f64 / p("Tcp.OutSegs").max(1) as f64,
        segments: p("Tcp.OutSegs"),
        udp_rcvbuf: p("Udp.RcvbufErrors") + p("Udp6.RcvbufErrors"),
        udp_sndbuf: p("Udp.SndbufErrors"),
        fragments: p("Ip.FragCreates") + p("Ip.ReasmReqds"),
        conntrack: (
            number("/proc/sys/net/netfilter/nf_conntrack_count"),
            number("/proc/sys/net/netfilter/nf_conntrack_max"),
        ),
        tcp_memory: (p("TcpExt.TCPMemoryPressures"), tcp_mem_max() >> 20),
        dev: vec![],
    };
    let mut ifs = Vec::new();
    for (i, d) in devs.iter().enumerate() {
        let (x, v) = device_facts(d, &a, &b, i, secs);
        f.dev.push(x);
        ifs.push(v);
    }
    let findings: Vec<_> = judge(&f).into_iter().map(|x| json!({ "what": x.what, "advice": x.advice })).collect();
    let round = |x: f64| (x * 10.0).round() / 10.0;
    // Linux reports process times in 1/100 s, so this is a percentage of one CPU.
    let engine = b.engine.saturating_sub(a.engine) as f64 / secs;
    let ctl = |k: &str| read(&format!("/proc/sys/net/{k}")).trim().replace('\t', " ");
    Ok(json!({
        "seconds": secs, "findings": findings,
        // Without load the counters say nothing about a bottleneck.
        "idle": f.dev.iter().all(|d| d.rx_mbps + d.tx_mbps < 1.0),
        "cpus": f.cpu.iter().map(|c| json!({ "busy": round(c[0]), "softirq": round(c[1]), "steal": round(c[2]) }))
            .collect::<Vec<_>>(),
        "received_packets_per_cpu": rx, "engine_cpu_percent": engine,
        "softnet_drops": f.backlog_drops, "softnet_squeezed": b.squeezed.saturating_sub(a.squeezed),
        "tcp": { "segments_sent": f.segments, "retransmitted": p("Tcp.RetransSegs"), "timeouts": p("TcpExt.TCPTimeouts"),
            "lost_retransmissions": p("TcpExt.TCPLostRetransmit"), "listen_drops": p("TcpExt.ListenDrops") },
        "udp": { "receive_buffer_drops": f.udp_rcvbuf, "send_buffer_drops": f.udp_sndbuf, "received": p("Udp.InDatagrams") },
        "ip_fragments": f.fragments,
        "conntrack": { "used": f.conntrack.0, "max": f.conntrack.1 },
        "interfaces": ifs,
        "kernel_settings": { "tcp_congestion_control": ctl("ipv4/tcp_congestion_control"),
            "default_qdisc": ctl("core/default_qdisc"), "rmem_max": ctl("core/rmem_max"), "wmem_max": ctl("core/wmem_max"),
            "tcp_rmem": ctl("ipv4/tcp_rmem"), "tcp_wmem": ctl("ipv4/tcp_wmem"),
            "netdev_max_backlog": ctl("core/netdev_max_backlog"), "netdev_budget": ctl("core/netdev_budget") },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn found(f: &Facts) -> String {
        judge(f).into_iter().map(|x| x.what).collect::<Vec<_>>().join("\n")
    }
    #[test]
    fn a_quiet_server_has_no_findings() {
        assert_eq!(found(&Facts { cpu: vec![[5.0, 1.0, 0.0]; 2], ..Facts::default() }), "");
        assert_eq!(found(&Facts::default()), "");
    }
    #[test]
    fn finds_the_overloaded_cpu_and_its_reason() {
        let dev = DevFacts { name: "eth0".into(), physical: true, rx_queues: 1, ..DevFacts::default() };
        let f = Facts { cpu: vec![[97.0, 80.0, 0.0], [20.0, 1.0, 0.0]], dev: vec![dev], ..Facts::default() };
        let t = found(&f);
        assert!(t.contains("CPU 0 is at its limit") && t.contains("RPS is off"), "{t}");
        let f = Facts { cpu: vec![[95.0, 40.0, 0.0]; 2], ..Facts::default() };
        assert!(found(&f).starts_with("All CPUs are busy"));
        let f = Facts { cpu: vec![[40.0, 4.0, 30.0]; 2], ..Facts::default() };
        assert!(found(&f).starts_with("The hypervisor takes 30 %"));
    }
    #[test]
    fn names_the_memory_limit_of_tcp() {
        let r = judge(&Facts { tcp_memory: (3, 190), ..Facts::default() });
        assert!(r.len() == 1 && r[0].what.contains("(190 MB)") && r[0].advice.contains("tcp_mem="), "{}", r[0].advice);
    }
    #[test]
    fn tells_loss_on_the_path_from_local_drops() {
        let mut f = Facts { segments: 100_000, retransmit_percent: 7.0, ..Facts::default() };
        assert!(judge(&f)[0].advice.starts_with("This server dropped nothing"));
        let ring = Some((256, 4096));
        f.dev.push(DevFacts {
            name: "e".into(),
            ring,
            drops: vec![("rx_missed_errors".into(), 9)],
            ..DevFacts::default()
        });
        let r = judge(&f);
        assert!(r[0].advice.contains("as well") && r[1].advice.contains("ethtool -G e rx 4096"));
    }
    #[test]
    fn parses_kernel_tables() {
        let c = cpus("cpu  1 1\ncpu0 10 0 10 70 0 0 5 5 0 0\nintr 5\n");
        assert_eq!((c.len(), c[0].busy, c[0].softirq, c[0].steal, c[0].total), (1, 25, 5, 5, 100));
        assert_eq!(per_cpu("   CPU0 CPU1\n NET_RX:  3  4\n", "NET_RX"), [3, 4]);
        assert_eq!(per_cpu(" 24:  7 8  PCI-MSIX-0000:00:03.0 1-edge virtio0-input.0\n", "24"), [7, 8]);
        assert_eq!(per_cpu("x", "24"), [0u64; 0]);
        let mut m = BTreeMap::new();
        pairs("Tcp: A B\nTcp: 1 -1\nUdp: C\nUdp: 7\n", &mut m);
        assert_eq!((m["Tcp.A"], m["Tcp.B"], m["Udp.C"]), (1, 0, 7));
    }
}
