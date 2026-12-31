//! Forwarding by the kernel's packet filter (nftables), and the access control that the
//! foreign server needs when users do not pass TITAN's gateway.
//!
//! Every tunnel has a table of its own. It is replaced as a whole in one transaction, so
//! there is no moment with half of the rules, a mistake changes nothing, and doing it
//! twice leaves one copy. No other table is read or changed.
use crate::config::{Direct, Tunnel};
use crate::direct;
use crate::options::Forwarder;
use crate::ports::{self, Mapping};
use crate::status::Status;
use std::collections::HashMap;
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// More entries than this make a table nobody can read; use ranges.
const MOST: usize = 1024;

fn table(name: &str) -> String {
    format!("{}_fwd", direct::table(name))
}
pub fn remove(name: &str) {
    let mut c = Command::new("nft");
    let c = c.args(["delete", "table", "inet", &table(name)]);
    let _ = c.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
}

/// Neighbouring ports that keep their distance to their target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub udp: bool,
    pub lo: u16,
    pub hi: u16,
    pub target: u16,
}
/// Per entry of the list, so that every rule of a person has its own counters.
pub fn runs(spec: &str, both: bool) -> Result<Vec<Run>, String> {
    let mut out: Vec<Run> = Vec::new();
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        for udp in [false, true] {
            let first = out.len();
            for m in ports::parse(item, both)?.iter().filter(|m| m.udp == udp) {
                match out[first..].last_mut() {
                    // The packet filter can keep a port or set it, not add to it.
                    Some(r) if r.hi + 1 == m.listen && m.listen == m.target && r.lo == r.target => r.hi = m.listen,
                    _ => out.push(Run { udp, lo: m.listen, hi: m.listen, target: m.target }),
                }
            }
        }
    }
    if out.len() > MOST {
        return Err(format!("this engine takes at most {MOST} entries; use ranges with equal ports on both sides"));
    }
    Ok(out)
}
impl Run {
    fn proto(&self) -> &'static str {
        if self.udp { "udp" } else { "tcp" }
    }
    fn dport(&self) -> String {
        if self.lo == self.hi { self.lo.to_string() } else { format!("{}-{}", self.lo, self.hi) }
    }
    fn key(&self) -> String {
        format!("{}_{}", self.proto(), self.lo)
    }
}

/// A switch of the tunnel's own interface; those of others are not touched.
fn own_switch(iface: &str, what: &str) -> Result<(), String> {
    let p = format!("/proc/sys/net/ipv4/conf/{iface}/{what}");
    std::fs::write(&p, "1").map_err(|e| format!("cannot set {what} for {iface}: {e}"))
}
fn forwards(iface: &str) -> bool {
    std::fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{iface}/forwarding")).is_ok_and(|s| s.trim() == "1")
}
pub const NO_FORWARDING: &str = "IP forwarding is off on this server, and the kernel engine needs it. It is a setting \
     of the whole server: turn it on in System profile, or with: titan system forwarding on";

/// The rules of the Iran side.
struct Plan<'a> {
    table: &'a str,
    iface: &'a str,
    peer: IpAddr,
    bind: Option<IpAddr>,
    runs: &'a [Run],
    /// Only for this server itself: the test's own way in.
    private: &'a [Run],
    /// Network interface where users come in.
    offload: Option<&'a str>,
}
fn script(p: &Plan<'_>) -> String {
    let (t, dev, peer) = (p.table, p.iface, p.peer);
    let mut s = format!("table inet {t} {{}}\ndelete table inet {t}\ntable inet {t} {{\n");
    if let Some(nic) = p.offload {
        let _ =
            writeln!(s, "flowtable ft {{ hook ingress priority 0; devices = {{ \"{nic}\", \"{dev}\" }}; counter; }}");
    }
    for r in p.runs {
        for k in ["new", "up", "down"] {
            let _ = writeln!(s, "counter {k}_{} {{ }}", r.key());
        }
    }
    let to = |r: &Run| {
        if r.lo == r.target { format!("dnat ip to {peer}") } else { format!("dnat ip to {peer}:{}", r.target) }
    };
    let here = p.bind.map_or("fib daddr type local".to_string(), |b| format!("ip daddr {b}"));
    s += "chain users { type nat hook prerouting priority -100; policy accept;\n";
    for r in p.runs {
        let (proto, ports, key) = (r.proto(), r.dport(), r.key());
        let _ = writeln!(
            s,
            "iifname != \"{dev}\" meta nfproto ipv4 {here} {proto} dport {ports} counter name new_{key} {}",
            to(r)
        );
    }
    s += "}\nchain own { type nat hook output priority -100; policy accept;\n";
    for r in p.runs.iter().chain(p.private) {
        let _ = writeln!(s, "meta nfproto ipv4 fib daddr type local {} dport {} {}", r.proto(), r.dport(), to(r));
    }
    let _ = write!(
        s,
        "}}\nchain source {{ type nat hook postrouting priority 100; policy accept;\n\
         oifname \"{dev}\" ct status dnat masquerade\n}}\n\
         chain through {{ type filter hook forward priority -5; policy accept;\n\
         oifname \"{dev}\" tcp flags syn tcp option maxseg size set rt mtu\n"
    );
    for r in p.runs {
        let (proto, ports, key) = (r.proto(), r.dport(), r.key());
        let same = format!("ct status dnat meta l4proto {proto} ct original proto-dst {ports}");
        let _ = writeln!(s, "oifname \"{dev}\" {same} counter name up_{key}");
        let _ = writeln!(s, "iifname \"{dev}\" {same} counter name down_{key}");
    }
    if p.offload.is_some() {
        s += "ct status dnat meta l4proto { tcp, udp } ct state established flow add @ft\n";
    }
    s += "}\n}\n";
    s
}

/// The Iran side: public ports that the kernel sends through the tunnel.
pub struct Nat {
    name: String,
    iface: String,
    peer: IpAddr,
    bind: Option<IpAddr>,
    offload: Option<String>,
    both: bool,
    now: Mutex<Now>,
    st: Arc<Status>,
}
#[derive(Default, Clone)]
struct Now {
    runs: Vec<Run>,
    private: Vec<Run>,
    /// What the counters showed before the table was replaced.
    before: HashMap<String, u64>,
}
impl Nat {
    pub fn new(t: &Tunnel, d: &Direct, st: &Arc<Status>) -> Result<Self, String> {
        if d.peer_address.is_ipv6() {
            return Err("the nftables engine needs IPv4 inside the tunnel".into());
        }
        if t.relay.bind.is_some_and(|b| b.is_ipv6()) {
            return Err("the nftables engine serves users on IPv4 only".into());
        }
        let nic = crate::discover::default_endpoint(false).map(|e| e.interface);
        if !forwards(nic.as_deref().unwrap_or("all")) {
            return Err(NO_FORWARDING.into());
        }
        Ok(Self {
            name: t.name.clone(),
            iface: t.iface(),
            peer: d.peer_address,
            bind: t.relay.bind,
            offload: if t.options.flow_offload { Some(nic?) } else { None },
            both: t.transport.both(),
            now: Mutex::default(),
            st: st.clone(),
        })
    }
    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// To be called once the interface is there.
    pub fn start(&self, spec: &str) -> Result<(), String> {
        own_switch(&self.iface, "forwarding")?;
        // For the server's own connections from its loopback address.
        own_switch(&self.iface, "route_localnet")?;
        // Counters of a run before this one go on.
        let seen = self.read();
        self.now().before = seen;
        self.apply(runs(spec, self.both)?, vec![])
    }
    fn script(&self, runs: &[Run], private: &[Run], offload: bool) -> String {
        script(&Plan {
            table: &table(&self.name),
            iface: &self.iface,
            peer: self.peer,
            bind: self.bind,
            runs,
            private,
            offload: self.offload.as_deref().filter(|_| offload),
        })
    }
    /// Would the kernel take these rules?
    pub fn check(&self, spec: &str) -> Result<(), String> {
        let runs = runs(spec, self.both)?;
        let r = direct::nft_check(&self.script(&runs, &[], true));
        if let (Err(e), Some(_)) = (&r, &self.offload)
            && direct::nft_check(&self.script(&runs, &[], false)).is_ok()
        {
            return Err(format!(
                "this kernel cannot offload flows between these interfaces ({e}); switch flow_offload off"
            ));
        }
        r
    }
    fn apply(&self, runs: Vec<Run>, private: Vec<Run>) -> Result<(), String> {
        direct::nft(&self.script(&runs, &private, true))?;
        let mut n = self.now();
        (n.runs, n.private) = (runs, private);
        Ok(())
    }
    pub fn change(&self, spec: &str) -> Result<(), String> {
        let runs = runs(spec, self.both)?;
        let seen = self.look();
        let private = self.now().private.clone();
        self.apply(runs, private)?;
        self.now().before = seen;
        Ok(())
    }
    pub fn private(&self, port: u16, target: Option<u16>) -> Result<(), String> {
        let seen = self.look();
        let mut n = self.now().clone();
        n.private.retain(|r| r.lo != port);
        if let Some(target) = target {
            n.private.extend([false, true].map(|udp| Run { udp, lo: port, hi: port, target }));
        }
        self.apply(n.runs, n.private)?;
        self.now().before = seen;
        Ok(())
    }
    /// Counters of the table that is there.
    fn read(&self) -> HashMap<String, u64> {
        let o = Command::new("nft").args(["-j", "list", "counters", "table", "inet", &table(&self.name)]).output();
        let v: serde_json::Value = o.ok().and_then(|o| serde_json::from_slice(&o.stdout).ok()).unwrap_or_default();
        let mut m = HashMap::new();
        for c in v["nftables"].as_array().into_iter().flatten().filter_map(|x| x.get("counter")) {
            if let Some(n) = c["name"].as_str() {
                let what = if n.starts_with("new_") { "packets" } else { "bytes" };
                m.insert(n.to_string(), c[what].as_u64().unwrap_or(0));
            }
        }
        m
    }
    /// Those and what came before.
    fn look(&self) -> HashMap<String, u64> {
        let mut m = self.read();
        for (k, v) in &self.now().before {
            *m.entry(k.clone()).or_default() += v;
        }
        m
    }
    /// Show the counters like those of TITAN's own gateway.
    pub fn report(&self) {
        let m = self.look();
        let get = |k: &str, r: &Run| m.get(&format!("{k}_{}", r.key())).copied().unwrap_or(0);
        for r in &self.now().runs {
            self.st.set_use(r.udp, r.lo, get("down", r), get("up", r), get("new", r), None);
        }
    }
    pub fn stop(&self) {
        remove(&self.name);
    }
    /// Forwarded connections that skip the stack right now; `None` = cannot be read.
    pub fn offloaded(&self) -> Option<usize> {
        self.offload.as_ref()?;
        let s = std::fs::read_to_string("/proc/net/nf_conntrack").ok()?;
        Some(s.lines().filter(|l| l.contains("OFFLOAD")).count())
    }
}
/// The foreign side: users come out of the tunnel as they are, so the kernel must hold
/// them to the same list of ports as the gateway does.
pub struct Guard {
    pub name: String,
    pub gate: u16,
    iface: String,
    pub own: IpAddr,
    pub target: IpAddr,
}
impl Guard {
    pub fn new(t: &Tunnel, d: &Direct) -> Option<Self> {
        (t.options.forwarder != Forwarder::Titan).then(|| Self {
            name: t.name.clone(),
            iface: t.iface(),
            gate: super::gate(t),
            own: d.address.ip,
            target: t.target_host(),
        })
    }
    fn script(&self, allow: &[(u16, u16)], lab: Option<u16>) -> Result<String, String> {
        let (t, dev, own, to) = (table(&self.name), &self.iface, self.own, self.target);
        if own.is_ipv6() || to.is_ipv6() {
            return Err("this engine needs IPv4 inside the tunnel and an IPv4 target".into());
        }
        let list = allow.iter().map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") });
        let list = list.collect::<Vec<_>>().join(", ");
        let gate = self.gate;
        let mut s = format!(
            "table inet {t} {{}}\ndelete table inet {t}\ntable inet {t} {{\n\
             chain early {{ type filter hook prerouting priority -300; policy accept;\n\
             iifname \"{dev}\" ip daddr 127.0.0.0/8 drop\n}}\n\
             chain targets {{ type nat hook prerouting priority -100; policy accept;\n\
             iifname != \"{dev}\" accept\n\
             meta l4proto {{ tcp, udp }} th dport {gate} accept\n"
        );
        let local = Ipv4Addr::LOCALHOST;
        for proto in ["tcp", "udp"] {
            if let Some(p) = lab {
                let _ = writeln!(s, "ip daddr {own} {proto} dport {p} dnat ip to {local}");
            }
            if !list.is_empty() {
                let _ = writeln!(s, "ip daddr {own} {proto} dport {{ {list} }} dnat ip to {to}");
            }
        }
        let _ = write!(
            s,
            "}}\nchain access {{ type filter hook input priority -5; policy accept;\n\
             iifname != \"{dev}\" accept\n\
             ct state established,related accept\n\
             ct status dnat accept\n\
             meta l4proto {{ icmp, ipv6-icmp }} accept\n\
             meta l4proto {{ tcp, udp }} th dport {gate} accept\n\
             meta l4proto tcp counter reject with tcp reset\n\
             counter reject\n}}\n\
             chain back {{ type nat hook postrouting priority 100; policy accept;\n\
             oifname != \"{dev}\" ct status dnat ct original ip daddr {own} masquerade\n}}\n}}\n"
        );
        Ok(s)
    }
    pub fn apply(&self, allow: &[(u16, u16)], lab: Option<u16>) -> Result<(), String> {
        let here = self.target.is_loopback()
            || crate::discover::addresses()?.iter().any(|(_, a)| *a == self.target)
            || self.target == self.own;
        if !here {
            let nic = crate::discover::toward(self.target)?.interface;
            if !forwards(&nic) {
                return Err(format!("the target {} is another machine. {NO_FORWARDING}", self.target));
            }
            own_switch(&self.iface, "forwarding")?;
        }
        // Services on the loopback address stay reachable, as with the gateway; what is
        // sent there directly is dropped above.
        own_switch(&self.iface, "route_localnet")?;
        direct::nft(&self.script(allow, lab)?)
    }
}

/// Free and usable now? The kernel would serve a port that a program has, too, and that
/// program would lose its users without a word.
pub fn unused(bind: Option<IpAddr>, maps: &[Mapping]) -> Result<(), String> {
    maps.iter().try_for_each(|m| crate::reverse::server::bind_public(bind, *m).map(drop))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn entries_become_short_rules() {
        let r = runs("443/both,1000-1999/tcp,20-22=30-32/udp", false).unwrap();
        assert_eq!(r.len(), 2 + 1 + 3);
        assert_eq!(r[2], Run { udp: false, lo: 1000, hi: 1999, target: 1000 });
        assert_eq!((r[3].lo, r[3].target, r[5].target), (20, 30, 32));
        assert!(runs("1-1500=2001-3500/tcp", false).is_err());
        // Neighbours of different rules keep their own counters.
        assert_eq!(runs("10-11,12-13", false).unwrap().len(), 2);
    }
    #[test]
    fn scripts_name_only_our_table_and_interface() {
        let r = runs("443/both,80=8080", false).unwrap();
        let p = Plan {
            table: "titan_x_fwd",
            iface: "tt-x",
            peer: "10.9.1.2".parse().unwrap(),
            bind: None,
            runs: &r,
            private: &[Run { udp: false, lo: 40000, hi: 40000, target: 5 }],
            offload: Some("eth0"),
        };
        let s = script(&p);
        assert_eq!(s.matches("table inet ").count(), 3);
        assert_eq!(s.matches("table inet titan_x_fwd").count(), 3);
        assert!(!s.contains("flush"));
        let users = &s[s.index_of("chain users")..s.index_of("chain own")];
        assert!(users.contains("dport 80") && users.contains("10.9.1.2:8080") && !users.contains("40000"));
        let g = Guard {
            gate: 5298,
            name: "x".into(),
            iface: "tt-x".into(),
            own: "10.9.1.2".parse().unwrap(),
            target: Ipv4Addr::LOCALHOST.into(),
        };
        let s = g.script(&[(443, 443), (8000, 8010)], Some(39000)).unwrap();
        assert!(s.contains("{ 443, 8000-8010 }") && s.contains("dport 39000 dnat ip to 127.0.0.1"));
        assert!(!g.script(&[], None).unwrap().contains("dnat ip to"));
    }
    trait IndexOf {
        fn index_of(&self, s: &str) -> usize;
    }
    impl IndexOf for String {
        fn index_of(&self, s: &str) -> usize {
            self.find(s).unwrap()
        }
    }
}
