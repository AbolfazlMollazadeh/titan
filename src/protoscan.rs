//! Protocol scan: which IP protocol numbers does the line between two servers let through?
//!
//! Run on both servers at the same time, each with the address of the other. Both call with every
//! number until they hear each other, then each sends 200 kB with every one of them for twenty
//! seconds: many filters let the first packets pass and freeze the rest. Every packet also says
//! what has arrived so far, so that one number that passes brings the whole result to both sides.
//!
//! Unlike the connection test it also tries numbers that TITAN has no tunnel for. The numbers of
//! routing protocols are asked for separately; those packets hold no message a router would take.
use crate::conntest::{lock, verdict};
use crate::plane::shape::{Shape, Way};
use crate::{catalog, discover, pki, sys};
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

const MARK: [u8; 8] = *b"TTNscan1";
const PIECES: u16 = 200;
const PIECE: usize = 1000;
const SEND: Duration = Duration::from_secs(20);
const TOTAL: Duration = Duration::from_secs(26);
/// Mark, whether it counts, which number, routing numbers too, own run, run of the other, what arrived.
const SIZE: usize = 8 + 3 + 4 + 4 + 2 * LIST.len();
const TAG: u16 = 39517;

struct Entry {
    proto: u8,
    name: &'static str,
    /// What such packets begin with, where no shape writes it.
    head: &'static [u8],
    /// The method of TITAN that uses this number.
    method: Option<&'static str>,
    routing: bool,
}
const fn known(proto: u8, name: &'static str, head: &'static [u8], method: &'static str) -> Entry {
    Entry { proto, name, head, method: Some(method), routing: false }
}
const fn new(proto: u8, name: &'static str, head: &'static [u8]) -> Entry {
    Entry { proto, name, head, method: None, routing: false }
}
/// Nothing but the number: no version or type that a router would know.
const fn routing(proto: u8, name: &'static str) -> Entry {
    Entry { proto, name, head: &[], method: None, routing: true }
}
const INNER: &[u8] = &[0x45, 0, 0, 20, 0, 0, 0, 0, 64, 59, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
/// In the order of preference between equals.
const LIST: [Entry; 30] = [
    known(50, "ESP", &[0x54, 0x54, 0x4e, 1, 0, 0, 0, 1], "ip.esp"),
    known(51, "AH", &[], "ip.ah"),
    // Next header ESP, length 12, no trailer, no flags; then SPI and number.
    new(141, "WESP", &[50, 12, 0, 0, 0x54, 0x54, 0x4e, 1, 0, 0, 0, 1]),
    known(97, "EtherIP", &[], "ip.etherip"),
    known(115, "L2TP", &[], "ip.l2tp"),
    known(41, "6in4", &[], "ip.6in4"),
    known(47, "GRE", &[0, 0, 8, 0], "vip.gre"),
    known(4, "IPIP", INNER, "vip.ipip"),
    known(1, "ICMP", &[8, 0, 0, 0, 0x54, 0x54, 0, 1], "vip.icmp"),
    known(58, "Bare IP", &[], "vip.bip"),
    known(132, "SCTP", &[], "ip.sctp"),
    known(136, "UDP-Lite", &[], "ip.udplite"),
    known(33, "DCCP", &[], "ip.dccp"),
    known(108, "IPComp", &[], "ip.ipcomp"),
    known(137, "MPLS-in-IP", &[], "ip.mpls"),
    known(139, "HIP", &[], "ip.hip"),
    new(98, "ENCAP", &[0x10, 0, 0, 0]),
    new(94, "IPIP (94)", INNER),
    // Checksum unused, length, hops, packet type.
    new(111, "IPX-in-IP", &[0xff, 0xff, 3, 232, 0, 4]),
    // Two local addresses and the type for experiments.
    new(143, "Ethernet", &[2, 0x54, 0, 0, 0, 2, 2, 0x54, 0, 0, 0, 1, 0x88, 0xb5]),
    // TTL 63, two words, no metadata, experiment; path 1, index 255.
    new(145, "NSH", &[0x0f, 0xc2, 2, 0xfe, 0, 0, 1, 0xff]),
    new(146, "Homa", &[]),
    new(253, "Test (253)", &[]),
    new(254, "Test (254)", &[]),
    routing(112, "VRRP"),
    routing(103, "PIM"),
    routing(46, "RSVP"),
    routing(88, "EIGRP"),
    routing(89, "OSPF"),
    routing(124, "IS-IS"),
];
impl Entry {
    fn shape(&self) -> Option<Shape> {
        Shape::ALL.into_iter().find(|s| s.protocol() == self.proto)
    }
    fn front(&self) -> usize {
        self.shape().map_or(self.head.len(), Shape::front)
    }
}

#[derive(Default)]
struct One {
    here: AtomicU16,
    there: AtomicU16,
    fault: Mutex<Option<String>>,
}
struct Scan {
    peer: Ipv4Addr,
    own: Ipv4Addr,
    routing: bool,
    /// This run, and that of the other server once it was heard. Never zero.
    run: u32,
    other: AtomicU32,
    /// 0 = not known, 1 = the other server leaves the routing numbers out, 2 = it has them.
    theirs: AtomicU16,
    count: AtomicU32,
    all: [One; LIST.len()],
}
impl Scan {
    fn packet(&self, i: usize, counted: bool) -> Vec<u8> {
        let l = &LIST[i];
        let front = l.front();
        let mut b = l.head.to_vec();
        b.resize(front, 0);
        b.extend(MARK);
        b.extend([u8::from(counted), i as u8, 1 + u8::from(self.routing)]);
        b.extend(self.run.to_be_bytes());
        b.extend(self.other.load(Relaxed).to_be_bytes());
        for o in &self.all {
            b.extend(o.here.load(Relaxed).to_be_bytes());
        }
        if counted {
            let at = b.len();
            b.resize(front + PIECE, 0);
            pki::random(&mut b[at..]);
        }
        if let Some(s) = l.shape() {
            let way = Way { from: self.own, to: self.peer, client: self.own < self.peer, tag: TAG };
            s.write(&mut b, way, self.count.fetch_add(1, Relaxed));
        } else if l.proto == 1 {
            let c = crate::ping::checksum(&b);
            b[2..4].copy_from_slice(&c.to_ne_bytes());
        }
        b
    }
    /// `b` begins where the mark should be.
    fn arrived(&self, i: usize, b: &[u8]) {
        if b.len() < SIZE || b[..8] != MARK || usize::from(b[9]) != i {
            return;
        }
        let word = |at: usize| u32::from_be_bytes(std::array::from_fn(|k| b[at + k]));
        let (from, to) = (word(11), word(15));
        // What is left of an earlier run, here or there.
        if from == 0 || to != 0 && to != self.run {
            return;
        }
        if self.other.compare_exchange(0, from, Relaxed, Relaxed).is_err_and(|known| known != from) {
            return;
        }
        self.theirs.store(u16::from(b[10]), Relaxed);
        if b[8] == 1 {
            self.all[i].here.fetch_add(1, Relaxed);
        }
        for (k, o) in self.all.iter().enumerate() {
            o.there.fetch_max(u16::from_be_bytes([b[19 + 2 * k], b[20 + 2 * k]]), Relaxed);
        }
    }
    fn open(l: &Entry) -> std::io::Result<Socket> {
        let s = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(i32::from(l.proto))))?;
        // Only what has our mark: tunnels may use the same number at this moment.
        let word = u32::from_be_bytes([MARK[0], MARK[1], MARK[2], MARK[3]]);
        let only = [
            (0xb1, 0, 0, 0), // X = length of the IP header
            (0x40, 0, 0, l.front() as u32),
            (0x15, 0, 1, word),
            (6, 0, 0, u32::MAX),
            (6, 0, 0, 0),
        ];
        sys::attach_filter(&s, &only)?;
        sys::receive_buffer(&s, 1 << 20);
        Ok(s)
    }
    fn listen(&self, i: usize, mut s: &Socket) {
        let mut b = [0u8; 2048];
        loop {
            let Ok(n) = s.read(&mut b) else {
                sleep(Duration::from_millis(20));
                continue;
            };
            let p = &b[..n];
            if p.len() < 20 || p[12..16] != self.peer.octets() {
                continue;
            }
            let ip = usize::from(p[0] & 15) * 4;
            // The kernel over there answers our calls by itself; that is not its test.
            if LIST[i].proto == 1 && p.get(ip) != Some(&8) {
                continue;
            }
            if let Some(rest) = p.get(ip + LIST[i].front()..) {
                self.arrived(i, rest);
            }
        }
    }
}

/// Waits up to `wait` for the other server; `say` is told what goes on. `routing`: also the
/// numbers of routing protocols.
pub fn run(peer: Ipv4Addr, routing: bool, wait: Duration, say: impl Fn(&str)) -> Result<Value, String> {
    if !sys::is_root() {
        return Err("the protocol scan needs root".into());
    }
    let IpAddr::V4(own) = discover::toward(peer.into())?.local else {
        return Err("the protocol scan needs IPv4".into());
    };
    if own == peer {
        return Err("that is the address of this server; give the one of the other server".into());
    }
    let mut id = [0; 4];
    pki::random(&mut id);
    let t = Arc::new(Scan {
        peer,
        own,
        routing,
        run: u32::from_be_bytes(id).max(1),
        other: AtomicU32::new(0),
        theirs: AtomicU16::new(0),
        count: AtomicU32::new(1),
        all: std::array::from_fn(|_| One::default()),
    });
    let mut socks = vec![];
    for (i, l) in LIST.iter().enumerate().filter(|(_, l)| routing || !l.routing) {
        match Scan::open(l) {
            Ok(s) => {
                let s = Arc::new(s);
                socks.push((i, s.clone()));
                let t = t.clone();
                spawn(move || t.listen(i, &s));
            }
            Err(e) => *lock(&t.all[i].fault) = Some(e.to_string()),
        }
    }
    let to = SocketAddr::new(peer.into(), 0).into();
    let send = |counted| {
        for (i, s) in &socks {
            let _ = s.send_to(&t.packet(*i, counted), &to);
        }
    };
    say("Waiting for the other server. Start the same scan there now.");
    let start = Instant::now();
    while t.other.load(Relaxed) == 0 {
        if start.elapsed() > wait {
            return Err(format!(
                "nothing of {peer} arrived. Was the scan started there too, with the address of this server? \
                 If it was, the line or a firewall blocks every one of these numbers in this direction"
            ));
        }
        send(false);
        sleep(Duration::from_millis(300));
    }
    say(&format!("The other server is there. Testing {} protocol numbers (about half a minute) ...", socks.len()));
    let begin = Instant::now();
    for n in 1..=u32::from(PIECES) {
        send(true);
        sleep((begin + SEND * n / u32::from(PIECES)).saturating_duration_since(Instant::now()));
    }
    while begin.elapsed() < TOTAL {
        send(false);
        sleep(Duration::from_millis(150));
    }
    let both = routing && t.theirs.load(Relaxed) == 2;
    let mut rows = vec![];
    for (i, (l, o)) in LIST.iter().zip(&t.all).enumerate().filter(|(_, (l, _))| both || !l.routing) {
        let share = |n: &AtomicU16| f64::from(n.load(Relaxed).min(PIECES)) * 100.0 / f64::from(PIECES);
        let (there, here, fault) = (share(&o.there), share(&o.here), lock(&o.fault).clone());
        let (rank, word) = if fault.is_some() { (5, "NOT TESTED") } else { verdict(there, here) };
        let name = l.method.and_then(|m| catalog::Method::find(m).ok()).map(|m| m.id);
        rows.push((
            (rank, i),
            json!({
                "number": l.proto, "name": l.name, "to_other": there, "from_other": here,
                "result": word, "passes": rank < 2, "method": name, "routing": l.routing, "fault": fault,
            }),
        ));
    }
    rows.sort_by_key(|r| r.0);
    let note = (routing && !both).then_some("the other server left the routing protocols out, so they were not tested");
    Ok(json!({ "peer": peer, "note": note, "protocols": rows.into_iter().map(|r| r.1).collect::<Vec<_>>() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn end(own: [u8; 4], peer: [u8; 4], run: u32) -> Scan {
        Scan {
            peer: peer.into(),
            own: own.into(),
            routing: true,
            run,
            other: 0.into(),
            theirs: 0.into(),
            count: 1.into(),
            all: std::array::from_fn(|_| One::default()),
        }
    }
    #[test]
    fn every_number_once_and_known_methods_exist() {
        let mut n: Vec<_> = LIST.iter().map(|l| l.proto).collect();
        n.sort_unstable();
        n.dedup();
        assert_eq!(n.len(), LIST.len());
        assert!(!n.contains(&6) && !n.contains(&17));
        for l in &LIST {
            assert!(l.method.is_none_or(|m| catalog::Method::find(m).is_ok()), "{}", l.name);
            // A shape writes the whole header itself.
            assert!(l.shape().is_none() || l.head.is_empty());
        }
    }
    #[test]
    fn results_reach_the_other_side_and_old_runs_do_not_count() {
        let (a, b) = (end([192, 0, 2, 1], [192, 0, 2, 2], 7), end([192, 0, 2, 2], [192, 0, 2, 1], 8));
        for (i, l) in LIST.iter().enumerate() {
            let p = a.packet(i, true);
            assert_eq!(p.len(), l.front() + PIECE);
            b.arrived(i, &p[l.front()..]);
            a.arrived(i, &b.packet(i, false)[l.front()..]);
            assert_eq!((b.all[i].here.load(Relaxed), a.all[i].there.load(Relaxed)), (1, 1), "{}", l.name);
        }
        let f = LIST[0].front();
        // The other server was started again: another run.
        b.arrived(0, &end([192, 0, 2, 1], [192, 0, 2, 2], 9).packet(0, true)[f..]);
        // It still talks to an earlier run of ours.
        let old = end([192, 0, 2, 1], [192, 0, 2, 2], 7);
        old.other.store(99, Relaxed);
        b.arrived(0, &old.packet(0, true)[f..]);
        assert_eq!(b.all[0].here.load(Relaxed), 1);
        for n in 0..SIZE {
            b.arrived(0, &a.packet(0, true)[f..f + n]);
        }
        assert_eq!(b.all[0].here.load(Relaxed), 1);
    }
}
