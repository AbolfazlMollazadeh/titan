//! Connection test: which protocols does the line between two servers let through?
//!
//! Run on both servers at the same time, each with the address of the other; nothing else is
//! exchanged by hand. Both call on every protocol until they hear each other, then each sends
//! 250 kB with every one of them for ten seconds: many filters let the first packets pass and
//! freeze the rest. Every packet also says what has arrived so far, so that one protocol that
//! passes is enough to bring the whole result to both sides.
use crate::{discover, pki, sys};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

const MARK: [u8; 8] = *b"TTNtest1";
/// Mark, kind, protocol, two stamps, the time between them, and what has arrived of each.
const SIZE: usize = 8 + 2 + 8 + 8 + 8 + 2 * LINES.len();
/// Pieces of 1000 bytes with each protocol.
const PIECES: u16 = 250;
const PIECE: usize = 1000;
/// UDP and TCP; TLS has the next one.
pub const PORT: u16 = 39517;
/// Whole time after the two servers have met: sending, and bringing the results over.
const SEND: Duration = Duration::from_secs(10);
const TOTAL: Duration = Duration::from_secs(15);

struct Line {
    name: &'static str,
    /// IP protocol; 6 = connections.
    proto: u8,
    /// What such packets begin with.
    head: &'static [u8],
    /// The method that goes this way, and where the menu has it.
    method: &'static str,
    menu: &'static str,
}
/// In the order of preference between equals.
const LINES: [Line; 8] = [
    Line { name: "UDP", proto: 17, head: &[], method: "ip.udp", menu: "Direct > TITAN UDP" },
    Line { name: "ESP", proto: 50, head: &[0x54, 0x55, 0, 1, 0, 0, 0, 1], method: "ip.esp", menu: "Direct > ESP" },
    Line { name: "GRE", proto: 47, head: &[0, 0, 8, 0], method: "vip.gre", menu: "VIP > GRE" },
    Line { name: "ICMP", proto: 1, head: &[8, 0, 0, 0, 0, 7, 0, 0], method: "vip.icmp", menu: "VIP > ICMP" },
    Line { name: "TLS", proto: 6, head: &[], method: "reverse.tcp", menu: "Reverse > TCP" },
    Line { name: "TCP", proto: 6, head: &[], method: "ip.rawtcp", menu: "Direct > Raw TCP" },
    Line {
        name: "IPIP",
        proto: 4,
        head: &[0x45, 0, 4, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 9, 9, 1, 10, 9, 9, 2],
        method: "vip.ipip",
        menu: "VIP > IPIP",
    },
    Line { name: "Bare IP", proto: 58, head: &[128, 0, 0, 0, 0, 0, 0, 0], method: "vip.bip", menu: "VIP > Bare IP" },
];

#[derive(Default)]
struct One {
    /// Pieces of the other server that arrived here, and ours that arrived there.
    here: AtomicU16,
    there: AtomicU16,
    /// Its last stamp, and when that came.
    stamp: AtomicU64,
    at: AtomicU64,
    rtt: Mutex<Vec<f64>>,
    /// Why this server cannot test it.
    fault: Mutex<Option<String>>,
}
struct Test {
    peer: Ipv4Addr,
    start: Instant,
    met: AtomicBool,
    all: [One; LINES.len()],
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Test {
    /// Microseconds, never zero.
    fn now(&self) -> u64 {
        self.start.elapsed().as_micros() as u64 + 1
    }
    fn packet(&self, i: usize, data: bool) -> Vec<u8> {
        let (head, one) = (LINES[i].head, &self.all[i]);
        let mut b = head.to_vec();
        b.extend(MARK);
        b.extend([u8::from(data), i as u8]);
        let (now, stamp) = (self.now(), one.stamp.load(Relaxed));
        b.extend(now.to_be_bytes());
        b.extend(stamp.to_be_bytes());
        b.extend(now.saturating_sub(one.at.load(Relaxed)).to_be_bytes());
        for o in &self.all {
            b.extend(o.here.load(Relaxed).to_be_bytes());
        }
        if data {
            let at = b.len();
            b.resize(head.len() + PIECE, 0);
            pki::random(&mut b[at..]);
        }
        if LINES[i].proto == 1 {
            let c = crate::ping::checksum(&b);
            b[2..4].copy_from_slice(&c.to_ne_bytes());
        }
        b
    }
    /// `b` begins with the mark.
    fn arrived(&self, i: usize, b: &[u8]) {
        if b.len() < SIZE || b[..8] != MARK || usize::from(b[9]) != i {
            return;
        }
        let long = |at: usize| u64::from_be_bytes(std::array::from_fn(|k| b[at + k]));
        let (one, now) = (&self.all[i], self.now());
        if b[8] == 1 {
            one.here.fetch_add(1, Relaxed);
        }
        one.at.store(now, Relaxed);
        one.stamp.store(long(10), Relaxed);
        let (echo, held) = (long(18), long(26));
        // A stamp of an earlier run is from another clock.
        if echo != 0
            && let Some(us) = now.checked_sub(echo).and_then(|t| t.checked_sub(held)).filter(|t| *t < 5_000_000)
        {
            lock(&one.rtt).push(us as f64 / 1e3);
        }
        for (k, o) in self.all.iter().enumerate() {
            let n = u16::from_be_bytes([b[34 + 2 * k], b[35 + 2 * k]]);
            o.there.fetch_max(n.min(PIECES), Relaxed);
        }
        self.met.store(true, Relaxed);
    }
    fn open(&self, i: usize) -> Result<Socket, String> {
        let l = &LINES[i];
        let (e, any) = (|e: io::Error| e.to_string(), Ipv4Addr::UNSPECIFIED);
        let s = if l.proto == 17 {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, None).map_err(e)?;
            s.bind(&SocketAddr::new(any.into(), PORT).into()).map_err(|e| format!("UDP port {PORT}: {e}"))?;
            s.connect(&SocketAddr::new(self.peer.into(), PORT).into()).map_err(e)?;
            s
        } else {
            let s = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(i32::from(l.proto)))).map_err(e)?;
            // Only what has our mark: tunnels may use the same protocol at this moment.
            let word = u32::from_be_bytes([MARK[0], MARK[1], MARK[2], MARK[3]]);
            let only = [
                (0xb1, 0, 0, 0), // X = length of the IP header
                (0x40, 0, 0, l.head.len() as u32),
                (0x15, 0, 1, word),
                (6, 0, 0, u32::MAX),
                (6, 0, 0, 0),
            ];
            sys::attach_filter(&s, &only).map_err(e)?;
            s
        };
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
            let mut at = 0;
            if LINES[i].proto != 17 {
                // The header of IPv4 is there too; an UDP socket hears only the peer anyway.
                if p.len() < 20 || p[12..16] != self.peer.octets() {
                    continue;
                }
                let ip = usize::from(p[0] & 15) * 4;
                // The kernel over there answers our calls by itself; that is not its test.
                if LINES[i].proto == 1 && p.get(ip) != Some(&8) {
                    continue;
                }
                at = ip + LINES[i].head.len();
            }
            if let Some(b) = p.get(at..) {
                self.arrived(i, b);
            }
        }
    }
    fn count(&self, i: usize, bytes: usize) {
        self.all[i].here.fetch_max(((bytes / PIECE) as u16).min(PIECES), Relaxed);
    }
    fn accept(self: &Arc<Self>, i: usize, l: &TcpListener, tls: &Arc<rustls::ServerConfig>) {
        for s in l.incoming() {
            let Ok(mut s) = s else {
                sleep(Duration::from_millis(50));
                continue;
            };
            if s.peer_addr().is_ok_and(|a| a.ip().to_canonical() != IpAddr::V4(self.peer)) {
                continue;
            }
            let (t, tls) = (self.clone(), tls.clone());
            spawn(move || {
                let _ = s.set_read_timeout(Some(TOTAL));
                let _ = s.set_write_timeout(Some(TOTAL));
                let (mut b, mut n) = ([0u8; 16384], 0);
                let mut conn = None;
                if LINES[i].name == "TLS" {
                    let Ok(c) = rustls::ServerConnection::new(tls) else { return };
                    conn = Some(c);
                }
                while let Ok(k @ 1..) = match &mut conn {
                    Some(c) => rustls::Stream::new(c, &mut s).read(&mut b),
                    None => s.read(&mut b),
                } {
                    n += k;
                    t.count(i, n);
                }
            });
        }
    }
    /// 250 kB over one connection; a second one if it breaks.
    fn call(&self, i: usize, until: Instant) -> io::Result<()> {
        let left = || until.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
        let tls = LINES[i].name == "TLS";
        let to = SocketAddr::new(self.peer.into(), PORT + u16::from(tls));
        let t = Instant::now();
        let mut s = TcpStream::connect_timeout(&to, left().min(Duration::from_secs(4)))?;
        lock(&self.all[i].rtt).push(t.elapsed().as_secs_f64() * 1e3);
        s.set_write_timeout(Some(left()))?;
        s.set_read_timeout(Some(left()))?;
        let mut b = vec![0u8; PIECE * 10];
        pki::random(&mut b);
        let mut c = tls.then(client).transpose()?;
        for _ in 0..PIECES / 10 {
            match &mut c {
                Some(c) => rustls::Stream::new(c, &mut s).write_all(&b)?,
                None => s.write_all(&b)?,
            }
            // Filters that look at the first packets only are no problem; those that stop
            // a connection that goes on are.
            sleep(Duration::from_millis(200));
        }
        // What is still on its way arrives while this waits.
        s.shutdown(std::net::Shutdown::Write)?;
        let _ = s.read(&mut b);
        Ok(())
    }
}

/// Says nothing secret and hears nothing: whose certificate it is does not matter here.
#[derive(Debug)]
struct Anyone;
impl ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        pki::provider().signature_verification_algorithms.supported_schemes()
    }
}
fn client() -> io::Result<rustls::ClientConnection> {
    let c = rustls::ClientConfig::builder_with_provider(pki::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anyone))
        .with_no_client_auth();
    let name = ServerName::try_from("titan").map_err(io::Error::other)?;
    rustls::ClientConnection::new(Arc::new(c), name).map_err(io::Error::other)
}
fn server() -> Result<Arc<rustls::ServerConfig>, String> {
    let id = pki::generate_identity()?;
    let key = PrivatePkcs8KeyDer::from(pki::decode(&id.key.0)?);
    let c = rustls::ServerConfig::builder_with_provider(pki::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![pki::decode(&id.cert)?.into()], key.into())
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(c))
}

/// Share of our packets that arrived there and of theirs that arrived here, as a word.
/// The lower number is the better one.
fn verdict(there: f64, here: f64) -> (u8, &'static str) {
    match there.min(here) {
        x if x >= 97.0 => (0, "GOOD"),
        x if x >= 80.0 => (1, "WEAK"),
        _ if there.max(here) == 0.0 => (4, "BLOCKED"),
        0.0 => (3, "ONE WAY ONLY"),
        _ => (2, "FREEZES"),
    }
}

/// Waits up to `wait` for the other server; `say` is told what goes on.
pub fn run(peer: Ipv4Addr, wait: Duration, say: impl Fn(&str)) -> Result<Value, String> {
    if !sys::is_root() {
        return Err("the connection test needs root".into());
    }
    let own = discover::toward(peer.into())?;
    let t = Arc::new(Test {
        peer,
        start: Instant::now(),
        met: AtomicBool::new(false),
        all: std::array::from_fn(|_| One::default()),
    });
    let (mut socks, tls) = (vec![], server()?);
    for (i, l) in LINES.iter().enumerate() {
        if l.proto == 6 {
            let port = PORT + u16::from(l.name == "TLS");
            match TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)) {
                Ok(s) => drop(spawn({
                    let (t, tls) = (t.clone(), tls.clone());
                    move || t.accept(i, &s, &tls)
                })),
                Err(e) => *lock(&t.all[i].fault) = Some(format!("TCP port {port}: {e}")),
            }
            continue;
        }
        match t.open(i) {
            Ok(s) => {
                let s = Arc::new(s);
                socks.push((i, s.clone()));
                let t = t.clone();
                spawn(move || t.listen(i, &s));
            }
            Err(e) => *lock(&t.all[i].fault) = Some(e),
        }
    }
    let to = SocketAddr::new(peer.into(), 0);
    let send = |data| {
        for (i, s) in &socks {
            let to = if LINES[*i].proto == 17 { SocketAddr::new(peer.into(), PORT) } else { to };
            let _ = s.send_to(&t.packet(*i, data), &to.into());
        }
    };
    say("Waiting for the other server. Start the same test there now.");
    while !t.met.load(Relaxed) {
        if t.start.elapsed() > wait {
            return Err(format!(
                "nothing of {peer} arrived. Was the test started there too, with the address of this server? \
                 If it was, the line or a firewall blocks every protocol in this direction"
            ));
        }
        send(false);
        sleep(Duration::from_millis(300));
    }
    say("The other server is there. Testing for 15 seconds ...");
    let begin = Instant::now();
    for i in (0..LINES.len()).filter(|i| LINES[*i].proto == 6) {
        let t = t.clone();
        spawn(move || {
            while begin.elapsed() < SEND && t.call(i, begin + SEND + Duration::from_secs(3)).is_err() {
                sleep(Duration::from_millis(500));
            }
        });
    }
    let mut sent = 0u32;
    while sent < u32::from(PIECES) {
        let n = sent;
        sent += 1;
        send(true);
        sleep((begin + SEND * n / u32::from(PIECES)).saturating_duration_since(Instant::now()));
    }
    while begin.elapsed() < TOTAL {
        send(false);
        sleep(Duration::from_millis(150));
    }
    let nat = own.private && !discover::is_private(peer.into());
    let can = crate::probe::capabilities();
    let missing = |m: &str| {
        let v = can["methods"].as_array()?.iter().find(|v| v["id"] == m)?;
        v["reason"].as_str().map(String::from)
    };
    let mut rows = vec![];
    for (i, (l, o)) in LINES.iter().zip(&t.all).enumerate() {
        let share = |n: &AtomicU16| f64::from(n.load(Relaxed).min(PIECES)) * 100.0 / f64::from(PIECES);
        let (there, here) = (share(&o.there), share(&o.here));
        let (rank, mut word) = verdict(there, here);
        let fault = lock(&o.fault).clone();
        if fault.is_some() {
            word = "NOT TESTED";
        }
        let mut r = lock(&o.rtt).clone();
        let jitter = r.windows(2).map(|w| (w[0] - w[1]).abs()).sum::<f64>() / (r.len().max(2) - 1) as f64;
        r.sort_by(f64::total_cmp);
        let ping = (rank < 4).then(|| r.get(r.len() / 2).copied()).flatten();
        // IPsec does not pass through address translation.
        let note = if l.proto == 50 && nat { Some("this server is behind NAT".into()) } else { missing(l.method) };
        let usable = rank < 2 && fault.is_none() && note.is_none();
        rows.push((
            (rank, i),
            json!({
                "line": l.name, "to_other": there, "from_other": here, "rtt_ms": ping,
                "jitter_ms": ping.filter(|_| r.len() > 1).map(|_| jitter), "result": word, "fault": fault,
                "method": l.method, "menu": l.menu, "usable": usable, "note": note,
            }),
        ));
    }
    rows.sort_by_key(|r| r.0);
    Ok(json!({ "peer": peer, "lines": rows.into_iter().map(|r| r.1).collect::<Vec<_>>() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_carry_the_result() {
        let new = || Test {
            peer: Ipv4Addr::LOCALHOST,
            start: Instant::now(),
            met: AtomicBool::new(false),
            all: std::array::from_fn(|_| One::default()),
        };
        let (a, b) = (new(), new());
        b.all[7].here.store(200, Relaxed);
        for (i, l) in LINES.iter().enumerate() {
            let p = b.packet(i, true);
            assert_eq!(p.len(), l.head.len() + PIECE);
            a.arrived(i, &p[l.head.len()..]);
            assert_eq!((a.all[i].here.load(Relaxed), b.packet(i, false).len()), (1, l.head.len() + SIZE));
            // And back: b learns what has arrived, and how long it took.
            b.arrived(i, &a.packet(i, false)[l.head.len()..]);
            assert_eq!((b.all[i].there.load(Relaxed), b.all[i].here.load(Relaxed)), (1, if i == 7 { 200 } else { 0 }));
            assert_eq!(lock(&b.all[i].rtt).len(), 1);
        }
        assert_eq!(a.all[7].there.load(Relaxed), 200);
        // Strange packets count for nothing.
        a.arrived(0, b"TTNtest1");
        a.arrived(1, &b.packet(0, true));
        assert_eq!((a.all[0].here.load(Relaxed), a.all[1].here.load(Relaxed)), (1, 1));
    }
    #[test]
    fn words() {
        let w = |a, b| verdict(a, b).1;
        assert_eq!(
            [w(100., 98.), w(100., 85.), w(3., 100.), w(0., 100.), w(0., 0.)],
            ["GOOD", "WEAK", "FREEZES", "ONE WAY ONLY", "BLOCKED"]
        );
    }
}
