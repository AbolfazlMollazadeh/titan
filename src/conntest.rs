//! Connection test: which protocols does the line between two servers let through?
//!
//! Run on both servers at the same time, each with the address of the other; nothing else is
//! exchanged by hand. Both call on every protocol until they hear each other, then each sends
//! 250 kB with every one of them for ten seconds: many filters let the first packets pass and
//! freeze the rest. Every packet also says what has arrived so far, so that one protocol that
//! passes is enough to bring the whole result to both sides. Then each protocol that passed
//! gets a short bandwidth probe of its own (1.6 s each way at once), one after another so
//! they do not share the line; the numbers are a short probe, not a promise.
use crate::plane::shape::{Shape, Way};
use crate::{discover, pki, sys};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

const MARK: [u8; 8] = *b"TTNtest3";
/// What a packet is for: it only says what arrived, it is one of the counted pieces, or it belongs
/// to the bandwidth probe, which must not hide what the count found.
const REPORT: u8 = 0;
const COUNTED: u8 = 1;
const BLAST_PIECE: u8 = 2;
/// Mark, kind, protocol, two stamps, the time between them, and what has arrived of each.
const SIZE: usize = 8 + 2 + 8 + 8 + 8 + 2 * LINES.len() + 4 * LINES.len();
/// Pieces of 1000 bytes with each protocol.
const PIECES: u16 = 250;
const PIECE: usize = 1000;
/// UDP and TCP; TLS has the next one.
pub const PORT: u16 = 39517;
/// Whole time after the two servers have met: sending, and bringing the results over.
const SEND: Duration = Duration::from_secs(10);
const TOTAL: Duration = Duration::from_secs(15);
/// Bandwidth probe: one slot per line, blasting for most of it.
const SLOT: Duration = Duration::from_secs(2);
const BLAST: Duration = Duration::from_millis(1600);
const EXCHANGE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Raw,
    Tcp,
    Tls,
    Ws,
    Hekaton,
}
struct Line {
    name: &'static str,
    kind: Kind,
    /// IP protocol; 6 = connections.
    proto: u8,
    /// Its header is written for every packet, as the tunnel does it.
    shape: Option<Shape>,
    /// What such packets begin with.
    head: &'static [u8],
    /// The method that goes this way, and where the menu has it.
    method: &'static str,
    menu: &'static str,
}
/// In the order of preference between equals.
const LINES: [Line; 20] = [
    Line {
        name: "UDP",
        kind: Kind::Raw,
        proto: 17,
        shape: None,
        head: &[],
        method: "ip.udp",
        menu: "Direct > TITAN UDP",
    },
    Line {
        name: "ESP",
        kind: Kind::Raw,
        proto: 50,
        shape: None,
        head: &[0x54, 0x55, 0, 1, 0, 0, 0, 1],
        method: "ip.esp",
        menu: "Direct > ESP",
    },
    Line {
        name: "GRE",
        kind: Kind::Raw,
        proto: 47,
        shape: None,
        head: &[0, 0, 8, 0],
        method: "vip.gre",
        menu: "VIP > GRE",
    },
    Line {
        name: "ICMP",
        kind: Kind::Raw,
        proto: 1,
        shape: None,
        head: &[8, 0, 0, 0, 0, 7, 0, 0],
        method: "vip.icmp",
        menu: "VIP > ICMP",
    },
    Line {
        name: "TLS",
        kind: Kind::Tls,
        proto: 6,
        shape: None,
        head: &[],
        method: "reverse.tcp",
        menu: "Reverse > TCP",
    },
    Line { name: "WS", kind: Kind::Ws, proto: 6, shape: None, head: &[], method: "reverse.ws", menu: "Reverse > WS" },
    Line {
        name: "HEKATON",
        kind: Kind::Hekaton,
        proto: 6,
        shape: None,
        head: &[],
        method: "reverse.hekaton",
        menu: "Reverse > HEKATON",
    },
    Line {
        name: "TCP",
        kind: Kind::Tcp,
        proto: 6,
        shape: None,
        head: &[],
        method: "ip.rawtcp",
        menu: "Direct > Raw TCP",
    },
    Line {
        name: "IPIP",
        kind: Kind::Raw,
        proto: 4,
        shape: None,
        head: &[0x45, 0, 4, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 9, 9, 1, 10, 9, 9, 2],
        method: "vip.ipip",
        menu: "VIP > IPIP",
    },
    Line {
        name: "Bare IP",
        kind: Kind::Raw,
        proto: 58,
        shape: None,
        head: &[128, 0, 0, 0, 0, 0, 0, 0],
        method: "vip.bip",
        menu: "VIP > Bare IP",
    },
    shaped("AH", Shape::Ah, "ip.ah", "Direct > AH"),
    shaped("EtherIP", Shape::Etherip, "ip.etherip", "Direct > EtherIP"),
    shaped("L2TP", Shape::L2tp, "ip.l2tp", "Direct > L2TP"),
    shaped("6in4", Shape::Sixin4, "ip.6in4", "Direct > 6in4"),
    shaped("SCTP", Shape::Sctp, "ip.sctp", "Direct > SCTP"),
    shaped("DCCP", Shape::Dccp, "ip.dccp", "Direct > DCCP"),
    shaped("IPComp", Shape::Ipcomp, "ip.ipcomp", "Direct > IPComp"),
    shaped("UDP-Lite", Shape::Udplite, "ip.udplite", "Direct > UDP-Lite"),
    shaped("HIP", Shape::Hip, "ip.hip", "Direct > HIP"),
    shaped("MPLS-in-IP", Shape::Mpls, "ip.mpls", "Direct > MPLS-in-IP"),
];
const fn shaped(name: &'static str, shape: Shape, method: &'static str, menu: &'static str) -> Line {
    Line { name, kind: Kind::Raw, proto: shape.protocol(), shape: Some(shape), head: &[], method, menu }
}

impl Line {
    /// Bytes before the mark.
    fn front(&self) -> usize {
        self.shape.map_or(self.head.len(), Shape::front)
    }
    fn port(&self) -> u16 {
        PORT + match self.kind {
            Kind::Tls => 1,
            Kind::Ws => 2,
            Kind::Hekaton => 3,
            _ => 0,
        }
    }
    fn tls(&self) -> bool {
        matches!(self.kind, Kind::Tls | Kind::Ws | Kind::Hekaton)
    }
}

#[derive(Default)]
struct One {
    /// Pieces of the other server that arrived here, and ours that arrived there.
    here: AtomicU16,
    there: AtomicU16,
    /// Its last stamp, and when that came.
    stamp: AtomicU64,
    at: AtomicU64,
    rtt: Mutex<Vec<f64>>,
    /// Data bytes arrived here, and ours that arrived there (as the other side reports).
    bytes_here: AtomicU64,
    bytes_there: AtomicU64,
    down_mbps: Mutex<Option<f64>>,
    up_from: AtomicU64,
    /// Why this server cannot test it.
    fault: Mutex<Option<String>>,
}
struct Test {
    peer: Ipv4Addr,
    own: Ipv4Addr,
    /// The client end, for headers that say the direction: of the two addresses the lower one.
    client: bool,
    count: AtomicU32,
    /// The bandwidth probes run: what arrives now says nothing about loss.
    probing: AtomicBool,
    start: Instant,
    met: AtomicBool,
    all: [One; LINES.len()],
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Test {
    /// Microseconds, never zero.
    fn now(&self) -> u64 {
        self.start.elapsed().as_micros() as u64 + 1
    }
    fn packet(&self, i: usize, what: u8) -> Vec<u8> {
        let (head, one) = (LINES[i].head, &self.all[i]);
        let front = LINES[i].front();
        let mut b = head.to_vec();
        b.resize(front, 0);
        b.extend(MARK);
        b.extend([what, i as u8]);
        let (now, stamp) = (self.now(), one.stamp.load(Relaxed));
        b.extend(now.to_be_bytes());
        b.extend(stamp.to_be_bytes());
        b.extend(now.saturating_sub(one.at.load(Relaxed)).to_be_bytes());
        for o in &self.all {
            b.extend(o.here.load(Relaxed).to_be_bytes());
        }
        for o in &self.all {
            b.extend((o.bytes_here.load(Relaxed).min(u64::from(u32::MAX)) as u32).to_be_bytes());
        }
        if what != REPORT {
            let at = b.len();
            b.resize(front + PIECE, 0);
            pki::random(&mut b[at..]);
        }
        if let Some(s) = LINES[i].shape {
            let way = Way { from: self.own, to: self.peer, client: self.client, tag: PORT };
            s.write(&mut b, way, self.count.fetch_add(1, Relaxed));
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
        if b[8] == COUNTED {
            one.here.fetch_add(1, Relaxed);
        }
        if b[8] != REPORT {
            one.bytes_here.fetch_add(PIECE as u64, Relaxed);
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
            let at = 34 + 2 * LINES.len() + 4 * k;
            o.bytes_there.fetch_max(u64::from(u32::from_be_bytes(std::array::from_fn(|j| b[at + j]))), Relaxed);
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
                (0x40, 0, 0, l.front() as u32),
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
                at = ip + LINES[i].front();
            }
            if let Some(b) = p.get(at..) {
                self.arrived(i, b);
            }
        }
    }
    fn count_add(&self, i: usize, bytes: usize) {
        let total = self.all[i].bytes_here.fetch_add(bytes as u64, Relaxed) + bytes as u64;
        if self.probing.load(Relaxed) {
            return;
        }
        self.all[i].here.fetch_max(((total / PIECE as u64) as u16).min(PIECES), Relaxed);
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
                let limit = TOTAL + SLOT * LINES.len() as u32 + EXCHANGE + Duration::from_secs(5);
                let _ = s.set_read_timeout(Some(limit));
                let _ = s.set_write_timeout(Some(limit));
                let mut b = [0u8; 65536];
                let mut conn = None;
                if LINES[i].tls() {
                    let Ok(c) = rustls::ServerConnection::new(tls) else { return };
                    conn = Some(c);
                }
                // Read through TLS when there is TLS, plain otherwise.
                macro_rules! read {
                    ($buf:expr) => {
                        match &mut conn {
                            Some(c) => rustls::Stream::new(c, &mut s).read($buf),
                            None => s.read($buf),
                        }
                    };
                }
                if LINES[i].kind == Kind::Ws {
                    // WebSocket upgrade, then count binary frame payloads.
                    let mut head = Vec::new();
                    let mut one = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                        match read!(&mut one) {
                            Ok(1) => head.push(one[0]),
                            _ => return,
                        }
                    }
                    let Some(accept) = ws_accept(&head) else { return };
                    let reply = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    let wrote = match &mut conn {
                        Some(c) => rustls::Stream::new(c, &mut s).write_all(reply.as_bytes()),
                        None => s.write_all(reply.as_bytes()),
                    };
                    if wrote.is_err() {
                        return;
                    }
                    let mut pending: Vec<u8> = Vec::new();
                    loop {
                        match read!(&mut b) {
                            Ok(k @ 1..) => {
                                pending.extend_from_slice(&b[..k]);
                                while let Some((payload, used)) = ws_frame(&pending) {
                                    t.count_add(i, payload);
                                    pending.drain(..used);
                                }
                                if pending.len() > 1 << 20 {
                                    return;
                                }
                            }
                            _ => return,
                        }
                    }
                }
                while let Ok(k @ 1..) = read!(&mut b) {
                    t.count_add(i, k);
                }
            });
        }
    }
    /// 250 kB over one connection, paced; a second one if it breaks.
    fn call(&self, i: usize, until: Instant) -> io::Result<()> {
        self.stream(i, until, true)
    }
    /// Bandwidth probe: as much as the line takes until `until`.
    fn blast_stream(&self, i: usize, until: Instant) -> io::Result<()> {
        self.stream(i, until, false)
    }
    fn stream(&self, i: usize, until: Instant, paced: bool) -> io::Result<()> {
        let left = || until.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
        let to = SocketAddr::new(self.peer.into(), LINES[i].port());
        let t = Instant::now();
        let mut s = TcpStream::connect_timeout(&to, left().min(Duration::from_secs(4)))?;
        if paced {
            lock(&self.all[i].rtt).push(t.elapsed().as_secs_f64() * 1e3);
        }
        s.set_write_timeout(Some(left()))?;
        s.set_read_timeout(Some(left()))?;
        let mut b = vec![0u8; if paced { PIECE * 10 } else { 65536 }];
        pki::random(&mut b);
        let mut c = LINES[i].tls().then(client).transpose()?;
        macro_rules! write {
            ($buf:expr) => {
                match &mut c {
                    Some(c) => rustls::Stream::new(c, &mut s).write_all($buf),
                    None => s.write_all($buf),
                }
            };
        }
        if LINES[i].kind == Kind::Ws {
            let mut key = [0u8; 16];
            pki::random(&mut key);
            use base64::Engine as _;
            let req = format!(
                "GET / HTTP/1.1\r\nHost: titan\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
                base64::engine::general_purpose::STANDARD.encode(key)
            );
            write!(req.as_bytes())?;
            // Read the 101 answer head.
            let mut head = Vec::new();
            let mut one = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                let k = match &mut c {
                    Some(c) => rustls::Stream::new(c, &mut s).read(&mut one)?,
                    None => s.read(&mut one)?,
                };
                if k == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "websocket upgrade refused"));
                }
                head.push(one[0]);
            }
            if !head.starts_with(b"HTTP/1.1 101") {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "websocket upgrade refused"));
            }
        }
        let frame = |payload: &[u8]| -> Vec<u8> {
            if LINES[i].kind != Kind::Ws {
                return payload.to_vec();
            }
            // Masked binary frame, as a client must send.
            let mask = [0x54u8, 0x54, 0x4e, 0x31];
            let mut f = vec![0x82u8];
            match payload.len() {
                n if n < 126 => f.push(0x80 | n as u8),
                n if n <= 0xffff => {
                    f.push(0x80 | 126);
                    f.extend((n as u16).to_be_bytes());
                }
                n => {
                    f.push(0x80 | 127);
                    f.extend((n as u64).to_be_bytes());
                }
            }
            f.extend(mask);
            f.extend(payload.iter().enumerate().map(|(k, x)| x ^ mask[k % 4]));
            f
        };
        if paced {
            for _ in 0..PIECES / 10 {
                write!(&frame(&b))?;
                // Filters that look at the first packets only are no problem; those that stop
                // a connection that goes on are.
                sleep(Duration::from_millis(200));
            }
        } else {
            let chunk = frame(&b[..16384]);
            while Instant::now() < until {
                write!(&chunk)?;
            }
        }
        // What is still on its way arrives while this waits.
        let _ = s.shutdown(std::net::Shutdown::Write);
        let _ = s.read(&mut b);
        Ok(())
    }
}

/// Sec-WebSocket-Accept for an upgrade request head, if it carries a key.
fn ws_accept(head: &[u8]) -> Option<String> {
    use base64::Engine as _;
    let text = std::str::from_utf8(head).ok()?;
    let key = text.lines().find_map(|l| {
        let (name, value) = l.split_once(':')?;
        name.eq_ignore_ascii_case("sec-websocket-key").then(|| value.trim())
    })?;
    let mut data = key.as_bytes().to_vec();
    data.extend(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    Some(base64::engine::general_purpose::STANDARD.encode(sha1(&data)))
}

/// One WebSocket frame at the front of `b`: payload length and bytes used.
fn ws_frame(b: &[u8]) -> Option<(usize, usize)> {
    if b.len() < 2 {
        return None;
    }
    let masked = b[1] & 0x80 != 0;
    let (mut len, mut at) = (usize::from(b[1] & 0x7f), 2usize);
    if len == 126 {
        if b.len() < at + 2 {
            return None;
        }
        len = usize::from(u16::from_be_bytes([b[at], b[at + 1]]));
        at += 2;
    } else if len == 127 {
        if b.len() < at + 8 {
            return None;
        }
        len = u64::from_be_bytes(std::array::from_fn(|k| b[at + k])) as usize;
        at += 8;
    }
    if masked {
        at += 4;
    }
    (b.len() >= at + len).then_some((len, at + len))
}

/// SHA-1, only for the WebSocket handshake.
fn sha1(data: &[u8]) -> [u8; 20] {
    let (mut h0, mut h1, mut h2, mut h3, mut h4): (u32, u32, u32, u32, u32) =
        (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0);
    let mut msg = data.to_vec();
    let bits = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend(bits.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(std::array::from_fn(|k| word[k]));
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &x) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(x);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, tmp);
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, h) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&h.to_be_bytes());
    }
    out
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
pub(crate) fn verdict(there: f64, here: f64) -> (u8, &'static str) {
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
    let IpAddr::V4(here) = own.local else { return Err("the connection test needs IPv4".into()) };
    let t = Arc::new(Test {
        peer,
        own: here,
        client: here < peer,
        count: AtomicU32::new(1),
        probing: AtomicBool::new(false),
        start: Instant::now(),
        met: AtomicBool::new(false),
        all: std::array::from_fn(|_| One::default()),
    });
    let (mut socks, tls) = (vec![], server()?);
    for (i, l) in LINES.iter().enumerate() {
        if l.proto == 6 {
            let port = l.port();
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
    let send = |what| {
        for (i, s) in &socks {
            let to = if LINES[*i].proto == 17 { SocketAddr::new(peer.into(), PORT) } else { to };
            let _ = s.send_to(&t.packet(*i, what), &to.into());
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
        send(REPORT);
        sleep(Duration::from_millis(300));
    }
    say("The other server is there. Testing protocols, then bandwidth of each (about one minute) ...");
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
        send(COUNTED);
        sleep((begin + SEND * n / u32::from(PIECES)).saturating_duration_since(Instant::now()));
    }
    while begin.elapsed() < TOTAL {
        send(REPORT);
        sleep(Duration::from_millis(150));
    }
    // Bandwidth probe, one line at a time so they do not share the line.
    // Both servers walk the same slots from when they met; a line that carried
    // nothing either way is skipped but its slot is kept, so they stay in step.
    t.probing.store(true, Relaxed);
    for (i, line) in LINES.iter().enumerate() {
        let slot = begin + TOTAL + SLOT * i as u32;
        sleep(slot.saturating_duration_since(Instant::now()));
        let o = &t.all[i];
        o.up_from.store(o.bytes_there.load(Relaxed), Relaxed);
        let down_from = o.bytes_here.load(Relaxed);
        let carried = o.here.load(Relaxed) > 0 || o.there.load(Relaxed) > 0;
        if carried && lock(&o.fault).is_none() {
            let until = slot + BLAST;
            let blast = if line.proto == 6 {
                let t = t.clone();
                spawn(move || {
                    let _ = t.blast_stream(i, until);
                })
            } else {
                let (t, sock) = (t.clone(), socks.iter().find(|(k, _)| *k == i).map(|(_, s)| s.clone()));
                spawn(move || {
                    if let Some(sock) = sock {
                        let to = if line.proto == 17 {
                            SocketAddr::new(peer.into(), PORT)
                        } else {
                            SocketAddr::new(peer.into(), 0)
                        };
                        while Instant::now() < until {
                            if sock.send_to(&t.packet(i, BLAST_PIECE), &to.into()).is_err() {
                                sleep(Duration::from_millis(1));
                            }
                        }
                    }
                })
            };
            while Instant::now() < slot + SLOT {
                send(REPORT);
                sleep(Duration::from_millis(150));
            }
            let _ = blast.join();
            let down = o.bytes_here.load(Relaxed).saturating_sub(down_from);
            *lock(&o.down_mbps) = Some(down as f64 * 8.0 / BLAST.as_secs_f64() / 1e6);
        } else {
            while Instant::now() < slot + SLOT {
                send(REPORT);
                sleep(Duration::from_millis(150));
            }
        }
    }
    // Bring the last counts over, so upload numbers are what arrived there.
    let exchange_until = begin + TOTAL + SLOT * LINES.len() as u32 + EXCHANGE;
    while Instant::now() < exchange_until {
        send(REPORT);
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
        let down = *lock(&o.down_mbps);
        let up_bytes = o.bytes_there.load(Relaxed).saturating_sub(o.up_from.load(Relaxed));
        let up = down.map(|_| up_bytes as f64 * 8.0 / BLAST.as_secs_f64() / 1e6);
        let bandwidth_note = if fault.is_some() {
            Some("not tested here".to_string())
        } else if down.is_none() {
            Some("nothing passed, so no bandwidth to measure".to_string())
        } else if l.kind == Kind::Hekaton {
            Some("short probe of its TLS link; the express lane is not probed".to_string())
        } else {
            Some("short 1.6 s probe, both ways at once".to_string())
        };
        rows.push((
            (rank, i),
            json!({
                "line": l.name, "to_other": there, "from_other": here, "rtt_ms": ping,
                "jitter_ms": ping.filter(|_| r.len() > 1).map(|_| jitter), "result": word, "fault": fault,
                "method": l.method, "menu": l.menu, "usable": usable, "note": note,
                "down_mbps": down, "up_mbps": up, "bandwidth_note": bandwidth_note,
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
            own: Ipv4Addr::LOCALHOST,
            client: true,
            count: AtomicU32::new(1),
            probing: AtomicBool::new(false),
            start: Instant::now(),
            met: AtomicBool::new(false),
            all: std::array::from_fn(|_| One::default()),
        };
        let (a, b) = (new(), new());
        b.all[9].here.store(200, Relaxed);
        for (i, l) in LINES.iter().enumerate() {
            let p = b.packet(i, COUNTED);
            assert_eq!(p.len(), l.front() + PIECE);
            a.arrived(i, &p[l.front()..]);
            assert_eq!((a.all[i].here.load(Relaxed), b.packet(i, REPORT).len()), (1, l.front() + SIZE));
            // And back: b learns what has arrived, and how long it took.
            b.arrived(i, &a.packet(i, REPORT)[l.front()..]);
            assert_eq!((b.all[i].there.load(Relaxed), b.all[i].here.load(Relaxed)), (1, if i == 9 { 200 } else { 0 }));
            assert_eq!(lock(&b.all[i].rtt).len(), 1);
        }
        assert_eq!(a.all[9].there.load(Relaxed), 200);
        // Strange packets count for nothing.
        a.arrived(0, b"TTNtest3");
        let before = a.all[2].here.load(Relaxed);
        a.arrived(2, &b.packet(2, BLAST_PIECE)[LINES[2].front()..]);
        assert_eq!(a.all[2].here.load(Relaxed), before);
        assert!(a.all[2].bytes_here.load(Relaxed) >= PIECE as u64);
        a.arrived(1, &b.packet(0, COUNTED));
        assert_eq!((a.all[0].here.load(Relaxed), a.all[1].here.load(Relaxed)), (1, 1));
    }
    #[test]
    fn websocket_handshake_and_frames() {
        // The example from RFC 6455.
        let head = b"GET / HTTP/1.1\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        assert_eq!(ws_accept(head).unwrap(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert_eq!(ws_frame(&[0x82, 0x83, 1, 2, 3, 4, 9, 9, 9]), Some((3, 9)));
        assert_eq!(ws_frame(&[0x82, 0x7e, 0]), None);
        assert_eq!(LINES.len(), 20);
        assert!(LINES.iter().any(|l| l.method == "reverse.ws"));
        assert!(LINES.iter().any(|l| l.method == "reverse.hekaton"));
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
