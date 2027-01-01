//! ESP: the packets are standard IPsec in tunnel mode (RFC 4303) and stay in the kernel.
//! TITAN's part is the key exchange, inside protocol 50 or on a UDP port, and a new pair of
//! associations every few minutes. An interface of its own (`xfrm`) with its own number
//! keeps all of this apart from other IPsec connections of the server.
use super::session::{Session, random};
use super::{Keyed, Link, More, Setup, bound, read, udp_socket};
use crate::netlink::{Association, Netlink, NlError};
use crate::sys;
use socket2::{Domain, Protocol, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// Packets with the old keys may still be on their way.
const OVERLAP: Duration = Duration::from_secs(15);

fn say(what: &str, e: &NlError) -> String {
    match e.errno {
        libc::EOPNOTSUPP | libc::EPROTONOSUPPORT | libc::ENOENT => {
            format!("{what}: this kernel lacks a part of IPsec (modules xfrm_interface, esp4, gcm)")
        }
        _ => format!("{what}: {e}"),
    }
}

/// Number of a tunnel's interface and associations; never one a person would choose.
pub fn number(name: &str) -> u32 {
    let h = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, format!("titan-esp|{name}").as_bytes());
    let h = h.as_ref();
    0x5400_0000 | u32::from_be_bytes([0, h[0], h[1], h[2]])
}

pub fn cleanup(name: &str) {
    if let Ok(mut nl) = Netlink::xfrm() {
        nl.forget_xfrm(number(name));
    }
}

pub struct Esp {
    local: Ipv4Addr,
    /// Where the policies lead now; a peer may move to another address.
    remote: Option<Ipv4Addr>,
    id: u32,
    offered: u32,
    /// Associations of earlier keys, and when they go.
    old: Vec<(Ipv4Addr, u32, Instant)>,
    now: Vec<(Ipv4Addr, u32)>,
    st: std::sync::Arc<crate::status::Status>,
}
impl Esp {
    pub fn new(name: &str, local: Ipv4Addr, st: std::sync::Arc<crate::status::Status>) -> Self {
        let id = number(name);
        // Associations that a run before this one left in use: packets keep flowing until
        // new keys are there.
        let left = Netlink::xfrm().and_then(|mut nl| nl.associations()).unwrap_or_default();
        let now = left.iter().filter(|a| a.id == id).filter_map(|a| Some((a.to?, a.spi))).collect();
        Self { local, remote: None, id, offered: 0, old: vec![], now, st }
    }
    fn add(&mut self, from: Ipv4Addr, to: Ipv4Addr, spi: u32, key: [u8; 36]) -> Result<(), String> {
        let mut nl = Netlink::xfrm().map_err(|e| say("IPsec", &e))?;
        nl.add_association(&Association { from, to, spi, key, id: self.id })
            .map_err(|e| say("cannot install the IPsec keys", &e))?;
        self.now.push((to, spi));
        Ok(())
    }
    fn sweep(&mut self) {
        let due: Vec<_> = self.old.extract_if(.., |o| o.2 <= Instant::now()).collect();
        if let (false, Ok(mut nl)) = (due.is_empty(), Netlink::xfrm()) {
            for (to, spi, _) in due {
                let _ = nl.delete_association(to, spi);
            }
        }
    }
}
impl Keyed for Esp {
    fn number(&mut self) -> u32 {
        self.offered = random();
        self.offered
    }
    fn begin(&mut self, s: &Session, peer: IpAddr) -> Result<(), String> {
        let IpAddr::V4(peer) = peer.to_canonical() else { return Err("ESP needs IPv4 between the servers".into()) };
        if self.remote != Some(peer) {
            let mut nl = Netlink::xfrm().map_err(|e| say("IPsec", &e))?;
            nl.set_policies(self.local, peer, self.id).map_err(|e| say("cannot set the IPsec policy", &e))?;
            self.remote = Some(peer);
        }
        // Ready to receive before the other end can send. The earlier ones stay in use
        // until the other end has shown that it has the new keys.
        self.add(peer, self.local, self.offered, s.back.esp()?)
    }
    fn proven(&mut self, s: &Session) -> Result<(), String> {
        let new = self.now.pop();
        let until = Instant::now() + OVERLAP;
        self.old.extend(self.now.drain(..).map(|(a, s)| (a, s, until)));
        self.now.extend(new);
        let Some(peer) = self.remote else { return Err("no peer".into()) };
        self.add(self.local, peer, s.peer.spi, s.out.esp()?)?;
        self.st.update(|i| i.rekeyed = Some(crate::status::now()));
        Ok(())
    }
    fn tick(&mut self) {
        self.sweep();
    }
    fn end(&mut self) {
        let all: Vec<_> = self.now.drain(..).chain(self.old.drain(..).map(|o| (o.0, o.1))).collect();
        if let Ok(mut nl) = Netlink::xfrm() {
            for (to, spi) in all {
                let _ = nl.delete_association(to, spi);
            }
        }
    }
}

/// The two ways for the key exchange: inside IP protocol 50, like the data, and a UDP port.
/// Many lines let ESP through and no UDP. Whatever arrives last says which way works; versions
/// before 0.1.16 only know UDP.
pub struct Doors {
    udp: tokio::net::UdpSocket,
    /// `None`: this server gives no raw socket.
    raw: Option<tokio::net::UdpSocket>,
    /// Use `raw` now.
    inside: AtomicBool,
    /// Index of the packets that carry the key exchange: tells tunnels apart by their port.
    index: [u8; 4],
    count: AtomicU32,
    port: u16,
}
/// First half of the index. The kernel has no association with it and drops its own copy.
const MARK: u16 = 0x5454;
/// Index and sequence number.
const FRONT: usize = 8;

impl Doors {
    pub fn open(s: &Setup<'_>, st: &crate::status::Status) -> Result<Self, String> {
        let udp = tokio::net::UdpSocket::from_std(udp_socket(s, false)?).map_err(|e| e.to_string())?;
        let index = (u32::from(MARK) << 16 | u32::from(s.port)).to_be_bytes();
        let raw = Self::raw(s, index)
            .inspect_err(|e| st.log(format!("Note: the key exchange can only use UDP port {}: {e}", s.port)))
            .ok();
        Ok(Self { udp, inside: raw.is_some().into(), raw, index, count: AtomicU32::new(1), port: s.port })
    }
    #[cfg(test)]
    pub(super) fn udp(udp: tokio::net::UdpSocket) -> Self {
        Self { udp, raw: None, inside: false.into(), index: [0; 4], count: AtomicU32::new(1), port: 1 }
    }
    #[cfg(test)]
    pub(super) fn local(&self) -> Option<SocketAddr> {
        self.udp.local_addr().ok()
    }
    fn raw(s: &Setup<'_>, index: [u8; 4]) -> Result<tokio::net::UdpSocket, String> {
        let e = |e: std::io::Error| e.to_string();
        let sock = bound(Domain::IPV4, Type::RAW, Some(Protocol::from(50)), s)?;
        // Raw sockets get a copy of every ESP packet; the data of the tunnels is not for us.
        const X_IP: u16 = 0xb1; // X = length of the IP header
        const LD: u16 = 0x40; // A = word at X + k
        const JEQ: u16 = 0x15;
        const RET: u16 = 6;
        let only = [
            (X_IP, 0, 0, 0),
            (LD, 0, 0, 0),
            (JEQ, 0, 1, u32::from_be_bytes(index)),
            (RET, 0, 0, u32::MAX),
            (RET, 0, 0, 0),
        ];
        sys::attach_filter(&sock, &only).map_err(e)?;
        let _ = sock.set_ttl_v4(s.ttl.into());
        if let Some(a) = s.local {
            sock.bind(&SocketAddr::new(a, 0).into()).map_err(e)?;
        }
        tokio::net::UdpSocket::from_std(sock.into()).map_err(e)
    }
    pub(super) fn turn(&self) {
        if self.raw.is_some() {
            self.inside.fetch_xor(true, Relaxed);
        }
    }
    pub(super) fn send(&self, to: SocketAddr, m: &[u8]) {
        let Some(raw) = self.raw.as_ref().filter(|_| self.inside.load(Relaxed)) else {
            let _ = self.udp.try_send_to(m, to);
            return;
        };
        let mut b = Vec::with_capacity(FRONT + m.len());
        b.extend(self.index);
        b.extend(self.count.fetch_add(1, Relaxed).to_be_bytes());
        b.extend(m);
        let _ = raw.try_send_to(&b, SocketAddr::new(to.ip(), 0));
    }
    /// Where the message starts in an IPv4 packet with our index.
    fn strip(&self, p: &[u8]) -> Option<usize> {
        let ip = usize::from(p.first()? & 15) * 4;
        (p.get(ip..ip + 4)? == self.index && p.len() > ip + FRONT).then_some(ip + FRONT)
    }
    pub async fn listen(&self, link: &Link) -> Result<(), String> {
        let (mut a, mut b) = (vec![0u8; 2048], vec![0u8; 2048]);
        loop {
            let got = tokio::select! {
                r = self.udp.recv_from(&mut a) => r.map(|(n, from)| (from, &mut a[..n], false)),
                r = async { match &self.raw { Some(s) => s.recv_from(&mut b).await, None => std::future::pending().await } } =>
                    r.map(|(n, from)| (from, &mut b[..n], true)),
            };
            let Ok((from, p, inside)) = got else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let at = if inside { self.strip(p) } else { Some(0) };
            let Some(at) = at.filter(|_| link.fixed.is_none_or(|f| f == from.ip())) else { continue };
            self.inside.store(inside, Relaxed);
            let from = if inside { SocketAddr::new(from.ip(), self.port) } else { from };
            let all = read(&link.sessions).clone();
            let _ = link.incoming(&all, from, None, &mut p[at..], &mut More::default());
        }
    }
}
