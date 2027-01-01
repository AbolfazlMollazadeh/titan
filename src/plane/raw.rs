//! Carriers of the VIP profiles: the sealed packets of a session directly in IPv4, each
//! behind the header of its profile.
//!
//! ICMP (1): an echo message. IPIP (4) and BIP (58): four bytes that name the tunnel. TCP (6):
//! one segment with a complete header, but without a connection of the kernel, so that nothing is
//! sent again and nothing waits for a lost packet. GRE (47): version 0 with a key and an
//! EtherType for local experiments (RFC 5342), because no kernel can open what is inside.
//!
//! Source and destination always are the real addresses of the two servers: the kernel
//! writes the IP header. Every raw socket gets every packet of its protocol, so a filter in the
//! kernel leaves to each worker only what belongs to it.
//!
//! Spoof is the exception, after ParsaKSH/spoof-tunnel: the whole IPv4 header and the
//! header of its shape (UDP, TCP, ICMP, IPIP, GRE or ESP) are written here, with a forged
//! source address (several in turn), to the real address of the other server. Incoming
//! packets are taken only from the forged addresses the other end was configured to
//! claim, in the shape and number both ends agreed; the session inside still proves who
//! sent them. Both servers must be able to send spoofed packets, which needs root or
//! CAP_NET_RAW and a provider that does not drop forged sources.
use super::shape::{Shape, Way};
use super::*;
use crate::options::SpoofMethod;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, AtomicUsize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Icmp {
        ty: u8,
        code: u8,
    },
    Ipip,
    Tcp,
    Gre,
    Bip,
    Shape(Shape),
    /// A forged source address, in one of six shapes; `proto` is the number in the
    /// IPv4 header, the shape's own or the one proto_override chose.
    Spoof {
        method: SpoofMethod,
        proto: u8,
    },
}
/// Marks the messages of these tunnels. Its first half byte is no version of IP.
pub const MAGIC: [u8; 3] = *b"TTV";
const GRE: [u8; 4] = [0x20, 0, 0x88, 0xb5];
/// Longest header.
pub const FRONT: usize = 40;

impl Kind {
    /// `None`: the profile is not raw.
    pub fn of(t: Transport, o: &Options, side: Side) -> Option<Self> {
        Some(match t {
            Transport::VipIcmp => {
                // 0 = usual: the client asks and the server answers.
                let ty = if o.vip.icmp_type != 0 {
                    o.vip.icmp_type
                } else if side == Side::Client {
                    8
                } else {
                    0
                };
                Self::Icmp { ty, code: o.vip.icmp_code }
            }
            Transport::VipIpip => Self::Ipip,
            Transport::VipTcp => Self::Tcp,
            Transport::VipGre => Self::Gre,
            Transport::VipBip => Self::Bip,
            Transport::Spoof => Self::Spoof {
                method: o.spoof.method,
                proto: if o.protocol == 0 { o.spoof.method.protocol() } else { o.protocol },
            },
            _ => return t.shape().map(Self::Shape),
        })
    }
    pub fn front(self) -> usize {
        match self {
            Self::Icmp { .. } => 12,
            Self::Ipip | Self::Bip => 4,
            Self::Tcp => 20,
            Self::Gre => 8,
            Self::Shape(s) => s.front(),
            Self::Spoof { method, .. } => method.front(),
        }
    }
    fn is_spoof(self) -> bool {
        matches!(self, Self::Spoof { .. })
    }
    fn protocol(self) -> i32 {
        match self {
            Self::Icmp { .. } => 1,
            Self::Ipip => 4,
            Self::Tcp => 6,
            Self::Gre => 47,
            Self::Bip => 58,
            Self::Shape(s) => i32::from(s.protocol()),
            Self::Spoof { proto, .. } => i32::from(proto),
        }
    }
}

/// What all workers of one tunnel share.
pub struct Shared {
    pub kind: Kind,
    /// Tells tunnels between the same two servers apart; the port of the TCP profile.
    pub tag: u16,
    client: bool,
    local: Ipv4Addr,
    /// TCP: what was sent and what arrived, as firewalls expect to see it.
    seq: AtomicU32,
    ack: AtomicU32,
    /// TCP: holds the port, so that no other program gets it and the kernel does not refuse
    /// our segments. Spoof: holds the UDP port, so that the kernel does not answer the
    /// forged packets with ICMP unreachable. It never accepts anything.
    _hold: Option<Socket>,
    /// Spoof only.
    spoof: Option<Spoof>,
}

/// The forged addresses of a Spoof tunnel.
struct Spoof {
    /// Claimed by this end, in turn.
    sources: Vec<Ipv4Addr>,
    /// Claimed by the other end; nothing else is taken.
    peers: Vec<Ipv4Addr>,
    source_port: u16,
    /// The real address of the other server: where packets go, and who they are from.
    remote: Ipv4Addr,
    ttl: u8,
    next: AtomicUsize,
    /// Identification of the IPv4 header, one more per packet.
    id: std::sync::atomic::AtomicU16,
    /// Number of the ESP and ICMP shapes, from zero, one more per packet.
    number: AtomicU32,
}
impl Spoof {
    /// The index of the ESP shape, from the tunnel port and the source port, as the
    /// specification this follows makes it; the same at both ends.
    fn spi(&self, tag: u16) -> u32 {
        (0xdead_0000 | (u32::from(tag) << 8) | u32::from(self.source_port & 0xff)).swap_bytes()
    }
    /// The identifier of the ICMP shape, from the source port.
    fn icmp_id(&self) -> u16 {
        self.source_port.wrapping_sub(0x3502)
    }
}
pub struct Raw {
    pub sock: Socket,
    pub all: Arc<Shared>,
    id: std::sync::atomic::AtomicU16,
}

/// Ones' complement sum of 16-bit words.
pub(super) fn sum(mut a: u64, b: &[u8]) -> u64 {
    // Eight bytes at a time; carries are folded by `fold`, so a plain u64
    // accumulator cannot overflow for any packet that fits an IPv4 length.
    let mut c = b.chunks_exact(8);
    for w in &mut c {
        let v = u64::from_be_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]);
        a += (v >> 32) + (v & 0xffff_ffff);
    }
    let mut last = [0u8; 4];
    let r = c.remainder();
    last[..r.len().min(4)].copy_from_slice(&r[..r.len().min(4)]);
    a += u64::from(u32::from_be_bytes(last));
    if r.len() > 4 {
        let mut tail = [0u8; 4];
        tail[..r.len() - 4].copy_from_slice(&r[4..]);
        a += u64::from(u32::from_be_bytes(tail));
    }
    a
}
pub(super) fn fold(mut a: u64) -> u16 {
    while a >> 16 != 0 {
        a = (a & 0xffff) + (a >> 16);
    }
    !(a as u16)
}

impl Shared {
    pub fn open(s: &Setup<'_>, kind: Kind) -> Result<Self, String> {
        let Some(IpAddr::V4(local)) = s.local else { return Err("this profile needs IPv4 between the servers".into()) };
        let spoof = if kind.is_spoof() {
            let o = &s.options.spoof;
            if o.source_ips.is_empty() || o.peer_ips.is_empty() {
                return Err("Spoof needs spoof_ips and peer_spoof_ips: the forged addresses of both ends".into());
            }
            let IpAddr::V4(remote) = s.remote else {
                return Err("Spoof needs the real IPv4 address of the other server".into());
            };
            if remote.is_unspecified() {
                return Err("Spoof needs the real address of the other server as its peer".into());
            }
            let mut peers = o.peer_ips.clone();
            peers.sort();
            peers.dedup();
            Some(Spoof {
                sources: o.source_ips.clone(),
                peers,
                source_port: if o.source_port == 0 { s.port } else { o.source_port },
                remote,
                ttl: s.ttl,
                next: AtomicUsize::new(0),
                id: Default::default(),
                number: AtomicU32::new(0),
            })
        } else {
            None
        };
        // Only the shapes with ports can be refused by the kernel for a closed port.
        let hold = if kind == Kind::Tcp || matches!(kind, Kind::Spoof { method, .. } if method.ports()) {
            let tcp = kind == Kind::Tcp || matches!(kind, Kind::Spoof { method: SpoofMethod::Tcp, .. });
            let h = bound(Domain::IPV4, if tcp { Type::STREAM } else { Type::DGRAM }, None, s)?;
            if tcp {
                h.set_reuse_address(true).map_err(|e| e.to_string())?;
            }
            // Drops everything before the kernel looks for a connection.
            const RET: u16 = 6;
            sys::attach_filter(&h, &[(RET, 0, 0, 0)]).map_err(|e| format!("cannot hold the port: {e}"))?;
            let bound = h.bind(&SocketAddr::new(local.into(), s.port).into());
            bound.and_then(|()| if tcp { h.listen(1) } else { Ok(()) }).map_err(|e| {
                if e.kind() == io::ErrorKind::AddrInUse {
                    format!("{} port {} is already in use", if tcp { "TCP" } else { "UDP" }, s.port)
                } else {
                    format!("cannot use {local}:{}: {e}", s.port)
                }
            })?;
            Some(h)
        } else if kind == Kind::Shape(Shape::Udplite) {
            // The kernel would answer a closed port with an error message. Without this it only does that.
            const UDPLITE: i32 = 136;
            let hold = || {
                let h = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::from(UDPLITE))).ok()?;
                sys::attach_filter(&h, &[(6, 0, 0, 0)]).ok()?;
                h.bind(&SocketAddr::new(local.into(), s.port).into()).ok()?;
                Some(h)
            };
            hold()
        } else {
            None
        };
        Ok(Self {
            kind,
            tag: s.port,
            client: s.side == Side::Client,
            local,
            seq: AtomicU32::new(session::random()),
            ack: AtomicU32::new(if matches!(kind, Kind::Spoof { method: SpoofMethod::Tcp, .. }) {
                session::random()
            } else {
                0
            }),
            _hold: hold,
            spoof,
        })
    }

    /// Write the header in front of what is already in `p`.
    pub fn head(&self, p: &mut [u8], to: SocketAddr, count: u16) {
        let dir = u8::from(self.client);
        let tag = self.tag.to_be_bytes();
        match self.kind {
            Kind::Icmp { ty, code } => {
                p[..4].copy_from_slice(&[ty, code, 0, 0]);
                p[4..6].copy_from_slice(&tag);
                p[6..8].copy_from_slice(&count.to_be_bytes());
                p[8..11].copy_from_slice(&MAGIC);
                p[11] = dir;
                let c = fold(sum(0, p));
                p[2..4].copy_from_slice(&c.to_be_bytes());
            }
            Kind::Ipip | Kind::Bip => p[..4].copy_from_slice(&[MAGIC[0], dir, tag[0], tag[1]]),
            Kind::Gre => {
                p[..4].copy_from_slice(&GRE);
                p[4..8].copy_from_slice(&[MAGIC[0], dir, tag[0], tag[1]]);
            }
            Kind::Tcp => {
                let len = p.len() as u32;
                let seq = self.seq.fetch_add(len - 20, Relaxed);
                p[..2].copy_from_slice(&tag);
                p[2..4].copy_from_slice(&to.port().to_be_bytes());
                p[4..8].copy_from_slice(&seq.to_be_bytes());
                p[8..12].copy_from_slice(&self.ack.load(Relaxed).to_be_bytes());
                // Length of the header, PSH and ACK, window, no urgent data.
                p[12..20].copy_from_slice(&[5 << 4, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
                let IpAddr::V4(to) = to.ip() else { return };
                let pseudo = u64::from(u32::from(self.local)) + u64::from(u32::from(to)) + 6 + u64::from(len);
                let c = fold(sum(pseudo, p));
                p[16..18].copy_from_slice(&c.to_be_bytes());
            }
            Kind::Shape(s) => {
                let IpAddr::V4(to) = to.ip() else { return };
                let way = Way { from: self.local, to, client: self.client, tag: self.tag };
                s.write(p, way, self.seq.fetch_add(1, Relaxed));
            }
            Kind::Spoof { method, proto } => {
                let Some(sp) = &self.spoof else { return };
                let IpAddr::V4(dst) = to.ip() else { return };
                // One forged address per packet, in turn.
                let n = sp.next.fetch_add(1, Relaxed);
                let src = sp.sources[if sp.sources.len().is_power_of_two() {
                    n & (sp.sources.len() - 1)
                } else {
                    n % sp.sources.len()
                }];
                let total = p.len();
                let body = total - 20;
                p[0] = 0x45; // IPv4, no options
                p[1] = 0;
                p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                p[4..6].copy_from_slice(&sp.id.fetch_add(1, Relaxed).to_be_bytes());
                p[6..8].copy_from_slice(&[0x40, 0]); // do not fragment, no offset
                p[8] = sp.ttl;
                p[9] = proto;
                p[10..12].copy_from_slice(&[0, 0]);
                p[12..16].copy_from_slice(&src.octets());
                p[16..20].copy_from_slice(&dst.octets());
                match method {
                    SpoofMethod::Udp => {
                        p[20..22].copy_from_slice(&sp.source_port.to_be_bytes());
                        p[22..24].copy_from_slice(&to.port().to_be_bytes());
                        p[24..26].copy_from_slice(&(body as u16).to_be_bytes());
                        // No checksum, as the shape is specified; the seal inside
                        // still proves the packet, and a real one is also taken.
                        p[26..28].copy_from_slice(&[0, 0]);
                    }
                    SpoofMethod::Tcp => {
                        let seq = self.seq.fetch_add((body - 20) as u32, Relaxed);
                        p[20..22].copy_from_slice(&sp.source_port.to_be_bytes());
                        p[22..24].copy_from_slice(&to.port().to_be_bytes());
                        p[24..28].copy_from_slice(&seq.to_be_bytes());
                        p[28..32].copy_from_slice(&self.ack.load(Relaxed).to_be_bytes());
                        // Header length, PSH and ACK, window, no urgent data.
                        p[32..40].copy_from_slice(&[5 << 4, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
                        // The checksum always counts protocol 6, even when the
                        // number in the IPv4 header was overridden.
                        let pseudo = u64::from(u32::from(src)) + u64::from(u32::from(dst)) + 6 + body as u64;
                        let c = fold(sum(pseudo, &p[20..]));
                        p[36..38].copy_from_slice(&c.to_be_bytes());
                    }
                    SpoofMethod::Icmp => {
                        // The client asks (echo request), the server answers; the
                        // other end is always the opposite, with nothing to set.
                        p[20] = if self.client { 8 } else { 0 };
                        p[21] = 0;
                        p[22..24].copy_from_slice(&[0, 0]);
                        p[24..26].copy_from_slice(&sp.icmp_id().to_be_bytes());
                        let n = sp.number.fetch_add(1, Relaxed) as u16;
                        p[26..28].copy_from_slice(&n.to_be_bytes());
                        let c = fold(sum(0, &p[20..]));
                        p[22..24].copy_from_slice(&c.to_be_bytes());
                    }
                    SpoofMethod::Ipip => {}
                    SpoofMethod::Gre => p[20..24].copy_from_slice(&[0, 0, 0x08, 0]),
                    SpoofMethod::Esp => {
                        p[20..24].copy_from_slice(&sp.spi(self.tag).to_be_bytes());
                        let n = sp.number.fetch_add(1, Relaxed);
                        p[24..28].copy_from_slice(&n.to_be_bytes());
                    }
                }
                let c = fold(sum(0, &p[..20]));
                p[10..12].copy_from_slice(&c.to_be_bytes());
            }
        }
    }

    /// Who sent an IPv4 packet, and where the sealed part of it starts. `None` = not of this
    /// tunnel.
    pub fn strip(&self, p: &[u8]) -> Option<(SocketAddr, usize)> {
        if self.kind.is_spoof() {
            return self.strip_spoof(p);
        }
        let ip = usize::from(p.first()? & 15) * 4;
        let src = Ipv4Addr::from(<[u8; 4]>::try_from(p.get(12..16)?).ok()?);
        let b = p.get(ip..)?;
        let front = self.kind.front();
        let h = b.get(..front)?;
        let (dir, tag) = (u8::from(!self.client), self.tag.to_be_bytes());
        let short = [MAGIC[0], dir, tag[0], tag[1]];
        let mut port = self.tag;
        let ours = match self.kind {
            Kind::Icmp { code, .. } => h[1] == code && h[4..6] == tag && h[8..11] == MAGIC && h[11] == dir,
            Kind::Ipip | Kind::Bip => *h == short,
            Kind::Gre => h[..4] == GRE && h[4..8] == short,
            Kind::Tcp => {
                port = u16::from_be_bytes([h[0], h[1]]);
                // A router may only have changed the port it comes from.
                let ok = h[2..4] == tag && h[12] == 5 << 4 && h[13] == 0x18;
                if ok {
                    let seq = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
                    self.ack.store(seq.wrapping_add((b.len() - front) as u32), Relaxed);
                }
                ok
            }
            Kind::Shape(s) => {
                let (at, word) = s.word(!self.client, self.tag);
                h[at..at + 4] == word.to_be_bytes()
            }
            Kind::Spoof { .. } => false, // strip_spoof above
        };
        ours.then_some((SocketAddr::new(src.into(), port), ip + front))
    }

    /// A forged UDP packet of the other end. Who it is from, for the session, is the real
    /// address of the other server: the forged one only says it may be looked at.
    fn strip_spoof(&self, p: &[u8]) -> Option<(SocketAddr, usize)> {
        let sp = self.spoof.as_ref()?;
        let Kind::Spoof { method, proto } = self.kind else { return None };
        if p.first()? >> 4 != 4 {
            return None;
        }
        let ip = usize::from(p[0] & 15) * 4;
        let total = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
        if ip < 20 || total < ip + (method.front() - 20) || total > p.len() || p.get(9) != Some(&proto) {
            return None;
        }
        let p = &p[..total];
        // A fragment on its own is not a packet of this tunnel; the kernel reassembles.
        if u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
            return None;
        }
        if fold(sum(0, &p[..ip])) != 0 {
            return None;
        }
        let src = Ipv4Addr::from(<[u8; 4]>::try_from(&p[12..16]).ok()?);
        let dst = Ipv4Addr::from(<[u8; 4]>::try_from(&p[16..20]).ok()?);
        if dst != self.local || sp.peers.binary_search(&src).is_err() {
            return None;
        }
        let b = &p[ip..];
        let port = |b: &[u8]| u16::from_be_bytes([b[2], b[3]]);
        let at = match method {
            SpoofMethod::Udp => {
                let len = usize::from(u16::from_be_bytes([b[4], b[5]]));
                if len < 8 || len > b.len() || port(b) != self.tag {
                    return None;
                }
                if b[6..8] != [0, 0] {
                    let pseudo = u64::from(u32::from(src)) + u64::from(u32::from(dst)) + 17 + len as u64;
                    if fold(sum(pseudo, &b[..len])) != 0 {
                        return None;
                    }
                }
                ip + 8
            }
            SpoofMethod::Tcp => {
                if port(b) != self.tag || b[12] < 5 << 4 {
                    return None;
                }
                let head = usize::from(b[12] >> 4) * 4;
                if total < ip + head {
                    return None;
                }
                let pseudo = u64::from(u32::from(src)) + u64::from(u32::from(dst)) + 6 + b.len() as u64;
                if fold(sum(pseudo, b)) != 0 {
                    return None;
                }
                ip + head
            }
            SpoofMethod::Icmp => {
                // The opposite of what this end sends, with our identifier.
                let want = if self.client { 0 } else { 8 };
                if b[0] != want || b[1] != 0 || u16::from_be_bytes([b[4], b[5]]) != sp.icmp_id() {
                    return None;
                }
                if fold(sum(0, b)) != 0 {
                    return None;
                }
                ip + 8
            }
            SpoofMethod::Ipip => ip,
            SpoofMethod::Gre => {
                if b[..4] != [0, 0, 0x08, 0] {
                    return None;
                }
                ip + 4
            }
            SpoofMethod::Esp => {
                if u32::from_be_bytes([b[0], b[1], b[2], b[3]]) != sp.spi(self.tag) {
                    return None;
                }
                ip + 8
            }
        };
        Some((SocketAddr::new(sp.remote.into(), self.tag), at))
    }

    /// Which packets worker `i` of `n` gets. Handshakes go to the first one.
    fn filter(&self, i: u32, n: u32) -> Vec<(u16, u8, u8, u32)> {
        // Classic BPF, from linux/filter.h.
        const X_IP: u16 = 0xb1; // X = length of the IP header
        const LD: u16 = 0x40; // A = word at X + k
        const LDH: u16 = 0x48;
        const LDB: u16 = 0x50;
        const JEQ: u16 = 0x15;
        const MOD: u16 = 0x94;
        const AND: u16 = 0x54;
        const RET: u16 = 6;
        if let Kind::Spoof { method, .. } = self.kind {
            // The shape is ours and the source is one of the forged addresses of the
            // other end; then the worker of the packet's lane, as below.
            const LD_ABS: u16 = 0x20; // A = word at k
            let sp = self.spoof.as_ref();
            let peers = sp.map_or(&[][..], |sp| &sp.peers[..]);
            let ident: Vec<(u16, u32, u32)> = match method {
                SpoofMethod::Udp | SpoofMethod::Tcp => vec![(LDH, 2, u32::from(self.tag))],
                SpoofMethod::Icmp => vec![
                    (LDB, 0, if self.client { 0 } else { 8 }),
                    (LDH, 4, u32::from(sp.map_or(0, |sp| sp.icmp_id()))),
                ],
                SpoofMethod::Ipip => vec![],
                SpoofMethod::Gre => vec![(LD, 0, 0x0000_0800)],
                SpoofMethod::Esp => vec![(LD, 0, sp.map_or(0, |sp| sp.spi(self.tag)))],
            };
            let m = peers.len();
            let drop = 1 + 2 * ident.len() + 2 * m;
            let mut v = vec![(X_IP, 0, 0, 0)];
            for (op, at, want) in ident {
                v.push((op, 0, 0, at));
                v.push((JEQ, 0, (drop - v.len() - 1) as u8, want));
            }
            for peer in peers {
                v.push((LD_ABS, 0, 0, 12));
                v.push((JEQ, (drop - v.len()) as u8, 0, u32::from(*peer)));
            }
            let front = (method.front() - 20) as u32;
            v.push((RET, 0, 0, 0));
            v.push((LDB, 0, 0, front));
            v.push((JEQ, 0, if i == 0 { 4 } else { 3 }, u32::from(DATA)));
            v.push((LDB, 0, 0, front + 1));
            v.push((MOD, 0, 0, n));
            v.push((JEQ, 1, 0, i));
            v.push((RET, 0, 0, 0));
            v.push((RET, 0, 0, u32::MAX));
            return v;
        }
        let (dir, tag) = (u32::from(!self.client), u32::from(self.tag));
        let short = u32::from(MAGIC[0]) << 24 | dir << 16 | tag;
        let front = self.kind.front() as u32;
        let ident: Vec<(u16, u32, u32)> = match self.kind {
            Kind::Icmp { .. } => {
                vec![(LDH, 4, tag), (LD, 8, u32::from_be_bytes([MAGIC[0], MAGIC[1], MAGIC[2], dir as u8]))]
            }
            Kind::Ipip | Kind::Bip => vec![(LD, 0, short)],
            Kind::Gre => vec![(LD, 0, u32::from_be_bytes(GRE)), (LD, 4, short)],
            Kind::Tcp => vec![(LDH, 2, tag)],
            Kind::Shape(s) => {
                let (at, word) = s.word(!self.client, self.tag);
                vec![(LD, at as u32, word)]
            }
            Kind::Spoof { .. } => vec![], // its filter is above
        };
        // Every check that fails leads to the last line but one.
        let mut v = vec![(X_IP, 0, 0, 0)];
        let total = 1 + 2 * ident.len() + 7 + 2;
        let drop = |at: usize| (total - 2 - at - 1) as u8;
        for (op, at, want) in ident {
            v.push((op, 0, 0, at));
            v.push((JEQ, 0, drop(v.len()), want));
        }
        v.push((LDB, 0, 0, front));
        // Anything but data is for worker 0.
        v.push((JEQ, 1, 0, u32::from(DATA)));
        v.push((JEQ, 0, if i == 0 { drop(v.len()) + 1 } else { drop(v.len()) }, u32::from(PARITY)));
        v.push((LDB, 0, 0, front + 1));
        // Parity goes where its lane goes.
        v.push((AND, 0, 0, session::LANES as u32 - 1));
        v.push((MOD, 0, 0, n));
        v.push((JEQ, 1, 0, i));
        v.push((RET, 0, 0, 0));
        v.push((RET, 0, 0, u32::MAX));
        v
    }
}

impl Raw {
    pub fn open(s: &Setup<'_>, all: Arc<Shared>, t: &Tuning, i: usize, n: usize) -> Result<Self, String> {
        let e = |w: &'static str| move |e: io::Error| format!("{w}: {e}");
        let sock = bound(Domain::IPV4, Type::RAW, Some(Protocol::from(all.kind.protocol())), s).map_err(|e| {
            if e.contains("ermission") || e.contains("not permitted") {
                format!("{e} (raw sockets need root or CAP_NET_RAW)")
            } else {
                e
            }
        })?;
        if all.kind.is_spoof() {
            // The IP header is ours, forged source and all.
            sock.set_header_included_v4(true).map_err(e("IP_HDRINCL"))?;
        }
        if matches!(all.kind, Kind::Spoof { method: SpoofMethod::Icmp, proto: 1 }) {
            // Only the echo type the other end sends; the kernel's own answers to
            // forged sources go to those addresses, not to the other server.
            let theirs = if all.client { 0 } else { 8 };
            sys::icmp_accept_only(&sock, false, theirs).map_err(e("ICMP filter"))?;
        }
        if let Kind::Icmp { ty, .. } = all.kind {
            // What the other end sends: the opposite of ours, or the one type that was chosen.
            let theirs = if s.options.vip.icmp_type != 0 { ty } else { 8 - ty };
            if theirs < 32 {
                sys::icmp_accept_only(&sock, false, theirs).map_err(e("ICMP filter"))?;
            }
        }
        sys::attach_filter(&sock, &all.filter(i as u32, n as u32)).map_err(e("packet filter"))?;
        if !all.kind.is_spoof() {
            // Spoof stays unbound, as in spoof-tunnel: its packets leave with a forged
            // source, and what arrives is decided by the filter and strip().
            sock.bind(&SocketAddr::new(all.local.into(), 0).into()).map_err(e("bind"))?;
        }
        if !all.kind.is_spoof() && !s.remote.is_unspecified() && !s.options.learn_peer {
            // Connected: the kernel only delivers packets from the peer address. Spoof
            // packets come from forged addresses, so its socket stays unconnected and
            // the filter and strip() decide what is ours.
            sock.connect(&SocketAddr::new(s.remote, 0).into()).map_err(e("connect"))?;
        }
        sock.set_ttl_v4(s.ttl.into()).map_err(e("ttl"))?;
        sys::allow_fragmentation(&sock);
        t.buffers(&sock);
        sys::priority(&sock, t.priority.into());
        Ok(Self { sock, all, id: Default::default() })
    }
    pub fn head(&self, p: &mut [u8], to: SocketAddr) {
        self.all.head(p, to, self.id.fetch_add(1, Relaxed));
    }
    /// Small messages: handshakes and signs of life.
    pub fn say(&self, to: SocketAddr, m: &[u8]) {
        let mut p = vec![0; self.all.kind.front()];
        p.extend(m);
        self.head(&mut p, to);
        let IpAddr::V4(ip) = to.ip() else { return };
        // The first error may be about an earlier packet.
        if sys::send_many(&self.sock, ip, &p, &[p.len()]).is_err() {
            let _ = sys::send_many(&self.sock, ip, &p, &[p.len()]);
        }
    }
    /// All of them; says how many were lost.
    pub fn data(&self, to: SocketAddr, mut buf: &[u8], mut sizes: &[usize], stop: &UnixStream) -> u64 {
        let IpAddr::V4(ip) = to.ip() else { return sizes.len() as u64 };
        let (mut lost, mut failed) = (0, 0);
        while !sizes.is_empty() {
            let gone = match sys::send_many(&self.sock, ip, buf, sizes) {
                Ok(n) => {
                    failed = 0;
                    n
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => 0,
                Err(e) if failed < 2 => {
                    failed += 1;
                    if matches!(e.kind(), io::ErrorKind::WouldBlock) || e.raw_os_error() == Some(libc::ENOBUFS) {
                        sys::wait_either(&self.sock, stop, true, 10);
                    }
                    0
                }
                Err(_) => {
                    (lost, failed) = (lost + 1, 0);
                    1
                }
            };
            buf = &buf[sizes[..gone].iter().sum()..];
            sizes = &sizes[gone..];
        }
        lost
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::SpoofMethod;
    fn end(kind: Kind, client: bool) -> Shared {
        Shared {
            kind,
            tag: 4660,
            client,
            local: if client { [192, 0, 2, 1] } else { [192, 0, 2, 2] }.into(),
            seq: 7.into(),
            ack: 0.into(),
            _hold: None,
            spoof: None,
        }
    }
    fn wire(from: &Shared, to: &Shared, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0; from.kind.front()];
        p.extend(body);
        from.head(&mut p, SocketAddr::new(to.local.into(), to.tag), 3);
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, from.kind.protocol() as u8, 0, 0];
        ip.extend(from.local.octets());
        ip.extend(to.local.octets());
        ip.extend(p);
        ip
    }
    /// The filter as the kernel runs it.
    fn run(f: &[(u16, u8, u8, u32)], p: &[u8]) -> bool {
        let (mut a, mut x, mut i) = (0u32, 0usize, 0usize);
        loop {
            let (op, jt, jf, k) = f[i];
            i += 1;
            let at = if op == 0x20 { k as usize } else { x + k as usize };
            match op {
                0xb1 => x = usize::from(p[0] & 15) * 4,
                0x20 | 0x40 | 0x48 | 0x50 => {
                    let n = if op == 0x20 { 4 } else { [4, 2, 1][usize::from((op - 0x40) / 8)] };
                    let Some(b) = p.get(at..at + n) else { return false };
                    a = b.iter().fold(0, |a, b| a << 8 | u32::from(*b));
                }
                0x15 => i += usize::from(if a == k { jt } else { jf }),
                0x94 => a %= k,
                0x54 => a &= k,
                6 => return k != 0,
                _ => panic!("{op:#x}"),
            }
        }
    }
    #[test]
    fn every_profile_reaches_its_worker_and_nobody_else() {
        let first = [Kind::Icmp { ty: 8, code: 0 }, Kind::Ipip, Kind::Tcp, Kind::Gre, Kind::Bip];
        for ty in first.into_iter().chain(Shape::ALL.map(Kind::Shape)).chain([Kind::Shape(Shape::Esp)]) {
            let (c, s) = (end(ty, true), end(ty, false));
            for lane in 0..8u8 {
                let p = wire(&c, &s, &[DATA, lane, 0, 0, 1, 2, 3]);
                let (from, at) = s.strip(&p).unwrap();
                assert_eq!((from.ip(), p[at], p[at + 1]), (c.local.into(), DATA, lane));
                for i in 0..4 {
                    assert_eq!(run(&s.filter(i, 4), &p), i == u32::from(lane) % 4, "{ty:?} lane {lane} worker {i}");
                    // The parity of a lane, also if the number of workers does not divide that of lanes.
                    let q = wire(&c, &s, &[PARITY, lane | 0x80, 0, 0, 1, 2, 3]);
                    assert_eq!(run(&s.filter(i, 5), &q), i == u32::from(lane) % 5, "{ty:?} parity {lane} worker {i}");
                }
                // Where the header says nothing of the direction, the keys do.
                let silent = |s: Shape| s.word(true, 1) == s.word(false, 1);
                if ty != Kind::Tcp && !matches!(ty, Kind::Shape(s) if silent(s)) {
                    // Our own packets that come back.
                    assert!(c.strip(&p).is_none() && !run(&c.filter(0, 1), &p));
                }
                let other = Shared { tag: 9, ..end(ty, false) };
                assert!(other.strip(&p).is_none() && !run(&other.filter(0, 1), &p));
            }
            let hello = wire(&s, &c, &[HELLO, 3, 0, 0]);
            assert!(run(&c.filter(0, 4), &hello) && !run(&c.filter(3, 4), &hello));
            for n in 0..hello.len() {
                let _ = c.strip(&hello[..n]);
            }
        }
    }
    fn spoof_end(client: bool) -> Shared {
        spoof_shape(client, SpoofMethod::Udp, 17)
    }
    fn spoof_shape(client: bool, method: SpoofMethod, proto: u8) -> Shared {
        // The client claims 198.51.100.1/.2, the server 203.0.113.9; each expects the
        // other's claims and is reached at its real address.
        let (local, remote, sources, peers): (_, _, Vec<Ipv4Addr>, Vec<Ipv4Addr>) = if client {
            (
                [192, 0, 2, 1].into(),
                [192, 0, 2, 2].into(),
                vec![[198, 51, 100, 1].into(), [198, 51, 100, 2].into()],
                vec![[203, 0, 113, 9].into()],
            )
        } else {
            (
                [192, 0, 2, 2].into(),
                [192, 0, 2, 1].into(),
                vec![[203, 0, 113, 9].into()],
                vec![[198, 51, 100, 1].into(), [198, 51, 100, 2].into()],
            )
        };
        Shared {
            kind: Kind::Spoof { method, proto },
            tag: 4660,
            client,
            local,
            seq: 7.into(),
            ack: 9.into(),
            _hold: None,
            spoof: Some(Spoof {
                sources,
                peers,
                source_port: 443,
                remote,
                ttl: 64,
                next: 0.into(),
                id: Default::default(),
                number: AtomicU32::new(0),
            }),
        }
    }
    #[test]
    fn spoof_packets_are_forged_checked_and_filtered() {
        let (c, s) = (spoof_end(true), spoof_end(false));
        let body = [DATA, 5, 0, 0, 1, 2, 3];
        let mut seen = Vec::new();
        for _ in 0..4 {
            let mut p = vec![0; c.kind.front()];
            p.extend(body);
            c.head(&mut p, SocketAddr::new(s.local.into(), s.tag), 0);
            // Forged source in turn, real destination, both checksums right.
            seen.push(Ipv4Addr::from(<[u8; 4]>::try_from(&p[12..16]).unwrap()));
            assert_eq!(&p[16..20], &s.local.octets());
            assert_eq!(u16::from_be_bytes([p[20], p[21]]), 443);
            assert_eq!(u16::from_be_bytes([p[22], p[23]]), s.tag);
            assert_eq!(fold(sum(0, &p[..20])), 0, "IP checksum");
            assert_eq!(&p[6..8], &[0x40, 0], "do not fragment");
            assert_eq!(&p[26..28], &[0, 0], "no UDP checksum, as specified");
            let (from, at) = s.strip(&p).unwrap();
            assert_eq!((from, &p[at..]), (SocketAddr::new(c.local.into(), s.tag), &body[..]));
            for i in 0..4 {
                assert_eq!(run(&s.filter(i, 4), &p), i == 5 % 4, "worker {i}");
            }
            // Our own claims are not the peer's, and a stranger is refused.
            assert!(c.strip(&p).is_none() && !run(&c.filter(0, 1), &p));
            let mut stranger = p.clone();
            stranger[12..16].copy_from_slice(&[203, 0, 113, 66]);
            assert!(s.strip(&stranger).is_none() && !run(&s.filter(1, 4), &stranger));
            // Another port, a broken checksum and every truncation are refused.
            let mut other = p.clone();
            other[23] ^= 1;
            assert!(s.strip(&other).is_none());
            let mut broken = p.clone();
            broken[8] ^= 1;
            assert!(s.strip(&broken).is_none(), "IP checksum");
            let mut wrong = p.clone();
            wrong[9] = 6;
            assert!(s.strip(&wrong).is_none(), "protocol number");
            for n in 0..p.len() {
                assert!(s.strip(&p[..n]).is_none(), "truncated to {n}");
            }
        }
        assert_eq!(
            seen,
            [[198, 51, 100, 1], [198, 51, 100, 2], [198, 51, 100, 1], [198, 51, 100, 2]].map(Ipv4Addr::from)
        );
        // Handshakes go to the first worker, in the other direction too.
        let mut hello = vec![0; s.kind.front()];
        hello.extend([HELLO, 3, 0, 0]);
        s.head(&mut hello, SocketAddr::new(c.local.into(), c.tag), 0);
        assert!(c.strip(&hello).is_some());
        assert!(run(&c.filter(0, 4), &hello) && !run(&c.filter(3, 4), &hello));
    }
    #[test]
    fn every_spoof_shape_is_forged_checked_and_filtered() {
        for (method, _) in SpoofMethod::ALL {
            for proto in [method.protocol(), 58] {
                let (c, s) = (spoof_shape(true, method, proto), spoof_shape(false, method, proto));
                let body = [DATA, 5, 0, 0, 1, 2, 3];
                let mut first = Vec::new();
                for round in 0..2 {
                    let mut p = vec![0; method.front()];
                    p.extend(body);
                    c.head(&mut p, SocketAddr::new(s.local.into(), s.tag), 0);
                    assert_eq!(p[9], proto, "{method:?} protocol number");
                    assert_eq!(u16::from_be_bytes([p[2], p[3]]) as usize, p.len());
                    assert_eq!(u16::from_be_bytes([p[4], p[5]]), round, "{method:?} identification");
                    assert_eq!(fold(sum(0, &p[..20])), 0, "{method:?} IP checksum");
                    match method {
                        SpoofMethod::Tcp => {
                            assert_eq!(&p[20..24], &[1, 187, 18, 52], "ports");
                            assert_eq!(u32::from_be_bytes([p[24], p[25], p[26], p[27]]), 7 + round as u32 * 7);
                            assert_eq!(u32::from_be_bytes([p[28], p[29], p[30], p[31]]), 9, "constant ack");
                            assert_eq!(&p[32..36], &[0x50, 0x18, 0xff, 0xff]);
                            let pseudo = u64::from(u32::from(Ipv4Addr::from([198, 51, 100, 1 + round as u8])))
                                + u64::from(u32::from(s.local))
                                + 6
                                + (p.len() - 20) as u64;
                            assert_eq!(fold(sum(pseudo, &p[20..])), 0, "TCP checksum");
                        }
                        SpoofMethod::Icmp => {
                            assert_eq!(&p[20..22], &[8, 0], "client asks");
                            assert_eq!(u16::from_be_bytes([p[24], p[25]]), 443u16.wrapping_sub(0x3502));
                            assert_eq!(u16::from_be_bytes([p[26], p[27]]), round);
                            assert_eq!(fold(sum(0, &p[20..])), 0, "ICMP checksum");
                        }
                        SpoofMethod::Gre => assert_eq!(&p[20..24], &[0, 0, 0x08, 0]),
                        SpoofMethod::Esp => {
                            let spi = (0xdead_0000u32 | (4660 << 8) | (443 & 0xff)).swap_bytes();
                            assert_eq!(u32::from_be_bytes([p[20], p[21], p[22], p[23]]), spi);
                            assert_eq!(u32::from_be_bytes([p[24], p[25], p[26], p[27]]), round as u32);
                        }
                        _ => {}
                    }
                    let (from, at) = s.strip(&p).unwrap_or_else(|| panic!("{method:?} proto {proto} taken"));
                    assert_eq!((from, &p[at..]), (SocketAddr::new(c.local.into(), s.tag), &body[..]));
                    for i in 0..4 {
                        assert_eq!(run(&s.filter(i, 4), &p), i == 5 % 4, "{method:?} worker {i}");
                    }
                    // Own claims, a stranger and every truncation are refused.
                    assert!(c.strip(&p).is_none(), "{method:?} own packet back");
                    let mut stranger = p.clone();
                    stranger[12..16].copy_from_slice(&[203, 0, 113, 66]);
                    assert!(s.strip(&stranger).is_none() && !run(&s.filter(1, 4), &stranger), "{method:?} stranger");
                    for n in 0..p.len() {
                        assert!(s.strip(&p[..n]).is_none(), "{method:?} truncated to {n}");
                    }
                    if round == 0 {
                        first = p;
                    }
                }
                // The other direction, and handshakes to the first worker.
                let mut hello = vec![0; method.front()];
                hello.extend([HELLO, 3, 0, 0]);
                s.head(&mut hello, SocketAddr::new(c.local.into(), c.tag), 0);
                if method == SpoofMethod::Icmp {
                    assert_eq!(hello[20], 0, "server answers");
                }
                assert!(c.strip(&hello).is_some(), "{method:?} answer taken");
                assert!(run(&c.filter(0, 4), &hello) && !run(&c.filter(3, 4), &hello), "{method:?} handshake worker");
                // A shape of another kind is not taken, even from the right addresses.
                let other = spoof_shape(false, SpoofMethod::Udp, proto);
                if method != SpoofMethod::Udp {
                    assert!(other.strip(&first).is_none(), "{method:?} as udp");
                }
            }
        }
        // GRE with other bytes and ICMP of the wrong type are refused outright.
        let (c, s) = (spoof_shape(true, SpoofMethod::Gre, 47), spoof_shape(false, SpoofMethod::Gre, 47));
        let mut p = vec![0; SpoofMethod::Gre.front()];
        p.extend([DATA, 1, 2, 3]);
        c.head(&mut p, SocketAddr::new(s.local.into(), s.tag), 0);
        p[23] = 1;
        assert!(s.strip(&p).is_none() && !run(&s.filter(0, 1), &p));
    }
    /// Live sockets on loopback: a forged packet really leaves and is really taken.
    /// Run with `cargo test -- --ignored spoof_over_loopback` as root.
    #[test]
    #[ignore = "needs root or CAP_NET_RAW"]
    fn spoof_over_loopback() {
        let end = |client: bool| {
            let (local, remote, sources, peers) = if client {
                ("127.0.0.1", "127.0.0.2", vec!["198.51.100.1".parse().unwrap()], vec!["203.0.113.9".parse().unwrap()])
            } else {
                ("127.0.0.2", "127.0.0.1", vec!["203.0.113.9".parse().unwrap()], vec!["198.51.100.1".parse().unwrap()])
            };
            let options = Options {
                spoof: crate::options::Spoof {
                    source_ips: sources,
                    peer_ips: peers,
                    source_port: 443,
                    ..Default::default()
                },
                ..Options::default()
            };
            let setup = Setup {
                ifname: "lo",
                transport: Transport::Spoof,
                options: &options,
                side: if client { Side::Client } else { Side::Server },
                local: Some(local.parse().unwrap()),
                remote: remote.parse().unwrap(),
                port: 24660,
                ttl: 64,
                id: 0,
            };
            let shared =
                Arc::new(Shared::open(&setup, Kind::of(Transport::Spoof, &options, setup.side).unwrap()).unwrap());
            let tuning = Tuning::of(Transport::Spoof, &options);
            Raw::open(&setup, shared, &tuning, 0, 1).unwrap()
        };
        let (c, s) = (end(true), end(false));
        for (from, to, at) in [(&c, &s, "127.0.0.2"), (&s, &c, "127.0.0.1")] {
            from.say(SocketAddr::new(at.parse().unwrap(), 24660), &[HELLO, 1, 2, 3]);
            let mut buf = vec![0u8; 16384];
            let mut sizes = [0usize; 1];
            let mut got = None;
            for _ in 0..200 {
                if let Ok(1) = sys::receive_many(&to.sock, &mut buf, 16384, &mut sizes) {
                    got = to.all.strip(&buf[..sizes[0]]).map(|(who, k)| (who, buf[k..sizes[0]].to_vec()));
                    if got.is_some() {
                        break;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let (who, body) = got.expect("the forged packet arrives");
            assert_eq!(body, [HELLO, 1, 2, 3]);
            assert_eq!(who.port(), 24660);
        }
    }
    /// Per-packet cost of the forged header and its check, full-size packets.
    /// Run with `cargo test --release -- --ignored spoof_head_speed --nocapture`.
    #[test]
    #[ignore = "prints numbers"]
    fn spoof_head_speed() {
        for method in [SpoofMethod::Udp, SpoofMethod::Tcp, SpoofMethod::Icmp] {
            let (c, s) = (spoof_shape(true, method, method.protocol()), spoof_shape(false, method, method.protocol()));
            let mut p = vec![0x5au8; method.front() + 16 + 1400 + 16];
            p[method.front()] = DATA;
            let to = SocketAddr::new(s.local.into(), s.tag);
            let t = std::time::Instant::now();
            let mut taken = 0usize;
            for _ in 0..200_000 {
                c.head(&mut p, to, 0);
                taken += usize::from(s.strip(&p).is_some());
            }
            let secs = t.elapsed().as_secs_f64();
            println!(
                "{method:?}: {:.0} packets/s, {:.2} Gbit/s of inner packet (taken {taken})",
                200_000.0 / secs,
                200_000.0 * 1400.0 * 8.0 / secs / 1e9
            );
        }
    }
    #[test]
    fn tcp_header_is_right() {
        let (c, s) = (end(Kind::Tcp, true), end(Kind::Tcp, false));
        for n in [32usize, 33, 1371] {
            let p = wire(&c, &s, &vec![0xa5; n]);
            let t = &p[20..];
            let pseudo = u64::from(u32::from(c.local)) + u64::from(u32::from(s.local)) + 6 + t.len() as u64;
            assert_eq!(fold(sum(pseudo, t)), 0, "checksum");
            s.strip(&p).unwrap();
        }
        assert_eq!(s.ack.load(Relaxed), 7 + 32 + 33 + 1371);
        let i = end(Kind::Icmp { ty: 0, code: 0 }, false);
        let p = wire(&i, &end(Kind::Icmp { ty: 8, code: 0 }, true), &[1; 77]);
        assert_eq!(checksum(&p[20..]), 0);
    }
}
