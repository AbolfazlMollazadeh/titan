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
//! Spoof is the exception, after ParsaKSH/spoof-tunnel: the whole IPv4 and UDP header is
//! written here, with a forged source address (several in turn), to the real address of the
//! other server. Incoming packets are taken only from the forged addresses the other end
//! was configured to claim; the session inside still proves who sent them. Both servers
//! must be able to send spoofed packets, which needs root or CAP_NET_RAW and a provider
//! that does not drop forged sources.
use super::*;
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
    /// UDP with a forged source address; the header is 20 bytes of IPv4 and 8 of UDP.
    Spoof,
}
/// Marks the messages of these tunnels. Its first half byte is no version of IP.
pub const MAGIC: [u8; 3] = *b"TTV";
const GRE: [u8; 4] = [0x20, 0, 0x88, 0xb5];
/// Longest header.
pub const FRONT: usize = 28;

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
            Transport::Spoof => Self::Spoof,
            _ => return None,
        })
    }
    pub fn front(self) -> usize {
        match self {
            Self::Icmp { .. } => 12,
            Self::Ipip | Self::Bip => 4,
            Self::Tcp => 20,
            Self::Gre => 8,
            Self::Spoof => 28,
        }
    }
    fn protocol(self) -> i32 {
        match self {
            Self::Icmp { .. } => 1,
            Self::Ipip => 4,
            Self::Tcp => 6,
            Self::Gre => 47,
            Self::Bip => 58,
            Self::Spoof => 17,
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
}
pub struct Raw {
    pub sock: Socket,
    pub all: Arc<Shared>,
    id: std::sync::atomic::AtomicU16,
}

/// Ones' complement sum of 16-bit words.
fn sum(mut a: u64, b: &[u8]) -> u64 {
    let mut c = b.chunks_exact(4);
    for w in &mut c {
        a += u64::from(u32::from_be_bytes([w[0], w[1], w[2], w[3]]));
    }
    let mut last = [0u8; 4];
    last[..c.remainder().len()].copy_from_slice(c.remainder());
    a + u64::from(u32::from_be_bytes(last))
}
fn fold(mut a: u64) -> u16 {
    while a >> 16 != 0 {
        a = (a & 0xffff) + (a >> 16);
    }
    !(a as u16)
}

impl Shared {
    pub fn open(s: &Setup<'_>, kind: Kind) -> Result<Self, String> {
        let Some(IpAddr::V4(local)) = s.local else { return Err("this profile needs IPv4 between the servers".into()) };
        let spoof = if kind == Kind::Spoof {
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
            Some(Spoof {
                sources: o.source_ips.clone(),
                peers: o.peer_ips.clone(),
                source_port: if o.source_port == 0 { s.port } else { o.source_port },
                remote,
                ttl: s.ttl,
                next: AtomicUsize::new(0),
            })
        } else {
            None
        };
        let hold = if matches!(kind, Kind::Tcp | Kind::Spoof) {
            let tcp = kind == Kind::Tcp;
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
        } else {
            None
        };
        Ok(Self {
            kind,
            tag: s.port,
            client: s.side == Side::Client,
            local,
            seq: AtomicU32::new(session::random()),
            ack: AtomicU32::new(0),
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
            Kind::Spoof => {
                let Some(sp) = &self.spoof else { return };
                let IpAddr::V4(dst) = to.ip() else { return };
                // One forged address per packet, in turn.
                let src = sp.sources[sp.next.fetch_add(1, Relaxed) % sp.sources.len()];
                let total = p.len();
                let udp = total - 20;
                p[0] = 0x45; // IPv4, no options
                p[1] = 0;
                p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                p[4..6].copy_from_slice(&(self.seq.fetch_add(1, Relaxed) as u16).to_be_bytes());
                p[6..8].copy_from_slice(&[0, 0]); // no flags, no fragment offset
                p[8] = sp.ttl;
                p[9] = 17;
                p[10..12].copy_from_slice(&[0, 0]);
                p[12..16].copy_from_slice(&src.octets());
                p[16..20].copy_from_slice(&dst.octets());
                p[20..22].copy_from_slice(&sp.source_port.to_be_bytes());
                p[22..24].copy_from_slice(&to.port().to_be_bytes());
                p[24..26].copy_from_slice(&(udp as u16).to_be_bytes());
                p[26..28].copy_from_slice(&[0, 0]);
                let pseudo = u64::from(u32::from(src)) + u64::from(u32::from(dst)) + 17 + udp as u64;
                let c = fold(sum(pseudo, &p[20..]));
                // Zero would mean "no checksum" in UDP; send all ones instead.
                p[26..28].copy_from_slice(&(if c == 0 { 0xffff } else { c }).to_be_bytes());
                let c = fold(sum(0, &p[..20]));
                p[10..12].copy_from_slice(&c.to_be_bytes());
            }
        }
    }

    /// Who sent an IPv4 packet, and where the sealed part of it starts. `None` = not of this
    /// tunnel.
    pub fn strip(&self, p: &[u8]) -> Option<(SocketAddr, usize)> {
        if self.kind == Kind::Spoof {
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
            Kind::Spoof => false, // strip_spoof above
        };
        ours.then_some((SocketAddr::new(src.into(), port), ip + front))
    }

    /// A forged UDP packet of the other end. Who it is from, for the session, is the real
    /// address of the other server: the forged one only says it may be looked at.
    fn strip_spoof(&self, p: &[u8]) -> Option<(SocketAddr, usize)> {
        let sp = self.spoof.as_ref()?;
        if p.first()? >> 4 != 4 {
            return None;
        }
        let ip = usize::from(p[0] & 15) * 4;
        let total = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
        if ip < 20 || total < ip + 8 || total > p.len() || p.get(9) != Some(&17) {
            return None;
        }
        let p = &p[..total];
        // A fragment on its own is not a packet of this tunnel; the kernel reassembles.
        if u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
            return None;
        }
        let src = Ipv4Addr::from(<[u8; 4]>::try_from(&p[12..16]).ok()?);
        let dst = Ipv4Addr::from(<[u8; 4]>::try_from(&p[16..20]).ok()?);
        if dst != self.local || !sp.peers.contains(&src) {
            return None;
        }
        let udp = &p[ip..];
        let len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        if len < 8 || len > udp.len() || u16::from_be_bytes([udp[2], udp[3]]) != self.tag {
            return None;
        }
        if udp[6..8] != [0, 0] {
            let pseudo = u64::from(u32::from(src)) + u64::from(u32::from(dst)) + 17 + len as u64;
            if fold(sum(pseudo, &udp[..len])) != 0 {
                return None;
            }
        }
        Some((SocketAddr::new(sp.remote.into(), self.tag), ip + 8))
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
        const RET: u16 = 6;
        if self.kind == Kind::Spoof {
            // Destination port is the tunnel's, source is one of the forged addresses of
            // the other end; then the worker of the packet's lane, as below. The sealed
            // part starts 8 bytes into the IP payload.
            const LD_ABS: u16 = 0x20; // A = word at k
            let peers = self.spoof.as_ref().map_or(&[][..], |sp| &sp.peers[..]);
            let m = peers.len();
            let mut v = vec![(X_IP, 0, 0, 0), (LDH, 0, 0, 2), (JEQ, 0, (2 * m) as u8, u32::from(self.tag))];
            for (j, peer) in peers.iter().enumerate() {
                v.push((LD_ABS, 0, 0, 12));
                v.push((JEQ, (2 * (m - j) - 1) as u8, 0, u32::from(*peer)));
            }
            v.push((RET, 0, 0, 0));
            v.push((LDB, 0, 0, 8));
            v.push((JEQ, 0, if i == 0 { 4 } else { 3 }, u32::from(DATA)));
            v.push((LDB, 0, 0, 9));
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
            Kind::Spoof => vec![], // its filter is above
        };
        // Every check that fails leads to the last line but one.
        let mut v = vec![(X_IP, 0, 0, 0)];
        let total = 1 + 2 * ident.len() + 5 + 2;
        let drop = |at: usize| (total - 2 - at - 1) as u8;
        for (op, at, want) in ident {
            v.push((op, 0, 0, at));
            v.push((JEQ, 0, drop(v.len()), want));
        }
        v.push((LDB, 0, 0, front));
        // Anything but data is for worker 0.
        v.push((JEQ, 0, if i == 0 { drop(v.len()) + 1 } else { drop(v.len()) }, u32::from(DATA)));
        v.push((LDB, 0, 0, front + 1));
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
        if all.kind == Kind::Spoof {
            // The IP header is ours, forged source and all.
            sock.set_header_included_v4(true).map_err(e("IP_HDRINCL"))?;
        }
        if let Kind::Icmp { ty, .. } = all.kind {
            // What the other end sends: the opposite of ours, or the one type that was chosen.
            let theirs = if s.options.vip.icmp_type != 0 { ty } else { 8 - ty };
            if theirs < 32 {
                sys::icmp_accept_only(&sock, false, theirs).map_err(e("ICMP filter"))?;
            }
        }
        sys::attach_filter(&sock, &all.filter(i as u32, n as u32)).map_err(e("packet filter"))?;
        if all.kind != Kind::Spoof {
            // Spoof stays unbound, as in spoof-tunnel: its packets leave with a forged
            // source, and what arrives is decided by the filter and strip().
            sock.bind(&SocketAddr::new(all.local.into(), 0).into()).map_err(e("bind"))?;
        }
        if all.kind != Kind::Spoof && !s.remote.is_unspecified() && !s.options.learn_peer {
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
                6 => return k != 0,
                _ => panic!("{op:#x}"),
            }
        }
    }
    #[test]
    fn every_profile_reaches_its_worker_and_nobody_else() {
        for ty in [Kind::Icmp { ty: 8, code: 0 }, Kind::Ipip, Kind::Tcp, Kind::Gre, Kind::Bip] {
            let (c, s) = (end(ty, true), end(ty, false));
            for lane in 0..8u8 {
                let p = wire(&c, &s, &[DATA, lane, 0, 0, 1, 2, 3]);
                let (from, at) = s.strip(&p).unwrap();
                assert_eq!((from.ip(), p[at], p[at + 1]), (c.local.into(), DATA, lane));
                for i in 0..4 {
                    assert_eq!(run(&s.filter(i, 4), &p), i == u32::from(lane) % 4, "{ty:?} lane {lane} worker {i}");
                }
                if ty != Kind::Tcp {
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
            kind: Kind::Spoof,
            tag: 4660,
            client,
            local,
            seq: 7.into(),
            ack: 0.into(),
            _hold: None,
            spoof: Some(Spoof { sources, peers, source_port: 443, remote, ttl: 64, next: 0.into() }),
        }
    }
    #[test]
    fn spoof_packets_are_forged_checked_and_filtered() {
        let (c, s) = (spoof_end(true), spoof_end(false));
        let body = [DATA, 5, 0, 0, 1, 2, 3];
        let mut seen = Vec::new();
        for _ in 0..4 {
            let mut p = vec![0; Kind::Spoof.front()];
            p.extend(body);
            c.head(&mut p, SocketAddr::new(s.local.into(), s.tag), 0);
            // Forged source in turn, real destination, both checksums right.
            seen.push(Ipv4Addr::from(<[u8; 4]>::try_from(&p[12..16]).unwrap()));
            assert_eq!(&p[16..20], &s.local.octets());
            assert_eq!(u16::from_be_bytes([p[20], p[21]]), 443);
            assert_eq!(u16::from_be_bytes([p[22], p[23]]), s.tag);
            assert_eq!(fold(sum(0, &p[..20])), 0, "IP checksum");
            let pseudo =
                u64::from(u32::from(seen[seen.len() - 1])) + u64::from(u32::from(s.local)) + 17 + (p.len() - 20) as u64;
            assert_eq!(fold(sum(pseudo, &p[20..])), 0, "UDP checksum");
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
            broken[28] ^= 1;
            assert!(s.strip(&broken).is_none(), "UDP checksum");
            for n in 0..p.len() {
                assert!(s.strip(&p[..n]).is_none(), "truncated to {n}");
            }
        }
        assert_eq!(
            seen,
            [[198, 51, 100, 1], [198, 51, 100, 2], [198, 51, 100, 1], [198, 51, 100, 2]].map(Ipv4Addr::from)
        );
        // Handshakes go to the first worker, in the other direction too.
        let mut hello = vec![0; Kind::Spoof.front()];
        hello.extend([HELLO, 3, 0, 0]);
        s.head(&mut hello, SocketAddr::new(c.local.into(), c.tag), 0);
        assert!(c.strip(&hello).is_some());
        assert!(run(&c.filter(0, 4), &hello) && !run(&c.filter(3, 4), &hello));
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
                spoof: crate::options::Spoof { source_ips: sources, peer_ips: peers, source_port: 443 },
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
            let shared = Arc::new(Shared::open(&setup, Kind::Spoof).unwrap());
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
