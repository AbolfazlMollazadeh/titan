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
use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicU32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Icmp { ty: u8, code: u8 },
    Ipip,
    Tcp,
    Gre,
    Bip,
}
/// Marks the messages of these tunnels. Its first half byte is no version of IP.
pub const MAGIC: [u8; 3] = *b"TTV";
const GRE: [u8; 4] = [0x20, 0, 0x88, 0xb5];
/// Longest header.
pub const FRONT: usize = 20;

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
            _ => return None,
        })
    }
    pub fn front(self) -> usize {
        match self {
            Self::Icmp { .. } => 12,
            Self::Ipip | Self::Bip => 4,
            Self::Tcp => 20,
            Self::Gre => 8,
        }
    }
    fn protocol(self) -> i32 {
        match self {
            Self::Icmp { .. } => 1,
            Self::Ipip => 4,
            Self::Tcp => 6,
            Self::Gre => 47,
            Self::Bip => 58,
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
    /// our segments. It never accepts anything.
    _hold: Option<Socket>,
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
        let hold = if kind == Kind::Tcp {
            let h = bound(Domain::IPV4, Type::STREAM, None, s)?;
            h.set_reuse_address(true).map_err(|e| e.to_string())?;
            // Drops everything before the kernel looks for a connection.
            const RET: u16 = 6;
            sys::attach_filter(&h, &[(RET, 0, 0, 0)]).map_err(|e| format!("cannot hold the port: {e}"))?;
            h.bind(&SocketAddr::new(local.into(), s.port).into()).and_then(|()| h.listen(1)).map_err(|e| {
                if e.kind() == io::ErrorKind::AddrInUse {
                    format!("TCP port {} is already in use", s.port)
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
        }
    }

    /// Who sent an IPv4 packet, and where the sealed part of it starts. `None` = not of this
    /// tunnel.
    pub fn strip(&self, p: &[u8]) -> Option<(SocketAddr, usize)> {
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
        };
        ours.then_some((SocketAddr::new(src.into(), port), ip + front))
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
        let sock = bound(Domain::IPV4, Type::RAW, Some(Protocol::from(all.kind.protocol())), s)?;
        if let Kind::Icmp { ty, .. } = all.kind {
            // What the other end sends: the opposite of ours, or the one type that was chosen.
            let theirs = if s.options.vip.icmp_type != 0 { ty } else { 8 - ty };
            if theirs < 32 {
                sys::icmp_accept_only(&sock, false, theirs).map_err(e("ICMP filter"))?;
            }
        }
        sys::attach_filter(&sock, &all.filter(i as u32, n as u32)).map_err(e("packet filter"))?;
        sock.bind(&SocketAddr::new(all.local.into(), 0).into()).map_err(e("bind"))?;
        if !s.remote.is_unspecified() && !s.options.learn_peer {
            // Connected: the kernel only delivers packets from the peer address.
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
            let at = x + k as usize;
            match op {
                0xb1 => x = usize::from(p[0] & 15) * 4,
                0x40 | 0x48 | 0x50 => {
                    let n = [4, 2, 1][usize::from((op - 0x40) / 8)];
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
