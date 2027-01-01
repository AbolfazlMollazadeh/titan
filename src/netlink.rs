//! Minimal rtnetlink client: exactly the messages TITAN needs, no shelling out.
use netlink_sys::{
    Socket, SocketAddr,
    protocols::{NETLINK_GENERIC, NETLINK_ROUTE, NETLINK_XFRM},
};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWQDISC: u16 = 36;
const RTM_GETQDISC: u16 = 38;
const TC_ROOT: u32 = 0xffff_ffff;
/// Handle of the only queueing discipline TITAN creates ("tt" in ASCII).
const TITAN_QDISC: u32 = 0x7474_0000;
/// Route protocol identifier marking routes installed by TITAN.
pub const RTPROT_TITAN: u8 = 84;

#[derive(Debug)]
pub struct NlError {
    pub errno: i32,
    pub detail: String,
}
impl fmt::Display for NlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let os = std::io::Error::from_raw_os_error(self.errno);
        if self.detail.is_empty() { write!(f, "{os}") } else { write!(f, "{os}: {}", self.detail) }
    }
}
impl From<std::io::Error> for NlError {
    fn from(e: std::io::Error) -> Self {
        NlError { errno: e.raw_os_error().unwrap_or(libc::EIO), detail: String::new() }
    }
}
type Result<T> = std::result::Result<T, NlError>;

#[derive(Default)]
struct Msg(Vec<u8>);
impl Msg {
    fn attr(&mut self, ty: u16, data: &[u8]) -> &mut Self {
        let len = (data.len() + 4) as u16;
        self.0.extend(len.to_ne_bytes());
        self.0.extend(ty.to_ne_bytes());
        self.0.extend(data);
        while !self.0.len().is_multiple_of(4) {
            self.0.push(0);
        }
        self
    }
    fn nested(&mut self, ty: u16, f: impl FnOnce(&mut Msg)) -> &mut Self {
        let mut inner = Msg::default();
        f(&mut inner);
        self.attr(ty, &inner.0)
    }
    fn cstr(&mut self, ty: u16, s: &str) -> &mut Self {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        self.attr(ty, &v)
    }
}

fn link_header(index: i32, flags: u32, change: u32) -> Msg {
    let mut m = Msg(vec![0; 4]);
    m.0.extend(index.to_ne_bytes());
    m.0.extend(flags.to_ne_bytes());
    m.0.extend(change.to_ne_bytes());
    m
}

fn attrs(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(u16::from_ne_bytes(b.get(0..2)?.try_into().ok()?));
        let ty = u16::from_ne_bytes(b.get(2..4)?.try_into().ok()?) & 0x3fff;
        let data = b.get(4..len)?;
        b = b.get(len.next_multiple_of(4)..).unwrap_or(&[]);
        Some((ty, data))
    })
}
fn u32_of(b: &[u8]) -> u32 {
    b.get(0..4).and_then(|s| s.try_into().ok()).map_or(0, u32::from_ne_bytes)
}
fn str_of(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|c| *c == 0).next().unwrap_or(&[])).into_owned()
}
fn ip_of(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(b).ok()?).into()),
        16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?).into()),
        _ => None,
    }
}
fn bytes_of(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}
fn family(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { libc::AF_INET as u8 } else { libc::AF_INET6 as u8 }
}

#[derive(Debug, Clone, Default)]
pub struct Link {
    pub index: i32,
    pub name: String,
    pub mtu: u32,
    pub up: bool,
    pub alias: String,
    pub kind: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}
#[derive(Debug, Clone)]
pub struct Addr {
    pub index: i32,
    pub ip: IpAddr,
    pub prefix: u8,
    pub scope: u8,
}
#[derive(Debug, Clone)]
pub struct Route {
    pub dst: Option<IpAddr>,
    pub prefix: u8,
    pub oif: i32,
    pub src: Option<IpAddr>,
    pub gateway: Option<IpAddr>,
    pub mtu: Option<u32>,
    pub table: u32,
    pub kind: u8,
}

/// Kernel tunnel description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSpec {
    /// rtnetlink kind: gre, ip6gre, ipip, sit, ip6tnl, vxlan, geneve or wireguard.
    pub kind: &'static str,
    /// Inner IP protocol for ipip/sit/ip6tnl.
    pub inner_proto: u8,
    pub local: IpAddr,
    pub remote: IpAddr,
    pub ttl: u8,
    pub key: Option<u32>,
    /// Index of the network interface the outer packets must use; 0 = any.
    pub link: i32,
}

/// One end of a WireGuard interface with its only peer.
pub struct WireGuard<'a> {
    pub private: &'a [u8],
    pub peer: &'a [u8],
    pub psk: &'a [u8],
    pub port: u16,
    pub endpoint: std::net::SocketAddrV4,
    /// Inner networks behind the peer.
    pub allowed: Vec<(IpAddr, u8)>,
}

pub struct Netlink {
    sock: Socket,
    seq: u32,
}

impl Netlink {
    pub fn new() -> Result<Self> {
        Self::open(NETLINK_ROUTE)
    }
    fn open(protocol: isize) -> Result<Self> {
        let mut sock = Socket::new(protocol)?;
        sock.bind_auto()?;
        sock.connect(&SocketAddr::new(0, 0))?;
        // Best effort: gives human readable kernel error strings.
        let _ = sock.set_ext_ack(true);
        Ok(Self { sock, seq: 0 })
    }

    fn call(&mut self, ty: u16, flags: u16, body: &Msg) -> Result<Vec<(u16, Vec<u8>)>> {
        self.seq = self.seq.wrapping_add(1);
        let mut out = Vec::with_capacity(16 + body.0.len());
        out.extend(((16 + body.0.len()) as u32).to_ne_bytes());
        out.extend(ty.to_ne_bytes());
        out.extend((flags | NLM_F_REQUEST).to_ne_bytes());
        out.extend(self.seq.to_ne_bytes());
        out.extend(0u32.to_ne_bytes());
        out.extend(&body.0);
        self.sock.send(&out, 0)?;
        let mut replies = Vec::new();
        loop {
            let (buf, _) = self.sock.recv_from_full()?;
            let mut b = &buf[..];
            while b.len() >= 16 {
                let len = u32_of(b) as usize;
                if len < 16 || len > b.len() {
                    break;
                }
                let rty = u16::from_ne_bytes([b[4], b[5]]);
                let seq = u32_of(&b[8..]);
                let payload = &b[16..len];
                b = b.get(len.next_multiple_of(4)..).unwrap_or(&[]);
                if seq != self.seq {
                    continue;
                }
                match rty {
                    2 => {
                        // NLMSG_ERROR; code 0 is the ACK.
                        let errno = -(u32_of(payload) as i32);
                        if errno == 0 {
                            return Ok(replies);
                        }
                        // Errors echo the request (header at offset 4), then TLVs.
                        let echoed = u32_of(payload.get(4..).unwrap_or(&[])) as usize;
                        let detail = [4 + echoed, 20]
                            .iter()
                            .filter_map(|o| payload.get(*o..))
                            .flat_map(attrs)
                            .find(|(t, d)| *t == 1 && d.last() == Some(&0))
                            .map(|(_, d)| str_of(d))
                            .unwrap_or_default();
                        return Err(NlError { errno, detail });
                    }
                    3 => return Ok(replies),
                    _ => {
                        replies.push((rty, payload.to_vec()));
                        if flags & (NLM_F_DUMP | NLM_F_ACK) == 0 {
                            return Ok(replies);
                        }
                    }
                }
            }
        }
    }

    pub fn links(&mut self) -> Result<Vec<Link>> {
        let r = self.call(RTM_GETLINK, NLM_F_DUMP, &link_header(0, 0, 0))?;
        Ok(r.iter().filter_map(|(_, b)| parse_link(b)).collect())
    }
    pub fn link(&mut self, name: &str) -> Result<Option<Link>> {
        Ok(self.links()?.into_iter().find(|l| l.name == name))
    }
    pub fn addrs(&mut self) -> Result<Vec<Addr>> {
        let r = self.call(RTM_GETADDR, NLM_F_DUMP, &Msg(vec![0; 8]))?;
        Ok(r.iter()
            .filter_map(|(_, b)| {
                let (mut local, mut addr) = (None, None);
                for (t, d) in attrs(b.get(8..)?) {
                    match t {
                        1 => addr = ip_of(d),
                        2 => local = ip_of(d),
                        _ => {}
                    }
                }
                Some(Addr { index: u32_of(&b[4..]) as i32, ip: local.or(addr)?, prefix: b[1], scope: b[3] })
            })
            .collect())
    }
    pub fn routes(&mut self) -> Result<Vec<Route>> {
        let r = self.call(RTM_GETROUTE, NLM_F_DUMP, &Msg(vec![0; 12]))?;
        Ok(r.iter().filter_map(|(_, b)| parse_route(b)).collect())
    }
    /// The kernel's own routing decision, so policy routing is honoured.
    pub fn route_to(&mut self, dst: IpAddr) -> Result<Route> {
        let mut m = Msg(vec![0; 12]);
        m.0[0] = family(dst);
        m.0[1] = if dst.is_ipv4() { 32 } else { 128 };
        m.attr(1, &bytes_of(dst));
        let r = self.call(RTM_GETROUTE, 0, &m)?;
        r.first().and_then(|(_, b)| parse_route(b)).ok_or(NlError { errno: libc::ENETUNREACH, detail: String::new() })
    }

    /// Give an interface its keys and its peer, in one step.
    pub fn wireguard(index: i32, w: &WireGuard<'_>) -> Result<()> {
        const NESTED: u16 = 0x8000;
        let mut nl = Self::open(NETLINK_GENERIC)?;
        // Generic netlink header: command, version, reserved. 3 is CTRL_CMD_GETFAMILY.
        let mut m = Msg(vec![3, 1, 0, 0]);
        m.cstr(2, "wireguard");
        let r = nl.call(0x10, NLM_F_ACK, &m)?;
        let id = r.iter().find_map(|(_, b)| {
            let d = attrs(b.get(4..)?).find(|(t, _)| *t == 1)?.1;
            Some(u16::from_ne_bytes(d.get(..2)?.try_into().ok()?))
        });
        let id = id.ok_or(NlError { errno: libc::EOPNOTSUPP, detail: String::new() })?;
        let mut m = Msg(vec![1, 1, 0, 0]);
        m.attr(1, &index.to_ne_bytes()).attr(3, w.private);
        m.attr(5, &1u32.to_ne_bytes()); // replace all peers
        m.attr(6, &w.port.to_ne_bytes());
        m.nested(8 | NESTED, |all| {
            all.nested(NESTED, |p| {
                p.attr(1, w.peer).attr(2, w.psk).attr(3, &2u32.to_ne_bytes());
                let mut a = (libc::AF_INET as u16).to_ne_bytes().to_vec();
                a.extend(w.endpoint.port().to_be_bytes());
                a.extend(w.endpoint.ip().octets());
                a.extend([0; 8]);
                p.attr(4, &a).attr(5, &25u16.to_ne_bytes());
                p.nested(9 | NESTED, |ips| {
                    for (ip, prefix) in &w.allowed {
                        ips.nested(NESTED, |i| {
                            i.attr(1, &u16::from(family(*ip)).to_ne_bytes())
                                .attr(2, &bytes_of(*ip))
                                .attr(3, &[*prefix]);
                        });
                    }
                });
            });
        });
        nl.call(id, NLM_F_ACK, &m).map(drop)
    }

    pub fn create_tunnel(&mut self, name: &str, s: &TunnelSpec) -> Result<()> {
        let mut m = link_header(0, 0, 0);
        let id = s.key.unwrap_or(1);
        let udp = matches!(s.kind, "vxlan" | "geneve" | "wireguard");
        if udp {
            m.cstr(3, name);
            m.nested(18, |li| {
                li.attr(1, s.kind.as_bytes());
                li.nested(2, |d| match s.kind {
                    "vxlan" => {
                        d.attr(1, &id.to_ne_bytes()).attr(2, &bytes_of(s.remote)).attr(4, &bytes_of(s.local));
                        d.attr(5, &[s.ttl]).attr(15, &4789u16.to_be_bytes());
                    }
                    "geneve" => {
                        d.attr(1, &id.to_ne_bytes()).attr(2, &bytes_of(s.remote));
                        d.attr(3, &[s.ttl]).attr(5, &6081u16.to_be_bytes());
                    }
                    _ => {}
                });
            });
            return self.call(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &m).map(drop);
        }
        let gre = matches!(s.kind, "gre" | "ip6gre");
        let v6 = s.local.is_ipv6();
        m.cstr(3, name);
        m.nested(18, |li| {
            li.attr(1, s.kind.as_bytes());
            li.nested(2, |d| {
                // IFLA_GRE_* and IFLA_IPTUN_* use different numbering.
                let (local, remote, ttl, pmtu, flags) = if gre { (6, 7, 8, 10, 13) } else { (2, 3, 4, 10, 8) };
                d.attr(local, &bytes_of(s.local));
                d.attr(remote, &bytes_of(s.remote));
                d.attr(ttl, &[s.ttl]);
                if s.link != 0 {
                    d.attr(1, &s.link.to_ne_bytes()); // IFLA_GRE_LINK, IFLA_IPTUN_LINK
                }
                if v6 {
                    // IP6_TNL_F_IGN_ENCAP_LIMIT: no destination-options header,
                    // 8 bytes less overhead and hardware-parsable packets.
                    d.attr(flags, &1u32.to_ne_bytes());
                } else {
                    d.attr(pmtu, &[1]);
                }
                if gre {
                    if let Some(k) = s.key {
                        const GRE_KEY: u16 = 0x2000;
                        d.attr(2, &GRE_KEY.to_be_bytes()).attr(3, &GRE_KEY.to_be_bytes());
                        d.attr(4, &k.to_be_bytes()).attr(5, &k.to_be_bytes());
                    }
                } else {
                    d.attr(9, &[s.inner_proto]);
                }
            });
        });
        self.call(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &m).map(drop)
    }
    pub fn set_link(&mut self, index: i32, alias: &str, mtu: u32) -> Result<()> {
        let mut m = link_header(index, 0, 0);
        m.attr(20, alias.as_bytes()).attr(4, &mtu.to_ne_bytes());
        self.call(RTM_NEWLINK, NLM_F_ACK, &m).map(drop)
    }
    /// Packets that may wait in front of the interface.
    pub fn set_queue(&mut self, index: i32, packets: u32) -> Result<()> {
        let mut m = link_header(index, 0, 0);
        m.attr(13, &packets.to_ne_bytes());
        self.call(RTM_NEWLINK, NLM_F_ACK, &m).map(drop)
    }
    /// An interface whose packets go through the IPsec associations with this number.
    pub fn create_xfrm(&mut self, name: &str, id: u32, link: i32) -> Result<()> {
        let mut m = link_header(0, 0, 0);
        m.cstr(3, name);
        m.nested(18, |li| {
            li.attr(1, b"xfrm");
            li.nested(2, |d| {
                if link != 0 {
                    d.attr(1, &link.to_ne_bytes());
                }
                d.attr(2, &id.to_ne_bytes());
            });
        });
        self.call(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &m).map(drop)
    }
    pub fn set_up(&mut self, index: i32) -> Result<()> {
        self.call(RTM_NEWLINK, NLM_F_ACK, &link_header(index, 1, 1)).map(drop)
    }
    pub fn delete_link(&mut self, index: i32) -> Result<()> {
        self.call(RTM_DELLINK, NLM_F_ACK, &link_header(index, 0, 0)).map(drop)
    }
    fn tc(
        &mut self,
        op: u16,
        flags: u16,
        index: i32,
        handle: u32,
        parent: u32,
        f: impl FnOnce(&mut Msg),
    ) -> Result<()> {
        let mut m = Msg(vec![0; 4]);
        m.0.extend(index.to_ne_bytes());
        for v in [handle, parent, 0] {
            m.0.extend(v.to_ne_bytes());
        }
        f(&mut m);
        self.call(op, NLM_F_ACK | flags, &m).map(drop)
    }
    /// Kind and handle of an explicitly configured root queueing discipline.
    fn root_qdisc(&mut self, index: i32) -> Result<Option<(String, u32)>> {
        let r = self.call(RTM_GETQDISC, NLM_F_DUMP, &Msg(vec![0; 20]))?;
        Ok(r.iter().find_map(|(_, b)| {
            let (dev, handle, parent) = (u32_of(b.get(4..)?) as i32, u32_of(b.get(8..)?), u32_of(b.get(12..)?));
            let kind = attrs(b.get(20..)?).find(|(t, _)| *t == 1).map(|(_, d)| str_of(d))?;
            (dev == index && parent == TC_ROOT && handle != 0).then_some((kind, handle))
        }))
    }
    /// Root queueing discipline of an interface with its drops, requeues and
    /// waiting packets.
    pub fn qdisc_stats(&mut self, index: i32) -> Result<Option<(String, [u32; 3])>> {
        let r = self.call(RTM_GETQDISC, NLM_F_DUMP, &Msg(vec![0; 20]))?;
        Ok(r.iter().find_map(|(_, b)| {
            let (dev, parent) = (u32_of(b.get(4..)?) as i32, u32_of(b.get(12..)?));
            if dev != index || parent != TC_ROOT {
                return None;
            }
            let get = |ty: u16| attrs(b.get(20..)?).find(|(t, _)| *t == ty).map(|(_, d)| d);
            // TCA_STATS2 / TCA_STATS_QUEUE: qlen, backlog, drops, requeues, overlimits.
            let q = attrs(get(7).unwrap_or(&[])).find(|(t, _)| *t == 3).map_or(&[][..], |(_, d)| d);
            let at = |i: usize| q.get(i * 4..).map_or(0, u32_of);
            Some((str_of(get(1)?), [at(2), at(3), at(0)]))
        }))
    }
    /// Limit the egress rate (bytes/s) of an interface, or remove the limit.
    /// A queueing discipline set by the administrator is never replaced.
    pub fn set_rate(&mut self, index: i32, rate: Option<u32>, queue_ms: f64) -> Result<()> {
        let foreign = |k: &str| NlError { errno: libc::EBUSY, detail: format!("a '{k}' qdisc is configured there") };
        let current = self.root_qdisc(index)?;
        let Some(rate) = rate else {
            // No limit: fq, so the kernel paces what it hands to the tunnel
            // (BBR's pacing needs it; the usual fq_codel or pfifo instead
            // releases bursts that the workers then drop) and one connection
            // cannot fill the queue ahead of the others. Best effort: a
            // kernel without fq keeps its default queue.
            return match current {
                Some((k, TITAN_QDISC)) if k == "fq" => Ok(()),
                Some((_, h)) if h != TITAN_QDISC => Ok(()), // the administrator's
                _ => self
                    .tc(RTM_NEWQDISC, NLM_F_CREATE | NLM_F_REPLACE, index, TITAN_QDISC, TC_ROOT, |m| {
                        m.cstr(1, "fq");
                    })
                    .or(Ok(())),
            };
        };
        if let Some((k, h)) = &current
            && *h != TITAN_QDISC
        {
            return Err(foreign(k));
        }
        // 1 ms worth of data, at least two full GSO packets.
        let burst = (rate / 1000).max(128 * 1024);
        // 100 ms of queue is enough for one round trip on long paths; less means less delay.
        let least = if queue_ms >= 100.0 { 256 * 1024 } else { 2 * 64 * 1024 };
        let limit = ((f64::from(rate) * queue_ms / 1000.0) as u32).max(least);
        const NSEC_PER_TICK: u64 = 64;
        let ticks = (u64::from(burst) * 1_000_000_000 / u64::from(rate) / NSEC_PER_TICK).min(u32::MAX.into()) as u32;
        self.tc(RTM_NEWQDISC, NLM_F_CREATE | NLM_F_REPLACE, index, TITAN_QDISC, TC_ROOT, |m| {
            m.cstr(1, "tbf").nested(2, |o| {
                // struct tc_tbf_qopt: rate and peak rate (12 bytes each), limit, buffer, mtu.
                let mut q = vec![0, 1, 0, 0, 0, 0, 0, 0]; // link layer: Ethernet, no rate table needed
                q.extend(rate.to_ne_bytes());
                q.extend([0; 12]);
                for v in [limit, ticks, 0] {
                    q.extend(v.to_ne_bytes());
                }
                o.attr(1, &q).attr(6, &burst.to_ne_bytes());
            });
        })
    }
    pub fn add_addr(&mut self, index: i32, ip: IpAddr, prefix: u8) -> Result<()> {
        let nodad = if ip.is_ipv6() { 0x02 } else { 0 };
        let mut m = Msg(vec![family(ip), prefix, nodad, 0]);
        m.0.extend(index.to_ne_bytes());
        m.attr(2, &bytes_of(ip)).attr(1, &bytes_of(ip));
        self.call(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &m).map(drop)
    }
    /// Add a route through `index`. EXCL: an existing route is never replaced.
    pub fn add_route(&mut self, index: i32, dst: IpAddr, prefix: u8) -> Result<()> {
        // table main, proto TITAN, scope link (v4) / universe (v6), unicast
        let scope = if dst.is_ipv4() { 253 } else { 0 };
        let mut m = Msg(vec![family(dst), prefix, 0, 0, 254, RTPROT_TITAN, scope, 1, 0, 0, 0, 0]);
        m.attr(1, &bytes_of(dst)).attr(4, &index.to_ne_bytes());
        self.call(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &m).map(drop)
    }
}

/// One direction of an ESP tunnel (RFC 4303 with AES-256-GCM, RFC 4106).
pub struct Association {
    pub from: Ipv4Addr,
    pub to: Ipv4Addr,
    pub spi: u32,
    /// Key and salt.
    pub key: [u8; 36],
    /// Number of the interface; also marks everything here as TITAN's.
    pub id: u32,
}
/// What the kernel says about an association.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AssociationInfo {
    pub spi: u32,
    pub to: Option<Ipv4Addr>,
    pub id: u32,
    pub bytes: u64,
    pub packets: u64,
    pub replayed: u32,
    pub damaged: u32,
}
const XFRM_NEWSA: u16 = 0x10;
const XFRM_DELSA: u16 = 0x11;
const XFRM_GETSA: u16 = 0x12;
const XFRM_DELPOLICY: u16 = 0x14;
const XFRM_UPDPOLICY: u16 = 0x19;
const XFRMA_IF_ID: u16 = 31;
/// The kernel forgets keys that nobody renewed.
const HARD_SECS: u64 = 3600;

fn wide(a: Ipv4Addr) -> [u8; 16] {
    let mut b = [0; 16];
    b[..4].copy_from_slice(&a.octets());
    b
}
impl Netlink {
    pub fn xfrm() -> Result<Self> {
        Self::open(NETLINK_XFRM)
    }
    pub fn add_association(&mut self, a: &Association) -> Result<()> {
        // struct xfrm_usersa_info: selector (56 bytes, empty: everything).
        let mut m = Msg(vec![0; 56]);
        m.0.extend(wide(a.to));
        m.0.extend(a.spi.to_be_bytes());
        m.0.extend([libc::IPPROTO_ESP as u8, 0, 0, 0]);
        m.0.extend(wide(a.from));
        // Limits: no bytes, no packets, seconds since it was added.
        for v in [u64::MAX, u64::MAX, u64::MAX, u64::MAX, 0, HARD_SECS, 0, 0] {
            m.0.extend(v.to_ne_bytes());
        }
        m.0.extend([0; 32 + 12 + 4]); // use so far, statistics, sequence
        m.0.extend(a.id.to_ne_bytes());
        m.0.extend((libc::AF_INET as u16).to_ne_bytes());
        // Tunnel mode, the window is below, flags: any inner family, 64-bit numbers.
        m.0.extend([1, 0, 32 | 128]);
        m.0.resize(224, 0);
        let mut alg = b"rfc4106(gcm(aes))".to_vec();
        alg.resize(64, 0);
        alg.extend((a.key.len() as u32 * 8).to_ne_bytes());
        alg.extend(128u32.to_ne_bytes());
        alg.extend(a.key);
        m.attr(18, &alg);
        // struct xfrm_replay_state_esn: 2048 numbers may arrive out of order.
        let mut w = Vec::new();
        for v in [64u32, 0, 0, 0, 0, 2048] {
            w.extend(v.to_ne_bytes());
        }
        w.resize(24 + 64 * 4, 0);
        m.attr(23, &w).attr(XFRMA_IF_ID, &a.id.to_ne_bytes());
        self.call(XFRM_NEWSA, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &m).map(drop)
    }
    pub fn associations(&mut self) -> Result<Vec<AssociationInfo>> {
        let r = self.call(XFRM_GETSA, NLM_F_DUMP, &Msg(vec![]))?;
        Ok(r.iter()
            .filter_map(|(_, b)| {
                let u8_ = |i: usize| b.get(i..i + 8).and_then(|s| s.try_into().ok()).map_or(0, u64::from_ne_bytes);
                let id = attrs(b.get(224..)?).find(|(t, _)| *t == XFRMA_IF_ID).map_or(0, |(_, d)| u32_of(d));
                let to = b.get(56..60).filter(|_| b[212] == libc::AF_INET as u8)?;
                Some(AssociationInfo {
                    spi: u32::from_be_bytes(b.get(72..76)?.try_into().ok()?),
                    to: Some(Ipv4Addr::new(to[0], to[1], to[2], to[3])),
                    // Both marks: somebody else could use the same number for an interface.
                    id: if u32_of(b.get(208..)?) == id { id } else { 0 },
                    bytes: u8_(160),
                    packets: u8_(168),
                    replayed: u32_of(b.get(196..)?),
                    damaged: u32_of(b.get(200..)?),
                })
            })
            .collect())
    }
    pub fn delete_association(&mut self, to: Ipv4Addr, spi: u32) -> Result<()> {
        let mut m = Msg(wide(to).to_vec());
        m.0.extend(spi.to_be_bytes());
        m.0.extend((libc::AF_INET as u16).to_ne_bytes());
        m.0.extend([libc::IPPROTO_ESP as u8, 0]);
        self.call(XFRM_DELSA, NLM_F_ACK, &m).map(drop)
    }
    fn selector(v6: bool) -> Vec<u8> {
        let mut s = vec![0; 56];
        s[40] = if v6 { libc::AF_INET6 } else { libc::AF_INET } as u8;
        s
    }
    /// What goes through the interface is protected, and only protected packets come out of
    /// it. Applies to this interface alone.
    pub fn set_policies(&mut self, local: Ipv4Addr, remote: Ipv4Addr, id: u32) -> Result<()> {
        for v6 in [false, true] {
            // 0 = in, 1 = out, 2 = forward.
            for dir in [0u8, 1, 2] {
                let (from, to) = if dir == 1 { (local, remote) } else { (remote, local) };
                let mut m = Msg(Self::selector(v6));
                for v in [u64::MAX, u64::MAX, u64::MAX, u64::MAX, 0, 0, 0, 0] {
                    m.0.extend(v.to_ne_bytes());
                }
                m.0.extend([0; 32 + 8]); // use so far, priority, index
                m.0.extend([dir, 0, 0, 0]);
                m.0.resize(168, 0);
                let mut t = wide(to).to_vec();
                t.extend([0; 4]); // any SPI: the newest association is taken
                t.extend([libc::IPPROTO_ESP as u8, 0, 0, 0]);
                t.extend((libc::AF_INET as u16).to_ne_bytes());
                t.extend([0; 2]);
                t.extend(wide(from));
                t.extend(id.to_ne_bytes());
                t.extend([1, 0, 0, 0]);
                t.extend([0xff; 12]);
                m.attr(5, &t).attr(XFRMA_IF_ID, &id.to_ne_bytes());
                self.call(XFRM_UPDPOLICY, NLM_F_ACK, &m)?;
            }
        }
        Ok(())
    }
    /// Remove everything with this number and nothing else.
    pub fn forget_xfrm(&mut self, id: u32) {
        for v6 in [false, true] {
            for dir in [0u8, 1, 2] {
                let mut m = Msg(Self::selector(v6));
                m.0.extend([0; 4]);
                m.0.extend([dir, 0, 0, 0]);
                m.attr(XFRMA_IF_ID, &id.to_ne_bytes());
                let _ = self.call(XFRM_DELPOLICY, NLM_F_ACK, &m);
            }
        }
        for a in self.associations().unwrap_or_default().iter().filter(|a| a.id == id && id != 0) {
            if let Some(to) = a.to {
                let _ = self.delete_association(to, a.spi);
            }
        }
    }
}

fn parse_link(b: &[u8]) -> Option<Link> {
    let mut l = Link { index: u32_of(b.get(4..)?) as i32, up: u32_of(b.get(8..)?) & 1 != 0, ..Link::default() };
    for (t, d) in attrs(b.get(16..)?) {
        match t {
            3 => l.name = str_of(d),
            4 => l.mtu = u32_of(d),
            20 => l.alias = str_of(d),
            18 => {
                l.kind = attrs(d).find(|(t, _)| *t == 1).map(|(_, d)| str_of(d)).unwrap_or_default();
            }
            23 => {
                let q =
                    |i: usize| d.get(i * 8..i * 8 + 8).and_then(|s| s.try_into().ok()).map_or(0, u64::from_ne_bytes);
                (l.rx_packets, l.tx_packets, l.rx_bytes, l.tx_bytes) = (q(0), q(1), q(2), q(3));
                (l.rx_errors, l.tx_errors, l.rx_dropped, l.tx_dropped) = (q(4), q(5), q(6), q(7));
            }
            _ => {}
        }
    }
    Some(l)
}
fn parse_route(b: &[u8]) -> Option<Route> {
    let mut r = Route {
        dst: None,
        prefix: *b.get(1)?,
        oif: 0,
        src: None,
        gateway: None,
        mtu: None,
        table: u32::from(*b.get(4)?),
        kind: *b.get(7)?,
    };
    for (t, d) in attrs(b.get(12..)?) {
        match t {
            1 => r.dst = ip_of(d),
            4 => r.oif = u32_of(d) as i32,
            5 => r.gateway = ip_of(d),
            7 => r.src = ip_of(d),
            8 => r.mtu = attrs(d).find(|(t, _)| *t == 2).map(|(_, d)| u32_of(d)),
            15 => r.table = u32_of(d),
            _ => {}
        }
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn attr_encoding_is_padded_and_roundtrips() {
        let mut m = Msg::default();
        m.attr(1, b"abc").attr(2, &7u32.to_ne_bytes());
        assert_eq!(m.0.len(), 16);
        let v: Vec<_> = attrs(&m.0).collect();
        assert_eq!(v[0], (1, &b"abc"[..]));
        assert_eq!(u32_of(v[1].1), 7);
    }
    #[test]
    fn malformed_attrs_do_not_panic_or_loop() {
        assert_eq!(attrs(&[0, 0, 0, 0, 1, 1]).count(), 0);
        assert_eq!(attrs(&[255, 255, 1, 0]).count(), 0);
        assert_eq!(attrs(&[3]).count(), 0);
        assert!(parse_link(&[1, 2, 3]).is_none());
        assert!(parse_route(&[]).is_none());
    }
    #[test]
    fn live_dump_contains_loopback() {
        let mut nl = Netlink::new().unwrap();
        assert!(nl.links().unwrap().iter().any(|l| l.name == "lo"));
        assert!(nl.link("no-such-if").unwrap().is_none());
    }
}
