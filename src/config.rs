//! Versioned on-disk configuration: one TOML file per tunnel, mode 0600,
//! written atomically (temp file, fsync, rename).
use crate::options::{Options, Side, Socks, parse_pool, pool_text};
use crate::plane::shape::Shape;
use crate::ports;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub const SCHEMA: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Iran,
    Foreign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Gre,
    Gre6,
    Ipip,
    Ip4ip6,
    Ip6ip4,
    Ip6ip6,
    Icmp,
    Eoip,
    Tcp,
    Tcpmux,
    Raptor,
    Quic,
    Wss,
    Hekaton,
    /// HTTP/1.1 upgrade inside TLS, one link for each user connection.
    Httpup,
    /// WebSocket, one link for each user connection.
    Wsspool,
    H2,
    Grpc,
    Vxlan,
    Geneve,
    Wireguard,
    /// Raw TCP: IP packets, sealed as in TITAN UDP, in real TCP connections. Not the
    /// reverse protocol `Tcp`.
    Rawtcp,
    /// TITAN UDP: IP packets in authenticated datagrams.
    Udp,
    /// Standard IPsec in the kernel.
    Esp,
    // The VIP profiles: one engine, six ways to carry its packets. Words of their own,
    // so that none can be taken for a tunnel of the other families.
    VipIcmp,
    VipIpip,
    VipUdp,
    VipTcp,
    VipGre,
    VipBip,
    /// Spoof: TITAN UDP's sealed packets in UDP datagrams whose source address is
    /// forged, mutually, as in ParsaKSH/spoof-tunnel. The real peer address is the
    /// destination; the addresses it claims are configured on both ends.
    Spoof,
    // TITAN UDP's sealed packets behind the header of another IP protocol.
    Ah,
    Etherip,
    L2tp,
    #[serde(rename = "6in4")]
    Sixin4,
    Sctp,
    Dccp,
    Ipcomp,
    Udplite,
    Hip,
    Mpls,
    /// TITAN UDP's sealed packets over ESP, AH, GRE, L2TP and ICMP at the same time.
    Fusion,
}
impl Transport {
    /// The header its packets take, for those that are nothing but TITAN UDP behind one.
    pub fn shape(self) -> Option<Shape> {
        Some(match self {
            Self::Ah => Shape::Ah,
            Self::Etherip => Shape::Etherip,
            Self::L2tp => Shape::L2tp,
            Self::Sixin4 => Shape::Sixin4,
            Self::Sctp => Shape::Sctp,
            Self::Dccp => Shape::Dccp,
            Self::Ipcomp => Shape::Ipcomp,
            Self::Udplite => Shape::Udplite,
            Self::Hip => Shape::Hip,
            Self::Mpls => Shape::Mpls,
            _ => return None,
        })
    }
    /// TITAN UDP's sealed packets straight on IP, behind one header or several.
    pub fn carried(self) -> bool {
        self.shape().is_some() || self == Self::Fusion
    }
    /// Has no port, but a number that tells tunnels between the same servers apart.
    pub fn numbered(self) -> bool {
        self.carried() || self.is_vip() && !self.holds(true) && !self.holds(false)
    }
    pub const ALL: [(Transport, &'static str); 42] = [
        (Transport::Gre, "gre"),
        (Transport::Gre6, "gre6"),
        (Transport::Ipip, "ipip"),
        (Transport::Ip4ip6, "ip4ip6"),
        (Transport::Ip6ip4, "ip6ip4"),
        (Transport::Ip6ip6, "ip6ip6"),
        (Transport::Icmp, "icmp"),
        (Transport::Eoip, "eoip"),
        (Transport::Tcp, "tcp"),
        (Transport::Tcpmux, "tcpmux"),
        (Transport::Raptor, "raptor"),
        (Transport::Quic, "quic"),
        (Transport::Wss, "wss"),
        (Transport::Hekaton, "hekaton"),
        (Transport::Httpup, "httpup"),
        (Transport::Wsspool, "wsspool"),
        (Transport::H2, "h2"),
        (Transport::Grpc, "grpc"),
        (Transport::Vxlan, "vxlan"),
        (Transport::Geneve, "geneve"),
        (Transport::Wireguard, "wireguard"),
        (Transport::Udp, "udp"),
        (Transport::Rawtcp, "rawtcp"),
        (Transport::Esp, "esp"),
        (Transport::VipIcmp, "vipicmp"),
        (Transport::VipIpip, "vipipip"),
        (Transport::VipUdp, "vipudp"),
        (Transport::VipTcp, "viptcp"),
        (Transport::VipGre, "vipgre"),
        (Transport::VipBip, "vipbip"),
        (Transport::Spoof, "spoof"),
        (Transport::Ah, "ah"),
        (Transport::Etherip, "etherip"),
        (Transport::L2tp, "l2tp"),
        (Transport::Sixin4, "6in4"),
        (Transport::Sctp, "sctp"),
        (Transport::Dccp, "dccp"),
        (Transport::Ipcomp, "ipcomp"),
        (Transport::Udplite, "udplite"),
        (Transport::Hip, "hip"),
        (Transport::Mpls, "mpls"),
        (Transport::Fusion, "fusion"),
    ];
    pub fn name(self) -> &'static str {
        Self::ALL.iter().find(|(t, _)| *t == self).map_or("?", |(_, n)| n)
    }
    pub fn is_direct(self) -> bool {
        !matches!(
            self,
            Self::Tcp
                | Self::Tcpmux
                | Self::Raptor
                | Self::Quic
                | Self::Wss
                | Self::Hekaton
                | Self::Httpup
                | Self::Wsspool
                | Self::H2
                | Self::Grpc
        )
    }
    pub fn is_vip(self) -> bool {
        matches!(self, Self::VipIcmp | Self::VipIpip | Self::VipUdp | Self::VipTcp | Self::VipGre | Self::VipBip)
    }
    /// Its packets pass through TITAN's workers.
    pub fn is_plane(self) -> bool {
        self.is_vip() || self.carried() || matches!(self, Self::Udp | Self::Rawtcp | Self::Icmp | Self::Spoof)
    }
    /// The two ends prove to each other who they are.
    pub fn has_session(self) -> bool {
        self.is_vip() || self.carried() || matches!(self, Self::Udp | Self::Rawtcp | Self::Esp | Self::Spoof)
    }
    /// Links wait ready and carry one user connection each.
    pub fn pooled(self) -> bool {
        matches!(self, Self::Tcp | Self::Httpup | Self::Wsspool)
    }
    /// Has an identifier that must be the same on both ends.
    pub fn keyed(self) -> bool {
        matches!(self, Self::Gre | Self::Gre6 | Self::Icmp | Self::Eoip | Self::Vxlan | Self::Geneve)
    }
    /// A second one between the same two addresses would collide with the first.
    pub fn single(self) -> bool {
        self.is_direct() && !self.keyed() && !self.paired()
    }
    /// Direct, but with keys that one end makes for both.
    pub fn paired(self) -> bool {
        self.is_vip()
            || self.carried()
            || matches!(self, Self::Wireguard | Self::Udp | Self::Esp | Self::Rawtcp | Self::Spoof)
    }
    /// Direct: whether its port is one of this protocol. Profiles without ports use the
    /// number to tell tunnels apart; it blocks nothing.
    pub fn holds(self, udp: bool) -> bool {
        match self {
            Self::Rawtcp | Self::VipTcp => !udp,
            _ => udp && self.paired() && !self.carried() && (!self.is_vip() || self == Self::VipUdp),
        }
    }
    /// Has a port that can be chosen: of the tunnel, or of its key exchange.
    pub fn has_port(self) -> bool {
        !self.is_direct() || self.paired()
    }
    /// The kernel carries it in UDP to this port.
    pub fn udp_port(self) -> Option<u16> {
        match self {
            Self::Vxlan => Some(4789),
            Self::Geneve => Some(6081),
            Self::Wireguard | Self::Udp | Self::Esp | Self::VipUdp => Some(51820),
            _ => None,
        }
    }
    /// The port a direct tunnel gets when none is chosen.
    pub fn usual_port(self) -> Option<u16> {
        self.udp_port()
            .or((self.is_vip() || self.carried() || matches!(self, Self::Rawtcp | Self::Spoof)).then_some(51820))
    }
    pub fn is_quic(self) -> bool {
        matches!(self, Self::Raptor | Self::Quic)
    }
    /// Whether the tunnel port is used with this protocol.
    pub fn occupies(self, udp: bool) -> bool {
        self == Self::Hekaton || udp == self.is_quic()
    }
    /// Forwards without a protocol suffix are for TCP and UDP.
    pub fn both(self) -> bool {
        matches!(self, Self::Raptor | Self::Hekaton)
    }
    pub fn outer_v6(self) -> bool {
        matches!(self, Self::Gre6 | Self::Ip4ip6 | Self::Ip6ip6)
    }
    pub fn inner_v6(self) -> bool {
        matches!(self, Self::Ip6ip4 | Self::Ip6ip6)
    }
    /// Whether an inner address of the given family can be carried.
    pub fn carries(self, v6: bool) -> bool {
        match self {
            Self::Ipip | Self::Ip4ip6 => !v6,
            Self::Ip6ip4 | Self::Ip6ip6 => v6,
            _ => true,
        }
    }
    /// Works, but has seen less use than the others.
    pub fn experimental(self) -> bool {
        self.is_vip()
            || self.carried()
            || matches!(
                self,
                Self::Hekaton
                    | Self::Raptor
                    | Self::Icmp
                    | Self::Eoip
                    | Self::Udp
                    | Self::Esp
                    | Self::Rawtcp
                    | Self::Spoof
            )
    }
    /// Bytes on the wire per byte of payload, for limits: headers, acknowledgements, and
    /// for ICMP the echo of everything by the other server's kernel.
    pub fn wire_factor(self) -> f64 {
        match self {
            // Without a rule against the kernel's own answers it is twice that.
            Self::Icmp => 2.3,
            Self::Gre6 | Self::Ip4ip6 | Self::Ip6ip6 | Self::Eoip => 1.17,
            _ => 1.15,
        }
    }
    /// Bytes added per packet between the outer link MTU and the inner MTU.
    pub fn overhead(self, key: bool) -> u32 {
        let k = if key { 4 } else { 0 };
        match self {
            Self::Gre => 24 + k,
            Self::Gre6 => 44 + k,
            Self::Ipip | Self::Ip6ip4 => 20,
            Self::Ip4ip6 | Self::Ip6ip6 => 40,
            Self::Icmp => 20 + 8 + 4,
            Self::Eoip => 20 + 8 + 14,
            Self::Vxlan | Self::Geneve => 20 + 8 + 8 + 14,
            Self::Wireguard | Self::Udp | Self::VipUdp | Self::Spoof => 20 + 8 + 32,
            // Outer header, header of the profile, and what the session adds.
            Self::VipIcmp => 20 + 12 + 32,
            Self::VipIpip | Self::VipBip => 20 + 4 + 32,
            Self::VipTcp => 20 + 20 + 32,
            Self::VipGre => 20 + 8 + 32,
            // The longest of its headers is that of AH.
            Self::Fusion => 20 + Shape::Ah.front() as u32 + 32,
            // IP, TCP with timestamps, length, and what TITAN UDP adds.
            Self::Rawtcp => 20 + 32 + 2 + 32,
            // Outer header, SPI and number, explicit nonce, up to 5 bytes of trailer, check value.
            Self::Esp => 20 + 8 + 8 + 5 + 16,
            _ => self.shape().map_or(0, |s| 20 + s.front() as u32 + 32),
        }
    }
}
impl FromStr for Transport {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL.iter().find(|(_, n)| *n == s).map(|(t, _)| *t).ok_or_else(|| format!("unknown transport '{s}'"))
    }
}

/// What a tunnel may spend for speed. Chosen on the Iran server, which tells its peer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Power {
    /// One link for each user connection.
    #[default]
    Normal,
    /// Up to four links for large transfers, twice as many ready.
    Strong,
    /// Up to eight links, four times as many ready, and error correction for RAPTOR.
    Max,
}
impl Power {
    pub const ALL: [Power; 3] = [Self::Normal, Self::Strong, Self::Max];
    pub fn name(self) -> &'static str {
        ["normal", "strong", "max"][self as usize]
    }
    pub fn of(n: u8) -> Self {
        Self::ALL[usize::from(n).min(2)]
    }
    /// Links of one large user connection.
    pub fn links(self) -> usize {
        [1, 4, 8][self as usize]
    }
    /// Links kept ready, instead of `n` in normal tunnels.
    pub fn ready(self, n: usize) -> usize {
        n * [1, 2, 4][self as usize]
    }
}
impl FromStr for Power {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL.into_iter().find(|p| p.name() == s).ok_or_else(|| "mode must be normal, strong or max".into())
    }
}

/// String that never appears in Debug output or logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub ip: IpAddr,
    pub prefix: u8,
}
impl Cidr {
    fn bits(ip: IpAddr) -> (u128, u32) {
        match ip {
            IpAddr::V4(a) => (u128::from(a.to_bits()), 32),
            IpAddr::V6(a) => (a.to_bits(), 128),
        }
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.overlaps(&Cidr { ip, prefix: Self::bits(ip).1 as u8 })
    }
    pub fn overlaps(&self, o: &Cidr) -> bool {
        let ((a, w), (b, w2)) = (Self::bits(self.ip), Self::bits(o.ip));
        let p = u32::from(self.prefix.min(o.prefix));
        w == w2 && (p == 0 || (a ^ b) >> (w - p) == 0)
    }
    /// Zero the host bits.
    pub fn network(&self) -> Cidr {
        let (v, w) = Self::bits(self.ip);
        let host = w - u32::from(self.prefix);
        let net = v.checked_shr(host).and_then(|n| n.checked_shl(host)).unwrap_or(0);
        let ip = if w == 32 { IpAddr::V4((net as u32).into()) } else { IpAddr::V6(net.into()) };
        Cidr { ip, prefix: self.prefix }
    }
}
impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.ip, self.prefix)
    }
}
impl FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("invalid address '{s}' (expected ADDRESS/PREFIX)");
        let (a, p) = s.trim().split_once('/').ok_or_else(bad)?;
        let ip: IpAddr = a.parse().map_err(|_| bad())?;
        let prefix: u8 = p.parse().map_err(|_| bad())?;
        if prefix > if ip.is_ipv4() { 32 } else { 128 } { Err(bad()) } else { Ok(Cidr { ip, prefix }) }
    }
}
impl Serialize for Cidr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Direct {
    /// Outer source address; omitted = follow the routing table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<IpAddr>,
    pub remote: IpAddr,
    pub address: Cidr,
    pub peer_address: IpAddr,
    /// Inner MTU; omitted = derived from the link and a path probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default = "d_ttl")]
    pub ttl: u8,
    /// GRE key, EoIP tunnel ID or ICMP identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<u32>,
    #[serde(default)]
    pub mss_clamp: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<Cidr>,
    /// Egress limit in Mbit/s, outer headers included; omitted = none. Must stay
    /// behind all fields of versions before 0.1.0-alpha.8, see `direct::config_hash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<Keys>,
}
/// Keys of one end of a WireGuard tunnel, base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keys {
    pub port: u16,
    pub private: Secret,
    /// Public key of the peer.
    pub peer: String,
    pub psk: Secret,
}
fn d_ttl() -> u8 {
    64
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub cert: String,
    pub key: Secret,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub secret: Secret,
    /// Unix time after which the server refuses the token.
    pub expires: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reverse {
    pub port: u16,
    /// Iran: listening ports and their targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward: Option<String>,
    /// Iran: address the public listeners bind to; omitted = all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<IpAddr>,
    /// Foreign: Iran server address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<IpAddr>,
    /// SHA-256 of the peer certificate, pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment: Option<Enrollment>,
    /// Foreign: where forwarded traffic is delivered.
    #[serde(default = "d_target")]
    pub target_host: IpAddr,
    /// Foreign: target ports the peer may request; omitted or empty = none.
    /// 0.1.0-alpha.1 took "omitted" as "any": see [`Tunnel::keep_open_ports`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_ports: Option<String>,
    /// Foreign: parallel connections (mux, QUIC lanes) or idle pool (TCP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections: Option<u16>,
    #[serde(default = "d_conns")]
    pub max_connections: u32,
    #[serde(default = "d_flows")]
    pub max_udp_flows: u32,
    #[serde(default = "d_idle")]
    pub udp_idle_secs: u32,
    /// Iran, RAPTOR only: one parity datagram per N data datagrams; 0 = off.
    #[serde(default)]
    pub fec: u8,
    pub identity: Identity,
}
fn d_target() -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
}
fn d_conns() -> u32 {
    8192
}
fn d_flows() -> u32 {
    4096
}
fn d_idle() -> u32 {
    120
}

/// Port forwarding of a direct tunnel (`relay/NAME.toml`).
///
/// It has a file of its own: versions without this ability keep reading the tunnel's
/// file, and changes here never touch the tunnel's interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Relay {
    /// Iran: listening ports and their targets.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub forward: String,
    /// Iran: address the public listeners bind to; omitted = all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind: Option<IpAddr>,
    /// Foreign: target ports the peer may use; empty = none.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub allow_ports: String,
    /// Foreign: where forwarded traffic is delivered.
    pub target_host: IpAddr,
}
impl Default for Relay {
    fn default() -> Self {
        Self { forward: String::new(), bind: None, allow_ports: String::new(), target_host: d_target() }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tunnel {
    pub schema: u32,
    pub name: String,
    pub role: Role,
    pub transport: Transport,
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<Direct>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse: Option<Reverse>,
    /// Direct tunnels only.
    #[serde(skip)]
    pub relay: Relay,
    /// Iran half; in a file of its own (`power/NAME`), like `relay`.
    #[serde(skip)]
    pub power: Power,
    /// In files of their own (`options/NAME.toml`, `pool/NAME.list`).
    #[serde(skip)]
    pub options: Options,
}
fn d_true() -> bool {
    true
}

/// Names of tunnels. The interface has a shorter name of its own, see `Tunnel::iface`.
pub fn valid_name(n: &str) -> bool {
    (1..=32).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !n.starts_with('-')
        && !n.ends_with('-')
}
pub const NAME_RULE: &str = "invalid tunnel name (1-32 characters: letters, digits, - and _)";
/// Names that versions before 0.1.1 know; "tt-" in front of them fits an interface.
pub fn short_name(n: &str) -> bool {
    valid_name(n) && n.len() <= 12 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
/// The same name always leads to the same interface. Long names are cut and get a part
/// of their hash, so that two of them do not meet; the engine checks that they do not.
pub fn interface_of(name: &str) -> String {
    if short_name(name) {
        return format!("tt-{name}");
    }
    let h = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, name.as_bytes());
    let h: String = h.as_ref()[..3].iter().map(|b| format!("{b:02x}")).collect();
    let head: String = name.chars().take(4).collect::<String>().to_lowercase().replace('_', "-");
    // An underscore cannot occur in short names, so the two kinds never meet.
    format!("tt-{head}_{h}")
}

fn usable(ip: IpAddr) -> bool {
    let broadcast = matches!(ip, IpAddr::V4(a) if a.is_broadcast());
    !(ip.is_unspecified() || ip.is_multicast() || broadcast)
}

impl Tunnel {
    pub fn iface(&self) -> String {
        self.options.interface.clone().unwrap_or_else(|| interface_of(&self.name))
    }

    pub fn side(&self) -> Side {
        self.options.side(self.transport, self.role)
    }
    /// Bytes added per packet; a Spoof tunnel's shape decides its header.
    pub fn overhead(&self, key: bool) -> u32 {
        let base = self.transport.overhead(key);
        if self.transport == Transport::Spoof { base - 28 + self.options.spoof.method.front() as u32 } else { base }
    }
    /// The server end may leave the address of its client open.
    fn open_peer(&self) -> bool {
        self.transport.has_session() && self.options.learn_peer && self.side() == Side::Server
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema != SCHEMA {
            return Err(format!("unsupported config schema {}", self.schema));
        }
        if !valid_name(&self.name) {
            return Err(NAME_RULE.into());
        }
        self.options.validate(self)?;
        match (self.transport.is_direct(), &self.direct, &self.reverse) {
            (true, Some(d), None) => self.validate_direct(d),
            (false, None, Some(r)) => self.validate_reverse(r),
            _ => Err("transport and configuration section do not match".into()),
        }
    }

    fn validate_direct(&self, d: &Direct) -> Result<(), String> {
        let t = self.transport;
        for ip in d.local.iter().chain([&d.remote]) {
            if ip.is_unspecified() && *ip == d.remote && self.open_peer() && ip.is_ipv6() == t.outer_v6() {
                continue;
            }
            if !usable(*ip) || ip.is_loopback() {
                return Err(format!("{ip} is not a usable endpoint address"));
            }
            if ip.is_ipv6() != t.outer_v6() {
                let want = if t.outer_v6() { "IPv6" } else { "IPv4" };
                return Err(format!("{} needs {want} endpoints, got {ip}", t.name()));
            }
        }
        if d.local == Some(d.remote) {
            return Err("local and peer address are identical".into());
        }
        let a = d.address;
        if !usable(a.ip) || a.ip.is_loopback() || a.prefix == 0 {
            return Err(format!("{a} is not a usable tunnel address"));
        }
        if !t.carries(a.ip.is_ipv6()) {
            return Err(format!("{} cannot carry {a}", t.name()));
        }
        if d.peer_address == a.ip {
            return Err("tunnel address and peer tunnel address are identical".into());
        }
        if !a.contains(d.peer_address) {
            return Err(format!("peer tunnel address {} is outside {a}", d.peer_address));
        }
        if a.contains(d.remote) || d.routes.iter().any(|r| r.contains(d.remote)) {
            return Err("routing loop: the peer endpoint would be routed into the tunnel".into());
        }
        for r in &d.routes {
            if r.prefix == 0 {
                return Err("default routes are not managed by TITAN".into());
            }
            if r.network() != *r {
                return Err(format!("route {r} has host bits set"));
            }
            if !t.carries(r.ip.is_ipv6()) {
                return Err(format!("{} cannot carry route {r}", t.name()));
            }
            if r.ip.is_loopback() || r.ip.is_multicast() {
                return Err(format!("route {r} is not allowed"));
            }
        }
        if let Some(m) = d.mtu {
            let min = if t.inner_v6() { 1280 } else { 576 };
            if !(min..=9000).contains(&m) {
                return Err(format!("MTU must be between {min} and 9000"));
            }
        }
        if d.rate_limit.is_some_and(|r| !(1..=30_000).contains(&r)) {
            return Err("rate_limit must be 1-30000 Mbit/s or none".into());
        }
        if d.ttl == 0 {
            return Err("TTL must be between 1 and 255".into());
        }
        match (t, d.key) {
            (Transport::Gre | Transport::Gre6, _) => {}
            (Transport::Eoip | Transport::Icmp, Some(k)) if k <= 65535 => {}
            (Transport::Eoip | Transport::Icmp, _) => return Err("a tunnel ID (0-65535) is required".into()),
            (Transport::Vxlan | Transport::Geneve, Some(k)) if (1..1 << 24).contains(&k) => {}
            (Transport::Vxlan | Transport::Geneve, _) => return Err("a network ID (1-16777215) is required".into()),
            (_, None) => {}
            _ => return Err(format!("{} does not support a key", t.name())),
        }
        if t.paired() != d.wireguard.is_some() {
            return Err("this kind of tunnel and its keys do not match".into());
        }
        if d.wireguard.as_ref().is_some_and(|k| k.port == 0) {
            return Err("tunnel port must be between 1 and 65535".into());
        }
        if self.role == Role::Iran {
            self.mappings()?;
        } else if !usable(self.relay.target_host) {
            return Err(format!("{} is not a usable target", self.relay.target_host));
        }
        ports::parse_allow(&self.relay.allow_ports).map(drop)
    }

    fn validate_reverse(&self, r: &Reverse) -> Result<(), String> {
        if r.port == 0 {
            return Err("tunnel port must be between 1 and 65535".into());
        }
        if self.role == Role::Iran {
            let maps = self.mappings()?;
            if maps.iter().any(|m| m.listen == r.port && self.transport.occupies(m.udp)) {
                return Err(format!("forward port {} conflicts with the tunnel port", r.port));
            }
        } else {
            let s = r.server.ok_or("the Iran server address is required")?;
            if !usable(s) {
                return Err(format!("{s} is not a usable server address"));
            }
            if r.peer_fingerprint.is_none() {
                return Err("server identity missing; use a pairing token".into());
            }
            if !usable(r.target_host) {
                return Err(format!("{} is not a usable target", r.target_host));
            }
        }
        if let Some(a) = &r.allow_ports {
            ports::parse_allow(a)?;
        }
        if r.fec == 1 || r.fec > 32 || (r.fec > 0 && self.transport != Transport::Raptor) {
            return Err("fec must be 0 (off) or 2-32 and requires RAPTOR".into());
        }
        if !(1..=65536).contains(&r.max_connections)
            || !(1..=65536).contains(&r.max_udp_flows)
            || !(5..=3600).contains(&r.udp_idle_secs)
            || r.connections.is_some_and(|c| !(1..=64).contains(&c))
        {
            return Err("limit out of range".into());
        }
        Ok(())
    }

    /// What is forwarded, on the Iran side.
    pub fn forward(&self) -> &str {
        match &self.reverse {
            Some(r) => r.forward.as_deref().unwrap_or(""),
            None => &self.relay.forward,
        }
    }
    /// Target ports the peer may use, as stored.
    pub fn allow(&self) -> &str {
        match &self.reverse {
            Some(r) => r.allow_ports.as_deref().unwrap_or(""),
            None => &self.relay.allow_ports,
        }
    }
    pub fn target_host(&self) -> IpAddr {
        self.reverse.as_ref().map_or(self.relay.target_host, |r| r.target_host)
    }
    /// Do the two differ only in what is changed without a restart?
    pub fn same_but_ports(&self, o: &Self) -> bool {
        let mut c = self.clone();
        c.relay = o.relay.clone();
        if let (Some(a), Some(b)) = (&mut c.reverse, &o.reverse) {
            (a.forward, a.allow_ports) = (b.forward.clone(), b.allow_ports.clone());
        }
        c == *o && self.relay.bind == o.relay.bind
    }

    pub fn mappings(&self) -> Result<Vec<ports::Mapping>, String> {
        let spec = self.forward();
        if spec.trim().is_empty() {
            return Ok(vec![]); // every rule is switched off, or none exists yet
        }
        ports::parse(spec, self.transport.both())
    }

    /// Allowed target ports for display.
    pub fn allowed_ports(&self) -> String {
        match self.allow() {
            "" => "none".into(),
            ports::ANY => "any".into(),
            s => s.into(),
        }
    }
    /// For files written by 0.1.0-alpha.1, where a missing `allow_ports` meant any
    /// port: write that down, so that an upgrade does not cut off users.
    pub fn keep_open_ports(&mut self) -> bool {
        match &mut self.reverse {
            Some(r) if self.role == Role::Foreign && r.allow_ports.is_none() => {
                r.allow_ports = Some(ports::ANY.into());
                true
            }
            _ => false,
        }
    }

    /// Apply one `key=value` edit; the caller validates once all edits are in,
    /// so dependent settings can change together. Identity and pairing data are
    /// not editable.
    pub fn apply(&mut self, key: &str, value: &str) -> Result<(), String> {
        fn num<T: FromStr>(k: &str, v: &str) -> Result<T, String> {
            v.parse().map_err(|_| format!("invalid value '{v}' for {k}"))
        }
        let v = value.trim();
        if key == "mode" && self.role == Role::Iran && self.reverse.is_some() {
            self.power = v.parse()?;
            return Ok(());
        }
        let auto = v.is_empty() || v == "auto";
        let unknown = Err(format!("unknown setting '{key}' for {}", self.transport.name()));
        if let Some(d) = &mut self.direct {
            let iran = self.role == Role::Iran;
            let o = &mut self.options;
            match key {
                "tun_name" => o.interface = if auto { None } else { Some(v.into()) },
                "role" => o.side = if auto { None } else { Some(v.parse()?) },
                _ if self.transport.is_vip() && crate::options::Vip::KEYS.contains(&key) => {
                    o.vip.apply(self.transport, key, v)?;
                }
                "mode" if self.transport.is_vip() && v.parse::<Side>().is_ok() => o.side = Some(v.parse()?),
                "mode" => o.mode = if auto { Default::default() } else { v.parse()? },
                "workers" => o.workers = if auto { 0 } else { num(key, v)? },
                "busy_poll_us" => o.busy_poll_us = if auto || v == "off" { 0 } else { num(key, v)? },
                "gaming_src_idx" => o.source = if auto || v == "none" { 0 } else { num(key, v)? },
                "ip_pool" => o.pool = if v == "none" { vec![] } else { parse_pool(value)? },
                "socks_proxy" => {
                    o.socks = if auto || v == "none" {
                        None
                    } else {
                        let proxy = v.parse().map_err(|_| "socks_proxy must be ADDRESS:PORT".to_string())?;
                        Some(Socks { proxy, auth: o.socks.take().and_then(|s| s.auth) })
                    }
                }
                "socks_auth" => {
                    let Some(s) = &mut o.socks else { return Err("set socks_proxy first".into()) };
                    s.auth = match v {
                        "" | "none" => None,
                        // What is shown in its place: no change.
                        "set" if s.auth.is_some() => return Ok(()),
                        _ if !crate::plane::socks::valid_login(v) => {
                            return Err("socks_auth must be USER:PASSWORD, 1-255 characters each".into());
                        }
                        _ => Some(Secret(v.into())),
                    };
                }
                "proto_override" => o.protocol = if auto { 0 } else { num(key, v)? },
                "spoof_ips" => o.spoof.source_ips = crate::options::parse_spoof_ips(value)?,
                "peer_spoof_ips" => o.spoof.peer_ips = crate::options::parse_spoof_ips(value)?,
                "spoof_port" => o.spoof.source_port = if auto { 0 } else { num(key, v)? },
                "spoof_method" => o.spoof.method = if auto { Default::default() } else { v.parse()? },
                "nic" | "interface" => o.nic = if auto { None } else { Some(v.into()) },
                "error_correction" => o.error_correction = if auto { Default::default() } else { v.parse()? },
                "learn_peer" => o.learn_peer = num(key, v)?,
                "offload" => o.no_offload = !num::<bool>(key, v)?,
                "engine" => {
                    o.forwarder = v.parse()?;
                    o.flow_offload &= o.forwarder == crate::options::Forwarder::Nftables;
                }
                "flow_offload" => o.flow_offload = num(key, v)?,
                // Other common names for the same settings.
                "tun_ip" => {
                    let prefix = d.address.prefix;
                    d.address = if v.contains('/') { v.parse()? } else { Cidr { ip: num(key, v)?, prefix } };
                }
                "forward" if iran => self.relay.forward = if v == "none" { String::new() } else { v.into() },
                "bind" if iran => self.relay.bind = if auto { None } else { Some(num(key, v)?) },
                "allow_ports" if !iran => self.relay.allow_ports = ports::allow_value(v)?,
                "target_host" if !iran => self.relay.target_host = num(key, v)?,
                "remote" | "peer_ip" | "dst_ip" => {
                    d.remote =
                        if v.is_empty() || v == "any" { std::net::Ipv4Addr::UNSPECIFIED.into() } else { num(key, v)? }
                }
                "local" | "listen_ip" => d.local = if auto { None } else { Some(num(key, v)?) },
                "address" => d.address = v.parse()?,
                "peer_address" | "tun_peer_ip" => d.peer_address = num(key, v)?,
                "mtu" => d.mtu = if auto { None } else { Some(num(key, v)?) },
                "ttl" => d.ttl = num(key, v)?,
                "key" => d.key = if auto || v == "none" { None } else { Some(num(key, v)?) },
                "port" if d.wireguard.is_some() => {
                    let port = num(key, v)?;
                    d.wireguard.iter_mut().for_each(|k| k.port = port);
                }
                "mss_clamp" => d.mss_clamp = num(key, v)?,
                "rate_limit" => d.rate_limit = if auto || v == "none" { None } else { Some(num(key, v)?) },
                "routes" => {
                    d.routes = v
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != "none")
                        .map(Cidr::from_str)
                        .collect::<Result<_, _>>()?;
                }
                _ => return unknown,
            }
        } else if let Some(r) = &mut self.reverse {
            let iran = self.role == Role::Iran;
            match key {
                "port" => r.port = num(key, v)?,
                "forward" if iran => r.forward = Some(if v == "none" { String::new() } else { v.into() }),
                "bind" if iran => r.bind = if auto { None } else { Some(num(key, v)?) },
                "fec" if iran => r.fec = num(key, v)?,
                "server" if !iran => r.server = Some(num(key, v)?),
                "target_host" if !iran => r.target_host = num(key, v)?,
                "allow_ports" if !iran => {
                    r.allow_ports = Some(ports::allow_value(v)?);
                }
                "connections" if !iran => r.connections = if auto { None } else { Some(num(key, v)?) },
                "max_connections" => r.max_connections = num(key, v)?,
                "max_udp_flows" => r.max_udp_flows = num(key, v)?,
                "udp_idle_secs" => r.udp_idle_secs = num(key, v)?,
                _ => return unknown,
            }
        }
        Ok(())
    }

    /// Editable settings and their current values, for the Edit menu.
    pub fn settings(&self) -> Vec<(&'static str, String)> {
        fn opt<T: ToString>(o: &Option<T>, none: &str) -> String {
            o.as_ref().map_or_else(|| none.to_string(), T::to_string)
        }
        if let Some(d) = &self.direct {
            let routes: Vec<_> = d.routes.iter().map(Cidr::to_string).collect();
            let mut v = vec![
                ("remote", d.remote.to_string()),
                ("local", opt(&d.local, "auto")),
                ("address", d.address.to_string()),
                ("peer_address", d.peer_address.to_string()),
                ("mtu", opt(&d.mtu, "auto")),
                ("ttl", d.ttl.to_string()),
                ("mss_clamp", d.mss_clamp.to_string()),
                ("routes", if routes.is_empty() { "none".into() } else { routes.join(",") }),
            ];
            if let Some(k) = &d.wireguard {
                v.push(("port", k.port.to_string()));
            }
            if self.transport.keyed() {
                v.push(("key", opt(&d.key, "none")));
            }
            v.push(("rate_limit", opt(&d.rate_limit, "none")));
            if self.role == Role::Iran {
                v.push((
                    "forward",
                    if self.relay.forward.is_empty() { "none".into() } else { self.relay.forward.clone() },
                ));
                v.push(("bind", opt(&self.relay.bind, "auto")));
            } else {
                v.push(("target_host", self.relay.target_host.to_string()));
                v.push(("allow_ports", self.allowed_ports()));
            }
            if crate::catalog::Method::of(self.transport).is_some() {
                self.more_settings(&mut v);
            }
            return v;
        }
        let Some(r) = &self.reverse else { return vec![] };
        let mut v = vec![("port", r.port.to_string())];
        if self.role == Role::Iran {
            v.push(("forward", opt(&r.forward, "")));
            v.push(("bind", opt(&r.bind, "auto")));
            if self.transport == Transport::Raptor {
                v.push(("fec", r.fec.to_string()));
            }
        } else {
            v.push(("server", opt(&r.server, "")));
            v.push(("target_host", r.target_host.to_string()));
            v.push(("allow_ports", self.allowed_ports()));
            v.push(("connections", opt(&r.connections, "auto")));
        }
        v.push(("max_connections", r.max_connections.to_string()));
        v.push(("max_udp_flows", r.max_udp_flows.to_string()));
        v.push(("udp_idle_secs", r.udp_idle_secs.to_string()));
        if self.role == Role::Iran {
            v.push(("mode", self.power.name().into()));
        }
        v
    }
}

impl Tunnel {
    /// Settings of IP tunnels since 0.1.1, only those that do something here. Never the
    /// login of a proxy: only whether there is one.
    fn more_settings(&self, v: &mut Vec<(&'static str, String)>) {
        let o = &self.options;
        let text = |x: &Option<String>| x.clone().unwrap_or_else(|| "auto".into());
        let num = |n: u32, none: &str| if n == 0 { none.to_string() } else { n.to_string() };
        let t = self.transport;
        if !t.is_vip() {
            v.push(("mode", o.mode.name().into()));
        }
        if t != Transport::Ipip && t != Transport::Gre {
            v.push(("role", self.side().name().into()));
        }
        if t.is_vip() {
            o.vip.settings(t, v);
        }
        v.push(("tun_name", text(&o.interface)));
        v.push(("nic", text(&o.nic)));
        let pool: Vec<String> = o.pool.iter().map(ToString::to_string).collect();
        v.push(("ip_pool", if pool.is_empty() { "none".into() } else { pool.join(",") }));
        v.push(("gaming_src_idx", num(o.source.into(), "none")));
        v.push(("proto_override", num(o.protocol.into(), "auto")));
        if t.is_plane() {
            v.push(("workers", num(o.workers.into(), "auto")));
            v.push(("busy_poll_us", num(o.busy_poll_us, "off")));
            v.push(("offload", (!o.no_offload).to_string()));
        }
        if t == Transport::Udp || t == Transport::Spoof || t.is_vip() {
            v.push(("error_correction", o.error_correction.name().into()));
        }
        if t == Transport::Spoof {
            let list = |ips: &[std::net::Ipv4Addr]| ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
            v.push(("spoof_ips", list(&o.spoof.source_ips)));
            v.push(("peer_spoof_ips", list(&o.spoof.peer_ips)));
            v.push((
                "spoof_port",
                if o.spoof.source_port == 0 { "auto".into() } else { o.spoof.source_port.to_string() },
            ));
            v.push(("spoof_method", o.spoof.method.name().into()));
        }
        if t.has_session() && t != Transport::Spoof && self.side() == Side::Server {
            v.push(("learn_peer", o.learn_peer.to_string()));
        }
        if t == Transport::Udp && self.side() == Side::Client {
            v.push(("socks_proxy", o.socks.as_ref().map_or("none".into(), |s| s.proxy.to_string())));
            let login = o.socks.as_ref().is_some_and(|s| s.auth.is_some());
            v.push(("socks_auth", if login { "set" } else { "none" }.into()));
        }
        v.push(("engine", o.forwarder.name().into()));
        if self.role == Role::Iran && o.forwarder == crate::options::Forwarder::Nftables {
            v.push(("flow_offload", o.flow_offload.to_string()));
        }
    }
}

/// File name and reason.
pub type Broken = (String, String);

/// Replace a private file as a whole.
pub(crate) fn write(path: &Path, text: &str) -> Result<(), String> {
    let dir = path.parent().unwrap_or(Path::new("/"));
    let tmp = path.with_extension("tmp");
    let work = || -> std::io::Result<()> {
        fs::create_dir_all(dir)?;
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()
    };
    work().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot save configuration: {e}")
    })
}
pub(crate) fn gone(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

/// Directory of tunnel files.
#[derive(Clone, Debug)]
pub struct Store {
    pub dir: PathBuf,
}
impl Store {
    pub fn open(root: &Path) -> Result<Self, String> {
        let dir = root.join("tunnels");
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Self { dir })
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.toml"))
    }
    /// `relay/` beside `tunnels/`.
    fn relay_path(dir: &Path, name: &str) -> PathBuf {
        dir.parent().unwrap_or(dir).join("relay").join(format!("{name}.toml"))
    }
    fn power_path(dir: &Path, name: &str) -> PathBuf {
        dir.parent().unwrap_or(dir).join("power").join(name)
    }
    fn options_path(dir: &Path, name: &str) -> PathBuf {
        dir.parent().unwrap_or(dir).join("options").join(format!("{name}.toml"))
    }
    /// The list of source addresses; only TITAN decides where it is.
    fn pool_path(dir: &Path, name: &str) -> PathBuf {
        dir.parent().unwrap_or(dir).join("pool").join(format!("{name}.list"))
    }
    pub fn save(&self, t: &Tunnel) -> Result<(), String> {
        t.validate()?;
        let (options, pool) = (Self::options_path(&self.dir, &t.name), Self::pool_path(&self.dir, &t.name));
        if t.options.pool.is_empty() {
            gone(&pool)?
        } else {
            write(&pool, &pool_text(&t.options.pool))?
        }
        if (Options { pool: vec![], ..t.options.clone() }) == Options::default() {
            gone(&options)?;
        } else {
            write(&options, &toml::to_string(&t.options).map_err(|e| e.to_string())?)?;
        }
        let text = |v: Result<String, toml::ser::Error>| v.map_err(|e| e.to_string());
        let relay = Self::relay_path(&self.dir, &t.name);
        if t.direct.is_some() && t.relay != Relay::default() {
            write(&relay, &text(toml::to_string(&t.relay))?)?;
        } else {
            gone(&relay)?;
        }
        let power = Self::power_path(&self.dir, &t.name);
        if t.power == Power::Normal {
            gone(&power)?
        } else {
            write(&power, t.power.name())?
        }
        write(&self.path(&t.name), &text(toml::to_string(t))?)
    }
    pub fn remove(&self, name: &str) -> Result<(), String> {
        gone(&Self::relay_path(&self.dir, name))?;
        gone(&Self::power_path(&self.dir, name))?;
        gone(&Self::options_path(&self.dir, name))?;
        gone(&Self::pool_path(&self.dir, name))?;
        gone(&self.path(name))
    }
    pub fn load_file(path: &Path) -> Result<Tunnel, String> {
        let meta = fs::metadata(path).map_err(|e| e.to_string())?;
        if meta.len() > 256 * 1024 {
            return Err("configuration file too large".into());
        }
        let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
        // TOML errors quote the offending line, which could be a secret.
        let mut t: Tunnel = toml::from_str(&text).map_err(|e| e.message().to_string())?;
        if t.direct.is_some()
            && let Some(dir) = path.parent()
        {
            t.relay = match fs::read_to_string(Self::relay_path(dir, &t.name)) {
                Ok(s) => toml::from_str(&s).map_err(|e| format!("port forwarding: {}", e.message()))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Relay::default(),
                Err(e) => return Err(e.to_string()),
            };
        }
        if let Some(dir) = path.parent() {
            // Speed only: a damaged file must not stop the tunnel.
            let p = fs::read_to_string(Self::power_path(dir, &t.name));
            t.power = p.ok().and_then(|p| p.trim().parse().ok()).unwrap_or_default();
            let read = |p: PathBuf| match fs::read_to_string(p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                r => r.map(Some).map_err(|e| e.to_string()),
            };
            if let Some(s) = read(Self::options_path(dir, &t.name))? {
                t.options = toml::from_str(&s).map_err(|e| format!("options: {}", e.message()))?;
            }
            if let Some(s) = read(Self::pool_path(dir, &t.name))? {
                t.options.pool = parse_pool(&s).map_err(|e| format!("IP pool: {e}"))?;
            }
        }
        t.validate()?;
        if path.file_stem().and_then(|s| s.to_str()) != Some(t.name.as_str()) {
            return Err("file name does not match the tunnel name".into());
        }
        Ok(t)
    }
    /// All tunnels; broken files are reported, never silently dropped.
    pub fn load(&self) -> Result<Vec<Result<Tunnel, Broken>>, String> {
        let mut out = Vec::new();
        for e in fs::read_dir(&self.dir).map_err(|e| e.to_string())? {
            let p = e.map_err(|e| e.to_string())?.path();
            if p.extension().is_some_and(|x| x == "toml") {
                out.push(Self::load_file(&p).map_err(|e| (p.display().to_string(), e)));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    pub fn direct(t: Transport, local: &str, remote: &str, addr: &str, peer: &str) -> Tunnel {
        Tunnel {
            schema: SCHEMA,
            name: "x-1".into(),
            role: Role::Iran,
            transport: t,
            enabled: true,
            direct: Some(Direct {
                local: Some(local.parse().unwrap()),
                remote: remote.parse().unwrap(),
                address: addr.parse().unwrap(),
                peer_address: peer.parse().unwrap(),
                mtu: None,
                ttl: 64,
                key: None,
                mss_clamp: false,
                routes: vec![],
                rate_limit: None,
                wireguard: None,
            }),
            reverse: None,
            relay: Relay::default(),
            power: Power::Normal,
            options: Options::default(),
        }
    }
    /// 0.1.0-alpha.2 must be able to read the tunnel's own file after a return to it.
    #[test]
    fn forwarding_of_direct_tunnels_is_kept_apart() {
        let root = std::env::temp_dir().join(format!("titan-relay-{}", std::process::id()));
        let s = Store::open(&root).unwrap();
        let mut t = direct(Transport::Gre, "192.0.2.1", "192.0.2.2", "10.9.0.1/30", "10.9.0.2");
        s.save(&t).unwrap();
        let before = fs::read_to_string(s.path("x-1")).unwrap();
        t.apply("forward", "8443=443/both").unwrap();
        assert!(t.apply("allow_ports", "443").is_err(), "belongs to the foreign half");
        s.save(&t).unwrap();
        assert_eq!(fs::read_to_string(s.path("x-1")).unwrap(), before);
        assert_eq!(Store::load_file(&s.path("x-1")).unwrap(), t);
        assert_eq!(t.mappings().unwrap().len(), 2);
        assert!(t.apply("forward", "0").and_then(|()| t.validate()).is_err());
        s.remove("x-1").unwrap();
        assert!(!Store::relay_path(&s.dir, "x-1").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn spoof_settings_are_editable() {
        let mut t = direct(Transport::Spoof, "192.0.2.1", "192.0.2.2", "10.9.0.1/30", "10.9.0.2");
        t.apply("spoof_ips", "198.51.100.1,198.51.100.2").unwrap();
        t.apply("peer_spoof_ips", "203.0.113.9").unwrap();
        t.apply("spoof_port", "443").unwrap();
        t.apply("spoof_method", "tcp").unwrap();
        assert!(t.apply("spoof_method", "dns").is_err());
        let shown: std::collections::HashMap<_, _> = t.settings().into_iter().collect();
        assert_eq!(shown["spoof_ips"], "198.51.100.1,198.51.100.2");
        assert_eq!(shown["peer_spoof_ips"], "203.0.113.9");
        assert_eq!(shown["spoof_port"], "443");
        assert_eq!(shown["spoof_method"], "tcp");
        assert_eq!(t.overhead(false), 40 + 32);
        assert_eq!("spoof".parse::<Transport>().unwrap(), Transport::Spoof);
        assert_eq!(Transport::Spoof.name(), "spoof");
    }
    #[test]
    fn names() {
        for n in ["gre-1", "a", "tcp-12"] {
            assert!(valid_name(n));
        }
        for n in ["", "-a", "a-", "a/b", "../x", "a b", "x;y", "a.b", "é", &"a".repeat(33)] {
            assert!(!valid_name(n), "{n}");
        }
        // Interfaces of old names stay as they are; new ones fit and do not meet.
        assert_eq!(interface_of("gre-1"), "tt-gre-1");
        let all = ["gre_1", "GRE-1", "Gre-1", "a-long-name-of-32-characters-aaaa", "a-long-name-of-32-characters-aaab"];
        let mut seen: Vec<_> = all.iter().map(|n| interface_of(n)).collect();
        assert!(seen.iter().all(|i| i.len() <= 15 && crate::options::valid_interface(i)), "{seen:?}");
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), all.len());
    }
    #[test]
    fn target_ports_are_denied_unless_allowed() {
        let text = |allow: &str| {
            format!(
                "schema = 1\nname = \"tcp-1\"\nrole = \"foreign\"\ntransport = \"tcp\"\n[reverse]\nport = 7000\n\
                 server = \"192.0.2.1\"\npeer_fingerprint = \"x\"\n{allow}[reverse.identity]\ncert = \"\"\nkey = \"\"\n"
            )
        };
        let mut t: Tunnel = toml::from_str(&text("")).unwrap();
        t.validate().unwrap();
        assert_eq!(t.allowed_ports(), "none");
        assert!(t.keep_open_ports() && !t.keep_open_ports());
        assert_eq!(t.allowed_ports(), "any");
        t.validate().unwrap();
        for (v, shown) in [("443,8443", "443,8443"), ("none", "none"), ("any", "any"), ("", "none")] {
            t.apply("allow_ports", v).unwrap();
            assert_eq!(t.allowed_ports(), shown);
            // Never written as "omitted": 0.1.0-alpha.1 would read that as any port.
            assert!(t.reverse.as_ref().unwrap().allow_ports.is_some());
        }
        let mut limited: Tunnel = toml::from_str(&text("allow_ports = \"\"\n")).unwrap();
        assert!(!limited.keep_open_ports());
        assert_eq!(limited.allowed_ports(), "none");
    }
    #[test]
    fn cidr_math() {
        let c = |s: &str| s.parse::<Cidr>().unwrap();
        assert!(c("10.0.0.0/8").overlaps(&c("10.1.2.0/30")));
        assert!(!c("10.0.0.0/30").overlaps(&c("10.0.0.4/30")));
        assert!(c("0.0.0.0/0").contains("8.8.8.8".parse().unwrap()));
        assert!(!c("0.0.0.0/0").contains("::1".parse().unwrap()));
        assert_eq!(c("10.1.2.3/24").network(), c("10.1.2.0/24"));
        assert_eq!(c("1.2.3.4/0").network(), c("0.0.0.0/0"));
        assert_eq!(c("::1/0").network(), c("::/0"));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
    }
    #[test]
    fn family_and_loop_checks() {
        let ok = direct(Transport::Gre, "192.0.2.1", "192.0.2.2", "10.9.0.1/30", "10.9.0.2");
        ok.validate().unwrap();
        let bad = [
            direct(Transport::Gre6, "192.0.2.1", "192.0.2.2", "10.9.0.1/30", "10.9.0.2"),
            direct(Transport::Ipip, "192.0.2.1", "192.0.2.2", "fd00::1/126", "fd00::2"),
            direct(Transport::Ip6ip4, "192.0.2.1", "192.0.2.2", "10.9.0.1/30", "10.9.0.2"),
            direct(Transport::Gre, "192.0.2.1", "192.0.2.1", "10.9.0.1/30", "10.9.0.2"),
            direct(Transport::Gre, "192.0.2.1", "192.0.2.2", "192.0.2.9/24", "192.0.2.10"),
            direct(Transport::Gre, "192.0.2.1", "192.0.2.2", "10.9.0.1/30", "10.9.0.9"),
            direct(Transport::Gre, "192.0.2.1", "192.0.2.2", "10.9.0.1/30", "10.9.0.1"),
            direct(Transport::Eoip, "192.0.2.1", "192.0.2.2", "10.9.0.1/30", "10.9.0.2"),
        ];
        for b in bad {
            assert!(b.validate().is_err(), "{b:?}");
        }
    }
    #[test]
    fn edits_are_validated() {
        let mut t = direct(Transport::Gre, "192.0.2.1", "192.0.2.2", "10.9.0.1/30", "10.9.0.2");
        t.apply("mtu", "1400").unwrap();
        t.apply("routes", "10.50.0.0/16").unwrap();
        t.validate().unwrap();
        for (k, v) in [
            ("mtu", "100"),
            ("ttl", "0"),
            ("routes", "0.0.0.0/0"),
            ("routes", "192.0.2.0/24"),
            ("name", "x"),
            ("routes", "10.50.0.1/16"),
        ] {
            let mut c = t.clone();
            assert!(c.apply(k, v).and_then(|()| c.validate()).is_err(), "{k}={v}");
        }
    }
    #[test]
    fn store_roundtrip_is_private_and_strict() {
        let root = std::env::temp_dir().join(format!("titan-test-{}", std::process::id()));
        let s = Store::open(&root).unwrap();
        let t = direct(Transport::Gre, "192.0.2.1", "192.0.2.2", "10.9.0.1/30", "10.9.0.2");
        s.save(&t).unwrap();
        assert_eq!(s.load().unwrap()[0].as_ref().unwrap(), &t);
        let mode = fs::metadata(s.path("x-1")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::write(s.path("evil"), "schema=1\nunknown=2").unwrap();
        assert_eq!(s.load().unwrap().iter().filter(|r| r.is_err()).count(), 1);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn secrets_are_redacted() {
        assert!(!format!("{:?}", Secret("hunter2".into())).contains("hunter2"));
    }
}
