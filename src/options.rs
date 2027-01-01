//! Settings of IP tunnels that versions before 0.1.1 do not know.
//!
//! They live in files of their own (`options/NAME.toml`, `pool/NAME.list`), so that the
//! tunnel's file keeps its format and an older version can still read it.
use crate::config::{Role, Secret, Transport, Tunnel};
use crate::plane::shape::Shape;
use crate::status::Level;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

/// Which end waits and which one calls. Says nothing about where the server stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    /// Receiver: waits for the other end.
    Server,
    /// Sender: starts the session.
    Client,
}
impl Side {
    pub fn name(self) -> &'static str {
        if self == Self::Server { "server" } else { "client" }
    }
}
impl FromStr for Side {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "server" | "receiver" => Ok(Self::Server),
            "client" | "sender" => Ok(Self::Client),
            _ => Err("role must be server or client".into()),
        }
    }
}

/// What a tunnel is tuned for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    #[default]
    Throughput,
    Gaming,
    ThroughputGaming,
}
impl Profile {
    pub const ALL: [(Self, &'static str); 3] =
        [(Self::Throughput, "throughput"), (Self::Gaming, "gaming"), (Self::ThroughputGaming, "throughput-gaming")];
    pub fn name(self) -> &'static str {
        Self::ALL[self as usize].1
    }
}
impl FromStr for Profile {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL
            .iter()
            .find(|(_, n)| *n == s)
            .map(|(p, _)| *p)
            .ok_or_else(|| "mode must be throughput, gaming or throughput-gaming".into())
    }
}

/// Repair of packets that get lost between the servers (TITAN UDP and VIP).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Correction {
    /// As much as the other end misses; nothing on a clean line.
    #[default]
    Auto,
    Off,
    /// Never less than two packets for ten.
    Strong,
}
impl Correction {
    pub const ALL: [(Self, &'static str); 3] = [(Self::Auto, "auto"), (Self::Off, "off"), (Self::Strong, "strong")];
    pub fn name(self) -> &'static str {
        Self::ALL[self as usize].1
    }
}
impl FromStr for Correction {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        choice(&Self::ALL, "error_correction", s)
    }
}

/// Who forwards the public ports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Forwarder {
    /// TITAN's own gateway: every method, loopback services, per-port access control.
    #[default]
    Titan,
    /// The kernel's packet filter: TCP and UDP, no process in between.
    Nftables,
    /// An installed HAProxy: TCP only.
    Haproxy,
}
impl Forwarder {
    pub const ALL: [(Self, &'static str); 3] =
        [(Self::Titan, "titan"), (Self::Nftables, "nftables"), (Self::Haproxy, "haproxy")];
    pub fn name(self) -> &'static str {
        Self::ALL[self as usize].1
    }
}
impl FromStr for Forwarder {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL
            .iter()
            .find(|(_, n)| *n == s)
            .map(|(p, _)| *p)
            .ok_or_else(|| "engine must be titan, nftables or haproxy".into())
    }
}

/// A SOCKS5 server between the client and the other end.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Socks {
    /// `ADDRESS:PORT`
    pub proxy: std::net::SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Secret>,
}
impl fmt::Debug for Socks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.proxy, if self.auth.is_some() { " (with a login)" } else { "" })
    }
}

/// How a VIP tunnel uses this server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TuningProfile {
    #[default]
    Balanced,
    /// All that this server has.
    Fast,
    /// Short queues, every packet at once.
    Latency,
    /// One worker and little memory.
    Resource,
}
impl TuningProfile {
    pub const ALL: [(Self, &'static str); 4] =
        [(Self::Balanced, "balanced"), (Self::Fast, "fast"), (Self::Latency, "latency"), (Self::Resource, "resource")];
    pub fn name(self) -> &'static str {
        Self::ALL[self as usize].1
    }
}

/// Cipher of a VIP tunnel. All of them are standard ones with 128 bits or more.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Algorithm {
    #[default]
    #[serde(rename = "aes-256-gcm")]
    Aes256,
    #[serde(rename = "chacha20-poly1305")]
    ChaCha20,
    #[serde(rename = "aes-128-gcm")]
    Aes128,
}
impl Algorithm {
    pub const ALL: [(Self, &'static str); 3] =
        [(Self::Aes256, "aes-256-gcm"), (Self::ChaCha20, "chacha20-poly1305"), (Self::Aes128, "aes-128-gcm")];
    pub fn name(self) -> &'static str {
        Self::ALL[self as usize].1
    }
}

fn choice<T: Copy>(all: &[(T, &'static str)], key: &str, v: &str) -> Result<T, String> {
    all.iter().find(|x| x.1 == v).map(|x| x.0).ok_or_else(|| {
        let names: Vec<_> = all.iter().map(|x| x.1).collect();
        format!("{key} must be one of: {}", names.join(", "))
    })
}

/// Settings of VIP tunnels.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Vip {
    /// Off: the content can be read on the way, but every packet still proves where it is from.
    pub enable_encryption: bool,
    pub algorithm: Algorithm,
    /// A secret of the administrator that is mixed with the one made at pairing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psk: Option<Secret>,
    /// PBKDF2 rounds for that secret.
    pub kdf_iterations: u32,
    /// 0 = usual: the client sends 8 (echo request), the server 0 (echo reply).
    pub icmp_type: u8,
    pub icmp_code: u8,
    /// Inside the tunnel: answers the health checks and takes forwarded connections.
    pub health_port: u16,
    /// Seconds.
    pub heartbeat_interval: u32,
    pub heartbeat_timeout: u32,
    pub auto_reconnect: bool,
    /// Let TITAN choose what is left at 0.
    pub auto_tuning: bool,
    pub tuning_profile: TuningProfile,
    pub batch_size: u16,
    pub so_sndbuf: u32,
    pub so_rcvbuf: u32,
    pub log_level: Level,
}
impl Default for Vip {
    fn default() -> Self {
        Self {
            enable_encryption: true,
            algorithm: Algorithm::default(),
            psk: None,
            kdf_iterations: 100_000,
            icmp_type: 0,
            icmp_code: 0,
            health_port: 1234,
            heartbeat_interval: 10,
            heartbeat_timeout: 25,
            auto_reconnect: true,
            auto_tuning: true,
            tuning_profile: TuningProfile::default(),
            batch_size: 2048,
            so_sndbuf: 0,
            so_rcvbuf: 0,
            log_level: Level::default(),
        }
    }
}
impl fmt::Debug for Vip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Vip { .. }")
    }
}
impl Vip {
    /// Without these the two ends do not understand each other.
    pub const SHARED: [&'static str; 7] =
        ["enable_encryption", "algorithm", "psk", "kdf_iterations", "icmp_type", "icmp_code", "health_port"];
    pub const KEYS: [&'static str; 16] = [
        "enable_encryption",
        "algorithm",
        "psk",
        "kdf_iterations",
        "icmp_type",
        "icmp_code",
        "health_port",
        "heartbeat_interval",
        "heartbeat_timeout",
        "auto_reconnect",
        "auto_tuning",
        "tuning_profile",
        "batch_size",
        "so_sndbuf",
        "so_rcvbuf",
        "log_level",
    ];
    pub fn apply(&mut self, t: Transport, key: &str, v: &str) -> Result<(), String> {
        fn num<T: FromStr>(k: &str, v: &str) -> Result<T, String> {
            v.parse().map_err(|_| format!("invalid value '{v}' for {k}"))
        }
        let d = Self::default();
        let auto = v.is_empty() || v == "auto";
        if key.starts_with("icmp_") && t != Transport::VipIcmp {
            return Err(format!("{key} belongs to the ICMP profile"));
        }
        match key {
            "enable_encryption" => self.enable_encryption = num(key, v)?,
            "algorithm" => self.algorithm = choice(&Algorithm::ALL, key, v)?,
            "psk" => match v {
                "" | "auto" | "none" => self.psk = None,
                // What is shown in its place: no change.
                "set" if self.psk.is_some() => {}
                _ => self.psk = Some(Secret(v.into())),
            },
            "kdf_iterations" => self.kdf_iterations = if auto { d.kdf_iterations } else { num(key, v)? },
            "icmp_type" => self.icmp_type = if auto { 0 } else { num(key, v)? },
            "icmp_code" => self.icmp_code = if auto { 0 } else { num(key, v)? },
            "health_port" => self.health_port = if auto { d.health_port } else { num(key, v)? },
            "heartbeat_interval" => self.heartbeat_interval = if auto { d.heartbeat_interval } else { num(key, v)? },
            "heartbeat_timeout" => self.heartbeat_timeout = if auto { d.heartbeat_timeout } else { num(key, v)? },
            "auto_reconnect" => self.auto_reconnect = num(key, v)?,
            "auto_tuning" => self.auto_tuning = num(key, v)?,
            "tuning_profile" => self.tuning_profile = choice(&TuningProfile::ALL, key, v)?,
            "batch_size" => self.batch_size = if auto { d.batch_size } else { num(key, v)? },
            "so_sndbuf" => self.so_sndbuf = if auto { 0 } else { num(key, v)? },
            "so_rcvbuf" => self.so_rcvbuf = if auto { 0 } else { num(key, v)? },
            "log_level" => self.log_level = choice(&Level::ALL, key, v)?,
            _ => return Err(format!("unknown setting '{key}'")),
        }
        Ok(())
    }
    /// The secret itself is never shown: only whether there is one.
    pub fn settings(&self, t: Transport, v: &mut Vec<(&'static str, String)>) {
        v.push(("enable_encryption", self.enable_encryption.to_string()));
        v.push(("algorithm", self.algorithm.name().into()));
        v.push(("psk", if self.psk.is_some() { "set" } else { "auto" }.into()));
        v.push(("kdf_iterations", self.kdf_iterations.to_string()));
        if t == Transport::VipIcmp {
            v.push(("icmp_type", self.icmp_type.to_string()));
            v.push(("icmp_code", self.icmp_code.to_string()));
        }
        v.push(("health_port", self.health_port.to_string()));
        v.push(("heartbeat_interval", self.heartbeat_interval.to_string()));
        v.push(("heartbeat_timeout", self.heartbeat_timeout.to_string()));
        v.push(("auto_reconnect", self.auto_reconnect.to_string()));
        v.push(("auto_tuning", self.auto_tuning.to_string()));
        v.push(("tuning_profile", self.tuning_profile.name().into()));
        v.push(("batch_size", self.batch_size.to_string()));
        v.push(("so_sndbuf", self.so_sndbuf.to_string()));
        v.push(("so_rcvbuf", self.so_rcvbuf.to_string()));
        v.push(("log_level", self.log_level.name().into()));
    }
    fn validate(&self) -> Result<(), String> {
        let within = |k: &str, v: u32, a: u32, b: u32| {
            if (a..=b).contains(&v) { Ok(()) } else { Err(format!("{k} must be {a} to {b}")) }
        };
        within("health_port", self.health_port.into(), 1, 65535)?;
        within("heartbeat_interval", self.heartbeat_interval, 1, 300)?;
        within("heartbeat_timeout", self.heartbeat_timeout, 3, 900)?;
        if self.heartbeat_timeout < 2 * self.heartbeat_interval {
            return Err("heartbeat_timeout must be at least twice heartbeat_interval".into());
        }
        within("batch_size", self.batch_size.into(), 1, 4096)?;
        within("kdf_iterations", self.kdf_iterations, 10_000, 1_000_000)?;
        for (k, v) in [("so_sndbuf", self.so_sndbuf), ("so_rcvbuf", self.so_rcvbuf)] {
            if v != 0 {
                within(k, v, 65_536, 256 << 20).map_err(|e| format!("{e}, or 0 (automatic)"))?;
            }
        }
        if self.psk.as_ref().is_some_and(|p| !(16..=256).contains(&p.0.len()) || p.0.chars().any(char::is_control)) {
            return Err("psk must have 16 to 256 characters; 32 random bytes as base64 are a good choice".into());
        }
        // Types with a meaning for the kernel or for routers on the way stay theirs.
        if !matches!(self.icmp_type, 0 | 8 | 13 | 14 | 15 | 16) && self.icmp_type < 41 {
            return Err(format!(
                "icmp_type {} changes routes or reports errors; choose 0, 8, 13-16 or 41-255",
                self.icmp_type
            ));
        }
        Ok(())
    }
}

/// Settings of a Spoof tunnel: the addresses each end claims, as in spoof-tunnel.
///
/// Both servers must be able to send packets with a forged source address, and each
/// must know the addresses the other claims: what one end puts in `source_ips`, the
/// other puts in `peer_ips`. Several addresses are used in turn, one per packet.
/// The shape of a Spoof packet: which header stands between the forged IPv4 header and
/// the sealed part. Both ends must use the same one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpoofMethod {
    /// UDP datagrams. The default, and what older tunnels have.
    #[default]
    Udp,
    /// Looks like a connection: a TCP header, PSH and ACK, no handshake.
    Tcp,
    /// Looks like ping: an ICMP echo message.
    Icmp,
    /// Looks like an IPIP tunnel: nothing between the headers.
    Ipip,
    /// Looks like a GRE session.
    Gre,
    /// Looks like IPsec ESP: a security parameter index and a number.
    Esp,
}
impl SpoofMethod {
    pub const ALL: [(Self, &'static str); 6] = [
        (Self::Udp, "udp"),
        (Self::Tcp, "tcp"),
        (Self::Icmp, "icmp"),
        (Self::Ipip, "ipip"),
        (Self::Gre, "gre"),
        (Self::Esp, "esp"),
    ];
    pub fn name(self) -> &'static str {
        Self::ALL[self as usize].1
    }
    /// The number in the IPv4 header, unless proto_override says another.
    pub fn protocol(self) -> u8 {
        match self {
            Self::Udp => 17,
            Self::Tcp => 6,
            Self::Icmp => 1,
            Self::Ipip => 4,
            Self::Gre => 47,
            Self::Esp => 50,
        }
    }
    /// Bytes of IPv4 and method header before the sealed part.
    pub fn front(self) -> usize {
        match self {
            Self::Udp | Self::Icmp | Self::Esp => 28,
            Self::Tcp => 40,
            Self::Ipip => 20,
            Self::Gre => 24,
        }
    }
    /// Whether the shape has ports; only then spoof_port is a port on the wire.
    pub fn ports(self) -> bool {
        matches!(self, Self::Udp | Self::Tcp)
    }
}
impl FromStr for SpoofMethod {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        // The names of the specification this follows, for those who know them.
        let s = match s {
            "zura" => "udp",
            "rawtcp" | "raw-tcp" => "tcp",
            "ip-in-ip" => "ipip",
            x => x,
        };
        choice(&Self::ALL, "spoof_method", s)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Spoof {
    /// Source addresses this end forges, in turn.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_ips: Vec<Ipv4Addr>,
    /// Forged source addresses of the other end; packets from anywhere else are dropped.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub peer_ips: Vec<Ipv4Addr>,
    /// Source port of the forged packets; 0 = the tunnel port. Without ports it is
    /// still the seed of the ESP index and the ICMP identifier.
    #[serde(skip_serializing_if = "is_default")]
    pub source_port: u16,
    /// The shape of the packets; omitted = UDP, as before.
    #[serde(skip_serializing_if = "is_default")]
    pub method: SpoofMethod,
}
/// Most forged addresses of one end; the packet filter names each of them.
pub const MAX_SPOOF_IPS: usize = 64;
/// The list as people type it: separated by commas or blanks, `#` starts a remark.
pub fn parse_spoof_ips(text: &str) -> Result<Vec<Ipv4Addr>, String> {
    let mut v: Vec<Ipv4Addr> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        for w in line.split([',', ' ', '\t', ';']).filter(|w| !w.is_empty() && *w != "none") {
            let ip: Ipv4Addr = w.parse().map_err(|_| format!("'{w}' is not an IPv4 address"))?;
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
                return Err(format!("{ip} cannot be a forged source address"));
            }
            if v.contains(&ip) {
                return Err(format!("{ip} is in the list twice"));
            }
            v.push(ip);
        }
    }
    if v.len() > MAX_SPOOF_IPS {
        return Err(format!("at most {MAX_SPOOF_IPS} forged addresses of one end"));
    }
    Ok(v)
}
impl Spoof {
    fn validate(&self) -> Result<(), String> {
        for (key, ips) in [("spoof_ips", &self.source_ips), ("peer_spoof_ips", &self.peer_ips)] {
            if ips.is_empty() {
                return Err(format!(
                    "Spoof needs {key}: the forged source addresses of {} end, comma separated",
                    if key == "spoof_ips" { "this" } else { "the other" }
                ));
            }
            // The same rules as the parser, for addresses that came from a file.
            let text = ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
            if parse_spoof_ips(&text)? != *ips {
                return Err(format!("{key} holds an address that cannot be forged"));
            }
        }
        Ok(())
    }
}

pub const MAX_WORKERS: u16 = 128;
pub const MAX_BUSY_POLL: u32 = 100_000;
pub const MAX_POOL: usize = 1024;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Options {
    /// Name of the interface; omitted = made from the tunnel's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Omitted = Iran is the client, as the ICMP tunnels of older versions have it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub side: Option<Side>,
    #[serde(skip_serializing_if = "is_default")]
    pub mode: Profile,
    /// 0 = automatic.
    #[serde(skip_serializing_if = "is_default")]
    pub workers: u16,
    /// 0 = off.
    #[serde(skip_serializing_if = "is_default")]
    pub busy_poll_us: u32,
    /// Which address of the pool is the source: 1 = the first; 0 = not chosen.
    #[serde(skip_serializing_if = "is_default")]
    pub source: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socks: Option<Socks>,
    /// 0 = the method's own.
    #[serde(skip_serializing_if = "is_default")]
    pub protocol: u8,
    /// Network interface towards the other server; omitted = the routing table decides.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nic: Option<String>,
    /// Server: follow the client to a new address once it has proven who it is.
    #[serde(skip_serializing_if = "is_default")]
    pub learn_peer: bool,
    /// Hand the kernel large packets where it can take them.
    #[serde(skip_serializing_if = "is_default")]
    pub no_offload: bool,
    #[serde(skip_serializing_if = "is_default")]
    pub forwarder: Forwarder,
    /// nftables: forwarded connections skip most of the network stack.
    #[serde(skip_serializing_if = "is_default")]
    pub flow_offload: bool,
    #[serde(skip_serializing_if = "is_default")]
    pub error_correction: Correction,
    /// Settings of the VIP profiles.
    #[serde(skip_serializing_if = "is_default")]
    pub vip: Vip,
    /// Settings of a Spoof tunnel.
    #[serde(skip_serializing_if = "is_default")]
    pub spoof: Spoof,
    /// Own addresses of this server that may be the source. In a list of its own.
    #[serde(skip)]
    pub pool: Vec<IpAddr>,
}
fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

/// The number that stands for a method in the IP header.
pub fn protocol(t: Transport) -> Option<u8> {
    Some(match t {
        Transport::Udp | Transport::VipUdp | Transport::Spoof => 17,
        Transport::Rawtcp | Transport::VipTcp => 6,
        Transport::Esp => 50,
        Transport::Ipip | Transport::VipIpip => 4,
        Transport::Gre | Transport::VipGre => 47,
        Transport::Icmp | Transport::VipIcmp => 1,
        Transport::VipBip => 58,
        _ => return t.shape().map(Shape::protocol),
    })
}

/// Names of interfaces as the kernel takes them, without anything a shell, a path or
/// another configuration file would treat specially.
pub fn valid_interface(n: &str) -> bool {
    (1..=15).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !n.starts_with(['-', '.'])
        && n != "all"
        && n != "default"
}

/// The list as people type it: one address per line, or separated by commas or blanks.
/// `#` starts a remark.
pub fn parse_pool(text: &str) -> Result<Vec<IpAddr>, String> {
    let mut v: Vec<IpAddr> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        for w in line.split([',', ' ', '\t', ';']).filter(|w| !w.is_empty()) {
            let ip: IpAddr = w.parse().map_err(|_| format!("'{w}' is not an IP address"))?;
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
                return Err(format!("{ip} cannot be the source address of a tunnel"));
            }
            if v.contains(&ip) {
                return Err(format!("{ip} is in the list twice"));
            }
            v.push(ip);
        }
    }
    if v.len() > MAX_POOL {
        return Err(format!("a pool has at most {MAX_POOL} addresses"));
    }
    Ok(v)
}
pub fn pool_text(p: &[IpAddr]) -> String {
    p.iter().map(|a| format!("{a}\n")).collect()
}

impl Options {
    /// VIP: Iran waits unless it is said otherwise. Direct: the foreign server does.
    pub fn side(&self, t: Transport, role: Role) -> Side {
        self.side.unwrap_or(if (role == Role::Iran) == t.is_vip() { Side::Server } else { Side::Client })
    }

    /// What does not depend on this server's addresses and interfaces.
    pub fn validate(&self, t: &Tunnel) -> Result<(), String> {
        let k = t.transport;
        let userspace = k.is_plane();
        let session = k.has_session();
        let name = crate::catalog::display(k);
        if !k.is_direct() {
            // Reverse tunnels have settings of their own.
            return if *self == Self::default() {
                Ok(())
            } else {
                Err(format!("{name} is a reverse tunnel: these settings belong to IP tunnels"))
            };
        }
        if crate::catalog::Method::of(k).is_none() && *self != Self::default() {
            return Err(format!("{name} is a tunnel of an older version and does not have these settings"));
        }
        if k.is_vip() {
            if self.mode != Profile::default() {
                return Err("a VIP tunnel is tuned with tuning_profile".into());
            }
            self.vip.validate()?;
        } else if self.vip != Vip::default() {
            return Err("these settings belong to VIP tunnels".into());
        }
        if k == Transport::Spoof {
            self.spoof.validate()?;
            if !self.pool.is_empty() {
                return Err("a Spoof tunnel forges its source addresses (spoof_ips): empty the IP pool".into());
            }
            if let Some(d) = &t.direct
                && d.remote.is_unspecified()
            {
                return Err("Spoof needs the real address of the other server as its peer".into());
            }
        } else if self.spoof != Spoof::default() {
            return Err("spoof_ips, peer_spoof_ips, spoof_port and spoof_method belong to Spoof tunnels".into());
        }
        if self.error_correction != Correction::default()
            && !matches!(k, Transport::Udp | Transport::Spoof)
            && k.shape().is_none()
            && !k.is_vip()
        {
            return Err(format!(
                "{name} has no error correction; TITAN UDP, Spoof, VIP and the other encrypted IP protocols have"
            ));
        }
        if let Some(n) = &self.interface
            && !valid_interface(n)
        {
            return Err("an interface name has 1-15 characters: letters, digits, - _ .".into());
        }
        if self.nic.as_ref().is_some_and(|n| !valid_interface(n)) {
            return Err("invalid name of the network interface".into());
        }
        if self.workers > MAX_WORKERS {
            return Err(format!("workers must be 0 (automatic) to {MAX_WORKERS}"));
        }
        if self.busy_poll_us > MAX_BUSY_POLL {
            return Err(format!("busy_poll_us must be 0 (off) to {MAX_BUSY_POLL}"));
        }
        if !userspace && (self.workers != 0 || self.busy_poll_us != 0 || self.no_offload) {
            return Err(format!("{name} runs in the kernel: it has no workers, no busy polling and no offload switch"));
        }
        if self.mode == Profile::Gaming && self.workers > 1 {
            return Err("gaming mode works with one worker; leave workers at 0 or choose another mode".into());
        }
        // A Spoof packet is written here whole, so its number may be any: the header
        // keeps the shape of its method, only the number in the IPv4 header changes.
        if self.protocol != 0 && k != Transport::Spoof && Some(self.protocol) != protocol(k) {
            return Err(format!(
                "proto_override: {name} always is IP protocol {}; other numbers would only break it",
                protocol(k).unwrap_or(0)
            ));
        }
        if self.learn_peer && k == Transport::Spoof {
            return Err(
                "learn_peer does not fit Spoof: the other server is reached at its real address and answers from forged ones, so both stay fixed"
                    .into(),
            );
        }
        if self.learn_peer && !session {
            return Err(format!(
                "learn_peer needs a peer that can prove who it is; {name} has no authentication, so its address stays fixed"
            ));
        }
        if self.learn_peer && self.side(k, t.role) != Side::Server {
            return Err("learn_peer belongs to the server end".into());
        }
        if self.socks.is_some() {
            if k != Transport::Udp {
                return Err(format!("a SOCKS5 proxy relays only UDP; {name} is not UDP"));
            }
            if self.side(k, t.role) != Side::Client {
                return Err("a SOCKS5 proxy belongs to the client end".into());
            }
            if !self.pool.is_empty() {
                return Err("with a SOCKS5 proxy the other server sees the proxy's address: empty the IP pool".into());
            }
            if self.workers > 1 {
                return Err("a SOCKS5 proxy relays one flow: leave workers at 0 or 1".into());
            }
        }
        if usize::from(self.source) > self.pool.len() {
            return Err(if self.pool.is_empty() {
                "gaming_src_idx chooses from the IP pool, and that is empty".into()
            } else {
                format!("gaming_src_idx {}: the IP pool has only {} address(es)", self.source, self.pool.len())
            });
        }
        if let Some(d) = &t.direct {
            if !self.pool.is_empty() && d.local.is_some() {
                return Err("set either a local address or an IP pool".into());
            }
            if let Some(a) = self.pool.iter().find(|a| a.is_ipv6() != k.outer_v6()) {
                return Err(format!(
                    "{a} does not fit: {name} runs over {}",
                    if k.outer_v6() { "IPv6" } else { "IPv4" }
                ));
            }
        }
        if self.flow_offload && self.forwarder != Forwarder::Nftables {
            return Err("flow offload belongs to the nftables forwarder".into());
        }
        Ok(())
    }

    /// The source address to use now. `own`: addresses of this server.
    pub fn choose(&self, own: &[IpAddr], skip: usize) -> Result<Option<IpAddr>, String> {
        if self.pool.is_empty() {
            return Ok(None);
        }
        if self.source > 0 {
            let a = self.pool[usize::from(self.source) - 1];
            return if own.contains(&a) {
                Ok(Some(a))
            } else {
                Err(format!("the chosen source {a} is not an address of this server any more"))
            };
        }
        let there: Vec<IpAddr> = self.pool.iter().copied().filter(|a| own.contains(a)).collect();
        if there.is_empty() {
            return Err("no address of the IP pool belongs to this server".into());
        }
        Ok(Some(there[skip % there.len()]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::direct;
    #[test]
    fn pools() {
        let p = parse_pool("192.0.2.1, 192.0.2.2 # spare\n\n192.0.2.9").unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!(parse_pool(&pool_text(&p)).unwrap(), p);
        for bad in ["1.2.3", "192.0.2.1 192.0.2.1", "127.0.0.1", "0.0.0.0", "192.0.2.0/24", "x"] {
            assert!(parse_pool(bad).is_err(), "{bad}");
        }
        assert!(parse_pool("").unwrap().is_empty());
        let own = [p[1], p[2]];
        let mut o = Options { pool: p.clone(), ..Options::default() };
        assert_eq!(o.choose(&own, 0).unwrap(), Some(p[1]));
        assert_eq!(o.choose(&own, 1).unwrap(), Some(p[2]));
        o.source = 3;
        assert_eq!(o.choose(&own, 1).unwrap(), Some(p[2]), "a fixed source does not move");
        o.source = 1;
        assert!(o.choose(&own, 0).unwrap_err().contains("not an address"));
        assert!(Options { source: 0, ..o }.choose(&[], 0).is_err());
        assert_eq!(Options::default().choose(&own, 0).unwrap(), None);
    }
    #[test]
    fn spoof_needs_the_forged_addresses_of_both_ends() {
        let mut t = direct(Transport::Spoof, "192.0.2.1", "192.0.2.2", "10.1.0.1/30", "10.1.0.2");
        t.direct.as_mut().unwrap().local = None;
        assert!(Options::default().validate(&t).unwrap_err().contains("spoof_ips"));
        let good = Spoof {
            source_ips: parse_spoof_ips("198.51.100.1, 198.51.100.2").unwrap(),
            peer_ips: parse_spoof_ips("203.0.113.9").unwrap(),
            source_port: 443,
            ..Spoof::default()
        };
        assert!(Options { spoof: good.clone(), ..Options::default() }.validate(&t).is_ok());
        // The same settings on another protocol, a pool and learn_peer are refused.
        let udp = direct(Transport::Udp, "192.0.2.1", "192.0.2.2", "10.1.0.1/30", "10.1.0.2");
        assert!(Options { spoof: good.clone(), ..Options::default() }.validate(&udp).is_err());
        let pooled = Options { spoof: good.clone(), pool: vec!["192.0.2.1".parse().unwrap()], ..Options::default() };
        assert!(pooled.validate(&t).unwrap_err().contains("IP pool"));
        let learn = Options { spoof: good.clone(), learn_peer: true, side: Some(Side::Server), ..Options::default() };
        assert!(learn.validate(&t).unwrap_err().contains("learn_peer"));
        for bad in ["127.0.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "198.51.100.1,198.51.100.1", "x"] {
            assert!(parse_spoof_ips(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_spoof_ips("198.51.100.1 # spare\n198.51.100.2").unwrap().len(), 2);
        // Stored and read back as they were.
        let text = toml::to_string(&Options {
            spoof: Spoof {
                source_ips: vec!["198.51.100.1".parse().unwrap()],
                peer_ips: vec!["203.0.113.9".parse().unwrap()],
                source_port: 443,
                method: SpoofMethod::Tcp,
            },
            ..Options::default()
        })
        .unwrap();
        let back: Options = toml::from_str(&text).unwrap();
        assert_eq!(back.spoof.source_port, 443);
        assert_eq!(back.spoof.method, SpoofMethod::Tcp);
        // Every shape is a setting of Spoof alone; a number of its own is allowed there.
        for (method, name) in SpoofMethod::ALL {
            assert_eq!(name.parse::<SpoofMethod>().unwrap(), method);
            let o = Options { spoof: Spoof { method, ..good.clone() }, protocol: 58, ..Options::default() };
            assert!(o.validate(&t).is_ok(), "{name}");
            assert!(o.validate(&udp).is_err(), "{name} on udp");
        }
        assert!("dns".parse::<SpoofMethod>().is_err());
        assert_eq!(back.spoof.peer_ips[0].to_string(), "203.0.113.9");
    }
    #[test]
    fn only_settings_that_do_something_are_taken() {
        let base = |t| {
            let mut t = direct(t, "192.0.2.1", "192.0.2.2", "10.1.0.1/30", "10.1.0.2");
            t.direct.as_mut().unwrap().local = None;
            t
        };
        let (gre, udp) = (base(Transport::Gre), base(Transport::Udp));
        let ok = |o: Options, t: &Tunnel| o.validate(t);
        let d = Options::default;
        assert!(ok(Options { workers: 4, ..d() }, &udp).is_ok());
        assert!(ok(Options { workers: 4, ..d() }, &gre).is_err());
        assert!(ok(Options { workers: 129, ..d() }, &udp).is_err());
        assert!(ok(Options { busy_poll_us: 100_001, ..d() }, &udp).is_err());
        assert!(ok(Options { mode: Profile::Gaming, workers: 2, ..d() }, &udp).is_err());
        assert!(ok(Options { mode: Profile::Gaming, ..d() }, &gre).is_ok());
        assert!(ok(Options { protocol: 47, ..d() }, &gre).is_ok());
        assert!(ok(Options { protocol: 6, ..d() }, &gre).unwrap_err().contains("47"));
        assert!(ok(Options { source: 1, ..d() }, &udp).is_err());
        let learn = Options { learn_peer: true, side: Some(Side::Server), ..d() };
        assert!(ok(learn.clone(), &udp).is_ok() && ok(learn.clone(), &gre).is_err());
        assert!(ok(Options { side: Some(Side::Client), ..learn }, &udp).is_err());
        let socks = Socks { proxy: "192.0.2.5:1080".parse().unwrap(), auth: Some(Secret("u:geheim".into())) };
        assert!(!format!("{socks:?}").contains("geheim"));
        assert!(ok(Options { socks: Some(socks.clone()), ..d() }, &udp).is_ok());
        assert!(ok(Options { socks: Some(socks), ..d() }, &gre).is_err());
        assert!(ok(Options { nic: Some("eth0;reboot".into()), ..d() }, &gre).is_err());
        assert!(ok(Options { workers: 1, ..d() }, &base(Transport::Eoip)).is_err());
    }
}
