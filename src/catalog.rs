//! The one list of connection methods that can be created and tested.
//!
//! The engine, the management protocol, the panel, the command line and the tests all
//! read it. A method is known by its `id`; the name people see and the word stored in a
//! tunnel's file (`Transport`) are separate from it, so that "tcp" of the raw IP family
//! can never be taken for the reverse protocol TCP.
use crate::config::Transport;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    /// An IP network between the two servers.
    Ip,
    /// The foreign server calls Iran; users enter in Iran.
    Reverse,
    /// An IP network as well: one engine whose packets take one of six profiles.
    Vip,
}
impl Family {
    pub fn name(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Reverse => "reverse",
            Self::Vip => "vip",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    Kernel,
    Userspace,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Method {
    pub slot: u8,
    pub id: &'static str,
    pub family: Family,
    /// What people see.
    pub name: &'static str,
    /// How it is stored and run; `None` = there is no engine for it.
    pub transport: Option<Transport>,
    /// Changes when the two ends of different versions could not talk any more.
    pub engine: u32,
    /// Protection of the packets between the servers, as a stable word.
    pub security: &'static str,
    /// Where packets are encapsulated.
    pub place: Place,
    pub summary: &'static str,
    /// Why it cannot be used, on any server.
    pub blocked: Option<&'static str>,
}

const TLS: &str = "tls1.3-pinned";

/// The methods of the families Direct and Reverse: these nine, in this order, everywhere.
pub const METHODS: [Method; 9] = [
    Method {
        slot: 1,
        id: "ip.udp",
        family: Family::Ip,
        name: "TITAN UDP",
        transport: Some(Transport::Udp),
        engine: 1,
        security: "noise-ikpsk2-aes256gcm",
        place: Place::Userspace,
        summary: "Encrypted IP tunnel over one UDP port. The usual choice.",
        blocked: None,
    },
    Method {
        slot: 2,
        id: "ip.esp",
        family: Family::Ip,
        name: "ESP",
        transport: Some(Transport::Esp),
        engine: 1,
        security: "esp-aes256gcm",
        place: Place::Kernel,
        summary: "Standard IPsec, encrypted by the kernel. Needs IP protocol 50 between the servers.",
        blocked: None,
    },
    Method {
        slot: 3,
        id: "ip.ipip",
        family: Family::Ip,
        name: "IPIP",
        transport: Some(Transport::Ipip),
        engine: 1,
        security: "none",
        place: Place::Kernel,
        summary: "Smallest overhead. Not encrypted.",
        blocked: None,
    },
    Method {
        slot: 4,
        id: "ip.gre",
        family: Family::Ip,
        name: "GRE",
        transport: Some(Transport::Gre),
        engine: 1,
        security: "none",
        place: Place::Kernel,
        summary: "Known by every router. Optional key. Not encrypted.",
        blocked: None,
    },
    Method {
        slot: 5,
        id: "ip.rawtcp",
        family: Family::Ip,
        name: "Raw TCP",
        transport: Some(Transport::Rawtcp),
        engine: 1,
        security: "noise-ikpsk2-aes256gcm",
        place: Place::Userspace,
        summary: "Encrypted IP tunnel over TCP connections on one port. For networks that block or slow down UDP.",
        blocked: None,
    },
    Method {
        slot: 6,
        id: "ip.icmp",
        family: Family::Ip,
        name: "ICMP",
        transport: Some(Transport::Icmp),
        engine: 1,
        security: "none",
        place: Place::Userspace,
        summary: "IP packets inside echo messages. A fallback. Not encrypted.",
        blocked: None,
    },
    Method {
        slot: 7,
        id: "reverse.tcp",
        family: Family::Reverse,
        name: "TCP",
        transport: Some(Transport::Tcp),
        engine: 1,
        security: TLS,
        place: Place::Userspace,
        summary: "TLS links that wait ready, one for each user connection.",
        blocked: None,
    },
    Method {
        slot: 8,
        id: "reverse.ws",
        family: Family::Reverse,
        name: "WS",
        transport: Some(Transport::Wss),
        engine: 1,
        security: TLS,
        place: Place::Userspace,
        summary: "WebSocket. Always inside TLS.",
        blocked: None,
    },
    Method {
        slot: 9,
        id: "reverse.hekaton",
        family: Family::Reverse,
        name: "HEKATON",
        transport: Some(Transport::Hekaton),
        engine: 1,
        security: TLS,
        place: Place::Userspace,
        summary: "TITAN's own protocol for long and lossy paths. TCP and UDP.",
        blocked: None,
    },
];

/// The profiles of the VIP family, after the nine. An `id` starts with `vip.` and the stored word
/// with `vip`, so that UDP, ICMP, GRE, IPIP and TCP here and there never meet.
pub const VIP: [Method; 6] = [
    profile(10, "vip.udp", "UDP", Transport::VipUdp, "The first one to try: one port, passes most networks."),
    profile(11, "vip.tcp", "TCP", Transport::VipTcp, "One TCP port. A lost packet holds nothing else up."),
    profile(12, "vip.icmp", "ICMP", Transport::VipIcmp, "No port at all: travels inside ping messages."),
    profile(13, "vip.gre", "GRE", Transport::VipGre, "For networks that let GRE through."),
    profile(14, "vip.ipip", "IPIP", Transport::VipIpip, "Smallest header, most room for data."),
    profile(
        15,
        "vip.bip",
        "Bare IP",
        Transport::VipBip,
        "Straight on IP, without a port. When the others are filtered.",
    ),
];
const fn profile(
    slot: u8,
    id: &'static str,
    name: &'static str,
    transport: Transport,
    summary: &'static str,
) -> Method {
    Method {
        slot,
        id,
        family: Family::Vip,
        name,
        transport: Some(transport),
        engine: 1,
        security: "noise-ikpsk2-vip",
        place: Place::Userspace,
        summary,
        blocked: None,
    }
}
/// Spoof, with the Direct methods but after them in number, so that no existing place moves. It needs the forged
/// addresses of both ends, so it is made by hand, never by a test that knows none.
pub const SPOOF: Method = Method {
    slot: 16,
    id: "ip.spoof",
    family: Family::Ip,
    name: "Spoof",
    transport: Some(Transport::Spoof),
    engine: 1,
    security: "noise-ikpsk2-aes256gcm",
    place: Place::Userspace,
    summary: "Encrypted IP tunnel in crafted packets with forged source addresses, both ways.               Both servers must be able to send spoofed packets.",
    blocked: None,
};

/// TITAN UDP's sealed packets behind the header of another IP protocol, for lines that let only some
/// protocols through. After Spoof in number.
pub const SHAPES: [Method; 10] = [
    shape(17, "ip.ah", "AH", Transport::Ah, "Header of IPsec AH, IP protocol 51."),
    shape(18, "ip.etherip", "EtherIP", Transport::Etherip, "Ethernet in IP, IP protocol 97."),
    shape(19, "ip.l2tp", "L2TP", Transport::L2tp, "L2TP version 3 straight on IP, IP protocol 115."),
    shape(20, "ip.6in4", "6in4", Transport::Sixin4, "Header of IPv6 in IPv4, IP protocol 41."),
    shape(21, "ip.sctp", "SCTP", Transport::Sctp, "Data packets of SCTP, IP protocol 132."),
    shape(22, "ip.dccp", "DCCP", Transport::Dccp, "Data packets of DCCP, IP protocol 33."),
    shape(23, "ip.ipcomp", "IPComp", Transport::Ipcomp, "Header of IPComp, IP protocol 108. Small."),
    shape(24, "ip.udplite", "UDP-Lite", Transport::Udplite, "UDP-Lite, IP protocol 136."),
    shape(25, "ip.hip", "HIP", Transport::Hip, "Header of the Host Identity Protocol, IP protocol 139."),
    shape(26, "ip.mpls", "MPLS-in-IP", Transport::Mpls, "One MPLS label in IP, IP protocol 137. Small."),
];
/// Several of them at the same time.
pub const FUSION: Method = shape(
    27,
    "ip.fusion",
    "TITAN FUSION",
    Transport::Fusion,
    "ESP, AH, GRE, L2TP and ICMP at the same time: when one is blocked or loses packets, the others carry on.",
);
const fn shape(slot: u8, id: &'static str, name: &'static str, transport: Transport, summary: &'static str) -> Method {
    Method {
        slot,
        id,
        family: Family::Ip,
        name,
        transport: Some(transport),
        engine: 1,
        security: "noise-ikpsk2-aes256gcm",
        place: Place::Userspace,
        summary,
        blocked: None,
    }
}

/// Everything that can be made and tested.
pub fn all() -> impl Iterator<Item = &'static Method> {
    METHODS.iter().chain([&SPOOF]).chain(&SHAPES).chain([&FUSION]).chain(&VIP)
}

/// Why there is no WebSocket without TLS.
pub const PLAIN_WS_REASON: &str = "WebSocket without TLS is not offered: TITAN proves both servers to each other and \
     protects the data with TLS. Nothing would take its place.";

impl Method {
    pub fn by_id(id: &str) -> Option<&'static Method> {
        all().find(|m| m.id == id)
    }
    /// The method a tunnel of this kind belongs to; `None` = it is from an older version.
    pub fn of(t: Transport) -> Option<&'static Method> {
        all().find(|m| m.transport == Some(t))
    }
    /// What is asked for in a request: a method, or the stored word of one.
    pub fn find(s: &str) -> Result<&'static Method, String> {
        // `tcp` is the stored name of the reverse protocol; the raw one is `rawtcp`.
        let short = || METHODS.iter().find(|m| m.id.split_once('.').is_some_and(|(_, n)| n == s));
        let m = Self::by_id(s).or_else(|| s.parse().ok().and_then(Self::of)).or_else(short);
        m.ok_or_else(|| match s.parse::<Transport>() {
            Ok(t) => legacy(t),
            Err(_) => format!("unknown method '{s}'"),
        })
    }
    pub fn encrypted(&self) -> bool {
        !matches!(self.security, "none" | "unknown")
    }
    /// Family, method, engine version and protection: what a stored result was about.
    pub fn identity(&self) -> String {
        let f = self.family.name();
        format!("{f}/{}/v{}/{}", self.id, self.engine, self.security)
    }
    pub fn describe(&self) -> Value {
        json!({
            "slot": self.slot, "id": self.id, "family": self.family, "name": self.name,
            "display": self.transport.map_or(self.name, display),
            "transport": self.transport.map(Transport::name), "engine": self.engine, "security": self.security,
            "encrypted": self.encrypted(), "place": self.place, "summary": self.summary, "blocked": self.blocked,
            "experimental": self.transport.is_some_and(Transport::experimental), "identity": self.identity(),
            "ports": self.transport.is_some_and(Transport::has_port),
            "keyed": self.transport.is_some_and(Transport::keyed),
            "plain_reason": (self.id == "reverse.ws").then_some(PLAIN_WS_REASON),
        })
    }
}

fn legacy(t: Transport) -> String {
    format!(
        "{} belongs to older versions: existing tunnels keep working, but no new ones are made. Choose one of: {}",
        t.name(),
        all().filter(|m| m.blocked.is_none()).map(|m| m.name).collect::<Vec<_>>().join(", ")
    )
}

/// May a tunnel of this kind be made now? Asked by the engine itself, so that no other
/// way around the list exists. (`legacy-create` is for the regression tests of tunnels
/// that older versions made; no package is built with it.)
pub fn creatable(t: Transport) -> Result<(), String> {
    match Method::of(t) {
        Some(Method { blocked: Some(why), .. }) => Err((*why).into()),
        None if !cfg!(feature = "legacy-create") => Err(legacy(t)),
        _ => Ok(()),
    }
}

/// Name for people of any kind of tunnel, old ones included.
pub fn display(t: Transport) -> &'static str {
    match Method::of(t) {
        Some(m) if m.family == Family::Vip => match t {
            Transport::VipIcmp => "VIP ICMP",
            Transport::VipIpip => "VIP IPIP",
            Transport::VipUdp => "VIP UDP",
            Transport::VipTcp => "VIP TCP",
            Transport::VipGre => "VIP GRE",
            _ => "VIP Bare IP",
        },
        Some(m) => m.name,
        None => match t {
            Transport::Gre6 => "GRE over IPv6",
            Transport::Ip4ip6 => "IPv4 in IPv6",
            Transport::Ip6ip4 => "IPv6 in IPv4",
            Transport::Ip6ip6 => "IPv6 in IPv6",
            Transport::Eoip => "EoIP",
            Transport::Tcpmux => "TCP Mux",
            Transport::Raptor => "RAPTOR",
            Transport::Quic => "QUIC",
            Transport::Httpup => "HTTP Upgrade",
            Transport::Wsspool => "WS Pool",
            Transport::H2 => "HTTP/2",
            Transport::Grpc => "gRPC",
            Transport::Vxlan => "VXLAN",
            Transport::Geneve => "Geneve",
            Transport::Wireguard => "WireGuard",
            _ => t.name(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nine_places_in_order() {
        let names: Vec<_> = METHODS.iter().map(|m| m.name).collect();
        assert_eq!(names, ["TITAN UDP", "ESP", "IPIP", "GRE", "Raw TCP", "ICMP", "TCP", "WS", "HEKATON"]);
        assert!(METHODS.iter().enumerate().all(|(i, m)| usize::from(m.slot) == i + 1));
        let mut ids: Vec<_> = METHODS.iter().map(Method::identity).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 9);
    }
    #[test]
    fn vip_has_names_of_its_own() {
        let names: Vec<_> = VIP.iter().map(|m| m.name).collect();
        assert_eq!(names, ["UDP", "TCP", "ICMP", "GRE", "IPIP", "Bare IP"]);
        for (i, m) in VIP.iter().enumerate() {
            assert_eq!(usize::from(m.slot), 10 + i);
            assert!(METHODS.iter().all(|o| o.id != m.id && o.transport != m.transport && o.identity() != m.identity()));
            let t = m.transport.unwrap();
            assert!(t.is_vip() && t.paired() && m.id.starts_with("vip.") && t.name().starts_with("vip"));
            // The short names lead to the families that were there first.
            assert_eq!(Method::find(m.id).unwrap(), m);
            assert_eq!(Method::find(t.name()).unwrap(), m);
            assert!(Method::find(&m.name.to_lowercase()).map_or(true, |x| x.family != Family::Vip));
            assert!(display(t).starts_with("VIP "));
        }
    }
    #[test]
    fn spoof_is_a_direct_method_of_its_own() {
        assert_eq!(SPOOF.slot, 16);
        assert_eq!(Method::find("ip.spoof").unwrap(), &SPOOF);
        assert_eq!(Method::find("spoof").unwrap(), &SPOOF);
        assert_eq!(Method::of(Transport::Spoof).unwrap(), &SPOOF);
        assert!(SPOOF.encrypted() && display(Transport::Spoof) == "Spoof");
        let t = Transport::Spoof;
        assert!(t.is_direct() && !t.is_vip() && t.is_plane() && t.has_session() && t.paired() && t.holds(true));
        assert!(creatable(t).is_ok());
        // No place of an older method moved, and every place is taken once.
        let mut slots: Vec<_> = all().map(|m| m.slot).collect();
        slots.sort_unstable();
        assert_eq!(slots, (1..=27).collect::<Vec<_>>());
    }
    #[test]
    fn shapes_are_direct_methods_without_a_port() {
        for m in &SHAPES {
            let t = m.transport.unwrap();
            assert_eq!(serde_json::to_value(t).unwrap(), t.name());
            assert!(t.is_direct() && !t.is_vip() && t.is_plane() && t.has_session() && t.paired() && t.numbered());
            assert!(!t.holds(true) && !t.holds(false) && !t.single() && t.usual_port() == Some(51820));
            assert!(m.encrypted() && creatable(t).is_ok() && m.id == format!("ip.{}", t.name()));
            assert_eq!(crate::options::protocol(t), t.shape().map(crate::plane::shape::Shape::protocol));
            assert_eq!((Method::find(m.id).unwrap(), Method::find(t.name()).unwrap()), (m, m));
        }
    }
    #[test]
    fn fusion_is_a_direct_method_without_a_port() {
        let t = Transport::Fusion;
        assert!(t.is_direct() && t.is_plane() && t.has_session() && t.paired() && t.numbered() && !t.is_vip());
        assert!(!t.holds(true) && !t.holds(false) && !t.single() && t.usual_port() == Some(51820));
        assert!(FUSION.encrypted() && creatable(t).is_ok() && crate::options::protocol(t).is_none());
        assert_eq!(Method::find("fusion").unwrap().id, "ip.fusion");
    }
    #[test]
    fn raw_tcp_is_not_reverse_tcp() {
        assert_eq!(Method::find("tcp").unwrap().id, "reverse.tcp");
        let raw = Method::find("ip.rawtcp").unwrap();
        assert!(raw.transport == Some(Transport::Rawtcp) && raw.blocked.is_none());
        assert_eq!(Method::of(Transport::Tcp).unwrap().id, "reverse.tcp");
    }
    #[test]
    #[cfg(not(feature = "legacy-create"))]
    fn old_kinds_cannot_be_made() {
        for (t, n) in Transport::ALL {
            assert_eq!(creatable(t).is_ok(), Method::of(t).is_some(), "{n}");
            assert!(!display(t).is_empty());
        }
        assert!(creatable(Transport::Tcpmux).unwrap_err().contains("older versions"));
        assert!(Method::find("raptor").is_err() && Method::find("wsspool").is_err());
        assert_eq!(Method::find("wss").unwrap().name, "WS");
    }
}
