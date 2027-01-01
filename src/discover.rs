//! Interface, address and route discovery; conflict detection.
use crate::config::{Cidr, Role, Transport};
use crate::netlink::{Link, Netlink};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Serialize)]
pub struct Endpoint {
    pub interface: String,
    pub local: IpAddr,
    pub gateway: Option<IpAddr>,
    pub link_mtu: u32,
    /// The address is not globally routable: the host is probably behind NAT.
    pub private: bool,
}

pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private() || a.is_link_local() || a.is_loopback() || (o[0] == 100 && o[1] & 0xc0 == 64)
        }
        IpAddr::V6(a) => a.is_unique_local() || a.is_unicast_link_local() || a.is_loopback(),
    }
}

/// Ask the kernel which interface and source address reach `dst`.
/// This is a route lookup only; no packet is sent.
pub fn toward(dst: IpAddr) -> Result<Endpoint, String> {
    let e = |e: crate::netlink::NlError| format!("no route to {dst}: {e}");
    let mut nl = Netlink::new().map_err(e)?;
    let r = nl.route_to(dst).map_err(e)?;
    if r.kind == 2 {
        return Err(format!("{dst} is an address of this server"));
    }
    if r.kind != 1 {
        return Err(format!("no usable route to {dst}"));
    }
    let link = nl
        .links()
        .map_err(e)?
        .into_iter()
        .find(|l| l.index == r.oif)
        .ok_or_else(|| format!("no interface for {dst}"))?;
    let local = r.src.ok_or_else(|| format!("no source address for {dst}"))?;
    Ok(Endpoint {
        interface: link.name,
        local,
        gateway: r.gateway,
        link_mtu: r.mtu.filter(|m| *m > 0).unwrap_or(link.mtu).min(link.mtu),
        private: is_private(local),
    })
}

/// The way to `dst` out of the network interface `nic`, which was chosen by a person.
pub fn through(nic: &str, dst: IpAddr) -> Result<Endpoint, String> {
    let e = |e: crate::netlink::NlError| e.to_string();
    let mut nl = Netlink::new().map_err(e)?;
    let link = nl.link(nic).map_err(e)?.ok_or_else(|| format!("this server has no network interface {nic}"))?;
    if !link.up {
        return Err(format!("the network interface {nic} is down"));
    }
    if crate::direct::owner(&link).is_some() {
        return Err(format!("{nic} is a tunnel of TITAN, not a network interface"));
    }
    let r = toward(dst);
    if let Ok(ep) = &r
        && ep.interface == nic
    {
        return r;
    }
    let addrs = nl.addrs().map_err(e)?;
    let own = addrs.iter().find(|a| a.index == link.index && a.scope == 0 && a.ip.is_ipv6() == dst.is_ipv6());
    let local = own.ok_or_else(|| format!("{nic} has no usable address"))?.ip;
    Ok(Endpoint { interface: nic.into(), local, gateway: None, link_mtu: link.mtu, private: is_private(local) })
}

/// Endpoint of the default route for one address family.
pub fn default_endpoint(v6: bool) -> Result<Endpoint, String> {
    // Any global unicast address works; it is only used as a lookup key.
    toward(if v6 {
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).into()
    } else {
        Ipv4Addr::new(1, 1, 1, 1).into()
    })
}

/// All global addresses, for display when several candidates exist.
pub fn addresses() -> Result<Vec<(String, IpAddr)>, String> {
    let mut nl = Netlink::new().map_err(|e| e.to_string())?;
    let links = nl.links().map_err(|e| e.to_string())?;
    let ours: Vec<i32> = links.iter().filter(|l| crate::direct::owner(l).is_some()).map(|l| l.index).collect();
    Ok(nl
        .addrs()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|a| a.scope == 0 && !a.ip.is_loopback() && !ours.contains(&a.index))
        .filter_map(|a| Some((links.iter().find(|l| l.index == a.index && l.up)?.name.clone(), a.ip)))
        .collect())
}

/// Network interfaces a tunnel can be tied to: not the loopback, not TITAN's own.
pub fn nics() -> Vec<String> {
    let links = Netlink::new().ok().and_then(|mut nl| nl.links().ok()).unwrap_or_default();
    links.into_iter().filter(|l| l.up && l.name != "lo" && crate::direct::owner(l).is_none()).map(|l| l.name).collect()
}

/// Deterministic inner subnet for a pair of endpoints. Both servers compute the
/// same subnet as long as they see the same two addresses (that is, no NAT).
/// Returns (own address, peer address): Iran takes the first host.
pub fn allocate(t: Transport, role: Role, a: IpAddr, b: IpAddr, key: Option<u32>) -> (Cidr, IpAddr) {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let seed = format!("titan-addr-v1|{}|{lo}|{hi}|{}", t.name(), key.unwrap_or(0));
    let h = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, seed.as_bytes());
    let h = h.as_ref();
    let (own, peer) = if role == Role::Iran { (1u8, 2u8) } else { (2, 1) };
    if t.inner_v6() {
        // fd74:6974:616e::/48 (ULA)
        let mut o = [0u8; 16];
        o[..6].copy_from_slice(&[0xfd, 0x74, 0x69, 0x74, 0x61, 0x6e]);
        o[6..14].copy_from_slice(&h[..8]);
        let ip = |n: u8| {
            let mut x = o;
            x[15] = n;
            IpAddr::from(x)
        };
        (Cidr { ip: ip(own), prefix: 126 }, ip(peer))
    } else {
        // 10.192.0.0/10, one /30 per pair
        let ip = |n: u8| IpAddr::from([10, 192 | (h[0] & 63), h[1], (h[2] & 0xfc) | n]);
        (Cidr { ip: ip(own), prefix: 30 }, ip(peer))
    }
}

/// The deterministic subnet of this pair, or the next free variant when an
/// earlier tunnel between the same servers already holds it. `free` decides
/// what is taken (existing tunnels, interfaces, routes).
pub fn allocate_free(
    t: Transport,
    role: Role,
    a: IpAddr,
    b: IpAddr,
    key: Option<u32>,
    free: impl Fn(&Cidr) -> bool,
) -> Option<(Cidr, IpAddr)> {
    (0..256u32)
        .map(|i| {
            let salt = if i == 0 { key } else { Some(1000 + i * 7919 + key.unwrap_or(0)) };
            allocate(t, role, a, b, salt)
        })
        .find(|(addr, _)| free(addr))
}

/// Networks of VIP tunnels: 10.10.10.0/24 and the ones after it. Iran is .1, the foreign server .2.
pub fn allocate_vip(role: Role, n: u8) -> (Cidr, IpAddr) {
    let ip = |h: u8| IpAddr::from([10, 10, 10u8.wrapping_add(n), h]);
    let (own, peer) = if role == Role::Iran { (1, 2) } else { (2, 1) };
    (Cidr { ip: ip(own), prefix: 24 }, ip(peer))
}

/// Reject addresses and routes that would shadow existing connectivity.
/// `own` is the tunnel's interface name, which is ignored.
pub fn check_conflicts(own: &str, address: Cidr, routes: &[Cidr]) -> Result<(), String> {
    let mut nl = Netlink::new().map_err(|e| e.to_string())?;
    let links = nl.links().map_err(|e| e.to_string())?;
    let name = |i: i32| links.iter().find(|l: &&Link| l.index == i).map_or_else(|| format!("#{i}"), |l| l.name.clone());
    let own_idx = links.iter().find(|l| l.name == own).map_or(-1, |l| l.index);
    for a in nl.addrs().map_err(|e| e.to_string())?.iter().filter(|a| a.index != own_idx) {
        let net = Cidr { ip: a.ip, prefix: a.prefix };
        if net.overlaps(&address) {
            return Err(format!("tunnel subnet {address} conflicts with {net} on {}", name(a.index)));
        }
        if let Some(r) = routes.iter().find(|r| r.prefix >= a.prefix && r.overlaps(&net)) {
            return Err(format!("route {r} would override {net} on {}", name(a.index)));
        }
    }
    for r in nl.routes().map_err(|e| e.to_string())? {
        let Some(dst) = r.dst.filter(|_| r.oif != own_idx && r.table == 254 && r.kind == 1 && r.prefix > 0) else {
            continue;
        };
        let have = Cidr { ip: dst, prefix: r.prefix };
        for want in routes.iter().chain([&address]) {
            if have.overlaps(want) && have.prefix >= want.prefix {
                return Err(format!("{want} conflicts with existing route {have} via {}", name(r.oif)));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allocation_is_symmetric() {
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "198.51.100.7".parse().unwrap());
        for t in [Transport::Gre, Transport::Ip6ip4] {
            let (i, ip) = allocate(t, Role::Iran, a, b, None);
            let (f, fp) = allocate(t, Role::Foreign, b, a, None);
            assert_eq!((i.ip, ip), (fp, f.ip));
            assert!(i.contains(f.ip));
            assert_ne!(allocate(t, Role::Iran, a, b, Some(5)).0, i);
        }
    }
    #[test]
    fn second_tunnel_gets_the_next_free_subnet() {
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "198.51.100.7".parse().unwrap());
        let first = allocate(Transport::Esp, Role::Iran, a, b, None).0;
        // tt-gir already holds the deterministic subnet.
        let taken = [first];
        let (addr, peer) =
            allocate_free(Transport::Esp, Role::Iran, a, b, None, |x| !taken.iter().any(|t| t.overlaps(x))).unwrap();
        assert!(!addr.overlaps(&first), "{addr} vs {first}");
        assert!(addr.contains(peer));
        // Nothing taken: the deterministic subnet, as before.
        let (same, _) = allocate_free(Transport::Esp, Role::Iran, a, b, None, |_| true).unwrap();
        assert_eq!(same, first);
    }
    #[test]
    fn private_ranges() {
        for s in ["10.1.1.1", "100.64.0.1", "172.31.0.1", "fd00::1", "fe80::1"] {
            assert!(is_private(s.parse().unwrap()), "{s}");
        }
        for s in ["8.8.8.8", "100.128.0.1", "2001:db8::1"] {
            assert!(!is_private(s.parse().unwrap()), "{s}");
        }
    }
    #[test]
    fn detects_conflict_with_loopback_subnet() {
        let e = check_conflicts("none", "127.0.0.9/30".parse().unwrap(), &[]).unwrap_err();
        assert!(e.contains("conflicts"), "{e}");
    }
}
