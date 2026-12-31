//! Questions about this server whose answers change nothing: is a port free, may an
//! address range be used, which kinds of tunnel can this kernel make.
use crate::config::{Cidr, Transport};
use crate::netlink::{Netlink, TunnelSpec};
use crate::ports::Mapping;
use crate::reverse::server::bind_public;
use crate::{discover, system};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    /// (UDP, port) a listener is wanted on.
    #[serde(default)]
    ports: Vec<(bool, u16)>,
    /// Address the listeners bind to; omitted = all, both families.
    #[serde(default)]
    bind: Option<IpAddr>,
    /// How many free ports to offer in place of a taken one.
    #[serde(default)]
    alternatives: u8,
    /// (UDP, port) of services traffic is delivered to: listening is expected there.
    #[serde(default)]
    services: Vec<(bool, u16)>,
    /// Address ranges for the inside of a tunnel.
    #[serde(default)]
    nets: Vec<Cidr>,
    /// The other server, to see which address leads there.
    #[serde(default)]
    toward: Option<IpAddr>,
}

/// Can a listener be opened on this port now? The same bind the tunnel would do.
fn bind(at: Option<IpAddr>, udp: bool, port: u16) -> Result<(), String> {
    bind_public(at, Mapping { udp, listen: port, target: port }).map(drop)
}

/// Must run inside the engine's runtime. `reserved`: ports of other tunnels of this
/// engine, running or not, and to whom they belong.
pub fn answer(p: &Probe, reserved: &[(bool, u16, String)]) -> Result<Value, String> {
    if p.ports.len() > 64 || p.services.len() > 64 || p.nets.len() > 64 || p.alternatives > 10 {
        return Err("too many questions at once".into());
    }
    let owner = |udp, port| reserved.iter().find(|(u, q, _)| (*u, *q) == (udp, port)).map(|(_, _, n)| n);
    let free = |udp, port| owner(udp, port).is_none() && bind(p.bind, udp, port).is_ok();
    let mut offered = Vec::new();
    let ports: Vec<Value> = p
        .ports
        .iter()
        .map(|&(udp, port)| {
            let proto = if udp { "udp" } else { "tcp" };
            let why = match owner(udp, port) {
                Some(n) => Some((format!("tunnel {n}"), format!("used by tunnel {n}"))),
                None => bind(p.bind, udp, port).err().map(|e| {
                    let by = system::listener(udp, port).unwrap_or_default();
                    let text = if by.is_empty() { e } else { format!("used by {by}") };
                    (by, text)
                }),
            };
            json!({ "protocol": proto, "port": port, "free": why.is_none(),
                "by": why.as_ref().map(|w| &w.0), "reason": why.as_ref().map(|w| &w.1) })
        })
        .collect();
    if p.alternatives > 0 {
        // Free for every protocol that is asked for, near the first port that is not.
        let mut kinds: Vec<bool> = p.ports.iter().map(|x| x.0).collect();
        kinds.sort_unstable();
        kinds.dedup();
        let start = p.ports.first().map_or(7000, |x| x.1).max(1023);
        for q in (1..=2000u16).filter_map(|i| start.checked_add(i)).chain(7000..9000) {
            if offered.len() >= usize::from(p.alternatives) {
                break;
            }
            let asked = p.ports.iter().any(|x| x.1 == q);
            if !asked && !offered.contains(&q) && kinds.iter().all(|u| free(*u, q)) {
                offered.push(q);
            }
        }
    }
    let services: Vec<Value> = p
        .services
        .iter()
        .map(|&(udp, port)| {
            json!({ "protocol": if udp { "udp" } else { "tcp" }, "port": port, "by": system::listener(udp, port),
                "listening": bind(None, udp, port).is_err() })
        })
        .collect();
    let nets: Vec<Value> =
        p.nets.iter().map(|n| json!({ "net": n, "reason": discover::check_conflicts("", *n, &[]).err() })).collect();
    let route = p.toward.map(|a| match discover::toward(a) {
        Ok(e) => json!(e),
        Err(e) => json!({ "error": e }),
    });
    Ok(
        json!({ "ports": ports, "alternatives": offered, "services": services, "nets": nets, "route": route, "cpu_ticks": system::cpu_ticks() }),
    )
}

fn module(t: Transport) -> Option<(&'static str, &'static str, u8)> {
    Some(match t {
        Transport::Gre => ("ip_gre", "gre", 0),
        Transport::Gre6 => ("ip6_gre", "ip6gre", 0),
        Transport::Ipip => ("ipip", "ipip", 4),
        Transport::Ip6ip4 => ("sit", "sit", 41),
        Transport::Ip4ip6 => ("ip6_tunnel", "ip6tnl", 4),
        Transport::Ip6ip6 => ("ip6_tunnel", "ip6tnl", 41),
        Transport::Vxlan => ("vxlan", "vxlan", 0),
        Transport::Geneve => ("geneve", "geneve", 0),
        Transport::Wireguard => ("wireguard", "wireguard", 0),
        Transport::Esp => ("xfrm_interface", "xfrm", 0),
        _ => return None,
    })
}
/// Why this kernel cannot make such a tunnel; `None` if it can.
fn kernel(t: Transport, release: &str) -> Option<String> {
    let (name, kind, inner_proto) = module(t)?;
    if Path::new("/sys/module").join(name).exists() {
        return None;
    }
    let dir = Path::new("/lib/modules").join(release);
    let list = system::file(dir.join("modules.dep"));
    if !list.is_empty() {
        let all = format!("{list}\n{}", system::file(dir.join("modules.builtin")));
        let has = all.contains(&format!("/{name}.ko"));
        return (!has).then(|| format!("the kernel {release} has no module {name}"));
    }
    if t == Transport::Esp {
        return Some(format!("the kernel {release} has no module xfrm_interface"));
    }
    // No list of modules: only trying tells. The device is never used and gone at once.
    let v6 = t.outer_v6();
    let ip = |n| if v6 { IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, n]) } else { IpAddr::from([192, 0, 2, n as u8]) };
    let s = TunnelSpec { kind, inner_proto, local: ip(1), remote: ip(2), ttl: 64, key: None, link: 0 };
    let mut nl = Netlink::new().ok()?;
    match nl.create_tunnel("tt-trial", &s) {
        Ok(()) => {
            if let Ok(Some(l)) = nl.link("tt-trial") {
                let _ = nl.delete_link(l.index);
            }
            None
        }
        Err(e) if e.errno == libc::EOPNOTSUPP => {
            Some(format!("the kernel {release} does not support this tunnel type (module {name})"))
        }
        Err(e) if e.errno == libc::EEXIST => None,
        Err(e) => Some(format!("the kernel refused a trial: {e}")),
    }
}

/// Every transport this engine knows, and whether this server can use it.
pub fn capabilities() -> Value {
    let release = system::kernel();
    let addresses = discover::addresses().unwrap_or_default();
    let has6 = addresses.iter().any(|(_, a)| a.is_ipv6());
    let tun = Path::new("/dev/net/tun").exists();
    let list: Vec<Value> = Transport::ALL
        .iter()
        .map(|&(t, name)| {
            let why = if t.outer_v6() && !has6 {
                Some("no global IPv6 address".to_string())
            } else if (t.is_plane() || t == Transport::Eoip) && !tun {
                Some("/dev/net/tun is missing".into())
            } else {
                kernel(t, &release)
            };
            json!({ "transport": name, "direct": t.is_direct(), "ok": why.is_none(), "reason": why,
                "tcp": !t.is_direct() && t.occupies(false), "udp": !t.is_direct() && t.occupies(true), "udp_port": t.udp_port(), "outer_v6": t.outer_v6(), "inner_v6": t.inner_v6(),
                "keyed": t.keyed(),
                "factor": t.wire_factor(), "experimental": t.experimental() })
        })
        .collect();
    // All methods in their order, each with the exact reason if it cannot be used here.
    let methods: Vec<Value> = crate::catalog::all()
        .map(|m| {
            let mut v = m.describe();
            let here = m.transport.and_then(|t| list.iter().find(|l| l["transport"] == t.name()));
            v["reason"] = here.map_or(json!(m.blocked), |h| h["reason"].clone());
            v["ok"] = v["reason"].is_null().into();
            v
        })
        .collect();
    let forwarding = system::file("/proc/sys/net/ipv4/ip_forward") == "1";
    let nft = if crate::host::program("nft").is_none() {
        Some("nftables is not installed on this server (package nftables)")
    } else if !forwarding {
        Some("IP forwarding is off on this server; switch it on under System")
    } else {
        None
    };
    let haproxy = crate::forward::haproxy::find();
    let engines = json!([
        { "id": "titan", "name": "TITAN", "ok": true, "protocols": "TCP and UDP" },
        { "id": "nftables", "name": "nftables", "ok": nft.is_none(), "reason": nft, "protocols": "TCP and UDP" },
        { "id": "haproxy", "name": "HAProxy", "ok": haproxy.is_ok(), "reason": haproxy.as_ref().err(),
          "version": haproxy.as_ref().ok().map(|h| &h.1), "protocols": "TCP" },
    ]);
    let nics = discover::nics();
    json!({ "transports": list, "methods": methods, "engines": engines, "nics": nics, "forwarding": forwarding,
        "addresses": addresses, "kernel": release, "cpus": system::cpus(), "hardware": system::hardware() })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ask(v: Value) -> Probe {
        serde_json::from_value(v).unwrap()
    }
    #[tokio::test]
    async fn taken_ports_are_found_with_alternatives() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let near = port.checked_add(1).unwrap_or(7000);
        let p = ask(json!({ "ports": [[false, port]], "alternatives": 5, "services": [[false, port]] }));
        let v = answer(&p, &[(false, near, "t9".into())]).unwrap();
        assert_eq!(v["ports"][0]["free"], false, "{v}");
        assert_eq!(v["services"][0]["listening"], true, "{v}");
        let alt: Vec<u64> = v["alternatives"].as_array().unwrap().iter().filter_map(Value::as_u64).collect();
        assert_eq!(alt.len(), 5);
        assert!(!alt.contains(&u64::from(port)) && !alt.contains(&u64::from(near)), "{alt:?}");
        // The other protocol is a different matter.
        let v = answer(&ask(json!({ "ports": [[true, port]] })), &[]).unwrap();
        assert_eq!(v["ports"][0]["free"], true, "{v}");
        let v = answer(&ask(json!({ "ports": [[false, near]] })), &[(false, near, "t9".into())]).unwrap();
        assert_eq!(v["ports"][0]["by"], "tunnel t9");
    }
    #[test]
    fn every_transport_is_listed() {
        let v = capabilities();
        assert_eq!(v["transports"].as_array().unwrap().len(), Transport::ALL.len());
        for t in v["transports"].as_array().unwrap() {
            assert!(t["ok"] == true || t["reason"].as_str().is_some_and(|r| !r.is_empty()), "{t}");
        }
    }
}
