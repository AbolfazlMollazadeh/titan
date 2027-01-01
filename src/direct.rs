//! Direct tunnels. GRE/IPIP/SIT/ip6tnl run entirely in the kernel: TITAN only
//! configures the interface and monitors it, so packets never enter userspace.
//! ESP adds TITAN's key exchange to the kernel's IPsec. TITAN UDP and ICMP are carried by
//! the workers in `plane`; EoIP, which has no driver either, by `userspace`.
//!
//! A tunnel is called connected only after data made for this very check has gone both
//! ways through its inner interface (`forward::prove`).
use crate::config::{Direct, Keys, Role, Transport, Tunnel};
use crate::netlink::{Link, Netlink, NlError, TunnelSpec, WireGuard};
use crate::options::{Forwarder, Profile, Side, TuningProfile};
use crate::ping::Pinger;
use crate::plane::{self, Control, Link as Peer, Plain, Plane, Setup, Voice};
use crate::status::{Level, State, Status};
use crate::userspace::UserPlane;
use crate::{discover, forward, pki, sys};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub struct Prepared {
    pub mtu: u32,
    pub local: IpAddr,
    carrier: Carrier,
}
/// Who moves the packets.
enum Carrier {
    Kernel,
    Eoip(UserPlane),
    Plane(Box<Plane>),
    /// The kernel, with keys of ours.
    Esp,
}

/// Interfaces are only ever modified or deleted when their alias has this form.
fn alias(name: &str, hash: &str) -> String {
    format!("titan:{name}:{hash}")
}
pub fn owner(l: &Link) -> Option<(&str, &str)> {
    l.alias.strip_prefix("titan:")?.rsplit_once(':')
}

fn spec(t: Transport, d: &Direct, local: IpAddr, link: i32) -> Option<TunnelSpec> {
    let (kind, inner_proto) = match t {
        Transport::Gre => ("gre", 0),
        Transport::Gre6 => ("ip6gre", 0),
        Transport::Ipip => ("ipip", 4),
        Transport::Ip6ip4 => ("sit", 41),
        Transport::Ip4ip6 => ("ip6tnl", 4),
        Transport::Ip6ip6 => ("ip6tnl", 41),
        Transport::Vxlan => ("vxlan", 0),
        Transport::Geneve => ("geneve", 0),
        Transport::Wireguard => ("wireguard", 0),
        _ => return None,
    };
    Some(TunnelSpec { kind, inner_proto, local, remote: d.remote, ttl: d.ttl, key: d.key, link })
}

fn keys(index: i32, k: &Keys, d: &Direct) -> Result<(), String> {
    let IpAddr::V4(remote) = d.remote else { return Err("WireGuard tunnels need IPv4 endpoints".into()) };
    let (private, peer, psk) = (pki::decode(&k.private.0)?, pki::decode(&k.peer)?, pki::decode(&k.psk.0)?);
    if [&private, &peer, &psk].iter().any(|k| k.len() != 32) {
        return Err("invalid WireGuard key".into());
    }
    let whole = if d.peer_address.is_ipv4() { 32 } else { 128 };
    let mut allowed = vec![(d.peer_address, whole)];
    allowed.extend(d.routes.iter().map(|r| (r.ip, r.prefix)));
    let w = WireGuard {
        private: &private,
        peer: &peer,
        psk: &psk,
        port: k.port,
        endpoint: std::net::SocketAddrV4::new(remote, k.port),
        allowed,
    };
    Netlink::wireguard(index, &w).map_err(|e| nl_err("cannot set the WireGuard keys", &e))
}

fn config_hash(t: &Tunnel, d: &Direct, local: IpAddr) -> String {
    // The rate limit is not part of the interface's identity: it changes on the
    // live interface, and interfaces of versions without it stay adoptable.
    let d = format!("{d:?}");
    let d = d.rsplit_once(", rate_limit: ").map_or(d.clone(), |(d, _)| format!("{d} }}"));
    let mut s = format!("v1|{:?}|{:?}|{local}|{d}", t.transport, t.role);
    if let Some(k) = &t.direct.as_ref().and_then(|d| d.wireguard.as_ref()) {
        s += &format!("|{}|{}|{}|{}", k.port, k.private.0, k.peer, k.psk.0);
    }
    // Only what is set, for the same reason.
    let o = &t.options;
    for (k, v) in [("nic", &o.nic), ("name", &o.interface)] {
        if let Some(v) = v {
            s += &format!("|{k}={v}");
        }
    }
    let h = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, s.as_bytes());
    h.as_ref()[..4].iter().map(|b| format!("{b:02x}")).collect()
}

fn nl_err(what: &str, e: &NlError) -> String {
    match e.errno {
        libc::EOPNOTSUPP => format!("{what}: this kernel does not support the tunnel type"),
        libc::EPERM => format!("{what}: permission denied (CAP_NET_ADMIN required)"),
        libc::EEXIST => format!("{what}: an identical tunnel or route already exists"),
        _ => format!("{what}: {e}"),
    }
}

/// How the other server is reached, and from which of our addresses.
pub fn outer_endpoint(t: &Tunnel, d: &Direct) -> Result<discover::Endpoint, String> {
    let o = &t.options;
    let mut ep = match (&o.nic, &o.socks) {
        (_, Some(p)) if p.proxy.ip().is_loopback() || discover::addresses()?.iter().any(|a| a.1 == p.proxy.ip()) => {
            discover::Endpoint {
                interface: "lo".into(),
                local: p.proxy.ip(),
                gateway: None,
                link_mtu: 1500,
                private: true,
            }
        }
        (Some(n), s) => discover::through(n, s.as_ref().map_or(d.remote, |s| s.proxy.ip()))?,
        (None, Some(p)) => discover::toward(p.proxy.ip())?,
        // A server that waits for its client from any address.
        (None, None) if d.remote.is_unspecified() => discover::default_endpoint(d.remote.is_ipv6())?,
        (None, None) => discover::toward(d.remote)?,
    };
    let mut nl = Netlink::new().map_err(|e| nl_err("netlink", &e))?;
    if nl.link(&ep.interface).ok().flatten().is_some_and(|l| owner(&l).is_some()) {
        return Err(format!("routing loop: {} is reached through tunnel {}", d.remote, ep.interface));
    }
    if let Some(l) = d.local {
        ep.local = l;
    } else if !o.pool.is_empty() {
        let own: Vec<IpAddr> = discover::addresses()?.into_iter().map(|(_, a)| a).collect();
        if let Some(a) = o.choose(&own, 0)? {
            ep.local = a;
        }
    }
    Ok(ep)
}

/// Packets the shaper may hold: a tenth of a second is good for throughput, a hundredth
/// for delay.
fn shaper_ms(t: &Tunnel) -> f64 {
    use crate::options::Profile;
    if t.options.vip.tuning_profile == crate::options::TuningProfile::Latency {
        return 10.0;
    }
    match t.options.mode {
        Profile::Throughput => 100.0,
        Profile::ThroughputGaming => 25.0,
        Profile::Gaming => 10.0,
    }
}

/// What is left for a packet inside when `outer` bytes fit on the way.
fn inner_mtu(t: &Tunnel, d: &Direct, outer: u32) -> u32 {
    let head =
        t.overhead(d.key.is_some()) + t.options.socks.as_ref().map_or(0, |_| if d.remote.is_ipv6() { 22 } else { 10 });
    let min = if t.transport.inner_v6() { 1280 } else { 576 };
    let outer = if t.transport.is_vip() { outer.min(VIP_MTU + head) } else { outer };
    let userspace = t.transport.is_plane() || t.transport == Transport::Eoip;
    outer.saturating_sub(head).clamp(min, if userspace { 9000 } else { 65000 })
}

/// Create (or adopt) and configure the interface. Any failure rolls back.
pub async fn prepare(t: &Tunnel, d: &Direct, st: &Status) -> Result<Prepared, String> {
    let ep = outer_endpoint(t, d)?;
    let local = ep.local;
    if local == d.remote {
        return Err("local and peer address are identical".into());
    }
    let ifname = t.iface();
    let hash = config_hash(t, d, local);
    let mut nl = Netlink::new().map_err(|e| nl_err("netlink", &e))?;
    let userspace = t.transport.is_plane() || t.transport == Transport::Eoip;
    let esp = t.transport == Transport::Esp;
    if let Some(n) = &t.options.nic
        && let Err(e) = discover::through(n, if d.remote.is_unspecified() { local } else { d.remote })
    {
        return Err(e);
    }

    // The interface may have had another name before.
    for l in nl.links().map_err(|e| nl_err("netlink", &e))? {
        if l.name != ifname && owner(&l).is_some_and(|(n, _)| n == t.name) {
            nl.delete_link(l.index).map_err(|e| nl_err("cannot remove the former interface", &e))?;
        }
    }
    if let Some(l) = nl.link(&ifname).map_err(|e| nl_err("netlink", &e))? {
        match owner(&l) {
            Some((n, h)) if n == t.name => {
                if h == hash && l.up && !userspace {
                    st.log(format!("Adopted running interface {ifname} (mtu {})", l.mtu));
                    // Never take a forwarding tunnel down over this.
                    if let Err(e) = shape(t, d) {
                        st.log(e);
                    }
                    return Ok(Prepared {
                        mtu: l.mtu,
                        local,
                        carrier: if esp { Carrier::Esp } else { Carrier::Kernel },
                    });
                }
                nl.delete_link(l.index).map_err(|e| nl_err("cannot replace interface", &e))?;
            }
            _ => return Err(format!("interface {ifname} already exists and is not managed by TITAN")),
        }
    }
    if esp {
        plane::esp::cleanup(&t.name);
    }
    discover::check_conflicts(&ifname, d.address, &d.routes)?;

    let mtu = match d.mtu {
        Some(m) => m,
        None => {
            let known = !d.remote.is_unspecified() && t.options.socks.is_none();
            let probe = match Pinger::new(d.remote, Some(local), None).ok().filter(|_| known) {
                Some(mut p) => p.path_mtu(ep.link_mtu.min(9000)).await,
                None => None,
            };
            match probe {
                Some(p) if p < ep.link_mtu => st.log(format!("Path MTU {p} (link {})", ep.link_mtu)),
                Some(p) => st.log(format!("Path MTU {p} verified")),
                None => st.log(format!("Path MTU probe unanswered; using link MTU {}", ep.link_mtu)),
            }
            inner_mtu(t, d, probe.unwrap_or(ep.link_mtu).min(ep.link_mtu))
        }
    };

    let nic = match &t.options.nic {
        Some(n) => nl.link(n).map_err(|e| nl_err("netlink", &e))?.map_or(0, |l| l.index),
        None => 0,
    };
    let setup = Setup {
        ifname: &ifname,
        transport: t.transport,
        options: &t.options,
        side: t.side(),
        // Raw profiles sign the address they send from.
        local: (d.local.is_some()
            || !t.options.pool.is_empty()
            || t.transport.is_vip()
            || t.transport.carried()
            || t.transport == Transport::Spoof)
            .then_some(local),
        remote: d.remote,
        port: d.wireguard.as_ref().map_or(0, |k| k.port),
        ttl: d.ttl,
        id: d.key.unwrap_or(0) as u16,
    };
    let carrier = match t.transport {
        Transport::Eoip => Carrier::Eoip(UserPlane::open(&ifname, setup.id, local, d.remote, d.ttl)?),
        k if k.is_plane() => Carrier::Plane(Box::new(Plane::open(&setup)?)),
        Transport::Esp => {
            nl.create_xfrm(&ifname, plane::esp::number(&t.name), nic)
                .map_err(|e| nl_err("cannot create interface", &e))?;
            Carrier::Esp
        }
        _ => {
            let s = spec(t.transport, d, local, nic).ok_or("no driver for this kind of tunnel")?;
            nl.create_tunnel(&ifname, &s).map_err(|e| nl_err("cannot create interface", &e))?;
            Carrier::Kernel
        }
    };
    let link = nl.link(&ifname).map_err(|e| nl_err("netlink", &e))?.ok_or("interface vanished")?;
    let configure = |nl: &mut Netlink| -> Result<(), String> {
        nl.set_link(link.index, &alias(&t.name, &hash), mtu).map_err(|e| nl_err("cannot set MTU", &e))?;
        if let Some(k) = d.wireguard.as_ref().filter(|_| t.transport == Transport::Wireguard) {
            keys(link.index, k, d)?;
        }
        if let Carrier::Plane(p) = &carrier {
            let _ = nl.set_queue(link.index, p.active.tuning.queue);
        }
        nl.add_addr(link.index, d.address.ip, d.address.prefix).map_err(|e| nl_err("cannot add address", &e))?;
        shape(t, d)?;
        nl.set_up(link.index).map_err(|e| nl_err("cannot enable interface", &e))?;
        for r in &d.routes {
            nl.add_route(link.index, r.ip, r.prefix).map_err(|e| nl_err(&format!("cannot add route {r}"), &e))?;
        }
        if d.mss_clamp { mss_clamp(&t.name, &ifname, mtu) } else { Ok(()) }
    };
    if let Err(e) = configure(&mut nl) {
        let undo = nl.delete_link(link.index);
        drop_firewall(&t.name);
        return Err(match undo {
            Ok(()) => format!("{e} (rolled back)"),
            Err(u) => format!("{e}; ROLLBACK FAILED, remove {ifname} manually: {u}"),
        });
    }
    if t.transport == Transport::Icmp && t.side() == Side::Server {
        // Without this the kernel answers every request, and each packet of the client
        // comes back to it once more for nothing.
        quiet(quiet_echo(&t.name, d.remote, setup.id, 0x5454_4e01), st);
    }
    if t.transport == Transport::VipIcmp {
        // The same, whichever end the kernel answers at.
        let theirs = u32::from(t.side() == Side::Server);
        quiet(quiet_echo(&t.name, d.remote, setup.port, 0x5454_5600 | theirs), st);
    }
    if t.transport == Transport::Spoof {
        // Forged packets are not connections: without this every one of them
        // pays a conntrack lookup (and the TCP shape, PSH+ACK without a
        // handshake, is INVALID to the usual firewall rules). Best effort:
        // the tunnel also works tracked, only slower.
        match spoof_notrack(t, d, local) {
            Ok(()) => st.log("Spoof packets bypass connection tracking (notrack)"),
            Err(e) => st.log(format!("Spoof packets stay connection-tracked, which costs speed: {e}")),
        }
    }
    st.log(format!("Interface {ifname} up: {local} -> {}, {}, mtu {mtu}", d.remote, d.address));
    Ok(Prepared { mtu, local, carrier })
}
fn quiet(r: Result<(), String>, st: &Status) {
    match r {
        Ok(()) => st.log("The kernel's own echo replies to this tunnel are dropped"),
        Err(e) => st.log(format!("The kernel's own echo replies double the return traffic: {e}")),
    }
}

pub fn same_but_rate(a: &Direct, b: &Direct) -> bool {
    a.rate_limit != b.rate_limit && Direct { rate_limit: None, ..a.clone() } == Direct { rate_limit: None, ..b.clone() }
}

/// Another MTU on the live interface, which keeps its identity up to date.
pub fn remtu(t: &Tunnel, d: &Direct, st: &Status) -> Result<(), String> {
    set_mtu(t, d, d.mtu.ok_or("no MTU")?, st)
}
fn set_mtu(t: &Tunnel, d: &Direct, mtu: u32, st: &Status) -> Result<(), String> {
    let local = outer_endpoint(t, d)?.local;
    let mut nl = Netlink::new().map_err(|e| nl_err("netlink", &e))?;
    let l = nl.link(&t.iface()).map_err(|e| nl_err("netlink", &e))?.ok_or("interface vanished")?;
    if owner(&l).is_none_or(|(n, _)| n != t.name) {
        return Err("the interface is not managed by TITAN".into());
    }
    nl.set_link(l.index, &alias(&t.name, &config_hash(t, d, local)), mtu).map_err(|e| nl_err("cannot set MTU", &e))?;
    st.update(|i| i.mtu = Some(mtu));
    st.log(format!("MTU changed from {} to {mtu}", l.mtu));
    if d.mss_clamp {
        mss_clamp(&t.name, &t.iface(), mtu)?;
    }
    shape(t, d)
}

/// The way between two servers changes, and with it what fits. An automatic MTU is therefore
/// looked at again from time to time, and at once when full-size packets stop to arrive.
async fn follow_mtu(t: &Tunnel, d: &Direct, local: IpAddr, st: &Status) {
    if d.mtu.is_some() {
        return std::future::pending().await;
    }
    let every = std::env::var("TITAN_MTU_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(1800);
    let every = Duration::from_secs(every);
    let mut last = std::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(5).min(every)).await;
        let i = st.info();
        let stuck = i.degraded.as_deref() == Some(TOO_LARGE) && last.elapsed() > Duration::from_secs(20);
        if i.state != State::Connected || (last.elapsed() < every && !stuck) {
            continue;
        }
        last = std::time::Instant::now();
        let Some(now) = i.mtu else { continue };
        // The same twice: one lost packet is no reason to change anything.
        let Some(new) = fitting(t, d, local, now).await.filter(|n| *n != now) else { continue };
        tokio::time::sleep(Duration::from_secs(3)).await;
        if fitting(t, d, local, now).await == Some(new)
            && let Err(e) = set_mtu(t, d, new, st)
        {
            st.log(format!("The path takes packets of {new} now, but the MTU could not be changed: {e}"));
        }
    }
}
/// The MTU that fits now. `None`: it cannot be told.
async fn fitting(t: &Tunnel, d: &Direct, local: IpAddr, now: u32) -> Option<u32> {
    if !d.remote.is_unspecified() && t.options.socks.is_none() {
        let link = outer_endpoint(t, d).ok()?.link_mtu;
        let mut p = Pinger::new(d.remote, Some(local), None).ok()?;
        if let Some(m) = p.path_mtu(link.min(9000)).await {
            return Some(inner_mtu(t, d, m.min(link)));
        }
    }
    // Servers that do not answer: at least what is in use must pass through the tunnel.
    let mut p = Pinger::new(d.peer_address, Some(d.address.ip), Some(&t.iface())).ok()?;
    p.exact_mtu(now).await.map(|m| m.max(if t.transport.inner_v6() { 1280 } else { 576 }))
}
/// Said of a tunnel whose MTU is too large.
const TOO_LARGE: &str = "small packets pass, full-size ones do not: lower the MTU";

/// What fits on the way to `remote`, and through the tunnel if there is one. Sends a few
/// dozen echo requests; changes nothing.
pub async fn path(
    remote: IpAddr,
    tunnel: Option<(&Tunnel, &Direct)>,
    st: &Status,
) -> Result<serde_json::Value, String> {
    let ep = discover::toward(remote)?;
    let mut out = serde_json::json!({ "remote": remote, "interface": ep.interface, "link_mtu": ep.link_mtu });
    let mut p = Pinger::new(remote, Some(ep.local), None).map_err(|e| e.to_string())?;
    let (mut v, n) = (Vec::new(), 10);
    for _ in 0..n {
        if let Some(r) = p.ping(Duration::from_secs(1)).await {
            v.push(r.as_secs_f64() * 1e3);
        } else if v.is_empty() {
            break;
        }
    }
    // Many networks drop echo requests. That says nothing about the MTU or about loss.
    let answered = !v.is_empty();
    out["answered"] = answered.into();
    let outer = if answered {
        out["latency"] = latency_summary(&v, n);
        p.exact_mtu(ep.link_mtu.min(9000)).await
    } else {
        None
    };
    out["path_mtu"] = serde_json::json!(outer);
    let Some((t, d)) = tunnel else { return Ok(out) };
    let overhead = t.overhead(d.key.is_some());
    let mtu = st.info().mtu.ok_or("the tunnel is not running")?;
    let mut inner = Pinger::new(d.peer_address, Some(d.address.ip), Some(&t.iface())).map_err(|e| e.to_string())?;
    let alive = inner.ping(Duration::from_secs(2)).await.is_some();
    let fits = if alive { inner.exact_mtu(mtu).await } else { None };
    let min = if t.transport.inner_v6() { 1280 } else { 576 };
    // Only a measured path allows a recommendation.
    let best = outer.map(|m| m.saturating_sub(overhead).clamp(min, 65000));
    out["tunnel"] = serde_json::json!({
        "mtu": mtu, "configured": d.mtu, "overhead": overhead, "answered": alive, "largest_verified": fits,
        "mtu_works": alive.then_some(fits == Some(mtu)), "recommended": best,
    });
    Ok(out)
}

/// Bring the egress shaper of a TITAN interface in line with the configuration.
///
/// The configured rate means the outer packets, the shaper sees the inner ones.
pub fn shape(t: &Tunnel, d: &Direct) -> Result<(), String> {
    let ifname = &t.iface();
    let mut nl = Netlink::new().map_err(|e| nl_err("netlink", &e))?;
    let l = nl.link(ifname).map_err(|e| nl_err("netlink", &e))?.ok_or("interface vanished")?;
    let mtu = f64::from(l.mtu);
    let inner = mtu / (mtu + f64::from(t.overhead(d.key.is_some())));
    let rate = d.rate_limit.map(|m| (f64::from(m) * 125_000.0 * inner) as u32);
    nl.set_rate(l.index, rate, shaper_ms(t)).map_err(|e| nl_err("cannot set the rate limit", &e))
}

/// Remove the tunnel's interface and firewall table, only if owned.
pub fn teardown(name: &str) -> Result<(), String> {
    let mut nl = Netlink::new().map_err(|e| nl_err("netlink", &e))?;
    let links = nl.links().map_err(|e| nl_err("netlink", &e))?;
    if let Some(l) = links.iter().find(|l| owner(l).is_some_and(|(n, _)| n == name)) {
        match nl.delete_link(l.index) {
            // Userspace tunnels lose their interface by themselves when their file closes.
            Err(e) if e.errno != libc::ENODEV => return Err(nl_err("cannot delete interface", &e)),
            _ => {}
        }
    }
    plane::esp::cleanup(name);
    drop_firewall(name);
    forward::kernel::remove(name);
    Ok(())
}

/// Names of tunnels with a live TITAN interface (used by uninstall).
pub fn owned() -> Result<Vec<String>, String> {
    let mut nl = Netlink::new().map_err(|e| nl_err("netlink", &e))?;
    let links = nl.links().map_err(|e| nl_err("netlink", &e))?;
    Ok(links.iter().filter_map(|l| owner(l).map(|(n, _)| n.to_string())).collect())
}

/// Name of an nftables table that belongs to one tunnel.
pub fn table(name: &str) -> String {
    if crate::config::short_name(name) {
        return format!("titan_{}", name.replace('-', "_"));
    }
    // "a-b" and "a_b", or "A" and "a", must not share one.
    let h = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, name.as_bytes());
    format!("titan__{}", h.as_ref()[..6].iter().map(|b| format!("{b:02x}")).collect::<String>())
}
/// Drop the kernel's automatic answers to the requests of this tunnel, nothing else:
/// they repeat our payload with the client's direction byte.
fn quiet_echo(name: &str, remote: IpAddr, id: u16, mark: u32) -> Result<(), String> {
    let t = table(name);
    let to = if remote.is_unspecified() { String::new() } else { format!("ip daddr {remote} ") };
    nft(&format!(
        "table ip {t} {{}}\ndelete table ip {t}\ntable ip {t} {{\nchain echo {{ type filter hook output priority 0; policy accept;\n\
         {to}icmp type echo-reply icmp id {id} @th,64,32 {mark:#x} counter drop\n}}\n}}\n"
    ))
}
pub fn nft(script: &str) -> Result<(), String> {
    run_nft(&["-f", "-"], script)
}
/// Is the script right, and would the kernel take it? Changes nothing.
pub fn nft_check(script: &str) -> Result<(), String> {
    run_nft(&["-c", "-f", "-"], script)
}
/// Remove tables of tunnels that do not exist any more. `known`: names of those that do.
pub fn sweep_tables(known: &[String]) {
    let keep: Vec<String> =
        known.iter().flat_map(|n| [table(n), format!("{}_fwd", table(n)), format!("{}_spoof", table(n))]).collect();
    let Ok(o) = Command::new("nft").args(["list", "tables"]).output() else { return };
    for l in String::from_utf8_lossy(&o.stdout).lines() {
        let w: Vec<_> = l.split_whitespace().collect();
        if let ["table", family @ ("ip" | "inet"), name] = w[..]
            && name.starts_with("titan_")
            && !keep.iter().any(|k| k == name)
        {
            let _ = Command::new("nft").args(["delete", "table", family, name]).status();
        }
    }
    let ids: Vec<u32> = known.iter().map(|n| plane::esp::number(n)).collect();
    if let Ok(mut nl) = Netlink::xfrm() {
        let all = nl.associations().unwrap_or_default();
        for a in all.iter().filter(|a| a.id >> 24 == 0x54 && !ids.contains(&a.id)) {
            nl.forget_xfrm(a.id);
        }
    }
}
fn run_nft(args: &[&str], script: &str) -> Result<(), String> {
    let mut c = Command::new("nft")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("nft is not installed or cannot run: {e}"))?;
    if let Some(mut i) = c.stdin.take() {
        i.write_all(script.as_bytes()).map_err(|e| e.to_string())?;
    }
    let o = c.wait_with_output().map_err(|e| e.to_string())?;
    if o.status.success() { Ok(()) } else { Err(format!("nft: {}", String::from_utf8_lossy(&o.stderr).trim())) }
}
/// Dedicated nftables table; no existing table or chain is touched. The kernel
/// only ever lowers MSS with this expression.
fn mss_clamp(name: &str, ifname: &str, mtu: u32) -> Result<(), String> {
    let t = table(name);
    let mut rules = String::new();
    for (chain, hook, dirs) in [
        ("mss_forward", "forward", &["iifname", "oifname"][..]),
        ("mss_output", "output", &["oifname"]),
        ("mss_input", "input", &["iifname"]),
    ] {
        rules += &format!("chain {chain} {{ type filter hook {hook} priority -150; policy accept;\n");
        for dir in dirs {
            for (fam, hdr) in [("ipv4", 40), ("ipv6", 60)] {
                rules += &format!(
                    "{dir} \"{ifname}\" meta nfproto {fam} tcp flags syn tcp option maxseg size set {}\n",
                    mtu.saturating_sub(hdr)
                );
            }
        }
        rules += "}\n";
    }
    nft(&format!("table inet {t} {{}}\ndelete table inet {t}\ntable inet {t} {{\n{rules}}}\n"))
}
fn drop_firewall(name: &str) {
    let t = table(name);
    // The tables are absent for most tunnels, so failure is expected.
    for name in [t.clone(), format!("{t}_spoof")] {
        for family in ["inet", "ip"] {
            let mut c = Command::new("nft");
            let _ = c.args(["delete", "table", family, &name]).stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
    }
}

/// The nftables script that keeps a Spoof tunnel's forged packets out of
/// connection tracking, in both directions and for nothing else: only the
/// configured forged addresses, the real address of the other server, the
/// protocol number on the wire and, where the shape has one, the tunnel port.
fn spoof_notrack_script(t: &Tunnel, d: &Direct, local: IpAddr) -> Option<String> {
    let o = &t.options;
    let (IpAddr::V4(local), IpAddr::V4(remote)) = (local, d.remote) else { return None };
    let proto = if o.protocol == 0 { o.spoof.method.protocol() } else { o.protocol };
    // A port match also fixes the protocol number, so it is only right when
    // the number on the wire is the shape's own.
    let port = d.wireguard.as_ref().map_or(0, |k| k.port);
    let dport = match (o.spoof.method, proto, port) {
        (crate::options::SpoofMethod::Udp, 17, 1..) => format!(" udp dport {port}"),
        (crate::options::SpoofMethod::Tcp, 6, 1..) => format!(" tcp dport {port}"),
        _ => String::new(),
    };
    let set = |ips: &[std::net::Ipv4Addr]| ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
    let (mine, theirs) = (set(&o.spoof.source_ips), set(&o.spoof.peer_ips));
    let name = format!("{}_spoof", table(&t.name));
    Some(format!(
        "table inet {name} {{}}\ndelete table inet {name}\ntable inet {name} {{\n\
         chain in {{ type filter hook prerouting priority raw; policy accept;\n\
         ip saddr {{ {theirs} }} ip daddr {local} meta l4proto {proto}{dport} counter ct notrack\n}}\n\
         chain out {{ type filter hook output priority raw; policy accept;\n\
         ip saddr {{ {mine} }} ip daddr {remote} meta l4proto {proto}{dport} counter ct notrack\n}}\n}}\n"
    ))
}
fn spoof_notrack(t: &Tunnel, d: &Direct, local: IpAddr) -> Result<(), String> {
    match spoof_notrack_script(t, d, local) {
        Some(script) => nft(&script),
        None => Err("Spoof needs IPv4 between the servers".into()),
    }
}

/// The end of a tunnel that must not connect again by itself.
pub const GIVE_UP: &str = "the connection was lost and automatic reconnect is off; start the tunnel again";

/// Monitor the tunnel until cancelled. An error makes the supervisor rebuild it.
/// `attempt`: failures in a row, so that a client with several sources tries them in turn.
pub async fn run(
    t: &Tunnel,
    d: &Direct,
    p: Prepared,
    st: &Arc<Status>,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let ifname = t.iface();
    st.update(|i| {
        i.mtu = Some(p.mtu);
        i.peer = d.remote.to_string();
        i.source = Some(p.local);
        i.active = serde_json::Value::Null;
    });
    st.set(State::Waiting, "waiting for peer");
    let link = std::sync::OnceLock::new();
    let health = monitor(t, d, &ifname, p.local, st, &link);
    let carrier = async {
        match p.carrier {
            Carrier::Kernel => std::future::pending().await,
            Carrier::Eoip(pl) => pl.run(st.clone()).await,
            Carrier::Plane(pl) => carry(t, d, *pl, p.mtu, st, &link).await,
            Carrier::Esp => esp(t, d, p.local, p.mtu, st, &link).await,
        }
    };
    tokio::select! {
        () = cancel.cancelled() => Ok(()),
        r = health => r,
        () = follow_mtu(t, d, p.local, st) => Ok(()),
        r = carrier => r,
    }
}

/// Which address may have a session, and where the client calls.
fn ends(t: &Tunnel, d: &Direct, port: u16) -> (Option<IpAddr>, Option<SocketAddr>) {
    let open = t.options.learn_peer || d.remote.is_unspecified();
    let client = t.side() == Side::Client;
    ((!open).then_some(d.remote), client.then_some(SocketAddr::new(d.remote, port)))
}

async fn carry(
    t: &Tunnel,
    d: &Direct,
    pl: Plane,
    mtu: u32,
    st: &Arc<Status>,
    link: &std::sync::OnceLock<Arc<Peer>>,
) -> Result<(), String> {
    for n in &pl.active.notes {
        st.log(format!("Note: {n}"));
    }
    st.update(|i| i.active = serde_json::json!(pl.active));
    if t.transport == Transport::Icmp {
        let (l, _rx) = Peer::new(Some(d.remote), st.clone());
        let _ = link.set(l.clone());
        let r = Arc::new(pl.start(l, None)?);
        return plane::knock(r).await;
    }
    let k = d.wireguard.as_ref().ok_or("the tunnel has no keys")?;
    let (mut fixed, mut to) = ends(t, d, k.port);
    let (mut relay, mut prefix) = (None, None);
    if let Some(s) = &t.options.socks {
        let r = plane::socks::Relay::open(s).await?;
        prefix = to.map(|t| plane::socks::header(t).into());
        (fixed, to) = (Some(r.at.ip()), Some(r.at));
        st.log(format!("SOCKS5 proxy {} relays through {}", s.proxy, r.at));
        relay = Some(r);
    }
    let (l, rx) = Peer::over(fixed, st.clone(), t.transport == Transport::Fusion);
    let _ = link.set(l.clone());
    let vip = t.transport.is_vip();
    let identity =
        if vip { plane::session::Identity::vip(k, &t.options.vip) } else { plane::session::Identity::new(k) }?;
    let r = Arc::new(pl.start(l.clone(), prefix.clone())?);
    let c = Control {
        link: l,
        rx,
        identity,
        side: t.side(),
        to,
        method: match t.transport {
            Transport::Rawtcp => b'T',
            Transport::Spoof => b'S',
            // Small letters are the profiles of VIP.
            Transport::VipIcmp => b'i',
            Transport::VipIpip => b'p',
            Transport::VipUdp => b'u',
            Transport::VipTcp => b't',
            Transport::VipGre => b'g',
            Transport::VipBip => b'b',
            Transport::Ah => b'A',
            Transport::Etherip => b'N',
            Transport::L2tp => b'L',
            Transport::Sixin4 => b'6',
            Transport::Sctp => b'C',
            Transport::Dccp => b'D',
            Transport::Ipcomp => b'P',
            Transport::Udplite => b'V',
            Transport::Hip => b'H',
            Transport::Mpls => b'M',
            Transport::Fusion => b'F',
            _ => b'U',
        },
        mtu: mtu as u16,
        beat: if vip { plane::Beat::of(&t.options.vip) } else { plane::Beat::default() },
        correction: (t.transport != Transport::Rawtcp).then_some(t.options.error_correction),
        // TITAN's gateway sends with a control that does not take loss for a full line. What is
        // tuned for games is not about throughput.
        light: t.options.forwarder == Forwarder::Titan
            && t.options.mode == Profile::Throughput
            && t.options.vip.tuning_profile != TuningProfile::Latency,
    };
    let lost = async {
        match &mut relay {
            Some(r) => r.over().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        r = plane::keep(c, Voice::Plane(r, prefix), Box::new(Plain)) => r,
        e = lost => Err(e),
    }
}

async fn esp(
    t: &Tunnel,
    d: &Direct,
    local: IpAddr,
    mtu: u32,
    st: &Arc<Status>,
    link: &std::sync::OnceLock<Arc<Peer>>,
) -> Result<(), String> {
    let k = d.wireguard.as_ref().ok_or("the tunnel has no keys")?;
    let IpAddr::V4(own) = local else { return Err("ESP needs IPv4 between the servers".into()) };
    let (fixed, to) = ends(t, d, k.port);
    let setup = Setup {
        ifname: "",
        transport: t.transport,
        options: &t.options,
        side: t.side(),
        local: Some(local),
        remote: d.remote,
        port: k.port,
        ttl: d.ttl,
        id: 0,
    };
    let doors = Arc::new(plane::esp::Doors::open(&setup, st)?);
    let (l, rx) = Peer::new(fixed, st.clone());
    let _ = link.set(l.clone());
    let c = Control {
        link: l.clone(),
        rx,
        identity: plane::session::Identity::new(k)?,
        side: t.side(),
        to,
        method: b'E',
        mtu: mtu as u16,
        beat: plane::Beat::default(),
        correction: None,
        light: false,
    };
    let keyed = Box::new(plane::esp::Esp::new(&t.name, own, st.clone()));
    tokio::select! {
        r = doors.listen(&l) => r,
        r = plane::keep(c, Voice::Socket(doors.clone()), keyed) => r,
    }
}

/// Inner MTU of a VIP tunnel unless one is chosen or the path is smaller: it fits behind every
/// profile on nearly every line.
pub const VIP_MTU: u32 = 1320;

/// An answer to a proof through the gateway counts for this long.
const FRESH: u64 = 30;

async fn monitor(
    t: &Tunnel,
    d: &Direct,
    ifname: &str,
    local: IpAddr,
    st: &Status,
    link: &std::sync::OnceLock<Arc<Peer>>,
) -> Result<(), String> {
    let mut ping =
        Pinger::new(d.peer_address, Some(d.address.ip), Some(ifname)).map_err(|e| format!("health probe: {e}"))?;
    let (mut ever, mut missed, mut loss, mut n) = (false, 0u32, 0f64, 0u32);
    let (iran, mut asked, mut mute) = (t.role == Role::Iran, 0u32, 0u32);
    let vip = t.transport.is_vip().then_some(&t.options.vip);
    let calm = vip.map_or(10, |v| v.heartbeat_interval).into();
    let mut good = std::time::Instant::now();
    loop {
        // One round: three probes, about every ten seconds. The first one that is lost ends
        // the round, and the next round begins at once.
        let mut rtts = Vec::new();
        let up = st.state() == State::Connected;
        let mut lost = 0;
        for _ in 0..if up { 3 } else { 1 } {
            match ping.ping(Duration::from_secs(if up { 2 } else { 1 })).await {
                Some(r) => rtts.push(r),
                None => {
                    lost += 1;
                    break;
                }
            }
        }
        let pinged = !rtts.is_empty();
        for r in &rtts {
            loss *= 0.9;
            st.rtt(r.as_secs_f64() * 1e3);
        }
        if up {
            // Before the first answer nothing says whether probes are answered at all.
            loss += f64::from(lost) * 10.0;
        }
        mute = if pinged { 0 } else { mute + 1 };
        let now = crate::status::now();
        let mut fault = None;
        let mut proven = st.info().proven.is_some_and(|p| now.saturating_sub(p) < FRESH);
        // Silence of the echo service alone is no reason to call a tunnel down: ask with
        // real data. The Iran side asks; the other side learns from being asked.
        if iran && (!up || lost > 0) {
            st.update(|i| i.verifying = pinged || i.verifying);
            match forward::prove(t, d).await {
                Ok(whole) => {
                    proven = true;
                    st.update(|i| i.proven = Some(now));
                    if !whole {
                        fault = Some(TOO_LARGE.to_string());
                    }
                }
                Err(forward::Unproven::Older) if pinged => proven = true,
                Err(_) => proven = false,
            }
        } else if !iran && !up {
            // An older peer never asks; its echo has to do then.
            asked = if pinged { asked + 1 } else { 0 };
            proven |= asked > 4;
        } else if up && pinged {
            proven = true;
        }
        st.update(|i| i.missed = if proven { 0 } else { missed + 1 });
        if proven {
            missed = 0;
            good = std::time::Instant::now();
            if let Some(r) = rtts.last() {
                st.log_at(Level::Trace, format!("Health check: {:.2} ms", r.as_secs_f64() * 1e3));
            }
            if !up {
                if ever {
                    st.counters.reconnects.fetch_add(1, Relaxed);
                }
                (ever, loss, asked) = (true, 0.0, 0);
                st.set(State::Connected, "");
            }
            st.update(|i| {
                i.verifying = false;
                (i.loss_percent, i.sampled) = (Some(loss), pinged.then_some(now).or(i.sampled));
                if let Some(l) = link.get().filter(|_| t.transport != Transport::Icmp)
                    && let Some(a) = l.peer()
                {
                    i.peer = a.ip().to_string();
                }
                if fault.is_some() || !up || lost == 0 || mute > 2 {
                    i.degraded = fault.or_else(|| {
                        (mute > 2).then(|| "data passes, but the peer does not answer echo requests".to_string())
                    });
                }
                if i.degraded.is_none() && loss >= 20.0 {
                    i.degraded = Some(format!("{loss:.0}% of the probes are lost"));
                }
            });
        } else {
            missed += 1;
            st.log_at(Level::Debug, format!("Health check failed ({missed})"));
            let over = match vip {
                Some(v) => good.elapsed() >= Duration::from_secs(v.heartbeat_timeout.into()),
                None => missed >= 3,
            };
            if over && ever && up {
                st.set(State::Disconnected, "peer does not answer");
                if vip.is_some_and(|v| !v.auto_reconnect) {
                    return Err(GIVE_UP.into());
                }
            }
        }
        // Healthy: probe rarely. In doubt: confirm quickly. Down: steady retry.
        let wait = match missed {
            0 if lost == 0 && st.state() == State::Connected => calm,
            0..=3 => 1,
            _ => 2,
        };
        tokio::time::sleep(Duration::from_secs(wait)).await;
        n += 1;
        let mut nl = Netlink::new().map_err(|e| nl_err("netlink", &e))?;
        match nl.link(ifname).map_err(|e| nl_err("netlink", &e))? {
            Some(l) if l.up => {}
            Some(_) => return Err("interface was disabled externally".into()),
            None => return Err("interface was removed externally".into()),
        }
        if d.local.is_none() && n.is_multiple_of(6) {
            // Follow address changes (DHCP, failover), ignore transient errors.
            if let Ok(ep) = outer_endpoint(t, d)
                && ep.local != local
            {
                return Err(format!("local address changed to {}", ep.local));
            }
        }
    }
}

/// Live interface counters.
pub fn link_stats(ifname: &str) -> Option<Link> {
    Netlink::new().ok()?.link(ifname).ok()?
}

/// Latency benchmark over the tunnel.
pub async fn bench(d: &Direct, t: Transport, ifname: &str) -> Result<serde_json::Value, String> {
    if !sys::is_root() {
        return Err("root privileges required".into());
    }
    let mut p = Pinger::new(d.peer_address, Some(d.address.ip), Some(ifname)).map_err(|e| e.to_string())?;
    let mut v = Vec::new();
    const N: usize = 50;
    for n in 0..N {
        if let Some(r) = p.ping(Duration::from_secs(1)).await {
            v.push(r.as_secs_f64() * 1e3);
        } else if v.is_empty() && n == 2 {
            return Err("peer does not answer".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut r = latency_summary(&v, N);
    let mtu = Netlink::new().ok().and_then(|mut n| n.link(ifname).ok().flatten()).map_or(1280, |l| l.mtu);
    // The throughput part runs in the CLI, see `bench.rs`.
    r["target"] = serde_json::json!({ "interface": ifname, "local": d.address.ip, "peer": d.peer_address, "mtu": mtu,
        "overhead": t.overhead(d.key.is_some()), "icmp": t == Transport::Icmp });
    Ok(r)
}

pub fn latency_summary(samples: &[f64], sent: usize) -> serde_json::Value {
    let jitter = samples.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / samples.len().max(2) as f64;
    let mut v = samples.to_vec();
    v.sort_by(f64::total_cmp);
    let q = |p: f64| v.get(((v.len() as f64 - 1.0) * p).round() as usize).copied().unwrap_or(0.0);
    serde_json::json!({
        "sent": sent, "received": v.len(),
        "loss_percent": 100.0 * (sent - v.len()) as f64 / sent as f64,
        "rtt_p50_ms": q(0.5), "rtt_p95_ms": q(0.95), "rtt_p99_ms": q(0.99), "jitter_ms": jitter,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    /// An interface made by an installed alpha.1 must be adopted, not recreated.
    #[test]
    fn interface_identity_is_stable_and_ignores_the_rate_limit() {
        let t: Tunnel = toml::from_str(
            "schema = 1\nname = \"gre-1\"\nrole = \"iran\"\ntransport = \"gre\"\n[direct]\nremote = \"10.50.0.2\"\n\
             address = \"10.9.1.1/30\"\npeer_address = \"10.9.1.2\"\n",
        )
        .unwrap();
        let mut d = t.direct.clone().unwrap();
        let local = "10.50.0.1".parse().unwrap();
        assert_eq!(config_hash(&t, &d, local), "1a5483b6");
        d.rate_limit = Some(100);
        assert_eq!(config_hash(&t, &d, local), "1a5483b6");
        assert!(same_but_rate(&d, t.direct.as_ref().unwrap()));
        d.ttl = 9;
        assert_ne!(config_hash(&t, &d, local), "1a5483b6");
        assert!(!same_but_rate(&d, t.direct.as_ref().unwrap()));
    }
    #[test]
    fn spoof_notrack_names_only_the_forged_packets() {
        let mut t: Tunnel = toml::from_str(
            "schema = 1\nname = \"sp-1\"\nrole = \"iran\"\ntransport = \"spoof\"\n[direct]\nremote = \"192.0.2.2\"\n\
             address = \"10.9.1.1/30\"\npeer_address = \"10.9.1.2\"\n",
        )
        .unwrap();
        t.options.spoof.source_ips = vec!["198.51.100.1".parse().unwrap(), "198.51.100.2".parse().unwrap()];
        t.options.spoof.peer_ips = vec!["203.0.113.9".parse().unwrap()];
        let d = t.direct.clone().unwrap();
        let local = "192.0.2.1".parse().unwrap();
        let s = spoof_notrack_script(&t, &d, local).unwrap();
        assert!(s.contains("ip saddr { 203.0.113.9 } ip daddr 192.0.2.1 meta l4proto 17 counter"), "{s}");
        assert!(s.contains("ip saddr { 198.51.100.1, 198.51.100.2 } ip daddr 192.0.2.2 meta l4proto 17"), "{s}");
        assert_eq!(s.matches("ct notrack").count(), 2);
        // An overridden protocol number keeps the shape but not its port match.
        t.options.protocol = 58;
        let s = spoof_notrack_script(&t, &d, local).unwrap();
        assert!(s.contains("meta l4proto 58 counter ct notrack") && !s.contains("dport"), "{s}");
    }
}
