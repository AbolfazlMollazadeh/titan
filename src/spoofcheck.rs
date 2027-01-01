//! Hidden forged-source reachability check (`titan spoof-check`, deliberately
//! absent from help, panel and docs): does a packet that claims a forged
//! source address, in each shape, actually reach the other server?
//!
//! Receiver (other server): `titan spoof-check receiver [--port N] [--window S] [--token T]`
//! Sender (this server):    `titan spoof-check sender --target IP --sources IP[,IP|CIDR...]
//!                           [--methods udp,tcp,icmp,ipip,gre,esp] [--port N]
//!                           [--attempts N] [--token T]`
//! The receiver prints, per forged source and shape, how many probes arrived
//! and whether that is within the loss the sender was told to accept.
use crate::options::SpoofMethod;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

const MAGIC: &[u8; 4] = b"TTSC";
/// Probe payload: magic, token tag (8), sequence (2), attempts (2), method (1).
const PAYLOAD: usize = 4 + 8 + 2 + 2 + 1;

fn tag(token: &str) -> [u8; 8] {
    // FNV-1a over the token: enough to tell our probes from noise; the token
    // itself never crosses the wire.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in token.bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    h.to_be_bytes()
}
fn sum(mut a: u64, b: &[u8]) -> u64 {
    for w in b.chunks(2) {
        a += u64::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]));
    }
    a
}
fn fold(mut a: u64) -> u16 {
    while a >> 16 != 0 {
        a = (a & 0xffff) + (a >> 16);
    }
    !(a as u16)
}

/// One probe packet: full IPv4 header with forged `src`, shape header, payload.
pub fn probe(
    method: SpoofMethod,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    port: u16,
    seq: u16,
    attempts: u16,
    token: &str,
) -> Vec<u8> {
    let front = method.front();
    let mut p = vec![0u8; front + PAYLOAD];
    p[0] = 0x45;
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[4..6].copy_from_slice(&seq.to_be_bytes());
    p[6] = 0x40; // do not fragment
    p[8] = 64;
    p[9] = method.protocol();
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let body = p.len() - 20;
    match method {
        SpoofMethod::Udp => {
            p[20..22].copy_from_slice(&port.to_be_bytes());
            p[22..24].copy_from_slice(&port.to_be_bytes());
            p[24..26].copy_from_slice(&(body as u16).to_be_bytes());
        }
        SpoofMethod::Tcp => {
            p[20..22].copy_from_slice(&port.to_be_bytes());
            p[22..24].copy_from_slice(&port.to_be_bytes());
            p[24..28].copy_from_slice(&u32::from(seq).wrapping_mul(7).to_be_bytes());
            p[32..36].copy_from_slice(&[0x50, 0x18, 0xff, 0xff]);
        }
        SpoofMethod::Icmp => {
            p[20] = 8;
            p[24..26].copy_from_slice(&port.wrapping_sub(0x3502).to_be_bytes());
            p[26..28].copy_from_slice(&seq.to_be_bytes());
        }
        SpoofMethod::Ipip => {}
        SpoofMethod::Gre => p[20..24].copy_from_slice(&[0, 0, 0x08, 0]),
        SpoofMethod::Esp => {
            let spi = (0xdead_0000u32 | (u32::from(port) << 8) | u32::from(port & 0xff)).swap_bytes();
            p[20..24].copy_from_slice(&spi.to_be_bytes());
            p[24..28].copy_from_slice(&u32::from(seq).to_be_bytes());
        }
    }
    let at = front;
    p[at..at + 4].copy_from_slice(MAGIC);
    p[at + 4..at + 12].copy_from_slice(&tag(token));
    p[at + 12..at + 14].copy_from_slice(&seq.to_be_bytes());
    p[at + 14..at + 16].copy_from_slice(&attempts.to_be_bytes());
    p[at + 16] = method as u8;
    // Checksums last, over the finished packet.
    match method {
        SpoofMethod::Tcp => {
            let pseudo = u64::from(u32::from(src)) + u64::from(u32::from(dst)) + 6 + body as u64;
            let c = fold(sum(pseudo, &p[20..]));
            p[36..38].copy_from_slice(&c.to_be_bytes());
        }
        SpoofMethod::Icmp => {
            let c = fold(sum(0, &p[20..]));
            p[22..24].copy_from_slice(&c.to_be_bytes());
        }
        _ => {}
    }
    let c = fold(sum(0, &p[..20]));
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p
}

/// What a received packet says, if it is one of our probes.
pub fn read_probe(p: &[u8], token: &str) -> Option<(Ipv4Addr, SpoofMethod, u16, u16)> {
    if p.first()? >> 4 != 4 || p.len() < 20 + PAYLOAD {
        return None;
    }
    let ip = usize::from(p[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
    if ip < 20 || total > p.len() || total < ip + PAYLOAD {
        return None;
    }
    let src = Ipv4Addr::from(<[u8; 4]>::try_from(&p[12..16]).ok()?);
    // The payload sits at the end; its method byte names the shape.
    let at = total - PAYLOAD;
    let b = &p[at..total];
    if &b[..4] != MAGIC || b[4..12] != tag(token) {
        return None;
    }
    let method = SpoofMethod::ALL.get(usize::from(b[16]))?.0;
    if p[9] != method.protocol() || at != ip + (method.front() - 20) {
        return None;
    }
    Some((src, method, u16::from_be_bytes([b[12], b[13]]), u16::from_be_bytes([b[14], b[15]])))
}

/// `198.51.100.1`, `198.51.100.0/30`, comma or space separated; at most 256.
pub fn sources(spec: &str) -> Result<Vec<Ipv4Addr>, String> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    for part in spec.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        match part.split_once('/') {
            None => out.push(part.parse().map_err(|_| format!("'{part}' is not an IPv4 address"))?),
            Some((net, bits)) => {
                let net: Ipv4Addr = net.parse().map_err(|_| format!("'{part}' is not an IPv4 network"))?;
                let bits: u32 = bits.parse().map_err(|_| format!("'{part}': prefix must be 24-32"))?;
                if !(24..=32).contains(&bits) {
                    return Err(format!("'{part}': prefix must be 24-32, so at most 256 addresses"));
                }
                let base = u32::from(net) & (!0u32 << (32 - bits));
                for i in 0..(1u32 << (32 - bits)) {
                    out.push(Ipv4Addr::from(base + i));
                }
            }
        }
        if out.len() > 256 {
            return Err("at most 256 forged source addresses".into());
        }
    }
    if out.is_empty() {
        return Err("--sources needs at least one IPv4 address".into());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn raw(proto: u8) -> Result<Socket, String> {
    let s = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(i32::from(proto))))
        .map_err(|e| format!("cannot open a raw socket (root or CAP_NET_RAW needed): {e}"))?;
    s.set_header_included_v4(true).map_err(|e| e.to_string())?;
    Ok(s)
}

fn opt<'a>(a: &[&'a str], name: &str) -> Option<&'a str> {
    a.windows(2).find(|w| w[0] == name).map(|w| w[1])
}
fn num<T: std::str::FromStr>(a: &[&str], name: &str, default: T) -> Result<T, String> {
    match opt(a, name) {
        None => Ok(default),
        Some(v) => v.parse().map_err(|_| format!("{name} needs a number, not '{v}'")),
    }
}

pub fn run(a: &[&str]) -> Result<(), String> {
    let port: u16 = num(a, "--port", 51820)?;
    let token = opt(a, "--token").unwrap_or("titan");
    match a.first() {
        Some(&"sender") => {
            let target: Ipv4Addr = opt(a, "--target")
                .ok_or("--target IP (the real address of the other server) is required")?
                .parse()
                .map_err(|_| "--target must be an IPv4 address".to_string())?;
            let srcs = sources(opt(a, "--sources").ok_or("--sources IP[,IP|CIDR...] is required")?)?;
            let attempts: u16 = num(a, "--attempts", 20)?;
            if !(1..=200).contains(&attempts) {
                return Err("--attempts must be 1-200".into());
            }
            let methods: Vec<SpoofMethod> = match opt(a, "--methods") {
                None => SpoofMethod::ALL.iter().map(|(m, _)| *m).collect(),
                Some(list) => list.split(',').map(|m| m.trim().parse::<SpoofMethod>()).collect::<Result<_, _>>()?,
            };
            println!("Sending {attempts} probes per source and shape to {target}:{port}.");
            println!("On the other server, the receiver must be running first:");
            println!("  titan spoof-check receiver --port {port} --token {token}");
            for method in methods {
                let sock = raw(method.protocol())?;
                let dst = SocketAddr::new(target.into(), 0);
                for seq in 0..attempts {
                    for src in &srcs {
                        let p = probe(method, *src, target, port, seq, attempts, token);
                        sock.send_to(&p, &dst.into()).map_err(|e| format!("send {}: {e}", method.name()))?;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                println!("  {}: sent {} probes", method.name(), usize::from(attempts) * srcs.len());
            }
            println!("Done. Read the result on the receiver.");
            Ok(())
        }
        Some(&"receiver") => {
            let window: u64 = num(a, "--window", 30)?;
            let max_loss: u32 = num(a, "--max-loss", 50)?;
            let socks: Vec<Socket> =
                SpoofMethod::ALL.iter().map(|(m, _)| raw(m.protocol())).collect::<Result<_, _>>()?;
            for s in &socks {
                s.set_nonblocking(true).map_err(|e| e.to_string())?;
                crate::sys::receive_buffer(s, 4 << 20);
            }
            println!("Listening {window}s for forged-source probes on port {port}. Send from the other server:");
            println!("  titan spoof-check sender --target <this server> --sources IP --port {port} --token {token}");
            let mut got: BTreeMap<(Ipv4Addr, &'static str), (std::collections::HashSet<u16>, u16)> = BTreeMap::new();
            let end = Instant::now() + Duration::from_secs(window.clamp(1, 600));
            let mut buf = vec![0u8; 2048];
            while Instant::now() < end {
                let mut any = false;
                for s in &socks {
                    let mut sizes = [0usize; 1];
                    while let Ok(1) = crate::sys::receive_many(s, &mut buf, 2048, &mut sizes) {
                        any = true;
                        if let Some((src, method, seq, attempts)) = read_probe(&buf[..sizes[0]], token) {
                            let e = got.entry((src, method.name())).or_default();
                            e.0.insert(seq);
                            e.1 = attempts;
                        }
                    }
                }
                if !any {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            if got.is_empty() {
                println!("Nothing arrived. Forged sources are dropped on this path, or the sender did not run.");
                return Ok(());
            }
            println!("{:<18}{:<8}{:>10}{:>8}  result", "forged source", "shape", "arrived", "loss");
            for ((src, method), (seqs, attempts)) in &got {
                let (n, total) = (seqs.len(), usize::from(*attempts).max(1));
                let loss = 100 - (100 * n / total).min(100);
                println!(
                    "{src:<18}{method:<8}{n:>4}/{total:<5}{loss:>6}%  {}",
                    if (loss as u32) <= max_loss { "PASS" } else { "weak" }
                );
            }
            println!("Shapes and sources not listed did not arrive at all.");
            Ok(())
        }
        _ => Err("usage: titan spoof-check receiver [--port N] [--window S] [--token T] | \
                  sender --target IP --sources IP[,CIDR] [--methods udp,tcp,icmp,ipip,gre,esp] \
                  [--port N] [--attempts N] [--token T]"
            .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_shape_probe_is_read_back() {
        let (src, dst) = ("198.51.100.7".parse().unwrap(), "203.0.113.2".parse().unwrap());
        for (method, _) in SpoofMethod::ALL {
            let p = probe(method, src, dst, 443, 3, 20, "sekret");
            assert_eq!(read_probe(&p, "sekret"), Some((src, method, 3, 20)), "{}", method.name());
            assert_eq!(read_probe(&p, "other"), None, "wrong token");
            for n in 0..p.len() {
                assert_eq!(read_probe(&p[..n], "sekret"), None, "truncated {n}");
            }
        }
    }
    #[test]
    fn sources_expand_and_are_bounded() {
        assert_eq!(sources("198.51.100.1, 198.51.100.4/30").unwrap().len(), 5);
        assert!(sources("198.51.100.0/16").is_err());
        assert!(sources("").is_err() && sources("nope").is_err());
    }
}
