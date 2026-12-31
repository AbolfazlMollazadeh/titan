//! What the kernel says about the TCP links of a tunnel (read-only, like `ss -ti`).
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_SOCK_DIAG};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST_DUMP: u16 = 0x301;
const ESTABLISHED: u32 = 1 << 1;
const INFO: u16 = 2;
const CONG: u16 = 4;
const HEAD: usize = 72;

#[derive(Debug, Clone, Default)]
pub struct Link {
    pub local: u16,
    pub remote: u16,
    pub to: Option<IpAddr>,
    pub control: String,
    pub rtt_us: u32,
    pub min_rtt_us: u32,
    pub delivery_rate: u64,
    pub bytes_sent: u64,
    pub bytes_retransmitted: u64,
    /// Names the connection for as long as it exists.
    pub cookie: u64,
    pub acked: u64,
    /// Accepted by the kernel, not sent yet.
    pub waiting: u32,
    /// The last data was sent as fast as the way allowed, not as fast as it came in.
    pub full: bool,
    /// Microseconds for which the receiver took no more.
    pub reader_us: u64,
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).and_then(|x| x.try_into().ok()).map_or(0, u32::from_ne_bytes)
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).and_then(|x| x.try_into().ok()).map_or(0, u64::from_ne_bytes)
}

fn parse(b: &[u8]) -> Option<Link> {
    let port = |at: usize| Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?));
    let mut l = Link { local: port(4)?, remote: port(6)?, cookie: u64_at(b, 44), ..Link::default() };
    l.to = match b[0] {
        2 => b.get(24..28).and_then(|a| <[u8; 4]>::try_from(a).ok()).map(IpAddr::from),
        _ => b.get(24..40).and_then(|a| <[u8; 16]>::try_from(a).ok()).map(|a| IpAddr::from(a).to_canonical()),
    };
    let mut a = b.get(HEAD..)?;
    while a.len() >= 4 {
        let (len, ty) = (usize::from(u16::from_ne_bytes([a[0], a[1]])), u16::from_ne_bytes([a[2], a[3]]));
        let Some(d) = a.get(4..len) else { break };
        match ty {
            // Offsets in `struct tcp_info`, which only ever grows at its end.
            INFO => {
                (l.rtt_us, l.min_rtt_us, l.delivery_rate) = (u32_at(d, 68), u32_at(d, 148), u64_at(d, 160));
                (l.bytes_sent, l.bytes_retransmitted) = (u64_at(d, 200), u64_at(d, 208));
                (l.acked, l.waiting) = (u64_at(d, 120), u32_at(d, 144));
                (l.full, l.reader_us) = (d.get(7).is_some_and(|x| x & 1 == 0), u64_at(d, 176));
            }
            CONG => l.control = String::from_utf8_lossy(d.split(|c| *c == 0).next().unwrap_or(&[])).into_owned(),
            _ => {}
        }
        a = a.get(len.next_multiple_of(4)..).unwrap_or(&[]);
    }
    Some(l)
}

/// All established TCP connections of this network namespace.
pub fn established() -> std::io::Result<Vec<Link>> {
    let mut s = Socket::new(NETLINK_SOCK_DIAG)?;
    s.bind_auto()?;
    let mut out = Vec::new();
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let mut m = Vec::with_capacity(72);
        m.extend(72u32.to_ne_bytes());
        m.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        m.extend(NLM_F_REQUEST_DUMP.to_ne_bytes());
        m.extend([0; 8]); // sequence number, port
        m.extend([family, libc::IPPROTO_TCP as u8, 1 << (INFO - 1) | 1 << (CONG - 1), 0]);
        m.extend(ESTABLISHED.to_ne_bytes());
        m.resize(72, 0);
        s.send_to(&m, &SocketAddr::new(0, 0), 0)?;
        'dump: loop {
            let (buf, _) = s.recv_from_full()?;
            let mut b = &buf[..];
            while b.len() >= 16 {
                let len = u32_at(b, 0) as usize;
                let Some(msg) = b.get(16..len) else { break };
                match u16::from_ne_bytes([b[4], b[5]]) {
                    3 => break 'dump, // NLMSG_DONE
                    2 => {
                        let e = u32_at(msg, 0) as i32;
                        return Err(std::io::Error::from_raw_os_error(-e));
                    }
                    SOCK_DIAG_BY_FAMILY => out.extend(parse(msg)),
                    _ => {}
                }
                b = b.get(len.next_multiple_of(4)..).unwrap_or(&[]);
            }
        }
    }
    Ok(out)
}

/// Connections that have ended, with their last figures: many are shorter than the time
/// between two looks at the established ones.
pub struct Ended(Socket);
impl Ended {
    /// From now on. Not every kernel tells it.
    pub fn listen() -> std::io::Result<Self> {
        let mut s = Socket::new(NETLINK_SOCK_DIAG)?;
        s.bind_auto()?;
        // SKNLGRP_INET_TCP_DESTROY and SKNLGRP_INET6_TCP_DESTROY
        s.add_membership(1)?;
        s.add_membership(3)?;
        s.set_non_blocking(true)?;
        let _ = s.set_rx_buf_sz(4 << 20);
        Ok(Self(s))
    }
    pub fn take(&self) -> Vec<Link> {
        let mut out = Vec::new();
        // If more ended than there was room for, the rest is missing; it is a sample anyway.
        for _ in 0..50_000 {
            match self.0.recv_from_full() {
                Ok((b, _)) => out.extend(b.get(16..).filter(|b| b.len() >= HEAD).and_then(parse)),
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {}
                Err(_) => break,
            }
        }
        out
    }
}

/// The links of one tunnel. `listens`: this server accepts them on `port`.
pub fn summary(all: &[Link], port: u16, listens: bool) -> Value {
    let mine: Vec<_> = all.iter().filter(|l| if listens { l.local == port } else { l.remote == port }).collect();
    let mut control: BTreeMap<&str, u32> = BTreeMap::new();
    for l in &mine {
        *control.entry(&l.control).or_default() += 1;
    }
    let sum = |f: fn(&Link) -> u64| mine.iter().map(|l| f(l)).sum::<u64>();
    json!({
        "links": mine.len(), "congestion_control": control,
        "bytes_sent": sum(|l| l.bytes_sent), "bytes_retransmitted": sum(|l| l.bytes_retransmitted),
        "min_rtt_ms": mine.iter().map(|l| l.min_rtt_us).filter(|r| *r > 0 && *r != u32::MAX).min().map(|r| f64::from(r) / 1e3),
    })
}

/// What held connections back over some looks at them within `secs`. `full_percent`: how
/// often a transfer had more to send than the way took; low means that this server got
/// no more data to send.
pub fn held_back(looks: &[Vec<Link>], secs: f64, mine: impl Fn(&Link) -> bool) -> Value {
    let [first, later @ ..] = looks else { return Value::Null };
    let old: HashMap<u64, &Link> = first.iter().map(|l| (l.cookie, l)).collect();
    let mut full: HashMap<u64, u32> = HashMap::new();
    for l in later.iter().flatten().filter(|l| l.full || l.waiting > 0) {
        *full.entry(l.cookie).or_default() += 1;
    }
    let (mut all, mut transfers, mut moved, mut large, mut again) = (0, 0u32, 0u64, 0u64, 0u64);
    let (mut line, mut reader, mut best) = (0.0, 0.0, 0.0f64);
    let mut control: BTreeMap<&str, u32> = BTreeMap::new();
    let mut rtt: Vec<u32> = Vec::new();
    for l in later.last().into_iter().flatten().filter(|l| mine(l)) {
        all += 1;
        *control.entry(&l.control).or_default() += 1;
        let Some(o) = old.get(&l.cookie) else { continue };
        let n = l.acked.saturating_sub(o.acked);
        moved += n;
        again += l.bytes_retransmitted.saturating_sub(o.bytes_retransmitted);
        // 1 Mbit/s and more: a transfer, not a chat.
        if (n as f64) < 125_000.0 * secs {
            continue;
        }
        let n_full = f64::from(full.get(&l.cookie).copied().unwrap_or(0));
        line += n_full / later.len() as f64 * n as f64;
        reader += (l.reader_us.saturating_sub(o.reader_us) as f64 / 1e6 / secs).min(1.0) * n as f64;
        best = best.max(n as f64 * 8.0 / 1e6 / secs);
        rtt.push(l.rtt_us);
        (transfers, large) = (transfers + 1, large + n);
    }
    rtt.sort_unstable();
    // Weighted by what each has moved.
    let share = |x: f64| (large > 0).then(|| (100.0 * x / large as f64).round());
    json!({
        "connections": all, "transfers": transfers, "congestion_control": control,
        "mbps": moved as f64 * 8.0 / 1e6 / secs, "fastest_mbps": best,
        "full_percent": share(line), "reader_percent": share(reader),
        "sent_again_percent": (moved > 100_000).then(|| 100.0 * again as f64 / moved as f64),
        "rtt_ms": rtt.get(rtt.len() / 2).map(|r| f64::from(*r) / 1e3),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_a_connection() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        std::io::Write::write_all(&mut c, &[1; 5000]).unwrap();
        let Ok(all) = established() else { return }; // not offered by every sandbox
        let out = summary(&all, port, false);
        assert_eq!(out["links"], 1, "{out}");
        assert_eq!(out["bytes_sent"], 5000);
        assert_eq!(out["congestion_control"].as_object().unwrap().len(), 1);
        assert_eq!(summary(&all, port, true)["links"], 1);
        std::thread::spawn(move || std::io::copy(&mut l.accept().unwrap().0, &mut std::io::sink()));
        std::io::Write::write_all(&mut c, &[1; 200_000]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let v = held_back(&[all, established().unwrap()], 1.0, |l| l.remote == port);
        assert_eq!([&v["connections"], &v["transfers"]], [1, 1], "{v}");
        assert!(v["mbps"].as_f64().unwrap() > 1.0 && v["full_percent"].as_f64().unwrap() <= 100.0, "{v}");
    }
}
