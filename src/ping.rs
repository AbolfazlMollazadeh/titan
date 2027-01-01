//! ICMP echo prober used for peer verification and path MTU probing.
use crate::sys;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;

/// Internet checksum (RFC 1071). Eight bytes at a time: this runs over whole
/// packets when large ones are cut and joined (see `plane::offload`).
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u64;
    let mut words = data.chunks_exact(8);
    for w in &mut words {
        let v = u64::from_ne_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]);
        sum += (v >> 32) + (v & 0xffff_ffff);
    }
    let rest = words.remainder();
    if !rest.is_empty() {
        let mut last = [0u8; 8];
        last[..rest.len()].copy_from_slice(rest);
        let v = u64::from_ne_bytes(last);
        sum += (v >> 32) + (v & 0xffff_ffff);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

const SIZES: [u32; 16] =
    [9000, 8900, 4000, 1500, 1492, 1480, 1476, 1460, 1450, 1440, 1420, 1400, 1380, 1360, 1320, 1280];

pub struct Pinger {
    sock: AsyncFd<Socket>,
    v6: bool,
    id: u16,
    seq: u16,
}

impl Pinger {
    /// `device` pins probes to the tunnel interface, so an answer proves that
    /// the tunnel itself (not some other path) reaches the peer.
    pub fn new(dst: IpAddr, src: Option<IpAddr>, device: Option<&str>) -> io::Result<Self> {
        let v6 = dst.is_ipv6();
        let (dom, proto) = if v6 { (Domain::IPV6, Protocol::ICMPV6) } else { (Domain::IPV4, Protocol::ICMPV4) };
        let s = Socket::new(dom, Type::RAW.nonblocking().cloexec(), Some(proto))?;
        if let Some(d) = device {
            s.bind_device(Some(d.as_bytes()))?;
        }
        sys::icmp_accept_only(&s, v6, if v6 { 129 } else { 0 })?;
        sys::set_pmtu_probe(&s, v6)?;
        if let Some(src) = src {
            s.bind(&SockAddr::from(SocketAddr::new(src, 0)))?;
        }
        s.connect(&SockAddr::from(SocketAddr::new(dst, 0)))?;
        let mut id = [0u8; 2];
        crate::pki::random(&mut id);
        Ok(Self { sock: sys::watch_socket(s)?, v6, id: u16::from_ne_bytes(id), seq: 0 })
    }

    /// Send one echo request whose whole IP packet is `ip_len` bytes long.
    fn send(&mut self, ip_len: usize) -> io::Result<u16> {
        self.seq = self.seq.wrapping_add(1);
        let icmp_len = ip_len.saturating_sub(if self.v6 { 40 } else { 20 }).max(16);
        let mut p = vec![0u8; icmp_len];
        p[0] = if self.v6 { 128 } else { 8 };
        p[4..6].copy_from_slice(&self.id.to_be_bytes());
        p[6..8].copy_from_slice(&self.seq.to_be_bytes());
        if !self.v6 {
            let c = checksum(&p);
            p[2..4].copy_from_slice(&c.to_ne_bytes());
        }
        // On a connected socket, an ICMP error caused by an earlier probe (e.g.
        // "fragmentation needed") is reported by the next call, which then
        // sends nothing. Retry once to consume it.
        let mut s = self.sock.get_ref();
        s.write_all(&p).or_else(|_| s.write_all(&p))?;
        Ok(self.seq)
    }

    /// Send one ordinary probe without waiting for the answer.
    pub fn fire(&mut self) -> io::Result<u16> {
        self.send(84)
    }
    /// Numbers of the probes that were answered since the last call.
    pub fn answers(&self) -> Vec<u16> {
        let (mut buf, mut out) = ([0u8; 128], Vec::new());
        // Errors of the path are no answers. A bound keeps a broken socket from spinning.
        for _ in 0..256 {
            match self.sock.get_ref().read(&mut buf) {
                Ok(n) => out.extend(self.mine(&buf[..n])),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {}
            }
        }
        out
    }
    /// The number in a reply to this prober.
    fn mine(&self, b: &[u8]) -> Option<u16> {
        let off = if self.v6 { 0 } else { usize::from(b.first()? & 0xf) * 4 };
        let h = b.get(off..off + 8)?;
        let reply = h[0] == if self.v6 { 129 } else { 0 } && h[4..6] == self.id.to_be_bytes();
        reply.then(|| u16::from_be_bytes([h[6], h[7]]))
    }

    /// Next reply that belongs to this prober.
    async fn recv(&self) -> io::Result<u16> {
        let mut buf = [0u8; 128];
        loop {
            let mut g = self.sock.readable().await?;
            let n = match g.try_io(|s| s.get_ref().read(&mut buf)) {
                Ok(Ok(n)) => n,
                // Pending ICMP errors are not answers, but not fatal either.
                Ok(Err(_)) | Err(_) => continue,
            };
            if let Some(seq) = self.mine(&buf[..n]) {
                return Ok(seq);
            }
        }
    }

    pub async fn ping(&mut self, timeout: Duration) -> Option<Duration> {
        self.try_ping(timeout).await.ok()?
    }
    /// `Err` = the request did not even leave this server.
    pub async fn try_ping(&mut self, timeout: Duration) -> io::Result<Option<Duration>> {
        let t = Instant::now();
        let seq = self.send(84)?;
        let r = tokio::time::timeout(timeout, async {
            loop {
                match self.recv().await {
                    Ok(s) if s == seq => return Some(t.elapsed()),
                    Ok(_) => {}
                    Err(_) => return None,
                }
            }
        })
        .await;
        Ok(r.unwrap_or_default())
    }

    /// The same to the byte: between the best common size and the next one that failed.
    pub async fn exact_mtu(&mut self, max: u32) -> Option<u32> {
        let mut good = self.path_mtu(max).await?;
        let mut bad = SIZES.iter().rev().copied().find(|s| *s > good && *s < max).unwrap_or(max);
        while good < max && bad - good > 1 {
            let mid = u32::midpoint(good, bad);
            let mut hit = false;
            // Twice, so that one lost packet does not pass for a limit.
            for _ in 0..2 {
                let Ok(seq) = self.send(mid as usize) else { break };
                let answer = async { while self.recv().await.is_ok_and(|s| s != seq) {} };
                hit = tokio::time::timeout(Duration::from_millis(700), answer).await.is_ok();
                if hit {
                    break;
                }
            }
            if hit { good = mid } else { bad = mid }
        }
        Some(good)
    }

    /// Largest unfragmented packet that got an answer, up to `max`.
    pub async fn path_mtu(&mut self, max: u32) -> Option<u32> {
        let mut sizes: Vec<u32> = SIZES.into_iter().filter(|s| *s < max).collect();
        sizes.insert(0, max);
        let mut best = None;
        for _ in 0..2 {
            let mut sent = Vec::new();
            for s in sizes.iter().filter(|s| best.is_none_or(|b| **s > b)) {
                if let Ok(seq) = self.send(*s as usize) {
                    sent.push((seq, *s));
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let end = tokio::time::Instant::now() + Duration::from_millis(1000);
            while best != Some(max) {
                let Ok(Ok(seq)) = tokio::time::timeout_at(end, self.recv()).await else { break };
                if let Some((_, size)) = sent.iter().find(|(s, _)| *s == seq) {
                    best = best.max(Some(*size));
                }
            }
            if best == Some(max) {
                break;
            }
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checksum_verifies_to_zero() {
        for len in [8usize, 9, 10, 11, 12, 13, 15, 16, 17, 64, 1473, 65535] {
            let mut p: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            p[2] = 0;
            p[3] = 0;
            let c = checksum(&p);
            p[2..4].copy_from_slice(&c.to_ne_bytes());
            assert_eq!(checksum(&p), 0, "len {len}");
        }
    }
}
