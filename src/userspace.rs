//! EoIP, which has no driver in the kernel: MikroTik's GREv1-like framing carrying
//! Ethernet frames (20 01 64 00 | payload length (BE) | tunnel ID (LE) | frame). It is
//! neither encrypted nor authenticated beyond the peer address, like GRE. Tunnels of this
//! kind come from versions before 0.1.1.
use crate::status::Status;
use crate::sys;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use tokio::io::unix::AsyncFd;

const EOIP_MAGIC: [u8; 4] = [0x20, 0x01, 0x64, 0x00];
const HEADROOM: usize = 8;

/// Write the header in front of the frame at `buf[HEADROOM..]`.
fn encap(id: u16, buf: &mut [u8]) {
    let len = (buf.len() - HEADROOM) as u16;
    buf[..4].copy_from_slice(&EOIP_MAGIC);
    buf[4..6].copy_from_slice(&len.to_be_bytes());
    buf[6..8].copy_from_slice(&id.to_le_bytes());
}
/// Validate and strip headers of a raw IPv4 packet. `None` = not ours.
fn decap(id: u16, pkt: &[u8]) -> Option<&[u8]> {
    let b = pkt.get(usize::from(pkt.first()? & 0xf) * 4..)?;
    let h = b.get(..8)?;
    let len = usize::from(u16::from_be_bytes([h[4], h[5]]));
    (h[..4] == EOIP_MAGIC && h[6..8] == id.to_le_bytes()).then(|| b.get(8..8 + len))?
}

pub struct UserPlane {
    id: u16,
    tun: AsyncFd<File>,
    raw: AsyncFd<Socket>,
}

impl UserPlane {
    pub fn open(ifname: &str, id: u16, local: IpAddr, remote: IpAddr, ttl: u8) -> Result<Self, String> {
        let e = |w: &str, e: std::io::Error| format!("{w}: {e}");
        let proto = Protocol::from(libc::IPPROTO_GRE);
        let raw = Socket::new(Domain::IPV4, Type::RAW.nonblocking().cloexec(), Some(proto))
            .map_err(|x| e("raw socket", x))?;
        raw.bind(&SockAddr::from(SocketAddr::new(local, 0))).map_err(|x| e("bind", x))?;
        // Connected: the kernel only delivers packets from the peer address.
        raw.connect(&SockAddr::from(SocketAddr::new(remote, 0))).map_err(|x| e("connect", x))?;
        raw.set_ttl_v4(u32::from(ttl)).map_err(|x| e("ttl", x))?;
        sys::grow_buffers(&raw, 4 << 20);
        let tun = sys::open_tun(ifname, true).map_err(|x| e("cannot create interface", x))?;
        Ok(Self {
            id,
            tun: sys::watch_file(tun).map_err(|x| e("tun", x))?,
            raw: sys::watch_socket(raw).map_err(|x| e("raw", x))?,
        })
    }

    pub async fn run(self, st: Arc<Status>) -> Result<(), String> {
        let s = Arc::new(self);
        let (a, b, c, st2) = (s.clone(), s.clone(), s, st.clone());
        // Separate tasks let the two directions use different cores.
        let mut set = tokio::task::JoinSet::new();
        set.spawn(async move { a.outbound(&st).await });
        set.spawn(async move { b.inbound(&st2).await });
        set.spawn(async move {
            loop {
                // An empty frame keeps NAT state alive and is what RouterOS
                // expects as an EoIP keepalive.
                let mut buf = [0u8; HEADROOM];
                encap(c.id, &mut buf);
                let _ = c.raw.get_ref().send(&buf);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        match set.join_next().await {
            Some(Ok(Err(e))) => Err(format!("data plane: {e}")),
            _ => Err("data plane stopped".into()),
        }
    }

    async fn outbound(&self, st: &Status) -> std::io::Result<()> {
        let mut buf = vec![0u8; HEADROOM + 65536];
        loop {
            let mut g = self.tun.readable().await?;
            // Drain the device before returning to the reactor, but yield
            // regularly so one busy tunnel cannot monopolise a worker.
            for _ in 0..64 {
                match g.try_io(|f| f.get_ref().read(&mut buf[HEADROOM..])) {
                    Err(_) => break,
                    Ok(Err(e)) => return Err(e),
                    Ok(Ok(0)) => return Err(ErrorKind::UnexpectedEof.into()),
                    Ok(Ok(n)) => {
                        encap(self.id, &mut buf[..HEADROOM + n]);
                        // Send errors are packet loss, as on any IP link.
                        if self.raw.get_ref().send(&buf[..HEADROOM + n]).is_ok() {
                            st.counters.tx.fetch_add(n as u64, Relaxed);
                        }
                    }
                }
            }
            drop(g);
            tokio::task::yield_now().await;
        }
    }

    async fn inbound(&self, st: &Status) -> std::io::Result<()> {
        let mut buf = vec![0u8; 65536];
        loop {
            let mut g = self.raw.readable().await?;
            for _ in 0..64 {
                match g.try_io(|s| s.get_ref().read(&mut buf)) {
                    Err(_) => break,
                    // ICMP errors about the peer surface here; not fatal.
                    Ok(Err(_)) => continue,
                    Ok(Ok(n)) => {
                        let Some(p) = decap(self.id, &buf[..n]).filter(|p| !p.is_empty()) else { continue };
                        if self.tun.get_ref().write(p).is_ok() {
                            st.counters.rx.fetch_add(p.len() as u64, Relaxed);
                        }
                    }
                }
            }
            drop(g);
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn eoip_wire_format() {
        let mut p = vec![0u8; 20 + HEADROOM];
        p[0] = 0x45;
        p.extend(b"frame!");
        encap(0x0102, &mut p[20..]);
        // Reference bytes: length big endian, tunnel ID little endian.
        assert_eq!(&p[20..28], &[0x20, 0x01, 0x64, 0x00, 0x00, 0x06, 0x02, 0x01]);
        assert_eq!(decap(0x0102, &p), Some(&b"frame!"[..]));
        assert_eq!(decap(0x0201, &p), None);
        assert_eq!(decap(0x0102, &p[..p.len() - 1]), None);
        for n in 0..30 {
            assert_eq!(decap(0, &vec![0x4f; n]), None);
        }
    }
}
