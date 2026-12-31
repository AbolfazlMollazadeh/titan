//! Reverse transports. The foreign server dials the Iran server; user
//! connections arriving in Iran are carried back over authenticated links.
//!
//! * TCP     one TLS connection per user connection, from a warm pool
//! * TCPMux  yamux streams over a few TLS connections
//! * WSS     yamux over WebSocket over TLS
//! * QUIC    one QUIC connection (streams + RFC 9221 datagrams), CUBIC
//! * RAPTOR  several QUIC connections, BBR, large buffers, optional FEC
//! * HEKATON one TLS connection per user connection plus an encrypted datagram lane
pub mod client;
pub mod fec;
mod fq;
pub mod h2io;
pub mod hekaton;
pub mod link;
mod pace;
pub mod proto;
pub mod server;
pub mod spread;
pub mod udp;

use crate::status::{Meter, Status};
use bytes::{BufMut, BytesMut};
use link::BoxIo;
use proto::{Ctl, read_msg, write_msg};
use std::io;
use std::pin::Pin;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::io::poll_read_buf;

/// Payload copy buffer: one TLS record, and more for a sender that fills it.
const COPY: usize = 16 * 1024;
const COPY_MORE: usize = 64 * 1024;
const PING_EVERY: Duration = Duration::from_secs(5);
/// Longer silence makes a tunnel doubtful: balancers send new users elsewhere.
const DOUBTFUL_AFTER: Duration = Duration::from_secs(9);
const DEAD_AFTER: Duration = Duration::from_secs(30);

/// Socket options for public/target connections.
pub fn tune(s: &TcpStream) {
    let _ = s.set_nodelay(true);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15))
        .with_retries(4);
    let _ = socket2::SockRef::from(s).set_tcp_keepalive(&ka);
}
/// A user's connection on the Iran server. This server sends the user's downloads over the
/// access line. CUBIC and Reno, the usual defaults, take every lost packet there for a full
/// line, so a trace of loss leaves a fast line mostly unused. Another control that the
/// administrator chose for the whole server stays.
pub fn tune_user(s: &TcpStream) {
    tune(s);
    if crate::sys::congestion_control(s).is_ok_and(|c| matches!(c.as_str(), "cubic" | "reno")) {
        let _ = crate::sys::set_congestion_control(s, "bbr");
    }
}
/// Tunnel links additionally fail fast when the path dies.
///
/// With `TCP_USER_TIMEOUT`, Linux ignores the number of keepalive retries and gives up at
/// the first unanswered probe after that time. So probes start long before; otherwise a
/// single lost one would end an idle connection.
pub fn tune_link(s: &TcpStream) {
    tune(s);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(12))
        .with_interval(Duration::from_secs(2))
        .with_retries(9);
    let _ = socket2::SockRef::from(s).set_tcp_keepalive(&ka);
    let _ = socket2::SockRef::from(s).set_tcp_user_timeout(Some(DEAD_AFTER));
    // Bytes queued but not yet sent only add delay and memory.
    crate::sys::limit_unsent(s, 1 << 20);
}

/// Read up to `room` bytes behind `head`. A connection that waits for data holds no buffer:
/// most connections of a server do nothing most of the time.
async fn fill<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    buf: &mut BytesMut,
    head: &[u8],
    room: usize,
) -> io::Result<usize> {
    std::future::poll_fn(|cx| {
        buf.clear();
        buf.reserve(head.len() + room);
        buf.extend_from_slice(head);
        let n = poll_read_buf(Pin::new(&mut *r), cx, &mut (&mut *buf).limit(room));
        if n.is_pending() {
            *buf = BytesMut::new();
        }
        n
    })
    .await
}

async fn pump<R, W>(r: &mut R, w: &mut W, count: impl Fn(u64)) -> io::Result<()>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let (mut buf, mut room) = (BytesMut::new(), COPY);
    loop {
        let n = fill(r, &mut buf, &[], room).await?;
        if n == 0 {
            return w.shutdown().await;
        }
        w.write_all(&buf).await?;
        w.flush().await?;
        count(n as u64);
        if n >= room {
            room = COPY_MORE;
        }
    }
}

/// Bidirectional copy with half-close. Backpressure is inherent: a direction
/// only reads after its previous write was accepted. With `status_first` the
/// first byte from the link is the peer's open result (data is already sent
/// optimistically, saving one round trip).
pub async fn relay(sock: TcpStream, link: BoxIo, st: &Meter, status_first: bool) -> io::Result<()> {
    let (mut sr, mut sw) = sock.into_split();
    let (mut lr, mut lw) = tokio::io::split(link);
    let up = pump(&mut sr, &mut lw, |n| st.tx(n));
    let down = async {
        if status_first {
            let s = lr.read_u8().await?;
            if s != proto::OPEN_OK {
                return Err(io::Error::other(proto::open_error(s)));
            }
        }
        pump(&mut lr, &mut sw, |n| st.rx(n)).await
    };
    tokio::try_join!(up, down).map(drop)
}

/// Control channel: keepalive, dead-peer detection, RTT and pool requests.
/// Returns when the peer is gone. `activity` changes whenever anything arrives
/// from the peer: on QUIC, bulk data can delay the control stream on a bad path,
/// which must not be mistaken for a dead peer.
pub async fn control_loop(
    io: BoxIo,
    mut out: mpsc::Receiver<Ctl>,
    st: &Status,
    on_need: impl Fn(u16),
    activity: impl Fn() -> u64,
) -> String {
    let (mut r, mut w) = tokio::io::split(io);
    let epoch = Instant::now();
    let (reply_tx, mut reply_rx) = mpsc::channel::<Ctl>(4);
    let last = std::sync::atomic::AtomicU64::new(0);
    let heard = || last.store(epoch.elapsed().as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
    st.update(|i| i.missed = 0);
    let doubt = async {
        let mut seen = activity();
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if activity() != seen {
                seen = activity();
                heard();
            }
            let at = Duration::from_millis(last.load(std::sync::atomic::Ordering::Relaxed));
            let missed = if epoch.elapsed().saturating_sub(at) > DOUBTFUL_AFTER { crate::balance::DOUBT } else { 0 };
            if st.info().missed != missed {
                st.update(|i| i.missed = missed);
            }
        }
    };
    let reader = async {
        loop {
            match while_alive(read_msg::<Ctl>(&mut r), &activity).await {
                Err(()) => return "peer timed out".to_string(),
                Ok(Err(e)) => return format!("control channel closed ({})", e.kind()),
                Ok(Ok(Ctl::Ping { t, lost })) => {
                    heard();
                    st.resent(false, lost.filter(|l| (0.0..=100.0).contains(l)));
                    let _ = reply_tx.try_send(Ctl::Pong { t });
                }
                Ok(Ok(Ctl::Pong { t })) => {
                    heard();
                    let now = epoch.elapsed().as_micros() as u64;
                    st.rtt(now.saturating_sub(t) as f64 / 1e3);
                }
                Ok(Ok(Ctl::Need { n })) => on_need(n),
                Ok(Ok(Ctl::Bye)) => return "peer shut down".into(),
            }
        }
    };
    let writer = async {
        let mut tick = tokio::time::interval(PING_EVERY);
        loop {
            let msg = tokio::select! {
                _ = tick.tick() => Ctl::Ping { t: epoch.elapsed().as_micros() as u64, lost: st.info().loss_out },
                Some(m) = reply_rx.recv() => m,
                m = out.recv() => m.unwrap_or(Ctl::Bye),
            };
            let bye = matches!(msg, Ctl::Bye);
            match while_alive(write_msg(&mut w, &msg), &activity).await {
                Ok(Ok(())) if !bye => {}
                Ok(Ok(())) => {
                    let _ = w.shutdown().await;
                    // Closing a QUIC connection discards undelivered data.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    return "closed locally".to_string();
                }
                _ => return "control channel write failed".into(),
            }
        }
    };
    tokio::select! { m = reader => m, m = writer => m, () = doubt => unreachable!() }
}

/// Wait for `f`, but not longer than `DEAD_AFTER` without a sign of life.
async fn while_alive<T>(f: impl Future<Output = T>, activity: impl Fn() -> u64) -> Result<T, ()> {
    tokio::pin!(f);
    let (mut seen, mut last) = (activity(), Instant::now());
    loop {
        if let Ok(v) = tokio::time::timeout(Duration::from_secs(1), &mut f).await {
            return Ok(v);
        }
        let now = activity();
        if now != seen {
            (seen, last) = (now, Instant::now());
        } else if last.elapsed() >= DEAD_AFTER {
            return Err(());
        }
    }
}

/// Reconnect delay: exponential with full jitter in the upper half.
pub fn backoff(attempt: u32) -> Duration {
    let base = (1u64 << attempt.min(5)).min(30) as f64;
    Duration::from_secs_f64(base * (0.5 + 0.5 * crate::pki::random_f64()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn a_silent_connection_holds_no_buffer() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let mut buf = BytesMut::new();
        let wait = tokio::time::timeout(Duration::from_millis(5), fill(&mut b, &mut buf, b"head", 8));
        assert!(wait.await.is_err());
        assert_eq!(buf.capacity(), 0);
        a.write_all(b"0123456789").await.unwrap();
        assert_eq!(fill(&mut b, &mut buf, b"head", 8).await.unwrap(), 8, "never more than asked for");
        assert_eq!(&buf[..], b"head01234567");
        drop(a);
        assert_eq!(fill(&mut b, &mut buf, b"", 8).await.unwrap(), 2);
        assert_eq!(fill(&mut b, &mut buf, b"", 8).await.unwrap(), 0);
    }
    #[test]
    fn backoff_is_bounded() {
        for a in 0..100 {
            let d = backoff(a).as_secs_f64();
            assert!((0.5..=30.0).contains(&d), "{d}");
        }
    }
}
