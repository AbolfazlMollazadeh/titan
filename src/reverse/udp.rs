//! Batched UDP I/O (recvmmsg/sendmmsg style via UDP GRO/GSO) and flow relaying.
use super::fq::FairQueue;
use super::link::{BoxIo, Flow};
use super::proto;
use crate::status::Meter;
use bytes::{Bytes, BytesMut};
use quinn_udp::{BATCH_SIZE, RecvMeta, Transmit, UdpSocketState};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};

const SLOTS: usize = if BATCH_SIZE < 8 { BATCH_SIZE } else { 8 };
const SLOT: usize = 65536;
/// Until the peer confirms a flow, this much goes over the ordered stream, so a
/// short exchange (DNS) is safe. More would make later datagrams wait for
/// retransmissions, for a whole round trip's worth of data.
const EARLY_STREAM: usize = 64 * 1024;
/// Framed read size. A partial frame stays buffered, at most 64 KiB + 1 frame.
const READ: usize = 32 * 1024;

thread_local! {
    // One receive arena per worker thread, shared by every UDP socket.
    static ARENA: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub struct Batch {
    sock: UdpSocket,
    state: UdpSocketState,
}
impl Batch {
    pub fn new(sock: std::net::UdpSocket) -> io::Result<Self> {
        sock.set_nonblocking(true)?;
        let sock = UdpSocket::from_std(sock)?;
        let state = UdpSocketState::new((&sock).into())?;
        // quinn-udp sets DF for QUIC; forwarded user datagrams may fragment.
        crate::sys::allow_fragmentation(&sock);
        Ok(Self { sock, state })
    }
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let s = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM.cloexec(), None)?;
        if addr.is_ipv6() {
            s.set_only_v6(false)?;
        }
        crate::sys::grow_buffers(&s, 2 << 20);
        s.bind(&addr.into())?;
        Self::new(s.into())
    }
    /// Receive a batch; `f(source, local ip, datagram)` runs for each datagram.
    pub async fn recv(&self, mut f: impl FnMut(SocketAddr, Option<IpAddr>, &[u8])) -> io::Result<()> {
        loop {
            self.sock.readable().await?;
            let r: io::Result<()> = ARENA.with_borrow_mut(|arena| {
                arena.resize(SLOTS * SLOT, 0);
                let mut meta = [RecvMeta::default(); SLOTS];
                let n = {
                    let mut it = arena.chunks_exact_mut(SLOT);
                    let mut bufs: [IoSliceMut<'_>; SLOTS] =
                        std::array::from_fn(|_| IoSliceMut::new(it.next().unwrap_or_default()));
                    self.sock
                        .try_io(Interest::READABLE, || self.state.recv((&self.sock).into(), &mut bufs, &mut meta))?
                };
                for (m, slot) in meta[..n].iter().zip(arena.chunks_exact(SLOT)) {
                    if m.len == 0 {
                        f(m.addr, m.dst_ip, &[]);
                    }
                    for d in slot[..m.len].chunks(m.stride.max(1)) {
                        f(m.addr, m.dst_ip, d);
                    }
                }
                Ok(())
            });
            match r {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                r => return r,
            }
        }
    }
    /// Send datagrams to one destination, coalescing equal sizes with GSO.
    pub async fn send(&self, dest: SocketAddr, src_ip: Option<IpAddr>, pkts: &[Bytes]) {
        let max = self.state.max_gso_segments().max(1);
        let mut i = 0;
        let mut joined = BytesMut::new();
        while i < pkts.len() {
            let size = pkts[i].len();
            let mut j = i + 1;
            // A shorter final segment is allowed by GSO.
            while size > 0 && size <= 1400 && j < pkts.len() && j - i < max && (j - i + 1) * size < 65000 {
                let next = pkts[j].len();
                if next == 0 || next > size {
                    break;
                }
                j += 1;
                if next < size {
                    break;
                }
            }
            let contents: &[u8] = if j - i == 1 {
                &pkts[i]
            } else {
                joined.clear();
                pkts[i..j].iter().for_each(|p| joined.extend_from_slice(p));
                &joined
            };
            let t =
                Transmit { destination: dest, ecn: None, contents, segment_size: (j - i > 1).then_some(size), src_ip };
            loop {
                if self.sock.writable().await.is_err() {
                    return;
                }
                let r = self.sock.try_io(Interest::WRITABLE, || self.state.send((&self.sock).into(), &t));
                if !matches!(&r, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                    break; // success, or an error that UDP semantics treat as loss
                }
            }
            i = j;
        }
    }
}

/// Take whatever is queued, up to a batch, after waiting for the first item.
pub async fn drain(rx: &mut mpsc::Receiver<Bytes>, out: &mut Vec<Bytes>) -> bool {
    out.clear();
    rx.recv_many(out, 64).await > 0
}

/// Longest catching up of a stream that starts, see `fq`.
const GRACE: Duration = Duration::from_millis(1500);
/// A stream holds back more than QUIC while it starts, so its backlog has to leave faster.
const CATCH_UP: f64 = 1.5;
/// Datagrams of one tunnel waiting for their streams, in bytes.
fn most_waiting() -> u64 {
    static M: OnceLock<u64> = OnceLock::new();
    *M.get_or_init(|| (crate::sys::memory() / 32).clamp(4 << 20, 64 << 20))
}
/// What follows for a sender without frames.
#[derive(Debug, PartialEq)]
enum Next {
    /// Some are left, but it is too early for them.
    Pause,
    /// Everything is sent.
    Wait,
    /// Everything is sent and no more will come.
    End,
}
/// Datagrams of one flow waiting for its stream.
struct Backlog<'a> {
    /// The queue, and whether no more will come.
    q: Mutex<(FairQueue, bool)>,
    more: Notify,
    st: &'a Meter,
}
impl Backlog<'_> {
    fn queue(&self) -> MutexGuard<'_, (FairQueue, bool)> {
        self.q.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn push(&self, d: &Bytes) {
        let c = &self.st.counters;
        if c.udp_queued.load(Relaxed) >= most_waiting() {
            c.udp_congested.fetch_add(1, Relaxed);
            return;
        }
        c.udp_queued.fetch_add(d.len() as u64, Relaxed);
        self.queue().0.push(0, d.clone(), Instant::now());
        self.more.notify_one();
    }
    fn end(&self) {
        self.queue().1 = true;
        self.more.notify_one();
    }
    /// Collect frames for one write, no faster than `fq` allows: the user's line may be slower
    /// than the tunnel. Returns what to do when there is nothing to write.
    fn frames(&self, out: &mut BytesMut) -> Next {
        let (mut q, now, mut lost) = (self.queue(), Instant::now(), 0);
        let (before, last) = (q.0.bytes(), q.1);
        while !q.0.is_empty() && out.len() < READ && (last || q.0.ready(now, CATCH_UP)) {
            let (d, dropped) = q.0.pop(now, GRACE);
            lost += dropped;
            if let Some(d) = d {
                out.extend_from_slice(&(d.len() as u16).to_be_bytes());
                out.extend_from_slice(&d);
            }
        }
        let c = &self.st.counters;
        c.udp_queued.fetch_sub((before - q.0.bytes()) as u64, Relaxed);
        c.udp_congested.fetch_add(lost, Relaxed);
        match (q.0.is_empty(), last) {
            (false, _) => Next::Pause,
            (true, false) => Next::Wait,
            (true, true) => Next::End,
        }
    }
}
impl Drop for Backlog<'_> {
    fn drop(&mut self) {
        let left = self.queue().0.bytes() as u64;
        self.st.counters.udp_queued.fetch_sub(left, Relaxed);
    }
}

/// Relay one UDP flow between a local datagram source/sink and the tunnel.
///
/// Datagrams use QUIC datagrams when available. Before the peer confirmed the
/// flow (`confirmed == false`), or when a datagram exceeds the path MTU, they
/// are framed (u16 length) on the flow's reliable stream instead. The stream's
/// lifetime is the flow's lifetime.
///
/// Each direction runs independently: if they shared a loop, two peers blocked
/// on stream flow control at the same time would wait for each other forever.
#[allow(clippy::too_many_arguments)]
pub async fn relay(
    link: BoxIo,
    mut flow: Option<Flow>,
    confirmed: bool,
    mut from_local: mpsc::Receiver<Bytes>,
    sock: &Batch,
    dest: SocketAddr,
    src_ip: Option<IpAddr>,
    st: &Meter,
    idle: Duration,
) -> io::Result<()> {
    let (mut lr, mut lw) = tokio::io::split(link);
    let tx = flow.as_ref().map(Flow::sender);
    let confirmed = &AtomicBool::new(confirmed);
    let epoch = Instant::now();
    let last = &AtomicU64::new(0);
    let touch = || last.store(epoch.elapsed().as_millis() as u64, Relaxed);

    let framed_down = async {
        if !confirmed.load(Relaxed) {
            let s = lr.read_u8().await?;
            if s != proto::OPEN_OK {
                return Err::<(), _>(io::Error::other(proto::open_error(s)));
            }
            confirmed.store(true, Relaxed);
        }
        let mut buf = BytesMut::new();
        let mut batch = Vec::with_capacity(64);
        loop {
            while let Some(n) = buf.get(..2).map(|h| usize::from(u16::from_be_bytes([h[0], h[1]]))) {
                if buf.len() < 2 + n {
                    break;
                }
                let mut frame = buf.split_to(2 + n);
                batch.push(frame.split_off(2).freeze());
            }
            if !batch.is_empty() {
                st.rx(batch.iter().map(|b: &Bytes| b.len() as u64).sum());
                sock.send(dest, src_ip, &batch).await;
                batch.clear();
                touch();
            }
            buf.reserve(READ);
            if lr.read_buf(&mut buf).await? == 0 {
                return Ok(());
            }
        }
    };
    let dgram_down = async {
        let Some(f) = &mut flow else { return std::future::pending().await };
        let mut batch = Vec::with_capacity(64);
        while drain(&mut f.rx, &mut batch).await {
            st.rx(batch.iter().map(|b| b.len() as u64).sum());
            sock.send(dest, src_ip, &batch).await;
            touch();
        }
    };
    // A stream that starts or pauses must not cost datagrams: they wait here, not
    // in the short queue of the socket. The waiting time is limited, see `fq`.
    let backlog = &Backlog { q: Mutex::default(), more: Notify::new(), st };
    let take = async {
        let mut batch = Vec::with_capacity(64);
        let mut early = 0;
        while drain(&mut from_local, &mut batch).await {
            for p in &batch {
                st.tx(p.len() as u64);
                let ready = early >= EARLY_STREAM || confirmed.load(Relaxed);
                if ready && tx.as_ref().is_some_and(|t| t.send(p)) {
                    continue;
                }
                early += p.len();
                backlog.push(p);
            }
            touch();
        }
        backlog.end();
        std::future::pending::<()>().await;
    };
    let up = async {
        let mut frames = BytesMut::new();
        loop {
            let next = backlog.frames(&mut frames);
            if !frames.is_empty() {
                // One write per batch: one TLS record instead of two per datagram.
                lw.write_all(&frames).await?;
                lw.flush().await?;
                frames.clear();
                continue;
            }
            match next {
                Next::Pause => tokio::time::sleep(Duration::from_millis(1)).await,
                Next::Wait => backlog.more.notified().await,
                Next::End => return Ok(()),
            }
        }
    };
    let expiry = async {
        loop {
            let quiet = epoch.elapsed().saturating_sub(Duration::from_millis(last.load(Relaxed)));
            if quiet >= idle {
                return;
            }
            tokio::time::sleep(idle - quiet).await;
        }
    };
    tokio::select! {
        r = framed_down => r,
        r = up => r,
        () = take => Ok(()),
        () = dgram_down => Ok(()),
        () = expiry => Ok(()),
    }
}

/// Queue a datagram for its flow; a receiver comes back when the flow is new.
pub fn route<K: std::hash::Hash + Eq>(
    flows: &mut HashMap<K, mpsc::Sender<Bytes>>,
    key: K,
    data: &[u8],
    dropped: &AtomicU64,
) -> Option<mpsc::Receiver<Bytes>> {
    let b = Bytes::copy_from_slice(data);
    let b = match flows.get(&key).map(|tx| tx.try_send(b)) {
        Some(Ok(())) => return None,
        Some(Err(mpsc::error::TrySendError::Full(_))) => {
            dropped.fetch_add(1, Relaxed);
            return None;
        }
        Some(Err(mpsc::error::TrySendError::Closed(b))) => b,
        None => Bytes::copy_from_slice(data),
    };
    let (tx, rx) = mpsc::channel(super::link::FLOW_QUEUE);
    let _ = tx.try_send(b);
    flows.insert(key, tx);
    Some(rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    fn queued(st: &Meter) -> u64 {
        st.counters.udp_queued.load(Relaxed)
    }
    #[test]
    fn a_stream_that_pauses_keeps_order_and_gives_everything_back() {
        let st = &Meter::new(&Arc::new(crate::status::Status::new("t")));
        let b = Backlog { q: Mutex::default(), more: Notify::new(), st };
        // Far more than the 1024 places of the channel in front of it.
        (0..5000u32).for_each(|n| b.push(&Bytes::copy_from_slice(&n.to_be_bytes())));
        assert_eq!(queued(st), 20_000);
        b.end();
        let (mut all, mut one) = (BytesMut::new(), BytesMut::new());
        loop {
            let next = b.frames(&mut one);
            assert!(next != Next::Wait && one.len() <= READ + 65537, "one write stays small");
            if one.is_empty() {
                break;
            }
            all.extend_from_slice(&one.split());
        }
        let got: Vec<_> =
            all.chunks(6).map(|f| (f[..2].to_vec(), u32::from_be_bytes([f[2], f[3], f[4], f[5]]))).collect();
        assert!(got.len() == 5000 && got.iter().enumerate().all(|(i, (l, n))| *l == [0, 4] && *n == i as u32));
        assert_eq!((queued(st), st.counters.udp_congested.load(Relaxed)), (0, 0));
    }
    #[test]
    fn a_backlog_leaves_little_faster_than_datagrams_arrive() {
        let st = &Meter::new(&Arc::new(crate::status::Status::new("t")));
        let b = Backlog { q: Mutex::default(), more: Notify::new(), st };
        (0..1000).for_each(|_| b.push(&Bytes::from_static(&[0; 1000])));
        let (mut one, mut sent) = (BytesMut::new(), 0);
        while b.frames(&mut one) == Next::Pause && !one.is_empty() {
            sent += one.split().len();
        }
        assert!(sent > 10_000 && sent < 500_000, "not all at once: {sent}");
    }
    #[test]
    fn waiting_datagrams_are_limited_and_not_forgotten_in_the_count() {
        let st = &Meter::new(&Arc::new(crate::status::Status::new("t")));
        let b = Backlog { q: Mutex::default(), more: Notify::new(), st };
        let d = Bytes::from(vec![0; 60_000]);
        (0..2 * most_waiting() / 60_000).for_each(|_| b.push(&d));
        assert!(queued(st) < most_waiting() + 60_000);
        assert!(st.counters.udp_congested.load(Relaxed) > 0);
        drop(b); // the user left
        assert_eq!(queued(st), 0);
    }
}
