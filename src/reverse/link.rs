//! Transport adapters. Everything above this module sees either a
//! `BoxIo` byte stream or a `Carrier` that can open such streams.
use super::fec;
use super::fq::{self, FairQueue};
use super::hekaton::lane::Lane;
use super::proto::{self, Open};
use crate::config::Transport;
use crate::status::Status;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{Sink, Stream};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::{Message, protocol::WebSocketConfig};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
pub type BoxIo = Box<dyn Io>;

pub fn alpn(t: Transport) -> &'static [u8] {
    match t {
        Transport::Wss | Transport::Wsspool | Transport::Httpup => b"http/1.1",
        Transport::H2 | Transport::Grpc => b"h2",
        _ => b"titan/1",
    }
}

// ---------------------------------------------------------------- WebSocket

/// Byte stream over binary WebSocket messages.
pub struct WsIo<S> {
    ws: WebSocketStream<S>,
    rbuf: Bytes,
    /// Without a multiplexer above it: WebSocket closes both directions at once, so an
    /// empty message ends one of them, and an end without it is an error.
    alone: bool,
    ended: bool,
    closed: bool,
}
const WS_CHUNK: usize = 64 * 1024;
pub fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(1 << 20))
        .max_frame_size(Some(1 << 20))
        .write_buffer_size(0)
        .max_write_buffer_size(4 << 20)
}
impl<S> WsIo<S> {
    pub fn new(ws: WebSocketStream<S>, alone: bool) -> Self {
        Self { ws, rbuf: Bytes::new(), alone, ended: false, closed: false }
    }
}
fn ws_err(e: tokio_tungstenite::tungstenite::Error) -> io::Error {
    use tokio_tungstenite::tungstenite::Error as E;
    match e {
        E::Io(e) => e,
        E::ConnectionClosed | E::AlreadyClosed => io::ErrorKind::BrokenPipe.into(),
        e => io::Error::other(e.to_string()),
    }
}
impl<S: Io> AsyncRead for WsIo<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        while self.rbuf.is_empty() && !self.ended {
            match ready!(Pin::new(&mut self.ws).poll_next(cx)) {
                Some(Ok(Message::Binary(b))) => {
                    self.ended = self.alone && b.is_empty();
                    self.rbuf = b;
                }
                Some(Ok(Message::Close(_))) | None if self.alone => {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(())),
                Some(Ok(Message::Text(_))) => return Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
                Some(Ok(_)) => {}
                Some(Err(e)) => return Poll::Ready(Err(ws_err(e))),
            }
        }
        let n = buf.remaining().min(self.rbuf.len());
        buf.put_slice(&self.rbuf[..n]);
        self.rbuf.advance(n);
        Poll::Ready(Ok(()))
    }
}
impl<S: Io> AsyncWrite for WsIo<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        ready!(Pin::new(&mut self.ws).poll_ready(cx)).map_err(ws_err)?;
        let n = b.len().min(WS_CHUNK);
        Pin::new(&mut self.ws).start_send(Message::Binary(Bytes::copy_from_slice(&b[..n]))).map_err(ws_err)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws).poll_flush(cx).map_err(ws_err)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.alone {
            if !self.closed {
                ready!(Pin::new(&mut self.ws).poll_ready(cx)).map_err(ws_err)?;
                Pin::new(&mut self.ws).start_send(Message::Binary(Bytes::new())).map_err(ws_err)?;
                self.closed = true;
            }
            return Pin::new(&mut self.ws).poll_flush(cx).map_err(ws_err);
        }
        Pin::new(&mut self.ws).poll_close(cx).map_err(ws_err)
    }
}

// --------------------------------------------------------------------- mux

pub type OpenReq = oneshot::Sender<BoxIo>;

/// Memory all streams of a multiplexed link may together use for larger windows.
const MUX_TUNING: usize = 128 << 20;

/// Drive one yamux connection. Yamux provides per-stream flow control; the
/// stream limit bounds memory a peer can make us commit.
pub fn mux(
    io: BoxIo,
    server: bool,
    max_streams: usize,
    inbound: mpsc::Sender<BoxIo>,
) -> (mpsc::Sender<OpenReq>, impl Future<Output = String>) {
    let mut cfg = yamux::Config::default();
    let streams = max_streams.clamp(16, 65536);
    // yamux reserves 256 KiB for every possible stream. Its auto-tuning grows the
    // window of a busy stream out of what is left above that, so without this
    // share every stream is held to 256 KiB per round trip (22 Mbit/s at 93 ms).
    // The window is raised first because each setter checks that relation.
    cfg.set_max_connection_receive_window(Some(streams.max(1024) * 256 * 1024 + MUX_TUNING));
    cfg.set_max_num_streams(streams);
    // Four times the usual frame: fewer frames and system calls, 12-18 % less CPU per byte.
    cfg.set_split_send_size(64 << 10);
    let mode = if server { yamux::Mode::Server } else { yamux::Mode::Client };
    let mut conn = yamux::Connection::new(io.compat(), cfg, mode);
    let (tx, mut rx) = mpsc::channel::<OpenReq>(256);
    let driver = async move {
        let mut pending: Option<OpenReq> = None;
        std::future::poll_fn(move |cx| {
            loop {
                if pending.as_ref().is_some_and(oneshot::Sender::is_closed) {
                    pending = None;
                }
                if pending.is_none() {
                    match rx.poll_recv(cx) {
                        Poll::Ready(Some(r)) => pending = Some(r),
                        Poll::Ready(None) => {
                            let _ = ready!(conn.poll_close(cx));
                            return Poll::Ready("closed locally".to_string());
                        }
                        Poll::Pending => {}
                    }
                }
                if pending.is_some() {
                    match conn.poll_new_outbound(cx) {
                        Poll::Ready(Ok(s)) => {
                            if let Some(r) = pending.take() {
                                let _ = r.send(Box::new(s.compat()));
                            }
                            continue;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(format!("mux: {e}")),
                        Poll::Pending => {}
                    }
                }
                // Polling inbound is what moves data for all streams.
                match ready!(conn.poll_next_inbound(cx)) {
                    // A full queue means the peer opens faster than we accept:
                    // dropping the stream resets it.
                    Some(Ok(s)) => drop(inbound.try_send(Box::new(s.compat()))),
                    Some(Err(e)) => return Poll::Ready(format!("mux: {e}")),
                    None => return Poll::Ready("link closed".to_string()),
                }
            }
        })
        .await
    };
    (tx, driver)
}

// -------------------------------------------------------------------- QUIC

/// The control stream goes before user data.
pub const CONTROL_PRIORITY: i32 = 1;
/// Initial and smallest number of streams a foreign server lets its peer open.
pub const MIN_STREAMS: usize = 256;

pub fn quic_transport(max_streams: u32) -> Arc<quinn::TransportConfig> {
    let mut c = quinn::TransportConfig::default();
    c.max_concurrent_bidi_streams(max_streams.into())
        .max_concurrent_uni_streams(0u32.into())
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(30_000))))
        .stream_receive_window((8u32 << 20).into())
        // 5 Gbit/s at 100 ms.
        .receive_window((64u32 << 20).into())
        .send_window(MIN_SEND_WINDOW)
        .datagram_receive_buffer_size(Some(4 << 20))
        // Small: waiting happens in our own fair queue, see `fq`.
        .datagram_send_buffer_size(SEND_BUFFER);
    // quinn's own CUBIC takes every lost packet for congestion: 0.1 % of random loss at
    // 93 ms left QUIC tunnels 16 of 950 Mbit/s.
    c.congestion_controller_factory(Arc::new(super::pace::Factory::default()));
    Arc::new(c)
}

/// Data accepted from users but not yet acknowledged, per connection. It follows
/// the congestion window: a fixed large value would queue minutes of data on a
/// slow or lossy path, in front of everything else including keepalives.
const MIN_SEND_WINDOW: u64 = 1 << 20;
const MAX_SEND_WINDOW: u64 = 64 << 20;

/// Datagrams handed to quinn ahead of time: this long, within these limits.
const AHEAD: Duration = Duration::from_millis(20);
const SEND_BUFFER: usize = 1 << 20;
const MIN_AHEAD: usize = 64 * 1024;
/// Datagrams of one tunnel waiting for the congestion window, all lanes together.
const MAX_QUEUED: u64 = 64 << 20;

/// UDP socket for a QUIC endpoint. `shared` enables SO_REUSEPORT so several
/// endpoints (one receive loop each) can serve the same port on many cores.
pub fn quic_socket(addr: std::net::SocketAddr, shared: bool) -> io::Result<std::net::UdpSocket> {
    let s = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM.cloexec(), None)?;
    if addr.is_ipv6() {
        s.set_only_v6(false)?;
    }
    if shared {
        s.set_reuse_port(true)?;
    }
    s.set_nonblocking(true)?;
    crate::sys::grow_buffers(&s, 8 << 20);
    s.bind(&addr.into())?;
    Ok(s.into())
}

/// Datagrams waiting for one user flow.
pub const FLOW_QUEUE: usize = 1024;
/// How long datagrams of a not yet opened flow are kept.
const EARLY_TIME: Duration = Duration::from_secs(1);

type Flows = Mutex<HashMap<u32, mpsc::Sender<Bytes>>>;

/// Datagrams that do not fit into a packet travel in two parts, as datagrams of the
/// otherwise unused flow 0: number << 1 | part (u32), then half of flow and data.
/// This is not only for large datagrams: quinn takes some patterns of congestion loss
/// for a path that has stopped carrying large packets, and then uses small ones for a
/// minute.
pub const PARTS: u32 = 0;
const PART_HEAD: usize = 8;
pub fn split(body: &[u8], number: u32) -> [Bytes; 2] {
    let (a, b) = body.split_at(body.len() / 2);
    [(a, 0), (b, 1)].map(|(half, part)| {
        let mut v = BytesMut::with_capacity(PART_HEAD + half.len());
        v.extend_from_slice(&PARTS.to_be_bytes());
        v.extend_from_slice(&(number << 1 | part).to_be_bytes());
        v.extend_from_slice(half);
        v.freeze()
    })
}
/// Halves waiting for the other one. A new number replaces the one 256 before it.
#[derive(Default)]
pub struct Joiner(HashMap<u8, (u32, Bytes)>);
impl Joiner {
    /// `part`: a datagram of flow 0 without the flow number.
    pub fn push(&mut self, part: &Bytes) -> Option<Bytes> {
        let n = u32::from_be_bytes(part.get(..4)?.try_into().ok()?);
        let half = part.slice(4..);
        match self.0.remove(&((n >> 1) as u8)) {
            Some((m, other)) if m == n ^ 1 => {
                let (a, b) = if n & 1 == 0 { (half, other) } else { (other, half) };
                Some([a, b].concat().into())
            }
            _ => {
                self.0.insert((n >> 1) as u8, (n, half));
                None
            }
        }
    }
}

/// Shared ownership of an endpoint's socket, to close it at a definite time.
pub struct PortHandle {
    fd: std::os::fd::RawFd,
    _sock: Arc<dyn quinn::AsyncUdpSocket>,
}
impl PortHandle {
    pub fn release(self) {
        crate::sys::replace_with_null(self.fd);
    }
}
pub fn server_endpoint(s: std::net::UdpSocket, cfg: quinn::ServerConfig) -> io::Result<(quinn::Endpoint, PortHandle)> {
    use quinn::Runtime;
    let fd = std::os::fd::AsRawFd::as_raw_fd(&s);
    let rt = Arc::new(quinn::TokioRuntime);
    let sock = rt.wrap_udp_socket(s)?;
    let ep = quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), Some(cfg), sock.clone(), rt)?;
    Ok((ep, PortHandle { fd, _sock: sock }))
}

/// Datagram side of one QUIC connection: flow demultiplexing and FEC.
pub struct Datagrams {
    conn: quinn::Connection,
    flows: Flows,
    early: Mutex<VecDeque<(Instant, u32, Bytes)>>,
    next: AtomicU32,
    enc: Option<Mutex<fec::Encoder>>,
    waiting: Mutex<FairQueue>,
    more: Notify,
    /// Bytes quinn may hold at the present rate.
    ahead: AtomicUsize,
    /// Datagrams given to quinn.
    emitted: AtomicU64,
    /// What the peer understands.
    features: u32,
    /// Number of the next divided datagram.
    number: AtomicU32,
    st: Arc<Status>,
}
impl Drop for Datagrams {
    fn drop(&mut self) {
        self.st.counters.udp_queued.fetch_sub(guard(&self.waiting).bytes() as u64, Relaxed);
    }
}
fn guard<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
impl Datagrams {
    pub fn new(conn: quinn::Connection, fec: u8, features: u32, st: Arc<Status>) -> Arc<Self> {
        let enc = (fec > 1).then(|| Mutex::new(fec::Encoder::new(fec)));
        Arc::new(Self {
            conn,
            flows: Mutex::default(),
            early: Mutex::default(),
            next: AtomicU32::new(1),
            enc,
            waiting: Mutex::default(),
            more: Notify::new(),
            ahead: AtomicUsize::new(MIN_AHEAD),
            emitted: AtomicU64::new(0),
            features,
            number: AtomicU32::new(0),
            st,
        })
    }
    /// Bytes this connection had to give up as lost so far.
    pub fn lost_bytes(&self) -> u64 {
        self.conn.stats().path.lost_bytes
    }
    pub fn new_flow_id(&self) -> u32 {
        self.next.fetch_add(1, Relaxed)
    }
    pub fn register(self: &Arc<Self>, id: u32) -> Flow {
        let (tx, rx) = mpsc::channel(FLOW_QUEUE);
        let mut flows = guard(&self.flows);
        guard(&self.early).retain(|(_, i, d)| *i != id || tx.try_send(d.clone()).is_err());
        flows.insert(id, tx);
        drop(flows);
        Flow::new(rx, FlowTx::Quic { id, dg: self.clone() })
    }
    /// Hand one datagram to quinn, in two parts if it does not fit.
    fn emit(&self, d: Bytes, max: usize) {
        let body = if self.enc.is_some() { &d[..] } else { &d[1..] };
        if body.len() + self.head() <= max {
            return self.protect(d);
        }
        if !self.fits(body.len(), max) {
            // The packets have become smaller since it was queued.
            self.st.counters.udp_congested.fetch_add(1, Relaxed);
            return;
        }
        for p in split(body, self.number.fetch_add(1, Relaxed)) {
            self.protect(if self.enc.is_some() { p } else { [&[fec::PLAIN], &p[..]].concat().into() });
        }
    }
    /// Whether flow and data of this length can go as one or two datagrams.
    fn fits(&self, len: usize, max: usize) -> bool {
        len + self.head() <= max
            || self.features & proto::SPLIT != 0 && len.div_ceil(2) + PART_HEAD + self.head() <= max
    }
    /// Add parity if it completes a group.
    fn protect(&self, d: Bytes) {
        let Some(e) = &self.enc else { return self.hand_over(d) };
        let (pkt, parity) = guard(e).push(&d);
        [Some(pkt), parity].into_iter().flatten().for_each(|p| self.hand_over(p));
    }
    fn hand_over(&self, d: Bytes) {
        if self.conn.send_datagram(d).is_ok() {
            self.emitted.fetch_add(1, Relaxed);
        } else {
            self.st.counters.udp_congested.fetch_add(1, Relaxed);
        }
    }
    /// Bytes TITAN puts in front of a datagram and its flow number.
    fn head(&self) -> usize {
        if self.enc.is_some() { fec::OVERHEAD } else { 1 }
    }
    /// Datagrams quinn has discarded since the last call: it does so without telling
    /// when its packets become smaller. Only known while its buffer is empty.
    /// `empty`: the space it reports then.
    fn discarded(&self, empty: usize, known: &mut u64) -> u64 {
        let emitted = self.emitted.load(Relaxed);
        if self.conn.datagram_send_buffer_space() < empty {
            return 0;
        }
        let missing = emitted.saturating_sub(self.conn.stats().frame_tx.datagram);
        let new = missing.saturating_sub(*known);
        *known += new;
        new
    }
    /// Whether quinn should get another datagram now.
    fn space(&self) -> bool {
        SEND_BUFFER - self.conn.datagram_send_buffer_space().min(SEND_BUFFER) < self.ahead.load(Relaxed)
    }
    /// Follow the rate the congestion window stands for.
    fn adapt(&self, p: &quinn::PathStats) {
        let bytes = p.cwnd as f64 * AHEAD.as_secs_f64() / p.rtt.as_secs_f64().max(1e-5);
        // Leaves room for a datagram and its parity, so quinn never drops one.
        self.ahead.store((bytes as usize).clamp(MIN_AHEAD, SEND_BUFFER - 8192), Relaxed);
    }
    /// Send one user datagram; `false` if it does not fit the path MTU.
    fn send(&self, flow: u32, data: &[u8]) -> bool {
        let max = self.conn.max_datagram_size().unwrap_or(0);
        if !self.fits(data.len() + 4, max) {
            return false;
        }
        let mut b = BytesMut::with_capacity(data.len() + 5);
        if self.enc.is_none() {
            b.extend_from_slice(&[fec::PLAIN]);
        }
        b.extend_from_slice(&flow.to_be_bytes());
        b.extend_from_slice(data);
        let b = b.freeze();
        let c = &self.st.counters;
        let mut q = guard(&self.waiting);
        if q.is_empty() && self.space() {
            self.emit(b, max);
        } else if c.udp_queued.load(Relaxed) >= MAX_QUEUED {
            c.udp_congested.fetch_add(1, Relaxed);
        } else {
            c.udp_queued.fetch_add(b.len() as u64, Relaxed);
            q.push(flow, b, Instant::now());
            drop(q);
            self.more.notify_one();
        }
        true
    }
    /// Move waiting datagrams on as the congestion window allows.
    async fn pump(&self) {
        let c = &self.st.counters;
        loop {
            self.more.notified().await;
            loop {
                let path = self.conn.stats().path;
                self.adapt(&path);
                let grace = fq::grace(path.rtt);
                let max = self.conn.max_datagram_size().unwrap_or(0);
                let waiting = {
                    let mut q = guard(&self.waiting);
                    let before = q.bytes();
                    let now = Instant::now();
                    while !q.is_empty() && self.space() && q.ready(now, fq::CATCH_UP) {
                        let (d, dropped) = q.pop(now, grace);
                        c.udp_congested.fetch_add(dropped, Relaxed);
                        d.into_iter().for_each(|d| self.emit(d, max));
                    }
                    c.udp_queued.fetch_sub((before - q.bytes()) as u64, Relaxed);
                    !q.is_empty()
                };
                if !waiting {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }
    /// Receive loop; ends with the connection.
    pub async fn run(self: Arc<Self>) {
        tokio::select! { () = self.receive() => {}, () = self.pump() => {} }
    }
    async fn receive(&self) {
        let st = &self.st;
        let mut dec = fec::Decoder::default();
        let mut parts = Joiner::default();
        let number = |b: &Bytes| b.get(..4).map(|h| u32::from_be_bytes([h[0], h[1], h[2], h[3]]));
        let mut deliver = |mut b: Bytes| {
            if number(&b) == Some(PARTS) {
                let whole = parts.push(&b.slice(4..));
                let Some(w) = whole else { return };
                b = w;
            }
            let Some(id) = number(&b).filter(|id| *id != PARTS) else { return };
            // Bounded per flow; a slow receiver loses datagrams, like UDP.
            let flows = guard(&self.flows);
            let dropped = match flows.get(&id) {
                Some(tx) => tx.try_send(b.slice(4..)).is_err(),
                // The flow's opening message may still be on its way.
                None => {
                    let mut e = guard(&self.early);
                    let now = Instant::now();
                    while e.front().is_some_and(|(t, ..)| now - *t > EARLY_TIME) {
                        e.pop_front();
                    }
                    e.push_back((now, id, b.slice(4..)));
                    e.len() > FLOW_QUEUE && e.pop_front().is_some()
                }
            };
            if dropped {
                st.counters.udp_dropped.fetch_add(1, Relaxed);
            }
        };
        let mut flush = tokio::time::interval(Duration::from_millis(10));
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut stats = tokio::time::interval(Duration::from_millis(100));
        stats.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (mut seen, mut window) = ((0, 0), MIN_SEND_WINDOW);
        let (empty, mut known) = (self.conn.datagram_send_buffer_space(), 0);
        loop {
            tokio::select! {
                d = self.conn.read_datagram() => {
                    let Ok(d) = d else { return };
                    if d.first() == Some(&fec::PLAIN) {
                        deliver(d.slice(1..));
                    } else {
                        let (data, recovered) = dec.push(d);
                        if let Some(d) = data {
                            deliver(d);
                        }
                        if let Some(r) = recovered {
                            st.counters.fec_recovered.fetch_add(1, Relaxed);
                            deliver(r);
                        }
                    }
                }
                // Close incomplete FEC groups so sparse traffic is protected.
                _ = flush.tick(), if self.enc.as_ref().is_some_and(|e| guard(e).pending()) => {
                    let parity = self.enc.as_ref().map(|e| guard(e).flush()).unwrap_or_default();
                    for p in parity {
                        self.hand_over(p);
                    }
                }
                _ = stats.tick() => {
                    let p = self.conn.stats().path;
                    self.adapt(&p);
                    st.counters.udp_congested.fetch_add(self.discarded(empty, &mut known), Relaxed);
                    st.counters.link_sent.fetch_add(p.sent_packets.saturating_sub(seen.0), Relaxed);
                    st.counters.link_lost.fetch_add(p.lost_packets.saturating_sub(seen.1), Relaxed);
                    if p.sent_packets - seen.0 < 20 {
                        // Idle links should cost nothing.
                        stats.reset_after(Duration::from_millis(500));
                    }
                    seen = (p.sent_packets, p.lost_packets);
                    // Room for the window to double several times until the next look.
                    let w = (p.cwnd * 8).clamp(MIN_SEND_WINDOW, MAX_SEND_WINDOW);
                    if w != window {
                        window = w;
                        self.conn.set_send_window(w);
                    }
                }
            }
        }
    }
}

/// Where the datagrams of a stream's UDP flow travel.
#[derive(Clone)]
pub enum Beside {
    Quic(Arc<Datagrams>),
    Lane(Arc<Lane>),
}
impl Beside {
    pub fn flow(&self, id: u32) -> Flow {
        match self {
            Self::Quic(dg) => dg.register(id),
            Self::Lane(lane) => lane.flow(Some(id)).1,
        }
    }
}

/// Datagram path of one UDP flow; forgotten by its carrier when dropped.
pub struct Flow {
    pub rx: mpsc::Receiver<Bytes>,
    tx: FlowTx,
}
impl Flow {
    pub fn new(rx: mpsc::Receiver<Bytes>, tx: FlowTx) -> Self {
        Self { rx, tx }
    }
    pub fn sender(&self) -> FlowTx {
        self.tx.clone()
    }
}
#[derive(Clone)]
pub enum FlowTx {
    Quic { id: u32, dg: Arc<Datagrams> },
    Lane { id: u32, lane: Arc<Lane> },
}
impl FlowTx {
    pub fn send(&self, data: &[u8]) -> bool {
        match self {
            Self::Quic { id, dg } => dg.send(*id, data),
            Self::Lane { id, lane } => lane.datagram(*id, data),
        }
    }
}
impl Drop for Flow {
    fn drop(&mut self) {
        match &self.tx {
            FlowTx::Quic { id, dg } => drop(guard(&dg.flows).remove(id)),
            FlowTx::Lane { id, lane } => lane.forget_flow(*id),
        }
    }
}

// ----------------------------------------------------------------- carrier

/// A link the server can open streams on.
pub enum Carrier {
    Mux(mpsc::Sender<OpenReq>),
    Quic { conn: quinn::Connection, dg: Arc<Datagrams> },
}
/// Traffic of one QUIC connection.
#[derive(Clone, Copy, Default)]
pub struct Wire {
    /// Bytes sent by this side, with IPv6, UDP and Ethernet headers.
    pub sent: u64,
    /// Those of them that got lost.
    pub lost: u64,
    /// Packets received.
    pub received: u64,
}
impl Wire {
    pub fn of(conn: &quinn::Connection) -> Self {
        let s = conn.stats();
        Self {
            sent: s.udp_tx.bytes + s.udp_tx.datagrams * (40 + 8 + 18),
            lost: s.path.lost_bytes,
            received: s.udp_rx.datagrams,
        }
    }
    pub fn add(&mut self, o: Self) {
        self.sent += o.sent;
        self.lost += o.lost;
        self.received += o.received;
    }
}
impl Carrier {
    pub fn wire(&self) -> Option<Wire> {
        let Carrier::Quic { conn, .. } = self else { return None };
        Some(Wire::of(conn))
    }
    pub fn max_datagram(&self) -> usize {
        match self {
            Carrier::Mux(_) => 0,
            Carrier::Quic { conn, .. } => conn.max_datagram_size().unwrap_or(0),
        }
    }
    pub async fn open(&self, mut req: Open) -> io::Result<(BoxIo, Option<Flow>)> {
        let mut flow = None;
        let mut io: BoxIo = match self {
            Carrier::Mux(tx) => {
                let (a, b) = oneshot::channel();
                tx.send(a).await.map_err(|_| io::ErrorKind::NotConnected)?;
                b.await.map_err(|_| io::ErrorKind::NotConnected)?
            }
            Carrier::Quic { conn, dg } => {
                let (s, r) = conn.open_bi().await?;
                if let Open::Udp { flow: id, .. } = &mut req {
                    *id = dg.new_flow_id();
                    flow = Some(dg.register(*id));
                }
                Box::new(tokio::io::join(r, s))
            }
        };
        io.write_all(&req.encode()).await?;
        io.flush().await?;
        Ok((io, flow))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn halves(n: u32, len: usize) -> [Bytes; 2] {
        split(&vec![n as u8; len], n).map(|p| p.slice(4..))
    }
    #[tokio::test]
    async fn one_direction_of_a_websocket_can_end() {
        use tokio::io::AsyncReadExt;
        let (a, b) = tokio::io::duplex(1000);
        let (a, b) = tokio::join!(
            tokio_tungstenite::client_async("ws://x/", Box::new(a) as BoxIo),
            tokio_tungstenite::accept_async(Box::new(b) as BoxIo)
        );
        let (mut a, mut b) = (WsIo::new(a.unwrap().0, true), WsIo::new(b.unwrap(), true));
        a.write_all(b"ask").await.unwrap();
        a.shutdown().await.unwrap();
        let mut got = Vec::new();
        b.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"ask");
        b.write_all(b"answer").await.unwrap();
        b.flush().await.unwrap();
        drop(b);
        got.clear();
        assert!(a.read_to_end(&mut got).await.is_err(), "cut off, not ended");
        assert_eq!(got, b"answer");
    }
    #[test]
    fn a_divided_datagram_is_joined_in_any_order() {
        let mut j = Joiner::default();
        let (a, b) = (halves(7, 1401), halves(8, 20));
        assert!(a.iter().all(|p| p.len() <= 4 + 701));
        assert!(j.push(&b[1]).is_none() && j.push(&a[0]).is_none());
        assert_eq!(j.push(&a[1]).unwrap(), vec![7; 1401]);
        assert_eq!(j.push(&b[0]).unwrap(), vec![8; 20]);
        assert!(j.0.is_empty());
    }
    #[test]
    fn halves_of_different_datagrams_are_never_joined() {
        let mut j = Joiner::default();
        assert!(j.push(&halves(1, 100)[0]).is_none());
        // 256 datagrams later the number falls on the same place.
        assert!(j.push(&halves(257, 100)[1]).is_none());
        assert!(j.push(&halves(257, 100)[1]).is_none(), "the same half twice");
        assert_eq!(j.push(&halves(257, 100)[0]).unwrap(), vec![1; 100]);
        (0..5000).for_each(|n| assert!(j.push(&halves(n, 100)[0]).is_none()));
        assert_eq!(j.0.len(), 256);
        assert!(j.push(&Bytes::from_static(b"abc")).is_none());
    }
}
