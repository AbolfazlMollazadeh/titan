//! The express lane of a session: short bursts of user connections travel as
//! encrypted, erasure-coded datagrams beside the kernel TCP links, and user UDP
//! travels as plain encrypted datagrams.
//!
//! Every byte of a user connection has an offset, so it does not matter on which way
//! it arrives first. A burst nobody acknowledged goes over TCP, therefore the lane
//! may lose anything, be blocked, or not exist at all without harm to the data.
//!
//! Message (inside a sealed packet):
//!   0                                                   sign of life
//!   1 | link u64 | offset u64 | length u32 (top bit: end) | shards u8 | number u8 | shard
//!   2 | link u64 | offset u64 | highest number u64 | packets received u64     acknowledged
//!   3 | link u64                                        link is ready for its next user
//!   4 | flow u32 | datagram   (or a half of one, see `link::split`)
use super::erasure;
use super::link::AHEAD;
use super::seal::{self, Opener, Sealer, Secrets};
use super::wide::Path;
use crate::reverse::link::{Flow, FlowTx, Joiner, PARTS, split};
use crate::reverse::udp::Batch;
use crate::status::Status;
use bytes::Bytes;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Payload of one shard; with all headers 1377 bytes over IPv4, 1397 over IPv6.
pub const SHARD: usize = 1300;
/// Largest burst that goes over the lane.
pub const BURST: usize = 64 << 10;
/// Largest user datagram (with flow number) sent in one piece: fits 1492 byte paths over IPv6.
const WHOLE: usize = 1410;
/// Packets waiting for the socket; more are dropped, like in a full network queue.
const QUEUE: usize = 4096;
/// Pieces a link may have waiting; an unacknowledged one comes again or over TCP.
const PIECES: usize = 128;
/// Bytes of incomplete bursts, and of complete ones for links that are not ready.
const MAX_PARTIAL: usize = 16 << 20;
const MAX_EARLY: usize = 4 << 20;
/// Links reported ready and not yet used again.
const MAX_READY: usize = 8192;
const SILENT: Duration = Duration::from_secs(4);
const KEEP_BLOCK: Duration = Duration::from_secs(5);
/// Bursts remembered at most; more go over TCP.
const MAX_BLOCKS: usize = 1 << 16;
const KEEP_EARLY: Duration = Duration::from_secs(10);
/// Bursts in a row that nobody acknowledged before the lane rests.
const REST_AFTER: u32 = 4;
const EARLY_DATAGRAMS: usize = 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A burst for a link: offset, data, whether the connection ends there.
pub struct Piece {
    pub off: u64,
    pub data: Bytes,
    pub end: bool,
}
struct Port {
    data: mpsc::Sender<Piece>,
    acks: mpsc::Sender<(u64, Instant)>,
    window: Arc<AtomicU64>,
}
impl Port {
    /// False if the link has no room, or if the burst has overtaken too much that is
    /// still on its way over TCP. Not acknowledged, it comes again or over TCP.
    fn take(&self, p: Piece) -> bool {
        let end = p.off.saturating_add(p.data.len() as u64);
        end <= self.window.load(Relaxed).saturating_add(AHEAD) && self.data.try_send(p).is_ok()
    }
}
/// Both ends of a link's place on the lane.
pub struct Berth {
    pub data: mpsc::Receiver<Piece>,
    /// Offset, and when its acknowledgement came.
    pub acks: mpsc::Receiver<(u64, Instant)>,
    /// The link says here which byte it needs next.
    pub window: Arc<AtomicU64>,
    id: u64,
    lane: Arc<Lane>,
}
impl Drop for Berth {
    fn drop(&mut self) {
        lock(&self.lane.links).remove(&self.id);
    }
}

/// What the acknowledgements say about the path.
struct Estimate {
    number: u64,
    count: u64,
    loss: f64,
    srtt: f64,
    var: f64,
    min: f64,
    /// Bytes per second the lane has earned while the rate of the links is unknown.
    rate: f64,
    raised: Instant,
    tokens: f64,
    filled: Instant,
}
struct Block {
    shards: Vec<(usize, Vec<u8>)>,
    k: usize,
    state: BlockState,
    at: Instant,
}
#[derive(PartialEq, Clone, Copy)]
enum BlockState {
    Partial,
    /// Decoded, but the link has not taken it.
    Waiting,
    Taken,
}
struct Receiver {
    open: Opener,
    blocks: HashMap<(u64, u64, u32), Block>,
    partial: usize,
    swept: Instant,
    parts: Joiner,
}
/// Pause after the path has swallowed several bursts.
struct Rest {
    failed: u32,
    /// Last acknowledgement of any burst.
    heard: Option<Instant>,
    until: Option<Instant>,
    times: u32,
}

pub struct Lane {
    exit: bool,
    peer_ip: IpAddr,
    /// Where to send, and from which local address.
    peer: Mutex<Option<(SocketAddr, Option<IpAddr>)>>,
    seal: Sealer,
    rx: Mutex<Receiver>,
    out: mpsc::Sender<Vec<u8>>,
    links: Mutex<HashMap<u64, Port>>,
    early: Mutex<Vec<(u64, Piece, Instant)>>,
    ready: Mutex<HashSet<u64>>,
    est: Mutex<Estimate>,
    heard: Mutex<Option<Instant>>,
    rest: Mutex<Rest>,
    flows: Mutex<HashMap<u32, mpsc::Sender<Bytes>>>,
    early_dg: Mutex<VecDeque<(Instant, u32, Bytes)>>,
    next_flow: AtomicU32,
    half: AtomicU32,
    top: AtomicU64,
    count: AtomicU64,
    path: Arc<Path>,
    st: Arc<Status>,
}

/// The sending half, driven by [`Lane::run`].
pub struct Outbox(mpsc::Receiver<Vec<u8>>);

impl Lane {
    /// `server`: address of the Iran server, known on the foreign side only.
    pub fn new(
        s: &Secrets,
        server: Option<SocketAddr>,
        peer_ip: IpAddr,
        path: Arc<Path>,
        st: Arc<Status>,
    ) -> (Arc<Self>, Outbox) {
        let (seal, open) = s.pair(server.is_none());
        let (out, rx) = mpsc::channel(QUEUE);
        let now = Instant::now();
        let lane = Self {
            exit: server.is_some(),
            peer_ip: peer_ip.to_canonical(),
            peer: Mutex::new(server.map(|s| (s, None))),
            seal,
            rx: Mutex::new(Receiver { open, blocks: HashMap::new(), partial: 0, swept: now, parts: Joiner::default() }),
            out,
            links: Mutex::default(),
            early: Mutex::default(),
            ready: Mutex::default(),
            est: Mutex::new(Estimate {
                number: 0,
                count: 0,
                loss: 0.02,
                srtt: 0.0,
                var: 0.0,
                min: 9.0,
                rate: 500e3,
                raised: now,
                tokens: 1e6,
                filled: now,
            }),
            heard: Mutex::new(None),
            rest: Mutex::new(Rest { failed: 0, heard: None, until: None, times: 0 }),
            flows: Mutex::default(),
            early_dg: Mutex::default(),
            next_flow: AtomicU32::new(PARTS + 1),
            half: AtomicU32::new(0),
            top: AtomicU64::new(0),
            count: AtomicU64::new(0),
            path,
            st,
        };
        (Arc::new(lane), Outbox(rx))
    }

    /// Send what is queued, and signs of life. Ends only when dropped.
    pub async fn run(self: Arc<Self>, mut out: Outbox, sock: Arc<Batch>) {
        let send = async {
            let mut pkts = Vec::with_capacity(64);
            while out.0.recv_many(&mut pkts, 64).await > 0 {
                let to = *lock(&self.peer);
                let batch: Vec<Bytes> = pkts.drain(..).map(Bytes::from).collect();
                if let Some((to, from)) = to {
                    sock.send(to, from, &batch).await;
                }
            }
        };
        let hello = async {
            let (mut sent, mut lost) = (0, 0.0);
            loop {
                self.put(&[&[0]]);
                let n = self.seal.sent();
                lost += (n - sent) as f64 * lock(&self.est).loss;
                self.st.counters.link_sent.fetch_add(n - sent, Relaxed);
                self.st.counters.link_lost.fetch_add(lost as u64, Relaxed);
                lost = lost.fract();
                sent = n;
                let state = self.state();
                self.st.update(|i| i.express = Some(state));
                tokio::time::sleep(Duration::from_millis(if self.reachable() { 1000 } else { 200 })).await;
            }
        };
        tokio::select! { () = send => {}, () = hello => {} }
    }
    fn reachable(&self) -> bool {
        lock(&self.heard).is_some_and(|t| t.elapsed() < SILENT)
    }
    fn state(&self) -> &'static str {
        if !self.reachable() {
            "no UDP from the peer, using TCP"
        } else if lock(&self.rest).until.is_some_and(|t| t > Instant::now()) {
            "resting, using TCP"
        } else {
            "active"
        }
    }
    /// Whether a burst may use the lane now.
    pub fn up(&self) -> bool {
        self.reachable() && lock(&self.rest).until.is_none_or(|t| t <= Instant::now())
    }
    fn put(&self, body: &[&[u8]]) -> bool {
        self.seal.seal(body).is_some_and(|p| self.out.try_send(p).is_ok())
    }

    // ----------------------------------------------------------------- bursts

    /// Take `data` bytes, with the headers and repair packets they need, from the
    /// budget: a tenth of the rate of the links. While that is unknown the lane earns
    /// its own rate, and gives it back when its round trips show a queue.
    pub fn afford(&self, data: usize) -> bool {
        let k = data.div_ceil(SHARD).max(1);
        let mut e = lock(&self.est);
        let cost = ((data.div_ceil(k) + 80) * (k + parity_shards(k, e.loss))) as f64;
        let rate = (self.path.rate.load(Relaxed) as f64 * 0.10).max(e.rate);
        e.tokens = (e.tokens + e.filled.elapsed().as_secs_f64() * rate).min((rate * 0.5).max(500e3));
        e.filled = Instant::now();
        let ok = e.tokens >= cost;
        if ok {
            e.tokens -= cost;
        }
        if e.srtt > 0.0 && e.raised.elapsed().as_secs_f64() > e.srtt {
            if e.srtt > e.min * 1.25 + 0.005 {
                e.rate = (e.rate / 2.0).max(25e3);
                e.raised = Instant::now();
            } else if e.tokens < rate * 0.25 {
                e.rate = (e.rate * 1.5).min(4e6);
                e.raised = Instant::now();
            }
        }
        ok
    }
    /// How long to wait for the acknowledgement of a burst of `data` bytes. On a slow
    /// path sending it takes longer than the round trip.
    pub fn timeout(&self, data: usize) -> Duration {
        let rate = self.path.rate.load(Relaxed) as f64;
        let e = lock(&self.est);
        let sending = if rate > 0.0 { (data as f64 * 2.0 / rate).min(2.0) } else { 0.0 };
        let trip = if e.srtt == 0.0 { 0.4 } else { e.srtt * 1.05 + (4.0 * e.var).max(0.008) };
        Duration::from_secs_f64(trip + sending)
    }
    /// Whether so much at once is a burst for this path: at most an eighth of a second.
    pub fn quick(&self, data: usize) -> bool {
        let rate = self.path.rate.load(Relaxed) as usize;
        data <= BURST && (rate == 0 || data <= (rate / 8).max(2 * SHARD))
    }
    /// A burst was acknowledged; `took` only if it had been sent once.
    pub fn arrived(&self, took: Option<Duration>) {
        {
            let mut r = lock(&self.rest);
            (r.failed, r.times, r.heard) = (0, 0, Some(Instant::now()));
        }
        let Some(s) = took.map(|t| t.as_secs_f64()) else { return };
        let mut e = lock(&self.est);
        e.min = e.min.min(s);
        if e.srtt == 0.0 {
            (e.srtt, e.var) = (s, s / 4.0);
        } else {
            e.var += ((s - e.srtt).abs() - e.var) / 8.0;
            e.srtt += (s - e.srtt) / 8.0;
        }
    }
    /// A burst first sent at `born` was never acknowledged. After several in a row the
    /// lane rests: some networks let small packets pass and swallow the large ones.
    pub fn gave_up(&self, born: Instant) {
        let mut r = lock(&self.rest);
        if r.heard.is_some_and(|t| t > born) {
            return; // others got through, so this is about one slow receiver
        }
        r.failed += 1;
        if r.failed >= REST_AFTER {
            r.until = Some(Instant::now() + Duration::from_secs(30 << r.times.min(4)));
            r.times += 1;
            r.failed = REST_AFTER - 1; // a single failure is enough next time
            drop(r);
            self.st.log("Express lane: bursts do not arrive; using TCP for a while");
        }
    }
    pub fn burst(self: &Arc<Self>, link: u64, off: u64, data: &Bytes, end: bool) {
        let k = data.len().div_ceil(SHARD).max(1);
        let size = data.len().div_ceil(k);
        let mut head = [0u8; 23];
        head[0] = 1;
        head[1..9].copy_from_slice(&link.to_be_bytes());
        head[9..17].copy_from_slice(&off.to_be_bytes());
        head[17..21].copy_from_slice(&(data.len() as u32 | u32::from(end) << 31).to_be_bytes());
        head[21] = k as u8;
        let mut shards: Vec<&[u8]> = data.chunks(size.max(1)).collect();
        let last;
        if let Some(s) = shards.last_mut().filter(|s| s.len() < size) {
            last = [s, &vec![0; size - s.len()][..]].concat();
            *s = &last;
        }
        if shards.is_empty() {
            shards.push(&[]); // only the end of a connection
        }
        for (i, s) in shards.iter().enumerate() {
            head[22] = i as u8;
            self.put(&[&head, s]);
        }
        let r = parity_shards(k, lock(&self.est).loss);
        if r > 0 {
            let par: Vec<Vec<u8>> = (0..r).map(|i| erasure::parity(&shards, i, size)).collect();
            let me = self.clone();
            // A little apart from the data, so one burst of loss does not take both.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(3)).await;
                for (i, p) in par.iter().enumerate() {
                    head[22] = (k + i) as u8;
                    me.put(&[&head, p]);
                }
            });
        }
    }
    fn ack(&self, link: u64, off: u64) {
        let mut a = [0u8; 33];
        a[0] = 2;
        for (i, v) in [link, off, self.top.load(Relaxed), self.count.load(Relaxed)].into_iter().enumerate() {
            a[1 + i * 8..9 + i * 8].copy_from_slice(&v.to_be_bytes());
        }
        // Tiny, and losing it costs a whole retransmission.
        self.put(&[&a]);
        self.put(&[&a]);
    }

    // ------------------------------------------------------------------ links

    /// Give a link its place, and hand over what arrived for it before.
    pub fn berth(self: &Arc<Self>, id: u64) -> Berth {
        let ((d, data), (a, acks)) = (mpsc::channel(PIECES), mpsc::channel(PIECES * 2));
        let window = Arc::new(AtomicU64::new(0));
        let port = Port { data: d, acks: a, window: window.clone() };
        let mut links = lock(&self.links);
        for (_, p, _) in lock(&self.early).extract_if(.., |(i, ..)| *i == id) {
            let off = p.off;
            if port.take(p) {
                self.ack(id, off);
            }
        }
        links.insert(id, port);
        drop(links);
        Berth { data, acks, window, id, lane: self.clone() }
    }
    /// Exit side: this link can serve its next user.
    pub fn announce(&self, id: u64) {
        if self.exit {
            for _ in 0..2 {
                self.put(&[&[3], &id.to_be_bytes()]);
            }
        }
    }
    pub fn is_ready(&self, id: u64) -> bool {
        lock(&self.ready).contains(&id)
    }
    pub fn used(&self, id: u64) {
        lock(&self.ready).remove(&id);
    }

    // -------------------------------------------------------------- datagrams

    pub fn flow(self: &Arc<Self>, id: Option<u32>) -> (u32, Flow) {
        let id = id.unwrap_or_else(|| {
            loop {
                // 0 marks halves of a datagram.
                let n = self.next_flow.fetch_add(1, Relaxed);
                if n != PARTS && !lock(&self.flows).contains_key(&n) {
                    break n;
                }
            }
        });
        let (tx, rx) = mpsc::channel(crate::reverse::link::FLOW_QUEUE);
        let mut flows = lock(&self.flows);
        lock(&self.early_dg).retain(|(_, i, d)| *i != id || tx.try_send(d.clone()).is_err());
        flows.insert(id, tx);
        drop(flows);
        (id, Flow::new(rx, FlowTx::Lane { id, lane: self.clone() }))
    }
    pub fn forget_flow(&self, id: u32) {
        lock(&self.flows).remove(&id);
    }
    /// Send one user datagram; `false` if the lane does not work now.
    pub fn datagram(&self, flow: u32, data: &[u8]) -> bool {
        if !self.reachable() || data.len() + 4 > 2 * WHOLE - 16 {
            return false;
        }
        let sent = if data.len() + 4 <= WHOLE {
            self.put(&[&[4], &flow.to_be_bytes(), data])
        } else {
            let body = [&flow.to_be_bytes(), data].concat();
            split(&body, self.half.fetch_add(1, Relaxed)).iter().all(|p| self.put(&[&[4], p]))
        };
        if !sent {
            self.st.counters.udp_dropped.fetch_add(1, Relaxed);
        }
        true
    }
    fn deliver(&self, parts: &mut Joiner, mut b: Bytes) {
        let number = |b: &Bytes| b.get(..4).map(|h| u32::from_be_bytes([h[0], h[1], h[2], h[3]]));
        if number(&b) == Some(PARTS) {
            let Some(w) = parts.push(&b.slice(4..)) else { return };
            b = w;
        }
        let Some(id) = number(&b).filter(|id| *id != PARTS) else { return };
        let b = b.slice(4..);
        // Bounded per flow; a slow receiver loses datagrams, like UDP.
        let flows = lock(&self.flows);
        let dropped = match flows.get(&id) {
            Some(tx) => tx.try_send(b).is_err(),
            // The flow's opening message may still be on its way.
            None => {
                let mut e = lock(&self.early_dg);
                while e.front().is_some_and(|(t, ..)| t.elapsed() > KEEP_EARLY) {
                    e.pop_front();
                }
                e.push_back((Instant::now(), id, b));
                e.len() > EARLY_DATAGRAMS && e.pop_front().is_some()
            }
        };
        if dropped {
            self.st.counters.udp_dropped.fetch_add(1, Relaxed);
        }
    }

    // ---------------------------------------------------------------- receive

    /// One packet from the network. Everything before a successful `open` is
    /// untrusted and leaves no trace.
    pub fn input(self: &Arc<Self>, from: SocketAddr, local: Option<IpAddr>, packet: &[u8]) {
        // Only from where the authenticated TCP links come from or go to.
        if packet.len() <= seal::OVERHEAD || from.ip().to_canonical() != self.peer_ip {
            return;
        }
        let mut packet = packet.to_vec();
        let mut rx = lock(&self.rx);
        let rx = &mut *rx;
        let before = rx.open.top;
        let Some((number, body)) = rx.open.open(&mut packet) else { return };
        self.top.store(rx.open.top, Relaxed);
        self.count.store(rx.open.accepted, Relaxed);
        if number > before && !self.exit {
            // The peer's NAT may have given it a new port.
            *lock(&self.peer) = Some((from, local));
        }
        *lock(&self.heard) = Some(Instant::now());
        let (kind, len) = (body[0], body.len());
        let word = |i: usize| u64::from_be_bytes(std::array::from_fn(|j| body[i + j]));
        match kind {
            1 if len >= 23 => {
                let l = u32::from_be_bytes([body[17], body[18], body[19], body[20]]);
                self.shard(rx, (word(1), word(9), l), usize::from(body[21]), usize::from(body[22]), &body[23..]);
            }
            2 if len == 33 => {
                let (link, off, number, count) = (word(1), word(9), word(17), word(25));
                self.reported(number, count);
                if let Some(p) = lock(&self.links).get(&link) {
                    let _ = p.acks.try_send((off, Instant::now()));
                }
            }
            3 if len == 9 && !self.exit => {
                let mut r = lock(&self.ready);
                if r.len() >= MAX_READY {
                    r.clear(); // only a hint is lost
                }
                r.insert(word(1));
            }
            4 if len >= 5 => {
                let body = Bytes::from(packet).slice(seal::HEAD + 1..seal::HEAD + len);
                self.deliver(&mut rx.parts, body);
            }
            _ => {}
        }
        if rx.swept.elapsed() > Duration::from_secs(1) {
            rx.swept = Instant::now();
            let partial = &mut rx.partial;
            rx.blocks.retain(|_, b| {
                let keep = b.at.elapsed() < KEEP_BLOCK;
                if !keep {
                    *partial -= b.shards.iter().map(|s| s.1.len()).sum::<usize>();
                }
                keep
            });
        }
    }
    /// The peer has received `count` of the packets up to `number`.
    fn reported(&self, number: u64, count: u64) {
        let mut e = lock(&self.est);
        // Also refuses numbers this end has not used yet.
        if number >= e.number + 40 && number <= self.seal.sent() && count >= e.count {
            let loss = 1.0 - (count - e.count) as f64 / (number - e.number) as f64;
            e.loss += (loss.clamp(0.0, 0.6) - e.loss) * 0.25;
            (e.number, e.count) = (number, count);
        }
    }
    fn shard(&self, rx: &mut Receiver, key: (u64, u64, u32), k: usize, i: usize, data: &[u8]) {
        let (link, off, l) = key;
        let (len, end) = ((l & 0x7fff_ffff) as usize, l >> 31 == 1);
        let sound = len <= BURST
            && k == len.div_ceil(SHARD).max(1)
            && data.len() == len.div_ceil(k)
            && i < 2 * k + 8
            && off.checked_add(len as u64).is_some();
        if !sound {
            return;
        }
        let known = rx.blocks.contains_key(&key);
        if !known && (rx.partial > MAX_PARTIAL || rx.blocks.len() >= MAX_BLOCKS) {
            return;
        }
        let b = rx.blocks.entry(key).or_insert_with(|| Block {
            shards: Vec::new(),
            k,
            state: BlockState::Partial,
            at: Instant::now(),
        });
        // Its link exists by now. Whether that took the burst is not known here, so
        // decode it again; the link ignores bytes it already has.
        if b.state == BlockState::Waiting && lock(&self.links).contains_key(&link) {
            b.state = BlockState::Partial;
        }
        let before = b.state;
        match b.state {
            BlockState::Partial if !b.shards.iter().any(|s| s.0 == i) => {
                b.shards.push((i, data.to_vec()));
                rx.partial += data.len();
                if b.shards.len() < b.k {
                    return;
                }
                rx.partial -= b.shards.iter().map(|s| s.1.len()).sum::<usize>();
                let Some(whole) = erasure::restore(k, std::mem::take(&mut b.shards)) else { return };
                let mut whole = whole.concat();
                whole.truncate(len);
                b.state = self.hand_over(link, Piece { off, data: whole.into(), end });
            }
            _ => {}
        }
        // Again for every copy the peer sends: the first answer may be lost.
        if b.state == BlockState::Taken && (before != BlockState::Taken || i == 0) {
            self.ack(link, off);
        }
    }
    fn hand_over(&self, link: u64, p: Piece) -> BlockState {
        // Both locks, in the order of `berth`, so nothing falls in between.
        let links = lock(&self.links);
        if let Some(port) = links.get(&link) {
            // A full queue means the user reads slowly; the peer will repeat it.
            return if port.take(p) { BlockState::Taken } else { BlockState::Partial };
        }
        let mut e = lock(&self.early);
        e.retain(|(_, _, t)| t.elapsed() < KEEP_EARLY);
        if e.iter().map(|(_, p, _)| p.data.len() + 64).sum::<usize>() > MAX_EARLY {
            return BlockState::Partial;
        }
        e.push((link, p, Instant::now()));
        BlockState::Waiting
    }
}

/// Repair packets for `k` shards, so that a burst fails less than once in 250 times.
fn parity_shards(k: usize, loss: f64) -> usize {
    let p = (loss * 1.2).clamp(0.001, 0.45);
    for r in 0..k + 8 {
        // Probability that more than r of k + r packets are lost.
        let n = k + r;
        let (mut term, mut sum) = ((1.0 - p).powi(n as i32), 0.0);
        for i in 0..=r {
            sum += term;
            term *= (n - i) as f64 / (i + 1) as f64 * p / (1.0 - p);
        }
        if 1.0 - sum < 0.004 {
            return r;
        }
    }
    k + 8
}

#[cfg(test)]
mod tests {
    use super::*;
    const SERVER: &str = "192.0.2.1:7000";
    const CLIENT: &str = "192.0.2.2:4000";

    fn pair() -> [(Arc<Lane>, Outbox); 2] {
        let s = Secrets::new(|_, c| Ok([c[c.len() - 1]; 32])).unwrap();
        let ip = |a: &str| a.parse::<SocketAddr>().unwrap();
        let new = |server, peer| Lane::new(&s, server, peer, Arc::default(), Arc::new(Status::new("t")));
        [new(None, ip(CLIENT).ip()), new(Some(ip(SERVER)), ip(SERVER).ip())]
    }
    fn packets(o: &mut Outbox) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| o.0.try_recv().ok()).collect()
    }
    /// Deliver what one side has sent, except packets for which `lost` is true.
    fn pass(o: &mut Outbox, to: &Arc<Lane>, from: &str, mut lost: impl FnMut() -> bool) -> usize {
        let p = packets(o);
        p.iter().filter(|_| !lost()).for_each(|p| to.input(from.parse().unwrap(), None, p));
        p.len()
    }
    #[tokio::test(start_paused = true)]
    async fn a_burst_survives_loss_and_is_acknowledged() {
        let [(ir, mut ir_out), (fo, mut fo_out)] = pair();
        let mut at = fo.berth(5);
        let mut from = ir.berth(5);
        let data: Bytes = (0..50_000u32).map(|i| ((i * 7) >> 3) as u8).collect::<Vec<_>>().into();
        lock(&ir.est).loss = 0.2;
        ir.burst(5, 1234, &data, true);
        tokio::time::sleep(Duration::from_millis(10)).await;
        let mut n = 0;
        pass(&mut ir_out, &fo, SERVER, || {
            n += 1;
            n % 6 == 0
        });
        let p = at.data.try_recv().unwrap();
        assert!(p.off == 1234 && p.data == data && p.end);
        pass(&mut fo_out, &ir, CLIENT, || false);
        assert_eq!(from.acks.try_recv().unwrap().0, 1234);
        // Sent again, because the answer was lost: answered again.
        while from.acks.try_recv().is_ok() {}
        ir.burst(5, 1234, &data, true);
        pass(&mut ir_out, &fo, SERVER, || false);
        assert!(pass(&mut fo_out, &ir, CLIENT, || false) > 0 && from.acks.try_recv().is_ok());
    }
    #[tokio::test]
    async fn bursts_before_the_link_is_known_wait_for_it() {
        let [(ir, mut ir_out), (fo, mut fo_out)] = pair();
        ir.burst(9, 0, &Bytes::from_static(b"early"), false);
        pass(&mut ir_out, &fo, SERVER, || false);
        assert!(packets(&mut fo_out).is_empty(), "not acknowledged before somebody has it");
        let mut b = fo.berth(9);
        assert_eq!(b.data.try_recv().unwrap().data, "early");
        assert!(!packets(&mut fo_out).is_empty());
    }
    #[tokio::test]
    async fn a_full_link_is_not_acknowledged_and_can_be_repeated() {
        let [(ir, mut ir_out), (fo, mut fo_out)] = pair();
        let mut b = fo.berth(1);
        for i in 0..PIECES as u64 + 1 {
            ir.burst(1, i, &Bytes::from_static(b"x"), false);
        }
        pass(&mut ir_out, &fo, SERVER, || false);
        assert_eq!(packets(&mut fo_out).len(), 2 * PIECES);
        assert_eq!(b.data.try_recv().unwrap().off, 0);
        ir.burst(1, PIECES as u64, &Bytes::from_static(b"x"), false);
        pass(&mut ir_out, &fo, SERVER, || false);
        assert_eq!(packets(&mut fo_out).len(), 2);
    }
    /// With much in flight on TCP a burst can overtake more than the link may store.
    /// That is no error of the peer: the burst waits until the link is near.
    #[tokio::test]
    async fn a_burst_too_far_ahead_is_refused_until_the_link_is_near() {
        let [(ir, mut ir_out), (fo, mut fo_out)] = pair();
        let off = 2 * AHEAD;
        ir.burst(2, off, &Bytes::from_static(b"far"), false);
        pass(&mut ir_out, &fo, SERVER, || false);
        let mut b = fo.berth(2);
        assert!(b.data.try_recv().is_err(), "not even when it came before the link");
        ir.burst(2, off, &Bytes::from_static(b"far"), false);
        pass(&mut ir_out, &fo, SERVER, || false);
        assert!(b.data.try_recv().is_err() && packets(&mut fo_out).is_empty(), "not acknowledged");
        b.window.store(off - AHEAD + 3, Relaxed);
        ir.burst(2, off, &Bytes::from_static(b"far"), false);
        pass(&mut ir_out, &fo, SERVER, || false);
        assert_eq!(b.data.try_recv().unwrap().off, off);
        assert_eq!(packets(&mut fo_out).len(), 2);
    }
    #[tokio::test]
    async fn datagrams_of_every_size_arrive_whole() {
        let [(ir, mut ir_out), (fo, _)] = pair();
        *lock(&ir.heard) = Some(Instant::now());
        let (id, _keep) = ir.flow(None);
        let (_, mut f) = fo.flow(Some(id));
        for n in [0, 1, 100, WHOLE - 4, WHOLE - 3, 1472, 2800] {
            let d = vec![n as u8; n];
            assert!(ir.datagram(id, &d));
            let p = packets(&mut ir_out);
            assert!(p.iter().all(|p| p.len() <= 1452), "fits 1500 byte packets over IPv6");
            p.iter().for_each(|p| fo.input(SERVER.parse().unwrap(), None, p));
            assert_eq!(f.rx.try_recv().unwrap(), d);
        }
        assert!(!ir.datagram(id, &[0; 3000]), "left to the ordered stream");
    }
    #[tokio::test]
    async fn packets_from_elsewhere_are_ignored() {
        let [(ir, mut ir_out), (fo, _)] = pair();
        ir.put(&[&[0]]);
        let p = packets(&mut ir_out);
        fo.input("198.51.100.7:7000".parse().unwrap(), None, &p[0]);
        assert!(!fo.reachable());
        fo.input(SERVER.parse().unwrap(), None, &p[0]);
        assert!(fo.reachable());
        // A mapped address is the same peer.
        ir.put(&[&[0]]);
        *lock(&fo.heard) = None;
        fo.input("[::ffff:192.0.2.1]:7000".parse().unwrap(), None, &packets(&mut ir_out)[0]);
        assert!(fo.reachable());
    }
    /// Even an authenticated peer can neither crash this end nor fill its memory.
    #[tokio::test]
    async fn random_messages_are_harmless() {
        let [(ir, mut ir_out), (fo, _fo_out)] = pair();
        let _b = fo.berth(1);
        let mut seed = 88_172_645_463_325_252u64;
        let mut rnd = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for round in 0..200_000 {
            let mut m: Vec<u8> = (0..rnd(60)).map(|_| rnd(256) as u8).collect();
            m.insert(0, rnd(6) as u8);
            if round % 2 == 0 {
                // Almost correct shard: small numbers, plausible sizes.
                let len = rnd(3 * SHARD as u64) as u32 + u32::from(rnd(50) == 0) * 70_000;
                let k = (len as usize).div_ceil(SHARD).max(1);
                m = vec![1];
                m.extend(rnd(3).to_be_bytes());
                m.extend(if rnd(9) == 0 { u64::MAX - rnd(9) } else { rnd(1 << 20) }.to_be_bytes());
                m.extend((len | (rnd(2) as u32) << 31).to_be_bytes());
                m.extend([k as u8 + u8::from(rnd(30) == 0), rnd(8) as u8]);
                m.resize(23 + (len as usize).div_ceil(k) + usize::from(rnd(30) == 0), 3);
            }
            ir.put(&[&m]);
            for p in packets(&mut ir_out) {
                fo.input(SERVER.parse().unwrap(), None, &p);
            }
        }
        let rx = lock(&fo.rx);
        let stored: usize = rx.blocks.values().flat_map(|b| &b.shards).map(|s| s.1.len()).sum();
        assert_eq!(stored, rx.partial);
        assert!(rx.partial <= MAX_PARTIAL + SHARD && rx.blocks.len() <= MAX_BLOCKS);
        assert!(lock(&fo.early).iter().map(|e| e.1.data.len()).sum::<usize>() <= MAX_EARLY + BURST);
        assert!(lock(&fo.early_dg).len() <= EARLY_DATAGRAMS && lock(&fo.ready).len() <= MAX_READY);
    }
    #[test]
    fn parity_grows_with_loss_and_is_limited() {
        assert_eq!(parity_shards(1, 0.0), 0);
        assert!(parity_shards(24, 0.05) < parity_shards(24, 0.15));
        assert!((1..=51).all(|k| parity_shards(k, 0.6) <= k + 8));
    }
}
